from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime

import discord

log = logging.getLogger('legacianna.security')

ALERT_WINDOW = 30.0
ALERT_INITIAL_DELAY = 3.0
ALERT_EDIT_INTERVAL = 5.0
MAX_ALERT_GROUPS = 128


@dataclass
class AlertGroup:
    guild_id: int
    channel_id: int | None
    last_observed: float
    next_update: float
    category: str = 'cargos'
    output_channel_id: int | None = None
    count: int = 0
    critical: bool = False
    queued: bool = False
    message: discord.Message | None = None
    actions: dict[str, int] = field(default_factory=dict)
    fields: dict[str, list[str]] = field(default_factory=dict)
    details: dict[str, list[str]] = field(default_factory=dict)

    def add(self, action: str, critical: bool, fields: list[tuple[str, str, bool]] | None, details: str = '') -> None:
        self.count += 1
        self.critical |= critical
        if action in self.actions or len(self.actions) < 8:
            self.actions[action] = self.actions.get(action, 0) + 1
            values = self.details.setdefault(action, [])
            if details and details not in values and len(values) < 5:
                values.append(details)
        for name, value, _ in fields or []:
            # Each field is a bounded set of values, not an unbounded event backlog.
            if name not in self.fields and len(self.fields) >= 10:
                continue
            values = self.fields.setdefault(name, [])
            if value not in values and len(values) < 5:
                values.append(value)

    def card(self) -> discord.Embed:
        if self.count == 1:
            title = next(iter(self.actions))
            return embed(title, '\n'.join(self.details.get(title, [])), critical=self.critical,
                         fields=[(name, '\n\n'.join(values), False) for name, values in self.fields.items()])
        fields = [('Eventos reunidos', str(self.count), True),
                  ('Resumo', '\n'.join(f'{name} · {count}' for name, count in self.actions.items()), False)]
        fields.extend((name, '\n\n'.join(values)[:1024], False) for name, values in self.fields.items())
        return embed('Segurança • resumo de alterações',
                     '\n\n'.join(f'{name}: ' + '\n'.join(values) for name, values in self.details.items())[:3500]
                     or 'Detalhes em `/seguranca historico`.',
                     critical=self.critical, fields=fields,
                     footer='Cidade Legacy • Aviso atualizado durante a sequência de alterações')


def embed(title: str, description: str, *, critical: bool = False, warning: bool = False,
          fields: list[tuple[str, str, bool]] | None = None, neutral: bool = False,
          footer: str | None = None) -> discord.Embed:
    value = discord.Embed(title=title, description=description[:4000],
                          colour=0xC94646 if critical else 0xC9A44C if warning else 0x64748B if neutral else 0x527F68,
                          timestamp=discord.utils.utcnow())
    value.set_author(name='CIDADE LEGACY  /  SECURITY')
    value.set_footer(text=footer or 'Cidade Legacy • Central de segurança')
    remaining = 5900 - len(value)
    for name, text, inline in (fields or [])[:25]:
        name = str(name)[:256]
        text = str(text)[:min(1024, max(0, remaining - len(name)))]
        if not text:
            break
        value.add_field(name=name, value=text, inline=inline)
        remaining -= len(name) + len(text)
    return value


class Audit:
    def __init__(self, bot):
        self.bot = bot
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=128)
        self.groups: OrderedDict[tuple[int, int, str], AlertGroup] = OrderedDict()
        self.recent: OrderedDict[tuple, float] = OrderedDict()

    def enqueue_group(self, group: AlertGroup) -> None:
        if group.queued:
            return
        try:
            self.queue.put_nowait(group)
            group.queued = True
        except asyncio.QueueFull:
            log.error('security_notification_queue_full guild=%s', group.guild_id)

    def notify(self, guild_id: int, channel_id: int | None, action: str, details: str,
               *, critical: bool = False, fields: list[tuple[str, str, bool]] | None = None,
               group_key: str | None = None, observed_at: datetime | None = None, category: str | None = None) -> None:
        from protection.common.coordination import correlation
        from protection.common.log_channels import category_for
        category = category or category_for(action)
        if correlation.get():
            group_key = 'containment:' + correlation.get()
        # Suppress delivery retries only inside the same identified operation.
        # The incident/audit identifier in details keeps independent events distinct.
        if correlation.get():
            signature = (guild_id, category, group_key, action, details, critical, repr(fields))
            now = time.monotonic()
            if now - self.recent.get(signature, -100) < ALERT_WINDOW:
                return
            self.recent[signature] = now
            self.recent.move_to_end(signature)
            while len(self.recent) > 2048:
                self.recent.popitem(last=False)
        if group_key:
            observed = (observed_at or discord.utils.utcnow()).timestamp()
            key = (guild_id, channel_id, category + ':' + group_key)
            group = self.groups.get(key)
            # Use the time the Gateway event was received, not worker completion time:
            # a slow Audit Log lookup must not turn one burst into several messages.
            if group is None or abs(observed - group.last_observed) > ALERT_WINDOW:
                group = AlertGroup(guild_id, channel_id, observed, time.monotonic() + ALERT_INITIAL_DELAY, category=category)
                self.groups[key] = group
                log.warning('security_alert_group_opened guild=%s key=%s', guild_id, group_key)
            group.last_observed = max(group.last_observed, observed)
            group.add(action, critical, fields, details)
            self.groups.move_to_end(key)
            while len(self.groups) > MAX_ALERT_GROUPS:
                self.groups.popitem(last=False)
            self.enqueue_group(group)
            return
        log.warning('security_event guild=%s action=%s critical=%s', guild_id, action, critical)
        if channel_id or category:
            try:
                self.queue.put_nowait((guild_id, channel_id, action, details, critical, fields, category))
            except asyncio.QueueFull:
                log.error('security_notification_queue_full guild=%s', guild_id)

    async def worker(self) -> None:
        while True:
            item = await self.queue.get()
            group = item if isinstance(item, AlertGroup) else None
            sent_count = 0
            try:
                if group:
                    guild_id, channel_id = group.guild_id, group.channel_id
                    delay = max(0, group.next_update - time.monotonic())
                    if delay:
                        await asyncio.sleep(delay)
                    card = group.card()
                    sent_count = group.count
                else:
                    guild_id, channel_id, action, details, critical, fields, category = item
                    card = embed(action, details, critical=critical, fields=fields)
                from protection.common.log_channels import destinations, private_log_channel
                category = group.category if group else category
                guild = self.bot.get_guild(guild_id)
                channel = None
                for candidate, dedicated in await destinations(self.bot, guild_id, category, channel_id):
                    selected = guild.get_channel(candidate) if guild and candidate else None
                    if selected is None or not private_log_channel(guild, selected):
                        log.error('security_log_channel_invalid guild=%s category=%s', guild_id, category)
                        continue
                    if selected:
                        channel, channel_id = selected, candidate
                        break
                if group and group.output_channel_id != channel_id:
                    group.message = None
                    group.output_channel_id = channel_id
                if channel:
                    if group and group.message is not None:
                        await group.message.edit(embed=card, allowed_mentions=discord.AllowedMentions.none())
                    else:
                        message = await channel.send(embed=card, allowed_mentions=discord.AllowedMentions.none())
                        if group:
                            group.message = message
            except discord.HTTPException as error:
                log.error('security_notification_failed guild=%s type=%s', guild_id, type(error).__name__)
                if group and isinstance(error, discord.NotFound):
                    group.message = None
            finally:
                if group:
                    group.queued = False
                    group.next_update = time.monotonic() + ALERT_EDIT_INTERVAL
                    if group.count != sent_count and sent_count:
                        self.enqueue_group(group)
                self.queue.task_done()
