from __future__ import annotations

import asyncio
import hashlib
from collections import OrderedDict, deque
from time import monotonic
from types import SimpleNamespace

import discord

from antiraid.rules import DEFAULTS, Evidence
from automod.rules import broadcasts, link_targets
from automod.media import rich_message_text
from protection.common.runtime import cleaner_for
from security.policy import is_security_owner, is_own_action, is_moderation_exempt


class UrgentProtection:
    def __init__(self, cog):
        self.cog, self.service = cog, cog.service
        self.queues = {kind: asyncio.Queue(maxsize=128) for kind in ('audit', 'message')}
        self.pending = {}
        self.reports = asyncio.Queue(maxsize=128)
        self.report_pending = {}
        self.audit_windows, self.message_windows, self.seen = OrderedDict(), OrderedDict(), OrderedDict()
        self.sessions = OrderedDict()

    def bounded(self, mapping, key, value, capacity=4096):
        mapping[key] = value
        mapping.move_to_end(key)
        while len(mapping) > capacity:
            mapping.popitem(last=False)

    def submit(self, guild, actor_id, lane, signal, count, trigger):
        if actor_id == self.cog.bot.user.id or is_moderation_exempt(guild, actor_id):
            return
        key = (lane, guild.id, actor_id)
        if key in self.pending:
            job = self.pending[key]
            job.count = max(count, job.count)
            return
        session_key = (guild.id, actor_id)
        existing = self.sessions.get(session_key)
        token = existing[0] if existing and monotonic() - existing[1] < 60 else trigger
        self.bounded(self.sessions, session_key, (token, monotonic()))
        job = SimpleNamespace(guild=guild, actor_id=actor_id, signal=signal, count=count, token=token)
        try:
            self.queues[lane].put_nowait((key, job))
            self.pending[key] = job
        except asyncio.QueueFull:
            security = self.cog.bot.get_cog('Security')
            config = self.service.configs.get(guild.id, DEFAULTS)
            if security:
                security.audit.notify(guild.id, config['log_channel_id'], 'AntiRaid • fila urgente saturada',
                    'Revise imediatamente os poderes das aplicações e o registro de auditoria.', critical=True,
                    group_key='antiraid_urgent_overflow')

    def audit(self, entry):
        actions = {discord.AuditLogAction.channel_delete: ('channel_delete', 'channel_delete_count'),
                   discord.AuditLogAction.channel_create: ('channel_create', 'channel_create_count')}
        if entry.action not in actions:
            return
        actor = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
        if is_own_action(self.cog.bot, actor) or is_moderation_exempt(entry.guild, actor):
            return
        target = getattr(getattr(entry, 'target', None), 'id', None)
        age = (discord.utils.utcnow() - entry.created_at).total_seconds()
        if actor is None or target is None or not -2 <= age <= 30:
            return
        identity = (entry.guild.id, entry.id)
        if identity in self.seen:
            return
        self.bounded(self.seen, identity, True)
        kind, setting = actions[entry.action]
        config = self.service.configs.get(entry.guild.id, DEFAULTS)
        timestamp = entry.created_at.timestamp()
        key = (entry.guild.id, actor, kind)
        records = self.audit_windows.get(key, deque(maxlen=100))
        latest = max(timestamp, max((row[0] for row in records), default=timestamp))
        records = deque((row for row in records if latest-row[0] <= config['destructive_window']), maxlen=100)
        records.append((timestamp, target))
        self.bounded(self.audit_windows, key, records)
        count = len({row[1] for row in records})
        if count >= config[setting]:
            self.submit(entry.guild, actor, 'audit', kind, count, entry.id)

    def message(self, message):
        if is_own_action(self.cog.bot, message.author.id) or is_moderation_exempt(message.guild, message.author.id):
            return
        config = self.service.configs.get(message.guild.id)
        if config is not None and not config['enabled']:
            return
        config = config or DEFAULTS
        now = monotonic()
        key = (message.guild.id, message.author.id)
        records = self.message_windows.get(key, deque(maxlen=100))
        while records and now-records[0][0] > config['burst_window']:
            records.popleft()
        if any(row[1] == message.id for row in records):
            return
        text = rich_message_text(message)
        fingerprint = hashlib.blake2b(text.encode(), digest_size=12).digest() if text.strip() else None
        broadcast = broadcasts(message.content, getattr(message, 'mention_everyone', None))
        links = bool(link_targets(text))
        embeds = bool(getattr(message, 'embeds', ()))
        records.append((now, message.id, message.channel.id, fingerprint, broadcast, links, embeds))
        self.bounded(self.message_windows, key, records, capacity=2000)
        channels = len({row[2] for row in records})
        global_mentions = sum(row[4] for row in records)
        repeated = fingerprint is not None and sum(row[3] == fingerprint for row in records) >= config['broadcast_count']
        attack = global_mentions >= config['broadcast_count'] or (
            len(records) >= config['burst_count'] and (channels >= 2 or repeated) and
            any(row[4] or row[5] or row[6] for row in records))
        if not attack:
            return
        self.submit(message.guild, message.author.id, 'message', 'rapid_message_burst', len(records), message.id)
        if config['observe'] or not config['enabled']:
            return
        cleaner = cleaner_for(self.cog.bot)
        if cleaner:
            for _, message_id, channel_id, *_ in records:
                channel = message.channel if channel_id == message.channel.id else self.cog.bot.get_channel(channel_id)
                if channel:
                    cleaner.submit(channel, message_id)

    async def process(self, job):
        if is_own_action(self.cog.bot, job.actor_id) or is_moderation_exempt(job.guild, job.actor_id):
            return
        settings = await self.service.repo.settings(job.guild.id)
        if not settings['enabled']:
            return
        result = None
        if not settings['observe']:
            try:
                member = job.guild.get_member(job.actor_id) or await job.guild.fetch_member(job.actor_id)
            except discord.NotFound:
                # A webhook ID is not a member: never punish a guessed executor.
                await self.service.notify(job.guild, settings, 'AntiRaid • origem sem membro',
                    f'Origem `{job.actor_id}` • {job.signal}. Confira os webhooks e a auditoria.')
            else:
                if member.id != job.actor_id:
                    return
                result = await self.service.containment.apply(member, settings,
                    dict(level=3, incident_id=f'emergency-{job.token}'))
        # Reporting runs later; urgent workers never wait for channel locks.
        level = 3 if job.signal in {'channel_delete', 'channel_create'} else 1
        event = SimpleNamespace(guild=job.guild, actor_id=job.actor_id, result=result, token=job.token,
            evidence=Evidence(level, 0, 0, (job.signal,), frozenset({job.actor_id})))
        key = (job.guild.id, job.actor_id)
        if key in self.report_pending and not getattr(self.report_pending[key], 'processing', False):
            previous = self.report_pending[key].evidence
            self.report_pending[key].evidence = Evidence(max(previous.level, event.evidence.level), 0, 0,
                tuple(sorted(set(previous.signals) | set(event.evidence.signals))), previous.suspects | event.evidence.suspects)
            if result:
                self.report_pending[key].result = result
            return
        try:
            self.reports.put_nowait((key, event))
            self.report_pending[key] = event
        except asyncio.QueueFull:
            await self.service.failure(job.guild, settings, 'Registro posterior da emergência',
                RuntimeError('Fila de relatórios urgentes saturada; a contenção permanece registrada no journal'))

    async def report_worker(self):
        while True:
            key, event = await self.reports.get()
            event.processing = True
            try:
                await self.service.emergency_report(event)
            except Exception as error:
                await self.service.failure(event.guild, self.service.configs.get(event.guild.id, DEFAULTS),
                                           'Relatório de emergência', error)
            finally:
                if self.report_pending.get(key) is event:
                    self.report_pending.pop(key, None)
                self.reports.task_done()

    async def worker(self, lane):
        queue = self.queues[lane]
        while True:
            key, job = await queue.get()
            try:
                await self.process(job)
            except Exception as error:
                await self.service.failure(job.guild, self.service.configs.get(job.guild.id, DEFAULTS), 'Contenção urgente', error)
            finally:
                self.pending.pop(key, None)
                queue.task_done()
