import asyncio
import logging
import random
import uuid
from collections import OrderedDict
from time import monotonic

import discord

from levels.rules import eligible, fingerprint, multiplier
from security.policy import sensitive

log = logging.getLogger('legacianna.levels')


class LevelService:
    def __init__(self, bot, repository):
        self.bot, self.repo = bot, repository
        self.recent = OrderedDict()
        self.last_awards = OrderedDict()
        self.voice = {}
        self.voice_lock = asyncio.Lock()
        self.reward_locks = [asyncio.Lock() for _ in range(32)]
        self.session = uuid.uuid4().hex
        self.sequence = 0

    async def message_candidate(self, message):
        if not message.guild or message.author.bot or message.webhook_id or not message.content.strip():
            return False
        if (discord.utils.utcnow() - message.created_at).total_seconds() > 120:
            return False
        prefixes = await self.bot.get_prefix(message)
        if isinstance(prefixes, str):
            prefixes = [prefixes]
        if any(message.content.startswith(prefix) for prefix in prefixes):
            return False
        settings = await self.repo.settings(message.guild.id)
        if not eligible(message.author, message.channel, settings):
            return False
        if self.cooling_down(message, settings):
            return False
        digest = fingerprint(message.content)
        key = (message.guild.id, message.author.id, digest)
        now = monotonic()
        previous = self.recent.pop(key, None)
        self.recent[key] = now
        while len(self.recent) > 10000:
            self.recent.popitem(last=False)
        return previous is None or now - previous >= 600

    def cooling_down(self, message, settings):
        last = self.last_awards.get((message.guild.id, message.author.id))
        return last is not None and monotonic() - last < settings['cooldown']

    async def award_message(self, message):
        settings = await self.repo.settings(message.guild.id)
        if not eligible(message.author, message.channel, settings):
            return
        if self.cooling_down(message, settings):
            return
        # Read the current message after moderation, including edits and deletion.
        current = await message.channel.fetch_message(message.id)
        if fingerprint(current.content) != fingerprint(message.content):
            return
        if not eligible(current.author, current.channel, settings):
            return
        amount = int(random.randint(settings['message_min'], settings['message_max']) * multiplier(current.author, settings))
        result = await self.repo.award_message(current, amount, fingerprint(current.content), settings)
        if result:
            key = (current.guild.id, current.author.id)
            self.last_awards[key] = monotonic()
            self.last_awards.move_to_end(key)
            while len(self.last_awards) > 10000:
                self.last_awards.popitem(last=False)
            await self.after_award(current.author, result, settings, current.channel)

    async def reject(self, guild_id, message_id):
        await self.repo.reject_message(guild_id, message_id, await self.repo.settings(guild_id))

    def voice_eligible(self, member, settings):
        state = member.voice
        channel = state.channel if state else None
        return bool(channel and eligible(member, channel, settings) and
            channel != member.guild.afk_channel and not state.deaf and not state.self_deaf and
            not getattr(state, 'suppress', False) and channel.permissions_for(member).connect and
            channel.permissions_for(member).view_channel)

    async def sync_voice(self, guild, *, reset=False):
        async with self.voice_lock:
            now = monotonic()
            settings = await self.repo.settings(guild.id)
            old = {key: value for key, value in self.voice.items() if key[0] == guild.id}
            for key, (member, start, event_id) in old.items():
                seconds = min(60, int(now - start))
                if not reset and settings['enabled'] and seconds > 0:
                    try:
                        result = await self.repo.award_voice(guild.id, member.id, event_id, seconds, multiplier(member, settings), settings)
                        if result:
                            await self.after_award(member, result, settings)
                    except Exception:
                        # Do not replay an uncertain interval with another event ID.
                        log.exception('xp_voice_award_failed guild=%s user=%s', guild.id, member.id)
                self.voice.pop(key, None)
            channels = list(guild.voice_channels) + list(guild.stage_channels)
            for channel in channels:
                members = [member for member in channel.members if self.voice_eligible(member, settings)]
                if len(members) < 2:
                    continue
                for member in members:
                    self.sequence += 1
                    key = (guild.id, member.id)
                    prior = old.get(key)
                    # Preserve subsecond time only; disconnected time is never counted.
                    start = now - ((now - prior[1]) % 1) if prior and not reset else now
                    self.voice[key] = (member, start, f'{self.session}:{self.sequence}')

    async def after_award(self, member, result, settings, source_channel=None):
        async with self.reward_locks[member.id % len(self.reward_locks)]:
            received = await self.repo.rewards(member.guild.id, member.id)
            for required, role_id in settings['rewards'].items():
                if int(required) > result['level'] or role_id in received:
                    continue
                role = member.guild.get_role(role_id)
                me = member.guild.me
                if (role is None or role.is_default() or role.managed or sensitive(role) or me is None or
                    not me.guild_permissions.manage_roles or role >= me.top_role or member.top_role >= me.top_role):
                    log.warning('xp_reward_unavailable guild=%s role=%s', member.guild.id, role_id)
                    continue
                try:
                    await member.add_roles(role, reason=f'Legacianna • nível {required}', atomic=True)
                    await self.repo.record_reward(member.guild.id, member.id, role_id, int(required))
                except discord.HTTPException:
                    log.exception('xp_reward_failed guild=%s user=%s role=%s', member.guild.id, member.id, role_id)
            if result['level'] <= result['old_level']:
                return
            channel_id = settings['notification_channel_id']
            channel = member.guild.get_channel(channel_id) if channel_id else source_channel or member.guild.system_channel
            if channel is None:
                return
            try:
                await channel.send(settings['level_message'].format(member=member.mention, level=result['level'], guild=member.guild.name),
                    allowed_mentions=discord.AllowedMentions(users=[member], roles=False, everyone=False))
            except discord.HTTPException:
                log.exception('xp_level_notification_failed guild=%s user=%s', member.guild.id, member.id)
