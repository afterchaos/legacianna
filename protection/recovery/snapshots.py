"""Versioned structural snapshots. No messages, webhook URLs, credentials or integration secrets."""
import asyncio
import base64
import re
from datetime import timedelta

import discord
from security.administration.repository import digest
from security.administration.rules import classify
from protection.common.lockdown import claims
from security.policy import SecurityError

CHANNEL_FIELDS = {'id', 'name', 'type', 'parent_id', 'position', 'topic', 'nsfw', 'rate_limit_per_user',
    'bitrate', 'user_limit', 'rtc_region', 'video_quality_mode', 'permission_overwrites',
    'default_auto_archive_duration', 'default_thread_rate_limit_per_user', 'available_tags',
    'default_reaction_emoji', 'default_sort_order', 'default_forum_layout'}
SUPPORTED = {0, 2, 4, 5, 13, 15, 16}
CREDENTIAL = re.compile(r'https?://(?:\w+\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\S+|'
    r'\b(?:mfa\.[\w-]{20,}|[\w-]{23,28}\.[\w-]{6}\.[\w-]{25,})\b', re.I)


def sanitize(value):
    if isinstance(value, str):
        return CREDENTIAL.sub('[credencial removida]', value)
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if isinstance(value, dict):
        return {key: sanitize(item) for key, item in value.items() if key not in {'token', 'webhook_url', 'access_token'}}
    return value


def role_data(role):
    return dict(id=role.id, name=role.name, position=role.position, permissions=role.permissions.value,
                color=role.colour.value, hoist=role.hoist, mentionable=role.mentionable, managed=role.managed)


def guild_data(guild):
    values = dict(name=guild.name, description=guild.description, afk_timeout=guild.afk_timeout,
        verification_level=guild.verification_level.value, explicit_content_filter=guild.explicit_content_filter.value,
        default_notifications=guild.default_notifications.value, system_channel_flags=guild.system_channel_flags.value,
        preferred_locale=str(guild.preferred_locale), invites_disabled='INVITES_DISABLED' in guild.features)
    for name in ('afk_channel', 'system_channel', 'rules_channel', 'public_updates_channel'):
        values[name] = getattr(guild, '_' + name + '_id', None) or getattr(getattr(guild, name, None), 'id', None)
    return values


class Snapshots:
    def __init__(self, cog):
        self.cog, self.repo = cog, cog.repo
        self.slot = asyncio.Semaphore(1)

    async def inventory(self, guild):
        roles, channels, metadata, me = await asyncio.gather(guild.fetch_roles(),
            guild._state.http.get_all_guild_channels(guild.id), self.cog.bot.fetch_guild(guild.id),
            guild.fetch_member(self.cog.bot.user.id))
        raw = [sanitize({key: value for key, value in row.items() if key in CHANNEL_FIELDS}) for row in channels]
        return dict(roles=[sanitize(role_data(r)) for r in roles], channels=raw,
                    settings=sanitize(guild_data(metadata)), icon_hash=metadata.icon.key if metadata.icon else None), roles, metadata, me

    async def healthy(self, guild):
        if guild.id in self.cog.overflow:
            raise SecurityError('Houve perda de eventos na fila. Revise o servidor e confirme /seguranca emergencia origem:antinuke acao:encerrar antes de criar outro backup.')
        if await claims(guild.id):
            raise SecurityError('Há lockdown ativo. Revise a contenção antes de criar um backup saudável.')
        pending = await self.repo.db.fetchval("SELECT EXISTS(SELECT 1 FROM antinuke_incidents WHERE guild_id=$1 "
            "AND NOT observed AND status IN ('open','contained','partial')) OR EXISTS(SELECT 1 FROM antiraid_rebuilds "
            "WHERE guild_id=$1 AND status IN ('waiting','running','paused')) OR EXISTS(SELECT 1 FROM antiraid_state WHERE guild_id=$1 AND level>=2) "
            "OR EXISTS(SELECT 1 FROM antinuke_settings WHERE guild_id=$1 AND last_activity>now()-interval '30 seconds')", guild.id)
        if pending:
            raise SecurityError('Há incidente ou reconstrução pendente de revisão. O backup anterior foi preservado.')
        cutoff = discord.utils.utcnow()-timedelta(seconds=30)
        count=0
        async for entry in guild.audit_logs(limit=100, after=cutoff):
            count+=1
            actor = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
            if actor != self.cog.bot.user.id and classify(entry):
                raise SecurityError('Aguarde 30 segundos sem mudanças administrativas para criar o backup.')
        if count==100:
            raise SecurityError('A auditoria recente está volumosa. Aguarde 30 segundos de estabilidade antes do backup.')

    async def capture(self, guild, actor_id=None):
        async with self.slot:
            await self.healthy(guild)
            before, roles, metadata, me = await self.inventory(guild)
            if not me.guild_permissions.view_audit_log or not self.cog.bot.intents.members:
                raise SecurityError('O backup exige Ver registro de auditoria e intent de membros.')
            memberships = []
            async for member in guild.fetch_members(limit=None):
                if len(memberships) >= 25000:
                    raise SecurityError('Backup excedeu 25 mil membros; nenhum snapshot parcial foi salvo.')
                memberships.append([member.id, [r.id for r in member.roles if not r.is_default() and not r.managed]])
            icon = None
            if metadata.icon:
                data = await metadata.icon.with_size(512).read()
                if len(data) > 2*1024*1024:
                    raise SecurityError('Ícone excedeu 2 MB. Nenhum backup incompleto foi salvo.')
                icon = base64.b64encode(data).decode('ascii')
            after, _, _, _ = await self.inventory(guild)
            await self.healthy(guild)
            if digest(before) != digest(after):
                raise SecurityError('A estrutura mudou durante o backup. A cópia anterior foi preservada.')
            payload = dict(version=1, guild_id=guild.id, captured_at=discord.utils.utcnow().isoformat(),
                **before, icon=icon, memberships=memberships,
                limitations=['Mensagens, mídias, threads e integrações não são reconstruídas.',
                             'Emojis/figurinhas são detectados, mas seus arquivos não fazem parte do backup.'])
            settings = await self.repo.settings(guild.id)
            return await self.repo.save_backup(guild.id, actor_id, payload, settings['backup_retention'])
