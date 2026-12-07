from __future__ import annotations
import asyncio
import logging
from datetime import timedelta
import discord
from security.policy import SENSITIVE_MASK, SecurityError
from protection.recovery.template import inventory_channels
log = logging.getLogger("legacianna.antiraid.recovery")

class RecoveryPlanning:
    async def contained(self, guild, attackers):
        if not attackers:
            raise SecurityError('Não há atacantes identificados para confirmar a contenção.')
        roles = {r.id: r for r in await guild.fetch_roles()}
        for user_id in attackers:
            if user_id == guild.owner_id:
                raise SecurityError('O proprietário está envolvido; recuperação automática bloqueada.')
            try:
                member = await guild.fetch_member(user_id)
            except discord.NotFound:
                continue
            if any(roles[r.id].permissions.value & SENSITIVE_MASK for r in member.roles if r.id in roles):
                raise SecurityError(f'O atacante {user_id} ainda possui poderes. Nenhum reset será iniciado.')


    async def quiet(self, guild, seconds):
        cutoff = discord.utils.utcnow() - timedelta(seconds=seconds)
        async for entry in guild.audit_logs(limit=100, after=cutoff):
            actor = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
            if actor != self.cog.bot.user.id and entry.action in {
                    discord.AuditLogAction.channel_delete, discord.AuditLogAction.channel_create,
                    discord.AuditLogAction.role_delete, discord.AuditLogAction.role_create,
                    discord.AuditLogAction.role_update}:
                return False
        return True


    async def plan(self, guild, settings, attackers, *, members=False):
        source = self.template['serialized_source_guild']
        roles, me, metadata = await asyncio.gather(guild.fetch_roles(), guild.fetch_member(self.cog.bot.user.id),
                                                 self.cog.bot.fetch_guild(guild.id))
        if metadata.id != guild.id:
            raise SecurityError('Os dados atuais não correspondem ao servidor da reconstrução.')
        channels = await inventory_channels(guild, {role.id: role for role in roles})
        if not me.guild_permissions.administrator:
            raise SecurityError('A reconstrução completa deste template exige Administrador no bot.')
        if any(c['type'] == 15 for c in source['channels']) and 'COMMUNITY' not in metadata.features:
            raise SecurityError(f'A API não confirmou Comunidade neste servidor ({guild.id}). Ative Comunidade antes de permitir o reset.')
        preserved = {r.id for r in roles if r.managed or r.is_default()} | {r.id for r in me.roles}
        if any(r.id == settings.get('quarantine_role_id') and not r.managed and not r.permissions.value for r in roles):
            preserved.add(settings['quarantine_role_id'])
        top = max((r.position for r in roles if r.id in {item.id for item in me.roles}), default=0)
        if any(r.id not in preserved and r.position >= top for r in roles):
            raise SecurityError('Há cargos comuns acima ou na mesma posição do bot. Mova a Legacianna acima deles antes do reset.')
        if len(preserved) + len(source['roles']) - 1 > 250:
            raise SecurityError('Não há espaço para os cargos do template e os cargos obrigatórios preservados.')
        preserved_channels = [c.id for c in channels if c.type.value not in {0, 2, 4, 5, 13, 15, 16}]
        community_channels = {
            'rules_channel': getattr(metadata, '_rules_channel_id', None) or getattr(getattr(metadata, 'rules_channel', None), 'id', None),
            'public_updates_channel': getattr(metadata, '_public_updates_channel_id', None) or getattr(getattr(metadata, 'public_updates_channel', None), 'id', None)}
        if any(community_channels.values()) and len(channels) > 498:
            raise SecurityError('São necessárias duas vagas para migrar os canais obrigatórios de Comunidade antes do reset.')
        if len(source['channels']) + len(preserved_channels) + 2 > 500:
            raise SecurityError('O template e os canais especiais excedem o limite do servidor.')
        if any(c.get('bitrate', 64000) > metadata.bitrate_limit for c in source['channels'] if c['type'] == 2):
            raise SecurityError('O bitrate do template supera o limite atual do servidor.')
        excluded = set(attackers) | {row['user_id'] for row in await self.cog.repo.active_quarantines(guild.id)}
        if len(excluded) + max((len(c.get('permission_overwrites', [])) for c in source['channels']), default=0) > 1000:
            raise SecurityError('As restrições de membros excedem o limite de sobrescritas dos canais.')
        template_roles = {r['name']: str(r['id']) for r in source['roles']}
        template_permissions = {r['name']: int(r['permissions']) for r in source['roles']}
        role_links = {str(r.id): template_roles[r.name] for r in roles if r.name in template_roles
                      and r.id not in preserved and r.permissions.value == template_permissions[r.name]}
        role_links[str(guild.id)] = '0'
        source_channels = {str(c['id']): c for c in source['channels']}
        template_keys = {(c['name'], c['type'], source_channels[str(c['parent_id'])]['name'] if c.get('parent_id') is not None else None):
                         str(c['id']) for c in source['channels']}
        channel_links = {}
        channel_backup = []
        for channel in channels:
            parent = getattr(channel, 'category', None)
            key = (channel.name, channel.type.value, parent.name if parent else None)
            if key in template_keys:
                channel_links[str(channel.id)] = template_keys[key]
            channel_backup.append(dict(id=channel.id, name=channel.name, type=channel.type.value,
                position=channel.position, parent_id=getattr(channel, 'category_id', None),
                topic=getattr(channel, 'topic', None), slowmode=getattr(channel, 'slowmode_delay', 0),
                overwrites=[dict(id=t.id, type=0 if isinstance(t, discord.Role) else 1,
                    allow=ow.pair()[0].value, deny=ow.pair()[1].value) for t, ow in channel.overwrites.items()]))
        membership, member_count = [], 0
        if members:
            if (guild.member_count or 0) > 25000:
                raise SecurityError('Mais de 25000 membros: revise o backup de vínculos antes de qualquer exclusão.')
            async for member in guild.fetch_members(limit=25001):
                member_count += 1
                if member_count > 25000:
                    raise SecurityError('Mais de 25000 membros: backup de vínculos exige revisão antes de qualquer exclusão.')
                if member.id not in excluded and not member.bot:
                    membership.append([member.id, [str(r.id) for r in member.roles if str(r.id) in role_links]])
        return dict(roles=[dict(id=r.id, name=r.name, permissions=r.permissions.value, position=r.position,
                               color=r.colour.value, managed=r.managed) for r in roles],
            channels=channel_backup, preserved_roles=sorted(preserved), role_links=role_links,
            preserved_channels=preserved_channels,
            community_channels=community_channels,
            channel_links=channel_links, memberships=membership, excluded_members=sorted(excluded),
            settings=settings, guild_name=guild.name)


