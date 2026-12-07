from __future__ import annotations

import discord

from security.policy import SecurityError, owner, snowflake, is_security_owner
from security.repository import Repository
from security.presentation import operation_fields, setting_fields

class SecurityService:
    def __init__(self, bot, repository: Repository, audit):
        self.bot, self.repo, self.audit = bot, repository, audit

    async def fresh(self, guild, user_id: int):
        try:
            return await guild.fetch_member(snowflake(user_id))
        except discord.NotFound:
            raise SecurityError('Um dos membros não pertence mais ao servidor.') from None

    async def roles(self, guild, role_id: int):
        roles = await guild.fetch_roles()
        role = next((r for r in roles if r.id == role_id), None)
        if role is None:
            raise SecurityError('O cargo não existe mais.')
        return role

    async def configure(self, guild, actor, changes: dict, reason: str):
        owner(guild, actor.id)
        allowed = {'enabled', 'observe', 'log_channel_id', 'mass_threshold', 'block_admin_activation'}
        if not changes or not changes.keys() <= allowed:
            raise SecurityError('Configuração inválida.')
        for key, value in changes.items():
            if key in {'enabled', 'observe', 'block_admin_activation'} and type(value) is not bool:
                raise SecurityError('Configuração booleana inválida.')
            if key == 'log_channel_id':
                snowflake(value)
                channel = guild.get_channel(value)
                if not isinstance(channel, discord.TextChannel):
                    raise SecurityError('Selecione um canal de texto deste servidor.')
            if key == 'mass_threshold' and (type(value) is not int or not 2 <= value <= 100):
                raise SecurityError('Limite de concessões deve estar entre 2 e 100.')
        async with self.repo.transaction(guild.id) as c:
            before = await self.repo.settings(c, guild.id)
            if changes.get('enabled'):
                issues = self.diagnose(guild, {**before, **changes})
                if issues:
                    raise SecurityError('Validação pendente: ' + '; '.join(issues))
            await c.execute('INSERT INTO security_settings(guild_id) VALUES($1) ON CONFLICT DO NOTHING', guild.id)
            # Identifiers come only from the fixed allowlist above; values are parameterized.
            for key, value in changes.items():
                await c.execute(f'UPDATE security_settings SET {key}=$2,updated_at=now() WHERE guild_id=$1', guild.id, value)
            await self.repo.log(c, guild.id, actor.id, 'security_config', details={
                'before': {k: before[k] for k in changes}, 'after': changes, 'reason': reason})
        self.audit.notify(guild.id, changes.get('log_channel_id', before['log_channel_id']),
                          'Configuração de segurança', 'As regras de segurança do servidor foram atualizadas.',
                          fields=setting_fields(changes) + operation_fields(actor_id=actor.id, reason=reason))

    def diagnose(self, guild, settings: dict) -> list[str]:
        issues = []
        me = guild.me
        if not self.bot.intents.members:
            issues.append('Server Members Intent desativado')
        if me is None or not me.guild_permissions.manage_roles:
            issues.append('bot sem Gerenciar cargos')
        if me is None or not me.guild_permissions.view_audit_log:
            issues.append('bot sem Ver registro de auditoria')
        for key in ('log_channel_id',):
            label = 'Canal de registros'
            channel = guild.get_channel(settings.get(key)) if settings.get(key) else None
            if not isinstance(channel, discord.TextChannel):
                issues.append(f'{label}: configure um canal de texto deste servidor')
            elif me:
                permissions = channel.permissions_for(me)
                if not all((permissions.view_channel, permissions.send_messages,
                            permissions.embed_links, permissions.read_message_history)):
                    issues.append(f'{label}: permissões insuficientes')
        return issues

    async def protect(self, guild, actor, role, protected: bool, reason: str):
        owner(guild, actor.id)
        if role.guild.id != guild.id or role.managed or role.is_default():
            raise SecurityError('Cargo inválido ou gerenciado por integração.')
        if protected and (guild.me is None or not guild.me.guild_permissions.manage_roles or role >= guild.me.top_role):
            raise SecurityError('Coloque o cargo do bot acima deste cargo e conceda Gerenciar cargos antes de protegê-lo.')
        async with self.repo.transaction(guild.id) as c:
            previous = await self.repo.protected(c, guild.id, role.id)
            if protected:
                await c.execute('INSERT INTO protected_roles(guild_id,role_id,requires_approval,added_by) '
                                'VALUES($1,$2,$3,$4) ON CONFLICT(guild_id,role_id) DO UPDATE '
                                'SET added_by=$4', guild.id, role.id, False, actor.id)
            else:
                # Retire only explicitly requested protection and its FK-linked authorizations.
                await c.execute('DELETE FROM protected_roles WHERE guild_id=$1 AND role_id=$2', guild.id, role.id)
            await self.repo.log(c, guild.id, actor.id, 'role_protection', role_id=role.id,
                                details={'before': bool(previous), 'after': protected, 'reason': reason})

    async def authorize_protected(self, guild, actor, user_id: int, role, allowed: bool):
        owner(guild, actor.id)
        snowflake(user_id)
        if type(allowed) is not bool or role.guild.id != guild.id or role.managed or role.is_default():
            raise SecurityError('Escolha uma pessoa e um cargo válido deste servidor.')
        if is_security_owner(guild, user_id):
            raise SecurityError('Proprietários já podem alterar todos os cargos protegidos.')
        if allowed:
            await self.fresh(guild, user_id)
        async with self.repo.transaction(guild.id) as c:
            if not await self.repo.protected(c, guild.id, role.id):
                raise SecurityError('Proteja este cargo antes de autorizar alguém.')
            if allowed:
                previous = await c.fetchrow('SELECT * FROM trusted_users WHERE guild_id=$1 AND user_id=$2', guild.id, user_id)
                if previous is None:
                    await c.execute('INSERT INTO trusted_users(guild_id,user_id,trust_level,added_by) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',
                                    guild.id, user_id, 1, actor.id)
                await c.execute('INSERT INTO role_permissions(guild_id,user_id,role_id,can_grant,can_revoke) VALUES($1,$2,$3,$4,$5) '
                    'ON CONFLICT(guild_id,user_id,role_id) DO UPDATE SET can_grant=$4,can_revoke=$5',
                    guild.id, user_id, role.id, True, True)
            else:
                await c.execute('DELETE FROM role_permissions WHERE guild_id=$1 AND user_id=$2 AND role_id=$3', guild.id, user_id, role.id)
            await self.repo.log(c, guild.id, actor.id, 'protected_role_access', target_id=user_id, role_id=role.id,
                details={'allowed': allowed, 'result': 'success'})

    async def depart(self, member):
        async with self.repo.transaction(member.guild.id) as c:
            await c.execute('DELETE FROM trusted_users WHERE guild_id=$1 AND user_id=$2', member.guild.id, member.id)
            await self.repo.log(c, member.guild.id, None, 'member_departed', target_id=member.id,
                                details={'result': 'trust_and_permissions_revoked'})
