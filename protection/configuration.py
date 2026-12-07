"""Validated, atomic configuration changes for the unified Discord interface."""
import asyncio
import json

import database
from automod.rules import validate_settings
from automod.service import private_log_channel
from antiraid.rules import validate
from security.policy import SecurityError, owner
from protection.common.log_channels import validate_routes, remember_routes

AREAS = ('mensagens', 'antiraid', 'cargos')
OPTIONAL_AREAS = {'antinuke': 'AntiNuke'}


def mode_label(settings, *, ready=True, issues=()):
    if not ready:
        return 'Indisponível'
    if not settings.get('enabled'):
        return 'Desligado'
    if issues:
        return 'Configuração incompleta'
    return 'Somente observando' if settings.get('observe', False) else 'Protegendo'


class ProtectionConfiguration:
    def __init__(self, bot):
        self.bot = bot

    def components(self):
        return {'mensagens': self.bot.get_cog('Automod'), 'antiraid': self.bot.get_cog('AntiRaid'),
                'cargos': self.bot.get_cog('Security')}

    def optional(self):
        return {area: cog for area, name in OPTIONAL_AREAS.items()
                if (cog := self.bot.get_cog(name)) is not None and cog.ready}

    def require_ready(self):
        cogs = self.components()
        if any(cog is None or not cog.ready for cog in cogs.values()):
            raise SecurityError('Proteção indisponível. Confira o banco e as migrations 001 a 008 e reinicie o bot.')
        return cogs

    async def read(self, guild_id):
        cogs = self.require_ready()
        async def roles():
            async with cogs['cargos'].repo.transaction(guild_id) as connection:
                return dict(await cogs['cargos'].repo.settings(connection, guild_id))
        values = await asyncio.gather(cogs['mensagens'].repo.settings(guild_id),
                                      cogs['antiraid'].repo.settings(guild_id), roles())
        result = dict(zip(AREAS, values))
        for area, cog in self.optional().items():
            result[area] = await cog.repo.settings(guild_id)
        return result

    def issues(self, guild, area, settings):
        cogs = self.components()
        try:
            if area == 'antinuke':
                return []  # Activation is validated asynchronously in _validate().
            elif area == 'antiraid':
                cogs[area].service.validate_activation(guild, settings)
            elif area == 'cargos':
                return cogs[area].service.diagnose(guild, settings)
            else:
                channel = guild.get_channel(settings.get('log_channel_id'))
                if not private_log_channel(guild, channel):
                    return ['Escolha um canal de registros privado e acessível ao bot.']
                if not settings['observe'] and not all((guild.me.guild_permissions.manage_messages,
                        guild.me.guild_permissions.moderate_members, guild.me.guild_permissions.manage_roles)):
                    return ['Faltam permissões para limpar mensagens, moderar membros ou gerenciar cargos.']
        except (SecurityError, ValueError) as error:
            return [str(error)]
        return []

    async def diagnose(self, guild, area, settings):
        if not settings['enabled']:
            return []
        if area != 'antinuke':
            return self.issues(guild, area, settings)
        nuke = self.optional().get(area)
        if nuke is None:
            return ['AntiNuke indisponível. Confira a migration 009.']
        try:
            await nuke.validate_activation(guild, settings)
        except SecurityError as error:
            return [str(error)]
        return []

    async def _validate(self, guild, current, changes):
        cogs = self.require_ready()
        role_changes = changes.get('cargos', {})
        if role_changes.get('enabled') is False or role_changes.get('observe') is True:
            nuke = self.bot.get_cog('AntiNuke')
            if nuke is not None and nuke.ready:
                settings = {**await nuke.repo.settings(guild.id), **changes.get('antinuke', {})}
                if settings['enabled'] and not settings['observe']:
                    raise SecurityError('Desative o AntiNuke ou coloque-o em observação antes de desligar a validação de cargos protegidos.')
        anti = cogs['antiraid']
        if await anti.recovery.busy(guild.id):
            raise SecurityError('Conclua ou cancele a reconstrução antes de alterar a configuração.')
        state = await anti.repo.state(guild.id)
        if state['level'] and any(key not in {'enabled', 'observe', 'recovery_enabled'} for key in changes.get('antiraid', {})):
            raise SecurityError('Encerre o incidente antes de alterar limites, canais ou reconstrução.')
        anti_changes = changes.get('antiraid', {})
        structural_changes = {'channel_delete_count', 'channel_create_count', 'destructive_window'}
        if any(key in anti_changes and anti_changes[key] != current['antiraid'][key] for key in structural_changes):
            nuke = self.optional().get('antinuke')
            if nuke:
                settings = {**await nuke.repo.settings(guild.id), **changes.get('antinuke', {})}
                if settings['enabled'] and not settings['observe']:
                    raise SecurityError('A proteção administrativa está responsável pela estrutura. Ajuste seus limites no painel; os limites estruturais de entradas são apenas fallback.')
        if any(key in anti_changes and anti_changes[key] != current['antiraid'][key]
               for key in ('quarantine_role_id', 'verification_channel_id')):
            if await anti.repo.active_quarantines(guild.id):
                raise SecurityError('Libere as quarentenas pendentes antes de trocar o cargo ou a verificação.')
        for area, values in changes.items():
            if area not in (*AREAS, *OPTIONAL_AREAS):
                raise SecurityError('Área de proteção inválida.')
            if area == 'antinuke':
                nuke = self.optional().get(area)
                if nuke is None:
                    raise SecurityError('AntiNuke indisponível. Confira a migration 009 e reinicie.')
                from security.administration.rules import validate as validate_antinuke
                merged = {**current.get(area, await nuke.repo.settings(guild.id)), **values}
                validate_antinuke(merged)
                backup_only = bool(values) and set(values) <= {'backup_enabled', 'backup_interval', 'backup_retention'}
                if merged['enabled'] and not backup_only:
                    await nuke.validate_activation(guild, merged,
                        role_settings={**current['cargos'], **changes.get('cargos', {})})
                continue
            merged = {**current[area], **values}
            if area == 'mensagens':
                validate_settings(values)
            elif area == 'antiraid':
                validate(merged)
                shared = {'pause_invites', 'restrict_messages', 'restrict_mentions', 'slowmode', 'slowmode_seconds', 'lockdown_channels'}
                if set(values) & shared:
                    nuke = self.optional().get('antinuke')
                    if nuke:
                        nuke_settings = {**await nuke.repo.settings(guild.id), **changes.get('antinuke', {})}
                        if nuke_settings['enabled'] and not nuke_settings['observe'] and nuke_settings['lockdown']:
                            anti.service.validate_lockdown(guild, merged)
                if values and set(values) <= {'recovery_enabled', 'recovery_quiet_seconds', 'recovery_require_structure'}:
                    # Recovery creates its operational resources; quarantine setup belongs to protection activation.
                    if values.get('recovery_enabled') is True:
                        nuke = self.optional().get('antinuke')
                        if nuke:
                            nuke_settings = {**await nuke.repo.settings(guild.id), **changes.get('antinuke', {})}
                            if nuke_settings['enabled'] and not nuke_settings['observe']:
                                raise SecurityError('O AntiNuke suspende o reset automático por template. Use recuperação por backup ou reset manual confirmado; não é preciso autorizar o automático.')
                        await anti.recovery.plan(guild, merged, [], members=False)
                    continue
            elif set(values) - {'enabled', 'observe', 'log_channel_id', 'log_channels', 'mass_threshold', 'block_admin_activation'}:
                raise SecurityError('Configuração de cargos inválida.')
            elif ('mass_threshold' in values and (type(values['mass_threshold']) is not int or not 2 <= values['mass_threshold'] <= 100)):
                raise SecurityError('O limite de cargos deve ficar entre 2 e 100.')
            if area == 'cargos' and any(type(values[key]) is not bool for key in ('enabled', 'observe', 'block_admin_activation') if key in values):
                raise SecurityError('Use uma opção de modo válida.')
            if area == 'cargos' and 'log_channels' in values:
                routes = validate_routes(values['log_channels'])
                verification = changes.get('antiraid', {}).get('verification_channel_id', current['antiraid']['verification_channel_id'])
                for channel_id in routes.values():
                    if channel_id == verification or not private_log_channel(guild, guild.get_channel(channel_id)):
                        raise SecurityError('Escolha canais de logs privados, acessíveis ao bot e distintos da verificação.')
            if merged['enabled']:
                issues = self.issues(guild, area, merged)
                if issues:
                    raise SecurityError('; '.join(issues))

    async def _persist(self, guild, actor, current, changes):
        cogs = self.components()
        # A single commit prevents half of a global mode change from being saved.
        async with cogs['cargos'].repo.transaction(guild.id) as connection:
            for area, values in changes.items():
                if area == 'cargos':
                    await connection.execute('INSERT INTO security_settings(guild_id) VALUES($1) ON CONFLICT DO NOTHING', guild.id)
                    for key, value in values.items():
                        cast = '::jsonb' if key == 'log_channels' else ''
                        await connection.execute(f'UPDATE security_settings SET {key}=$2{cast},updated_at=now() WHERE guild_id=$1',
                            guild.id, json.dumps(value) if key == 'log_channels' else value)
                else:
                    table = {'mensagens': 'automod_settings', 'antiraid': 'antiraid_settings', 'antinuke': 'antinuke_settings'}[area]
                    saved = dict(values)
                    if area == 'antinuke' and 'enabled' in values and 'backup_enabled' not in saved:
                        saved['backup_enabled'] = current.get(area, {}).get('backup_enabled', False)
                    await connection.execute(f'INSERT INTO {table}(guild_id,settings) VALUES($1,$2::jsonb) '
                        f'ON CONFLICT(guild_id) DO UPDATE SET settings={table}.settings || EXCLUDED.settings,updated_at=now()',
                        guild.id, json.dumps(saved))
            await cogs['cargos'].repo.log(connection, guild.id, actor.id, 'protection_config',
                details={'before': {area: {key: current.get(area, {}).get(key) for key in values} for area, values in changes.items()},
                         'after': changes, 'result': 'success'})
        for area in ('mensagens', 'antiraid'):
            cogs[area].repo.cache.pop(guild.id, None)
        for cog in self.optional().values():
            cog.repo.cache.pop(guild.id, None)
        cogs['antiraid'].service.configs[guild.id] = {**current['antiraid'], **changes.get('antiraid', {})}
        self.bot.security_log_channels[guild.id] = changes.get('cargos', {}).get('log_channel_id', current['cargos']['log_channel_id'])
        remember_routes(self.bot, guild.id, changes.get('cargos', {}).get('log_channels', current['cargos'].get('log_channels', {})))
        audit = getattr(cogs['cargos'], 'audit', None)
        if audit is not None:
            audit.notify(guild.id, self.bot.security_log_channels[guild.id], 'Configuração da central de segurança',
                f'Configuração atualizada por `{actor.id}`.', category='sistema',
                fields=[('Áreas alteradas', ', '.join(changes), False)])

    async def update(self, guild, actor, changes, *, mode_change=False, log_patch=None):
        owner(guild, actor.id)
        cogs = self.require_ready()
        anti = cogs['antiraid']
        async with anti.service.locks[guild.id % 64]:
            async with anti.repo.guard(guild.id):
                current = await self.read(guild.id)
                if log_patch is not None:
                    from protection.common.log_channels import CATEGORIES
                    if changes or not isinstance(log_patch, dict) or set(log_patch) - set(CATEGORIES):
                        raise SecurityError('Categorias de registros inválidas.')
                    routes = dict(current['cargos'].get('log_channels', {}))
                    for category, channel_id in log_patch.items():
                        if channel_id is None:
                            routes.pop(category, None)
                        else:
                            routes[category] = channel_id
                    changes = {'cargos': {'log_channels': routes}}
                await self._validate(guild, current, changes)
                anti_values = changes.get('antiraid', {})
                if mode_change and anti_values and (not anti_values['enabled'] or anti_values['observe']):
                    state = await anti.repo.state(guild.id)
                    state = await anti.service.transition(guild, current['antiraid'], state, 0)
                    if state['level']:
                        raise SecurityError('O lockdown ainda tem restaurações pendentes; corrija antes de trocar o modo.')
                await self._persist(guild, actor, current, changes)
                if anti_values and anti_values.get('enabled') is False:
                    anti.service.detectors.pop(guild.id, None)

    async def set_mode(self, guild, actor, mode, area='todos'):
        if mode not in {'desligado', 'observar', 'proteger'} or area not in (*AREAS, *OPTIONAL_AREAS, 'todos', 'administracao'):
            raise SecurityError('Modo ou área inválidos.')
        values = dict(enabled=mode != 'desligado', observe=mode == 'observar')
        selected = (*AREAS, *self.optional()) if area == 'todos' else ('cargos', 'antinuke') if area == 'administracao' else [area]
        await self.update(guild, actor, {name: dict(values) for name in selected}, mode_change=True)

    async def setup(self, guild, actor, *, logs, verification, quarantine, lockdown):
        current = await self.read(guild.id)
        if verification in current['cargos'].get('log_channels', {}).values():
            raise SecurityError('O canal de verificação não pode ser um canal de logs por categoria.')
        anti = {**current['antiraid'], 'log_channel_id': logs, 'verification_channel_id': verification,
                'quarantine_role_id': quarantine, 'lockdown_channels': lockdown}
        if not private_log_channel(guild, guild.get_channel(logs)):
            raise SecurityError('O canal de registros precisa ser privado e acessível ao bot.')
        self.components()['antiraid'].service.validate_setup(guild, anti)
        for number in lockdown:
            channel = guild.get_channel(number)
            import discord
            if not isinstance(channel, (discord.TextChannel, discord.ForumChannel)) or number in {logs, verification}:
                raise SecurityError('Lockdown aceita canais de texto/fórum distintos dos registros e verificação.')
        await self.update(guild, actor, {'mensagens': {'log_channel_id': logs}, 'cargos': {'log_channel_id': logs},
            'antiraid': {key: anti[key] for key in ('log_channel_id', 'verification_channel_id', 'quarantine_role_id', 'lockdown_channels')}})

    async def history(self, guild_id, *, user_id=None, source='todos'):
        # Existing journals stay authoritative; no migration or deletion of historical records.
        return await database.pool.fetch("SELECT * FROM ("
            "SELECT 'segurança' AS source,id,action,created_at,details FROM security_logs "
            "WHERE guild_id=$1 AND ($2::bigint IS NULL OR target_id=$2 OR executor_id=$2) "
            "AND ($3='todos' OR (action NOT LIKE 'antiraid_%' AND action NOT LIKE 'automod_%' AND action NOT LIKE 'antinuke_%')) "
            "UNION ALL SELECT 'mensagens',id,action,created_at,jsonb_build_object('category',category,'observed',observed) "
            "FROM automod_incidents WHERE guild_id=$1 AND ($2::bigint IS NULL OR user_id=$2) AND $3='todos' "
            "UNION ALL SELECT 'raid',id,'incidente',started_at,jsonb_build_object('level',peak_level,'observed',observed) "
            "FROM antiraid_incidents WHERE guild_id=$1 AND $2::bigint IS NULL AND $3='todos'"
            ") AS records ORDER BY created_at DESC,id DESC LIMIT 15", guild_id, user_id, source)
