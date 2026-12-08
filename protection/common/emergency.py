"""Shared emergency state transitions and measures, hosted by the protection runtime."""
import json
import discord
from antiraid.rules import LEVELS, server_attack
from protection.common.permissions import CHAT_BLOCKED
from security.policy import SecurityError


class EmergencyService:
    async def lockdown(self, guild, settings, state):
        scope = f'incident:{state["incident_id"]}'
        from protection.common.log_channels import routes_for
        log_channels = set((await routes_for(self.bot, guild.id)).values())
        if settings['pause_invites']:
            try:
                await self.change(guild, settings, scope, 'invites', 0, 0, {'value': True})
            except Exception as error:
                await self.failure(guild, settings, 'Pausa de convites', error)
        for channel_id in settings['lockdown_channels']:
            try:
                channel = await guild.fetch_channel(channel_id)
                if isinstance(channel, discord.CategoryChannel):
                    raise SecurityError('Configure os canais individuais, não categorias.')
                if channel_id in {settings['verification_channel_id'], settings['log_channel_id']} | log_channels:
                    continue
                if settings['slowmode'] and hasattr(channel, 'slowmode_delay'):
                    await self.change(guild, settings, scope, 'slowmode', channel_id, 0,
                                      {'value': max(channel.slowmode_delay, settings['slowmode_seconds'])})
                restrictions = dict(CHAT_BLOCKED) if settings['restrict_messages'] else {}
                if settings['restrict_mentions']:
                    restrictions['mention_everyone'] = False
                if restrictions:
                    targets = [guild.default_role] + [target for target, overwrite in channel.overwrites.items()
                        if target.id != guild.default_role.id and target.id != guild.me.id
                        and any(getattr(overwrite, key) is True for key in restrictions)]
                    for target in targets:
                        await self.change(guild, settings, scope, 'overwrite', channel_id, target.id, restrictions)
            except Exception as error:
                await self.failure(guild, settings, f'Lockdown do canal {channel_id}', error)


    def validate_lockdown(self, guild, settings, *, require_channels=False):
        me = guild.me
        if me is None:
            raise SecurityError('Não foi possível confirmar as permissões do bot neste servidor.')
        if settings['pause_invites'] and not me.guild_permissions.manage_guild:
            raise SecurityError('A pausa de convites exige Gerenciar servidor.')
        if settings['lockdown_channels'] and not me.guild_permissions.manage_channels:
            raise SecurityError('A restrição dos canais exige Gerenciar canais.')
        if not require_channels and not settings['lockdown_channels'] and not settings['pause_invites']:
            raise SecurityError('Escolha canais de lockdown ou ative a pausa de convites para a emergência compartilhada.')
        if require_channels and not settings['observe'] and (settings['restrict_messages'] or settings['slowmode']) and not settings['lockdown_channels']:
            raise SecurityError('Selecione os canais de lockdown em /seguranca painel antes de habilitar contenção automática.')
        for number in settings['lockdown_channels']:
            channel = guild.get_channel(number)
            if not isinstance(channel, (discord.TextChannel, discord.ForumChannel)) or number in {
                    settings['verification_channel_id'], settings['log_channel_id']}:
                raise SecurityError('Use canais de texto ou fórum deste servidor no lockdown, distintos dos canais de verificação e registros.')


    async def transition(self, guild, settings, state, level, evidence=None, *, manual=False, apply_lockdown=True):
        from protection.common.lockdown import claims, claim, release
        owners = await claims(guild.id)
        if state['level'] >= 2 and level < state['level']:
            if any(row['source'] != 'antiraid' for row in owners):
                raise SecurityError('O AntiNuke mantém este lockdown. Revise primeiro /seguranca emergencia origem:antinuke acao:encerrar.')
            if level < 2 and any(row['source'] == 'antiraid' for row in owners):
                await release(guild.id, 'antiraid')
        if level >= 2 and any(row['source'] == 'antinuke' for row in owners) and (
                manual or server_attack(evidence) and not set(evidence.signals) & {'antinuke_attack','administrative_mass_attack','administrative_manual'}):
            await claim(guild.id, 'antiraid', state['incident_id'] or 'pending')
        if level > state['level'] and level >= 2 and not manual and not server_attack(evidence):
            level = max(state['level'], 1)
        number = state['incident_id']
        old_level = state['level']
        if old_level >= 2 and level < 2 and number:
            failures, conflicts = await self.restore(guild, settings, f'incident:{number}')
            if failures:
                return state
        number = await self.repo.transition(guild.id, level, number, manual, settings['observe'], evidence)
        state = dict(level=level, incident_id=number if level else None, manual=manual, last_activity=discord.utils.utcnow())
        self.states[guild.id] = state
        if apply_lockdown and level >= 2 and old_level < 2 and not settings['observe'] and (manual or server_attack(evidence)):
            await self.lockdown(guild, settings, state)
        report = await self.repo.db.fetchrow('SELECT started_at,report FROM antiraid_incidents WHERE id=$1', number) if number else None
        measures = await self.repo.db.fetch("SELECT resource,status,count(*) AS count FROM antiraid_snapshots WHERE guild_id=$1 "
            "AND (scope=$2 OR scope LIKE $2 || ':attacker:%') GROUP BY resource,status", guild.id, f'incident:{number}') if number else []
        quarantined = await self.repo.db.fetchval('SELECT count(*) FROM antiraid_quarantine WHERE guild_id=$1 AND incident_id=$2', guild.id, number) if number else 0
        fields = [('Incidente / nível', f'#{number} • {LEVELS[level]}', True),
                  ('Estado', 'Observação' if settings['observe'] else 'Encerrado' if not level else 'Em acompanhamento', True),
                  ('Quarentenas', str(quarantined), True)]
        if report:
            fields.append(('Início / duração', f'{discord.utils.format_dt(report["started_at"])} • {int((discord.utils.utcnow()-report["started_at"]).total_seconds())} s', False))
        if evidence:
            from security.administration.rules import LABELS
            administrative = bool(set(evidence.signals) & {'administrative_mass_attack','administrative_manual'})
            if not administrative:
                fields.append(('Entradas / contas recentes', f'{evidence.joins} / {evidence.young}', True))
            def signal_label(signal):
                if signal == 'administrative_mass_attack':
                    return 'Ataque administrativo em massa confirmado'
                if signal == 'administrative_manual':
                    return 'Emergência administrativa solicitada manualmente'
                if signal == 'mixed_administrative_destruction':
                    return 'Destruição combinada de vários recursos'
                if signal.startswith('mass_'):
                    return 'Em massa: ' + LABELS.get(signal[5:],signal[5:])
                return signal
            fields.append(('Indicadores', ', '.join(signal_label(signal) for signal in evidence.signals) or 'Volume de entradas', False))
        fields.append(('Medidas / recuperação', '\n'.join(f'{r["resource"]}: {r["status"]} ({r["count"]})' for r in measures) or 'Nenhuma alteração de configuração.', False))
        if number:
            await self.repo.db.execute('UPDATE antiraid_incidents SET report=report || $2::jsonb WHERE id=$1', number,
                json.dumps({'measures': [dict(r) for r in measures], 'quarantined': quarantined}))
        await self.notify(guild, settings, 'AntiRaid • incidente encerrado' if not level else 'AntiRaid • nível atualizado',
                          'As quarentenas pendentes permanecem para revisão.' if not level else
                          'Contenção do servidor por evidências administrativas confirmadas.' if evidence and set(evidence.signals) & {'administrative_mass_attack','administrative_manual'} else
                          'Atividade coletiva detectada por regras locais.', fields=fields)
        return state

