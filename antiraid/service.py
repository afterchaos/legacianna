from __future__ import annotations

import asyncio
import json
import logging
from time import monotonic

import discord

from antiraid.containment import AttackerContainment
from antiraid.rules import Detector, LEVELS, server_attack
from automod.rules import DEFAULTS as SPAM_DEFAULTS, MentionTracker, SpamTracker, link_targets
from automod.media import rich_message_text
from security.policy import SecurityError
from antiraid.repository import decoded
from protection.common.runtime import cleaner_for, accepts_automod

log = logging.getLogger('legacianna.antiraid')
from protection.common.permissions import BLOCKED, CHAT_BLOCKED, restore_fields
from antiraid.quarantine import QuarantineService

class AntiRaidService(QuarantineService):
    def __init__(self, bot, repo):
        self.bot, self.repo = bot, repo
        self.detectors, self.states, self.configs = {}, {}, {}
        self.last_touch = {}
        self.locks = [asyncio.Lock() for _ in range(64)]
        self.strict_tracker = SpamTracker(capacity=2000)
        self.detection_tracker = SpamTracker(capacity=4000)
        self.mention_tracker = MentionTracker(capacity=4000)
        self.ingress_mentions = MentionTracker(capacity=2000)
        self.next_cleanup_notice = 0
        self.containment = AttackerContainment(self)
        self.recovery = None

    def fast_mentions(self, message):
        settings = self.configs.get(message.guild.id)
        if not settings or not settings['enabled'] or settings['observe'] or not settings['restrict_mentions']:
            return
        finding = self.ingress_mentions.check(message.guild.id, message.author.id, message.id, message.content,
            count=settings['broadcast_count'], window=settings['broadcast_window'], mention_count=settings['mention_count'],
            actual=getattr(message, 'mention_everyone', None), channel_id=message.channel.id)
        if finding is None:
            return
        cleaner = cleaner_for(self.bot)
        if cleaner is None:
            return
        # Reuse the bounded cleanup queue; never wait for quarantine or DB locks here.
        records = self.ingress_mentions.entries.get((message.guild.id, message.author.id), ())
        for _, message_id, channel_id, _ in records:
            channel = message.channel if channel_id == message.channel.id else self.bot.get_channel(channel_id)
            if channel is None:
                continue
            future = cleaner.submit(channel, message_id)
            def completed(result, guild_id=message.guild.id, log_channel_id=settings['log_channel_id']):
                if result.cancelled() or result.result() or monotonic() < self.next_cleanup_notice:
                    return
                self.next_cleanup_notice = monotonic() + 30
                log.warning('antiraid_mention_cleanup_failed guild=%s', guild_id)
                security = self.bot.get_cog('Security')
                if security:
                    security.audit.notify(guild_id, log_channel_id, 'AntiRaid • falha ao excluir menções',
                        'A limpeza de menções não foi concluída. Confira Gerenciar mensagens e a fila de limpeza.', critical=True)
            future.add_done_callback(completed)

    async def notify(self, guild, settings, title, description, *, fields=None):
        from protection.common.log_channels import category_for
        security = self.bot.get_cog('Security')
        if security:
            grouped = 'quarentena' in title.lower() or 'revisão necessária' in title.lower()
            security.audit.notify(guild.id, settings['log_channel_id'], title, description,
                critical=True, fields=fields or [('Detalhes', description, False)],
                group_key='antiraid:' + title if grouped else None, category=category_for(title + ' ' + description))
        else:
            log.error('antiraid_notification_unavailable guild=%s', guild.id)

    async def failure(self, guild, settings, action, error):
        name = type(error).__name__
        detail = str(error) if isinstance(error, SecurityError) else (
            f'HTTP {error.status}, código {error.code}' if isinstance(error, discord.HTTPException) else name)
        log.warning('antiraid_failed guild=%s action=%s type=%s reason=%s', guild.id, action, name, detail)
        await self.notify(guild, settings, 'AntiRaid • revisão necessária',
            f'{action}: operação incompleta ({detail}). Verifique banco, permissões e hierarquia.')

    def moderation_settings(self, guild_id, settings):
        state, config = self.states.get(guild_id, {}), self.configs.get(guild_id, {})
        if state.get('level', 0) < 2 or not config.get('enabled') or config.get('observe', True):
            return settings
        result = dict(settings)
        if config['strict_spam']:
            for key, limit in dict(flood_count=4, repeat_count=2).items():
                result[key] = min(result[key], limit)
        if config['restrict_mentions']:
            result['mention_count'] = min(result['mention_count'], 3)
            result['broadcast_count'] = min(result.get('broadcast_count', 3), config['broadcast_count'])
        result['_antiraid_block_links'] = config['block_links']
        return result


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

    def validate_setup(self, guild, settings):
        role = guild.get_role(settings['quarantine_role_id'])
        channel = guild.get_channel(settings['verification_channel_id'])
        logs = guild.get_channel(settings['log_channel_id'])
        me = guild.me
        if logs is None or channel is None or channel.id == logs.id or role is None:
            raise SecurityError('Configure canais distintos de verificação e registros e um cargo de quarentena.')
        if role.is_default() or role.managed or role.permissions.value:
            raise SecurityError('Use um cargo de quarentena dedicado, sem permissões globais e não gerenciado.')
        if not isinstance(channel, discord.TextChannel) or not isinstance(logs, discord.TextChannel):
            raise SecurityError('Os canais de verificação e registros precisam ser de texto.')
        if me is None or role >= me.top_role or not all((me.guild_permissions.manage_roles,
                me.guild_permissions.manage_channels, me.guild_permissions.manage_messages)):
            raise SecurityError('Confira a hierarquia e Gerenciar cargos, canais e mensagens.')
        if settings['pause_invites'] and not me.guild_permissions.manage_guild:
            raise SecurityError('A pausa de convites exige Gerenciar servidor.')
        permissions = logs.permissions_for(me)
        if not (permissions.view_channel and permissions.send_messages and permissions.embed_links):
            raise SecurityError('O bot precisa ler, enviar e incorporar links no canal de registros.')
        if logs.permissions_for(guild.default_role).view_channel:
            raise SecurityError('Use um canal de registros privado.')
        if not self.bot.intents.members or not self.bot.intents.message_content:
            raise SecurityError('Ative os intents de membros e conteúdo de mensagens.')
        return role

    def validate_activation(self, guild, settings):
        self.validate_setup(guild, settings)
        if not guild.me.guild_permissions.view_audit_log or not getattr(self.bot.intents, 'moderation', True):
            raise SecurityError('A proteção contra exclusão de canais exige Ver registro de auditoria e intent de moderação.')
        if not settings['observe'] and settings['timeout_attackers'] and not guild.me.guild_permissions.moderate_members:
            raise SecurityError('A contenção com timeout exige a permissão Moderar membros.')
        self.validate_lockdown(guild, settings, require_channels=True)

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
                manual or server_attack(evidence) and 'antinuke_attack' not in evidence.signals):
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
            fields.extend([('Entradas / contas recentes', f'{evidence.joins} / {evidence.young}', True),
                           ('Indicadores', ', '.join(evidence.signals) or 'Volume de entradas', False)])
        fields.append(('Medidas / recuperação', '\n'.join(f'{r["resource"]}: {r["status"]} ({r["count"]})' for r in measures) or 'Nenhuma alteração de configuração.', False))
        if number:
            await self.repo.db.execute('UPDATE antiraid_incidents SET report=report || $2::jsonb WHERE id=$1', number,
                json.dumps({'measures': [dict(r) for r in measures], 'quarantined': quarantined}))
        await self.notify(guild, settings, 'AntiRaid • incidente encerrado' if not level else 'AntiRaid • nível atualizado',
                          'As quarentenas pendentes permanecem para revisão.' if not level else 'Atividade coletiva detectada por regras locais.', fields=fields)
        return state

    async def event(self, item, kind, *, observed=None):
        guild = item.guild
        async with self.locks[guild.id % len(self.locks)]:
            settings = await self.repo.settings(guild.id)
            if kind == 'join':
                quarantined = await self.repo.quarantine(guild.id, item.id)
                if quarantined:
                    async with self.repo.guard(guild.id):
                        await self.rejoin(item, settings, quarantined)
            if not settings['enabled']:
                return
            if guild.id not in self.detectors and len(self.detectors) >= 128:
                raise SecurityError('Limite de 128 servidores monitorados atingido.')
            self.configs[guild.id] = settings
            if guild.id not in self.detectors:
                self.detectors[guild.id] = Detector(self.detection_tracker, self.mention_tracker)
            detector = self.detectors[guild.id]
            state = self.states.get(guild.id)
            if state is None:
                state = self.states[guild.id] = await self.repo.state(guild.id)
            evidence = detector.join(item, settings, now=observed) if kind == 'join' else detector.message(item, settings, now=observed)
            mention_action = kind != 'join' and detector.mention_finding is not None and settings['restrict_mentions'] and not settings['observe']
            if mention_action:
                await self.delete_message(item, settings)
            need_quarantine = (kind == 'join' and not settings['observe'] and settings['quarantine_new']
                               and max(state['level'], evidence.level) >= 2)
            keepalive = (evidence.level and (state['level'] < 2 or server_attack(evidence))
                         and monotonic() - self.last_touch.get(guild.id, 0) >= 10)
            if evidence.level > state['level'] or need_quarantine or mention_action or keepalive:
                async with self.repo.guard(guild.id):
                    state = await self.repo.state(guild.id)
                    entered_raid = state['level'] < 2 and evidence.level >= 2
                    if evidence.level > state['level']:
                        state = await self.transition(guild, settings, state, evidence.level, evidence, apply_lockdown=False)
                    if evidence.level and (state['level'] < 2 or server_attack(evidence)):
                        await self.repo.touch(guild.id)
                        self.last_touch[guild.id] = monotonic()
                    if not settings['observe']:
                        suspects = set(evidence.suspects) if server_attack(evidence) else set()
                        if mention_action and not getattr(item, 'webhook_id', None):
                            suspects.add(item.author.id)
                        contained = []
                        for user_id in sorted(suspects)[:100]:
                            member = guild.get_member(user_id)
                            if member is None:
                                try:
                                    member = await guild.fetch_member(user_id)
                                except discord.NotFound:
                                    continue
                                except discord.HTTPException as error:
                                    await self.failure(guild, settings, f'Consulta do atacante {user_id}', error)
                                    continue
                            if member.id != user_id:
                                continue
                            if member:
                                result = await self.containment.apply(member, settings, state)
                                if result:
                                    contained.append(result)
                                elif server_attack(evidence):
                                    contained.append((member, None))
                        if self.recovery:
                            await self.recovery.schedule(guild, state, evidence)
                        if entered_raid and server_attack(evidence):
                            await self.lockdown(guild, settings, state)
                        if server_attack(evidence):
                            for member, permissions in contained:
                                await self.quarantine(member, settings, state, review=True,
                                    reason='Atacante identificado por indicadores comportamentais', effective_permissions=permissions)
                        if mention_action and getattr(item, 'webhook_id', None):
                            await self.notify(guild, settings, 'AntiRaid • abuso de menções',
                                f'Mensagem de webhook `{item.webhook_id}` bloqueada; revise a integração responsável.')
                        if need_quarantine:
                            await self.quarantine(item, settings, state, review=item.id in evidence.suspects,
                                                  reason='Verificação adicional durante atividade incomum')
            if kind == 'message' and state['level'] >= 2 and not settings['observe'] and not mention_action:
                await self.enforce_message(item, settings)

    async def emergency_report(self, event):
        guild = event.guild
        async with self.locks[guild.id % len(self.locks)]:
            async with self.repo.guard(guild.id):
                settings = await self.repo.settings(guild.id)
                if not settings['enabled']:
                    return
                state = await self.repo.state(guild.id)
                if state['level'] < event.evidence.level:
                    state = await self.transition(guild, settings, state, event.evidence.level, event.evidence,
                                                  apply_lockdown=server_attack(event.evidence))
                if state['level'] < 2 or server_attack(event.evidence):
                    await self.repo.touch(guild.id)
                if state['incident_id']:
                    await self.repo.attach_emergency(guild.id, event.actor_id, event.token, state['incident_id'])
                if self.recovery:
                    await self.recovery.schedule(guild, state, event.evidence)
                if event.result and not settings['observe'] and (server_attack(event.evidence) or event.result[0].bot):
                    member, permissions = event.result
                    await self.quarantine(member, settings, state, review=True,
                        reason='Ataque estrutural ou spam intenso confirmado', effective_permissions=permissions)
                elif server_attack(event.evidence) and not settings['observe']:
                    try:
                        member = await guild.fetch_member(event.actor_id)
                    except discord.NotFound:
                        pass
                    else:
                        await self.quarantine(member, settings, state, review=True,
                            reason='Ataque estrutural confirmado pela auditoria')

    async def delete_message(self, message, settings):
        try:
            cleaner = cleaner_for(self.bot)
            if cleaner is not None:
                future = cleaner.submit(message.channel, message.id)
                if not await asyncio.wait_for(asyncio.shield(future), timeout=5):
                    raise SecurityError('A exclusão não foi concluída; confira as permissões e a fila de limpeza.')
            else:
                await message.delete()
        except discord.NotFound:
            pass
        except (discord.HTTPException, asyncio.TimeoutError, SecurityError) as error:
            await self.failure(message.guild, settings, 'Bloqueio de mensagem abusiva', error)

    async def enforce_message(self, message, settings):
        automod = self.bot.get_cog('Automod')
        if automod and automod.ready and accepts_automod(message):
            normal = await automod.repo.settings(message.guild.id)
            if normal['enabled'] and not normal['observe']:
                return
        strict = self.moderation_settings(message.guild.id, SPAM_DEFAULTS)
        bad = self.strict_tracker.check(message.guild.id, message.author.id, message.id, message.content,
                                       strict, channel_id=message.channel.id,
                                       mention_everyone=getattr(message, 'mention_everyone', None))
        if (settings['block_links'] and link_targets(rich_message_text(message))) or (bad and (
                settings['strict_spam'] or settings['restrict_mentions'] and bad.reason == 'Menções excessivas')):
            await self.delete_message(message, settings)

    async def maintain(self, guild):
        async with self.locks[guild.id % len(self.locks)]:
            settings = await self.repo.settings(guild.id)
            async with self.repo.guard(guild.id):
                state = await self.repo.state(guild.id)
                if state['level'] or guild.id in self.states:
                    self.states[guild.id], self.configs[guild.id] = state, settings
                if state['level'] and not state['manual']:
                    from protection.common.lockdown import claims
                    if await claims(guild.id):
                        return
                    if self.recovery and await self.recovery.busy(guild.id):
                        return
                    stable = (discord.utils.utcnow() - state['last_activity']).total_seconds()
                    # Fresh stability interval after a restart: an empty buffer is not evidence of calm.
                    if stable >= settings['stability_seconds']:
                        await self.transition(guild, settings, state, max(0, state['level'] - 1))

    async def resume(self, guild):
        async with self.locks[guild.id % len(self.locks)]:
            async with self.repo.guard(guild.id):
                state = await self.repo.state(guild.id)
                settings = await self.repo.settings(guild.id)
                if settings['enabled']:
                    self.configs[guild.id] = settings
                restore_lockdown = state['manual']
                if state['level'] >= 2 and not state['manual']:
                    report = await self.repo.db.fetchrow('SELECT report FROM antiraid_incidents WHERE id=$1', state['incident_id'])
                    signals = set((decoded(report['report']) or {}).get('signals', ())) if report else set()
                    from protection.common.lockdown import claims
                    restore_lockdown = bool(signals & {'channel_delete', 'channel_create', 'coordinated_attack', 'antinuke_attack'}) or bool(await claims(guild.id))
                    if not restore_lockdown:
                        state = await self.transition(guild, settings, state, 1)
                if state['level']:
                    await self.repo.touch(guild.id)
                    self.states[guild.id], self.configs[guild.id] = state, settings
                    await self.notify(guild, settings, 'AntiRaid • estado recuperado',
                        f'Incidente #{state["incident_id"]} • {LEVELS[state["level"]]}. Registros pendentes serão reconciliados sem repetir ações incertas.')
                    if state['level'] >= 2 and restore_lockdown and settings['enabled'] and not settings['observe']:
                        await self.lockdown(guild, settings, state)
                        pending = await self.repo.snapshots(guild.id, f'incident:{state["incident_id"]}')
                        if any(row['status'] in {'pending', 'failed'} for row in pending):
                            await self.notify(guild, settings, 'AntiRaid • revisão necessária',
                                'Há medidas interrompidas ou com falha. Confira os registros e encerre com /seguranca emergencia acao:encerrar para restaurar.')
                # A crash may leave a snapshot after the API call but before its acknowledgement.
                # Restore compares live values, so pending entries are safe to reconcile on unlock.
                for row in await self.repo.active_quarantines(guild.id):
                    if row['status'] == 'pending':
                        await self.repo.quarantine_status(guild.id, row['user_id'], 'partial')
                        await self.notify(guild, settings, 'AntiRaid • quarentena interrompida',
                            f'Membro `{row["user_id"]}` exige revisão após a reinicialização.')
