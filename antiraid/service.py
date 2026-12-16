from __future__ import annotations

import asyncio
import json
import logging
from time import monotonic

import discord

from protection.common.containment import AttackerContainment
from antiraid.rules import Detector, LEVELS, server_attack
from automod.rules import DEFAULTS as SPAM_DEFAULTS, MentionTracker, SpamTracker, link_targets
from automod.media import rich_message_text
from security.policy import SecurityError, is_security_owner, is_own_action, is_moderation_exempt
from antiraid.repository import decoded
from protection.common.runtime import cleaner_for, accepts_automod

log = logging.getLogger('legacianna.antiraid')
from protection.common.permissions import BLOCKED, CHAT_BLOCKED, restore_fields
from antiraid.quarantine import QuarantineService
from protection.common.emergency import EmergencyService

class AntiRaidService(EmergencyService, QuarantineService):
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
        if is_own_action(self.bot, message.author.id) or is_moderation_exempt(message.guild, message.author.id):
            return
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
        # Reuse the bounded cleanup queue; never wait for containment or DB locks here.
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

    async def notify(self, guild, settings, title, description, *, fields=None, category=None):
        from protection.common.log_channels import category_for
        security = self.bot.get_cog('Security')
        if security:
            grouped = 'quarentena' in title.lower() or 'revisão necessária' in title.lower()
            security.audit.notify(guild.id, settings['log_channel_id'], title, description,
                critical=True, fields=fields,
                group_key='antiraid:' + title if grouped else None, category=category or category_for(title))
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



    def validate_setup(self, guild, settings):
        logs = guild.get_channel(settings['log_channel_id'])
        me = guild.me
        if not isinstance(logs, discord.TextChannel) or me is None:
            raise SecurityError('Configure um canal privado de registros acessível ao bot.')
        if not me.guild_permissions.manage_messages:
            raise SecurityError('O bot precisa de Gerenciar mensagens para conter spam.')
        if settings['remove_attacker_roles'] and not me.guild_permissions.manage_roles:
            raise SecurityError('A retirada de poderes exige Gerenciar cargos.')
        if settings['pause_invites'] and not me.guild_permissions.manage_guild:
            raise SecurityError('A pausa de convites exige Gerenciar servidor.')
        permissions = logs.permissions_for(me)
        if not (permissions.view_channel and permissions.send_messages and permissions.embed_links):
            raise SecurityError('O bot precisa ler, enviar e incorporar links no canal de registros.')
        if logs.permissions_for(guild.default_role).view_channel:
            raise SecurityError('Use um canal de registros privado.')
        if not self.bot.intents.members or not self.bot.intents.message_content:
            raise SecurityError('Ative os intents de membros e conteúdo de mensagens.')
        return None

    def validate_activation(self, guild, settings):
        self.validate_setup(guild, settings)
        if not guild.me.guild_permissions.view_audit_log or not getattr(self.bot.intents, 'moderation', True):
            raise SecurityError('A proteção contra exclusão de canais exige Ver registro de auditoria e intent de moderação.')
        if not settings['observe'] and settings['timeout_attackers'] and not guild.me.guild_permissions.moderate_members:
            raise SecurityError('A contenção com timeout exige a permissão Moderar membros.')
        self.validate_lockdown(guild, settings, require_channels=True)




    async def event(self, item, kind, *, observed=None):
        guild = item.guild
        actor_id = item.id if kind == 'join' else item.author.id
        if is_own_action(self.bot, actor_id) or is_moderation_exempt(guild, actor_id):
            return
        async with self.locks[guild.id % len(self.locks)]:
            settings = await self.repo.settings(guild.id)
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
            keepalive = (evidence.level and (state['level'] < 2 or server_attack(evidence))
                         and monotonic() - self.last_touch.get(guild.id, 0) >= 10)
            if evidence.level > state['level'] or mention_action or keepalive:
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
                                await self.containment.apply(member, settings, state)
                        if self.recovery:
                            await self.recovery.schedule(guild, state, evidence)
                        if entered_raid and server_attack(evidence):
                            await self.lockdown(guild, settings, state)
                        if mention_action and getattr(item, 'webhook_id', None):
                            await self.notify(guild, settings, 'AntiRaid • abuso de menções',
                                f'Mensagem de webhook `{item.webhook_id}` bloqueada; revise a integração responsável.')
            if kind == 'message' and state['level'] >= 2 and not settings['observe'] and not mention_action:
                await self.enforce_message(item, settings)

    async def emergency_report(self, event):
        guild = event.guild
        if is_own_action(self.bot, event.actor_id) or is_moderation_exempt(guild, event.actor_id):
            return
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
        if is_own_action(self.bot, message.author.id) or is_moderation_exempt(message.guild, message.author.id):
            return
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
                reapply_lockdown = True
                if state['level'] >= 2 and not state['manual']:
                    report = await self.repo.db.fetchrow('SELECT report FROM antiraid_incidents WHERE id=$1', state['incident_id'])
                    signals = set((decoded(report['report']) or {}).get('signals', ())) if report else set()
                    from protection.common.lockdown import claims
                    verified = {'channel_delete', 'channel_create', 'coordinated_attack', 'administrative_mass_attack', 'administrative_manual'}
                    restore_lockdown = bool(signals & verified) or bool(await claims(guild.id))
                    reapply_lockdown = not ('antinuke_attack' in signals and not signals & verified)
                    if not restore_lockdown:
                        state = await self.transition(guild, settings, state, 1)
                if state['level']:
                    await self.repo.touch(guild.id)
                    self.states[guild.id], self.configs[guild.id] = state, settings
                    await self.notify(guild, settings, 'AntiRaid • estado recuperado',
                        f'Incidente #{state["incident_id"]} • {LEVELS[state["level"]]}. Registros pendentes serão reconciliados sem repetir ações incertas.')
                    if state['level'] >= 2 and restore_lockdown and reapply_lockdown and settings['enabled'] and not settings['observe']:
                        await self.lockdown(guild, settings, state)
                        pending = await self.repo.snapshots(guild.id, f'incident:{state["incident_id"]}')
                        if any(row['status'] in {'pending', 'failed'} for row in pending):
                            await self.notify(guild, settings, 'AntiRaid • revisão necessária',
                                'Há medidas interrompidas ou com falha. Confira os registros e encerre com /seguranca emergencia acao:encerrar para restaurar.')
                # Retire legacy quarantine restrictions without undoing independent timeouts.
                for row in await self.repo.active_quarantines(guild.id):
                    failures, conflicts = await self.restore(guild, settings, f'quarantine:{row["user_id"]}')
                    await self.repo.quarantine_status(guild.id, row['user_id'], 'review' if failures or conflicts else 'released')
                    if failures or conflicts:
                        await self.notify(guild, settings, 'AntiRaid • revisão necessária',
                            f'Restrições antigas do membro `{row["user_id"]}` precisam de revisão manual.', category='sistema')
