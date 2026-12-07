from __future__ import annotations
import asyncio
import logging
import discord
from antiraid.repository import decoded
from security.policy import SecurityError
from protection.recovery.template import TEMPLATE_CODE, load_template
log = logging.getLogger("legacianna.antiraid.recovery")

from protection.recovery.repository import RecoveryRepository
from protection.recovery.planning import RecoveryPlanning
from protection.recovery.journal import RecoveryJournal
from protection.recovery.execution import RecoveryExecution

class TemplateRecovery(RecoveryPlanning, RecoveryJournal, RecoveryExecution):
    def __init__(self, cog):
        self.cog, self.service = cog, cog.service
        self.repo = RecoveryRepository(cog.repo)
        self.template_error = None
        try:
            self.template = load_template()
        except (OSError, ValueError, SecurityError) as error:
            self.template = None
            self.template_error = str(error) if isinstance(error, SecurityError) else type(error).__name__
        self.ready = False
        self.running = set()
        self.disturbed = set()
        self.loss = set()


    async def busy(self, guild_id):
        if not self.ready:
            return False
        job = await self.repo.latest(guild_id)
        return job is not None and job['status'] in {'waiting', 'running', 'paused'}


    def audit(self, entry):
        actor = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
        if entry.guild.id in self.running and actor != self.cog.bot.user.id and entry.action in {
                discord.AuditLogAction.channel_delete, discord.AuditLogAction.channel_create,
                discord.AuditLogAction.role_delete, discord.AuditLogAction.role_create,
                discord.AuditLogAction.role_update, discord.AuditLogAction.overwrite_update,
                discord.AuditLogAction.overwrite_create, discord.AuditLogAction.overwrite_delete}:
            self.disturbed.add(entry.guild.id)


    async def schedule(self, guild, state, evidence):
        from protection.common.runtime import structural_owner
        if await structural_owner(self.cog.bot, guild.id) == 'antinuke':
            return
        from antiraid.rules import server_attack
        if not server_attack(evidence):
            return
        settings = await self.cog.repo.settings(guild.id)
        if not self.ready or not settings['enabled'] or settings['observe'] or not settings['recovery_enabled']:
            return
        structural = evidence is not None and bool(set(evidence.signals) & {'channel_delete', 'channel_create'})
        if settings['recovery_require_structure'] and not structural:
            return
        if state['level'] >= 2 and state['incident_id'] and evidence and evidence.suspects:
            await self.repo.schedule(guild.id, state['incident_id'], self.template, evidence.suspects, structural)


    async def run(self, guild, original):
        from protection.common.runtime import structural_owner
        requested_by = (decoded(original['progress']) or {}).get('manual_requested_by')
        if not requested_by and await structural_owner(self.cog.bot, guild.id) == 'antinuke':
            return
        job = await self.repo.claim(original['id'])
        if job is None:
            return
        self.running.add(guild.id)
        self.disturbed.discard(guild.id)
        self.loss.discard(job['id'])
        async def heartbeat():
            while True:
                await asyncio.sleep(30)
                try:
                    await self.repo.heartbeat(job['id'])
                except Exception:
                    self.loss.add(job['id'])
                    return
        worker = asyncio.create_task(heartbeat())
        try:
            settings = await self.cog.repo.settings(guild.id)
            if decoded(job['template']) != self.template:
                raise SecurityError('O trabalho não corresponde à cópia fixa do template autorizado.')
            requested_by = (decoded(job['progress']) or {}).get('manual_requested_by')
            if requested_by:
                from security.policy import owner
                from protection.common.lockdown import claims
                owner(guild, requested_by)
                if await claims(guild.id):
                    raise SecurityError('Revise e encerre os lockdowns pendentes antes da reconstrução manual.')
            else:
                if not settings['enabled'] or settings['observe'] or not settings['recovery_enabled']:
                    return
                if settings['recovery_require_structure'] and not job['structural']:
                    return
            if job['attackers'] or not requested_by:
                try:
                    await self.contained(guild, job['attackers'])
                except SecurityError as error:
                    if job['backup'] is None:
                        await self.repo.save(job['id'], status='waiting', error=str(error))
                        return
                    raise
            state = await self.cog.repo.state(guild.id)
            if requested_by and state['level'] >= 2:
                raise SecurityError('Encerre o lockdown antes de iniciar ou retomar a reconstrução manual.')
            if state['last_activity'] and (discord.utils.utcnow()-state['last_activity']).total_seconds() < settings['recovery_quiet_seconds']:
                return
            urgent = getattr(self.cog, 'urgent', None)
            if urgent:
                from time import monotonic
                if any(records and monotonic()-records[-1][0] < settings['recovery_quiet_seconds']
                       for (number, actor), records in urgent.message_windows.items()
                       if number == guild.id and actor in job['attackers']):
                    return
            if not await self.quiet(guild, settings['recovery_quiet_seconds']):
                return
            if job['backup'] is None:
                backup = await self.plan(guild, settings, job['attackers'], members=True)
                backup['module_settings'] = await self.repo.configuration_backup(guild.id)
                await self.repo.save(job['id'], backup=backup)
            else:
                backup = decoded(job['backup'])
                await self.plan(guild, settings, job['attackers'], members=False)
            await self.service.notify(guild, settings, 'AntiRaid • reconstrução iniciada',
                f'Template {TEMPLATE_CODE}. Os canais serão substituídos; mensagens antigas não são recuperáveis.')
            await self.execute(guild, job, backup)
            settings = await self.cog.repo.settings(guild.id)
            async with self.service.locks[guild.id % len(self.service.locks)]:
                async with self.cog.repo.guard(guild.id):
                    state = await self.cog.repo.state(guild.id)
                    if job['incident_id'] is not None and state['incident_id'] == job['incident_id']:
                        await self.service.transition(guild, settings, state, 0)
            await self.service.notify(guild, settings, 'AntiRaid • estrutura reconstruída',
                'Template restaurado. Canais/cargos têm novos IDs; cargos de poder de membros exigem revisão manual.')
        except asyncio.CancelledError:
            raise
        except Exception as error:
            detail = str(error) if isinstance(error, SecurityError) else type(error).__name__
            await self.repo.save(job['id'], status='paused', error=detail)
            await self.service.failure(guild, await self.cog.repo.settings(guild.id), 'Reconstrução pausada', SecurityError(detail))
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
            self.running.discard(guild.id)
            await self.repo.release(job['id'])


    async def worker(self):
        await self.cog.bot.wait_until_ready()
        if self.template is None:
            log.error('antiraid_template_invalid automatic_reset_disabled=true reason=%s', self.template_error)
            return
        warned = False
        while True:
            try:
                if not self.ready:
                    self.ready = await self.repo.verify()
                if self.ready:
                    for job in await self.repo.pending():
                        guild = self.cog.bot.get_guild(job['guild_id'])
                        if guild:
                            await self.run(guild, job)
                elif not warned:
                    log.warning('antiraid_recovery_pending migrations=006,008 automatic_reset_disabled=true')
                    warned = True
            except Exception as error:
                self.ready = False
                log.warning('antiraid_recovery_failed type=%s', type(error).__name__)
            await asyncio.sleep(5)


