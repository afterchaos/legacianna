import asyncio
import logging
import weakref
from collections import OrderedDict
from datetime import timedelta
from time import monotonic

import discord
from discord import app_commands
from discord.ext import commands
from security.administration.repository import AntiNukeRepository
from security.administration.rules import DEFAULTS, LABELS, detect, classify
from security.administration.service import AntiNukeService
from protection.recovery.snapshots import Snapshots
from protection.recovery.snapshot_restore import SnapshotRestore
from cogs.ui.security.administration import ConfigPanel, LimitsPanel, Confirm
from protection.common.interactions import acknowledge, respond
from security.policy import SecurityError, owner, is_security_owner, is_moderation_exempt

log=logging.getLogger('legacianna.antinuke')


@app_commands.guild_only()
class AntiNuke(commands.GroupCog, group_name='antinuke', group_description='Proteção administrativa e backups reais do servidor'):
    def __init__(self,bot):
        self.bot,self.repo=bot,AntiNukeRepository()
        self.service=AntiNukeService(self)
        self.snapshots=Snapshots(self)
        self.restore_engine=SnapshotRestore(self)
        self.ready=False
        self.queue=asyncio.Queue(maxsize=1000)
        self.workers=[]
        self.panels=weakref.WeakSet()
        self.overflow=OrderedDict()

    async def cog_load(self):
        try:
            self.ready=await self.repo.verify()
        except Exception:
            log.warning('antinuke_database_unavailable')
        if not self.ready:
            log.warning('antinuke_schema_pending module_disabled=true migration=009')
        self.workers=[asyncio.create_task(self.worker()) for _ in range(2)]
        self.workers.append(asyncio.create_task(self.maintenance()))
        self.workers.append(asyncio.create_task(self.reconcile()))

    async def cog_unload(self):
        self.ready=False
        for panel in self.panels:
            panel.stop()
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers,return_exceptions=True)

    async def access(self,interaction,*,change=False):
        if not interaction.guild or not self.ready:
            raise SecurityError('Proteção administrativa indisponível. Confira as migrations 001 a 009 e reinicie o bot.')
        if change:
            owner(interaction.guild,interaction.user.id)
        elif not await self.service.raid.repo.authorize(interaction.guild,interaction.user.id):
            raise SecurityError('Acesso restrito aos proprietários do Security e pessoas com confiança nível 2.')

    async def interaction_check(self,interaction):
        if not await acknowledge(interaction):
            return False
        await self.access(interaction)
        return True

    async def cog_app_command_error(self,interaction,error):
        original=getattr(error,'original',error)
        log.warning('antinuke_command_failed type=%s',type(original).__name__)
        await respond(interaction,str(original) if isinstance(original,(SecurityError,ValueError)) else
            'Operação incompleta. Consulte banco, permissões e hierarquia nos registros.',error=True)

    async def validate_activation(self,guild,settings, *, role_settings=None):
        me=await guild.fetch_member(self.bot.user.id)
        if not self.bot.intents.members or not self.bot.intents.moderation or not me.guild_permissions.view_audit_log:
            raise SecurityError('Ative Members e Moderation e conceda Ver registro de auditoria.')
        security=self.bot.get_cog('Security')
        if role_settings is None:
            role_settings=await self.repo.db.fetchrow('SELECT enabled,observe FROM security_settings WHERE guild_id=$1',guild.id)
        if not settings['observe'] and (not security or not security.ready or not role_settings or not role_settings['enabled'] or role_settings['observe']):
            raise SecurityError('Ative a proteção administrativa pela área Proteção do painel; ela inclui a validação dos cargos protegidos.')
        if not settings['observe'] and settings['remove_powers'] and not me.guild_permissions.manage_roles:
            raise SecurityError('A contenção exige Gerenciar cargos e hierarquia acima dos alvos.')
        if not settings['observe'] and settings['kick_bots'] and not me.guild_permissions.kick_members:
            raise SecurityError('A expulsão de bots exige Expulsar membros.')
        if not settings['observe'] and settings['ban_attackers'] and not me.guild_permissions.ban_members:
            raise SecurityError('A contenção opcional exige Banir membros.')
        if not settings['observe'] and settings['delete_webhooks'] and not me.guild_permissions.manage_webhooks:
            raise SecurityError('A exclusão de webhooks exige Gerenciar webhooks.')
        from protection.common.log_channels import routes_for,private_log_channel
        routes=await routes_for(self.bot,guild.id)
        general=await self.repo.db.fetchval('SELECT log_channel_id FROM security_settings WHERE guild_id=$1',guild.id)
        channel=guild.get_channel(routes.get('antinuke',general))
        if not private_log_channel(guild,channel):
            raise SecurityError('Selecione um canal privado em Segurança → Configurações → Destinos dos registros.')
        if settings['lockdown'] and not settings['observe']:
            raid_settings=await self.service.raid.repo.settings(guild.id)
            self.service.raid.service.validate_lockdown(guild,{**raid_settings,'observe':False})

    async def change(self,interaction,changes):
        await self.access(interaction,change=True)
        from protection.configuration import ProtectionConfiguration
        async with self.service.locks[interaction.guild.id % 64]:
            await ProtectionConfiguration(self.bot).update(interaction.guild,interaction.user,{'antinuke':changes})
        settings=await self.repo.settings(interaction.guild.id)
        await self.service.notify(interaction.guild,settings,'AntiNuke • configuração alterada',f'Administrador `{interaction.user.id}` • {changes}')
        await respond(interaction,'Configuração salva. Consulte /seguranca status ou volte ao painel.')

    async def enable_bot_protection(self, interaction):
        await self.access(interaction, change=True)
        from protection.configuration import ProtectionConfiguration
        async with self.service.locks[interaction.guild.id % 64]:
            await ProtectionConfiguration(self.bot).update(interaction.guild, interaction.user, {
                'cargos': {'enabled': True, 'observe': False},
                'antinuke': {'enabled': True, 'observe': False, 'remove_powers': True, 'kick_bots': True},
            }, mode_change=True)
        settings = await self.repo.settings(interaction.guild.id)
        await self.service.notify(interaction.guild, settings, 'Proteção administrativa • contenção de bots ativada',
            f'Ativada por `{interaction.user.id}`. Retirada de poderes e expulsão de bots não autorizados habilitadas; modo Protegendo.')
        await respond(interaction, 'Proteção administrativa e cargos em **Protegendo**, com retirada de poderes e expulsão de bots não autorizados ativadas.')

    @commands.Cog.listener()
    async def on_audit_log_entry_create(self,entry):
        self.restore_engine.audit(entry)
        actor=getattr(entry,'user_id',None) or getattr(getattr(entry,'user',None),'id',None)
        if is_moderation_exempt(entry.guild, actor):
            return
        if not self.ready or not classify(entry) or actor == getattr(getattr(self.bot,'user',None),'id',None) and actor is not None:
            return
        try:
            self.queue.put_nowait(entry)
        except asyncio.QueueFull:
            # Bound RAM. A gap is visible and prevents claiming that a backup is healthy.
            self.overflow[entry.guild.id]=discord.utils.utcnow()
            while len(self.overflow)>128:
                self.overflow.popitem(last=False)
            log.error('antinuke_audit_queue_full guild=%s review_required=true',entry.guild.id)

    async def reconcile(self):
        """Bounded REST backfill supplements Gateway events after gaps/restarts."""
        await self.bot.wait_until_ready()
        while True:
            if self.ready:
                for guild in self.bot.guilds:
                    try:
                        settings=await self.repo.settings(guild.id)
                        if not settings['enabled']:
                            continue
                        cutoff=discord.utils.utcnow()-timedelta(seconds=120)
                        latest=await self.repo.db.fetchval('SELECT max(occurred_at) FROM antinuke_events WHERE guild_id=$1',guild.id)
                        if latest:
                            cutoff=max(cutoff,latest-timedelta(seconds=5))
                        entries=[entry async for entry in guild.audit_logs(limit=100,after=cutoff,oldest_first=True)]
                        for entry in entries:
                            await self.on_audit_log_entry_create(entry)
                        if len(entries)==100 and any(
                            (getattr(e,'user_id',None) or getattr(getattr(e,'user',None),'id',None)) != self.bot.user.id
                            and not is_moderation_exempt(guild, getattr(e,'user_id',None) or getattr(getattr(e,'user',None),'id',None))
                            for e in entries):
                            self.overflow[guild.id]=discord.utils.utcnow()
                            await self.service.notify(guild,settings,'AntiNuke • auditoria incompleta',
                                'O lote de reconciliação atingiu 100 entradas. Revise a auditoria; o backup saudável foi suspenso.')
                    except Exception as error:
                        log.warning('antinuke_reconcile_failed guild=%s type=%s',guild.id,type(error).__name__)
            await asyncio.sleep(30)

    async def worker(self):
        while True:
            entry=await self.queue.get()
            try:
                await self.service.process(entry)
            except Exception as error:
                await self.service.failure(entry.guild,{},'Processar auditoria',error)
            finally:
                self.queue.task_done()

    async def maintenance(self):
        await self.bot.wait_until_ready()
        resumed=set()
        next_backup=OrderedDict()
        next_prune=0
        while True:
            try:
                if not self.ready:
                    self.ready=await self.repo.verify()
                if self.ready:
                    jobs=await self.repo.db.fetch("SELECT * FROM antiraid_rebuilds WHERE kind='snapshot' AND status IN ('waiting','running') "
                        "AND (lease_until IS NULL OR lease_until<now()) ORDER BY id LIMIT 16")
                    for job in jobs:
                        guild=self.bot.get_guild(job['guild_id'])
                        if guild:
                            await self.restore_engine.run(guild,job)
                    for guild in self.bot.guilds:
                        settings=await self.repo.settings(guild.id)
                        if guild.id not in resumed:
                            from protection.common.lockdown import claims
                            owners=await claims(guild.id)
                            for record in owners:
                                if record['source']=='antinuke':
                                    await self.service.resume_lock(guild,record,settings)
                            interrupted=await self.repo.db.fetchval("UPDATE antinuke_incidents SET status='partial',updated_at=now() WHERE guild_id=$1 AND status='open' RETURNING id",guild.id)
                            if interrupted:
                                await self.service.notify(guild,settings,'AntiNuke • incidente interrompido',
                                    'Há contenção interrompida por reinicialização. Revise o histórico e os poderes atuais. Ações de resultado incerto não são repetidas automaticamente.')
                            resumed.add(guild.id)
                        if not settings['backup_enabled']:
                            continue
                        if monotonic()<next_backup.get(guild.id,0):
                            continue
                        last=await self.repo.db.fetchval('SELECT max(created_at) FROM antinuke_backups WHERE guild_id=$1',guild.id)
                        if last and (discord.utils.utcnow()-last).total_seconds()<settings['backup_interval']:
                            continue
                        try:
                            next_backup[guild.id]=monotonic()+300
                            while len(next_backup)>256:
                                next_backup.popitem(last=False)
                            number=await self.snapshots.capture(guild)
                            await self.service.notify(guild,settings,'AntiNuke • backup criado',f'Backup automático #{number}.')
                        except SecurityError:
                            pass  # Expected while structure changes; preserve the previous snapshot.
                    if monotonic()>=next_prune:
                        await self.repo.db.execute("DELETE FROM antinuke_events WHERE (guild_id,audit_id) IN "
                            "(SELECT guild_id,audit_id FROM antinuke_events WHERE occurred_at<now()-interval '7 days' "
                            "AND incident_id IS NULL ORDER BY occurred_at LIMIT 5000)")
                        next_prune=monotonic()+3600
            except Exception as error:
                log.warning('antinuke_maintenance_failed type=%s',type(error).__name__)
            await asyncio.sleep(45)

    @app_commands.command(name='config',description='Painel de proteção administrativa, autorizações e manutenção')
    async def config(self,interaction:discord.Interaction):
        await self.access(interaction,change=True)
        settings=await self.repo.settings(interaction.guild.id)
        await interaction.followup.send('Proteção administrativa: abuso de permissões, canais, cargos, bots e webhooks.\n'
            f'Ativa: {settings["enabled"]} • somente observação: {settings["observe"]}.\n'
            'Altere o modo em Segurança → Proteção. Autorizações ficam em Membros e cargos; backups ficam em Recuperação.',
            view=ConfigPanel(self,interaction.user.id,settings),ephemeral=True)

    @app_commands.command(name='enable',description='Ativar detecção; escolha explicitamente observação ou proteção')
    @app_commands.rename(observe='observar')
    async def enable(self,interaction:discord.Interaction,observe:bool=True):
        await self.access(interaction,change=True)
        async def apply(source):
            await self.change(source,dict(enabled=True,observe=observe))
        await interaction.followup.send(f'Confirmar AntiNuke em **{"observação" if observe else "proteção ativa"}**? '
            'A proteção ativa retira poderes perigosos e pode acionar o lockdown configurado.',
            view=Confirm(self,interaction.user.id,apply),ephemeral=True)

    @app_commands.command(name='disable',description='Desativar novas contenções; lockdowns existentes exigem revisão')
    async def disable(self,interaction:discord.Interaction):
        await self.access(interaction,change=True)
        async def apply(source):
            await self.change(source,dict(enabled=False))
        await interaction.followup.send('Desativar novas contenções? Lockdowns existentes permanecem para revisão em /seguranca emergencia acao:encerrar.',
            view=Confirm(self,interaction.user.id,apply),ephemeral=True)

    @app_commands.command(name='status',description='Mostrar modo, backups, restauração e propriedade do lockdown')
    async def status(self,interaction:discord.Interaction):
        from protection.common.lockdown import claims
        settings=await self.repo.settings(interaction.guild.id)
        backups=await self.repo.backups(interaction.guild.id)
        job=await self.restore_engine.repo.latest(interaction.guild.id)
        owners=await claims(interaction.guild.id)
        maintenance=await self.repo.db.fetch('SELECT user_id,maintenance_until FROM trusted_users WHERE guild_id=$1 AND maintenance_until>now() AND trust_level>=2 LIMIT 15',interaction.guild.id)
        await respond(interaction,f'AntiNuke: **{"desativado" if not settings["enabled"] else "observação" if settings["observe"] else "protegendo"}**\n'
            f'Fila: {self.queue.qsize()}/{self.queue.maxsize} • backups: {len(backups)} • intervalo: {settings["backup_interval"]} s\n'
            f'Lockdown solicitado por: {", ".join(r["source"] for r in owners) or "nenhum módulo"}\n'
            f'Última recuperação: {"#"+str(job["id"])+" / "+job["status"]+" / "+("backup real" if job.get("kind","template")=="snapshot" else "reset por template") if job else "nenhuma"}\n'
            'Manutenções: '+('; '.join(f'{r["user_id"]} até {discord.utils.format_dt(r["maintenance_until"])}' for r in maintenance) or 'nenhuma'))

    @app_commands.command(name='limits',description='Consultar e editar limites por tipo de ação administrativa')
    async def limits(self,interaction:discord.Interaction):
        await self.access(interaction,change=True)
        settings=await self.repo.settings(interaction.guild.id)
        text='Limites de contenção individual por responsável. Um caso isolado não autoriza lockdown; emergência exige ação em massa sobre alvos distintos.\n\n'
        text+='\n'.join(f'{LABELS[key]}: **{pair[0]} / {pair[1]} s**' for key,pair in settings['limits'].items())
        await interaction.followup.send(text,view=LimitsPanel(self,interaction.user.id),ephemeral=True)

    async def backup(self,interaction:discord.Interaction,create:bool=False):
        if create:
            await self.access(interaction,change=True)
            number=await self.snapshots.capture(interaction.guild,interaction.user.id)
            await self.service.notify(interaction.guild,{},'AntiNuke • backup manual',f'Backup #{number} solicitado por `{interaction.user.id}`.')
            await respond(interaction,f'Backup #{number} salvo da estrutura real.')
        else:
            rows=await self.repo.backups(interaction.guild.id)
            await respond(interaction,'\n'.join(f'#{r["id"]} • {discord.utils.format_dt(r["created_at"])}' for r in rows[:15]) or 'Nenhum backup. Use /seguranca recuperacao acao:criar_backup em um servidor saudável.')

    async def restore(self,interaction:discord.Interaction,action:str='status',backup_id:int|None=None,cleanup:bool=False,allow_dangerous:bool=False):
        await self.access(interaction,change=True)
        if action=='preview':
            if backup_id is None:
                raise SecurityError('Informe o ID listado em /seguranca recuperacao acao:backups.')
            preview=await self.restore_engine.preview(interaction.guild,backup_id,cleanup=cleanup,dangerous=allow_dangerous)
            async def apply(source):
                number=await self.restore_engine.enqueue(source.guild,source.user.id,preview)
                await self.service.notify(source.guild,{},'AntiNuke • restauração confirmada',f'Trabalho #{number} • backup #{backup_id} • administrador `{source.user.id}`.')
                await respond(source,f'Restauração #{number} registrada. Acompanhe /seguranca recuperacao origem:backup acao:status.')
            await interaction.followup.send(f'Backup #{backup_id}: recriar {len(preview["missing_roles"])} cargos e {len(preview["missing_channels"])} canais; '
                f'revisar {len(preview["edit_roles"])} cargos e {len(preview["edit_channels"])} canais existentes.\n'
                f'Limpeza atribuída ao invasor: {len(preview["cleanup_targets"])} recursos. Permissões perigosas: {allow_dangerous}.\n'
                f'IDs para limpeza: {", ".join(str(r["target_id"]) for r in preview["cleanup_targets"])[:700] or "nenhum"}.\n'
                'Serão restaurados configurações, posições e vínculos de cargos seguros. Cargos do bot/gerenciados são preservados; '
                'poderes de invasores e concessões protegidas não são devolvidos. Mensagens e IDs antigos não são recuperáveis. Confirmar em até 5 minutos?',
                view=Confirm(self,interaction.user.id,apply),ephemeral=True)
            return
        job=await self.repo.db.fetchrow("SELECT * FROM antiraid_rebuilds WHERE guild_id=$1 AND kind='snapshot' ORDER BY id DESC LIMIT 1",interaction.guild.id)
        if not job:
            await respond(interaction,'Nenhuma restauração de backup registrada.')
            return
        if action in {'retry','cancel'}:
            async def apply(source):
                if action=='cancel':
                    self.restore_engine.disturbed.add(source.guild.id)
                    await self.repo.db.execute("UPDATE antiraid_rebuilds SET status='cancelled' WHERE id=$1 AND kind='snapshot' AND status IN ('waiting','running','paused')",job['id'])
                else:
                    await self.repo.db.execute("UPDATE antiraid_rebuilds SET status='waiting',error=NULL WHERE id=$1 AND kind='snapshot' AND status='paused' AND (lease_until IS NULL OR lease_until<now())",job['id'])
                await self.service.notify(source.guild,{},'AntiNuke • restauração atualizada',f'Trabalho #{job["id"]}: {action} por `{source.user.id}`.')
                await respond(source,'Solicitação registrada. Cancelar impede as próximas etapas; mudanças concluídas permanecem.')
            await interaction.followup.send(f'Confirmar {action} no trabalho #{job["id"]}?',view=Confirm(self,interaction.user.id,apply),ephemeral=True)
        else:
            counters=await self.restore_engine.repo.progress(job['id'])
            await respond(interaction,f'Restauração #{job["id"]} • backup #{job["snapshot_id"]} • {job["status"]}\n{dict(counters)}\n{job["error"] or "Sem falha registrada."}')

    async def lockdown(self,interaction:discord.Interaction):
        await self.access(interaction,change=True)
        settings=await self.repo.settings(interaction.guild.id)
        if not settings['enabled'] or settings['observe']:
            raise SecurityError('Ative o AntiNuke em proteção antes de solicitar lockdown.')
        await self.service.lock(interaction.guild,'manual',interaction.user.id)
        await self.service.notify(interaction.guild,settings,'AntiNuke • lockdown manual',f'Solicitado por `{interaction.user.id}`.')
        await respond(interaction,'Lockdown compartilhado solicitado. Confira as medidas e eventuais falhas nos registros.')

    async def unlock(self,interaction:discord.Interaction):
        await self.access(interaction,change=True)
        async def apply(source):
            released=await self.service.unlock(source.guild)
            self.overflow.pop(source.guild.id,None)
            await self.repo.db.execute("UPDATE antinuke_incidents SET status='reviewed',updated_at=now() WHERE guild_id=$1 AND status IN ('open','contained','partial')",source.guild.id)
            await self.service.notify(source.guild,{},'AntiNuke • revisão concluída',
                f'Administrador <@{source.user.id}> • ' + ('Emergência encerrada.' if released else
                'Revisão registrada; nenhum lockdown foi encerrado. Confira o estado em /seguranca emergencia.'))
            await respond(source,'Revisão AntiNuke registrada.'+(' Lockdown restaurado.' if released else ' Nenhum lockdown de outro módulo foi encerrado; confira /seguranca emergencia.'))
        await interaction.followup.send('Confirmar revisão da contenção? Os poderes removidos do invasor permanecem removidos. '
            'Lockdowns de outros módulos serão preservados.',view=Confirm(self,interaction.user.id,apply),ephemeral=True)

    @app_commands.command(name='history',description='Consultar os dez incidentes administrativos mais recentes')
    @app_commands.rename(member='membro')
    async def history(self,interaction:discord.Interaction,member:discord.Member|None=None):
        rows=await self.repo.history(interaction.guild.id,member.id if member else None)
        await respond(interaction,'\n'.join(f'#{r["id"]} • autor `{r["actor_id"]}` • {r["status"]} • {discord.utils.format_dt(r["created_at"])}' for r in rows) or 'Nenhum incidente.')

    @app_commands.command(name='test',description='Simular ataques administrativos sem modificar o servidor')
    async def test(self,interaction:discord.Interaction):
        settings=await self.repo.settings(interaction.guild.id)
        now=discord.utils.utcnow()
        rows=[dict(audit_id=n,target_id=100+n,action='channel_delete',occurred_at=now-timedelta(seconds=1),authorized=False) for n in range(settings['limits']['channel_delete'][0])]
        result=detect(rows,settings,now=now)
        await respond(interaction,f'Simulação isolada: {len(rows)} exclusões → detecção: {result.attack}. '
            'Nenhum canal, membro, cargo, configuração ou registro foi alterado.')


async def setup(bot):
    await bot.add_cog(AntiNuke(bot))
