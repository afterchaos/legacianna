from __future__ import annotations

import asyncio
import json
import logging
from collections import OrderedDict
from types import SimpleNamespace
from time import monotonic

import discord
from discord import app_commands
from discord.ext import commands

from antiraid.repository import AntiRaidRepository
from antiraid.rules import DEFAULTS, Detector, LEVELS, validate
from antiraid.service import AntiRaidService
from antiraid.urgent import UrgentProtection
from protection.recovery import TemplateRecovery, TEMPLATE_CODE
from cogs.security import acknowledge, respond
from security.policy import SecurityError, owner
from security.audit import embed
from protection import VERSION as PROTECTION_VERSION

log = logging.getLogger('legacianna.antiraid')
SECTIONS = {
    'detection': ['alert_count', 'alert_window', 'raid_count', 'raid_window', 'critical_count',
                  'critical_window', 'young_days', 'young_count', 'coordinated_users',
                  'coordinated_window', 'critical_users', 'stability_seconds', 'authorized_bots',
                  'broadcast_count', 'broadcast_window', 'mention_count',
                  'channel_delete_count', 'channel_create_count', 'destructive_window', 'burst_count', 'burst_window'],
    'verification': ['quarantine_role_id', 'verification_channel_id', 'minimum_stay',
                     'verification_days', 'quarantine_new'],
    'containment': ['log_channel_id', 'lockdown_channels', 'pause_invites', 'restrict_messages',
                    'block_links', 'strict_spam', 'restrict_mentions', 'slowmode', 'slowmode_seconds', 'observe',
                    'remove_attacker_roles', 'timeout_attackers', 'timeout_minutes'],
    'recovery': ['recovery_enabled', 'recovery_quiet_seconds', 'recovery_require_structure'],
}


async def authorize(cog, interaction):
    if not interaction.guild or not cog.ready:
        raise SecurityError('AntiRaid indisponível. Aplique migrations/005_antiraid.sql e reinicie o bot.')
    if not await cog.repo.authorize(interaction.guild, interaction.user.id):
        raise SecurityError('Acesso restrito aos proprietários do Security e pessoas com confiança nível 2.')


class SettingsModal(discord.ui.Modal, title='Legacy Security • AntiRaid'):
    def __init__(self, cog, section, settings):
        super().__init__(timeout=300)
        self.cog, self.section = cog, section
        self.source_settings = settings
        self.value = discord.ui.TextInput(label='Configuração JSON', style=discord.TextStyle.paragraph,
            default=json.dumps({key: settings[key] for key in SECTIONS[section]}, ensure_ascii=False, indent=2), max_length=4000)
        self.add_item(self.value)

    async def on_submit(self, interaction):
        if not await acknowledge(interaction):
            return
        try:
            await authorize(self.cog, interaction)
            if self.section == 'recovery':
                owner(interaction.guild, interaction.user.id)
            changes = json.loads(self.value.value)
            if not isinstance(changes, dict) or changes.keys() - set(SECTIONS[self.section]):
                raise ValueError('Altere somente as opções desta seção.')
            async with self.cog.service.locks[interaction.guild.id % 64]:
                async with self.cog.repo.guard(interaction.guild.id):
                    current = await self.cog.repo.settings(interaction.guild.id)
                    state = await self.cog.repo.state(interaction.guild.id)
                    if state['level']:
                        raise SecurityError('Encerre o incidente com /seguranca emergencia acao:encerrar antes de alterar a configuração.')
                    if {'quarantine_role_id', 'verification_channel_id'} & changes.keys() and any(
                            changes.get(key, current[key]) != current[key] for key in ('quarantine_role_id', 'verification_channel_id')):
                        if await self.cog.repo.active_quarantines(interaction.guild.id):
                            raise SecurityError('Libere as quarentenas pendentes antes de trocar o cargo ou canal de verificação.')
                    merged = {**current, **changes}
                    validate(merged)
                    if any(changes.get(key,current[key]) != current[key] for key in ('channel_delete_count','channel_create_count','destructive_window')):
                        from protection.common.runtime import structural_owner
                        if await structural_owner(self.cog.bot, interaction.guild.id) == 'antinuke':
                            raise SecurityError('A proteção administrativa está responsável pela estrutura. Ajuste os limites em Segurança → Proteção; estes limites são apenas fallback.')
                    if self.section == 'recovery' and merged['recovery_enabled']:
                        if not current['recovery_enabled']:
                            from protection.common.runtime import structural_owner
                            if await structural_owner(self.cog.bot, interaction.guild.id) == 'antinuke':
                                raise SecurityError('O AntiNuke suspende o reset automático por template. Use a central /seguranca recuperacao para backup ou reset manual.')
                        await self.cog.recovery.plan(interaction.guild, merged, [], members=False)
                    elif current['enabled'] and self.section != 'recovery':
                        self.cog.service.validate_activation(interaction.guild, merged)
                    await self.cog.repo.update(interaction.guild.id, changes)
                    self.cog.service.configs[interaction.guild.id] = merged
                    self.source_settings.update(merged)
            await respond(interaction, 'Configuração salva. Consulte /seguranca painel.')
        except (ValueError, TypeError, SecurityError) as error:
            await respond(interaction, str(error), error=True)
        except Exception:
            await respond(interaction, 'Não foi possível salvar. Verifique a conexão com o PostgreSQL.', error=True)


class SectionSelect(discord.ui.Select):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Escolha uma seção', options=[discord.SelectOption(label=label, value=key)
            for key, label in [('detection', 'Detecção de ataques e entradas'), ('verification', 'Quarentena e verificação'),
                               ('containment', 'Contenção e observação'), ('recovery', 'Reconstrução pelo template')]])

    async def callback(self, interaction):
        self.panel.section = self.values[0]
        await interaction.response.edit_message(content=f'Seção selecionada: {self.panel.section}. Clique em Editar.')


class SettingsPanel(discord.ui.View):
    def __init__(self, cog, user_id, settings=None):
        super().__init__(timeout=300)
        self.cog, self.user_id, self.section = cog, user_id, 'detection'
        self.settings = settings
        self.add_item(SectionSelect(self))

    async def interaction_check(self, interaction):
        try:
            if interaction.user.id != self.user_id:
                raise SecurityError('Abra seu próprio /seguranca painel.')
            await asyncio.wait_for(authorize(self.cog, interaction), timeout=1.5)
            return True
        except SecurityError as error:
            await respond(interaction, str(error), error=True)
            return False
        except asyncio.TimeoutError:
            await respond(interaction, 'A autorização demorou para responder. Tente novamente.', error=True)
            return False

    @discord.ui.button(label='Editar', style=discord.ButtonStyle.primary)
    async def edit(self, interaction, button):
        try:
            await interaction.response.send_modal(SettingsModal(self.cog, self.section,
                self.settings if self.settings is not None else await asyncio.wait_for(
                    self.cog.repo.settings(interaction.guild.id), timeout=1)))
        except Exception:
            await respond(interaction, 'Não foi possível abrir o painel. Tente novamente.', error=True)


class VerificationView(discord.ui.View):
    def __init__(self, cog):
        super().__init__(timeout=None)
        self.cog = cog
        self.busy = set()
        self.cooldowns = OrderedDict()

    @discord.ui.button(label='Verificar condições de acesso', style=discord.ButtonStyle.primary,
                       custom_id='legacy:antiraid:verify:v1')
    async def verify(self, interaction, button):
        if not await acknowledge(interaction):
            return
        key = (interaction.guild_id, interaction.user.id)
        now = monotonic()
        if not interaction.guild or not self.cog.ready or key in self.busy or len(self.busy) >= 64 or now - self.cooldowns.get(key, -100) < 10:
            await respond(interaction, 'Verificação indisponível ou já em andamento. Aguarde.', error=True)
            return
        self.cooldowns[key] = now
        self.cooldowns.move_to_end(key)
        while len(self.cooldowns) > 2048:
            self.cooldowns.popitem(last=False)
        self.busy.add(key)
        try:
            recovery = getattr(self.cog, 'recovery', None)
            if recovery and await recovery.busy(interaction.guild.id):
                raise SecurityError('A reconstrução ainda precisa ser concluída ou revisada antes da liberação.')
            async with self.cog.service.locks[interaction.guild.id % 64]:
                async with self.cog.repo.guard(interaction.guild.id):
                    settings = await self.cog.repo.settings(interaction.guild.id)
                    await self.cog.service.release(interaction.guild, interaction.user.id, settings, automatic=True)
            await respond(interaction, 'Condições aprovadas. Acesso liberado; a atividade continua sujeita à moderação.')
        except SecurityError as error:
            await respond(interaction, str(error), error=True)
        except Exception:
            await respond(interaction, 'Verificação incompleta. Solicite revisão à equipe.', error=True)
        finally:
            self.busy.discard(key)


@app_commands.guild_only()
class AntiRaid(commands.GroupCog, group_name='antiraid', group_description='Proteção contra ataques coordenados • Legacy Security'):
    def __init__(self, bot):
        self.bot = bot
        self.repo = AntiRaidRepository()
        self.service = AntiRaidService(bot, self.repo)
        self.urgent = UrgentProtection(self)
        self.recovery = TemplateRecovery(self)
        self.service.recovery = self.recovery
        self.ready = False
        self.queue = asyncio.Queue(maxsize=1500)
        self.workers = []
        self.view = VerificationView(self)
        self.overflow_at = 0

    async def cog_load(self):
        try:
            self.ready = await self.repo.verify()
        except Exception:
            log.warning('antiraid_database_unavailable module_disabled=true')
        self.bot.add_view(self.view)
        if not self.ready:
            log.warning('antiraid_schema_pending module_disabled=true migration=005')
        log.info('antiraid_runtime version=%s schema_ready=%s', PROTECTION_VERSION, self.ready)
        self.workers = [asyncio.create_task(self.worker()) for _ in range(2)]
        self.workers.append(asyncio.create_task(self.maintenance()))
        self.workers.extend(asyncio.create_task(self.urgent.worker(lane)) for lane in ('audit', 'message'))
        self.workers.append(asyncio.create_task(self.urgent.report_worker()))
        self.workers.append(asyncio.create_task(self.recovery.worker()))

    async def cog_unload(self):
        self.ready = False
        self.view.stop()
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)

    async def interaction_check(self, interaction):
        if not await acknowledge(interaction):
            return False
        await authorize(self, interaction)
        recovery = getattr(self, 'recovery', None)
        if recovery and interaction.guild.id in recovery.running and getattr(getattr(interaction, 'command', None), 'name', '') not in {'status', 'history', 'recovery'}:
            raise SecurityError('Reconstrução em andamento. Consulte /seguranca recuperacao acao:status ou use acao:cancel antes de alterar a proteção.')
        return True

    async def cog_app_command_error(self, interaction, error):
        if not await acknowledge(interaction):
            return
        original = getattr(error, 'original', error)
        log.warning('antiraid_command_failed guild=%s actor=%s command=%s type=%s reason=%s',
            interaction.guild_id, interaction.user.id,
            getattr(getattr(interaction, 'command', None), 'qualified_name', 'component'),
            type(original).__name__, str(original) if isinstance(original, SecurityError) else 'Consulte banco e permissões')
        await respond(interaction, str(original) if isinstance(original, SecurityError) else
            'Operação incompleta. Verifique PostgreSQL, permissões e hierarquia.', error=True)

    async def worker(self):
        while True:
            item, kind, observed = await self.queue.get()
            try:
                await self.service.event(item, kind, observed=observed)
            except Exception as error:
                settings = self.service.configs.get(item.guild.id, DEFAULTS)
                await self.service.failure(item.guild, settings, 'Processamento de evento', error)
            finally:
                self.queue.task_done()

    async def maintenance(self):
        await self.bot.wait_until_ready()
        resumed = set()
        while True:
            if not self.ready:
                try:
                    self.ready = await self.repo.verify()
                except Exception:
                    pass
            if self.ready:
                for guild in self.bot.guilds:
                    try:
                        if guild.id not in resumed:
                            await self.service.resume(guild)
                            resumed.add(guild.id)
                            settings = await self.repo.settings(guild.id)
                            log.info('antiraid_guild guild=%s enabled=%s observe=%s lockdown_channels=%s',
                                guild.id, settings['enabled'], settings['observe'], len(settings['lockdown_channels']))
                        await self.service.maintain(guild)
                    except Exception as error:
                        await self.service.failure(guild, self.service.configs.get(guild.id, DEFAULTS), 'Recuperação periódica', error)
            await asyncio.sleep(30)

    def enqueue(self, item, kind):
        if not self.ready:
            return
        try:
            self.queue.put_nowait((item, kind, monotonic()))
        except asyncio.QueueFull:
            if monotonic() >= self.overflow_at:
                self.overflow_at = monotonic() + 30
                security = self.bot.get_cog('Security')
                settings = self.service.configs.get(item.guild.id, DEFAULTS)
                if security:
                    security.audit.notify(item.guild.id, settings['log_channel_id'], 'AntiRaid • fila saturada',
                        'Eventos foram descartados. Revise o servidor e os limites de proteção.', critical=True)
                log.warning('antiraid_queue_full guild=%s', item.guild.id)

    @commands.Cog.listener()
    async def on_member_join(self, member):
        self.enqueue(member, 'join')

    @commands.Cog.listener()
    async def on_message(self, message):
        if message.guild and message.author.id != self.bot.user.id:
            if self.ready:
                self.urgent.message(message)
                self.service.fast_mentions(message)
            self.enqueue(message, 'message')

    @commands.Cog.listener()
    async def on_audit_log_entry_create(self, entry):
        if self.ready:
            self.recovery.audit(entry)
            from protection.common.runtime import structural_owner
            if await structural_owner(self.bot, entry.guild.id) != 'antinuke':
                self.urgent.audit(entry)

    @commands.Cog.listener()
    async def on_guild_channel_create(self, channel):
        if not self.ready or isinstance(channel, discord.CategoryChannel) or channel.guild.id in self.recovery.running:
            return
        try:
            async with self.service.locks[channel.guild.id % 64]:
                async with self.repo.guard(channel.guild.id):
                    settings = await self.repo.settings(channel.guild.id)
                    protected_roles = set()
                    for row in await self.repo.active_quarantines(channel.guild.id):
                        if row['status'] == 'uncontainable':
                            continue
                        profile = await self.repo.action(channel.guild.id, f'quarantine:{row["user_id"]}',
                                                         'quarantine_roles', 0, row['user_id'])
                        role = channel.guild.get_role(row['role_id'])
                        if profile and role is not None:
                            if role.id not in protected_roles:
                                await self.service.protect_quarantine_channel(channel, settings, role)
                                protected_roles.add(role.id)
                            continue
                        from antiraid.service import BLOCKED
                        await self.service.change(channel.guild, settings, f'quarantine:{row["user_id"]}',
                            'overwrite', channel.id, row['user_id'], BLOCKED)
        except Exception as error:
            await self.service.failure(channel.guild, self.service.configs.get(channel.guild.id, DEFAULTS), 'Proteção de novo canal', error)

    @app_commands.command(name='config', description='Configurar limites, quarentena e medidas de contenção')
    async def config_panel(self, interaction: discord.Interaction):
        if not await acknowledge(interaction):
            return
        settings = await self.repo.settings(interaction.guild.id)
        await interaction.followup.send(embed=embed(
            'AntiRaid • configuração', f'Servidor: {interaction.guild.name} (`{interaction.guild.id}`)\n'
            f'Ativo: {settings["enabled"]} • Observação: {settings["observe"]}\n'
            f'Alerta: {settings["alert_count"]}/{settings["alert_window"]} s • Raid: {settings["raid_count"]}/{settings["raid_window"]} s\n'
            'Selecione uma seção. Os campos e limites estão em docs/ANTIRAID.md.'),
            view=SettingsPanel(self, interaction.user.id, settings), ephemeral=True)

    @app_commands.command(name='enable', description='Ativar proteção no modo configurado e publicar verificação')
    async def enable(self, interaction: discord.Interaction):
        if not await acknowledge(interaction):
            return
        async with self.service.locks[interaction.guild.id % 64]:
            async with self.repo.guard(interaction.guild.id):
                settings = await self.repo.settings(interaction.guild.id)
                self.service.validate_activation(interaction.guild, settings)
                verification = interaction.guild.get_channel(settings['verification_channel_id'])
                await verification.send('**Legacy Security • verificação adicional**\n'
                    'O botão verifica tempo de permanência e condições de acesso. Casos suspeitos exigem aprovação da equipe.',
                    view=self.view, allowed_mentions=discord.AllowedMentions.none())
                await self.repo.update(interaction.guild.id, {'enabled': True})
                self.service.configs[interaction.guild.id] = {**settings, 'enabled': True}
        await respond(interaction, f'AntiRaid ativado em {interaction.guild.name} (`{interaction.guild.id}`). ' + ('Observação: somente detecção e registros.' if settings['observe'] else 'Contenção automática habilitada.'))

    async def unlock_guild(self, interaction, *, disable=False):
        async with self.service.locks[interaction.guild.id % 64]:
            async with self.repo.guard(interaction.guild.id):
                settings = await self.repo.settings(interaction.guild.id)
                state = await self.repo.state(interaction.guild.id)
                state = await self.service.transition(interaction.guild, settings, state, 0)
                if state['level']:
                    raise SecurityError('Ainda há restaurações pendentes. Corrija as falhas e use /seguranca emergencia acao:encerrar novamente.')
                self.service.detectors.pop(interaction.guild.id, None)
                if disable:
                    await self.repo.update(interaction.guild.id, {'enabled': False})
                    self.service.configs[interaction.guild.id] = {**settings, 'enabled': False}

    @app_commands.command(name='disable', description='Restaurar lockdown e desativar a proteção')
    async def disable(self, interaction: discord.Interaction):
        if not await acknowledge(interaction):
            return
        await self.unlock_guild(interaction, disable=True)
        await respond(interaction, 'AntiRaid desativado. Quarentenas pendentes continuam disponíveis para revisão.')

    @app_commands.command(name='status', description='Consultar ameaça, modo e incidente atual')
    async def status(self, interaction: discord.Interaction):
        if not await acknowledge(interaction):
            return
        settings, state = await self.repo.settings(interaction.guild.id), await self.repo.state(interaction.guild.id)
        await respond(interaction, f'Versão: `{PROTECTION_VERSION}`\n'
            f'Servidor: **{interaction.guild.name}** (`{interaction.guild.id}`)\n'
            f'Nível: **{LEVELS[state["level"]]}** • Incidente: {state["incident_id"] or "nenhum"}\n'
            f'Ativo: {settings["enabled"]} • Observação: {settings["observe"]} • Lockdown manual: {state["manual"]}\n'
            f'Canais de lockdown: {len(settings["lockdown_channels"])} • '
            f'Menções globais: {settings["broadcast_count"]} mensagens em {settings["broadcast_window"]} s\n'
            f'Reconstrução por template: {settings["recovery_enabled"]} • banco pronto: {self.recovery.ready} • {TEMPLATE_CODE}\n'
            + ('Proteção desativada neste servidor. Configure e ative aqui com /seguranca modo modo:proteger area:antiraid.' if not settings['enabled'] else
               'Observação não aplica contenção automática.' if settings['observe'] else
               'Atenção: não há canais de lockdown configurados.' if not settings['lockdown_channels'] else 'Contenção automática habilitada.'))

    @app_commands.command(name='lockdown', description='Ativar contenção manual até /seguranca emergencia acao:encerrar')
    async def lockdown(self, interaction: discord.Interaction):
        if not await acknowledge(interaction):
            return
        async with self.service.locks[interaction.guild.id % 64]:
            async with self.repo.guard(interaction.guild.id):
                settings = await self.repo.settings(interaction.guild.id)
                if not settings['enabled'] or settings['observe']:
                    raise SecurityError('Ative o AntiRaid e desative a observação antes de aplicar lockdown.')
                self.service.validate_activation(interaction.guild, settings)
                state = await self.repo.state(interaction.guild.id)
                await self.service.transition(interaction.guild, settings, state, 3, manual=True)
        await respond(interaction, 'Lockdown manual registrado. Confira os registros para medidas aplicadas e eventuais falhas.')

    @app_commands.command(name='unlock', description='Encerrar lockdown e restaurar configurações com segurança')
    async def unlock(self, interaction: discord.Interaction):
        if not await acknowledge(interaction):
            return
        await self.unlock_guild(interaction)
        await respond(interaction, 'Lockdown encerrado. Alterações administrativas foram preservadas; confira os registros de recuperação.')

    @app_commands.command(name='quarantine', description='Guardar cargos removíveis e substituir pelo cargo de quarentena')
    async def quarantine(self, interaction: discord.Interaction, member: discord.Member):
        if not await acknowledge(interaction):
            return
        async with self.service.locks[interaction.guild.id % 64]:
            async with self.repo.guard(interaction.guild.id):
                settings = await self.repo.settings(interaction.guild.id)
                await self.service.quarantine(member, settings, await self.repo.state(interaction.guild.id),
                    review=True, reason=f'Revisão manual solicitada por {interaction.user.id}')
        await respond(interaction, 'Solicitação registrada. Confira o resultado da contenção no canal de segurança.')

    @app_commands.command(name='release', description='Aprovar liberação de um membro em quarentena')
    async def release(self, interaction: discord.Interaction, member: discord.Member):
        if not await acknowledge(interaction):
            return
        async with self.service.locks[interaction.guild.id % 64]:
            async with self.repo.guard(interaction.guild.id):
                await self.service.release(interaction.guild, member.id, await self.repo.settings(interaction.guild.id))
        await respond(interaction, 'Membro liberado após revisão manual.')

    @app_commands.command(name='history', description='Consultar os dez incidentes mais recentes')
    async def history(self, interaction: discord.Interaction):
        if not await acknowledge(interaction):
            return
        rows = await self.repo.history(interaction.guild.id)
        text = '\n'.join(f'#{row["id"]} • {LEVELS[row["peak_level"]]} • {discord.utils.format_dt(row["started_at"])} • '
            f'{"encerrado" if row["ended_at"] else "aberto"} • {"observação" if row["observed"] else "contenção"}' for row in rows)
        await respond(interaction, text or 'Nenhum incidente registrado.')

    @app_commands.command(name='recovery', description='Consultar o plano e acompanhar a reconstrução pelo template')
    @app_commands.choices(action=[app_commands.Choice(name=label, value=value) for label, value in [
        ('Prévia sem alterar o servidor', 'preview'), ('Estado da recuperação', 'status'),
        ('Retomar após corrigir uma falha', 'retry'), ('Cancelar próximas etapas', 'cancel')]])
    async def recovery_panel(self, interaction: discord.Interaction, action: str = 'status'):
        if not await acknowledge(interaction):
            return
        if action == 'preview':
            settings = await self.repo.settings(interaction.guild.id)
            plan = await self.recovery.plan(interaction.guild, settings, [], members=False)
            source = self.recovery.template['serialized_source_guild']
            await respond(interaction, f'Template fixo: {TEMPLATE_CODE}\n'
                f'Serão substituídos {len(plan["channels"])-len(plan["preserved_channels"])} canais e '
                f'{sum(r["id"] not in plan["preserved_roles"] for r in plan["roles"])} cargos.\n'
                f'O template contém {len(source["channels"])} canais e {len(source["roles"])} cargos, incluindo @everyone.\n'
                f'Canais especiais preservados: {len(plan["preserved_channels"])}.\n'
                'Mensagens serão perdidas. Cargos do bot, gerenciados e quarentena são preservados; vínculos de poder exigem revisão. Nenhuma alteração foi executada.')
            return
        if not self.recovery.ready:
            raise SecurityError('Aplique as migrations 006 e 008 para habilitar a recuperação automática.')
        current_job = await self.recovery.repo.latest(interaction.guild.id)
        if current_job and current_job.get('kind','template') == 'snapshot':
            raise SecurityError('O trabalho atual usa um backup real. Consulte /seguranca recuperacao origem:backup para estado, retomada ou cancelamento com confirmação.')
        if action in {'retry', 'cancel'}:
            owner(interaction.guild, interaction.user.id)
            if action == 'retry':
                result = await self.recovery.repo.retry(interaction.guild.id)
            else:
                self.recovery.disturbed.add(interaction.guild.id)
                result = await self.recovery.repo.cancel(interaction.guild.id)
            await respond(interaction, 'Solicitação registrada.' if result else 'Nenhuma recuperação aplicável neste estado.')
            return
        job = await self.recovery.repo.latest(interaction.guild.id)
        await respond(interaction, f'Template: {TEMPLATE_CODE}\n' +
            (f'Recuperação #{job["id"]} • {job["status"]}\n{job["error"] or "Sem falha registrada."}' if job else 'Nenhuma reconstrução agendada.'))

    @app_commands.command(name='test', description='Simular entradas e spam sem afetar membros ou registros')
    async def test(self, interaction: discord.Interaction):
        if not await acknowledge(interaction):
            return
        settings = await self.repo.settings(interaction.guild.id)
        detector = Detector()
        now = discord.utils.utcnow()
        for index in range(20):
            member = SimpleNamespace(id=index+1, bot=False, joined_at=now, created_at=now)
            evidence = detector.join(member, settings, now=index / 10)
        legitimate = evidence.level
        for index in range(10):
            message = SimpleNamespace(id=index+1, author=SimpleNamespace(id=index+1), guild=interaction.guild,
                channel=interaction.channel, content='Ataque simulado com mensagem coordenada https://raid.example/test')
            evidence = detector.message(message, settings, now=2+index / 10)
        await respond(interaction, f'Simulação isolada • entradas recentes sem comportamento abusivo: {LEVELS[legitimate]}.\n'
            f'Após spam coordenado: {LEVELS[evidence.level]} • indicadores: {", ".join(evidence.signals)}.\n'
            'Nenhum membro, configuração ou registro persistente foi alterado.')


async def setup(bot):
    await bot.add_cog(AntiRaid(bot))
