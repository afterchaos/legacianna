import logging

import discord
from discord import app_commands
from discord.ext import commands

from protection.common.interactions import acknowledge, respond
from cogs.ui.security.panels import SetupWizard, LABELS
from cogs.ui.security.console import SecurityConsole as SecurityPanel
from protection.configuration import ProtectionConfiguration, mode_label
from protection import VERSION
from security.policy import SecurityError, is_security_owner, owner

log = logging.getLogger('legacianna.protection')


def options(items):
    return [app_commands.Choice(name=label, value=value) for value, label in items]


@app_commands.guild_only()
class Seguranca(commands.GroupCog, group_name='seguranca', group_description='Central de mensagens, AntiRaid e proteção administrativa'):
    def __init__(self, bot):
        self.bot = bot
        self.configuration = ProtectionConfiguration(bot)

    async def interaction_check(self, interaction):
        if not await acknowledge(interaction):
            return False
        if not interaction.guild:
            raise SecurityError('Use esta central dentro do servidor.')
        if is_security_owner(interaction.guild, interaction.user.id) or interaction.user.guild_permissions.administrator:
            return True
        anti = self.bot.get_cog('AntiRaid')
        if anti and anti.ready and await anti.repo.authorize(interaction.guild, interaction.user.id):
            return True
        raise SecurityError('Central disponível à administração e pessoas de confiança do Security.')

    async def cog_app_command_error(self, interaction, error):
        original = getattr(error, 'original', error)
        log.warning('protection_command_failed guild=%s type=%s', interaction.guild_id, type(original).__name__)
        await respond(interaction, str(original) if isinstance(original, (SecurityError, ValueError)) else
            'Operação incompleta. Confira banco, permissões e hierarquia no status.', error=True)

    async def anti_access(self, interaction, *, read_only=False):
        from cogs.antiraid import authorize
        anti = self.bot.get_cog('AntiRaid')
        if anti is None:
            raise SecurityError('AntiRaid indisponível.')
        await authorize(anti, interaction)
        if not read_only and await anti.recovery.busy(interaction.guild.id):
            raise SecurityError('Conclua ou cancele a reconstrução antes desta operação.')
        return anti

    async def open_setup(self, interaction):
        owner(interaction.guild, interaction.user.id)
        if not await acknowledge(interaction):
            return
        settings = await self.configuration.read(interaction.guild.id)
        view = SetupWizard(self, interaction.user.id, settings)
        await interaction.followup.send(view.summary(), view=view, ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='configurar', description='Escolher canais de registros e de lockdown')
    async def setup_panel(self, interaction: discord.Interaction):
        await self.open_setup(interaction)

    @app_commands.command(name='painel', description='Abrir a central de segurança organizada por áreas')
    async def panel(self, interaction: discord.Interaction):
        owner(interaction.guild, interaction.user.id)
        view = SecurityPanel(self, interaction.user.id)
        settings = await view.settings_for(interaction.guild.id)
        await interaction.followup.send(embed=view.card(interaction.guild, settings), view=view,
            ephemeral=True, allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='bypass', description='Gerenciar isenção completa de moderação para pessoas e bots')
    @app_commands.choices(acao=options([('adicionar', 'Adicionar bypass'), ('remover', 'Remover bypass'),
                                      ('listar', 'Listar bypasses'), ('consultar', 'Consultar usuário')]))
    async def bypass(self, interaction: discord.Interaction, acao: str, usuario: discord.User | None = None,
                     motivo: str = '', pagina: app_commands.Range[int, 1, 10000] = 1):
        owner(interaction.guild, interaction.user.id)
        from security.bypass import registry
        from security.policy import is_moderation_exempt
        from cogs.ui.security.bypass import BypassConfirmation
        entries = registry.entries(interaction.guild.id)
        if acao == 'listar':
            pages = max(1, (len(entries) + 9) // 10)
            if pagina > pages:
                raise SecurityError(f'Escolha uma página entre 1 e {pages}.')
            lines = [f'<@{row["user_id"]}> (`{row["user_id"]}`)' for row in entries[(pagina-1)*10:pagina*10]]
            await respond(interaction, '\n'.join(lines) + f'\nPágina {pagina}/{pages}. Total: {len(entries)}. '
                          'Proprietários já são isentos e não entram nesta lista.', title='Bypass de moderação')
            return
        if usuario is None:
            raise SecurityError('Selecione uma pessoa ou bot.')
        if acao == 'consultar':
            active = is_moderation_exempt(interaction.guild, usuario.id)
            await respond(interaction, f'Usuário `{usuario.id}`: bypass {"ativo" if active else "inativo"}.')
            return
        if acao not in {'adicionar', 'remover'}:
            raise SecurityError('Escolha adicionar, remover, listar ou consultar.')
        reason = motivo.strip()
        if not 3 <= len(reason) <= 300:
            raise SecurityError('Informe um motivo de 3 a 300 caracteres.')
        if is_security_owner(interaction.guild, usuario.id):
            raise SecurityError('Proprietários já são isentos; não precisam de bypass adicional.')
        enabled = acao == 'adicionar'
        if enabled:
            await interaction.guild.fetch_member(usuario.id)
        async def apply(source):
            if enabled:
                await source.guild.fetch_member(usuario.id)
            await registry.change(source.guild, source.user.id, usuario.id, enabled, reason)
            await respond(source, f'Bypass {"adicionado" if enabled else "removido"} para `{usuario.id}` neste servidor.')
        await interaction.followup.send(
            f'Confirmar **{acao} bypass completo** para <@{usuario.id}> (`{usuario.id}`)?\n'
            'O bypass impede detecções e punições automáticas e punições manuais de moderação. '
            'Não concede acesso administrativo nem desfaz punições anteriores.\n'
            f'Motivo: {discord.utils.escape_markdown(reason)}',
            view=BypassConfirmation(interaction.user.id, apply), ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='status', description='Mostrar modos, configuração incompleta, filas e incidente atual')
    async def status(self, interaction: discord.Interaction, detalhado: bool = False):
        cogs = self.configuration.components()
        if any(cog is None or not cog.ready for cog in cogs.values()):
            text = '\n'.join(f'{LABELS[area]}: {"Disponível" if cog and cog.ready else "Indisponível"}' for area, cog in cogs.items())
            await respond(interaction, text + '\nConfira o banco e as migrations 001 a 008 e reinicie o bot.')
            return
        settings = await self.configuration.read(interaction.guild.id)
        if not detalhado:
            lines=[]
            for area in ('mensagens','antiraid','antinuke','cargos'):
                if area in settings:
                    issues=await self.configuration.diagnose(interaction.guild,area,settings[area])
                    lines.append(f'**{LABELS[area]}:** {mode_label(settings[area],issues=issues)}')
                    lines.extend(f'• {issue}' for issue in issues)
            backups=settings.get('antinuke',{}).get('backup_enabled',False)
            state=await cogs['antiraid'].repo.state(interaction.guild.id)
            lines.append(f'**Emergência:** {"ativa" if state["level"]>=2 else "sem lockdown"}')
            lines.append(f'**Backups automáticos:** {"ativos" if backups else "desligados"}')
            lines.append('Abra /seguranca painel para configurar ou recuperar. Detalhes técnicos: status detalhado:True.')
            await respond(interaction,'\n'.join(lines),title='Estado da segurança')
            return
        lines = [f'Servidor: **{interaction.guild.name}** (`{interaction.guild.id}`) • versão `{VERSION}`']
        if 'antinuke' not in settings:
            lines.append('**Proteção administrativa:** indisponível; confira migration 009.')
        from protection.common.log_channels import CATEGORIES as LOG_CATEGORIES
        routes = settings['cargos'].get('log_channels', {})
        lines.append('**Canais de logs:** ' + ' • '.join(f'{label}: <#{routes[key]}>' if key in routes
            else f'{label}: geral' for key, label in LOG_CATEGORIES.items()))
        for area, value in settings.items():
            issues = await self.configuration.diagnose(interaction.guild, area, value)
            lines.append(f'**{LABELS[area]}:** {mode_label(value, issues=issues)}')
            lines.extend(f'• {issue}' for issue in issues)
        anti, auto = cogs['antiraid'], cogs['mensagens']
        state = await anti.repo.state(interaction.guild.id)
        lines.append(f'Incidente: {state["incident_id"] or "nenhum"} • nível {state["level"]}')
        lines.append(f'Filas da instância: mensagens {auto.queue.qsize()}/{auto.queue.maxsize} • punições {auto.action_queue.qsize()}/{auto.action_queue.maxsize} • AntiRaid {anti.queue.qsize()}/{anti.queue.maxsize}')
        lines.append('Urgência: ' + ' • '.join(f'{lane} {queue.qsize()}/{queue.maxsize}' for lane, queue in anti.urgent.queues.items()))
        cleaner = auto.cleaner
        lines.append(f'Limpeza: {len(cleaner.futures) + cleaner.deferred_count}/{cleaner.capacity} pendências')
        from protection.common.runtime import structural_owner
        administrator = await structural_owner(self.bot, interaction.guild.id)
        lines.append(f'Ações administrativas: {"AntiNuke" if administrator == "antinuke" else "AntiRaid (fallback)" if administrator == "antiraid" else "Security (fallback)"}')
        automatic = 'suspenso: AntiNuke protege a estrutura' if administrator == 'antinuke' else 'autorizado' if settings['antiraid']['recovery_enabled'] else 'não autorizado'
        lines.append(f'Reset automático pelo template: {automatic}. Backup real: /seguranca recuperacao origem:backup.')
        if anti.recovery.ready:
            job = await anti.recovery.repo.latest(interaction.guild.id)
            if job:
                lines.append(f'Reconstrução #{job["id"]}: {job["status"]} • {job["error"] or "sem falha registrada"}')
        await respond(interaction, '\n'.join(lines), title='Estado da proteção')

    @app_commands.command(name='modo', description='Escolher desligado, somente observar ou proteger; não autoriza reset')
    @app_commands.choices(modo=options([('desligado', 'Desligado'), ('observar', 'Somente observar'), ('proteger', 'Proteger')]),
                          area=options([('todos', 'Todos os módulos disponíveis'), ('mensagens', 'Mensagens'), ('antiraid', 'AntiRaid: entradas e spam coordenado'), ('antinuke', 'AntiNuke: ataques administrativos'), ('cargos', 'Cargos protegidos')]))
    async def mode(self, interaction: discord.Interaction, modo: str, area: str = 'todos'):
        async def apply(source):
            await self.configuration.set_mode(source.guild, source.user, modo, area)
            area_label={'todos':'todas as proteções','administracao':'proteção administrativa e cargos','antinuke':'proteção administrativa','cargos':'cargos protegidos','mensagens':'mensagens','antiraid':'entradas e ataques coordenados'}[area]
            await respond(source, f'Modo salvo: {modo} • {area_label}.\nA alteração não inicia recuperação. Consulte /seguranca status.')
        nuke = self.configuration.optional().get('antinuke')
        if nuke and area in {'todos', 'antinuke', 'administracao'}:
            await nuke.access(interaction, change=True)
            from cogs.ui.security.administration import Confirm
            await interaction.followup.send(f'Confirmar modo **{modo}** em **{area}**? '
                'A validação administrativa participa desta alteração. Emergências pendentes continuam exigindo revisão.',
                view=Confirm(nuke, interaction.user.id, apply), ephemeral=True)
            return
        await apply(interaction)

    @app_commands.command(name='historico', description='Consultar registros de segurança, mensagens ou incidentes de raid')
    @app_commands.choices(origem=options([('todos', 'Todos os registros'), ('mensagens', 'Infrações de mensagens'), ('antiraid', 'Entradas e spam coordenado'), ('antinuke', 'Ataques administrativos'), ('cargos', 'Cargos protegidos e timeouts abusivos')]))
    async def history(self, interaction: discord.Interaction, origem: str = 'todos', membro: discord.Member | None = None):
        if origem == 'antinuke':
            nuke = self.bot.get_cog('AntiNuke')
            if nuke is None:
                raise SecurityError('AntiNuke indisponível.')
            await nuke.access(interaction)
            await nuke.history.callback(nuke, interaction, member=membro)
            return
        if origem == 'mensagens':
            if membro is None:
                raise SecurityError('Selecione um membro para consultar e reverter infrações de mensagens.')
            auto = self.bot.get_cog('Automod')
            from cogs.automod import authorize
            if await authorize(auto, interaction):
                await auto.history.callback(auto, interaction, membro)
            return
        if origem == 'antiraid':
            anti = await self.anti_access(interaction, read_only=True)
            await anti.history.callback(anti, interaction)
            return
        owner(interaction.guild, interaction.user.id)
        rows = await self.configuration.history(interaction.guild.id, user_id=membro.id if membro else None,
                                                source=origem)
        from antiraid.repository import decoded
        from security.presentation import ACTIONS
        from automod.service import ACTIONS as MESSAGE_ACTIONS
        lines = []
        for row in rows:
            details = decoded(row['details']) or {}
            correlation_id = details.get('correlation_id')
            label = MESSAGE_ACTIONS.get(row['action'], row['action']) if row['source'] == 'mensagens' else ACTIONS.get(row['action'], row['action'])
            if row['action'] == 'antinuke_event':
                label = details.get('title', 'AntiNuke • evento')
            lines.append(f'{row["source"]} #{row["id"]} • {label} • {discord.utils.format_dt(row["created_at"])}'
                         + (f' • grupo {correlation_id[:8]}' if correlation_id else ''))
        await respond(interaction, '\n'.join(lines) or 'Nenhum registro encontrado.')

    @app_commands.command(name='emergencia', description='Aplicar ou encerrar lockdown; confira o resultado no status')
    @app_commands.choices(acao=options([('conter', 'Aplicar lockdown'), ('encerrar', 'Encerrar solicitação de lockdown')]),
        origem=options([('antiraid', 'Entradas e ataques coordenados'), ('antinuke', 'Proteção administrativa')]))
    async def emergency(self, interaction: discord.Interaction, acao: str, origem: str | None = None):
        if acao not in {'conter', 'encerrar'}:
            raise SecurityError('Ação de emergência inválida.')
        from protection.common.lockdown import claims
        from protection.common.runtime import structural_owner
        if origem is None and acao == 'encerrar':
            owners = {row['source'] for row in await claims(interaction.guild.id)}
            if len(owners) > 1:
                raise SecurityError('AntiRaid e AntiNuke mantêm solicitações próprias. Revise primeiro origem:antinuke e depois origem:antiraid; uma proteção não libera a outra.')
            origem = next(iter(owners), 'antiraid')
        if origem is None:
            origem = 'antinuke' if await structural_owner(self.bot, interaction.guild.id) == 'antinuke' else 'antiraid'
        if origem == 'antinuke':
            nuke = self.bot.get_cog('AntiNuke')
            if nuke is None:
                raise SecurityError('AntiNuke indisponível.')
            await nuke.access(interaction, change=True)
            callback = nuke.lockdown if acao == 'conter' else nuke.unlock
            await callback(interaction)
            return
        anti = await self.anti_access(interaction)
        callback = anti.lockdown if acao == 'conter' else anti.unlock
        await callback.callback(anti, interaction)

    @app_commands.command(name='recuperacao', description='Central de recuperação: backup real ou reset pelo template')
    @app_commands.choices(acao=options([('preview', 'Prévia sem alterações'), ('status', 'Estado'), ('retry', 'Retomar'),
        ('cancel', 'Cancelar próximas etapas'), ('iniciar', 'Reconstruir agora pelo template (reset)'),
        ('backups', 'Listar backups reais'), ('criar_backup', 'Criar backup real agora'),
        ('autorizar', 'Autorizar reset automático após raid estrutural'), ('desautorizar', 'Desautorizar reset automático')]),
        origem=options([('backup', 'Backup real: restaurar estrutura salva'), ('template', 'Template: reset completo e perda de mensagens')]))
    @app_commands.describe(confirmar='Autorizar permite apagar canais e mensagens para reconstruir o template')
    async def recovery(self, interaction: discord.Interaction, acao: str = 'status', confirmar: bool = False,
                       origem: str | None = None, backup: int | None = None,
                       limpar_invasor: bool = False, permissoes_perigosas: bool = False):
        template_only = acao in {'autorizar', 'desautorizar', 'iniciar'}
        if acao in {'backups', 'criar_backup'} and origem == 'template':
            raise SecurityError('Listar backups pertence à recuperação por cópia real. Use acao:backups sem origem:template.')
        if template_only and origem == 'backup':
            raise SecurityError('Essa ação pertence ao reset por template. Para backup real, escolha acao:preview e informe backup:ID; a execução usa botão de confirmação.')
        if origem == 'backup' or acao in {'backups', 'criar_backup'}:
            nuke = self.bot.get_cog('AntiNuke')
            if nuke is None:
                raise SecurityError('Backups reais indisponíveis. Confira o AntiNuke e a migration 009.')
            await nuke.access(interaction)
            if acao in {'backups', 'criar_backup'}:
                await nuke.backup(interaction, create=acao == 'criar_backup')
            else:
                await nuke.restore(interaction, action=acao, backup_id=backup,
                    cleanup=limpar_invasor, allow_dangerous=permissoes_perigosas)
            return
        if origem is None and not template_only:
            if acao == 'status':
                await respond(interaction, '**Backup real:** restaura uma cópia salva, preservando recursos extras legítimos. '
                    'Use origem:backup; liste IDs com acao:backups.\n'
                    '**Template:** substitui canais e cargos comuns e apaga suas mensagens. Use origem:template.\n'
                    'Escolha a origem para consultar o trabalho, abrir a prévia, retomar ou cancelar.')
                return
            raise SecurityError('Escolha origem:backup para restaurar uma cópia salva ou origem:template para o reset completo.')
        anti = await self.anti_access(interaction, read_only=True)
        if acao == 'iniciar':
            owner(interaction.guild, interaction.user.id)
            if not confirmar:
                raise SecurityError('Confira a prévia. Para reconstruir agora, repita com confirmar:True. O reset substitui canais e cargos comuns e apaga mensagens.')
            if not anti.recovery.ready:
                raise SecurityError('Confira as migrations 006, 008 e 009 antes de iniciar a reconstrução.')
            from protection.common.lockdown import claims
            async with anti.service.locks[interaction.guild.id % 64]:
                async with anti.repo.guard(interaction.guild.id):
                    if await claims(interaction.guild.id):
                        raise SecurityError('Revise e encerre os lockdowns pendentes antes da reconstrução manual.')
                    settings = await anti.repo.settings(interaction.guild.id)
                    state = await anti.repo.state(interaction.guild.id)
                    if state['level'] >= 2:
                        raise SecurityError('Encerre o lockdown antes de reconstruir manualmente.')
                    attackers = []
                    nuke = self.bot.get_cog('AntiNuke')
                    if nuke and nuke.ready:
                        rows = await nuke.repo.db.fetch('SELECT DISTINCT actor_id FROM antinuke_incidents WHERE guild_id=$1 AND NOT observed LIMIT 1001', interaction.guild.id)
                        if len(rows)>1000:
                            raise SecurityError('Revise o histórico de atacantes antes da reconstrução.')
                        attackers = [row['actor_id'] for row in rows]
                        if attackers:
                            await anti.recovery.contained(interaction.guild, attackers)
                    await anti.recovery.plan(interaction.guild, settings, attackers, members=False)
                    number = await anti.recovery.repo.manual(interaction.guild.id, anti.recovery.template, interaction.user.id, attackers)
            await anti.service.notify(interaction.guild, settings, 'Recuperação • reconstrução manual confirmada',
                f'Trabalho #{number} autorizado por `{interaction.user.id}`. Os recursos operacionais serão criados automaticamente.')
            await respond(interaction, f'Reconstrução #{number} agendada. O canal de registros será criado automaticamente. Acompanhe /seguranca recuperacao acao:status.')
            return
        if acao in {'autorizar', 'desautorizar'}:
            owner(interaction.guild, interaction.user.id)
            if acao == 'autorizar':
                if not confirmar:
                    raise SecurityError('Faça a prévia. Para autorizar o reset, repita com confirmar: True. Mensagens apagadas não são recuperáveis.')
                settings = await anti.repo.settings(interaction.guild.id)
                await anti.recovery.plan(interaction.guild, settings, [], members=False)
            await self.configuration.update(interaction.guild, interaction.user,
                {'antiraid': {'recovery_enabled': acao == 'autorizar'}})
            await respond(interaction, 'Reset automático autorizado para incidentes elegíveis.' if acao == 'autorizar' else 'Reset automático desautorizado.')
            return
        if acao == 'status' and anti.recovery.ready:
            job = await anti.recovery.repo.latest(interaction.guild.id)
            if job:
                if job.get('kind','template') == 'snapshot':
                    await respond(interaction,f'Restauração por backup #{job["id"]}: {job["status"]}. Use /seguranca recuperacao origem:backup para detalhes, retomada ou cancelamento.')
                    return
                labels = {'waiting': 'Aguardando contenção e estabilidade', 'running': 'Reconstruindo',
                          'paused': 'Pausada para revisão', 'completed': 'Concluída', 'cancelled': 'Cancelada'}
                progress = await anti.recovery.repo.progress(job['id'])
                await respond(interaction, f'Reconstrução #{job["id"]}: {labels.get(job["status"], job["status"])}\n'
                    f'Cargos criados: {progress["roles"]} • canais criados: {progress["channels"]}\n'
                    f'Exclusões concluídas: {progress["deleted"]} • etapas pendentes: {progress["pending"]} • falhas: {progress["failed"]}\n'
                    f'{job["error"] or "Sem falha registrada."}')
                return
        await anti.recovery_panel.callback(anti, interaction, acao)

    @app_commands.command(name='filtro', description='Importar palavras proibidas de arquivo ou abrir filtros e exceções')
    async def filter(self, interaction: discord.Interaction, arquivo: discord.Attachment | None = None):
        owner(interaction.guild, interaction.user.id)
        self.configuration.require_ready()
        auto = self.bot.get_cog('Automod')
        if arquivo is not None:
            await auto.filter_panel.callback(auto, interaction, arquivo)
        else:
            from cogs.ui.security.lists import FilterPanel
            settings = await self.configuration.read(interaction.guild.id)
            await interaction.followup.send('Filtros e exceções de links.', ephemeral=True,
                view=FilterPanel(self, interaction.user.id, settings['mensagens']))

    @app_commands.command(name='teste', description='Simular mensagens ou detecção de raid sem punir ou registrar infrações')
    @app_commands.choices(area=options([('mensagens', 'Mensagem'), ('antiraid', 'Detecção de raid')]))
    async def test(self, interaction: discord.Interaction, area: str, texto: app_commands.Range[str, 1, 2000] | None = None):
        if area == 'antiraid':
            anti = await self.anti_access(interaction, read_only=True)
            await anti.test.callback(anti, interaction)
        else:
            owner(interaction.guild, interaction.user.id)
            if texto is None:
                raise SecurityError('Informe o texto para simular uma mensagem.')
            auto = self.bot.get_cog('Automod')
            await auto.test.callback(auto, interaction, texto)


async def setup(bot):
    await bot.add_cog(Seguranca(bot))
    for name in ('painel', 'automod', 'antiraid', 'antinuke'):
        bot.tree.remove_command(name)
    group = bot.tree.get_command('seguranca')
    # Settings and member actions remain callable by the private console.
    visible = {'painel', 'status', 'historico', 'emergencia', 'recuperacao', 'filtro', 'bypass'}
    for command in list(group.commands):
        if command.name not in visible:
            group.remove_command(command.name)
