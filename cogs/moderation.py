import asyncio
import json
import logging

import discord
from discord import app_commands
from discord.ext import commands, tasks

from moderation.repository import ModerationRepository
from moderation.rules import LABELS, STATUSES, authorized, duration, validate
from moderation.service import ModerationService, case_embed
from protection.common.interactions import acknowledge, respond
from security.policy import SecurityError, is_security_owner, snowflake

log = logging.getLogger('legacianna.moderation')


def config_embed(settings):
    card = discord.Embed(title='Legacianna • central de moderação', color=0xe7b640,
        description='Defina quem pode banir e quem pode aplicar timeout. Proprietários do Security mantêm acesso.')
    channel_id = settings['log_channel_id']
    card.add_field(name='Canal privado de registros', value=f'<#{channel_id}>' if channel_id else 'Não configurado', inline=False)
    removal_channel = settings.get('timeout_removal_channel_id')
    card.add_field(name='Remoções de timeout', value=f'<#{removal_channel}>' if removal_channel else 'Usando o canal de registros; selecione outro abaixo.', inline=False)
    for kind, label in (('ban', 'Banir e desbanir'), ('mute', 'Mutar e desmutar')):
        roles = ' '.join(f'<@&{role_id}>' for role_id in settings[f'{kind}_roles']) or 'Nenhum cargo'
        users = ' '.join(f'<@{user_id}>' for user_id in settings[f'{kind}_users']) or 'Nenhum usuário adicional'
        card.add_field(name=label, value=f'{roles}\n{users}', inline=False)
    card.add_field(name='Provas obrigatórias', value='Sim' if settings['require_evidence'] else 'Não')
    card.add_field(name='Aviso por DM', value='Sim' if settings['notify_dm'] else 'Não')
    card.set_footer(text='Mute usa o timeout nativo do Discord • até 28 dias')
    return card


async def save_settings(cog, interaction, changes):
    if not is_security_owner(interaction.guild, interaction.user.id):
        raise SecurityError('Somente proprietários do Security podem configurar a moderação.')
    changes = validate(changes)
    settings = {**await cog.repo.settings(interaction.guild.id, fresh=True), **changes}
    channel = cog.service.log_channel(interaction.guild, settings)
    if settings.get('timeout_removal_channel_id'):
        if settings['timeout_removal_channel_id'] == settings['log_channel_id']:
            raise SecurityError('Escolha um canal de remoções de timeout diferente do arquivo de provas.')
        cog.service.log_channel(interaction.guild, settings, 'untimeout')
    for kind in ('ban', 'mute'):
        for role_id in settings[f'{kind}_roles']:
            role = interaction.guild.get_role(role_id)
            if role is None or role.is_default():
                raise SecurityError('Escolha cargos existentes; @everyone não pode autorizar punições.')
    await cog.repo.update(interaction.guild.id, changes)
    try:
        card = config_embed(settings)
        card.description = f'Configuração alterada por <@{interaction.user.id}> (`{interaction.user.id}`).'
        await channel.send(embed=card, allowed_mentions=discord.AllowedMentions.none())
    except discord.HTTPException:
        log.exception('moderation_configuration_log_failed guild=%s', interaction.guild.id)
    return settings


class ConfigModal(discord.ui.Modal, title='Moderação • permissões e opções'):
    def __init__(self, panel, settings):
        super().__init__(timeout=300)
        self.panel = panel
        text = json.dumps(settings, ensure_ascii=False, indent=2)
        self.value = discord.ui.TextInput(label='Configuração JSON', style=discord.TextStyle.paragraph,
            default=text if len(text) <= 4000 else '{}', max_length=4000,
            placeholder='Altere cargos, usuários, provas obrigatórias e aviso por DM.')
        self.add_item(self.value)

    async def on_submit(self, interaction):
        if not await self.panel.interaction_check(interaction) or not await acknowledge(interaction):
            return
        try:
            await save_settings(self.panel.cog, interaction, json.loads(self.value.value))
            await respond(interaction, 'Configuração salva. Reabra /moderacao configurar para atualizar o painel.')
        except (SecurityError, ValueError, TypeError) as error:
            await respond(interaction, str(error) if isinstance(error, SecurityError) else 'JSON inválido.', error=True)

    async def on_error(self, interaction, error):
        await self.panel.cog.cog_app_command_error(interaction, error)


class PermissionSelect(discord.ui.RoleSelect):
    def __init__(self, panel, kind, row):
        self.panel, self.kind = panel, kind
        super().__init__(placeholder='Cargos que podem banir' if kind == 'ban' else 'Cargos que podem mutar',
            min_values=0, max_values=25, row=row)

    async def callback(self, interaction):
        await interaction.response.defer()
        try:
            settings = await save_settings(self.panel.cog, interaction, {f'{self.kind}_roles': [role.id for role in self.values]})
            await interaction.edit_original_response(embed=config_embed(settings), view=self.panel)
        except SecurityError as error:
            await respond(interaction, str(error), error=True)


class LogChannelSelect(discord.ui.ChannelSelect):
    def __init__(self, panel, *, removals=False):
        self.panel = panel
        self.key = 'timeout_removal_channel_id' if removals else 'log_channel_id'
        super().__init__(placeholder='Canal privado de remoção de timeout' if removals else 'Arquivo privado de logs e provas',
            channel_types=[discord.ChannelType.text], row=1 if removals else 0)

    async def callback(self, interaction):
        await interaction.response.defer()
        try:
            settings = await save_settings(self.panel.cog, interaction, {self.key: self.values[0].id})
            await interaction.edit_original_response(embed=config_embed(settings), view=self.panel)
        except SecurityError as error:
            await respond(interaction, str(error), error=True)


class ConfigView(discord.ui.View):
    def __init__(self, cog, owner_id):
        super().__init__(timeout=300)
        self.cog, self.owner_id = cog, owner_id
        self.add_item(LogChannelSelect(self))
        self.add_item(LogChannelSelect(self, removals=True))
        self.add_item(PermissionSelect(self, 'ban', 2))
        self.add_item(PermissionSelect(self, 'mute', 3))

    async def interaction_check(self, interaction):
        if interaction.user.id == self.owner_id and is_security_owner(interaction.guild, interaction.user.id):
            return True
        await respond(interaction, 'Somente o proprietário que abriu este painel pode alterá-lo.', error=True)
        return False

    async def on_error(self, interaction, error, item):
        await self.cog.cog_app_command_error(interaction, error)

    @discord.ui.button(label='Editar opções e usuários', style=discord.ButtonStyle.primary, row=4)
    async def edit(self, interaction, button):
        await interaction.response.send_modal(ConfigModal(self, await self.cog.repo.settings(interaction.guild.id)))


class Moderation(commands.Cog):
    moderation = app_commands.Group(name='moderacao', description='Provas, histórico e configurações de moderação', guild_only=True)

    def __init__(self, bot):
        self.bot = bot
        self.repo = ModerationRepository()
        self.service = ModerationService(bot, self.repo)
        self.ready = False
        self.audit_queue = asyncio.Queue(maxsize=500)
        self.audit_task = None

    async def cog_load(self):
        try:
            self.ready = await self.repo.verify()
        except Exception:
            log.exception('moderation_schema_check_failed')
        if self.ready:
            self.audit_task = asyncio.create_task(self.audit_worker())
            self.maintenance.start()
        else:
            log.warning('moderation_schema_pending module_disabled=true migration=013')

    async def cog_unload(self):
        self.ready = False
        self.maintenance.cancel()
        if self.audit_task:
            self.audit_task.cancel()
            await asyncio.gather(self.audit_task, return_exceptions=True)

    async def interaction_check(self, interaction):
        if not interaction.guild or not self.ready:
            await respond(interaction, 'Execute migrations/013_manual_moderation.sql e reinicie o bot.', error=True)
            return False
        return True

    async def cog_app_command_error(self, interaction, error):
        error = getattr(error, 'original', error)
        log.warning('moderation_command_failed type=%s', type(error).__name__)
        text = str(error) if isinstance(error, SecurityError) else 'Operação incompleta. Consulte o histórico antes de repetir; confira banco, permissões e hierarquia.'
        await respond(interaction, text, error=True)

    async def run_action(self, interaction, target_id, action, reason, proofs=(), message=None, delta=None):
        if not await acknowledge(interaction):
            return
        case = await self.service.execute(interaction.guild, interaction.user.id, target_id, action, reason,
            f'interaction:{interaction.id}', proofs, message, delta)
        await respond(interaction, f'Caso **#{case["id"]}** • {LABELS[action]}\n**{STATUSES[case["status"]]}**',
            error=case['status'] in {'failed', 'uncertain'})

    @moderation.command(name='configurar', description='Configurar cargos autorizados, usuários, logs e provas')
    async def configure(self, interaction: discord.Interaction):
        if not is_security_owner(interaction.guild, interaction.user.id):
            raise SecurityError('Somente proprietários do Security podem configurar a moderação.')
        if not await acknowledge(interaction):
            return
        settings = await self.repo.settings(interaction.guild.id)
        await interaction.followup.send(embed=config_embed(settings), view=ConfigView(self, interaction.user.id),
            ephemeral=True, allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='banir', description='Banir um membro, preservando motivo e provas antes da ação')
    @app_commands.guild_only()
    async def ban(self, interaction: discord.Interaction, membro: discord.Member, motivo: str,
                  prova: discord.Attachment = None, prova2: discord.Attachment = None, prova3: discord.Attachment = None, mensagem: str = None):
        await self.run_action(interaction, membro.id, 'ban', motivo, (prova, prova2, prova3), mensagem)

    @app_commands.command(name='mutar', description='Aplicar timeout de 1 minuto a 28 dias com provas')
    @app_commands.guild_only()
    @app_commands.describe(duracao='Exemplos: 10m, 2h ou 7d', mensagem='Link de uma mensagem deste servidor para preservar como prova')
    async def mute(self, interaction: discord.Interaction, membro: discord.Member, duracao: str, motivo: str,
                   prova: discord.Attachment = None, prova2: discord.Attachment = None, prova3: discord.Attachment = None, mensagem: str = None):
        await self.run_action(interaction, membro.id, 'timeout', motivo, (prova, prova2, prova3), mensagem, duration(duracao))

    @moderation.command(name='desmutar', description='Remover o timeout de um membro e registrar o motivo')
    async def unmute(self, interaction: discord.Interaction, membro: discord.Member, motivo: str):
        await self.run_action(interaction, membro.id, 'untimeout', motivo)

    @app_commands.command(name='desbanir', description='Remover um banimento pelo ID do usuário')
    @app_commands.guild_only()
    async def unban(self, interaction: discord.Interaction, membro_id: str, motivo: str):
        await self.run_action(interaction, self.user_id(membro_id), 'unban', motivo)

    @moderation.command(name='provas', description='Anexar novas provas a um caso existente')
    async def proofs(self, interaction: discord.Interaction, caso: app_commands.Range[int, 1],
                     prova: discord.Attachment = None, prova2: discord.Attachment = None, prova3: discord.Attachment = None, mensagem: str = None):
        if not await acknowledge(interaction):
            return
        await self.service.add_proofs(interaction.guild, interaction.user.id, caso, f'proof:{interaction.id}',
            (prova, prova2, prova3), mensagem)
        await respond(interaction, f'Provas adicionadas ao caso **#{caso}** e preservadas no canal privado de registros.')

    @moderation.command(name='caso', description='Consultar um caso e os registros de provas')
    async def case(self, interaction: discord.Interaction, numero: app_commands.Range[int, 1]):
        if not await acknowledge(interaction):
            return
        case = await self.repo.get(interaction.guild.id, numero)
        if case is None:
            raise SecurityError('Caso não encontrado neste servidor.')
        await self.service.access(interaction.guild, interaction.user.id, case['action'])
        await interaction.followup.send(embed=case_embed(case), ephemeral=True, allowed_mentions=discord.AllowedMentions.none())

    @staticmethod
    def user_id(value):
        try:
            return snowflake(int(value))
        except ValueError:
            raise SecurityError('Informe o ID numérico do usuário.') from None

    @moderation.command(name='historico', description='Consultar os dez casos mais recentes de um usuário pelo ID')
    async def history(self, interaction: discord.Interaction, membro_id: str):
        if not await acknowledge(interaction):
            return
        target_id = self.user_id(membro_id)
        settings = await self.repo.settings(interaction.guild.id, fresh=True)
        actor = await interaction.guild.fetch_member(interaction.user.id)
        if not any(authorized(interaction.guild, actor, action, settings) for action in ('ban', 'timeout')):
            raise SecurityError('Você não tem acesso ao histórico de moderação.')
        cases = await self.repo.history(interaction.guild.id, target_id)
        lines = [f'**#{case["id"]}** • {LABELS[case["action"]]} • {STATUSES[case["status"]]}\n{discord.utils.escape_mentions(case["reason"])[:150]}'
            for case in cases if authorized(interaction.guild, actor, case['action'], settings)]
        card = discord.Embed(title=f'Histórico • {target_id}', description='\n\n'.join(lines) or 'Nenhum caso acessível registrado.', color=0xe7b640)
        await interaction.followup.send(embed=card, ephemeral=True, allowed_mentions=discord.AllowedMentions.none())

    @commands.Cog.listener()
    async def on_audit_log_entry_create(self, entry):
        if not self.ready or entry.action not in {discord.AuditLogAction.ban, discord.AuditLogAction.unban, discord.AuditLogAction.member_update}:
            return
        try:
            self.audit_queue.put_nowait(entry)
        except asyncio.QueueFull:
            log.error('moderation_audit_queue_full guild=%s audit=%s', entry.guild.id, entry.id)

    async def audit_worker(self):
        while True:
            entry = await self.audit_queue.get()
            try:
                await self.service.audit(entry)
            except Exception:
                log.exception('moderation_audit_failed guild=%s audit=%s', entry.guild.id, entry.id)
            finally:
                self.audit_queue.task_done()

    @tasks.loop(seconds=60)
    async def maintenance(self):
        try:
            for case in await self.repo.pending_logs():
                guild = self.bot.get_guild(case['guild_id'])
                if guild:
                    await self.service.sync_log(guild, case)
        except Exception:
            log.exception('moderation_log_retry_failed')

    @maintenance.before_loop
    async def before_maintenance(self):
        await self.bot.wait_until_ready()


async def setup(bot):
    await bot.add_cog(Moderation(bot))
