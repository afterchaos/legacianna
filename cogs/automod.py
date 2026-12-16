from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from time import monotonic

import discord
from discord import app_commands
from discord.ext import commands

from automod.repository import AutomodRepository
from protection.common.cleanup import MessageCleaner
from protection.common.runtime import cleaner_for, accepts_automod
from automod.rules import DEFAULTS, LIMITS, validate_settings
from automod.service import AutomodService, private_log_channel, ACTIONS, CATEGORIES, SEVERITIES
from cogs.security import acknowledge, respond
from security.policy import is_security_owner, is_moderation_exempt

log = logging.getLogger('legacianna.automod')
SECTIONS = {
    'config': ['observe', 'ai_enabled', 'log_channel_id', *(key for key in LIMITS if key != 'link_count')],
    'filter': ['words'], 'links': ['domains', 'invites'],
    'exceptions': ['channels', 'roles', 'users'],
}


async def authorize(cog, interaction):
    if not interaction.guild or not (is_security_owner(interaction.guild, interaction.user.id) or
                                     interaction.user.guild_permissions.administrator):
        await respond(interaction, 'Somente administradores e proprietários do Security podem usar este painel.', error=True)
        return False
    if not cog.ready:
        await respond(interaction, 'Módulo indisponível. Execute migrations/004_automod.sql e reinicie o bot.', error=True)
        return False
    return True


class SettingsModal(discord.ui.Modal, title='Legacy Security • configuração'):
    def __init__(self, cog, section, settings):
        super().__init__(timeout=300)
        self.cog, self.section = cog, section
        initial = json.dumps({key: settings[key] for key in SECTIONS[section]}, ensure_ascii=False, indent=2)
        large = len(initial) > 4000
        self.value = discord.ui.TextInput(label='Configuração JSON', style=discord.TextStyle.paragraph,
            default='{}' if large else initial,
            placeholder='Lista extensa: use /seguranca filtro arquivo. {} mantém a lista; {"words": []} limpa.' if large else None,
            max_length=4000)
        self.add_item(self.value)

    async def on_submit(self, interaction):
        if not await acknowledge(interaction) or not await authorize(self.cog, interaction):
            return
        try:
            changes = json.loads(self.value.value)
            if not isinstance(changes, dict) or set(changes) - set(SECTIONS[self.section]):
                raise ValueError('Altere somente as opções desta seção.')
            validate_settings(changes)
            if 'log_channel_id' in changes and changes['log_channel_id'] is not None:
                channel = interaction.guild.get_channel(changes['log_channel_id'])
                if not private_log_channel(interaction.guild, channel):
                    raise ValueError('Escolha um canal de texto privado com acesso de leitura, envio e embeds para o bot.')
            current = await self.cog.repo.settings(interaction.guild.id)
            if current['enabled'] and changes.get('log_channel_id', current['log_channel_id']) is None:
                raise ValueError('Desative a moderação antes de remover o canal de registros.')
            await self.cog.repo.update(interaction.guild.id, changes)
            await respond(interaction, 'Configuração salva. Use /seguranca painel para conferir.')
        except (ValueError, TypeError, UnicodeError):
            await respond(interaction, 'JSON inválido ou valores fora dos limites. Consulte docs/AUTOMOD.md.', error=True)
        except Exception:
            await respond(interaction, 'Não foi possível salvar. Verifique a conexão com o banco.', error=True)


class SectionSelect(discord.ui.Select):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Escolha uma seção', options=[
            discord.SelectOption(label=label, value=key) for key, label in
            [('config', 'Limites e funcionamento'), ('filter', 'Palavras proibidas'),
             ('links', 'Domínios e convites'), ('exceptions', 'Exceções ao bloqueio de links')]])

    async def callback(self, interaction):
        self.panel.section = self.values[0]
        await interaction.response.edit_message(content=f'Seção: {self.panel.section}. Clique em Editar configuração.')


class SettingsPanel(discord.ui.View):
    def __init__(self, cog, owner_id, section='config'):
        super().__init__(timeout=300)
        self.cog, self.owner_id, self.section = cog, owner_id, section
        self.add_item(SectionSelect(self))

    async def interaction_check(self, interaction):
        if interaction.user.id != self.owner_id:
            await respond(interaction, 'Abra seu próprio /seguranca painel.', error=True)
            return False
        return await authorize(self.cog, interaction)

    @discord.ui.button(label='Editar configuração', style=discord.ButtonStyle.primary)
    async def edit_settings(self, interaction, button):
        try:
            settings = await self.cog.repo.settings(interaction.guild.id)
            await interaction.response.send_modal(SettingsModal(self.cog, self.section, settings))
        except Exception:
            await respond(interaction, 'Não foi possível abrir. Tente novamente.', error=True)

    @discord.ui.button(label='Alternar observação', style=discord.ButtonStyle.secondary)
    async def observe(self, interaction, button):
        await acknowledge(interaction)
        settings = await self.cog.repo.settings(interaction.guild.id)
        await self.cog.repo.update(interaction.guild.id, {'observe': not settings['observe']})
        await respond(interaction, 'Observação ativada: somente registros.' if not settings['observe'] else 'Observação desativada: punições habilitadas quando o módulo estiver ativo.')


class ReverseSelect(discord.ui.Select):
    def __init__(self, panel, rows):
        self.panel = panel
        super().__init__(placeholder='Reverter uma ocorrência', options=[discord.SelectOption(
            label=f'#{row["id"]} • {row["category"]}', value=str(row['id'])) for row in rows if not row['reverted_at']])

    async def callback(self, interaction):
        await acknowledge(interaction)
        try:
            text = await self.panel.cog.service.reverse(interaction.guild, interaction.user.id, int(self.values[0]))
            await respond(interaction, text)
        except ValueError as error:
            await respond(interaction, str(error), error=True)
        except Exception:
            await respond(interaction, 'Reversão não concluída. Verifique banco, hierarquia e permissões.', error=True)


class HistoryPanel(discord.ui.View):
    def __init__(self, cog, owner_id, rows):
        super().__init__(timeout=300)
        self.cog, self.owner_id = cog, owner_id
        if any(not row['reverted_at'] for row in rows):
            self.add_item(ReverseSelect(self, rows))

    async def interaction_check(self, interaction):
        if interaction.user.id != self.owner_id:
            await respond(interaction, 'Abra seu próprio /seguranca historico origem:mensagens.', error=True)
            return False
        return await authorize(self.cog, interaction)


@app_commands.guild_only()
class Automod(commands.GroupCog, group_name='automod', group_description='Moderação de mensagens • Legacy Security'):
    def __init__(self, bot):
        self.bot = bot
        self.repo = AutomodRepository()
        self.service = AutomodService(bot, self.repo)
        self.ready = False
        self.queue = asyncio.Queue(maxsize=2000)
        self.action_queue = asyncio.Queue(maxsize=500)
        self.cleaner = cleaner_for(bot) or MessageCleaner()
        self.owns_cleaner = getattr(bot, 'protection_runtime', None) is None
        self.service.cleaner = self.cleaner
        self.service.dispatch_action = self.dispatch_action
        self.workers = []
        self.next_overflow_notice = 0

    async def cog_load(self):
        try:
            self.ready = await self.repo.verify()
        except Exception:
            self.ready = False
        if not self.ready:
            log.warning('automod_schema_pending module_disabled=true migration=004')
        self.workers = [*(asyncio.create_task(self.worker()) for _ in range(4)),
            *(asyncio.create_task(self.action_worker()) for _ in range(4)),
            *(asyncio.create_task(self.cleaner.worker()) for _ in range(2) if self.owns_cleaner)]

    async def cog_unload(self):
        if self.owns_cleaner:
            self.cleaner.close()
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)

    async def interaction_check(self, interaction):
        return await authorize(self, interaction)

    async def cog_app_command_error(self, interaction, error):
        log.warning('automod_command_failed type=%s', type(error).__name__)
        await respond(interaction, 'Não foi possível concluir. Verifique o banco e as permissões do bot.', error=True)

    async def worker(self):
        while True:
            message, edited = await self.queue.get()
            try:
                await self.service.process(message, edited=edited)
            except Exception as error:
                log.warning('automod_processing_failed guild=%s type=%s', message.guild.id, type(error).__name__)
            finally:
                self.queue.task_done()

    async def dispatch_action(self, job):
        await self.action_queue.put(job)

    async def action_worker(self):
        while True:
            job = await self.action_queue.get()
            try:
                await self.service.finish_action(job)
            except Exception as error:
                log.warning('automod_action_failed guild=%s incident=%s type=%s', job[0].guild.id, job[3], type(error).__name__)
            finally:
                self.action_queue.task_done()

    def enqueue(self, message, edited=False):
        if message.guild and is_moderation_exempt(message.guild, message.author.id):
            return
        if self.ready and accepts_automod(message):
            if self.service.fast_cleanup(message, edited=edited):
                return
            try:
                self.queue.put_nowait((message, edited))
            except asyncio.QueueFull:
                if monotonic() >= self.next_overflow_notice:
                    log.warning('automod_queue_full guild=%s', message.guild.id)
                    self.next_overflow_notice = monotonic() + 30

    @commands.Cog.listener()
    async def on_message(self, message):
        self.enqueue(message)

    @commands.Cog.listener()
    async def on_raw_message_edit(self, payload):
        if not self.ready or not payload.guild_id or not {'content', 'embeds', 'attachments'}.intersection(payload.data):
            return
        if payload.cached_message:
            message = payload.cached_message
            updated = SimpleNamespace(id=message.id, guild=message.guild, author=message.author,
                channel=message.channel, webhook_id=message.webhook_id, content=payload.data.get('content', message.content), delete=message.delete,
                attachments=[SimpleNamespace(filename=item.get('filename', ''), content_type=item.get('content_type'), url=item.get('url', ''))
                    for item in payload.data['attachments']] if 'attachments' in payload.data else getattr(message, 'attachments', ()),
                embeds=[discord.Embed.from_dict(item) for item in payload.data['embeds']] if 'embeds' in payload.data else getattr(message, 'embeds', ()),
                stickers=getattr(message, 'stickers', ()))
            if updated.content != message.content or {'embeds', 'attachments'}.intersection(payload.data):
                self.enqueue(updated, True)
            return
        settings = await self.repo.settings(payload.guild_id)
        if not settings['enabled']:
            return
        channel = self.bot.get_channel(payload.channel_id)
        if channel:
            try:
                message = await channel.fetch_message(payload.message_id)
                self.enqueue(message, True)
            except discord.HTTPException:
                pass

    async def panel(self, interaction, section):
        await acknowledge(interaction)
        settings = await self.repo.settings(interaction.guild.id)
        summary = {key: settings[key] for key in SECTIONS[section]}
        # Only administrator-supplied configuration, never message evidence.
        text = json.dumps(summary, ensure_ascii=False, indent=2)
        if len(text) > 3200:
            text = (f'{len(settings["words"])} expressões cadastradas. Para substituir a lista extensa, use /seguranca filtro com arquivo JSON.'
                if section == 'filter' else 'Configuração extensa. Abra Editar configuração para consultar.')
        await interaction.followup.send(content=f'Legacy Security • {section}\nAtivo: {settings["enabled"]} • Observação: {settings["observe"]}\n```json\n{text}\n```',
            view=SettingsPanel(self, interaction.user.id, section), ephemeral=True, allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='config', description='Abrir configurações e limites')
    async def config_panel(self, interaction: discord.Interaction):
        await self.panel(interaction, 'config')

    @app_commands.command(name='enable', description='Ativar moderação no modo configurado')
    async def enable(self, interaction: discord.Interaction):
        await acknowledge(interaction)
        settings = await self.repo.settings(interaction.guild.id)
        channel = interaction.guild.get_channel(settings['log_channel_id']) if settings['log_channel_id'] else None
        if not private_log_channel(interaction.guild, channel):
            await respond(interaction, 'Configure um canal de registros privado em /seguranca painel.', error=True)
            return
        me = interaction.guild.me
        if not settings['observe'] and not (me.guild_permissions.manage_messages and me.guild_permissions.moderate_members and me.guild_permissions.manage_roles):
            await respond(interaction, 'O bot precisa de Gerenciar mensagens, Moderar membros e Gerenciar cargos para aplicar punições e conter spam.', error=True)
            return
        await self.repo.update(interaction.guild.id, {'enabled': True})
        await respond(interaction, 'Moderação ativada. ' + ('Modo de observação: somente registros.' if settings['observe'] else 'Exclusões e punições habilitadas.'))

    @app_commands.command(name='disable', description='Desativar a moderação de mensagens')
    async def disable(self, interaction: discord.Interaction):
        await acknowledge(interaction)
        await self.repo.update(interaction.guild.id, {'enabled': False})
        await respond(interaction, 'Moderação desativada.')

    @app_commands.command(name='filter', description='Gerenciar palavras proibidas')
    @app_commands.rename(file='arquivo')
    @app_commands.describe(file='Arquivo JSON ou TXT com {"words": [...]} para substituir a lista (até 500 expressões)')
    async def filter_panel(self, interaction: discord.Interaction, file: discord.Attachment | None = None):
        if file is None:
            await self.panel(interaction, 'filter')
            return
        if not await acknowledge(interaction):
            return
        if file.size > 65536 or not file.filename.lower().endswith(('.json', '.txt')):
            await respond(interaction, 'Envie um arquivo .json ou .txt de até 64 KB contendo {"words": [...]}.', error=True)
            return
        try:
            content = await file.read()
            if len(content) > 65536:
                raise ValueError('Arquivo muito grande.')
            changes = json.loads(content.decode('utf-8-sig'))
            if not isinstance(changes, dict) or set(changes) != {'words'}:
                raise ValueError('O arquivo deve conter somente {"words": [...]}.')
            validate_settings(changes)
            changes['words'] = list(dict.fromkeys(changes['words']))
        except (ValueError, UnicodeError):
            await respond(interaction, 'Arquivo inválido: use JSON UTF-8 com apenas "words", até 500 expressões de 2 a 80 caracteres e 40000 caracteres na lista.', error=True)
            return
        await self.repo.update(interaction.guild.id, changes)
        await respond(interaction, f'{len(changes["words"])} expressões salvas. A lista anterior foi substituída.')

    @app_commands.command(name='links', description='Gerenciar domínios e convites autorizados')
    async def links(self, interaction: discord.Interaction):
        await self.panel(interaction, 'links')

    @app_commands.command(name='exceptions', description='Gerenciar exceções ao bloqueio de links')
    async def exceptions(self, interaction: discord.Interaction):
        await self.panel(interaction, 'exceptions')

    @app_commands.command(name='history', description='Consultar e reverter as últimas dez infrações de um membro')
    async def history(self, interaction: discord.Interaction, member: discord.Member, incident_id: app_commands.Range[int, 1, 2**53-1] | None = None):
        await acknowledge(interaction)
        rows = await self.repo.history(interaction.guild.id, member.id, incident_id)
        text = '\n'.join(f'#{row["id"]} • {CATEGORIES.get(row["category"], "Infração")} • {ACTIONS.get(row["action"], "Revisão necessária")} • {discord.utils.format_dt(row["created_at"])}'
            + (' • anulada' if row['reverted_at'] else '') for row in rows) or 'Nenhuma infração registrada.'
        await interaction.followup.send(text, ephemeral=True, view=HistoryPanel(self, interaction.user.id, rows), allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='test', description='Testar texto sem excluir, punir ou registrar infração')
    async def test(self, interaction: discord.Interaction, text: app_commands.Range[str, 1, 2000]):
        await acknowledge(interaction)
        settings = await self.repo.settings(interaction.guild.id)
        message = SimpleNamespace(content=text, author=interaction.user, channel=interaction.channel, guild=interaction.guild, id=0)
        finding = await self.service.analyze(message, settings, test=True)
        await respond(interaction, f'{finding.reason} • {SEVERITIES[finding.severity]}' + (' • Somente revisão administrativa' if finding.source == 'review' else '') if finding else
            'Nenhuma infração confirmada. Análise contextual pode ser inconclusiva; flood e repetição entre mensagens não são simulados.')


async def setup(bot):
    await bot.add_cog(Automod(bot))
