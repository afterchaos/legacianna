import asyncio
import json
import logging
import re
from types import SimpleNamespace
from time import monotonic

import discord
from discord import app_commands
from discord.ext import commands

from cogs.security import acknowledge, respond
from media_moderation.repository import MediaRepository
from media_moderation.files import collect
from media_moderation.rules import validate
from media_moderation.service import MediaService
from protection.common.runtime import accepts_automod
from protection.common.log_channels import private_log_channel
from security.policy import is_security_owner
from security.audit import embed

log = logging.getLogger('legacianna.media')
SECTIONS = {'config': ['observe', 'ai_enabled', 'log_channel_id', 'unverified', 'daily_limit', 'requests_per_minute',
    'second_minutes', 'third_minutes', 'severe_minutes', 'history_days', 'cache_days'],
    'permissions': ['permissions'], 'filters': ['blocked_categories', 'threshold', 'blocked_extensions', 'allowed_extensions'],
    'exceptions': ['domains'], 'limits': ['max_bytes', 'max_pixels', 'max_seconds', 'frames']}


async def authorize(cog, interaction):
    if not interaction.guild or not is_security_owner(interaction.guild, interaction.user.id):
        await respond(interaction, 'Somente proprietários do Security podem administrar este módulo.', error=True)
        return False
    if not cog.ready:
        await respond(interaction, 'Execute migrations/010_media_moderation.sql após a migration 004 e reinicie o bot.', error=True)
        return False
    return True


class MediaModal(discord.ui.Modal, title='Legacy Security • mídias'):
    def __init__(self, panel, settings):
        super().__init__(timeout=300)
        self.panel = panel
        self.section = panel.section
        initial = json.dumps({k: settings[k] for k in SECTIONS[panel.section]}, ensure_ascii=False, indent=2)
        self.value = discord.ui.TextInput(label='Configuração JSON', style=discord.TextStyle.paragraph,
            default=initial if len(initial) <= 4000 else '{}',
            placeholder='Envie somente as opções que deseja alterar. {} preserva a configuração.', max_length=4000)
        self.add_item(self.value)

    async def on_submit(self, interaction):
        if interaction.user.id != self.panel.owner_id or not await authorize(self.panel.cog, interaction):
            return
        await acknowledge(interaction)
        try:
            changes = json.loads(self.value.value)
            validate(changes)
            if set(changes) - set(SECTIONS[self.section]):
                raise ValueError('Altere somente opções desta seção.')
            settings = await self.panel.cog.repo.settings(interaction.guild.id)
            channel_id = changes.get('log_channel_id', settings['log_channel_id'])
            if channel_id is not None and not private_log_channel(interaction.guild, interaction.guild.get_channel(channel_id)):
                raise ValueError('Selecione um canal privado de registros acessível pelo bot.')
            if settings['enabled'] and channel_id is None:
                raise ValueError('Desative o módulo antes de remover o canal de registros.')
            await self.panel.cog.repo.update(interaction.guild.id, changes)
            await respond(interaction, 'Configuração de mídias salva.')
        except (ValueError, TypeError) as error:
            await respond(interaction, str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError) else 'JSON inválido.', error=True)


class SectionSelect(discord.ui.Select):
    def __init__(self, panel):
        self.panel = panel
        labels = ['Configuração', 'Permissões', 'Filtros', 'Origens e cache', 'Limites']
        super().__init__(placeholder='Escolha uma seção', options=[discord.SelectOption(label=label, value=key) for key, label in zip(SECTIONS, labels)])

    async def callback(self, interaction):
        self.panel.section = self.values[0]
        await interaction.response.edit_message(content=f'Legacy Security • /media {self.panel.section}')


class MediaPanel(discord.ui.View):
    def __init__(self, cog, owner_id, section):
        super().__init__(timeout=300)
        self.cog, self.owner_id, self.section = cog, owner_id, section
        self.add_item(SectionSelect(self))

    async def interaction_check(self, interaction):
        if interaction.user.id != self.owner_id:
            await respond(interaction, 'Abra seu próprio /media config.', error=True)
            return False
        return await authorize(self.cog, interaction)

    @discord.ui.button(label='Editar configuração', style=discord.ButtonStyle.primary)
    async def edit(self, interaction, button):
        await interaction.response.send_modal(MediaModal(self, await self.cog.repo.settings(interaction.guild.id)))

    @discord.ui.button(label='Alternar observação')
    async def observe(self, interaction, button):
        await acknowledge(interaction)
        current = await self.cog.repo.settings(interaction.guild.id)
        await self.cog.repo.update(interaction.guild.id, {'observe': not current['observe']})
        await respond(interaction, 'Observação ativada.' if not current['observe'] else 'Observação desativada; módulo ativo poderá excluir e punir.')


@app_commands.guild_only()
class Media(commands.GroupCog, group_name='media', group_description='Moderação de mídias • Legacy Security'):
    def __init__(self, bot):
        self.bot = bot
        self.repo = MediaRepository()
        self.service = MediaService(bot, self.repo)
        self.ready = False
        self.queue = asyncio.Queue(maxsize=50)
        self.worker_task = None
        self.notice_task = None
        self.next_notice = 0

    async def cog_load(self):
        try:
            self.ready = await self.repo.verify()
        except Exception:
            self.ready = False
        if self.ready:
            self.worker_task = asyncio.create_task(self.worker())
        else:
            log.warning('media_schema_pending module_disabled=true migration=010')

    async def cog_unload(self):
        if self.worker_task:
            self.worker_task.cancel()
            await asyncio.gather(self.worker_task, return_exceptions=True)
        if self.notice_task:
            self.notice_task.cancel()
            await asyncio.gather(self.notice_task, return_exceptions=True)

    async def interaction_check(self, interaction):
        return await authorize(self, interaction)

    async def cog_app_command_error(self, interaction, error):
        original = getattr(error, 'original', error)
        log.warning('media_command_failed type=%s code=%s', type(original).__name__, getattr(original, 'code', None))
        await respond(interaction, 'Operação não concluída. Confira banco e permissões.', error=True)

    async def worker(self):
        while True:
            message = await self.queue.get()
            try:
                async with asyncio.timeout(120):
                    await self.service.process(message)
            except Exception as error:
                log.warning('media_processing_failed guild=%s message=%s type=%s review_required=true',
                    message.guild.id, message.id, type(error).__name__)
            finally:
                self.queue.task_done()

    def enqueue(self, message):
        if not self.ready or not accepts_automod(message) or not collect(message):
            return
        key = (message.guild.id, message.id)
        # Edits must not disappear behind an older queued version of a message.
        try:
            self.queue.put_nowait(message)
        except asyncio.QueueFull:
            if monotonic() >= self.next_notice and (self.notice_task is None or self.notice_task.done()):
                self.next_notice = monotonic() + 30
                log.warning('media_queue_full guild=%s message=%s review_required=true', *key)
                self.notice_task = asyncio.create_task(self.notify_overflow(message))

    async def notify_overflow(self, message):
        try:
            settings = await self.repo.settings(message.guild.id)
            if settings['enabled']:
                await self.service._send_log_category(message, settings, 0, 'sistema',
                    embed('Mídias • fila saturada', 'Há mídias sem análise. Revisão administrativa necessária.', warning=True))
        except Exception as error:
            log.warning('media_queue_notice_failed type=%s', type(error).__name__)

    @commands.Cog.listener()
    async def on_message(self, message):
        self.enqueue(message)

    @commands.Cog.listener()
    async def on_raw_message_edit(self, payload):
        if not self.ready or not payload.guild_id or not {'content', 'embeds', 'attachments', 'sticker_items'}.intersection(payload.data):
            return
        settings = await self.repo.settings(payload.guild_id)
        if not settings['enabled']:
            return
        channel = self.bot.get_channel(payload.channel_id)
        if channel:
            try:
                self.enqueue(await channel.fetch_message(payload.message_id))
            except discord.HTTPException:
                log.warning('media_edit_unavailable guild=%s message=%s', payload.guild_id, payload.message_id)

    async def panel(self, interaction, section):
        if not await acknowledge(interaction):
            return
        settings = await self.repo.settings(interaction.guild.id)
        summary = json.dumps({k: settings[k] for k in SECTIONS[section]}, ensure_ascii=False, indent=2)
        await interaction.followup.send(embed=embed(f'Legacy Security • /media {section}',
            f'Ativo: {settings["enabled"]} • Observação: {settings["observe"]}\n```json\n{summary[:3200]}\n```'),
            view=MediaPanel(self, interaction.user.id, section), ephemeral=True, allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='config', description='Configurar moderação e modo de observação')
    async def config_panel(self, interaction: discord.Interaction):
        await self.panel(interaction, 'config')

    @app_commands.command(name='enable', description='Ativar moderação de mídias')
    async def enable(self, interaction: discord.Interaction):
        await acknowledge(interaction)
        settings = await self.repo.settings(interaction.guild.id)
        if not private_log_channel(interaction.guild, interaction.guild.get_channel(settings['log_channel_id'])):
            await respond(interaction, 'Configure um canal privado de registros em /media config.', error=True)
            return
        me = interaction.guild.me
        if not settings['observe'] and not (me.guild_permissions.manage_messages and me.guild_permissions.moderate_members):
            await respond(interaction, 'O bot precisa de Gerenciar mensagens e Moderar membros.', error=True)
            return
        await self.repo.update(interaction.guild.id, {'enabled': True})
        await respond(interaction, 'Módulo ativado. ' + ('Somente observação.' if settings['observe'] else 'Exclusões e punições habilitadas.'))

    @app_commands.command(name='disable', description='Desativar moderação de mídias')
    async def disable(self, interaction: discord.Interaction):
        await acknowledge(interaction)
        await self.repo.update(interaction.guild.id, {'enabled': False})
        await respond(interaction, 'Moderação de mídias desativada.')

    @app_commands.command(name='permissions', description='Permissões por usuário, cargo, canal, categoria ou confiança')
    async def permissions(self, interaction: discord.Interaction, channel: discord.TextChannel | None = None,
                          native_block: bool | None = None):
        if native_block is not None:
            await acknowledge(interaction)
            if channel is None or not interaction.guild.me.guild_permissions.manage_roles:
                await respond(interaction, 'Informe um canal; o bot precisa de Gerenciar permissões.', error=True)
                return
            overwrite = channel.overwrites_for(interaction.guild.default_role)
            overwrite.attach_files = False if native_block else None
            overwrite.embed_links = False if native_block else None
            await channel.set_permissions(interaction.guild.default_role, overwrite=overwrite,
                reason=f'Legacy Security • mídias por {interaction.user.id}')
            await respond(interaction, 'Restrições nativas atualizadas; cargos com permissões próprias podem prevalecer.')
            return
        await self.panel(interaction, 'permissions')

    @app_commands.command(name='filters', description='Categorias, pontuações e extensões')
    async def filters(self, interaction: discord.Interaction):
        await self.panel(interaction, 'filters')

    @app_commands.command(name='exceptions', description='Origens autorizadas e invalidação do cache')
    async def exceptions(self, interaction: discord.Interaction, file_hash: str | None = None):
        if file_hash is None:
            await self.panel(interaction, 'exceptions')
            return
        await acknowledge(interaction)
        if not re.fullmatch('[0-9a-f]{64}', file_hash):
            await respond(interaction, 'Informe o hash SHA-256 completo.', error=True)
            return
        await self.repo.invalidate(interaction.guild.id, file_hash)
        await respond(interaction, 'Cache invalidado para este arquivo.')

    @app_commands.command(name='limits', description='Limites de arquivos e amostragem')
    async def limits(self, interaction: discord.Interaction):
        await self.panel(interaction, 'limits')

    @app_commands.command(name='history', description='Consultar infrações e reverter uma ocorrência de mídia')
    async def history(self, interaction: discord.Interaction, member: discord.Member, incident_id: str | None = None, revert: bool = False):
        await acknowledge(interaction)
        if incident_id is not None and (not incident_id.isdigit() or not 0 < int(incident_id) < 2**63):
            await respond(interaction, 'Ocorrência inválida.', error=True)
            return
        rows = await self.repo.history(interaction.guild.id, member.id, int(incident_id) if incident_id else None)
        if revert:
            if not incident_id or not rows:
                await respond(interaction, 'Informe uma ocorrência de mídia deste membro.', error=True)
                return
            await respond(interaction, await self.service.reverse(interaction.guild, interaction.user.id, int(incident_id)))
        else:
            await respond(interaction, '\n'.join(f'#{row["id"]} • {row["category"]} • {row["action"]}' +
                (' • anulada' if row['reverted_at'] else '') for row in rows) or 'Nenhuma ocorrência de mídia.')

    @app_commands.command(name='stats', description='Consumo diário e ocorrências')
    async def stats(self, interaction: discord.Interaction):
        await acknowledge(interaction)
        row = await self.repo.stats(interaction.guild.id)
        await respond(interaction, f'Análises hoje (UTC): {row["requests"]} • Ocorrências: {row["incidents"]} • Fila: {self.queue.qsize()}/50')

    @app_commands.command(name='test', description='Testar arquivo benigno sem excluir, punir ou registrar infração')
    async def test(self, interaction: discord.Interaction, file: discord.Attachment):
        await acknowledge(interaction)
        message = SimpleNamespace(guild=interaction.guild, channel=interaction.channel, author=interaction.user,
            content='', attachments=[file], embeds=[], stickers=[])
        async with self.service.analysis_lock:
            outcome = await self.service.analyze_media(message, await self.repo.settings(interaction.guild.id))
        result = outcome[0]
        await respond(interaction, f'{result.reason}. Categoria: {result.category}; gravidade: {result.severity}; pontuação: {result.score}; revisão: {result.review}. O teste consome a cota de IA quando necessário.')


async def setup(bot):
    await bot.add_cog(Media(bot))
