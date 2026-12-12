import asyncio
import json
import logging
from time import monotonic

import discord
from discord import app_commands
from discord.ext import commands, tasks

from levels.card import render_card
from levels.leaderboard import render_leaderboard
from levels.repository import LevelRepository
from levels.rules import merge_settings
from levels.service import LevelService
from protection.common.interactions import acknowledge, respond
from security.policy import sensitive
from utils.permissoes import eh_autorizado

log = logging.getLogger('legacianna.levels')


class SettingsModal(discord.ui.Modal, title='Legacianna • configurações de XP'):
    def __init__(self, cog, owner_id, settings):
        super().__init__(timeout=300)
        self.cog, self.owner_id = cog, owner_id
        initial = json.dumps(settings, ensure_ascii=False, indent=2)
        self.value = discord.ui.TextInput(label='Configuração JSON', style=discord.TextStyle.paragraph,
            default=initial if len(initial) <= 4000 else '{}', max_length=4000,
            placeholder='Envie apenas as opções que deseja alterar. {} preserva os valores atuais.')
        self.add_item(self.value)

    async def on_submit(self, interaction):
        if interaction.user.id != self.owner_id or not await self.cog.authorize(interaction):
            return
        if not await acknowledge(interaction):
            return
        try:
            changes = json.loads(self.value.value)
            settings = merge_settings(await self.cog.repo.settings(interaction.guild.id), changes)
            guild = interaction.guild
            channel_id = settings['notification_channel_id']
            if channel_id:
                channel = guild.get_channel(channel_id)
                if not isinstance(channel, discord.TextChannel) or not channel.permissions_for(guild.me).send_messages:
                    raise ValueError('O canal de notificações precisa existir e permitir mensagens do bot.')
            for role_id in settings['rewards'].values():
                role = guild.get_role(role_id)
                if (role is None or role.is_default() or role.managed or sensitive(role) or
                    not guild.me.guild_permissions.manage_roles or role >= guild.me.top_role):
                    raise ValueError('Cargos de recompensa devem ser comuns, existentes e abaixo do bot, com Gerenciar cargos disponível.')
            await self.cog.repo.update(guild.id, changes)
            await self.cog.service.sync_voice(guild, reset=True)
            await respond(interaction, 'Configurações de XP salvas.')
        except (ValueError, TypeError) as error:
            await respond(interaction, 'JSON inválido.' if isinstance(error, json.JSONDecodeError) else str(error), error=True)
        except Exception:
            log.exception('xp_settings_failed guild=%s', interaction.guild.id)
            await respond(interaction, 'Não foi possível salvar. Confira o banco e os registros do bot.', error=True)


class RankingView(discord.ui.View):
    def __init__(self, cog, guild, owner_id):
        super().__init__(timeout=180)
        self.cog, self.guild, self.owner_id = cog, guild, owner_id
        self.page = 0
        self.lock = asyncio.Lock()

    async def interaction_check(self, interaction):
        if interaction.user.id == self.owner_id:
            return True
        await respond(interaction, 'Abra seu próprio /ranking para navegar.', error=True)
        return False

    async def card(self):
        rows = await self.cog.repo.ranking(self.guild.id, self.page)
        self.previous.disabled = self.page == 0
        self.next.disabled = len(rows) <= 10
        settings = await self.cog.repo.settings(self.guild.id)
        own_profile = await self.cog.repo.profile(self.guild.id, self.owner_id)
        async with self.cog.render_slots:
            async def entry(row):
                member = self.guild.get_member(row['user_id'])
                if member is None:
                    try:
                        member = await self.guild.fetch_member(row['user_id'])
                    except discord.HTTPException:
                        pass
                avatar = None
                if member:
                    try:
                        avatar = await member.display_avatar.replace(size=128, static_format='png').read()
                    except discord.HTTPException:
                        log.warning('xp_ranking_avatar_failed user=%s', row['user_id'])
                return dict(name=member.display_name if member else str(row['user_id']), avatar=avatar, total_xp=row['total_xp'])

            entries = await asyncio.gather(*(entry(row) for row in rows[:10]))
            image = await asyncio.to_thread(render_leaderboard, entries, own_profile, settings, self.page)
        return discord.File(image, filename='ranking.png')

    async def turn(self, interaction, direction):
        await interaction.response.defer()
        async with self.lock:
            old = self.page
            self.page = max(0, self.page + direction)
            try:
                await interaction.edit_original_response(attachments=[await self.card()], view=self)
            except Exception:
                self.page = old
                log.exception('xp_ranking_page_failed guild=%s', self.guild.id)
                await respond(interaction, 'Não foi possível atualizar o ranking.', error=True)

    @discord.ui.button(label='Anterior', style=discord.ButtonStyle.secondary)
    async def previous(self, interaction, button):
        await self.turn(interaction, -1)

    @discord.ui.button(label='Próxima', style=discord.ButtonStyle.secondary)
    async def next(self, interaction, button):
        await self.turn(interaction, 1)


class Levels(commands.Cog):
    xp = app_commands.Group(name='xp', description='Administrar a experiência do servidor', guild_only=True)

    def __init__(self, bot):
        self.bot = bot
        self.repo = LevelRepository()
        self.service = LevelService(bot, self.repo)
        self.ready = False
        self.queue = asyncio.Queue(maxsize=1000)
        self.worker_task = None
        self.render_slots = asyncio.Semaphore(2)

    async def cog_load(self):
        try:
            self.ready = await self.repo.verify()
        except Exception:
            log.exception('xp_schema_check_failed')
        if self.ready:
            self.worker_task = asyncio.create_task(self.worker())
            self.voice_tick.start()
        else:
            log.warning('xp_schema_pending module_disabled=true migration=012')

    async def cog_unload(self):
        self.voice_tick.cancel()
        self.service.voice.clear()
        if self.worker_task:
            self.worker_task.cancel()
            await asyncio.gather(self.worker_task, return_exceptions=True)

    async def available(self, interaction):
        if self.ready:
            return True
        await respond(interaction, 'Execute migrations/012_levels.sql após as anteriores e reinicie o bot.', error=True)
        return False

    async def authorize(self, interaction):
        if interaction.guild is None or not eh_autorizado(interaction.user):
            await respond(interaction, 'Somente administradores ou IDs autorizados podem gerenciar XP.', error=True)
            return False
        return await self.available(interaction)

    async def cog_app_command_error(self, interaction, error):
        log.error('xp_command_failed', exc_info=error)
        await respond(interaction, 'Não foi possível concluir. Confira as permissões e os registros do bot.', error=True)

    @commands.Cog.listener()
    async def on_message(self, message):
        if not self.ready:
            return
        try:
            if await self.service.message_candidate(message):
                self.queue.put_nowait((monotonic() + 10, message))
        except asyncio.QueueFull:
            log.warning('xp_queue_full message=%s', message.id)
        except Exception:
            log.exception('xp_message_intake_failed message=%s', message.id)

    async def worker(self):
        while True:
            due, message = await self.queue.get()
            try:
                await asyncio.sleep(max(0, due - monotonic()))
                await self.service.award_message(message)
            except discord.NotFound:
                pass
            except Exception:
                log.exception('xp_message_award_failed guild=%s message=%s', message.guild.id, message.id)
            finally:
                self.queue.task_done()

    @commands.Cog.listener()
    async def on_xp_message_rejected(self, guild_id, message_id):
        if self.ready:
            try:
                await self.service.reject(guild_id, message_id)
            except Exception:
                log.exception('xp_message_reversal_failed guild=%s message=%s', guild_id, message_id)

    @commands.Cog.listener()
    async def on_raw_message_delete(self, payload):
        if payload.guild_id:
            await self.on_xp_message_rejected(payload.guild_id, payload.message_id)

    @commands.Cog.listener()
    async def on_raw_bulk_message_delete(self, payload):
        if payload.guild_id:
            for message_id in payload.message_ids:
                await self.on_xp_message_rejected(payload.guild_id, message_id)

    @commands.Cog.listener()
    async def on_voice_state_update(self, member, before, after):
        if self.ready and self.bot.is_ready():
            await self.service.sync_voice(member.guild)

    @commands.Cog.listener()
    async def on_disconnect(self):
        self.service.voice.clear()

    @commands.Cog.listener()
    async def on_ready(self):
        if self.ready:
            for guild in self.bot.guilds:
                await self.service.sync_voice(guild, reset=True)

    @commands.Cog.listener()
    async def on_resumed(self):
        await self.on_ready()

    @tasks.loop(seconds=15)
    async def voice_tick(self):
        if not self.bot.is_ready():
            self.service.voice.clear()
            return
        for guild in self.bot.guilds:
            try:
                await self.service.sync_voice(guild)
            except Exception:
                log.exception('xp_voice_tick_failed guild=%s', guild.id)

    @voice_tick.before_loop
    async def before_voice_tick(self):
        await self.bot.wait_until_ready()

    @app_commands.command(name='rank', description='Exibir seu card de nível ou o de outro membro')
    @app_commands.guild_only()
    async def rank(self, interaction: discord.Interaction, membro: discord.Member = None):
        if not await self.available(interaction):
            return
        await interaction.response.defer(thinking=True)
        member = membro or interaction.user
        settings = await self.repo.settings(interaction.guild.id)
        row = await self.repo.profile(interaction.guild.id, member.id)
        try:
            async with self.render_slots:
                avatar = await member.display_avatar.replace(size=256, static_format='png').read()
                role = member.top_role
                role_name = 'Membro' if role.is_default() else role.name
                card = await asyncio.to_thread(render_card, member.display_name, avatar, row['total_xp'], row['rank'], settings,
                    role_name=role_name)
        except FileNotFoundError:
            await respond(interaction, 'O card precisa da arte original em assets/rank-base.png e das fontes em assets/fonts.', error=True)
            return
        await interaction.followup.send(file=discord.File(card, filename='rank.png'), allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='ranking', description='Exibir o ranking geral de experiência')
    @app_commands.guild_only()
    async def ranking(self, interaction: discord.Interaction):
        if not await self.available(interaction):
            return
        await interaction.response.defer(thinking=True)
        view = RankingView(self, interaction.guild, interaction.user.id)
        try:
            card = await view.card()
        except FileNotFoundError:
            await respond(interaction, 'Salve a arte original do ranking em assets/leaderboard-base.png e mantenha as fontes em assets/fonts.', error=True)
            return
        await interaction.followup.send(file=card, view=view, allowed_mentions=discord.AllowedMentions.none())

    async def adjust(self, interaction, member, amount, operation):
        if not await self.authorize(interaction):
            return
        if member.bot:
            await respond(interaction, 'Bots não participam do sistema de XP.', error=True)
            return
        if not await acknowledge(interaction):
            return
        settings = await self.repo.settings(interaction.guild.id)
        row = await self.repo.adjust(interaction.guild.id, member.id, operation, amount, str(interaction.id), settings)
        if row:
            if operation == 'reset':
                self.service.last_awards.pop((interaction.guild.id, member.id), None)
                await self.service.sync_voice(interaction.guild, reset=True)
            await self.service.after_award(member, row, settings)
        await respond(interaction, f'XP de {member.display_name} atualizado.' if row else 'Esta operação já foi processada.')

    @xp.command(name='adicionar', description='Adicionar XP a um membro')
    async def add(self, interaction: discord.Interaction, membro: discord.Member, quantidade: app_commands.Range[int, 1, 1000000000000]):
        await self.adjust(interaction, membro, quantidade, 'add')

    @xp.command(name='remover', description='Remover XP de um membro')
    async def remove(self, interaction: discord.Interaction, membro: discord.Member, quantidade: app_commands.Range[int, 1, 1000000000000]):
        await self.adjust(interaction, membro, quantidade, 'remove')

    @xp.command(name='definir', description='Definir a experiência total de um membro')
    async def set_xp(self, interaction: discord.Interaction, membro: discord.Member, quantidade: app_commands.Range[int, 0, 1000000000000]):
        await self.adjust(interaction, membro, quantidade, 'set')

    @xp.command(name='resetar', description='Reiniciar a progressão de um membro')
    async def reset(self, interaction: discord.Interaction, membro: discord.Member):
        await self.adjust(interaction, membro, 0, 'reset')

    @xp.command(name='configurar', description='Configurar XP, canais, cargos, recompensas e progressão')
    async def configure(self, interaction: discord.Interaction):
        if await self.authorize(interaction):
            await interaction.response.send_modal(SettingsModal(self, interaction.user.id, await self.repo.settings(interaction.guild.id)))


async def setup(bot):
    await bot.add_cog(Levels(bot))
