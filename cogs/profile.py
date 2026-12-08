import asyncio
import json
import logging
from collections import OrderedDict
from time import monotonic

import discord
from discord import app_commands
from discord.ext import commands

from cogs.security import acknowledge, respond
from protection.common.log_channels import private_log_channel
from security.policy import is_security_owner
from security.profiles import DEFAULTS, ProfileRepository, ProfileService, validate, FIELDS, ACTIONS, excluded
from automod.rules import content_finding
from media_moderation.service import child_suspected

log = logging.getLogger('legacianna.profile')
RUNTIME_VERSION = 'profile-auto-v5'
NAME_CHECK_INTERVAL = 60
NAME_CHECK_PAGE_SIZE = 1000
SECTIONS = {'config': [key for key in DEFAULTS if key not in ('users', 'roles')], 'exceptions': ['users', 'roles']}


async def authorize(cog, interaction):
    if not interaction.guild or not is_security_owner(interaction.guild, interaction.user.id):
        await respond(interaction, 'Somente proprietários do Security podem administrar perfis.', error=True)
        return False
    if not cog.ready:
        await respond(interaction, 'Execute migrations/011_profile_moderation.sql após os módulos 02 e 03 e reinicie o bot.', error=True)
        return False
    return True


class ProfileModal(discord.ui.Modal, title='Legacy Security • perfis'):
    def __init__(self, panel, settings):
        super().__init__(timeout=300)
        self.panel = panel
        initial = json.dumps({key: settings[key] for key in SECTIONS[panel.section]}, ensure_ascii=False, indent=2)
        self.value = discord.ui.TextInput(label='Configuração JSON', style=discord.TextStyle.paragraph,
            default=initial if len(initial) <= 4000 else '{}', max_length=4000,
            placeholder='Envie somente as opções que deseja alterar.')
        self.add_item(self.value)

    async def on_submit(self, interaction):
        if interaction.user.id != self.panel.owner_id or not await authorize(self.panel.cog, interaction):
            return
        await acknowledge(interaction)
        try:
            changes = validate(json.loads(self.value.value))
            if changes.keys() - set(SECTIONS[self.panel.section]):
                raise ValueError('Altere somente opções desta seção.')
            current = await self.panel.cog.repo.settings(interaction.guild.id)
            updated = {**current, **changes}
            if updated['log_channel_id'] is not None or updated['enabled']:
                channel = interaction.guild.get_channel(updated['log_channel_id']) if updated['log_channel_id'] else None
                if not private_log_channel(interaction.guild, channel):
                    raise ValueError('Configure um canal de texto privado acessível pelo bot.')
            if updated['enabled'] and not updated['observe'] and updated['rename'] and not interaction.guild.me.guild_permissions.manage_nicknames:
                raise ValueError('O bot precisa de Gerenciar apelidos para alterar nomes.')
            await self.panel.cog.repo.update(interaction.guild.id, changes)
            await respond(interaction, 'Configuração de perfis salva.')
        except (ValueError, TypeError) as error:
            await respond(interaction, 'JSON inválido.' if isinstance(error, json.JSONDecodeError) else str(error), error=True)


class ProfilePanel(discord.ui.View):
    def __init__(self, cog, owner_id, section):
        super().__init__(timeout=300)
        self.cog, self.owner_id, self.section = cog, owner_id, section

    async def interaction_check(self, interaction):
        if interaction.user.id != self.owner_id:
            await respond(interaction, 'Abra seu próprio /profile config.', error=True)
            return False
        return await authorize(self.cog, interaction)

    @discord.ui.button(label='Editar configuração', style=discord.ButtonStyle.primary)
    async def edit(self, interaction, button):
        await interaction.response.send_modal(ProfileModal(self, await self.cog.repo.settings(interaction.guild.id)))


@app_commands.guild_only()
class Profile(commands.GroupCog, group_name='profile', group_description='Moderação de usuários e perfis • Legacy Security'):
    def __init__(self, bot):
        self.bot = bot
        self.repo = ProfileRepository()
        self.service = ProfileService(bot, self.repo)
        self.ready = False
        self.queue = asyncio.Queue(maxsize=100)
        self.pending = set()
        self.task = None
        self.startup_task = None
        self.poll_task = None
        self.name_cursors = {}
        self.next_notice = 0
        self.message_profiles = OrderedDict()

    async def cog_load(self):
        try:
            self.ready = await self.repo.verify()
        except Exception:
            self.ready = False
        if self.ready:
            self.task = asyncio.create_task(self.worker())
        else:
            log.warning('profile_schema_pending module_disabled=true migration=011')
        log.info('profile_runtime version=%s schema_ready=%s', RUNTIME_VERSION, self.ready)

    async def cog_unload(self):
        tasks = [task for task in (self.startup_task, self.poll_task, self.task) if task is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    @commands.Cog.listener()
    async def on_ready(self):
        if self.ready and self.startup_task is None:
            self.startup_task = asyncio.create_task(self.check_existing_names())
            self.poll_task = asyncio.create_task(self.poll_names())

    async def poll_names(self):
        while True:
            await asyncio.sleep(NAME_CHECK_INTERVAL)
            await self.check_existing_names(refresh=True)

    async def check_existing_names(self, *, refresh=False):
        for guild in self.bot.guilds:
            scheduled = 0
            examined = 0
            last_id = self.name_cursors.get(guild.id, 0)
            try:
                settings = await self.repo.settings(guild.id)
                if not settings['enabled']:
                    continue
                filters = await self.service.text_settings(guild.id)
                async def members():
                    if refresh:
                        after = discord.Object(id=last_id) if last_id else None
                        async for member in guild.fetch_members(limit=NAME_CHECK_PAGE_SIZE, after=after):
                            yield member
                    else:
                        for member in guild.members:
                            yield member
                async for member in members():
                    examined += 1
                    last_id = max(last_id, member.id)
                    if excluded(member, settings):
                        continue
                    names = [getattr(member, field, None) or '' for field in ('name', 'global_name', 'nick')]
                    if any(content_finding(name, filters) or child_suspected(name) for name in names):
                        key = (guild.id, member.id)
                        if key not in self.pending:
                            self.pending.add(key)
                            try:
                                await self.queue.put((guild, member.id))
                            except BaseException:
                                self.pending.discard(key)
                                raise
                            scheduled += 1
                    await asyncio.sleep(0)
                if refresh:
                    if examined == NAME_CHECK_PAGE_SIZE:
                        self.name_cursors[guild.id] = last_id
                    else:
                        self.name_cursors.pop(guild.id, None)
                log.info('%s guild=%s examined=%s scheduled=%s',
                    'profile_name_poll' if refresh else 'profile_startup_names', guild.id, examined, scheduled)
            except Exception as error:
                log.warning('%s guild=%s type=%s', 'profile_name_poll_failed' if refresh else 'profile_startup_failed',
                    guild.id, type(error).__name__)

    async def interaction_check(self, interaction):
        return await authorize(self, interaction)

    async def cog_app_command_error(self, interaction, error):
        log.warning('profile_command_failed type=%s', type(error).__name__)
        await respond(interaction, 'Operação não concluída. Confira banco, hierarquia e permissões.', error=True)

    def enqueue(self, member):
        if not self.ready or member.bot:
            return False
        key = (member.guild.id, member.id)
        if key in self.pending:
            return True
        try:
            self.queue.put_nowait((member.guild, member.id))
            self.pending.add(key)
            return True
        except asyncio.QueueFull:
            if monotonic() >= self.next_notice:
                self.next_notice = monotonic() + 30
                log.warning('profile_queue_full guild=%s review_required=true', member.guild.id)
            return False

    async def worker(self):
        while True:
            guild, user_id = await self.queue.get()
            self.pending.discard((guild.id, user_id))
            try:
                async with asyncio.timeout(90):
                    settings = await self.repo.settings(guild.id)
                    if settings['enabled']:
                        member = await guild.fetch_member(user_id)
                        await self.service.scan(member)
            except discord.NotFound:
                pass
            except Exception as error:
                log.warning('profile_scan_failed guild=%s user=%s type=%s', guild.id, user_id, type(error).__name__)
            finally:
                self.queue.task_done()

    @commands.Cog.listener()
    async def on_member_join(self, member):
        self.enqueue(member)

    @commands.Cog.listener()
    async def on_member_update(self, before, after):
        if any(getattr(before, field, None) != getattr(after, field, None) for field in
                ('name', 'global_name', 'nick', 'avatar', 'banner', 'guild_avatar', 'guild_banner', 'roles')):
            self.enqueue(after)

    @commands.Cog.listener()
    async def on_user_update(self, before, after):
        if any(getattr(before, field, None) != getattr(after, field, None) for field in ('name', 'global_name', 'avatar', 'banner')):
            if getattr(before, 'banner', None) != getattr(after, 'banner', None):
                self.service.banners.pop(after.id, None)
            for guild in self.bot.guilds:
                member = guild.get_member(after.id)
                if member:
                    self.enqueue(member)

    @commands.Cog.listener()
    async def on_message(self, message):
        member = message.author
        if (not self.ready or not message.guild or member.bot or getattr(message, 'webhook_id', None) or
                getattr(getattr(member, 'guild', None), 'id', None) != message.guild.id):
            return
        key = (message.guild.id, member.id)
        signature = tuple(str(getattr(member, field, None)) for field in
            ('name', 'global_name', 'nick', 'avatar', 'guild_avatar', 'guild_banner')) + tuple(role.id for role in member.roles)
        cached = self.message_profiles.get(key)
        if cached and cached[1] == signature and monotonic() - cached[0] < 300:
            return
        if self.enqueue(member):
            self.message_profiles[key] = (monotonic(), signature)
            self.message_profiles.move_to_end(key)
            while len(self.message_profiles) > 1000:
                self.message_profiles.popitem(last=False)

    async def panel(self, interaction, section):
        await acknowledge(interaction)
        settings = await self.repo.settings(interaction.guild.id)
        summary = json.dumps({key: settings[key] for key in SECTIONS[section]}, ensure_ascii=False, indent=2)
        filters = await self.service.text_settings(interaction.guild.id)
        await interaction.followup.send(f'Legacy Security • perfis\nPalavras proibidas: {len(filters["words"])} expressões do filtro de mensagens.\n```json\n{summary[:3200]}\n```',
            ephemeral=True, view=ProfilePanel(self, interaction.user.id, section), allowed_mentions=discord.AllowedMentions.none())

    @app_commands.command(name='config', description='Configurar moderação de perfis e modo de observação')
    async def config_panel(self, interaction: discord.Interaction):
        await self.panel(interaction, 'config')

    @app_commands.command(name='exceptions', description='Configurar exceções por usuário e cargo')
    async def exceptions(self, interaction: discord.Interaction):
        await self.panel(interaction, 'exceptions')

    @app_commands.command(name='scan', description='Analisar um membro usando o modo configurado')
    async def scan(self, interaction: discord.Interaction, member: discord.Member):
        await acknowledge(interaction)
        current = await interaction.guild.fetch_member(member.id)
        async with asyncio.timeout(90):
            result = await self.service.scan(current, manual=True)
        await respond(interaction, result)

    @app_commands.command(name='history', description='Consultar as últimas dez ocorrências de perfil')
    async def history(self, interaction: discord.Interaction, member: discord.Member):
        await acknowledge(interaction)
        rows = await self.repo.history(interaction.guild.id, member.id)
        lines = [f'#{row["id"]} • {FIELDS.get(row["field"], "Perfil")} • {ACTIONS.get(row["action"], "Revisão necessária")} • '
            f'{discord.utils.format_dt(row["created_at"])}' for row in rows]
        await respond(interaction, '\n'.join(lines) or 'Nenhuma ocorrência de perfil registrada.')


async def setup(bot):
    await bot.add_cog(Profile(bot))
