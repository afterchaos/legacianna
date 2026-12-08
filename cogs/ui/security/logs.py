import discord

from cogs.ui.security.panels import OwnedView
from protection.common.interactions import acknowledge, respond
from protection.common.log_channels import CATEGORIES, RELATED_CATEGORIES
from security.policy import SecurityError


class LogCategorySelect(discord.ui.Select):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Qual tipo de registro?', row=0, options=[
            discord.SelectOption(label=label, value=key, default=key == panel.category)
            for key, label in CATEGORIES.items() if key != 'quarentena'])

    async def callback(self, interaction):
        self.panel.category = self.values[0]
        for option in self.options:
            option.default = option.value == self.panel.category
        self.panel.channel_picker.sync_default()
        await interaction.response.edit_message(content=self.panel.summary(), view=self.panel,
            allowed_mentions=discord.AllowedMentions.none())


class LogChannelSelect(discord.ui.ChannelSelect):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Escolha um canal privado; vazio usa as alternativas',
            channel_types=[discord.ChannelType.text], min_values=0, max_values=1, row=1)
        self.sync_default()

    def sync_default(self):
        number = self.panel.routes.get(self.panel.category)
        bot = getattr(self.panel.cog, 'bot', None)
        guild = bot.get_guild(self.panel.guild_id) if bot and hasattr(bot, 'get_guild') else None
        if guild and number and guild.get_channel(number) is None:
            number = None
        self.default_values = [discord.SelectDefaultValue(id=number, type=discord.SelectDefaultValueType.channel)] if number else []

    async def callback(self, interaction):
        number = self.values[0].id if self.values else None
        self.panel.changes[self.panel.category] = number
        if number is None:
            self.panel.routes.pop(self.panel.category, None)
        else:
            self.panel.routes[self.panel.category] = number
        self.sync_default()
        await interaction.response.edit_message(content=self.panel.summary(), view=self.panel,
            allowed_mentions=discord.AllowedMentions.none())


class LogChannelsPanel(OwnedView):
    def __init__(self, cog, guild_id, user_id, routes):
        super().__init__(cog, user_id)
        self.guild_id = guild_id
        self.routes, self.changes = dict(routes), {}
        self.category = 'mensagens'
        self.add_item(LogCategorySelect(self))
        self.channel_picker = LogChannelSelect(self)
        self.add_item(self.channel_picker)

    async def interaction_check(self, interaction):
        if interaction.guild_id != self.guild_id:
            await respond(interaction, 'Abra o painel de logs neste servidor.', error=True)
            return False
        return await super().interaction_check(interaction)

    def summary(self):
        lines = ['**Canais de logs por categoria**', 'Escolha a categoria, selecione um canal privado e salve.']
        for key, label in CATEGORIES.items():
            if key == 'quarentena':
                continue
            channel = f'<#{self.routes[key]}>' if key in self.routes else 'canal geral do módulo'
            if key not in self.routes:
                alternative=next((self.routes[name] for name in RELATED_CATEGORIES.get(key,()) if name in self.routes),None)
                if alternative:
                    channel=f'<#{alternative}> (alternativa configurada)'
            marker = ' • alteração pendente' if key in self.changes else ''
            lines.append(f'**{label}:** {channel}{marker}')
        lines.append('Sem destino próprio, administração e punições priorizam canais relacionados antes do geral. O geral não é usado se estiver reservado a outra categoria. Sem canal válido, consulte o histórico.')
        return '\n'.join(lines)

    @discord.ui.button(label='Salvar canais de logs', style=discord.ButtonStyle.success, row=2)
    async def save(self, interaction, button):
        if not await acknowledge(interaction):
            return
        if not self.changes:
            raise SecurityError('Selecione pelo menos uma categoria para alterar.')
        await self.cog.configuration.update(interaction.guild, interaction.user, {}, log_patch=dict(self.changes))
        current = await self.cog.configuration.read(interaction.guild.id)
        self.routes = dict(current['cargos'].get('log_channels', {}))
        self.changes.clear()
        self.channel_picker.sync_default()
        await interaction.edit_original_response(content=self.summary(), view=self,
            allowed_mentions=discord.AllowedMentions.none())
        await respond(interaction, 'Destinos de logs salvos. Os modos de proteção foram preservados.')
