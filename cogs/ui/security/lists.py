import discord

from protection.common.interactions import acknowledge, respond
from cogs.ui.security.panels import OwnedView
from security.policy import SecurityError


class ListModal(discord.ui.Modal):
    def __init__(self, panel, key, title):
        super().__init__(title=title, timeout=300)
        self.panel, self.key = panel, key
        self.value = discord.ui.TextInput(label='Um item por linha; vazio remove todos', style=discord.TextStyle.paragraph,
            default='\n'.join(panel.settings[key])[:4000], required=False, max_length=4000)
        self.add_item(self.value)

    async def on_submit(self, interaction):
        if not await self.panel.interaction_check(interaction) or not await acknowledge(interaction):
            return
        values = list(dict.fromkeys(line.strip() for line in self.value.value.splitlines() if line.strip()))
        await self.panel.cog.configuration.update(interaction.guild, interaction.user, {'mensagens': {self.key: values}})
        await respond(interaction, 'Lista substituída e salva. Para listas grandes, use /seguranca filtro com arquivo JSON.')

    async def on_error(self, interaction, error):
        await self.panel.cog.cog_app_command_error(interaction, error)


class ListSelect(discord.ui.Select):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Editar palavras, domínios ou convites', options=[
            discord.SelectOption(label=label, value=key) for key, label in
            [('words', 'Palavras proibidas'), ('domains', 'Domínios permitidos'), ('invites', 'Códigos de convite permitidos')]])

    async def callback(self, interaction):
        key = self.values[0]
        if len('\n'.join(self.panel.settings[key])) > 4000:
            raise SecurityError('Esta lista é extensa. Use /seguranca filtro arquivo para substituí-la sem truncamento.')
        await interaction.response.send_modal(ListModal(self.panel, key, self.options[['words', 'domains', 'invites'].index(key)].label))


class ExceptionChannel(discord.ui.ChannelSelect):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Exceções de links: escolher canais', min_values=0, max_values=25, row=0)

    async def callback(self, interaction):
        self.panel.values['channels'] = [item.id for item in self.values]
        await interaction.response.edit_message(content='Canais selecionados. Salve para substituir as exceções deste tipo.')


class ExceptionRole(discord.ui.RoleSelect):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Exceções de links: escolher cargos', min_values=0, max_values=25, row=1)

    async def callback(self, interaction):
        self.panel.values['roles'] = [item.id for item in self.values]
        await interaction.response.edit_message(content='Cargos selecionados. Salve para substituir as exceções deste tipo.')


class ExceptionUser(discord.ui.UserSelect):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Exceções de links: escolher pessoas', min_values=0, max_values=25, row=2)

    async def callback(self, interaction):
        self.panel.values['users'] = [item.id for item in self.values]
        await interaction.response.edit_message(content='Pessoas selecionadas. Salve para substituir as exceções deste tipo.')


class ExceptionsPanel(OwnedView):
    def __init__(self, cog, user_id):
        super().__init__(cog, user_id)
        self.values = {}
        self.add_item(ExceptionChannel(self))
        self.add_item(ExceptionRole(self))
        self.add_item(ExceptionUser(self))

    @discord.ui.button(label='Salvar tipos selecionados', style=discord.ButtonStyle.success, row=3)
    async def save(self, interaction, button):
        if not await acknowledge(interaction):
            return
        if not self.values:
            raise SecurityError('Escolha pelo menos um tipo de exceção.')
        await self.cog.configuration.update(interaction.guild, interaction.user, {'mensagens': self.values})
        await respond(interaction, 'Exceções de links salvas. Palavras proibidas e proteção contra ataques continuam valendo.')


class ExpectedBots(discord.ui.UserSelect):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Selecione os bots esperados na entrada', min_values=1, max_values=25)

    async def callback(self, interaction):
        if not await acknowledge(interaction):
            return
        if any(not getattr(member, 'bot', False) for member in self.values):
            raise SecurityError('Selecione somente contas de bot.')
        current = await self.panel.cog.configuration.read(interaction.guild.id)
        ids = set(current['antiraid']['authorized_bots'])
        selected = {member.id for member in self.values}
        ids = ids - selected if self.panel.remove else ids | selected
        await self.panel.cog.configuration.update(interaction.guild, interaction.user, {'antiraid': {'authorized_bots': sorted(ids)}})
        await respond(interaction, 'Lista de entradas atualizada. Esses bots continuam sujeitos à contenção de ataques.')


class ExpectedBotsPanel(OwnedView):
    def __init__(self, cog, user_id):
        super().__init__(cog, user_id)
        self.remove = False
        self.add_item(ExpectedBots(self))

    @discord.ui.button(label='Alternar adicionar/remover')
    async def operation(self, interaction, button):
        self.remove = not self.remove
        await interaction.response.edit_message(content=f'Modo: {"remover" if self.remove else "adicionar"} bots esperados. Isso não concede isenção contra ataques.')


class FilterPanel(OwnedView):
    def __init__(self, cog, user_id, settings):
        super().__init__(cog, user_id)
        self.settings = settings
        self.add_item(ListSelect(self))

    @discord.ui.button(label='Exceções somente de links', row=1)
    async def exceptions(self, interaction, button):
        await interaction.response.send_message('Os tipos selecionados serão substituídos; os outros serão mantidos.',
            view=ExceptionsPanel(self.cog, self.user_id), ephemeral=True)

    @discord.ui.button(label='Bots esperados na entrada', row=1)
    async def expected(self, interaction, button):
        await interaction.response.send_message('Modo: adicionar. Selecionar um bot esperado não o torna imune ao AntiRaid.',
            view=ExpectedBotsPanel(self.cog, self.user_id), ephemeral=True)
