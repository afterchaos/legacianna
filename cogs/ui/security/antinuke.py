"""Small typed controls; critical changes and every restore require an explicit confirmation."""
import discord
from antinuke.rules import DEFAULTS, LABELS
from protection.common.interactions import acknowledge, respond
from security.policy import owner, SecurityError

BOOL_LABELS = dict(observe='Somente observar', remove_powers='Retirar poderes perigosos', kick_bots='Expulsar bots adicionados sem autorização',
    delete_webhooks='Excluir webhooks do atacante', ban_attackers='Banir atacante (padrão desligado)', lockdown='Acionar lockdown compartilhado',
    backup_enabled='Backups automáticos')


class PrivateView(discord.ui.View):
    def __init__(self, cog, user_id):
        super().__init__(timeout=300)
        self.cog, self.user_id = cog, user_id
        cog.panels.add(self)

    async def interaction_check(self, interaction):
        if interaction.user.id != self.user_id:
            await interaction.response.send_message('Este painel pertence a outra pessoa.', ephemeral=True)
            return False
        await self.cog.access(interaction, change=True)
        return True

    async def on_error(self, interaction, error, item):
        await respond(interaction, str(error) if isinstance(error, (SecurityError,ValueError)) else 'Operação incompleta. Consulte os registros.', error=True)


class Confirm(PrivateView):
    def __init__(self, cog, user_id, action):
        super().__init__(cog, user_id)
        self.action, self.used = action, False

    @discord.ui.button(label='Confirmar operação', style=discord.ButtonStyle.danger)
    async def confirm(self, interaction, button):
        if not await acknowledge(interaction):
            return
        if self.used:
            raise SecurityError('Esta confirmação já foi utilizada. Abra uma nova prévia.')
        self.used = True
        self.stop()
        for child in self.children:
            child.disabled = True
        await interaction.edit_original_response(view=self)
        await self.action(interaction)

    @discord.ui.button(label='Cancelar', style=discord.ButtonStyle.secondary)
    async def cancel(self, interaction, button):
        self.used = True
        self.stop()
        await interaction.response.edit_message(content='Operação cancelada.', view=None)


class NumericModal(discord.ui.Modal):
    def __init__(self, cog, title, fields, action):
        super().__init__(title=title, timeout=300)
        self.cog, self.action = cog, action
        self.inputs = {}
        for key, label, value in fields:
            control = discord.ui.TextInput(label=label, default=str(value), max_length=8)
            self.inputs[key] = control
            self.add_item(control)

    async def on_submit(self, interaction):
        if not await acknowledge(interaction):
            return
        try:
            await self.cog.access(interaction, change=True)
            values = {key:int(control.value) for key,control in self.inputs.items()}
            await self.action(interaction, values)
        except (SecurityError, ValueError) as error:
            await respond(interaction, str(error), error=True)

    async def on_error(self, interaction, error):
        await respond(interaction, 'Não foi possível salvar. Confira banco e permissões.', error=True)


class ToggleSelect(discord.ui.Select):
    def __init__(self, panel, settings):
        self.panel = panel
        super().__init__(placeholder='Alterar uma proteção', options=[discord.SelectOption(label=label, value=key,
            description='Ligado' if settings[key] else 'Desligado') for key,label in BOOL_LABELS.items()])

    async def callback(self, interaction):
        key = self.values[0]
        current = await self.panel.cog.repo.settings(interaction.guild.id)
        changes = {key:not current[key]}
        async def apply(confirmation):
            await self.panel.cog.change(confirmation, changes)
        await interaction.response.send_message(f'Confirmar **{BOOL_LABELS[key]}: {changes[key]}**? '
            'A observação não aplica punições. Banimento permanece opcional e exige esta confirmação.',
            view=Confirm(self.panel.cog, interaction.user.id, apply), ephemeral=True)


class ActionSelect(discord.ui.Select):
    def __init__(self, panel, *, multiple=False):
        self.panel = panel
        super().__init__(placeholder='Escolha as ações administrativas' if multiple else 'Escolha o limite para editar',
            min_values=1, max_values=len(LABELS) if multiple else 1,
            options=[discord.SelectOption(label=label, value=key) for key,label in LABELS.items()])

    async def callback(self, interaction):
        self.panel.actions = self.values
        await interaction.response.edit_message(content='Ações selecionadas: ' + ', '.join(LABELS[key] for key in self.values), view=self.panel)


class LimitsPanel(PrivateView):
    def __init__(self, cog, user_id):
        super().__init__(cog,user_id)
        self.actions = ['channel_delete']
        self.add_item(ActionSelect(self))

    @discord.ui.button(label='Editar limite',style=discord.ButtonStyle.primary, row=1)
    async def edit(self, interaction, button):
        key = self.actions[0]
        settings = await self.cog.repo.settings(interaction.guild.id)
        count, seconds = settings['limits'][key]
        async def submit(source, values):
            async def apply(confirmation):
                current = await self.cog.repo.settings(confirmation.guild.id)
                await self.cog.change(confirmation, {'limits':{**current['limits'],key:[values['count'],values['seconds']]}})
            from antinuke.rules import validate
            validate({'limits':{key:[values['count'],values['seconds']]}})
            await source.followup.send(f'Confirmar {LABELS[key]}: {values["count"]} ações em {values["seconds"]} segundos?',
                view=Confirm(self.cog,source.user.id,apply),ephemeral=True)
        await interaction.response.send_modal(NumericModal(self.cog,'Limite AntiNuke',
            [('count','Quantidade (1 a 100)',count),('seconds','Janela em segundos (1 a 120)',seconds)],submit))


class TrustedSelect(discord.ui.UserSelect):
    def __init__(self,panel):
        self.panel=panel
        super().__init__(placeholder='Pessoa já cadastrada com confiança nível 2',row=0)

    async def callback(self,interaction):
        self.panel.member_id=self.values[0].id
        await interaction.response.edit_message(content=f'Pessoa selecionada: `{self.panel.member_id}`. Selecione as ações abaixo.',view=self.panel)


class AuthorizationPanel(PrivateView):
    def __init__(self,cog,user_id):
        super().__init__(cog,user_id)
        self.member_id=None
        self.actions=[]
        self.add_item(TrustedSelect(self))
        self.add_item(ActionSelect(self,multiple=True))

    @discord.ui.button(label='Cadastrar confiança nível 2',row=4)
    async def register(self,interaction,button):
        member_id=self.member_id
        if not member_id:
            raise SecurityError('Escolha a pessoa primeiro.')
        async def apply(source):
            member=await source.guild.fetch_member(member_id)
            if member.bot:
                raise SecurityError('O acesso de confiança ao painel é destinado a pessoas.')
            await self.cog.repo.trust(source.guild.id,member_id,source.user.id)
            await self.cog.service.notify(source.guild,{},'AntiNuke • confiança administrativa concedida',
                f'Proprietário `{source.user.id}` concedeu nível 2 a `{member_id}` no cadastro compartilhado do Security.')
            await respond(source,'Confiança nível 2 salva no Security. Escolha e autorize as ações específicas separadamente.')
        await interaction.response.send_message(f'Conceder confiança nível 2 a `{member_id}`? '
            'Esse nível também dá acesso aos comandos do AntiRaid permitidos pelo Security. Não concede cargos nem isenção de monitoramento.',
            view=Confirm(self.cog,interaction.user.id,apply),ephemeral=True)

    async def save(self,interaction,minutes=0, revoke=False):
        if not self.member_id or not self.actions and not revoke:
            raise SecurityError('Escolha a pessoa e as ações primeiro.')
        member_id,actions=self.member_id,[] if revoke else list(self.actions)
        async def apply(source):
            await self.cog.repo.permissions(source.guild.id,member_id,actions,minutes)
            await self.cog.service.notify(source.guild,{},'AntiNuke • autorização alterada',
                f'Administrador `{source.user.id}` • pessoa `{member_id}` • ações {actions} • manutenção {minutes} minutos.')
            await respond(source,'Autorização salva no cadastro de confiança existente. A manutenção expira automaticamente.')
        await interaction.response.send_message(f'Confirmar alteração para `{member_id}`? Ações: {", ".join(actions) or "nenhuma"}. '
            f'Manutenção: {minutes} minutos. Autorizações comuns continuam sendo monitoradas com limites ampliados.',
            view=Confirm(self.cog,interaction.user.id,apply),ephemeral=True)

    @discord.ui.button(label='Autorizar ações',style=discord.ButtonStyle.primary,row=2)
    async def grant(self,interaction,button):
        await self.save(interaction)

    @discord.ui.button(label='Manutenção por 30 min',row=2)
    async def maintenance(self,interaction,button):
        await self.save(interaction,30)

    @discord.ui.button(label='Revogar ações e manutenção',style=discord.ButtonStyle.danger,row=3)
    async def revoke(self,interaction,button):
        member_id=self.member_id
        if not member_id:
            raise SecurityError('Escolha a pessoa primeiro.')
        async def apply(source):
            await self.cog.repo.permissions(source.guild.id,member_id,[],0)
            await self.cog.repo.permissions(source.guild.id,member_id,[],1)
            await self.cog.service.notify(source.guild,{},'AntiNuke • autorização revogada',f'Pessoa `{member_id}` • administrador `{source.user.id}`.')
            await respond(source,'Autorizações administrativas e manutenção revogadas.')
        await interaction.response.send_message('Confirmar revogação?',view=Confirm(self.cog,interaction.user.id,apply),ephemeral=True)


class ConfigPanel(PrivateView):
    def __init__(self,cog,user_id,settings):
        super().__init__(cog,user_id)
        self.add_item(ToggleSelect(self,settings))

    @discord.ui.button(label='Intervalos e backups',row=1)
    async def numeric(self,interaction,button):
        current=await self.cog.repo.settings(interaction.guild.id)
        keys=[('backup_interval','Backup: intervalo em segundos (mín. 900)'),('backup_retention','Quantidade de backups (1 a 50)'),
            ('mixed_count','Ações mistas (4 a 100)'),('mixed_window','Janela mista em segundos (5 a 120)'),('authorized_multiplier','Multiplicador autorizado (2 a 10)')]
        async def submit(source,changes):
            from antinuke.rules import validate
            validate(changes)
            async def apply(confirmation):
                await self.cog.change(confirmation,changes)
            await source.followup.send('Confirmar novos limites e frequência de backup?\n'+str(changes),
                view=Confirm(self.cog,source.user.id,apply),ephemeral=True)
        await interaction.response.send_modal(NumericModal(self.cog,'Intervalos AntiNuke',[(key,label,current[key]) for key,label in keys],submit))

    @discord.ui.button(label='Autorizações e manutenção',row=1)
    async def trust(self,interaction,button):
        await interaction.response.send_message('Reutiliza pessoas com confiança nível 2 do Security. A manutenção afeta somente as ações escolhidas; '
            'o Role Guard continua validando concessões individuais de cargos protegidos.',view=AuthorizationPanel(self.cog,interaction.user.id),ephemeral=True)

    @discord.ui.button(label='Limites por ação',row=2)
    async def limits(self,interaction,button):
        await interaction.response.send_message('Escolha a ação e clique em Editar limite.',view=LimitsPanel(self.cog,interaction.user.id),ephemeral=True)
