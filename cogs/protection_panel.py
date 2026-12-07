from __future__ import annotations

import discord

from cogs.panel_components import PanelButton, PanelSelect
from cogs.security import acknowledge
from security.audit import embed
from security.policy import SecurityError, owner
from security.presentation import ACTIONS, PAGE_SIZE, reference, result_label


class LimitModal(discord.ui.Modal):
    def __init__(self, panel):
        super().__init__(title='Limite de alterações em massa', timeout=300)
        self.panel = panel
        self.limit = discord.ui.TextInput(label='Quantas ações por tipo em 15s? (2 a 100)',
            default=str(panel.settings['mass_threshold']), max_length=3)
        self.add_item(self.limit)

    async def on_submit(self, interaction):
        if not await self.panel.interaction_check(interaction):
            return
        value = self.limit.value.strip()
        if not value.isascii() or not value.isdecimal() or not 2 <= int(value) <= 100:
            raise SecurityError('Escolha um número de 2 a 100.')
        await self.panel.save(interaction, {'mass_threshold': int(value)})

    async def on_error(self, interaction, error):
        await self.panel.security.report_error(interaction, error)


class LogChannelPicker(discord.ui.ChannelSelect):
    def __init__(self, panel):
        self.panel = panel
        channel = panel.guild.get_channel(panel.settings['log_channel_id']) if panel.settings['log_channel_id'] else None
        defaults = [discord.SelectDefaultValue(id=panel.settings['log_channel_id'],
            type=discord.SelectDefaultValueType.channel)] if isinstance(channel, discord.TextChannel) else []
        super().__init__(placeholder='Escolha o canal de avisos', channel_types=[discord.ChannelType.text],
            default_values=defaults, row=1)

    async def callback(self, interaction):
        await self.panel.save(interaction, {'log_channel_id': self.values[0].id})


class ProtectionPanel(discord.ui.View):
    def __init__(self, security, guild, user_id):
        super().__init__(timeout=900)
        self.security, self.guild, self.user_id = security, guild, user_id
        self.settings = {}
        self.history = False
        self.section = 'home'
        self.page = 1
        self.rows = []
        self.message = None

    async def interaction_check(self, interaction):
        try:
            if interaction.guild_id != self.guild.id or interaction.user.id != self.user_id:
                raise SecurityError('Este painel pertence a outra pessoa. Abra o seu com /seguranca painel.')
            owner(self.guild, interaction.user.id)
            if not self.security.ready:
                raise SecurityError('Proteção indisponível. Confira a conexão com o banco e as migrations 001 e 003.')
        except SecurityError as error:
            await self.security.report_error(interaction, error)
            return False
        return True

    async def load(self):
        owner(self.guild, self.user_id)
        async with self.security.repo.transaction(self.guild.id) as c:
            self.settings = await self.security.repo.settings(c, self.guild.id)
            self.rows = await c.fetch(
                "SELECT id,action,executor_id,target_id,role_id,created_at,details->>'result' AS result "
                'FROM security_logs WHERE guild_id=$1 ORDER BY created_at DESC,id LIMIT $2 OFFSET $3',
                self.guild.id, PAGE_SIZE, (self.page - 1) * PAGE_SIZE) if self.history else []
        self.build()

    async def refresh(self, interaction):
        if await acknowledge(interaction):
            await self.load()
            await interaction.edit_original_response(embed=self.card(), view=self, allowed_mentions=discord.AllowedMentions.none())

    async def save(self, interaction, changes):
        if not await acknowledge(interaction):
            return
        await self.security.service.configure(self.guild, interaction.user, changes,
            'Painel de proteção de cargos')
        await self.refresh(interaction)

    def card(self):
        if self.history:
            fields = [(ACTIONS.get(row['action'], 'Evento de cargos'),
                f'Registro `{row["id"]}` • {discord.utils.format_dt(row["created_at"], "f")}\n'
                f'Responsável: {reference(row["executor_id"])}\n{result_label(row["result"])}', False)
                for row in self.rows]
            return embed('Histórico da proteção', f'Página {self.page}. Os registros antigos foram preservados.',
                fields=fields or [('Histórico', 'Nenhum registro nesta página.', False)], neutral=True)
        return embed('Configurações da proteção' if self.section == 'settings' else 'Proteção do servidor',
            'Escolha o canal e o ajuste que deseja alterar.' if self.section == 'settings' else 'Use o menu para escolher o que deseja fazer.', neutral=True,
            fields=[('Proteção', 'Ligada' if self.settings['enabled'] else 'Desligada', True),
                ('Limite em massa', f'{self.settings["mass_threshold"]} ações por tipo em 15 segundos', True),
                ('Ações em massa', 'Cargos alterados, membros em timeout ou canais excluídos. Contagens separadas por tipo e responsável.', False),
                ('Punir ativação de Administrador', 'Ativada' if self.settings.get('block_admin_activation', False) else 'Desativada', True),
                ('Devolução de cargos', 'Somente cargos protegidos, quando seguros e removidos sem autorização.', False),
                ('Canal de avisos', reference(self.settings['log_channel_id'], 'channel'), False),
                ('Ao atingir o limite', 'Cargos: soma concessões e retiradas e tenta desfazer concessões. Timeouts/canais: retira cargos sensíveis do responsável e tenta reverter os timeouts confirmados. Canais excluídos não são recriados.', False),
                ('Limites de segurança', 'Proprietários são isentos. A autoria precisa ser confirmada e o bot precisa estar acima dos cargos. '
                 'Cargos sensíveis removidos não são devolvidos automaticamente.', False)],
            footer='Cidade Legacy • Configurações salvas ao alterar • Painel válido por 15 minutos')

    def build(self):
        self.clear_items()
        enabled = self.settings['enabled']
        async def toggle(i):
            await self.save(i, {'enabled': not enabled})
        async def protected(i):
            if not await acknowledge(i):
                return
            from cogs.protected_roles_panel import ProtectedRolesPanel
            async def back(interaction):
                if not await acknowledge(interaction):
                    return
                root = ProtectionPanel(self.security, self.guild, self.user_id)
                await root.load()
                root.message = self.message
                self.security.panels.add(root)
                await interaction.edit_original_response(embed=root.card(), view=root, allowed_mentions=discord.AllowedMentions.none())
                panel.stop()
            panel = ProtectedRolesPanel(self.security, self.guild, self.user_id, back_action=back)
            await panel.load()
            panel.message = self.message
            self.security.panels.add(panel)
            await i.edit_original_response(embed=panel.card(), view=panel, allowed_mentions=discord.AllowedMentions.none())
            self.stop()
        async def navigate(i, value):
            if value == 'roles':
                await protected(i)
                return
            self.section = value
            self.history = value == 'history'
            self.page = 1
            await self.refresh(i)
        self.add_item(PanelSelect(navigate, placeholder='O que deseja fazer?', row=0, options=[
            discord.SelectOption(label=label, value=value, default=self.section == value) for value, label in [
                ('home', 'Visão geral'), ('roles', 'Cargos protegidos'), ('settings', 'Configurações'), ('history', 'Histórico')]]))
        if self.history:
            options = []
            if self.page > 1:
                options.append(discord.SelectOption(label='Página anterior', value='previous'))
            if len(self.rows) == PAGE_SIZE:
                options.append(discord.SelectOption(label='Próxima página', value='next'))
            if options:
                async def page(i, value):
                    self.page = max(1, self.page + (1 if value == 'next' else -1))
                    await self.refresh(i)
                self.add_item(PanelSelect(page, placeholder=f'Histórico • página {self.page}', row=1, options=options))
        elif self.section == 'settings':
            self.add_item(LogChannelPicker(self))
            async def setting(i, value):
                if value == 'limit':
                    await i.response.send_modal(LimitModal(self))
                elif value in {'admin_on', 'admin_off'}:
                    await self.save(i, {'block_admin_activation': value == 'admin_on'})
            self.add_item(PanelSelect(setting, placeholder='Qual ajuste deseja alterar?', row=2, options=[
                discord.SelectOption(label='Alterar limite em massa', value='limit', description=f'Atual: {self.settings["mass_threshold"]} ações por tipo em 15 segundos'),
                discord.SelectOption(label='Desativar punição por ativar Admin' if self.settings.get('block_admin_activation', False)
                    else 'Ativar punição por ativar Admin',
                    value='admin_off' if self.settings.get('block_admin_activation', False) else 'admin_on',
                    description='Desativar o Admin concedido e retirar cargos de poder do autor')]))
        else:
            self.add_item(PanelButton(toggle, label='Desligar proteção' if enabled else 'Ligar proteção', row=1,
                style=discord.ButtonStyle.secondary if enabled else discord.ButtonStyle.success))

    async def on_error(self, interaction, error, item):
        await self.security.report_error(interaction, error)

    async def on_timeout(self):
        for item in self.children:
            item.disabled = True
        if self.message:
            try:
                await self.message.edit(view=self)
            except discord.HTTPException:
                pass
