from __future__ import annotations

import discord

from cogs.panel_components import PanelButton, PanelRoleSelect, PanelSelect
from cogs.security import acknowledge
from security.audit import embed
from security.policy import SecurityError, SENSITIVE_MASK, is_security_owner, owner, sensitive
from security.presentation import PAGE_SIZE, reference


class ProtectedUserPicker(discord.ui.UserSelect):
    def __init__(self, panel):
        self.panel = panel
        defaults = [discord.SelectDefaultValue(id=panel.person_id, type=discord.SelectDefaultValueType.user)] if panel.person_id else []
        super().__init__(placeholder='Escolha a pessoa', row=1, default_values=defaults,
                         disabled=panel.protected is None)

    async def callback(self, interaction):
        self.panel.person_id = self.values[0].id
        await self.panel.refresh(interaction)


class ProtectedRolesPanel(discord.ui.View):
    def __init__(self, security, guild, user_id, back_action=None):
        super().__init__(timeout=900)
        self.security, self.guild, self.user_id = security, guild, user_id
        self.back_action, self.message = back_action, None
        self.role, self.person_id, self.protected, self.permission = None, None, None, None
        self.settings, self.rows, self.people = {}, [], []
        self.page = 1
        self.people_page = 1
        self.section = 'role'

    async def interaction_check(self, interaction):
        try:
            if interaction.guild_id != self.guild.id or interaction.user.id != self.user_id:
                raise SecurityError('Este painel pertence a outra pessoa. Abra o seu com /seguranca painel.')
            owner(self.guild, interaction.user.id)
            if not self.security.ready:
                raise SecurityError('Proteção indisponível.')
        except SecurityError as error:
            await self.security.report_error(interaction, error)
            return False
        return True

    async def load(self):
        owner(self.guild, self.user_id)
        async with self.security.repo.transaction(self.guild.id) as c:
            self.settings = await self.security.repo.settings(c, self.guild.id)
            self.rows = await c.fetch('SELECT role_id,requires_approval FROM protected_roles WHERE guild_id=$1 ORDER BY role_id LIMIT $2 OFFSET $3',
                self.guild.id, PAGE_SIZE, (self.page - 1) * PAGE_SIZE)
            self.protected = await self.security.repo.protected(c, self.guild.id, self.role.id) if self.role else None
            self.permission = await c.fetchrow('SELECT can_grant,can_revoke FROM role_permissions WHERE guild_id=$1 AND user_id=$2 AND role_id=$3',
                self.guild.id, self.person_id, self.role.id) if self.role and self.person_id else None
            self.people = await c.fetch('SELECT user_id,can_grant,can_revoke FROM role_permissions WHERE guild_id=$1 AND role_id=$2 '
                'AND (can_grant OR can_revoke) ORDER BY user_id LIMIT $3 OFFSET $4', self.guild.id, self.role.id, 6, (self.people_page - 1) * 6) if self.role else []
        if not self.protected:
            self.section = 'role'
        self.build()

    async def refresh(self, interaction):
        if await acknowledge(interaction):
            await self.load()
            await interaction.edit_original_response(embed=self.card(), view=self, allowed_mentions=discord.AllowedMentions.none())

    def card(self):
        fields = []
        titles = {'role': 'Proteger um cargo', 'people': 'Permissão de uma pessoa', 'list': 'Pessoas autorizadas'}
        descriptions = {
            'role': 'Escolha o cargo e use Proteger cargo para ativar a proteção dele.',
            'people': 'Escolha a pessoa e selecione Permitido ou Bloqueado. A escolha é salva imediatamente.',
            'list': 'Confira quem pode dar ou tirar o cargo selecionado. Use Permissão para editar uma pessoa.',
        }
        if self.role:
            fields += [('Cargo selecionado', reference(self.role.id, 'role'), True),
                       ('Estado', 'Protegido' if self.protected else 'Sem proteção', True)]
            if self.section == 'people' and self.person_id:
                own = is_security_owner(self.guild, self.person_id)
                grant = own or bool(self.permission and self.permission['can_grant'])
                revoke = own or bool(self.permission and self.permission['can_revoke'])
                fields.append(('Pessoa selecionada', reference(self.person_id), False))
                fields.append(('Permissão atual', ('Pode dar este cargo' if grant else 'Não pode dar este cargo') + '\n' +
                    ('Pode tirar este cargo' if revoke else 'Não pode tirar este cargo'), False))
            elif self.section == 'people':
                fields.append(('Próximo passo', 'Selecione uma pessoa no menu abaixo para configurar a permissão dela.', False))
            if self.section == 'list':
                fields.append(('Autorizados • página ' + str(self.people_page), '\n\n'.join(reference(row['user_id']) +
                    '\nDar: ' + ('Sim' if row['can_grant'] else 'Não') + ' • Tirar: ' + ('Sim' if row['can_revoke'] else 'Não')
                    for row in self.people) or 'Nenhuma pessoa cadastrada. Proprietários já possuem acesso.', False))
            if sensitive(self.role) or any(channel.overwrites_for(self.role).pair()[0].value & SENSITIVE_MASK for channel in self.guild.channels):
                fields.append(('Cargo sensível', 'Concessões sem permissão são removidas. Se este cargo for retirado, haverá aviso: cargos com poderes sensíveis não são devolvidos automaticamente.', False))
        if self.section == 'role':
            fields.append(('Cargos cadastrados • página ' + str(self.page), '\n\n'.join(reference(row['role_id'], 'role') for row in self.rows) or 'Nenhum cargo protegido ainda.', False))
            if self.protected:
                fields.append(('Próximo passo', 'Escolha **Permissão** no menu para liberar alguém ou **Autorizados** para consultar a lista. '
                    'Desproteger apaga as permissões vinculadas a este cargo.', False))
        if not self.settings['enabled']:
            fields.append(('Proteção geral desligada', 'Ligue a proteção no painel principal para fiscalizar estes cargos.', False))
        fields.append(('Punição imediata', 'Dar ou tirar este cargo sem permissão já aciona a retirada de Administrador/Gerenciar cargos do responsável. '
            'Não precisa repetir nem atingir o limite em massa. Pessoas autorizadas e proprietários são isentos desta punição individual.', False))
        return embed('Cargos protegidos • ' + titles[self.section], descriptions[self.section], fields=fields, neutral=True,
            footer='Proprietários já têm acesso • O limite em massa continua valendo • Reversões dependem da hierarquia')

    def build(self):
        self.clear_items()
        async def choose(i, role):
            if self.role is None or self.role.id != role.id:
                self.person_id = None
                self.people_page = 1
            self.role = role
            await self.refresh(i)
        role = self.role
        protected = self.protected is not None
        async def navigate(i, target):
            if target == 'back' and self.back_action:
                await self.back_action(i)
                return
            if target not in ('role', 'people', 'list') or (target != 'role' and self.protected is None):
                raise SecurityError('Primeiro escolha um cargo e ative a proteção dele.')
            self.section = target
            await self.refresh(i)
        options = [discord.SelectOption(label='Escolher cargo', value='role', default=self.section == 'role')]
        if protected:
            options += [discord.SelectOption(label='Permissão', value='people', default=self.section == 'people'),
                        discord.SelectOption(label='Autorizados', value='list', default=self.section == 'list')]
        if self.back_action:
            options.append(discord.SelectOption(label='Voltar ao painel', value='back'))
        self.add_item(PanelSelect(navigate, placeholder='O que deseja fazer?', row=0, options=options))
        if self.section == 'role':
            self.add_item(PanelRoleSelect(choose, placeholder='Escolha o cargo', row=1, selected_id=self.role.id if self.role else None))
        async def toggle(i):
            if role is None or self.role is None or self.role.id != role.id:
                raise SecurityError('Escolha novamente o cargo.')
            if not await acknowledge(i):
                return
            await self.security.service.protect(self.guild, i.user, role, not protected,
                'Cadastro pelo painel de cargos protegidos')
            self.section = 'people' if not protected else 'role'
            await self.refresh(i)
        if self.section == 'role' and role is not None:
            self.add_item(PanelButton(toggle, label='Desproteger cargo' if protected else 'Proteger cargo', row=2,
                style=discord.ButtonStyle.danger if protected else discord.ButtonStyle.success, disabled=role is None))
        if self.section == 'people':
            self.add_item(ProtectedUserPicker(self))
        person_id = self.person_id
        async def access(i, value):
            if role is None or self.role is None or self.role.id != role.id or self.person_id != person_id or person_id is None:
                raise SecurityError('A seleção mudou. Escolha novamente a pessoa e o cargo.')
            if not await acknowledge(i):
                return
            await self.security.service.authorize_protected(self.guild, i.user, person_id, role, value == 'yes')
            await self.refresh(i)
        own = is_security_owner(self.guild, person_id)
        allowed = own or bool(self.permission and self.permission['can_grant'] and self.permission['can_revoke'])
        denied = not own and (not self.permission or not (self.permission['can_grant'] or self.permission['can_revoke']))
        if self.section == 'people':
            self.add_item(PanelSelect(access, placeholder='Pode dar e tirar este cargo?', row=2,
                disabled=not protected or person_id is None or is_security_owner(self.guild, person_id), options=[
                    discord.SelectOption(label='Permitido dar e tirar', value='yes', default=allowed),
                    discord.SelectOption(label='Bloqueado dar e tirar', value='no', default=denied)]))
        async def previous(i):
            self.page = max(1, self.page - 1)
            await self.refresh(i)
        async def next_page(i):
            self.page += 1
            await self.refresh(i)
        if self.section == 'role' and (self.page > 1 or len(self.rows) == PAGE_SIZE):
            pages = []
            if self.page > 1:
                pages.append(discord.SelectOption(label='Página anterior', value='previous'))
            if len(self.rows) == PAGE_SIZE:
                pages.append(discord.SelectOption(label='Próxima página', value='next'))
            async def page(i, value):
                if value == 'next':
                    await next_page(i)
                else:
                    await previous(i)
            self.add_item(PanelSelect(page, placeholder=f'Cargos • página {self.page}', row=3, options=pages))
        if self.section == 'list' and (self.people_page > 1 or len(self.people) == 6):
            async def previous_people(i):
                self.people_page = max(1, self.people_page - 1)
                await self.refresh(i)
            async def next_people(i):
                self.people_page += 1
                await self.refresh(i)
            pages = []
            if self.people_page > 1:
                pages.append(discord.SelectOption(label='Página anterior', value='previous'))
            if len(self.people) == 6:
                pages.append(discord.SelectOption(label='Próxima página', value='next'))
            async def people_page(i, value):
                if value == 'next':
                    await next_people(i)
                else:
                    await previous_people(i)
            self.add_item(PanelSelect(people_page, placeholder=f'Autorizados • página {self.people_page}', row=1, options=pages))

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
