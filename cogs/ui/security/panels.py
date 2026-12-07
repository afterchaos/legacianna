import discord

from protection.common.interactions import acknowledge, respond
from protection.configuration import mode_label
from security.audit import embed
from security.policy import SecurityError, owner

LABELS = {'home': 'Visão geral', 'mensagens': 'Mensagens', 'antiraid': 'Entradas e ataques coordenados',
          'cargos': 'Cargos protegidos', 'quarentena': 'Quarentena', 'recovery': 'Recuperação', 'antinuke': 'Proteção administrativa',
          'emergencia': 'Emergência compartilhada'}
NUMBERS = {
    'spam': ('mensagens', 'Flood e menções', [('flood_count', 'Mensagens para detectar flood'), ('window_seconds', 'Janela de mensagens (segundos)'),
        ('repeat_count', 'Mensagens repetidas'), ('mention_count', 'Menções na mensagem'), ('broadcast_count', 'Mensagens com everyone/here')]),
    'penalties': ('mensagens', 'Punições', [('second_minutes', 'Segundo caso (minutos)'), ('third_minutes', 'Terceiro caso (minutos)'),
        ('severe_minutes', 'Caso grave (minutos)'), ('history_days', 'Histórico considerado (dias)')]),
    'joins': ('antiraid', 'Entradas de membros', [('alert_count', 'Entradas para alerta'), ('alert_window', 'Janela do alerta (segundos)'),
        ('raid_count', 'Entradas para raid'), ('raid_window', 'Janela de raid (segundos)'), ('young_days', 'Conta recente (dias)')]),
    'structure': ('antiraid', 'Fallback administrativo do AntiRaid', [('channel_delete_count', 'Canais excluídos para conter'), ('channel_create_count', 'Canais criados para conter'),
        ('destructive_window', 'Janela estrutural (segundos)')]),
    'bursts': ('antiraid', 'Rajadas de mensagens de bots', [('burst_count', 'Mensagens em rajada'), ('burst_window', 'Janela da rajada (segundos)')]),
    'containment': ('antiraid', 'AntiRaid: contenção de mensagens', [('timeout_minutes', 'Timeout do atacante (minutos)'),
        ('broadcast_count', 'Mensagens com everyone/here'), ('broadcast_window', 'Janela de everyone/here (segundos)'), ('mention_count', 'Menções por mensagem')]),
    'emergency': ('antiraid', 'Emergência compartilhada: slowmode', [('slowmode_seconds', 'Slowmode durante emergência (segundos)')]),
    'verification': ('antiraid', 'Quarentena e verificação', [('minimum_stay', 'Permanência mínima (segundos)'), ('verification_days', 'Idade mínima da conta (dias)')]),
    'roles': ('cargos', 'Timeouts e cargos sem AntiNuke ativo', [('mass_threshold', 'Ações por tipo em 15 segundos')]),
    'recovery': ('antiraid', 'Reset por template: espera de estabilidade', [('recovery_quiet_seconds', 'Sem atividade antes do reset (segundos)')]),
}
FEATURES = {
    'mensagens': [('ai_enabled', 'Análise contextual por IA')],
    'emergencia': [('pause_invites', 'Pausar convites na emergência'), ('restrict_messages', 'Restringir envio nos canais escolhidos'),
        ('restrict_mentions', 'Restringir menções nos canais escolhidos'), ('slowmode', 'Aplicar slowmode nos canais escolhidos')],
    'antiraid': [('block_links', 'Bloquear links durante raid'), ('strict_spam', 'Apertar limites durante raid'),
        ('remove_attacker_roles', 'Retirar poderes por ataque de mensagens'), ('timeout_attackers', 'Timeout por ataque de mensagens'),
        ('quarantine_new', 'Verificar entradas durante raid confirmada')],
    'cargos': [('block_admin_activation', 'Conter ativação indevida de Administrador')],
}


class OwnedView(discord.ui.View):
    def __init__(self, cog, user_id):
        super().__init__(timeout=600)
        self.cog, self.user_id = cog, user_id

    async def interaction_check(self, interaction):
        try:
            if not interaction.guild or interaction.user.id != self.user_id:
                raise SecurityError('Abra seu próprio /seguranca painel.')
            owner(interaction.guild, interaction.user.id)
            return True
        except SecurityError as error:
            await respond(interaction, str(error), error=True)
            return False

    async def on_error(self, interaction, error, item):
        await self.cog.cog_app_command_error(interaction, error)


class SetupPicker(discord.ui.ChannelSelect):
    def __init__(self, wizard, key, label, row, *, multi=False):
        self.wizard, self.key = wizard, key
        kinds = [discord.ChannelType.text, discord.ChannelType.forum] if multi else [discord.ChannelType.text]
        super().__init__(placeholder=label, channel_types=kinds, min_values=0 if multi else 1,
                         max_values=25 if multi else 1, row=row)

    async def callback(self, interaction):
        self.wizard.values[self.key] = [value.id for value in self.values] if self.key == 'lockdown' else self.values[0].id
        await interaction.response.edit_message(content=self.wizard.summary(), allowed_mentions=discord.AllowedMentions.none())


class QuarantinePicker(discord.ui.RoleSelect):
    def __init__(self, wizard):
        self.wizard = wizard
        super().__init__(placeholder='Cargo dedicado de quarentena, sem permissões', row=2)

    async def callback(self, interaction):
        self.wizard.values['quarantine'] = self.values[0].id
        await interaction.response.edit_message(content=self.wizard.summary(), allowed_mentions=discord.AllowedMentions.none())


class SetupWizard(OwnedView):
    def __init__(self, cog, user_id, settings):
        super().__init__(cog, user_id)
        anti = settings['antiraid']
        self.values = dict(logs=anti['log_channel_id'], verification=anti['verification_channel_id'],
                           quarantine=anti['quarantine_role_id'], lockdown=list(anti['lockdown_channels']))
        self.add_item(SetupPicker(self, 'logs', 'Canal privado geral (fallback dos registros)', 0))
        self.add_item(SetupPicker(self, 'verification', 'Canal de verificação, distinto dos registros', 1))
        self.add_item(QuarantinePicker(self))
        self.add_item(SetupPicker(self, 'lockdown', 'Canais que serão restringidos durante uma raid', 3, multi=True))

    def summary(self):
        values = self.values
        return ('**Configuração guiada**\n'
            f'Registros gerais: {"<#" + str(values["logs"]) + ">" if values["logs"] else "não escolhido"}\n'
            f'Verificação: {"<#" + str(values["verification"]) + ">" if values["verification"] else "não escolhido"}\n'
            f'Quarentena: {"<@&" + str(values["quarantine"]) + ">" if values["quarantine"] else "não escolhido"}\n'
            f'Lockdown: {len(values["lockdown"])} canais.\n'
            'Selecione os recursos e salve. Os destinos por categoria ficam em Canais de logs no painel. O modo e a reconstrução são configurados separadamente.')

    @discord.ui.button(label='Validar e salvar', style=discord.ButtonStyle.success, row=4)
    async def save(self, interaction, button):
        if not await acknowledge(interaction):
            return
        await self.cog.configuration.setup(interaction.guild, interaction.user, **self.values)
        await respond(interaction, 'Canais e cargo salvos nos três módulos. Use /seguranca modo para escolher observar ou proteger.')


class NumericModal(discord.ui.Modal):
    def __init__(self, picker, key):
        area, label, fields = NUMBERS[key]
        super().__init__(title=label, timeout=300)
        self.picker, self.area, self.inputs, self.key = picker, area, {}, key
        for field, title in fields:
            value = discord.ui.TextInput(label=title[:45], default=str(picker.settings[area][field]), max_length=7)
            self.inputs[field] = value
            self.add_item(value)

    async def on_submit(self, interaction):
        if not await self.picker.interaction_check(interaction) or not await acknowledge(interaction):
            return
        try:
            if self.key == 'structure':
                from protection.common.runtime import structural_owner
                if await structural_owner(self.picker.cog.bot, interaction.guild.id) == 'antinuke':
                    raise SecurityError('O AntiNuke assumiu a proteção administrativa. Edite os limites em /antinuke limits.')
            values = {key: int(field.value.strip()) for key, field in self.inputs.items()}
            await self.picker.cog.configuration.update(interaction.guild, interaction.user, {self.area: values})
            await respond(interaction, 'Limites salvos. Consulte /seguranca status.')
        except (ValueError, SecurityError) as error:
            await respond(interaction, str(error) or 'Use números inteiros dentro dos limites.', error=True)

    async def on_error(self, interaction, error):
        await self.picker.cog.cog_app_command_error(interaction, error)


class NumberSelect(discord.ui.Select):
    def __init__(self, picker):
        self.picker = picker
        super().__init__(placeholder='Quais limites deseja ajustar?', options=[
            discord.SelectOption(label=label, value=key) for key, (_, label, _) in NUMBERS.items()
            if key != 'structure' or not picker.nuke_active])

    async def callback(self, interaction):
        if self.values[0] == 'structure':
            from protection.common.runtime import structural_owner
            if await structural_owner(self.picker.cog.bot, interaction.guild.id) == 'antinuke':
                raise SecurityError('O AntiNuke assumiu a proteção administrativa. Edite os limites em /antinuke limits.')
        await interaction.response.send_modal(NumericModal(self.picker, self.values[0]))


class LimitPicker(OwnedView):
    def __init__(self, cog, user_id, settings):
        super().__init__(cog, user_id)
        self.settings = settings
        self.nuke_active = settings.get('antinuke', {}).get('enabled', False) and not settings.get('antinuke', {}).get('observe', True)
        self.add_item(NumberSelect(self))


class FeatureSelect(discord.ui.Select):
    def __init__(self, panel, area, settings):
        self.panel, self.area, self.settings = panel, 'antiraid' if area == 'emergencia' else area, settings
        super().__init__(placeholder='Selecione uma opção para ligar ou desligar', options=[
            discord.SelectOption(label=label, value=key, description='Ligado' if settings[key] else 'Desligado')
            for key, label in FEATURES[area]])

    async def callback(self, interaction):
        if not await acknowledge(interaction):
            return
        current = await self.panel.cog.configuration.read(interaction.guild.id)
        key = self.values[0]
        enabled = not current[self.area][key]
        await self.panel.cog.configuration.update(interaction.guild, interaction.user, {self.area: {key: enabled}})
        await respond(interaction, f'Opção {"ligada" if enabled else "desligada"}. Abra o painel para atualizar a lista.')


class FeaturePanel(OwnedView):
    def __init__(self, cog, user_id, area, settings):
        super().__init__(cog, user_id)
        self.add_item(FeatureSelect(self, area, settings))


class EmergencyChannels(OwnedView):
    def __init__(self, cog, user_id, settings):
        super().__init__(cog, user_id)
        self.values = {'lockdown': list(settings['lockdown_channels'])}
        self.add_item(SetupPicker(self, 'lockdown', 'Canais da emergência compartilhada', 0, multi=True))

    def summary(self):
        return f'Emergência compartilhada: {len(self.values["lockdown"])} canais selecionados. AntiRaid e AntiNuke usam a mesma seleção. Sem canais, a pausa de convites deve estar ativa.'

    @discord.ui.button(label='Salvar canais da emergência', style=discord.ButtonStyle.primary, row=1)
    async def save(self, interaction, button):
        if not await acknowledge(interaction):
            return
        settings = await self.cog.configuration.read(interaction.guild.id)
        proposed = {**settings['antiraid'], 'lockdown_channels': self.values['lockdown']}
        self.cog.configuration.components()['antiraid'].service.validate_lockdown(interaction.guild, proposed)
        await self.cog.configuration.update(interaction.guild, interaction.user, {'antiraid': {'lockdown_channels': self.values['lockdown']}})
        await respond(interaction, 'Canais da emergência compartilhada salvos. Essa seleção não muda o modo nem solicita lockdown.')


class AreaSelect(discord.ui.Select):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Escolha uma área da segurança', options=[
            discord.SelectOption(label=label, value=key) for key, label in LABELS.items()])

    async def callback(self, interaction):
        if not await acknowledge(interaction):
            return
        self.panel.area = self.values[0]
        settings = await self.panel.cog.configuration.read(interaction.guild.id)
        await interaction.edit_original_response(embed=self.panel.card(interaction.guild, settings), view=self.panel)


class SecurityPanel(OwnedView):
    def __init__(self, cog, user_id):
        super().__init__(cog, user_id)
        self.area = 'home'
        self.add_item(AreaSelect(self))

    def card(self, guild, settings):
        descriptions = {
            'home': 'Mensagens: infrações individuais. AntiRaid: entradas e ataques coordenados. AntiNuke: ataques administrativos e backups reais. Cargos: autorizações individuais.',
            'antinuke': 'Abra AntiNuke neste painel ou /antinuke config. Quando ativo em proteção, assume ataques administrativos; AntiRaid mantém entradas e spam coordenado. Restore usa backup real com prévia e confirmação.',
            'mensagens': 'Conteúdo, links, palavras e infrações individuais de pessoas. Bots e webhooks são fiscalizados pelo AntiRaid.',
            'antiraid': 'Entradas, bots maliciosos e spam coordenado. Quando AntiNuke protege, limites administrativos ficam em /antinuke limits; os limites estruturais do AntiRaid servem de fallback.',
            'cargos': 'Autorizações individuais de cargos protegidos e reversão de timeouts abusivos. Ataques administrativos ficam no AntiNuke ativo; os controles antigos servem de fallback.',
            'quarentena': 'Use /seguranca quarentena para restringir ou liberar um membro. A verificação pública não concede liberação automática a suspeitos.',
            'recovery': 'Use /seguranca recuperacao e escolha a origem: backup real preserva recursos extras legítimos; template faz reset completo e apaga mensagens. Reset automático fica suspenso enquanto AntiNuke protege. Reset manual exige confirmação.',
            'emergencia': 'Uma única configuração para AntiRaid e AntiNuke: convites, canais, menções e slowmode. Cada módulo mantém sua própria solicitação de lockdown. Use /seguranca emergencia para conter ou revisar a solicitação.',
        }
        fields = []
        for area in ('mensagens', 'antiraid', 'antinuke', 'cargos'):
            if area not in settings:
                continue
            issues = self.cog.configuration.issues(guild, area, settings[area]) if settings[area]['enabled'] else []
            fields.append((LABELS[area], mode_label(settings[area], issues=issues), True))
            if issues:
                fields.append((f'Pendência em {LABELS[area]}', '\n'.join(issues), False))
        nuke = settings.get('antinuke', {})
        nuke_active = nuke.get('enabled', False) and not nuke.get('observe', True)
        fields.append(('Ataques administrativos', 'AntiNuke; limites de fallback suspensos' if nuke_active else 'Fallback AntiRaid / Security', False))
        reset = 'Suspenso enquanto AntiNuke protege' if nuke_active else 'Autorizado' if settings['antiraid']['recovery_enabled'] else 'Não autorizado'
        fields.append(('Reset automático pelo template', reset, False))
        fields.append(('Recuperação', '/seguranca recuperacao • escolha backup real ou template', False))
        return embed(f'Segurança • {LABELS[self.area]}', descriptions[self.area], fields=fields)

    @discord.ui.button(label='AntiNuke e backups reais', style=discord.ButtonStyle.primary, row=4)
    async def antinuke(self, interaction, button):
        if not await acknowledge(interaction):
            return
        cog = self.cog.bot.get_cog('AntiNuke')
        if cog is None:
            raise SecurityError('AntiNuke indisponível. Confira a migration 009 e reinicie.')
        await cog.config.callback(cog, interaction)

    @discord.ui.button(label='Canais e cargo', style=discord.ButtonStyle.primary, row=1)
    async def setup(self, interaction, button):
        await self.cog.open_setup(interaction)

    @discord.ui.button(label='Ajustar limites', row=1)
    async def limits(self, interaction, button):
        if not await acknowledge(interaction):
            return
        settings = await self.cog.configuration.read(interaction.guild.id)
        await interaction.followup.send('Escolha o grupo de limites.', ephemeral=True,
            view=LimitPicker(self.cog, self.user_id, settings))

    @discord.ui.button(label='Opções da área', row=1)
    async def features(self, interaction, button):
        if not await acknowledge(interaction):
            return
        if self.area == 'antinuke':
            await self.antinuke.callback(interaction)
            return
        if self.area not in FEATURES:
            raise SecurityError('Selecione Mensagens, AntiRaid ou Cargos no menu. Reconstrução tem autorização separada.')
        settings = await self.cog.configuration.read(interaction.guild.id)
        await interaction.followup.send('Escolha uma opção para alternar.', ephemeral=True,
            view=FeaturePanel(self.cog, self.user_id, self.area, settings['antiraid' if self.area == 'emergencia' else self.area]))

    @discord.ui.button(label='Canais da emergência', row=4)
    async def emergency_channels(self, interaction, button):
        if not await acknowledge(interaction):
            return
        settings = await self.cog.configuration.read(interaction.guild.id)
        view = EmergencyChannels(self.cog, self.user_id, settings['antiraid'])
        await interaction.followup.send(view.summary(), view=view, ephemeral=True)

    @discord.ui.button(label='Gerenciar cargos protegidos', row=2)
    async def roles(self, interaction, button):
        from cogs.protected_roles_panel import ProtectedRolesPanel
        if not await acknowledge(interaction):
            return
        security = self.cog.bot.get_cog('Security')
        panel = ProtectedRolesPanel(security, interaction.guild, interaction.user.id)
        await panel.load()
        panel.message = await interaction.followup.send(embed=panel.card(), view=panel,
            ephemeral=True, wait=True, allowed_mentions=discord.AllowedMentions.none())
        security.panels.add(panel)

    @discord.ui.button(label='Filtros e exceções', row=2)
    async def filters(self, interaction, button):
        from cogs.ui.security.lists import FilterPanel
        if not await acknowledge(interaction):
            return
        settings = await self.cog.configuration.read(interaction.guild.id)
        await interaction.followup.send('Filtros de mensagens. As exceções abaixo valem somente para links.',
            view=FilterPanel(self.cog, self.user_id, settings['mensagens']), ephemeral=True)

    @discord.ui.button(label='Avançado (JSON)', row=2)
    async def advanced(self, interaction, button):
        if self.area == 'mensagens':
            from cogs.automod import SettingsModal
            cog = self.cog.bot.get_cog('Automod')
            settings = cog.repo.peek_settings(interaction.guild.id)
            if settings is None:
                raise SecurityError('Atualize o painel antes de abrir as opções avançadas.')
            await interaction.response.send_modal(SettingsModal(cog, 'config', settings))
        elif self.area == 'antiraid':
            from cogs.antiraid import SettingsPanel
            cog = self.cog.bot.get_cog('AntiRaid')
            settings = cog.service.configs.get(interaction.guild.id)
            await interaction.response.send_message('Avançado: os bots esperados na entrada não ficam isentos de contenção.',
                ephemeral=True, view=SettingsPanel(cog, self.user_id, settings))
        else:
            raise SecurityError('Selecione Mensagens ou AntiRaid para as opções avançadas.')

    @discord.ui.button(label='Publicar botão de verificação', row=3)
    async def publish_verification(self, interaction, button):
        if not await acknowledge(interaction):
            return
        anti = await self.cog.anti_access(interaction)
        async with anti.service.locks[interaction.guild.id % 64]:
            async with anti.repo.guard(interaction.guild.id):
                settings = await anti.repo.settings(interaction.guild.id)
                anti.service.validate_setup(interaction.guild, settings)
                channel = interaction.guild.get_channel(settings['verification_channel_id'])
                message = None
                if settings.get('verification_message_id'):
                    try:
                        message = await channel.fetch_message(settings['verification_message_id'])
                    except discord.NotFound:
                        pass
                text = '**Verificação de acesso**\nUse o botão para verificar as condições de entrada. Casos suspeitos exigem revisão da equipe.'
                if message:
                    if message.author.id != self.cog.bot.user.id:
                        raise SecurityError('A mensagem de verificação salva não pertence ao bot.')
                    await message.edit(content=text, view=anti.view, allowed_mentions=discord.AllowedMentions.none())
                else:
                    message = await channel.send(text, view=anti.view, allowed_mentions=discord.AllowedMentions.none())
                await anti.repo.update(interaction.guild.id, {'verification_message_id': message.id})
                anti.service.configs[interaction.guild.id] = {**settings, 'verification_message_id': message.id}
        await respond(interaction, 'Botão de verificação publicado ou atualizado. O modo de proteção foi preservado.')

    @discord.ui.button(label='Canais de logs', style=discord.ButtonStyle.primary, row=3)
    async def logs(self, interaction, button):
        from cogs.ui.security.logs import LogChannelsPanel
        if not await acknowledge(interaction):
            return
        settings = await self.cog.configuration.read(interaction.guild.id)
        panel = LogChannelsPanel(self.cog, interaction.guild.id, self.user_id, settings['cargos'].get('log_channels', {}))
        await interaction.followup.send(panel.summary(), view=panel, ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none())
