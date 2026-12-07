"""Public console: one navigation menu and only the selected area's actions."""
import discord

from cogs.ui.security.panels import OwnedView, SecurityPanel as DetailedActions, LimitPicker, FeaturePanel
from cogs.ui.security.administration import Confirm, NumericModal
from protection.common.interactions import acknowledge, respond
from protection.configuration import mode_label
from security.audit import embed
from security.policy import SecurityError

SECTIONS = {
    'home': ('Início', 'Escolha uma área no menu. Configurar proteção não executa recuperação nem reset.'),
    'protection': ('Proteção', 'Controle de mensagens, entradas e ataques administrativos. Cada proteção tem seu próprio modo.'),
    'configuration': ('Configurações', 'Canais, registros, filtros e limites. Os ajustes avançados ficam apenas nesta área.'),
    'recovery': ('Recuperação', 'Backup restaura uma cópia real. Reset por template substitui a estrutura e apaga mensagens.'),
    'emergency': ('Emergência', 'Conter um ataque ou revisar as medidas pendentes. Uma única configuração de emergência.'),
    'members': ('Membros e cargos', 'Cargos protegidos, autorizações e quarentena de membros.'),
    'history': ('Histórico', 'Consultar ocorrências e o estado atual sem alterar o servidor.'),
}
ACTIONS = {
    'home': [('status', 'Ver estado da segurança')],
    'protection': [('modes', 'Alterar modo das proteções'), ('administration', 'Ajustar proteção administrativa')],
    'configuration': [('general_logs', 'Canal geral de registros'), ('setup', 'Quarentena e verificação (opcional)'), ('logs', 'Destinos dos registros por categoria'), ('filters', 'Filtros de mensagens'),
        ('limits', 'Limites de mensagens e entradas'), ('options', 'Opções de mensagens e entradas'), ('technical', 'Ajustes técnicos avançados'),
        ('simulate', 'Simular proteção sem punir')],
    'recovery': [('backups', 'Listar backups'), ('create_backup', 'Criar backup agora'), ('restore', 'Restaurar backup'),
        ('template', 'Reset pelo template'), ('backup_settings', 'Backups automáticos'), ('jobs', 'Acompanhar ou retomar recuperação'),
        ('automatic_reset', 'Reset automático por template (avançado)')],
    'emergency': [('contain', 'Aplicar contenção emergencial'), ('release', 'Revisar e liberar emergência'),
        ('emergency_channels', 'Canais da emergência'), ('emergency_options', 'Regras da emergência')],
    'members': [('roles', 'Cargos protegidos'), ('permissions', 'Autorizações administrativas e manutenção'),
        ('quarantine', 'Restringir ou liberar membro'), ('verification', 'Publicar verificação')],
    'history': [('history_all', 'Histórico geral'), ('history_admin', 'Ataques administrativos'),
        ('history_raid', 'Entradas e ataques coordenados'), ('status', 'Estado detalhado')],
}


class SectionSelect(discord.ui.Select):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Escolha uma área', row=0,
            options=[discord.SelectOption(label=label, value=key) for key,(label,_) in SECTIONS.items()])

    async def callback(self, interaction):
        if not await acknowledge(interaction):
            return
        self.panel.section = self.values[0]
        self.panel.render()
        settings = await self.panel.settings_for(interaction.guild.id)
        await interaction.edit_original_response(embed=self.panel.card(interaction.guild, settings), view=self.panel)


class ActionSelect(discord.ui.Select):
    def __init__(self, panel):
        self.panel = panel
        super().__init__(placeholder='Escolha o que deseja fazer', row=1,
            options=[discord.SelectOption(label=label,value=key) for key,label in ACTIONS[panel.section]])

    async def callback(self, interaction):
        if not await acknowledge(interaction):
            return
        await self.panel.dispatch(interaction,self.values[0])


class ChoiceView(OwnedView):
    def __init__(self,cog,user_id,options,action,placeholder='Escolha uma opção'):
        super().__init__(cog,user_id)
        control=discord.ui.Select(placeholder=placeholder,options=options)
        async def selected(interaction):
            if not await acknowledge(interaction):
                return
            await action(interaction,control.values[0])
        control.callback=selected
        self.add_item(control)


class ModalLauncher(OwnedView):
    def __init__(self,cog,user_id,factory):
        super().__init__(cog,user_id)
        self.factory=factory

    @discord.ui.button(label='Abrir formulário',style=discord.ButtonStyle.primary)
    async def open(self,interaction,button):
        await interaction.response.send_modal(self.factory())


class MessageTest(discord.ui.Modal,title='Simular filtro de mensagem'):
    def __init__(self,cog):
        super().__init__(timeout=300)
        self.cog=cog
        self.text=discord.ui.TextInput(label='Mensagem de teste',style=discord.TextStyle.paragraph,max_length=2000)
        self.add_item(self.text)

    async def on_submit(self,interaction):
        if not await acknowledge(interaction):
            return
        try:
            await self.cog.test.callback(self.cog,interaction,'mensagens',self.text.value)
        except Exception as error:
            await self.cog.cog_app_command_error(interaction,error)


class GeneralLogPanel(OwnedView):
    def __init__(self,cog,user_id):
        super().__init__(cog,user_id)
        self.channel_id=None
        picker=discord.ui.ChannelSelect(placeholder='Canal privado para os registros gerais',channel_types=[discord.ChannelType.text],row=0)
        async def selected(interaction):
            self.channel_id=picker.values[0].id
            await interaction.response.defer()
        picker.callback=selected
        self.add_item(picker)

    @discord.ui.button(label='Salvar canal geral',style=discord.ButtonStyle.primary,row=1)
    async def save(self,interaction,button):
        if self.channel_id is None:
            raise SecurityError('Escolha um canal privado primeiro.')
        if not await acknowledge(interaction):
            return
        from protection.common.log_channels import private_log_channel
        channel=await interaction.guild.fetch_channel(self.channel_id)
        if not private_log_channel(interaction.guild,channel):
            raise SecurityError('Escolha um canal privado em que o bot possa ler, enviar mensagens e inserir links.')
        await self.cog.configuration.update(interaction.guild,interaction.user,
            {area:{'log_channel_id':channel.id} for area in ('mensagens','antiraid','cargos')})
        await respond(interaction,'Canal geral de registros salvo. Isso não exige configurar verificação nem quarentena.')


class ModePanel(OwnedView):
    def __init__(self,cog,user_id):
        super().__init__(cog,user_id)
        self.area,self.mode=None,None
        for name,placeholder,choices in (
            ('area','Qual proteção?', [('todos','Todas'),('mensagens','Mensagens'),('antiraid','Entradas e ataques coordenados'),('administracao','Proteção administrativa e cargos')]),
            ('mode','Como deve funcionar?', [('desligado','Desligada'),('observar','Somente observar'),('proteger','Proteger')])):
            select=discord.ui.Select(placeholder=placeholder,row=0 if name=='area' else 1,
                options=[discord.SelectOption(label=label,value=value) for value,label in choices])
            async def selected(interaction,control=select,key=name):
                setattr(self,key,control.values[0])
                await interaction.response.defer()
            select.callback=selected
            self.add_item(select)

    @discord.ui.button(label='Revisar alteração',style=discord.ButtonStyle.primary,row=2)
    async def save(self,interaction,button):
        if self.area is None or self.mode is None:
            raise SecurityError('Escolha a proteção e o modo antes de revisar a alteração.')
        if not await acknowledge(interaction):
            return
        await self.cog.mode.callback(self.cog,interaction,self.mode,self.area)


class MemberPanel(OwnedView):
    def __init__(self,cog,user_id):
        super().__init__(cog,user_id)
        self.member=None
        picker=discord.ui.UserSelect(placeholder='Escolha o membro',row=0)
        async def selected(interaction):
            self.member=picker.values[0]
            await interaction.response.defer()
        picker.callback=selected
        self.add_item(picker)

    async def apply(self,interaction,action):
        if not self.member:
            raise SecurityError('Escolha o membro primeiro.')
        if not await acknowledge(interaction):
            return
        await self.cog.quarantine.callback(self.cog,interaction,self.member,action)

    @discord.ui.button(label='Restringir',style=discord.ButtonStyle.danger,row=1)
    async def restrict(self,interaction,button):
        await self.apply(interaction,'restringir')

    @discord.ui.button(label='Liberar após revisão',row=1)
    async def release(self,interaction,button):
        await self.apply(interaction,'liberar')


class RecoveryJobs(OwnedView):
    def __init__(self,cog,user_id):
        super().__init__(cog,user_id)
        self.origin='backup'
        picker=discord.ui.Select(placeholder='Qual recuperação?',options=[discord.SelectOption(label='Backup real',value='backup'),discord.SelectOption(label='Reset por template',value='template')])
        async def selected(interaction):
            self.origin=picker.values[0]
            await interaction.response.defer()
        picker.callback=selected
        self.add_item(picker)

    async def run(self,interaction,action):
        if not await acknowledge(interaction):
            return
        await self.cog.recovery.callback(self.cog,interaction,acao=action,origem=self.origin)

    @discord.ui.button(label='Ver estado',row=1)
    async def status(self,interaction,button):
        await self.run(interaction,'status')

    @discord.ui.button(label='Retomar',row=1)
    async def retry(self,interaction,button):
        await self.run(interaction,'retry')

    @discord.ui.button(label='Cancelar próximas etapas',row=1,style=discord.ButtonStyle.danger)
    async def cancel(self,interaction,button):
        await self.run(interaction,'cancel')


class SecurityConsole(DetailedActions):
    def __init__(self,cog,user_id):
        super().__init__(cog,user_id)
        self.section='home'
        self.read_error=False
        self.render()

    async def settings_for(self,guild_id):
        try:
            settings=await self.cog.configuration.read(guild_id)
            self.read_error=False
            return settings
        except SecurityError:
            self.read_error=True
            return {}

    def render(self):
        self.clear_items()
        self.add_item(SectionSelect(self))
        self.add_item(ActionSelect(self))

    def card(self,guild,settings):
        label,description=SECTIONS[self.section]
        fields=[]
        if self.read_error:
            fields.append(('Estado parcial','Algumas proteções estão indisponíveis. Recuperação e emergência validam seus próprios serviços ao abrir.',False))
        if self.section in {'home','protection'}:
            for key,name in (('mensagens','Mensagens'),('antiraid','Entradas e ataques coordenados'),('antinuke','Proteção administrativa')):
                if key in settings:
                    fields.append((name,mode_label(settings[key]),True))
            backup=settings.get('antinuke',{})
            fields.append(('Backups automáticos','Indisponíveis' if 'antinuke' not in settings else 'Ativos' if backup.get('backup_enabled') else 'Desligados',True))
        return embed('Segurança • '+label,description,fields=fields)

    def administration(self):
        cog=self.cog.bot.get_cog('AntiNuke')
        if cog is None or not cog.ready:
            raise SecurityError('Proteção administrativa indisponível. Confira a migration 009 e reinicie.')
        return cog

    async def show(self,interaction,text,view):
        await interaction.followup.send(text,view=view,ephemeral=True,allowed_mentions=discord.AllowedMentions.none())

    async def dispatch(self,interaction,action):
        if action in {'status','history_all','history_admin','history_raid'}:
            if action=='status':
                await self.cog.status.callback(self.cog,interaction,detalhado=self.section=='history')
            else:
                await self.cog.history.callback(self.cog,interaction,{'history_all':'todos','history_admin':'antinuke','history_raid':'antiraid'}[action])
        elif action=='modes':
            await self.show(interaction,'Escolha a proteção e o modo. Recuperação tem confirmação própria.',ModePanel(self.cog,self.user_id))
        elif action=='administration':
            cog=self.administration()
            await cog.config.callback(cog,interaction)
        elif action=='setup':
            await self.cog.open_setup(interaction)
        elif action=='general_logs':
            await self.show(interaction,'Escolha o canal privado usado quando não há destino específico por categoria. Quarentena e verificação são opcionais neste fluxo.',GeneralLogPanel(self.cog,self.user_id))
        elif action in {'logs','filters','roles','verification','emergency_channels'}:
            handler={'logs':self.logs,'filters':self.filters,'roles':self.roles,'verification':self.publish_verification,'emergency_channels':self.emergency_channels}[action]
            await handler.callback(interaction)
        elif action=='limits':
            settings=await self.cog.configuration.read(interaction.guild.id)
            await self.show(interaction,'Escolha o limite. Limites administrativos ficam na área Proteção.',LimitPicker(self.cog,self.user_id,settings))
        elif action in {'options','technical'}:
            async def choose(source,area):
                self.area=area
                if action=='technical':
                    if area=='mensagens':
                        from cogs.automod import SettingsModal
                        auto=self.cog.bot.get_cog('Automod')
                        settings=await auto.repo.settings(source.guild.id)
                        await self.show(source,'Configuração técnica de mensagens. Use apenas para ajustes que não aparecem nos formulários normais.',ModalLauncher(self.cog,self.user_id,lambda:SettingsModal(auto,'config',settings)))
                    else:
                        from cogs.antiraid import SettingsPanel
                        await self.show(source,'Ajustes técnicos de entradas e ataques coordenados.',SettingsPanel(self.cog.bot.get_cog('AntiRaid'),self.user_id))
                else:
                    settings=await self.cog.configuration.read(source.guild.id)
                    await self.show(source,'Escolha a opção.',FeaturePanel(self.cog,self.user_id,area,settings[area]))
            await self.show(interaction,'Escolha a área dos ajustes.',ChoiceView(self.cog,self.user_id,[discord.SelectOption(label='Mensagens',value='mensagens'),discord.SelectOption(label='Entradas e ataques coordenados',value='antiraid')],choose))
        elif action=='simulate':
            async def simulate(source,value):
                if value=='mensagens':
                    await self.show(source,'Abra o formulário para testar uma mensagem sem aplicar punição.',ModalLauncher(self.cog,self.user_id,lambda:MessageTest(self.cog)))
                elif value=='administracao':
                    cog=self.administration()
                    await cog.access(source)
                    await cog.test.callback(cog,source)
                else:
                    await self.cog.test.callback(self.cog,source,'antiraid')
            await self.show(interaction,'Simulação isolada: não altera o servidor nem aplica punição.',ChoiceView(self.cog,self.user_id,[discord.SelectOption(label='Mensagem',value='mensagens'),discord.SelectOption(label='Entradas coordenadas',value='antiraid'),discord.SelectOption(label='Ações administrativas',value='administracao')],simulate))
        elif action=='permissions':
            from cogs.ui.security.administration import AuthorizationPanel
            await self.show(interaction,'Autorizações específicas e manutenção temporária.',AuthorizationPanel(self.administration(),self.user_id))
        elif action=='quarantine':
            await self.show(interaction,'Escolha o membro e a medida.',MemberPanel(self.cog,self.user_id))
        elif action in {'contain','release'}:
            if action=='contain':
                await self.cog.emergency.callback(self.cog,interaction,'conter')
            else:
                from protection.common.lockdown import claims
                owners={row['source'] for row in await claims(interaction.guild.id)}
                if len(owners)>1:
                    async def review(source,value):
                        await self.cog.emergency.callback(self.cog,source,'encerrar',value)
                    await self.show(interaction,'Revise primeiro a contenção administrativa; a solicitação de entradas será preservada.',ChoiceView(self.cog,self.user_id,[discord.SelectOption(label='Revisar contenção administrativa',value='antinuke'),discord.SelectOption(label='Revisar contenção de entradas',value='antiraid')],review))
                else:
                    await self.cog.emergency.callback(self.cog,interaction,'encerrar')
        elif action=='emergency_options':
            settings=await self.cog.configuration.read(interaction.guild.id)
            await self.show(interaction,'Regras únicas da emergência.',FeaturePanel(self.cog,self.user_id,'emergencia',settings['antiraid']))
        elif action in {'backups','create_backup'}:
            await self.cog.recovery.callback(self.cog,interaction,acao='backups' if action=='backups' else 'criar_backup')
        elif action=='restore':
            cog=self.administration()
            await cog.access(interaction,change=True)
            rows=await cog.repo.backups(interaction.guild.id)
            if not rows:
                raise SecurityError('Não há backup salvo. Crie uma cópia de uma estrutura saudável antes de restaurar.')
            async def preview(source,number):
                await self.cog.recovery.callback(self.cog,source,acao='preview',origem='backup',backup=int(number))
            await self.show(interaction,'Escolha o backup para abrir a prévia. Nenhuma mudança será feita sem confirmação.',ChoiceView(self.cog,self.user_id,[discord.SelectOption(label=f'#{r["id"]} • {r["created_at"]:%d/%m/%Y %H:%M}',value=str(r['id'])) for r in rows[:25]],preview))
        elif action=='template':
            await self.cog.recovery.callback(self.cog,interaction,acao='preview',origem='template')
            cog=self.administration()
            async def reset(source):
                await self.cog.recovery.callback(self.cog,source,acao='iniciar',origem='template',confirmar=True)
            await self.show(interaction,'RESET COMPLETO: substitui canais e cargos comuns e apaga mensagens. Confirme somente após revisar a prévia.',Confirm(cog,self.user_id,reset))
        elif action=='jobs':
            await self.show(interaction,'Escolha o tipo de recuperação e consulte seu estado.',RecoveryJobs(self.cog,self.user_id))
        elif action=='backup_settings':
            await self.backup_settings(interaction)
        elif action=='automatic_reset':
            cog=self.administration()
            async def choose(source,value):
                async def apply(confirmation):
                    await self.cog.recovery.callback(self.cog,confirmation,acao=value,origem='template',confirmar=True)
                await self.show(source,'Autorizar permite resets automáticos destrutivos elegíveis. Essa opção não é necessária para backup nem para reset manual.',Confirm(cog,self.user_id,apply))
            await self.show(interaction,'Opção avançada do reset por template.',ChoiceView(self.cog,self.user_id,[discord.SelectOption(label='Manter reset automático desautorizado',value='desautorizar'),discord.SelectOption(label='Autorizar reset automático destrutivo',value='autorizar')],choose))

    async def backup_settings(self,interaction):
        cog=self.administration()
        current=await cog.repo.settings(interaction.guild.id)
        async def choose(source,value):
            if value=='interval':
                async def save(confirmation,changes):
                    await cog.change(confirmation,changes)
                latest=await cog.repo.settings(source.guild.id)
                await self.show(source,'Edite a frequência e a retenção.',ModalLauncher(self.cog,self.user_id,lambda:NumericModal(cog,'Backups automáticos',[
                    ('backup_interval','Intervalo em segundos (mínimo 900)',latest['backup_interval']),
                    ('backup_retention','Cópias mantidas (1 a 50)',latest['backup_retention'])],save)))
            else:
                async def apply(confirmation):
                    await cog.change(confirmation,{'backup_enabled':value=='on'})
                await self.show(source,'Backups automáticos funcionam independentemente do modo da proteção administrativa.',Confirm(cog,self.user_id,apply))
        await self.show(interaction,f'Backups automáticos: {"ativos" if current["backup_enabled"] else "desligados"}. Intervalo: {current["backup_interval"]} s; retenção: {current["backup_retention"]}.',ChoiceView(self.cog,self.user_id,[discord.SelectOption(label='Ativar backups automáticos',value='on'),discord.SelectOption(label='Desligar backups automáticos',value='off'),discord.SelectOption(label='Editar frequência e retenção',value='interval')],choose))
