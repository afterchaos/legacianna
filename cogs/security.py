from __future__ import annotations

import asyncio
import logging
import weakref

import asyncpg
import discord
from discord import app_commands
from discord.ext import commands, tasks

from security.audit import Audit, embed
from security.guard import RoleGuard
from security.mass_actions import MassActionProtection
from security.policy import SecurityError, is_security_owner
from security.repository import Repository
from security.service import SecurityService

log = logging.getLogger('legacianna.security')

async def acknowledge(interaction: discord.Interaction) -> bool:
    if interaction.response.is_done():
        return True
    try:
        await interaction.response.defer(ephemeral=True)
    except discord.InteractionResponded:
        return True
    except discord.HTTPException as error:
        log.warning('security_interaction_ack_failed guild=%s code=%s status=%s',
                    interaction.guild_id, error.code, error.status)
        return False
    return True

async def respond(interaction: discord.Interaction, text: str, *, title='Operação concluída',
                  error=False, fields=None, neutral=False, footer=None, warning=False, critical=False):
    if error and title == 'Operação concluída':
        title = 'Operação não realizada'
    kwargs = dict(embed=embed(title, text, critical=error or critical, warning=warning,
                             fields=fields, neutral=neutral, footer=footer), ephemeral=True,
                  allowed_mentions=discord.AllowedMentions.none())
    try:
        if interaction.response.is_done():
            await interaction.followup.send(**kwargs)
        else:
            await interaction.response.send_message(**kwargs)
    except discord.HTTPException as failure:
        log.warning('security_interaction_response_failed guild=%s code=%s status=%s',
                    interaction.guild_id, failure.code, failure.status)

class ApprovalView(discord.ui.View):
    """Reject buttons on historical messages without restoring the old workflow."""
    def __init__(self, cog):
        super().__init__(timeout=None)
        self.cog = cog

    async def decide(self, interaction, approve):
        if not await acknowledge(interaction):
            return
        await respond(interaction, 'Os pedidos antigos foram desativados. Use /painel para configurar a proteção automática.', error=True)

    @discord.ui.button(label='Aprovar', style=discord.ButtonStyle.success, custom_id='legacy:security:approve:v1')
    async def approve(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self.decide(interaction, True)

    @discord.ui.button(label='Recusar', style=discord.ButtonStyle.danger, custom_id='legacy:security:deny:v1')
    async def deny(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self.decide(interaction, False)

@app_commands.guild_only()
class Security(commands.Cog):

    def __init__(self, bot):
        self.bot = bot
        self.repo = Repository()
        self.audit = Audit(bot)
        self.service = SecurityService(bot, self.repo, self.audit)
        self.guard = RoleGuard(self.service)
        self.mass_actions = MassActionProtection(self.guard)
        self.ready = False
        self.workers = []
        self.panels = weakref.WeakSet()
        self.view = ApprovalView(self)
        bot.security_log_channels = {}
        bot.security_overflow = False

    async def cog_load(self):
        try:
            self.ready = await self.repo.verify_schema()
        except (asyncpg.PostgresError, OSError, asyncio.TimeoutError, SecurityError):
            self.ready = False
        self.bot.add_view(self.view)
        self.workers = [asyncio.create_task(self.audit.worker()), asyncio.create_task(self.guard.worker()),
                        *(asyncio.create_task(self.mass_actions.worker()) for _ in range(2)),
                        *(asyncio.create_task(self.guard.worker(queue)) for queue in self.guard.member_queues)]
        self.maintenance.start()
        if not self.ready:
            log.warning('security_schema_pending module_disabled=true migrations=001,003')

    async def cog_unload(self):
        self.maintenance.cancel()
        self.view.stop()
        for panel in self.panels:
            panel.stop()
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)

    async def interaction_check(self, interaction):
        if not await acknowledge(interaction):
            return False
        if interaction.guild is None:
            raise SecurityError('Use este comando dentro do servidor.')
        if not self.ready:
            raise SecurityError('Módulo indisponível: confira as migrations 001 e 003 e reinicie o bot.')
        return True

    async def report_error(self, interaction, error):
        if not await acknowledge(interaction):
            return
        original = getattr(error, 'original', error)
        if isinstance(original, SecurityError):
            message = str(original)
        elif isinstance(original, discord.HTTPException):
            if original.code == 50035:
                message = 'O Discord recusou o formato da mensagem ou dos controles (código 50035). Atualize e reinicie o bot, depois abra um novo /painel.'
            elif original.code in (10062, 10015):
                message = 'Esta interação expirou. Abra um novo /painel.'
            elif getattr(getattr(interaction, 'command', None), 'qualified_name', None) == 'painel':
                message = f'O Discord não conseguiu abrir o painel (código {original.code}, HTTP {original.status}). Confira o acesso do bot a este canal. Informe esse código se o erro continuar.'
            else:
                message = 'O Discord recusou a operação. Confira hierarquia e permissões; operações incertas exigem revisão.'
        else:
            message = 'Não foi possível concluir. Confira a conexão com o banco, as permissões do bot e o canal de avisos em /painel.'
        code = original.code if isinstance(original, discord.HTTPException) else None
        status = original.status if isinstance(original, discord.HTTPException) else None
        log.warning('security_command_failed guild=%s actor=%s type=%s code=%s status=%s',
                    interaction.guild_id, interaction.user.id, type(original).__name__, code, status)
        # Failure logs are best effort; never turn DB outage into authorization.
        if self.ready and interaction.guild:
            try:
                async with self.repo.transaction(interaction.guild.id) as c:
                    await self.repo.log(c, interaction.guild.id, interaction.user.id, 'command_rejected',
                                        details={'result': type(original).__name__,
                                                 'command': getattr(getattr(interaction, 'command', None), 'qualified_name', 'component'),
                                                 'discord_code': code, 'http_status': status})
            except Exception:
                log.error('security_failure_log_unavailable guild=%s', interaction.guild_id)
        await respond(interaction, message, error=True)

    async def cog_app_command_error(self, interaction, error):
        await self.report_error(interaction, error)

    @app_commands.command(name='painel', description='Configurar a proteção contra alterações de cargos em massa.')
    @app_commands.guild_only()
    async def panel(self, interaction: discord.Interaction):
        from cogs.protection_panel import ProtectionPanel
        panel=ProtectionPanel(self,interaction.guild,interaction.user.id)
        try:
            await panel.load()
            panel.message=await interaction.followup.send(embed=panel.card(),view=panel,ephemeral=True,
                                                          allowed_mentions=discord.AllowedMentions.none(),wait=True)
        except Exception:
            panel.stop()
            raise
        self.panels.add(panel)

    @commands.command(name='sincronizar', aliases=['securitysync'])
    @commands.guild_only()
    async def security_sync(self, ctx):
        if not is_security_owner(ctx.guild, ctx.author.id):
            return
        # Explicit owner invocation is the deployment authorization for slash registration.
        self.bot.tree.clear_commands(guild=ctx.guild)
        self.bot.tree.copy_global_to(guild=ctx.guild)
        synced = await self.bot.tree.sync(guild=ctx.guild)
        await ctx.reply(f'{len(synced)} grupos/comandos sincronizados neste servidor.', mention_author=False)

    @tasks.loop(minutes=1)
    async def maintenance(self):
        if not self.ready:
            return
        for guild in self.bot.guilds:
            try:
                async with self.repo.transaction(guild.id) as c:
                    settings = await self.repo.settings(c, guild.id)
                self.bot.security_log_channels[guild.id] = settings['log_channel_id']
                if self.bot.security_overflow:
                    self.audit.notify(guild.id, settings['log_channel_id'], 'Fila de segurança excedida',
                                      'Eventos podem não ter sido processados. Revise o Audit Log imediatamente.', critical=True)
            except Exception as error:
                log.error('security_maintenance_failed guild=%s type=%s', guild.id, type(error).__name__)
        self.bot.security_overflow = False

    @maintenance.before_loop
    async def before_maintenance(self):
        await self.bot.wait_until_ready()

    @commands.Cog.listener()
    async def on_audit_log_entry_create(self, entry):
        if self.ready:
            self.mass_actions.enqueue(entry)

    @commands.Cog.listener()
    async def on_member_update(self, before, after):
        if self.ready and before.roles != after.roles:
            self.guard.enqueue('member', before, after)

    @commands.Cog.listener()
    async def on_member_remove(self, member):
        if self.ready:
            self.guard.enqueue('depart', member)

    @commands.Cog.listener()
    async def on_guild_role_update(self, before, after):
        if self.ready:
            self.guard.enqueue('role', before, after)

    @commands.Cog.listener()
    async def on_guild_role_create(self, role):
        if self.ready:
            self.guard.enqueue('role', None, role)

    @commands.Cog.listener()
    async def on_guild_role_delete(self, role):
        if self.ready:
            self.guard.enqueue('role', role, None)

    @commands.Cog.listener()
    async def on_guild_channel_update(self, before, after):
        if self.ready and before.overwrites != after.overwrites:
            self.guard.enqueue('channel', before, after)

    @commands.Cog.listener()
    async def on_guild_channel_create(self, channel):
        if self.ready:
            self.guard.enqueue('channel', None, channel)

async def setup(bot):
    await bot.add_cog(Security(bot))
