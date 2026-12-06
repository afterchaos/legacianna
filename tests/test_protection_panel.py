from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, Mock

import discord

import helpers as base
from cogs.protection_panel import ProtectionPanel
from security.policy import SecurityError


class ProtectionPanelTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        f = base.PanelFixture()
        await f.asyncSetUp()
        self.f = f
        self.core, self.repo, self.guild, self.interaction = f.security, f.repo, f.guild, f.interaction
        self.panel = ProtectionPanel(self.core, self.guild, 1)
        await self.panel.load()

    async def asyncTearDown(self):
        self.panel.stop()
        await self.f.asyncTearDown()

    def button(self, label):
        return next(item for item in self.panel.children if getattr(item, 'label', None) == label)

    async def test_panel_only_has_simple_protection_controls(self):
        self.assertEqual({item.label for item in self.panel.children if isinstance(item, discord.ui.Button)}, {'Desligar proteção'})
        menu = next(item for item in self.panel.children if isinstance(item, discord.ui.Select))
        self.assertEqual({option.value for option in menu.options}, {'home', 'roles', 'settings', 'history'})
        self.assertNotIn('emoji', str(self.panel.to_components()))
        self.assertLessEqual(len(self.panel.to_components()), 5)
        self.assertLessEqual(len(self.panel.card()), 6000)
        self.assertNotIn('whitelist', str(self.panel.card().to_dict()).lower())
        self.assertNotIn('aprovação', str(self.panel.card().to_dict()).lower())

    async def test_activation_needs_only_log_channel_not_old_approval_setup(self):
        self.repo.config.update(enabled=False, log_channel_id=70, approval_channel_id=None)
        # Obsolete protected-role configuration must not prevent anti-mass activation.
        self.repo.protections[123456] = {'requires_approval': True}
        await self.panel.load()
        await self.button('Ligar proteção').action(self.interaction)
        self.assertTrue(self.repo.config['enabled'])
        self.assertFalse(self.repo.config['restore_removals'])
        self.assertIsNone(self.repo.config['approval_channel_id'])

    async def test_activation_still_requires_audit_permissions_and_log_channel(self):
        self.repo.config.update(enabled=False, log_channel_id=None)
        await self.panel.load()
        with self.assertRaises(SecurityError):
            await self.button('Ligar proteção').action(self.interaction)
        self.assertFalse(self.repo.config['enabled'])

    async def test_limits_are_saved_and_invalid_limits_rejected(self):
        await self.panel.save(self.interaction, {'mass_threshold': 8})
        self.assertEqual(self.repo.config['mass_threshold'], 8)
        self.assertIn('8 ações por tipo em 15 segundos', str(self.panel.card().to_dict()))
        with self.assertRaises(SecurityError):
            await self.panel.save(self.interaction, {'mass_threshold': 1})

    async def test_settings_do_not_offer_mass_restoration(self):
        self.repo.config['restore_removals'] = True  # Old saved value is ignored.
        await self.panel.children[0].action(self.interaction, 'settings')
        values = {option.value for item in self.panel.children
                  if isinstance(item, discord.ui.Select) for option in item.options}
        self.assertNotIn('restore_on', values)
        self.assertNotIn('restore_off', values)
        self.assertNotIn('Devolução em massa', str(self.panel.card().to_dict()))

    async def test_admin_activation_penalty_can_be_enabled_and_disabled(self):
        await self.panel.children[0].action(self.interaction, 'settings')
        def setting():
            return next(item for item in self.panel.children if isinstance(item, discord.ui.Select)
                        and any(option.value in {'admin_on', 'admin_off'} for option in item.options))
        await setting().action(self.interaction, 'admin_on')
        self.assertTrue(self.repo.config['block_admin_activation'])
        self.assertTrue(any(option.value == 'admin_off' for option in setting().options))
        await setting().action(self.interaction, 'admin_off')
        self.assertFalse(self.repo.config['block_admin_activation'])

    async def test_other_users_and_nonowners_cannot_configure_protection(self):
        self.core.report_error = AsyncMock()
        self.interaction.user = self.f.fixture.actor
        self.assertFalse(await self.panel.interaction_check(self.interaction))
        with self.assertRaises(SecurityError):
            await self.panel.save(self.interaction, {'enabled': False})

    async def test_history_can_be_opened_without_old_access_menus(self):
        await self.panel.children[0].action(self.interaction, 'history')
        self.assertTrue(self.panel.history)
        self.assertIn('Histórico', self.panel.card().title)
        await self.panel.children[0].action(self.interaction, 'home')
        self.assertFalse(self.panel.history)

    async def test_old_approval_messages_cannot_execute_operations(self):
        self.interaction.message = NS(id=12)
        await self.core.view.decide(self.interaction, True)
        self.assertFalse(hasattr(self.core.service, 'review'))
        self.assertIn('pedidos antigos', self.interaction.followup.send.await_args.kwargs['embed'].description)

    async def test_timeout_disables_and_updates_the_panel(self):
        self.panel.message = Mock(edit=AsyncMock())
        await self.panel.on_timeout()
        self.assertTrue(all(item.disabled for item in self.panel.children))
        self.panel.message.edit.assert_awaited_once_with(view=self.panel)

    async def test_sync_replaces_old_role_commands_with_only_panel(self):
        from discord import app_commands
        from discord.ext import commands
        from cogs.security import Security
        bot = commands.Bot(command_prefix='+', intents=discord.Intents.default())
        core = Security(bot)
        core.cog_load = AsyncMock()
        try:
            await bot.add_cog(core)
            guild = discord.Object(id=self.guild.id)
            bot.tree.add_command(app_commands.Group(name='cargo', description='old'), guild=guild)
            bot.tree.sync = AsyncMock(return_value=[])
            ctx = NS(guild=self.guild, author=self.f.fixture.proprietor, reply=AsyncMock())
            await core.security_sync.callback(core, ctx)
            self.assertEqual([item.name for item in bot.tree.get_commands(guild=guild)], ['painel'])
            bot.tree.sync.assert_awaited_once_with(guild=self.guild)
        finally:
            await bot.close()

    async def test_owner_can_open_panel_without_role_management_permissions(self):
        self.guild.me.guild_permissions = discord.Permissions.none()
        self.interaction.command = NS(qualified_name='painel')
        self.interaction.followup.send = AsyncMock(return_value=NS(id=44))
        await self.core.panel.callback(self.core, self.interaction)
        sent = self.interaction.followup.send.await_args.kwargs
        self.assertTrue(sent['ephemeral'])
        self.assertIsInstance(sent['view'], ProtectionPanel)
        self.assertEqual(sent['view'].user_id, 1)
        for row in sent['view'].to_components():
            for component in row['components']:
                self.assertNotIn('emoji', component)

    async def test_invalid_saved_channel_type_is_not_used_as_select_default(self):
        self.guild.get_channel = Mock(return_value=Mock(spec=discord.VoiceChannel))
        self.repo.config['log_channel_id'] = 123
        await self.panel.children[0].action(self.interaction, 'settings')
        picker = next(item for item in self.panel.children if isinstance(item, discord.ui.ChannelSelect))
        self.assertEqual(picker.default_values, [])

    async def test_invalid_form_error_identifies_interface_not_role_hierarchy(self):
        self.interaction.command = NS(qualified_name='painel')
        error = discord.HTTPException(NS(status=400, reason='Bad Request'), {
            'code': 50035, 'message': 'Invalid Form Body', 'errors': {'components': {
                '1': {'components': {'0': {'emoji': {'name': {'_errors': [{'code': 'BUTTON_COMPONENT_INVALID_EMOJI', 'message': 'Invalid emoji'}]}}}}}}}})
        await self.core.report_error(self.interaction, error)
        description = self.interaction.followup.send.await_args.kwargs['embed'].description
        self.assertIn('50035', description)
        self.assertIn('formato', description)
        self.assertNotIn('hierarquia', description)
        details = self.repo.logs[-1][3]['details']
        self.assertEqual(details['discord_code'], 50035)
        self.assertEqual(details['http_status'], 400)
