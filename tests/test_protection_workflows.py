"""One set of modes and explicit recovery sources across the public entry points."""
import copy
import asyncio
import unittest
import weakref
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord
import test_protection as fixtures
from antinuke.rules import DEFAULTS as NUKE_DEFAULTS
from antiraid.rules import DEFAULTS as RAID_DEFAULTS
from antiraid.service import AntiRaidService
from cogs.seguranca import Seguranca
from cogs.ui.security.panels import LimitPicker, FeaturePanel, EmergencyChannels, SecurityPanel
from protection.common.log_channels import category_for
from security.policy import SecurityError


class UnifiedConfigurationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = fixtures.ConfigurationTests()
        await self.fixture.asyncSetUp()
        self.config = self.fixture.configuration
        self.settings = copy.deepcopy(NUKE_DEFAULTS)
        self.nuke = NS(ready=True, repo=NS(settings=AsyncMock(side_effect=lambda guild_id: copy.deepcopy(self.settings)), cache={10: 'cached'}),
            validate_activation=AsyncMock(), access=AsyncMock(), panels=weakref.WeakSet())
        self.fixture.cogs['AntiNuke'] = self.nuke

    async def test_all_modes_include_nuke_in_the_same_transaction(self):
        await self.config.set_mode(self.fixture.guild, self.fixture.actor, 'proteger')
        self.assertEqual(self.fixture.transactions, ['commit'])
        changes = self.fixture.cogs['Security'].repo.log.call_args.kwargs['details']['after']
        self.assertEqual(set(changes), {'mensagens', 'antiraid', 'cargos', 'antinuke'})
        self.assertEqual(changes['antinuke'], {'enabled': True, 'observe': False})
        self.assertTrue(self.nuke.validate_activation.call_args.kwargs['role_settings']['enabled'])
        self.assertNotIn(10, self.nuke.repo.cache)
        self.assertTrue(any('antinuke_settings' in call.args[0] for call in self.fixture.connection.execute.call_args_list))

    async def test_bot_protection_shortcut_enables_enforcement_and_required_actions_together(self):
        from cogs.security_administration import AntiNuke
        self.nuke.bot = self.config.bot
        self.nuke.service = NS(locks=[asyncio.Lock() for _ in range(64)], notify=AsyncMock())
        interaction = NS(guild=self.fixture.guild, user=self.fixture.actor)
        with patch('cogs.security_administration.respond', AsyncMock()), patch.object(type(self.config), 'update', new=AsyncMock()) as update:
            await AntiNuke.enable_bot_protection(self.nuke, interaction)
        self.nuke.access.assert_awaited_once_with(interaction, change=True)
        self.assertEqual(update.await_args.args[2], {
            'cargos': {'enabled': True, 'observe': False},
            'antinuke': {'enabled': True, 'observe': False, 'remove_powers': True, 'kick_bots': True},
        })
        self.assertTrue(update.await_args.kwargs['mode_change'])

    async def test_failed_nuke_validation_does_not_partially_enable_other_modules(self):
        self.nuke.validate_activation.side_effect = SecurityError('Insufficient permissions')
        with self.assertRaises(SecurityError):
            await self.config.set_mode(self.fixture.guild, self.fixture.actor, 'proteger')
        self.fixture.connection.execute.assert_not_awaited()

    async def test_all_can_disable_roles_and_nuke_together(self):
        self.settings.update(enabled=True, observe=False)
        await self.config.set_mode(self.fixture.guild, self.fixture.actor, 'desligado')
        self.assertEqual(self.fixture.transactions, ['commit'])

    async def test_specific_nuke_mode_only_changes_nuke(self):
        await self.config.set_mode(self.fixture.guild, self.fixture.actor, 'observar', 'antinuke')
        changes = self.fixture.cogs['Security'].repo.log.call_args.kwargs['details']['after']
        self.assertEqual(changes, {'antinuke': {'enabled': True, 'observe': True}})

    async def test_missing_optional_module_does_not_break_older_installations(self):
        self.nuke.ready = False
        await self.config.set_mode(self.fixture.guild, self.fixture.actor, 'observar')
        changes = self.fixture.cogs['Security'].repo.log.call_args.kwargs['details']['after']
        self.assertNotIn('antinuke', changes)
        with self.assertRaises(SecurityError):
            await self.config.set_mode(self.fixture.guild, self.fixture.actor, 'observar', 'antinuke')

    async def test_inactive_fallback_limits_cannot_be_edited_as_active_controls(self):
        self.settings.update(enabled=True, observe=False)
        with self.assertRaisesRegex(SecurityError, 'fallback'):
            await self.config.update(self.fixture.guild, self.fixture.actor, {'antiraid': {'channel_delete_count': 8}})
        self.fixture.connection.execute.assert_not_awaited()

    async def test_fallback_limits_are_available_when_nuke_only_observes(self):
        self.settings.update(enabled=True, observe=True)
        await self.config.update(self.fixture.guild, self.fixture.actor, {'antiraid': {'channel_delete_count': 8}})
        self.fixture.connection.execute.assert_awaited()

    async def test_automatic_template_authorization_cannot_promise_a_suspended_reset(self):
        self.settings.update(enabled=True, observe=False)
        with self.assertRaisesRegex(SecurityError, 'reset automático'):
            await self.config.update(self.fixture.guild, self.fixture.actor, {'antiraid': {'recovery_enabled': True}})
        self.fixture.connection.execute.assert_not_awaited()

    async def test_shared_emergency_changes_validate_active_nuke_dependencies(self):
        self.settings.update(enabled=True, observe=False)
        anti = self.fixture.cogs['AntiRaid']
        anti.service.validate_lockdown = Mock(side_effect=SecurityError('No emergency measure enabled'))
        with self.assertRaises(SecurityError):
            await self.config.update(self.fixture.guild, self.fixture.actor, {'antiraid': {'pause_invites': False}})
        anti.service.validate_lockdown.assert_called_once()
        self.fixture.connection.execute.assert_not_awaited()

    async def test_status_reports_nuke_activation_failures_instead_of_claiming_protection(self):
        self.nuke.validate_activation.side_effect = SecurityError('Canal privado ausente')
        issues = await self.config.diagnose(self.fixture.guild, 'antinuke', {**self.settings,'enabled':True})
        self.assertEqual(issues, ['Canal privado ausente'])

    async def test_disabled_nuke_has_no_unrelated_setup_warnings(self):
        self.assertEqual(await self.config.diagnose(self.fixture.guild, 'antinuke', self.settings), [])
        self.nuke.validate_activation.assert_not_awaited()

    async def test_native_nuke_settings_use_the_central_transaction(self):
        from cogs.antinuke import AntiNuke
        from protection.configuration import ProtectionConfiguration
        cog = AntiNuke(self.fixture.bot)
        cog.repo = self.nuke.repo
        cog.access = AsyncMock()
        cog.service.notify = AsyncMock()
        self.fixture.cogs['AntiNuke'] = cog
        cog.ready = True
        interaction = NS(guild=self.fixture.guild,user=self.fixture.actor)
        with patch.object(ProtectionConfiguration, 'read', new=AsyncMock(return_value=copy.deepcopy(self.fixture.current))), patch('cogs.security_administration.respond',new=AsyncMock()):
            await cog.change(interaction, {'enabled':False})
        self.assertEqual(self.fixture.transactions, ['commit'])
        changes = self.fixture.cogs['Security'].repo.log.call_args.kwargs['details']['after']
        self.assertEqual(changes, {'antinuke':{'enabled':False}})


class PublicWorkflowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.nuke = NS(ready=True, access=AsyncMock(), panels=weakref.WeakSet(),
            restore=AsyncMock(), backup=AsyncMock(),
            history=NS(callback=AsyncMock()), lockdown=AsyncMock(), unlock=AsyncMock())
        self.bot = NS(get_cog=lambda name: self.nuke if name == 'AntiNuke' else None)
        self.cog = Seguranca(self.bot)
        self.cog.anti_access = AsyncMock()
        self.interaction = NS(guild=NS(id=10, owner_id=1), user=NS(id=1), followup=NS(send=AsyncMock()))

    async def test_backup_recovery_uses_the_existing_snapshot_executor(self):
        await self.cog.recovery.callback(self.cog, self.interaction, 'preview', False, 'backup', 42)
        self.nuke.restore.assert_awaited_once_with(self.interaction, action='preview', backup_id=42, cleanup=False, allow_dangerous=False)
        self.cog.anti_access.assert_not_awaited()

    async def test_backup_listing_does_not_require_antiraid_setup(self):
        await self.cog.recovery.callback(self.cog, self.interaction, 'backups')
        self.nuke.backup.assert_awaited_once_with(self.interaction, create=False)
        self.cog.anti_access.assert_not_awaited()

    async def test_ambiguous_preview_requires_explicit_source_before_any_action(self):
        with self.assertRaisesRegex(SecurityError, 'origem:backup'):
            await self.cog.recovery.callback(self.cog, self.interaction, 'preview')
        self.cog.anti_access.assert_not_awaited()
        self.nuke.restore.assert_not_awaited()

    async def test_backup_option_cannot_start_a_template_reset(self):
        with self.assertRaisesRegex(SecurityError, 'template'):
            await self.cog.recovery.callback(self.cog, self.interaction, 'iniciar', True, 'backup')
        self.cog.anti_access.assert_not_awaited()

    async def test_history_routes_administrative_events_to_nuke(self):
        member = NS(id=2)
        await self.cog.history.callback(self.cog, self.interaction, 'antinuke', member)
        self.nuke.history.callback.assert_awaited_once_with(self.nuke, self.interaction, member=member)

    async def test_shared_emergency_uses_active_administrative_owner(self):
        with patch('protection.common.runtime.structural_owner', new=AsyncMock(return_value='antinuke')):
            await self.cog.emergency.callback(self.cog, self.interaction, 'conter')
        self.nuke.lockdown.assert_awaited_once_with(self.interaction)
        self.cog.anti_access.assert_not_awaited()

    async def test_two_lockdown_owners_require_explicit_selection(self):
        with patch('protection.common.lockdown.claims', new=AsyncMock(return_value=[{'source':'antiraid'}, {'source':'antinuke'}])):
            with self.assertRaisesRegex(SecurityError, 'solicitações próprias'):
                await self.cog.emergency.callback(self.cog, self.interaction, 'encerrar')
        self.nuke.unlock.assert_not_awaited()

    async def test_backup_creation_has_only_the_central_entry_point(self):
        await self.cog.recovery.callback(self.cog, self.interaction, 'criar_backup')
        self.nuke.backup.assert_awaited_once_with(self.interaction, create=True)

    async def test_backup_preview_keeps_explicit_advanced_restore_options(self):
        await self.cog.recovery.callback(self.cog, self.interaction, 'preview', False, 'backup', 42, True, True)
        self.nuke.restore.assert_awaited_once_with(self.interaction, action='preview', backup_id=42, cleanup=True, allow_dangerous=True)

    async def test_nuke_group_does_not_register_recovery_or_emergency_commands(self):
        from cogs.antinuke import AntiNuke
        from discord.ext import commands
        bot = commands.Bot(command_prefix='+', intents=discord.Intents.none())
        cog = AntiNuke(bot)
        with patch.object(cog, 'cog_load', new=AsyncMock()):
            await bot.add_cog(cog)
        group = bot.tree.get_command('antinuke')
        for duplicate in ('backup','restore','lockdown','unlock'):
            self.assertIsNone(group.get_command(duplicate))
        for retained in ('config','enable','disable','status','limits','history','test'):
            self.assertIsNotNone(group.get_command(retained))
        await bot.remove_cog('AntiNuke')
        await bot.close()
        self.cog.anti_access.assert_not_awaited()

    async def test_global_mode_has_the_same_confirmation_as_nuke_shortcut(self):
        self.cog.configuration.set_mode = AsyncMock()
        await self.cog.mode.callback(self.cog, self.interaction, 'proteger', 'todos')
        self.cog.configuration.set_mode.assert_not_awaited()
        self.assertIn('view', self.interaction.followup.send.call_args.kwargs)
        self.interaction.followup.send.call_args.kwargs['view'].stop()


class PanelsAndOwnershipTests(unittest.IsolatedAsyncioTestCase):
    def settings(self):
        return {'antiraid': copy.deepcopy(RAID_DEFAULTS), 'antinuke': {**NUKE_DEFAULTS, 'enabled':True, 'observe':False}}

    async def test_panel_hides_inactive_structural_limits_and_keeps_bot_bursts(self):
        view = LimitPicker(NS(), 1, self.settings())
        available = {option.value for option in view.children[0].options}
        self.assertNotIn('structure', available)
        self.assertIn('bursts', available)
        view.stop()

    async def test_fallback_is_visible_when_it_is_responsible(self):
        values = self.settings()
        values['antinuke']['observe'] = True
        view = LimitPicker(NS(), 1, values)
        self.assertIn('structure', {option.value for option in view.children[0].options})
        view.stop()

    async def test_emergency_controls_use_one_storage_area(self):
        view = FeaturePanel(NS(), 1, 'emergencia', RAID_DEFAULTS)
        self.assertEqual(view.children[0].area, 'antiraid')
        self.assertIn('pause_invites', {option.value for option in view.children[0].options})
        raid = FeaturePanel(NS(), 1, 'antiraid', RAID_DEFAULTS)
        self.assertNotIn('pause_invites', {option.value for option in raid.children[0].options})
        channels = EmergencyChannels(NS(), 1, RAID_DEFAULTS)
        for panel in (view, raid, channels, SecurityPanel(NS(),1)):
            panel.to_components()
            panel.stop()

    async def test_nuke_emergency_does_not_require_verification_or_quarantine(self):
        guild = NS(me=NS(guild_permissions=discord.Permissions.all()))
        settings = {**RAID_DEFAULTS, 'verification_channel_id': None, 'log_channel_id': None,
                    'quarantine_role_id': None, 'lockdown_channels': [], 'pause_invites': True}
        service = AntiRaidService(NS(), NS())
        service.validate_lockdown(guild, settings)
        with self.assertRaises(SecurityError):
            service.validate_lockdown(guild, {**settings, 'pause_invites':False})

    async def test_logs_follow_event_purpose_instead_of_module_prefix(self):
        self.assertEqual(category_for('AntiNuke • backup manual'), 'recuperacao')
        self.assertEqual(category_for('AntiNuke • restauração concluída'), 'recuperacao')
        self.assertEqual(category_for('AntiNuke • configuração alterada'), 'sistema')
        self.assertEqual(category_for('AntiNuke • resultado da contenção'), 'antinuke')
