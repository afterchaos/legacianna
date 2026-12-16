import asyncio
import copy
import json
import unittest
import weakref
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord
from discord.ext import commands
import test_protection as fixtures
from cogs.security_administration import AntiNuke
from cogs.seguranca import setup, Seguranca
from cogs.ui.security.console import SecurityConsole, SECTIONS, ACTIONS, ModePanel, GeneralLogPanel, RecoveryJobs
from protection.configuration import ProtectionConfiguration
from security.administration.rules import DEFAULTS
from security.administration.repository import AntiNukeRepository
from security.policy import SecurityError


class ConsoleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.nuke=NS(ready=True,panels=weakref.WeakSet(),access=AsyncMock(),repo=NS(backups=AsyncMock(return_value=[])),test=NS(callback=AsyncMock()))
        self.cog=NS(bot=NS(get_cog=lambda name:self.nuke if name=='AntiNuke' else None),
            configuration=NS(read=AsyncMock(return_value={'antiraid':{},'mensagens':{}})),
            recovery=NS(callback=AsyncMock()),status=NS(callback=AsyncMock()),mode=NS(callback=AsyncMock()),
            test=NS(callback=AsyncMock()),quarantine=NS(callback=AsyncMock()),open_setup=AsyncMock())
        self.panel=SecurityConsole(self.cog,1)
        self.interaction=NS(guild=NS(id=10,owner_id=1),user=NS(id=1),followup=NS(send=AsyncMock()),response=NS(defer=AsyncMock()))

    async def asyncTearDown(self):
        self.panel.stop()
        for call in self.interaction.followup.send.call_args_list:
            view=call.kwargs.get('view')
            if view:
                view.stop()

    async def test_every_section_has_only_navigation_and_context_menu(self):
        for key in SECTIONS:
            self.panel.section=key
            self.panel.render()
            self.assertEqual(len(self.panel.children),2)
            self.assertTrue(all(isinstance(control,discord.ui.Select) for control in self.panel.children))
            self.assertEqual({option.value for option in self.panel.children[1].options},{action for action,_ in ACTIONS[key]})
            self.panel.to_components()

    async def test_administration_group_is_not_public_in_the_application(self):
        bot=commands.Bot(command_prefix='+',intents=discord.Intents.none())
        administration=AntiNuke(bot)
        with patch.object(administration,'cog_load',new=AsyncMock()):
            await bot.add_cog(administration)
        await setup(bot)
        self.assertEqual({command.name for command in bot.tree.get_commands()},{'seguranca'})
        visible={command.name for command in bot.tree.get_command('seguranca').commands}
        self.assertEqual(visible,{'painel','status','historico','recuperacao','emergencia','filtro','bypass'})
        await bot.remove_cog('AntiNuke')
        await bot.close()

    async def test_restore_with_no_backup_cannot_open_execution_confirmation(self):
        with self.assertRaises(SecurityError):
            await self.panel.dispatch(self.interaction,'restore')
        self.cog.recovery.callback.assert_not_awaited()
        self.interaction.followup.send.assert_not_awaited()

    async def test_template_preflight_failure_does_not_show_execute_button(self):
        self.cog.recovery.callback.side_effect=SecurityError('Hierarchy insufficient')
        with self.assertRaises(SecurityError):
            await self.panel.dispatch(self.interaction,'template')
        self.interaction.followup.send.assert_not_awaited()

    async def test_backup_creation_uses_the_existing_recovery_flow(self):
        await self.panel.dispatch(self.interaction,'create_backup')
        self.cog.recovery.callback.assert_awaited_once_with(self.cog,self.interaction,acao='criar_backup')

    async def test_logs_handler_still_works_after_main_buttons_are_removed(self):
        self.panel.logs.callback=AsyncMock()
        await self.panel.dispatch(self.interaction,'logs')
        self.panel.logs.callback.assert_awaited_once_with(self.interaction)

    async def test_mode_requires_both_selections_before_confirmation(self):
        view=ModePanel(self.cog,1)
        with self.assertRaises(SecurityError):
            await view.save.callback(self.interaction)
        self.cog.mode.callback.assert_not_awaited()
        view.area,view.mode='administracao','proteger'
        with patch('cogs.ui.security.console.acknowledge',new=AsyncMock(return_value=True)):
            await view.save.callback(self.interaction)
        self.cog.mode.callback.assert_awaited_once_with(self.cog,self.interaction,'proteger','administracao')
        view.stop()

    async def test_configuration_can_open_general_logs_without_quarantine(self):
        await self.panel.dispatch(self.interaction,'general_logs')
        self.assertIsInstance(self.interaction.followup.send.call_args.kwargs['view'],GeneralLogPanel)
        self.cog.open_setup.assert_not_awaited()

    async def test_detail_is_only_requested_from_history(self):
        await self.panel.dispatch(self.interaction,'status')
        self.assertFalse(self.cog.status.callback.call_args.kwargs['detalhado'])
        self.panel.section='history'
        await self.panel.dispatch(self.interaction,'status')
        self.assertTrue(self.cog.status.callback.call_args.kwargs['detalhado'])

    async def test_non_owner_cannot_use_console(self):
        self.interaction.user.id=2
        with patch('cogs.ui.security.panels.respond',new=AsyncMock()):
            self.assertFalse(await self.panel.interaction_check(self.interaction))

    async def test_missing_unrelated_protection_does_not_hide_recovery_navigation(self):
        self.cog.configuration.read.side_effect=SecurityError('Unrelated schema unavailable')
        settings=await self.panel.settings_for(10)
        self.assertEqual(settings,{})
        self.assertTrue(self.panel.read_error)
        self.panel.section='recovery'
        self.panel.render()
        self.assertIn('restore',{option.value for option in self.panel.children[1].options})


class RecoveryIndependenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_new_servers_do_not_silently_start_automatic_backups(self):
        with patch('database.pool',NS(fetchval=AsyncMock(return_value=None))):
            settings=await AntiNukeRepository().settings(10)
        self.assertFalse(settings['enabled'])
        self.assertFalse(settings['backup_enabled'])

    async def test_legacy_enabled_servers_keep_automatic_backup_policy(self):
        with patch('database.pool',NS(fetchval=AsyncMock(return_value={'enabled':True}))):
            settings=await AntiNukeRepository().settings(10)
        self.assertTrue(settings['backup_enabled'])

    async def test_worker_creates_backup_when_detection_is_disabled(self):
        guild=NS(id=10)
        bot=NS(wait_until_ready=AsyncMock(),guilds=[guild])
        cog=AntiNuke(bot)
        cog.ready=True
        cog.repo=NS(db=NS(fetch=AsyncMock(return_value=[]),fetchval=AsyncMock(return_value=None),execute=AsyncMock()),
            settings=AsyncMock(return_value={**copy.deepcopy(DEFAULTS),'enabled':False,'backup_enabled':True}))
        cog.snapshots.capture=AsyncMock(return_value=1)
        cog.service.notify=AsyncMock()
        with patch('cogs.security_administration.asyncio.sleep',new=AsyncMock(side_effect=asyncio.CancelledError)):
            with self.assertRaises(asyncio.CancelledError):
                await cog.maintenance()
        cog.snapshots.capture.assert_awaited_once_with(guild)

    async def test_disabling_detection_preserves_existing_backup_policy(self):
        fixture=fixtures.ConfigurationTests()
        await fixture.asyncSetUp()
        values={**copy.deepcopy(DEFAULTS),'enabled':True,'backup_enabled':True}
        fixture.current['antinuke']=values
        nuke=NS(ready=True,repo=NS(settings=AsyncMock(return_value=values),cache={}))
        fixture.cogs['AntiNuke']=nuke
        await fixture.configuration.update(fixture.guild,fixture.actor,{'antinuke':{'enabled':False}})
        saved=next(call for call in fixture.connection.execute.call_args_list if 'INSERT INTO antinuke_settings' in call.args[0])
        payload=json.loads(saved.args[2])
        self.assertFalse(payload['enabled'])
        self.assertTrue(payload['backup_enabled'])

    async def test_backup_settings_do_not_require_activating_detection(self):
        fixture=fixtures.ConfigurationTests()
        await fixture.asyncSetUp()
        values={**copy.deepcopy(DEFAULTS),'enabled':True}
        nuke=NS(ready=True,repo=NS(settings=AsyncMock(return_value=values),cache={}),validate_activation=AsyncMock(side_effect=SecurityError('No quarantine setup')))
        fixture.cogs['AntiNuke']=nuke
        await fixture.configuration.update(fixture.guild,fixture.actor,{'antinuke':{'backup_enabled':True}})
        nuke.validate_activation.assert_not_awaited()

    async def test_shared_services_and_compatibility_imports_are_identical(self):
        from antiraid.containment import AttackerContainment as old
        from protection.common.containment import AttackerContainment as current
        from antinuke.restore import SnapshotRestore as old_restore
        from protection.recovery.snapshot_restore import SnapshotRestore as current_restore
        from security.administration.service import AntiNukeService
        from protection.common.journal import ActionJournal
        self.assertIs(old,current)
        self.assertIs(old_restore,current_restore)
        service=AntiNukeService(NS(bot=NS(),repo=NS()))
        self.assertIsInstance(service.journal,ActionJournal)
