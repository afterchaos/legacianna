import asyncio
import copy
import unittest
from contextlib import asynccontextmanager
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord
from discord.ext import commands

from antiraid.rules import DEFAULTS as ANTI_DEFAULTS
from automod.rules import DEFAULTS as AUTO_DEFAULTS
from cogs.automod import Automod
from cogs.protection_runtime import ProtectionRuntime
from cogs.seguranca import Seguranca, setup
from cogs.ui.security.panels import SetupWizard, SecurityPanel, LimitPicker, FeaturePanel
from cogs.ui.security.lists import FilterPanel, ExceptionsPanel, ExpectedBotsPanel
from protection.common.actions import power_change, apply_power_change, apply_timeout, exempt
from protection.common.coordination import ActionCoordinator, coordinator, correlation
from protection.common.runtime import accepts_automod, structural_owner
from protection.configuration import ProtectionConfiguration, mode_label
from security.policy import SENSITIVE_MASK, SecurityError


class SharedActionsTests(unittest.IsolatedAsyncioTestCase):
    async def test_actor_lock_is_shared_across_modules_and_correlation_is_reused(self):
        bot = NS()
        active, peak, groups = 0, 0, []
        async def operation():
            nonlocal active, peak
            async with coordinator(bot).actor(10, 2) as group:
                active += 1
                peak = max(peak, active)
                groups.append(group)
                self.assertEqual(correlation.get(), group)
                await asyncio.sleep(.001)
                active -= 1
        await asyncio.gather(operation(), operation(), operation())
        self.assertEqual(peak, 1)
        self.assertEqual(len(set(groups)), 1)
        self.assertIsNone(correlation.get())

    async def test_correlated_alerts_from_different_modules_share_one_summary(self):
        from security.audit import Audit
        audit = Audit(NS())
        async with coordinator(NS()).actor(10, 2):
            audit.notify(10, 70, 'AutoMod • resultado da contenção', 'primeiro', critical=True)
            audit.notify(10, 70, 'AntiRaid • resultado da contenção', 'segundo', critical=True, group_key='other')
        self.assertEqual(len(audit.groups), 1)
        group = next(iter(audit.groups.values()))
        self.assertEqual(group.count, 2)
        self.assertEqual(set(group.actions), {'AutoMod • resultado da contenção', 'AntiRaid • resultado da contenção'})

    async def test_two_independent_attackers_can_be_contained(self):
        coordinator = ActionCoordinator()
        entered = asyncio.Event()
        count = 0
        async def operation(number):
            nonlocal count
            async with coordinator.actor(10, number):
                count += 1
                if count == 2:
                    entered.set()
                await asyncio.wait_for(entered.wait(), 1)
        await asyncio.gather(operation(2), operation(3))

    async def test_cross_process_lock_rejection_never_enters_action(self):
        @asynccontextmanager
        async def transaction():
            yield
        connection = NS(transaction=transaction, fetchval=AsyncMock(return_value=False))
        @asynccontextmanager
        async def acquire(**kwargs):
            yield connection
        with patch('database.pool', NS(acquire=acquire)):
            with self.assertRaises(SecurityError):
                async with ActionCoordinator().actor(10, 2):
                    self.fail('Action must not execute without the shared lock')

    async def test_shared_power_executor_neutralizes_dedicated_bot_roles(self):
        target = NS(id=2, bot=True, remove_roles=AsyncMock())
        role = NS(id=20, managed=True, position=3, tags=NS(bot_id=2), is_default=lambda: False,
                  permissions=discord.Permissions(administrator=True, view_channel=True), edit=AsyncMock())
        change = power_change(target, role, top=10, can_manage=True, mask=SENSITIVE_MASK)
        await apply_power_change(target, role, change, reason='test')
        target.remove_roles.assert_not_awaited()
        permissions = role.edit.await_args.kwargs['permissions']
        self.assertFalse(permissions.administrator)
        self.assertTrue(permissions.view_channel)

    async def test_shared_power_executor_rejects_other_integrations_and_high_roles(self):
        role = NS(id=20, managed=True, position=3, tags=NS(bot_id=8), is_default=lambda: False)
        with self.assertRaises(SecurityError):
            power_change(NS(id=2, bot=True), role, top=10, can_manage=True, mask=SENSITIVE_MASK)
        role.managed, role.position = False, 10
        with self.assertRaises(SecurityError):
            power_change(NS(id=2), role, top=10, can_manage=True, mask=SENSITIVE_MASK)

    async def test_timeout_requires_durable_plan_and_preserves_longer_deadline(self):
        deadline = discord.utils.utcnow() + timedelta(minutes=5)
        guild = NS(owner_id=1)
        target = NS(id=2, bot=False, top_role=1, guild_permissions=discord.Permissions.none(),
                    timed_out_until=None, timeout=AsyncMock())
        me = NS(top_role=10, guild_permissions=discord.Permissions.all())
        before = AsyncMock(side_effect=OSError('database unavailable'))
        with self.assertRaises(OSError):
            await apply_timeout(guild, target, me, deadline, reason='test', before=before)
        target.timeout.assert_not_awaited()
        target.timed_out_until = deadline + timedelta(minutes=1)
        self.assertEqual(await apply_timeout(guild, target, me, deadline, reason='test', before=before), 'preserved')
        self.assertEqual(before.await_count, 1)

    async def test_timeout_never_targets_bot_accounts(self):
        target = NS(id=2, bot=True, timed_out_until=None, timeout=AsyncMock())
        before = AsyncMock()
        result = await apply_timeout(NS(owner_id=1), target, None, discord.utils.utcnow(), reason='test', before=before)
        self.assertEqual(result, 'blocked')
        before.assert_not_awaited()
        target.timeout.assert_not_awaited()

    async def test_owner_policy_is_explicit_and_keeps_antiraid_compromise_protection(self):
        with patch('config.SECURITY_OWNER_IDS', [2]):
            self.assertTrue(exempt(NS(owner_id=1), 2, 99, source='automod'))
            self.assertFalse(exempt(NS(owner_id=1), 2, 99, source='antiraid'))
            self.assertTrue(exempt(NS(owner_id=1), 1, 99, source='antiraid'))

    async def test_runtime_cleaner_survives_automod_unload(self):
        bot = NS()
        runtime = ProtectionRuntime(bot)
        await runtime.cog_load()
        auto = Automod(bot)
        self.assertIs(auto.cleaner, runtime.cleaner)
        self.assertFalse(auto.owns_cleaner)
        with patch.object(runtime.cleaner, 'close', wraps=runtime.cleaner.close) as close:
            await auto.cog_unload()
            close.assert_not_called()
        self.assertTrue(all(not worker.done() for worker in runtime.workers))
        await runtime.cog_unload()
        self.assertTrue(all(worker.done() for worker in runtime.workers))

    async def test_structural_ownership_switches_only_to_active_antiraid(self):
        anti = NS(ready=True, repo=NS(settings=AsyncMock(return_value={'enabled': True, 'observe': False})))
        bot = NS(get_cog=lambda name: anti if name == 'AntiRaid' else None)
        self.assertEqual(await structural_owner(bot, 10), 'antiraid')
        for settings in ({'enabled': False, 'observe': False}, {'enabled': True, 'observe': True}):
            anti.repo.settings.return_value = settings
            self.assertEqual(await structural_owner(bot, 10), 'roles')
        anti.repo.settings.side_effect = OSError('offline')
        self.assertEqual(await structural_owner(bot, 10), 'roles')

    async def test_message_ownership_excludes_bots_and_webhooks_from_automod(self):
        message = NS(guild=NS(id=10), author=NS(bot=False), webhook_id=None)
        self.assertTrue(accepts_automod(message))
        message.author.bot = True
        self.assertFalse(accepts_automod(message))
        message.author.bot, message.webhook_id = False, 123
        self.assertFalse(accepts_automod(message))


class ConfigurationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.guild, self.actor = NS(id=10, owner_id=1), NS(id=1)
        self.current = {'mensagens': copy.deepcopy(AUTO_DEFAULTS), 'antiraid': copy.deepcopy(ANTI_DEFAULTS),
                        'cargos': dict(enabled=False, observe=False, log_channel_id=None, mass_threshold=5)}
        self.connection = NS(execute=AsyncMock())
        self.transactions = []
        @asynccontextmanager
        async def transaction(guild_id):
            try:
                yield self.connection
            except BaseException:
                self.transactions.append('rollback')
                raise
            else:
                self.transactions.append('commit')
        @asynccontextmanager
        async def guard(guild_id):
            yield
        self.cogs = {
            'Automod': NS(ready=True, repo=NS(cache={10: 'cached'})),
            'Security': NS(ready=True, repo=NS(transaction=transaction, log=AsyncMock())),
            'AntiRaid': NS(ready=True, repo=NS(guard=guard, state=AsyncMock(return_value=dict(level=0)),
                active_quarantines=AsyncMock(return_value=[]), cache={10: 'cached'}),
                recovery=NS(busy=AsyncMock(return_value=False)), service=NS(locks=[asyncio.Lock() for _ in range(64)],
                    configs={}, detectors={}, transition=AsyncMock(return_value=dict(level=0))))}
        self.bot = NS(get_cog=self.cogs.get, security_log_channels={})
        self.configuration = ProtectionConfiguration(self.bot)
        self.configuration.read = AsyncMock(side_effect=lambda number: copy.deepcopy(self.current))
        self.configuration.issues = Mock(return_value=[])

    async def test_global_modes_commit_together_and_never_authorize_reconstruction(self):
        await self.configuration.set_mode(self.guild, self.actor, 'proteger')
        self.assertEqual(self.transactions, ['commit'])
        changes = self.cogs['Security'].repo.log.await_args.kwargs['details']['after']
        self.assertEqual(set(changes), {'mensagens', 'antiraid', 'cargos'})
        for values in changes.values():
            self.assertEqual(values, {'enabled': True, 'observe': False})
        self.assertFalse(self.cogs['AntiRaid'].service.configs[10]['recovery_enabled'])

    async def test_global_mode_preserves_explicit_recovery_authorization(self):
        self.current['antiraid']['recovery_enabled'] = True
        await self.configuration.set_mode(self.guild, self.actor, 'proteger')
        self.assertTrue(self.cogs['AntiRaid'].service.configs[10]['recovery_enabled'])

    async def test_recovery_authorization_requires_explicit_confirmation_before_writing(self):
        cog = Seguranca(self.bot)
        anti = self.cogs['AntiRaid']
        anti.recovery.plan = AsyncMock()
        cog.anti_access = AsyncMock(return_value=anti)
        cog.configuration.update = AsyncMock()
        with self.assertRaisesRegex(SecurityError, 'confirmar'):
            await cog.recovery.callback(cog, NS(guild=self.guild, user=self.actor), 'autorizar', False)
        anti.recovery.plan.assert_not_awaited()
        cog.configuration.update.assert_not_awaited()

    async def test_verification_publication_reuses_message_and_preserves_mode(self):
        cog = Seguranca(self.bot)
        anti = self.cogs['AntiRaid']
        settings = {**copy.deepcopy(ANTI_DEFAULTS), 'verification_channel_id': 20}
        anti.repo.settings = AsyncMock(side_effect=lambda number: settings.copy())
        async def update(number, values):
            settings.update(values)
        anti.repo.update = AsyncMock(side_effect=update)
        anti.service.validate_setup = Mock()
        anti.view = None
        cog.anti_access = AsyncMock(return_value=anti)
        self.bot.user = NS(id=99)
        message = NS(id=300, author=NS(id=99), edit=AsyncMock())
        channel = NS(send=AsyncMock(return_value=message), fetch_message=AsyncMock(return_value=message))
        self.guild.get_channel = lambda number: channel
        interaction = NS(guild=self.guild, user=self.actor)
        panel = SecurityPanel(cog, self.actor.id)
        with patch('cogs.ui.security.panels.acknowledge', new=AsyncMock(return_value=True)), patch('cogs.ui.security.panels.respond', new=AsyncMock()):
            await panel.publish_verification.callback(interaction)
            await panel.publish_verification.callback(interaction)
        channel.send.assert_awaited_once()
        channel.fetch_message.assert_awaited_once_with(300)
        message.edit.assert_awaited_once()
        self.assertFalse(settings['enabled'])
        self.assertEqual(settings['verification_message_id'], 300)
        panel.stop()

    async def test_observation_mode_is_saved_for_administrative_protection(self):
        await self.configuration.set_mode(self.guild, self.actor, 'observar', 'cargos')
        changes = self.cogs['Security'].repo.log.await_args.kwargs['details']['after']
        self.assertEqual(changes, {'cargos': {'enabled': True, 'observe': True}})

    async def test_database_failure_rolls_back_without_invalidating_caches(self):
        self.connection.execute.side_effect = [None, OSError('database failed')]
        with self.assertRaises(OSError):
            await self.configuration.set_mode(self.guild, self.actor, 'proteger')
        self.assertEqual(self.transactions, ['rollback'])
        self.assertEqual(self.cogs['Automod'].repo.cache, {10: 'cached'})
        self.assertEqual(self.cogs['AntiRaid'].service.configs, {})
        self.cogs['Security'].repo.log.assert_not_awaited()

    async def test_invalid_setup_prevents_any_mode_write(self):
        self.configuration.issues.return_value = ['Missing permissions']
        with self.assertRaisesRegex(SecurityError, 'Missing permissions'):
            await self.configuration.set_mode(self.guild, self.actor, 'proteger')
        self.connection.execute.assert_not_awaited()

    async def test_reconstruction_blocks_configuration_changes(self):
        self.cogs['AntiRaid'].recovery.busy.return_value = True
        with self.assertRaises(SecurityError):
            await self.configuration.set_mode(self.guild, self.actor, 'desligado')
        self.connection.execute.assert_not_awaited()

    async def test_partial_lockdown_restore_prevents_mode_commit(self):
        self.cogs['AntiRaid'].service.transition.return_value = dict(level=2)
        with self.assertRaises(SecurityError):
            await self.configuration.set_mode(self.guild, self.actor, 'observar')
        self.connection.execute.assert_not_awaited()

    async def test_non_owner_and_unknown_sql_fields_are_rejected(self):
        with self.assertRaises(SecurityError):
            await self.configuration.set_mode(self.guild, NS(id=2), 'proteger')
        with self.assertRaises(SecurityError):
            await self.configuration.update(self.guild, self.actor, {'cargos': {'untrusted_column': 1}})
        self.connection.execute.assert_not_awaited()

    async def test_mode_labels_are_unambiguous(self):
        self.assertEqual(mode_label({'enabled': False, 'observe': True}), 'Desligado')
        self.assertEqual(mode_label({'enabled': True, 'observe': True}), 'Somente observando')
        self.assertEqual(mode_label({'enabled': True, 'observe': False}), 'Protegendo')
        self.assertEqual(mode_label({'enabled': True}, issues=['missing']), 'Configuração incompleta')
        self.assertEqual(mode_label({}, ready=False), 'Indisponível')

    async def test_public_registration_replaces_old_groups(self):
        bot = commands.Bot(command_prefix='+', intents=discord.Intents.default())
        for name in ('painel', 'automod', 'antiraid'):
            bot.tree.add_command(app_group(name))
        await setup(bot)
        self.assertEqual({command.name for command in bot.tree.get_commands()}, {'seguranca'})
        group = bot.tree.get_command('seguranca')
        self.assertEqual({command.name for command in group.commands},
            {'configurar', 'painel', 'status', 'modo', 'historico', 'emergencia', 'quarentena', 'recuperacao', 'filtro', 'teste'})
        await bot.close()

    async def test_guided_views_fit_discord_component_limits(self):
        cog = Seguranca(self.bot)
        views = [SetupWizard(cog, 1, self.current), SecurityPanel(cog, 1), LimitPicker(cog, 1, self.current),
            FeaturePanel(cog, 1, 'antiraid', self.current['antiraid']), FilterPanel(cog, 1, self.current['mensagens']),
            ExceptionsPanel(cog, 1), ExpectedBotsPanel(cog, 1)]
        for view in views:
            self.assertLessEqual(len(view.children), 25)
            view.to_components()
            view.stop()


def app_group(name):
    return discord.app_commands.Group(name=name, description='compatibility')
