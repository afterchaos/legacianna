import unittest
from contextlib import asynccontextmanager
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import asyncpg
import discord

from antiraid.service import AntiRaidService
from antiraid.urgent import UrgentProtection
from automod.service import AutomodService
from cogs.seguranca import Seguranca
from cogs.ui.security.bypass import BypassConfirmation
from media_moderation.service import MediaService
from moderation.rules import authorized, target_allowed
from protection.common.containment import AttackerContainment
from security.administration.service import AntiNukeService
from security.bypass import BypassRegistry, registry
from security.policy import SecurityError, is_moderation_exempt, is_security_owner, owner
from security.profiles import ProfileService


class RegistryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.registry = BypassRegistry()
        self.registry.ready = True
        self.guild = NS(id=10, owner_id=1)
        self.patch = patch('config.SECURITY_OWNER_IDS', [])
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def connection(self, rows=(), error=None):
        connection = NS(fetchrow=AsyncMock(return_value=None), execute=AsyncMock(),
                        fetch=AsyncMock(return_value=rows))
        @asynccontextmanager
        async def transaction(guild_id):
            yield connection
            if error:
                raise error
        self.registry.repo = NS(transaction=transaction, log=AsyncMock())
        return connection

    async def test_change_is_scoped_persisted_and_audited(self):
        row = dict(guild_id=10, user_id=2, added_by=1, reason='Trusted bot')
        connection = self.connection([row])
        await self.registry.change(self.guild, 1, 2, True, 'Trusted bot')
        self.assertTrue(self.registry.contains(10, 2))
        self.assertFalse(self.registry.contains(11, 2))
        self.assertEqual(connection.execute.await_args.args[1:], (10, 2, 1, 'Trusted bot'))
        self.assertEqual(self.registry.repo.log.await_args.args[3], 'bypass_added')
        connection.fetch.return_value = []
        await self.registry.change(self.guild, 1, 2, False, 'Revoke access')
        self.assertFalse(self.registry.contains(10, 2))
        self.assertEqual(self.registry.repo.log.await_args.args[3], 'bypass_removed')

    async def test_commit_failure_never_publishes_bypass(self):
        self.connection([dict(guild_id=10, user_id=2)], OSError('commit failed'))
        with self.assertRaises(OSError):
            await self.registry.change(self.guild, 1, 2, True, 'Trusted bot')
        self.assertFalse(self.registry.contains(10, 2))

    async def test_bypass_cannot_grant_or_manage_itself(self):
        self.registry.members = {10: {2: {'user_id': 2}}}
        connection = self.connection()
        with self.assertRaises(SecurityError):
            await self.registry.change(self.guild, 2, 3, True, 'Escalation attempt')
        connection.execute.assert_not_awaited()

    async def test_existing_owner_exemption_is_not_removable(self):
        self.connection()
        with self.assertRaises(SecurityError):
            await self.registry.change(self.guild, 1, 1, False, 'Revoke access')

    async def test_invalid_parameters_are_rejected(self):
        self.connection()
        for user_id, enabled, reason in [(True, True, 'valid'), (0, True, 'valid'),
                                         (2, 1, 'valid'), (2, True, 'x')]:
            with self.assertRaises(SecurityError):
                await self.registry.change(self.guild, 1, user_id, enabled, reason)
        self.assertFalse(self.registry.contains(10, True))

    async def test_load_restores_scoped_entries_after_restart(self):
        row = dict(guild_id=10, user_id=2, added_by=1, reason='Trusted bot')
        with patch('database.pool', NS(fetch=AsyncMock(return_value=[row]))):
            await self.registry.load()
        self.assertTrue(self.registry.ready)
        self.assertTrue(self.registry.contains(10, 2))
        self.assertFalse(self.registry.contains(11, 2))

    async def test_missing_migration_disables_only_bypass(self):
        with patch('database.pool', NS(fetch=AsyncMock(side_effect=asyncpg.UndefinedTableError()))):
            await self.registry.load()
        self.assertFalse(self.registry.ready)
        self.assertFalse(self.registry.contains(10, 2))
        with self.assertRaises(SecurityError):
            self.registry.entries(10)


class BypassTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.addCleanup(patch.stopall)
        patch('config.SECURITY_OWNER_IDS', []).start()
        patch.object(registry, 'members', {10: {2: {'user_id': 2}}}).start()
        patch.object(registry, 'ready', True).start()
        self.guild = NS(id=10, owner_id=1)
        self.actor = NS(id=2, guild=self.guild)
        self.bot = NS(user=NS(id=99))

    async def test_immunity_does_not_grant_admin_access(self):
        self.assertTrue(is_moderation_exempt(self.guild, 2))
        self.assertFalse(is_security_owner(self.guild, 2))
        with self.assertRaises(SecurityError):
            owner(self.guild, 2)
        self.assertFalse(authorized(self.guild, NS(id=2, roles=[]), 'ban', {'ban_users': [], 'ban_roles': []}))
        with self.assertRaises(SecurityError):
            await Seguranca.bypass.callback(NS(), NS(guild=self.guild, user=self.actor), 'listar')

    async def test_humans_and_bots_skip_automatic_detectors_and_pending_actions(self):
        for is_bot in (False, True):
            self.actor.bot = is_bot
            message = NS(guild=self.guild, author=self.actor)
            repo = NS(settings=AsyncMock(), record=AsyncMock())
            auto = AutomodService(self.bot, repo)
            auto.analyze = AsyncMock()
            await auto.process(message)
            self.assertFalse(auto.fast_cleanup(message))
            await auto.finish_action((message, {}, None, 1, 1, None))
            auto.analyze.assert_not_awaited()
            raid = AntiRaidService(self.bot, repo)
            raid.fast_mentions(message)
            await raid.event(message, 'message')
            await raid.event(self.actor, 'join')
            await raid.enforce_message(message, {})
            await raid.emergency_report(NS(guild=self.guild, actor_id=2))
            await raid.quarantine(self.actor, {}, {}, review=True, reason='test')
            urgent = UrgentProtection(NS(bot=self.bot, service=raid))
            urgent.message(message)
            entry = NS(guild=self.guild, user_id=2, action=discord.AuditLogAction.channel_delete)
            urgent.audit(entry)
            await urgent.process(NS(guild=self.guild, actor_id=2))
            self.assertTrue(urgent.reports.empty())
            await AntiNukeService(NS(bot=self.bot, repo=repo)).process(entry)
            self.assertIsNone(await AttackerContainment(NS(bot=self.bot, repo=repo)).apply(self.actor, {}, {}))
            repo.settings.assert_not_awaited()
            repo.record.assert_not_awaited()

    async def test_media_and_profiles_skip_analysis(self):
        repo = NS(settings=AsyncMock())
        media = MediaService(self.bot, repo)
        media.analyze_media = AsyncMock()
        await media.process(NS(guild=self.guild, author=self.actor))
        media.analyze_media.assert_not_awaited()
        result = await ProfileService(self.bot, repo).scan(self.actor)
        self.assertIn('bypass', result)
        repo.settings.assert_not_awaited()

    async def test_pending_media_deletion_respects_new_bypass(self):
        repo = NS(settings=AsyncMock())
        service = MediaService(self.bot, repo)
        message = NS(guild=self.guild, author=self.actor, delete=AsyncMock())
        await service.finish_action((message, {}, NS(category='unverified', source='rules'), 1, 1, None))
        message.delete.assert_not_awaited()
        repo.settings.assert_not_awaited()

    async def test_fast_role_changes_by_bypassed_bot_are_not_contained(self):
        import helpers
        from security.guard import RoleGuard
        fixture = helpers.SecurityFixture()
        await fixture.asyncSetUp()
        patch.object(registry, 'members', {fixture.guild.id: {88: {'user_id': 88}}}).start()
        guard = RoleGuard(fixture.service)
        for number in range(12):
            await guard.structural(fixture.guild, 'role_permissions_changed', 20,
                {'permissions': 0}, {'permissions': 8}, discord.utils.utcnow(),
                audit_entry=NS(id=number+100, user_id=88), audit_checked=True)
        self.assertEqual(fixture.repo.logs, [])
        fixture.audit.notify.assert_not_called()

    async def test_manual_punishment_is_blocked(self):
        with self.assertRaises(SecurityError):
            target_allowed(self.guild, NS(id=1), self.actor, NS(id=99), 'ban')

    async def test_optional_nuke_effect_rechecks_bypass(self):
        service = AntiNukeService(NS(bot=self.bot, repo=NS()))
        service.journal.snapshot = AsyncMock()
        self.assertFalse(await service.effect(self.guild, 3, 1, 'kick', 2))
        service.journal.snapshot.assert_not_awaited()

    async def test_command_waits_for_confirmation_and_supports_bot(self):
        interaction = NS(guild=self.guild, user=NS(id=1), followup=NS(send=AsyncMock()))
        self.guild.fetch_member = AsyncMock(return_value=NS(id=3, bot=True))
        with patch.object(registry, 'change', new_callable=AsyncMock) as change:
            await Seguranca.bypass.callback(NS(), interaction, 'adicionar', NS(id=3, bot=True), 'Trusted bot')
            change.assert_not_awaited()
            view = interaction.followup.send.await_args.kwargs['view']
            self.addCleanup(view.stop)
            with patch('cogs.ui.security.bypass.acknowledge', new=AsyncMock(return_value=True)), patch('cogs.seguranca.respond', new=AsyncMock()), patch('cogs.ui.security.bypass.respond', new=AsyncMock()):
                await view.confirm.callback(interaction)
                await view.confirm.callback(interaction)
            change.assert_awaited_once_with(self.guild, 1, 3, True, 'Trusted bot')

    async def test_confirmation_is_bound_to_owner_and_can_be_cancelled(self):
        apply = AsyncMock()
        view = BypassConfirmation(1, apply)
        self.addCleanup(view.stop)
        with patch('cogs.ui.security.bypass.respond', new=AsyncMock()):
            self.assertFalse(await view.interaction_check(NS(guild=self.guild, user=NS(id=2))))
            await view.cancel.callback(NS(guild=self.guild, user=NS(id=1)))
        apply.assert_not_awaited()


if __name__ == '__main__':
    unittest.main()
