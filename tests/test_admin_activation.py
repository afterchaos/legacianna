from datetime import timedelta
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

import discord

import helpers as base
from security.guard import RoleGuard
from security.policy import SecurityError


class AdminActivationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        fixture = base.SecurityFixture()
        await fixture.asyncSetUp()
        self.fixture = fixture
        self.guild, self.actor, self.repo = fixture.guild, fixture.actor, fixture.repo
        self.guard = RoleGuard(fixture.service)
        self.repo.config['block_admin_activation'] = True
        self.admin = base.Role(self.guild, role_id=80, position=7, permissions=8)
        self.manager = base.Role(self.guild, role_id=81, position=6,
                                 permissions=discord.Permissions(manage_roles=True).value)
        self.normal = base.Role(self.guild, role_id=82, position=2)
        self.actor.roles = [self.admin, self.manager, self.normal]
        self.before = base.Role(self.guild, role_id=30)
        self.after = base.Role(self.guild, role_id=30, permissions=8)
        self.after.edit = AsyncMock(return_value=self.after)
        self.guild.fetch_roles = AsyncMock(return_value=[self.after, self.admin, self.manager, self.normal])

    async def change(self, *, actor=2, created=False, age=0, missing=False, cached_user=True):
        observed = discord.utils.utcnow() - timedelta(seconds=age)
        entry = NS(id=4000, action=discord.AuditLogAction.role_create if created else discord.AuditLogAction.role_update,
                   target=NS(id=30), user=NS(id=actor) if cached_user else None, user_id=actor,
                   reason=None, created_at=observed,
                   before=NS(permissions=None if created else self.before.permissions),
                   after=NS(permissions=self.after.permissions))
        async def audits(**kwargs):
            if not missing:
                yield entry
        self.guild.audit_logs = audits
        with patch('security.guard.asyncio.sleep', new=AsyncMock()):
            await self.guard.role(None if created else self.before, self.after, observed)

    async def test_enabling_admin_on_unprotected_role_strips_only_executor_power_roles(self):
        await self.change()
        self.assertEqual(self.actor.roles, [self.normal])
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.fixture.target.remove_roles.assert_not_awaited()
        result = next(row for row in self.repo.logs if row[2] == 'admin_activation_contained')
        self.assertEqual(result[3]['details']['removed_power_roles'], [80, 81])
        self.assertEqual(result[3]['details']['result'], 'success')
        self.assertEqual(result[3]['details']['admin_reset'], 'success')
        self.after.edit.assert_awaited_once()
        self.assertFalse(self.after.edit.await_args.kwargs['permissions'].administrator)

    async def test_observation_records_admin_activation_without_reversal(self):
        self.repo.config['observe'] = True
        await self.change()
        self.actor.remove_roles.assert_not_awaited()
        self.after.edit.assert_not_awaited()
        self.assertTrue(any(action == 'admin_activation_blocked' and details['details']['result'] == 'observed_only'
                            for _, _, action, details in self.repo.logs))

    async def test_option_disabled_by_default_and_can_disable_penalty(self):
        self.assertFalse(self.fixture.repo.__class__().config['block_admin_activation'])
        self.repo.config['block_admin_activation'] = False
        await self.change()
        self.actor.remove_roles.assert_not_awaited()
        self.after.edit.assert_not_awaited()

    async def test_creation_of_administrator_role_also_triggers_penalty(self):
        await self.change(created=True)
        self.assertEqual(self.actor.roles, [self.normal])

    async def test_missing_cached_user_uses_audited_user_id(self):
        await self.change(cached_user=False)
        self.assertEqual(self.actor.roles, [self.normal])

    async def test_existing_administrator_and_disabling_administrator_do_not_trigger(self):
        self.before.permissions = discord.Permissions(administrator=True)
        self.after.permissions = discord.Permissions(administrator=True, manage_webhooks=True)
        await self.change()
        self.after.permissions = discord.Permissions.none()
        await self.change()
        self.actor.remove_roles.assert_not_awaited()

    async def test_owner_configured_owner_and_bot_are_exempt(self):
        for actor in (1, 2, 99):
            self.guard.seen.clear()
            with patch('config.SECURITY_OWNER_IDS', [2]):
                await self.change(actor=actor)
        self.actor.remove_roles.assert_not_awaited()
        self.fixture.proprietor.remove_roles.assert_not_awaited()
        self.fixture.bot_member.remove_roles.assert_not_awaited()

    async def test_unknown_executor_only_alerts(self):
        await self.change(missing=True)
        self.actor.remove_roles.assert_not_awaited()
        self.after.edit.assert_not_awaited()
        result = next(row for row in self.repo.logs if row[2] == 'admin_activation_blocked')
        self.assertEqual(result[3]['details']['result'], 'unidentified')

    async def test_stale_events_do_not_punish(self):
        await self.change(age=60)
        self.actor.remove_roles.assert_not_awaited()
        result = next(row for row in self.repo.logs if row[2] == 'admin_activation_blocked')
        self.assertEqual(result[3]['details']['result'], 'stale')

    async def test_disabled_general_protection_does_not_punish(self):
        self.repo.config['enabled'] = False
        await self.change()
        self.actor.remove_roles.assert_not_awaited()

    async def test_option_disabled_during_rest_reads_prevents_penalty(self):
        original = self.fixture.service.fresh
        async def fresh(guild, member_id):
            self.repo.config['block_admin_activation'] = False
            return await original(guild, member_id)
        self.fixture.service.fresh = fresh
        await self.change()
        self.actor.remove_roles.assert_not_awaited()
        self.after.edit.assert_not_awaited()

    async def test_admin_reset_preserves_fresh_permissions_instead_of_original_event(self):
        current = base.Role(self.guild, role_id=30,
                            permissions=discord.Permissions(administrator=True, manage_channels=True, send_messages=True).value)
        current.edit = AsyncMock()
        self.guild.fetch_roles.side_effect = [
            [self.after, self.admin, self.manager, self.normal],
            [current, self.admin, self.manager, self.normal]]
        await self.change()
        permissions = current.edit.await_args.kwargs['permissions']
        self.assertFalse(permissions.administrator)
        self.assertEqual(permissions.value, current.permissions.value & ~8)
        self.assertTrue(permissions.manage_channels)
        self.assertTrue(permissions.send_messages)

    async def test_admin_reset_still_runs_when_executor_cannot_be_fetched(self):
        self.fixture.service.fresh = AsyncMock(side_effect=SecurityError('Executor left'))
        await self.change()
        self.after.edit.assert_awaited_once()
        result = next(row for row in self.repo.logs if row[2] == 'admin_activation_contained')
        self.assertEqual(result[3]['details']['admin_reset'], 'success')
        self.assertEqual(result[3]['details']['result'], 'partial')

    async def test_admin_reset_failure_does_not_prevent_executor_containment(self):
        self.after.edit.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'denied')
        await self.change()
        self.assertEqual(self.actor.roles, [self.normal])
        result = next(row for row in self.repo.logs if row[2] == 'admin_activation_contained')
        self.assertEqual(result[3]['details']['admin_reset'], 'reversal_failed')
        self.assertEqual(result[3]['details']['result'], 'partial')

    async def test_admin_reset_respects_role_hierarchy(self):
        self.after.position = 11
        await self.change()
        self.after.edit.assert_not_awaited()
        self.assertEqual(self.actor.roles, [self.normal])

    async def test_already_disabled_administrator_does_not_overwrite_permissions(self):
        current = base.Role(self.guild, role_id=30, permissions=discord.Permissions(send_messages=True).value)
        current.edit = AsyncMock()
        self.guild.fetch_roles.side_effect = [
            [self.after, self.admin, self.manager, self.normal],
            [current, self.admin, self.manager, self.normal]]
        await self.change()
        current.edit.assert_not_awaited()
        result = next(row for row in self.repo.logs if row[2] == 'admin_activation_contained')
        self.assertEqual(result[3]['details']['admin_reset'], 'already_reverted')

    async def test_bot_removing_administrator_does_not_trigger_another_penalty(self):
        await self.change()
        self.before.permissions = discord.Permissions(administrator=True)
        self.after.permissions = discord.Permissions.none()
        await self.change(actor=99)
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.after.edit.assert_awaited_once()

    async def test_duplicate_audited_event_does_not_repeat_penalty(self):
        await self.change()
        await self.change()
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.assertEqual(sum(row[2] == 'admin_activation_contained' for row in self.repo.logs), 1)

    async def test_unmanageable_power_role_reports_partial_result(self):
        self.admin.managed = True
        await self.change()
        self.assertEqual(self.actor.roles, [self.admin, self.normal])
        result = next(row for row in self.repo.logs if row[2] == 'admin_activation_contained')
        self.assertEqual(result[3]['details']['result'], 'partial')

    async def test_database_failure_prevents_unlogged_penalty(self):
        self.repo.log = AsyncMock(side_effect=OSError('offline'))
        with self.assertRaises(OSError):
            await self.change()
        self.actor.remove_roles.assert_not_awaited()

    async def test_only_owner_can_change_option_and_value_must_be_boolean(self):
        with self.assertRaises(SecurityError):
            await self.fixture.service.configure(self.guild, self.actor, {'block_admin_activation': False}, 'test')
        with self.assertRaises(SecurityError):
            await self.fixture.service.configure(self.guild, self.fixture.proprietor, {'block_admin_activation': 1}, 'test')

    async def test_queued_permission_update_is_preserved_after_live_role_changes(self):
        self.guard.enqueue('role', self.before, self.after)
        self.after.permissions = discord.Permissions.none()
        self.before.permissions = discord.Permissions(administrator=True)
        _, (before, after), _ = self.guard.queue.get_nowait()
        self.assertFalse(before.permissions.administrator)
        self.assertTrue(after.permissions.administrator)
        self.guard.queue.task_done()

    async def test_delayed_audit_uses_first_retry_at_250_ms(self):
        now = discord.utils.utcnow()
        entry = NS(id=4100, action=discord.AuditLogAction.role_update, target=NS(id=30),
                   user=NS(id=2), reason=None, created_at=now,
                   before=NS(permissions=self.before.permissions), after=NS(permissions=self.after.permissions))
        calls = 0
        async def audits(**kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                yield entry
        self.guild.audit_logs = audits
        with patch('security.guard.asyncio.sleep', new=AsyncMock()) as sleep:
            await self.guard.role(self.before, self.after, now)
        sleep.assert_awaited_once_with(0.25)
        self.assertEqual(self.actor.roles, [self.normal])

    async def test_conflicting_audit_entries_do_not_guess_an_executor(self):
        now = discord.utils.utcnow()
        async def audits(**kwargs):
            for actor in (2, 3):
                yield NS(id=4200+actor, action=discord.AuditLogAction.role_update, target=NS(id=30),
                         user=NS(id=actor), reason=None, created_at=now,
                         before=NS(permissions=self.before.permissions), after=NS(permissions=self.after.permissions))
        self.guild.audit_logs = audits
        await self.guard.role(self.before, self.after, now)
        self.actor.remove_roles.assert_not_awaited()
        self.fixture.reviewer.remove_roles.assert_not_awaited()
