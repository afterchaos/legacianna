import unittest
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import discord
import helpers as base

from security.guard import RoleGuard
from security.mass_actions import MassActionProtection


class MassActionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = base.SecurityFixture()
        await self.fixture.asyncSetUp()
        f = self.fixture
        self.guild, self.actor, self.repo = f.guild, f.actor, f.repo
        self.repo.config.update(mass_threshold=3)
        self.admin = base.Role(self.guild, 80, 8, permissions=discord.Permissions(administrator=True).value)
        self.moderator = base.Role(self.guild, 81, 7, permissions=discord.Permissions(moderate_members=True).value)
        self.channel_manager = base.Role(self.guild, 82, 6, permissions=discord.Permissions(manage_channels=True).value)
        self.normal = base.Role(self.guild, 83, 2)
        self.actor.roles = [self.admin, self.moderator, self.channel_manager, self.normal]
        self.guild.fetch_roles = AsyncMock(return_value=self.actor.roles.copy())
        self.guard = RoleGuard(f.service)
        self.protection = MassActionProtection(self.guard)
        self.number = 1000
        self.victims = {}

    def victim(self, user_id):
        if user_id not in self.victims:
            target = base.member(self.guild, user_id, 1)
            target.timed_out_until = None
            async def timeout(deadline, **kwargs):
                target.timed_out_until = deadline
            target.timeout = AsyncMock(side_effect=timeout)
            self.victims[user_id] = target
            self.fixture.members[user_id] = target
        return self.victims[user_id]

    def entry(self, kind, target_id, *, actor_id=2, created_at=None, previous=None, deadline=None):
        self.number += 1
        now = discord.utils.utcnow()
        return NS(id=self.number, guild=self.guild, user_id=actor_id, user=NS(id=actor_id), target=NS(id=target_id),
            action=discord.AuditLogAction.channel_delete if kind == 'channel_delete' else discord.AuditLogAction.member_update,
            before=NS(timed_out_until=previous), after=NS(timed_out_until=deadline), created_at=created_at or now)

    async def timeout_event(self, target_id, **kwargs):
        target = self.victim(target_id)
        previous = kwargs.pop('previous', target.timed_out_until)
        deadline = kwargs.pop('deadline', discord.utils.utcnow() + timedelta(minutes=30))
        target.timed_out_until = deadline
        entry = self.entry('timeout', target_id, previous=previous, deadline=deadline, **kwargs)
        await self.protection.process(entry)
        return entry

    async def test_mass_channel_deletion_strips_sensitive_roles_only(self):
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.assertEqual(self.actor.roles, [self.normal])
        self.assertEqual(self.actor.remove_roles.await_count, 3)
        self.assertTrue(any(action == 'mass_action_contained' for _, _, action, _ in self.repo.logs))
        self.fixture.audit.notify.assert_called_once()

    async def test_active_antiraid_owns_channel_deletions(self):
        anti = NS(ready=True, repo=NS(settings=AsyncMock(return_value={'enabled': True, 'observe': False})))
        self.fixture.service.bot.get_cog = lambda name: anti if name == 'AntiRaid' else None
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.actor.remove_roles.assert_not_awaited()
        self.assertFalse(self.protection.recent)

    async def test_observation_never_strips_roles_or_reverts_timeouts(self):
        self.repo.config['observe'] = True
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
            await self.timeout_event(target)
        self.actor.remove_roles.assert_not_awaited()
        self.assertFalse(any(action == 'mass_timeout_reversal' for _, _, action, _ in self.repo.logs))

    async def test_managed_admin_bot_is_neutralized_by_module_one(self):
        self.actor.bot = True
        self.admin.managed = True
        self.admin.tags = NS(bot_id=self.actor.id)
        async def edit(**kwargs):
            self.assertTrue(any(action == 'managed_bot_power_containment' and
                details['details']['result'] == 'containment_pending' for _, _, action, details in self.repo.logs))
            self.admin.permissions = kwargs['permissions']
            return self.admin
        self.admin.edit = AsyncMock(side_effect=edit)
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.admin.edit.assert_awaited_once()
        self.assertIn(self.admin, self.actor.roles)
        self.assertFalse(self.admin.permissions.administrator)
        self.assertIn(self.normal, self.actor.roles)

    async def test_managed_bot_above_guard_is_not_modified(self):
        self.actor.bot = True
        self.admin.managed = True
        self.admin.tags = NS(bot_id=self.actor.id)
        self.admin.edit = AsyncMock()
        self.actor.top_role.position = 11
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.admin.edit.assert_not_awaited()

    async def test_other_integration_role_is_never_globally_modified(self):
        self.actor.bot = True
        self.admin.managed = True
        self.admin.tags = NS(bot_id=999999)
        self.admin.edit = AsyncMock()
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.admin.edit.assert_not_awaited()

    async def test_mass_timeouts_strip_then_restore(self):
        events = []
        original = self.actor.remove_roles.side_effect
        async def remove(role, **kwargs):
            events.append('strip')
            await original(role, **kwargs)
        self.actor.remove_roles.side_effect = remove
        for user_id in (10, 11, 12):
            target = self.victim(user_id)
            async def restore(deadline, **kwargs):
                events.append('restore')
            target.timeout.side_effect = restore
            await self.timeout_event(user_id)
        self.assertEqual(events[:3], ['strip'] * 3)
        self.assertEqual(events[3:], ['restore'] * 3)
        for target in self.victims.values():
            self.assertIsNone(target.timeout.await_args.args[0])

    async def test_duplicate_audit_does_not_count_or_repeat_containment(self):
        entry = self.entry('channel_delete', 200)
        for _ in range(6):
            await self.protection.process(entry)
        self.actor.remove_roles.assert_not_awaited()
        for target in (201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        calls = self.actor.remove_roles.await_count
        await self.protection.process(entry)
        self.assertEqual(self.actor.remove_roles.await_count, calls)

    async def test_repeated_timeout_on_one_member_does_not_count_as_mass(self):
        for number in range(5):
            await self.timeout_event(10, deadline=discord.utils.utcnow() + timedelta(minutes=30 + number))
        self.actor.remove_roles.assert_not_awaited()

    async def test_owners_and_bot_are_exempt(self):
        with patch('config.SECURITY_OWNER_IDS', [3]):
            for actor in (self.guild.owner_id, 3, self.fixture.bot.user.id):
                for target in (200, 201, 202):
                    await self.protection.process(self.entry('channel_delete', target, actor_id=actor))
        self.assertFalse(self.repo.logs)
        self.actor.remove_roles.assert_not_awaited()

    async def test_disabled_protection_has_no_effect(self):
        self.repo.config['enabled'] = False
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.actor.remove_roles.assert_not_awaited()
        self.assertFalse(self.protection.seen)

    async def test_window_expires_old_events(self):
        old = discord.utils.utcnow() - timedelta(seconds=20)
        await self.protection.process(self.entry('channel_delete', 200, created_at=old))
        for target in (201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.actor.remove_roles.assert_not_awaited()

    async def test_stale_audit_is_ignored(self):
        old = discord.utils.utcnow() - timedelta(seconds=40)
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target, created_at=old))
        self.actor.remove_roles.assert_not_awaited()
        self.assertFalse(self.repo.logs)

    async def test_actors_and_action_types_have_separate_counts(self):
        for actor_id in (2, 3):
            for target in (200, 201):
                await self.protection.process(self.entry('channel_delete', target, actor_id=actor_id))
        for target in (10, 11):
            await self.timeout_event(target)
        self.actor.remove_roles.assert_not_awaited()

    async def test_independent_timeout_change_is_preserved(self):
        await self.timeout_event(10)
        self.victims[10].timed_out_until += timedelta(minutes=5)
        independent = self.victims[10].timed_out_until
        await self.timeout_event(11)
        await self.timeout_event(12)
        self.victims[10].timeout.assert_not_awaited()
        self.assertEqual(self.victims[10].timed_out_until, independent)

    async def test_previous_legitimate_timeout_is_restored(self):
        previous = discord.utils.utcnow() + timedelta(minutes=5)
        await self.timeout_event(10, previous=previous)
        await self.timeout_event(11)
        await self.timeout_event(12)
        self.assertEqual(self.victims[10].timed_out_until, previous)

    async def test_timeout_removal_and_shortening_are_ignored(self):
        previous = discord.utils.utcnow() + timedelta(minutes=30)
        for target in (10, 11, 12):
            await self.protection.process(self.entry('timeout', target, previous=previous, deadline=None))
            await self.protection.process(self.entry('timeout', target, previous=previous, deadline=previous - timedelta(minutes=5)))
        self.actor.remove_roles.assert_not_awaited()
        self.assertFalse(self.repo.logs)

    async def test_hierarchy_failure_is_logged_without_removing_normal_roles(self):
        self.actor.top_role.position = 11
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.actor.remove_roles.assert_not_awaited()
        results = [details['details'] for _, _, action, details in self.repo.logs if action == 'mass_action_contained']
        self.assertEqual(results[-1]['result'], 'partial')

    async def test_storage_failure_prevents_unlogged_role_removal(self):
        self.repo.failed = True
        with self.assertRaises(OSError):
            await self.protection.process(self.entry('channel_delete', 200))
        self.actor.remove_roles.assert_not_awaited()

    async def test_new_privilege_grant_is_removed_on_followup(self):
        for target in (200, 201, 202):
            await self.protection.process(self.entry('channel_delete', target))
        self.actor.roles.append(self.admin)
        await self.protection.process(self.entry('channel_delete', 203))
        self.assertNotIn(self.admin, self.actor.roles)

    async def test_unknown_executor_is_not_punished(self):
        entry = self.entry('channel_delete', 200)
        entry.user_id = entry.user = None
        await self.protection.process(entry)
        self.actor.remove_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][2], 'mass_action_unidentified')

    async def test_gateway_listener_queues_only_when_module_ready(self):
        from cogs.security import Security
        cog = Security(self.fixture.bot)
        entry = self.entry('channel_delete', 200)
        try:
            await cog.on_audit_log_entry_create(entry)
            self.assertTrue(cog.mass_actions.queue.empty())
            cog.ready = True
            await cog.on_audit_log_entry_create(entry)
            self.assertIs(cog.mass_actions.queue.get_nowait(), entry)
            cog.mass_actions.queue.task_done()
        finally:
            cog.view.stop()

    async def test_restoration_failure_is_logged_as_partial(self):
        victim = self.victim(10)
        victim.timeout.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'hierarchy')
        for target_id in (10, 11, 12):
            await self.timeout_event(target_id)
        results = [details['details'] for _, _, action, details in self.repo.logs if action == 'mass_action_contained']
        self.assertEqual(results[-1]['timeouts_restored'], 2)
        self.assertEqual(results[-1]['timeouts_skipped'], 1)

    async def test_worker_queue_is_bounded(self):
        for number in range(600):
            self.protection.enqueue(self.entry('channel_delete', 200 + number))
        self.assertEqual(self.protection.queue.qsize(), 512)
        self.assertTrue(self.fixture.bot.security_overflow)
