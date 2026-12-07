import asyncio
from datetime import timedelta
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

import discord

import config
import helpers as base
from security.guard import RoleGuard
from security.policy import SecurityError


class MassProtectionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        f = base.SecurityFixture()
        await f.asyncSetUp()
        self.f = f
        self.guild, self.actor, self.target = f.guild, f.actor, f.target
        self.repo = f.repo
        self.repo.config.update(mass_threshold=5, restore_removals=True)
        self.admin = base.Role(self.guild, role_id=80, position=8, permissions=discord.Permissions(administrator=True).value)
        self.manager = base.Role(self.guild, role_id=81, position=7, permissions=discord.Permissions(manage_roles=True).value)
        self.normal = base.Role(self.guild, role_id=82, position=2)
        self.roles = [base.Role(self.guild, role_id=20 + i) for i in range(12)]
        self.all_roles = [*self.roles, self.admin, self.manager, self.normal]
        self.actor.roles = [self.admin, self.manager, self.normal]
        self.guild.fetch_roles = AsyncMock(side_effect=lambda: self.all_roles)
        self.entries = []

        async def audits(**kwargs):
            for entry in reversed(self.entries):
                yield entry

        self.guild.audit_logs = audits
        self.guard = RoleGuard(f.service)
        self.number = 900

    async def deliver(self, *, removed=(), added=(), actor=2, target=None, observed=None, repeat=False):
        target = target or self.target
        before = NS(guild=self.guild, id=target.id, roles=list(target.roles))
        target.roles = [role for role in target.roles if role not in removed]
        target.roles.extend(role for role in added if role not in target.roles)
        observed = observed or discord.utils.utcnow()
        self.number += 1
        entry = NS(id=self.number, target=NS(id=target.id), user=NS(id=actor), reason=None,
            before=NS(roles=list(removed)), after=NS(roles=list(added)), created_at=observed)
        self.entries.append(entry)
        await self.guard.member(before, target, observed)
        if repeat:
            await self.guard.member(before, target, observed)

    async def test_five_removals_strip_powers_without_returning_common_roles(self):
        self.target.roles = self.roles[:5]
        order = []
        remove = self.actor.remove_roles.side_effect
        add = self.target.add_roles.side_effect

        async def strip(role, **kwargs):
            order.append(('strip', role.id))
            await remove(role, **kwargs)

        async def restore(role, **kwargs):
            order.append(('restore', role.id))
            await add(role, **kwargs)

        self.actor.remove_roles.side_effect, self.target.add_roles.side_effect = strip, restore
        await self.deliver(removed=self.roles[:5])
        self.assertEqual({call.args[0].id for call in self.actor.remove_roles.await_args_list}, {80, 81})
        self.assertEqual(self.actor.roles, [self.normal])
        self.assertEqual(self.target.roles, [])
        self.assertEqual([kind for kind, _ in order[:2]], ['strip', 'strip'])
        self.assertTrue(any(row[2] == 'mass_role_contained' for row in self.repo.logs))

    async def test_normal_change_below_limit_is_free(self):
        self.target.roles = [self.roles[0]]
        await self.deliver(removed=[self.roles[0]])
        self.actor.remove_roles.assert_not_awaited()
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.target.roles, [])

    async def test_rapid_queued_removals_identify_actor_without_restoring_common_roles(self):
        self.target.roles = list(self.roles)
        for index, role in enumerate(self.roles):
            before = NS(guild=self.guild, id=self.target.id, roles=list(self.target.roles))
            self.target.roles.remove(role)
            self.entries.append(NS(id=3000+index, target=NS(id=self.target.id), user=NS(id=2),
                reason=None, before=NS(roles=[role]), after=NS(roles=[]), created_at=discord.utils.utcnow()))
            self.guard.enqueue('member', before, self.target)
        queue = next(queue for queue in self.guard.member_queues if queue.qsize())
        worker = asyncio.create_task(self.guard.worker(queue))
        try:
            with patch('security.guard.asyncio.sleep', new=AsyncMock(side_effect=AssertionError('Unexpected audit retry'))):
                await asyncio.wait_for(queue.join(), 3)
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
        self.assertEqual(self.target.roles, [])
        self.assertEqual(self.actor.roles, [self.normal])
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.target.add_roles.assert_not_awaited()
        self.assertFalse(any(row[2] == 'role_changes_unidentified' for row in self.repo.logs))

    async def test_grants_and_removals_count_together_but_only_grants_are_reverted(self):
        self.target.roles = self.roles[:3]
        await self.deliver(removed=self.roles[:3], added=self.roles[3:5])
        self.assertEqual(self.target.roles, [])
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.target.remove_roles.await_count, 2)

    async def test_mass_grants_remove_executor_powers_and_added_roles(self):
        await self.deliver(added=self.roles[:5])
        self.assertEqual(self.target.roles, [])
        self.assertEqual(self.target.remove_roles.await_count, 5)
        self.assertEqual(self.actor.remove_roles.await_count, 2)

    async def test_count_is_per_executor_across_different_targets(self):
        other = base.member(self.guild, 5, 1, roles=self.roles[2:5])
        self.f.members[5] = other
        self.target.roles = self.roles[:2]
        await self.deliver(removed=self.roles[:2])
        self.actor.remove_roles.assert_not_awaited()
        await self.deliver(removed=self.roles[2:5], target=other)
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.target.add_roles.assert_not_awaited()
        other.add_roles.assert_not_awaited()

    async def test_different_executors_are_not_combined(self):
        self.target.roles = self.roles[:6]
        await self.deliver(removed=self.roles[:3])
        await self.deliver(removed=self.roles[3:6], actor=3)
        self.actor.remove_roles.assert_not_awaited()
        self.f.reviewer.remove_roles.assert_not_awaited()
        self.target.add_roles.assert_not_awaited()

    async def test_owner_and_configured_owners_are_exempt(self):
        for actor in (1, 2):
            with patch.object(config, 'SECURITY_OWNER_IDS', [2]):
                self.target.roles = list(self.roles[:5])
                await self.deliver(removed=self.roles[:5], actor=actor)
        self.actor.remove_roles.assert_not_awaited()
        self.f.proprietor.remove_roles.assert_not_awaited()
        self.target.add_roles.assert_not_awaited()

    async def test_bot_actions_are_exempt_and_cannot_cause_a_loop(self):
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5], actor=99)
        self.f.bot_member.remove_roles.assert_not_awaited()
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs, [])

    async def test_unknown_or_ambiguous_actor_never_causes_punishment(self):
        self.target.roles = self.roles[:5]
        unknown = {(role.id, False): None for role in self.roles[:5]}
        with patch('security.guard.match_roles_audit', new=AsyncMock(return_value=unknown)):
            await self.deliver(removed=self.roles[:5])
        self.actor.remove_roles.assert_not_awaited()
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][2], 'role_changes_unidentified')

    async def test_disabled_protection_does_nothing(self):
        self.repo.config['enabled'] = False
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5])
        self.actor.remove_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs, [])

    async def test_restore_switch_does_not_disable_executor_containment(self):
        self.repo.config['restore_removals'] = False
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5])
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.target.add_roles.assert_not_awaited()

    async def test_sensitive_roles_and_channel_privileges_are_not_restored(self):
        sensitive = base.Role(self.guild, role_id=40, permissions=discord.Permissions(ban_members=True).value)
        self.all_roles.append(sensitive)
        selected = [sensitive, *self.roles[:4]]
        self.target.roles = selected
        await self.deliver(removed=selected)
        self.assertNotIn(sensitive, self.target.roles)
        self.target.add_roles.assert_not_awaited()

    async def test_sensitive_channel_overwrite_prevents_restoring_that_role(self):
        self.guild.channels = [NS(overwrites_for=lambda role: discord.PermissionOverwrite(manage_channels=True)
            if role.id == 20 else discord.PermissionOverwrite())]
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5])
        self.assertNotIn(self.roles[0], self.target.roles)
        self.target.add_roles.assert_not_awaited()

    async def test_executor_leaving_reports_partial_containment_without_common_restoration(self):
        original = self.f.service.fresh
        async def fresh(guild, user_id):
            if user_id == 2:
                raise SecurityError('O responsável saiu do servidor.')
            return await original(guild, user_id)
        self.f.service.fresh = fresh
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5])
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'partial')

    async def test_managed_and_high_power_roles_report_partial_containment(self):
        self.admin.managed = True
        self.manager.position = 11
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5])
        self.actor.remove_roles.assert_not_awaited()
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'partial')

    async def test_duplicate_gateway_event_does_not_count_or_punish_twice(self):
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5], repeat=True)
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(sum(row[2] == 'mass_role_attack' for row in self.repo.logs), 1)

    async def test_followup_removals_do_not_restore_common_roles_or_repeat_penalty(self):
        self.target.roles = self.roles[:6]
        await self.deliver(removed=self.roles[:5])
        await self.deliver(removed=[self.roles[5]])
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(sum(row[2] == 'mass_role_attack' for row in self.repo.logs), 1)

    async def test_power_given_back_during_incident_is_removed_again(self):
        self.target.roles = self.roles[:6]
        await self.deliver(removed=self.roles[:5])
        self.actor.roles.append(self.admin)
        await self.deliver(removed=[self.roles[5]])
        self.assertNotIn(self.admin, self.actor.roles)
        self.assertEqual(self.actor.remove_roles.await_count, 3)

    async def test_obsolete_access_policies_do_not_affect_mass_protection(self):
        self.repo.config['government_policy'] = {'obsolete': 'invalid'}
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5])
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.target.add_roles.assert_not_awaited()

    async def test_incident_threshold_is_combined_safely_across_member_lanes(self):
        first = base.member(self.guild, 5, 1, roles=self.roles[:3])
        second = base.member(self.guild, 6, 1, roles=self.roles[3:6])
        self.f.members.update({5: first, 6: second})
        await asyncio.gather(self.deliver(removed=self.roles[:3], target=first),
                             self.deliver(removed=self.roles[3:6], target=second))
        self.assertEqual(self.actor.remove_roles.await_count, 2)
        self.assertEqual(sum(row[2] == 'mass_role_attack' for row in self.repo.logs), 1)
        self.assertEqual(first.add_roles.await_count + second.add_roles.await_count, 0)

    async def test_expired_window_does_not_accumulate_old_actions(self):
        self.target.roles = self.roles[:6]
        await self.deliver(removed=self.roles[:3], observed=discord.utils.utcnow() - timedelta(seconds=20))
        await self.deliver(removed=self.roles[3:6])
        self.actor.remove_roles.assert_not_awaited()

    async def test_stale_events_are_logged_without_punishment(self):
        self.target.roles = self.roles[:5]
        await self.deliver(removed=self.roles[:5], observed=discord.utils.utcnow() - timedelta(seconds=60))
        self.actor.remove_roles.assert_not_awaited()
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'stale')

    async def test_database_failure_prevents_unlogged_punishment(self):
        self.target.roles = self.roles[:5]
        self.repo.log = AsyncMock(side_effect=OSError('offline'))
        with self.assertRaises(OSError):
            await self.deliver(removed=self.roles[:5])
        self.actor.remove_roles.assert_not_awaited()

    async def test_power_roles_are_never_given_back_to_attacker(self):
        self.repo.config['mass_threshold'] = 2
        self.actor.roles = [self.admin, self.manager, self.normal, self.roles[0]]
        await self.deliver(removed=[self.admin, self.roles[0]], target=self.actor)
        self.assertNotIn(self.admin, self.actor.roles)
        self.assertNotIn(self.manager, self.actor.roles)
        self.assertNotIn(self.roles[0], self.actor.roles)

    async def test_rollback_does_not_replay_intermediate_role_cycles(self):
        self.repo.config['mass_threshold'] = 5
        now = discord.utils.utcnow().timestamp()
        events = [(1000, 4, 20, True, now - 2), (1001, 4, 20, False, now - 1),
                  (1002, 4, 21, False, now - 2), (1003, 4, 21, True, now - 1)]
        self.target.roles = [self.roles[1]]
        restored, revoked, skipped = await self.guard.mass_protection.rollback(self.guild, 2, events, discord.utils.utcnow())
        self.assertEqual((restored, revoked, skipped), (0, 0, 0))
        self.target.add_roles.assert_not_awaited()
        self.target.remove_roles.assert_not_awaited()

    async def test_observation_logs_mass_changes_without_stripping_or_rollback(self):
        self.repo.config['observe'] = True
        await self.deliver(added=self.roles[:5])
        self.actor.remove_roles.assert_not_awaited()
        self.target.remove_roles.assert_not_awaited()
        self.assertTrue(any(action == 'role_changes_observed' for _, _, action, _ in self.repo.logs))
