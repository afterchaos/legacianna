import asyncio
from datetime import timedelta
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

import discord

import helpers as base
from security.guard import RoleGuard, match_roles_audit

class BatchGuardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        fixture = base.SecurityFixture()
        await fixture.asyncSetUp()
        self.fixture = fixture
        self.guild, self.target = fixture.guild, fixture.target
        self.repo, self.service = fixture.repo, fixture.service
        self.guard = RoleGuard(self.service)
        self.now = discord.utils.utcnow()

    def entry(self, roles, *, number=700, actor=2, target=4, grant=False, age=0):
        return NS(id=number, user=NS(id=actor), target=NS(id=target), reason=None,
                  created_at=self.now - timedelta(seconds=age),
                  before=NS(roles=[] if grant else roles), after=NS(roles=roles if grant else []))

    def audits(self, entries):
        calls = []

        async def fetch(**kwargs):
            calls.append(kwargs)
            for entry in entries:
                yield entry

        self.guild.audit_logs = fetch
        return calls

    async def test_missing_audit_retries_once_per_batch_not_per_role(self):
        roles = [base.Role(self.guild, role_id=20 + i) for i in range(25)]
        calls = self.audits([])
        with patch('security.guard.asyncio.sleep', new=AsyncMock()) as sleep:
            result = await match_roles_audit(self.guild, 4, [(role.id, False) for role in roles], self.now)
        self.assertEqual(len(calls), 5)
        self.assertEqual(sleep.await_count, 4)
        self.assertAlmostEqual(sum(call.args[0] for call in sleep.await_args_list), 5.6)
        self.assertTrue(all(entry is None for entry in result.values()))

    async def test_batch_matching_keeps_ambiguity_and_rejects_wrong_evidence(self):
        roles = [base.Role(self.guild, role_id=20 + i) for i in range(5)]
        self.audits([self.entry([roles[0], roles[1]]), self.entry([roles[1]], number=701),
                     self.entry([roles[2]], target=5), self.entry([roles[3]], grant=True), self.entry([roles[4]], age=60)])
        result = await match_roles_audit(self.guild, 4, [(role.id, False) for role in roles], self.now, delays=(0,))
        self.assertEqual(result[(20, False)].id, 700)
        self.assertTrue(all(result[(role.id, False)] is None for role in roles[1:]))

    async def test_delayed_batch_audit_is_shared_by_all_changed_roles(self):
        roles = [base.Role(self.guild, role_id=20 + i) for i in range(10)]
        calls = []

        async def fetch(**kwargs):
            calls.append(kwargs)
            if len(calls) == 2:
                yield self.entry(roles)

        self.guild.audit_logs = fetch
        result = await match_roles_audit(self.guild, 4, [(role.id, False) for role in roles], self.now, delays=(0, 0))
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(entry.id == 700 for entry in result.values()))

    async def test_structural_audit_wait_does_not_hold_member_lane(self):
        started, release = asyncio.Event(), asyncio.Event()

        async def slow_structure(*args):
            started.set()
            await release.wait()

        self.guard.role = slow_structure
        self.guard.member = AsyncMock()
        workers = [asyncio.create_task(self.guard.worker()),
                   *(asyncio.create_task(self.guard.worker(queue)) for queue in self.guard.member_queues)]
        try:
            self.guard.enqueue('role', None, self.fixture.role)
            await asyncio.wait_for(started.wait(), 1)
            self.guard.enqueue('member', NS(guild=self.guild, id=4, roles=[]), self.target)
            await asyncio.wait_for(asyncio.gather(*(queue.join() for queue in self.guard.member_queues)), 1)
            self.guard.member.assert_awaited_once()
            self.assertFalse(release.is_set())
        finally:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

    async def test_member_order_is_preserved_while_another_lane_runs(self):
        started, release, other = asyncio.Event(), asyncio.Event(), asyncio.Event()
        processed = []

        async def handle(before, after, observed):
            if after.id == 4 and after.version == 1:
                started.set()
                await release.wait()
            processed.append((after.id, after.version))
            if after.id == 5:
                other.set()

        self.guard.member = handle
        workers = [asyncio.create_task(self.guard.worker(queue)) for queue in self.guard.member_queues]
        try:
            before = NS(guild=self.guild, id=4, roles=[])
            self.guard.enqueue('member', before, NS(guild=self.guild, id=4, version=1, roles=[self.fixture.role]))
            await asyncio.wait_for(started.wait(), 1)
            self.guard.enqueue('member', NS(guild=self.guild, id=4, roles=[self.fixture.role]), NS(guild=self.guild, id=4, version=2, roles=[]))
            self.guard.enqueue('member', NS(guild=self.guild, id=5, roles=[]), NS(guild=self.guild, id=5, version=1, roles=[self.fixture.role]))
            await asyncio.wait_for(other.wait(), 1)
            self.assertEqual(processed, [(5, 1)])
            release.set()
            await asyncio.wait_for(asyncio.gather(*(queue.join() for queue in self.guard.member_queues)), 1)
            self.assertEqual(processed, [(5, 1), (4, 1), (4, 2)])
        finally:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

    async def test_member_queue_is_bounded_and_departure_uses_same_lane(self):
        before = NS(guild=self.guild, id=4, roles=[])
        self.guard.enqueue('member', before, self.target)
        self.guard.enqueue('depart', self.target)
        queue = next(queue for queue in self.guard.member_queues if queue.qsize())
        self.assertEqual(queue.qsize(), 2)
        for index in range(100):
            self.guard.enqueue('member', NS(guild=self.guild, id=4, roles=[base.Role(self.guild, role_id=100+index)]), self.target)
        self.assertEqual(queue.qsize(), 64)
        self.assertTrue(self.fixture.bot.security_overflow)

    async def test_retry_never_uses_a_claimed_old_executor(self):
        role = self.fixture.role
        old = self.entry([role], number=700, actor=1, grant=True)
        new = self.entry([role], number=701, actor=2, grant=True)
        calls = []
        async def entries(**kwargs):
            calls.append(kwargs)
            yield old
            if len(calls) > 1:
                yield new
        self.guild.audit_logs = entries
        claimed = {(self.guild.id, 4, role.id, True, 700): self.now.timestamp()}
        result = await match_roles_audit(self.guild, 4, [(role.id, True)], self.now,
            delays=(0, 0), claimed=claimed, same_executor=True)
        self.assertEqual(result[(role.id, True)].user.id, 2)
        self.assertEqual(result[(role.id, True)].id, 701)
        self.assertEqual(len(calls), 2)

    async def test_different_executors_still_require_unambiguous_attribution(self):
        self.audits([self.entry([self.fixture.role], number=700, actor=2),
                     self.entry([self.fixture.role], number=701, actor=3)])
        result = await match_roles_audit(self.guild, 4, [(20, False)], self.now,
            delays=(0,), claimed={}, same_executor=True)
        self.assertIsNone(result[(20, False)])

    async def test_identical_queue_duplicate_is_collapsed_but_regrant_is_kept(self):
        before = NS(guild=self.guild, id=4, roles=[])
        after = NS(guild=self.guild, id=4, roles=[self.fixture.role])
        for _ in range(100):
            self.guard.enqueue('member', before, after)
        self.assertEqual(sum(queue.qsize() for queue in self.guard.member_queues), 1)
        self.guard.enqueue('member', after, before)
        self.guard.enqueue('member', before, after)
        self.assertEqual(sum(queue.qsize() for queue in self.guard.member_queues), 3)

    async def test_departure_clears_membership_assumptions_before_rejoin(self):
        protected = self.guard.mass_protection.protected_guard
        protected.states[(self.guild.id, 4, 20)] = (True, self.now.timestamp())
        protected.states[(self.guild.id, 5, 20)] = (False, self.now.timestamp())
        protected.drop_member(self.guild.id, 4)
        self.assertNotIn((self.guild.id, 4, 20), protected.states)
        self.assertIn((self.guild.id, 5, 20), protected.states)

    async def test_queued_removals_keep_each_event_roles_after_member_cache_changes(self):
        roles = [base.Role(self.guild, role_id=20+i) for i in range(6)]
        self.target.roles = list(roles)
        for role in roles:
            before = NS(guild=self.guild, id=4, roles=list(self.target.roles))
            self.target.roles.remove(role)
            self.guard.enqueue('member', before, self.target)
        queue = next(queue for queue in self.guard.member_queues if queue.qsize())
        for role in roles:
            kind, (before, after), observed = queue.get_nowait()
            self.assertEqual(kind, 'member')
            self.assertEqual(set(before.roles) - set(after.roles), {role})
            self.assertEqual(set(after.roles) - set(before.roles), set())
            queue.task_done()

    async def test_queued_grants_do_not_include_roles_from_later_updates(self):
        roles = [base.Role(self.guild, role_id=20+i) for i in range(6)]
        self.target.roles = []
        for role in roles:
            before = NS(guild=self.guild, id=4, roles=list(self.target.roles))
            self.target.roles.append(role)
            self.guard.enqueue('member', before, self.target)
        queue = next(queue for queue in self.guard.member_queues if queue.qsize())
        for role in roles:
            _, (before, after), _ = queue.get_nowait()
            self.assertEqual(set(after.roles) - set(before.roles), {role})
            self.assertEqual(set(before.roles) - set(after.roles), set())
            queue.task_done()

    async def test_real_discord_member_snapshot_keeps_private_role_ids(self):
        role = self.fixture.role
        self.guild.default_role = None
        self.guild.get_role = lambda number: role if number == role.id else None
        state = NS(store_user=lambda data: NS(id=int(data['id'])))
        after = discord.Member(data={'user': {'id': '4'}, 'roles': ['20'], 'flags': 0},
                               guild=self.guild, state=state)
        before = discord.Member(data={'user': {'id': '4'}, 'roles': [], 'flags': 0},
                                guild=self.guild, state=state)
        self.guard.enqueue('member', before, after)
        del after._roles[:]
        before._roles.add(20)
        queue = next(queue for queue in self.guard.member_queues if queue.qsize())
        _, (saved_before, saved_after), _ = queue.get_nowait()
        self.assertIsInstance(saved_after, discord.Member)
        self.assertEqual(saved_before.roles, [])
        self.assertEqual(saved_after.roles, [role])
        self.assertTrue(saved_after._roles.has(20))
        queue.task_done()

