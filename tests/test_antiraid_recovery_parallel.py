import asyncio
import copy
import unittest
from unittest.mock import AsyncMock

from antiraid.recovery import bounded_stage, load_template
from tests import test_antiraid_recovery as fixtures


class StageTests(unittest.IsolatedAsyncioTestCase):
    async def test_limits_concurrency_and_waits_for_every_item(self):
        active = peak = 0
        completed = []

        async def action(number):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.001)
            completed.append(number)
            active -= 1

        await bounded_stage(range(30), action)
        self.assertEqual(peak, 3)
        self.assertEqual(sorted(completed), list(range(30)))
        self.assertEqual(active, 0)

    async def test_failure_stops_new_work_and_drains_inflight_actions(self):
        started, completed = [], []
        ready = asyncio.Event()

        async def action(number):
            started.append(number)
            if len(started) == 3:
                ready.set()
            await ready.wait()
            if number == 0:
                raise OSError('database failed')
            await asyncio.sleep(0.005)
            completed.append(number)

        with self.assertRaisesRegex(OSError, 'database failed'):
            await bounded_stage(range(50), action)
        self.assertEqual(started, [0, 1, 2])
        self.assertEqual(sorted(completed), [1, 2])

    async def test_cancellation_joins_workers_before_returning(self):
        entered, drained = asyncio.Event(), []

        async def action(number):
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                drained.append(number)

        stage = asyncio.create_task(bounded_stage(range(20), action))
        await entered.wait()
        stage.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await stage
        self.assertEqual(sorted(drained), [0, 1, 2])


class RecoveryParallelTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await fixtures.RecoveryTests.asyncSetUp(self)

    async def run_job(self):
        await self.engine.run(self.guild, self.engine.repo.job)

    async def test_full_template_avoids_per_resource_inventory_and_permission_edits(self):
        self.engine.template = load_template()
        self.engine.repo.job['template'] = copy.deepcopy(self.engine.template)
        self.guild.fetch_roles = AsyncMock(wraps=self.guild.fetch_roles)
        self.guild.fetch_channel = AsyncMock(wraps=self.guild.fetch_channel)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        self.assertLessEqual(self.guild.fetch_roles.await_count, 5)
        self.assertLessEqual(self.guild.fetch_channel.await_count, 3)
        self.assertEqual([number for action, number in self.guild.actions if action == 'edit_role'], [self.guild.id])
        for raw in self.engine.template['serialized_source_guild']['roles'][1:]:
            number = self.engine.repo.job['progress']['role_ids'][str(raw['id'])]
            self.assertEqual(self.guild.roles[number].permissions.value, int(raw['permissions']))
        self.assertFalse(any(role.permissions.administrator for role in self.guild.members[3].roles))

    async def test_out_of_order_responses_preserve_parents_positions_and_permissions(self):
        source = self.engine.template['serialized_source_guild']
        for position, raw in enumerate(source['channels']):
            raw['position'] = position
        self.engine.repo.job['template'] = copy.deepcopy(self.engine.template)
        original = self.guild.make_channel
        active = peak = 0

        async def delayed(name, kind, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01 if name == 'general' else 0.001)
            result = await original(name, kind, **kwargs)
            # Simulate the server inserting concurrent channels in a different order.
            result.position = 99
            active -= 1
            return result

        self.guild.make_channel = delayed
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        self.assertEqual(peak, 3)
        ids = self.engine.repo.job['progress']['channel_ids']
        for raw in source['channels']:
            channel = self.guild.channels[ids[str(raw['id'])]]
            self.assertEqual(channel.position, raw['position'])
            if raw.get('parent_id'):
                self.assertEqual(channel.category_id, ids[str(raw['parent_id'])])
            self.assertFalse(any(getattr(target, 'id', None) == 2 and overwrite.view_channel is False
                                for target, overwrite in channel.overwrites.items()))

    async def test_resuming_legacy_zero_permission_role_applies_template_permissions(self):
        self.engine.repo.fail_finish = 'role:2'
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        role = next(role for role in self.guild.roles.values() if role.name == 'Admin')
        role.permissions = fixtures.discord.Permissions.none()
        await self.engine.repo.retry(10)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        self.assertTrue(role.permissions.administrator)
        self.assertEqual(sum(role.name == 'Admin' for role in self.guild.roles.values()), 1)
        self.assertNotIn(role, self.guild.members[3].roles)

    async def test_partial_parallel_creation_commits_before_lease_release_and_resumes(self):
        original = self.guild.make_channel
        released = []

        async def delayed(name, kind, **kwargs):
            await asyncio.sleep(0.001 if name == 'general' else 0.01)
            return await original(name, kind, **kwargs)

        async def release(number):
            released.append({key: row['status'] for key, row in self.engine.repo.steps.items()})

        self.guild.make_channel = delayed
        self.engine.repo.release = release
        self.engine.repo.fail_finish = 'channel:101'
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertEqual(released[0]['channel:101'], 'pending')
        self.assertEqual(released[0]['channel:102'], 'applied')
        self.assertEqual(released[0]['channel:103'], 'applied')
        self.assertNotIn('channel_positions', released[0])
        await self.engine.repo.retry(10)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        self.assertEqual(sum(channel.name == 'general' for channel in self.guild.channels.values()), 1)
        self.assertEqual(sum(channel.name == 'voice' for channel in self.guild.channels.values()), 1)
