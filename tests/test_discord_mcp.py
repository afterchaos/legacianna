import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch
from types import SimpleNamespace

import discord
from pydantic import ValidationError

from discord_mcp.analysis import analyze, effective_permissions
from discord_mcp.api import DiscordAPI, DiscordError
from discord_mcp.models import Change
from discord_mcp.service import Service
from discord_mcp.settings import Settings, snowflake
from discord_mcp.store import Store


def fixture():
    return {'guild': {'id': '1', 'owner_id': '99'},
            'roles': [{'id': '1', 'position': 0, 'name': '@everyone', 'permissions': '1024'},
                      {'id': '2', 'position': 10, 'name': 'Bot', 'permissions': '8'},
                      {'id': '3', 'position': 1, 'name': 'Member', 'permissions': '2048'}],
            'channels': [{'id': '4', 'name': 'general', 'type': 0, 'position': 0,
                          'parent_id': None, 'permission_overwrites': []}],
            'bot_member': {'user': {'id': '5'}, 'roles': ['2']}}


class ValidationTests(unittest.TestCase):
    def test_reject_unknown_fields_and_unsafe_parameters(self):
        for fields in ({'name': 'x', 'unexpected': True}, {'permissions': '-1'}, {'name': None}):
            with self.assertRaises((ValueError, ValidationError)):
                Change(operation='edit_role', target_id='3', fields=fields, reason='test')
        with self.assertRaises(ValueError):
            snowflake('../guilds/2')
        with self.assertRaises(ValueError):
            Change(operation='set_overwrite', target_id='4',
                   fields={'id': '3', 'type': 0, 'allow': '8', 'deny': '8'}, reason='test')

    def test_permissions_aggregate_roles_then_member_overwrite(self):
        snapshot = fixture()
        channel = snapshot['channels'][0]
        channel['permission_overwrites'] = [
            {'id': '1', 'type': 0, 'allow': '0', 'deny': '2048'},
            {'id': '3', 'type': 0, 'allow': '2048', 'deny': '0'},
            {'id': '7', 'type': 1, 'allow': '0', 'deny': '2048'}]
        member = {'user': {'id': '7'}, 'roles': ['3']}
        result = effective_permissions(snapshot, member, channel)
        self.assertNotIn('send_messages', result['permissions'])
        self.assertIn('view_channel', result['permissions'])
        member['roles'] = ['2']
        self.assertIn('send_messages', effective_permissions(snapshot, member, channel)['permissions'])

    def test_no_view_channel_removes_channel_permissions(self):
        snapshot = fixture()
        channel = snapshot['channels'][0]
        channel['permission_overwrites'] = [{'id': '1', 'type': 0, 'allow': '0', 'deny': '1024'}]
        result = effective_permissions(snapshot, {'user': {'id': '7'}, 'roles': ['3']}, channel)
        self.assertNotIn('send_messages', result['permissions'])

    def test_detect_structural_and_permission_issues(self):
        snapshot = fixture()
        snapshot['channels'][0]['parent_id'] = '900'
        snapshot['channels'][0]['permission_overwrites'] = [{'id': '999', 'type': 0, 'allow': '0', 'deny': '0'}]
        kinds = {i['kind'] for i in analyze(snapshot)['issues']}
        self.assertTrue({'invalid_category', 'missing_overwrite_role', 'administrator_bypasses_overwrites'} <= kinds)


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.settings = Settings('secret', '1', Path(self.temp.name), True)
        self.store = Store(self.settings.storage)
        self.api = AsyncMock()
        self.service = Service(self.settings, self.api, self.store)
        self.snapshot = fixture()
        self.service.context = AsyncMock(side_effect=lambda: copy.deepcopy(self.snapshot))
        self.service.snapshot = AsyncMock(return_value=self.snapshot)

    async def asyncTearDown(self):
        self.store.db.close()
        self.temp.cleanup()

    async def plan(self, **kwargs):
        return await self.service.simulate(Change(operation='edit_role', target_id='3',
                                                fields={'name': 'Updated'}, reason='reviewed', **kwargs))

    async def test_simulation_does_not_mutate_discord(self):
        result = await self.plan()
        self.api.request.assert_not_awaited()
        self.assertEqual(result['after'][2]['name'], 'Updated')
        self.assertEqual(self.snapshot['roles'][2]['name'], 'Member')

    async def test_apply_requires_approval_confirmation_and_enabled_writes(self):
        result = await self.plan()
        identifier = result['plan_id']
        with self.assertRaisesRegex(ValueError, 'human'):
            await self.service.apply(identifier, f'APPLY {identifier}')
        self.store.transition(identifier, 'pending', 'approved')
        with self.assertRaisesRegex(ValueError, 'confirmation'):
            await self.service.apply(identifier, 'yes')
        self.service.settings = Settings('secret', '1', Path(self.temp.name), False)
        with self.assertRaisesRegex(ValueError, 'ENABLE_WRITES'):
            await self.service.apply(identifier, f'APPLY {identifier}')
        self.api.request.assert_not_awaited()

    async def test_approved_plan_applies_once_and_creates_backup(self):
        identifier = (await self.plan())['plan_id']
        self.store.transition(identifier, 'pending', 'approved')
        result = await self.service.apply(identifier, f'APPLY {identifier}')
        self.assertEqual(result['status'], 'applied')
        self.assertTrue(Path(result['backup']['path']).exists())
        self.assertEqual(self.api.request.await_args.args[:3], ('PATCH', '/guilds/1/roles/3', {'name': 'Updated'}))
        with self.assertRaises(ValueError):
            await self.service.apply(identifier, f'APPLY {identifier}')
        self.assertEqual(self.api.request.await_count, 1)

    async def test_messages_do_not_invalidate_a_structural_plan(self):
        identifier = (await self.plan())['plan_id']
        self.store.transition(identifier, 'pending', 'approved')
        self.snapshot['channels'][0]['last_message_id'] = '999'
        result = await self.service.apply(identifier, f'APPLY {identifier}')
        self.assertEqual(result['status'], 'applied')

    async def test_structure_drift_and_foreign_targets_are_blocked(self):
        identifier = (await self.plan())['plan_id']
        self.store.transition(identifier, 'pending', 'approved')
        self.snapshot['roles'][2]['name'] = 'Changed elsewhere'
        with self.assertRaisesRegex(ValueError, 'structure changed'):
            await self.service.apply(identifier, f'APPLY {identifier}')
        with self.assertRaisesRegex(ValueError, 'authorized guild'):
            await self.service.simulate(Change(operation='delete_channel', target_id='999', reason='test'))
        self.api.request.assert_not_awaited()

    async def test_managed_roles_and_hierarchy_are_blocked(self):
        self.snapshot['roles'][2]['managed'] = True
        with self.assertRaisesRegex(ValueError, 'integration role'):
            await self.plan()
        self.snapshot['roles'][2]['managed'] = False
        self.snapshot['roles'][2]['position'] = 11
        with self.assertRaisesRegex(ValueError, 'above the bot'):
            await self.plan()

    async def test_failed_mutation_is_not_replayed(self):
        identifier = (await self.plan())['plan_id']
        self.store.transition(identifier, 'pending', 'approved')
        self.api.request.side_effect = DiscordError('transport failure')
        with self.assertRaises(DiscordError):
            await self.service.apply(identifier, f'APPLY {identifier}')
        self.assertEqual(self.store.plan(identifier)['status'], 'failed_or_unknown')
        with self.assertRaises(ValueError):
            await self.service.apply(identifier, f'APPLY {identifier}')
        self.assertEqual(self.api.request.await_count, 1)

    async def test_expired_plan(self):
        identifier = (await self.plan())['plan_id']
        self.store.db.execute('UPDATE plans SET created=0 WHERE id=?', (identifier,))
        self.store.db.commit()
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.store.plan(identifier)

    async def test_api_blocks_mutation_before_network_when_read_only(self):
        api = DiscordAPI(Settings('secret', '1', Path(self.temp.name), False))
        with self.assertRaises(DiscordError):
            await api.request('DELETE', '/channels/4')
        self.assertIsNone(api.session)


class Response:
    def __init__(self, status, data, headers=None):
        self.status, self.data, self.headers = status, data, headers or {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def json(self):
        return self.data


class RateLimitTests(unittest.IsolatedAsyncioTestCase):
    def api(self, responses):
        api = DiscordAPI(Settings('secret', '1', Path('.'), True))
        api.session = SimpleNamespace(request=Mock(side_effect=responses))
        return api

    async def test_429_waits_for_discord_retry_after(self):
        api = self.api([Response(429, {'retry_after': 0.5, 'global': True}), Response(200, {'id': '1'})])
        with patch('discord_mcp.api.asyncio.sleep', new_callable=AsyncMock) as sleep:
            result = await api.request('GET', '/guilds/1')
        self.assertEqual(result, {'id': '1'})
        self.assertGreater(sleep.await_args_list[1].args[0], 0.4)
        self.assertEqual(api.session.request.call_count, 2)

    async def test_exhausted_bucket_waits_before_next_request(self):
        api = self.api([Response(200, {}, {'X-RateLimit-Remaining': '0', 'X-RateLimit-Reset-After': '2'}), Response(200, {})])
        with patch('discord_mcp.api.asyncio.sleep', new_callable=AsyncMock) as sleep:
            await api.request('GET', '/guilds/1')
            await api.request('GET', '/guilds/1/roles')
        self.assertGreater(sleep.await_args_list[1].args[0], 1.8)

    async def test_write_5xx_is_not_retried(self):
        api = self.api([Response(502, {})])
        with self.assertRaises(DiscordError):
            await api.request('POST', '/guilds/1/roles', {'name': 'new'})
        self.assertEqual(api.session.request.call_count, 1)

    async def test_retry_budget_is_bounded(self):
        api = self.api([Response(429, {'retry_after': 0.1}) for _ in range(5)])
        with patch('discord_mcp.api.asyncio.sleep', new_callable=AsyncMock):
            with self.assertRaisesRegex(DiscordError, 'budget'):
                await api.request('GET', '/guilds/1')
        self.assertEqual(api.session.request.call_count, 5)


if __name__ == '__main__':
    unittest.main()
