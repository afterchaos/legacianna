import asyncio
import copy
import unittest
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from antiraid.recovery import TemplateRecovery, load_template, validate_template
from antiraid.rules import DEFAULTS, Evidence
from security.policy import SecurityError


class Role:
    def __init__(self, guild, number, name, position=1, permissions=0, managed=False):
        self.guild, self.id, self.name, self.position = guild, number, name, position
        self.permissions, self.colour, self.managed = discord.Permissions(permissions), discord.Colour(0), managed

    def is_default(self):
        return self.id == self.guild.id

    async def edit(self, **values):
        self.guild.actions.append(('edit_role', self.id))
        if 'permissions' in values:
            self.permissions = values['permissions']
        return self

    async def delete(self, **values):
        self.guild.actions.append(('delete_role', self.id))
        self.guild.roles.pop(self.id, None)


class Member:
    def __init__(self, guild, number, ids, bot=False):
        self.guild, self.id, self.ids, self.bot = guild, number, set(ids), bot

    @property
    def roles(self):
        return [self.guild.roles[number] for number in self.ids if number in self.guild.roles]

    @property
    def guild_permissions(self):
        value = 0
        for role in self.roles:
            value |= role.permissions.value
        return discord.Permissions.all() if value & 8 else discord.Permissions(value)

    async def add_roles(self, *roles, **kwargs):
        self.ids.update(role.id for role in roles)
        self.guild.actions.append(('assign', self.id))


class Channel:
    def __init__(self, guild, number, name, kind=0, category=None, **kwargs):
        self.guild, self.id, self.name, self.type = guild, number, name, discord.ChannelType(kind)
        self.position, self.category = kwargs.get('position', 0), category
        self.category_id = category.id if category else None
        self.overwrites, self.topic = kwargs.get('overwrites', {}), kwargs.get('topic')
        self.slowmode_delay, self.messages = kwargs.get('slowmode_delay', 0), []
        self.values = kwargs

    async def delete(self, **kwargs):
        if self.id in {getattr(self.guild, '_rules_channel_id', None), getattr(self.guild, '_public_updates_channel_id', None)}:
            raise discord.Forbidden(NS(status=403, reason='Forbidden'), {'code': 50074, 'message': 'Required community channel'})
        self.guild.actions.append(('delete_channel', self.id))
        self.guild.channels.pop(self.id, None)
        if self.guild.after_delete:
            self.guild.after_delete()

    def permissions_for(self, role):
        overwrite = self.overwrites.get(role)
        return NS(view_channel=overwrite.view_channel is not False if overwrite else True)

    async def set_permissions(self, target, **kwargs):
        kwargs.pop('reason', None)
        self.overwrites[target] = discord.PermissionOverwrite(**kwargs)

    async def send(self, text, **kwargs):
        result = NS(id=self.guild.number(), content=text, author=self.guild.me)
        self.messages.append(result)
        return result

    async def history(self, **kwargs):
        for message in self.messages:
            yield message


class Guild:
    def __init__(self):
        self.id, self.owner_id, self.name = 10, 1, 'Before'
        self.counter, self.actions, self.audits, self.after_delete = 1000, [], [], None
        self.features, self.bitrate_limit, self.emojis, self.member_count = ['COMMUNITY'], 96000, [], 3
        self.roles = {10: Role(self, 10, '@everyone', 0), 20: Role(self, 20, 'Member', 1),
                      21: Role(self, 21, 'Quarentena', 2), 22: Role(self, 22, 'Admin', 3, 8),
                      999: Role(self, 999, 'Legacianna', 100, 8, True)}
        self.default_role = self.roles[10]
        self.me = Member(self, 99, [10, 999], True)
        self.members = {99: self.me, 2: Member(self, 2, [10, 21], True), 3: Member(self, 3, [10, 20, 22])}
        category = Channel(self, 110, 'Category', 4)
        self.channels = {110: category, 111: Channel(self, 111, 'general', category=category),
                         112: Channel(self, 112, 'raid-spam')}
        self.create_role = AsyncMock(side_effect=self.make_role)
        self._state = NS(http=NS(bulk_channel_update=AsyncMock(side_effect=self.position_channels)))

    async def position_channels(self, guild_id, rows, **kwargs):
        for row in rows:
            self.channels[row['id']].position = row['position']

    def number(self):
        self.counter += 1
        return self.counter

    async def fetch_member(self, number):
        if number not in self.members:
            raise discord.NotFound(NS(status=404, reason='Not Found'), 'missing')
        return self.members[number]

    async def fetch_roles(self):
        return list(self.roles.values())

    async def fetch_channels(self):
        return list(self.channels.values())

    async def fetch_channel(self, number):
        if number not in self.channels:
            raise discord.NotFound(NS(status=404, reason='Not Found'), 'missing')
        return self.channels[number]

    async def fetch_members(self, **kwargs):
        for member in self.members.values():
            yield member

    async def audit_logs(self, **kwargs):
        for entry in reversed(self.audits):
            if entry.created_at >= kwargs.get('after', entry.created_at):
                yield entry

    def audit_create(self, target, reason):
        self.audits.append(NS(id=self.number(), target=target, reason=reason, user_id=99,
            action=discord.AuditLogAction.channel_create if isinstance(target, Channel) else discord.AuditLogAction.role_create,
            created_at=discord.utils.utcnow()))

    async def make_role(self, name, **kwargs):
        role = Role(self, self.number(), name, len(self.roles), kwargs['permissions'].value)
        self.roles[role.id] = role
        self.actions.append(('create_role', role.id))
        self.audit_create(role, kwargs['reason'])
        return role

    async def make_channel(self, name, kind, **kwargs):
        category = kwargs.pop('category', None)
        channel = Channel(self, self.number(), name, kind, category, **kwargs)
        self.channels[channel.id] = channel
        self.actions.append(('create_channel', channel.id))
        self.audit_create(channel, kwargs['reason'])
        return channel

    async def create_category(self, name, **kwargs):
        return await self.make_channel(name, 4, **kwargs)

    async def create_text_channel(self, name, **kwargs):
        return await self.make_channel(name, 0, **kwargs)

    async def create_voice_channel(self, name, **kwargs):
        return await self.make_channel(name, 2, **kwargs)

    async def create_forum(self, name, **kwargs):
        return await self.make_channel(name, 15, **kwargs)

    async def edit_role_positions(self, positions, **kwargs):
        for role, number in positions.items():
            role.position = number

    async def edit(self, **kwargs):
        if 'name' in kwargs:
            self.name = kwargs['name']
        for field in ('rules_channel', 'public_updates_channel'):
            if field in kwargs:
                setattr(self, '_' + field + '_id', kwargs[field].id)


class MemoryJobs:
    def __init__(self, cog):
        self.cog, self.job, self.steps, self.fail_finish, self.fail_backup, self.fail_heartbeat = cog, None, {}, None, False, False

    async def schedule(self, guild_id, incident_id, template, attackers, structural=True):
        if self.job is None:
            self.job = dict(id=1, guild_id=guild_id, incident_id=incident_id, template=copy.deepcopy(template),
                            attackers=list(attackers), backup=None, status='waiting', error=None, progress={}, structural=structural)

    async def latest(self, guild_id):
        return self.job

    async def claim(self, number):
        return copy.deepcopy(self.job) if self.job['status'] in {'waiting', 'running'} else None

    async def heartbeat(self, number):
        if self.fail_heartbeat or self.job['status'] == 'cancelled':
            raise SecurityError('Lease perdida')

    async def save(self, number, **values):
        if self.fail_backup and values.get('backup') is not None:
            raise OSError('database failed')
        if self.job['status'] != 'cancelled':
            self.job.update(values)

    async def release(self, number):
        pass

    async def configuration_backup(self, guild_id):
        return {'security_settings': {}, 'automod_settings': {}}

    async def retry(self, guild_id):
        self.job['status'] = 'waiting'

    async def step(self, number, key, operation, intent):
        self.assert_backup()
        if key in self.steps:
            return None
        self.steps[key] = dict(step_key=key, operation=operation, intent=intent, status='pending', created_at=discord.utils.utcnow())
        return self.steps[key]

    def assert_backup(self):
        if self.job['backup'] is None:
            raise AssertionError('mutation before durable backup')

    async def get_step(self, number, key):
        return self.steps[key]

    async def finish_step(self, number, key, result):
        if self.fail_finish == key:
            self.fail_finish = None
            raise OSError('crash after API mutation')
        self.steps[key].update(status='applied', result=result)

    async def fail_step(self, number, key, error):
        self.steps[key].update(status='failed', error=error)

    async def remap_settings(self, guild_id, role_map, channel_map, operations):
        self.cog.repo.config.update(operations)

    async def quarantine_snapshots(self, guild_id, channel_id, user_ids, values, **kwargs):
        for user_id in user_ids:
            self.cog.quarantine_journal[(channel_id, user_id)] = dict(values)


def small_template():
    return dict(code='qUBprXShaCNH', serialized_source_guild=dict(name='Restored', system_channel_id=101,
        roles=[dict(id=0, name='@everyone', permissions='0'), dict(id=1, name='Member', permissions='0'),
               dict(id=2, name='Admin', permissions='8')],
        channels=[dict(id=101, name='general', type=0, parent_id=100), dict(id=100, name='Category', type=4),
                  dict(id=102, name='voice', type=2, parent_id=100),
                  dict(id=103, name='forum', type=15, parent_id=100, available_tags=[dict(name='Sugestão')])]))


class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.guild = Guild()
        self.config = {**copy.deepcopy(DEFAULTS), 'enabled': True, 'observe': False, 'recovery_enabled': True,
                       'quarantine_role_id': 21, 'log_channel_id': 111, 'verification_channel_id': 112}
        async def settings(number):
            return self.config.copy()
        self.state = dict(level=3, incident_id=1, last_activity=discord.utils.utcnow()-timedelta(seconds=30))
        self.cog = NS(repo=NS(settings=settings, active_quarantines=AsyncMock(return_value=[{'user_id': 2}]),
                             state=AsyncMock(side_effect=lambda number: self.state), cache={}, config=self.config,
                             quarantine=AsyncMock(return_value={'status': 'active'}), snapshot=AsyncMock(return_value={'id': 1}),
                             mark=AsyncMock(), create_quarantine=AsyncMock(), quarantine_status=AsyncMock()),
                      bot=NS(user=NS(id=99), get_cog=Mock(return_value=None),
                             fetch_guild=AsyncMock(side_effect=lambda number: self.guild)), view=None, quarantine_journal={})
        from contextlib import asynccontextmanager
        @asynccontextmanager
        async def guard(number):
            yield
        self.cog.repo.guard = guard
        self.service = self.cog.service = NS(locks=[asyncio.Lock() for _ in range(64)],
            notify=AsyncMock(), failure=AsyncMock(), configs={}, transition=AsyncMock())
        self.engine = TemplateRecovery(self.cog)
        self.engine.template = small_template()
        self.engine.repo = MemoryJobs(self.cog)
        self.engine.ready = True
        await self.engine.repo.schedule(10, 1, self.engine.template, [2])

    async def run_job(self):
        await self.engine.run(self.guild, self.engine.repo.job)

    def test_real_template_is_pinned_and_complete(self):
        template = load_template()
        self.assertEqual(template['code'], 'qUBprXShaCNH')
        self.assertEqual(len(template['serialized_source_guild']['roles']), 70)
        self.assertEqual(len(template['serialized_source_guild']['channels']), 71)

    def test_template_drift_and_dangerous_everyone_are_rejected(self):
        with patch('pathlib.Path.read_text', return_value='{}'), self.assertRaises(SecurityError):
            load_template()
        template = small_template()
        template['serialized_source_guild']['roles'][0]['permissions'] = '8'
        with self.assertRaises(SecurityError):
            validate_template(template)

    async def test_full_reset_preserves_bot_and_recreates_structure(self):
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job.get('error'))
        self.assertFalse({110, 111, 112} & self.guild.channels.keys())
        self.assertFalse({20, 22} & self.guild.roles.keys())
        self.assertTrue({10, 21, 999} <= self.guild.roles.keys())
        self.assertEqual(self.guild.name, 'Restored')
        self.assertEqual(len(self.guild.channels), 6)
        self.assertTrue(any(r.name == 'Member' for r in self.guild.members[3].roles))
        self.assertFalse(any(r.permissions.administrator for r in self.guild.members[3].roles))
        self.assertFalse(any(r.name in {'Member', 'Admin'} for r in self.guild.members[2].roles))
        forum = next(c for c in self.guild.channels.values() if c.type.value == 15)
        self.assertEqual(forum.values['available_tags'][0].name, 'Sugestão')
        self.assertEqual(forum.category.name, 'Category')

    async def test_preflight_without_mutation(self):
        plan = await self.engine.plan(self.guild, self.config, [], members=False)
        self.assertEqual(len(plan['channels']), 3)
        self.assertFalse(self.guild.actions)
        self.assertFalse(self.engine.repo.steps)

    async def test_database_failure_blocks_first_deletion(self):
        self.engine.repo.fail_backup = True
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertFalse(self.guild.actions)

    async def test_missing_community_blocks_before_wipe(self):
        self.guild.features = []
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertFalse(self.guild.actions)

    async def test_fresh_community_state_overrides_stale_disabled_cache(self):
        self.guild.features = []
        self.cog.bot.fetch_guild.side_effect = None
        self.cog.bot.fetch_guild.return_value = NS(id=10, features=['COMMUNITY'], bitrate_limit=96000)
        plan = await self.engine.plan(self.guild, self.config, [], members=False)
        self.assertEqual(len(plan['channels']), 3)
        self.assertFalse(self.guild.actions)

    async def test_fresh_disabled_community_blocks_stale_enabled_cache(self):
        self.cog.bot.fetch_guild.side_effect = None
        self.cog.bot.fetch_guild.return_value = NS(id=10, features=[], bitrate_limit=96000)
        with self.assertRaises(SecurityError):
            await self.engine.plan(self.guild, self.config, [], members=False)
        self.assertFalse(self.guild.actions)

    async def test_failed_metadata_refresh_never_starts_deletion(self):
        self.cog.bot.fetch_guild.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'denied')
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertFalse(self.guild.actions)

    async def test_role_above_bot_blocks_before_wipe(self):
        self.guild.roles[33] = Role(self.guild, 33, 'Higher', 150)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertFalse(self.guild.actions)

    async def test_live_attacker_with_admin_keeps_waiting(self):
        self.guild.members[2].ids.add(22)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'waiting')
        self.assertFalse(self.guild.actions)

    async def test_recent_activity_delays_reset(self):
        self.state['last_activity'] = discord.utils.utcnow()
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'waiting')
        self.assertFalse(self.guild.actions)

    async def test_observation_and_disabled_modes_do_not_wipe(self):
        self.config['observe'] = True
        await self.run_job()
        self.config.update(observe=False, enabled=False)
        await self.run_job()
        self.assertFalse(self.guild.actions)

    async def test_crash_after_role_creation_reconciles_without_duplicate(self):
        self.engine.repo.fail_finish = 'role:1'
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        await self.engine.repo.retry(10)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        self.assertEqual(sum(r.name == 'Member' for r in self.guild.roles.values()), 1)
        self.assertEqual(self.guild.create_role.await_count, 2)

    async def test_uncertain_create_without_audit_is_never_repeated(self):
        self.engine.repo.fail_finish = 'role:1'
        await self.run_job()
        self.guild.audits.clear()
        await self.engine.repo.retry(10)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertEqual(self.guild.create_role.await_count, 1)

    async def test_known_rejection_can_be_retried(self):
        self.guild.create_role.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'denied')
        await self.run_job()
        self.assertEqual(self.engine.repo.steps['role:1']['status'], 'failed')
        self.guild.create_role.side_effect = self.guild.make_role
        await self.engine.repo.retry(10)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])

    async def test_external_structure_change_pauses_next_step(self):
        self.guild.after_delete = lambda: self.engine.disturbed.add(10)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertEqual(sum(action == 'delete_channel' for action, _ in self.guild.actions), 1)

    async def test_cancel_stops_after_inflight_step(self):
        self.guild.after_delete = lambda: self.engine.repo.job.update(status='cancelled')
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'cancelled')
        self.assertEqual(sum(action == 'delete_channel' for action, _ in self.guild.actions), 1)

    async def test_lease_loss_blocks_mutation(self):
        self.engine.repo.fail_heartbeat = True
        await self.run_job()
        self.assertFalse(self.guild.actions)

    async def test_job_template_cannot_drift(self):
        self.engine.repo.job['template']['code'] = 'other'
        await self.run_job()
        self.assertFalse(self.guild.actions)

    async def test_member_limit_is_checked_before_deletion(self):
        self.guild.member_count = 25001
        await self.run_job()
        self.assertFalse(self.guild.actions)

    async def test_scheduling_is_once_per_incident_and_never_on_alert(self):
        self.engine.repo.job = None
        await self.engine.schedule(self.guild, dict(level=1, incident_id=1), Evidence(1, 5, 0, (), frozenset({2})))
        self.assertIsNone(self.engine.repo.job)
        for _ in range(3):
            await self.engine.schedule(self.guild, self.state, Evidence(3, 20, 0, ('channel_delete',), frozenset({2})))
        self.assertEqual(self.engine.repo.job['id'], 1)

    async def test_created_quarantine_overwrites_are_releasable(self):
        from antiraid.service import restore_fields
        await self.run_job()
        self.assertEqual(len(self.cog.quarantine_journal), 5)
        for (channel_id, user_id), applied in self.cog.quarantine_journal.items():
            values, conflicts = restore_fields(applied, {key: None for key in applied}, applied)
            self.assertFalse(conflicts)
            self.assertTrue(all(value is None for value in values.values()))
        verification_id = self.config['verification_channel_id']
        self.assertTrue(self.cog.quarantine_journal[(verification_id, 2)]['view_channel'])

    async def test_missing_quarantine_role_is_recreated_without_power(self):
        self.guild.roles.pop(21)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        role = self.guild.roles[self.config['quarantine_role_id']]
        self.assertEqual(role.permissions.value, 0)
        self.assertIn(role, self.guild.members[2].roles)
        self.cog.repo.snapshot.assert_awaited()

    async def test_permission_mismatch_does_not_transfer_role_authorizations(self):
        self.guild.roles[20].name = 'Admin'
        self.guild.roles[20].permissions = discord.Permissions.none()
        plan = await self.engine.plan(self.guild, self.config, [], members=False)
        self.assertNotIn('20', plan['role_links'])

    async def test_special_server_hub_is_preserved_when_sdk_cannot_parse_it(self):
        rows = [dict(id=str(c.id), guild_id='10', name=c.name, type=c.type.value,
                     parent_id=str(c.category_id) if c.category_id else None, position=c.position,
                     permission_overwrites=[]) for c in self.guild.channels.values()]
        rows.append(dict(id='300', guild_id='10', name='server-hub', type=20))
        self.guild._state.http.get_all_guild_channels = AsyncMock(return_value=rows)
        self.guild.fetch_channels = AsyncMock(side_effect=discord.InvalidData('Unknown channel type 20'))
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        self.assertIn(300, self.engine.repo.job['backup']['preserved_channels'])
        self.assertNotIn(('delete_channel', 300), self.guild.actions)

    async def test_fresh_lease_allows_resume_after_old_lease_loss(self):
        self.engine.repo.fail_heartbeat = True
        await self.run_job()
        self.engine.loss.add(1)
        self.engine.repo.fail_heartbeat = False
        await self.engine.repo.retry(10)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])

    async def test_spam_alone_does_not_reset_healthy_server_by_default(self):
        self.engine.repo.job = None
        await self.engine.schedule(self.guild, self.state, Evidence(3, 0, 0, ('rapid_message_burst',), frozenset({2})))
        self.assertIsNone(self.engine.repo.job)

    async def test_spam_never_resets_even_with_non_structural_recovery_option(self):
        self.config['recovery_require_structure'] = False
        self.engine.repo.job = None
        await self.engine.schedule(self.guild, self.state, Evidence(3, 0, 0, ('rapid_message_burst',), frozenset({2})))
        self.assertIsNone(self.engine.repo.job)

    async def test_real_pinned_template_can_rebuild_all_supported_types(self):
        self.engine.template = load_template()
        self.engine.repo.job['template'] = copy.deepcopy(self.engine.template)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        progress = self.engine.repo.job['progress']
        self.assertEqual(len(progress['role_ids']), 69)
        self.assertEqual(len(progress['channel_ids']), 71)

    async def test_community_required_channels_are_rebound_before_delete(self):
        self.guild._rules_channel_id = 111
        self.guild._public_updates_channel_id = 112
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])
        self.assertNotIn(111, self.guild.channels)
        self.assertNotIn(112, self.guild.channels)
        self.assertIn(self.guild._rules_channel_id, self.guild.channels)
        self.assertIn(self.guild._public_updates_channel_id, self.guild.channels)

    async def test_community_rebuild_can_resume_after_creation_crash(self):
        self.guild._rules_channel_id = 111
        self.guild._public_updates_channel_id = 112
        self.engine.repo.fail_finish = 'role:1'
        await self.run_job()
        await self.engine.repo.retry(10)
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'completed', self.engine.repo.job['error'])


if __name__ == '__main__':
    unittest.main()
