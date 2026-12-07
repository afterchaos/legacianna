import copy
import unittest
from contextlib import asynccontextmanager
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from antiraid.repository import AntiRaidRepository
from antiraid.rules import DEFAULTS, Detector, LEVELS, validate, Evidence
from antiraid.service import AntiRaidService, BLOCKED, restore_fields
from automod.rules import DEFAULTS as SPAM_DEFAULTS
from cogs.antiraid import AntiRaid, SettingsPanel, VerificationView, authorize
from automod.rules import MentionTracker, SpamTracker
from security.policy import SecurityError


def entrant(number, *, young=False, bot=False):
    now = discord.utils.utcnow()
    return NS(id=number, joined_at=now, created_at=now-timedelta(days=1 if young else 90), bot=bot)


def message(number, user, text='Mensagem legítima diferente', guild=None, channel=None):
    return NS(id=number, author=NS(id=user), content=text,
              guild=guild or NS(id=10), channel=channel or NS(id=20), delete=AsyncMock())


def structural_evidence():
    return Evidence(3, 0, 0, ('channel_delete',), frozenset({2}))


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.settings = copy.deepcopy(DEFAULTS)
        self.detector = Detector()

    def test_disabled_by_default_and_no_ai(self):
        self.assertFalse(DEFAULTS['enabled'])
        self.assertTrue(DEFAULTS['observe'])
        self.assertNotIn('ai_enabled', DEFAULTS)

    def test_ordinary_joins(self):
        for number in range(10):
            result = self.detector.join(entrant(number), self.settings, now=number*20)
            self.assertEqual(result.level, 0)

    def test_promotion_campaign_never_confirms_raid(self):
        for number in range(50):
            result = self.detector.join(entrant(number), self.settings, now=number/10)
        self.assertEqual(result.level, 1)
        self.assertFalse(result.suspects)

    def test_young_mass_alone_never_confirms_raid(self):
        for number in range(30):
            result = self.detector.join(entrant(number, young=True), self.settings, now=number/10)
        self.assertEqual(result.level, 1)
        self.assertIn('young_wave', result.signals)
        self.assertFalse(result.suspects)

    def test_age_alone_does_not_even_alert(self):
        settings = {**self.settings, 'alert_count': 10, 'young_count': 2}
        for number in range(2):
            result = self.detector.join(entrant(number, young=True), settings, now=number)
        self.assertEqual(result.level, 0)

    def test_unauthorized_bot_with_join_burst(self):
        for number in range(10):
            result = self.detector.join(entrant(number, bot=number == 9), self.settings, now=number/10)
        self.assertEqual(result.level, 1)
        self.assertEqual(result.suspects, {9})

    def test_authorized_bot_is_not_attack_indicator(self):
        for number in range(10):
            result = self.detector.join(entrant(number, bot=True), {**self.settings, 'authorized_bots': list(range(10))}, now=number/10)
        self.assertEqual(result.level, 1)

    def test_identical_cross_user_messages(self):
        for number in range(4):
            result = self.detector.message(message(number, number, 'Texto coordenado suficientemente longo para detectar'), self.settings, now=number)
        self.assertEqual(result.level, 0)
        self.assertIn('text', result.signals)
        self.assertEqual(len(result.suspects), 4)

    def test_single_user_and_short_greetings_do_not_confirm(self):
        for number in range(10):
            result = self.detector.message(message(number, 1, 'Texto repetido pelo mesmo usuário'), self.settings, now=number/10)
        self.assertLess(result.level, 2)
        for number in range(10):
            result = self.detector.message(message(100+number, number, 'oi'), self.settings, now=2+number/10)
        self.assertLess(result.level, 2)

    def test_simultaneous_links_and_mentions(self):
        for number in range(4):
            result = self.detector.message(message(number, number,
                f'https://attack.example/{number} ' + '@everyone '*6), self.settings, now=number)
        self.assertEqual(result.level, 1)
        self.assertIn('link', result.signals)
        self.assertIn('mentions', result.signals)

    def test_single_attacker_repeating_one_everyone_is_identified(self):
        for number in range(3):
            msg = message(number, 2, '@everyone')
            msg.mention_everyone = True
            result = self.detector.message(msg, self.settings, now=number)
        self.assertEqual(result.level, 1)
        self.assertEqual(result.suspects, {2})
        self.assertIn('mention_abuse', result.signals)
        self.assertIsNotNone(self.detector.mention_finding)

    def test_single_everyone_from_several_accounts_does_not_confirm_raid(self):
        for number in range(4):
            msg = message(number, number, '@everyone')
            msg.mention_everyone = True
            result = self.detector.message(msg, self.settings, now=number)
        self.assertEqual(result.level, 0)
        self.assertIn('mentions', result.signals)

    def test_literal_everyone_and_legitimate_announcement_do_not_trigger(self):
        for number in range(10):
            msg = message(number, 2, 'Como escrever @everyone?')
            msg.mention_everyone = False
            result = self.detector.message(msg, self.settings, now=number/10)
        self.assertEqual(result.level, 0)
        fresh = Detector()
        msg = message(20, 2, '@everyone Comunicado da equipe')
        msg.mention_everyone = True
        self.assertEqual(fresh.message(msg, self.settings, now=1).level, 0)

    def test_broadcast_burst_config_expiration_and_duplicates(self):
        tracker = MentionTracker(capacity=2)
        for _ in range(4):
            self.assertIsNone(tracker.check(10, 2, 1, '@everyone', actual=True, now=1))
        self.assertIsNone(tracker.check(10, 2, 2, '@here', actual=True, now=12))
        self.assertIsNotNone(tracker.check(10, 2, 3, '@everyone', actual=True, now=13, count=2))
        for user in range(10):
            tracker.check(10, user, 20+user, '@everyone', actual=True, now=14)
        self.assertLessEqual(len(tracker.entries), 2)

    def test_automod_blocks_broadcast_burst_before_flood_threshold(self):
        tracker = SpamTracker()
        for number in range(3):
            finding = tracker.check(10, 2, number, '@everyone', SPAM_DEFAULTS,
                                    now=number, channel_id=20+number, mention_everyone=True)
        self.assertEqual(finding.reason, 'Menções globais repetidas')
        self.assertEqual(len(tracker.cleanup_targets(10, 2, 2, finding.reason)), 3)

    def test_coordinated_spam_reuses_module_two(self):
        number = 0
        for round_number in range(7):
            for user in range(4):
                number += 1
                result = self.detector.message(message(number, user, f'Mensagem {number} do usuário {user}'), self.settings, now=number/10)
        self.assertEqual(result.level, 1)
        self.assertIn('spam', result.signals)

    def test_critical_requires_strong_evidence(self):
        for number in range(20):
            self.detector.join(entrant(number), self.settings, now=number/10)
        for round_number in range(3):
            for user in range(10):
                number = round_number * 10 + user
                msg = message(number, user, '@everyone Texto malicioso coordenado https://attack.example',
                              channel=NS(id=20+user%2))
                msg.mention_everyone = True
                result = self.detector.message(msg, self.settings, now=2+number/100)
        self.assertEqual(result.level, 3)

    def test_deduplication_and_expiration(self):
        for _ in range(30):
            result = self.detector.join(entrant(1), self.settings, now=1)
            self.detector.message(message(1, 1), self.settings, now=1)
        self.assertEqual(result.joins, 1)
        self.assertEqual(len(self.detector.messages), 1)
        self.assertEqual(self.detector.evaluate(self.settings, now=200).level, 0)
        self.assertFalse(self.detector.joins)
        self.assertFalse(self.detector.messages)

    def test_bounded_buffers(self):
        for number in range(2200):
            self.detector.join(entrant(number), self.settings, now=1)
            self.detector.message(message(number, number, 'oi'), self.settings, now=1)
        self.assertEqual(len(self.detector.joins), 1000)
        self.assertEqual(len(self.detector.messages), 2000)
        self.assertLessEqual(len(self.detector.spam.entries), 256)

    def test_validation(self):
        for changes in [{'enabled': 1}, {'alert_count': True}, {'stability_seconds': 0},
                        {'unknown': 1}, {'lockdown_channels': [True]}, {'critical_count': 5}]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate(changes)


class MemoryRepository:
    def __init__(self):
        self.config = {**copy.deepcopy(DEFAULTS), 'enabled': True, 'observe': False,
                       'quarantine_role_id': 30, 'verification_channel_id': 21, 'log_channel_id': 22,
                       'lockdown_channels': [20]}
        self.current = dict(level=0, incident_id=None, manual=False, last_activity=discord.utils.utcnow())
        self.rows, self.quarantines, self.incidents = {}, {}, {}
        self.fail_snapshot = False
        self.attacker_logs = []
        self.db = NS(fetchrow=AsyncMock(side_effect=lambda *args: dict(started_at=discord.utils.utcnow(),
                      report=self.incidents.get(args[1], {}).get('report', {}) if len(args) > 1 else {})),
                     fetch=AsyncMock(return_value=[]), fetchval=AsyncMock(return_value=0), execute=AsyncMock())

    @asynccontextmanager
    async def guard(self, guild_id):
        yield

    @asynccontextmanager
    async def actor_guard(self, guild_id, user_id):
        yield

    async def settings(self, guild_id):
        return copy.deepcopy(self.config)

    async def state(self, guild_id):
        return dict(self.current)

    async def save_state(self, guild_id, level, incident_id, manual=False):
        self.current = dict(level=level, incident_id=incident_id, manual=manual, last_activity=discord.utils.utcnow())

    async def start(self, guild_id, level, observed):
        number = len(self.incidents)+1
        self.incidents[number] = {'ended': False}
        return number

    async def touch(self, guild_id):
        self.current['last_activity'] = discord.utils.utcnow()

    async def report(self, number, level, evidence=None, ended=False):
        self.incidents.setdefault(number, {})['ended'] = ended
        if evidence:
            self.incidents[number]['report'] = {'signals': evidence.signals}

    async def transition(self, guild_id, level, incident_id, manual, observed, evidence):
        if level and incident_id is None:
            incident_id = await self.start(guild_id, level, observed)
        await self.save_state(guild_id, level, incident_id if level else None, manual)
        if incident_id:
            await self.report(incident_id, level, evidence, ended=not level)
        return incident_id

    async def snapshot(self, guild_id, scope, resource, channel_id, target_id, original, applied):
        if self.fail_snapshot:
            raise OSError('database down')
        if any((r['scope'], r['resource'], r['channel_id'], r['target_id']) == (scope, resource, channel_id, target_id) for r in self.rows.values()):
            return None
        number = max(self.rows, default=0)+1
        self.rows[number] = dict(id=number, guild_id=guild_id, scope=scope, resource=resource, channel_id=channel_id,
                                target_id=target_id, original=original, applied=applied, status='pending', updated_at=discord.utils.utcnow())
        return self.rows[number]

    async def snapshots(self, guild_id, scope):
        return [dict(row) for row in reversed(list(self.rows.values())) if row['scope'] == scope and row['status'] != 'restored']

    async def mark(self, number, status, error=None):
        self.rows[number]['status'] = status
        self.rows[number]['updated_at'] = discord.utils.utcnow()

    async def action(self, guild_id, scope, resource, channel_id, target_id):
        return next((row for row in self.rows.values() if (row['scope'], row['resource'], row['channel_id'], row['target_id']) ==
                     (scope, resource, channel_id, target_id)), None)

    async def attacker_timeouts(self, guild_id, user_id):
        return [r for r in reversed(list(self.rows.values())) if r['target_id'] == user_id and
                r['resource'] == 'attacker_timeout' and r['status'] in {'applied', 'pending', 'failed'}]

    async def record_attacker(self, guild_id, user_id, incident_id, details):
        self.attacker_logs.append(dict(guild_id=guild_id, user_id=user_id, incident_id=incident_id, **details))

    async def attach_emergency(self, guild_id, actor_id, token, incident_id):
        for row in self.rows.values():
            if row['scope'] == f'incident:emergency-{token}:attacker:{actor_id}':
                row['scope'] = f'incident:{incident_id}:attacker:{actor_id}'

    async def quarantine(self, guild_id, user_id):
        return self.quarantines.get(user_id)

    async def create_quarantine(self, member, role_id, incident_id, review, reason):
        self.quarantines[member.id] = dict(guild_id=member.guild.id, user_id=member.id, role_id=role_id,
            incident_id=incident_id, manual_review=review, status='pending', created_at=discord.utils.utcnow(), reason=reason)

    async def quarantine_status(self, guild_id, user_id, status):
        self.quarantines[user_id]['status'] = status
        if status == 'released':
            del self.quarantines[user_id]

    async def active_quarantines(self, guild_id):
        return list(self.quarantines.values())

    async def reset_scope(self, guild_id, scope):
        self.rows = {number: row for number, row in self.rows.items()
                     if row['scope'] != scope or row['status'] not in {'restored', 'conflict'}}


class Role:
    def __init__(self, number, position):
        self.id, self.position = number, position
        self.permissions = discord.Permissions.none()
        self.managed = False

    def is_default(self):
        return self.id == 10

    def __ge__(self, other):
        return self.position >= other.position


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.repo = MemoryRepository()
        self.default, self.role, self.bot_role = Role(10, 0), Role(30, 1), Role(99, 10)
        self.legitimate = Role(40, 2)
        self.me = Mock(spec=discord.Member)
        self.me.id, self.me.top_role, self.me.roles = 99, self.bot_role, [self.bot_role]
        self.me.guild_permissions = discord.Permissions.all()
        self.guild = NS(id=10, owner_id=1, me=self.me, default_role=self.default)
        self.member = Mock(spec=discord.Member)
        self.member.id, self.member.guild, self.member.bot = 2, self.guild, False
        self.member.top_role, self.member.roles = self.legitimate, [self.default, self.legitimate]
        self.member.guild_permissions = discord.Permissions.none()
        self.member.joined_at = discord.utils.utcnow()-timedelta(hours=1)
        self.member.created_at = discord.utils.utcnow()-timedelta(days=90)
        self.member.voice = None
        self.member.timed_out_until = None
        async def timeout(deadline, **kwargs):
            self.member.timed_out_until = deadline
        self.member.timeout = AsyncMock(side_effect=timeout)
        async def add(role, **kwargs):
            self.member.roles.append(role)
        async def remove(role, **kwargs):
            self.member.roles.remove(role)
        self.member.add_roles = AsyncMock(side_effect=add)
        self.member.remove_roles = AsyncMock(side_effect=remove)
        async def edit_member(*, roles, **kwargs):
            self.member.roles = [self.default, *roles]
            self.member.top_role = max(self.member.roles, key=lambda item: item.position)
            permissions = 0
            for item in self.member.roles:
                permissions |= item.permissions.value
            self.member.guild_permissions = discord.Permissions(permissions)
            return self.member
        self.member.edit = AsyncMock(side_effect=edit_member)
        self.roles = {r.id: r for r in (self.default, self.role, self.bot_role, self.legitimate)}
        self.guild.get_role = lambda number: self.roles.get(number)
        self.guild.fetch_member = AsyncMock(side_effect=lambda number: self.me if number == self.me.id else self.member)
        self.guild.fetch_roles = AsyncMock(side_effect=lambda: list(self.roles.values()))
        self.guild.get_member = lambda number: self.member if number == self.member.id else None
        self.channels = {number: self.channel(number) for number in (20, 21, 22)}
        self.guild.channels = list(self.channels.values())
        self.guild.get_channel = self.channels.get
        self.guild.fetch_channel = AsyncMock(side_effect=self.channels.__getitem__)
        self.invites = False
        async def edit_guild(**kwargs):
            self.invites = kwargs['invites_disabled']
        self.guild.edit = AsyncMock(side_effect=edit_guild)
        self.audit = Mock()
        self.bot = NS(get_cog=Mock(side_effect=lambda name: NS(audit=self.audit) if name == 'Security' else None),
                      intents=NS(members=True, message_content=True), fetch_guild=AsyncMock(
                          side_effect=lambda number: NS(features=['INVITES_DISABLED'] if self.invites else [])))
        self.service = AntiRaidService(self.bot, self.repo)
        self.service.configs[10] = self.repo.config

    def channel(self, number):
        channel = Mock(spec=discord.TextChannel)
        channel.id, channel.guild, channel.overwrites, channel.slowmode_delay = number, self.guild, {}, 2
        channel.permissions_for = lambda target: discord.Permissions.none() if target is self.default else discord.Permissions.all()
        channel.overwrites_for = lambda target: copy.deepcopy(channel.overwrites.get(target, discord.PermissionOverwrite()))
        async def set_permissions(target, overwrite, **kwargs):
            if overwrite is None:
                channel.overwrites.pop(target, None)
            else:
                channel.overwrites[target] = overwrite
        async def edit(**kwargs):
            channel.slowmode_delay = kwargs['slowmode_delay']
        channel.set_permissions = AsyncMock(side_effect=set_permissions)
        channel.edit = AsyncMock(side_effect=edit)
        return channel

    def attacker_role(self, *, managed=False, position=3):
        role = Role(50, position)
        role.permissions = discord.Permissions(administrator=True, manage_webhooks=True, send_messages=True)
        role.managed = managed
        role.tags = NS(bot_id=self.member.id) if managed else None
        async def edit(**kwargs):
            role.permissions = kwargs['permissions']
            return role
        role.edit = AsyncMock(side_effect=edit)
        self.roles[role.id] = role
        self.member.roles.append(role)
        self.member.top_role = role
        return role

    async def test_attacker_loses_admin_role_before_timeout(self):
        role = self.attacker_role()
        result = await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.assertNotIn(role, self.member.roles)
        self.assertIn(self.legitimate, self.member.roles)
        self.member.timeout.assert_awaited_once()
        self.assertFalse(result[1].administrator)
        self.assertEqual({r['resource'] for r in self.repo.rows.values()}, {'attacker_role', 'attacker_timeout'})
        self.assertEqual(self.repo.attacker_logs[-1]['removed_roles'], [role.id])

    async def test_dedicated_bot_role_has_power_removed_without_timeout_request(self):
        self.member.bot = True
        role = self.attacker_role(managed=True)
        result = await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.assertIn(role, self.member.roles)
        self.assertFalse(role.permissions.administrator)
        self.assertFalse(role.permissions.manage_webhooks)
        self.assertTrue(role.permissions.send_messages)
        self.assertFalse(result[1].administrator)
        self.member.timeout.assert_not_awaited()
        self.member.remove_roles.assert_not_awaited()
        self.assertEqual(self.repo.attacker_logs[-1]['neutralized_roles'], [role.id])

    async def test_bot_with_regular_admin_role_has_it_removed(self):
        self.member.bot = True
        role = self.attacker_role()
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.assertNotIn(role, self.member.roles)
        self.member.timeout.assert_not_awaited()

    async def test_other_managed_integration_is_not_edited(self):
        self.member.bot = True
        role = self.attacker_role(managed=True)
        role.tags.bot_id = 500
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        role.edit.assert_not_awaited()
        self.member.remove_roles.assert_not_awaited()
        self.assertEqual(self.repo.attacker_logs[-1]['blocked_roles'], [role.id])

    async def test_immediate_containment_respects_hierarchy(self):
        self.attacker_role(position=11)
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.member.remove_roles.assert_not_awaited()
        self.member.timeout.assert_not_awaited()
        self.assertFalse(self.repo.rows)
        self.audit.notify.assert_called()

    async def test_containment_never_touches_guild_owner(self):
        self.attacker_role()
        self.member.id = self.guild.owner_id
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.member.remove_roles.assert_not_awaited()
        self.member.timeout.assert_not_awaited()

    async def test_containment_does_not_exempt_security_owner_identity(self):
        role = self.attacker_role()
        with patch('config.SECURITY_OWNER_IDS', [self.member.id]):
            await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.assertNotIn(role, self.member.roles)

    async def test_timeout_is_not_reapplied_or_extended(self):
        role = self.attacker_role()
        state = dict(level=2, incident_id=1)
        await self.service.containment.apply(self.member, self.repo.config, state)
        deadline = self.member.timed_out_until
        await self.service.containment.apply(self.member, self.repo.config, state)
        restarted = AntiRaidService(self.bot, self.repo)
        await restarted.containment.apply(self.member, self.repo.config, state)
        self.member.timeout.assert_awaited_once()
        self.member.remove_roles.assert_awaited_once()
        self.assertEqual(self.member.timed_out_until, deadline)
        self.assertNotIn(role, self.member.roles)

    async def test_longer_timeout_is_preserved(self):
        deadline = discord.utils.utcnow()+timedelta(hours=4)
        self.member.timed_out_until = deadline
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.member.timeout.assert_not_awaited()
        self.assertEqual(self.member.timed_out_until, deadline)

    async def test_containment_database_failure_prevents_power_removal(self):
        role = self.attacker_role()
        self.repo.fail_snapshot = True
        with self.assertRaises(OSError):
            await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.member.remove_roles.assert_not_awaited()
        self.member.timeout.assert_not_awaited()
        self.assertIn(role, self.member.roles)

    async def test_failed_admin_removal_is_recorded_and_timeout_is_not_attempted(self):
        self.attacker_role()
        self.member.remove_roles.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'denied')
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.member.timeout.assert_not_awaited()
        self.assertEqual(next(iter(self.repo.rows.values()))['status'], 'failed')
        self.assertTrue(self.repo.attacker_logs[-1]['administrator_remaining'])

    async def test_observation_prevents_role_removal_and_timeout(self):
        self.attacker_role()
        self.repo.config['observe'] = True
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.member.remove_roles.assert_not_awaited()
        self.member.timeout.assert_not_awaited()
        self.assertFalse(self.repo.rows)

    async def test_timeout_and_role_removal_are_individually_configurable(self):
        role = self.attacker_role()
        self.repo.config.update(remove_attacker_roles=False, timeout_attackers=False)
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        self.assertIn(role, self.member.roles)
        self.member.timeout.assert_not_awaited()

    async def test_manual_release_removes_only_owned_timeout_not_power_containment(self):
        role = self.attacker_role()
        state = dict(level=2, incident_id=1)
        result = await self.service.containment.apply(self.member, self.repo.config, state)
        await self.service.quarantine(self.member, self.repo.config, state, review=True, reason='test', effective_permissions=result[1])
        await self.service.release(self.guild, self.member.id, self.repo.config)
        self.assertIsNone(self.member.timed_out_until)
        self.assertNotIn(role, self.member.roles)

    async def test_manual_release_preserves_administrative_timeout_change(self):
        await self.service.containment.apply(self.member, self.repo.config, dict(level=2, incident_id=1))
        changed = discord.utils.utcnow()+timedelta(hours=2)
        self.member.timed_out_until = changed
        await self.service.release_timeout(self.guild, self.member.id, self.repo.config)
        self.assertEqual(self.member.timed_out_until, changed)
        self.member.timeout.assert_awaited_once()

    async def test_recovery_never_returns_attacker_admin_role(self):
        role = self.attacker_role()
        state = dict(level=2, incident_id=1)
        await self.service.containment.apply(self.member, self.repo.config, state)
        await self.service.transition(self.guild, self.repo.config, state, 0)
        self.assertNotIn(role, self.member.roles)
        self.assertIsNotNone(self.member.timed_out_until)

    async def test_gateway_applies_roles_and_timeout_before_channel_lockdown(self):
        self.attacker_role()
        self.repo.config['critical_users'] = 4
        calls = []
        original_remove = self.member.remove_roles.side_effect
        original_timeout = self.member.timeout.side_effect
        async def remove(*args, **kwargs):
            calls.append('roles')
            await original_remove(*args, **kwargs)
        async def timeout(*args, **kwargs):
            calls.append('timeout')
            await original_timeout(*args, **kwargs)
        async def lockdown(*args):
            calls.append('lockdown')
        self.member.remove_roles.side_effect = remove
        self.member.timeout.side_effect = timeout
        self.service.lockdown = AsyncMock(side_effect=lockdown)
        for number in range(4):
            msg = message(number, number+1, '@everyone ' * 6 + 'Payload de ataque coordenado',
                          self.guild, self.channels[20+number%2])
            msg.mention_everyone = True
            await self.service.event(msg, 'message', observed=number)
        self.assertEqual(calls[:3], ['roles', 'timeout', 'lockdown'])
        self.assertEqual(self.repo.quarantines[self.member.id]['status'], 'active')

    async def test_persist_before_mutation_and_restore(self):
        await self.service.change(self.guild, self.repo.config, 'incident:1', 'slowmode', 20, 0, {'value': 15})
        self.assertEqual(self.channels[20].slowmode_delay, 15)
        self.assertEqual(self.repo.rows[1]['original']['value'], 2)
        self.assertEqual(await self.service.restore(self.guild, self.repo.config, 'incident:1'), (0, 0))
        self.assertEqual(self.channels[20].slowmode_delay, 2)

    async def test_database_outage_prevents_mutation(self):
        self.repo.fail_snapshot = True
        with self.assertRaises(OSError):
            await self.service.change(self.guild, self.repo.config, 'incident:1', 'slowmode', 20, 0, {'value': 15})
        self.channels[20].edit.assert_not_awaited()

    async def test_admin_change_is_preserved(self):
        await self.service.change(self.guild, self.repo.config, 'incident:1', 'slowmode', 20, 0, {'value': 15})
        self.channels[20].slowmode_delay = 30
        self.assertEqual(await self.service.restore(self.guild, self.repo.config, 'incident:1'), (0, 1))
        self.assertEqual(self.channels[20].slowmode_delay, 30)

    async def test_duplicate_application_does_not_overwrite_snapshot(self):
        await self.service.change(self.guild, self.repo.config, 'incident:1', 'slowmode', 20, 0, {'value': 15})
        self.channels[20].slowmode_delay = 30
        await self.service.change(self.guild, self.repo.config, 'incident:1', 'slowmode', 20, 0, {'value': 15})
        self.assertEqual(self.channels[20].slowmode_delay, 30)
        self.assertEqual(len(self.repo.rows), 1)

    async def test_insufficient_permission_is_recorded(self):
        self.channels[20].edit.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'denied')
        await self.service.change(self.guild, self.repo.config, 'incident:1', 'slowmode', 20, 0, {'value': 15})
        self.assertEqual(self.repo.rows[1]['status'], 'failed')
        self.audit.notify.assert_called()

    async def test_quarantine_swaps_removable_roles_and_uses_shared_role_overwrites(self):
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=False, reason='test')
        self.assertNotIn(self.legitimate, self.member.roles)
        self.assertIn(self.role, self.member.roles)
        self.assertEqual(self.repo.quarantines[2]['status'], 'active')
        for number, channel in self.channels.items():
            self.assertNotIn(self.member, channel.overwrites)
            ow = channel.overwrites_for(self.role)
            self.assertEqual(ow.view_channel, number == 21)
            self.assertFalse(ow.send_messages)
            self.assertFalse(ow.connect)
        await self.service.release(self.guild, 2, self.repo.config)
        self.assertIn(self.legitimate, self.member.roles)
        self.assertNotIn(self.role, self.member.roles)
        self.member.edit.assert_awaited()
        self.assertTrue(all(self.role in channel.overwrites for channel in self.channels.values()))

    async def test_confirmed_attacker_is_isolated_even_after_control_channels_deleted(self):
        self.channels.pop(22)
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=True,
            reason='confirmed', effective_permissions=discord.Permissions.none())
        self.assertFalse(self.channels[20].overwrites_for(self.role).send_messages)
        self.assertEqual(self.repo.quarantines[2]['status'], 'partial')

    async def test_confirmed_attacker_is_isolated_even_after_quarantine_role_deleted(self):
        self.roles.pop(30)
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=True,
            reason='confirmed', effective_permissions=discord.Permissions.none())
        self.assertFalse(self.channels[20].overwrites_for(self.member).view_channel)
        self.assertEqual(self.repo.quarantines[2]['status'], 'partial')

    async def test_rejoin_reapplies_quarantine_even_when_detection_disabled(self):
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=True, reason='test')
        self.member.roles.remove(self.role)
        self.repo.config['enabled'] = False
        await self.service.event(self.member, 'join')
        self.assertIn(self.role, self.member.roles)
        self.assertFalse(self.channels[20].overwrites_for(self.role).send_messages)
        await self.service.release(self.guild, 2, self.repo.config)
        self.assertNotIn(self.role, self.member.roles)

    async def test_admin_is_reported_uncontainable_not_immune(self):
        self.member.guild_permissions.administrator = True
        self.legitimate.managed = True
        self.legitimate.permissions.administrator = True
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=True, reason='test')
        self.assertEqual(self.repo.quarantines[2]['status'], 'uncontainable')
        self.audit.notify.assert_called()
        self.member.add_roles.assert_not_awaited()

    async def test_hierarchy_and_dedicated_role_validation(self):
        self.role.permissions.administrator = True
        with self.assertRaises(SecurityError):
            self.service.validate_setup(self.guild, self.repo.config)
        self.role.permissions.administrator = False
        self.role.position = 15
        with self.assertRaises(SecurityError):
            self.service.validate_setup(self.guild, self.repo.config)

    async def test_automatic_release_conditions_and_no_human_claim(self):
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=False, reason='test')
        with self.assertRaises(SecurityError):
            await self.service.release(self.guild, 2, self.repo.config, automatic=True)
        self.repo.quarantines[2]['created_at'] -= timedelta(minutes=10)
        self.member.created_at = discord.utils.utcnow()-timedelta(days=1)
        with self.assertRaises(SecurityError):
            await self.service.release(self.guild, 2, self.repo.config, automatic=True)
        self.member.created_at -= timedelta(days=30)
        self.repo.current['level'] = 2
        with self.assertRaises(SecurityError):
            await self.service.release(self.guild, 2, self.repo.config, automatic=True)
        self.repo.current['level'] = 1
        await self.service.release(self.guild, 2, self.repo.config, automatic=True)
        self.assertFalse(self.repo.quarantines)

    async def test_manual_review_blocks_automatic_release(self):
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=True, reason='test')
        self.repo.quarantines[2]['created_at'] -= timedelta(hours=1)
        with self.assertRaises(SecurityError):
            await self.service.release(self.guild, 2, self.repo.config, automatic=True)

    async def test_quarantine_conflict_needs_manual_correction(self):
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=True, reason='test')
        self.member.roles.append(self.legitimate)
        for _ in range(2):
            with self.assertRaises(SecurityError):
                await self.service.release(self.guild, 2, self.repo.config)
        self.assertEqual(self.repo.quarantines[2]['status'], 'review')

    async def test_automatic_lockdown_and_gradual_recovery(self):
        state = await self.service.transition(self.guild, self.repo.config, self.repo.current, 3, structural_evidence())
        self.assertTrue(self.invites)
        self.assertEqual(self.channels[20].slowmode_delay, 15)
        self.assertFalse(self.channels[20].overwrites_for(self.default).send_messages)
        for expected in (2, 1, 0):
            self.repo.current['last_activity'] -= timedelta(seconds=301)
            await self.service.maintain(self.guild)
            self.assertEqual(self.repo.current['level'], expected)
        self.assertFalse(self.invites)
        self.assertEqual(self.channels[20].slowmode_delay, 2)
        self.assertTrue(self.repo.incidents[state['incident_id']]['ended'])

    async def test_join_wave_and_shared_links_do_not_confirm_attack(self):
        self.repo.config['verify_alert'] = False
        for number in range(10):
            member = entrant(number+100)
            member.guild = self.guild
            await self.service.event(member, 'join', observed=number/10)
        self.assertEqual(self.repo.current['level'], 1)
        self.assertFalse(self.invites)
        for number in range(4):
            msg = message(number+1, number+1, 'Mensagem coordenada longa https://attack.example', self.guild, self.channels[20])
            await self.service.event(msg, 'message', observed=2+number/10)
        self.assertEqual(self.repo.current['level'], 1)
        self.assertFalse(self.invites)
        self.assertFalse(self.repo.quarantines)

    async def test_real_events_in_observation_only_record(self):
        self.repo.config['observe'] = True
        for number in range(4):
            await self.service.event(message(number, number, 'Mensagem coordenada longa https://attack.example',
                                            self.guild, self.channels[20]), 'message', observed=number/10)
        self.assertEqual(self.repo.current['level'], 0)
        self.assertFalse(self.repo.rows)
        self.assertFalse(self.repo.quarantines)
        self.guild.edit.assert_not_awaited()

    async def test_restore_preserves_other_administrative_overwrite_fields(self):
        self.channels[20].overwrites[self.member] = discord.PermissionOverwrite(view_channel=True, attach_files=False)
        await self.service.quarantine(self.member, self.repo.config, self.repo.current, review=True, reason='test')
        self.channels[20].overwrites[self.member].attach_files = True
        await self.service.release(self.guild, 2, self.repo.config)
        overwrite = self.channels[20].overwrites_for(self.member)
        self.assertTrue(overwrite.view_channel)
        self.assertTrue(overwrite.attach_files)

    async def test_role_allow_is_also_restricted_then_restored(self):
        self.channels[20].overwrites[self.legitimate] = discord.PermissionOverwrite(send_messages=True, attach_files=True)
        state = await self.service.transition(self.guild, self.repo.config, self.repo.current, 2, structural_evidence())
        self.assertFalse(self.channels[20].overwrites_for(self.legitimate).send_messages)
        await self.service.transition(self.guild, self.repo.config, state, 0)
        ow = self.channels[20].overwrites_for(self.legitimate)
        self.assertTrue(ow.send_messages)
        self.assertTrue(ow.attach_files)

    async def test_observation_does_not_apply_lockdown(self):
        self.repo.config['observe'] = True
        await self.service.transition(self.guild, self.repo.config, self.repo.current, 3, structural_evidence())
        self.assertEqual(self.repo.current['level'], 3)
        self.assertFalse(self.repo.rows)
        self.guild.edit.assert_not_awaited()

    async def test_disabled_intake_does_nothing(self):
        self.repo.config['enabled'] = False
        await self.service.event(message(1, 2, guild=self.guild), 'message')
        self.assertFalse(self.service.detectors)

    async def test_single_attacker_is_blocked_without_raid_or_active_automod(self):
        self.repo.config['lockdown_channels'] = []
        messages = []
        for number in range(3):
            msg = message(number, 2, '@everyone', self.guild, self.channels[20])
            msg.mention_everyone = True
            messages.append(msg)
            await self.service.event(msg, 'message', observed=number)
        self.assertEqual(self.repo.current['level'], 1)
        messages[0].delete.assert_not_awaited()
        messages[-1].delete.assert_awaited_once()
        self.assertNotIn(2, self.repo.quarantines)
        self.assertFalse(self.invites)

    async def test_fast_mention_cleanup_does_not_wait_for_quarantine_lock(self):
        import asyncio
        def submitted(*args):
            result = asyncio.get_running_loop().create_future()
            result.set_result(True)
            return result
        cleaner = NS(submit=Mock(side_effect=submitted))
        original = self.bot.get_cog.side_effect
        self.bot.get_cog.side_effect = lambda name: NS(cleaner=cleaner) if name == 'Automod' else original(name)
        async with self.service.locks[10 % 64]:
            for number in range(3):
                msg = message(number, 2, '@everyone', self.guild, self.channels[20])
                msg.mention_everyone = True
                self.service.fast_mentions(msg)
        self.assertEqual(cleaner.submit.call_count, 3)
        self.assertFalse(self.repo.rows)
        self.assertFalse(self.repo.quarantines)
        await asyncio.sleep(0)

    async def test_fast_mention_cleanup_respects_observation_and_disabled_modes(self):
        cleaner = NS(submit=Mock())
        self.bot.get_cog.side_effect = lambda name: NS(cleaner=cleaner) if name == 'Automod' else None
        for disabled, observe in [(True, False), (False, True)]:
            self.repo.config.update(enabled=not disabled, observe=observe)
            for number in range(4):
                msg = message(number, 2, '@everyone', self.guild, self.channels[20])
                msg.mention_everyone = True
                self.service.fast_mentions(msg)
        cleaner.submit.assert_not_called()

    async def test_mention_observation_never_deletes_or_quarantines(self):
        self.repo.config['observe'] = True
        for number in range(3):
            msg = message(number, 2, '@here', self.guild, self.channels[20])
            msg.mention_everyone = True
            await self.service.event(msg, 'message', observed=number)
            msg.delete.assert_not_awaited()
        self.assertFalse(self.repo.quarantines)

    async def test_mention_measure_can_be_disabled(self):
        self.repo.config['restrict_mentions'] = False
        for number in range(3):
            msg = message(number, 2, '@everyone', self.guild, self.channels[20])
            msg.mention_everyone = True
            await self.service.event(msg, 'message', observed=number)
            msg.delete.assert_not_awaited()
        self.assertFalse(self.repo.quarantines)

    async def test_activation_rejects_empty_lockdown_channels(self):
        self.repo.config['lockdown_channels'] = []
        with self.assertRaises(SecurityError):
            self.service.validate_activation(self.guild, self.repo.config)
        self.repo.config['observe'] = True
        self.service.validate_activation(self.guild, self.repo.config)

    async def test_lockdown_blocks_broadcast_permission_and_restores_it(self):
        self.channels[20].overwrites[self.legitimate] = discord.PermissionOverwrite(mention_everyone=True)
        state = await self.service.transition(self.guild, self.repo.config, self.repo.current, 2, structural_evidence())
        self.assertFalse(self.channels[20].overwrites_for(self.legitimate).mention_everyone)
        await self.service.transition(self.guild, self.repo.config, state, 0)
        self.assertTrue(self.channels[20].overwrites_for(self.legitimate).mention_everyone)

    async def test_manual_lockdown_does_not_auto_expire(self):
        await self.service.transition(self.guild, self.repo.config, self.repo.current, 3, manual=True)
        self.repo.current['last_activity'] -= timedelta(hours=1)
        await self.service.maintain(self.guild)
        self.assertEqual(self.repo.current['level'], 3)

    async def test_restart_restores_pending_snapshot_without_reapplying(self):
        await self.service.transition(self.guild, self.repo.config, self.repo.current, 2, structural_evidence())
        self.repo.rows[2]['status'] = 'pending'
        service = AntiRaidService(self.bot, self.repo)
        edits = self.channels[20].edit.await_count
        await service.resume(self.guild)
        self.assertEqual(service.states[10]['level'], 2)
        self.assertEqual(self.channels[20].edit.await_count, edits)
        await service.transition(self.guild, self.repo.config, await self.repo.state(10), 0)
        self.assertEqual(self.channels[20].slowmode_delay, 2)
        self.assertFalse(self.invites)

    async def test_restore_failure_keeps_lockdown_recoverable(self):
        state = await self.service.transition(self.guild, self.repo.config, self.repo.current, 2, structural_evidence())
        self.channels[20].edit.side_effect = OSError('temporary failure')
        result = await self.service.transition(self.guild, self.repo.config, state, 0)
        self.assertEqual(result['level'], 2)
        self.assertTrue(any(r['status'] == 'failed' for r in self.repo.rows.values()))

    async def test_temporary_automod_limits_do_not_mutate_configuration(self):
        normal = copy.deepcopy(SPAM_DEFAULTS)
        self.service.states[10] = dict(level=2)
        strict = self.service.moderation_settings(10, normal)
        self.assertEqual(strict['flood_count'], 4)
        self.assertEqual(normal, SPAM_DEFAULTS)
        self.service.states[10] = dict(level=1)
        self.assertIs(self.service.moderation_settings(10, normal), normal)

    async def test_standalone_link_block_without_automod(self):
        self.service.states[10] = dict(level=2)
        msg = message(1, 2, 'https://attack.example', self.guild, self.channels[20])
        await self.service.enforce_message(msg, self.repo.config)
        msg.delete.assert_awaited_once()

    async def test_automod_owns_deletion_when_active(self):
        automod = NS(ready=True, repo=NS(settings=AsyncMock(return_value={**SPAM_DEFAULTS, 'enabled': True, 'observe': False})))
        self.bot.get_cog.side_effect = lambda name: automod if name == 'Automod' else None
        msg = message(1, 2, 'https://attack.example', self.guild, self.channels[20])
        await self.service.enforce_message(msg, self.repo.config)
        msg.delete.assert_not_awaited()

    async def test_active_automod_never_suppresses_bot_or_webhook_fallback(self):
        automod = NS(ready=True, repo=NS(settings=AsyncMock(return_value={**SPAM_DEFAULTS, 'enabled': True, 'observe': False})))
        self.bot.get_cog.side_effect = lambda name: automod if name == 'Automod' else None
        self.service.states[10] = dict(level=2)
        for bot, webhook in [(True, None), (False, 100)]:
            msg = message(1, 2, 'https://attack.example', self.guild, self.channels[20])
            msg.author.bot, msg.webhook_id = bot, webhook
            await self.service.enforce_message(msg, self.repo.config)
            msg.delete.assert_awaited_once()


class RepositoryAndCommandTests(unittest.IsolatedAsyncioTestCase):
    async def test_slash_check_acknowledges_before_database_authorization(self):
        calls = []
        async def defer(**kwargs):
            calls.append('ack')
        async def allowed(*args):
            calls.append('db')
            return True
        interaction = NS(guild=NS(id=10), guild_id=10, user=NS(id=2),
                         response=NS(is_done=Mock(return_value=False), defer=defer))
        cog = NS(ready=True, repo=NS(authorize=allowed))
        self.assertTrue(await AntiRaid.interaction_check(cog, interaction))
        self.assertEqual(calls, ['ack', 'db'])

    async def test_rejected_interaction_never_accesses_antiraid_database(self):
        interaction = NS(guild=NS(id=10), guild_id=10, user=NS(id=2), response=NS(
            is_done=Mock(return_value=False), defer=AsyncMock(side_effect=discord.NotFound(
                NS(status=404, reason='Not Found'), {'code': 10062, 'message': 'Unknown interaction'}))))
        cog = NS(ready=True, repo=NS(authorize=AsyncMock()))
        self.assertFalse(await AntiRaid.interaction_check(cog, interaction))
        cog.repo.authorize.assert_not_awaited()

    async def test_modal_uses_preloaded_settings_without_waiting_for_database(self):
        cog = NS(repo=NS(settings=AsyncMock(side_effect=AssertionError('must not query'))))
        panel = SettingsPanel(cog, 2, copy.deepcopy(DEFAULTS))
        interaction = NS(response=NS(send_modal=AsyncMock()))
        await panel.edit.callback(interaction)
        interaction.response.send_modal.assert_awaited_once()
        cog.repo.settings.assert_not_awaited()
        panel.stop()

    async def test_other_bots_and_webhooks_are_not_silently_ignored(self):
        cog = NS(bot=NS(user=NS(id=99)), enqueue=Mock(), ready=True,
                 service=NS(fast_mentions=Mock()), urgent=NS(message=Mock()))
        for bot, webhook in [(True, None), (True, 456), (False, None)]:
            msg = NS(guild=NS(id=10), author=NS(id=2, bot=bot), webhook_id=webhook)
            await AntiRaid.on_message(cog, msg)
        self.assertEqual(cog.enqueue.call_count, 3)

    async def test_expired_command_callback_stops_before_mutation(self):
        interaction = NS(guild=NS(id=10), guild_id=10, response=NS(is_done=Mock(return_value=False),
            defer=AsyncMock(side_effect=discord.NotFound(NS(status=404, reason='Not Found'),
                {'code': 10062, 'message': 'Unknown interaction'}))))
        cog = NS(service=Mock(), repo=Mock())
        await AntiRaid.enable.callback(cog, interaction)
        cog.service.validate_activation.assert_not_called()
        cog.repo.update.assert_not_called()
    async def test_lock_transaction_is_separate_from_committed_journal(self):
        repo = AntiRaidRepository()
        @asynccontextmanager
        async def transaction():
            yield
        connection = NS(transaction=transaction, fetchval=AsyncMock(return_value=True))
        @asynccontextmanager
        async def acquire(**kwargs):
            yield connection
        pool = NS(acquire=acquire, fetchrow=AsyncMock(return_value={'id': 1}))
        with patch('database.pool', pool):
            with self.assertRaises(OSError):
                async with repo.guard(10):
                    await repo.snapshot(10, 'incident:1', 'slowmode', 20, 0, {'value': 0}, {'value': 15})
                    raise OSError('cancellation after external action')
        self.assertIn('pg_try_advisory_xact_lock', connection.fetchval.call_args.args[0])
        self.assertEqual(connection.fetchval.call_args.args[1], -10)
        pool.fetchrow.assert_awaited_once()
        self.assertIn('INSERT INTO antiraid_snapshots', pool.fetchrow.call_args.args[0])

    async def test_contended_lock_prevents_mutation(self):
        repo = AntiRaidRepository()
        @asynccontextmanager
        async def transaction():
            yield
        connection = NS(transaction=transaction, fetchval=AsyncMock(return_value=False))
        @asynccontextmanager
        async def acquire(**kwargs):
            yield connection
        entered = False
        with patch('database.pool', NS(acquire=acquire)):
            with self.assertRaises(SecurityError):
                async with repo.guard(10):
                    entered = True
        self.assertFalse(entered)

    async def test_state_and_incident_end_share_one_transaction(self):
        repo = AntiRaidRepository()
        events = []
        @asynccontextmanager
        async def transaction():
            events.append('begin')
            yield
            events.append('commit')
        async def execute(sql, *args):
            events.append('incident' if sql.startswith('UPDATE antiraid_incidents') else 'state')
        connection = NS(transaction=transaction, execute=AsyncMock(side_effect=execute))
        @asynccontextmanager
        async def acquire(**kwargs):
            yield connection
        with patch('database.pool', NS(acquire=acquire)):
            number = await repo.transition(10, 0, 42, False, False, None)
        self.assertEqual(number, 42)
        self.assertEqual(events, ['begin', 'incident', 'state', 'commit'])

    async def test_settings_cache_avoids_query_per_message_and_returns_copy(self):
        repo = AntiRaidRepository()
        pool = NS(fetchval=AsyncMock(return_value=None))
        with patch('database.pool', pool):
            first = await repo.settings(10)
            first['lockdown_channels'].append(20)
            second = await repo.settings(10)
        self.assertFalse(second['lockdown_channels'])
        pool.fetchval.assert_awaited_once()

    async def test_authorization_uses_security_trust_not_administrator(self):
        repo = AntiRaidRepository()
        cog = NS(ready=True, repo=repo)
        interaction = NS(guild=NS(id=10, owner_id=1), user=NS(id=2, guild_permissions=discord.Permissions.all()))
        pool = NS(fetchval=AsyncMock(return_value=False))
        with patch('database.pool', pool):
            with self.assertRaises(SecurityError):
                await authorize(cog, interaction)
            pool.fetchval.return_value = True
            await authorize(cog, interaction)
            self.assertIn('trust_level>=2', pool.fetchval.call_args.args[0])

    async def test_verification_view_persistent_and_repeated_interaction_protected(self):
        cog = NS(ready=True)
        view = VerificationView(cog)
        self.assertTrue(view.is_persistent())
        view.cooldowns[(10, 2)] = __import__('time').monotonic()
        interaction = NS(guild=NS(id=10), guild_id=10, user=NS(id=2),
            response=NS(is_done=Mock(return_value=True)), followup=NS(send=AsyncMock()))
        await view.verify.callback(interaction)
        interaction.followup.send.assert_awaited_once()
        view.stop()

    async def test_all_requested_commands_are_registered(self):
        self.assertEqual({command.name for command in AntiRaid.__cog_app_commands__},
            {'config', 'enable', 'disable', 'status', 'lockdown', 'unlock', 'quarantine', 'release', 'history', 'test', 'recovery'})

    def test_restore_only_owned_fields(self):
        values, conflicts = restore_fields({'send_messages': True, 'connect': False, 'attach_files': True},
            {'send_messages': None, 'connect': None}, {'send_messages': False, 'connect': False})
        self.assertEqual(values, {'connect': None})
        self.assertEqual(conflicts, ['send_messages'])


if __name__ == '__main__':
    unittest.main()
