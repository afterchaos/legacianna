import unittest
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import discord

import test_antiraid as base
import test_antiraid_urgent as urgent_base
from antiraid.rules import Detector, Evidence
from antiraid.service import AntiRaidService
from security.policy import SecurityError


class ProportionalServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = base.ServiceTests()
        await self.fixture.asyncSetUp()
        self.f = self.fixture

    async def test_many_flooding_users_never_lock_down_the_server(self):
        f = self.f
        for round_number in range(20):
            for user in range(15):
                number = round_number * 15 + user
                msg = base.message(number, user+2, f'Conversa {number} do participante {user}', f.guild, f.channels[20+user%2])
                await f.service.event(msg, 'message', observed=number/100)
        self.assertLessEqual(f.repo.current['level'], 1)
        self.assertFalse(f.invites)
        self.assertFalse(f.repo.quarantines)
        f.guild.edit.assert_not_awaited()

    async def test_automatic_level_escalation_requires_server_attack_evidence(self):
        f = self.f
        spam = Evidence(3, 100, 100, ('spam', 'text', 'link'), frozenset(range(10)))
        state = await f.service.transition(f.guild, f.repo.config, f.repo.current, 3, spam)
        self.assertEqual(state['level'], 1)
        self.assertFalse(f.invites)

    async def test_unrelated_spam_does_not_extend_an_existing_real_lockdown(self):
        f = self.f
        await f.service.transition(f.guild, f.repo.config, f.repo.current, 3, base.structural_evidence())
        f.repo.current['last_activity'] -= timedelta(seconds=200)
        original = f.repo.current['last_activity']
        event = NS(guild=f.guild, actor_id=2, token=1, result=None,
                   evidence=Evidence(1, 0, 0, ('rapid_message_burst',), frozenset({2})))
        await f.service.emergency_report(event)
        self.assertEqual(f.repo.current['last_activity'], original)
        self.assertEqual(f.repo.current['level'], 3)

    async def test_restart_restores_old_spam_lockdown_without_reapplying_it(self):
        f = self.f
        state = await f.service.transition(f.guild, f.repo.config, f.repo.current, 3, base.structural_evidence())
        f.repo.incidents[state['incident_id']]['report'] = {'signals': ['rapid_message_burst']}
        service = AntiRaidService(f.bot, f.repo)
        await service.resume(f.guild)
        self.assertEqual(f.repo.current['level'], 1)
        self.assertFalse(f.invites)
        self.assertEqual(f.channels[20].slowmode_delay, 2)

    async def test_quarantine_uses_one_member_edit_and_reuses_channel_permissions(self):
        f = self.f
        await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='review')
        self.assertEqual(f.member.roles, [f.default, f.role])
        f.member.edit.assert_awaited_once()
        writes = sum(channel.set_permissions.await_count for channel in f.channels.values())
        await f.service.release(f.guild, f.member.id, f.repo.config)
        self.assertIn(f.legitimate, f.member.roles)
        await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='review again')
        self.assertEqual(sum(channel.set_permissions.await_count for channel in f.channels.values()), writes)
        self.assertEqual(f.member.roles, [f.default, f.role])

    async def test_database_failure_prevents_any_role_replacement(self):
        f = self.f
        f.repo.fail_snapshot = True
        with self.assertRaises(OSError):
            await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='review')
        f.member.edit.assert_not_awaited()
        self.assertIn(f.legitimate, f.member.roles)

    async def test_removed_admin_role_is_not_returned_on_release(self):
        f = self.f
        admin = f.attacker_role()
        await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='review')
        self.assertNotIn(admin, f.member.roles)
        await f.service.release(f.guild, f.member.id, f.repo.config)
        self.assertNotIn(admin, f.member.roles)
        self.assertIn(f.legitimate, f.member.roles)

    async def test_reapplying_quarantine_removes_roles_granted_during_isolation(self):
        f = self.f
        await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='review')
        f.member.roles.append(f.legitimate)
        await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='review again')
        self.assertEqual(f.member.roles, [f.default, f.role])
        await f.service.release(f.guild, f.member.id, f.repo.config)
        self.assertIn(f.legitimate, f.member.roles)

    async def test_managed_roles_are_preserved_but_common_roles_are_removed(self):
        f = self.f
        integration = base.Role(50, 3)
        integration.managed = True
        f.roles[50] = integration
        f.member.roles.append(integration)
        await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='review')
        self.assertIn(integration, f.member.roles)
        self.assertNotIn(f.legitimate, f.member.roles)
        self.assertIn(f.role, f.member.roles)

    async def test_literal_shared_links_and_greetings_do_not_confirm_a_raid(self):
        detector = Detector()
        f = self.f
        for user in range(25):
            msg = base.message(user, user+2, 'Bom dia pessoal! https://discord.com', f.guild, f.channels[20+user%2])
            evidence = detector.message(msg, f.repo.config, now=user/100)
        self.assertEqual(evidence.level, 0)


class ProportionalUrgentTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        fixture = urgent_base.UrgentTests()
        await fixture.asyncSetUp()
        self.fixture = fixture

    async def test_human_burst_is_contained_without_server_lockdown_or_quarantine(self):
        u, f = self.fixture, self.fixture.fixture
        for number in range(3):
            u.urgent.message(u.message(number))
        await u.urgent.process(u.pop('message'))
        event = u.urgent.reports.get_nowait()[1]
        await f.service.emergency_report(event)
        self.assertEqual(f.repo.current['level'], 1)
        self.assertFalse(f.invites)
        self.assertFalse(f.repo.quarantines)
        f.member.timeout.assert_awaited_once()

    async def test_message_report_never_masks_a_structural_attack_from_same_actor(self):
        u, f = self.fixture, self.fixture.fixture
        for number in range(3):
            u.urgent.message(u.message(number))
        await u.urgent.process(u.pop('message'))
        u.urgent.audit(u.entry(10))
        u.urgent.audit(u.entry(11))
        await u.urgent.process(u.pop('audit'))
        self.assertEqual(u.urgent.reports.qsize(), 1)
        event = u.urgent.reports.get_nowait()[1]
        self.assertEqual(event.evidence.level, 3)
        self.assertIn('channel_delete', event.evidence.signals)
        await f.service.emergency_report(event)
        self.assertEqual(f.repo.current['level'], 3)
        self.assertTrue(f.invites)

    async def test_structural_report_is_queued_when_the_previous_report_is_processing(self):
        u = self.fixture
        for number in range(3):
            u.urgent.message(u.message(number))
        await u.urgent.process(u.pop('message'))
        first = u.urgent.report_pending[(10, 2)]
        first.processing = True
        u.urgent.audit(u.entry(10))
        u.urgent.audit(u.entry(11))
        await u.urgent.process(u.pop('audit'))
        self.assertEqual(u.urgent.reports.qsize(), 2)
        self.assertIsNot(u.urgent.report_pending[(10, 2)], first)
        self.assertEqual(u.urgent.report_pending[(10, 2)].evidence.level, 3)
