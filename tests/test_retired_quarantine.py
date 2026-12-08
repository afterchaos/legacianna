"""Removed access gates must stay out of live moderation and recovery."""
import unittest
from datetime import timedelta
from unittest.mock import AsyncMock

import discord
import test_antiraid as fixtures

from cogs.ui.security.console import ACTIONS
from cogs.ui.security.panels import FEATURES, NUMBERS, SetupWizard
from cogs.antiraid import AntiRaid, SECTIONS


class RetirementTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = fixtures.ServiceTests()
        await self.fixture.asyncSetUp()

    async def test_join_does_not_use_old_quarantine_setting_or_rejoin_journal(self):
        f = self.fixture
        f.repo.config.update(quarantine_new=True)
        f.repo.current.update(level=3, incident_id=1)
        f.service.quarantine = AsyncMock()
        f.service.rejoin = AsyncMock()
        await f.service.event(f.member, 'join')
        f.service.quarantine.assert_not_awaited()
        f.service.rejoin.assert_not_awaited()
        self.assertFalse(f.repo.quarantines)

    async def test_restart_retires_old_restrictions_and_preserves_timeout(self):
        f = self.fixture
        await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='legacy fixture')
        self.assertNotIn(f.legitimate, f.member.roles)
        deadline = discord.utils.utcnow() + timedelta(minutes=10)
        await f.member.timeout(deadline)
        f.member.timeout.reset_mock()
        f.repo.config['enabled'] = False
        await f.service.resume(f.guild)
        self.assertFalse(f.repo.quarantines)
        self.assertIn(f.legitimate, f.member.roles)
        self.assertNotIn(f.role, f.member.roles)
        self.assertEqual(f.member.timed_out_until, deadline)
        f.member.timeout.assert_not_awaited()

    async def test_retirement_conflicts_remain_for_review_without_reapplication(self):
        f = self.fixture
        await f.service.quarantine(f.member, f.repo.config, f.repo.current, review=True, reason='legacy fixture')
        f.service.restore = AsyncMock(return_value=(0, 1))
        f.service.rejoin = AsyncMock()
        f.service.notify = AsyncMock()
        await f.service.resume(f.guild)
        self.assertEqual(f.repo.quarantines[f.member.id]['status'], 'review')
        f.service.rejoin.assert_not_awaited()
        self.assertEqual(f.service.notify.call_args.kwargs['category'], 'sistema')

    async def test_access_gate_controls_and_commands_are_absent(self):
        self.assertNotIn('verification', SECTIONS)
        self.assertNotIn('verification', NUMBERS)
        self.assertNotIn('quarantine_new', dict(FEATURES['antiraid']))
        actions = {key for values in ACTIONS.values() for key, _ in values}
        self.assertTrue({'setup', 'quarantine', 'verification'}.isdisjoint(actions))
        self.assertTrue({'quarantine', 'release'}.isdisjoint(command.name for command in AntiRaid.__cog_app_commands__))
        wizard = SetupWizard(None, 1, {'antiraid': self.fixture.repo.config})
        self.assertEqual(set(wizard.values), {'logs', 'lockdown'})
        wizard.stop()
