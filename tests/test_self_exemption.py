import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import discord
import helpers

from antiraid.service import AntiRaidService
from antiraid.urgent import UrgentProtection
from security.guard import RoleGuard


class SelfExemptionTests(unittest.IsolatedAsyncioTestCase):
    def test_unknown_identity_is_not_treated_as_self(self):
        from security.policy import is_own_action
        self.assertFalse(is_own_action(NS(), None))
        self.assertFalse(is_own_action(NS(user=None), 88))
        self.assertFalse(is_own_action(NS(user=NS(id=99)), None))
        self.assertTrue(is_own_action(NS(user=NS(id=99)), 99))

    async def test_own_structural_actions_do_not_create_logs(self):
        fixture = helpers.SecurityFixture()
        await fixture.asyncSetUp()
        guard = RoleGuard(fixture.service)
        for entry in (NS(id=123, user=fixture.bot.user), NS(id=124, user_id=fixture.bot.user.id)):
            await guard.structural(fixture.guild, 'role_permissions_changed', 20,
                {'permissions': 0}, {'permissions': 8}, discord.utils.utcnow(),
                audit_entry=entry, audit_checked=True)
        self.assertEqual(fixture.repo.logs, [])
        fixture.audit.notify.assert_not_called()

    async def test_own_reorder_does_not_report_indirect_shifts(self):
        fixture = helpers.SecurityFixture()
        await fixture.asyncSetUp()
        guard = RoleGuard(fixture.service)
        now = discord.utils.utcnow()
        entry = NS(user_id=fixture.bot.user.id, target=NS(id=20), before=NS(position=3), after=NS(position=30))
        guard.position_audit = AsyncMock(return_value=None)
        guard.position_cache[fixture.guild.id] = (now, [entry])
        await guard.position(helpers.Role(fixture.guild, role_id=21, position=4),
                             helpers.Role(fixture.guild, role_id=21, position=3), now)
        self.assertEqual(fixture.repo.logs, [])
        fixture.audit.notify.assert_not_called()

    async def test_own_messages_and_urgent_jobs_never_enter_detectors(self):
        bot, guild = NS(user=NS(id=99)), NS(id=10, owner_id=1)
        repo = NS(settings=AsyncMock())
        raid = AntiRaidService(bot, repo)
        message = NS(guild=guild, author=bot.user)
        raid.fast_mentions(message)
        await raid.event(message, 'message')
        await raid.enforce_message(message, {})
        await raid.emergency_report(NS(guild=guild, actor_id=99))
        urgent = UrgentProtection(NS(bot=bot, service=raid))
        urgent.message(message)
        urgent.audit(NS(guild=guild, user_id=99, action=discord.AuditLogAction.channel_delete))
        await urgent.process(NS(guild=guild, actor_id=99))
        repo.settings.assert_not_awaited()
        self.assertEqual(raid.detectors, {})
        self.assertEqual(urgent.audit_windows, {})
        self.assertEqual(urgent.message_windows, {})

    async def test_other_bots_still_generate_structural_alerts(self):
        fixture = helpers.SecurityFixture()
        await fixture.asyncSetUp()
        await RoleGuard(fixture.service).structural(fixture.guild, 'role_position_changed', 20,
            {'position': 3}, {'position': 30}, discord.utils.utcnow(),
            audit_entry=NS(id=123, user=NS(id=88, bot=True)), audit_checked=True)
        self.assertEqual(len(fixture.repo.logs), 1)
        fixture.audit.notify.assert_called_once()
