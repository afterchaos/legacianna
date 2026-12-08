import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from antiraid.service import AntiRaidService
from antiraid.urgent import UrgentProtection
from automod.service import AutomodService
from protection.common.containment import AttackerContainment
from security.administration.service import AntiNukeService


class OwnerExemptionTests(unittest.IsolatedAsyncioTestCase):
    async def test_guild_and_configured_owners_never_enter_automatic_security(self):
        for actor_id in (1, 2):
            with self.subTest(actor_id=actor_id), patch('config.SECURITY_OWNER_IDS', [2]):
                guild = NS(id=10, owner_id=1)
                actor = NS(id=actor_id, guild=guild)
                message = NS(guild=guild, author=actor)
                repo = NS(settings=AsyncMock(), record=AsyncMock())
                bot = NS(user=NS(id=99))
                automod = AutomodService(bot, repo)
                automod.analyze = AsyncMock()
                await automod.process(message)
                self.assertFalse(automod.fast_cleanup(message))
                await automod.finish_action((message, {}, None, 1, 1, None))
                automod.analyze.assert_not_awaited()
                raid = AntiRaidService(bot, repo)
                raid.fast_mentions(message)
                await raid.event(message, 'message')
                await raid.event(actor, 'join')
                await raid.enforce_message(message, {})
                await raid.emergency_report(NS(guild=guild, actor_id=actor_id))
                await raid.quarantine(actor, {}, {}, review=True, reason='test')
                await raid.rejoin(actor, {}, {})
                self.assertEqual(raid.detectors, {})
                urgent = UrgentProtection(NS(bot=bot, service=raid))
                urgent.message(message)
                entry = NS(guild=guild, user_id=actor_id, action=discord.AuditLogAction.channel_delete)
                urgent.audit(entry)
                await urgent.process(NS(guild=guild, actor_id=actor_id))
                self.assertEqual(urgent.message_windows, {})
                self.assertEqual(urgent.audit_windows, {})
                self.assertTrue(urgent.reports.empty())
                await AntiNukeService(NS(bot=bot, repo=repo)).process(entry)
                containment = AttackerContainment(NS(bot=bot, repo=repo))
                self.assertIsNone(await containment.apply(actor, {}, {}))
                repo.settings.assert_not_awaited()
                repo.record.assert_not_awaited()

    async def test_owner_reorder_and_indirect_position_shifts_are_silent(self):
        import helpers
        from security.guard import RoleGuard
        fixture = helpers.SecurityFixture()
        await fixture.asyncSetUp()
        guard = RoleGuard(fixture.service)
        now = discord.utils.utcnow()
        entry = NS(user=NS(id=fixture.guild.owner_id), target=NS(id=20),
                   before=NS(position=3), after=NS(position=30))
        guard.position_audit = AsyncMock(return_value=None)
        guard.position_cache[fixture.guild.id] = (now, [entry])
        before = helpers.Role(fixture.guild, role_id=21, position=4)
        after = helpers.Role(fixture.guild, role_id=21, position=3)
        await guard.position(before, after, now)
        self.assertEqual(fixture.repo.logs, [])
        fixture.service.audit.notify.assert_not_called()
