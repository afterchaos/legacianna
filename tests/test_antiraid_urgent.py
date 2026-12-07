import asyncio
import unittest
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from antiraid.rules import Detector
from antiraid.urgent import UrgentProtection
from automod.cleanup import MessageCleaner
from automod.media import rich_message_text
import test_antiraid as base


class UrgentTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = base.ServiceTests()
        await self.fixture.asyncSetUp()
        f = self.fixture
        f.bot.user = NS(id=99)
        f.bot.get_channel = f.channels.get
        self.cog = NS(bot=f.bot, service=f.service, enqueue=Mock(), queue=asyncio.Queue(maxsize=1500))
        self.urgent = UrgentProtection(self.cog)

    def entry(self, number, *, actor=2, action=discord.AuditLogAction.channel_delete, age=0):
        return NS(id=1000+number, guild=self.fixture.guild, target=NS(id=200+number), user_id=actor,
                  action=action, created_at=discord.utils.utcnow()-timedelta(seconds=age))

    def message(self, number, *, channel=20, content='@everyone', embed=True):
        f = self.fixture
        return NS(id=number, guild=f.guild, author=f.member, channel=f.channels[channel], content=content,
                  mention_everyone='@everyone' in content, webhook_id=None,
                  embeds=[discord.Embed(title='spam', description='Convite coordenado https://attack.example/raid')] if embed else [])

    def pop(self, lane):
        return self.urgent.queues[lane].get_nowait()[1]

    async def test_two_attributed_channel_deletions_trigger_urgent_lane(self):
        self.urgent.audit(self.entry(1))
        self.assertTrue(self.urgent.queues['audit'].empty())
        self.urgent.audit(self.entry(2))
        job = self.pop('audit')
        self.assertEqual(job.actor_id, 2)
        self.assertEqual(job.signal, 'channel_delete')

    async def test_channel_creation_is_detected_without_message_events(self):
        for number in range(5):
            self.urgent.audit(self.entry(number, action=discord.AuditLogAction.channel_create))
        self.assertEqual(self.pop('audit').signal, 'channel_create')

    async def test_duplicates_stale_and_unknown_executor_do_not_trigger(self):
        entry = self.entry(1)
        for _ in range(10):
            self.urgent.audit(entry)
            self.urgent.audit(self.entry(100, age=40))
            self.urgent.audit(self.entry(200, actor=None))
        self.assertTrue(self.urgent.queues['audit'].empty())

    async def test_configurable_delete_threshold(self):
        self.fixture.repo.config['channel_delete_count'] = 3
        for number in range(2):
            self.urgent.audit(self.entry(number))
        self.assertTrue(self.urgent.queues['audit'].empty())

    async def test_actor_counts_are_not_mixed(self):
        self.urgent.audit(self.entry(1, actor=2))
        self.urgent.audit(self.entry(2, actor=3))
        self.assertTrue(self.urgent.queues['audit'].empty())

    async def test_deletion_lane_does_not_wait_for_full_message_queue_or_channel_lock(self):
        f = self.fixture
        role = f.attacker_role(managed=True)
        f.member.bot = True
        for number in range(1500):
            self.cog.queue.put_nowait(number)
        self.urgent.audit(self.entry(1))
        self.urgent.audit(self.entry(2))
        async with f.service.locks[10 % 64]:
            await asyncio.wait_for(self.urgent.process(self.pop('audit')), timeout=1)
        self.assertFalse(role.permissions.administrator)
        self.assertEqual(self.cog.queue.qsize(), 1500)
        f.member.timeout.assert_not_awaited()
        self.assertEqual(self.urgent.reports.qsize(), 1)

    async def test_1500_bot_messages_coalesce_and_cleanup_stays_bounded(self):
        f = self.fixture
        f.member.bot = True
        role = f.attacker_role(managed=True)
        cleaner = MessageCleaner(capacity=2000)
        original = f.bot.get_cog.side_effect
        f.bot.get_cog.side_effect = lambda name: NS(cleaner=cleaner) if name == 'Automod' else original(name)
        try:
            with patch('antiraid.urgent.monotonic', side_effect=lambda: self.clock):
                for number in range(1500):
                    self.clock = number / 60
                    self.urgent.message(self.message(number, channel=20 if number % 2 else 21))
            self.assertEqual(self.urgent.queues['message'].qsize(), 1)
            self.assertEqual(len(cleaner.futures), 1500)
            self.assertLessEqual(len(self.urgent.message_windows[(10, 2)]), 100)
            await self.urgent.process(self.pop('message'))
            self.assertFalse(role.permissions.administrator)
            role.edit.assert_awaited_once()
        finally:
            cleaner.close()

    async def test_embed_only_spam_across_channels_is_detected(self):
        for number in range(12):
            self.urgent.message(self.message(number, channel=20 if number % 2 else 21, content=''))
        self.assertEqual(self.urgent.queues['message'].qsize(), 1)

    async def test_normal_varying_bot_logs_in_one_channel_do_not_trigger(self):
        for number in range(30):
            msg = self.message(number, content='', embed=False)
            msg.embeds = [discord.Embed(description=f'Evento legítimo {number} https://example.org/{number}')]
            self.urgent.message(msg)
        self.assertTrue(self.urgent.queues['message'].empty())

    async def test_duplicate_message_delivery_does_not_count_as_burst(self):
        msg = self.message(1)
        for _ in range(30):
            self.urgent.message(msg)
        self.assertTrue(self.urgent.queues['message'].empty())

    async def test_disabled_and_observation_modes_never_remove_powers(self):
        f = self.fixture
        role = f.attacker_role(managed=True)
        f.member.bot = True
        self.urgent.audit(self.entry(1))
        self.urgent.audit(self.entry(2))
        job = self.pop('audit')
        f.repo.config['enabled'] = False
        await self.urgent.process(job)
        role.edit.assert_not_awaited()
        f.repo.config.update(enabled=True, observe=True)
        await self.urgent.process(job)
        role.edit.assert_not_awaited()
        self.assertFalse(f.repo.rows)

    async def test_urgent_queue_coalesces_repeated_audit_events(self):
        for number in range(100):
            self.urgent.audit(self.entry(number))
        self.assertEqual(self.urgent.queues['audit'].qsize(), 1)
        self.assertEqual(len(self.urgent.pending), 1)

    async def test_embedded_links_are_included_in_coordinated_detection(self):
        f = self.fixture
        detector = Detector()
        for number in range(4):
            msg = self.message(number, content='')
            msg.author = NS(id=number+2)
            evidence = detector.message(msg, f.repo.config, now=number)
        self.assertEqual(evidence.level, 0)
        self.assertIn('link', evidence.signals)
        self.assertIn('attack.example', rich_message_text(msg))

    async def test_emergency_report_persists_threat_after_immediate_containment(self):
        f = self.fixture
        f.attacker_role(managed=True)
        f.member.bot = True
        self.urgent.audit(self.entry(1))
        self.urgent.audit(self.entry(2))
        await self.urgent.process(self.pop('audit'))
        event = self.urgent.reports.get_nowait()[1]
        await f.service.emergency_report(event)
        self.assertEqual(f.repo.current['level'], 3)


if __name__ == '__main__':
    unittest.main()
