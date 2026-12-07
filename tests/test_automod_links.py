import copy
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import test_automod as base
from automod.rules import DEFAULTS, SpamTracker, Finding
from security.policy import SecurityError


class LinkWindowTests(unittest.TestCase):
    def setUp(self):
        self.settings = {**copy.deepcopy(DEFAULTS), 'window_seconds': 120, 'link_count': 1, 'repeat_count': 2}
        self.tracker = SpamTracker()

    def test_first_two_links_are_not_spam_even_with_old_aggressive_limits(self):
        for number in (1, 2):
            self.assertIsNone(self.tracker.check(10, 2, number, 'https://example.test/' + 'a'*30,
                                                 self.settings, now=number))
        result = self.tracker.check(10, 2, 3, 'https://example.test/third', self.settings, now=3)
        self.assertEqual((result.category, result.reason), ('spam', 'Spam de links'))

    def test_window_is_ten_seconds_even_with_saved_window_of_two_minutes(self):
        self.assertIsNone(self.tracker.check(10, 2, 1, 'https://example.test/1', self.settings, now=0))
        self.assertIsNone(self.tracker.check(10, 2, 2, 'https://example.test/2', self.settings, now=1))
        self.assertIsNone(self.tracker.check(10, 2, 3, 'https://example.test/3', self.settings, now=11.1))

    def test_three_links_in_one_message_and_cross_channel_bursts_count(self):
        result = self.tracker.check(10, 2, 1, 'https://one.test https://two.test https://three.test', self.settings, now=0)
        self.assertEqual(result.reason, 'Spam de links')
        for number in (1, 2, 3):
            result = self.tracker.check(10, 3, number, f'https://example.test/{number}', self.settings,
                                        now=number, channel_id=number+20)
        self.assertEqual(result.reason, 'Spam de links')
        self.assertEqual(self.tracker.cleanup_targets(10, 3, 3, result.reason), [(21, 1), (22, 2), (23, 3)])

    def test_edits_and_duplicate_gateway_delivery_do_not_count_one_link_multiple_times(self):
        for number in range(10):
            self.assertIsNone(self.tracker.check(10, 2, 1, 'https://example.test/', self.settings,
                                                 now=number/10, edited=number > 0))
        self.assertEqual(sum(row[3] for row in self.tracker.link_entries[(10, 2)]), 1)

    def test_users_and_guilds_have_independent_link_counts(self):
        for guild, user in ((10, 2), (10, 3), (11, 2)):
            self.assertIsNone(self.tracker.check(guild, user, 1, 'https://example.test/', self.settings, now=0))


class LinkActionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = base.ServiceTests()
        await self.fixture.asyncSetUp()
        self.f = self.fixture
        self.f.service.contain_spammer = AsyncMock(return_value={'status': 'completed', 'removed': [], 'blocked': [], 'failed': []})

    async def test_one_or_two_links_are_deleted_without_timeout_role_removal_or_dm(self):
        f = self.f
        for number in (1, 2):
            msg = f.message(number, f'https://example.test/{number}')
            await f.service.process(msg)
            msg.delete.assert_awaited_once()
            self.assertEqual(f.repo.records[number]['action'], 'deleted')
        f.target.timeout.assert_not_awaited()
        f.target.send.assert_not_awaited()
        f.service.contain_spammer.assert_not_awaited()

    async def test_third_link_triggers_timeout_once_at_the_configured_spam_duration(self):
        f = self.f
        for number in (1, 2, 3):
            await f.service.process(f.message(number, f'https://example.test/{number}'))
            self.assertEqual(f.target.timeout.await_count, int(number == 3))
        f.service.contain_spammer.assert_not_awaited()
        self.assertEqual(f.repo.records[3]['action'], 'timeout')

    async def test_old_unrelated_history_does_not_timeout_the_first_link(self):
        f = self.f
        f.repo.claim = AsyncMock(return_value=(1, 999))
        f.repo.finish = AsyncMock()
        msg = f.message(text='https://example.test/one')
        await f.service.process(msg)
        msg.delete.assert_awaited_once()
        f.target.timeout.assert_not_awaited()
        f.service.contain_spammer.assert_not_awaited()
        self.assertEqual(f.repo.finish.await_args.args[1], 'deleted')

    async def test_links_spread_outside_window_never_inherit_historical_timeout(self):
        f = self.f
        with patch('automod.rules.monotonic') as clock:
            for number in range(1, 6):
                clock.return_value = number * 11
                await f.service.process(f.message(number, f'https://example.test/{number}'))
        f.target.timeout.assert_not_awaited()
        self.assertTrue(all(row['action'] == 'deleted' for row in f.repo.records.values()))

    async def test_keywords_inside_a_url_do_not_trigger_severe_content_punishment(self):
        f = self.f
        msg = f.message(text='https://example.test/vendo-conta-discord?token=example123')
        await f.service.process(msg)
        f.target.timeout.assert_not_awaited()
        self.assertEqual(f.repo.records[1]['finding'].category, 'links')

    async def test_independent_severe_content_still_uses_its_own_rule(self):
        f = self.f
        await f.service.process(f.message(text='vendo conta discord https://example.test/'))
        f.target.timeout.assert_awaited_once()
        self.assertEqual(f.repo.records[1]['finding'].category, 'accounts')

    async def test_observation_never_deletes_or_times_out_a_link_burst(self):
        f = self.f
        f.repo.config['observe'] = True
        for number in (1, 2, 3):
            msg = f.message(number, f'https://example.test/{number}')
            await f.service.process(msg)
            msg.delete.assert_not_awaited()
        f.target.timeout.assert_not_awaited()
