import asyncio
import copy
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from automod.cleanup import MessageCleaner
from automod.rules import DEFAULTS
from cogs.automod import Automod


class Channel:
    def __init__(self, number):
        self.id = number
        self.messages = set()
        self.deleted = set()
        self.delete_messages = AsyncMock(side_effect=self.bulk_delete)

    async def bulk_delete(self, messages, **kwargs):
        for message in messages:
            self.messages.discard(message.id)
            self.deleted.add(message.id)

    def get_partial_message(self, message_id):
        async def delete():
            self.messages.discard(message_id)
            self.deleted.add(message_id)
        return NS(delete=AsyncMock(side_effect=delete))


class Repository:
    def __init__(self):
        self.config = {**copy.deepcopy(DEFAULTS), 'enabled': True, 'observe': False}
        self.records = {}
        self.finish = AsyncMock()
        self.plan_timeout = AsyncMock()

    async def settings(self, guild_id):
        return self.config.copy()

    def peek_settings(self, guild_id):
        return self.config

    async def claim(self, message, finding, settings):
        if message.id in self.records:
            return None
        self.records[message.id] = finding
        return len(self.records), len(self.records)


class FloodPipelineTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.channels = {3: Channel(3), 4: Channel(4)}
        self.bot = NS(user=NS(id=99), get_channel=Mock(side_effect=self.channels.get))
        self.cog = Automod(self.bot)
        self.repo = Repository()
        self.cog.repo = self.cog.service.repo = self.repo
        self.cog.ready = True
        self.cog.cleaner.batch_delay = 0
        self.cog.service.contain_spammer = AsyncMock(return_value={'status': 'completed', 'removed': [], 'blocked': [], 'failed': []})
        self.cog.service.send_log = AsyncMock()
        self.member = NS(id=2, timed_out_until=None, guild_permissions=discord.Permissions.none(), top_role=1, timeout=AsyncMock())
        self.guild = NS(id=1, owner_id=9, fetch_member=AsyncMock(return_value=self.member),
            me=NS(top_role=10, guild_permissions=discord.Permissions.all()))
        self.author = NS(id=2, bot=False, roles=[], send=AsyncMock())
        self.next_id = discord.utils.time_snowflake(discord.utils.utcnow()) + 1
        self.cog.workers = [*(asyncio.create_task(self.cog.worker()) for _ in range(4)),
            *(asyncio.create_task(self.cog.action_worker()) for _ in range(4)),
            *(asyncio.create_task(self.cog.cleaner.worker()) for _ in range(2))]

    async def asyncTearDown(self):
        await self.cog.cog_unload()

    def message(self, text, *, channel_id=3, author=None):
        self.next_id += 1
        channel = self.channels[channel_id]
        channel.messages.add(self.next_id)
        return NS(id=self.next_id, content=text, author=author or self.author, channel=channel,
            guild=self.guild, webhook_id=None, delete=self.direct_delete)

    async def direct_delete(self):
        pass

    async def drain(self):
        await asyncio.wait_for(self.cog.queue.join(), 5)
        await asyncio.wait_for(self.cog.cleaner.queue.join(), 5)
        await asyncio.wait_for(self.cog.action_queue.join(), 5)
        await asyncio.wait_for(self.cog.cleaner.queue.join(), 5)

    async def test_burst_cleans_initial_messages_and_batches_calls(self):
        innocent = self.message('Conversa de outro membro', author=NS(id=8, bot=False, roles=[]))
        self.cog.enqueue(innocent)
        messages = [self.message(f'mensagem {number}') for number in range(250)]
        for message in messages:
            self.cog.enqueue(message)
        await self.drain()
        self.assertEqual(self.channels[3].messages, {innocent.id})
        self.assertEqual(self.channels[3].deleted, {message.id for message in messages})
        self.assertLessEqual(self.channels[3].delete_messages.await_count, 5)
        self.assertEqual(len(self.repo.records), 1)
        self.cog.service.contain_spammer.assert_awaited_once()
        self.cog.service.send_log.assert_awaited_once()

    async def test_flood_across_channels_only_deletes_that_member(self):
        messages = [self.message(f'texto {number}', channel_id=3 + number % 2) for number in range(50)]
        for message in messages:
            self.cog.enqueue(message)
        await self.drain()
        self.assertFalse(self.channels[3].messages)
        self.assertFalse(self.channels[4].messages)

    async def test_repetition_preserves_unrelated_earlier_text(self):
        self.repo.config['flood_count'] = 100
        innocent = self.message('Uma conversa normal antes da repetição')
        messages = [innocent, *(self.message('repetida') for _ in range(5))]
        for message in messages:
            self.cog.enqueue(message)
        await self.drain()
        self.assertEqual(self.channels[3].messages, {innocent.id})

    async def test_observation_does_not_clean_any_message(self):
        self.repo.config['observe'] = True
        messages = [self.message(f'texto {number}') for number in range(20)]
        for message in messages:
            self.cog.enqueue(message)
        await self.drain()
        self.assertEqual(len(self.channels[3].messages), 20)
        self.cog.service.contain_spammer.assert_not_awaited()

    async def test_confirmed_flood_waits_for_containment_before_cleaning(self):
        gate = asyncio.Event()
        started = asyncio.Event()
        async def contain(*args):
            started.set()
            await gate.wait()
            return {'status': 'completed', 'removed': [], 'blocked': [], 'failed': []}
        self.cog.service.contain_spammer.side_effect = contain
        for number in range(7):
            self.cog.enqueue(self.message(f'início {number}'))
        await asyncio.wait_for(started.wait(), 5)
        for number in range(3000):
            self.cog.enqueue(self.message(f'rajada {number}'))
            if number % 25 == 0:
                await asyncio.sleep(0)
        self.assertEqual(self.cog.queue.qsize(), 0)
        await asyncio.wait_for(self.cog.cleaner.queue.join(), 5)
        self.assertEqual(len(self.channels[3].messages), 3007)
        self.member.timeout.assert_not_awaited()
        self.assertEqual(len(self.repo.records), 1)
        gate.set()
        await self.drain()
        await asyncio.wait_for(self.cog.cleaner.queue.join(), 5)
        self.assertFalse(self.channels[3].messages)
        self.member.timeout.assert_awaited_once()

    async def test_roles_then_timeout_then_bulk_cleanup(self):
        events = []
        async def contain(*args):
            events.append('roles')
            return {'status': 'completed', 'removed': [], 'blocked': [], 'failed': []}
        async def timeout(*args, **kwargs):
            events.append('timeout')
        original = self.channels[3].bulk_delete
        async def delete(messages, **kwargs):
            events.append('delete')
            await original(messages, **kwargs)
        self.cog.service.contain_spammer.side_effect = contain
        self.member.timeout.side_effect = timeout
        self.channels[3].delete_messages.side_effect = delete
        for number in range(7):
            self.cog.enqueue(self.message(f'rajada {number}'))
        await self.drain()
        self.assertEqual(events[:3], ['roles', 'timeout', 'delete'])
        self.assertFalse(self.channels[3].messages)

    async def test_different_gifs_do_not_bypass_spam_with_role_exception(self):
        self.author.roles = [NS(id=55)]
        self.repo.config['roles'] = [55]
        for number in range(4):
            message = self.message('')
            message.attachments = [NS(filename=f'reaction-{number}.gif', content_type='image/gif',
                url=f'https://cdn.discordapp.com/attachments/123/reaction-{number}.gif')]
            self.cog.enqueue(message)
        await self.drain()
        self.assertFalse(self.channels[3].messages)
        self.cog.service.contain_spammer.assert_awaited_once()
        self.member.timeout.assert_awaited_once()
        self.assertEqual(len(self.repo.records), 1)

    async def test_native_stickers_below_flood_limit_never_remove_roles_or_timeout(self):
        messages = []
        for number in range(4):
            message = self.message('')
            message.stickers = [NS(format=discord.StickerFormatType.gif,
                url=f'https://cdn.discordapp.com/stickers/{number}.gif')]
            messages.append(message)
            self.cog.enqueue(message)
        await self.drain()
        self.assertFalse(self.repo.records)
        self.cog.service.contain_spammer.assert_not_awaited()
        self.member.timeout.assert_not_awaited()
        self.assertTrue(all(message.id in self.channels[3].messages for message in messages))

    async def test_native_sticker_flood_still_triggers_message_flood_protection(self):
        for number in range(self.repo.config['flood_count']):
            message = self.message('')
            message.stickers = [NS(format=discord.StickerFormatType.apng)]
            self.cog.enqueue(message)
        await self.drain()
        self.cog.service.contain_spammer.assert_awaited_once()
        finding = next(iter(self.repo.records.values()))
        self.assertEqual((finding.category, finding.reason), ('spam', 'Flood de mensagens'))
        self.assertFalse(self.channels[3].messages)

    async def test_failed_containment_and_timeout_still_release_cleanup(self):
        self.cog.service.contain_spammer.side_effect = OSError('unavailable')
        self.member.timeout.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'hierarchy')
        for number in range(7):
            self.cog.enqueue(self.message(f'rajada {number}'))
        await self.drain()
        self.assertFalse(self.channels[3].messages)

    async def test_disabling_stops_fast_cleanup(self):
        for number in range(7):
            self.cog.enqueue(self.message(f'texto {number}'))
        await self.drain()
        self.repo.config['enabled'] = False
        message = self.message('mensagem após desativar')
        self.cog.enqueue(message)
        await self.drain()
        self.assertIn(message.id, self.channels[3].messages)

    async def test_queued_action_respects_new_observation_mode_and_releases_buffers(self):
        from automod.rules import Finding
        from protection.common.cleanup import DeferredCleanup
        message = self.message('spam já detectado')
        buffer = DeferredCleanup(self.cog.cleaner, message.channel.id, message.id)
        buffer.submit(message.channel, message.id)
        self.assertEqual(self.cog.cleaner.deferred_count, 1)
        active = self.repo.config.copy()
        self.repo.config['observe'] = True
        await self.cog.service.finish_action((message, active, Finding('spam', 'light', 'Flood de mensagens', spam=True), 1, 1, buffer))
        self.assertEqual(self.cog.cleaner.deferred_count, 0)
        self.assertTrue(buffer.ready)
        self.cog.service.contain_spammer.assert_not_awaited()
        self.member.timeout.assert_not_awaited()
        self.assertIn(message.id, self.channels[3].messages)

    async def test_maximum_flood_threshold_keeps_first_ids_during_slow_claim(self):
        self.repo.config.update(flood_count=100, repeat_count=30)
        original = self.repo.claim
        async def claim(*args):
            await asyncio.sleep(.01)
            return await original(*args)
        self.repo.claim = claim
        for number in range(150):
            self.cog.enqueue(self.message(f'única {number}'))
        await self.drain()
        self.assertFalse(self.channels[3].messages)


class CleanerTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_channel_does_not_take_both_cleaner_workers(self):
        cleaner = MessageCleaner(batch_delay=0)
        slow, other = Channel(3), Channel(4)
        entered, release = asyncio.Event(), asyncio.Event()
        async def delayed(messages, **kwargs):
            entered.set()
            await release.wait()
            await slow.bulk_delete(messages, **kwargs)
        slow.delete_messages.side_effect = delayed
        first_id = discord.utils.time_snowflake(discord.utils.utcnow()) + 1
        for number in range(150):
            cleaner.submit(slow, first_id + number)
        workers = [asyncio.create_task(cleaner.worker()) for _ in range(2)]
        try:
            await asyncio.wait_for(entered.wait(), 3)
            futures = [cleaner.submit(other, first_id + number) for number in (200, 201)]
            self.assertTrue(all(await asyncio.wait_for(asyncio.gather(*futures), 3)))
            self.assertFalse(release.is_set())
            release.set()
            await asyncio.wait_for(cleaner.queue.join(), 3)
        finally:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            cleaner.close()

    async def test_transient_bulk_failure_is_retried(self):
        cleaner = MessageCleaner()
        channel = Channel(3)
        ids = [discord.utils.time_snowflake(discord.utils.utcnow()) + number for number in (1, 2)]
        channel.delete_messages.side_effect = [discord.HTTPException(NS(status=503, reason='Unavailable'), 'temporary'), None]
        with patch('automod.cleanup.asyncio.sleep', new=AsyncMock()):
            result = await cleaner.delete_batch(channel, ids)
        self.assertTrue(all(result.values()))
        self.assertEqual(channel.delete_messages.await_count, 2)

    async def test_failed_bulk_falls_back_to_individual_deletion(self):
        cleaner = MessageCleaner()
        channel = Channel(3)
        ids = [discord.utils.time_snowflake(discord.utils.utcnow()) + number for number in (1, 2)]
        channel.delete_messages.side_effect = discord.HTTPException(NS(status=400, reason='Bad request'), 'stale batch')
        result = await cleaner.delete_batch(channel, ids)
        self.assertTrue(all(result.values()))
        self.assertEqual(channel.deleted, set(ids))

    async def test_forbidden_bulk_is_reported_as_failure(self):
        cleaner = MessageCleaner()
        channel = Channel(3)
        ids = [discord.utils.time_snowflake(discord.utils.utcnow()) + number for number in (1, 2)]
        channel.delete_messages.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'permissions')
        result = await cleaner.delete_batch(channel, ids)
        self.assertFalse(any(result.values()))
        self.assertFalse(channel.deleted)

    async def test_old_messages_are_deleted_individually(self):
        cleaner = MessageCleaner()
        channel = Channel(3)
        result = await cleaner.delete_batch(channel, [1, 2])
        self.assertTrue(all(result.values()))
        channel.delete_messages.assert_not_awaited()
        self.assertEqual(channel.deleted, {1, 2})

    async def test_already_deleted_message_is_success(self):
        cleaner = MessageCleaner()
        channel = NS(get_partial_message=Mock(return_value=NS(delete=AsyncMock(
            side_effect=discord.NotFound(NS(status=404, reason='Not found'), 'deleted')))))
        self.assertTrue(await cleaner.delete_one(channel, 1))

    async def test_deduplication_and_capacity_are_bounded(self):
        cleaner = MessageCleaner(capacity=2, batch_delay=0)
        channel = Channel(3)
        first = cleaner.submit(channel, 1)
        self.assertIs(first, cleaner.submit(channel, 1))
        second = cleaner.submit(channel, 2)
        with self.assertLogs('legacianna.protection.cleanup', level='WARNING'):
            overflow = cleaner.submit(channel, 3)
        self.assertFalse(await overflow)
        worker = asyncio.create_task(cleaner.worker())
        try:
            await asyncio.wait_for(cleaner.queue.join(), 3)
            self.assertTrue(await first)
            self.assertTrue(await second)
            self.assertTrue(await cleaner.submit(channel, 1))
            self.assertTrue(cleaner.queue.empty())
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
            cleaner.close()
