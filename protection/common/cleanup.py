"""Bounded message deletion independent of moderation penalties and log delivery."""
import asyncio
import logging
from collections import OrderedDict
from datetime import timedelta
from time import monotonic

import discord

log = logging.getLogger('legacianna.protection.cleanup')


class DeferredCleanup:
    def __init__(self, cleaner, channel_id, message_id):
        self.cleaner = cleaner
        self.current = (channel_id, message_id)
        self.pending = {}
        self.ready = False
        self.current_future = None

    def submit(self, channel, message_id):
        if self.ready:
            return self.cleaner.submit(channel, message_id)
        key = (channel.id, message_id)
        if key not in self.pending:
            if self.cleaner.deferred_count + len(self.cleaner.futures) >= self.cleaner.capacity:
                if monotonic() >= self.cleaner.next_overflow_notice:
                    log.warning('automod_deferred_cleanup_full channel=%s', channel.id)
                    self.cleaner.next_overflow_notice = monotonic() + 30
                return None
            self.pending[key] = channel
            self.cleaner.deferred_count += 1
        return None

    def release(self):
        if not self.ready:
            self.ready = True
            for key, channel in self.pending.items():
                self.cleaner.deferred_count = max(0, self.cleaner.deferred_count - 1)
                future = self.cleaner.submit(channel, key[1])
                if key == self.current:
                    self.current_future = future
            self.pending.clear()
        return self.current_future

    def cancel(self):
        if not self.ready:
            self.ready = True
            self.cleaner.deferred_count = max(0, self.cleaner.deferred_count - len(self.pending))
            self.pending.clear()


class MessageCleaner:
    def __init__(self, *, capacity=10000, batch_delay=.15):
        self.capacity = capacity
        self.deferred_count = 0
        self.batch_delay = batch_delay
        self.pending = OrderedDict()
        self.scheduled = set()
        self.futures = {}
        self.completed = OrderedDict()
        self.next_overflow_notice = 0
        self.queue = asyncio.Queue()
        self.locks = [asyncio.Lock() for _ in range(64)]

    def submit(self, channel, message_id):
        key = (channel.id, message_id)
        if key in self.futures:
            return self.futures[key]
        future = asyncio.get_running_loop().create_future()
        completed = self.completed.get(key)
        if completed and monotonic() - completed[0] < (180 if completed[1] else 3):
            future.set_result(completed[1])
            return future
        if len(self.futures) + self.deferred_count >= self.capacity:
            if monotonic() >= self.next_overflow_notice:
                log.warning('automod_cleanup_full channel=%s', channel.id)
                self.next_overflow_notice = monotonic() + 30
            future.set_result(False)
            return future
        self.futures[key] = future
        if channel.id not in self.pending:
            self.pending[channel.id] = (channel, OrderedDict())
        if channel.id not in self.scheduled:
            self.scheduled.add(channel.id)
            self.queue.put_nowait(channel.id)
        self.pending[channel.id][1][message_id] = future
        return future

    async def delete_one(self, channel, message_id):
        for attempt in range(3):
            try:
                await channel.get_partial_message(message_id).delete()
                return True
            except discord.NotFound:
                return True
            except discord.HTTPException as error:
                if error.status < 500 and error.status != 429:
                    break
                if attempt < 2:
                    await asyncio.sleep(.25 * 2**attempt)
        return False

    async def delete_batch(self, channel, message_ids):
        cutoff = discord.utils.time_snowflake(discord.utils.utcnow() - timedelta(days=14))
        recent = [message_id for message_id in message_ids if message_id > cutoff]
        old = [message_id for message_id in message_ids if message_id <= cutoff]
        results = {}
        if len(recent) > 1:
            for attempt in range(3):
                try:
                    await channel.delete_messages([discord.Object(id=message_id) for message_id in recent],
                        reason='Legacy AutoMod • limpeza de mensagens bloqueadas')
                    results.update((message_id, True) for message_id in recent)
                    break
                except discord.HTTPException as error:
                    if error.status == 403:
                        results.update((message_id, False) for message_id in recent)
                        break
                    if (error.status >= 500 or error.status == 429) and attempt < 2:
                        await asyncio.sleep(.25 * 2**attempt)
                        continue
                    # A disappearing channel, stale ID or failed bulk request must not
                    # prevent trying the remaining messages individually.
                    old.extend(recent)
                    break
        else:
            old.extend(recent)
        for message_id in old:
            results[message_id] = await self.delete_one(channel, message_id)
        return results

    async def worker(self):
        while True:
            channel_id = await self.queue.get()
            batch = {}
            try:
                await asyncio.sleep(self.batch_delay)
                async with self.locks[channel_id % len(self.locks)]:
                    channel, pending = self.pending.pop(channel_id)
                    for _ in range(min(100, len(pending))):
                        message_id, future = pending.popitem(last=False)
                        batch[message_id] = future
                    if pending:
                        self.pending[channel_id] = (channel, pending)
                    results = await self.delete_batch(channel, list(batch))
                    for message_id, future in batch.items():
                        if not future.done():
                            future.set_result(results.get(message_id, False))
                        self.futures.pop((channel_id, message_id), None)
                        self.completed[(channel_id, message_id)] = (monotonic(), results.get(message_id, False))
                        self.completed.move_to_end((channel_id, message_id))
                    while len(self.completed) > 20000:
                        self.completed.popitem(last=False)
                    failed = sum(not result for result in results.values())
                    if failed:
                        log.warning('automod_cleanup_partial channel=%s failed=%s', channel_id, failed)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning('automod_cleanup_failed channel=%s type=%s', channel_id, type(error).__name__)
                for message_id, future in batch.items():
                    if not future.done():
                        future.set_result(False)
                    self.futures.pop((channel_id, message_id), None)
            finally:
                if channel_id in self.pending:
                    self.queue.put_nowait(channel_id)
                else:
                    self.scheduled.discard(channel_id)
                self.queue.task_done()

    def close(self):
        for future in self.futures.values():
            if not future.done():
                future.set_result(False)
        self.pending.clear()
        self.scheduled.clear()
        self.futures.clear()
        self.completed.clear()
        self.deferred_count = 0
