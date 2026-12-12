"""Optional PostgreSQL integration tests. Set XP_TEST_DSN to a local test database."""
import asyncio
import copy
import os
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

import asyncpg

import database
from levels.repository import LevelRepository
from levels.rules import DEFAULTS, fingerprint


@unittest.skipUnless(os.getenv('XP_TEST_DSN'), 'XP_TEST_DSN não configurado')
class PostgresTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.schema = 'xp_test_' + uuid.uuid4().hex
        self.connection = await asyncpg.connect(os.environ['XP_TEST_DSN'])
        await self.connection.execute(f'CREATE SCHEMA {self.schema}')
        root = Path(__file__).resolve().parent.parent
        for name in ('004_automod.sql', '012_levels.sql'):
            sql = (root / 'migrations' / name).read_text(encoding='utf-8').replace('public.', self.schema + '.')
            await self.connection.execute(sql)
        self.pool = await asyncpg.create_pool(os.environ['XP_TEST_DSN'], min_size=1, max_size=5,
            server_settings={'search_path': self.schema})
        self.patch = patch.object(database, 'pool', self.pool)
        self.patch.start()
        self.repo = LevelRepository()
        self.settings = {**copy.deepcopy(DEFAULTS), 'enabled': True}

    async def asyncTearDown(self):
        self.patch.stop()
        await self.pool.close()
        await self.connection.execute(f'DROP SCHEMA {self.schema} CASCADE')
        await self.connection.close()

    def message(self, message_id=100, user_id=2):
        return NS(id=message_id, author=NS(id=user_id), guild=NS(id=1))

    async def award(self, message_id=100, text='Olá pessoal', amount=20, user_id=2):
        return await self.repo.award_message(self.message(message_id, user_id), amount, fingerprint(text), self.settings)

    async def row(self, user_id=2):
        return dict(await self.pool.fetchrow('SELECT * FROM xp_members WHERE guild_id=1 AND user_id=$1', user_id))

    async def test_concurrent_gateway_delivery_awards_only_once(self):
        results = await asyncio.gather(*(self.award() for _ in range(12)))
        self.assertEqual(sum(result is not None for result in results), 1)
        row = await self.row()
        self.assertEqual((row['total_xp'], row['message_xp'], row['valid_messages']), (20, 20, 1))

    async def test_cooldown_duplicate_content_and_separate_members(self):
        await self.award()
        self.assertIsNone(await self.award(101, 'Outra mensagem'))
        await self.pool.execute("UPDATE xp_members SET last_message_at=now()-interval '61 seconds'")
        self.assertIsNone(await self.award(102, '  OLÁ   PESSOAL '))
        self.assertIsNotNone(await self.award(103, 'Outra mensagem'))
        self.assertIsNotNone(await self.award(104, user_id=3))
        self.assertEqual((await self.row())['total_xp'], 40)

    async def test_spam_incident_blocks_award(self):
        await self.pool.execute("INSERT INTO automod_incidents(guild_id,user_id,channel_id,message_id,category,severity,reason,source,observed) "
            "VALUES(1,2,3,100,'spam','light','Flood','rules',true)")
        self.assertIsNone(await self.award())
        self.assertEqual((await self.row())['total_xp'], 0)

    async def test_rejection_before_after_and_concurrent_with_grant_is_idempotent(self):
        await self.repo.reject_message(1, 100, self.settings)
        self.assertIsNone(await self.award())
        await self.award(101)
        await asyncio.gather(*(self.repo.reject_message(1, 101, self.settings) for _ in range(5)))
        row = await self.row()
        self.assertEqual((row['total_xp'], row['message_xp'], row['valid_messages']), (0, 0, 0))
        await self.pool.execute('UPDATE xp_members SET last_message_at=NULL')
        await asyncio.gather(self.award(102, 'novo texto'), self.repo.reject_message(1, 102, self.settings))
        self.assertEqual((await self.row())['total_xp'], 0)

    async def test_voice_seconds_surplus_and_retried_events(self):
        for event, seconds in (('session1:1', 30), ('session1:1', 30), ('session1:2', 30), ('session2:1', 45)):
            await self.repo.award_voice(1, 2, event, seconds, 1, self.settings)
        row = await self.row()
        self.assertEqual((row['total_xp'], row['voice_xp'], row['voice_seconds']), (10, 10, 105))
        await self.repo.award_voice(1, 2, 'session2:2', 15, 2, self.settings)
        self.assertEqual((await self.row())['voice_xp'], 30)

    async def test_concurrent_voice_and_message_awards_preserve_both_sources(self):
        await asyncio.gather(self.award(), self.repo.award_voice(1, 2, 'voice1', 60, 1, self.settings))
        row = await self.row()
        self.assertEqual((row['total_xp'], row['message_xp'], row['voice_xp']), (30, 20, 10))

    async def test_admin_adjustments_reset_and_interaction_deduplication(self):
        await self.award()
        await self.repo.adjust(1, 2, 'add', 100, 'interaction1', self.settings)
        self.assertIsNone(await self.repo.adjust(1, 2, 'add', 100, 'interaction1', self.settings))
        self.assertEqual((await self.row())['total_xp'], 120)
        await self.repo.adjust(1, 2, 'remove', 999, 'interaction2', self.settings)
        self.assertEqual((await self.row())['total_xp'], 0)
        await self.repo.adjust(1, 2, 'set', 175, 'interaction3', self.settings)
        self.assertEqual((await self.row())['level'], 1)
        await self.repo.record_reward(1, 2, 15, 1)
        await self.repo.adjust(1, 2, 'reset', 0, 'interaction4', self.settings)
        await self.repo.reject_message(1, 100, self.settings)
        row = await self.row()
        self.assertEqual((row['total_xp'], row['level'], row['message_xp'], row['valid_messages']), (0, 0, 0, 0))
        self.assertEqual(await self.repo.rewards(1, 2), set())

    async def test_settings_and_curve_changes_update_persisted_levels(self):
        await self.repo.update(1, {'enabled': True})
        self.assertTrue((await self.repo.settings(1))['enabled'])
        await self.repo.adjust(1, 2, 'set', 175, 'interaction1', self.settings)
        await self.repo.update(1, {'curve_base': 200})
        self.assertEqual((await self.row())['level'], 0)
        self.assertEqual((await self.repo.settings(1))['curve_base'], 200)

    async def test_ranking_ties_pagination_and_guild_isolation(self):
        for user_id in range(2, 14):
            await self.repo.adjust(1, user_id, 'set', 100, str(user_id), self.settings)
        self.assertEqual((await self.repo.profile(1, 2))['rank'], 1)
        self.assertEqual((await self.repo.profile(1, 13))['rank'], 12)
        self.assertEqual(len(await self.repo.ranking(1, 0)), 11)
        self.assertEqual(len(await self.repo.ranking(1, 1)), 2)
        self.assertIsNone((await self.repo.profile(2, 2))['rank'])
        self.assertEqual(await self.repo.ranking(2, 0), [])

    async def test_failed_write_rolls_back_member_and_event(self):
        with self.assertRaises(asyncpg.DataError):
            await self.award(amount=2**63)
        self.assertEqual(await self.pool.fetchval('SELECT count(*) FROM xp_members'), 0)
        self.assertEqual(await self.pool.fetchval('SELECT count(*) FROM xp_events'), 0)
