"""Run against a local test database using MODERATION_TEST_DSN."""
import asyncio
import os
import unittest
import uuid
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import asyncpg
import discord

import database
from moderation.repository import ModerationRepository


@unittest.skipUnless(os.getenv('MODERATION_TEST_DSN'), 'MODERATION_TEST_DSN não configurado')
class PostgresTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.schema = 'mod_test_' + uuid.uuid4().hex
        self.connection = await asyncpg.connect(os.environ['MODERATION_TEST_DSN'])
        await self.connection.execute(f'CREATE SCHEMA {self.schema}')
        path = Path(__file__).resolve().parent.parent / 'migrations' / '013_manual_moderation.sql'
        await self.connection.execute(path.read_text(encoding='utf-8').replace('public.', self.schema + '.'))
        self.pool = await asyncpg.create_pool(os.environ['MODERATION_TEST_DSN'], min_size=1, max_size=5,
            server_settings={'search_path': self.schema})
        self.patch = patch.object(database, 'pool', self.pool)
        self.patch.start()
        self.repo = ModerationRepository()

    async def asyncTearDown(self):
        self.patch.stop()
        await self.pool.close()
        await self.connection.execute(f'DROP SCHEMA {self.schema} CASCADE')
        await self.connection.close()

    async def claim(self, request_id='interaction:1', guild_id=1):
        return await self.repo.claim(guild_id, request_id, 2, 3, 'timeout', 'Motivo comprovado',
            deadline=discord.utils.utcnow() + timedelta(hours=1), source={'content': 'Mensagem original'})

    async def test_concurrent_duplicate_interaction_creates_one_case(self):
        results = await asyncio.gather(*(self.claim() for _ in range(12)))
        self.assertEqual(sum(case is not None for case in results), 1)
        self.assertEqual(await self.pool.fetchval('SELECT count(*) FROM moderation_cases'), 1)

    async def test_case_logs_evidence_and_expiry_are_persisted(self):
        case = await self.claim()
        evidence = [{'filename': 'print.png', 'message_url': 'https://discord.com/channels/1/5/10'}]
        await self.repo.set_log(case['id'], 5, 10, evidence)
        deadline = discord.utils.utcnow() + timedelta(days=2)
        await self.repo.finish(case['id'], 'preserved', deadline=deadline)
        result = await self.repo.get(1, case['id'])
        self.assertEqual((result['status'], result['log_message_id']), ('preserved', 10))
        self.assertEqual(result['evidence'], evidence)
        self.assertEqual(result['source']['content'], 'Mensagem original')
        self.assertEqual(result['deadline'], deadline)
        self.assertIsNone(await self.repo.get(2, case['id']))

    async def test_concurrent_proof_append_keeps_all_and_deduplicates_interactions(self):
        case = await self.claim()
        async def add(request):
            return await self.repo.add_evidence(1, case['id'], [{'request_id': request, 'filename': request}], request)
        results = await asyncio.gather(add('proof:1'), add('proof:1'), add('proof:2'))
        self.assertEqual(sum(results), 2)
        self.assertEqual(len((await self.repo.get(1, case['id']))['evidence']), 2)

    async def test_old_pending_cases_are_marked_uncertain_without_reapplying(self):
        case = await self.claim()
        await self.pool.execute("UPDATE moderation_cases SET updated_at=now()-interval '6 minutes'")
        pending = await self.repo.pending_logs()
        self.assertEqual(pending[0]['status'], 'uncertain')
        await self.repo.synced(case['id'])
        self.assertEqual(await self.repo.pending_logs(), [])

    async def test_settings_and_histories_are_guild_scoped(self):
        await self.repo.update(1, {'ban_roles': [10], 'log_channel_id': 5})
        await self.repo.update(1, {'mute_users': [2]})
        settings = await self.repo.settings(1)
        self.assertEqual((settings['ban_roles'], settings['mute_users']), ([10], [2]))
        self.assertEqual((await self.repo.settings(2))['ban_roles'], [])
        await self.claim()
        self.assertEqual(len(await self.repo.history(1, 3)), 1)
        self.assertEqual(await self.repo.history(2, 3), [])
