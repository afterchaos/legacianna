import copy
import unittest
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from cogs.moderation import ConfigView, Moderation, save_settings
from moderation.evidence import MAX_FILE_BYTES, collect
from moderation.rules import DEFAULTS, authorized, duration, target_allowed, validate
from moderation.service import ModerationService
from security.policy import SecurityError


class RulesTests(unittest.TestCase):
    def setUp(self):
        self.patch = patch('config.SECURITY_OWNER_IDS', [])
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def test_ban_and_timeout_permissions_are_independent(self):
        guild, actor = NS(owner_id=9), NS(id=2, roles=[NS(id=10)])
        settings = {**DEFAULTS, 'ban_roles': [10], 'mute_users': [3]}
        self.assertTrue(authorized(guild, actor, 'ban', settings))
        self.assertTrue(authorized(guild, actor, 'unban', settings))
        self.assertFalse(authorized(guild, actor, 'timeout', settings))
        actor.id = 3
        self.assertTrue(authorized(guild, actor, 'untimeout', settings))
        actor.id = 9
        self.assertTrue(authorized(guild, actor, 'timeout', DEFAULTS))

    def test_duration_limits_and_formats(self):
        for value, minutes in (('10m', 10), (' 2H ', 120), ('28d', 40320)):
            self.assertEqual(duration(value), timedelta(minutes=minutes))
        for value in ('0m', '-1h', '29d', '1s', '1.5h', '1000000h', '2h30m', '9' * 5000):
            with self.subTest(value=value[:20]), self.assertRaises(SecurityError):
                duration(value)

    def test_settings_reject_wrong_types_and_unknown_fields(self):
        for changes in ({'require_evidence': 1}, {'ban_roles': ['10']}, {'log_channel_id': -1}, {'timeout_removal_channel_id': -1}, {'unknown': True}):
            with self.subTest(changes=changes), self.assertRaises(SecurityError):
                validate(changes)
        self.assertEqual(validate({'ban_users': [2], 'mute_roles': []}), {'ban_users': [2], 'mute_roles': []})

    def test_hierarchy_protects_owner_self_bot_and_equal_roles(self):
        guild = NS(owner_id=9)
        actor = NS(id=2, top_role=50)
        me = NS(id=99, top_role=100, guild_permissions=discord.Permissions.all())
        target = NS(id=3, top_role=1, bot=False, guild_permissions=discord.Permissions.none())
        target_allowed(guild, actor, target, me, 'timeout')
        for changes in ({'id': 9}, {'id': 2}, {'id': 99}, {'top_role': 50}, {'top_role': 100},
            {'guild_permissions': discord.Permissions(administrator=True)}):
            value = NS(**{**vars(target), **changes})
            with self.subTest(changes=changes), self.assertRaises(SecurityError):
                target_allowed(guild, actor, value, me, 'timeout')


class EvidenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_evidence_is_reuploaded_from_bytes_and_large_files_are_rejected(self):
        guild = NS(filesize_limit=MAX_FILE_BYTES)
        item = NS(size=3, filename='print.png', content_type='image/png', read=AsyncMock(return_value=b'png'))
        files, metadata, source = await collect(guild, NS(), [item])
        self.assertEqual(files[0].fp.read(), b'png')
        self.assertEqual(metadata[0]['filename'], 'print.png')
        self.assertEqual(source, {})
        item.size = MAX_FILE_BYTES + 1
        with self.assertRaises(SecurityError):
            await collect(guild, NS(), [item])

    async def test_source_message_requires_same_guild_and_actor_read_access(self):
        channel = NS(permissions_for=Mock(return_value=NS(view_channel=False, read_message_history=True)), fetch_message=AsyncMock())
        guild = NS(id=1, me=NS(), get_channel_or_thread=Mock(return_value=channel))
        for url in ('https://evil.test/1', 'https://discord.com/channels/2/3/4', 'https://discord.com/channels/1/3/4'):
            with self.assertRaises(SecurityError):
                await collect(guild, NS(), [], url)
        channel.fetch_message.assert_not_awaited()

    async def test_source_content_and_attachments_are_preserved(self):
        message = NS(id=4, author=NS(id=7), content='conteúdo da prova', jump_url='https://discord.com/channels/1/3/4', stickers=[], attachments=[])
        channel = NS(id=3, permissions_for=Mock(return_value=NS(view_channel=True, read_message_history=True)), fetch_message=AsyncMock(return_value=message))
        guild = NS(id=1, me=NS(), get_channel_or_thread=Mock(return_value=channel))
        files, _, source = await collect(guild, NS(), [], message.jump_url)
        self.assertFalse(files)
        self.assertEqual((source['content'], source['author_id']), ('conteúdo da prova', 7))


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        patch('config.SECURITY_OWNER_IDS', []).start()
        patch('database.pool', None).start()
        patch('moderation.service.private_log_channel', return_value=True).start()
        self.addCleanup(patch.stopall)
        self.settings = {**copy.deepcopy(DEFAULTS), 'log_channel_id': 5, 'ban_roles': [10], 'mute_roles': [10]}
        self.actor = NS(id=2, roles=[NS(id=10)], top_role=50)
        self.target = NS(id=3, top_role=1, bot=False, guild_permissions=discord.Permissions.none(),
            timed_out_until=None, timeout=AsyncMock(), send=AsyncMock(), is_timed_out=Mock(return_value=True))
        self.me = NS(id=99, top_role=100, guild_permissions=discord.Permissions.all())
        self.proof_log = NS(id=100, jump_url='https://discord.com/channels/1/5/100', edit=AsyncMock())
        self.channel = NS(id=5, send=AsyncMock(return_value=self.proof_log),
            get_partial_message=Mock(return_value=self.proof_log), permissions_for=Mock(return_value=NS(attach_files=True)))
        self.guild = NS(id=1, owner_id=9, name='Legacy', me=self.me, filesize_limit=MAX_FILE_BYTES, get_channel=Mock(return_value=self.channel),
            fetch_member=AsyncMock(side_effect=lambda user_id: {2: self.actor, 3: self.target, 99: self.me}[user_id]),
            ban=AsyncMock(), unban=AsyncMock(), fetch_ban=AsyncMock(return_value=NS(user=self.target)))
        self.case = dict(id=1, guild_id=1, request_id='interaction:10', actor_id=2, target_id=3, action='timeout', reason='Infração comprovada',
            status='pending', created_at=discord.utils.utcnow(), deadline=None, source={}, evidence=[], error=None)
        self.repo = NS(settings=AsyncMock(side_effect=lambda *args, **kwargs: copy.deepcopy(self.settings)),
            claim=AsyncMock(side_effect=lambda *args, **kwargs: {**self.case, 'action': args[4], 'source': kwargs.get('source', {}), 'deadline': kwargs.get('deadline')}),
            set_log=AsyncMock(), finish=AsyncMock(), synced=AsyncMock(), get=AsyncMock(return_value=self.case), add_evidence=AsyncMock())
        self.bot = NS(user=NS(id=99))
        self.service = ModerationService(self.bot, self.repo)
        self.proof = NS(size=3, filename='print.png', content_type='image/png', read=AsyncMock(return_value=b'png'))
        async def set_log(case_id, channel_id, message_id, evidence):
            self.case.update(log_channel_id=channel_id, log_message_id=message_id, evidence=evidence)
        async def finish(case_id, status, error=None, **kwargs):
            self.case.update(status=status, error=error, **kwargs)
        self.repo.set_log.side_effect = set_log
        self.repo.finish.side_effect = finish

    async def execute(self, action='timeout', proofs=True):
        return await self.service.execute(self.guild, 2, 3, action, 'Infração comprovada', 'interaction:10',
            [self.proof] if proofs else [], delta=timedelta(minutes=10) if action == 'timeout' else None)

    async def test_timeout_uploads_evidence_before_punishment_and_records_ids(self):
        order = []
        async def send(**kwargs):
            order.append('photos' if 'files' in kwargs else 'embed')
            return self.proof_log
        async def timeout(*args, **kwargs):
            order.append('timeout')
        self.channel.send.side_effect = send
        self.target.timeout.side_effect = timeout
        case = await self.execute()
        self.assertEqual(order, ['embed', 'photos', 'timeout'])
        self.assertEqual(case['status'], 'applied')
        stored = self.repo.set_log.await_args.args[3][0]
        self.assertEqual((stored['filename'], stored['message_url'], stored['added_by']), ('print.png', self.proof_log.jump_url, 2))
        self.repo.synced.assert_awaited_once_with(1)
        self.assertIsNotNone(self.target.timeout.await_args.args[0])
        sent = self.channel.send.await_args_list
        self.assertEqual(sent[0].kwargs['embed'].title, 'Caso #1 • Timeout')
        self.assertNotIn('files', sent[0].kwargs)
        self.assertEqual(sent[1].kwargs['files'][0].filename, 'prova-1.png')
        self.assertNotIn('embed', sent[1].kwargs)
        self.assertNotIn('embeds', sent[1].kwargs)
        self.assertIsNone(self.proof_log.edit.await_args.kwargs['embed'].image.url)

    async def test_photo_upload_failure_blocks_punishment_and_keeps_case_log(self):
        self.channel.send.side_effect = [self.proof_log, OSError('Falha ao enviar foto')]
        with self.assertRaises(SecurityError):
            await self.execute()
        self.target.timeout.assert_not_awaited()
        self.assertEqual(self.case['status'], 'failed')
        self.assertEqual(self.case['log_message_id'], self.proof_log.id)

    async def test_missing_proof_does_not_claim_or_punish(self):
        with self.assertRaises(SecurityError):
            await self.execute(proofs=False)
        self.repo.claim.assert_not_awaited()
        self.target.timeout.assert_not_awaited()

    async def test_upload_failure_never_applies_ban(self):
        self.channel.send.side_effect = OSError('upload failed')
        with self.assertRaises(SecurityError):
            await self.execute('ban')
        self.guild.ban.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'failed')

    async def test_duplicate_request_never_reapplies_action(self):
        self.repo.claim.return_value = None
        self.repo.claim.side_effect = None
        with self.assertRaises(SecurityError):
            await self.execute()
        self.channel.send.assert_not_awaited()
        self.target.timeout.assert_not_awaited()

    async def test_longer_existing_timeout_is_preserved(self):
        self.target.timed_out_until = discord.utils.utcnow() + timedelta(days=1)
        case = await self.execute()
        self.target.timeout.assert_not_awaited()
        self.assertEqual(case['status'], 'preserved')
        self.assertEqual(self.repo.finish.await_args.kwargs['deadline'], self.target.timed_out_until)

    async def test_permission_revoked_during_upload_blocks_punishment(self):
        async def send(**kwargs):
            self.actor.roles = []
            return self.proof_log
        self.channel.send.side_effect = send
        case = await self.execute('ban')
        self.assertEqual(case['status'], 'failed')
        self.guild.ban.assert_not_awaited()

    async def test_server_error_is_uncertain_and_is_not_retried(self):
        self.target.timeout.side_effect = discord.HTTPException(NS(status=503, reason='Unavailable'), 'Indisponível')
        case = await self.execute()
        self.assertEqual(case['status'], 'uncertain')
        self.target.timeout.assert_awaited_once()

    async def test_unban_and_unmute_record_reversal_without_requiring_new_evidence(self):
        self.assertEqual((await self.execute('unban', proofs=False))['status'], 'applied')
        self.guild.unban.assert_awaited_once()
        self.assertEqual((await self.execute('untimeout', proofs=False))['status'], 'applied')
        self.target.timeout.assert_awaited_once()
        self.assertIsNone(self.target.timeout.await_args.args[0])

    async def test_timeout_removal_has_its_own_channel_and_proofs_stay_in_archive(self):
        removals = NS(id=6, send=AsyncMock(return_value=NS(id=101, jump_url='https://discord.com/channels/1/6/101')),
            get_partial_message=Mock(return_value=self.proof_log), permissions_for=Mock(return_value=NS(attach_files=False)))
        self.settings['timeout_removal_channel_id'] = 6
        self.guild.get_channel.side_effect = lambda channel_id: removals if channel_id == 6 else self.channel
        case = await self.execute('untimeout', proofs=False)
        self.assertEqual(case['log_channel_id'], 6)
        removals.send.assert_awaited_once()
        self.channel.send.assert_not_awaited()
        await self.service.add_proofs(self.guild, 2, 1, 'proof:2', [self.proof])
        self.assertEqual(self.channel.send.await_count, 2)
        self.assertEqual(removals.send.await_count, 1)

    async def test_native_timeout_removal_log_uses_the_separate_destination(self):
        self.settings['timeout_removal_channel_id'] = 6
        removals = NS(id=6, send=AsyncMock(return_value=self.proof_log), permissions_for=Mock(return_value=NS(attach_files=False)))
        self.guild.get_channel.side_effect = lambda channel_id: removals if channel_id == 6 else self.channel
        case = {**self.case, 'action': 'untimeout', 'status': 'applied'}
        self.repo.get.return_value = case
        await self.service.sync_log(self.guild, case)
        removals.send.assert_awaited_once()
        self.channel.send.assert_not_awaited()

    async def test_private_log_channel_is_required(self):
        with patch('moderation.service.private_log_channel', return_value=False), self.assertRaises(SecurityError):
            await self.execute('ban')
        self.guild.ban.assert_not_awaited()

    async def test_new_proof_requires_permission_for_the_case_action(self):
        self.settings['mute_roles'] = []
        with self.assertRaises(SecurityError):
            await self.service.add_proofs(self.guild, 2, 1, 'proof:2', [self.proof])
        self.proof.read.assert_not_awaited()

    async def test_additional_proofs_are_uploaded_and_linked_to_the_existing_case(self):
        self.case['status'] = 'applied'
        async def append(guild_id, case_id, evidence, request_id):
            self.case['evidence'].extend(evidence)
            return True
        self.repo.add_evidence.side_effect = append
        await self.service.add_proofs(self.guild, 2, 1, 'proof:2', [self.proof])
        self.proof.read.assert_awaited_once()
        self.assertEqual(self.case['evidence'][0]['request_id'], 'proof:2')
        self.assertEqual(self.case['evidence'][0]['message_url'], self.proof_log.jump_url)
        self.assertEqual(self.case['evidence'][0]['added_by'], 2)
        sent = self.channel.send.await_args_list
        self.assertIn('embed', sent[0].kwargs)
        self.assertIn('files', sent[1].kwargs)
        self.assertNotIn('embed', sent[1].kwargs)
        self.assertNotIn('embeds', sent[1].kwargs)
        self.guild.ban.assert_not_awaited()
        self.target.timeout.assert_not_awaited()

    async def test_pending_case_cannot_have_its_initial_proofs_overwritten(self):
        with self.assertRaises(SecurityError):
            await self.service.add_proofs(self.guild, 2, 1, 'proof:2', [self.proof])
        self.proof.read.assert_not_awaited()

    async def test_log_edit_failure_does_not_repeat_punishment(self):
        self.proof_log.edit.side_effect = OSError('Discord indisponível')
        with self.assertLogs('legacianna.moderation', level='ERROR'):
            case = await self.execute()
        self.assertEqual(case['status'], 'applied')
        self.target.timeout.assert_awaited_once()
        self.repo.synced.assert_not_awaited()

    async def test_external_audit_is_registered_but_own_case_is_not_duplicated(self):
        entry = NS(id=7, guild=self.guild, action=discord.AuditLogAction.ban, target=self.target,
            user_id=2, reason='Motivo na auditoria', before=NS(), after=NS())
        await self.service.audit(entry)
        self.assertEqual(self.repo.claim.await_args.args[1], 'audit:7')
        self.repo.claim.reset_mock()
        entry.user_id, entry.reason = 99, 'Legacianna Mod #1 • responsável 2'
        await self.service.audit(entry)
        self.repo.claim.assert_not_awaited()

    async def test_external_timeout_and_removal_are_detected(self):
        entry = NS(id=8, guild=self.guild, action=discord.AuditLogAction.member_update, target=self.target,
            user_id=2, reason=None, before=NS(timed_out_until=None), after=NS(timed_out_until=discord.utils.utcnow() + timedelta(hours=1)))
        await self.service.audit(entry)
        self.assertEqual(self.repo.claim.await_args.args[4], 'timeout')
        entry.before, entry.after = entry.after, entry.before
        await self.service.audit(entry)
        self.assertEqual(self.repo.claim.await_args.args[4], 'untimeout')


class CommandTests(unittest.IsolatedAsyncioTestCase):
    async def test_commands_and_configuration_panel_ownership(self):
        cog = Moderation(NS())
        self.assertEqual({command.name for command in cog.__cog_app_commands__},
            {'banir', 'desbanir', 'mutar', 'moderacao'})
        self.assertEqual({command.qualified_name for command in cog.moderation.commands},
            {'moderacao desmutar', 'moderacao provas', 'moderacao caso', 'moderacao historico', 'moderacao configurar'})
        self.assertTrue(all(command.guild_only for command in cog.__cog_app_commands__))
        view = ConfigView(cog, 9)
        self.assertEqual(len(view.children), 5)
        self.assertEqual({child.key for child in view.children if hasattr(child, 'key')}, {'log_channel_id', 'timeout_removal_channel_id'})
        with patch('cogs.moderation.respond', AsyncMock()), patch('config.SECURITY_OWNER_IDS', []):
            self.assertFalse(await view.interaction_check(NS(user=NS(id=2), guild=NS(owner_id=9))))
            self.assertTrue(await view.interaction_check(NS(user=NS(id=9), guild=NS(owner_id=9))))

    async def test_removal_destination_must_differ_from_evidence_archive(self):
        cog = Moderation(NS())
        cog.repo.settings = AsyncMock(return_value=copy.deepcopy(DEFAULTS))
        cog.repo.update = AsyncMock()
        cog.service.log_channel = Mock()
        interaction = NS(guild=NS(id=1, owner_id=9), user=NS(id=9))
        with self.assertRaises(SecurityError):
            await save_settings(cog, interaction, {'log_channel_id': 5, 'timeout_removal_channel_id': 5})
        cog.repo.update.assert_not_awaited()
