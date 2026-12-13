import asyncio
import copy
import io
import json
import socket
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord
from PIL import Image

from automod.rules import DEFAULTS as TEXT_DEFAULTS
from cogs.media import Media, authorize
from media_moderation.files import Media as MediaFile, PublicResolver, Unverifiable, collect, detect, download, image_frames, url_host
from media_moderation.provider import OpenAIModeration, parse_response, MAPPING
from media_moderation.rules import DEFAULTS, Result, permitted, validate
from media_moderation.service import MediaService
from media_moderation.worker_client import extract
from scripts import media_worker


def image_bytes(format='PNG', color='blue'):
    out = io.BytesIO()
    Image.new('RGB', (32, 32), color).save(out, format)
    return out.getvalue()


def model_response(category=None, score=.99):
    scores = {key: 0.0 for key in MAPPING}
    if category:
        scores[category] = score
    return dict(model='omni-moderation-version-test', results=[dict(category_scores=scores,
        categories={key: key == category for key in scores},
        category_applied_input_types={key: ['image'] for key in scores})])


class Context:
    def __init__(self, value):
        self.value = value

    async def __aenter__(self):
        return self.value

    async def __aexit__(self, *args):
        pass


def mock_session(body, status=200, length=None):
    async def chunks(_):
        # Deliberately fragment JSON and downloads across network chunks.
        for start in range(0, len(body), 11):
            yield body[start:start + 11]
    response = NS(status=status, headers={}, content_length=length, content=NS(iter_chunked=chunks))
    session = NS(post=Mock(return_value=Context(response)), get=Mock(return_value=Context(response)))
    return session, patch('aiohttp.ClientSession', return_value=Context(session))


class RulesTests(unittest.TestCase):
    def test_disabled_observation_defaults_and_valid_configuration(self):
        self.assertFalse(DEFAULTS['enabled'])
        self.assertTrue(DEFAULTS['observe'])
        validate(copy.deepcopy(DEFAULTS))

    def test_invalid_limits_and_unknown_fields(self):
        for changes in ({'frames': 1}, {'max_bytes': 999999999}, {'threshold': float('nan')},
                {'enabled': 1}, {'permissions': {'image': {}}}, {'ban': True}, {'domains': ['https://host']}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate(changes)

    def test_permission_scopes_and_trust(self):
        settings = copy.deepcopy(DEFAULTS)
        message = NS(author=NS(id=2, roles=[NS(id=4)]), channel=NS(id=3, category_id=5))
        self.assertFalse(permitted(message, 'image', settings))
        for key, values in [('users', [2]), ('roles', [4]), ('channels', [3]), ('categories', [5]), ('trust_level', 2)]:
            with self.subTest(key=key):
                configured = copy.deepcopy(settings)
                configured['permissions']['image'][key] = values
                self.assertTrue(permitted(message, 'image', configured, trust=2))
                self.assertFalse(permitted(message, 'video', configured, trust=2))

    def test_internal_urls_credentials_and_non_https_rejected(self):
        for url in ('http://cdn.discordapp.com/a.png', 'https://cdn.discordapp.com.evil.test/a.png',
                'https://user:pass@cdn.discordapp.com/a.png', 'https://cdn.discordapp.com:80/a.png',
                'https://127.0.0.1/a.png', 'https://169.254.169.254/a.png', 'https://[::1]/a.png'):
            with self.subTest(url=url), self.assertRaises(Unverifiable):
                url_host(url, ['cdn.discordapp.com', '127.0.0.1', '169.254.169.254', '::1'])

    def test_file_signatures_override_extensions(self):
        self.assertEqual(detect(image_bytes()), 'image')
        self.assertEqual(detect(b'MZ' + bytes(20)), 'dangerous')
        self.assertEqual(detect(b'PK\x03\x04'), 'archive')
        self.assertEqual(detect(b'\0\0\0\x18ftypmp42'), 'video')
        self.assertEqual(detect(b'broken image'), 'unknown')

    def test_gif_samples_later_frames_and_enforces_duration(self):
        frames = [Image.new('RGB', (16, 16), color) for color in ('red', 'blue', 'green', 'yellow')]
        out = io.BytesIO()
        frames[0].save(out, 'GIF', save_all=True, append_images=frames[1:], duration=500, loop=0)
        samples, animated = image_frames(out.getvalue(), DEFAULTS)
        self.assertTrue(animated)
        self.assertEqual(len(samples), 4)
        self.assertNotEqual(samples[0], samples[-1])
        with self.assertRaises(Unverifiable):
            image_frames(out.getvalue(), {**DEFAULTS, 'max_seconds': 1})

    def test_corrupt_and_oversized_images(self):
        for content, settings in [(b'broken', DEFAULTS), (image_bytes(), {**DEFAULTS, 'max_pixels': 100})]:
            with self.assertRaises(Unverifiable):
                image_frames(content, settings)

    def test_native_stickers_are_ignored_while_uploads_and_links_are_collected(self):
        url = 'https://cdn.discordapp.com/a.png'
        message = NS(content='https://allowed.example/b.mp4 https://[',
            attachments=[NS(url=url, filename='a.png', size=10)],
            stickers=[NS(url='https://cdn.discordapp.com/stickers/1.png')],
            embeds=[discord.Embed.from_dict({'image': {'url': url}})])
        items = collect(message)
        self.assertEqual(len(items), 2)
        self.assertEqual(next(x for x in items if x.url == url).kind, 'image')

    def test_model_does_not_punish_roblox_weapon_or_plain_violence(self):
        data = model_response()
        data['results'][0]['categories']['violence'] = True
        data['results'][0]['category_scores']['violence'] = .999
        result = parse_response(data, DEFAULTS)
        self.assertTrue(result.review)
        self.assertEqual(result.category, 'partial')

    def test_code_threshold_and_disabled_category_control_decision(self):
        self.assertFalse(parse_response(model_response('sexual'), DEFAULTS).review)
        self.assertTrue(parse_response(model_response('sexual', .94), DEFAULTS).review)
        self.assertEqual(parse_response(model_response('sexual'), {**DEFAULTS, 'blocked_categories': []}).category, 'partial')
        self.assertTrue(parse_response(model_response('self-harm'), DEFAULTS).review)

    def test_invalid_provider_response_cannot_be_safe(self):
        for bad in ({}, {'results': []}, model_response('sexual', float('nan'))):
            with self.assertRaises((ValueError, KeyError)):
                parse_response(bad, DEFAULTS)


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.settings = copy.deepcopy(DEFAULTS)
        self.settings.update(enabled=True, observe=False, ai_enabled=True)
        for rule in self.settings['permissions'].values():
            rule['allow'] = False
        self.repo = NS(settings=AsyncMock(side_effect=lambda *_: copy.deepcopy(self.settings)), trust=AsyncMock(return_value=0),
            cached=AsyncMock(return_value=None), store=AsyncMock(), reserve=AsyncMock(return_value=True),
            claim_media=AsyncMock(return_value=(1, 1)), finish=AsyncMock(), mark_observed=AsyncMock(), plan_timeout=AsyncMock())
        self.provider = NS(version='test-v1', classify=AsyncMock(return_value=Result('sexual', 'severe', .999, 'Conteúdo simulado', False, 'test-v1')))
        self.service = MediaService(NS(user=NS(id=99)), self.repo, self.provider)
        self.service.text_repo.settings = AsyncMock(return_value=copy.deepcopy(TEXT_DEFAULTS))
        self.service.send_log = AsyncMock()
        self.author = NS(id=2, roles=[], bot=False, send=AsyncMock(), timed_out_until=None,
            top_role=1, guild_permissions=discord.Permissions.none())
        self.guild = NS(id=10, owner_id=9, me=NS(top_role=10, guild_permissions=discord.Permissions.all()),
            fetch_member=AsyncMock(return_value=self.author))
        self.message = NS(id=1, author=self.author, guild=self.guild, channel=NS(id=3, category_id=4), content='',
            attachments=[NS(url='https://cdn.discordapp.com/a.png', filename='a.png', size=100)], embeds=[], stickers=[],
            delete=AsyncMock(), webhook_id=None)
        self.download = patch('media_moderation.service.download', AsyncMock(return_value=image_bytes())).start()
        self.addCleanup(patch.stopall)
        patch('config.MEDIA_WORKER_URL', '').start()
        patch('config.MEDIA_LOCAL_OCR_ENABLED', False).start()

    async def test_native_stickers_do_not_trigger_media_permission_or_analysis(self):
        self.message.attachments = []
        self.message.stickers = [NS(url='https://cdn.discordapp.com/stickers/123.gif')]
        await self.service.process(self.message)
        self.repo.claim_media.assert_not_awaited()
        self.download.assert_not_awaited()
        self.provider.classify.assert_not_awaited()
        self.message.delete.assert_not_awaited()

    async def test_local_ocr_detects_account_sale_without_worker_or_visual_api(self):
        self.settings['ai_enabled'] = False
        self.service.local_ocr.extract = AsyncMock(return_value='vendo conta discord dm!!')
        with patch('config.MEDIA_LOCAL_OCR_ENABLED', True), patch('automod.service.apply_timeout', AsyncMock(return_value='applied')):
            await self.service.process(self.message)
        self.service.local_ocr.extract.assert_awaited_once()
        self.assertEqual(self.repo.claim_media.await_args.args[1].category, 'accounts')
        self.message.delete.assert_awaited_once()
        self.provider.classify.assert_not_awaited()

    async def test_benign_local_ocr_is_not_an_alert(self):
        self.service.local_ocr.extract = AsyncMock(return_value='OIEEE PESSOAL TUDO BEM')
        self.provider.classify.return_value = parse_response(model_response(), DEFAULTS)
        with patch('config.MEDIA_LOCAL_OCR_ENABLED', True):
            await self.service.process(self.message)
        self.repo.claim_media.assert_not_awaited()
        self.service.send_log.assert_not_awaited()

    async def test_local_ocr_failure_does_not_disable_visual_moderation(self):
        self.service.local_ocr.extract = AsyncMock(side_effect=Unverifiable('OCR local indisponível'))
        with patch('config.MEDIA_LOCAL_OCR_ENABLED', True):
            result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'sexual')
        self.assertFalse(result.review)
        self.provider.classify.assert_awaited_once()

    async def test_failed_local_ocr_is_not_cached_as_no_alert(self):
        self.service.local_ocr.extract = AsyncMock(side_effect=Unverifiable('OCR local indisponível'))
        self.provider.classify.return_value = parse_response(model_response(), DEFAULTS)
        with patch('config.MEDIA_LOCAL_OCR_ENABLED', True):
            result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'unverified')
        self.assertEqual(result.model, 'local-v1')

    async def test_local_child_safety_signal_prevents_generic_ai(self):
        self.service.local_ocr.extract = AsyncMock(return_value='csam')
        with patch('config.MEDIA_LOCAL_OCR_ENABLED', True):
            result, _, digest = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'child_safety')
        self.assertIsNone(digest)
        self.provider.classify.assert_not_awaited()

    async def test_external_worker_takes_precedence_over_local_ocr(self):
        self.service.local_ocr.extract = AsyncMock()
        with patch('config.MEDIA_LOCAL_OCR_ENABLED', True), patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch(
                'media_moderation.service.extract', AsyncMock(return_value=([image_bytes()], '', [], False))):
            await self.service.analyze_media(self.message, self.settings)
        self.service.local_ocr.extract.assert_not_awaited()

    async def test_authorization_checked_before_download_and_ai(self):
        self.settings['permissions']['image']['allow'] = True
        result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'media_permission')
        self.download.assert_not_awaited()
        self.provider.classify.assert_not_awaited()

    async def test_authorized_user_still_analyzed(self):
        self.settings['permissions']['image'].update(allow=True, users=[2])
        result, _, digest = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'sexual')
        self.assertEqual(len(digest), 64)
        self.provider.classify.assert_awaited_once()

    async def test_child_suspicion_never_downloaded_or_forwarded(self):
        self.message.content = 'denúncia de pornografia infantil'
        result, _, digest = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'child_safety')
        self.assertTrue(result.review)
        self.assertIsNone(digest)
        self.download.assert_not_awaited()
        self.provider.classify.assert_not_awaited()

    async def test_executable_disguised_as_png_blocked(self):
        self.download.return_value = b'MZ' + bytes(20)
        result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'media_file')
        self.provider.classify.assert_not_awaited()

    async def test_blocked_extension_checked_without_download(self):
        self.message.attachments[0].filename = 'script.ps1'
        result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'media_file')
        self.download.assert_not_awaited()

    async def test_cache_prevents_repeat_api_requests(self):
        self.repo.cached.return_value = self.provider.classify.return_value
        result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'sexual')
        self.provider.classify.assert_not_awaited()

    async def test_policy_changes_invalidate_cache_key(self):
        before = self.service.cache_version(self.settings, TEXT_DEFAULTS)
        self.settings['threshold'] = .99
        self.assertNotEqual(before, self.service.cache_version(self.settings, TEXT_DEFAULTS))
        self.assertNotEqual(self.service.cache_version(self.settings, TEXT_DEFAULTS),
            self.service.cache_version(self.settings, {**TEXT_DEFAULTS, 'words': ['exemplo']}))

    async def test_unverifiable_video_without_worker_never_safe(self):
        self.download.return_value = b'\0\0\0\x18ftypmp42'
        result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertTrue(result.review)
        self.assertEqual(result.category, 'unverified')
        self.provider.classify.assert_not_awaited()

    async def test_worker_ocr_reuses_text_filters(self):
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('media_moderation.service.extract',
                AsyncMock(return_value=([image_bytes()], 'expressao teste', [], False))):
            self.service.text_repo.settings.return_value = {**TEXT_DEFAULTS, 'words': ['expressao teste']}
            result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'custom')
        self.assertFalse(result.review)
        self.provider.classify.assert_not_awaited()

    async def test_qr_destinations_filtered_without_being_fetched(self):
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('media_moderation.service.extract',
                AsyncMock(return_value=([image_bytes()], '', ['https://evil.example'], False))):
            result, _, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'links')
        self.assertNotIn('evil.example', result.reason)
        self.download.assert_awaited_once()
        self.provider.classify.assert_not_awaited()

    async def test_worker_child_signal_stops_generic_ai(self):
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('media_moderation.service.extract',
                AsyncMock(return_value=([], '', [], True))):
            result, _, digest = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual(result.category, 'child_safety')
        self.assertIsNone(digest)
        self.provider.classify.assert_not_awaited()
        self.repo.store.assert_not_awaited()

    async def test_observation_never_punishes(self):
        self.settings['observe'] = True
        await self.service.process(self.message)
        self.message.delete.assert_not_awaited()
        self.repo.finish.assert_awaited_once_with(1, 'observed', False, None, None)

    async def test_unverified_delete_never_times_out(self):
        self.settings['unverified'] = 'delete'
        self.download.return_value = b'bad file'
        await self.service.process(self.message)
        self.message.delete.assert_awaited_once()
        self.guild.fetch_member.assert_not_awaited()
        self.repo.finish.assert_awaited_once_with(1, 'deleted', True)

    async def test_shared_claim_prevents_duplicate_punishment(self):
        self.repo.claim_media.return_value = None
        await self.service.process(self.message)
        self.message.delete.assert_not_awaited()
        self.repo.finish.assert_not_awaited()

    async def test_negative_visual_result_does_not_delete_legitimate_image(self):
        self.settings['unverified'] = 'delete'
        self.provider.classify.return_value = parse_response(model_response(), DEFAULTS)
        await self.service.process(self.message)
        self.message.delete.assert_not_awaited()
        self.repo.claim_media.assert_not_awaited()
        self.repo.finish.assert_not_awaited()
        self.service.send_log.assert_not_awaited()

    async def test_benign_ocr_greeting_does_not_create_alert_or_mark_message(self):
        self.provider.classify.return_value = parse_response(model_response(), DEFAULTS)
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('media_moderation.service.extract',
                AsyncMock(return_value=([image_bytes()], 'OIEEE PESSOAL TUDO BEM', [], False))):
            await self.service.process(self.message)
        self.repo.claim_media.assert_not_awaited()
        self.message.delete.assert_not_awaited()
        self.service.send_log.assert_not_awaited()

    async def test_confirmed_ocr_word_is_deleted_without_visual_ai(self):
        self.settings['ai_enabled'] = False
        self.service.text_repo.settings.return_value = {**TEXT_DEFAULTS, 'words': ['expressao teste']}
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('media_moderation.service.extract',
                AsyncMock(return_value=([image_bytes()], 'expressao teste', [], False))):
            await self.service.process(self.message)
        self.message.delete.assert_awaited_once()
        self.author.send.assert_awaited_once()
        self.provider.classify.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'warning')

    async def test_confirmed_ocr_word_in_observation_is_not_deleted(self):
        self.settings['observe'] = True
        self.service.text_repo.settings.return_value = {**TEXT_DEFAULTS, 'words': ['expressao teste']}
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('media_moderation.service.extract',
                AsyncMock(return_value=([image_bytes()], 'expressao teste', [], False))):
            await self.service.process(self.message)
        self.message.delete.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'observed')

    async def test_contextual_ocr_report_still_requires_review(self):
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('media_moderation.service.extract',
                AsyncMock(return_value=([image_bytes()], 'denuncia: vendo conta discord', [], False))):
            await self.service.process(self.message)
        self.message.delete.assert_not_awaited()
        self.assertEqual(self.repo.claim_media.await_args.args[1].source, 'review')
        self.assertEqual(self.repo.finish.await_args.args[1], 'observed')

    async def test_unauthorized_qr_link_in_permitted_media_requires_review(self):
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('media_moderation.service.extract',
                AsyncMock(return_value=([image_bytes()], '', ['https://evil.example'], False))):
            await self.service.process(self.message)
        self.message.delete.assert_not_awaited()
        self.guild.fetch_member.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'observed')
        self.assertTrue(self.service.log_details[1].review)

    async def test_ocr_links_respect_existing_link_exceptions(self):
        self.provider.classify.return_value = Result('partial')
        for scope, ids in [('users', [2]), ('roles', [7]), ('channels', [3]), ('channels', [8])]:
            with self.subTest(scope=scope, ids=ids):
                text_settings = copy.deepcopy(TEXT_DEFAULTS)
                text_settings[scope] = ids
                self.author.roles = [NS(id=7)]
                self.message.channel.parent_id = 8
                self.service.text_repo.settings.return_value = text_settings
                self.service.local_ocr.extract = AsyncMock(return_value='https://evil.example')
                with patch('config.MEDIA_LOCAL_OCR_ENABLED', True):
                    result, _, _ = await self.service.analyze_media(self.message, self.settings)
                self.assertEqual(result.category, 'partial')

    async def test_confirmed_explicit_content_reuses_timeout_action(self):
        with patch('automod.service.apply_timeout', AsyncMock(return_value='applied')) as apply:
            await self.service.process(self.message)
        apply.assert_awaited_once()
        self.message.delete.assert_awaited_once()
        self.assertEqual(self.repo.finish.await_args.args[1], 'timeout')

    async def test_insufficient_discord_permissions_recorded_without_crashing(self):
        self.guild.fetch_member.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'Simulated')
        await self.service.process(self.message)
        self.message.delete.assert_awaited_once()
        self.assertEqual(self.repo.finish.await_args.args[1], 'timeout_failed')

    async def test_disable_during_analysis_prevents_punishment(self):
        self.repo.settings.side_effect = [copy.deepcopy(self.settings), {**self.settings, 'enabled': False}]
        await self.service.process(self.message)
        self.message.delete.assert_not_awaited()

    async def test_owner_content_analyzed_without_breaking_existing_immunity(self):
        self.guild.owner_id = 2
        await self.service.process(self.message)
        self.provider.classify.assert_awaited_once()
        self.message.delete.assert_not_awaited()
        self.service.send_log.assert_awaited_once()

    async def test_real_format_permission_applied_to_disguised_file(self):
        self.download.return_value = b'\0\0\0\x18ftypmp42'
        self.settings['permissions']['video']['allow'] = True
        result, kind, _ = await self.service.analyze_media(self.message, self.settings)
        self.assertEqual((result.category, kind), ('media_permission', 'video'))

    async def test_resolver_rejects_mixed_public_and_internal_dns(self):
        records = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('8.8.8.8', 443)),
                   (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))]
        with patch.object(asyncio.get_running_loop(), 'getaddrinfo', AsyncMock(return_value=records)):
            with self.assertRaises(OSError):
                await PublicResolver().resolve('host.example', 443)

    async def test_insufficient_command_authorization(self):
        interaction = NS(guild=self.guild, user=NS(id=3), response=NS(is_done=lambda: False, send_message=AsyncMock()))
        with patch('cogs.media.respond', AsyncMock()) as respond:
            self.assertFalse(await authorize(NS(ready=True), interaction))
            respond.assert_awaited_once()

    async def test_raw_edit_fetches_current_media(self):
        cog = Media(NS(get_channel=lambda _: NS(fetch_message=AsyncMock(return_value=self.message))))
        cog.ready = True
        cog.repo = self.repo
        await cog.on_raw_message_edit(NS(guild_id=10, channel_id=3, message_id=1, data={'attachments': []}))
        self.assertIs(cog.queue.get_nowait(), self.message)


class MediaPanelTests(unittest.IsolatedAsyncioTestCase):
    async def test_large_permissions_panel_uses_embed_within_discord_limits(self):
        settings = copy.deepcopy(DEFAULTS)
        for rule in settings['permissions'].values():
            rule['roles'] = list(range(100000000000000000, 100000000000000010))
        self.assertGreater(len(json.dumps({'permissions': settings['permissions']}, indent=2)), 2000)
        cog = Media(NS())
        cog.repo.settings = AsyncMock(return_value=settings)
        interaction = NS(guild=NS(id=1), user=NS(id=2), followup=NS(send=AsyncMock()))
        with patch('cogs.media.acknowledge', AsyncMock(return_value=True)):
            await cog.panel(interaction, 'permissions')
        kwargs = interaction.followup.send.call_args.kwargs
        self.assertNotIn('content', kwargs)
        self.assertLessEqual(len(kwargs['embed'].description), 4096)
        self.assertIn('```json\n', kwargs['embed'].description)
        self.assertTrue(kwargs['embed'].description.endswith('```'))
        self.assertTrue(kwargs['ephemeral'])
        kwargs['view'].stop()

    async def test_expired_interaction_does_not_load_or_send_panel(self):
        cog = Media(NS())
        cog.repo.settings = AsyncMock()
        interaction = NS(followup=NS(send=AsyncMock()))
        with patch('cogs.media.acknowledge', AsyncMock(return_value=False)):
            await cog.panel(interaction, 'permissions')
        cog.repo.settings.assert_not_awaited()
        interaction.followup.send.assert_not_awaited()


class MediaLogTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.media_channel = NS(send=AsyncMock())
        self.words_channel = NS(send=AsyncMock())
        self.guild = NS(id=10, get_channel=Mock(side_effect=lambda channel_id:
            self.media_channel if channel_id == 100 else self.words_channel))
        author = Mock(id=2)
        author.__str__ = Mock(return_value='usuario_teste @everyone')
        self.message = NS(id=9, guild=self.guild, author=author, channel=NS(id=3),
            content='conteúdo que não deve aparecer no log', add_reaction=AsyncMock())
        self.service = MediaService(NS(), NS())
        self.service.log_details = (174, Result('sexual', 'severe', .92, 'Possível conteúdo sexual explícito', True), 'image', 'a' * 64)

    async def test_media_log_identifies_sender_and_uses_its_own_channel(self):
        with patch('media_moderation.service.private_log_channel', return_value=True), patch(
                'automod.service.destinations', AsyncMock(return_value=[(200, True)])) as routes:
            await self.service.send_log(self.message, {'log_channel_id': 100}, None, 174, 'observed', False)
        self.media_channel.send.assert_awaited_once()
        self.words_channel.send.assert_not_awaited()
        routes.assert_not_awaited()
        kwargs = self.media_channel.send.await_args.kwargs
        fields = {field.name: field.value for field in kwargs['embed'].fields}
        self.assertIn('<@2>', fields['Enviado por'])
        self.assertIn('usuario\\_teste', fields['Enviado por'])
        self.assertIn('ID: `2`', fields['Enviado por'])
        self.assertNotIn('@everyone', fields['Enviado por'])
        self.assertIn('<#3>', fields['Canal'])
        self.assertEqual(fields['Mensagem'], '9\n[Ir para a mensagem](https://discord.com/channels/10/3/9)')
        self.assertNotIn(self.message.content, str(kwargs['embed'].to_dict()))
        self.assertEqual(kwargs['allowed_mentions'].to_dict(), discord.AllowedMentions.none().to_dict())
        self.message.add_reaction.assert_not_awaited()

    async def test_deleted_messages_are_not_marked(self):
        with patch('media_moderation.service.private_log_channel', return_value=True):
            await self.service.send_log(self.message, {'log_channel_id': 100}, None, 174, 'deleted', True)
        self.message.add_reaction.assert_not_awaited()
        self.media_channel.send.assert_awaited_once()
        fields = {field.name: field.value for field in self.media_channel.send.await_args.kwargs['embed'].fields}
        self.assertEqual(fields['Mensagem'], '9')

    async def test_child_safety_log_does_not_link_suspected_material(self):
        self.service.log_details = (174, Result('child_safety', 'critical'), 'image', None)
        with patch('media_moderation.service.private_log_channel', return_value=True):
            await self.service.send_log(self.message, {'log_channel_id': 100}, None, 174, 'observed', False)
        fields = {field.name: field.value for field in self.media_channel.send.await_args.kwargs['embed'].fields}
        self.assertEqual(fields['Mensagem'], '9')

    async def test_enabled_module_logs_review_without_marking_message(self):
        with patch('media_moderation.service.private_log_channel', return_value=True):
            await self.service.send_log(self.message, {'log_channel_id': 100, 'enabled': True}, None, 174, 'observed', False)
        self.message.add_reaction.assert_not_awaited()
        self.media_channel.send.assert_awaited_once()

    async def test_disabled_module_does_not_mark_message(self):
        with patch('media_moderation.service.private_log_channel', return_value=True):
            await self.service.send_log(self.message, {'log_channel_id': 100, 'enabled': False}, None, 174, 'observed', False)
        self.message.add_reaction.assert_not_awaited()

    async def test_invalid_media_channel_does_not_fall_back_to_word_logs(self):
        with patch('media_moderation.service.private_log_channel', return_value=False):
            await self.service.send_log(self.message, {'log_channel_id': 100}, None, 174, 'observed', False)
        self.media_channel.send.assert_not_awaited()
        self.words_channel.send.assert_not_awaited()

    async def test_missing_media_channel_does_not_use_other_routes(self):
        self.assertIsNone(await self.service._log_channel(self.message, {'log_channel_id': None}, 'sistema'))
        self.guild.get_channel.assert_not_called()


class ProviderTests(unittest.IsolatedAsyncioTestCase):
    async def test_visual_payload_and_fragmented_success_response(self):
        provider = OpenAIModeration(NS(reserve=AsyncMock(return_value=True)))
        session, mocked = mock_session(json.dumps(model_response('sexual')).encode())
        with patch('config.OPENAI_API_KEY', 'fake'), mocked:
            result = await provider.classify(image_bytes(), 1, {**DEFAULTS, 'ai_enabled': True})
        self.assertEqual(result.category, 'sexual')
        self.assertFalse(result.review)
        payload = session.post.call_args.kwargs['json']
        self.assertEqual(payload['model'], 'omni-moderation-latest')
        self.assertEqual(payload['input'][0]['type'], 'image_url')
        self.assertTrue(payload['input'][0]['image_url']['url'].startswith('data:image/jpeg;base64,'))

    async def test_daily_limit_and_rate_limit_do_not_call_api(self):
        repo = NS(reserve=AsyncMock(return_value=False))
        provider = OpenAIModeration(repo)
        with patch('config.OPENAI_API_KEY', 'fake'), patch('aiohttp.ClientSession') as session:
            result = await provider.classify(image_bytes(), 1, {**DEFAULTS, 'ai_enabled': True})
            self.assertEqual(result.category, 'unverified')
            session.assert_not_called()
            repo.reserve.return_value = True
            from time import monotonic
            provider.requests.extend([monotonic()] * DEFAULTS['requests_per_minute'])
            result = await provider.classify(image_bytes(), 1, {**DEFAULTS, 'ai_enabled': True})
            self.assertEqual(result.category, 'unverified')
            session.assert_not_called()

    async def test_api_failure_remains_unverified_and_applies_backoff(self):
        provider = OpenAIModeration(NS(reserve=AsyncMock(return_value=True)))
        with patch('config.OPENAI_API_KEY', 'fake'), patch('aiohttp.ClientSession', side_effect=TimeoutError):
            result = await provider.classify(image_bytes(), 1, {**DEFAULTS, 'ai_enabled': True})
        self.assertEqual(result.category, 'unverified')
        self.assertTrue(result.review)
        self.assertGreater(provider.next_request, 0)


class WorkerTests(unittest.IsolatedAsyncioTestCase):
    async def test_download_limits_redirects_and_compressed_responses(self):
        item = MediaFile('https://cdn.discordapp.com/a.png', 'a.png', 'image')
        for body, status, length in [(b'a' * 100, 200, None), (b'', 200, 100), (b'', 302, None)]:
            _, mocked = mock_session(body, status, length)
            with mocked, self.assertRaises(Unverifiable):
                await download(item, {**DEFAULTS, 'max_bytes': 50})
        session, mocked = mock_session(b'benign')
        with mocked:
            self.assertEqual(await download(item, DEFAULTS), b'benign')
        self.assertFalse(session.get.call_args.kwargs['allow_redirects'])

    async def test_worker_response_missing_ocr_never_accepted(self):
        _, mocked = mock_session(json.dumps(dict(ocr_complete=False, qr_complete=True)).encode())
        with patch('config.MEDIA_WORKER_URL', 'https://worker.example/analyze'), patch('config.MEDIA_WORKER_TOKEN', 'fake'), mocked:
            with self.assertRaises(Unverifiable):
                await extract(image_bytes(), DEFAULTS)

    async def test_worker_samples_video_at_distributed_times(self):
        responses = [json.dumps({'format': {'duration': '6'}, 'streams': [dict(codec_type='video', width=32, height=32)]}).encode(),
            image_bytes(color='red'), image_bytes(color='blue'), image_bytes(color='green')]
        with patch('scripts.media_worker.command', AsyncMock(side_effect=responses)) as command:
            frames = await media_worker.video_frames(b'fake-video', {**DEFAULTS, 'frames': 3})
        self.assertEqual(len(frames), 3)
        times = [float(call.args[call.args.index('-ss') + 1]) for call in command.await_args_list[1:]]
        self.assertEqual(times[0], 0)
        self.assertGreater(times[-1], 5)

    async def test_worker_ocr_qr_and_child_gate(self):
        with patch('scripts.media_worker.command', AsyncMock(return_value=b'exemplo benigno')), patch(
                'scripts.media_worker.qr_values', return_value=['https://example.org']):
            result = await media_worker.analyze(image_bytes(), DEFAULTS)
        self.assertTrue(result['ocr_complete'])
        self.assertEqual(result['qr'], ['https://example.org'])
        with patch('scripts.media_worker.command', AsyncMock(return_value=b'csam')), patch('scripts.media_worker.qr_values', return_value=[]):
            self.assertEqual(await media_worker.analyze(image_bytes(), DEFAULTS), {'suspected_child_safety': True})
