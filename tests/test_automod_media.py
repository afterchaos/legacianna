import copy
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock

import discord

from automod.media import animated_media
from automod.rules import DEFAULTS, SpamTracker
from automod.service import AutomodService
from cogs.automod import Automod
from media_moderation.rules import DEFAULTS as MEDIA_DEFAULTS


class MediaTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.settings = copy.deepcopy(DEFAULTS)
        self.service = AutomodService(NS(), NS())

    def message(self, **changes):
        data = dict(id=1, content='', author=NS(id=2, roles=[], bot=False), channel=NS(id=3),
            guild=NS(id=10), attachments=[], embeds=[], stickers=[], webhook_id=None, delete=AsyncMock())
        data.update(changes)
        return NS(**data)

    async def test_tenor_and_giphy_links_are_detected(self):
        for url in ['https://tenor.com/view/reaction-123456', 'https://giphy.com/gifs/reaction-ABC',
                    'https://media.discordapp.net/attachments/123/456/reaction.gif']:
            with self.subTest(url=url):
                finding = await self.service.analyze(self.message(content=url), self.settings, test=True)
                self.assertEqual(finding.category, 'links')

    def enable_gif_role(self):
        settings = {**copy.deepcopy(MEDIA_DEFAULTS), 'enabled': True}
        settings['permissions']['gif']['roles'] = [1580724167026671769]
        repo = NS(settings=AsyncMock(return_value=settings), trust=AsyncMock(return_value=0))
        self.service.bot = NS(get_cog=Mock(return_value=NS(ready=True, repo=repo)))
        return settings, repo

    async def test_media_gif_role_allows_picker_links_and_uploaded_gifs(self):
        _, repo = self.enable_gif_role()
        author = NS(id=2, roles=[NS(id=1580724167026671769)])
        for url in ('https://tenor.com/view/reaction-123', 'https://giphy.com/gifs/reaction-ABC',
                    'https://media.discordapp.net/attachments/123/reaction.gif'):
            with self.subTest(url=url):
                self.assertIsNone(await self.service.analyze(self.message(content=url, author=author), self.settings, test=True))
        uploaded = self.message(author=author, attachments=[NS(filename='reaction.gif', content_type='image/gif',
            url='https://cdn.discordapp.com/attachments/123/reaction.gif')])
        self.assertIsNone(await self.service.analyze(uploaded, self.settings, test=True))
        repo.trust.assert_not_awaited()

    async def test_gif_role_allows_embed_preview_without_allowing_other_links(self):
        self.enable_gif_role()
        author = NS(id=2, roles=[NS(id=1580724167026671769)])
        embed = discord.Embed.from_dict({'type': 'gifv', 'url': 'https://tenor.com/view/reaction-123',
            'thumbnail': {'url': 'https://media.tenor.com/reaction.png'},
            'video': {'url': 'https://media.tenor.com/reaction.mp4'}})
        message = self.message(content='https://tenor.com/view/reaction-123', author=author, embeds=[embed])
        self.assertIsNone(await self.service.analyze(message, self.settings, test=True))
        for extra in (' https://evil.example/path', ' https://tenor.com.evil.example/view/reaction',
                      ' https://discord.gg/unapproved', ' https://tenor.com/terms'):
            message.content = 'https://tenor.com/view/reaction-123' + extra
            self.assertEqual((await self.service.analyze(message, self.settings, test=True)).category, 'links')

    async def test_gif_role_does_not_bypass_spam_content_or_raid(self):
        self.enable_gif_role()
        author = NS(id=2, roles=[NS(id=1580724167026671769)])
        for number in (1, 2, 3):
            finding = await self.service.analyze(self.message(id=number, author=author,
                content=f'https://tenor.com/view/reaction-{number}'), self.settings)
            if number < 3:
                self.assertIsNone(finding)
        self.assertEqual((finding.category, finding.reason), ('spam', 'Spam de links'))
        finding = await self.service.analyze(self.message(author=author,
            content='vendo conta discord https://tenor.com/view/reaction-123'), self.settings, test=True)
        self.assertEqual(finding.category, 'accounts')
        finding = await self.service.analyze(self.message(author=author, content='https://tenor.com/view/reaction-123'),
            {**self.settings, '_antiraid_block_links': True}, test=True)
        self.assertEqual(finding.category, 'links')

    async def test_disabled_media_or_unlisted_role_does_not_allow_gifs(self):
        settings, _ = self.enable_gif_role()
        message = self.message(content='https://tenor.com/view/reaction-123')
        self.assertEqual((await self.service.analyze(message, self.settings, test=True)).category, 'links')
        settings['enabled'] = False
        message.author.roles = [NS(id=1580724167026671769)]
        self.assertEqual((await self.service.analyze(message, self.settings, test=True)).category, 'links')

    async def test_permission_lookup_failure_does_not_bypass_link_filter(self):
        _, repo = self.enable_gif_role()
        finding = await self.service.analyze(self.message(content='https://evil.example/path'), self.settings, test=True)
        self.assertEqual(finding.category, 'links')
        repo.settings.assert_not_awaited()
        repo.settings.side_effect = RuntimeError('Banco indisponível')
        message = self.message(content='https://tenor.com/view/reaction-123',
            author=NS(id=2, roles=[NS(id=1580724167026671769)]))
        with self.assertLogs('legacianna.automod', level='WARNING'):
            finding = await self.service.analyze(message, self.settings, test=True)
        self.assertEqual(finding.category, 'links')

    async def test_gif_attachment_without_text_is_blocked(self):
        message = self.message(attachments=[NS(filename='reaction.GIF', content_type=None, url='https://cdn.discordapp.com/attachments/123/reaction.gif')])
        finding = await self.service.analyze(message, self.settings)
        self.assertEqual(finding.category, 'links')
        self.assertIn('GIF', finding.reason)

    async def test_native_gif_embed_without_text_is_blocked(self):
        embed = discord.Embed.from_dict({'type': 'gifv', 'url': 'https://tenor.com/view/reaction-123',
            'video': {'url': 'https://media.tenor.com/reaction.mp4'}})
        finding = await self.service.analyze(self.message(embeds=[embed]), self.settings)
        self.assertEqual(finding.category, 'links')

    async def test_all_native_sticker_formats_are_allowed_without_link_exceptions(self):
        for format_type in (discord.StickerFormatType.png, discord.StickerFormatType.apng,
                            discord.StickerFormatType.lottie, discord.StickerFormatType.gif):
            message = self.message(stickers=[NS(format=format_type, url='https://cdn.discordapp.com/stickers/123')])
            finding = await self.service.analyze(message, self.settings, test=True)
            self.assertIsNone(finding)
            self.assertEqual(animated_media(message), (0, []))

    async def test_stickers_do_not_accumulate_link_spam(self):
        for number in range(1, self.settings['flood_count']):
            message = self.message(id=number, stickers=[NS(format=discord.StickerFormatType.gif,
                url=f'https://cdn.discordapp.com/stickers/{number}.gif')])
            self.assertIsNone(await self.service.analyze(message, self.settings))

    async def test_two_stickers_do_not_inherit_text_flood_or_aggressive_limits(self):
        settings = {**self.settings, 'flood_count': 2, 'repeat_count': 2}
        self.assertIsNone(await self.service.analyze(self.message(content='oi'), settings))
        for number in (2, 3):
            message = self.message(id=number, stickers=[NS(url='https://cdn.discordapp.com/stickers/123.gif')])
            self.assertIsNone(await self.service.analyze(message, settings))
        finding = await self.service.analyze(self.message(id=4, content='olá'), settings)
        self.assertEqual(finding.reason, 'Flood de mensagens')
        self.assertEqual(self.service.spam.cleanup_targets(10, 2, 4, finding.reason), [(3, 1), (3, 4)])

    async def test_real_sticker_flood_is_still_detected_without_links(self):
        settings = {**self.settings, 'flood_count': 2}
        for number in range(1, DEFAULTS['flood_count'] + 1):
            message = self.message(id=number, stickers=[NS(url='https://cdn.discordapp.com/stickers/123.gif')])
            finding = await self.service.analyze(message, settings)
            if number < DEFAULTS['flood_count']:
                self.assertIsNone(finding)
        self.assertEqual((finding.category, finding.reason), ('spam', 'Flood de mensagens'))

    def test_stickers_outside_short_window_and_duplicate_delivery_are_not_flood(self):
        tracker = SpamTracker()
        settings = {**self.settings, 'flood_count': 2, 'window_seconds': 120}
        for number in range(1, 12):
            for edited in (False, False, True):
                self.assertIsNone(tracker.check(10, 2, number, '', settings, now=number * 11,
                    sticker_only=True, edited=edited))

    async def test_sticker_does_not_exempt_an_actual_link_or_forbidden_content(self):
        sticker = NS(format=discord.StickerFormatType.apng, url='https://cdn.discordapp.com/stickers/123')
        for text, category in [('https://evil.example/path', 'links'), ('vendo conta discord', 'accounts')]:
            finding = await self.service.analyze(self.message(content=text, stickers=[sticker]), self.settings, test=True)
            self.assertEqual(finding.category, category)

    async def test_raid_link_overlay_does_not_block_native_stickers(self):
        message = self.message(stickers=[NS(format=discord.StickerFormatType.lottie)])
        self.assertIsNone(await self.service.analyze(message, {**self.settings, '_antiraid_block_links': True}, test=True))

    async def test_normal_image_uploads_are_not_blocked(self):
        message = self.message(attachments=[NS(filename='foto.png', content_type='image/png')])
        self.assertIsNone(await self.service.analyze(message, self.settings))

    async def test_link_exceptions_and_domains_allow_individual_gifs(self):
        message = self.message(attachments=[NS(filename='reaction.gif', content_type='image/gif', url='https://cdn.discordapp.com/reaction.gif')])
        for changes in ({'users': [2]}, {'channels': [3]}, {'domains': ['discordapp.com']}):
            finding = await self.service.analyze(message, {**self.settings, **changes}, test=True)
            self.assertIsNone(finding)
        message.author.roles = [NS(id=7)]
        self.assertIsNone(await self.service.analyze(message, {**self.settings, 'roles': [7]}, test=True))

    async def test_provider_allowlist_does_not_require_internal_cdn_domains(self):
        embed = discord.Embed.from_dict({'type': 'gifv', 'url': 'https://tenor.com/view/reaction-123',
            'video': {'url': 'https://media.tenor.com/reaction.mp4'}})
        self.assertIsNone(await self.service.analyze(self.message(embeds=[embed]),
            {**self.settings, 'domains': ['tenor.com']}, test=True))
        count, _ = animated_media(self.message(content='https://tenor.com/view/reaction-123', embeds=[embed]))
        tracker = SpamTracker()
        self.assertIsNone(tracker.check(10, 2, 1, 'https://tenor.com/view/reaction-123', self.settings, media_count=count))
        self.assertEqual(tracker.entries[(10, 2)][0][4], 1)

    async def test_mixed_links_and_uploaded_gifs_are_added_together(self):
        message = self.message(content='https://example.test/1 https://example.test/2',
            attachments=[NS(filename=f'reaction-{number}.gif', content_type='image/gif',
                url=f'https://cdn.discordapp.com/reaction-{number}.gif') for number in (1, 2)])
        finding = await self.service.analyze(message, self.settings, test=True)
        self.assertEqual((finding.category, finding.reason), ('spam', 'Spam de links'))

    async def test_distinct_allowed_links_trigger_window_spam(self):
        settings = {**self.settings, 'domains': ['example.test']}
        for number in range(1, 4):
            finding = await self.service.analyze(self.message(id=number, content=f'https://example.test/{number}'), settings)
            if number < 3:
                self.assertIsNone(finding)
            else:
                self.assertEqual((finding.category, finding.reason), ('spam', 'Spam de links'))

    async def test_embeds_and_attachments_added_after_send_are_checked(self):
        cog = Automod(NS())
        cog.ready = True
        message = self.message()
        message.guild.owner_id = 1
        for data in [{'embeds': [{'type': 'gifv', 'url': 'https://tenor.com/view/reaction-123'}]},
            {'attachments': [{'filename': 'reaction.gif', 'content_type': 'image/gif', 'url': 'https://cdn.discordapp.com/reaction.gif'}]}]:
            await cog.on_raw_message_edit(NS(guild_id=10, cached_message=message, data=data))
            updated, edited = cog.queue.get_nowait()
            self.assertTrue(edited)
            self.assertEqual((await self.service.analyze(updated, self.settings, test=True)).category, 'links')
            cog.queue.task_done()

    def test_edit_does_not_count_the_same_link_twice(self):
        tracker = SpamTracker()
        tracker.check(10, 2, 1, 'https://example.test/1', self.settings, now=0)
        tracker.check(10, 2, 1, 'https://example.test/1', self.settings, now=1, edited=True)
        self.assertEqual(len(tracker.entries[(10, 2)]), 1)
        self.assertEqual(tracker.entries[(10, 2)][0][4], 1)

    def test_link_spam_window_expires(self):
        tracker = SpamTracker()
        for number in (1, 2):
            self.assertIsNone(tracker.check(10, 2, number, f'https://example.test/{number}', self.settings, now=number))
        self.assertIsNone(tracker.check(10, 2, 4, 'https://example.test/4', self.settings, now=30))
