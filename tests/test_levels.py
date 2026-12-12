import copy
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord
from PIL import Image

from cogs.levels import Levels, RankingView
from levels.card import render_card
from levels.leaderboard import render_leaderboard
from levels.rules import DEFAULTS, eligible, fingerprint, merge_settings, multiplier, progression, threshold, validate
from levels.service import LevelService


class RuleTests(unittest.TestCase):
    def test_curve_boundaries_and_surplus_at_arbitrarily_high_levels(self):
        for level in (0, 1, 2, 24, 1000, 1000000):
            total = threshold(level, DEFAULTS)
            self.assertEqual(progression(total, DEFAULTS), (level, 0, threshold(level + 1, DEFAULTS) - total))
            self.assertEqual(progression(total + 17, DEFAULTS)[:2], (level, 17))
            if level:
                previous, current, needed = progression(total - 1, DEFAULTS)
                self.assertEqual(previous, level - 1)
                self.assertEqual(current, needed - 1)

    def test_configuration_rejects_invalid_values_and_keeps_independent_defaults(self):
        for changes in ({'cooldown': 0}, {'message_min': True}, {'unknown': 1}, {'ignored_roles': ['1']},
            {'multipliers': {'1': float('nan')}}, {'multipliers': {'1': 11}}, {'rewards': {'0': 1}},
            {'level_message': '{token}'}, {'level_message': '{member.__class__.__name__}'}, {'curve_base': 0}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate(changes)
        with self.assertRaises(ValueError):
            merge_settings(DEFAULTS, {'message_min': 26})
        self.assertEqual(fingerprint(' OlÁ  MUNDO '), fingerprint('olá mundo'))
        self.assertIsNone(fingerprint('   '))

    def test_highest_role_multiplier_is_used_once_including_reductions(self):
        member = NS(roles=[NS(id=1), NS(id=2)])
        self.assertEqual(multiplier(member, {**DEFAULTS, 'multipliers': {'1': 2, '2': 3}}), 3)
        self.assertEqual(multiplier(member, {**DEFAULTS, 'multipliers': {'1': .5}}), .5)
        self.assertEqual(multiplier(member, DEFAULTS), 1)


class CardTests(unittest.TestCase):
    def test_leaderboard_preserves_template_and_fills_ten_rows_and_own_position(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'leaderboard.png'
            base = Image.new('RGBA', (1600, 1240), '#14101c')
            base.save(path)
            avatar = io.BytesIO()
            Image.new('RGB', (128, 128), '#1122cc').save(avatar, 'PNG')
            entries = [dict(name='Nome muito extenso ' * 30, total_xp=12345, avatar=avatar.getvalue()) for _ in range(11)]
            card = Image.open(render_leaderboard(entries, {'rank': 12, 'total_xp': 500}, DEFAULTS, template=path))
            self.assertEqual(card.size, base.size)
            for point in ((0, 0), (1599, 1239), (100, 100), (200, 288), (1050, 288), (1510, 1120)):
                self.assertEqual(card.getpixel(point), base.getpixel(point))
            for row in range(10):
                self.assertEqual(card.getpixel((314, 288 + row * 84)), (17, 34, 204, 255))
            self.assertNotEqual(card.crop((310, 1150, 1100, 1200)).tobytes(), base.crop((310, 1150, 1100, 1200)).tobytes())
            second = Image.open(render_leaderboard(entries[:1], {'rank': None, 'total_xp': 0}, DEFAULTS, page=1, template=path))
            self.assertNotEqual(card.crop((362, 265, 1042, 310)).tobytes(), second.crop((362, 265, 1042, 310)).tobytes())
            empty = Image.open(render_leaderboard([], {'rank': None, 'total_xp': 0}, DEFAULTS, template=path))
            self.assertEqual(empty.crop((76, 250, 1524, 1082)).tobytes(), base.crop((76, 250, 1524, 1082)).tobytes())

    def test_template_dimensions_pixels_avatar_and_progress_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'base.png'
            base = Image.new('RGBA', (1600, 560), '#14101c')
            base.save(path)
            avatar = io.BytesIO()
            Image.new('RGB', (512, 320), '#1122cc').save(avatar, 'PNG')
            output = render_card('Nome muito extenso ' * 25, avatar.getvalue(), 70, 1, DEFAULTS, template=path)
            card = Image.open(output)
            self.assertEqual(card.format, 'PNG')
            self.assertEqual(card.size, base.size)
            for point in ((0, 0), (1599, 559), (700, 250), (1450, 412), (300, 450)):
                self.assertEqual(card.getpixel(point), base.getpixel(point))
            self.assertEqual(card.getpixel((152, 168)), (17, 34, 204, 255))
            self.assertNotEqual(card.getpixel((200, 412)), base.getpixel((200, 412)))
            # Long names must stay left of the ranking column.
            self.assertEqual(card.crop((1280, 125, 1380, 185)).tobytes(), base.crop((1280, 125, 1380, 185)).tobytes())

    def test_zero_xp_keeps_progress_track_untouched(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'base.png'
            base = Image.new('RGBA', (800, 280), '#14101c')
            base.save(path)
            card = Image.open(render_card('Novo membro', None, 0, None, DEFAULTS, template=path))
            self.assertEqual(card.size, base.size)
            self.assertEqual(card.crop((38, 201, 762, 211)).tobytes(), base.crop((38, 201, 762, 211)).tobytes())


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.settings = {**copy.deepcopy(DEFAULTS), 'enabled': True}
        self.repo = NS(settings=AsyncMock(side_effect=lambda *_: copy.deepcopy(self.settings)), award_message=AsyncMock(),
            award_voice=AsyncMock(return_value=None), reject_message=AsyncMock(), rewards=AsyncMock(return_value=set()), record_reward=AsyncMock())
        self.bot = NS(get_prefix=AsyncMock(return_value='!'))
        self.service = LevelService(self.bot, self.repo)
        self.guild = NS(id=1, afk_channel=None, voice_channels=[], stage_channels=[], system_channel=None, name='Legacy')
        self.channel = NS(id=3, parent_id=None, category_id=4, members=[],
            permissions_for=Mock(return_value=NS(connect=True, view_channel=True)), fetch_message=AsyncMock(), send=AsyncMock())
        self.member = self.make_member(2)
        self.message = NS(id=100, guild=self.guild, author=self.member, channel=self.channel, content='Oi pessoal',
            webhook_id=None, created_at=discord.utils.utcnow())
        self.channel.fetch_message.return_value = self.message
        self.service.after_award = AsyncMock()

    def make_member(self, user_id):
        return NS(id=user_id, guild=self.guild, roles=[], bot=False, is_timed_out=Mock(return_value=False),
            voice=NS(channel=self.channel, deaf=False, self_deaf=False, suppress=False))

    async def test_bot_webhook_command_empty_and_repeated_messages_are_ignored(self):
        self.assertTrue(await self.service.message_candidate(self.message))
        self.assertFalse(await self.service.message_candidate(self.message))
        for changes in ({'webhook_id': 9}, {'content': '!ajuda'}, {'content': ''}, {'author': NS(bot=True)}):
            message = NS(**{**vars(self.message), **changes})
            self.assertFalse(await self.service.message_candidate(message))

    async def test_ignored_channels_categories_threads_roles_and_timeout(self):
        for changes in ({'enabled': False}, {'ignored_channels': [3]}, {'ignored_categories': [4]}, {'ignored_roles': [5]}):
            self.member.roles = [NS(id=5)]
            self.assertFalse(eligible(self.member, self.channel, {**self.settings, **changes}))
        self.channel.parent_id = 99
        self.assertFalse(eligible(self.member, self.channel, {**self.settings, 'ignored_channels': [99]}))
        self.member.is_timed_out.return_value = True
        self.assertFalse(eligible(self.member, self.channel, self.settings))

    async def test_message_award_uses_random_range_multiplier_and_current_content(self):
        self.member.roles = [NS(id=5)]
        self.settings['multipliers'] = {'5': 2}
        self.repo.award_message.return_value = {'level': 1}
        with patch('levels.service.random.randint', return_value=20) as random:
            await self.service.award_message(self.message)
        random.assert_called_once_with(15, 25)
        self.assertEqual(self.repo.award_message.await_args.args[1], 40)
        self.service.after_award.assert_awaited_once()
        self.repo.award_message.reset_mock()
        self.service.last_awards.clear()
        self.channel.fetch_message.return_value = NS(content='conteúdo editado')
        await self.service.award_message(self.message)
        self.repo.award_message.assert_not_awaited()

    async def test_local_cooldown_avoids_fetches_and_award_queries(self):
        self.repo.award_message.return_value = {'level': 0}
        with patch('levels.service.monotonic', return_value=0):
            await self.service.award_message(self.message)
        self.channel.fetch_message.reset_mock()
        self.repo.award_message.reset_mock()
        other = NS(**{**vars(self.message), 'id': 101, 'content': 'Outra mensagem'})
        with patch('levels.service.monotonic', return_value=30):
            self.assertFalse(await self.service.message_candidate(other))
            await self.service.award_message(other)
        self.channel.fetch_message.assert_not_awaited()
        self.repo.award_message.assert_not_awaited()

    async def test_voice_requires_two_eligible_humans_and_stops_after_departure(self):
        other = self.make_member(5)
        self.guild.voice_channels = [self.channel]
        self.channel.members = [self.member]
        with patch('levels.service.monotonic', return_value=0):
            await self.service.sync_voice(self.guild)
        self.assertFalse(self.service.voice)
        self.channel.members.append(other)
        with patch('levels.service.monotonic', return_value=10):
            await self.service.sync_voice(self.guild)
        self.assertEqual(len(self.service.voice), 2)
        with patch('levels.service.monotonic', return_value=40):
            await self.service.sync_voice(self.guild)
        self.assertEqual(self.repo.award_voice.await_count, 2)
        self.assertEqual(self.repo.award_voice.await_args.args[3], 30)
        self.channel.members = [self.member]
        with patch('levels.service.monotonic', return_value=50):
            await self.service.sync_voice(self.guild)
        self.assertFalse(self.service.voice)
        self.repo.award_voice.reset_mock()
        with patch('levels.service.monotonic', return_value=110):
            await self.service.sync_voice(self.guild)
        self.repo.award_voice.assert_not_awaited()

    async def test_deaf_afk_blocked_and_bot_members_do_not_qualify(self):
        self.member.voice.self_deaf = True
        self.assertFalse(self.service.voice_eligible(self.member, self.settings))
        self.member.voice.self_deaf = False
        self.member.voice.deaf = True
        self.assertFalse(self.service.voice_eligible(self.member, self.settings))
        self.member.voice.deaf = False
        self.guild.afk_channel = self.channel
        self.assertFalse(self.service.voice_eligible(self.member, self.settings))
        self.guild.afk_channel = None
        self.member.bot = True
        self.assertFalse(self.service.voice_eligible(self.member, self.settings))
        self.member.bot = False
        self.channel.permissions_for.return_value.connect = False
        self.assertFalse(self.service.voice_eligible(self.member, self.settings))

    async def test_restart_and_long_gaps_do_not_reward_offline_time(self):
        self.guild.voice_channels = [self.channel]
        self.channel.members = [self.member, self.make_member(5)]
        with patch('levels.service.monotonic', return_value=0):
            await self.service.sync_voice(self.guild)
        with patch('levels.service.monotonic', return_value=1000):
            await self.service.sync_voice(self.guild, reset=True)
        self.repo.award_voice.assert_not_awaited()
        with patch('levels.service.monotonic', return_value=2000):
            await self.service.sync_voice(self.guild)
        self.assertEqual(self.repo.award_voice.await_args.args[3], 60)


class CommandTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_administrators_and_existing_authorized_ids_can_adjust_xp(self):
        cog = Levels(NS())
        cog.ready = True
        interaction = NS(guild=NS(id=1), user=NS(id=2, guild_permissions=discord.Permissions.none()))
        with patch('config.IDS_AUTORIZADOS', []), patch('cogs.levels.respond', AsyncMock()):
            self.assertFalse(await cog.authorize(interaction))
        with patch('config.IDS_AUTORIZADOS', [2]):
            self.assertTrue(await cog.authorize(interaction))
        interaction.user.guild_permissions = discord.Permissions(administrator=True)
        self.assertTrue(await cog.authorize(interaction))
        self.assertEqual({command.name for command in cog.xp.commands}, {'adicionar', 'remover', 'definir', 'resetar', 'configurar'})

    async def test_ranking_pagination_and_button_ownership(self):
        cog = Levels(NS())
        cog.repo.ranking = AsyncMock(return_value=[dict(user_id=i, total_xp=i * 100, level=0) for i in range(11)])
        cog.repo.settings = AsyncMock(return_value=DEFAULTS)
        cog.repo.profile = AsyncMock(return_value={'rank': 2, 'total_xp': 100})
        view = RankingView(cog, NS(id=1, get_member=Mock(return_value=None), fetch_member=AsyncMock(return_value=None)), 2)
        with patch('cogs.levels.render_leaderboard', side_effect=lambda *args: io.BytesIO(b'png')) as render:
            card = await view.card()
            self.assertEqual(card.filename, 'ranking.png')
            self.assertTrue(view.previous.disabled)
            self.assertFalse(view.next.disabled)
            self.assertEqual(len(render.call_args.args[0]), 10)
            with patch('cogs.levels.respond', AsyncMock()):
                self.assertFalse(await view.interaction_check(NS(user=NS(id=3))))
                self.assertTrue(await view.interaction_check(NS(user=NS(id=2))))
            cog.repo.ranking.return_value = []
            interaction = NS(response=NS(defer=AsyncMock()), edit_original_response=AsyncMock())
            await view.turn(interaction, 1)
            self.assertEqual(view.page, 1)
            self.assertTrue(view.next.disabled)
            self.assertEqual(render.call_args.args[3], 1)
            self.assertEqual(interaction.edit_original_response.await_args.kwargs['attachments'][0].filename, 'ranking.png')
            self.assertNotIn('embed', interaction.edit_original_response.await_args.kwargs)

    async def test_raw_and_bulk_deletion_reverse_xp(self):
        cog = Levels(NS())
        cog.ready = True
        cog.service.reject = AsyncMock()
        await cog.on_raw_message_delete(NS(guild_id=1, message_id=10))
        await cog.on_raw_bulk_message_delete(NS(guild_id=1, message_ids={11, 12}))
        self.assertEqual(cog.service.reject.await_count, 3)


class RewardTests(unittest.IsolatedAsyncioTestCase):
    async def test_rewards_are_recorded_once_and_level_jump_sends_one_notification(self):
        class Role(int):
            id = 77
            managed = False
            permissions = discord.Permissions.none()

            def is_default(self):
                return False

        role = Role(5)
        channel = NS(send=AsyncMock())
        guild = NS(id=1, name='Legacy', system_channel=channel, get_role=Mock(return_value=role),
            me=NS(top_role=100, guild_permissions=discord.Permissions(manage_roles=True)))
        member = NS(id=2, guild=guild, top_role=1, mention='<@2>', add_roles=AsyncMock())
        repo = NS(rewards=AsyncMock(return_value=set()), record_reward=AsyncMock())
        service = LevelService(NS(), repo)
        settings = {**DEFAULTS, 'rewards': {'1': 77}}
        await service.after_award(member, {'level': 3, 'old_level': 0}, settings)
        member.add_roles.assert_awaited_once_with(role, reason='Legacianna • nível 1', atomic=True)
        repo.record_reward.assert_awaited_once_with(1, 2, 77, 1)
        channel.send.assert_awaited_once()
        self.assertIn('**3**', channel.send.await_args.args[0])
        self.assertFalse(channel.send.await_args.kwargs['allowed_mentions'].everyone)
        repo.rewards.return_value = {77}
        await service.after_award(member, {'level': 3, 'old_level': 3}, settings)
        self.assertEqual(member.add_roles.await_count, 1)
        self.assertEqual(channel.send.await_count, 1)
        repo.rewards.return_value = set()
        role.permissions = discord.Permissions(administrator=True)
        await service.after_award(member, {'level': 3, 'old_level': 3}, settings)
        self.assertEqual(member.add_roles.await_count, 1)


class ModerationHookTests(unittest.IsolatedAsyncioTestCase):
    async def test_automod_rejects_all_messages_in_a_flood(self):
        from automod.rules import DEFAULTS as AUTOMOD_DEFAULTS
        from automod.service import AutomodService

        settings = {**AUTOMOD_DEFAULTS, 'enabled': True, 'observe': True, 'flood_count': 3}
        bot = NS(dispatch=Mock())
        repo = NS(settings=AsyncMock(return_value=settings), claim=AsyncMock(return_value=None))
        service = AutomodService(bot, repo)
        for message_id in range(1, 4):
            message = NS(id=message_id, guild=NS(id=1, owner_id=9), author=NS(id=2, bot=False, roles=[]),
                channel=NS(id=3), content=f'Uma mensagem {message_id}', webhook_id=None)
            with patch('config.SECURITY_OWNER_IDS', []):
                await service.process(message)
        self.assertEqual({call.args for call in bot.dispatch.call_args_list},
            {('xp_message_rejected', 1, 1), ('xp_message_rejected', 1, 2), ('xp_message_rejected', 1, 3)})

    async def test_confirmed_media_finding_dispatches_xp_rejection(self):
        from media_moderation.rules import DEFAULTS as MEDIA_DEFAULTS, Result
        from media_moderation.service import MediaService

        bot = NS(dispatch=Mock())
        repo = NS(settings=AsyncMock(return_value={**MEDIA_DEFAULTS, 'enabled': True}),
            claim_media=AsyncMock(return_value=None))
        service = MediaService(bot, repo)
        service.analyze_media = AsyncMock(return_value=(Result('links', reason='Link proibido', review=False), 'image', None))
        message = NS(id=100, guild=NS(id=1, owner_id=9), author=NS(id=2))
        await service.process(message)
        bot.dispatch.assert_called_once_with('xp_message_rejected', 1, 100)
