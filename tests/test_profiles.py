import asyncio
import copy
import io
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord
from PIL import Image

from automod.rules import DEFAULTS as TEXT_DEFAULTS
from cogs.profile import Profile, authorize
from media_moderation.rules import DEFAULTS as MEDIA_DEFAULTS, Result
from security.profiles import DEFAULTS, ProfileService, validate, impersonates


class ProfileTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.settings = {**copy.deepcopy(DEFAULTS), 'enabled': True, 'observe': False, 'images_enabled': False}
        self.repo = NS(settings=AsyncMock(side_effect=lambda *_: copy.deepcopy(self.settings)),
            claim=AsyncMock(return_value=7), finish=AsyncMock())
        self.guild = NS(id=10, owner_id=1, members=[], me=NS(top_role=100,
            guild_permissions=discord.Permissions(manage_nicknames=True)),
            get_channel=Mock(return_value=None), fetch_member=AsyncMock())
        self.member = self.member_named(2, 'player')
        self.guild.members = [self.member]
        self.guild.fetch_member.return_value = self.member
        self.bot = NS(fetch_user=AsyncMock(return_value=NS(banner=None)), get_cog=Mock(return_value=None))
        self.service = ProfileService(self.bot, self.repo)
        self.service.text_repo.settings = AsyncMock(return_value=copy.deepcopy(TEXT_DEFAULTS))
        self.media_settings = {**copy.deepcopy(MEDIA_DEFAULTS), 'ai_enabled': True}
        self.service.media_repo.settings = AsyncMock(side_effect=lambda *_: copy.deepcopy(self.media_settings))
        self.service.send_log = AsyncMock()
        self.addCleanup(patch.stopall)
        patch('config.SECURITY_OWNER_IDS', []).start()
        patch('config.OPENAI_API_KEY', 'fake-key').start()

    def member_named(self, user_id, name, **kwargs):
        values = dict(id=user_id, name=name, global_name=None, nick=None, guild=self.guild, bot=False,
            roles=[], guild_permissions=discord.Permissions.none(), top_role=1, send=AsyncMock(), edit=AsyncMock(),
            avatar=None, guild_avatar=None, guild_banner=None)
        values.update(kwargs)
        return NS(**values)

    async def test_disabled_does_not_analyze_or_notify(self):
        self.settings['enabled'] = False
        await self.service.scan(self.member)
        self.service.text_repo.settings.assert_not_awaited()
        self.repo.claim.assert_not_awaited()

    async def test_normal_roblox_profile_is_silent_and_cached(self):
        self.member.nick = '[Cl] Soldado Legacy'
        self.assertIn('0 achado', await self.service.scan(self.member))
        self.assertIn('recentemente', await self.service.scan(self.member))
        self.repo.claim.assert_not_awaited()
        self.member.edit.assert_not_awaited()
        self.service.send_log.assert_not_awaited()

    async def test_configured_word_changes_nickname_and_sends_one_notification(self):
        self.member.nick = 'expressao teste'
        self.service.text_repo.settings.return_value = {**TEXT_DEFAULTS, 'words': ['expressao teste']}
        await self.service.scan(self.member)
        self.member.edit.assert_awaited_once_with(nick='Membro 2', reason='Legacy Security • perfil #7')
        self.member.send.assert_awaited_once()
        self.assertEqual(self.repo.finish.await_args.args, (7, 'renamed', True, False))

    async def test_username_and_global_display_name_are_checked(self):
        self.member.name = 'vendo conta discord'
        self.member.global_name = 'expressao teste'
        self.service.text_repo.settings.return_value = {**TEXT_DEFAULTS, 'words': ['expressao teste']}
        await self.service.scan(self.member)
        fields = [call.args[1] for call in self.repo.claim.await_args_list]
        self.assertEqual(fields, ['name', 'global_name'])
        self.member.send.assert_awaited_once()
        self.member.edit.assert_awaited_once()

    async def test_bad_username_hidden_by_clean_nickname_does_not_replace_clean_name(self):
        self.member.name = 'vendo conta discord'
        self.member.nick = '[Cl] Jogador'
        await self.service.scan(self.member)
        self.member.edit.assert_not_awaited()
        self.member.send.assert_awaited_once()

    async def test_observation_does_not_change_or_notify(self):
        self.settings['observe'] = True
        self.member.nick = 'vendo conta discord'
        await self.service.scan(self.member)
        self.member.edit.assert_not_awaited()
        self.member.send.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'observed')

    async def test_hacked_account_sale_without_platform_changes_nickname(self):
        self.member.nick = 'vendo conta hackeada'
        await self.service.scan(self.member)
        self.assertEqual(self.repo.claim.await_args.args[3].category, 'accounts')
        self.member.edit.assert_awaited_once_with(nick='Membro 2', reason='Legacy Security • perfil #7')
        self.member.send.assert_awaited_once()

    async def test_server_display_name_uses_live_words_from_message_filter(self):
        configured = {**copy.deepcopy(TEXT_DEFAULTS), 'words': []}
        automod = NS(ready=True, repo=NS(settings=AsyncMock(side_effect=lambda *_: copy.deepcopy(configured))))
        self.bot.get_cog.side_effect = lambda name: automod if name == 'Automod' else None
        self.member.nick = 'expressao bloqueada teste'
        await self.service.scan(self.member)
        self.member.edit.assert_not_awaited()
        configured['words'] = ['expressao bloqueada teste']
        await self.service.scan(self.member)
        self.service.text_repo.settings.assert_not_awaited()
        self.assertEqual(self.repo.claim.await_args.args[3].category, 'custom')
        self.member.edit.assert_awaited_once()

    async def test_same_bad_nickname_can_be_corrected_again_after_success(self):
        self.member.nick = 'vendo conta hackeada'
        await self.service.scan(self.member)
        self.assertNotIn((self.guild.id, self.member.id), self.service.checked)
        await self.service.scan(self.member)
        self.assertEqual(self.member.edit.await_count, 2)

    async def test_automatic_update_fetches_and_moderates_current_profile(self):
        self.member.nick = 'vendo conta hackeada'
        cog = Profile(self.bot)
        cog.ready = True
        cog.repo, cog.service = self.repo, self.service
        await cog.on_member_update(self.member_named(2, 'player', nick='old'), self.member)
        task = asyncio.create_task(cog.worker())
        await cog.queue.join()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        self.member.edit.assert_awaited_once()
        self.service.send_log.assert_awaited_once()

    async def test_startup_moderates_name_that_was_already_wrong_before_restart(self):
        self.member.global_name = 'vendo conta hackeada'
        self.bot.guilds = [self.guild]
        cog = Profile(self.bot)
        cog.ready = True
        cog.repo, cog.service = self.repo, self.service
        cog.task = asyncio.create_task(cog.worker())
        try:
            await cog.on_ready()
            await cog.startup_task
            await cog.queue.join()
            self.member.edit.assert_awaited_once()
            self.service.send_log.assert_awaited_once()
        finally:
            await cog.cog_unload()

    async def test_periodic_check_detects_live_change_without_event_or_message(self):
        self.bot.guilds = [self.guild]
        self.guild.members = [self.member_named(2, 'player')]
        self.member.global_name = 'vendo conta hackeada'
        async def fetch_members(**kwargs):
            yield self.member
        self.guild.fetch_members = Mock(side_effect=fetch_members)
        cog = Profile(self.bot)
        cog.ready = True
        cog.repo, cog.service = self.repo, self.service
        cog.task = asyncio.create_task(cog.worker())
        try:
            await cog.check_existing_names(refresh=True)
            await cog.queue.join()
            self.guild.fetch_members.assert_called_once_with(limit=1000, after=None)
            self.member.edit.assert_awaited_once()
            self.service.send_log.assert_awaited_once()
        finally:
            await cog.cog_unload()

    async def test_periodic_server_nickname_uses_shared_custom_words_without_platform(self):
        self.bot.guilds = [self.guild]
        self.member.nick = 'expressao bloqueada teste'
        automod = NS(ready=True, repo=NS(settings=AsyncMock(return_value={**TEXT_DEFAULTS, 'words': [self.member.nick]})))
        self.bot.get_cog.side_effect = lambda name: automod if name == 'Automod' else None
        async def fetch_members(**kwargs):
            yield self.member
        self.guild.fetch_members = Mock(side_effect=fetch_members)
        cog = Profile(self.bot)
        cog.ready = True
        cog.repo, cog.service = self.repo, self.service
        cog.task = asyncio.create_task(cog.worker())
        try:
            await cog.check_existing_names(refresh=True)
            await cog.queue.join()
            self.service.text_repo.settings.assert_not_awaited()
            self.member.edit.assert_awaited_once()
        finally:
            await cog.cog_unload()

    async def test_three_flagged_fields_create_one_report_and_one_notification(self):
        self.member.name = self.member.global_name = self.member.nick = 'vendo conta hackeada'
        await self.service.scan(self.member, manual=True)
        self.assertEqual(self.repo.claim.await_count, 3)
        self.service.send_log.assert_awaited_once()
        self.assertEqual(len(self.service.send_log.await_args.kwargs['related']), 2)
        self.member.edit.assert_awaited_once()
        self.member.send.assert_awaited_once()

    async def test_grouped_report_lists_all_flagged_fields_in_one_embed(self):
        self.settings.update(observe=True, log_channel_id=55)
        self.member.name = self.member.global_name = self.member.nick = 'vendo conta hackeada'
        self.service.send_log = ProfileService.send_log.__get__(self.service)
        channel = NS(send=AsyncMock())
        self.guild.get_channel.return_value = channel
        with patch('security.profiles.private_log_channel', return_value=True):
            await self.service.scan(self.member, manual=True)
        channel.send.assert_awaited_once()
        card = channel.send.await_args.kwargs['embed']
        fields = {field.name: field.value for field in card.fields}
        for label in ('Nome de usuário', 'Nome de exibição', 'Apelido'):
            self.assertIn(label, fields['Resultados da análise'])
        self.assertNotIn(self.member.name, str(card.to_dict()))

    async def test_bot_nickname_change_does_not_report_unchanged_global_names_again(self):
        self.member.name = self.member.global_name = self.member.nick = 'vendo conta hackeada'
        seen = set()
        async def claim(member, field, fingerprint, result, observed):
            key = (field, fingerprint)
            if key in seen:
                return None
            seen.add(key)
            return len(seen)
        async def rename(**kwargs):
            self.member.nick = kwargs['nick']
        self.repo.claim.side_effect = claim
        self.member.edit.side_effect = rename
        await self.service.scan(self.member)
        await self.service.scan(self.member)
        self.service.send_log.assert_awaited_once()
        self.member.send.assert_awaited_once()
        self.assertEqual(len(seen), 3)

    async def test_owner_immunity_is_preserved(self):
        self.guild.owner_id = self.member.id
        self.member.nick = 'vendo conta discord'
        await self.service.scan(self.member)
        self.member.edit.assert_not_awaited()
        self.member.send.assert_not_awaited()
        self.assertTrue(self.repo.claim.await_args.args[-1])

    async def test_exempt_users_roles_and_bots_are_not_scanned(self):
        for changes in ({'users': [2]}, {'roles': [8]}):
            self.settings.update(changes)
            self.member.roles = [NS(id=8)]
            await self.service.scan(self.member)
        self.settings.update(users=[], roles=[])
        self.member.bot = True
        await self.service.scan(self.member)
        self.service.text_repo.settings.assert_not_awaited()

    async def test_impersonation_is_review_only(self):
        self.guild.members.append(self.member_named(1, 'legacy_owner', global_name='Fundador Legacy'))
        self.member.nick = 'Fundador Legacy'
        await self.service.scan(self.member)
        self.assertEqual(self.repo.claim.await_args.args[3].category, 'impersonation')
        self.member.edit.assert_not_awaited()
        self.member.send.assert_awaited_once()

    async def test_admin_and_configured_staff_roles_supply_reference_names(self):
        staff = self.member_named(3, 'staff', global_name='Moderador Legacy', roles=[NS(id=8)])
        self.guild.members.append(staff)
        self.member.nick = 'Moderador Legacy'
        self.assertEqual(impersonates(self.member, [8]), {'nick'})
        staff.guild_permissions.administrator = True
        self.assertEqual(impersonates(self.member, []), {'nick'})
        self.assertFalse(impersonates(staff, [8]))

    async def test_empty_names_cannot_match_empty_staff_identity(self):
        self.guild.members.append(self.member_named(1, '!!!'))
        self.assertFalse(impersonates(self.member, []))

    async def test_insufficient_hierarchy_records_blocked_action(self):
        self.member.nick = 'vendo conta discord'
        self.member.top_role = 101
        await self.service.scan(self.member)
        self.member.edit.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'rename_blocked')

    async def test_discord_rename_failure_is_logged(self):
        self.member.nick = 'vendo conta discord'
        self.member.edit.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), 'simulated')
        await self.service.scan(self.member)
        self.assertEqual(self.repo.finish.await_args.args[1], 'rename_failed')
        self.service.send_log.assert_awaited_once()

    async def test_new_exception_before_action_prevents_change(self):
        self.member.nick = 'vendo conta discord'
        self.repo.settings.side_effect = [copy.deepcopy(self.settings), {**self.settings, 'users': [2]}]
        await self.service.scan(self.member)
        self.member.edit.assert_not_awaited()
        self.member.send.assert_not_awaited()

    async def test_changed_nickname_is_not_overwritten(self):
        self.member.nick = 'vendo conta discord'
        fresh = self.member_named(2, 'player', nick='[Cl] Nome corrigido')
        self.guild.fetch_member.return_value = fresh
        await self.service.scan(self.member)
        fresh.edit.assert_not_awaited()
        fresh.send.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'superseded')

    async def test_member_leaving_during_scan_is_recorded(self):
        self.member.nick = 'vendo conta discord'
        self.guild.fetch_member.side_effect = discord.NotFound(NS(status=404, reason='Not Found'), 'simulated')
        await self.service.scan(self.member)
        self.assertEqual(self.repo.finish.await_args.args[1], 'member_unavailable')

    async def test_duplicate_incident_does_not_repeat_actions(self):
        self.member.nick = 'vendo conta discord'
        self.repo.claim.return_value = None
        await self.service.scan(self.member, manual=True)
        self.member.edit.assert_not_awaited()
        self.member.send.assert_not_awaited()

    async def test_avatar_and_banner_use_visual_provider_and_only_notify(self):
        self.settings['images_enabled'] = True
        self.member.avatar = 'https://cdn.discordapp.com/avatars/2/a.png'
        self.bot.fetch_user.return_value.banner = 'https://cdn.discordapp.com/banners/2/b.png'
        self.service.visual = AsyncMock(return_value=Result('sexual', 'severe', .999, 'Conteúdo simulado', False, 'test-v1'))
        await self.service.scan(self.member)
        self.assertEqual(self.service.visual.await_count, 2)
        self.member.edit.assert_not_awaited()
        self.member.send.assert_awaited_once()
        self.assertEqual({call.args[1] for call in self.repo.claim.await_args_list}, {'avatar', 'banner'})

    async def test_banner_fetch_is_cached_and_manual_scan_refreshes_it(self):
        self.settings['images_enabled'] = True
        await self.service.scan(self.member)
        await self.service.scan(self.member)
        self.bot.fetch_user.assert_awaited_once()
        await self.service.scan(self.member, manual=True)
        self.assertEqual(self.bot.fetch_user.await_count, 2)

    async def test_visual_api_unavailable_is_not_reported_as_safe(self):
        self.settings['images_enabled'] = True
        self.member.avatar = 'https://cdn.discordapp.com/avatars/2/a.png'
        self.media_settings['ai_enabled'] = False
        self.service.visual = AsyncMock()
        self.assertIn('Análise visual indisponível', await self.service.scan(self.member))
        self.service.visual.assert_not_awaited()
        self.repo.claim.assert_not_awaited()

    async def test_temporary_visual_failure_alerts_moderation_without_accusing_user(self):
        self.settings['images_enabled'] = True
        self.member.avatar = 'https://cdn.discordapp.com/avatars/2/a.png'
        self.service.visual = AsyncMock(return_value=Result(reason='IA indisponível'))
        await self.service.scan(self.member)
        self.member.send.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'review')
        self.service.send_log.assert_awaited_once()

    async def test_changed_avatar_does_not_send_stale_notification(self):
        self.settings['images_enabled'] = True
        self.member.avatar = 'https://cdn.discordapp.com/avatars/2/a.png'
        self.service.visual = AsyncMock(return_value=Result('sexual', 'severe', .999, 'Simulado', False, 'test-v1'))
        self.guild.fetch_member.return_value = self.member_named(2, 'player', avatar=None)
        await self.service.scan(self.member)
        self.guild.fetch_member.return_value.send.assert_not_awaited()
        self.assertEqual(self.repo.finish.await_args.args[1], 'superseded')

    async def test_suspected_child_safety_stops_all_visual_requests(self):
        self.settings['images_enabled'] = True
        self.member.nick = 'csam'
        self.service.visual = AsyncMock()
        await self.service.scan(self.member)
        self.bot.fetch_user.assert_not_awaited()
        self.service.visual.assert_not_awaited()
        self.assertEqual(self.repo.claim.await_args.args[3].category, 'child_safety')

    async def test_visual_hash_cache_avoids_provider_request(self):
        out = io.BytesIO()
        Image.new('RGB', (16, 16), 'blue').save(out, 'PNG')
        cached = Result('partial', model='test-v1')
        self.service.media_repo.cached = AsyncMock(return_value=cached)
        self.service.provider = NS(version='test-v1', classify=AsyncMock())
        with patch('security.profiles.download', AsyncMock(return_value=out.getvalue())):
            result = await self.service.visual('https://cdn.discordapp.com/avatars/2/a.png', 10, self.media_settings)
        self.assertEqual(result, cached)
        self.service.provider.classify.assert_not_awaited()

    async def test_logs_contain_metadata_without_original_name_or_image_url(self):
        self.member.nick = 'private original value'
        self.service.send_log = ProfileService.send_log.__get__(self.service)
        channel = NS(send=AsyncMock())
        self.guild.get_channel.return_value = channel
        with patch('security.profiles.private_log_channel', return_value=True):
            await self.service.send_log(self.member, {**self.settings, 'log_channel_id': 55}, 7, 'avatar',
                Result('sexual', 'severe', .999, 'Motivo fixo', False, 'test-v1'), 'review', True)
        data = str(channel.send.await_args.kwargs['embed'].to_dict())
        self.assertNotIn(self.member.nick, data)
        self.assertNotIn('https://', data)
        self.assertIn('<@2>', data)
        self.assertEqual(channel.send.await_args.kwargs['allowed_mentions'].to_dict(), discord.AllowedMentions.none().to_dict())


class ProfileCogTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.member = NS(id=2, bot=False, guild=NS(id=10))
        self.member.roles = []
        self.member.guild.get_member = Mock(return_value=self.member)
        self.member.guild.fetch_member = AsyncMock(return_value=self.member)
        self.cog = Profile(NS(guilds=[self.member.guild], get_cog=Mock(return_value=None)))
        self.cog.repo.settings = AsyncMock(return_value={**DEFAULTS, 'enabled': True})
        self.cog.ready = True

    async def test_join_and_edits_coalesce_to_one_pending_job(self):
        await self.cog.on_member_join(self.member)
        await self.cog.on_member_join(self.member)
        self.assertEqual(self.cog.queue.qsize(), 1)

    async def test_global_and_guild_profile_events_are_monitored(self):
        before = NS(name='before', global_name=None, avatar=None, banner=None)
        after = NS(id=2, name='after', global_name=None, avatar=None, banner=None)
        await self.cog.on_user_update(before, after)
        self.assertEqual(self.cog.queue.qsize(), 1)
        self.cog.pending.clear()
        await self.cog.on_member_update(NS(nick='old'), self.member)
        self.assertEqual(self.cog.queue.qsize(), 2)

    async def test_banner_event_invalidates_cached_banner(self):
        self.cog.service.banners[2] = (0, None)
        await self.cog.on_user_update(NS(banner=None), NS(id=2, banner='new-banner'))
        self.assertNotIn(2, self.cog.service.banners)
        self.assertEqual(self.cog.queue.qsize(), 1)

    async def test_unauthorized_command_is_rejected(self):
        interaction = NS(guild=NS(owner_id=1), user=NS(id=2))
        with patch('cogs.profile.respond', AsyncMock()), patch('config.SECURITY_OWNER_IDS', []):
            self.assertFalse(await authorize(self.cog, interaction))

    async def test_worker_fetches_current_member_instead_of_using_stale_cache(self):
        self.cog.service.scan = AsyncMock()
        fresh = NS(id=2, global_name='changed')
        self.member.guild.fetch_member.return_value = fresh
        self.cog.enqueue(self.member)
        task = asyncio.create_task(self.cog.worker())
        await self.cog.queue.join()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        self.cog.service.scan.assert_awaited_once_with(fresh)

    async def test_global_name_in_member_event_is_also_monitored(self):
        self.member.global_name = 'vendo conta hackeada'
        await self.cog.on_member_update(NS(global_name='old'), self.member)
        self.assertEqual(self.cog.queue.qsize(), 1)

    async def test_message_fallback_checks_profile_once_then_on_metadata_change(self):
        message = NS(guild=self.member.guild, author=self.member, webhook_id=None)
        await self.cog.on_message(message)
        self.cog.pending.clear()
        await self.cog.on_message(message)
        self.assertEqual(self.cog.queue.qsize(), 1)
        self.member.global_name = 'vendo conta hackeada'
        await self.cog.on_message(message)
        self.assertEqual(self.cog.queue.qsize(), 2)

    async def test_disabled_module_does_not_fetch_members(self):
        self.cog.repo.settings.return_value = {'enabled': False}
        self.cog.enqueue(self.member)
        task = asyncio.create_task(self.cog.worker())
        await self.cog.queue.join()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        self.member.guild.fetch_member.assert_not_awaited()

    async def test_startup_ignores_clean_names_and_does_not_repeat_after_reconnect(self):
        self.member.name = 'Jogador Legacy'
        self.member.guild.members = [self.member]
        self.cog.service.text_repo.settings = AsyncMock(return_value=copy.deepcopy(TEXT_DEFAULTS))
        await self.cog.on_ready()
        await self.cog.startup_task
        first_task = self.cog.startup_task
        await self.cog.on_ready()
        self.assertIs(self.cog.startup_task, first_task)
        self.assertTrue(self.cog.queue.empty())
        self.member.guild.fetch_member.assert_not_awaited()

    async def test_startup_skips_disabled_guild_without_reading_filters(self):
        self.cog.repo.settings.return_value = {**DEFAULTS, 'enabled': False}
        self.cog.service.text_repo.settings = AsyncMock()
        await self.cog.on_ready()
        await self.cog.startup_task
        self.cog.service.text_repo.settings.assert_not_awaited()
        self.assertTrue(self.cog.queue.empty())

    async def test_periodic_query_skips_disabled_guild(self):
        self.cog.repo.settings.return_value = {**DEFAULTS, 'enabled': False}
        self.member.guild.fetch_members = Mock()
        await self.cog.check_existing_names(refresh=True)
        self.member.guild.fetch_members.assert_not_called()

    async def test_periodic_queries_use_bounded_pages_and_reset_cursor_at_end(self):
        guild = self.member.guild
        first = NS(id=2, bot=False, roles=[], name='Jogador')
        second = NS(id=3, bot=False, roles=[], name='Jogador')
        third = NS(id=4, bot=False, roles=[], name='Jogador')
        async def fetch_members(*, limit, after):
            for member in ([first, second] if after is None else [third]):
                yield member
        guild.fetch_members = Mock(side_effect=fetch_members)
        self.cog.service.text_repo.settings = AsyncMock(return_value=copy.deepcopy(TEXT_DEFAULTS))
        with patch('cogs.profile.NAME_CHECK_PAGE_SIZE', 2):
            await self.cog.check_existing_names(refresh=True)
            self.assertEqual(self.cog.name_cursors[guild.id], 3)
            await self.cog.check_existing_names(refresh=True)
        self.assertEqual(guild.fetch_members.call_args_list[1].kwargs['after'].id, 3)
        self.assertNotIn(guild.id, self.cog.name_cursors)
        self.assertTrue(self.cog.queue.empty())

    async def test_periodic_task_uses_live_api_queries(self):
        self.cog.check_existing_names = AsyncMock()
        second_cycle = asyncio.Event()
        calls = 0
        async def pause(seconds):
            nonlocal calls
            self.assertEqual(seconds, 60)
            calls += 1
            if calls == 2:
                second_cycle.set()
                await asyncio.Event().wait()
        with patch('cogs.profile.asyncio.sleep', side_effect=pause):
            task = asyncio.create_task(self.cog.poll_names())
            await asyncio.wait_for(second_cycle.wait(), 1)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self.cog.check_existing_names.assert_awaited_once_with(refresh=True)

    async def test_startup_waits_for_queue_space_instead_of_dropping_suspects(self):
        guild = self.member.guild
        self.member.name = 'vendo conta hackeada'
        other = NS(id=3, bot=False, guild=guild, roles=[], name='vendo conta hackeada')
        guild.members = [self.member, other]
        guild.fetch_member.side_effect = lambda user_id: self.member if user_id == 2 else other
        self.cog.service.text_repo.settings = AsyncMock(return_value=copy.deepcopy(TEXT_DEFAULTS))
        self.cog.repo.settings.return_value = {**DEFAULTS, 'enabled': True}
        self.cog.service.scan = AsyncMock()
        self.cog.queue = asyncio.Queue(maxsize=1)
        self.cog.task = asyncio.create_task(self.cog.worker())
        try:
            await self.cog.on_ready()
            await asyncio.wait_for(self.cog.startup_task, 2)
            await self.cog.queue.join()
            self.assertEqual(self.cog.service.scan.await_count, 2)
        finally:
            await self.cog.cog_unload()


class ValidationTests(unittest.TestCase):
    def test_disabled_observation_defaults_and_invalid_settings(self):
        self.assertFalse(DEFAULTS['enabled'])
        self.assertTrue(DEFAULTS['observe'])
        validate(copy.deepcopy(DEFAULTS))
        for changes in ({'enabled': 1}, {'users': ['2']}, {'replacement': '@everyone'}, {'replacement': ''}, {'unknown': True}):
            with self.assertRaises(ValueError):
                validate(changes)
