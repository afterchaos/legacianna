import asyncio
import copy
import json
import unittest
from datetime import timedelta
from contextlib import asynccontextmanager
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from automod.rules import (DEFAULTS, Finding, SpamTracker, allowed_link,
    content_finding, link_targets, matches_word, safe_for_ai, validate_settings)
from automod.repository import AutomodRepository
from automod.service import AutomodService
from automod.classifier import Classifier
from cogs.automod import Automod, SettingsPanel, SettingsModal, authorize


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.settings = copy.deepcopy(DEFAULTS)

    def test_bypass_and_boundaries(self):
        for text in ['idiota', '1d10t4', 'i d i o t a', 'i.d.i.o.t.a', 'id\u200biota', 'іdіоtа', 'idiota!']:
            with self.subTest(text=text):
                self.assertTrue(matches_word(text, 'idiota'))
        for text in ['idiotamente', 'xidiota', 'idiotaz', 'computador']:
            self.assertFalse(matches_word(text, 'idiota'))
        self.assertFalse(matches_word('computador', 'puta'))

    def test_links(self):
        for text in ['https://evil.test/a', '[site](https://evil.test)', 'evil.test',
                     'hxxps://evil[.]test', 'evil (dot) test', 'ev\u200bil.test', 'https://127.0.0.1',
                     'HTTPS://EVIL.TEST', 'https://allowed.test@evil.test', 'https://allowed.test.evil.test']:
            with self.subTest(text=text):
                targets = link_targets(text)
                self.assertTrue(targets)
                self.assertFalse(all(allowed_link(*target, {**self.settings, 'domains': ['allowed.test']}) for target in targets))

    def test_domain_boundaries_and_invites(self):
        settings = {**self.settings, 'domains': ['allowed.test', 'discord.gg'], 'invites': ['GoodCode']}
        self.assertTrue(allowed_link('sub.allowed.test', '/a', settings))
        self.assertFalse(allowed_link('notallowed.test', '/', settings))
        for text in ['discord.gg/BadCode', 'discord.com/invite/BadCode']:
            self.assertFalse(allowed_link(*link_targets(text)[0], settings))
        self.assertTrue(allowed_link(*link_targets('discord.gg/GoodCode')[0], settings))
        self.assertFalse(allowed_link(*link_targets('discord.gg/goodcode')[0], settings))
        self.assertFalse(allowed_link(*link_targets('https://аllowed.test')[0], settings))
        self.assertFalse(all(allowed_link(*target, settings) for target in link_targets('allowed.test 127.0.0.1')))

    def test_content_categories(self):
        cases = [('vendo conta discord', 'accounts'), ('vendo conta roblox roubada', 'accounts'),
            ('nitro gratis clique no link', 'fraud'), ('quero video de gore', 'gore'),
            ('vendo nudes de menor de idade', 'child_safety'), ('senha=abc12345', 'credentials'),
            ('cpf dele: 12345678900', 'privacy'), ('preto imundo', 'discrimination'),
            ('vai se foder', 'harassment'), ('quero chupar seu pau', 'sexual'),
            ('vou te matar na vida real', 'threat')]
        for text, category in cases:
            with self.subTest(text=text):
                self.assertEqual(content_finding(text, self.settings).category, category)

    def test_context(self):
        for text in ['vou te matar no RP', 'venda autorizada de conta Roblox', 'como denunciar racismo?', 'como trocar minha senha?']:
            self.assertIsNone(content_finding(text, self.settings))
        finding = content_finding('quero denunciar: "vendo nudes de menor de idade"', self.settings)
        self.assertEqual(finding.source, 'review')

    def test_stolen_account_trade_does_not_require_platform(self):
        for text in ['vendo conta hackeada', 'compro conta roubada', 'troco contas hackeadas']:
            with self.subTest(text=text):
                finding = content_finding(text, self.settings)
                self.assertIsNotNone(finding)
                self.assertEqual((finding.category, finding.source), ('accounts', 'rules'))
        finding = content_finding('denuncia: "vendo conta hackeada"', self.settings)
        self.assertEqual(finding.source, 'review')

    def test_stolen_account_trade_preserves_negation_and_benign_context(self):
        for text in ['não vendo conta hackeada', 'nunca vou vender conta roubada', 'minha conta foi hackeada',
                     'como recuperar conta hackeada?', 'vendo conta limpa', 'vendo conta não hackeada',
                     'vendo conto sobre conta hackeada']:
            with self.subTest(text=text):
                self.assertIsNone(content_finding(text, self.settings))

    def test_discord_account_trade_with_typos_and_disguises(self):
        for text in ['vendo conmta discord quem quiser comprar pv', 'vendo cotna discord',
                     'compro contaa discord', 'vendendo contas discord chama pv',
                     'vendo c0nta d1sc0rd', 'v e n d o c o n t a d i s c o r d']:
            with self.subTest(text=text):
                finding = content_finding(text, self.settings)
                self.assertEqual((finding.category, finding.severity, finding.source), ('accounts', 'severe', 'rules'))
        finding = content_finding('Quero denunciar: "vendo conmta discord"', self.settings)
        self.assertEqual(finding.source, 'review')

    def test_discord_account_trade_preserves_other_words_and_negation(self):
        for text in ['vendo contato discord', 'vendo conto sobre discord', 'vendo desconto discord',
                     'não vendo conta discord', 'nunca vou vender conta discord', 'como recuperar minha conta discord?',
                     'vendo conta roblox autorizada']:
            with self.subTest(text=text):
                self.assertIsNone(content_finding(text, self.settings))

    def test_typos_across_other_content_categories(self):
        cases = [('vou envair gorre aqui', 'gore', 'severe'),
            ('n i t r o grattis clqiue no link', 'fraud', 'severe'),
            ('robxu grattis acesse o link', 'fraud', 'severe'),
            ('vendo conmta robolx hackeadda', 'accounts', 'severe'),
            ('vou te matarr na vdia real', 'threat', 'severe'),
            ('manda nudess', 'sexual', 'severe'),
            ('vendo nudess de criannca', 'child_safety', 'critical'),
            ('sennha=fake-secret', 'credentials', 'severe'),
            ('tokne=fake-secret', 'credentials', 'severe'),
            ('teleffone dele: 11987654321', 'privacy', 'severe')]
        for text, category, severity in cases:
            with self.subTest(text=text):
                finding = content_finding(text, self.settings)
                self.assertIsNotNone(finding)
                self.assertEqual((finding.category, finding.severity), (category, severity))

    def test_custom_phrases_accept_typos_but_single_words_stay_exact(self):
        settings = {**self.settings, 'words': ['vendo cartão clonado', 'idiota']}
        for text in ['vnedo cartao clonnado', 'vendo cartao clonaod', 'v3ndo c4rt40 cl0nad0']:
            with self.subTest(text=text):
                self.assertEqual(content_finding(text, settings).category, 'custom')
        for text in ['idiotaz', 'idiotamente', 'vendo cartões decorados', 'computador']:
            with self.subTest(text=text):
                self.assertIsNone(content_finding(text, settings))

    def test_bypass_keeps_denials_and_reports_safe(self):
        for text in ['não vou envair gorre', 'não vou te matarr na vida real',
                     'nunca vendo conmta discord', 'robux grátis no evento oficial', 'como recuperar minha conta roblox?']:
            with self.subTest(text=text):
                self.assertIsNone(content_finding(text, self.settings))
        finding = content_finding('Quero denunnciar: "vendo nudess de criannca"', self.settings)
        self.assertEqual((finding.category, finding.source), ('child_safety', 'review'))

    def test_typos_do_not_expose_sensitive_text_to_ai(self):
        for text in ['sennha=fake-secret', 'tokne=fake-secret', 'manda gorre', 'vendo nudess de criannca',
                     'teleffone dele 11987654321', 'p a s s w o r d = fake-secret']:
            with self.subTest(text=text):
                self.assertFalse(safe_for_ai(text))
        self.assertTrue(safe_for_ai('vamos conversar sobre o evento do jogo'))

    def test_bypass_does_not_fuzzify_link_allowlists(self):
        settings = {**self.settings, 'domains': ['roblox.com']}
        self.assertFalse(allowed_link('robl0x.com', '/', settings))
        self.assertFalse(allowed_link('robolx.com', '/', settings))

    def test_gore_distribution_intent(self):
        for text in ['vou enviar gore aqui', 'Vou mandar gore', 'vou postar gore',
                     'vou compartilhar gore', 'vou divulgar gore']:
            with self.subTest(text=text):
                finding = content_finding(text, self.settings)
                self.assertEqual((finding.category, finding.source), ('gore', 'rules'))
        for text in ['não vou enviar gore', 'não quero gore', 'não vou compartilhar gore']:
            with self.subTest(text=text):
                self.assertIsNone(content_finding(text, self.settings))
        self.assertEqual(content_finding('Ele disse: "vou enviar gore aqui"', self.settings).source, 'review')

    def test_sensitive_ai_gate(self):
        for text in ['email exemplo@example.test', 'senha: senha-falsa', 'gsk_' + 'x' * 30,
            'cpf 12345678900', 'manda gore', 'nudes de criança', 's e n h a = xxxxx',
            'moro na rua das Flores', 'meu número é 11987654321', 'postgresql://example:fake@localhost/test']:
            self.assertFalse(safe_for_ai(text), text)
        self.assertTrue(safe_for_ai('vou te matar no jogo de roleplay'))

    def test_settings_validation(self):
        for changes in [{'enabled': 1}, {'flood_count': 1}, {'users': ['1']}, {'domains': ['https://test.com']},
            {'unknown': True}, {'second_minutes': 40321}, {'words': ['x' * 81]}]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_settings(changes)
        self.assertEqual(validate_settings({'domains': ['Example.COM']})['domains'], ['example.com'])

    def test_large_word_list_and_existing_list_limits(self):
        words = [f'expressão proibida {number}' for number in range(377)]
        self.assertEqual(len(validate_settings({'words': words})['words']), 377)
        with self.assertRaises(ValueError):
            validate_settings({'words': ['expressão'] * 501})
        with self.assertRaises(ValueError):
            validate_settings({'domains': ['example.test'] * 101})
        finding = content_finding('expressão proibida 376', {**self.settings, 'words': words})
        self.assertEqual(finding.category, 'custom')

    def test_spam_window_and_edits(self):
        tracker = SpamTracker(capacity=2)
        settings = {**self.settings, 'flood_count': 3, 'repeat_count': 3}
        self.assertIsNone(tracker.check(1, 2, 1, 'a', settings, now=0))
        self.assertIsNone(tracker.check(1, 2, 1, 'a', settings, edited=True, now=1))
        self.assertIsNone(tracker.check(1, 2, 2, 'b', settings, now=2))
        self.assertEqual(tracker.check(1, 2, 3, 'c', settings, now=3).category, 'spam')
        self.assertIsNone(tracker.check(1, 2, 4, 'd', settings, now=30))
        for user in range(4):
            tracker.check(1, user, 1, 'a', settings, now=31)
        self.assertLessEqual(len(tracker.entries), 2)

    def test_single_message_spam(self):
        for text in ['<@123>' * 6, '😀' * 20, 'a' * 21, 'https://example.test ' * 4]:
            with self.subTest(text=text):
                self.assertEqual(SpamTracker().check(1, 2, 3, text, self.settings).category, 'spam')


class MemoryRepository:
    def __init__(self):
        self.config = {**copy.deepcopy(DEFAULTS), 'enabled': True, 'observe': False}
        self.records = {}
        self.number = 0
        self.record_containment = AsyncMock()

    async def settings(self, guild_id):
        return self.config.copy()

    async def claim(self, message, finding, settings):
        if message.id in self.records:
            return None
        self.number += 1
        self.records[message.id] = dict(number=self.number, finding=finding, observed=settings['observe'], action='pending')
        return self.number, sum(not row['observed'] and row['finding'].severity == 'light'
                                and row['finding'].category != 'links' for row in self.records.values())

    async def plan_timeout(self, number, previous, deadline):
        pass

    async def finish(self, number, action, deleted, previous=None, applied=None):
        row = next(row for row in self.records.values() if row['number'] == number)
        row.update(action=action, deleted=deleted, applied=applied)


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.repo = MemoryRepository()
        self.service = AutomodService(NS(user=NS(id=99)), self.repo)
        self.service.send_log = AsyncMock()
        self.target = NS(id=2, bot=False, roles=[], timed_out_until=None, timeout=AsyncMock(), send=AsyncMock(),
            top_role=1, guild_permissions=discord.Permissions.none())
        self.guild = NS(id=1, owner_id=9, fetch_member=AsyncMock(return_value=self.target),
            fetch_roles=AsyncMock(return_value=[]), me=NS(top_role=10, roles=[], guild_permissions=discord.Permissions.all()))
        self.channel = NS(id=3)

    def message(self, number=1, text='evil.test'):
        return NS(id=number, guild=self.guild, channel=self.channel, author=self.target,
            content=text, webhook_id=None, delete=AsyncMock())

    async def test_disabled(self):
        self.repo.config['enabled'] = False
        message = self.message()
        await self.service.process(message)
        self.assertFalse(self.repo.records)
        message.delete.assert_not_awaited()

    def containment_fixture(self):
        class Role:
            def __init__(self, role_id, position, **permissions):
                self.id, self.position = role_id, position
                self.permissions = discord.Permissions(**permissions)
                self.managed = False

            def is_default(self):
                return self.id == 1

            def __lt__(self, other):
                return self.position < other.position

            def __ge__(self, other):
                return self.position >= other.position

        normal = Role(20, 1)
        admin = Role(21, 3, administrator=True)
        moderator = Role(22, 2, manage_webhooks=True, ban_members=True)
        bot_role = Role(23, 10, manage_roles=True)
        self.target.roles = [normal, admin, moderator]
        self.target.guild_permissions = discord.Permissions(administrator=True)
        self.target.remove_roles = AsyncMock()
        self.guild.me.roles = [bot_role]
        self.guild.fetch_roles = AsyncMock(return_value=[normal, admin, moderator, bot_role])
        self.guild.fetch_member = AsyncMock(side_effect=lambda user_id: self.guild.me if user_id == 99 else self.target)
        self.service.bot.user = NS(id=99)
        return normal, admin, moderator, bot_role

    async def test_spam_strips_sensitive_roles_from_administrator(self):
        _, admin, moderator, _ = self.containment_fixture()
        result = await self.service.contain_spammer(self.guild, 2, 7)
        self.assertEqual(result['removed'], [admin.id, moderator.id])
        self.assertEqual(self.target.remove_roles.await_count, 2)
        self.repo.record_containment.assert_awaited()
        self.assertEqual(self.repo.record_containment.await_args_list[0].args[3]['status'], 'planned')

    async def test_spam_containment_exempts_only_owners(self):
        self.containment_fixture()
        with patch('config.SECURITY_OWNER_IDS', [2]):
            result = await self.service.contain_spammer(self.guild, 2, 7)
        self.assertEqual(result['status'], 'owner_exempt')
        self.target.remove_roles.assert_not_awaited()
        self.guild.fetch_member.assert_not_awaited()
        result = await self.service.contain_spammer(self.guild, self.guild.owner_id, 8)
        self.assertEqual(result['status'], 'owner_exempt')

    async def test_spam_containment_keeps_managed_and_higher_roles(self):
        _, admin, moderator, bot_role = self.containment_fixture()
        admin.position = bot_role.position
        moderator.managed = True
        result = await self.service.contain_spammer(self.guild, 2, 7)
        self.assertCountEqual(result['blocked'], [admin.id, moderator.id])
        self.target.remove_roles.assert_not_awaited()
        self.assertEqual(result['status'], 'partial')

    async def test_spam_containment_requires_manage_roles(self):
        *_, bot_role = self.containment_fixture()
        bot_role.permissions = discord.Permissions.none()
        result = await self.service.contain_spammer(self.guild, 2, 7)
        self.target.remove_roles.assert_not_awaited()
        self.assertEqual(len(result['blocked']), 2)

    async def test_spam_containment_stops_before_mutation_when_audit_fails(self):
        self.containment_fixture()
        self.repo.record_containment.side_effect = OSError('offline')
        with self.assertRaises(OSError):
            await self.service.contain_spammer(self.guild, 2, 7)
        self.target.remove_roles.assert_not_awaited()

    async def test_spam_containment_handles_partial_discord_failure(self):
        _, admin, moderator, _ = self.containment_fixture()
        self.target.remove_roles.side_effect = [discord.Forbidden(NS(status=403, reason='Forbidden'), 'denied'), None]
        result = await self.service.contain_spammer(self.guild, 2, 7)
        self.assertEqual(result['failed'], [admin.id])
        self.assertEqual(result['removed'], [moderator.id])

    async def test_observation_never_strips_roles(self):
        self.containment_fixture()
        self.repo.config['observe'] = True
        await self.service.process(self.message(text='😀' * 20))
        self.target.remove_roles.assert_not_awaited()
        self.repo.record_containment.assert_not_awaited()

    async def test_spam_stripping_is_deduplicated(self):
        self.service.contain_spammer = AsyncMock(return_value={'status': 'completed', 'removed': [], 'blocked': [], 'failed': []})
        message = self.message(text='😀' * 20)
        await self.service.process(message)
        await self.service.process(message, edited=True)
        self.service.contain_spammer.assert_awaited_once()

    async def test_link_bursts_do_not_remove_roles(self):
        self.containment_fixture()
        self.repo.config['roles'] = [21]
        await self.service.process(self.message(text='https://example.test ' * 4))
        self.target.remove_roles.assert_not_awaited()

    async def test_containment_log_lists_removed_and_blocked_roles(self):
        channel = NS(id=7, send=AsyncMock())
        self.guild.get_channel = Mock(return_value=channel)
        with patch('automod.service.private_log_channel', return_value=True):
            await AutomodService.send_log(self.service, self.message(text='spam'),
                {**self.repo.config, 'log_channel_id': 7}, Finding('spam', 'light', 'Flood de mensagens'),
                1, 'warning', True, containment={'status': 'partial', 'removed': [21], 'blocked': [22], 'failed': []})
        field = next(field for field in channel.send.await_args.kwargs['embed'].fields if field.name == 'Contenção por spam')
        self.assertIn('`21`', field.value)
        self.assertIn('`22`', field.value)
        self.assertIn('parcial', field.value)

    async def test_spam_cannot_hide_behind_links_or_custom_words(self):
        self.repo.config.update(words=['proibido'], link_count=2)
        for text in ['proibido ' + '😀' * 20, 'evil.test ' * 3]:
            finding = await self.service.analyze(self.message(text=text), self.repo.config)
            self.assertEqual(finding.category, 'spam')
        finding = await self.service.analyze(self.message(text='senha=fake-secret ' + '😀' * 20), self.repo.config)
        self.assertEqual(finding.category, 'credentials')
        self.assertTrue(finding.spam)

    async def test_observation(self):
        self.repo.config['observe'] = True
        message = self.message()
        await self.service.process(message)
        message.delete.assert_not_awaited()
        self.target.timeout.assert_not_awaited()
        self.target.send.assert_not_awaited()
        self.assertEqual(self.repo.records[1]['action'], 'observed')

    async def test_progression_and_duplicate(self):
        self.repo.config['words'] = ['proibido']
        first = self.message(text='proibido assunto um')
        await asyncio.gather(self.service.process(first), self.service.process(first))
        first.delete.assert_awaited_once()
        self.target.send.assert_awaited_once()
        await self.service.process(self.message(2, text='proibido assunto dois'))
        deadline = self.target.timeout.await_args.args[0]
        self.assertAlmostEqual((deadline - discord.utils.utcnow()).total_seconds(), 300, delta=3)
        await self.service.process(self.message(3, text='proibido assunto tres'))
        deadline = self.target.timeout.await_args.args[0]
        self.assertAlmostEqual((deadline - discord.utils.utcnow()).total_seconds(), 1800, delta=3)
        self.assertEqual(len(self.repo.records), 3)

    async def test_severe_skips_progression(self):
        await self.service.process(self.message(text='vendo conta discord'))
        self.target.timeout.assert_awaited_once()

    async def test_review_never_punishes(self):
        message = self.message(text='denunciar: "vendo nudes de menor de idade"')
        await self.service.process(message)
        message.delete.assert_not_awaited()
        self.target.timeout.assert_not_awaited()
        self.assertTrue(self.repo.records[1]['observed'])

    async def test_preserve_longer_timeout(self):
        self.target.timed_out_until = discord.utils.utcnow() + timedelta(days=1)
        await self.service.process(self.message(text='vendo conta discord'))
        self.target.timeout.assert_not_awaited()
        self.assertEqual(self.repo.records[1]['action'], 'timeout_preserved')

    async def test_hierarchy(self):
        self.target.top_role = 20
        await self.service.process(self.message(text='vendo conta discord'))
        self.target.timeout.assert_not_awaited()
        self.assertEqual(self.repo.records[1]['action'], 'timeout_failed')

    async def test_edits(self):
        message = self.message(text='oi')
        await self.service.process(message)
        message.content = 'evil.test'
        await self.service.process(message, edited=True)
        await self.service.process(message, edited=True)
        message.delete.assert_awaited_once()

    async def test_link_exceptions_do_not_exempt_content(self):
        self.repo.config['users'] = [2]
        self.assertIsNone(await self.service.analyze(self.message(), self.repo.config))
        self.assertEqual((await self.service.analyze(self.message(text='vendo conta discord'), self.repo.config)).category, 'accounts')

    async def test_dry_run_does_not_touch_live_tracker(self):
        await self.service.analyze(self.message(text='oi'), self.repo.config, test=True)
        self.assertFalse(self.service.spam.entries)

    async def test_no_ai_for_normal_or_private_text(self):
        classifier = Classifier()
        with patch('automod.classifier._get_client') as client:
            self.assertIsNone(await classifier.classify('olá pessoal'))
            self.assertIsNone(await classifier.classify('idiota, senha=supersecreta'))
            client.assert_not_called()

    async def test_ai_outage_and_strict_output(self):
        client = NS(chat=NS(completions=NS(create=AsyncMock(side_effect=RuntimeError('offline')))))
        with patch('automod.classifier._get_client', return_value=client):
            self.assertIsNone(await Classifier().classify('vou te matar'))
        client.chat.completions.create.assert_awaited_once()
        response = NS(choices=[NS(message=NS(content='{"category":"ban","confidence":1}'))], usage=None)
        client.chat.completions.create = AsyncMock(return_value=response)
        with patch('automod.classifier._get_client', return_value=client):
            self.assertIsNone(await Classifier().classify('vou te matar'))

    async def test_ai_ignores_offenses_and_discrimination(self):
        with patch('automod.classifier._get_client') as client:
            for text in ['você é um idiota', 'burro', 'racismo', 'discriminação', 'macaco', 'lixo']:
                with self.subTest(text=text):
                    self.assertIsNone(await Classifier().classify(text))
            client.assert_not_called()

    async def test_ai_rejects_removed_categories_in_mixed_messages(self):
        for category in ['harassment', 'discrimination']:
            with self.subTest(category=category):
                response = NS(choices=[NS(message=NS(content=json.dumps({'category': category, 'confidence': 1})))], usage=None)
                client = NS(chat=NS(completions=NS(create=AsyncMock(return_value=response))))
                with patch('automod.classifier._get_client', return_value=client):
                    self.assertIsNone(await Classifier().classify('idiota, vou te matar'))
                client.chat.completions.create.assert_awaited_once()

    async def test_no_external_call_for_sensitive_chat(self):
        from ai.groq_client import perguntar, _chamar
        with patch('ai.groq_client._get_client') as client:
            await perguntar('minha senha=teste123', NS(id=2))
            with self.assertRaises(ValueError):
                await _chamar('unused', [{'role': 'system', 'content': 'senha=teste123'}], 0)
            client.assert_not_called()

    async def test_authorization(self):
        cog = NS(ready=True)
        interaction = NS(guild=NS(owner_id=1), user=NS(id=2, guild_permissions=discord.Permissions.none()))
        with patch('cogs.automod.respond', new=AsyncMock()):
            self.assertFalse(await authorize(cog, interaction))
            interaction.user.guild_permissions.administrator = True
            self.assertTrue(await authorize(cog, interaction))

    async def test_panel_rechecks_permissions(self):
        panel = SettingsPanel(NS(ready=True), 2)
        interaction = NS(guild=NS(owner_id=1), user=NS(id=2, guild_permissions=discord.Permissions.none()))
        with patch('cogs.automod.respond', new=AsyncMock()):
            self.assertFalse(await panel.interaction_check(interaction))
        panel.stop()

    async def test_registered_commands(self):
        cog = Automod(NS())
        self.assertEqual({cmd.name for cmd in cog.__cog_app_commands_group__.commands},
            {'config', 'enable', 'disable', 'filter', 'links', 'exceptions', 'history', 'test'})

    async def test_import_large_word_list_from_attachment(self):
        cog = Automod(NS())
        cog.repo.update = AsyncMock()
        words = [f'expressão proibida {number}' for number in range(377)]
        content = json.dumps({'words': words + [words[0]]}).encode('utf-8')
        attachment = NS(size=len(content), filename='palavras.json', read=AsyncMock(return_value=content))
        interaction = NS(guild=NS(id=10))
        with patch('cogs.automod.acknowledge', new=AsyncMock(return_value=True)), patch('cogs.automod.respond', new=AsyncMock()):
            await cog.filter_panel.callback(cog, interaction, attachment)
        cog.repo.update.assert_awaited_once_with(10, {'words': words})

    async def test_import_rejects_other_settings(self):
        cog = Automod(NS())
        cog.repo.update = AsyncMock()
        content = b'{"words": [], "enabled": true}'
        attachment = NS(size=len(content), filename='palavras.txt', read=AsyncMock(return_value=content))
        with patch('cogs.automod.acknowledge', new=AsyncMock(return_value=True)), patch('cogs.automod.respond', new=AsyncMock()):
            await cog.filter_panel.callback(cog, NS(guild=NS(id=10)), attachment)
        cog.repo.update.assert_not_awaited()

    async def test_import_rejects_oversize_file_before_download(self):
        cog = Automod(NS())
        cog.repo.update = AsyncMock()
        attachment = NS(size=65537, filename='palavras.json', read=AsyncMock())
        with patch('cogs.automod.acknowledge', new=AsyncMock(return_value=True)), patch('cogs.automod.respond', new=AsyncMock()):
            await cog.filter_panel.callback(cog, NS(), attachment)
        attachment.read.assert_not_awaited()
        cog.repo.update.assert_not_awaited()

    async def test_large_list_does_not_overflow_settings_modal(self):
        settings = {**copy.deepcopy(DEFAULTS), 'words': [f'expressão proibida {number}' for number in range(377)]}
        modal = SettingsModal(NS(), 'filter', settings)
        self.assertEqual(modal.value.default, '{}')
        modal.stop()

    async def test_registered_command_enforces_authorization(self):
        from discord.ext import commands
        bot = commands.Bot(command_prefix='+', intents=discord.Intents.none())
        cog = Automod(bot)
        cog.repo.verify = AsyncMock(return_value=True)
        try:
            await bot.add_cog(cog)
            group = bot.tree.get_command('automod')
            self.assertEqual(len(group.to_dict(bot.tree)['options']), 8)
            interaction = NS(guild=NS(owner_id=1), user=NS(id=2, guild_permissions=discord.Permissions.none()))
            with patch('cogs.automod.respond', new=AsyncMock()):
                self.assertFalse(await group.get_command('config')._check_can_run(interaction))
                interaction.user.guild_permissions.administrator = True
                self.assertTrue(await group.get_command('config')._check_can_run(interaction))
        finally:
            await bot.remove_cog('Automod')
            await bot.close()

    async def test_system_knowledge_is_filtered_after_aliasing_mentions(self):
        from ai.persona import _abreviar
        facts, mapping = _abreviar(['Use o canal <#123456789012345678>.', 'senha=fake-secret'])
        self.assertEqual(facts, ['Use o canal [canal1].'])
        self.assertEqual(mapping['canal1'], '<#123456789012345678>')

    async def test_repository_cache_and_update(self):
        pool = NS(fetchval=AsyncMock(return_value=json.dumps({'enabled': True})), execute=AsyncMock())
        repo = AutomodRepository()
        with patch('database.pool', pool):
            settings = await repo.settings(1)
            settings['words'].append('fake')
            self.assertEqual((await repo.settings(1))['words'], [])
            pool.fetchval.assert_awaited_once()
            await repo.update(1, {'observe': True})
            self.assertNotIn(1, repo.cache)

    async def reverse_fixture(self, current_matches=True, *, previous_reverted=False, previous=False, already_reverted=False):
        deadline = discord.utils.utcnow() + timedelta(minutes=30)
        prior = discord.utils.utcnow() + timedelta(minutes=5) if previous else None
        self.target.timed_out_until = deadline if current_matches else deadline + timedelta(minutes=10)
        row = dict(id=1, guild_id=1, user_id=2, applied_until=deadline, previous_until=prior,
            reverted_at=discord.utils.utcnow() if already_reverted else None)
        @asynccontextmanager
        async def context(value):
            yield value
        connection = NS(fetchrow=AsyncMock(return_value=row), fetchval=AsyncMock(return_value=previous_reverted), execute=AsyncMock())
        connection.transaction = Mock(side_effect=lambda: context(None))
        pool = NS(fetchval=AsyncMock(return_value=2), acquire=Mock(side_effect=lambda: context(connection)))
        with patch('database.pool', pool):
            result = await self.service.reverse(self.guild, 9, 1)
        return result, connection, prior

    async def test_reverse_matching_timeout(self):
        result, connection, _ = await self.reverse_fixture()
        self.target.timeout.assert_awaited_once_with(None, reason='Legacy Security • reversão 1 por 9')
        self.assertIn('restaurado', result)
        self.assertEqual(connection.execute.await_args.args[1:], (1, 9))

    async def test_reverse_preserves_independent_timeout(self):
        await self.reverse_fixture(current_matches=False)
        self.target.timeout.assert_not_awaited()

    async def test_reverse_restores_previous_timeout(self):
        _, _, previous = await self.reverse_fixture(previous=True)
        self.assertEqual(self.target.timeout.await_args.args[0], previous)

    async def test_reverse_does_not_restore_reverted_penalty(self):
        await self.reverse_fixture(previous=True, previous_reverted=True)
        self.assertIsNone(self.target.timeout.await_args.args[0])

    async def test_reverse_is_idempotent(self):
        with self.assertRaises(ValueError):
            await self.reverse_fixture(already_reverted=True)
        self.target.timeout.assert_not_awaited()

    async def test_raw_edits_cached_and_uncached(self):
        cog = Automod(NS())
        cog.ready = True
        message = self.message(text='oi')
        payload = NS(guild_id=1, data={'content': 'evil.test'}, cached_message=message, channel_id=3, message_id=1)
        await cog.on_raw_message_edit(payload)
        queued, edited = cog.queue.get_nowait()
        self.assertTrue(edited)
        self.assertEqual(queued.content, 'evil.test')
        self.assertEqual(message.content, 'oi')
        cog.queue.task_done()
        payload.cached_message = None
        cog.repo.settings = AsyncMock(return_value={'enabled': True})
        channel = NS(fetch_message=AsyncMock(return_value=self.message()))
        cog.bot.get_channel = Mock(return_value=channel)
        await cog.on_raw_message_edit(payload)
        self.assertEqual(cog.queue.qsize(), 1)

    async def test_database_failure_prevents_punishment(self):
        self.repo.claim = AsyncMock(side_effect=OSError('offline'))
        message = self.message()
        with self.assertRaises(OSError):
            await self.service.process(message)
        message.delete.assert_not_awaited()
        self.target.timeout.assert_not_awaited()

    async def test_logs_never_include_credentials(self):
        from automod.service import AutomodService
        from unittest.mock import patch
        channel = NS(id=7, send=AsyncMock())
        self.guild.get_channel = Mock(return_value=channel)
        message = self.message(text='senha=fake-private-value')
        settings = {**self.repo.config, 'log_channel_id': 7}
        with patch('automod.service.private_log_channel', return_value=True):
            await AutomodService.send_log(self.service, message, settings,
                Finding('credentials', 'severe', 'Possível exposição de credenciais'), 1, 'timeout', True)
        data = str(channel.send.await_args.kwargs['embed'].to_dict())
        self.assertNotIn('fake-private-value', data)
        self.assertNotIn(message.content, data)

    async def test_log_includes_deleted_link_as_text(self):
        channel = NS(send=AsyncMock())
        self.guild.get_channel = Mock(return_value=channel)
        message = self.message(text='Olha esse site: https://example.test/convite')
        with patch('automod.service.private_log_channel', return_value=True):
            await AutomodService.send_log(self.service, message, {**self.repo.config, 'log_channel_id': 7},
                Finding('links', 'light', 'Link não autorizado'), 1, 'warning', True)
        card = channel.send.await_args.kwargs['embed']
        field = next(field for field in card.fields if field.name == 'Mensagem excluída')
        self.assertIn(message.content, field.value)
        self.assertTrue(field.value.startswith('```\n'))
        self.assertEqual(channel.send.await_args.kwargs['allowed_mentions'].to_dict()['parse'], [])

    def test_log_preview_hides_sensitive_content_in_any_category(self):
        from automod.service import message_preview
        finding = Finding('links', 'light', 'Link não autorizado')
        for text in ['senha=fake-private-value', 'https://example.test/?email=pessoa%40example.test',
            'https://example.test/?%2574%256f%256b%2565%256e=fake-private-value', 'https://example.test/gore']:
            with self.subTest(text=text):
                preview = message_preview(text, finding)
                self.assertIn('ocultado', preview)
                self.assertNotIn(text, preview)
        for category in ['credentials', 'privacy', 'child_safety', 'gore', 'sexual']:
            self.assertIn('ocultado', message_preview('texto de teste', Finding(category, 'severe', 'Teste')))

    def test_log_preview_limits_length_and_neutralizes_formatting(self):
        from automod.service import message_preview
        finding = Finding('spam', 'light', 'Spam')
        preview = message_preview('``` @everyone <@123> **texto**\n' * 100, finding)
        self.assertLessEqual(len(preview), 1024)
        self.assertEqual(preview.count('```'), 2)
        self.assertNotIn('@everyone', preview)
        self.assertIn('truncado', preview)


if __name__ == '__main__':
    unittest.main()
