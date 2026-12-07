import asyncio
import json
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch
from contextlib import asynccontextmanager

import discord

import test_protection as controls
from cogs.ui.security.logs import LogChannelsPanel
from protection.common.log_channels import CATEGORIES, category_for, destination, remember_routes, validate_routes
from security.audit import Audit
from security.policy import SecurityError


class RoutingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.guild = NS(id=10, me=NS(id=99), default_role=NS(id=10))
        self.channels = {}
        for number in (70, 101, 102, 103):
            channel = Mock(spec=discord.TextChannel)
            channel.id, channel.guild = number, self.guild
            channel.permissions_for = lambda role: discord.Permissions.none() if role is self.guild.default_role else discord.Permissions.all()
            channel.send = AsyncMock(return_value=NS(edit=AsyncMock()))
            self.channels[number] = channel
        self.guild.get_channel = self.channels.get
        self.bot = NS(get_guild=lambda number: self.guild)

    async def deliver(self, audit):
        worker = asyncio.create_task(audit.worker())
        try:
            await asyncio.wait_for(audit.queue.join(), 2)
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    async def test_categories_have_distinct_purposes(self):
        cases = {'Cargo alterado': 'cargos', 'AntiRaid • nível atualizado': 'antiraid',
            'AntiRaid • quarentena': 'quarentena', 'AntiRaid • liberação': 'quarentena',
            'AntiRaid • reconstrução iniciada': 'recuperacao', 'AntiRaid • resultado da contenção': 'punicoes',
            'Configuração de segurança': 'sistema', 'AntiRaid • fila saturada': 'sistema'}
        for title, expected in cases.items():
            self.assertEqual(category_for(title), expected)

    async def test_database_routes_are_cached_and_categories_fall_back_independently(self):
        pool = NS(fetchval=AsyncMock(return_value=json.dumps({'antiraid': 101})))
        with patch('database.pool', pool):
            self.assertEqual(await destination(self.bot, 10, 'antiraid', 70), (101, True))
            self.assertEqual(await destination(self.bot, 10, 'cargos', 70), (70, False))
            pool.fetchval.assert_awaited_once()

    async def test_events_go_to_their_selected_channels(self):
        remember_routes(self.bot, 10, {'cargos': 101, 'quarentena': 102, 'recuperacao': 103})
        audit = Audit(self.bot)
        audit.notify(10, 70, 'Cargo alterado', 'event')
        audit.notify(10, 70, 'AntiRaid • quarentena', 'event')
        audit.notify(10, 70, 'AntiRaid • reconstrução concluída', 'event')
        await self.deliver(audit)
        for number in (101, 102, 103):
            self.channels[number].send.assert_awaited_once()
        self.channels[70].send.assert_not_awaited()

    async def test_unconfigured_category_uses_existing_general_channel(self):
        remember_routes(self.bot, 10, {'antiraid': 101})
        audit = Audit(self.bot)
        audit.notify(10, 70, 'Cargo alterado', 'event')
        await self.deliver(audit)
        self.channels[70].send.assert_awaited_once()
        self.channels[101].send.assert_not_awaited()

    async def test_configured_category_works_even_without_general_channel(self):
        remember_routes(self.bot, 10, {'sistema': 101})
        audit = Audit(self.bot)
        audit.notify(10, None, 'Configuração de segurança', 'event')
        await self.deliver(audit)
        self.channels[101].send.assert_awaited_once()

    async def test_public_or_deleted_destination_uses_only_private_fallback(self):
        self.channels[101].permissions_for = lambda role: discord.Permissions.all()
        remember_routes(self.bot, 10, {'antiraid': 101, 'quarentena': 999})
        audit = Audit(self.bot)
        audit.notify(10, 70, 'AntiRaid • nível atualizado', 'event')
        audit.notify(10, 70, 'AntiRaid • liberação', 'event')
        await self.deliver(audit)
        self.channels[101].send.assert_not_awaited()
        self.assertEqual(self.channels[70].send.await_count, 2)

    async def test_grouping_never_mixes_categories_even_with_same_correlation(self):
        from protection.common.coordination import coordinator
        audit = Audit(self.bot)
        async with coordinator(self.bot).actor(10, 2):
            audit.notify(10, 70, 'AntiRaid • nível atualizado', 'raid')
            audit.notify(10, 70, 'AntiRaid • quarentena', 'quarantine')
        self.assertEqual(len(audit.groups), 2)
        self.assertEqual({group.category for group in audit.groups.values()}, {'antiraid', 'quarentena'})

    async def test_invalid_categories_and_ids_are_rejected(self):
        for routes in ({'unknown': 70}, {'cargos': True}, {'cargos': -1}, {'cargos': '70'}):
            with self.assertRaises(SecurityError):
                validate_routes(routes)

    async def test_automod_timeout_is_sent_to_punishment_channel(self):
        from automod.service import AutomodService
        from automod.rules import Finding
        remember_routes(self.bot, 10, {'mensagens': 101, 'punicoes': 102})
        service = AutomodService(self.bot, NS())
        message = NS(guild=self.guild, author=NS(id=2), channel=NS(id=30), content='Flood')
        await service.send_log(message, {'log_channel_id': 70}, Finding('spam', 'light', 'Flood de mensagens'),
                               1, 'timeout', True)
        self.channels[102].send.assert_awaited_once()
        self.channels[101].send.assert_awaited_once()
        report = self.channels[101].send.await_args.kwargs['embed']
        punishment = self.channels[102].send.await_args.kwargs['embed']
        self.assertTrue(any(field.name == 'Ocorrência' and field.value == '1' for field in report.fields))
        self.assertTrue(any(field.name == 'Ocorrência' and field.value == '1' for field in punishment.fields))
        self.assertFalse(any(field.name == 'Mensagem excluída' for field in punishment.fields))

    async def test_selected_log_channels_are_not_locked_down(self):
        import test_antiraid as base
        fixture = base.ServiceTests()
        await fixture.asyncSetUp()
        remember_routes(fixture.bot, 10, {'antiraid': 20})
        await fixture.service.transition(fixture.guild, fixture.repo.config, fixture.repo.current, 3,
                                         base.structural_evidence())
        self.assertEqual(fixture.channels[20].slowmode_delay, 2)
        fixture.channels[20].set_permissions.assert_not_awaited()

    async def test_recovery_remaps_destinations_and_falls_back_for_missing_channels(self):
        from protection.recovery.repository import RecoveryRepository
        @asynccontextmanager
        async def transaction():
            yield
        async def fetchval(sql, *args):
            return json.dumps({'antiraid': 11, 'quarentena': 12}) if 'SELECT log_channels' in sql else None
        connection = NS(transaction=transaction, fetchval=AsyncMock(side_effect=fetchval),
                        fetch=AsyncMock(return_value=[]), execute=AsyncMock())
        @asynccontextmanager
        async def acquire(**kwargs):
            yield connection
        repository = RecoveryRepository(NS(db=NS(acquire=acquire), cache={}))
        await repository.remap_settings(10, {}, {'11': 111}, {'log_channel_id': 999, 'quarantine_role_id': 21})
        write = next(call for call in connection.execute.await_args_list if call.args[0].startswith('UPDATE security_settings'))
        self.assertEqual(json.loads(write.args[3]), {'antiraid': 111, 'quarentena': 999})


class LogConfigurationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = controls.ConfigurationTests()
        await self.fixture.asyncSetUp()
        self.f = self.fixture
        self.f.guild.get_channel = lambda number: NS(id=number)

    async def test_save_is_atomic_and_updates_only_touched_categories(self):
        f = self.f
        f.current['cargos']['log_channels'] = {'cargos': 80, 'antiraid': 81}
        with patch('protection.configuration.private_log_channel', return_value=True):
            await f.configuration.update(f.guild, f.actor, {}, log_patch={'mensagens': 90, 'antiraid': None})
        changes = f.cogs['Security'].repo.log.await_args.kwargs['details']['after']
        self.assertEqual(changes, {'cargos': {'log_channels': {'cargos': 80, 'mensagens': 90}}})
        self.assertEqual(f.transactions, ['commit'])
        self.assertEqual(f.bot.protection_log_routes[10][1], {'cargos': 80, 'mensagens': 90})

    async def test_public_channels_and_verification_channel_are_rejected_before_write(self):
        f = self.f
        with patch('protection.configuration.private_log_channel', return_value=False):
            with self.assertRaises(SecurityError):
                await f.configuration.update(f.guild, f.actor, {}, log_patch={'mensagens': 90})
        f.current['antiraid']['verification_channel_id'] = 90
        with patch('protection.configuration.private_log_channel', return_value=True):
            with self.assertRaises(SecurityError):
                await f.configuration.update(f.guild, f.actor, {}, log_patch={'mensagens': 90})
        f.connection.execute.assert_not_awaited()

    async def test_log_panel_exposes_every_category_and_existing_destinations(self):
        view = LogChannelsPanel(NS(), 10, 1, {'mensagens': 90})
        category_picker = next(item for item in view.children if isinstance(item, discord.ui.Select))
        self.assertEqual({option.value for option in category_picker.options}, set(CATEGORIES))
        self.assertEqual(view.channel_picker.default_values[0].id, 90)
        self.assertIn('<#90>', view.summary())
        view.to_components()
        view.stop()
