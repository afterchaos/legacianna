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

    async def test_unrelated_reserved_general_is_not_used(self):
        remember_routes(self.bot, 10, {'mensagens': 70})
        audit = Audit(self.bot)
        audit.notify(10, 70, 'Proteção administrativa • resultado da contenção', 'Incidente #1')
        await self.deliver(audit)
        self.channels[70].send.assert_not_awaited()

    async def test_explicit_shared_mapping_is_respected(self):
        remember_routes(self.bot, 10, {'mensagens': 70, 'antinuke': 70})
        audit = Audit(self.bot)
        audit.notify(10, 70, 'Proteção administrativa • resultado da contenção', 'Incidente #1')
        await self.deliver(audit)
        self.channels[70].send.assert_awaited_once()

    async def test_public_general_is_never_used_for_security_details(self):
        remember_routes(self.bot, 10, {})
        self.channels[70].permissions_for = lambda role: discord.Permissions.all()
        audit = Audit(self.bot)
        audit.notify(10, 70, 'Cargo alterado', 'Dados privados')
        await self.deliver(audit)
        self.channels[70].send.assert_not_awaited()

    async def test_single_group_event_keeps_title_description_and_fields(self):
        audit = Audit(self.bot)
        audit.notify(10, 70, 'Cargo alterado', 'Cargo da pessoa 123 removido.',
                     group_key='one', fields=[('Resultado', 'Cargo removido', False)])
        group = next(iter(audit.groups.values()))
        group.next_update = 0
        await self.deliver(audit)
        card = self.channels[70].send.await_args.kwargs['embed']
        self.assertEqual(card.title, 'Cargo alterado')
        self.assertEqual(card.description, 'Cargo da pessoa 123 removido.')
        self.assertEqual(card.fields[0].name, 'Resultado')

    async def test_same_operation_retry_is_deduplicated_but_distinct_incidents_remain(self):
        from protection.common.coordination import coordinator
        audit = Audit(self.bot)
        async with coordinator(self.bot).actor(10, 2):
            for details in ('Incidente #1', 'Incidente #1', 'Incidente #2'):
                audit.notify(10, 70, 'Cargo alterado', details)
        group = next(iter(audit.groups.values()))
        self.assertEqual(group.count, 2)
        self.assertIn('Incidente #1', group.card().description)
        self.assertIn('Incidente #2', group.card().description)

    async def test_automod_shared_destination_sends_one_complete_report(self):
        from automod.service import AutomodService
        from automod.rules import Finding
        remember_routes(self.bot, 10, {'mensagens': 101, 'punicoes': 101})
        message = NS(guild=self.guild, author=NS(id=2), channel=NS(id=30), content='Flood')
        await AutomodService(self.bot, NS()).send_log(message, {'log_channel_id': 70},
            Finding('spam', 'light', 'Flood de mensagens'), 1, 'timeout', True)
        self.channels[101].send.assert_awaited_once()
        card = self.channels[101].send.await_args.kwargs['embed']
        self.assertTrue(any(field.name == 'Mensagem excluída' for field in card.fields))
        self.assertTrue(any(field.name == 'Medida' for field in card.fields))

    async def test_antiraid_description_does_not_override_category_or_repeat(self):
        from antiraid.service import AntiRaidService
        audit = Audit(self.bot)
        self.bot.get_cog = lambda name: NS(audit=audit)
        service = AntiRaidService(self.bot, NS())
        await service.notify(self.guild, {'log_channel_id': 70}, 'AntiRaid • incidente encerrado',
                             'As quarentenas pendentes permanecem para revisão.')
        item = audit.queue.get_nowait()
        self.assertEqual(item[-1], 'antiraid')
        self.assertIsNone(item[-2])
        audit.queue.task_done()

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

    async def test_administrative_incident_uses_roles_before_message_general(self):
        remember_routes(self.bot,10,{'mensagens':70,'cargos':102,'punicoes':103})
        audit=Audit(self.bot)
        audit.notify(10,70,'Proteção administrativa • resultado da contenção','Incidente')
        await self.deliver(audit)
        self.channels[102].send.assert_awaited_once()
        self.channels[70].send.assert_not_awaited()

    async def test_explicit_administrative_destination_has_priority(self):
        remember_routes(self.bot,10,{'mensagens':70,'antinuke':101,'cargos':102,'punicoes':103})
        audit=Audit(self.bot)
        audit.notify(10,70,'Proteção administrativa • resultado da contenção','Incidente')
        await self.deliver(audit)
        self.channels[101].send.assert_awaited_once()
        self.channels[102].send.assert_not_awaited()
        self.channels[70].send.assert_not_awaited()

    async def test_invalid_administrative_destination_tries_related_private_routes(self):
        remember_routes(self.bot,10,{'mensagens':70,'antinuke':999,'cargos':101,'punicoes':103})
        self.channels[101].permissions_for=lambda role:discord.Permissions.all()
        audit=Audit(self.bot)
        audit.notify(10,70,'Proteção administrativa • resultado da contenção','Incidente')
        await self.deliver(audit)
        self.channels[103].send.assert_awaited_once()
        self.channels[101].send.assert_not_awaited()
        self.channels[70].send.assert_not_awaited()

    async def test_expired_cached_routes_survive_transient_database_failure(self):
        remember_routes(self.bot,10,{'mensagens':70,'antinuke':102})
        cached=self.bot.protection_log_routes[10]
        self.bot.protection_log_routes[10]=(cached[0]-61,cached[1])
        pool=NS(fetchval=AsyncMock(side_effect=OSError('Database temporarily unavailable')))
        with patch('database.pool',pool):
            self.assertEqual(await destination(self.bot,10,'antinuke',70),(102,True))

    async def test_expired_cached_routes_are_used_while_pool_is_offline(self):
        remember_routes(self.bot,10,{'antinuke':102})
        cached=self.bot.protection_log_routes[10]
        self.bot.protection_log_routes[10]=(cached[0]-61,cached[1])
        with patch('database.pool',None):
            self.assertEqual(await destination(self.bot,10,'antinuke',70),(102,True))

    async def test_administrative_executor_category_is_explicitly_punishment(self):
        from security.administration.service import AntiNukeService
        remember_routes(self.bot,10,{'mensagens':70,'antinuke':102,'punicoes':103})
        audit=Audit(self.bot)
        self.bot.get_cog=lambda name:NS(audit=audit) if name=='Security' else None
        repo=NS(db=NS(execute=AsyncMock(),fetchval=AsyncMock(return_value=70)))
        service=AntiNukeService(NS(bot=self.bot,repo=repo))
        await service.notify(self.guild,{},'AntiRaid • resultado da contenção','Cargo removido',category='punicoes')
        await self.deliver(audit)
        self.channels[103].send.assert_awaited_once()
        self.channels[102].send.assert_not_awaited()
        self.channels[70].send.assert_not_awaited()

    async def test_grouped_administrative_report_keeps_its_route(self):
        from protection.common.coordination import coordinator
        remember_routes(self.bot,10,{'mensagens':70,'cargos':102})
        audit=Audit(self.bot)
        async with coordinator(self.bot).actor(10,2):
            audit.notify(10,70,'Proteção administrativa • resultado da contenção','Incidente')
        for group in audit.groups.values():
            group.next_update=0
        await self.deliver(audit)
        self.channels[102].send.assert_awaited_once()
        self.channels[70].send.assert_not_awaited()

    async def test_executor_does_not_send_empty_punishment_card(self):
        import test_antiraid as base
        fixture=base.ServiceTests()
        await fixture.asyncSetUp()
        settings={**fixture.repo.config,'timeout_attackers':False}
        result=await fixture.service.containment.apply(fixture.member,settings,{'incident_id':1})
        self.assertIsNotNone(result)
        fixture.audit.notify.assert_not_called()

    async def test_administrative_executor_keeps_journal_without_second_report(self):
        import test_antiraid as base
        fixture = base.ServiceTests()
        await fixture.asyncSetUp()
        fixture.legitimate.permissions = discord.Permissions(administrator=True)
        state = {'incident_id': 'antinuke-1'}
        await fixture.service.containment.apply(fixture.member,
            {**fixture.repo.config, 'timeout_attackers': False, 'notify_containment': False}, state)
        fixture.member.remove_roles.assert_awaited_once()
        fixture.audit.notify.assert_not_called()
        self.assertTrue(state['containment_report']['removed_roles'])

    async def test_executor_marks_real_power_removal_as_punishment(self):
        import test_antiraid as base
        fixture=base.ServiceTests()
        await fixture.asyncSetUp()
        fixture.legitimate.permissions=discord.Permissions(administrator=True)
        settings={**fixture.repo.config,'timeout_attackers':False}
        await fixture.service.containment.apply(fixture.member,settings,{'incident_id':1})
        fixture.member.remove_roles.assert_awaited_once()
        self.assertEqual(fixture.audit.notify.call_args.kwargs['category'],'punicoes')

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

    async def test_public_channels_are_rejected_and_old_verification_can_be_reused(self):
        f = self.f
        with patch('protection.configuration.private_log_channel', return_value=False):
            with self.assertRaises(SecurityError):
                await f.configuration.update(f.guild, f.actor, {}, log_patch={'mensagens': 90})
        f.current['antiraid']['verification_channel_id'] = 90
        f.connection.execute.assert_not_awaited()
        with patch('protection.configuration.private_log_channel', return_value=True):
            await f.configuration.update(f.guild, f.actor, {}, log_patch={'mensagens': 90})
        f.connection.execute.assert_awaited()

    async def test_log_panel_exposes_every_category_and_existing_destinations(self):
        view = LogChannelsPanel(NS(), 10, 1, {'mensagens': 90})
        category_picker = next(item for item in view.children if isinstance(item, discord.ui.Select))
        self.assertEqual({option.value for option in category_picker.options}, set(CATEGORIES) - {'quarentena'})
        self.assertEqual(view.channel_picker.default_values[0].id, 90)
        self.assertIn('<#90>', view.summary())
        view.to_components()
        view.stop()

    async def test_panel_shows_administrative_alternative_instead_of_message_general(self):
        view=LogChannelsPanel(NS(),10,1,{'mensagens':90,'cargos':91})
        line=next(line for line in view.summary().splitlines() if '**Proteção administrativa:**' in line)
        self.assertIn('<#91>',line)
        self.assertNotIn('<#90>',line)
        view.stop()
