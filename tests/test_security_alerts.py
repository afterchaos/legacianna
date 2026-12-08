import asyncio
from datetime import timedelta
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, Mock, patch

import discord

from security.audit import Audit, MAX_ALERT_GROUPS
from security.guard import RoleGuard
import helpers as fixtures


class GroupedAlertTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.message = NS(edit=AsyncMock())
        self.channel = NS(send=AsyncMock(return_value=self.message))
        self.bot = NS(get_guild=Mock(return_value=NS(get_channel=Mock(return_value=self.channel))))
        self.audit = Audit(self.bot)
        self.now = discord.utils.utcnow()
        self.initial_delay = patch('security.audit.ALERT_INITIAL_DELAY', 0)
        self.edit_interval = patch('security.audit.ALERT_EDIT_INTERVAL', 0)
        self.initial_delay.start()
        self.edit_interval.start()
        self.logger = patch('security.audit.log')
        self.logger.start()
        # Delivery/routing privacy is covered by test_log_channels; these tests
        # isolate grouping with lightweight channel doubles.
        privacy = patch('protection.common.log_channels.private_log_channel', return_value=True)
        privacy.start()
        self.addCleanup(privacy.stop)
        self.addCleanup(self.initial_delay.stop)
        self.addCleanup(self.edit_interval.stop)
        self.addCleanup(self.logger.stop)
        self.worker = asyncio.create_task(self.audit.worker())

    async def asyncTearDown(self):
        self.worker.cancel()
        await asyncio.gather(self.worker, return_exceptions=True)

    async def drain(self):
        await asyncio.wait_for(self.audit.queue.join(), timeout=2)

    def notify(self, action='Cargo alterado', *, guild_id=10, observed=None, critical=True):
        self.audit.notify(guild_id, 70, action, 'Evento de teste', group_key='role_activity',
                          observed_at=observed or self.now, critical=critical,
                          fields=[('Cargo', '<@&20>\nID: `20`', True)])

    async def test_burst_sends_one_message_with_all_events(self):
        for action in ['Cargo criado'] + ['Posição alterada'] * 25 + ['Cargo atribuído']:
            self.notify(action)
        await self.drain()
        self.channel.send.assert_awaited_once()
        self.message.edit.assert_not_awaited()
        card = self.channel.send.await_args.kwargs['embed']
        self.assertEqual(card.fields[0].value, '27')
        self.assertIn('Posição alterada · 25', card.fields[1].value)

    async def test_next_event_edits_same_message(self):
        self.notify('Cargo criado')
        await self.drain()
        self.notify('Posição alterada', observed=self.now+timedelta(seconds=10))
        await self.drain()
        self.notify('Cargo atribuído', observed=self.now+timedelta(seconds=20))
        await self.drain()
        self.channel.send.assert_awaited_once()
        self.assertEqual(self.message.edit.await_count, 2)
        self.assertEqual(self.message.edit.await_args.kwargs['embed'].fields[0].value, '3')

    async def test_delayed_processing_groups_by_gateway_time(self):
        self.notify('Cargo criado', observed=self.now-timedelta(minutes=5))
        await self.drain()
        self.notify('Posição alterada', observed=self.now-timedelta(minutes=5, seconds=-2))
        await self.drain()
        self.channel.send.assert_awaited_once()
        self.message.edit.assert_awaited_once()

    async def test_new_sequence_after_quiet_period_gets_new_notice(self):
        self.notify()
        await self.drain()
        self.notify(observed=self.now+timedelta(seconds=31))
        await self.drain()
        self.assertEqual(self.channel.send.await_count, 2)

    async def test_continuous_sequence_keeps_one_notice(self):
        for seconds in (0, 25, 50, 75, 100):
            self.notify(observed=self.now+timedelta(seconds=seconds))
            await self.drain()
        self.channel.send.assert_awaited_once()
        self.assertEqual(self.message.edit.await_args.kwargs['embed'].fields[0].value, '5')

    async def test_servers_are_not_combined(self):
        self.notify(guild_id=10)
        self.notify(guild_id=11)
        await self.drain()
        self.assertEqual(self.channel.send.await_count, 2)
        self.assertEqual(len(self.audit.groups), 2)

    async def test_other_administrative_notifications_stay_separate(self):
        self.audit.notify(10,70,'Configuração atualizada','Teste')
        self.audit.notify(10,70,'Confiança alterada','Teste')
        await self.drain()
        self.assertEqual(self.channel.send.await_count, 2)

    async def test_cannot_edit_does_not_flood_new_messages(self):
        self.notify()
        await self.drain()
        self.message.edit.side_effect = discord.Forbidden(NS(status=403,reason='Forbidden'),'denied')
        for _ in range(3):
            self.notify()
            await self.drain()
        self.channel.send.assert_awaited_once()

    async def test_events_arriving_during_send_are_not_lost(self):
        async def send(**kwargs):
            self.notify('Cargo atribuído')
            return self.message
        self.channel.send.side_effect=send
        self.notify('Cargo criado')
        await self.drain()
        self.channel.send.assert_awaited_once()
        self.message.edit.assert_awaited_once()
        self.assertEqual(self.message.edit.await_args.kwargs['embed'].fields[0].value,'2')

    async def test_group_retains_critical_severity(self):
        self.notify(critical=False)
        self.notify(critical=True)
        await self.drain()
        self.assertEqual(self.channel.send.await_args.kwargs['embed'].colour.value, 0xC94646)

    async def test_group_state_is_bounded(self):
        for guild_id in range(1,MAX_ALERT_GROUPS+20):
            self.notify(guild_id=guild_id)
        self.assertLessEqual(len(self.audit.groups),MAX_ALERT_GROUPS)
        self.assertLessEqual(self.audit.queue.qsize(),128)
        await self.drain()

    async def check_owner_and_nonowner_sequence(self, actor_id):
        fixture=fixtures.SecurityFixture()
        await fixture.asyncSetUp()
        fixture.service.audit=self.audit
        fixture.role.permissions=discord.Permissions(manage_roles=True)
        fixture.repo.protections[fixture.role.id] = {'requires_approval': False}
        guard=RoleGuard(fixture.service)
        entry=NS(id=800,user=NS(id=actor_id),reason=None)
        guard.position_audit=AsyncMock(return_value=entry)
        before_role=fixtures.Role(fixture.guild,position=2,permissions=fixture.role.permissions.value)
        before_member=NS(guild=fixture.guild,id=4,roles=[])
        fixture.target.roles=[fixture.role]
        with patch('security.guard.match_structure_audit',new=AsyncMock(return_value=entry)), \
             patch('security.guard.match_role_audit',new=AsyncMock(return_value=entry)):
            await guard.role(None,fixture.role,self.now)
            await guard.role(before_role,fixture.role,self.now)
            await guard.member(before_member,fixture.target,self.now)
        await self.drain()
        self.assertEqual(self.channel.send.await_count, 0 if actor_id == fixture.guild.owner_id else 2)
        actions = [row[2] for row in fixture.repo.logs]
        if actor_id != fixture.guild.owner_id:
            self.assertIn('sensitive_role_created', actions)
            self.assertIn('role_position_changed', actions)
            fixture.target.remove_roles.assert_awaited_once()
            self.assertIn('protected_role_reversal', actions)
        else:
            fixture.target.remove_roles.assert_not_awaited()
            self.assertEqual(actions, [])

    async def test_real_owner_sequence_has_no_notice_or_individual_audits(self):
        await self.check_owner_and_nonowner_sequence(1)

    async def test_nonowner_sequence_one_notice_and_containment_still_runs(self):
        await self.check_owner_and_nonowner_sequence(2)

    async def test_reorder_updates_many_roles_but_sends_one_notice(self):
        fixture=fixtures.SecurityFixture()
        await fixture.asyncSetUp()
        fixture.service.audit=self.audit
        fixture.repo.protection={'requires_approval':True}
        guard=RoleGuard(fixture.service)
        guard.position_audit=AsyncMock(return_value=None)
        with patch('security.guard.match_structure_audit',new=AsyncMock(return_value=None)):
            for index in range(20):
                before=fixtures.Role(fixture.guild,role_id=100+index,position=2+index)
                after=fixtures.Role(fixture.guild,role_id=100+index,position=3+index)
                await guard.role(before,after,self.now)
        await self.drain()
        self.channel.send.assert_awaited_once()
        self.assertEqual(len(fixture.repo.logs),20)
        card=self.channel.send.await_args.kwargs['embed']
        self.assertFalse(any(field.name == 'Eventos reunidos' for field in card.fields))
        self.assertFalse(any(field.name == 'Cargo' for field in card.fields))
        self.assertLessEqual(len(card),6000)

    async def test_cosmetic_changes_do_not_alert(self):
        fixture=fixtures.SecurityFixture()
        await fixture.asyncSetUp()
        fixture.service.audit=self.audit
        fixture.repo.protection={'requires_approval':True}
        before=fixtures.Role(fixture.guild,position=3)
        before.name='Antigo'
        before.colour=0
        fixture.role.name='Novo'
        fixture.role.colour=0xFF0000
        await RoleGuard(fixture.service).role(before,fixture.role,self.now)
        await self.drain()
        self.channel.send.assert_not_awaited()
        self.assertEqual(fixture.repo.logs,[])

    async def test_only_directly_moved_role_is_named_and_audit_is_shared(self):
        fixture=fixtures.SecurityFixture()
        await fixture.asyncSetUp()
        fixture.service.audit=self.audit
        fixture.repo.protection={'requires_approval':True}
        entry=NS(id=1234,target=NS(id=20),user=NS(id=3),created_at=self.now,
                 before=NS(position=3),after=NS(position=30))
        calls=[]
        async def audit_logs(**kwargs):
            calls.append(kwargs)
            yield entry
        fixture.guild.audit_logs=audit_logs
        guard=RoleGuard(fixture.service)
        for index in range(20):
            before=fixtures.Role(fixture.guild,role_id=100+index,position=4+index)
            after=fixtures.Role(fixture.guild,role_id=100+index,position=3+index)
            await guard.role(before,after,self.now)
        before=fixtures.Role(fixture.guild,role_id=20,position=3)
        after=fixtures.Role(fixture.guild,role_id=20,position=30)
        await guard.role(before,after,self.now)
        await self.drain()
        self.channel.send.assert_awaited_once()
        card=self.channel.send.await_args.kwargs['embed']
        cargo=next(field.value for field in card.fields if field.name=='Cargo')
        self.assertEqual(cargo,'<@&20>\nID: `20`')
        self.assertFalse(any(field.name == 'Eventos reunidos' for field in card.fields))
        self.assertEqual(len(calls),1)
        self.assertEqual(fixture.repo.logs[-1][2],'role_position_changed')
        self.assertTrue(all(log[2]=='role_position_observed' for log in fixture.repo.logs[:-1]))

    async def test_unavailable_position_audit_emits_one_generic_notice_without_role_accusations(self):
        fixture=fixtures.SecurityFixture()
        await fixture.asyncSetUp()
        fixture.service.audit=self.audit
        calls=[]
        async def audit_logs(**kwargs):
            calls.append(kwargs)
            raise discord.Forbidden(NS(status=403,reason='Forbidden'),'denied')
            yield
        fixture.guild.audit_logs=audit_logs
        guard=RoleGuard(fixture.service)
        for index in range(6):
            await guard.role(fixtures.Role(fixture.guild,role_id=100+index,position=4+index),
                             fixtures.Role(fixture.guild,role_id=100+index,position=3+index),self.now)
        await self.drain()
        self.channel.send.assert_awaited_once()
        card=self.channel.send.await_args.kwargs['embed']
        self.assertFalse(any(field.name=='Cargo' for field in card.fields))
        self.assertFalse(any(field.name == 'Eventos reunidos' for field in card.fields))
        self.assertEqual(len(calls),1)
        self.assertTrue(all(log[3]['details']['result']=='observed_only' for log in fixture.repo.logs))

    async def test_permission_escalation_still_alerts_without_attribution(self):
        fixture=fixtures.SecurityFixture()
        await fixture.asyncSetUp()
        fixture.service.audit=self.audit
        before=fixtures.Role(fixture.guild,permissions=0)
        after=fixtures.Role(fixture.guild,permissions=discord.Permissions(administrator=True).value)
        with patch('security.guard.match_structure_audit',new=AsyncMock(return_value=None)):
            await RoleGuard(fixture.service).role(before,after,self.now)
        await self.drain()
        self.channel.send.assert_awaited_once()
        self.assertEqual(fixture.repo.logs[-1][2],'role_permissions_changed')
        card=self.channel.send.await_args.kwargs['embed']
        self.assertEqual(next(field.value for field in card.fields if field.name=='Cargo'),'<@&20>\nID: `20`')
        self.assertEqual(card.colour.value,0xC94646)

    async def test_direct_position_match_requires_role_and_exact_diff(self):
        fixture=fixtures.SecurityFixture()
        await fixture.asyncSetUp()
        entry=NS(id=1234,target=NS(id=20),user=NS(id=2),created_at=self.now,
                 before=NS(position=3),after=NS(position=7))
        async def audit_logs(**kwargs):
            yield entry
        fixture.guild.audit_logs=audit_logs
        guard=RoleGuard(fixture.service)
        before=fixtures.Role(fixture.guild,role_id=20,position=3)
        after=fixtures.Role(fixture.guild,role_id=20,position=7)
        self.assertIs(await guard.position_audit(fixture.guild,before,after,self.now),entry)
        after.position=8
        self.assertIsNone(await guard.position_audit(fixture.guild,before,after,self.now))
        after.id=21
        after.position=7
        self.assertIsNone(await guard.position_audit(fixture.guild,before,after,self.now))

    async def test_repeated_confirmed_position_event_is_deduplicated(self):
        fixture=fixtures.SecurityFixture()
        await fixture.asyncSetUp()
        fixture.service.audit=self.audit
        guard=RoleGuard(fixture.service)
        entry=NS(id=1234,target=NS(id=20),user=NS(id=2),created_at=self.now,
                 before=NS(position=3),after=NS(position=7))
        guard.position_audit=AsyncMock(return_value=entry)
        before=fixtures.Role(fixture.guild,position=3)
        after=fixtures.Role(fixture.guild,position=7)
        await guard.role(before,after,self.now)
        await guard.role(before,after,self.now)
        await self.drain()
        self.channel.send.assert_awaited_once()
        self.assertEqual(len(fixture.repo.logs),1)


if __name__=='__main__':
    unittest.main()
