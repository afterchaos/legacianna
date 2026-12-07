from datetime import timedelta
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, Mock, patch

import discord

from helpers import SecurityFixture
from cogs.security import ApprovalView, Security, acknowledge, respond
from security.guard import RoleGuard, match_role_audit, match_structure_audit
from security.policy import SecurityError, hierarchy, snowflake, is_security_owner
from security.repository import Repository

class SecurityTests(SecurityFixture, unittest.IsolatedAsyncioTestCase):
    async def test_departure_revokes_current_protected_role_permissions(self):
        self.repo.authorizations[(self.actor.id, self.role.id)] = {'can_grant': True, 'can_revoke': True}
        await self.service.depart(self.actor)
        self.assertNotIn(self.actor.id, self.repo.users)
        self.assertNotIn((self.actor.id, self.role.id), self.repo.authorizations)
        self.assertEqual(self.repo.logs[-1][2], 'member_departed')

    async def test_retired_settings_cannot_be_reenabled(self):
        for key, value in {'restore_removals': True, 'contain_unknown': True, 'lockdown': True,
                           'approval_channel_id': 71, 'request_ttl': 86400}.items():
            with self.subTest(key=key), self.assertRaises(SecurityError):
                await self.service.configure(self.guild, self.proprietor, {key: value}, 'test')

    async def test_disabled_by_default(self):
        c=NS(fetchrow=AsyncMock(return_value=None))
        self.assertFalse((await Repository().settings(c,10))['enabled'])

    async def test_configured_owner_keeps_discord_hierarchy(self):
        self.role.position=9
        with patch('config.SECURITY_OWNER_IDS',[2]):
            with self.assertRaises(SecurityError):
                hierarchy(self.guild,self.actor,self.target,self.role)

    async def test_owner_config_ignores_invalid_values_and_real_owner_remains(self):
        with patch('config.SECURITY_OWNER_IDS',['2',True,None]):
            self.assertFalse(is_security_owner(self.guild,2))
            self.assertTrue(is_security_owner(self.guild,1))

    async def test_configured_owner_can_sync_commands(self):
        from discord.ext import commands
        bot=commands.Bot(command_prefix='+',intents=discord.Intents.default())
        cog=Security(bot)
        ctx=NS(author=self.actor,guild=self.guild,reply=AsyncMock())
        with patch('config.SECURITY_OWNER_IDS',[2]), patch.object(bot.tree,'copy_global_to') as copy_commands, patch.object(bot.tree,'sync',new=AsyncMock(return_value=[])) as sync:
            await cog.security_sync.callback(cog,ctx)
        copy_commands.assert_called_once_with(guild=self.guild)
        sync.assert_awaited_once_with(guild=self.guild)
        await bot.close()

    async def test_persistent_view(self):
        self.assertTrue(ApprovalView(NS()).is_persistent())

    async def test_new_sensitive_role_alerts_without_mutating_discord(self):
        self.role.permissions=discord.Permissions(manage_webhooks=True)
        with patch('security.guard.match_structure_audit',new=AsyncMock(return_value=None)):
            await RoleGuard(self.service).role(None,self.role,discord.utils.utcnow())
        self.assertEqual(self.repo.logs[-1][2],'sensitive_role_created')
        self.target.remove_roles.assert_not_awaited()

    async def test_channel_escalation_alerts(self):
        channel=NS(id=60,guild=self.guild,overwrites={self.role:discord.PermissionOverwrite(manage_channels=True)})
        with patch('security.guard.match_structure_audit',new=AsyncMock(return_value=None)):
            await RoleGuard(self.service).channel(None,channel,discord.utils.utcnow())
        self.assertEqual(self.repo.logs[-1][2],'channel_privilege_overwrite')

    async def test_all_slash_commands_serialize(self):
        from discord.ext import commands
        bot=commands.Bot(command_prefix='+',intents=discord.Intents.default())
        cog=Security(bot)
        counts={item.name:[command.name for command in getattr(item,'commands',[])] for item in cog.get_app_commands()}
        self.assertEqual(counts,{'painel':[]})
        for group in cog.get_app_commands():
            self.assertEqual(group.to_dict(bot.tree)['type'],1)
        await bot.close()

    async def test_bounded_queue(self):
        guard=RoleGuard(self.service)
        for _ in range(300):
            guard.enqueue('role',None,self.role)
        self.assertEqual(guard.queue.qsize(),256)
        self.assertTrue(self.bot.security_overflow)

    async def test_id_validation(self):
        for value in (-1,0,True,2**63,'123'):
            with self.assertRaises(SecurityError):
                snowflake(value)

class AuditTests(unittest.IsolatedAsyncioTestCase):
    async def test_log_uses_database_generated_identity(self):
        c=NS(fetchval=AsyncMock(return_value=42))
        number=await Repository().log(c,10,2,'test',details={'correlation_id':'request-7'})
        self.assertEqual(number,42)
        query,*values=c.fetchval.call_args.args
        columns = query.split('(', 1)[1].split(')', 1)[0].split(',')
        self.assertNotIn('id', [column.strip() for column in columns])
        self.assertIn('RETURNING id', query)
        self.assertEqual(values[:2],[10,2])
        import json
        self.assertEqual(json.loads(values[-1])['correlation_id'],'request-7')

    def entry(self,target=4,role=20,grant=True,age=0):
        return NS(id=123,target=NS(id=target),user=NS(id=2),
                  created_at=discord.utils.utcnow()-timedelta(seconds=age),
                  after=NS(roles=[NS(id=role)] if grant else []),
                  before=NS(roles=[] if grant else [NS(id=role)]))

    async def test_delayed_audit(self):
        calls=[]
        async def entries(**kwargs):
            calls.append(1)
            if len(calls)==2:
                yield self.entry()
        result=await match_role_audit(NS(audit_logs=entries),4,20,True,discord.utils.utcnow(),delays=(0,0))
        self.assertEqual(result.id,123)
        self.assertEqual(len(calls),2)

    async def test_unavailable_audit(self):
        async def entries(**kwargs):
            raise discord.Forbidden(NS(status=403,reason='Forbidden'),'denied')
            yield
        result=await match_role_audit(NS(audit_logs=entries),4,20,True,discord.utils.utcnow(),delays=(0,))
        self.assertIsNone(result)

    async def test_wrong_role_target_direction_time_never_attributed(self):
        async def entries(**kwargs):
            for entry in (self.entry(role=21),self.entry(target=5),self.entry(grant=False),self.entry(age=60)):
                yield entry
        result=await match_role_audit(NS(audit_logs=entries),4,20,True,discord.utils.utcnow(),delays=(0,))
        self.assertIsNone(result)

    async def test_ambiguous_audit(self):
        async def entries(**kwargs):
            yield self.entry()
            yield self.entry()
        result=await match_role_audit(NS(audit_logs=entries),4,20,True,discord.utils.utcnow(),delays=(0,))
        self.assertIsNone(result)

    async def test_structure_requires_exact_changed_permissions(self):
        entry=NS(id=400,action=discord.AuditLogAction.role_update,target=NS(id=20),user=NS(id=2),
                 created_at=discord.utils.utcnow(),before=NS(permissions=discord.Permissions(0)),
                 after=NS(permissions=discord.Permissions(administrator=True)))
        async def entries(**kwargs):
            yield entry
        guild=NS(audit_logs=entries)
        result=await match_structure_audit(guild,'role_permissions_or_position',20,{'permissions':0},
            {'permissions':8},discord.utils.utcnow(),delays=(0,))
        self.assertIs(result,entry)
        result=await match_structure_audit(guild,'role_permissions_or_position',20,{'permissions':0},
            {'permissions':16},discord.utils.utcnow(),delays=(0,))
        self.assertIsNone(result)

    async def test_missing_pool_fails_closed(self):
        with patch('database.pool',None):
            with self.assertRaises(SecurityError):
                async with Repository().transaction(10):
                    self.fail('must not acquire')

class InteractionTests(unittest.IsolatedAsyncioTestCase):
    def interaction(self, *, done=False):
        return NS(guild_id=10,guild=NS(id=10),response=NS(is_done=Mock(return_value=done),
            defer=AsyncMock(),send_message=AsyncMock()),followup=NS(send=AsyncMock()))

    def unknown(self):
        return discord.NotFound(NS(status=404,reason='Not Found'),{'code':10062,'message':'Unknown interaction'})

    async def test_expired_ack_returns_false(self):
        interaction=self.interaction()
        interaction.response.defer.side_effect=self.unknown()
        self.assertFalse(await acknowledge(interaction))
        interaction.followup.send.assert_not_awaited()

    async def test_already_acknowledged_is_not_deferred_twice(self):
        interaction=self.interaction(done=True)
        self.assertTrue(await acknowledge(interaction))
        interaction.response.defer.assert_not_awaited()

    async def test_concurrent_acknowledgements_share_one_request(self):
        import asyncio
        interaction = self.interaction()
        async def delayed():
            await asyncio.sleep(.01)
        async def defer(**kwargs):
            await delayed()
        interaction.response.defer.side_effect = defer
        self.assertEqual(await asyncio.gather(acknowledge(interaction), acknowledge(interaction)), [True, True])
        interaction.response.defer.assert_awaited_once()

    async def test_rejected_ack_never_retries_or_sends_followup(self):
        interaction = self.interaction()
        interaction.response.defer.side_effect = self.unknown()
        self.assertFalse(await acknowledge(interaction))
        self.assertFalse(await acknowledge(interaction))
        await respond(interaction, 'não executar')
        interaction.response.defer.assert_awaited_once()
        interaction.followup.send.assert_not_awaited()
        interaction.response.send_message.assert_not_awaited()

    async def test_other_process_acknowledgement_does_not_authorize_execution(self):
        interaction = self.interaction()
        interaction.response.defer.side_effect = discord.HTTPException(NS(status=400, reason='Bad Request'),
            {'code': 40060, 'message': 'Interaction has already been acknowledged'})
        self.assertFalse(await acknowledge(interaction))
        self.assertFalse(await acknowledge(interaction))
        interaction.response.defer.assert_awaited_once()

    async def test_command_check_stops_when_discord_rejects_ack(self):
        interaction=self.interaction()
        interaction.response.defer.side_effect=self.unknown()
        self.assertFalse(await Security.interaction_check(NS(ready=True),interaction))

    async def test_expired_button_never_reviews_or_accesses_db(self):
        interaction=self.interaction()
        interaction.response.defer.side_effect=self.unknown()
        cog=NS(repo=Mock(),service=NS(review=AsyncMock()),report_error=AsyncMock())
        await ApprovalView(cog).decide(interaction,True)
        cog.repo.transaction.assert_not_called()
        cog.service.review.assert_not_awaited()
        cog.report_error.assert_not_awaited()

    async def test_failed_initial_response_does_not_escape(self):
        interaction=self.interaction()
        interaction.response.send_message.side_effect=self.unknown()
        await respond(interaction,'teste')
        interaction.followup.send.assert_not_awaited()

    async def test_failed_followup_does_not_escape(self):
        interaction=self.interaction(done=True)
        interaction.followup.send.side_effect=self.unknown()
        await respond(interaction,'teste')

    async def test_expired_error_handler_does_not_attempt_database_write(self):
        interaction=self.interaction()
        interaction.response.defer.side_effect=self.unknown()
        cog=NS(repo=Mock(),ready=True)
        await Security.report_error(cog,interaction,SecurityError('teste'))
        cog.repo.transaction.assert_not_called()

