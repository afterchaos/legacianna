import asyncio
import copy
import unittest
import weakref
from contextlib import asynccontextmanager
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord
from antinuke.repository import AntiNukeRepository, digest
from antinuke.rules import DEFAULTS, LIMITS, classify, detect, validate
from antinuke.service import AntiNukeService
from antinuke.snapshots import Snapshots, sanitize, guild_data, role_data
from antinuke.restore import SnapshotRestore
from cogs.antinuke import AntiNuke
from cogs.ui.security.administration import ConfigPanel, AuthorizationPanel, LimitsPanel, Confirm
from protection.common.runtime import structural_owner
from protection.common.log_channels import category_for, CATEGORIES
from security.policy import SecurityError, SENSITIVE_MASK
from antiraid.service import AntiRaidService
from antiraid.rules import Evidence
from test_antiraid_recovery import Guild, Role, Member, Channel, MemoryJobs


def events(action, count, *, authorized=False, maintenance=False, now=None):
    now = now or discord.utils.utcnow()
    return [dict(audit_id=n+1, target_id=100+n, action=action, occurred_at=now,
                 authorized=authorized, maintenance=maintenance) for n in range(count)]


@asynccontextmanager
async def unlocked(*args):
    yield


def entry(action='channel_delete', *, actor=2, target=123, number=1, guild=None):
    return NS(id=number, action=getattr(discord.AuditLogAction, action), guild=guild or NS(id=10, owner_id=1),
        user_id=actor, target=NS(id=target), created_at=discord.utils.utcnow(), after=NS())


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.settings = copy.deepcopy(DEFAULTS)
        self.now = discord.utils.utcnow()

    def test_defaults_disabled_observation_and_no_automatic_bans(self):
        self.assertFalse(self.settings['enabled'])
        self.assertTrue(self.settings['observe'])
        self.assertFalse(self.settings['ban_attackers'])
        self.assertEqual(self.settings['backup_interval'],21600)
        self.assertEqual(self.settings['backup_retention'],10)

    def test_all_individual_limits(self):
        for action,(count,window) in LIMITS.items():
            with self.subTest(action=action):
                rows=events(action,count,now=self.now)
                self.assertTrue(detect(rows,self.settings,now=self.now).attack)
                self.assertFalse(detect(rows[:-1],self.settings,now=self.now).attack)
                self.assertFalse(detect(rows,self.settings,now=self.now+timedelta(seconds=window+1)).attack)

    def test_trusted_user_is_monitored_and_can_trigger_attack(self):
        rows=events('channel_delete',3,authorized=True,now=self.now)
        self.assertFalse(detect(rows,self.settings,now=self.now,authorized=True).attack)
        self.assertTrue(detect(events('channel_delete',12,authorized=True,now=self.now),self.settings,now=self.now,authorized=True).attack)

    def test_authorization_does_not_spread_to_other_actions(self):
        rows=events('channel_delete',3,now=self.now)+events('webhook_create',1,authorized=True,now=self.now)
        self.assertTrue(detect(rows,self.settings,now=self.now,authorized=True).attack)

    def test_maintenance_is_scoped_to_events(self):
        rows=events('channel_delete',20,maintenance=True,now=self.now)
        self.assertFalse(detect(rows,self.settings,now=self.now).attack)
        rows+=events('role_delete',3,now=self.now)
        self.assertTrue(detect(rows,self.settings,now=self.now).attack)

    def test_mixed_actions(self):
        rows=[]
        for n,action in enumerate(('channel_delete','role_delete','ban','webhook_create','role_permissions','guild_update')):
            row=events(action,1,now=self.now)[0]
            row['audit_id']=n+1
            rows.append(row)
        result=detect(rows,self.settings,now=self.now)
        self.assertTrue(result.attack)
        self.assertTrue(result.mixed)

    def test_duplicate_audit_and_duplicate_deleted_target_not_double_counted(self):
        row=events('channel_delete',1,now=self.now)[0]
        self.assertFalse(detect([row]*20,self.settings,now=self.now).attack)

    def test_unauthorized_protected_role_is_immediate(self):
        rows=events('role_permissions',1,now=self.now)
        self.assertTrue(detect(rows,self.settings,now=self.now,protected=True).attack)
        self.assertFalse(detect([{**rows[0],'authorized':True}],self.settings,now=self.now,protected=True,authorized=True).attack)

    def test_stale_future_events_and_unknown_actions(self):
        rows=events('channel_delete',3,now=self.now)
        self.assertFalse(detect(rows,self.settings,now=self.now+timedelta(seconds=121)).attack)
        self.assertFalse(detect(rows,self.settings,now=self.now-timedelta(seconds=1)).attack)
        self.assertFalse(detect(events('not_supported',3,now=self.now),self.settings,now=self.now).attack)

    def test_classifies_audit_actions_not_message_content(self):
        for action in ('channel_delete','role_delete','ban','kick','webhook_create','bot_add','emoji_delete','sticker_delete'):
            self.assertEqual(classify(entry(action)),action)
        self.assertEqual(classify(entry('automod_rule_delete')),'automod_rules')
        self.assertEqual(classify(entry('overwrite_create')),'channel_permissions')
        role=entry('role_update'); role.after=NS(permissions=discord.Permissions(8))
        self.assertEqual(classify(role),'role_permissions')
        role.after=NS(position=5)
        self.assertEqual(classify(role),'role_position')
        grant=entry('member_role_update'); grant.after=NS(roles=[NS(permissions=discord.Permissions(8))])
        self.assertEqual(classify(grant),'dangerous_grant')
        self.assertIsNone(classify(entry('message_delete')))

    def test_rejects_invalid_limits_and_unknown_settings(self):
        for changes in ({'limits':{'bad':[3,10]}},{'limits':{'ban':[0,10]}},{'limits':{'ban':[3,999]}},
                        {'enabled':1},{'backup_retention':0},{'backup_interval':60},{'api_token':'no'}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                validate(changes)

    def test_credential_redaction_and_deterministic_digest(self):
        value=sanitize({'topic':'https://discord.com/api/webhooks/123/secret','token':'do-not-store','roles':[1]})
        self.assertNotIn('token',value)
        self.assertNotIn('secret',value['topic'])
        self.assertEqual(digest({'a':1,'b':2}),digest({'b':2,'a':1}))

    def test_separate_log_category(self):
        self.assertIn('antinuke',CATEGORIES)
        self.assertEqual(category_for('AntiNuke • resultado da contenção'),'antinuke')


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.settings={**copy.deepcopy(DEFAULTS),'enabled':True,'observe':False,'lockdown':False,'delete_webhooks':False}
        self.guild=NS(id=10,owner_id=1,fetch_member=AsyncMock(return_value=NS(id=2)))
        self.repo=NS(settings=AsyncMock(return_value=self.settings),authorization=AsyncMock(return_value=(False,False)),
            record=AsyncMock(return_value=True),recent=AsyncMock(return_value=events('channel_delete',3)),
            incident=AsyncMock(return_value=42),attach=AsyncMock(),finish=AsyncMock(),db=NS(fetch=AsyncMock(return_value=[])))
        self.bot=NS(user=NS(id=99),get_cog=lambda name:None)
        self.cog=NS(bot=self.bot,repo=self.repo)
        self.service=AntiNukeService(self.cog)
        self.service.notify=AsyncMock()
        self.service.failure=AsyncMock()
        self.service.containment=NS(apply=AsyncMock(return_value=(NS(id=2),discord.Permissions.none())))
        self.event=entry(guild=self.guild)

    async def test_containment_reuses_executor_and_only_dangerous_powers(self):
        await self.service.process(self.event)
        call=self.service.containment.apply.call_args
        self.assertTrue(call.args[1]['remove_attacker_roles'])
        self.assertFalse(call.args[1]['timeout_attackers'])
        self.repo.finish.assert_awaited_with(42,'contained',{'powers_removed':True})

    async def test_observation_never_mutates_members(self):
        self.settings['observe']=True
        await self.service.process(self.event)
        self.service.containment.apply.assert_not_awaited()
        self.guild.fetch_member.assert_not_awaited()
        self.repo.finish.assert_awaited_with(42,'observed',{})

    async def test_incident_has_one_readable_report_and_suppresses_executor_report(self):
        await self.service.process(self.event)
        self.service.notify.assert_awaited_once()
        self.assertFalse(self.service.containment.apply.call_args.args[1]['notify_containment'])
        report = self.service.notify.call_args
        self.assertIn('Excluir canais', report.args[3])
        fields = dict((name, value) for name, value, _ in report.kwargs['fields'])
        self.assertNotIn('Resultado verificado', fields)
        self.assertIn('sem permissões perigosas', fields['Medidas verificadas'])

    async def test_owner_is_ignored_without_incident_or_logs(self):
        self.event.user_id=1
        await self.service.process(self.event)
        self.service.containment.apply.assert_not_awaited()
        self.repo.record.assert_not_awaited()
        self.repo.incident.assert_not_awaited()
        self.repo.finish.assert_not_awaited()
        self.service.notify.assert_not_awaited()

    async def test_unknown_author_only_records(self):
        self.event.user_id=None
        await self.service.process(self.event)
        self.repo.record.assert_awaited()
        self.repo.incident.assert_not_awaited()
        self.service.containment.apply.assert_not_awaited()

    async def test_self_actions_do_not_record_or_trigger(self):
        self.event.user_id=99
        await self.service.process(self.event)
        self.repo.record.assert_not_awaited()

    async def test_audit_dedup_survives_new_service_instance(self):
        self.repo.record.return_value=False
        await self.service.process(self.event)
        self.service.containment.apply.assert_not_awaited()

    async def test_database_failure_prevents_punishment(self):
        self.repo.incident.side_effect=OSError('offline')
        with self.assertRaises(OSError):
            await self.service.process(self.event)
        self.service.containment.apply.assert_not_awaited()

    async def test_stale_audit_is_not_punished(self):
        self.event.created_at-=timedelta(minutes=4)
        await self.service.process(self.event)
        self.repo.record.assert_not_awaited()

    async def test_partial_hierarchy_result_does_not_claim_success(self):
        self.service.containment.apply.return_value=None
        await self.service.process(self.event)
        self.assertEqual(self.repo.finish.call_args.args[1],'partial')

    async def test_missing_actor_or_failed_containment_still_requests_lockdown(self):
        self.settings['lockdown']=True
        self.service.lock=AsyncMock()
        self.guild.fetch_member.side_effect=OSError('missing')
        await self.service.process(self.event)
        self.service.lock.assert_awaited_once()
        self.assertEqual(self.repo.finish.call_args.args[1],'partial')

    async def test_maintenance_and_legitimate_actions_do_not_punish(self):
        self.repo.authorization.return_value=(True,True)
        await self.service.process(self.event)
        self.service.containment.apply.assert_not_awaited()

    async def test_rapid_duplicates_do_not_repeat_containment(self):
        await self.service.process(self.event)
        self.event.id=2
        await self.service.process(self.event)
        self.service.containment.apply.assert_awaited_once()

    async def test_failed_inviter_containment_still_expels_the_added_bot(self):
        self.settings['kick_bots'] = True
        self.repo.recent.return_value = events('bot_add', 1)
        self.event = entry('bot_add', guild=self.guild, target=100)
        self.service.containment.apply.side_effect = OSError('Não foi possível retirar os cargos')
        self.service.effect = AsyncMock(return_value=True)
        await self.service.process(self.event)
        self.service.effect.assert_awaited_once_with(self.guild, 2, 42, 'kick', 100)
        result = self.repo.finish.await_args.args[2]
        self.assertEqual(result['kicked_bots'], [100])
        self.assertEqual(self.repo.finish.await_args.args[1], 'partial')

    async def test_new_bot_during_incident_cooldown_is_not_ignored(self):
        self.settings['kick_bots'] = True
        self.service.effect = AsyncMock(return_value=True)
        await self.service.process(self.event)
        self.repo.recent.return_value = events('bot_add', 1)
        self.event = entry('bot_add', guild=self.guild, target=100, number=2)
        await self.service.process(self.event)
        self.service.containment.apply.assert_awaited_once()
        self.repo.incident.assert_awaited_once()
        self.service.effect.assert_awaited_once_with(self.guild, 2, 42, 'kick', 100)
        self.assertEqual(self.service.notify.await_args.kwargs['fields'], [('Bots expulsos', '100', False)])

    async def test_each_unauthorized_bot_is_processed_even_if_another_kick_fails(self):
        self.settings['kick_bots'] = True
        self.repo.recent.return_value = events('bot_add', 2)
        self.event = entry('bot_add', guild=self.guild, target=101)
        self.service.effect = AsyncMock(side_effect=[SecurityError('Hierarquia insuficiente'), True])
        await self.service.process(self.event)
        self.assertEqual([call.args[-1] for call in self.service.effect.await_args_list], [100, 101])
        result = self.repo.finish.await_args.args[2]
        self.assertEqual((result['failed_bots'], result['kicked_bots']), ([100], [101]))
        self.assertEqual(self.repo.finish.await_args.args[1], 'partial')

    async def test_subsequent_bot_add_does_not_retry_bots_already_processed(self):
        self.settings['kick_bots'] = True
        self.service.effect = AsyncMock(return_value=True)
        self.repo.recent.return_value = events('bot_add', 1)
        self.event = entry('bot_add', guild=self.guild, target=100)
        await self.service.process(self.event)
        self.repo.recent.return_value = events('bot_add', 2)
        self.event = entry('bot_add', guild=self.guild, target=101, number=2)
        await self.service.process(self.event)
        self.assertEqual([call.args[-1] for call in self.service.effect.await_args_list], [100, 101])
        self.service.containment.apply.assert_awaited_once()

    async def test_authorized_and_maintenance_bot_additions_are_not_kicked(self):
        self.settings['kick_bots'] = True
        self.repo.recent.return_value = events('channel_delete', 3) + events('bot_add', 1, authorized=True) + events('bot_add', 1, maintenance=True)
        self.service.effect = AsyncMock()
        await self.service.process(self.event)
        self.service.effect.assert_not_awaited()

    async def test_bot_kick_setting_and_observation_are_respected(self):
        self.repo.recent.return_value = events('bot_add', 1)
        self.event = entry('bot_add', guild=self.guild, target=100)
        self.service.effect = AsyncMock()
        await self.service.process(self.event)
        self.service.effect.assert_not_awaited()
        self.settings.update(kick_bots=True, observe=True)
        self.event.id = 2
        await self.service.process(self.event)
        self.service.effect.assert_not_awaited()

    async def test_protected_role_requires_existing_per_user_permission(self):
        self.event=entry('role_update',guild=self.guild)
        self.event.after=NS(permissions=discord.Permissions(8))
        self.repo.db.fetch.return_value=[{'role_id':123}]
        self.repo.db.fetchval=AsyncMock(return_value=0)
        self.repo.authorization.return_value=(True,True)
        self.repo.recent.return_value=events('role_permissions',1)
        await self.service.process(self.event)
        self.assertFalse(self.repo.record.call_args.args[6])
        self.assertFalse(self.repo.record.call_args.args[7])
        self.service.containment.apply.assert_awaited_once()

    async def test_optional_webhook_deletion_requires_matching_creator(self):
        webhook=NS(guild_id=10,user=NS(id=77),delete=AsyncMock())
        self.bot.fetch_webhook=AsyncMock(return_value=webhook)
        self.guild.fetch_member.return_value=NS(id=99)
        with patch('security.administration.service.coordinator',return_value=NS(actor=unlocked)),self.assertRaises(SecurityError):
            await self.service.effect(self.guild,2,42,'webhook',123)
        webhook.delete.assert_not_awaited()

    async def test_optional_kick_never_targets_a_person_or_above_hierarchy(self):
        self.guild.fetch_member.side_effect=[NS(id=99,top_role=5),NS(id=3,top_role=1,bot=False,kick=AsyncMock())]
        with patch('security.administration.service.coordinator',return_value=NS(actor=unlocked)),self.assertRaises(SecurityError):
            await self.service.effect(self.guild,2,42,'kick',3)

    async def test_unlock_preserves_other_module_claim(self):
        raid=NS(ready=True,service=NS(locks=[asyncio.Lock() for _ in range(64)],transition=AsyncMock()),
            repo=NS(guard=unlocked,state=AsyncMock(return_value={'level':3,'manual':False}),settings=AsyncMock()))
        self.bot.get_cog=lambda name:raid
        with patch('security.administration.service.lockdown.release',new=AsyncMock()) as release,patch('security.administration.service.lockdown.claims',new=AsyncMock(side_effect=[[{'source':'antinuke'},{'source':'antiraid'}],[{'source':'antiraid'}]])):
            self.assertFalse(await self.service.unlock(self.guild))
        release.assert_awaited_once_with(10,'antinuke')
        raid.service.transition.assert_not_awaited()

    async def test_unlock_without_own_claim_does_not_unlock_antiraid(self):
        raid=NS(ready=True,service=NS(locks=[asyncio.Lock() for _ in range(64)],transition=AsyncMock()),repo=NS(guard=unlocked))
        self.bot.get_cog=lambda name:raid
        with patch('security.administration.service.lockdown.claims',new=AsyncMock(return_value=[])),patch('security.administration.service.lockdown.release',new=AsyncMock()) as release:
            self.assertFalse(await self.service.unlock(self.guild))
        release.assert_not_awaited()
        raid.service.transition.assert_not_awaited()

    async def test_failed_lockdown_restoration_keeps_ownership(self):
        state=dict(level=3,incident_id=7,manual=False)
        raid=NS(ready=True,service=NS(locks=[asyncio.Lock() for _ in range(64)],transition=AsyncMock(return_value=state)),
            repo=NS(guard=unlocked,state=AsyncMock(return_value=state),settings=AsyncMock()))
        self.bot.get_cog=lambda name:raid
        with patch('security.administration.service.lockdown.claims',new=AsyncMock(side_effect=[[dict(source='antinuke',incident_id='42',requested_by=1)],[]])),patch('security.administration.service.lockdown.release',new=AsyncMock()),patch('security.administration.service.lockdown.claim',new=AsyncMock()) as claim:
            with self.assertRaises(SecurityError):
                await self.service.unlock(self.guild)
        claim.assert_awaited_once_with(10,'antinuke','42',1)


class RepositoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_partial_saved_limits_merge_with_defaults(self):
        db=NS(fetchval=AsyncMock(return_value={'limits':{'ban':[9,20]}}))
        with patch('database.pool',db):
            result=await AntiNukeRepository().settings(10)
        self.assertEqual(result['limits']['ban'],[9,20])
        self.assertEqual(result['limits']['channel_delete'],[3,10])

    async def test_maintenance_expires_and_requires_trust_level_two(self):
        now=discord.utils.utcnow()
        db=NS(fetchrow=AsyncMock(return_value=dict(trust_level=2,admin_actions=['ban'],maintenance_actions=['channel_delete'],maintenance_until=now+timedelta(minutes=1))))
        repo=AntiNukeRepository()
        with patch('database.pool',db):
            self.assertEqual(await repo.authorization(NS(owner_id=1,id=10),2,'channel_delete',at=now),(False,True))
            self.assertEqual(await repo.authorization(NS(owner_id=1,id=10),2,'ban',at=now),(True,False))
            self.assertEqual(await repo.authorization(NS(owner_id=1,id=10),2,'channel_delete',at=now+timedelta(minutes=2)),(False,False))
            db.fetchrow.return_value['trust_level']=1
            self.assertEqual(await repo.authorization(NS(owner_id=1,id=10),2,'ban'),(False,False))

    async def test_tampered_backup_and_cross_guild_ids_rejected(self):
        payload=dict(version=1,guild_id=10)
        db=NS(fetchrow=AsyncMock(return_value=dict(payload=payload,digest=digest(payload))))
        with patch('database.pool',db):
            self.assertEqual(await AntiNukeRepository().backup(10,1),payload)
            with self.assertRaises(SecurityError):
                await AntiNukeRepository().backup(20,1)
            db.fetchrow.return_value['digest']='tampered'
            with self.assertRaises(SecurityError):
                await AntiNukeRepository().backup(10,1)


class BackupTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.guild=Guild()
        self.cog=NS(repo=NS(settings=AsyncMock(return_value=copy.deepcopy(DEFAULTS)),save_backup=AsyncMock(return_value=5),db=NS(fetchval=AsyncMock(return_value=False))),
            bot=NS(intents=NS(members=True),user=NS(id=99)),overflow={})
        self.snapshots=Snapshots(self.cog)
        self.inv={'roles':[],'channels':[],'settings':{}}
        self.metadata=NS(icon=None)
        self.snapshots.inventory=AsyncMock(return_value=(self.inv,[],self.metadata,self.guild.me))
        self.snapshots.healthy=AsyncMock()

    async def test_snapshot_captures_memberships_and_never_overwrites(self):
        self.assertEqual(await self.snapshots.capture(self.guild,1),5)
        payload=self.cog.repo.save_backup.call_args.args[2]
        self.assertEqual(payload['guild_id'],10)
        self.assertEqual(payload['version'],1)
        self.assertEqual(len(payload['memberships']),3)
        self.assertNotIn('token',payload)

    async def test_partial_or_changed_capture_is_not_saved(self):
        self.snapshots.inventory.side_effect=[(self.inv,[],self.metadata,self.guild.me),({'roles':[1],'channels':[],'settings':{}},[],self.metadata,self.guild.me)]
        with self.assertRaises(SecurityError):
            await self.snapshots.capture(self.guild)
        self.cog.repo.save_backup.assert_not_awaited()

    async def test_activity_after_capture_preserves_previous_backup(self):
        self.snapshots.healthy.side_effect=[None,SecurityError('changed')]
        with self.assertRaises(SecurityError):
            await self.snapshots.capture(self.guild)
        self.cog.repo.save_backup.assert_not_awaited()

    async def test_lockdown_or_queue_gap_blocks_healthy_backup(self):
        with patch('protection.recovery.snapshots.claims',new=AsyncMock(return_value=[{'source':'antinuke'}])),self.assertRaises(SecurityError):
            await Snapshots(self.cog).healthy(self.guild)
        self.cog.overflow[10]=discord.utils.utcnow()
        with self.assertRaises(SecurityError):
            await Snapshots(self.cog).healthy(self.guild)


class RuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def test_antiraid_cannot_unlock_an_antinuke_claim(self):
        repo=NS(transition=AsyncMock())
        service=AntiRaidService(NS(),repo)
        service.restore=AsyncMock()
        with patch('protection.common.lockdown.claims',new=AsyncMock(return_value=[{'source':'antinuke'}])),self.assertRaises(SecurityError):
            await service.transition(NS(id=10),{},dict(level=3,incident_id=7),0)
        repo.transition.assert_not_awaited()
        service.restore.assert_not_awaited()

    async def test_antiraid_attack_during_nuke_lockdown_keeps_its_own_claim(self):
        repo=NS(transition=AsyncMock(return_value=7),db=NS(fetchrow=AsyncMock(return_value=None),fetch=AsyncMock(return_value=[]),fetchval=AsyncMock(return_value=0),execute=AsyncMock()))
        service=AntiRaidService(NS(),repo)
        service.notify=AsyncMock()
        with patch('protection.common.lockdown.claims',new=AsyncMock(return_value=[{'source':'antinuke'}])),patch('protection.common.lockdown.claim',new=AsyncMock()) as claim:
            await service.transition(NS(id=10),{'observe':False},dict(level=3,incident_id=7),3,Evidence(3,0,0,('coordinated_attack',),frozenset({2})))
        claim.assert_awaited_once_with(10,'antiraid',7)

    async def test_disabling_roles_requires_nuke_observation_or_disable_first(self):
        from protection.configuration import ProtectionConfiguration
        nuke=NS(ready=True,repo=NS(settings=AsyncMock(return_value={'enabled':True,'observe':False})))
        config=ProtectionConfiguration(NS(get_cog=lambda name:nuke if name=='AntiNuke' else None))
        config.require_ready=lambda:{'antiraid':None}
        with self.assertRaises(SecurityError):
            await config._validate(NS(id=10),{}, {'cargos':{'observe':True}})

    async def test_database_schema_and_retention_do_not_duplicate_existing_journal(self):
        from pathlib import Path
        sql=(Path(__file__).parents[1]/'migrations'/'009_antinuke.sql').read_text(encoding='utf-8')
        self.assertIn('ALTER TABLE public.trusted_users',sql)
        self.assertIn('ALTER TABLE public.antiraid_rebuilds',sql)
        self.assertNotIn('DROP TABLE',sql)
        self.assertNotIn('CREATE TABLE IF NOT EXISTS public.antinuke_rebuild_steps',sql)

    async def test_ownership_prefers_active_nuke_and_falls_back_in_observation(self):
        nuke=NS(ready=True,repo=NS(settings=AsyncMock(return_value=dict(enabled=True,observe=False))))
        raid=NS(ready=True,repo=NS(settings=AsyncMock(return_value=dict(enabled=True,observe=False))))
        bot=NS(get_cog=lambda name:{'AntiNuke':nuke,'AntiRaid':raid}.get(name))
        self.assertEqual(await structural_owner(bot,10),'antinuke')
        nuke.repo.settings.return_value['observe']=True
        self.assertEqual(await structural_owner(bot,10),'antiraid')

    async def test_ui_and_command_surface_valid(self):
        cog=AntiNuke(NS())
        self.assertEqual({c.name for c in cog.__cog_app_commands__},{'config','enable','disable','status','limits','history','test'})
        for view in (ConfigPanel(cog,1,DEFAULTS),LimitsPanel(cog,1),AuthorizationPanel(cog,1)):
            self.assertLessEqual(len(view.children),25)
            for child in view.children:
                self.assertLessEqual(child.row or 0,4)
            view.stop()

    async def test_only_original_user_can_confirm(self):
        cog=NS(panels=weakref.WeakSet(),access=AsyncMock())
        view=Confirm(cog,1,AsyncMock())
        interaction=NS(user=NS(id=2),response=NS(send_message=AsyncMock()))
        self.assertFalse(await view.interaction_check(interaction))
        cog.access.assert_not_awaited()
        view.stop()

    async def test_queue_is_bounded_on_attack(self):
        cog=AntiNuke(NS())
        cog.ready=True
        with patch('cogs.security_administration.log.error'):
            for n in range(1500):
                await cog.on_audit_log_entry_create(entry(number=n))
        self.assertEqual(cog.queue.qsize(),1000)
        self.assertIn(10,cog.overflow)
