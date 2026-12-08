"""Individual administrative violations must not become whole-server emergencies."""
import copy
import asyncio
import unittest
from datetime import timedelta
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord
import test_antinuke as fixtures
import test_antiraid as raid_fixtures
from antiraid.rules import Evidence, server_attack
from security.administration.rules import DEFAULTS, detect, isolated_legacy_incident
from security.policy import SecurityError


def records(action, count, *, now, start=1, target=None, authorized=False, maintenance=False):
    return [dict(audit_id=start+n,target_id=target if target is not None else 1000+start+n,
        action=action,occurred_at=now,authorized=authorized,maintenance=maintenance) for n in range(count)]


class LockdownPolicyTests(unittest.TestCase):
    def setUp(self):
        self.settings=copy.deepcopy(DEFAULTS)
        self.now=discord.utils.utcnow()

    def decide(self,rows,**kwargs):
        return detect(rows,self.settings,now=self.now,**kwargs)

    def test_one_protected_grant_is_contained_without_lockdown(self):
        decision=self.decide(records('dangerous_grant',1,now=self.now),protected=True)
        self.assertTrue(decision.attack)
        self.assertFalse(decision.lockdown)

    def test_one_protected_permission_edit_is_contained_without_lockdown(self):
        decision=self.decide(records('role_permissions',1,now=self.now),protected=True)
        self.assertTrue(decision.attack)
        self.assertFalse(decision.lockdown)

    def test_single_bot_or_native_automod_rule_is_only_an_individual_case(self):
        for action in ('bot_add','automod_rules'):
            with self.subTest(action=action):
                decision=self.decide(records(action,1,now=self.now))
                self.assertTrue(decision.attack)
                self.assertFalse(decision.lockdown)

    def test_repeated_grants_to_one_member_never_establish_mass_evidence(self):
        decision=self.decide(records('dangerous_grant',30,now=self.now,target=55),protected=True)
        self.assertTrue(decision.attack)
        self.assertFalse(decision.lockdown)

    def test_repeated_permission_edits_on_one_role_are_not_server_destruction(self):
        decision=self.decide(records('role_permissions',30,now=self.now,target=55))
        self.assertTrue(decision.attack)
        self.assertFalse(decision.lockdown)

    def test_mass_deletions_and_moderation_still_lock_down(self):
        for action,threshold in (('channel_delete',3),('role_delete',3),('ban',5),('kick',5)):
            with self.subTest(action=action):
                decision=self.decide(records(action,threshold,now=self.now))
                self.assertTrue(decision.lockdown)
                self.assertIn('mass_'+action,decision.lockdown_signals)

    def test_creation_containment_and_server_emergency_have_different_thresholds(self):
        for action in ('channel_create','role_create'):
            with self.subTest(action=action):
                self.assertTrue(self.decide(records(action,5,now=self.now)).attack)
                self.assertFalse(self.decide(records(action,5,now=self.now)).lockdown)
                self.assertTrue(self.decide(records(action,8,now=self.now)).lockdown)

    def test_dangerous_grants_require_distinct_recipients_for_lockdown(self):
        self.assertTrue(self.decide(records('dangerous_grant',5,now=self.now)).lockdown)

    def test_mixed_benign_administrative_activity_is_not_a_server_emergency(self):
        rows=records('role_position',3,now=self.now)+records('guild_update',3,now=self.now,start=10)
        decision=self.decide(rows)
        self.assertTrue(decision.attack)
        self.assertFalse(decision.lockdown)

    def test_mixed_destruction_is_not_missed_when_no_single_limit_is_met(self):
        rows=records('channel_delete',2,now=self.now)+records('role_delete',2,now=self.now,start=10)+records('ban',2,now=self.now,start=20)
        decision=self.decide(rows)
        self.assertTrue(decision.lockdown)
        self.assertIn('mixed_administrative_destruction',decision.lockdown_signals)

    def test_lower_personal_limits_do_not_allow_a_single_event_to_lock_server(self):
        self.settings['limits']['channel_delete']=[1,120]
        decision=self.decide(records('channel_delete',1,now=self.now))
        self.assertTrue(decision.attack)
        self.assertFalse(decision.lockdown)

    def test_history_outside_short_mass_window_does_not_accumulate_into_lockdown(self):
        self.settings['limits']['channel_delete']=[1,120]
        decision=self.decide(records('channel_delete',5,now=self.now-timedelta(seconds=30)))
        self.assertTrue(decision.attack)
        self.assertFalse(decision.lockdown)

    def test_duplicate_audit_entry_does_not_create_mass_evidence(self):
        one=records('channel_delete',1,now=self.now)[0]
        self.assertFalse(self.decide([one]*30).lockdown)

    def test_authorized_maintenance_is_scoped_and_not_a_global_emergency(self):
        rows=records('channel_delete',50,now=self.now,maintenance=True)
        self.assertFalse(self.decide(rows).lockdown)

    def test_trusted_accounts_are_monitored_with_their_multiplier(self):
        self.assertFalse(self.decide(records('ban',5,now=self.now,authorized=True),authorized=True).lockdown)
        self.assertTrue(self.decide(records('ban',20,now=self.now,authorized=True),authorized=True).lockdown)

    def test_generic_legacy_signal_is_not_sufficient_to_lock_server(self):
        self.assertFalse(server_attack(Evidence(3,0,0,('antinuke_attack',),frozenset({2}))))
        self.assertTrue(server_attack(Evidence(3,0,0,('administrative_mass_attack','mass_channel_delete'),frozenset({2}))))

    def test_legacy_cleanup_is_narrow_and_does_not_reclassify_mass_destruction(self):
        self.assertTrue(isolated_legacy_incident({'actions':['dangerous_grant'],'count':1,'targets':[55],'mixed':False}))
        for evidence in ({'actions':['channel_delete'],'count':3,'targets':[55,56,57]},
                         {'actions':['dangerous_grant'],'targets':[55,56]},
                         {'actions':['dangerous_grant'],'targets':[55],'mixed':True},{}):
            self.assertFalse(isolated_legacy_incident(evidence))


class ProportionalServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture=fixtures.ServiceTests()
        self.fixture.setUp()
        self.f=self.fixture
        self.f.settings['lockdown']=True
        self.f.service.lock=AsyncMock()
        self.f.repo.db.fetch.return_value=[{'role_id':123}]
        self.f.repo.db.fetchval=AsyncMock(return_value=0)
        self.event=fixtures.entry('member_role_update',guild=self.f.guild)
        self.event.after=NS(roles=[NS(id=123,permissions=discord.Permissions(8))])
        self.f.repo.recent.return_value=records('dangerous_grant',1,now=discord.utils.utcnow())

    async def test_protected_grant_is_contained_without_ever_requesting_lockdown(self):
        await self.f.service.process(self.event)
        self.f.service.containment.apply.assert_awaited_once()
        self.f.service.lock.assert_not_awaited()
        self.assertFalse(self.f.repo.incident.call_args.args[3]['lockdown'])

    async def test_individual_containment_failure_does_not_lock_everyone_else(self):
        self.f.guild.fetch_member.side_effect=OSError('offline')
        await self.f.service.process(self.event)
        self.f.service.failure.assert_awaited()
        self.f.service.lock.assert_not_awaited()

    async def test_mass_destruction_escalates_immediately_even_during_personal_cooldown(self):
        await self.f.service.process(self.event)
        self.f.repo.recent.return_value+=records('channel_delete',3,now=discord.utils.utcnow(),start=10)
        self.event=fixtures.entry('channel_delete',guild=self.f.guild,number=10)
        await self.f.service.process(self.event)
        self.f.service.lock.assert_awaited_once()
        self.assertTrue(self.f.service.lock.call_args.kwargs['proof'].lockdown)

    async def test_automatic_lock_method_rejects_unproven_direct_calls(self):
        from security.administration.service import AntiNukeService
        service=AntiNukeService(self.f.cog)
        with self.assertRaises(SecurityError):
            await service.lock(self.f.guild,42,2)

    async def test_restart_releases_only_a_proven_personal_legacy_request(self):
        service=self.f.service
        service.unlock=AsyncMock(return_value=True)
        self.f.repo.db.fetchrow=AsyncMock(return_value=dict(evidence={'actions':['dangerous_grant'],'count':1,'targets':[55],'mixed':False},result={'lockdown':True},observed=False,status='contained'))
        await service.resume_lock(self.f.guild,{'incident_id':'42','requested_by':2},self.f.settings)
        service.unlock.assert_awaited_once_with(self.f.guild,expected_incident='42')
        service.lock.assert_not_awaited()
        self.assertEqual(self.f.repo.finish.call_args.args[1],'reviewed')

    async def test_legacy_cleanup_also_works_after_detection_was_disabled(self):
        self.f.settings['enabled']=False
        self.f.service.unlock=AsyncMock(return_value=False)
        self.f.repo.db.fetchrow=AsyncMock(return_value=dict(evidence={'actions':['role_permissions'],'targets':[55]},result={},observed=False,status='partial'))
        await self.f.service.resume_lock(self.f.guild,{'incident_id':'42','requested_by':2},self.f.settings)
        self.f.service.unlock.assert_awaited_once()
        self.f.service.lock.assert_not_awaited()

    async def test_unknown_legacy_proof_is_not_reapplied_or_released_blindly(self):
        self.f.service.unlock=AsyncMock()
        self.f.repo.db.fetchrow=AsyncMock(return_value=dict(evidence={},result={},observed=False,status='partial'))
        await self.f.service.resume_lock(self.f.guild,{'incident_id':'42','requested_by':2},self.f.settings)
        self.f.service.unlock.assert_not_awaited()
        self.f.service.lock.assert_not_awaited()
        self.f.service.failure.assert_awaited()

    async def test_legacy_cleanup_preserves_a_manual_request_found_in_history(self):
        self.f.service.unlock=AsyncMock()
        self.f.repo.db.fetchrow=AsyncMock(return_value=dict(evidence={'actions':['dangerous_grant'],'targets':[55]},result={},observed=False,status='contained'))
        self.f.repo.db.fetchval.return_value=True
        await self.f.service.resume_lock(self.f.guild,{'incident_id':'42','requested_by':2},self.f.settings)
        self.f.service.unlock.assert_not_awaited()
        self.f.service.lock.assert_not_awaited()

    async def test_manual_request_is_preserved_on_restart(self):
        self.f.service.unlock=AsyncMock()
        await self.f.service.resume_lock(self.f.guild,{'incident_id':'manual','requested_by':1},self.f.settings)
        self.f.service.lock.assert_awaited_once_with(self.f.guild,'manual',1)
        self.f.service.unlock.assert_not_awaited()

    async def test_automatic_attack_cannot_overwrite_a_manual_request(self):
        from security.administration.service import AntiNukeService
        state={'level':3,'manual':False,'incident_id':9}
        raid=NS(ready=True,repo=NS(guard=fixtures.unlocked,settings=AsyncMock(return_value={}),state=AsyncMock(return_value=state)),
                service=NS(locks=[asyncio.Lock() for _ in range(64)],validate_lockdown=Mock(),transition=AsyncMock(),lockdown=AsyncMock()))
        self.f.bot.get_cog=lambda name:raid
        proof=detect(records('channel_delete',3,now=discord.utils.utcnow()),self.f.settings,now=discord.utils.utcnow())
        with patch('security.administration.service.lockdown.claims',new=AsyncMock(return_value=[{'source':'antinuke','incident_id':'manual'}])),patch('security.administration.service.lockdown.claim',new=AsyncMock()) as claim:
            await AntiNukeService.lock(self.f.service,self.f.guild,42,2,proof=proof)
        claim.assert_awaited_once_with(self.f.guild.id,'antinuke','manual',2)

    async def test_legacy_cleanup_cannot_release_a_newer_request(self):
        from security.administration.service import AntiNukeService
        raid=NS(ready=True,repo=NS(guard=fixtures.unlocked),service=NS(locks=[asyncio.Lock() for _ in range(64)]))
        self.f.bot.get_cog=lambda name:raid
        with patch('security.administration.service.lockdown.claims',new=AsyncMock(return_value=[{'source':'antinuke','incident_id':'99'}])),patch('security.administration.service.lockdown.release',new=AsyncMock()) as release:
            result=await AntiNukeService.unlock(self.f.service,self.f.guild,expected_incident='42')
        self.assertFalse(result)
        release.assert_not_awaited()

    async def test_confirmed_mass_evidence_is_recovered_after_restart(self):
        self.f.repo.db.fetchrow=AsyncMock(return_value=dict(evidence={'policy':2,'lockdown':True,'lockdown_signals':['mass_channel_delete'],'actions':['channel_delete'],'count':3,'targets':[55,56,57]},result={},observed=False,status='contained'))
        await self.f.service.resume_lock(self.f.guild,{'incident_id':'42','requested_by':2},self.f.settings)
        self.assertTrue(self.f.service.lock.call_args.kwargs['proof'].lockdown)

    async def test_shared_resume_does_not_reapply_unverified_generic_legacy_signal(self):
        fixture=raid_fixtures.ServiceTests()
        await fixture.asyncSetUp()
        fixture.repo.current.update(level=3,incident_id=1,manual=False)
        fixture.repo.db.fetchrow=AsyncMock(return_value={'report':{'signals':['antinuke_attack']}})
        fixture.service.lockdown=AsyncMock()
        fixture.service.notify=AsyncMock()
        with patch('protection.common.lockdown.claims',new=AsyncMock(return_value=[{'source':'antinuke'}])):
            await fixture.service.resume(fixture.guild)
        fixture.service.lockdown.assert_not_awaited()
        self.assertEqual(fixture.repo.current['level'],3)
