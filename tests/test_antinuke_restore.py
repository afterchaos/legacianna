import copy
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import discord
from antinuke.restore import SnapshotRestore
from antinuke.snapshots import Snapshots, role_data, guild_data
from security.policy import SecurityError
from test_antiraid_recovery import Guild, Role, Member, Channel, MemoryJobs
from test_antinuke import unlocked


class TestRole(Role):
    hoist=False
    mentionable=False

    def __ge__(self,other):
        return self.position>=other.position

    async def edit(self,**values):
        await super().edit(**values)
        for key in ('name','hoist','mentionable'):
            if key in values:
                setattr(self,key,values[key])
        if 'colour' in values:
            self.colour=discord.Colour(values['colour'])
        return self


class TestMember(Member):
    @property
    def top_role(self):
        return max(self.roles,key=lambda r:r.position)


class TestChannel(Channel):
    async def edit(self,**values):
        self.guild.actions.append(('edit_channel',self.id))
        for key in ('name','topic','overwrites','category'):
            if key in values:
                setattr(self,key,values[key])
        if 'category' in values:
            self.category_id=getattr(values['category'],'id',None)
        if 'slowmode_delay' in values:
            self.slowmode_delay=values['slowmode_delay']
        return self


class TestGuild(Guild):
    def __init__(self):
        super().__init__()
        self.roles={key:TestRole(self,r.id,r.name,r.position,r.permissions.value,r.managed) for key,r in self.roles.items()}
        self.default_role=self.roles[self.id]
        self.me=TestMember(self,99,[10,999],True)
        self.members={99:self.me,2:TestMember(self,2,[10,21]),3:TestMember(self,3,[10,20])}
        self.channels={key:TestChannel(self,c.id,c.name,c.type.value,c.category) for key,c in self.channels.items()}
        self.description=None
        self.afk_timeout=300
        self.verification_level=discord.VerificationLevel.medium
        self.explicit_content_filter=discord.ContentFilter.all_members
        self.default_notifications=discord.NotificationLevel.only_mentions
        self.system_channel_flags=discord.SystemChannelFlags()
        self.preferred_locale=discord.Locale.brazil_portuguese
        self.icon=None
        self._state.http.get_all_guild_channels=AsyncMock(side_effect=self.raw_channels)

    async def raw_channels(self,guild_id):
        return [dict(id=str(c.id),name=c.name,type=c.type.value,position=c.position,
            parent_id=str(c.category_id) if c.category_id else None,
            permission_overwrites=[dict(id=str(t.id),type=0 if isinstance(t,Role) else 1,
                allow=str(ow.pair()[0].value),deny=str(ow.pair()[1].value)) for t,ow in c.overwrites.items()]) for c in self.channels.values()]

    async def make_role(self,name,**values):
        role=TestRole(self,self.number(),name,1,values['permissions'].value)
        self.roles[role.id]=role
        self.actions.append(('create_role',role.id))
        self.audit_create(role,values['reason'])
        return role

    async def make_channel(self,name,kind,**values):
        category=values.pop('category',None)
        channel=TestChannel(self,self.number(),name,kind,category,**values)
        self.channels[channel.id]=channel
        self.actions.append(('create_channel',channel.id))
        self.audit_create(channel,values['reason'])
        return channel

    async def create_stage_channel(self,name,**values):
        return await self.make_channel(name,13,**values)

    async def create_text_channel(self,name,**values):
        return await self.make_channel(name,5 if values.pop('news',False) else 0,**values)

    async def create_forum(self,name,**values):
        return await self.make_channel(name,16 if values.pop('media',False) else 15,**values)

    async def edit(self,**values):
        self.actions.append(('edit_guild',self.id))
        self.name=values.get('name',self.name)


class RestoreTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.guild=TestGuild()
        self.db=NS(fetch=AsyncMock(return_value=[]),fetchval=AsyncMock(return_value=False))
        self.settings=dict(verification_channel_id=None,log_channel_id=111,quarantine_role_id=21,lockdown_channels=[])
        self.raid=NS(ready=True,repo=NS(settings=AsyncMock(return_value=self.settings),state=AsyncMock(return_value={'level':0}),
            active_quarantines=AsyncMock(return_value=[]),guard=unlocked,cache={}))
        self.bot=NS(user=NS(id=99),fetch_guild=AsyncMock(return_value=self.guild),get_cog=lambda name:self.raid if name=='AntiRaid' else None)
        self.repo=NS(db=self.db,backup=AsyncMock(),cleanup_candidates=AsyncMock(return_value=[]))
        self.cog=NS(repo=self.repo,bot=self.bot,overflow={})
        self.cog.service=NS(raid=self.raid,notify=AsyncMock(),failure=AsyncMock())
        self.cog.snapshots=Snapshots(self.cog)
        inventory,_,_,_=await self.cog.snapshots.inventory(self.guild)
        self.source=dict(version=1,guild_id=10,captured_at=discord.utils.utcnow().isoformat(),**inventory,
            icon=None,memberships=[[3,[20,22]]])
        self.repo.backup.return_value=self.source
        self.engine=SnapshotRestore(self.cog)
        self.jobs=MemoryJobs(self.cog)
        self.jobs.db=self.db
        self.jobs.remap_settings=AsyncMock()
        self.engine.repo=self.jobs
        self.claim_patch=patch('protection.recovery.snapshot_restore.claims',new=AsyncMock(return_value=[]))
        self.claim_patch.start()
        self.addCleanup(self.claim_patch.stop)

    async def prepare(self,*,cleanup=False,dangerous=False):
        preview=await self.engine.preview(self.guild,1,cleanup=cleanup,dangerous=dangerous)
        self.jobs.job=dict(id=1,guild_id=10,kind='snapshot',snapshot_id=1,template=copy.deepcopy(self.source),
            progress={'preview':preview,'requested_by':1},attackers=[],status='waiting',backup=None,error=None)
        return preview

    async def test_preview_is_read_only(self):
        self.guild.channels.pop(111)
        preview=await self.prepare()
        self.assertEqual(preview['missing_channels'],[111])
        self.assertEqual(self.guild.actions,[])

    async def test_differential_restore_creates_missing_and_preserves_extra(self):
        self.guild.roles.pop(20)
        self.guild.channels.pop(111)
        self.guild.channels.pop(110)
        await self.prepare()
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'completed',self.jobs.job.get('error'))
        self.assertIn(112,self.guild.channels)
        self.assertFalse(any(action[0].startswith('delete') for action in self.guild.actions))
        maps=self.jobs.remap_settings.call_args.args
        self.assertNotEqual(maps[1]['20'],20)
        self.assertNotEqual(maps[2]['111'],111)
        self.assertIn(maps[1]['20'],self.guild.members[3].ids)
        self.assertNotIn(22,self.guild.members[3].ids)
        self.assertEqual(self.guild.roles[22].permissions.value,8) # Preserve existing legitimate powers.

    async def test_healthy_restore_does_not_recreate_or_rewrite_existing_resources(self):
        await self.prepare()
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'completed',self.jobs.job.get('error'))
        self.assertFalse(any(action[0] in {'create_role','create_channel','edit_role','edit_channel'} for action in self.guild.actions))

    async def test_restore_never_automatically_regrants_admin(self):
        self.guild.roles[22].permissions=discord.Permissions.none()
        await self.prepare()
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.guild.roles[22].permissions.value,0)

    async def test_explicit_dangerous_permissions_confirmation(self):
        self.guild.roles[22].permissions=discord.Permissions.none()
        await self.prepare(dangerous=True)
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.guild.roles[22].permissions.value,8)
        self.assertNotIn(22,self.guild.members[3].ids)

    async def test_failed_durable_backup_prevents_any_mutation(self):
        self.guild.roles.pop(20)
        await self.prepare()
        self.jobs.fail_backup=True
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'paused')
        self.assertEqual(self.guild.actions,[])

    async def test_restart_after_uncertain_creation_reconciles_exact_audit_reason(self):
        self.guild.roles.pop(20)
        await self.prepare()
        self.jobs.fail_finish='role:20'
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'paused')
        self.jobs.job['status']='waiting'
        replacement=SnapshotRestore(self.cog)
        replacement.repo=self.jobs
        await replacement.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'completed',self.jobs.job.get('error'))
        self.assertEqual(sum(a[0]=='create_role' for a in self.guild.actions),1)

    async def test_unknown_creation_result_never_blindly_repeats(self):
        self.guild.roles.pop(20)
        await self.prepare()
        self.jobs.fail_finish='role:20'
        await self.engine.run(self.guild,self.jobs.job)
        self.guild.audits=[]
        self.jobs.job['status']='waiting'
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'paused')
        self.assertEqual(sum(a[0]=='create_role' for a in self.guild.actions),1)

    async def test_restore_pauses_when_lease_is_lost(self):
        self.guild.roles.pop(20)
        await self.prepare()
        self.jobs.fail_heartbeat=True
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'paused')
        self.assertEqual(self.guild.actions,[])

    async def test_changed_server_after_confirmation_requires_new_preview(self):
        await self.prepare()
        self.guild.roles[20].name='Changed'
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'paused')
        self.assertEqual(self.guild.actions,[])

    async def test_cleanup_only_exact_validated_targets(self):
        self.repo.cleanup_candidates.return_value=[{'action':'channel_create','target_id':112}]
        self.source['channels']=[c for c in self.source['channels'] if int(c['id'])!=112]
        await self.prepare(cleanup=True)
        await self.engine.run(self.guild,self.jobs.job)
        self.assertNotIn(112,self.guild.channels)
        self.assertIn(111,self.guild.channels)

    async def test_cleanup_cannot_delete_baseline_even_if_evidence_points_to_it(self):
        self.repo.cleanup_candidates.return_value=[{'action':'channel_create','target_id':111}]
        preview=await self.prepare(cleanup=True)
        self.assertEqual(preview['cleanup_targets'],[])

    async def test_validated_cleanup_can_free_capacity_at_channel_limit(self):
        self.guild.channels.pop(111)
        for number in range(2000,2498):
            self.guild.channels[number]=TestChannel(self.guild,number,'attacker-extra')
        self.assertEqual(len(self.guild.channels),500)
        with self.assertRaises(SecurityError):
            await self.prepare()
        self.repo.cleanup_candidates.return_value=[{'action':'channel_create','target_id':2000}]
        preview=await self.prepare(cleanup=True)
        self.assertEqual(len(preview['cleanup_targets']),1)

    async def test_restore_can_clear_icon_changed_since_backup(self):
        await self.prepare()
        self.jobs.job['backup']={**copy.deepcopy(self.source),'icon_hash':'attacker-icon'}
        self.guild.icon=NS(key='attacker-icon')
        original=self.guild.edit
        self.guild.edit=AsyncMock(side_effect=original)
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'completed',self.jobs.job.get('error'))
        self.assertIsNone(self.guild.edit.call_args.kwargs['icon'])

    async def test_owner_or_powered_attacker_blocks_restore(self):
        self.db.fetch.return_value=[{'actor_id':3}]
        self.guild.members[3].ids.add(22)
        with self.assertRaises(SecurityError):
            await self.prepare()
        self.assertEqual(self.guild.actions,[])

    async def test_hierarchy_and_community_preflight(self):
        self.guild.roles[20].position=101
        with self.assertRaises(SecurityError):
            await self.prepare()
        self.guild.roles[20].position=1
        self.source['channels'].append(dict(id='151',type=15,name='Forum',position=1,permission_overwrites=[]))
        self.guild.features=[]
        with self.assertRaises(SecurityError):
            await self.prepare()

    async def test_all_supported_channel_types_create_with_explicit_api(self):
        self.source['channels']=[dict(id=str(200+n),name='Channel'+str(kind),type=kind,position=n,
            parent_id=None,permission_overwrites=[]) for n,kind in enumerate((0,2,4,5,13,15,16))]
        await self.prepare()
        await self.engine.run(self.guild,self.jobs.job)
        self.assertEqual(self.jobs.job['status'],'completed',self.jobs.job.get('error'))
        actual={c.type.value for c in self.guild.channels.values() if c.name.startswith('Channel')}
        self.assertEqual(actual,{0,2,4,5,13,15,16})

    async def test_external_activity_pauses_restore_but_own_activity_does_not(self):
        self.engine.running.add(10)
        change=NS(guild=self.guild,user_id=99,action=discord.AuditLogAction.role_delete)
        self.engine.audit(change)
        self.assertNotIn(10,self.engine.disturbed)
        change.user_id=2
        self.engine.audit(change)
        self.assertIn(10,self.engine.disturbed)
