from __future__ import annotations

import copy
import asyncio
import json
from collections import OrderedDict
from contextlib import asynccontextmanager
from time import monotonic

import database
from antiraid.rules import DEFAULTS, validate
from security.policy import SecurityError


def decoded(value):
    return json.loads(value) if isinstance(value, str) else value


class AntiRaidRepository:
    def __init__(self):
        self.cache = OrderedDict()
        self.guard_slots = asyncio.Semaphore(2)

    @property
    def db(self):
        return database.pool

    @asynccontextmanager
    async def guard(self, guild_id):
        # The lock connection is separate: journal writes commit before Discord calls.
        # A transaction lock also works with Supavisor's transaction pooling mode.
        async with self.guard_slots:
            async with database.pool.acquire(timeout=10) as connection:
                async with connection.transaction():
                    acquired = await connection.fetchval('SELECT pg_try_advisory_xact_lock($1::bigint)', -guild_id)
                    if not acquired:
                        raise SecurityError('Outra operação AntiRaid está em andamento. Tente novamente.')
                    yield

    async def verify(self):
        return bool(await self.db.fetchval("SELECT count(*)=5 FROM information_schema.tables WHERE table_schema='public' "
            "AND table_name=ANY($1::text[])", ['antiraid_settings', 'antiraid_incidents', 'antiraid_state',
                                           'antiraid_quarantine', 'antiraid_snapshots']))

    @asynccontextmanager
    async def actor_guard(self, guild_id, user_id):
        # Compatibility hook: ActionCoordinator now owns the shared cross-module lock.
        yield

    async def settings(self, guild_id):
        cached = self.cache.get(guild_id)
        if cached and monotonic() - cached[0] < 60:
            return copy.deepcopy(cached[1])
        raw = await self.db.fetchval('SELECT settings FROM antiraid_settings WHERE guild_id=$1', guild_id)
        settings = {**copy.deepcopy(DEFAULTS), **(decoded(raw) or {})}
        validate(settings)
        self.cache[guild_id] = monotonic(), settings
        self.cache.move_to_end(guild_id)
        while len(self.cache) > 256:
            self.cache.popitem(last=False)
        return copy.deepcopy(settings)

    async def update(self, guild_id, changes):
        validate({**await self.settings(guild_id), **changes})
        await self.db.execute('INSERT INTO antiraid_settings(guild_id,settings) VALUES($1,$2::jsonb) '
            'ON CONFLICT(guild_id) DO UPDATE SET settings=antiraid_settings.settings || EXCLUDED.settings,updated_at=now()',
            guild_id, json.dumps(changes))
        self.cache.pop(guild_id, None)

    async def authorize(self, guild, user_id):
        from security.policy import is_security_owner
        return is_security_owner(guild, user_id) or bool(await self.db.fetchval(
            'SELECT trust_level>=2 FROM trusted_users WHERE guild_id=$1 AND user_id=$2', guild.id, user_id))

    async def state(self, guild_id):
        row = await self.db.fetchrow('SELECT * FROM antiraid_state WHERE guild_id=$1', guild_id)
        return dict(row) if row else dict(level=0, incident_id=None, manual=False, last_activity=None)

    async def touch(self, guild_id):
        await self.db.execute('UPDATE antiraid_state SET last_activity=now() WHERE guild_id=$1', guild_id)

    async def transition(self, guild_id, level, incident_id, manual, observed, evidence):
        data = {} if evidence is None else dict(joins=evidence.joins, young=evidence.young, signals=evidence.signals,
                                                suspects=len(evidence.suspects))
        async with self.db.acquire(timeout=10) as connection:
            async with connection.transaction():
                if level and incident_id is None:
                    incident_id = await connection.fetchval('INSERT INTO antiraid_incidents(guild_id,peak_level,observed) '
                        'VALUES($1,$2,$3) RETURNING id', guild_id, level, observed)
                if incident_id:
                    await connection.execute('UPDATE antiraid_incidents SET peak_level=GREATEST(peak_level,$2), '
                        'report=report || $3::jsonb,ended_at=CASE WHEN $4 THEN now() ELSE ended_at END WHERE id=$1',
                        incident_id, level, json.dumps(data), not level)
                await connection.execute('INSERT INTO antiraid_state(guild_id,level,incident_id,manual) VALUES($1,$2,$3,$4) '
                    'ON CONFLICT(guild_id) DO UPDATE SET level=$2,incident_id=$3,manual=$4,last_activity=now(),updated_at=now()',
                    guild_id, level, incident_id if level else None, manual)
        return incident_id

    async def history(self, guild_id):
        return await self.db.fetch('SELECT * FROM antiraid_incidents WHERE guild_id=$1 ORDER BY id DESC LIMIT 10', guild_id)

    async def snapshot(self, guild_id, scope, resource, channel_id, target_id, original, applied):
        row = await self.db.fetchrow('INSERT INTO antiraid_snapshots(guild_id,scope,resource,channel_id,target_id,original,applied) '
            'VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb) ON CONFLICT(guild_id,scope,resource,channel_id,target_id) '
            'DO NOTHING RETURNING *', guild_id, scope, resource, channel_id, target_id, json.dumps(original), json.dumps(applied))
        return dict(row) if row else None

    async def snapshots(self, guild_id, scope):
        rows = await self.db.fetch("SELECT * FROM antiraid_snapshots WHERE guild_id=$1 AND scope=$2 "
            "AND status IN ('pending','applied','failed','conflict') ORDER BY id DESC", guild_id, scope)
        return [dict(row) for row in rows]

    async def mark(self, number, status, error=None):
        await self.db.execute('UPDATE antiraid_snapshots SET status=$2,error=$3,updated_at=now() WHERE id=$1', number, status, error)

    async def action(self, guild_id, scope, resource, channel_id, target_id):
        return await self.db.fetchrow('SELECT * FROM antiraid_snapshots WHERE guild_id=$1 AND scope=$2 '
            'AND resource=$3 AND channel_id=$4 AND target_id=$5', guild_id, scope, resource, channel_id, target_id)

    async def attacker_timeouts(self, guild_id, user_id):
        return await self.db.fetch("SELECT * FROM antiraid_snapshots WHERE guild_id=$1 AND target_id=$2 "
            "AND resource='attacker_timeout' AND status IN ('applied','pending','failed') ORDER BY id DESC", guild_id, user_id)

    async def record_attacker(self, guild_id, user_id, incident_id, details):
        from protection.common.coordination import correlation
        await self.db.execute('INSERT INTO security_logs(guild_id,executor_id,target_id,action,details) '
            "VALUES($1,NULL,$2,'antiraid_attacker_containment',$3::jsonb)", guild_id, user_id,
            json.dumps({'incident_id': incident_id, 'correlation_id': correlation.get(), **details}))

    async def attach_emergency(self, guild_id, actor_id, token, incident_id):
        await self.db.execute('UPDATE antiraid_snapshots AS s SET scope=$3 WHERE s.guild_id=$1 AND s.scope=$2 '
            'AND NOT EXISTS(SELECT 1 FROM antiraid_snapshots AS existing WHERE existing.guild_id=s.guild_id '
            'AND existing.scope=$3 AND existing.resource=s.resource AND existing.channel_id=s.channel_id '
            'AND existing.target_id=s.target_id)', guild_id, f'incident:emergency-{token}:attacker:{actor_id}',
            f'incident:{incident_id}:attacker:{actor_id}')

    async def quarantine(self, guild_id, user_id):
        return await self.db.fetchrow('SELECT * FROM antiraid_quarantine WHERE guild_id=$1 AND user_id=$2 AND released_at IS NULL', guild_id, user_id)

    async def create_quarantine(self, member, role_id, incident_id, review, reason):
        await self.db.execute('INSERT INTO antiraid_quarantine(guild_id,user_id,role_id,incident_id,manual_review,reason) '
            'VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(guild_id,user_id) DO UPDATE SET role_id=$3,incident_id=$4,'
            "created_at=now(),released_at=NULL,manual_review=$5,reason=$6,status='pending'",
            member.guild.id, member.id, role_id, incident_id, review, reason)

    async def quarantine_status(self, guild_id, user_id, status):
        await self.db.execute('UPDATE antiraid_quarantine SET status=$3,'
            "released_at=CASE WHEN $3='released' THEN now() ELSE released_at END WHERE guild_id=$1 AND user_id=$2", guild_id, user_id, status)

    async def active_quarantines(self, guild_id):
        return await self.db.fetch('SELECT * FROM antiraid_quarantine WHERE guild_id=$1 AND released_at IS NULL ORDER BY created_at LIMIT 1000', guild_id)

    async def reset_scope(self, guild_id, scope):
        # Old terminal snapshots are retained in incident reports, not reused for a new quarantine.
        await self.db.execute("DELETE FROM antiraid_snapshots WHERE guild_id=$1 AND scope=$2 AND status IN ('restored','conflict')", guild_id, scope)
