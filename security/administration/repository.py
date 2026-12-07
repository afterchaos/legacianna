"""AntiNuke persistence using the application's existing PostgreSQL pool."""
import copy
import hashlib
import json
from collections import OrderedDict
from datetime import timedelta
from time import monotonic

import discord
import database
from antiraid.repository import decoded
from security.administration.rules import DEFAULTS, LIMITS, validate
from security.policy import SecurityError


def digest(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


class AntiNukeRepository:
    def __init__(self):
        self.cache = OrderedDict()

    @property
    def db(self):
        return database.pool

    async def verify(self):
        return bool(await self.db.fetchval("SELECT to_regclass('public.antinuke_events') IS NOT NULL "
            "AND to_regclass('public.antinuke_backups') IS NOT NULL AND to_regclass('public.protection_lockdown_claims') IS NOT NULL "
            "AND EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' "
            "AND table_name='trusted_users' AND column_name='maintenance_until') "
            "AND EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' "
            "AND table_name='antiraid_rebuilds' AND column_name='kind')"))

    async def settings(self, guild_id):
        cached = self.cache.get(guild_id)
        if cached and monotonic()-cached[0] < 30:
            return copy.deepcopy(cached[1])
        raw = decoded(await self.db.fetchval('SELECT settings FROM antinuke_settings WHERE guild_id=$1', guild_id)) or {}
        result = {**copy.deepcopy(DEFAULTS), **raw}
        # Keep existing enabled installations' backup policy; new servers opt in from Recovery.
        result['backup_enabled'] = raw.get('backup_enabled', raw.get('enabled', False))
        result['limits'] = {**DEFAULTS['limits'], **raw.get('limits', {})}
        validate(result)
        self.cache[guild_id] = monotonic(), result
        self.cache.move_to_end(guild_id)
        while len(self.cache) > 256:
            self.cache.popitem(last=False)
        return copy.deepcopy(result)

    async def update(self, guild_id, changes):
        validate(changes)
        await self.db.execute('INSERT INTO antinuke_settings(guild_id,settings) VALUES($1,$2::jsonb) '
            'ON CONFLICT(guild_id) DO UPDATE SET settings=antinuke_settings.settings || EXCLUDED.settings,updated_at=now()',
            guild_id, json.dumps(changes))
        self.cache.pop(guild_id, None)

    async def authorization(self, guild, actor_id, action, *, at=None):
        if actor_id == guild.owner_id:
            return True, False
        row = await self.db.fetchrow('SELECT trust_level,admin_actions,maintenance_actions,maintenance_until FROM trusted_users '
                                    'WHERE guild_id=$1 AND user_id=$2', guild.id, actor_id)
        if not row or row['trust_level'] < 2:
            return False, False
        at = at or discord.utils.utcnow()
        maintained = bool(row['maintenance_until'] and row['maintenance_until'] > at and action in row['maintenance_actions'])
        return action in row['admin_actions'], maintained

    async def permissions(self, guild_id, user_id, actions, minutes=0):
        if set(actions)-set(LIMITS) or not 0 <= minutes <= 60:
            raise SecurityError('Escolha ações válidas e uma manutenção de até 60 minutos.')
        # Use the SAME trusted identity and trust level as M01; no parallel whitelist.
        until = discord.utils.utcnow()+timedelta(minutes=minutes) if minutes else None
        if minutes:
            await self.db.execute('UPDATE trusted_users SET maintenance_actions=$3,maintenance_until=$4 '
                'WHERE guild_id=$1 AND user_id=$2 AND trust_level>=2', guild_id, user_id, list(actions), until)
        else:
            await self.db.execute('UPDATE trusted_users SET admin_actions=$3 WHERE guild_id=$1 AND user_id=$2 '
                                 'AND trust_level>=2', guild_id, user_id, list(actions))
        valid = await self.db.fetchval('SELECT trust_level>=2 FROM trusted_users WHERE guild_id=$1 AND user_id=$2', guild_id, user_id)
        if not valid:
            raise SecurityError('Cadastre primeiro essa pessoa com confiança nível 2 no Security.')

    async def trust(self, guild_id, user_id, added_by):
        await self.db.execute('INSERT INTO trusted_users(guild_id,user_id,trust_level,added_by) VALUES($1,$2,2,$3) '
            'ON CONFLICT(guild_id,user_id) DO UPDATE SET trust_level=GREATEST(trusted_users.trust_level,2)',guild_id,user_id,added_by)

    async def record(self, guild_id, audit_id, actor_id, action, target_id, occurred_at, authorized, maintenance, fields):
        async with self.db.acquire(timeout=10) as connection:
            async with connection.transaction():
                result = await connection.fetchval('INSERT INTO antinuke_events(guild_id,audit_id,actor_id,action,target_id,occurred_at,authorized,details) '
                    'VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb) ON CONFLICT DO NOTHING RETURNING audit_id',
                    guild_id, audit_id, actor_id, action, target_id, occurred_at, authorized,
                    json.dumps(dict(maintenance=maintenance, fields=sorted(fields))))
                if result:
                    await connection.execute('INSERT INTO antinuke_settings(guild_id,last_activity) VALUES($1,now()) '
                        'ON CONFLICT(guild_id) DO UPDATE SET last_activity=now()', guild_id)
        return result is not None

    async def recent(self, guild_id, actor_id):
        rows = await self.db.fetch("SELECT * FROM antinuke_events WHERE guild_id=$1 AND actor_id=$2 "
            "AND occurred_at>=now()-interval '120 seconds' ORDER BY audit_id DESC LIMIT 256", guild_id, actor_id)
        return [{**dict(row), 'maintenance': (decoded(row['details']) or {}).get('maintenance', False)} for row in rows]

    async def incident(self, guild_id, actor_id, observed, evidence):
        # Each decision is immutable evidence; updates only add the measured result.
        return await self.db.fetchval('INSERT INTO antinuke_incidents(guild_id,actor_id,observed,evidence) '
            'VALUES($1,$2,$3,$4::jsonb) RETURNING id', guild_id, actor_id, observed, json.dumps(evidence))

    async def finish(self, number, status, result):
        await self.db.execute('UPDATE antinuke_incidents SET status=$2,result=$3::jsonb,updated_at=now() WHERE id=$1',
                              number, status, json.dumps(result))

    async def history(self, guild_id, actor_id=None):
        return await self.db.fetch('SELECT * FROM antinuke_incidents WHERE guild_id=$1 '
            'AND ($2::bigint IS NULL OR actor_id=$2) ORDER BY id DESC LIMIT 10', guild_id, actor_id)

    async def backups(self, guild_id):
        return await self.db.fetch('SELECT id,created_at,digest FROM antinuke_backups WHERE guild_id=$1 ORDER BY id DESC LIMIT 50', guild_id)

    async def backup(self, guild_id, number):
        row = await self.db.fetchrow('SELECT * FROM antinuke_backups WHERE guild_id=$1 AND id=$2', guild_id, number)
        if not row:
            raise SecurityError('Backup não encontrado neste servidor.')
        payload = decoded(row['payload'])
        if digest(payload) != row['digest'] or payload.get('guild_id') != guild_id or payload.get('version') != 1:
            raise SecurityError('Backup inválido ou com integridade divergente.')
        return payload

    async def save_backup(self, guild_id, actor_id, payload, retention):
        number = await self.db.fetchval('INSERT INTO antinuke_backups(guild_id,created_by,payload,digest) VALUES($1,$2,$3::jsonb,$4) RETURNING id',
                                        guild_id, actor_id, json.dumps(payload), digest(payload))
        await self.db.execute('DELETE FROM antinuke_backups WHERE guild_id=$1 AND id NOT IN '
            '(SELECT id FROM antinuke_backups WHERE guild_id=$1 ORDER BY id DESC LIMIT $2) '
            'AND NOT EXISTS(SELECT 1 FROM antiraid_rebuilds WHERE snapshot_id=antinuke_backups.id)', guild_id, retention)
        return number

    async def cleanup_candidates(self, guild_id, after):
        rows = await self.db.fetch("SELECT DISTINCT e.action,e.target_id FROM antinuke_events e JOIN antinuke_incidents i ON i.id=e.incident_id "
            "WHERE e.guild_id=$1 AND e.occurred_at>$2 AND NOT e.authorized AND e.action IN ('channel_create','role_create') "
            "AND NOT i.observed AND i.status IN ('contained','partial','reviewed') LIMIT 750", guild_id, after)
        return [dict(row) for row in rows]

    async def attach(self, guild_id, actor_id, number):
        await self.db.execute("UPDATE antinuke_events SET incident_id=$3 WHERE guild_id=$1 AND actor_id=$2 "
                              "AND occurred_at>=now()-interval '120 seconds' AND incident_id IS NULL", guild_id, actor_id, number)
