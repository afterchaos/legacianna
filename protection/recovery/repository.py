from __future__ import annotations

import json
import uuid

from antiraid.repository import decoded
from security.policy import SecurityError


class RecoveryRepository:
    def __init__(self, repo):
        self.repo = repo
        self.owner = uuid.uuid4().hex

    @property
    def db(self):
        return self.repo.db

    async def verify(self):
        return bool(await self.db.fetchval("SELECT to_regclass('public.antiraid_rebuilds') IS NOT NULL "
            "AND to_regclass('public.antiraid_rebuild_steps') IS NOT NULL AND EXISTS (SELECT 1 FROM information_schema.columns "
            "WHERE table_schema='public' AND table_name='security_settings' AND column_name='log_channels')"))

    async def schedule(self, guild_id, incident_id, template, attackers, structural=False):
        await self.db.execute('INSERT INTO antiraid_rebuilds(guild_id,incident_id,template,attackers,structural) '
            'SELECT $1,$2,$3::jsonb,$4,$5 WHERE NOT EXISTS(SELECT 1 FROM antiraid_rebuilds WHERE guild_id=$1 '
            "AND status IN ('waiting','running','paused') AND (incident_id IS NULL OR incident_id<>$2)) "
            'ON CONFLICT(guild_id,incident_id) DO UPDATE SET attackers=ARRAY(SELECT DISTINCT unnest('
            'antiraid_rebuilds.attackers || EXCLUDED.attackers)),structural=antiraid_rebuilds.structural OR EXCLUDED.structural',
            guild_id, incident_id, json.dumps(template), list(attackers), structural)

    async def pending(self):
        return await self.db.fetch("SELECT * FROM antiraid_rebuilds WHERE status IN ('waiting','running') "
            "AND COALESCE(to_jsonb(antiraid_rebuilds)->>'kind','template')='template' "
            "AND (lease_until IS NULL OR lease_until<now()) ORDER BY id LIMIT 128")

    async def manual(self, guild_id, template, actor_id, attackers):
        supported = await self.db.fetchval("SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' "
            "AND table_name='antiraid_rebuilds' AND column_name='incident_id' AND is_nullable='YES')")
        if not supported:
            raise SecurityError('Aplique a migration 009 para iniciar reconstruções manuais independentes do AntiRaid.')
        busy = await self.db.fetchval("SELECT EXISTS(SELECT 1 FROM antiraid_rebuilds WHERE guild_id=$1 AND status IN ('waiting','running','paused'))", guild_id)
        if busy:
            raise SecurityError('Já existe uma recuperação pendente. Revise ou cancele antes de iniciar outra.')
        return await self.db.fetchval('INSERT INTO antiraid_rebuilds(guild_id,template,attackers,structural,progress) '
            'VALUES($1,$2::jsonb,$3,true,$4::jsonb) RETURNING id', guild_id,json.dumps(template),list(attackers),
            json.dumps({'manual_requested_by': actor_id}))

    async def latest(self, guild_id):
        return await self.db.fetchrow('SELECT * FROM antiraid_rebuilds WHERE guild_id=$1 ORDER BY id DESC LIMIT 1', guild_id)

    async def claim(self, number):
        return await self.db.fetchrow("UPDATE antiraid_rebuilds SET lease_owner=$2,lease_until=now()+interval '5 minutes' "
            "WHERE id=$1 AND status IN ('waiting','running') AND (lease_until IS NULL OR lease_until<now()) RETURNING *", number, self.owner)

    async def heartbeat(self, number):
        changed = await self.db.fetchval("UPDATE antiraid_rebuilds SET lease_until=now()+interval '5 minutes',updated_at=now() "
            "WHERE id=$1 AND lease_owner=$2 AND status IN ('waiting','running') RETURNING id", number, self.owner)
        if not changed:
            raise SecurityError('A execução perdeu a reserva da recuperação; nenhuma nova etapa foi iniciada.')

    async def save(self, number, *, status=None, backup=None, progress=None, error=None):
        await self.db.execute('UPDATE antiraid_rebuilds SET status=COALESCE($3,status),backup=COALESCE($4::jsonb,backup),'
            "progress=COALESCE($5::jsonb,progress),error=$6,updated_at=now() WHERE id=$1 AND lease_owner=$2 AND status<>'cancelled'",
            number, self.owner, status, json.dumps(backup) if backup is not None else None,
            json.dumps(progress) if progress is not None else None, error)

    async def release(self, number):
        await self.db.execute('UPDATE antiraid_rebuilds SET lease_until=NULL,lease_owner=NULL WHERE id=$1 AND lease_owner=$2', number, self.owner)

    async def retry(self, guild_id):
        return await self.db.fetchval("UPDATE antiraid_rebuilds SET status='waiting',error=NULL WHERE id="
            '(SELECT id FROM antiraid_rebuilds WHERE guild_id=$1 ORDER BY id DESC LIMIT 1) '
            "AND status='paused' AND (lease_until IS NULL OR lease_until<now()) RETURNING id", guild_id)

    async def cancel(self, guild_id):
        return await self.db.fetchval("UPDATE antiraid_rebuilds SET status='cancelled',updated_at=now() "
            "WHERE guild_id=$1 AND status IN ('waiting','running','paused') RETURNING id", guild_id)

    async def configuration_backup(self, guild_id):
        result = {}
        async with self.db.acquire(timeout=10) as connection:
            async with connection.transaction(readonly=True):
                for table in ('security_settings', 'automod_settings'):
                    row = await connection.fetchrow(f'SELECT * FROM {table} WHERE guild_id=$1', guild_id)
                    result[table] = {key: value.isoformat() if hasattr(value, 'isoformat') else value
                                     for key, value in dict(row).items()} if row else None
        return result

    async def step(self, number, key, operation, intent):
        return await self.db.fetchrow('INSERT INTO antiraid_rebuild_steps(rebuild_id,step_key,operation,intent) '
            'VALUES($1,$2,$3,$4::jsonb) ON CONFLICT DO NOTHING RETURNING *', number, key, operation, json.dumps(intent))

    async def get_step(self, number, key):
        return await self.db.fetchrow('SELECT * FROM antiraid_rebuild_steps WHERE rebuild_id=$1 AND step_key=$2', number, key)

    async def finish_step(self, number, key, result):
        await self.db.execute("UPDATE antiraid_rebuild_steps SET status='applied',result=$3::jsonb,updated_at=now() "
            'WHERE rebuild_id=$1 AND step_key=$2', number, key, json.dumps(result))

    async def fail_step(self, number, key, error):
        await self.db.execute("UPDATE antiraid_rebuild_steps SET status='failed',result=$3::jsonb,updated_at=now() "
            'WHERE rebuild_id=$1 AND step_key=$2', number, key, json.dumps({'error': error}))

    async def quarantine_snapshots(self, guild_id, channel_id, user_ids, values, *, verification=False):
        original = {**{key: None for key in values}, '_exists': False}
        await self.db.execute("INSERT INTO antiraid_snapshots(guild_id,scope,resource,channel_id,target_id,original,applied,status) "
            "SELECT $1,'quarantine:' || member_id::text,'overwrite',$2,member_id,$4::jsonb,$5::jsonb,'applied' "
            "FROM unnest($3::bigint[]) AS member_id ON CONFLICT DO NOTHING", guild_id, channel_id,
            list(user_ids), json.dumps(original), json.dumps(values))
        if verification:
            await self.db.execute("UPDATE antiraid_snapshots SET applied=$4::jsonb,status='applied',updated_at=now() "
                "WHERE guild_id=$1 AND channel_id=$2 AND target_id=ANY($3::bigint[]) AND resource='overwrite' "
                "AND scope='quarantine:' || target_id::text", guild_id, channel_id, list(user_ids), json.dumps(values))

    async def remap_settings(self, guild_id, role_map, channel_map, operations):
        role_map = {**{str(value): value for value in role_map.values()}, **role_map}
        channel_map = {**{str(value): value for value in channel_map.values()}, **channel_map}
        async with self.db.acquire(timeout=10) as connection:
            async with connection.transaction():
                for table in ('antiraid_settings', 'automod_settings'):
                    raw = await connection.fetchval(f'SELECT settings FROM {table} WHERE guild_id=$1 FOR UPDATE', guild_id)
                    if raw is None:
                        continue
                    values = decoded(raw)
                    for key in ('log_channel_id', 'verification_channel_id'):
                        if key in values:
                            values[key] = channel_map.get(str(values[key]), operations.get(key, values[key]))
                    for key in ('lockdown_channels', 'channels'):
                        if key in values:
                            values[key] = [channel_map[str(item)] for item in values[key] if str(item) in channel_map]
                    if table == 'antiraid_settings':
                        values['quarantine_role_id'] = operations['quarantine_role_id']
                        values['verification_message_id'] = operations['verification_message_id']
                        if not values.get('lockdown_channels'):
                            values['lockdown_channels'] = operations['lockdown_channels']
                    if 'roles' in values:
                        values['roles'] = [role_map[str(item)] for item in values['roles'] if str(item) in role_map]
                    await connection.execute(f'UPDATE {table} SET settings=$2::jsonb,updated_at=now() WHERE guild_id=$1', guild_id, json.dumps(values))
                raw_routes = await connection.fetchval('SELECT log_channels FROM security_settings WHERE guild_id=$1 FOR UPDATE', guild_id)
                routes = decoded(raw_routes) or {}
                routes = {key: channel_map.get(str(number), operations['log_channel_id']) for key, number in routes.items()}
                await connection.execute('UPDATE security_settings SET log_channel_id=$2,log_channels=$3::jsonb,updated_at=now() WHERE guild_id=$1',
                    guild_id, operations['log_channel_id'], json.dumps(routes))
                await connection.execute('UPDATE antiraid_quarantine SET role_id=$2 WHERE guild_id=$1 AND released_at IS NULL',
                    guild_id, operations['quarantine_role_id'])
                memberships = await connection.fetch("SELECT id,original,applied FROM antiraid_snapshots WHERE guild_id=$1 "
                    "AND resource='quarantine_roles' AND status IN ('pending','applied','failed','conflict')", guild_id)
                for row in memberships:
                    original = decoded(row['original'])
                    original['roles'] = sorted({role_map[str(number)] for number in original['roles'] if str(number) in role_map})
                    await connection.execute('UPDATE antiraid_snapshots SET original=$2::jsonb,applied=$3::jsonb WHERE id=$1',
                        row['id'], json.dumps(original), json.dumps({'roles': [operations['quarantine_role_id']]}))
                # Keep historical protections; add equivalent new IDs before their authorizations.
                for old, new in role_map.items():
                    if int(old) == new:
                        continue
                    await connection.execute('INSERT INTO protected_roles(guild_id,role_id,requires_approval,added_by) '
                        'SELECT guild_id,$3,requires_approval,added_by FROM protected_roles WHERE guild_id=$1 AND role_id=$2 '
                        'ON CONFLICT DO NOTHING', guild_id, int(old), new)
                    await connection.execute('INSERT INTO role_permissions(guild_id,user_id,role_id,can_grant,can_revoke) '
                        'SELECT guild_id,user_id,$3,can_grant,can_revoke FROM role_permissions WHERE guild_id=$1 AND role_id=$2 '
                        'ON CONFLICT DO NOTHING', guild_id, int(old), new)
        self.repo.cache.pop(guild_id, None)

    async def progress(self, number):
        return await self.db.fetchrow("SELECT count(*) FILTER (WHERE status='applied' AND operation='create_role') AS roles,"
            "count(*) FILTER (WHERE status='applied' AND operation='create_channel') AS channels,"
            "count(*) FILTER (WHERE status='applied' AND operation LIKE 'delete_%') AS deleted,"
            "count(*) FILTER (WHERE status='pending') AS pending,count(*) FILTER (WHERE status='failed') AS failed "
            'FROM antiraid_rebuild_steps WHERE rebuild_id=$1', number)
