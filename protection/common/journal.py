"""Shared durable containment journal over the existing tables and connection pool."""
import json
from contextlib import asynccontextmanager
import database


class ActionJournal:
    @property
    def db(self):
        return database.pool

    @asynccontextmanager
    async def actor_guard(self, guild_id, user_id):
        # Compatibility hook: ActionCoordinator now owns the shared cross-module lock.
        yield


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


    async def record_attacker(self, guild_id, user_id, incident_id, details):
        from protection.common.coordination import correlation
        await self.db.execute('INSERT INTO security_logs(guild_id,executor_id,target_id,action,details) '
            "VALUES($1,NULL,$2,'antiraid_attacker_containment',$3::jsonb)", guild_id, user_id,
            json.dumps({'incident_id': incident_id, 'correlation_id': correlation.get(), **details}))

