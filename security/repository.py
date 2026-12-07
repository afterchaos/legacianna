from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

import asyncpg
import database
from protection.common.coordination import correlation
from security.policy import SecurityError, snowflake

class Repository:
    @asynccontextmanager
    async def transaction(self, guild_id: int) -> AsyncIterator[asyncpg.Connection]:
        snowflake(guild_id)
        if database.pool is None:
            raise SecurityError('Banco indisponível. Operação bloqueada por segurança.')
        async with database.pool.acquire(timeout=10) as connection:
            async with connection.transaction():
                # Serialize configuration, departures and protection operations.
                await connection.execute('SELECT pg_advisory_xact_lock($1)', guild_id)
                yield connection

    async def settings(self, c: asyncpg.Connection, guild_id: int) -> dict:
        row = await c.fetchrow('SELECT * FROM security_settings WHERE guild_id=$1', guild_id)
        result = dict(row) if row else dict(enabled=False, block_admin_activation=False,
            log_channel_id=None, mass_threshold=5, observe=False, log_channels={})
        raw = result.get('log_channels') or {}
        result['log_channels'] = json.loads(raw) if isinstance(raw, str) else dict(raw)
        return result

    async def protected(self, c, guild_id: int, role_id: int):
        return await c.fetchrow('SELECT * FROM protected_roles WHERE guild_id=$1 AND role_id=$2',
                               guild_id, role_id)

    async def protected_ids(self, c, guild_id: int, role_ids) -> set[int]:
        rows = await c.fetch('SELECT p.role_id FROM protected_roles AS p JOIN security_settings AS s ON s.guild_id=p.guild_id '
                             'WHERE p.guild_id=$1 AND p.role_id=ANY($2::bigint[]) AND s.enabled',
                             guild_id, list(role_ids))
        return {row['role_id'] for row in rows}

    async def protected_decision(self, c, guild_id: int, user_id: int, role_id: int):
        return await c.fetchrow(
            'SELECT s.enabled,s.observe,s.log_channel_id,(p.role_id IS NOT NULL) AS is_protected,'
            'COALESCE(r.can_grant,false) AS can_grant,COALESCE(r.can_revoke,false) AS can_revoke '
            'FROM security_settings AS s '
            'LEFT JOIN protected_roles AS p ON p.guild_id=s.guild_id AND p.role_id=$3 '
            'LEFT JOIN role_permissions AS r ON r.guild_id=p.guild_id AND r.role_id=p.role_id AND r.user_id=$2 '
            'WHERE s.guild_id=$1', guild_id, snowflake(user_id), snowflake(role_id))

    async def log(self, c, guild_id: int, actor_id: int | None, action: str,
                  *, target_id: int | None = None, role_id: int | None = None,
                  details: dict | None = None) -> int:
        data = {'correlation_id': correlation.get() or uuid.uuid4().hex, **(details or {})}
        return await c.fetchval('INSERT INTO security_logs '
                        '(guild_id,executor_id,target_id,role_id,action,details) '
                        'VALUES ($1,$2,$3,$4,$5,$6::jsonb) RETURNING id', guild_id,
                        actor_id, target_id, role_id, action, json.dumps(data))

    async def verify_schema(self) -> bool:
        if database.pool is None:
            return False
        async with database.pool.acquire(timeout=10) as c:
            # Historical request/approval columns are no longer startup dependencies.
            return bool(await c.fetchval("""SELECT count(*)=29 FROM information_schema.columns
                WHERE table_schema='public' AND
                ((table_name='security_settings' AND column_name IN ('guild_id','enabled','observe','log_channel_id','log_channels','mass_threshold','block_admin_activation','updated_at'))
                OR (table_name='protected_roles' AND column_name IN ('guild_id','role_id','requires_approval','added_by'))
                OR (table_name='role_permissions' AND column_name IN ('guild_id','user_id','role_id','can_grant','can_revoke'))
                OR (table_name='trusted_users' AND column_name IN ('guild_id','user_id','trust_level','added_by'))
                OR (table_name='security_logs' AND column_name IN ('id','guild_id','executor_id','target_id','role_id','action','details','created_at')))
            """))
