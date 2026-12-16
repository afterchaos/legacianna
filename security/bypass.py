import asyncio
import logging

import asyncpg
import database
from security.policy import SecurityError, is_security_owner, owner, snowflake
from security.repository import Repository

log = logging.getLogger('legacianna.bypass')


class BypassRegistry:
    def __init__(self):
        self.members = {}
        self.ready = False
        self.lock = asyncio.Lock()
        self.repo = Repository()

    def contains(self, guild_id, user_id):
        return type(user_id) is int and user_id in self.members.get(guild_id, {})

    def entries(self, guild_id):
        if not self.ready:
            raise SecurityError('Bypass indisponível: aplique a migration 014 e reinicie o bot.')
        return sorted(self.members.get(guild_id, {}).values(), key=lambda row: row['user_id'])

    async def load(self):
        async with self.lock:
            self.ready = False
            self.members = {}
            if database.pool is None:
                raise SecurityError('Banco indisponível para carregar os bypasses.')
            try:
                rows = await database.pool.fetch('SELECT guild_id,user_id,added_by,reason,created_at FROM security_bypass')
            except asyncpg.UndefinedTableError:
                log.warning('bypass_schema_pending migration=014 module_disabled=true')
                return
            for row in rows:
                self.members.setdefault(row['guild_id'], {})[row['user_id']] = dict(row)
            self.ready = True

    async def change(self, guild, actor_id, user_id, enabled, reason):
        owner(guild, actor_id)
        snowflake(user_id)
        if type(enabled) is not bool or not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 300:
            raise SecurityError('Informe um motivo de 3 a 300 caracteres.')
        if is_security_owner(guild, user_id):
            raise SecurityError('Proprietários já são isentos. Altere SECURITY_OWNER_IDS para remover uma isenção configurada.')
        async with self.lock:
            self.entries(guild.id)
            async with self.repo.transaction(guild.id) as connection:
                previous = await connection.fetchrow('SELECT * FROM security_bypass WHERE guild_id=$1 AND user_id=$2', guild.id, user_id)
                if enabled:
                    await connection.execute(
                        'INSERT INTO security_bypass(guild_id,user_id,added_by,reason) VALUES($1,$2,$3,$4) '
                        'ON CONFLICT(guild_id,user_id) DO UPDATE SET added_by=$3,reason=$4,created_at=now()',
                        guild.id, user_id, actor_id, reason.strip())
                else:
                    await connection.execute('DELETE FROM security_bypass WHERE guild_id=$1 AND user_id=$2', guild.id, user_id)
                await self.repo.log(connection, guild.id, actor_id, 'bypass_added' if enabled else 'bypass_removed',
                                    target_id=user_id, details={'before': bool(previous), 'after': enabled, 'reason': reason.strip()})
                rows = await connection.fetch('SELECT guild_id,user_id,added_by,reason,created_at FROM security_bypass WHERE guild_id=$1', guild.id)
            self.members[guild.id] = {row['user_id']: dict(row) for row in rows}


registry = BypassRegistry()
