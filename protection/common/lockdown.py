"""Persistent ownership of the shared emergency lockdown, introduced in migration 009."""
import database


async def claims(guild_id):
    if database.pool is None:
        return []
    exists = await database.pool.fetchval("SELECT to_regclass('public.protection_lockdown_claims') IS NOT NULL")
    if not exists:
        return []  # Older M01/M05 installations remain compatible before migration 009.
    return await database.pool.fetch('SELECT * FROM protection_lockdown_claims WHERE guild_id=$1', guild_id)


async def claim(guild_id, source, incident_id, requested_by=None):
    await database.pool.execute('INSERT INTO protection_lockdown_claims(guild_id,source,incident_id,requested_by) '
        'VALUES($1,$2,$3,$4) ON CONFLICT(guild_id,source) DO UPDATE SET incident_id=EXCLUDED.incident_id',
        guild_id, source, str(incident_id), requested_by)


async def release(guild_id, source):
    await database.pool.execute('DELETE FROM protection_lockdown_claims WHERE guild_id=$1 AND source=$2', guild_id, source)
