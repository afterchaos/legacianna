import copy
import json
from dataclasses import asdict
from time import monotonic

import database
from automod.repository import AutomodRepository
from media_moderation.rules import DEFAULTS, Result, validate


class MediaRepository(AutomodRepository):
    async def verify(self):
        return bool(await database.pool.fetchval("SELECT to_regclass('public.media_settings') IS NOT NULL "
            "AND to_regclass('public.media_cache') IS NOT NULL AND to_regclass('public.media_usage') IS NOT NULL "
            "AND to_regclass('public.media_incidents') IS NOT NULL AND to_regclass('public.automod_incidents') IS NOT NULL"))

    async def settings(self, guild_id):
        cached = self.cache.get(guild_id)
        if cached and monotonic() - cached[0] < 30:
            return copy.deepcopy(cached[1])
        raw = await database.pool.fetchval('SELECT settings FROM media_settings WHERE guild_id=$1', guild_id)
        result = copy.deepcopy(DEFAULTS)
        if raw:
            changes = validate(json.loads(raw) if isinstance(raw, str) else dict(raw))
            result.update(changes)
            result['permissions'] = {**copy.deepcopy(DEFAULTS['permissions']), **changes.get('permissions', {})}
        self.cache[guild_id] = (monotonic(), result)
        self.cache.move_to_end(guild_id)
        while len(self.cache) > 1000:
            self.cache.popitem(last=False)
        return copy.deepcopy(result)

    async def update(self, guild_id, changes):
        validate(changes)
        await database.pool.execute('INSERT INTO media_settings(guild_id,settings) VALUES($1,$2::jsonb) '
            'ON CONFLICT(guild_id) DO UPDATE SET settings=media_settings.settings || EXCLUDED.settings || '
            "CASE WHEN EXCLUDED.settings ? 'permissions' THEN jsonb_build_object('permissions', "
            "COALESCE(media_settings.settings->'permissions','{}'::jsonb) || (EXCLUDED.settings->'permissions')) "
            "ELSE '{}'::jsonb END,updated_at=now()",
            guild_id, json.dumps(changes))
        self.cache.pop(guild_id, None)

    async def trust(self, guild_id, user_id):
        return await database.pool.fetchval('SELECT trust_level FROM trusted_users WHERE guild_id=$1 AND user_id=$2', guild_id, user_id) or 0

    async def cached(self, guild_id, digest, version):
        raw = await database.pool.fetchval('SELECT classification FROM media_cache WHERE guild_id=$1 AND hash=$2 '
            'AND version=$3 AND expires_at>now()', guild_id, digest, version)
        return Result(**(json.loads(raw) if isinstance(raw, str) else dict(raw))) if raw else None

    async def store(self, guild_id, digest, version, result, days):
        if result.category == 'child_safety' or result.model == 'local-v1':
            return
        await database.pool.execute('INSERT INTO media_cache(guild_id,hash,version,classification,expires_at) '
            "VALUES($1,$2,$3,$4::jsonb,now()+$5*interval '1 day') ON CONFLICT(guild_id,hash,version) DO UPDATE "
            'SET classification=EXCLUDED.classification,analyzed_at=now(),expires_at=EXCLUDED.expires_at',
            guild_id, digest, version, json.dumps(asdict(result)), days)

    async def invalidate(self, guild_id, digest):
        await database.pool.execute('DELETE FROM media_cache WHERE guild_id=$1 AND hash=$2', guild_id, digest)

    async def reserve(self, guild_id, limit):
        return bool(await database.pool.fetchval('INSERT INTO media_usage(guild_id,day,requests) VALUES($1,CURRENT_DATE,1) '
            'ON CONFLICT(guild_id,day) DO UPDATE SET requests=media_usage.requests+1 '
            'WHERE media_usage.requests<$2 RETURNING requests', guild_id, limit))

    async def claim_media(self, message, finding, settings, result, kind, digest):
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute('SELECT pg_advisory_xact_lock($1)', message.author.id)
                number = await connection.fetchval('INSERT INTO automod_incidents '
                    '(guild_id,user_id,channel_id,message_id,category,severity,reason,source,observed) '
                    'VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(guild_id,message_id) DO NOTHING RETURNING id',
                    message.guild.id, message.author.id, message.channel.id, message.id,
                    finding.category, finding.severity, finding.reason, finding.source, settings['observe'])
                if number is None:
                    # An observed media result must not prevent enforcement after a later edit.
                    number = await connection.fetchval('UPDATE automod_incidents a SET category=$3,severity=$4,reason=$5,source=$6,observed=false,action=\'pending\' '
                        'WHERE a.guild_id=$1 AND a.message_id=$2 AND a.observed AND a.reverted_at IS NULL '
                        'AND NOT $7 AND EXISTS(SELECT 1 FROM media_incidents m WHERE m.incident_id=a.id) RETURNING a.id',
                        message.guild.id, message.id, finding.category, finding.severity, finding.reason, finding.source, settings['observe'])
                    if number is None:
                        return None
                await connection.execute('INSERT INTO media_incidents(incident_id,kind,hash,classification) VALUES($1,$2,$3,$4::jsonb) '
                    'ON CONFLICT(incident_id) DO UPDATE SET kind=EXCLUDED.kind,hash=EXCLUDED.hash,classification=EXCLUDED.classification',
                    number, kind, digest, json.dumps(asdict(result)))
                count = await connection.fetchval('SELECT count(*) FROM automod_incidents a JOIN media_incidents m ON m.incident_id=a.id '
                    'WHERE a.guild_id=$1 AND a.user_id=$2 AND NOT a.observed AND a.reverted_at IS NULL '
                    "AND a.created_at>=now()-$3*interval '1 day' AND a.source<>'review'", message.guild.id, message.author.id, settings['history_days'])
                return number, count

    async def history(self, guild_id, user_id, incident_id=None):
        return await database.pool.fetch('SELECT a.* FROM automod_incidents a JOIN media_incidents m ON m.incident_id=a.id '
            'WHERE a.guild_id=$1 AND a.user_id=$2 AND ($3::bigint IS NULL OR a.id=$3) ORDER BY a.id DESC LIMIT 10',
            guild_id, user_id, incident_id)

    async def stats(self, guild_id):
        return await database.pool.fetchrow('SELECT '
            '(SELECT COALESCE(sum(requests),0) FROM media_usage WHERE guild_id=$1 AND day=CURRENT_DATE) AS requests, '
            '(SELECT count(*) FROM automod_incidents a JOIN media_incidents m ON m.incident_id=a.id WHERE a.guild_id=$1) AS incidents', guild_id)
