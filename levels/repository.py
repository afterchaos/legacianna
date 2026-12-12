import copy
import json
from collections import OrderedDict
from time import monotonic

import database
from levels.rules import DEFAULTS, merge_settings, progression


class LevelRepository:
    def __init__(self):
        self.cache = OrderedDict()

    async def verify(self):
        return bool(await database.pool.fetchval("SELECT to_regclass('public.xp_settings') IS NOT NULL "
            "AND to_regclass('public.xp_members') IS NOT NULL AND to_regclass('public.xp_events') IS NOT NULL "
            "AND to_regclass('public.xp_rewards') IS NOT NULL"))

    async def settings(self, guild_id):
        cached = self.cache.get(guild_id)
        if cached and monotonic() - cached[0] < 60:
            return copy.deepcopy(cached[1])
        raw = await database.pool.fetchval('SELECT settings FROM xp_settings WHERE guild_id=$1', guild_id)
        settings = merge_settings(copy.deepcopy(DEFAULTS), json.loads(raw) if isinstance(raw, str) else dict(raw or {}))
        self.cache[guild_id] = (monotonic(), settings)
        self.cache.move_to_end(guild_id)
        while len(self.cache) > 1000:
            self.cache.popitem(last=False)
        return copy.deepcopy(settings)

    async def update(self, guild_id, changes):
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute("SELECT pg_advisory_xact_lock(hashtextextended('xp-settings:' || $1::bigint::text,0))", guild_id)
                raw = await connection.fetchval('SELECT settings FROM xp_settings WHERE guild_id=$1', guild_id)
                current = {**copy.deepcopy(DEFAULTS), **(json.loads(raw) if isinstance(raw, str) else dict(raw or {}))}
                settings = merge_settings(current, changes)
                await connection.execute('INSERT INTO xp_settings(guild_id,settings) VALUES($1,$2::jsonb) '
                    'ON CONFLICT(guild_id) DO UPDATE SET settings=EXCLUDED.settings,updated_at=now()', guild_id, json.dumps(settings))
                if any(key.startswith('curve_') for key in changes):
                    # Keep the persisted level consistent when administrators change the curve.
                    rows = await connection.fetch('SELECT user_id,total_xp FROM xp_members WHERE guild_id=$1 FOR UPDATE', guild_id)
                    await connection.executemany('UPDATE xp_members SET level=$3 WHERE guild_id=$1 AND user_id=$2',
                        [(guild_id, row['user_id'], progression(row['total_xp'], settings)[0]) for row in rows])
        self.cache.pop(guild_id, None)
        return settings

    async def member(self, connection, guild_id, user_id):
        await connection.execute("SELECT pg_advisory_xact_lock(hashtextextended('xp-member:' || $1::bigint::text || ':' || $2::bigint::text,0))", guild_id, user_id)
        await connection.execute('INSERT INTO xp_members(guild_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING', guild_id, user_id)
        return dict(await connection.fetchrow('SELECT * FROM xp_members WHERE guild_id=$1 AND user_id=$2 FOR UPDATE', guild_id, user_id))

    async def write(self, connection, row, settings):
        old_level = row['level']
        row['level'] = progression(row['total_xp'], settings)[0]
        await connection.execute('UPDATE xp_members SET total_xp=$3,level=$4,message_xp=$5,voice_xp=$6,'
            'valid_messages=$7,voice_seconds=$8,last_message_at=$9,updated_at=now() WHERE guild_id=$1 AND user_id=$2',
            row['guild_id'], row['user_id'], row['total_xp'], row['level'], row['message_xp'], row['voice_xp'],
            row['valid_messages'], row['voice_seconds'], row['last_message_at'])
        return {**row, 'old_level': old_level}

    async def award_message(self, message, amount, digest, settings):
        guild_id, user_id = message.guild.id, message.author.id
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute('SELECT pg_advisory_xact_lock($1)', message.id)
                row = await self.member(connection, guild_id, user_id)
                if await connection.fetchval('SELECT 1 FROM xp_events WHERE guild_id=$1 AND event_type=\'message\' AND event_id=$2', guild_id, str(message.id)):
                    return None
                if await connection.fetchval('SELECT 1 FROM automod_incidents WHERE guild_id=$1 AND message_id=$2', guild_id, message.id):
                    return None
                now = await connection.fetchval('SELECT clock_timestamp()')
                if row['last_message_at'] and (now - row['last_message_at']).total_seconds() < settings['cooldown']:
                    return None
                if await connection.fetchval("SELECT 1 FROM xp_events WHERE guild_id=$1 AND user_id=$2 AND event_type='message' "
                    "AND fingerprint=$3 AND created_at>now()-interval '10 minutes' AND NOT rejected LIMIT 1", guild_id, user_id, digest):
                    return None
                await connection.execute("INSERT INTO xp_events(guild_id,event_type,event_id,user_id,amount,fingerprint) VALUES($1,'message',$2,$3,$4,$5)",
                    guild_id, str(message.id), user_id, amount, digest)
                row['total_xp'] += amount
                row['message_xp'] += amount
                row['valid_messages'] += 1
                row['last_message_at'] = now
                return await self.write(connection, row, settings)

    async def reject_message(self, guild_id, message_id, settings):
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute('SELECT pg_advisory_xact_lock($1)', message_id)
                event = await connection.fetchrow("SELECT * FROM xp_events WHERE guild_id=$1 AND event_type='message' AND event_id=$2 FOR UPDATE", guild_id, str(message_id))
                if event is None:
                    await connection.execute("INSERT INTO xp_events(guild_id,event_type,event_id,rejected) VALUES($1,'message',$2,true)", guild_id, str(message_id))
                    return
                if event['rejected']:
                    return
                row = await self.member(connection, guild_id, event['user_id'])
                row['total_xp'] = max(0, row['total_xp'] - event['amount'])
                row['message_xp'] = max(0, row['message_xp'] - event['amount'])
                row['valid_messages'] = max(0, row['valid_messages'] - 1)
                await connection.execute("UPDATE xp_events SET rejected=true WHERE guild_id=$1 AND event_type='message' AND event_id=$2", guild_id, str(message_id))
                return await self.write(connection, row, settings)

    async def award_voice(self, guild_id, user_id, event_id, seconds, factor, settings):
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                row = await self.member(connection, guild_id, user_id)
                minutes = (row['voice_seconds'] + seconds) // 60 - row['voice_seconds'] // 60
                amount = int(minutes * settings['voice_xp'] * factor)
                created = await connection.fetchval("INSERT INTO xp_events(guild_id,event_type,event_id,user_id,amount) "
                    "VALUES($1,'voice',$2,$3,$4) ON CONFLICT DO NOTHING RETURNING 1", guild_id, event_id, user_id, amount)
                if not created:
                    return None
                row['voice_seconds'] += seconds
                row['voice_xp'] += amount
                row['total_xp'] += amount
                return await self.write(connection, row, settings)

    async def adjust(self, guild_id, user_id, operation, amount, event_id, settings):
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                row = await self.member(connection, guild_id, user_id)
                total = (row['total_xp'] + amount if operation == 'add' else max(0, row['total_xp'] - amount)
                    if operation == 'remove' else amount if operation == 'set' else 0)
                created = await connection.fetchval("INSERT INTO xp_events(guild_id,event_type,event_id,user_id,amount) VALUES($1,'admin',$2,$3,$4) "
                    'ON CONFLICT DO NOTHING RETURNING 1', guild_id, event_id, user_id, total - row['total_xp'])
                if not created:
                    return None
                if operation == 'reset':
                    row.update(message_xp=0, voice_xp=0, valid_messages=0, voice_seconds=0, last_message_at=None)
                    await connection.execute("UPDATE xp_events SET rejected=true WHERE guild_id=$1 AND user_id=$2 AND event_type='message'", guild_id, user_id)
                    await connection.execute('DELETE FROM xp_rewards WHERE guild_id=$1 AND user_id=$2', guild_id, user_id)
                row['total_xp'] = total
                return await self.write(connection, row, settings)

    async def profile(self, guild_id, user_id):
        row = await database.pool.fetchrow('SELECT m.*,(SELECT count(*)+1 FROM xp_members r WHERE r.guild_id=m.guild_id '
            'AND (r.total_xp>m.total_xp OR (r.total_xp=m.total_xp AND r.user_id<m.user_id))) AS rank '
            'FROM xp_members m WHERE m.guild_id=$1 AND m.user_id=$2', guild_id, user_id)
        return dict(row) if row else dict(total_xp=0, level=0, rank=None)

    async def ranking(self, guild_id, page):
        return await database.pool.fetch('SELECT user_id,total_xp,level FROM xp_members WHERE guild_id=$1 '
            'ORDER BY total_xp DESC,user_id LIMIT 11 OFFSET $2', guild_id, page * 10)

    async def rewards(self, guild_id, user_id):
        return {row['role_id'] for row in await database.pool.fetch('SELECT role_id FROM xp_rewards WHERE guild_id=$1 AND user_id=$2', guild_id, user_id)}

    async def record_reward(self, guild_id, user_id, role_id, level):
        await database.pool.execute('INSERT INTO xp_rewards(guild_id,user_id,role_id,level) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING', guild_id, user_id, role_id, level)
