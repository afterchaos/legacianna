from __future__ import annotations

import copy
import json
from collections import OrderedDict
from time import monotonic

import database
from automod.rules import DEFAULTS, validate_settings
from security.repository import Repository as SecurityRepository


class AutomodRepository:
    def __init__(self):
        self.cache = OrderedDict()

    async def verify(self):
        return bool(await database.pool.fetchval("SELECT to_regclass('public.automod_settings') IS NOT NULL AND to_regclass('public.automod_incidents') IS NOT NULL"))

    async def settings(self, guild_id):
        cached = self.cache.get(guild_id)
        if cached and monotonic() - cached[0] < 60:
            return copy.deepcopy(cached[1])
        raw = await database.pool.fetchval('SELECT settings FROM automod_settings WHERE guild_id=$1', guild_id)
        settings = copy.deepcopy(DEFAULTS)
        if raw:
            settings.update(validate_settings(json.loads(raw) if isinstance(raw, str) else dict(raw)))
        self.cache[guild_id] = (monotonic(), settings)
        self.cache.move_to_end(guild_id)
        while len(self.cache) > 1000:
            self.cache.popitem(last=False)
        return copy.deepcopy(settings)

    def peek_settings(self, guild_id):
        cached = self.cache.get(guild_id)
        return cached[1] if cached and monotonic() - cached[0] < 60 else None

    async def update(self, guild_id, changes):
        changes = validate_settings(changes)
        await database.pool.execute('INSERT INTO automod_settings (guild_id,settings) VALUES ($1,$2::jsonb) '
            'ON CONFLICT (guild_id) DO UPDATE SET settings=automod_settings.settings || EXCLUDED.settings,updated_at=now()',
            guild_id, json.dumps(changes))
        self.cache.pop(guild_id, None)

    async def claim(self, message, finding, settings):
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                # Serialize escalation across processes and channels for this member.
                await connection.execute('SELECT pg_advisory_xact_lock($1)', message.author.id)
                number = await connection.fetchval('INSERT INTO automod_incidents '
                    '(guild_id,user_id,channel_id,message_id,category,severity,reason,source,observed) '
                    'VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (guild_id,message_id) DO NOTHING RETURNING id',
                    message.guild.id, message.author.id, message.channel.id, message.id,
                    finding.category, finding.severity, finding.reason, finding.source, settings['observe'])
                if number is None:
                    return None
                count = await connection.fetchval("SELECT count(*) FROM automod_incidents WHERE guild_id=$1 AND user_id=$2 "
                    "AND severity='light' AND category<>'links' AND NOT observed AND reverted_at IS NULL AND created_at >= now()-($3 * interval '1 day')",
                    message.guild.id, message.author.id, settings['history_days'])
                return number, count

    async def finish(self, number, action, deleted, previous_until=None, applied_until=None):
        await database.pool.execute('UPDATE automod_incidents SET action=$2,deleted=$3,previous_until=$4,applied_until=$5 WHERE id=$1',
            number, action, deleted, previous_until, applied_until)

    async def plan_timeout(self, number, previous, deadline):
        await database.pool.execute('UPDATE automod_incidents SET previous_until=$2,applied_until=$3 WHERE id=$1', number, previous, deadline)

    async def mark_observed(self, number):
        await database.pool.execute('UPDATE automod_incidents SET observed=true WHERE id=$1', number)

    async def record_containment(self, guild_id, user_id, number, details):
        repository = SecurityRepository()
        async with repository.transaction(guild_id) as connection:
            await repository.log(connection, guild_id, None, 'automod_spam_containment',
                target_id=user_id, details={'incident_id': number, **details})

    async def history(self, guild_id, user_id, incident_id=None):
        if incident_id is not None:
            return await database.pool.fetch('SELECT * FROM automod_incidents WHERE guild_id=$1 AND user_id=$2 AND id=$3', guild_id, user_id, incident_id)
        return await database.pool.fetch('SELECT * FROM automod_incidents WHERE guild_id=$1 AND user_id=$2 ORDER BY id DESC LIMIT 10', guild_id, user_id)
