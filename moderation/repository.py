import copy
import json
from collections import OrderedDict
from time import monotonic

import database
from moderation.rules import DEFAULTS, validate


def case_record(row):
    if row is None:
        return None
    row = dict(row)
    for field in ('evidence', 'source'):
        if isinstance(row[field], str):
            row[field] = json.loads(row[field])
    return row


class ModerationRepository:
    def __init__(self):
        self.cache = OrderedDict()

    async def verify(self):
        return bool(await database.pool.fetchval("SELECT to_regclass('public.moderation_settings') IS NOT NULL "
            "AND to_regclass('public.moderation_cases') IS NOT NULL"))

    async def settings(self, guild_id, *, fresh=False):
        cached = self.cache.get(guild_id)
        if not fresh and cached and monotonic() - cached[0] < 60:
            return copy.deepcopy(cached[1])
        raw = await database.pool.fetchval('SELECT settings FROM moderation_settings WHERE guild_id=$1', guild_id)
        settings = {**copy.deepcopy(DEFAULTS), **validate(json.loads(raw) if isinstance(raw, str) else dict(raw or {}))}
        self.cache[guild_id] = (monotonic(), settings)
        self.cache.move_to_end(guild_id)
        while len(self.cache) > 512:
            self.cache.popitem(last=False)
        return copy.deepcopy(settings)

    async def update(self, guild_id, changes):
        await database.pool.execute('INSERT INTO moderation_settings(guild_id,settings) VALUES($1,$2::jsonb) '
            'ON CONFLICT(guild_id) DO UPDATE SET settings=moderation_settings.settings || EXCLUDED.settings,updated_at=now()',
            guild_id, json.dumps(validate(changes)))
        self.cache.pop(guild_id, None)

    async def claim(self, guild_id, request_id, actor_id, target_id, action, reason, *, deadline=None, previous=None, source=None):
        return case_record(await database.pool.fetchrow('INSERT INTO moderation_cases '
            '(guild_id,request_id,actor_id,target_id,action,reason,deadline,previous_deadline,source) '
            'VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb) ON CONFLICT(guild_id,request_id) DO NOTHING RETURNING *',
            guild_id, request_id, actor_id, target_id, action, reason, deadline, previous, json.dumps(source or {})))

    async def get(self, guild_id, case_id):
        return case_record(await database.pool.fetchrow('SELECT * FROM moderation_cases WHERE guild_id=$1 AND id=$2', guild_id, case_id))

    async def history(self, guild_id, user_id):
        return [case_record(row) for row in await database.pool.fetch('SELECT * FROM moderation_cases WHERE guild_id=$1 AND target_id=$2 ORDER BY id DESC LIMIT 10', guild_id, user_id)]

    async def set_log(self, case_id, channel_id, message_id, evidence):
        await database.pool.execute('UPDATE moderation_cases SET log_channel_id=$2,log_message_id=$3,evidence=$4::jsonb,updated_at=now() WHERE id=$1',
            case_id, channel_id, message_id, json.dumps(evidence))

    async def finish(self, case_id, status, error=None, *, deadline=None):
        await database.pool.execute('UPDATE moderation_cases SET status=$2,error=$3,deadline=COALESCE($4,deadline),log_synced=false,updated_at=now() WHERE id=$1', case_id, status, error, deadline)

    async def synced(self, case_id):
        await database.pool.execute('UPDATE moderation_cases SET log_synced=true WHERE id=$1', case_id)

    async def add_evidence(self, guild_id, case_id, evidence, request_id):
        return bool(await database.pool.fetchval('UPDATE moderation_cases SET evidence=evidence || $3::jsonb,log_synced=false,updated_at=now() '
            'WHERE guild_id=$1 AND id=$2 AND NOT evidence @> $4::jsonb RETURNING id', guild_id, case_id, json.dumps(evidence), json.dumps([{'request_id': request_id}])))

    async def pending_logs(self):
        await database.pool.execute("UPDATE moderation_cases SET status='uncertain',updated_at=now() WHERE status='pending' AND updated_at<now()-interval '5 minutes'")
        return [case_record(row) for row in await database.pool.fetch("SELECT * FROM moderation_cases WHERE NOT log_synced AND status<>'pending' ORDER BY updated_at LIMIT 50")]
