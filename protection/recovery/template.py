from __future__ import annotations
import asyncio
import hashlib
import json
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
import discord
from security.policy import SENSITIVE_MASK, SecurityError

TEMPLATE_CODE = "qUBprXShaCNH"
TEMPLATE_DIGEST = "8450c90fce7ca4f19a0897b2b14f46557ff5622b46632bbee0d39e79672f226e"
RECOVERY_CONCURRENCY = 3

async def bounded_stage(items, action, concurrency=RECOVERY_CONCURRENCY):
    """Drain in-flight work before raising; never leave mutations behind a released lease."""
    pending, errors = iter(items), []

    async def worker():
        while not errors:
            try:
                item = next(pending)
            except StopIteration:
                return
            try:
                await action(item)
            except Exception as error:
                errors.append(error)
                return

    workers = [asyncio.create_task(worker()) for _ in range(concurrency)]
    try:
        await asyncio.gather(*workers)
    except BaseException:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        raise
    if errors:
        raise errors[0]


def load_template():
    payload = json.loads((Path(__file__).resolve().parents[2] / 'data/antiraid_template.json').read_text(encoding='utf-8'))
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()
    if payload.get('code') != TEMPLATE_CODE or digest != TEMPLATE_DIGEST:
        raise SecurityError('A cópia fixa do template foi alterada. A reconstrução foi bloqueada.')
    validate_template(payload)
    return payload


def validate_template(payload):
    source = payload.get('serialized_source_guild', {})
    roles, channels = source.get('roles', []), source.get('channels', [])
    if not 1 <= len(roles) <= 250 or not 1 <= len(channels) <= 498:
        raise SecurityError('Template vazio ou acima dos limites de canais/cargos.')
    role_ids, channel_ids = {str(r['id']) for r in roles}, {str(c['id']) for c in channels}
    if len(role_ids) != len(roles) or len(channel_ids) != len(channels) or str(roles[0]['id']) != '0':
        raise SecurityError('IDs do template inválidos ou repetidos.')
    if int(roles[0]['permissions']) & SENSITIVE_MASK:
        raise SecurityError('O template concede poderes perigosos a @everyone; reconstrução bloqueada.')
    if any(count > 1 for count in Counter(r['name'] for r in roles).values()):
        raise SecurityError('O template contém nomes de cargos ambíguos para os vínculos.')
    categories = {str(c['id']) for c in channels if c['type'] == 4}
    for channel in channels:
        if channel['type'] not in {0, 2, 4, 15}:
            raise SecurityError('O template contém um tipo de canal não suportado por esta reconstrução.')
        parent = channel.get('parent_id')
        if parent is not None and str(parent) not in categories:
            raise SecurityError('Categoria de origem ausente no template.')
        for overwrite in channel.get('permission_overwrites', []):
            if overwrite['type'] != 0 or str(overwrite['id']) not in role_ids:
                raise SecurityError('Sobrescrita sem cargo correspondente no template.')
    return payload


async def inventory_channels(guild, roles):
    try:
        return await guild.fetch_channels()
    except discord.InvalidData:
        # Official REST metadata remains usable when discord.py cannot model a new special channel type.
        rows = await guild._state.http.get_all_guild_channels(guild.id)
        result = {}
        for raw in rows:
            if raw.get('guild_id') and int(raw['guild_id']) != guild.id:
                raise SecurityError('Inventário de canais de outro servidor; reconstrução bloqueada.')
            overwrites = {}
            for row in raw.get('permission_overwrites', []):
                target = roles.get(int(row['id'])) if row['type'] == 0 else discord.Object(id=int(row['id']), type=discord.Member)
                if target is not None:
                    overwrites[target] = discord.PermissionOverwrite.from_pair(
                        discord.Permissions(int(row['allow'])), discord.Permissions(int(row['deny'])))
            result[int(raw['id'])] = SimpleNamespace(id=int(raw['id']), name=raw.get('name', ''),
                type=SimpleNamespace(value=raw['type']), position=raw.get('position', 0),
                category_id=int(raw['parent_id']) if raw.get('parent_id') else None, category=None,
                topic=raw.get('topic'), slowmode_delay=raw.get('rate_limit_per_user', 0), overwrites=overwrites)
        for channel in result.values():
            channel.category = result.get(channel.category_id)
        return list(result.values())


