import copy
from datetime import datetime, timezone

import discord

from .analysis import base_permissions, effective_permissions
from .models import Change
from .settings import snowflake
from .store import digest


class Service:
    def __init__(self, settings, api, store):
        self.settings, self.api, self.store = settings, api, store
        self.guild_path = f'/guilds/{settings.guild_id}'

    async def read(self, section):
        routes = {'guild': self.guild_path + '?with_counts=true',
                  'roles': self.guild_path + '/roles', 'channels': self.guild_path + '/channels',
                  'emojis': self.guild_path + '/emojis', 'stickers': self.guild_path + '/stickers'}
        return await self.api.request('GET', routes[section])

    async def member(self, member_id):
        return await self.api.request('GET', self.guild_path + '/members/' + snowflake(member_id))

    async def members(self, limit, after):
        if not 1 <= limit <= 1000:
            raise ValueError('limit must be between 1 and 1000')
        query = f'?limit={limit}' + ('&after=' + snowflake(after) if after else '')
        rows = await self.api.request('GET', self.guild_path + '/members' + query)
        return {'members': rows, 'next_after': rows[-1]['user']['id'] if len(rows) == limit else None}

    async def snapshot(self):
        data = {section: await self.read(section) for section in ('guild', 'roles', 'channels', 'emojis', 'stickers')}
        data.update(schema_version=1, captured_at=datetime.now(timezone.utc).isoformat(),
                    scope='Guild settings, roles, channels/categories, overwrites, emoji/sticker metadata. No messages, media binaries, threads, integrations or member directory.')
        return data

    async def context(self):
        data = {section: await self.read(section) for section in ('guild', 'roles', 'channels')}
        user = await self.api.request('GET', '/users/@me')
        data['bot_member'] = await self.member(user['id'])
        return data

    @staticmethod
    def fingerprint(snapshot):
        return digest({'guild_id': snapshot['guild']['id'], 'owner': snapshot['guild']['owner_id'],
                       'roles': sorted(snapshot['roles'], key=lambda row: row['id']),
                       'channels': sorted([{k: v for k, v in row.items() if k not in ('last_message_id', 'last_pin_timestamp')}
                                           for row in snapshot['channels']], key=lambda row: row['id']),
                       'bot_roles': sorted(snapshot['bot_member'].get('roles', []))})

    async def validate(self, change, snapshot):
        roles = {r['id']: r for r in snapshot['roles']}
        channels = {c['id']: c for c in snapshot['channels']}
        op, target = change.operation, change.target_id
        is_role = op.endswith('role') or op == 'reorder_roles'
        objects = roles if is_role else channels
        ids = [p.id for p in change.positions] if change.positions else ([target] if target else [])
        for identifier in ids:
            if identifier not in objects:
                raise ValueError('Target does not belong to the authorized guild')
        perms = base_permissions(snapshot, snapshot['bot_member'])
        required = 'manage_roles' if is_role or 'overwrite' in op else 'manage_channels'
        if not getattr(perms, required):
            raise ValueError(f'Bot requires {required}')
        if 'overwrite' in op:
            channel_perms = effective_permissions(snapshot, snapshot['bot_member'], channels[target])
            if required not in channel_perms['permissions']:
                raise ValueError('Bot lacks manage_roles in this channel')
        if is_role:
            bot_roles = [roles[r] for r in snapshot['bot_member'].get('roles', []) if r in roles]
            top = max(bot_roles, key=lambda r: (r['position'], -int(r['id'])), default=roles[self.settings.guild_id])
            for identifier in ids:
                role = roles[identifier]
                if role.get('managed') or (role['position'], -int(role['id'])) >= (top['position'], -int(top['id'])):
                    raise ValueError('Cannot manage an integration role or a role at/above the bot')
                if identifier == self.settings.guild_id and op != 'edit_role':
                    raise ValueError('Cannot delete or move @everyone')
            if target == self.settings.guild_id and set(change.fields) - {'permissions'}:
                raise ValueError('Only permissions can be edited on @everyone')
            if any(p.position >= top['position'] or p.position == 0 for p in change.positions):
                raise ValueError('Role positions must be above @everyone and below the bot')
            if 'permissions' in change.fields and int(change.fields['permissions']) & ~perms.value:
                raise ValueError('Cannot grant permissions the bot does not have')
        if 'parent_id' in change.fields and change.fields['parent_id'] is not None:
            parent = channels.get(change.fields['parent_id'])
            if not parent or parent['type'] != 4 or parent['id'] == target:
                raise ValueError('parent_id must identify a different category in this guild')
            channel_type = change.fields.get('type', channels.get(target, {}).get('type', 0))
            if channel_type == 4:
                raise ValueError('Categories cannot be nested')
        if 'overwrite' in op:
            fields = change.fields
            if fields['type'] == 0:
                if fields['id'] not in roles:
                    raise ValueError('Overwrite role does not belong to the authorized guild')
            else:
                await self.member(fields['id'])
            if int(fields['allow']) & ~perms.value:
                raise ValueError('Cannot allow permissions the bot does not have')

    def route(self, change):
        op = change.operation
        if op in ('reorder_roles', 'reorder_channels'):
            return 'PATCH', self.guild_path + ('/roles' if op == 'reorder_roles' else '/channels'), [p.model_dump() for p in change.positions]
        if op in ('create_role', 'create_channel'):
            return 'POST', self.guild_path + ('/roles' if op == 'create_role' else '/channels'), change.fields
        if 'overwrite' in op:
            fields = change.fields
            return ('PUT' if op == 'set_overwrite' else 'DELETE',
                    f'/channels/{change.target_id}/permissions/{fields["id"]}',
                    {k: v for k, v in fields.items() if k != 'id'} if op == 'set_overwrite' else None)
        path = (self.guild_path + '/roles/' if op.endswith('role') else '/channels/') + change.target_id
        return ('DELETE' if op.startswith('delete_') else 'PATCH'), path, change.fields or None

    async def simulate(self, change):
        snapshot = await self.context()
        await self.validate(change, snapshot)
        op = change.operation
        collection = 'roles' if op.endswith('role') or op == 'reorder_roles' else 'channels'
        before = copy.deepcopy(snapshot[collection])
        after = copy.deepcopy(before)
        target = next((r for r in after if r['id'] == change.target_id), None)
        if op.startswith('create_'):
            after.append({'id': '<new-discord-id>', **change.fields})
        elif op.startswith('reorder_'):
            positions = {p.id: p.position for p in change.positions}
            for row in after:
                if row['id'] in positions:
                    row['position'] = positions[row['id']]
        elif 'overwrite' in op:
            overwrites = target.setdefault('permission_overwrites', [])
            overwrites[:] = [o for o in overwrites if o['id'] != change.fields['id']]
            if op == 'set_overwrite':
                overwrites.append(change.fields)
        elif op.startswith('delete_'):
            after.remove(target)
        else:
            target.update(change.fields)
        plan = {'guild_id': self.settings.guild_id, 'change': change.model_dump(),
                'fingerprint': self.fingerprint(snapshot), 'before': before, 'after': after}
        identifier = self.store.save_plan(plan)
        return {'plan_id': identifier, 'expires_in_seconds': 900, 'guild_id': self.settings.guild_id,
                'change': plan['change'], 'before': before, 'after': after,
                'warnings': ['All changes require local explicit approval.',
                             'Preview is an estimate: Discord normalizes positions and fills defaults.',
                             'Deleting roles/channels is irreversible; backups cannot restore messages or original IDs.'],
                'approval_command': f'python -m discord_mcp approve {identifier} --confirm "APPROVE {identifier}"'}

    async def apply(self, identifier, confirmation):
        if not self.settings.writes:
            raise ValueError('Set DISCORD_MCP_ENABLE_WRITES=true before starting the MCP to enable writes')
        if confirmation != f'APPLY {identifier}':
            raise ValueError('Explicit confirmation must be APPLY followed by the plan ID')
        plan = self.store.plan(identifier)
        if plan['status'] != 'approved':
            raise ValueError('A human must explicitly approve the plan with the local CLI first')
        payload = plan['payload']
        if payload['guild_id'] != self.settings.guild_id:
            raise ValueError('Plan guild does not match authorized guild')
        change = Change.model_validate(payload['change'])
        current = await self.context()
        if self.fingerprint(current) != payload['fingerprint']:
            raise ValueError('Server structure changed; simulate and approve a new plan')
        await self.validate(change, current)
        backup = self.store.backup(await self.snapshot())
        self.store.transition(identifier, 'approved', 'executing')
        self.store.audit('discord_mutation', 'started', {'plan_id': identifier, 'change': payload['change'], 'backup': backup})
        method, path, body = self.route(change)
        try:
            result = await self.api.request(method, path, body, f'Legacianna MCP plan {identifier}: {change.reason}')
        except Exception:
            self.store.transition(identifier, 'executing', 'failed_or_unknown')
            self.store.audit('discord_mutation', 'failed_or_unknown', {'plan_id': identifier})
            raise
        self.store.transition(identifier, 'executing', 'applied')
        self.store.audit('discord_mutation', 'applied', {'plan_id': identifier})
        return {'status': 'applied', 'plan_id': identifier, 'backup': backup, 'result': result}
