import discord


def base_permissions(snapshot, member):
    guild = snapshot['guild']
    if member['user']['id'] == guild['owner_id']:
        return discord.Permissions.all()
    ids = {guild['id'], *member.get('roles', [])}
    value = 0
    for role in snapshot['roles']:
        if role['id'] in ids:
            value |= int(role['permissions'])
    permissions = discord.Permissions(value)
    return discord.Permissions.all() if permissions.administrator else permissions


def effective_permissions(snapshot, member, channel):
    permissions = base_permissions(snapshot, member)
    if not permissions.administrator:
        overwrites = channel.get('permission_overwrites', [])
        guild_id = snapshot['guild']['id']
        def apply(rows):
            allow = deny = 0
            for row in rows:
                allow |= int(row['allow'])
                deny |= int(row['deny'])
            permissions.handle_overwrite(allow, deny)
        apply([o for o in overwrites if o['id'] == guild_id and o['type'] == 0])
        apply([o for o in overwrites if o['id'] in member.get('roles', []) and o['type'] == 0 and o['id'] != guild_id])
        apply([o for o in overwrites if o['id'] == member['user']['id'] and o['type'] == 1])
        if not permissions.view_channel:
            permissions.value &= ~discord.Permissions.all_channel().value
        if not permissions.send_messages:
            permissions.send_tts_messages = False
            permissions.mention_everyone = False
            permissions.embed_links = False
            permissions.attach_files = False
        if channel['type'] in (2, 13) and not permissions.connect:
            permissions.value &= ~discord.Permissions.voice().value
    timeout = member.get('communication_disabled_until')
    if timeout and not permissions.administrator:
        from datetime import datetime, timezone
        if datetime.fromisoformat(timeout).astimezone(timezone.utc) > datetime.now(timezone.utc):
            permissions.value &= discord.Permissions(view_channel=True, read_message_history=True).value
    return {'value': str(permissions.value),
            'permissions': [name for name in discord.Permissions.VALID_FLAGS if getattr(permissions, name)],
            'scope': 'Guild channel permissions; thread membership and application-specific restrictions are excluded'}


def analyze(snapshot):
    issues = []
    guild_id = snapshot['guild']['id']
    roles = {r['id']: r for r in snapshot['roles']}
    channels = {c['id']: c for c in snapshot['channels']}
    names = {}
    for role in roles.values():
        if discord.Permissions(int(role['permissions'])).administrator:
            issues.append({'kind': 'administrator_bypasses_overwrites', 'role_id': role['id']})
        if role['id'] == guild_id and int(role['permissions']) & discord.Permissions(administrator=True, manage_roles=True, manage_channels=True, manage_guild=True).value:
            issues.append({'kind': 'everyone_has_sensitive_permissions', 'role_id': guild_id})
    for channel in channels.values():
        key = (channel.get('parent_id'), channel['name'], channel['type'])
        if key in names:
            issues.append({'kind': 'duplicate_channel_name', 'channel_ids': [names[key], channel['id']]})
        names[key] = channel['id']
        parent = channels.get(channel.get('parent_id'))
        if channel.get('parent_id') and (not parent or parent['type'] != 4):
            issues.append({'kind': 'invalid_category', 'channel_id': channel['id']})
        def normalize(rows):
            return sorted(rows, key=lambda row: (row['type'], row['id']))
        if parent and normalize(channel.get('permission_overwrites', [])) != normalize(parent.get('permission_overwrites', [])):
            issues.append({'kind': 'category_permissions_not_synced', 'channel_id': channel['id']})
        allow = deny = 0
        for overwrite in channel.get('permission_overwrites', []):
            if overwrite['type'] == 0 and overwrite['id'] != guild_id:
                allow |= int(overwrite['allow'])
                deny |= int(overwrite['deny'])
        if allow & deny:
            issues.append({'kind': 'role_allow_can_override_another_role_deny',
                           'channel_id': channel['id'], 'permission_bits': str(allow & deny)})
        for overwrite in channel.get('permission_overwrites', []):
            kind = None
            if int(overwrite['allow']) & int(overwrite['deny']):
                kind = 'overlapping_allow_deny'
            elif overwrite['type'] == 0 and overwrite['id'] not in roles:
                kind = 'missing_overwrite_role'
            if kind:
                issues.append({'kind': kind, 'channel_id': channel['id'], 'target_id': overwrite['id']})
    return {'issues': issues, 'note': 'Findings require review; different category permissions and repeated names may be intentional.'}
