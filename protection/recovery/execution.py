from __future__ import annotations
import logging
import discord
from antiraid.repository import decoded
from security.policy import SENSITIVE_MASK
from protection.common.permissions import BLOCKED
from protection.recovery.template import inventory_channels, bounded_stage
log = logging.getLogger("legacianna.antiraid.recovery")

class RecoveryExecution:
    def overwrites(self, raw, role_map, guild, excluded):
        result = {role_map[str(row['id'])]: discord.PermissionOverwrite.from_pair(
            discord.Permissions(int(row['allow'])), discord.Permissions(int(row['deny'])))
            for row in raw.get('permission_overwrites', [])}
        for user_id in excluded:
            result[discord.Object(id=user_id, type=discord.Member)] = discord.PermissionOverwrite(**BLOCKED)
        return result


    async def create_channel(self, guild, raw, role_map, channels, excluded, reason):
        values = dict(position=raw.get('position', 0), reason=reason,
                      overwrites=self.overwrites(raw, role_map, guild, excluded))
        if raw.get('parent_id') is not None:
            values['category'] = channels[str(raw['parent_id'])]
        if raw['type'] == 4:
            return await guild.create_category(raw['name'], **values)
        if raw['type'] in {2, 13}:
            values.update(bitrate=raw.get('bitrate', 64000), user_limit=raw.get('user_limit', 0))
            if raw.get('rtc_region'):
                values['rtc_region'] = raw['rtc_region']
            if raw['type'] == 13:
                return await guild.create_stage_channel(raw['name'], **values)
            values['video_quality_mode'] = discord.VideoQualityMode(raw.get('video_quality_mode', 1))
            return await guild.create_voice_channel(raw['name'], **values)
        values.update(topic=raw.get('topic'), nsfw=raw.get('nsfw', False), slowmode_delay=raw.get('rate_limit_per_user', 0))
        if raw.get('default_auto_archive_duration'):
            values['default_auto_archive_duration'] = raw['default_auto_archive_duration']
        if raw['type'] in {15, 16} and raw.get('default_thread_rate_limit_per_user') is not None:
            values['default_thread_slowmode_delay'] = raw['default_thread_rate_limit_per_user']
        if raw['type'] in {15, 16}:
            if raw['type'] == 16:
                values['media'] = True
            values['available_tags'] = [discord.ForumTag(name=t['name'], emoji=t.get('emoji_name'),
                moderated=t.get('moderated', False)) for t in raw.get('available_tags', [])]
            if raw.get('default_sort_order') is not None:
                values['default_sort_order'] = discord.ForumOrderType(raw['default_sort_order'])
            if raw.get('default_forum_layout') is not None:
                values['default_layout'] = discord.ForumLayoutType(raw['default_forum_layout'])
            emoji = raw.get('default_reaction_emoji') or {}
            if emoji.get('emoji_name'):
                values['default_reaction_emoji'] = emoji['emoji_name']
            elif emoji.get('emoji_id') and any(e.id == int(emoji['emoji_id']) for e in guild.emojis):
                values['default_reaction_emoji'] = discord.PartialEmoji(id=int(emoji['emoji_id']), name='reacao')
            return await guild.create_forum(raw['name'], **values)
        if raw['type'] == 5:
            values['news'] = True
        return await guild.create_text_channel(raw['name'], **values)


    async def execute(self, guild, job, backup):
        source = decoded(job['template'])['serialized_source_guild']
        role_ids, channel_ids = {}, {}
        await self.repo.save(job['id'], status='running')
        staging = {}
        if any(backup.get('community_channels', {}).values()):
            for key, name in (('rules_channel', 'legacy-recovery-rules'), ('public_updates_channel', 'legacy-recovery-updates')):
                async def stage_channel(reason, name=name, key=key):
                    return await guild.create_text_channel(name, overwrites={
                        guild.default_role: discord.PermissionOverwrite(view_channel=key == 'rules_channel', send_messages=False),
                        guild.me: discord.PermissionOverwrite(view_channel=True, send_messages=True)}, reason=reason)
                result = await self.step(guild, job, f'staging:{key}', 'create_channel', {'name': name}, stage_channel)
                staging[key] = result['id']
            async def rebind_community(reason):
                await guild.edit(rules_channel=await guild.fetch_channel(staging['rules_channel']),
                    public_updates_channel=await guild.fetch_channel(staging['public_updates_channel']), reason=reason)
            await self.step(guild, job, 'stage_community', 'edit', staging, rebind_community)
        # Only the frozen pre-reset inventory is deleted, never resources created by a resumed run.
        inventory_roles = {r.id: r for r in await guild.fetch_roles()}
        inventory = {c.id: c for c in await inventory_channels(guild, inventory_roles)}
        async def delete_channel(raw):
            async def remove_channel(reason, number=raw['id']):
                channel = inventory.get(number)
                if channel is not None:
                    if not hasattr(channel, 'delete'):
                        channel = await guild.fetch_channel(number)
                    await channel.delete(reason=reason)
            await self.step(guild, job, f'delete_channel:{raw["id"]}', 'delete_channel', raw, remove_channel)
        # Children must finish before categories, including when retrying a partial reset.
        for categories in (False, True):
            await bounded_stage((raw for raw in backup['channels']
                if (raw['type'] == 4) == categories and raw['id'] not in backup.get('preserved_channels', [])), delete_channel)
        async def delete_role(raw):
            async def remove_role(reason, number=raw['id']):
                role = inventory_roles.get(number)
                if role:
                    await role.delete(reason=reason)
            await self.step(guild, job, f'delete_role:{raw["id"]}', 'delete_role', raw, remove_role)
        await bounded_stage((raw for raw in sorted(backup['roles'], key=lambda row: row['position'], reverse=True)
                             if raw['id'] not in backup['preserved_roles']), delete_role)
        async def create_role(raw):
            async def make_role(reason, raw=raw):
                # New roles have no members. Sensitive roles are never automatically assigned below.
                return await guild.create_role(name=raw['name'], permissions=discord.Permissions(int(raw['permissions'])),
                    colour=raw.get('color', 0), hoist=raw.get('hoist', False), mentionable=raw.get('mentionable', False), reason=reason)
            result = await self.step(guild, job, f'role:{raw["id"]}', 'create_role',
                                     {'name': raw['name'], 'permissions': raw['permissions']}, make_role)
            role_ids[str(raw['id'])] = result['id']
        await bounded_stage(source['roles'][1:], create_role)
        fresh_roles = {r.id: r for r in await guild.fetch_roles()}
        role_map = {'0': fresh_roles[guild.id], **{key: fresh_roles[value] for key, value in role_ids.items()}}
        async def position_roles(reason):
            await guild.edit_role_positions(positions={role_map[str(r['id'])]: pos for pos, r in enumerate(source['roles'][1:], 1)}, reason=reason)
        await self.step(guild, job, 'role_positions', 'edit', {}, position_roles)
        async def apply_permissions(raw):
            # Also upgrades jobs resumed from the old zero-permission creation path.
            if role_map[str(raw['id'])].permissions.value == int(raw['permissions']):
                return
            async def edit_role(reason, raw=raw):
                await role_map[str(raw['id'])].edit(permissions=discord.Permissions(int(raw['permissions'])), reason=reason)
            await self.step(guild, job, f'role_permissions:{raw["id"]}', 'edit', {'permissions': raw['permissions']}, edit_role)
        await bounded_stage(source['roles'], apply_permissions)
        channels = {}
        async def create_channel(raw):
            created = None
            async def make_channel(reason, raw=raw):
                nonlocal created
                created = await self.create_channel(guild, raw, role_map, channels, backup['excluded_members'], reason)
                return created
            result = await self.step(guild, job, f'channel:{raw["id"]}', 'create_channel',
                {'name': raw['name'], 'template': raw, 'quarantined_members': backup['excluded_members']}, make_channel)
            channel_ids[str(raw['id'])] = result['id']
            channels[str(raw['id'])] = created or await guild.fetch_channel(result['id'])
            await self.repo.quarantine_snapshots(guild.id, result['id'], backup['excluded_members'], BLOCKED)
        for categories in (True, False):
            await bounded_stage((raw for raw in source['channels'] if (raw['type'] == 4) == categories), create_channel)
        async def position_channels(reason):
            await guild._state.http.bulk_channel_update(guild.id,
                [{'id': channel_ids[str(raw['id'])], 'position': raw.get('position', 0)} for raw in source['channels']],
                reason=reason)
        await self.step(guild, job, 'channel_positions', 'edit', {}, position_channels)
        old_roles = {str(number): number for number in backup['preserved_roles'] if number in fresh_roles}
        old_roles.update({old: role_ids[template] for old, template in backup['role_links'].items() if template != '0'})
        old_roles[str(guild.id)] = guild.id
        old_channels = {old: channel_ids[template] for old, template in backup['channel_links'].items()}
        operations = {}
        for key, name in (('log_channel_id', 'legacy-security'), ('verification_channel_id', 'verificacao')):
            old = str(backup['settings'].get(key))
            if old in old_channels:
                candidate = await guild.fetch_channel(old_channels[old])
                if candidate.type.value == 0 and (key != 'log_channel_id' or not candidate.permissions_for(guild.default_role).view_channel):
                    operations[key] = old_channels[old]
                    continue
            async def make_operational(reason, name=name, key=key):
                overwrites = {guild.default_role: discord.PermissionOverwrite(view_channel=key == 'verification_channel_id', send_messages=False),
                    guild.me: discord.PermissionOverwrite(view_channel=True, send_messages=True, embed_links=True, read_message_history=True)}
                return await guild.create_text_channel(name, overwrites=overwrites, reason=reason)
            result = await self.step(guild, job, f'operation:{key}', 'create_channel', {'name': name}, make_operational)
            operations[key] = result['id']
        quarantine_role = next((r for r in await guild.fetch_roles() if r.id == backup['settings'].get('quarantine_role_id')), None)
        if quarantine_role is None or quarantine_role.managed or quarantine_role.permissions.value:
            async def make_quarantine(reason):
                return await guild.create_role(name='Quarentena', permissions=discord.Permissions.none(), reason=reason)
            result = await self.step(guild, job, 'operation:quarantine_role', 'create_role', {'name': 'Quarentena'}, make_quarantine)
            quarantine_role = next(r for r in await guild.fetch_roles() if r.id == result['id'])
        operations['quarantine_role_id'] = quarantine_role.id
        verification = await guild.fetch_channel(operations['verification_channel_id']) if backup['excluded_members'] else None
        async def restore_verification(user_id):
            async def verification_access(reason, user_id=user_id):
                try:
                    member = await guild.fetch_member(user_id)
                except discord.NotFound:
                    return
                if await self.cog.repo.quarantine(guild.id, user_id) is None:
                    await self.cog.repo.create_quarantine(member, quarantine_role.id, job['incident_id'], True,
                        'Isolamento preservado durante a reconstrução do servidor')
                role_snapshot = None
                if quarantine_role.id not in {r.id for r in member.roles}:
                    role_snapshot = await self.cog.repo.snapshot(guild.id, f'quarantine:{user_id}', 'role',
                        quarantine_role.id, user_id, {'value': False, '_exists': True}, {'value': True})
                await member.add_roles(quarantine_role, reason=reason, atomic=True)
                if role_snapshot:
                    await self.cog.repo.mark(role_snapshot['id'], 'applied')
                access = {**BLOCKED, 'view_channel': True, 'read_message_history': True, 'use_application_commands': True}
                await self.repo.quarantine_snapshots(guild.id, verification.id, [user_id], access, verification=True)
                await verification.set_permissions(member, **access, reason=reason)
                await self.cog.repo.quarantine_status(guild.id, user_id, 'active')
            await self.step(guild, job, f'verification_access:{user_id}', 'edit', {}, verification_access)
        await bounded_stage(backup['excluded_members'], restore_verification)
        safe_roles = {str(r['id']) for r in source['roles'] if not int(r['permissions']) & SENSITIVE_MASK}
        async def restore_membership(item):
            user_id, assigned = item
            restored = [role_map[backup['role_links'][old]] for old in assigned
                        if backup['role_links'][old] in safe_roles and backup['role_links'][old] != '0']
            if not restored:
                return
            async def assign(reason, user_id=user_id, restored=restored):
                try:
                    member = await guild.fetch_member(user_id)
                except discord.NotFound:
                    return
                await member.add_roles(*restored, reason=reason, atomic=True)
            await self.step(guild, job, f'member:{user_id}', 'assign_roles', {'roles': [r.id for r in restored]}, assign)
        await bounded_stage(backup['memberships'], restore_membership)
        async def configure(reason):
            values = dict(name=source['name'], system_channel=channels.get(str(source.get('system_channel_id'))),
                          afk_channel=channels.get(str(source.get('afk_channel_id'))), reason=reason)
            for key, stage_id in staging.items():
                old = str(backup['community_channels'].get(key))
                candidate_id = old_channels.get(old, stage_id)
                values[key] = await guild.fetch_channel(candidate_id)
            await guild.edit(**values)
        await self.step(guild, job, 'guild_settings', 'edit', {'name': source['name']}, configure)
        for key, stage_id in staging.items():
            old = str(backup['community_channels'].get(key))
            if old_channels.get(old, stage_id) == stage_id:
                continue
            async def delete_staging(reason, stage_id=stage_id):
                channel = await guild.fetch_channel(stage_id)
                await channel.delete(reason=reason)
            await self.step(guild, job, f'delete_staging:{key}', 'delete_channel', {'id': stage_id}, delete_staging)
        marker = f'Legacy Security • verificação após recuperação #{job["id"]}'
        async def publish_verification(reason):
            channel = await guild.fetch_channel(operations['verification_channel_id'])
            return await channel.send(marker, view=self.cog.view, allowed_mentions=discord.AllowedMentions.none())
        verification_message = await self.step(guild, job, 'verification_message', 'create_message',
            {'name': marker, 'channel_id': operations['verification_channel_id']}, publish_verification)
        operations['verification_message_id'] = verification_message['id']
        operations['lockdown_channels'] = [channel_ids[str(c['id'])] for c in source['channels'] if c['type'] in {0, 15}
                                          and channel_ids[str(c['id'])] not in {operations['log_channel_id'], operations['verification_channel_id']}]
        await self.repo.remap_settings(guild.id, old_roles, old_channels, operations)
        from protection.common.log_channels import cache_for
        cache_for(self.cog.bot).pop(guild.id, None)
        await self.repo.save(job['id'], progress={**(decoded(job['progress']) or {}), 'role_ids': role_ids,
            'channel_ids': channel_ids, 'operations': operations, 'removed_channels': len(backup['channels'])}, status='completed')
        self.cog.service.configs[guild.id] = await self.cog.repo.settings(guild.id)
        automod = self.cog.bot.get_cog('Automod')
        if automod:
            automod.repo.cache.pop(guild.id, None)
        if hasattr(self.cog.bot, 'security_log_channels'):
            self.cog.bot.security_log_channels[guild.id] = operations['log_channel_id']


