"""Differential, confirmed restore using M05's leases and write-ahead recovery journal."""
import asyncio
import base64
import json
from datetime import datetime

import discord
from antiraid.repository import decoded
from security.administration.repository import digest
from protection.recovery.snapshots import SUPPORTED
from protection.common.lockdown import claims
from protection.recovery.repository import RecoveryRepository
from protection.recovery.journal import RecoveryJournal
from protection.recovery.execution import RecoveryExecution
from protection.recovery.template import bounded_stage
from security.policy import SecurityError, SENSITIVE_MASK


class SnapshotRestore(RecoveryJournal, RecoveryExecution):
    def __init__(self, cog):
        self.cog = cog
        self.repo = RecoveryRepository(cog.repo)
        self.running, self.disturbed, self.loss = set(), set(), set()

    def audit(self, entry):
        actor = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
        from security.administration.rules import classify
        if entry.guild.id in self.running and actor != self.cog.bot.user.id and classify(entry):
            self.disturbed.add(entry.guild.id)

    async def preview(self, guild, number, *, cleanup=False, dangerous=False):
        snapshot = await self.cog.repo.backup(guild.id, number)
        current, roles, metadata, me = await self.cog.snapshots.inventory(guild)
        if not me.guild_permissions.administrator:
            raise SecurityError('A restauração exige Administrador e hierarquia acima dos cargos restaurados.')
        if await claims(guild.id) or (await self.cog.service.raid.repo.state(guild.id))['level'] >= 2:
            raise SecurityError('Revise a contenção e encerre os lockdowns antes de restaurar. O restore não libera lockdown de outro módulo.')
        actors = await self.cog.repo.db.fetch('SELECT DISTINCT actor_id FROM antinuke_incidents WHERE guild_id=$1 AND NOT observed LIMIT 1001', guild.id)
        if len(actors)>1000:
            raise SecurityError('Há mais de mil autores no histórico. Revise a contenção antes de reconstruir.')
        excluded = {row['actor_id'] for row in actors}
        excluded.update(row['user_id'] for row in await self.cog.service.raid.repo.active_quarantines(guild.id))
        fresh = {r.id: r for r in roles}
        for actor in excluded:
            if actor == guild.owner_id:
                raise SecurityError('O proprietário está envolvido; restauração exige revisão fora do bot.')
            try:
                member = await guild.fetch_member(actor)
            except discord.NotFound:
                continue
            if any(fresh[r.id].permissions.value & SENSITIVE_MASK for r in member.roles if r.id in fresh):
                raise SecurityError(f'O autor {actor} ainda possui poderes; restauração bloqueada.')
        supported = [c for c in snapshot['channels'] if c['type'] in SUPPORTED]
        if any(len(c.get('permission_overwrites',[]))+len(excluded)>1000 for c in supported):
            raise SecurityError('As restrições de contenção excedem o limite de permissões dos canais.')
        if any(c['type'] in {5, 15, 16} for c in supported) and 'COMMUNITY' not in metadata.features:
            raise SecurityError('A API não confirmou Comunidade; fóruns, mídia e anúncios exigem Comunidade.')
        if any(c.get('bitrate', 64000) > metadata.bitrate_limit for c in supported if c['type'] in {2, 13}):
            raise SecurityError('O bitrate do backup excede o limite atual do servidor.')
        existing_channels = {int(c['id']): c for c in current['channels']}
        own = {r.id for r in me.roles}
        top = max((r.position for r in roles if r.id in own), default=0)
        restored = [r for r in snapshot['roles'] if not r['managed'] and r['id'] != guild.id and r['id'] not in own]
        for role in restored:
            if role['position'] >= top or role['id'] in fresh and fresh[role['id']].position >= top:
                raise SecurityError(f'O cargo {role["name"]} está acima do bot. Ajuste a hierarquia antes de restaurar.')
        candidates = await self.cog.repo.cleanup_candidates(guild.id, datetime.fromisoformat(snapshot['captured_at'])) if cleanup else []
        baseline_roles = {r['id'] for r in snapshot['roles']}
        baseline_channels = {int(c['id']) for c in snapshot['channels']}
        candidates = [row for row in candidates if row['target_id'] not in (baseline_roles if row['action'] == 'role_create' else baseline_channels)
            and (row['action']=='channel_create' and row['target_id'] in existing_channels or row['action']=='role_create' and row['target_id'] in fresh
                 and not fresh[row['target_id']].managed and row['target_id'] not in own and fresh[row['target_id']].position<top)]
        free_roles=sum(row['action']=='role_create' for row in candidates)
        free_channels=sum(row['action']=='channel_create' for row in candidates)
        if len(roles)-free_roles+sum(r['id'] not in fresh for r in restored) > 250 or len(existing_channels)-free_channels+sum(int(c['id']) not in existing_channels for c in supported) > 500:
            raise SecurityError('Não há vagas suficientes para recriar a estrutura. Revise os recursos do servidor.')
        for raw in supported:
            present = existing_channels.get(int(raw['id']))
            if present and present['type'] != raw['type']:
                raise SecurityError('Há um tipo de canal divergente; revise manualmente antes de restaurar.')
        result = dict(snapshot_id=number, cleanup=cleanup, dangerous=dangerous,
            missing_roles=[r['id'] for r in restored if r['id'] not in fresh],
            missing_channels=[int(c['id']) for c in supported if int(c['id']) not in existing_channels],
            edit_roles=[r['id'] for r in restored if r['id'] in fresh and any(
                r[k] != next(c for c in current['roles'] if c['id'] == r['id'])[k] for k in ('name','color','hoist','mentionable','permissions'))],
            edit_channels=[int(c['id']) for c in supported if int(c['id']) in existing_channels and c != existing_channels[int(c['id'])]],
            cleanup_targets=candidates, excluded=sorted(excluded),
            unsupported=[int(c['id']) for c in snapshot['channels'] if c['type'] not in SUPPORTED])
        result['fingerprint'] = digest(dict(current=current, plan=result))
        return result

    async def enqueue(self, guild, actor_id, preview):
        # Revalidate the complete preview under the existing guild operation lock.
        async with self.cog.service.raid.repo.guard(guild.id):
            fresh = await self.preview(guild, preview['snapshot_id'], cleanup=preview['cleanup'], dangerous=preview['dangerous'])
            if fresh['fingerprint'] != preview['fingerprint']:
                raise SecurityError('O servidor mudou desde a prévia. Abra outra prévia antes de confirmar.')
            busy = await self.repo.db.fetchval("SELECT EXISTS(SELECT 1 FROM antiraid_rebuilds WHERE guild_id=$1 AND status IN ('waiting','running','paused'))", guild.id)
            if busy:
                raise SecurityError('Já existe uma reconstrução pendente. Revise ou cancele antes de iniciar outra.')
            payload = await self.cog.repo.backup(guild.id, preview['snapshot_id'])
            return await self.repo.db.fetchval('INSERT INTO antiraid_rebuilds(guild_id,kind,snapshot_id,template,progress,attackers) '
                "VALUES($1,'snapshot',$2,$3::jsonb,$4::jsonb,$5) RETURNING id", guild.id, preview['snapshot_id'],
                json.dumps(payload), json.dumps(dict(preview=preview, requested_by=actor_id)), preview['excluded'])

    def overwrites(self, raw, role_map, guild, excluded):
        result = {}
        for row in raw.get('permission_overwrites', []):
            if int(row.get('type', 0)) == 0:
                target = role_map.get(str(row['id']))
            else:
                target = discord.Object(id=int(row['id']), type=discord.Member)
            if target is None:
                continue
            result[target] = discord.PermissionOverwrite.from_pair(discord.Permissions(int(row['allow'])), discord.Permissions(int(row['deny'])))
        from protection.common.permissions import BLOCKED
        for user_id in excluded:
            result[discord.Object(id=user_id, type=discord.Member)] = discord.PermissionOverwrite(**BLOCKED)
        return result

    async def execute(self, guild, job):
        source = decoded(job['template'])
        progress = decoded(job['progress'])
        preview = progress['preview']
        excluded = set(job['attackers']) | {self.cog.bot.user.id, guild.owner_id}
        roles = {r.id: r for r in await guild.fetch_roles()}
        me = await guild.fetch_member(self.cog.bot.user.id)
        own = {r.id for r in me.roles}
        role_map = {str(r.id): r for r in roles.values()}
        channel_map = {str(c.id): c for c in await guild.fetch_channels()}
        current = decoded(job['backup']) or {}
        current_roles = {r['id']:r for r in current.get('roles',[])}
        current_channels = {str(c['id']):c for c in current.get('channels',[])}
        protected = {row['role_id'] for row in await self.repo.db.fetch('SELECT role_id FROM protected_roles WHERE guild_id=$1', guild.id)}
        affected_roles = [r for r in source['roles'] if not r['managed'] and r['id'] not in own and r['id'] != guild.id]

        # Only confirmed, attributed extras are removed, freeing capacity before recreation.
        for raw in preview['cleanup_targets']:
            number = raw['target_id']
            target = roles.get(number) if raw['action']=='role_create' else channel_map.get(str(number))
            if target is None:
                continue
            if raw['action']=='role_create' and (target.managed or target.id in own or target.is_default() or target >= me.top_role):
                raise SecurityError('Um cargo candidato à limpeza mudou de hierarquia. Revise a prévia.')
            async def remove(reason, target=target):
                await target.delete(reason=reason)
            await self.step(guild, job, f'cleanup:{number}', 'delete_resource', {'id':number}, remove)
            if raw['action']=='role_create':
                role_map.pop(str(number),None)
            else:
                channel_map.pop(str(number),None)

        async def create_role(raw):
            old = str(raw['id'])
            if old not in role_map:
                async def create(reason):
                    return await guild.create_role(name=raw['name'], permissions=discord.Permissions.none(), reason=reason)
                result = await self.step(guild, job, 'role:'+old, 'create_role', {'name': raw['name']}, create)
                role_map[old] = next(r for r in await guild.fetch_roles() if r.id == result['id'])
        await bounded_stage(affected_roles, create_role)

        # Roles first; categories before their children; never delete arbitrary current resources.
        async def channel(raw):
            old = str(raw['id'])
            adjusted = dict(raw)
            previous = {str(row['id']):int(row['allow']) for row in current_channels.get(old,{}).get('permission_overwrites',[])}
            adjusted['permission_overwrites'] = [dict(row, allow=str((int(row['allow']) & ~SENSITIVE_MASK) |
                (int(row['allow']) & previous.get(str(row['id']),0) & SENSITIVE_MASK)))
                if not preview['dangerous'] else row for row in raw.get('permission_overwrites', [])]
            if old not in channel_map:
                async def create(reason):
                    return await self.create_channel(guild, adjusted, role_map, channel_map, excluded-{self.cog.bot.user.id, guild.owner_id}, reason)
                result = await self.step(guild, job, 'channel:'+old, 'create_channel', {'name': raw['name']}, create)
                channel_map[old] = await guild.fetch_channel(result['id'])
            target = channel_map[old]
            values = dict(name=raw['name'], overwrites=self.overwrites(adjusted, role_map, guild, excluded-{self.cog.bot.user.id,guild.owner_id}))
            if raw['type'] != 4:
                values['category'] = channel_map.get(str(raw.get('parent_id')))
            if raw['type'] in {0, 5, 15, 16}:
                values.update(topic=raw.get('topic'), nsfw=raw.get('nsfw', False), slowmode_delay=raw.get('rate_limit_per_user', 0))
                if raw.get('default_auto_archive_duration'):
                    values['default_auto_archive_duration']=raw['default_auto_archive_duration']
                if raw.get('default_thread_rate_limit_per_user') is not None:
                    values['default_thread_slowmode_delay']=raw['default_thread_rate_limit_per_user']
            if raw['type'] in {15,16}:
                values['available_tags']=[discord.ForumTag(name=t['name'],emoji=t.get('emoji_name'),moderated=t.get('moderated',False)) for t in raw.get('available_tags',[])]
                if raw.get('default_sort_order') is not None:
                    values['default_sort_order']=discord.ForumOrderType(raw['default_sort_order'])
                if raw.get('default_forum_layout') is not None:
                    values['default_layout']=discord.ForumLayoutType(raw['default_forum_layout'])
                emoji=raw.get('default_reaction_emoji') or {}
                if emoji.get('emoji_name'):
                    values['default_reaction_emoji']=emoji['emoji_name']
                elif not emoji.get('emoji_id'):
                    values['default_reaction_emoji']=None
            if raw['type'] in {2,13}:
                values.update(bitrate=raw.get('bitrate',64000), user_limit=raw.get('user_limit',0), rtc_region=raw.get('rtc_region'),
                    video_quality_mode=discord.VideoQualityMode(raw.get('video_quality_mode',1)), nsfw=raw.get('nsfw',False))
            async def edit(reason):
                await target.edit(**values, reason=reason)
            if current_channels.get(old) != adjusted or old not in current_channels:
                await self.step(guild, job, 'channel_edit:'+old, 'edit', {'id':target.id}, edit)
        for category in (True, False):
            await bounded_stage((r for r in source['channels'] if r['type'] in SUPPORTED and (r['type']==4)==category), channel)

        async def permissions(raw):
            target = role_map[str(raw['id'])]
            value = int(raw['permissions'])
            # No dangerous regrant to an existing role held by an identified attacker.
            if not preview['dangerous']:
                value = (value & ~SENSITIVE_MASK) | (value & target.permissions.value & SENSITIVE_MASK)
            elif target.id in roles and value & SENSITIVE_MASK:
                for user in excluded-{guild.owner_id,self.cog.bot.user.id}:
                    try:
                        member = await guild.fetch_member(user)
                    except discord.NotFound:
                        continue
                    if target.id in {r.id for r in member.roles}:
                        value &= ~SENSITIVE_MASK
                        break
            async def edit(reason):
                await target.edit(name=raw['name'], colour=raw['color'], hoist=raw['hoist'], mentionable=raw['mentionable'],
                                  permissions=discord.Permissions(value), reason=reason)
            expected = {**raw,'permissions':value}
            prior = current_roles.get(raw['id'],{})
            if any(prior.get(k) != expected[k] for k in ('name','color','hoist','mentionable','permissions')):
                await self.step(guild, job, 'permissions:'+str(raw['id']), 'edit', {'permissions':value}, edit)
        await bounded_stage(affected_roles, permissions)
        everyone = next(r for r in source['roles'] if r['id']==guild.id)
        everyone_value = int(everyone['permissions']) & ~SENSITIVE_MASK
        if guild.default_role.permissions.value != everyone_value:
            async def default_permissions(reason):
                await guild.default_role.edit(permissions=discord.Permissions(everyone_value),reason=reason)
            await self.step(guild,job,'everyone','edit',{'permissions':everyone_value},default_permissions)
        async def positions(reason):
            if role_positions:
                await guild.edit_role_positions(positions={role_map[str(r['id'])]: r['position'] for r in affected_roles}, reason=reason)
            if channel_positions:
                await guild._state.http.bulk_channel_update(guild.id, [dict(id=channel_map[str(r['id'])].id,position=r.get('position',0))
                    for r in source['channels'] if r['type'] in SUPPORTED], reason=reason)
        role_positions=any(current_roles.get(r['id'],{}).get('position') != r['position'] for r in affected_roles)
        channel_positions=any(current_channels.get(str(r['id']),{}).get('position') != r.get('position',0) for r in source['channels'] if r['type'] in SUPPORTED)
        if role_positions or channel_positions:
            await self.step(guild, job, 'positions', 'edit', {}, positions)
        raid_settings = await self.cog.service.raid.repo.settings(guild.id)
        safe = {r['id'] for r in source['roles'] if not int(r['permissions']) & SENSITIVE_MASK and not r['managed']
                and r['id'] not in protected and r['id'] != raid_settings['quarantine_role_id']}
        async def membership(item):
            user_id, assigned = item
            if user_id in excluded:
                return
            selected = [role_map[str(old)] for old in assigned if old in safe and str(old) in role_map and old != guild.id]
            if not selected:
                return
            async def assign(reason):
                try:
                    member = await guild.fetch_member(user_id)
                except discord.NotFound:
                    return
                if member.top_role >= me.top_role:
                    return
                missing = [role for role in selected if role.id not in {r.id for r in member.roles}]
                if missing:
                    await member.add_roles(*missing, reason=reason, atomic=True)
            await self.step(guild, job, f'membership:{user_id}', 'assign_roles', {'roles':[r.id for r in selected]}, assign)
        await bounded_stage(source['memberships'], membership)
        async def settings(reason):
            values = dict(source['settings'])
            values['verification_level'] = discord.VerificationLevel(values['verification_level'])
            values['explicit_content_filter'] = discord.ContentFilter(values['explicit_content_filter'])
            values['default_notifications'] = discord.NotificationLevel(values['default_notifications'])
            flags = discord.SystemChannelFlags._from_value(values.pop('system_channel_flags'))
            values['system_channel_flags'] = flags
            values['preferred_locale'] = discord.Locale(values['preferred_locale'])
            for key in ('afk_channel','system_channel','rules_channel','public_updates_channel'):
                values[key] = channel_map.get(str(values[key]))
            values['icon'] = base64.b64decode(source['icon'], validate=True) if source.get('icon') else None
            await guild.edit(**values, reason=reason)
        if current.get('settings') != source['settings'] or current.get('icon_hash') != source.get('icon_hash') or any(str(c) != str(channel_map[str(c)].id) for c in
                (source['settings'].get(k) for k in ('afk_channel','system_channel','rules_channel','public_updates_channel')) if str(c) in channel_map):
            await self.step(guild, job, 'settings', 'edit', source['settings'], settings)
        await self.checkpoint(job)
        await self.remap(guild, job, role_map, channel_map)
        await self.repo.save(job['id'], status='completed', progress={**progress,
            'role_map':{key:r.id for key,r in role_map.items()},'channel_map':{key:c.id for key,c in channel_map.items()}})

    async def remap(self, guild, job, roles, channels):
        # Reuse the existing transactional settings/protected-role remapper.
        settings = await self.cog.service.raid.repo.settings(guild.id)
        general = await self.repo.db.fetchval('SELECT log_channel_id FROM security_settings WHERE guild_id=$1', guild.id)
        def channel_id(value):
            return channels[str(value)].id if str(value) in channels else value
        operations = dict(log_channel_id=channel_id(general), verification_channel_id=channel_id(settings['verification_channel_id']),
            quarantine_role_id=roles[str(settings['quarantine_role_id'])].id if str(settings['quarantine_role_id']) in roles else settings['quarantine_role_id'],
            verification_message_id=None, lockdown_channels=[channel_id(n) for n in settings['lockdown_channels']])
        await self.repo.remap_settings(guild.id, {k:r.id for k,r in roles.items()}, {k:c.id for k,c in channels.items()}, operations)
        for name in ('AntiRaid','Automod'):
            cog = self.cog.bot.get_cog(name)
            if cog:
                cog.repo.cache.pop(guild.id, None)
        from protection.common.log_channels import cache_for
        cache_for(self.cog.bot).pop(guild.id, None)

    async def run(self, guild, original):
        job = await self.repo.claim(original['id'])
        if not job:
            return
        self.running.add(guild.id)
        self.disturbed.discard(guild.id)
        self.loss.discard(job['id'])
        async def heartbeat():
            while True:
                await asyncio.sleep(30)
                try:
                    await self.repo.heartbeat(job['id'])
                except Exception:
                    self.loss.add(job['id'])
                    return
        worker = asyncio.create_task(heartbeat())
        try:
            # The frozen original snapshot is verified again on every resume.
            frozen = decoded(job['template'])
            expected = await self.cog.repo.backup(guild.id, job['snapshot_id'])
            if digest(frozen) != digest(expected):
                raise SecurityError('A cópia do trabalho diverge do backup confirmado.')
            if await claims(guild.id):
                raise SecurityError('Novo lockdown ativo; revise a contenção antes de retomar.')
            state = await self.cog.service.raid.repo.state(guild.id)
            if state['level']>=2:
                raise SecurityError('O AntiRaid ainda mantém um lockdown; revise antes de restaurar.')
            if job['backup'] is None:
                preview=decoded(job['progress'])['preview']
                fresh=await self.preview(guild,job['snapshot_id'],cleanup=preview['cleanup'],dangerous=preview['dangerous'])
                if fresh['fingerprint'] != preview['fingerprint']:
                    raise SecurityError('A estrutura mudou após a confirmação. Cancele e abra uma nova prévia.')
                inventory, _, _, _ = await self.cog.snapshots.inventory(guild)
                await self.repo.save(job['id'], backup=inventory)
                # execute() consumes the frozen inventory even on the first run.
                job=dict(job,backup=inventory)
            # Fresh containment/hierarchy checks also apply after a restart with a partial ID map.
            roles={role.id:role for role in await guild.fetch_roles()}
            me=await guild.fetch_member(self.cog.bot.user.id)
            if not me.guild_permissions.administrator:
                raise SecurityError('O bot perdeu a permissão para restaurar.')
            for actor in job['attackers']:
                try:
                    member=await guild.fetch_member(actor)
                except discord.NotFound:
                    continue
                if actor==guild.owner_id or any(roles[r.id].permissions.value & SENSITIVE_MASK for r in member.roles if r.id in roles):
                    raise SecurityError(f'O autor {actor} possui poderes; restauração pausada.')
            await self.repo.save(job['id'], status='running')
            await self.execute(guild, job)
            await self.cog.service.notify(guild, {}, 'AntiNuke • restauração concluída',
                f'Trabalho #{job["id"]}. IDs novos foram vinculados. Revise cargos de poder e vínculos protegidos manualmente.')
        except asyncio.CancelledError:
            raise
        except Exception as error:
            detail = str(error) if isinstance(error, SecurityError) else type(error).__name__
            await self.repo.save(job['id'], status='paused', error=detail)
            await self.cog.service.failure(guild, {}, 'Restauração pausada', SecurityError(detail))
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
            self.running.discard(guild.id)
            await self.repo.release(job['id'])
