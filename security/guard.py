from __future__ import annotations

import asyncio
from collections import OrderedDict
from copy import copy
from datetime import timedelta
import logging
import time

import discord

from security.policy import SecurityError, SENSITIVE_MASK, sensitive, is_security_owner, is_own_action, is_moderation_exempt
from security.presentation import operation_fields, reference, result_label, ACTIONS

log = logging.getLogger('legacianna.security.guard')

class RoleAuditEvidence:
    """One executor is certain, even when several of his attempts are pending."""
    def __init__(self, entry, candidate_ids):
        self.entry = entry
        self.candidate_ids = tuple(sorted(candidate_ids))

    def __getattr__(self, name):
        return getattr(self.entry, name)

async def match_structure_audit(guild, action: str, target_id: int, before: dict, after: dict, observed,
                                *, delays=(0, 1, 2)):
    actions = {
        'sensitive_role_created': {discord.AuditLogAction.role_create},
        'protected_role_deleted': {discord.AuditLogAction.role_delete},
        'role_permissions_or_position': {discord.AuditLogAction.role_update},
        'role_permissions_changed': {discord.AuditLogAction.role_update},
        'role_position_changed': {discord.AuditLogAction.role_update},
        'channel_privilege_overwrite': {discord.AuditLogAction.overwrite_create,
            discord.AuditLogAction.overwrite_update, discord.AuditLogAction.overwrite_delete,
            discord.AuditLogAction.channel_create},
    }
    for delay in delays:
        if delay:
            await asyncio.sleep(delay)
        matches = []
        try:
            async for entry in guild.audit_logs(limit=30, after=observed-timedelta(seconds=12)):
                if entry.action not in actions[action] or getattr(entry.target, 'id', None) != target_id:
                    continue
                if abs((entry.created_at-observed).total_seconds()) > 12:
                    continue
                valid = True
                if action == 'channel_privilege_overwrite':
                    if entry.action == discord.AuditLogAction.channel_create:
                        overwrites = getattr(entry.after, 'overwrites', [])
                        valid = any(t.id == after['target_id'] and ow.pair()[0].value == after['allow']
                                    and ow.pair()[1].value == after['deny'] for t, ow in overwrites)
                    else:
                        valid = getattr(entry.extra, 'id', None) == after['target_id']
                        for key in ('allow', 'deny'):
                            if before[key] != after[key]:
                                old = getattr(entry.before, key, None)
                                new = getattr(entry.after, key, None)
                                valid = valid and getattr(old, 'value', 0) == before[key] and getattr(new, 'value', 0) == after[key]
                else:
                    for key in ('permissions', 'position'):
                        if key not in before and key not in after:
                            continue
                        old, new = before.get(key), after.get(key)
                        if old == new:
                            continue
                        actual_old = getattr(entry.before, key, None)
                        actual_new = getattr(entry.after, key, None)
                        actual_old = getattr(actual_old, 'value', actual_old)
                        actual_new = getattr(actual_new, 'value', actual_new)
                        valid = valid and actual_old == old and actual_new == new
                if valid:
                    matches.append(entry)
        except discord.HTTPException:
            return None
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            return None
    return None

async def match_role_audit(guild, target_id: int, role_id: int, grant: bool, observed,
                           *, delays=(0, 0.25, 0.55, 1.6, 3.2), claimed=None, same_executor=False):
    matches = await match_roles_audit(guild, target_id, [(role_id, grant)], observed,
        delays=delays, claimed=claimed, same_executor=same_executor)
    return matches[(role_id, grant)]

async def match_roles_audit(guild, target_id: int, changes, observed, *, delays=(0, 0.25, 0.55, 1.6, 3.2),
                           claimed=None, same_executor=False):
    """One audit scan per attempt for all roles; never attribute an ambiguous change."""
    changes = set(changes)
    matches = dict.fromkeys(changes)
    for delay in delays:
        if delay:
            await asyncio.sleep(delay)
        candidates = {key: [] for key in changes}
        try:
            async for entry in guild.audit_logs(limit=100, action=discord.AuditLogAction.member_role_update,
                                               after=observed - timedelta(seconds=12)):
                if getattr(entry.target, 'id', None) != target_id:
                    continue
                if abs((entry.created_at - observed).total_seconds()) > 12:
                    continue
                for grant, diff in ((True, entry.after), (False, entry.before)):
                    for role in getattr(diff, 'roles', []):
                        key = (role.id, grant)
                        if key in candidates:
                            candidates[key].append(entry)
        except discord.HTTPException:
            return dict.fromkeys(changes)
        settled = set()
        for key, values in candidates.items():
            available = [entry for entry in values if claimed is None or
                (guild.id, target_id, *key, entry.id) not in claimed]
            if len(available) == 1:
                matches[key] = available[0]
                settled.add(key)
            elif len(available) > 1:
                # Several retries by one executor are not ambiguous about WHO
                # acted. Consume their distinct audit records in event order.
                ids = {entry.id for entry in available}
                actors = {entry.user.id if entry.user else None for entry in available}
                if same_executor and len(ids) == len(available) and len(actors) == 1 and None not in actors:
                    matches[key] = RoleAuditEvidence(min(available, key=lambda entry: (entry.created_at, entry.id)), ids)
                else:
                    matches[key] = None
                settled.add(key)
            else:
                matches[key] = None
        if len(settled) == len(changes):
            break
    return matches

class RoleGuard:
    def __init__(self, service):
        self.service = service
        self.repo, self.audit = service.repo, service.audit
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=256)
        # Fixed lanes keep each member's events ordered, without structural audit
        # retries or another lane's member delaying all restoration work.
        self.member_queues = tuple(asyncio.Queue(maxsize=64) for _ in range(4))
        self.seen: OrderedDict = OrderedDict()
        self.position_cache: OrderedDict = OrderedDict()
        self.audit_claims: OrderedDict = OrderedDict()
        self.member_edges: OrderedDict = OrderedDict()
        self.member_observations: OrderedDict = OrderedDict()
        from security.mass_protection import MassRoleProtection
        self.mass_protection = MassRoleProtection(self)

    async def position_audit(self, guild, before, after, observed):
        cached = self.position_cache.get(guild.id)
        if cached and abs((observed - cached[0]).total_seconds()) <= 1:
            entries = cached[1]
        else:
            entries = []
            for delay in (0, 1, 2):
                if delay:
                    await asyncio.sleep(delay)
                try:
                    entries = [entry async for entry in guild.audit_logs(limit=30,
                        action=discord.AuditLogAction.role_update, after=observed-timedelta(seconds=12))
                        if abs((entry.created_at-observed).total_seconds()) <= 12]
                except discord.HTTPException:
                    entries = []
                    break
                if any(getattr(entry.before, 'position', None) is not None and
                       getattr(entry.after, 'position', None) is not None for entry in entries):
                    break
            self.position_cache[guild.id] = (observed, entries)
            self.position_cache.move_to_end(guild.id)
            while len(self.position_cache) > 64:
                self.position_cache.popitem(last=False)
        matches = [entry for entry in entries if getattr(entry.target, 'id', None) == after.id
                   and getattr(entry.before, 'position', None) == before.position
                   and getattr(entry.after, 'position', None) == after.position]
        return matches[0] if len(matches) == 1 else None

    async def position(self, before, after, observed):
        guild = after.guild
        entry = await self.position_audit(guild, before, after, observed)
        if entry is not None:
            await self.structural(guild, 'role_position_changed', after.id,
                {'position': before.position}, {'position': after.position}, observed,
                audit_entry=entry, audit_checked=True)
            return
        # A numerical shift is not evidence that someone edited this role directly.
        cached = self.position_cache.get(guild.id)
        moves = [item for item in cached[1] if getattr(item.before, 'position', None) is not None and
                 getattr(item.after, 'position', None) is not None and item.before.position != item.after.position] if cached else []
        if moves and all(
                is_own_action(self.service.bot, getattr(item, 'user_id', None) or getattr(getattr(item, 'user', None), 'id', None))
                or is_moderation_exempt(guild, getattr(item, 'user_id', None) or getattr(getattr(item, 'user', None), 'id', None))
                for item in moves):
            return
        async with self.repo.transaction(guild.id) as c:
            settings = await self.repo.settings(c, guild.id)
            if not settings['enabled']:
                return
            await self.repo.log(c, guild.id, None, 'role_position_observed', target_id=after.id,
                details={'before': {'position': before.position}, 'after': {'position': after.position},
                         'result': 'observed_only', 'direct_edit_confirmed': False,
                         'observed_at': observed.isoformat()})
        key = ('unconfirmed_reorder', guild.id)
        cached = self.position_cache.get(guild.id)
        evidenced_moves = [item for item in cached[1] if getattr(item.before, 'position', None) is not None and
                           getattr(item.after, 'position', None) is not None and
                           item.before.position != item.after.position] if cached else []
        if evidenced_moves and all(getattr(item.target, 'id', None) != after.id for item in evidenced_moves):
            return  # An evidenced move will be reported for its own target role only.
        previous = self.seen.get(key)
        self.bounded(self.seen, key, observed.timestamp())
        if previous is None or abs(observed.timestamp() - previous) > 30:
            self.audit.notify(guild.id, settings['log_channel_id'], 'Reordenação observada',
                'A ordem dos cargos foi atualizada, sem evidência suficiente de edição direta.',
                group_key='role_activity', observed_at=observed,
                fields=[('Hierarquia', 'O Discord pode deslocar vários cargos automaticamente ao mover apenas um. '
                         'Os cargos deslocados não são tratados como edições individuais suspeitas.', False)])

    def enqueue(self, kind: str, *args):
        subject = next(item for item in args if item is not None)
        edge = None
        member_key = (subject.guild.id, subject.id)
        if kind == 'depart':
            self.member_edges.pop(member_key, None)
        if kind == 'member':
            # Gateway's `after` is the live cached Member. Later updates (or
            # our own reversals) can change its roles while this lane waits for
            # audit evidence. Freeze both sides before deduplication/enqueue.
            snapshots = []
            for member in args:
                snapshot = copy(member)
                if isinstance(member, discord.Member):
                    snapshot._roles = discord.utils.SnowflakeList(member._roles, is_sorted=True)
                else:
                    snapshot.roles = tuple(member.roles)
                snapshots.append(snapshot)
            args = tuple(snapshots)
            edge = (tuple(sorted(role.id for role in args[0].roles)), tuple(sorted(role.id for role in args[1].roles)))
            if self.member_edges.get(member_key) == edge:
                return
        elif kind == 'role':
            # Role objects in the guild cache also change while audit work waits.
            args = tuple(copy(role) if role is not None else None for role in args)
        queue = self.member_queues[(subject.guild.id ^ subject.id) % len(self.member_queues)] if kind in ('member', 'depart') else self.queue
        try:
            queue.put_nowait((kind, args, discord.utils.utcnow()))
            if edge is not None:
                self.bounded(self.member_edges, member_key, edge)
        except asyncio.QueueFull:
            if not self.service.bot.security_overflow:
                log.error('security_event_queue_full guild=%s', subject.guild.id)
            # A single overflow signal is retried by maintenance, without creating more tasks.
            self.service.bot.security_overflow = True

    def bounded(self, cache, key, value):
        cache[key] = value
        cache.move_to_end(key)
        while len(cache) > 2048:
            cache.popitem(last=False)

    async def worker(self, queue=None):
        queue = self.queue if queue is None else queue
        while True:
            kind, args, observed = await queue.get()
            try:
                if kind == 'member':
                    await self.member(*args, observed)
                elif kind == 'role':
                    await self.role(*args, observed)
                elif kind == 'channel':
                    await self.channel(*args, observed)
                elif kind == 'depart':
                    self.mass_protection.protected_guard.drop_member(args[0].guild.id, args[0].id)
                    await self.service.depart(*args)
            except Exception as error:
                # Do not print exception strings: driver errors may include connection metadata.
                log.error('security_event_failed kind=%s type=%s', kind, type(error).__name__)
                guild = next(item for item in args if item is not None).guild
                channel_id = self.service.bot.security_log_channels.get(guild.id)
                self.audit.notify(guild.id, channel_id, 'Falha no monitoramento',
                                  'Não foi possível processar um evento. Confira o banco, as permissões do bot e o canal de avisos em /seguranca painel.', critical=True)
            finally:
                queue.task_done()

    async def member(self, before, after, observed):
        removed = set(before.roles) - set(after.roles)
        added = set(after.roles) - set(before.roles)
        changes = [(role, False) for role in removed] + [(role, True) for role in added]
        if not changes:
            return
        guild = after.guild
        observation_key = (guild.id, after.id, tuple(sorted((role.id, grant) for role, grant in changes)), observed.timestamp())
        if observation_key in self.member_observations:
            return
        async with self.repo.transaction(guild.id) as c:
            if not (await self.repo.settings(c, guild.id))['enabled']:
                return
        # One audit scan per attempt for every role changed in this event.
        if len(changes) == 1:
            role, grant = changes[0]
            entries = {(role.id, grant): await match_role_audit(guild, after.id, role.id, grant, observed,
                claimed=self.audit_claims, same_executor=True)}
        else:
            entries = await match_roles_audit(guild, after.id, [(role.id, grant) for role, grant in changes], observed,
                claimed=self.audit_claims, same_executor=True)
        await self.mass_protection.process(after, changes, entries, observed)
        for (role_id, grant), entry in entries.items():
            if entry is not None:
                self.bounded(self.audit_claims, (guild.id, after.id, role_id, grant, entry.id), observed.timestamp())
        self.bounded(self.member_observations, observation_key, observed.timestamp())

    async def structural(self, guild, action: str, target_id: int, before: dict, after: dict, observed,
                         *, audit_entry=None, audit_checked=False):
        # Permission penalties require the same exact audit evidence as alerts.
        async with self.repo.transaction(guild.id) as c:
            settings = await self.repo.settings(c, guild.id)
        if not settings['enabled']:
            return
        admin_added = (action in {'role_permissions_changed', 'sensitive_role_created'} and
                       bool(after.get('permissions', 0) & discord.Permissions(administrator=True).value) and
                       not before.get('permissions', 0) & discord.Permissions(administrator=True).value)
        entry = audit_entry if audit_checked else await match_structure_audit(guild, action, target_id, before, after, observed,
            **({'delays': (0, 0.25, 0.55, 1.6, 3.2)} if admin_added and settings.get('block_admin_activation', False) else {}))
        actor_id = (getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)) if entry else None
        if is_own_action(self.service.bot, actor_id) or is_moderation_exempt(guild, actor_id):
            return
        event_key = ('structural', guild.id, action, target_id, entry.id, after.get('target_id')) if entry else None
        if event_key and event_key in self.seen:
            return
        async with self.repo.transaction(guild.id) as c:
            settings = await self.repo.settings(c, guild.id)
            if not settings['enabled']:
                return
            await self.repo.log(c, guild.id, actor_id, action, target_id=target_id,
                                details={'before': before, 'after': after, 'result': 'alert_only',
                                         'audit_id': entry.id if entry else None,
                                         'observed_at': observed.isoformat()})
        if event_key:
            self.bounded(self.seen, event_key, time.monotonic())
        if admin_added:
            await self.admin_activation(guild, target_id, entry, observed)
        self.audit.notify(guild.id, settings['log_channel_id'], ACTIONS.get(action, 'Alteração estrutural'),
                          'Revise as permissões e o registro de auditoria do Discord.',
                          critical=not (entry is not None and is_moderation_exempt(guild, actor_id)),
                          group_key='role_activity', observed_at=observed,
                          fields=[('Ocorrência', ACTIONS.get(action, 'Alteração de segurança'), False),
                                  ('Canal' if action == 'channel_privilege_overwrite' else 'Cargo',
                                   reference(target_id, 'channel' if action == 'channel_privilege_overwrite' else 'role'), True),
                                  ('Responsável identificado', reference(actor_id), True),
                                  ('Medida aplicada', 'Registro e alerta para revisão administrativa', False)])

    async def admin_activation(self, guild, role_id, entry, observed):
        actor_id = (getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)) if entry else None
        if actor_id is not None and (actor_id == self.service.bot.user.id or is_moderation_exempt(guild, actor_id)):
            return
        from protection.common.runtime import structural_owner
        nuke_owns = await structural_owner(self.service.bot, guild.id) == 'antinuke'
        if nuke_owns and actor_id:
            nuke = self.service.bot.get_cog('AntiNuke')
            authorized, maintenance = await nuke.repo.authorization(guild, actor_id, 'role_permissions', at=observed)
            protected = await nuke.repo.db.fetchval('SELECT EXISTS(SELECT 1 FROM protected_roles WHERE guild_id=$1 AND role_id=$2)', guild.id, role_id)
            if (authorized or maintenance) and not protected:
                return
        async with self.repo.transaction(guild.id) as c:
            settings = await self.repo.settings(c, guild.id)
            if not settings['enabled'] or not settings.get('block_admin_activation', False):
                return
            stale = (discord.utils.utcnow() - observed).total_seconds() > 30
            result = 'observed_only' if settings.get('observe', False) else 'unidentified' if actor_id is None else 'stale' if stale else 'containment_pending'
            await self.repo.log(c, guild.id, actor_id, 'admin_activation_blocked', role_id=role_id,
                details={'audit_id': entry.id if entry else None, 'result': result,
                         'observed_at': observed.isoformat()})
        removed, failed = [], []
        admin_reset = 'not_attempted'
        if result == 'containment_pending':
            try:
                if not nuke_owns:
                    removed, failed = await self.mass_protection.strip_powers(guild, actor_id, entry.id,
                        admin_activation=True, observed=observed)
            except (SecurityError, discord.HTTPException):
                failed = ['executor_unavailable']
            # Correct the edited role even when the executor left or some of
            # their power roles could not be removed.
            try:
                admin_reset = await self.disable_role_admin(guild, role_id, entry.id, observed)
            except (SecurityError, discord.HTTPException):
                admin_reset = 'reversal_failed'
            result = 'partial' if failed or admin_reset not in {'success', 'already_reverted'} else 'success'
            async with self.repo.transaction(guild.id) as c:
                settings = await self.repo.settings(c, guild.id)
                await self.repo.log(c, guild.id, actor_id, 'admin_activation_contained', role_id=role_id,
                    details={'audit_id': entry.id, 'removed_power_roles': removed,
                             'failed_power_roles': failed, 'admin_reset': admin_reset, 'result': result})
        self.audit.notify(guild.id, settings['log_channel_id'], 'Administrador ativado em cargo',
            'A proteção contra ativação de Administrador foi acionada.', critical=True,
            group_key='role_activity', observed_at=observed,
            fields=operation_fields(actor_id=actor_id, role_id=role_id) + [
                ('Resultado', result_label(result), False),
                ('Administrador no cargo', 'Desativado' if admin_reset in {'success', 'already_reverted'} else
                    'Não desativado automaticamente; confira o histórico e a hierarquia do bot.', False),
                ('Cargos de poder retirados', '\n'.join(reference(number, 'role') for number in removed[:5]) or
                    'Nenhum cargo de poder retirado.', False)])

    async def disable_role_admin(self, guild, role_id, audit_id, observed):
        # Refresh after containment: preserve permission edits made since the
        # original event and clear only the Administrator bit.
        role = await self.service.roles(guild, role_id)
        async with self.repo.transaction(guild.id) as c:
            settings = await self.repo.settings(c, guild.id)
            if not settings['enabled'] or settings.get('observe', False) or not settings.get('block_admin_activation', False):
                return 'disabled'
            if (discord.utils.utcnow() - observed).total_seconds() > 30:
                return 'stale'
            if not role.permissions.administrator:
                return 'already_reverted'
            me = guild.me
            if role.managed or me is None or not me.guild_permissions.manage_roles or role >= me.top_role:
                raise SecurityError('O bot não pode editar as permissões deste cargo.')
            permissions = discord.Permissions(role.permissions.value)
            permissions.administrator = False
            await role.edit(permissions=permissions, reason=f'Legacy admin reversal #{audit_id}')
        return 'success'

    async def role(self, before, after, observed):
        role = after or before
        async with self.repo.transaction(role.guild.id) as c:
            settings = await self.repo.settings(c, role.guild.id)
            if not settings['enabled']:
                return
            protected = await self.repo.protected(c, role.guild.id, role.id)
        if before is None:
            if sensitive(after):
                await self.structural(role.guild, 'sensitive_role_created', role.id, {},
                                      {'permissions': role.permissions.value}, observed)
        elif after is None:
            if protected or sensitive(before):
                await self.structural(role.guild, 'protected_role_deleted', role.id,
                                      {'permissions': role.permissions.value}, {}, observed)
        else:
            if ((after.permissions.value & ~before.permissions.value & SENSITIVE_MASK) or
                (protected and before.permissions != after.permissions)):
                await self.structural(role.guild, 'role_permissions_changed', role.id,
                    {'permissions': before.permissions.value}, {'permissions': after.permissions.value}, observed)
            if before.position != after.position:
                await self.position(before, after, observed)

    async def channel(self, before, after, observed):
        old = before.overwrites if before else {}
        for target, overwrite in after.overwrites.items():
            allow, deny = overwrite.pair()
            previous = old.get(target, discord.PermissionOverwrite()).pair()
            if ((allow.value & ~previous[0].value) | (previous[1].value & ~deny.value)) & SENSITIVE_MASK:
                await self.structural(after.guild, 'channel_privilege_overwrite', after.id,
                    {'target_id': target.id, 'allow': previous[0].value, 'deny': previous[1].value},
                    {'target_id': target.id, 'allow': allow.value, 'deny': deny.value}, observed)
