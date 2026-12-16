"""Detect bursts of role changes and remove the executor's role-management powers."""
from __future__ import annotations

import asyncio
from collections import OrderedDict, deque
import time

import discord

from security.policy import SecurityError, hierarchy, is_security_owner, is_moderation_exempt
from security.presentation import operation_fields, reference

WINDOW = 15
MAX_EVENTS = 256
MAX_AGE = 30
POWER_MASK = discord.Permissions(administrator=True, manage_roles=True).value


class MassRoleProtection:
    def __init__(self, guard):
        self.guard = guard
        self.service, self.repo, self.audit = guard.service, guard.repo, guard.audit
        self.recent = OrderedDict()
        self.observed = OrderedDict()
        self.handled = OrderedDict()
        self.incidents = OrderedDict()
        self.locks = tuple(asyncio.Lock() for _ in range(64))
        from security.protected_roles import ProtectedRoleGuard
        self.protected_guard = ProtectedRoleGuard(guard)

    async def process(self, member, changes, entries, observed):
        protected_checked = False
        async def protect_once():
            nonlocal protected_checked
            if not protected_checked:
                await self.protected_guard.check(member, changes, entries, observed)
                protected_checked = True
        grouped = {}
        grouped_audits = {}
        unknown = []
        for role, grant in changes:
            entry = entries[(role.id, grant)]
            if entry is None or entry.user is None:
                unknown.append({'role_id': role.id, 'grant': grant})
                continue
            actor_id = entry.user.id
            if actor_id == self.service.bot.user.id or is_moderation_exempt(member.guild, actor_id):
                continue
            event = (entry.id, member.id, role.id, grant, observed.timestamp())
            grouped.setdefault(actor_id, []).append(event)
            grouped_audits.setdefault(actor_id, set()).update(getattr(entry, 'candidate_ids', (entry.id,)))
        for actor_id, events in grouped.items():
            lock = self.locks[(member.guild.id ^ actor_id) % len(self.locks)]
            async with lock:
                await self.record(member.guild, actor_id, events, observed, before_rollback=protect_once,
                    audit_candidate_ids=sorted(grouped_audits[actor_id]))
        await protect_once()
        if unknown:
            async with self.repo.transaction(member.guild.id) as c:
                settings = await self.repo.settings(c, member.guild.id)
                if not settings['enabled']:
                    return
                await self.repo.log(c, member.guild.id, None, 'role_changes_unidentified', target_id=member.id,
                    details={'changes': unknown, 'result': 'unidentified'})
            self.audit.notify(member.guild.id, settings['log_channel_id'], 'Alteração sem responsável identificado',
                'Não houve punição automática porque a auditoria não identificou o responsável com segurança.',
                critical=True, group_key='mass_role_protection', observed_at=observed,
                fields=operation_fields(target_id=member.id))

    async def record(self, guild, actor_id, events, observed, *, before_rollback=None, audit_candidate_ids=()):
        from protection.common.runtime import structural_owner
        if await structural_owner(self.service.bot, guild.id) == 'antinuke':
            # Individual protected-role validation still runs in process().
            return
        async with self.repo.transaction(guild.id) as c:
            settings = await self.repo.settings(c, guild.id)
            if not settings['enabled']:
                return
            key = (guild.id, actor_id)
            recent = self.recent.get(key, deque(maxlen=MAX_EVENTS))
            latest = max([observed.timestamp(), *(event[4] for event in recent)])
            recent = deque((event for event in recent if latest - WINDOW <= event[4] <= latest), maxlen=MAX_EVENTS)
            fresh = []
            for event in events:
                event_key = (guild.id, *event)
                if event_key in self.observed:
                    continue
                self.guard.bounded(self.observed, event_key, event[4])
                if latest - WINDOW <= event[4] <= latest:
                    recent.append(event)
                    fresh.append(event)
            self.guard.bounded(self.recent, key, recent)
            if not fresh:
                return
            active = self.incidents.get(key, 0) > time.monotonic()
            attack = (len(recent) >= settings['mass_threshold'] or active) and not settings.get('observe', False)
            stale = (discord.utils.utcnow() - observed).total_seconds() > MAX_AGE
            if not attack or stale:
                await self.repo.log(c, guild.id, actor_id, 'role_changes_observed',
                    details={'count': len(fresh), 'window_count': len(recent), 'limit': settings['mass_threshold'],
                             'audit_candidates': list(audit_candidate_ids),
                             'events': list(fresh), 'result': 'stale' if stale else 'observed_only'})
                return
            # Persist the incident before removing any powers. Revoked access or
            # unavailable storage must not cause an unlogged punishment.
            await self.repo.log(c, guild.id, actor_id, 'mass_role_attack' if not active else 'mass_role_followup',
                details={'count': len(recent), 'limit': settings['mass_threshold'], 'events': list(recent),
                         'audit_candidates': list(audit_candidate_ids),
                         'result': 'containment_pending'})
        self.guard.bounded(self.incidents, key, time.monotonic() + MAX_AGE)
        try:
            # Recheck powers even during an active incident: another executor
            # may have handed an administrative role back to the attacker.
            stripped, failed = await self.strip_powers(guild, actor_id, fresh[-1][0])
        except (SecurityError, discord.HTTPException):
            stripped, failed = [], ['executor_unavailable']
        if before_rollback is not None:
            await before_rollback()
        try:
            restored, revoked, skipped = await self.rollback(guild, actor_id, list(recent), observed)
        except (SecurityError, discord.HTTPException):
            restored, revoked, skipped = 0, 0, len(recent)
        async with self.repo.transaction(guild.id) as c:
            current = await self.repo.settings(c, guild.id)
            await self.repo.log(c, guild.id, actor_id, 'mass_role_contained', details={
                'removed_power_roles': stripped, 'failed_power_roles': failed,
                'restored': restored, 'revoked': revoked, 'skipped': skipped,
                'result': 'partial' if failed or skipped else 'success'})
        self.audit.notify(guild.id, current['log_channel_id'], 'Alterações de cargos em massa',
            'O limite de alterações foi atingido. Confira a contenção do responsável e os cargos revertidos.',
            critical=True, group_key='mass_role_protection', observed_at=observed,
            fields=operation_fields(actor_id=actor_id) + [
                ('Alterações na janela', f'{len(recent)} em {WINDOW} segundos', True),
                ('Cargos de poder removidos', '\n'.join(reference(role_id, 'role') for role_id in stripped[:5]) or
                    ('Contenção já iniciada neste incidente.' if active else 'Nenhum cargo removível.'), False),
                ('Reversões', f'{revoked} concessões desfeitas • {skipped} não revertidos. '
                    'Somente cargos protegidos podem ser devolvidos pela proteção individual.', False),
                ('Limites da contenção', 'Alguns cargos não puderam ser removidos. Confira a hierarquia e as integrações.' if failed else
                    'Apenas cargos de poder gerenciáveis são removidos; cargos comuns do responsável são preservados.', False)])

    async def strip_powers(self, guild, actor_id, audit_id, *, protected_action=None, observed=None,
                           verified=None, admin_activation=False, power_mask=POWER_MASK):
        from protection.common.coordination import coordinator
        async with coordinator(self.service.bot).actor(guild.id, actor_id):
            return await self._strip_powers(guild, actor_id, audit_id, protected_action=protected_action,
                observed=observed, verified=verified, admin_activation=admin_activation, power_mask=power_mask)

    async def _strip_powers(self, guild, actor_id, audit_id, *, protected_action=None, observed=None,
                            verified=None, admin_activation=False, power_mask=POWER_MASK):
        removed, failed = [], []
        from protection.common.actions import exempt
        if exempt(guild, actor_id, self.service.bot.user.id, source='roles'):
            return removed, failed
        actor, roles = await asyncio.gather(self.service.fresh(guild, actor_id), guild.fetch_roles())
        ids = {role.id for role in actor.roles}
        dangerous = [role for role in roles if role.id in ids and role.permissions.value & power_mask]
        reason = (f'Legacy admin activation #{audit_id}' if admin_activation else
                  f'Legacy protected penalty #{audit_id}' if protected_action else f'Legacy anti-mass #{audit_id}')
        for role in dangerous:
            dedicated = (getattr(actor, 'bot', False) and role.managed and
                         getattr(getattr(role, 'tags', None), 'bot_id', None) == actor_id)
            if dedicated:
                try:
                    done = await self.neutralize_bot_role(guild, actor, role, audit_id, reason,
                        power_mask=power_mask, protected_action=protected_action,
                        observed=observed, admin_activation=admin_activation)
                    (removed if done else failed).append(role.id)
                except (SecurityError, discord.HTTPException):
                    failed.append(role.id)
                continue
            async with self.repo.transaction(guild.id) as c:
                if protected_action:
                    protected_id, grant = protected_action
                    decision = await self.repo.protected_decision(c, guild.id, actor_id, protected_id)
                    if (not decision or not decision['enabled'] or decision.get('observe', False) or not decision['is_protected']
                            or decision['can_grant' if grant else 'can_revoke']):
                        break
                    if observed is not None and (discord.utils.utcnow() - observed).total_seconds() > MAX_AGE:
                        break
                else:
                    settings = await self.repo.settings(c, guild.id)
                    if (not settings['enabled'] or settings.get('observe', False) or (admin_activation and (
                            not settings.get('block_admin_activation', False) or observed is None or
                            (discord.utils.utcnow() - observed).total_seconds() > MAX_AGE))):
                        failed.extend(item.id for item in dangerous if item.id not in removed and item.id not in failed)
                        break
                try:
                    hierarchy(guild, guild.me, actor, role)
                    from protection.common.actions import power_change, apply_power_change
                    change = power_change(actor, role, top=guild.me.top_role,
                        can_manage=guild.me.guild_permissions.manage_roles, mask=power_mask)
                    await apply_power_change(actor, role, change, reason=reason)
                    removed.append(role.id)
                    if protected_action:
                        await self.repo.log(c, guild.id, actor_id, 'protected_actor_power_removed', target_id=actor_id, role_id=role.id,
                            details={'protected_role_id': protected_action[0], 'grant': protected_action[1],
                                     'audit_id': audit_id, 'result': 'success'})
                except (SecurityError, discord.HTTPException):
                    failed.append(role.id)
        # Only share successful containment inside the current Gateway event.
        # A changed authorization can break the loop without stripping powers.
        if verified is not None and not failed and len(removed) == len(dangerous):
            verified.add(actor_id)
        return removed, failed

    async def neutralize_bot_role(self, guild, actor, role, audit_id, reason, *, power_mask,
                                 protected_action, observed, admin_activation):
        me = guild.me
        if (me is None or not me.guild_permissions.manage_roles or actor.id == guild.owner_id or
                actor.top_role >= me.top_role or role >= me.top_role or role.is_default()):
            raise SecurityError('Hierarquia ou Gerenciar cargos insuficiente para neutralizar o bot.')
        original = role.permissions.value
        applied = original & ~power_mask
        async with self.repo.transaction(guild.id) as c:
            if protected_action:
                protected_id, grant = protected_action
                decision = await self.repo.protected_decision(c, guild.id, actor.id, protected_id)
                if not decision or not decision['enabled'] or decision.get('observe', False) or not decision['is_protected'] or decision['can_grant' if grant else 'can_revoke']:
                    return False
            else:
                settings = await self.repo.settings(c, guild.id)
                if not settings['enabled'] or settings.get('observe', False) or admin_activation and not settings.get('block_admin_activation', False):
                    return False
            if observed is not None and (discord.utils.utcnow() - observed).total_seconds() > MAX_AGE:
                return False
            await self.repo.log(c, guild.id, actor.id, 'managed_bot_power_containment', target_id=actor.id,
                role_id=role.id, details={'audit_id': audit_id, 'before_permissions': original,
                    'applied_permissions': applied, 'result': 'containment_pending'})
        # The intent commits before touching the managed role. Never remove its membership.
        try:
            from protection.common.actions import power_change, apply_power_change
            change = power_change(actor, role, top=me.top_role, can_manage=me.guild_permissions.manage_roles, mask=power_mask)
            await apply_power_change(actor, role, change, reason=reason)
        except discord.HTTPException:
            async with self.repo.transaction(guild.id) as c:
                await self.repo.log(c, guild.id, actor.id, 'managed_bot_power_containment', target_id=actor.id,
                    role_id=role.id, details={'audit_id': audit_id, 'result': 'partial'})
            raise
        async with self.repo.transaction(guild.id) as c:
            await self.repo.log(c, guild.id, actor.id, 'managed_bot_power_containment', target_id=actor.id,
                role_id=role.id, details={'audit_id': audit_id, 'result': 'success'})
        return True

    async def rollback(self, guild, actor_id, events, observed):
        restored = revoked = skipped = 0
        roles = {role.id: role for role in await guild.fetch_roles()}
        by_target = {}
        for event in events:
            key = (guild.id, *event)
            if key not in self.handled:
                by_target.setdefault(event[1], []).append(event)
        for target_id, changes in by_target.items():
            try:
                target = await self.service.fresh(guild, target_id)
            except (SecurityError, discord.HTTPException):
                skipped += len(changes)
                continue
            current_ids = {role.id for role in target.roles}
            # Keep the latest evidenced change for each target role. Replaying
            # every intermediate add/remove could grant an outdated privilege.
            latest = {}
            initial = {}
            for event in sorted(changes, key=lambda item: (item[4], item[0])):
                initial.setdefault(event[2], event)
                latest[event[2]] = event
                self.guard.bounded(self.handled, (guild.id, *event), event[4])
            for role_id, event in latest.items():
                audit_id, _, _, grant, timestamp = event
                return_role = not initial[role_id][3]
                # Removed roles are handled exclusively by ProtectedRoleGuard,
                # with its current per-role authorization and safety checks.
                # The legacy restore_removals flag must not restore common roles.
                if return_role:
                    continue
                role = roles.get(role_id)
                async with self.repo.transaction(guild.id) as c:
                    settings = await self.repo.settings(c, guild.id)
                    if not settings['enabled'] or settings.get('observe', False) or discord.utils.utcnow().timestamp() - timestamp > MAX_AGE:
                        skipped += 1
                        continue
                    if role is None:
                        skipped += 1
                        continue
                    try:
                        hierarchy(guild, guild.me, target, role)
                        if (role_id in current_ids) != grant:
                            continue
                        if (role_id in current_ids) == return_role:
                            continue
                        reason = f'Legacy anti-mass rollback #{audit_id}'
                        await target.remove_roles(role, reason=reason, atomic=True)
                        current_ids.discard(role_id)
                        revoked += 1
                    except (SecurityError, discord.HTTPException):
                        skipped += 1
        return restored, revoked, skipped
