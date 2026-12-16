"""Single-change protection with explicit access per executor and target role."""
from __future__ import annotations

import asyncio
from collections import OrderedDict

import discord

from security.policy import SecurityError, SENSITIVE_MASK, hierarchy, is_security_owner, may_restore, is_moderation_exempt
from security.presentation import operation_fields, reference, result_label


class ProtectedRoleGuard:
    def __init__(self, guard):
        self.guard, self.service, self.repo, self.audit = guard, guard.service, guard.repo, guard.audit
        self.seen = OrderedDict()
        self.states = OrderedDict()

    def drop_member(self, guild_id, member_id):
        for key in list(self.states):
            if key[:2] == (guild_id, member_id):
                del self.states[key]

    async def check(self, member, changes, entries, observed):
        plans = []
        completed = []
        async with self.repo.transaction(member.guild.id) as c:
            protected = await self.repo.protected_ids(c, member.guild.id, (role.id for role, _ in changes))
            for role, grant in changes:
                entry = entries[(role.id, grant)]
                if role.id not in protected:
                    continue
                state_key = (member.guild.id, member.id, role.id)
                if entry is None or entry.user is None:
                    self.guard.bounded(self.states, state_key, (None, observed.timestamp()))
                    continue
                actor_id = entry.user.id
                if actor_id == self.service.bot.user.id or is_moderation_exempt(member.guild, actor_id):
                    self.guard.bounded(self.states, state_key, (grant, observed.timestamp()))
                    continue
                key = (member.guild.id, entry.id, member.id, role.id, grant, observed.timestamp())
                if key in self.seen:
                    continue
                state = self.states.get(state_key)
                if state is None or abs(observed.timestamp() - state[1]) > 30:
                    state = (not grant, observed.timestamp())
                    self.guard.bounded(self.states, state_key, state)
                decision = await self.repo.protected_decision(c, member.guild.id, actor_id, role.id)
                if not decision or not decision['enabled'] or not decision['is_protected']:
                    continue
                allowed = decision['can_grant' if grant else 'can_revoke']
                stale = (discord.utils.utcnow() - observed).total_seconds() > 30
                if allowed:
                    self.guard.bounded(self.states, state_key, (grant, observed.timestamp()))
                await self.repo.log(c, member.guild.id, actor_id,
                    'protected_role_authorized' if allowed else 'protected_role_blocked', target_id=member.id, role_id=role.id,
                    details={'grant': grant, 'audit_id': entry.id,
                             'audit_candidates': list(getattr(entry, 'candidate_ids', (entry.id,))),
                             'result': 'observed_only' if decision.get('observe', False) else 'authorized' if allowed else 'stale' if stale else 'containment_pending'})
                if allowed or stale or decision.get('observe', False):
                    completed.append(key)
                else:
                    plans.append((role, grant, entry, state[0], key))
        for key in completed:
            self.guard.bounded(self.seen, key, observed.timestamp())
        contained = set()
        for role, grant, entry, desired, key in plans:
            if entry.user.id not in contained:
                await self.punish(member, role, grant, entry, observed, verified=contained)
            for attempt in range(2):
                try:
                    await self.enforce(member, role, grant, entry, observed, desired)
                    break
                except (SecurityError, discord.HTTPException) as error:
                    if (attempt == 0 and isinstance(error, discord.HTTPException) and 500 <= error.status < 600
                            and (discord.utils.utcnow() - observed).total_seconds() < 29):
                        # Atomic per-role operations are idempotent. Retry a
                        # transient failure once, outside the database lock;
                        # enforce() refreshes membership and access again.
                        await asyncio.sleep(0.25)
                        continue
                    await self.report(member, role.id, entry.user.id, grant, entry.id, 'protected_reversal_failed')
                    break
            self.guard.bounded(self.seen, key, observed.timestamp())

    async def punish(self, member, role, grant, entry, observed, *, verified=None):
        actor_id = entry.user.id
        try:
            removed, failed = await self.guard.mass_protection.strip_powers(member.guild, actor_id, entry.id,
                protected_action=(role.id, grant), observed=observed, verified=verified)
        except (SecurityError, discord.HTTPException):
            removed, failed = [], ['executor_unavailable']
        async with self.repo.transaction(member.guild.id) as c:
            settings = await self.repo.settings(c, member.guild.id)
            await self.repo.log(c, member.guild.id, actor_id, 'protected_actor_contained', target_id=member.id, role_id=role.id,
                details={'grant': grant, 'audit_id': entry.id, 'removed_power_roles': removed,
                         'failed_power_roles': failed, 'result': 'partial' if failed else 'success'})
        self.audit.notify(member.guild.id, settings['log_channel_id'], 'Tentativa em cargo protegido',
            'Uma única alteração sem autorização aciona a retirada dos cargos de poder do responsável.',
            critical=True, group_key='mass_role_protection', observed_at=observed,
            fields=operation_fields(actor_id, member.id, role.id) + [
                ('Cargos de poder retirados', '\n'.join(reference(role_id, 'role') for role_id in removed[:5]) or
                    'Nenhum cargo de poder removível no momento.', False),
                ('Contenção', 'Parcial ou indisponível. Confira a hierarquia e os cargos de integração.' if failed else
                    'Verificada; cargos comuns do responsável são preservados.', False)])

    async def enforce(self, member, role, grant, entry, observed, desired):
        guild, actor_id = member.guild, entry.user.id
        current, fresh_role = await asyncio.gather(self.service.fresh(guild, member.id), self.service.roles(guild, role.id))
        async with self.repo.transaction(guild.id) as c:
            settings = await self.repo.protected_decision(c, guild.id, actor_id, role.id)
            if not settings or not settings['enabled'] or settings.get('observe', False) or not settings['is_protected']:
                return
            if settings['can_grant' if grant else 'can_revoke']:
                self.guard.bounded(self.states, (guild.id, member.id, role.id), (grant, observed.timestamp()))
                await self.repo.log(c, guild.id, actor_id, 'protected_role_authorized', target_id=member.id, role_id=role.id,
                    details={'grant': grant, 'audit_id': entry.id, 'result': 'authorized'})
                return
            # Undo the unauthorized sequence back to its original membership,
            # rather than inverting every event (add+remove must not grant access).
            desired = desired is True
            if (discord.utils.utcnow() - observed).total_seconds() > 30:
                result = 'stale'
            elif (fresh_role in current.roles) == desired:
                result = 'already_reverted'
            elif desired and (not may_restore(fresh_role) or any(
                    channel.overwrites_for(fresh_role).pair()[0].value & SENSITIVE_MASK for channel in guild.channels)):
                result = 'unsafe_restore_skipped'
            else:
                hierarchy(guild, guild.me, current, fresh_role)
                reason = f'Legacy protected #{entry.id}'
                method = current.add_roles if desired else current.remove_roles
                await method(fresh_role, reason=reason, atomic=True)
                result = 'success'
            await self.repo.log(c, guild.id, actor_id, 'protected_role_reversal', target_id=member.id, role_id=role.id,
                details={'grant': grant, 'audit_id': entry.id, 'result': result,
                         'audit_candidates': list(getattr(entry, 'candidate_ids', (entry.id,))),
                         'elapsed_ms': max(0, round((discord.utils.utcnow() - observed).total_seconds() * 1000))})
        self.notify(guild.id, settings['log_channel_id'], actor_id, member.id, role.id, grant, result)

    async def report(self, member, role_id, actor_id, grant, audit_id, result):
        async with self.repo.transaction(member.guild.id) as c:
            settings = await self.repo.settings(c, member.guild.id)
            await self.repo.log(c, member.guild.id, actor_id, 'protected_role_reversal', target_id=member.id, role_id=role_id,
                details={'grant': grant, 'audit_id': audit_id, 'result': result})
        self.notify(member.guild.id, settings['log_channel_id'], actor_id, member.id, role_id, grant, result)

    def notify(self, guild_id, channel_id, actor_id, target_id, role_id, grant, result):
        self.audit.notify(guild_id, channel_id, 'Cargo protegido alterado sem autorização',
            'A proteção individual foi acionada, independentemente do limite de alterações em massa.',
            critical=True, group_key='mass_role_protection', fields=operation_fields(actor_id, target_id, role_id) + [
                ('Alteração', 'Cargo adicionado' if grant else 'Cargo removido', True),
                ('Resultado', result_label(result), False)])
