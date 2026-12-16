from __future__ import annotations

from collections import OrderedDict
import asyncio
from datetime import datetime, timedelta
from time import monotonic

import discord

from antiraid.repository import decoded
from security.policy import SENSITIVE_MASK, SecurityError, is_security_owner, is_moderation_exempt
from protection.common.actions import power_change, apply_power_change, apply_timeout, exempt
from protection.common.coordination import coordinator


class AttackerContainment:
    def __init__(self, service):
        self.service, self.repo = service, service.repo
        self.recent = OrderedDict()

    async def plan(self, guild_id, scope, resource, role_id, user_id, original, applied):
        row = await self.repo.snapshot(guild_id, scope, resource, role_id, user_id, original, applied)
        if row is not None:
            return row
        row = await self.repo.action(guild_id, scope, resource, role_id, user_id)
        if row is None or row['status'] not in {'pending', 'failed'}:
            return None
        if resource != 'attacker_timeout' and decoded(row['original']) != original:
            await self.repo.mark(row['id'], 'conflict', 'permissions_changed')
            return None
        if (discord.utils.utcnow() - row['updated_at']).total_seconds() < 30:
            return None
        await self.repo.mark(row['id'], 'pending')
        return row

    async def apply(self, member, settings, state):
        if is_moderation_exempt(member.guild, member.id):
            return None
        if not settings['enabled'] or settings['observe']:
            return None
        async with coordinator(self.service.bot).actor(member.guild.id, member.id):
            async with self.repo.actor_guard(member.guild.id, member.id):
                return await self._apply(member, settings, state)

    async def _apply(self, member, settings, state):
        if not settings['enabled'] or settings['observe']:
            return None
        guild = member.guild
        key = (guild.id, state['incident_id'], member.id)
        now = monotonic()
        if now - self.recent.get(key, -100) < 30:
            return None
        target, me, fresh_roles = await asyncio.gather(guild.fetch_member(member.id),
            guild.fetch_member(guild.me.id), guild.fetch_roles())
        roles = {role.id: role for role in fresh_roles}
        top = max((roles[r.id].position for r in me.roles if r.id in roles), default=0)
        target_top = max((roles[r.id].position for r in target.roles if r.id in roles), default=0)
        if exempt(guild, target.id, me.id, source='antiraid') or target_top >= top:
            await self.service.failure(guild, settings, f'Contenção imediata de {target.id}',
                                       SecurityError('Proprietário, próprio bot ou hierarquia insuficiente'))
            return None
        scope = f'incident:{state["incident_id"]}:attacker:{target.id}'
        removed, neutralized, blocked = [], [], []
        if settings['remove_attacker_roles']:
            candidates = sorted((roles[r.id] for r in target.roles if r.id in roles
                                 and roles[r.id].permissions.value & SENSITIVE_MASK),
                                key=lambda role: role.position, reverse=True)
            for role in candidates:
                try:
                    change = power_change(target, role, top=top,
                        can_manage=me.guild_permissions.manage_roles, mask=SENSITIVE_MASK)
                except SecurityError:
                    blocked.append(role.id)
                    continue
                dedicated = change.resource == 'attacker_permissions'
                resource = change.resource
                original, applied = {'value': change.original}, {'value': change.applied}
                row = await self.plan(guild.id, scope, resource, role.id, target.id, original, applied)
                if row is None:
                    continue
                try:
                    if dedicated:
                        updated = await apply_power_change(target, role, change,
                            reason='Legacy Security • bot atacante identificado')
                        roles[role.id] = updated
                        neutralized.append(role.id)
                    else:
                        await apply_power_change(target, role, change, reason='Legacy Security • atacante identificado')
                        removed.append(role.id)
                    await self.repo.mark(row['id'], 'applied')
                except discord.HTTPException as error:
                    blocked.append(role.id)
                    await self.repo.mark(row['id'], 'failed', type(error).__name__)
                    await self.service.failure(guild, settings, f'Retirada de poder do membro {target.id}', error)
        target = await guild.fetch_member(target.id)
        # Fetch roles again: a dedicated bot role edit need not be in the Gateway cache yet.
        roles = {role.id: role for role in await guild.fetch_roles()}
        permissions = discord.Permissions.none()
        for role in target.roles:
            if role.id in roles:
                permissions.value |= roles[role.id].permissions.value
        timeout = 'Desativado na configuração'
        if settings['timeout_attackers']:
            if target.bot:
                timeout = 'Indisponível para contas de bot; contenção por retirada de poderes'
            elif permissions.administrator:
                timeout = 'Bloqueado: Administrador ainda ativo'
            elif not me.guild_permissions.moderate_members:
                timeout = 'Bloqueado: falta Moderar membros'
            else:
                current = target.timed_out_until
                deadline = discord.utils.utcnow() + timedelta(minutes=settings['timeout_minutes'])
                if current and current >= deadline:
                    timeout = 'Timeout existente mais longo preservado'
                else:
                    row = await self.plan(guild.id, scope, 'attacker_timeout', 0, target.id,
                        {'until': current.isoformat() if current else None}, {'until': deadline.isoformat()})
                    if row is not None:
                        # A retry retains the original persisted deadline, never extends it on every message.
                        deadline = datetime.fromisoformat(decoded(row['applied'])['until'])
                        try:
                            if deadline > discord.utils.utcnow():
                                async def already_planned(current, until):
                                    return None
                                outcome = await apply_timeout(guild, target, me, deadline,
                                    reason='Legacy Security • atacante identificado', before=already_planned)
                                timeout = (f'Aplicado por {settings["timeout_minutes"]} minutos' if outcome == 'applied' else
                                           'Timeout existente mais longo preservado' if outcome == 'preserved' else
                                           'Bloqueado: hierarquia ou permissões incompatíveis')
                            else:
                                timeout = 'Prazo já encerrado; revisão necessária'
                            await self.repo.mark(row['id'], 'failed' if timeout.startswith('Bloqueado') else 'applied',
                                                 'timeout_policy_blocked' if timeout.startswith('Bloqueado') else None)
                        except discord.HTTPException as error:
                            timeout = 'Falha na API; revisar permissões'
                            await self.repo.mark(row['id'], 'failed', type(error).__name__)
                            await self.service.failure(guild, settings, f'Timeout do membro {target.id}', error)
                    else:
                        timeout = 'Já registrado neste incidente'
            if timeout.startswith('Bloqueado'):
                await self.service.failure(guild, settings, f'Timeout de {target.id}', SecurityError(timeout))
        await self.repo.record_attacker(guild.id, target.id, state['incident_id'], dict(
            removed_roles=removed, neutralized_roles=neutralized, blocked_roles=blocked,
            timeout=timeout, administrator_remaining=permissions.administrator,
            result='partial' if blocked or permissions.administrator or timeout.startswith(('Bloqueado', 'Falha')) else 'success'))
        self.recent[key] = now
        self.recent.move_to_end(key)
        while len(self.recent) > 2000:
            self.recent.popitem(last=False)
        state['containment_report'] = dict(removed_roles=removed, neutralized_roles=neutralized,
                                          blocked_roles=blocked, timeout=timeout)
        if settings.get('notify_containment', True) and (removed or neutralized or blocked or permissions.administrator or timeout != 'Desativado na configuração'):
            await self.service.notify(guild, settings, 'AntiRaid • resultado da contenção',
                f'Membro `{target.id}` • cargos retirados: {len(removed)} • cargos de bot neutralizados: {len(neutralized)} • pendências: {len(blocked)}.',
                fields=[('Cargos retirados', ', '.join(map(str, removed)) or 'Nenhum', False),
                        ('Poderes de cargos gerenciados retirados', ', '.join(map(str, neutralized)) or 'Nenhum', False),
                        ('Cargos não alterados', ', '.join(map(str, blocked)) or 'Nenhum', False),
                        ('Timeout', timeout, False)], category='punicoes')
        return target, permissions
