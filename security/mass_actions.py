"""Contain mass timeouts and channel deletion using attributed audit events."""
from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict, deque
from datetime import datetime

import discord

from security.mass_protection import WINDOW, MAX_AGE, MAX_EVENTS
from security.policy import SENSITIVE_MASK, SecurityError, is_security_owner, is_moderation_exempt
from security.presentation import operation_fields, reference

log = logging.getLogger('legacianna.security.mass_actions')


def same_timeout(first, second):
    if first is None or second is None:
        return first is second
    return abs((first - second).total_seconds()) < .01


class MassActionProtection:
    def __init__(self, guard):
        self.guard = guard
        self.service, self.repo, self.audit = guard.service, guard.repo, guard.audit
        self.queue = asyncio.Queue(maxsize=512)
        self.recent = OrderedDict()
        self.seen = OrderedDict()
        self.incidents = OrderedDict()
        self.handled = OrderedDict()
        self.locks = [asyncio.Lock() for _ in range(64)]

    def event(self, entry):
        if entry.action == discord.AuditLogAction.channel_delete:
            return 'channel_delete', None, None
        if entry.action == discord.AuditLogAction.member_update:
            new = getattr(entry.after, 'timed_out_until', None)
            old = getattr(entry.before, 'timed_out_until', None)
            if isinstance(new, datetime) and new > discord.utils.utcnow() and (old is None or new > old) and not same_timeout(old, new):
                return 'timeout', old, new
        return None

    def enqueue(self, entry):
        if self.event(entry) is None:
            return
        try:
            self.queue.put_nowait(entry)
        except asyncio.QueueFull:
            self.service.bot.security_overflow = True

    async def worker(self):
        while True:
            entry = await self.queue.get()
            try:
                await self.process(entry)
            except Exception as error:
                log.warning('mass_action_failed guild=%s audit=%s type=%s', entry.guild.id, entry.id, type(error).__name__)
            finally:
                self.queue.task_done()

    async def process(self, entry):
        event = self.event(entry)
        if event is None:
            return
        guild = entry.guild
        if event[0] == 'channel_delete':
            from protection.common.runtime import structural_owner
            if await structural_owner(self.service.bot, guild.id) in {'antiraid', 'antinuke'}:
                return
        actor_id = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
        target_id = getattr(entry.target, 'id', None)
        if target_id is None:
            return
        if actor_id is None:
            async with self.repo.transaction(guild.id) as connection:
                settings = await self.repo.settings(connection, guild.id)
                if not settings['enabled']:
                    return
                await self.repo.log(connection, guild.id, None, 'mass_action_unidentified', target_id=target_id,
                    details={'audit_id': entry.id, 'kind': event[0], 'result': 'unidentified'})
            self.audit.notify(guild.id, settings['log_channel_id'], 'Ação sem responsável identificado',
                'A auditoria registrou timeout ou exclusão de canal sem autoria disponível. Não houve punição automática.',
                critical=True, group_key='mass_actions_unknown', observed_at=entry.created_at,
                fields=operation_fields(target_id=target_id))
            return
        if actor_id == self.service.bot.user.id or is_moderation_exempt(guild, actor_id):
            return
        age = (discord.utils.utcnow() - entry.created_at).total_seconds()
        if age > MAX_AGE or age < -2:
            return
        kind, previous, deadline = event
        key = (guild.id, actor_id, kind)
        async with self.locks[(guild.id ^ actor_id) % len(self.locks)]:
            if (guild.id, entry.id) in self.seen:
                return
            prior = self.recent.get(key, ())
            latest = max([entry.created_at.timestamp(), *(item[4] for item in prior)])
            records = deque((item for item in prior if latest - WINDOW <= item[4] <= latest), maxlen=MAX_EVENTS)
            records.append((entry.id, target_id, previous, deadline, entry.created_at.timestamp()))
            count = len({item[1] for item in records})
            active = self.incidents.get(key, 0) > time.monotonic()
            async with self.repo.transaction(guild.id) as connection:
                settings = await self.repo.settings(connection, guild.id)
                if not settings['enabled']:
                    return
                attack = (count >= settings['mass_threshold'] or active) and not settings.get('observe', False)
                await self.repo.log(connection, guild.id, actor_id,
                    'mass_action_attack' if attack else 'mass_action_observed', target_id=target_id,
                    details={'kind': kind, 'audit_id': entry.id, 'count': count, 'limit': settings['mass_threshold'],
                        'targets': list(dict.fromkeys(item[1] for item in records)),
                        'result': 'containment_pending' if attack else 'observed_only'})
            self.guard.bounded(self.seen, (guild.id, entry.id), entry.created_at.timestamp())
            self.guard.bounded(self.recent, key, records)
            if not attack:
                return
            self.guard.bounded(self.incidents, key, time.monotonic() + MAX_AGE)
            try:
                removed, failed = await self.guard.mass_protection.strip_powers(guild, actor_id, entry.id,
                    power_mask=SENSITIVE_MASK)
            except (discord.HTTPException, SecurityError):
                removed, failed = [], ['executor_unavailable']
            restored = skipped = 0
            if kind == 'timeout':
                restored, skipped = await self.restore_timeouts(guild, records)
            async with self.repo.transaction(guild.id) as connection:
                current = await self.repo.settings(connection, guild.id)
                await self.repo.log(connection, guild.id, actor_id, 'mass_action_contained', target_id=target_id,
                    details={'kind': kind, 'audit_id': entry.id, 'removed_power_roles': removed,
                        'failed_power_roles': failed, 'timeouts_restored': restored, 'timeouts_skipped': skipped,
                        'result': 'partial' if failed or skipped else 'success'})
            title = 'Timeouts em massa' if kind == 'timeout' else 'Exclusão de canais em massa'
            self.audit.notify(guild.id, current['log_channel_id'], title,
                'Tentativa de retirada dos cargos sensíveis do responsável. Confira os resultados e os limites da hierarquia.',
                critical=True, group_key='mass_actions_' + kind, observed_at=entry.created_at,
                fields=operation_fields(actor_id=actor_id) + [
                    ('Alvos na janela', f'{count} em {WINDOW} segundos • limite {settings["mass_threshold"]}', True),
                    ('Cargos retirados ou poderes neutralizados', '\n'.join(reference(role_id, 'role') for role_id in removed[:5]) or 'Nenhum cargo contido.', False),
                    ('Resultado', f'{restored} timeouts revertidos • {skipped} não revertidos.' if kind == 'timeout' else
                        'Canais excluídos e suas mensagens não são recuperados automaticamente.', False),
                    ('Limites', 'Contenção parcial. Confira permissões, hierarquia e integrações.' if failed or skipped else 'Contenção concluída.', False)])

    async def restore_timeouts(self, guild, records):
        latest = {}
        for audit_id, target_id, old, new, timestamp in sorted(records, key=lambda item: (item[4], item[0])):
            prior = latest.get(target_id)
            original = prior[0] if prior and same_timeout(prior[1], old) else old
            latest[target_id] = (original, new, audit_id)
        restored = skipped = 0
        for target_id, (previous, deadline, audit_id) in latest.items():
            key = (guild.id, target_id, deadline.isoformat())
            if key in self.handled:
                continue
            try:
                async with self.repo.transaction(guild.id) as connection:
                    settings = await self.repo.settings(connection, guild.id)
                    if not settings['enabled'] or settings.get('observe', False):
                        skipped += 1
                        continue
                    await self.repo.log(connection, guild.id, None, 'mass_timeout_reversal', target_id=target_id,
                        details={'audit_id': audit_id, 'previous_until': previous.isoformat() if previous else None,
                            'applied_until': deadline.isoformat(), 'result': 'containment_pending'})
                target = await self.service.fresh(guild, target_id)
                if not same_timeout(target.timed_out_until, deadline):
                    skipped += 1
                    self.guard.bounded(self.handled, key, time.monotonic())
                    continue
                await target.timeout(previous if previous and previous > discord.utils.utcnow() else None,
                    reason=f'Legacy Security • reversão de timeout em massa #{audit_id}')
                async with self.repo.transaction(guild.id) as connection:
                    await self.repo.log(connection, guild.id, None, 'mass_timeout_reversal', target_id=target_id,
                        details={'audit_id': audit_id, 'result': 'success'})
                restored += 1
                self.guard.bounded(self.handled, key, time.monotonic())
            except (discord.HTTPException, SecurityError):
                skipped += 1
        return restored, skipped
