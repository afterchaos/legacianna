"""Audit-only attribution. Message moderation and protected-role rollback remain in M02/M01."""
import asyncio
import json
import logging
from collections import OrderedDict
from types import SimpleNamespace
from time import monotonic

import discord
from protection.common.containment import AttackerContainment
from antiraid.rules import Evidence
from antiraid.repository import decoded
from security.administration.rules import classify, changed_fields, detect, Detection, isolated_legacy_incident, LABELS
from protection.common.coordination import coordinator
from protection.common import lockdown
from protection.common.journal import ActionJournal
from security.policy import SecurityError, SENSITIVE_MASK, is_security_owner, is_moderation_exempt

log = logging.getLogger('legacianna.antinuke')


class AntiNukeService:
    def __init__(self, cog):
        self.cog, self.bot, self.repo = cog, cog.bot, cog.repo
        self.locks = [asyncio.Lock() for _ in range(64)]
        self.recent = OrderedDict()
        self.containment = None
        self.journal = ActionJournal()

    @property
    def raid(self):
        cog = self.bot.get_cog('AntiRaid')
        if cog is None or not cog.ready:
            raise SecurityError('O runtime compartilhado do AntiRaid está indisponível.')
        return cog

    async def notify(self, guild, settings, title, description, *, fields=None, category=None):
        title = title.replace('AntiRaid', 'Proteção administrativa').replace('AntiNuke', 'Proteção administrativa')
        try:
            await self.repo.db.execute('INSERT INTO security_logs(guild_id,action,details) VALUES($1,$2,$3::jsonb)',
                guild.id,'antinuke_event',json.dumps(dict(title=title,description=description,fields=fields or [])))
        except Exception as error:
            log.error('antinuke_audit_persist_failed guild=%s type=%s',guild.id,type(error).__name__)
        security = self.bot.get_cog('Security')
        if not security:
            log.error('antinuke_log_unavailable guild=%s', guild.id)
            return
        try:
            channel = await self.repo.db.fetchval('SELECT log_channel_id FROM security_settings WHERE guild_id=$1', guild.id)
        except Exception:
            channel = getattr(self.bot,'security_log_channels',{}).get(guild.id)
        from protection.common.log_channels import category_for
        security.audit.notify(guild.id, channel, title, description,
                              fields=fields, critical=True, category=category or category_for(title))

    async def failure(self, guild, settings, action, error):
        detail = str(error) if isinstance(error, SecurityError) else type(error).__name__
        log.warning('antinuke_failed guild=%s action=%s type=%s', guild.id, action, type(error).__name__)
        await self.notify(guild, settings, 'AntiNuke • revisão necessária', f'{action}: {detail}')

    async def process(self, entry):
        action = classify(entry)
        if action is None:
            return
        guild = entry.guild
        actor = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
        if actor == self.bot.user.id or is_moderation_exempt(guild, actor):
            return
        now = discord.utils.utcnow()
        occurred = getattr(entry, 'created_at', now)
        if not 0 <= (now-occurred).total_seconds() <= 120:
            return  # Replayed/stale entries never trigger new punishment.
        async with self.locks[guild.id % 64]:
            settings = await self.repo.settings(guild.id)
            if not settings['enabled']:
                return
            authorized, maintenance = await self.repo.authorization(guild, actor, action, at=occurred) if actor else (False, False)
            target = getattr(getattr(entry, 'target', None), 'id', None)
            protected = False
            if actor and action in {'role_permissions','dangerous_grant'}:
                role_ids = [target] if action == 'role_permissions' and target else [r.id for r in getattr(getattr(entry,'after',None),'roles',())]
                guarded = await self.repo.db.fetch('SELECT role_id FROM protected_roles WHERE guild_id=$1 AND role_id=ANY($2::bigint[])',guild.id,role_ids)
                protected = bool(guarded)
                if protected and actor != guild.owner_id:
                    allowed = await self.repo.db.fetchval('SELECT count(*) FROM role_permissions WHERE guild_id=$1 AND user_id=$2 AND role_id=ANY($3::bigint[]) AND can_grant',
                        guild.id,actor,[r['role_id'] for r in guarded])
                    authorized = authorized and allowed == len(guarded)
                    # Maintenance never bypasses the protected-role per-user contract.
                    maintenance = maintenance and allowed == len(guarded)
            if not await self.repo.record(guild.id, entry.id, actor, action, target, occurred,
                                          authorized, maintenance, changed_fields(entry)):
                return
            if actor is None:
                await self.notify(guild, settings, 'AntiNuke • autor não identificado',
                                  f'Auditoria `{entry.id}` • {action}. Nenhum membro foi punido.')
                return
            rows = await self.repo.recent(guild.id, actor)
            decision = detect(rows, settings, now=now, protected=protected, authorized=authorized, maintenance=maintenance)
            if not decision.attack:
                return
            key = guild.id, actor
            observed = settings['observe'] or actor == guild.owner_id
            last,previous,already_critical = self.recent.get(key,(-100,None,False))
            critical = decision.lockdown and settings['lockdown'] and not observed
            if monotonic()-last < 5 and not (critical and not already_critical):
                await self.repo.attach(guild.id,actor,previous)
                if not observed and action == 'bot_add' and target:
                    bots = await self.kick_added_bots(guild, settings, actor, previous,
                        [row for row in rows if row['target_id'] == target])
                    if bots:
                        await self.notify(guild, settings, 'AntiNuke • bots adicionados ao incidente',
                            f'Incidente #{previous} • autor `{actor}`.', fields=self.bot_fields(bots))
                return
            number = await self.repo.incident(guild.id, actor, observed, dict(actions=decision.actions,
                count=decision.count, targets=decision.targets, mixed=decision.mixed, audit_id=entry.id,
                policy=2, lockdown=decision.lockdown, lockdown_signals=decision.lockdown_signals))
            await self.repo.attach(guild.id, actor, number)
            self.recent[key] = monotonic(),number,critical
            self.recent.move_to_end(key)
            while len(self.recent) > 2048:
                self.recent.popitem(last=False)
            if observed:
                await self.repo.finish(number, 'observed', {})
                await self.notify(guild, settings, 'AntiNuke • detecção em observação',
                    f'Incidente #{number} • autor `{actor}` • {", ".join(decision.actions)}. Nenhuma contenção aplicada. '
                    'A proteção está em Somente observar. Para retirar poderes e expulsar bots, abra '
                    '/seguranca painel → Proteção → Ajustar proteção administrativa → Ativar contenção de bots.')
                return
            result = {}
            containment_state = {'incident_id': f'antinuke-{number}'}
            try:
                # Fresh member and role inventory; never mutate cached attribution or guess who acted.
                member = await guild.fetch_member(actor)
                if self.containment is None:
                    adapter = SimpleNamespace(bot=self.bot, repo=self.journal, notify=self.notify, failure=self.failure)
                    self.containment = AttackerContainment(adapter)
                effective = dict(enabled=True, observe=False, remove_attacker_roles=settings['remove_powers'],
                                 timeout_attackers=False, timeout_minutes=30, log_channel_id=None,
                                 notify_containment=False)
                contained = await self.containment.apply(member, effective, containment_state)
                if containment_state.get('containment_report'):
                    result['containment'] = containment_state['containment_report']
                result['powers_removed'] = bool(contained and not contained[1].value & SENSITIVE_MASK)
                if settings['delete_webhooks']:
                    for row in rows:
                        if row['action'] == 'webhook_create' and not row['authorized'] and not row['maintenance'] and row['target_id']:
                            await self.effect(guild, actor, number, 'webhook', row['target_id'])
                if settings['ban_attackers']:
                    result['banned'] = await self.effect(guild, actor, number, 'ban', actor)
            except Exception as error:
                result['error'] = type(error).__name__
                await self.failure(guild, settings, f'Incidente #{number}', error)
            # Removing the inviter's powers and expelling each added bot are independent.
            result.update(await self.kick_added_bots(guild, settings, actor, number, rows))
            # Failure to fetch/contain the actor must not suppress the independent lockdown.
            if settings['lockdown'] and decision.lockdown:
                try:
                    await self.lock(guild, number, actor, proof=decision)
                    result['lockdown'] = True
                except Exception as error:
                    result['lockdown_error'] = type(error).__name__
                    await self.failure(guild, settings, 'Lockdown compartilhado', error)
            complete = bool((result.get('powers_removed') or result.get('banned')) and not result.get('error') and not result.get('lockdown_error')
                            and not result.get('failed_bots') and not result.get('unverified_bots'))
            await self.repo.finish(number, 'contained' if complete else 'partial', result)
            measures = []
            report = result.get('containment', {})
            for key, label in [('removed_roles', 'Cargos retirados'), ('neutralized_roles', 'Cargos de bot neutralizados'),
                               ('blocked_roles', 'Cargos que não puderam ser alterados')]:
                if report.get(key):
                    measures.append(f'{label}: ' + ', '.join(f'<@&{value}>' for value in report[key]))
            if result.get('powers_removed'):
                measures.append('Autor sem permissões perigosas após a verificação.')
            if result.get('bot_kicked'):
                measures.append('Bots não autorizados expulsos: ' + ', '.join(map(str, result['kicked_bots'])))
            if result.get('failed_bots') or result.get('unverified_bots'):
                measures.append('Expulsão de bots incompleta; confira os registros de falha e a hierarquia.')
            if any(row['action'] == 'bot_add' for row in rows) and not settings['kick_bots']:
                measures.append('Expulsão de bots desativada na configuração.')
            if result.get('banned'):
                measures.append('Autor banido.')
            if result.get('error'):
                measures.append('Contenção incompleta; confira a hierarquia e as permissões do bot.')
            await self.notify(guild, settings, 'AntiNuke • resultado da contenção',
                f'Incidente #{number} • autor <@{actor}> (`{actor}`) • ações: {", ".join(LABELS.get(value, value) for value in decision.actions)}.',
                fields=[('Quantidade detectada',str(decision.count),True),('Alvos afetados',', '.join(map(str,decision.targets))[:1000] or 'Servidor',False),
                        ('Medidas verificadas', '\n'.join(measures) or 'Nenhuma medida confirmada; revisão necessária.', False),
                        ('Emergência do servidor','Acionada por ataque em massa' if result.get('lockdown') else 'Falha ao aplicar; revisão necessária' if result.get('lockdown_error') else 'Desativada na configuração' if not settings['lockdown'] else 'Não acionada: contenção individual',False),
                        ('Estado','Contido' if complete else 'Parcial: revisão necessária',False)])

    @staticmethod
    def bot_fields(result):
        return [(label, ', '.join(map(str, result[key])), False) for key, label in
            [('kicked_bots', 'Bots expulsos'), ('absent_bots', 'Bots não encontrados no servidor'),
             ('failed_bots', 'Falha ao expulsar'), ('unverified_bots', 'Expulsão já registrada; confira o resultado')]
            if result.get(key)]

    async def kick_added_bots(self, guild, settings, actor, incident, rows):
        if not settings['kick_bots']:
            return {}
        targets = sorted({row['target_id'] for row in rows if row['action'] == 'bot_add' and row['target_id']
            and not row['authorized'] and not row.get('maintenance', False)})
        if not targets:
            return {}
        result = dict(kicked_bots=[], absent_bots=[], failed_bots=[], unverified_bots=[])
        for target_id in targets:
            try:
                applied = await self.effect(guild, actor, incident, 'kick', target_id)
                result['kicked_bots' if applied else 'unverified_bots'].append(target_id)
            except discord.NotFound:
                result['absent_bots'].append(target_id)
            except Exception as error:
                result['failed_bots'].append(target_id)
                await self.failure(guild, settings, f'Expulsar bot {target_id} • incidente #{incident}', error)
        result['bot_kicked'] = bool(result['kicked_bots'])
        return result

    async def effect(self, guild, actor, incident, operation, target_id):
        """Persist intent before optional API operations. Uncertain effects require manual review."""
        async with coordinator(self.bot).actor(guild.id, actor):
            if is_moderation_exempt(guild, actor) or (operation != 'webhook' and is_moderation_exempt(guild, target_id)):
                return False
            me = await guild.fetch_member(self.bot.user.id)
            if operation == 'webhook':
                target = await self.bot.fetch_webhook(target_id)
                if target.guild_id != guild.id or not target.user or target.user.id != actor:
                    raise SecurityError('Webhook sem autoria comprovada; exclusão cancelada.')
            else:
                target = await guild.fetch_member(target_id)
                if target.id in {guild.owner_id, me.id} or target.top_role >= me.top_role:
                    raise SecurityError('Hierarquia insuficiente para a contenção opcional.')
                if operation == 'kick' and not target.bot:
                    raise SecurityError('A expulsão automática é restrita a bots não autorizados.')
            row = await self.journal.snapshot(guild.id, f'antinuke:{incident}', f'nuke_{operation}', target_id, actor,
                                                 {'exists': True}, {'deleted': True})
            if row is None:
                return False
            try:
                reason = f'Legacy AntiNuke incidente {incident} auditoria do autor {actor}'
                if operation == 'ban':
                    await guild.ban(target, delete_message_seconds=0, reason=reason)
                elif operation == 'kick':
                    await target.kick(reason=reason)
                else:
                    await target.delete(reason=reason)
                await self.journal.mark(row['id'], 'applied')
                return True
            except Exception:
                # Keep pending: never silently repeat an uncertain destructive API call.
                raise

    async def lock(self, guild, incident, requested_by, *, proof=None):
        manual = incident == 'manual'
        if not manual and (proof is None or not proof.lockdown or not proof.lockdown_signals):
            raise SecurityError('Lockdown automático exige evidência de ataque administrativo em massa. A ocorrência individual permanece em contenção local.')
        raid = self.raid
        async with raid.service.locks[guild.id % 64]:
            async with raid.repo.guard(guild.id):
                settings, state = await raid.repo.settings(guild.id), await raid.repo.state(guild.id)
                raid.service.validate_lockdown(guild, {**settings, 'observe': False})
                old_claims = await lockdown.claims(guild.id)
                if state['level'] >= 2 and not any(r['source'] == 'antinuke' for r in old_claims):
                    await lockdown.claim(guild.id, 'antiraid', state['incident_id'])
                own = next((row for row in old_claims if row['source']=='antinuke'),None)
                reference = 'manual' if own and own['incident_id']=='manual' else incident
                await lockdown.claim(guild.id, 'antinuke', reference, requested_by)
                signals = ('administrative_manual',) if manual else ('administrative_mass_attack', *proof.lockdown_signals)
                evidence = Evidence(3, 0, 0, signals, frozenset({requested_by}) if requested_by else frozenset())
                await raid.service.transition(guild, {**settings, 'observe': False}, state, 3, evidence,
                                              manual=state['manual'])
                if state['level']>=2:
                    # Reconcile incomplete shared measures after a restart using their existing journal.
                    await raid.service.lockdown(guild,{**settings,'observe':False},await raid.repo.state(guild.id))

    async def resume_lock(self, guild, record, settings):
        reference = record['incident_id']
        if reference == 'manual':
            if settings['enabled'] and not settings['observe']:
                await self.lock(guild, 'manual', record['requested_by'])
            return
        if not reference or not str(reference).isdecimal():
            await self.failure(guild, settings, 'Emergência pendente', SecurityError('Referência antiga sem prova suficiente. Revise a emergência pelo painel.'))
            return
        incident = await self.repo.db.fetchrow('SELECT evidence,result,observed,status,created_at FROM antinuke_incidents WHERE guild_id=$1 AND id=$2',guild.id,int(reference))
        if not incident or incident['observed']:
            await self.failure(guild,settings,'Emergência pendente',SecurityError('Não foi possível validar o incidente; nenhuma medida adicional foi aplicada. Revise pelo painel.'))
            return
        evidence = decoded(incident['evidence']) or {}
        if evidence.get('policy') == 2 and evidence.get('lockdown') and evidence.get('lockdown_signals'):
            proof=Detection(True,evidence.get('count',0),tuple(evidence.get('actions',())),tuple(evidence.get('targets',())),
                            bool(evidence.get('mixed')),True,tuple(evidence['lockdown_signals']))
            if settings['enabled'] and not settings['observe']:
                await self.lock(guild,reference,record['requested_by'],proof=proof)
        elif isolated_legacy_incident(evidence):
            manual_history = await self.repo.db.fetchval("SELECT EXISTS(SELECT 1 FROM security_logs WHERE guild_id=$1 "
                "AND action='antinuke_event' AND details->>'title' LIKE '%lockdown manual' "
                "AND ($2::timestamptz IS NULL OR created_at >= $2 - interval '5 seconds') AND created_at <= $3)",
                guild.id,record.get('created_at'),incident.get('created_at') or discord.utils.utcnow())
            if manual_history:
                await self.failure(guild,settings,'Emergência antiga pendente',SecurityError('Há solicitação manual no histórico deste período. As medidas foram preservadas para revisão pelo painel.'))
                return
            released=await self.unlock(guild,expected_incident=str(reference))
            result={**(decoded(incident['result']) or {}),'lockdown':False,'legacy_personal_lockdown_removed':True}
            await self.repo.finish(int(reference),'reviewed',result)
            await self.notify(guild,settings,'Proteção administrativa • emergência antiga corrigida',
                'O indicador antigo correspondia a uma ocorrência individual. A ocorrência foi revisada; '
                + ('as medidas de lockdown foram restauradas.' if released else 'outras solicitações e lockdowns manuais foram preservados.'))
        else:
            await self.failure(guild,settings,'Emergência antiga pendente',SecurityError('O indicador genérico antigo não comprova ataque em massa. As medidas existentes foram preservadas sem reaplicação automática; revise pelo painel.'))

    async def unlock(self, guild, *, expected_incident=None):
        raid = self.raid
        async with raid.service.locks[guild.id % 64]:
            async with raid.repo.guard(guild.id):
                owners=await lockdown.claims(guild.id)
                own=next((record for record in owners if record['source']=='antinuke'),None)
                if own is None:
                    return False
                if expected_incident is not None and str(own['incident_id']) != str(expected_incident):
                    return False
                await lockdown.release(guild.id, 'antinuke')
                others = await lockdown.claims(guild.id)
                state = await raid.repo.state(guild.id)
                if others or state['manual']:
                    return False
                try:
                    result=await raid.service.transition(guild, await raid.repo.settings(guild.id), state, 0)
                    if result['level']:
                        raise SecurityError('Há medidas de lockdown com restauração pendente; confira os registros e tente novamente após corrigir.')
                except Exception:
                    await lockdown.claim(guild.id,'antinuke',own['incident_id'],own.get('requested_by'))
                    raise
                return True
