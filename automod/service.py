from __future__ import annotations

import asyncio
import logging
import unicodedata
from collections import OrderedDict
from time import monotonic
from datetime import timedelta
from dataclasses import replace
from urllib.parse import unquote

import discord
import database
from automod.classifier import Classifier
from protection.common.cleanup import DeferredCleanup
from automod.media import animated_media, gif_permission_targets, rich_message_text, sticker_only
from automod.rules import Finding, SpamTracker, content_finding, link_targets, allowed_link, safe_for_ai, without_links
from security.audit import embed
from security.policy import is_security_owner, sensitive, SENSITIVE_MASK, SecurityError
from protection.common.actions import power_change, apply_power_change, apply_timeout, exempt
from protection.common.coordination import coordinator
from protection.common.runtime import accepts_automod
from protection.common.log_channels import private_log_channel, destinations
from media_moderation.rules import permitted

log = logging.getLogger('legacianna.automod')
ACTIONS = {'pending': 'Pendente de revisão', 'observed': 'Somente registro', 'warning': 'Advertência enviada',
    'deleted': 'Mensagem excluída sem punição',
    'warning_dm_failed': 'Advertência com mensagem privada indisponível', 'timeout': 'Timeout aplicado',
    'timeout_failed': 'Timeout não aplicado; revisar permissões e hierarquia', 'timeout_preserved': 'Timeout existente preservado'}
CATEGORIES = {'credentials': 'Credenciais', 'privacy': 'Dados pessoais', 'custom': 'Palavra configurada',
    'child_safety': 'Proteção de menores', 'gore': 'Gore', 'accounts': 'Comércio de contas', 'fraud': 'Golpes',
    'harassment': 'Assédio e ofensas', 'discrimination': 'Discriminação', 'sexual': 'Conteúdo sexual',
    'threat': 'Ameaças reais', 'roblox_trade': 'Comércio Roblox', 'links': 'Links', 'spam': 'Spam',
    'media_permission': 'Mídia sem autorização', 'media_file': 'Arquivo proibido', 'unverified': 'Mídia não verificável',
    'partial': 'Cobertura visual parcial',
    'self_harm': 'Automutilação', 'animal_abuse': 'Maus-tratos contra animais'}
SEVERITIES = {'light': 'Leve', 'severe': 'Grave', 'critical': 'Crítica'}


def message_preview(text, finding):
    if finding.category in {'credentials', 'privacy', 'child_safety', 'gore', 'sexual'} or finding.severity == 'critical':
        return 'Conteúdo sensível ocultado por segurança.'
    decoded = text
    for _ in range(2):
        decoded = unquote(decoded)
    if not safe_for_ai(text) or not safe_for_ai(decoded):
        return 'Conteúdo sensível ocultado por segurança.'
    if not text.strip():
        return 'Mensagem sem conteúdo textual.'
    visible = ''.join(char for char in text if char in '\n\t' or unicodedata.category(char) not in {'Cf', 'Cc'})
    visible = discord.utils.escape_mentions(visible).replace('`', 'ˋ')
    if len(visible) > 900:
        visible = visible[:900] + '\n[… conteúdo truncado]'
    return f'```\n{visible}\n```'


class AutomodService:
    def __init__(self, bot, repository):
        self.bot, self.repo = bot, repository
        self.spam = SpamTracker()
        self.classifier = Classifier()
        self.locks = [asyncio.Lock() for _ in range(64)]
        self.intake_locks = [asyncio.Lock() for _ in range(64)]
        self.cleaner = None
        self.dispatch_action = None
        self.bursts = OrderedDict()

    async def analyze(self, message, settings, *, edited=False, test=False):
        text = message.content
        media_count, media_targets = animated_media(message)
        tracker = SpamTracker() if test else self.spam
        spam = tracker.check(message.guild.id, message.author.id, message.id, text, settings,
            edited=edited, channel_id=message.channel.id, media_count=media_count,
            mention_everyone=getattr(message, 'mention_everyone', None), sticker_only=sticker_only(message))
        finding = content_finding(without_links(text), settings)
        if finding and finding.severity != 'light' and finding.source != 'review':
            return replace(finding, spam=spam is not None)
        if spam:
            return spam
        if finding:
            return finding
        link_exception = (message.author.id in settings['users'] or message.channel.id in settings['channels'] or
            getattr(message.channel, 'parent_id', None) in settings['channels'] or
            any(role.id in settings['roles'] for role in getattr(message.author, 'roles', [])))
        targets = link_targets(rich_message_text(message)) + media_targets
        if settings.get('_antiraid_block_links') and targets:
            return Finding('links', 'light', 'Links temporariamente bloqueados pelo AntiRaid')
        if not link_exception and targets:
            gif_targets = await self.allowed_gif_targets(message)
            targets = [target for target in targets if target not in gif_targets]
        if not link_exception and (any(not allowed_link(host, path, settings) for host, path in targets) or (media_count and not media_targets)):
            return Finding('links', 'light', 'GIF não autorizado' if media_count else 'Link não autorizado')
        if settings['ai_enabled']:
            return await self.classifier.classify(text)
        return None

    async def allowed_gif_targets(self, message):
        candidates = gif_permission_targets(message)
        if not candidates:
            return set()
        media = self.bot.get_cog('Media') if hasattr(self.bot, 'get_cog') else None
        if media is None or not getattr(media, 'ready', False):
            return set()
        try:
            settings = await media.repo.settings(message.guild.id)
            if not settings['enabled']:
                return set()
            trust = await media.repo.trust(message.guild.id, message.author.id) if settings['permissions']['gif']['trust_level'] > 0 else 0
            return candidates if permitted(message, 'gif', settings, trust) else set()
        except Exception as error:
            log.warning('automod_gif_permission_unavailable guild=%s type=%s', message.guild.id, type(error).__name__)
            return set()

    async def process(self, message, *, edited=False):
        if not accepts_automod(message):
            return
        if is_security_owner(message.guild, message.author.id):
            return
        settings = await self.repo.settings(message.guild.id)
        if not settings['enabled']:
            return
        antiraid = self.bot.get_cog('AntiRaid') if hasattr(self.bot, 'get_cog') else None
        if antiraid and antiraid.ready:
            settings = antiraid.service.moderation_settings(message.guild.id, settings)
        finding = await self.analyze(message, settings, edited=edited)
        if finding is None:
            return
        if finding.source != 'review' and hasattr(self.bot, 'dispatch'):
            targets = self.spam.cleanup_targets(message.guild.id, message.author.id, message.id, finding.reason)
            for _, message_id in set(targets + [(message.channel.id, message.id)]):
                self.bot.dispatch('xp_message_rejected', message.guild.id, message_id)
        if finding.source == 'review':
            settings = {**settings, 'observe': True}
        if self.continue_burst(message, finding, settings):
            return
        targets = self.spam.cleanup_targets(message.guild.id, message.author.id, message.id, finding.reason)
        async with self.intake_locks[message.author.id % len(self.intake_locks)]:
            if self.continue_burst(message, finding, settings):
                return
            claim = await self.repo.claim(message, finding, settings)
            if claim is None:
                return
            number, count = claim
            deletion = None
            if not settings['observe']:
                if self.cleaner is not None:
                    deletion = DeferredCleanup(self.cleaner, message.channel.id, message.id)
                    self.schedule_cleanup(message, finding, targets=targets, buffer=deletion)
                if finding.category == 'spam':
                    key = (message.guild.id, message.author.id)
                    self.bursts[key] = (monotonic(), finding.reason, deletion)
                    self.bursts.move_to_end(key)
                    while len(self.bursts) > 10000:
                        self.bursts.popitem(last=False)
            job = (message, settings, finding, number, count, deletion)
        if self.dispatch_action is not None:
            await self.dispatch_action(job)
        else:
            await self.finish_action(job)

    def continue_burst(self, message, finding, settings):
        if settings['observe'] or finding.category != 'spam' or self.cleaner is None:
            return False
        key = (message.guild.id, message.author.id)
        last = self.bursts.get(key)
        if last is None:
            return False
        if monotonic() - last[0] >= settings['window_seconds'] and (last[2] is None or last[2].ready):
            self.bursts.pop(key, None)
            return False
        self.bursts[key] = (monotonic(), finding.reason, last[2])
        self.bursts.move_to_end(key)
        self.schedule_cleanup(message, finding, backfill=last[1] != finding.reason, buffer=last[2])
        return True

    def fast_cleanup(self, message, *, edited=False):
        if is_security_owner(message.guild, message.author.id):
            return False
        settings = self.repo.peek_settings(message.guild.id)
        if not settings or not settings['enabled'] or settings['observe'] or self.cleaner is None:
            return False
        last = self.bursts.get((message.guild.id, message.author.id))
        if last is None or (monotonic() - last[0] >= settings['window_seconds'] and (last[2] is None or last[2].ready)):
            return False
        spam = self.spam.check(message.guild.id, message.author.id, message.id, message.content,
            settings, edited=edited, channel_id=message.channel.id, media_count=animated_media(message)[0],
            mention_everyone=getattr(message, 'mention_everyone', None), sticker_only=sticker_only(message))
        if spam is None:
            return False
        if hasattr(self.bot, 'dispatch'):
            self.bot.dispatch('xp_message_rejected', message.guild.id, message.id)
        content = content_finding(without_links(message.content), settings)
        if content and content.severity != 'light' and content.source != 'review':
            return False
        return self.continue_burst(message, spam, settings)

    def schedule_cleanup(self, message, finding, *, backfill=True, targets=None, buffer=None):
        if targets is None:
            targets = self.spam.cleanup_targets(message.guild.id, message.author.id, message.id, finding.reason) if backfill else []
        targets.append((message.channel.id, message.id))
        current = None
        for channel_id, message_id in set(targets):
            channel = message.channel if channel_id == message.channel.id else self.bot.get_channel(channel_id)
            if channel is None:
                log.warning('automod_cleanup_channel_unavailable guild=%s channel=%s', message.guild.id, channel_id)
                continue
            future = (buffer or self.cleaner).submit(channel, message_id)
            if message_id == message.id:
                current = future
        return current

    async def finish_action(self, job):
        if is_security_owner(job[0].guild, job[0].author.id):
            if isinstance(job[5], DeferredCleanup):
                job[5].cancel()
            return
        message, settings, finding, number, count, deletion = job
        async with self.locks[message.author.id % len(self.locks)]:
            # Queued jobs must respect a mode change made after their detection.
            current = await self.repo.settings(message.guild.id)
            if not current['enabled'] or current['observe'] or finding.source == 'review':
                settings = {**current, 'observe': True}
                if isinstance(deletion, DeferredCleanup):
                    deletion.cancel()
                if hasattr(self.repo, 'mark_observed'):
                    await self.repo.mark_observed(number)
            else:
                settings = current
            deleted, previous, applied = False, None, None
            containment = None
            action = 'observed'
            if not settings['observe']:
                is_spam = finding.category == 'spam' or finding.spam
                link_spam = finding.category == 'spam' and finding.reason == 'Spam de links'
                if is_spam and not link_spam:
                    try:
                        containment = await self.contain_spammer(message.guild, message.author.id, number)
                    except Exception as error:
                        log.warning('automod_containment_failed guild=%s incident=%s type=%s', message.guild.id, number, type(error).__name__)
                        containment = {'status': 'error', 'removed': [], 'blocked': [], 'failed': []}
                minutes = (settings['severe_minutes'] if finding.severity in {'severe', 'critical'} else
                           settings['third_minutes'] if count >= 3 else settings['second_minutes'] if count >= 2 or is_spam else 0)
                # A plain link is deletion-only, regardless of unrelated historical infractions.
                plain_link = finding.category == 'links' and not finding.spam
                if plain_link:
                    minutes = 0
                elif link_spam:
                    minutes = settings['second_minutes']
                action = 'deleted' if plain_link else 'warning'
                if minutes:
                    action = 'timeout_failed'
                    try:
                        async with coordinator(self.bot).actor(message.guild.id, message.author.id):
                            target = await message.guild.fetch_member(message.author.id)
                            previous = target.timed_out_until
                            deadline = discord.utils.utcnow() + timedelta(minutes=minutes)
                            async def before_timeout(current, until):
                                await self.repo.plan_timeout(number, current, until)
                            outcome = await apply_timeout(message.guild, target, message.guild.me, deadline,
                                reason=f'Legacy Security • ocorrência {number}', before=before_timeout)
                            if outcome == 'preserved':
                                action = 'timeout_preserved'
                            elif outcome == 'applied':
                                applied, action = deadline, 'timeout'
                    except discord.HTTPException:
                        pass
                    except Exception as error:
                        log.warning('automod_timeout_failed guild=%s incident=%s type=%s', message.guild.id, number, type(error).__name__)
                if isinstance(deletion, DeferredCleanup):
                    deletion = deletion.release()
                if deletion is not None:
                    deleted = await asyncio.shield(deletion)
                else:
                    try:
                        await message.delete()
                        deleted = True
                    except discord.NotFound:
                        deleted = True
                    except discord.HTTPException:
                        pass
            await self.repo.finish(number, action, deleted, previous, applied)
            await self.send_log(message, settings, finding, number, action, deleted, containment=containment)

    async def contain_spammer(self, guild, user_id, number):
        async with coordinator(self.bot).actor(guild.id, user_id):
            return await self._contain_spammer(guild, user_id, number)

    async def _contain_spammer(self, guild, user_id, number):
        result = {'status': 'completed', 'removed': [], 'blocked': [], 'failed': []}
        if exempt(guild, user_id, self.bot.user.id, source='automod'):
            return {**result, 'status': 'owner_exempt'}
        bot_id = self.bot.user.id
        target, roles, me = await asyncio.gather(guild.fetch_member(user_id), guild.fetch_roles(), guild.fetch_member(bot_id))
        member_roles = {role.id for role in target.roles}
        bot_roles = {role.id for role in me.roles}
        bot_top = max((role for role in roles if role.id in bot_roles), default=None)
        permissions = 0
        for role in roles:
            if role.id in bot_roles or role.is_default():
                permissions |= role.permissions.value
        permissions = discord.Permissions(permissions)
        candidates = [role for role in roles if role.id in member_roles and sensitive(role)]
        removable = []
        for role in candidates:
            try:
                if bot_top is None or max((r.position for r in roles if r.id in member_roles), default=0) >= bot_top.position:
                    raise ValueError('hierarchy')
                change = power_change(target, role, top=bot_top,
                    can_manage=permissions.administrator or permissions.manage_roles, mask=SENSITIVE_MASK)
            except (ValueError, SecurityError):
                result['blocked'].append(role.id)
            else:
                removable.append((role, change))
        if not candidates:
            return result
        await self.repo.record_containment(guild.id, user_id, number,
            {**result, 'status': 'planned', 'planned': [role.id for role, _ in removable],
             'changes': [{'role_id': role.id, 'resource': change.resource, 'original': change.original,
                          'applied': change.applied} for role, change in removable]})
        for role, change in sorted(removable, key=lambda item: item[0].position, reverse=True):
            if is_security_owner(guild, user_id):
                result['status'] = 'owner_exempt'
                break
            try:
                await apply_power_change(target, role, change, reason=f'Legacy AutoMod • spam #{number}')
                result['removed'].append(role.id)
            except discord.HTTPException:
                result['failed'].append(role.id)
        if result['blocked'] or result['failed']:
            result['status'] = 'partial'
        try:
            await self.repo.record_containment(guild.id, user_id, number, result)
        except Exception as error:
            log.warning('automod_containment_audit_failed guild=%s incident=%s type=%s', guild.id, number, type(error).__name__)
            result['status'] = 'audit_failed'
        return result

    async def send_log(self, message, settings, finding, number, action, deleted, *, containment=None):
        priority = ' • REVISÃO PRIORITÁRIA' if finding.severity == 'critical' else ' • Revisão administrativa' if finding.severity == 'severe' else ''
        fields = [('Usuário', f'<@{message.author.id}> • `{message.author.id}`', False),
            ('Canal', f'<#{message.channel.id}>', True), ('Ocorrência', str(number), True),
            ('Categoria / gravidade', f'{CATEGORIES[finding.category]} / {SEVERITIES[finding.severity]}', True),
            ('Resultado do filtro', 'Somente observação' if action == 'observed' else
             'Mensagem excluída' if deleted else 'Exclusão não concluída', False),
            ('Origem', {'rules': 'Filtro local', 'ai': 'IA', 'review': 'Contexto exige revisão'}[finding.source], True),
            ('Data', discord.utils.format_dt(discord.utils.utcnow()), True),
            ('Mensagem excluída' if deleted else 'Mensagem analisada', message_preview(message.content, finding), False)]
        punishment_fields = [*fields[:4], ('Medida', ACTIONS[action], False), ('Motivo', finding.reason, False)]
        if containment is not None:
            labels = {'owner_exempt': 'Proprietário isento da retirada de cargos.', 'completed': 'Retirada de cargos concluída.',
                'partial': 'Contenção parcial; confira hierarquia, integrações e permissões.',
                'error': 'Falha na contenção; revisão administrativa necessária.', 'audit_failed': 'Retirada executada; falha ao finalizar auditoria.'}
            description = labels[containment['status']]
            for key, label in [('removed', 'Removidos'), ('blocked', 'Não removíveis'), ('failed', 'Falharam')]:
                ids = containment[key]
                description += f'\n{label} ({len(ids)}): ' + (', '.join(f'`{role_id}`' for role_id in ids[:12]) or 'nenhum')
            punishment_fields.append(('Contenção por spam', description[:1024], False))
        has_containment = containment and (containment.get('removed') or containment.get('blocked')
            or containment.get('failed') or containment['status'] in {'partial', 'error', 'audit_failed'})
        punished = action != 'observed' and (action.startswith('timeout') or has_containment)
        same_destination = False
        if punished:
            messages_channel = await self._log_channel(message, settings, 'mensagens')
            punishment_channel = await self._log_channel(message, settings, 'punicoes')
            same_destination = (messages_channel is not None and punishment_channel is not None
                                and messages_channel.id == punishment_channel.id)
        if same_destination:
            fields.extend(punishment_fields[4:])
        await self._send_log_category(message, settings, number, 'mensagens',
            embed('AutoMod • mensagem' + priority, finding.reason, fields=fields,
                  critical=finding.severity == 'critical', warning=True))
        if punished and not same_destination:
            await self._send_log_category(message, settings, number, 'punicoes',
                embed('AutoMod • punição', f'Ocorrência #{number} • {ACTIONS[action]}',
                      fields=punishment_fields, warning=True))

    async def _log_channel(self, message, settings, category):
        for channel_id, _ in await destinations(self.bot, message.guild.id, category, settings['log_channel_id']):
            candidate = message.guild.get_channel(channel_id) if channel_id else None
            if private_log_channel(message.guild, candidate):
                return candidate
        return None

    async def _send_log_category(self, message, settings, number, category, card):
        channel = await self._log_channel(message, settings, category)
        if channel is None:
            log.warning('automod_log_unavailable guild=%s incident=%s category=%s', message.guild.id, number, category)
            return
        try:
            await channel.send(embed=card, allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException:
            log.warning('automod_log_failed guild=%s incident=%s category=%s', message.guild.id, number, category)

    async def reverse(self, guild, actor_id, number):
        user_id = await database.pool.fetchval('SELECT user_id FROM automod_incidents WHERE guild_id=$1 AND id=$2', guild.id, number)
        if user_id is None:
            raise ValueError('Ocorrência inexistente.')
        async with self.locks[user_id % len(self.locks)]:
            return await self._reverse(guild, actor_id, number)

    async def _reverse(self, guild, actor_id, number):
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                row = await connection.fetchrow('SELECT * FROM automod_incidents WHERE guild_id=$1 AND id=$2 FOR UPDATE', guild.id, number)
                if not row or row['reverted_at']:
                    raise ValueError('Ocorrência inexistente ou já revertida.')
                restored = False
                if row['applied_until'] and row['applied_until'] > discord.utils.utcnow():
                    try:
                        target = await guild.fetch_member(row['user_id'])
                    except discord.NotFound:
                        target = None
                    current = target.timed_out_until if target else None
                    # Discord timestamps have millisecond precision. Preserve independent moderation.
                    if current and abs((current - row['applied_until']).total_seconds()) < .01:
                        previous = row['previous_until']
                        if previous and await connection.fetchval('SELECT EXISTS (SELECT 1 FROM automod_incidents '
                            'WHERE guild_id=$1 AND user_id=$2 AND reverted_at IS NOT NULL AND '
                            "abs(extract(epoch FROM (applied_until-$3::timestamptz))) < 0.01)",
                            guild.id, row['user_id'], previous):
                            previous = None
                        await target.timeout(previous if previous and previous > discord.utils.utcnow() else None,
                            reason=f'Legacy Security • reversão {number} por {actor_id}')
                        restored = True
                await connection.execute('UPDATE automod_incidents SET reverted_by=$2,reverted_at=now() WHERE id=$1', number, actor_id)
        return 'Infração anulada. Timeout restaurado.' if restored else 'Infração anulada. Não havia timeout correspondente para restaurar. Mensagens excluídas não podem ser recuperadas.'
