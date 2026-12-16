import asyncio
import hashlib
import json
import logging
import re
from dataclasses import replace

import aiohttp
import discord

import config
from automod.rules import Finding, DEFAULTS as TEXT_DEFAULTS, content_finding, link_targets, allowed_link, link_exempt, normalize
from automod.repository import AutomodRepository
from automod.service import AutomodService, ACTIONS, SEVERITIES
from media_moderation.files import collect, download, detect, extension, image_frames, Unverifiable
from media_moderation.provider import OpenAIModeration
from media_moderation.rules import Result, permitted, unverified, VISUAL_CATEGORIES
from media_moderation.worker_client import extract
from media_moderation.ocr import LocalOCR
from security.audit import embed
from security.policy import is_security_owner, is_moderation_exempt, has_moderation_bypass
from protection.common.log_channels import private_log_channel

log = logging.getLogger('legacianna.media')


def child_suspected(text):
    text = normalize(text)
    return bool(re.search(r'\b(?:csam|pedofil\w*|pornografia infantil)\b', text) or
        (re.search(r'\b(?:crianc\w*|menor\w*|infantil)\b', text) and re.search(r'\b(?:sex\w*|nude\w*|porn\w*)\b', text)))


class MediaService(AutomodService):
    def __init__(self, bot, repository, provider=None):
        super().__init__(bot, repository)
        self.provider = provider or OpenAIModeration(repository)
        self.text_repo = AutomodRepository()
        self.analysis_lock = asyncio.Lock()
        self.local_ocr = LocalOCR()

    def cache_version(self, settings, text_settings=None):
        policy = {key: settings[key] for key in ('threshold', 'blocked_categories', 'frames', 'max_pixels', 'max_seconds')}
        policy['worker'] = config.MEDIA_WORKER_URL
        policy['pipeline'] = 4
        policy['local_ocr'] = (config.MEDIA_LOCAL_OCR_ENABLED, config.MEDIA_OCR_LANG)
        policy['text_filters'] = {key: (text_settings or {}).get(key) for key in ('words', 'domains', 'invites')}
        return self.provider.version + ':' + hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()[:16]

    async def analyze_media(self, message, settings):
        items = collect(message)
        if not items:
            return None
        if len(items) > 20:
            return unverified('Quantidade de mídias excede o limite de análise'), 'file', None
        trust = await self.repo.trust(message.guild.id, message.author.id)
        # No media reaches a generic AI when metadata indicates a child-safety concern.
        context = getattr(message, 'content', '') + ' ' + ' '.join(item.filename for item in items)
        if child_suspected(context):
            return Result('child_safety', 'critical', reason='Sinal de proteção de menores; seguir procedimento seguro de denúncia'), 'file', None
        text_settings = await self.text_repo.settings(message.guild.id)
        findings = []
        for item in items:
            if not permitted(message, item.kind, settings, trust):
                findings.append((Result('media_permission', reason='Envio de mídia sem autorização', review=False), item.kind, None))
                continue
            suffix = extension(item.filename)
            if suffix in settings['blocked_extensions'] or (settings['allowed_extensions'] and suffix not in settings['allowed_extensions']):
                findings.append((Result('media_file', reason='Extensão de arquivo proibida', review=False), item.kind, None))
                continue
            try:
                data = await download(item, settings)
                real = detect(data)
                if real == 'dangerous':
                    findings.append((Result('media_file', reason='Assinatura de arquivo executável proibido', review=False), item.kind, None))
                    continue
                if real not in {'image', 'gif', 'video'}:
                    raise Unverifiable('Formato não verificável; arquivos compactados não são extraídos')
                if not permitted(message, real, settings, trust):
                    findings.append((Result('media_permission', reason='Formato real da mídia sem autorização', review=False), real, None))
                    continue
                if real in {'image', 'gif'}:
                    frames, sampled = await asyncio.to_thread(image_frames, data, settings)
                else:
                    frames, sampled = [], True
                digest = hashlib.sha256(data).hexdigest()
                version = self.cache_version(settings, text_settings)
                cached = await self.repo.cached(message.guild.id, digest, version)
                if cached:
                    findings.append((cached, real, digest))
                    continue
                text, qr, worker_complete, ocr_complete = '', [], False, False
                ocr_failure = None
                if config.MEDIA_WORKER_URL:
                    frames, text, qr, suspect = await extract(data, settings)
                    worker_complete = ocr_complete = True
                elif real in {'image', 'gif'} and config.MEDIA_LOCAL_OCR_ENABLED:
                    suspect = False
                    try:
                        text = await self.local_ocr.extract(frames)
                        ocr_complete = True
                    except Unverifiable as error:
                        ocr_failure = str(error)
                else:
                    suspect = False
                if ocr_complete:
                    if suspect or child_suspected(text + ' ' + ' '.join(qr)):
                        # Do not cache this classification or retain the extracted content.
                        return Result('child_safety', 'critical', reason='Sinal de proteção de menores; seguir procedimento seguro de denúncia'), real, None
                if real == 'video' and not frames:
                    raise Unverifiable('Vídeo exige worker externo de análise')
                extracted = content_finding(text, {**TEXT_DEFAULTS, **text_settings})
                if extracted and (extracted.category not in VISUAL_CATEGORIES or extracted.category in settings['blocked_categories']):
                    result = Result(extracted.category, extracted.severity, reason=extracted.reason,
                        review=extracted.source == 'review', model='ocr-local-rules-v2')
                    findings.append((result, real, digest))
                    continue
                targets = link_targets(text + '\n' + '\n'.join(qr))
                if not link_exempt(message, text_settings) and any(not allowed_link(host, path, text_settings) for host, path in targets):
                    findings.append((Result('links', reason='Destino não autorizado encontrado por OCR ou QR; endereço ocultado', review=False), real, digest))
                    continue
                results = []
                for frame in frames:
                    result = await self.provider.classify(frame, message.guild.id, settings)
                    results.append(result)
                    if not result.review:
                        break
                result = max(results, key=lambda x: (not x.review, x.category not in {'partial', 'unverified'},
                    x.category == 'unverified', x.score or 0)) if results else unverified('Nenhum quadro verificável')
                if result.category == 'partial':
                    if ocr_failure:
                        result = unverified(ocr_failure)
                    else:
                        result = replace(result, reason=('Amostragem sem alerta; não comprova segurança integral' if sampled else
                            'Categorias consultadas sem alerta; demais categorias exigem revisão') +
                            ('; OCR indisponível' if not ocr_complete else '') +
                            ('; QR indisponível' if not worker_complete else ''))
                await self.repo.store(message.guild.id, digest, version, result, settings['cache_days'])
                findings.append((result, real, digest))
            except (Unverifiable, aiohttp.ClientError, TimeoutError, OSError):
                findings.append((unverified('Mídia não verificável ou limites excedidos; revisão necessária'), item.kind, None))
        return max(findings, key=lambda x: (x[0].category == 'child_safety', not x[0].review,
            x[0].category not in {'partial', 'unverified'}, x[0].category == 'unverified', x[0].score or 0)) if findings else None

    async def process(self, message, *, edited=False):
        if has_moderation_bypass(message.guild, message.author.id):
            return
        async with self.analysis_lock:
            settings = await self.repo.settings(message.guild.id)
            if not settings['enabled']:
                return
            outcome = await self.analyze_media(message, settings)
            if outcome is None:
                return
            result, kind, digest = outcome
            # OCR/QR destinations in authorized media require human review.
            if result.category == 'links':
                result = replace(result, review=True)
            if not result.review and hasattr(self.bot, 'dispatch'):
                self.bot.dispatch('xp_message_rejected', message.guild.id, message.id)
            if result.category == 'partial':
                return
            review_only = result.review
            if result.category in {'unverified', 'child_safety'} and settings['unverified'] == 'delete':
                review_only = False
            finding = Finding(result.category, result.severity, result.reason, 'review' if review_only else 'ai' if result.score is not None else 'rules')
            claim_settings = {**settings, 'observe': settings['observe'] or review_only or is_moderation_exempt(message.guild, message.author.id)}
            claim = await self.repo.claim_media(message, finding, claim_settings, result, kind, digest)
            if claim is None:
                return
            number, count = claim
            # Retain metadata only for logs; do not retain media or OCR in action jobs.
            self.log_details = (number, result, kind, digest)
            if is_moderation_exempt(message.guild, message.author.id):
                await self.repo.mark_observed(number)
                await self.repo.finish(number, 'observed', False)
                await self.send_log(message, settings, finding, number, 'observed', False)
                return
            await self.finish_action((message, claim_settings, finding, number, count, None))

    async def finish_action(self, job):
        if has_moderation_bypass(job[0].guild, job[0].author.id):
            return
        # A deletion for unverified media must never escalate into a timeout.
        message, settings, finding, number, count, deletion = job
        if finding.category in {'unverified', 'child_safety'} and finding.source != 'review':
            current = await self.repo.settings(message.guild.id)
            if not current['enabled'] or current['observe'] or current['unverified'] != 'delete':
                finding = replace(finding, source='review')
            else:
                deleted = False
                try:
                    await message.delete()
                    deleted = True
                except discord.NotFound:
                    deleted = True
                except discord.HTTPException:
                    pass
                await self.repo.finish(number, 'deleted', deleted)
                await self.send_log(message, current, finding, number, 'deleted', deleted)
                return
        await super().finish_action((message, settings, finding, number, count, deletion))

    async def _log_channel(self, message, settings, category):
        channel_id = settings.get('log_channel_id')
        channel = message.guild.get_channel(channel_id) if channel_id else None
        return channel if private_log_channel(message.guild, channel) else None

    async def send_log(self, message, settings, finding, number, action, deleted, *, containment=None):
        _, result, kind, digest = self.log_details
        name = discord.utils.escape_markdown(discord.utils.escape_mentions(str(message.author)))[:120]
        message_reference = str(message.id)
        if not deleted and result.category != 'child_safety':
            jump_url = f'https://discord.com/channels/{message.guild.id}/{message.channel.id}/{message.id}'
            message_reference += f'\n[Ir para a mensagem]({jump_url})'
        card = embed('Mídias • revisão prioritária' if result.severity == 'critical' else 'Mídias • ocorrência',
            result.reason, critical=result.severity == 'critical', fields=[
                ('Ocorrência', str(number), True), ('Enviado por', f'<@{message.author.id}> • {name}\nID: `{message.author.id}`', False),
                ('Canal', f'<#{message.channel.id}>\nID: `{message.channel.id}`', True),
                ('Mensagem', message_reference, True), ('Tipo / categoria', f'{kind} / {result.category}', True),
                ('Gravidade', SEVERITIES[result.severity], True), ('Pontuação', str(result.score) if result.score is not None else 'Indisponível', True),
                ('Medida', ACTIONS[action], True), ('Exclusão concluída', 'Sim' if deleted else 'Não', True),
                ('Revisão necessária', 'Sim' if result.review else 'Permitida pelo histórico', True),
                ('Modelo', result.model[:100], True), ('Hash SHA-256', digest or 'Não retido', False),
                ('Data', discord.utils.format_dt(discord.utils.utcnow()), True)])
        await self._send_log_category(message, settings, number, 'mensagens', card)
