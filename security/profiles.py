import asyncio
import copy
import hashlib
import json
import logging
from collections import OrderedDict
from dataclasses import asdict
from time import monotonic

import discord

import config
import database
from automod.repository import AutomodRepository
from automod.rules import content_finding, normalize
from automod.service import CATEGORIES, SEVERITIES
from media_moderation.files import Media, download, image_frames, Unverifiable
from media_moderation.provider import OpenAIModeration
from media_moderation.repository import MediaRepository
from media_moderation.rules import Result
from media_moderation.service import child_suspected
from protection.common.log_channels import private_log_channel
from security.audit import embed
from security.policy import is_security_owner

log = logging.getLogger('legacianna.profile')
DEFAULTS = dict(enabled=False, observe=True, images_enabled=True, rename=True, notify=True,
    log_channel_id=None, replacement='Membro', users=[], roles=[], staff_roles=[])
FIELDS = dict(name='Nome de usuário', global_name='Nome de exibição', nick='Apelido',
    avatar='Avatar', guild_avatar='Avatar do servidor', banner='Banner', guild_banner='Banner do servidor')
ACTIONS = dict(observed='Somente registro', review='Revisão administrativa', renamed='Apelido alterado',
    rename_failed='Falha ao alterar apelido', rename_blocked='Permissão ou hierarquia insuficiente',
    member_unavailable='Membro indisponível; revisão necessária', superseded='Perfil alterado durante a análise; medida cancelada',
    pending='Medida pendente')


def validate(changes):
    if not isinstance(changes, dict) or changes.keys() - DEFAULTS.keys():
        raise ValueError('Opções desconhecidas.')
    for key, value in changes.items():
        if key in ('users', 'roles', 'staff_roles'):
            valid = isinstance(value, list) and len(value) <= 100 and all(type(x) is int and 0 < x < 2**63 for x in value)
        elif key == 'log_channel_id':
            valid = value is None or type(value) is int and 0 < value < 2**63
        elif key == 'replacement':
            valid = isinstance(value, str) and 1 <= len(value.strip()) <= 24 and '@' not in value and not any(ord(x) < 32 for x in value)
        else:
            valid = type(value) is bool
        if not valid:
            raise ValueError(f'Valor inválido: {key}.')
    return changes


def excluded(member, settings):
    return member.bot or member.id in settings['users'] or any(role.id in settings['roles'] for role in member.roles)


def identity(value):
    return ''.join(char for char in normalize(value or '') if char.isalnum())


def impersonates(member, staff_roles):
    guild = member.guild
    references = [candidate for candidate in guild.members if not candidate.bot and
        (is_security_owner(guild, candidate.id) or candidate.guild_permissions.administrator or
         any(role.id in staff_roles for role in candidate.roles))]
    if any(candidate.id == member.id for candidate in references):
        return set()
    names = {identity(value) for candidate in references for value in
        (candidate.name, candidate.global_name, candidate.nick) if value}
    names.discard('')
    return {field for field in ('name', 'global_name', 'nick') if identity(getattr(member, field, None)) in names}


class ProfileRepository:
    def __init__(self):
        self.cache = OrderedDict()

    async def verify(self):
        return bool(await database.pool.fetchval("SELECT to_regclass('public.profile_settings') IS NOT NULL "
            "AND to_regclass('public.profile_incidents') IS NOT NULL AND to_regclass('public.automod_settings') IS NOT NULL "
            "AND to_regclass('public.media_cache') IS NOT NULL AND to_regclass('public.media_usage') IS NOT NULL"))

    async def settings(self, guild_id):
        cached = self.cache.get(guild_id)
        if cached and monotonic() - cached[0] < 30:
            return copy.deepcopy(cached[1])
        raw = await database.pool.fetchval('SELECT settings FROM profile_settings WHERE guild_id=$1', guild_id)
        settings = copy.deepcopy(DEFAULTS)
        if raw:
            settings.update(validate(json.loads(raw) if isinstance(raw, str) else dict(raw)))
        self.cache[guild_id] = (monotonic(), settings)
        self.cache.move_to_end(guild_id)
        while len(self.cache) > 1000:
            self.cache.popitem(last=False)
        return copy.deepcopy(settings)

    async def update(self, guild_id, changes):
        validate(changes)
        await database.pool.execute('INSERT INTO profile_settings(guild_id,settings) VALUES($1,$2::jsonb) '
            'ON CONFLICT(guild_id) DO UPDATE SET settings=profile_settings.settings || EXCLUDED.settings,updated_at=now()',
            guild_id, json.dumps(changes))
        self.cache.pop(guild_id, None)

    async def claim(self, member, field, fingerprint, result, observed):
        async with database.pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute('SELECT pg_advisory_xact_lock($1)', member.id)
                return await connection.fetchval('INSERT INTO profile_incidents(guild_id,user_id,field,fingerprint,classification,observed) '
                    'SELECT $1,$2,$3,$4,$5::jsonb,$6 WHERE NOT EXISTS(SELECT 1 FROM profile_incidents '
                    'WHERE guild_id=$1 AND user_id=$2 AND field=$3 AND fingerprint=$4 AND observed=$6 '
                    "AND NOT (field='nick' AND action='renamed') "
                    "AND created_at>now()-interval '1 hour') RETURNING id", member.guild.id, member.id, field,
                    fingerprint, json.dumps(asdict(result)), observed)

    async def finish(self, number, action, notified, observed):
        await database.pool.execute('UPDATE profile_incidents SET action=$2,notified=$3,observed=$4 WHERE id=$1',
            number, action, notified, observed)

    async def history(self, guild_id, user_id):
        return await database.pool.fetch('SELECT * FROM profile_incidents WHERE guild_id=$1 AND user_id=$2 ORDER BY id DESC LIMIT 10', guild_id, user_id)


class ProfileService:
    def __init__(self, bot, repository):
        self.bot, self.repo = bot, repository
        self.text_repo = AutomodRepository()
        self.media_repo = MediaRepository()
        self.provider = OpenAIModeration(self.media_repo)
        self.lock = asyncio.Lock()
        self.checked = OrderedDict()
        self.banners = OrderedDict()

    async def text_settings(self, guild_id):
        automod = self.bot.get_cog('Automod')
        repository = automod.repo if automod is not None and automod.ready else self.text_repo
        return await repository.settings(guild_id)

    async def images(self, member, manual):
        assets = {field: getattr(member, field, None) for field in ('avatar', 'guild_avatar', 'guild_banner')}
        key = member.id
        cached = self.banners.get(key)
        if manual or cached is None or monotonic() - cached[0] >= 600:
            try:
                user = await self.bot.fetch_user(member.id)
                banner = user.banner
                self.banners[key] = (monotonic(), banner)
                self.banners.move_to_end(key)
                while len(self.banners) > 1000:
                    self.banners.popitem(last=False)
            except discord.HTTPException:
                return assets, 'Banner global indisponível; consulta oficial não concluída.'
        else:
            banner = cached[1]
        assets['banner'] = banner
        return assets, None

    async def visual(self, asset, guild_id, settings):
        media_cog = self.bot.get_cog('Media')
        provider = media_cog.service.provider if media_cog and media_cog.ready else self.provider
        data = await download(Media(str(asset), 'profile', 'image'), settings)
        frames, _ = await asyncio.to_thread(image_frames, data, settings)
        digest = hashlib.sha256(data).hexdigest()
        policy = json.dumps({key: settings[key] for key in ('threshold', 'blocked_categories', 'frames', 'max_pixels', 'max_seconds')}, sort_keys=True)
        version = 'profile-v1:' + provider.version + ':' + hashlib.sha256(policy.encode()).hexdigest()[:16]
        cached = await self.media_repo.cached(guild_id, digest, version)
        if cached:
            return cached
        results = [await provider.classify(frame, guild_id, settings) for frame in frames]
        result = max(results, key=lambda item: (item.category not in {'partial', 'unverified'}, not item.review,
            item.category == 'unverified', item.score or 0))
        await self.media_repo.store(guild_id, digest, version, result, settings['cache_days'])
        return result

    async def scan(self, member, *, manual=False):
        async with self.lock:
            settings = await self.repo.settings(member.guild.id)
            if not settings['enabled']:
                return 'Moderação de perfis desativada. Configure /profile config.'
            if excluded(member, settings):
                return 'Usuário dispensado pela configuração de exceções.'
            text_settings = await self.text_settings(member.guild.id)
            if content_finding(settings['replacement'], text_settings) or child_suspected(settings['replacement']):
                return 'Apelido de substituição bloqueado pelos filtros; ajuste /profile config.'
            suspects = impersonates(member, settings['staff_roles'])
            names = {field: getattr(member, field, None) or '' for field in ('name', 'global_name', 'nick')}
            child_signal = any(child_suspected(value) for value in names.values())
            assets, warning = await self.images(member, manual) if settings['images_enabled'] and not child_signal else ({}, None)
            signature = hashlib.sha256(json.dumps([settings, text_settings, names, sorted(suspects),
                {field: str(asset) for field, asset in assets.items()}], sort_keys=True).encode()).hexdigest()
            cache_key = (member.guild.id, member.id)
            cached = self.checked.get(cache_key)
            if not manual and cached and cached[1] == signature and monotonic() - cached[0] < 300:
                return 'Perfil já verificado recentemente.'
            findings = []
            for field, value in names.items():
                finding = content_finding(value, text_settings)
                if finding:
                    findings.append((field, Result(finding.category, finding.severity, reason=finding.reason,
                        review=finding.source == 'review', model='profile-rules-v1')))
                elif field in suspects:
                    findings.append((field, Result('impersonation', reason='Nome coincide com identidade da administração; verificar possível imitação')))
            if child_signal and not any(result.category == 'child_safety' for _, result in findings):
                findings.append(('name', Result('child_safety', 'critical', reason='Sinal de proteção de menores; análise visual genérica suspensa')))
            media_settings = await self.media_repo.settings(member.guild.id) if assets else None
            if media_settings is not None and (not media_settings['ai_enabled'] or not config.OPENAI_API_KEY):
                warning = 'Análise visual indisponível; configure a chave e ai_enabled do módulo 03.'
                assets = {}
            complete = warning is None
            for field, asset in assets.items():
                if not asset:
                    continue
                try:
                    result = await self.visual(asset, member.guild.id, media_settings)
                except (Unverifiable, discord.HTTPException, OSError, TimeoutError):
                    result = Result(reason='Imagem de perfil não verificável; revisão necessária')
                if result.category != 'partial':
                    findings.append((field, result))
                if result.category == 'unverified':
                    complete = False
            if complete:
                self.checked[cache_key] = (monotonic(), signature)
                self.checked.move_to_end(cache_key)
                while len(self.checked) > 1000:
                    self.checked.popitem(last=False)
            notified = False
            reports = []
            for field, result in findings:
                value = names[field] if field in names else str(assets.get(field))
                fingerprint = hashlib.sha256(json.dumps([settings, text_settings, field, value, asdict(result)], sort_keys=True).encode()).hexdigest()
                observed = settings['observe'] or is_security_owner(member.guild, member.id)
                number = await self.repo.claim(member, field, fingerprint, result, observed)
                if number is None:
                    continue
                current = await self.repo.settings(member.guild.id)
                try:
                    target = await member.guild.fetch_member(member.id)
                except discord.HTTPException:
                    await self.repo.finish(number, 'member_unavailable', False, observed)
                    reports.append((number, field, result, 'member_unavailable', False))
                    continue
                observed = observed or not current['enabled'] or current['observe'] or excluded(target, current) or is_security_owner(member.guild, target.id)
                stale = field in names and names[field] != (getattr(target, field, None) or '')
                if field in assets:
                    if field == 'banner':
                        try:
                            fresh_user = await self.bot.fetch_user(member.id)
                            stale = str(fresh_user.banner) != str(assets[field])
                        except discord.HTTPException:
                            stale = True
                    else:
                        stale = str(getattr(target, field, None)) != str(assets[field])
                if stale:
                    await self.repo.finish(number, 'superseded', False, observed)
                    reports.append((number, field, result, 'superseded', False))
                    continue
                action = 'observed' if observed else 'review'
                if not observed:
                    displayed = 'nick' if target.nick else 'global_name' if target.global_name else 'name'
                    if (field == displayed and names[field] == getattr(target, field, None) and not result.review and
                            current['rename'] and field in names and result.category != 'child_safety'):
                        if (member.guild.me.guild_permissions.manage_nicknames and target.id != member.guild.owner_id and
                                target.top_role < member.guild.me.top_role):
                            try:
                                await target.edit(nick=f'{current["replacement"]} {str(target.id)[-6:]}'[:32],
                                    reason=f'Legacy Security • perfil #{number}')
                                action = 'renamed'
                                self.checked.pop(cache_key, None)
                            except discord.HTTPException:
                                action = 'rename_failed'
                        else:
                            action = 'rename_blocked'
                    if current['notify'] and not notified and result.category != 'unverified':
                        try:
                            await target.send('Legacy Security • seu perfil precisa de revisão. Confira seu nome, apelido e imagens '
                                f'e procure a moderação do servidor. Ocorrência #{number}.', allowed_mentions=discord.AllowedMentions.none())
                            notified = True
                        except discord.HTTPException:
                            pass
                await self.repo.finish(number, action, notified, observed)
                reports.append((number, field, result, action, notified))
            if reports:
                primary = max(reports, key=lambda row: {'light': 0, 'severe': 1, 'critical': 2}[row[2].severity])
                await self.send_log(member, current, *primary, related=[row for row in reports if row is not primary])
            summary = 'Casos encaminhados conforme o modo configurado.' if findings else 'Sem alerta nos filtros consultados; isso não comprova segurança integral.'
            return f'Verificação concluída: {len(findings)} achado(s). ' + (warning or summary)

    async def send_log(self, member, settings, number, field, result, action, notified, *, related=None):
        channel = member.guild.get_channel(settings['log_channel_id']) if settings['log_channel_id'] else None
        if not private_log_channel(member.guild, channel):
            log.warning('profile_log_unavailable guild=%s incident=%s', member.guild.id, number)
            return
        fields = [
                ('Ocorrência', str(number), True), ('Usuário', f'<@{member.id}> • `{member.id}`', False),
                ('Campo', FIELDS[field], True), ('Categoria', CATEGORIES.get(result.category, 'Possível imitação da administração'), True),
                ('Gravidade', SEVERITIES[result.severity], True),
                ('Pontuação', str(result.score) if result.score is not None else 'Indisponível', True),
                ('Medida', ACTIONS[action], False), ('Usuário notificado', 'Sim' if notified else 'Não', True),
                ('Modelo', result.model[:100], True)]
        if related:
            rows = [(number, field, result, action, notified), *related]
            fields.append(('Resultados da análise', '\n'.join(
                f'#{item_id} • {FIELDS[item_field]} • {CATEGORIES.get(item_result.category, "Possível imitação")} • {ACTIONS[item_action]}'
                for item_id, item_field, item_result, item_action, _ in rows), False))
        try:
            await channel.send(embed=embed('Perfis • análise do usuário' if related else 'Perfis • ocorrência',
                'Os campos sinalizados foram agrupados nesta análise.' if related else result.reason,
                critical=result.severity == 'critical', fields=fields), allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException:
            log.warning('profile_log_failed guild=%s incident=%s', member.guild.id, number)
