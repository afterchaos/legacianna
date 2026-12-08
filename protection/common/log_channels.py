"""Category-based delivery; the existing module channel remains the fallback."""
import json
import logging
import unicodedata
from collections import OrderedDict
from time import monotonic

import discord
import database
from security.policy import SecurityError

log = logging.getLogger('legacianna.protection.logs')
CATEGORIES = {
    'antinuke': 'Proteção administrativa',
    'mensagens': 'Mensagens e filtros',
    'punicoes': 'Punições e retirada de poderes',
    'cargos': 'Cargos e administração',
    'antiraid': 'Alertas de raid e lockdown',
    'quarentena': 'Quarentena e liberações',
    'recuperacao': 'Backups, restauração e reset',
    'sistema': 'Configuração, falhas e filas',
}
RELATED_CATEGORIES = {
    'antinuke': ('cargos', 'punicoes', 'sistema'),
    'punicoes': ('cargos', 'antinuke', 'sistema'),
}


def private_log_channel(guild, channel):
    if not isinstance(channel, discord.TextChannel) or channel.guild.id != guild.id:
        return False
    permissions = channel.permissions_for(guild.me)
    return (not channel.permissions_for(guild.default_role).view_channel and
            permissions.view_channel and permissions.send_messages and permissions.embed_links)


def validate_routes(value):
    if not isinstance(value, dict) or set(value) - set(CATEGORIES):
        raise SecurityError('Categorias de registros inválidas.')
    if any(type(number) is not int or not 0 < number < 2**63 for number in value.values()):
        raise SecurityError('Escolha canais válidos ou use o canal geral.')
    return dict(value)


def category_for(title):
    text = ''.join(char for char in unicodedata.normalize('NFKD', title.lower()) if not unicodedata.combining(char))
    if any(word in text for word in ('reconstr', 'recuperacao', 'template', 'backup', 'restauracao')):
        return 'recuperacao'
    if 'antinuke' in text or 'protecao administrativa' in text:
        return 'sistema' if any(word in text for word in ('configuracao', 'autorizacao', 'confianca', 'revisao necessaria', 'falha', 'fila')) else 'antinuke'
    if any(word in text for word in ('quarentena', 'liberacao', 'cargos de poder nao devolvidos', 'alteracoes preservadas')):
        return 'quarentena'
    if any(word in text for word in ('falha', 'saturad', 'fila', 'revisao necessaria', 'configuracao')):
        return 'sistema'
    if 'resultado da contencao' in text:
        return 'punicoes'
    if 'automod' in text:
        return 'mensagens'
    if 'antiraid' in text or 'lockdown' in text:
        return 'antiraid'
    return 'cargos'


def cache_for(bot):
    cache = getattr(bot, 'protection_log_routes', None)
    if cache is None:
        cache = bot.protection_log_routes = OrderedDict()
    return cache


def remember_routes(bot, guild_id, routes):
    cache = cache_for(bot)
    cache[guild_id] = (monotonic(), dict(routes))
    cache.move_to_end(guild_id)
    while len(cache) > 512:
        cache.popitem(last=False)


async def routes_for(bot, guild_id):
    cached = cache_for(bot).get(guild_id)
    if cached and monotonic() - cached[0] < 60:
        routes = cached[1]
    elif database.pool is None:
        routes = cached[1] if cached else {}
    else:
        try:
            raw = await database.pool.fetchval('SELECT log_channels FROM security_settings WHERE guild_id=$1', guild_id)
            routes = validate_routes(json.loads(raw) if isinstance(raw, str) else raw or {})
            remember_routes(bot, guild_id, routes)
        except Exception as error:
            log.warning('protection_log_routes_unavailable guild=%s type=%s', guild_id, type(error).__name__)
            routes = cached[1] if cached else {}
    return routes


async def destination(bot, guild_id, category, fallback):
    return (await destinations(bot, guild_id, category, fallback))[0]


async def destinations(bot, guild_id, category, fallback):
    routes = await routes_for(bot, guild_id)
    candidates, seen = [], set()
    for key in (category, *RELATED_CATEGORIES.get(category, ())):
        number = routes.get(key)
        if number and number not in seen:
            candidates.append((number, True))
            seen.add(number)
    # A module's old general channel may now be reserved for filters or another
    # category. Do not silently deliver unrelated security reports there.
    reserved = fallback in routes.values() and fallback not in seen
    if fallback not in seen and not reserved:
        candidates.append((fallback, False))
    return candidates or [(None, False)]
