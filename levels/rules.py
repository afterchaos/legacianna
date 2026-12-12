import copy
import hashlib
import math
import string
import unicodedata


DEFAULTS = dict(enabled=False, message_min=15, message_max=25, cooldown=60,
    voice_xp=10, ignored_channels=[], ignored_categories=[], ignored_roles=[],
    multipliers={}, rewards={}, notification_channel_id=None,
    level_message='Parabéns, {member}! Você alcançou o nível **{level}**! 🎉',
    curve_base=100, curve_linear=50, curve_quadratic=5)
LIMITS = dict(message_min=(0, 10000), message_max=(0, 10000), cooldown=(60, 86400),
    voice_xp=(0, 10000), curve_base=(1, 100000), curve_linear=(0, 100000),
    curve_quadratic=(0, 100000))


def threshold(level, settings):
    return (settings['curve_base'] * level + settings['curve_linear'] * level * (level - 1) // 2 +
        settings['curve_quadratic'] * level * (level - 1) * (2 * level - 1) // 6)


def progression(total, settings):
    low, high = 0, 1
    while threshold(high, settings) <= total:
        high *= 2
    while low + 1 < high:
        middle = (low + high) // 2
        if threshold(middle, settings) <= total:
            low = middle
        else:
            high = middle
    start, end = threshold(low, settings), threshold(low + 1, settings)
    return low, total - start, end - start


def fingerprint(text):
    text = ' '.join(unicodedata.normalize('NFKC', text).casefold().split())
    return hashlib.sha256(text.encode()).hexdigest() if text else None


def eligible(member, channel, settings):
    return bool(settings['enabled'] and not member.bot and not member.is_timed_out() and
        channel.id not in settings['ignored_channels'] and
        getattr(channel, 'parent_id', None) not in settings['ignored_channels'] and
        getattr(channel, 'category_id', None) not in settings['ignored_categories'] and
        not any(role.id in settings['ignored_roles'] for role in member.roles))


def multiplier(member, settings):
    return max([settings['multipliers'][str(role.id)] for role in member.roles
        if str(role.id) in settings['multipliers']], default=1.0)


def validate(changes):
    if not isinstance(changes, dict) or changes.keys() - DEFAULTS.keys():
        raise ValueError('Configuração de XP desconhecida.')
    for key, value in changes.items():
        valid = False
        if key in LIMITS:
            low, high = LIMITS[key]
            valid = type(value) is int and low <= value <= high
        elif key == 'enabled':
            valid = type(value) is bool
        elif key.startswith('ignored_'):
            valid = isinstance(value, list) and len(value) <= 100 and all(
                type(item) is int and 0 < item < 2**63 for item in value)
        elif key == 'notification_channel_id':
            valid = value is None or type(value) is int and 0 < value < 2**63
        elif key in {'multipliers', 'rewards'}:
            valid = isinstance(value, dict) and len(value) <= 100
            if valid:
                for number, item in value.items():
                    if not isinstance(number, str) or not number.isascii() or not number.isdigit():
                        valid = False
                        break
                    if key == 'multipliers':
                        valid = 0 < int(number) < 2**63 and type(item) in (int, float) and math.isfinite(item) and 0 < item <= 10
                    else:
                        valid = 0 < int(number) <= 1000000 and type(item) is int and 0 < item < 2**63
                    if not valid:
                        break
        elif key == 'level_message':
            valid = isinstance(value, str) and 0 < len(value) <= 1000
            if valid:
                try:
                    valid = all(field is None or field in {'member', 'level', 'guild'} and not spec and not conversion
                        for _, field, spec, conversion in string.Formatter().parse(value))
                except (ValueError, KeyError, IndexError, AttributeError):
                    valid = False
        if not valid:
            raise ValueError(f'Valor inválido para {key}.')
    return copy.deepcopy(changes)


def merge_settings(current, changes):
    settings = {**current, **validate(changes)}
    if settings['message_min'] > settings['message_max']:
        raise ValueError('O XP mínimo não pode exceder o máximo.')
    return settings
