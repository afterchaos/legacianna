import copy
from dataclasses import dataclass

KINDS = {'image', 'gif', 'video', 'file', 'sticker', 'embed'}
VISUAL_CATEGORIES = {'sexual', 'gore', 'self_harm', 'discrimination', 'harassment', 'privacy', 'fraud', 'animal_abuse'}
PERMISSION = dict(users=[], roles=[], channels=[], categories=[], trust_level=0, allow=True)
DEFAULTS = dict(enabled=False, observe=True, ai_enabled=False, log_channel_id=None,
    max_bytes=8 * 1024 * 1024, max_pixels=12000000, max_seconds=60, frames=6,
    daily_limit=500, requests_per_minute=20, cache_days=7, threshold=0.98,
    unverified='review', second_minutes=5, third_minutes=30, severe_minutes=30,
    history_days=30, blocked_categories=sorted(VISUAL_CATEGORIES),
    blocked_extensions=['exe', 'bat', 'cmd', 'scr', 'msi', 'ps1', 'vbs', 'dll', 'js', 'jar'],
    allowed_extensions=[], domains=[], permissions={kind: copy.deepcopy(PERMISSION) for kind in KINDS})
LIMITS = dict(max_bytes=(1024, 20 * 1024 * 1024), max_pixels=(1024, 16000000),
    max_seconds=(1, 120), frames=(2, 12), daily_limit=(1, 10000), requests_per_minute=(1, 60),
    cache_days=(1, 30), second_minutes=(0, 40320), third_minutes=(0, 40320),
    severe_minutes=(0, 40320), history_days=(1, 365))


def ids(value):
    return isinstance(value, list) and len(value) <= 100 and all(type(x) is int and 0 < x < 2**63 for x in value)


def validate(changes):
    if not isinstance(changes, dict) or changes.keys() - DEFAULTS.keys():
        raise ValueError('Opções desconhecidas.')
    for key, value in changes.items():
        valid = False
        if key in ('enabled', 'observe', 'ai_enabled'):
            valid = type(value) is bool
        elif key == 'log_channel_id':
            valid = value is None or (type(value) is int and 0 < value < 2**63)
        elif key in LIMITS:
            valid = type(value) is int and LIMITS[key][0] <= value <= LIMITS[key][1]
        elif key == 'threshold':
            valid = type(value) in (float, int) and .90 <= value <= 1
        elif key == 'unverified':
            valid = value in ('review', 'delete')
        elif key == 'blocked_categories':
            valid = isinstance(value, list) and all(x in VISUAL_CATEGORIES for x in value)
        elif key in ('blocked_extensions', 'allowed_extensions', 'domains'):
            import re
            pattern = r'[a-z0-9.-]{1,253}' if key == 'domains' else r'[a-z0-9]{1,12}'
            valid = isinstance(value, list) and len(value) <= 100 and all(
                isinstance(x, str) and re.fullmatch(pattern, x) for x in value)
        elif key == 'permissions':
            valid = isinstance(value, dict) and not value.keys() - KINDS
            if valid:
                for rule in value.values():
                    if not isinstance(rule, dict) or set(rule) != set(PERMISSION):
                        valid = False
                        break
                    valid &= (all(ids(rule[x]) for x in ('users', 'roles', 'channels', 'categories')) and
                        type(rule['allow']) is bool and type(rule['trust_level']) is int and 0 <= rule['trust_level'] <= 3)
        if not valid:
            raise ValueError(f'Valor inválido: {key}.')
    return changes


def permitted(message, kind, settings, trust=0):
    rule = settings['permissions'][kind]
    selected = (message.author.id in rule['users'] or message.channel.id in rule['channels'] or
        getattr(message.channel, 'category_id', None) in rule['categories'] or
        any(role.id in rule['roles'] for role in getattr(message.author, 'roles', ())) or
        (rule['trust_level'] > 0 and trust >= rule['trust_level']))
    return selected if rule['allow'] else not selected


@dataclass(frozen=True)
class Result:
    category: str = 'unverified'
    severity: str = 'light'
    score: float | None = None
    reason: str = 'Análise incompleta; revisão administrativa necessária'
    review: bool = True
    model: str = 'local-v1'


def unverified(reason):
    return Result(reason=reason)
