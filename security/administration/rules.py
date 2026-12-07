from collections import defaultdict
from dataclasses import dataclass

import discord

from security.policy import SENSITIVE_MASK

LIMITS = {
    'channel_delete': (3, 10), 'role_delete': (3, 10), 'channel_create': (5, 10),
    'role_create': (5, 10), 'ban': (5, 15), 'kick': (5, 15), 'webhook_create': (3, 10),
    'webhook_delete': (3, 10), 'role_permissions': (3, 10), 'role_position': (3, 10),
    'channel_permissions': (3, 10), 'channel_update': (5, 10), 'role_update': (5, 10),
    'emoji_delete': (5, 15), 'sticker_delete': (5, 15), 'bot_add': (1, 10),
    'guild_update': (2, 10), 'guild_security': (2, 10), 'automod_rules': (1, 10),
    'dangerous_grant': (3, 10), 'member_role_update': (5, 15),
}
LABELS = dict(channel_delete='Excluir canais/categorias', role_delete='Excluir cargos', channel_create='Criar canais',
    role_create='Criar cargos', ban='Banir membros', kick='Expulsar membros', webhook_create='Criar webhooks',
    webhook_delete='Excluir webhooks', role_permissions='Permissões de cargos', role_position='Hierarquia de cargos',
    channel_permissions='Permissões de canais', channel_update='Editar canais', role_update='Editar cargos',
    emoji_delete='Excluir emojis', sticker_delete='Excluir figurinhas', bot_add='Adicionar bots',
    guild_update='Nome e ícone do servidor', guild_security='Segurança do servidor', automod_rules='Regras AutoMod do Discord',
    dangerous_grant='Conceder poderes perigosos', member_role_update='Alterar cargos de membros')
DEFAULTS = dict(enabled=False, observe=True, remove_powers=True, kick_bots=False, delete_webhooks=True,
    ban_attackers=False, lockdown=True, backup_enabled=False, backup_interval=21600, backup_retention=10,
    mixed_count=6, mixed_window=15, authorized_multiplier=4, limits={key: list(value) for key, value in LIMITS.items()})


def validate(settings):
    if not isinstance(settings, dict) or set(settings) - set(DEFAULTS):
        raise ValueError('Configuração AntiNuke desconhecida.')
    bounds = {'backup_interval': (900, 604800), 'backup_retention': (1, 50), 'mixed_count': (4, 100),
              'mixed_window': (5, 120), 'authorized_multiplier': (2, 10)}
    for key, value in settings.items():
        if key in bounds:
            low, high = bounds[key]
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f'{key}: use um inteiro de {low} a {high}.')
        elif key == 'limits':
            if not isinstance(value, dict) or set(value) - set(LIMITS):
                raise ValueError('Tipo de ação desconhecido.')
            for name, pair in value.items():
                if not isinstance(pair, (list, tuple)) or len(pair) != 2 or any(type(x) is not int for x in pair) or not 1 <= pair[0] <= 100 or not 1 <= pair[1] <= 120:
                    raise ValueError(f'Limite inválido para {name}; use [quantidade, segundos].')
        elif type(value) is not bool:
            raise ValueError('Use verdadeiro/falso para esta opção.')
    return settings


def changed_fields(entry):
    after = getattr(entry, 'after', None)
    return {key for key, _ in after} if hasattr(after, '__iter__') else set(getattr(after, '__dict__', {}))


def classify(entry):
    name = entry.action.name
    fields = changed_fields(entry)
    if name == 'role_update':
        return 'role_permissions' if 'permissions' in fields else 'role_position' if 'position' in fields else 'role_update'
    if name in {'overwrite_create', 'overwrite_update', 'overwrite_delete'}:
        return 'channel_permissions'
    if name == 'member_role_update':
        added = getattr(getattr(entry, 'after', None), 'roles', ())
        return 'dangerous_grant' if any(getattr(role, 'permissions', discord.Permissions.none()).value & SENSITIVE_MASK for role in added) else 'member_role_update'
    if name == 'guild_update':
        return 'guild_security' if fields & {'verification_level', 'explicit_content_filter', 'mfa_level', 'invites_disabled', 'default_notifications', 'rules_channel', 'public_updates_channel'} else 'guild_update'
    if name in {'automod_rule_create', 'automod_rule_update', 'automod_rule_delete'}:
        return 'automod_rules'
    return name if name in LIMITS else None


@dataclass(frozen=True)
class Detection:
    attack: bool
    count: int
    actions: tuple
    targets: tuple
    mixed: bool


def detect(events, settings, *, now, protected=False, authorized=False, maintenance=False):
    if maintenance:
        return Detection(False, len(events), (), (), False)
    groups = defaultdict(list)
    fresh = [row for row in events if row['action'] in LIMITS and not row.get('maintenance', False)
             and 0 <= (now-row['occurred_at']).total_seconds() <= 120]
    for row in fresh:
        groups[row['action']].append(row)
    attacks, count = [], 0
    for action, records in groups.items():
        limit, window = settings['limits'][action]
        records = [row for row in records if (now-row['occurred_at']).total_seconds() <= window]
        multiplier = settings['authorized_multiplier'] if records and all(row.get('authorized', authorized) for row in records) else 1
        limit = 1 if protected and not authorized and action in {'role_permissions', 'dangerous_grant'} else limit * multiplier
        quantity = len({(row['target_id'], row['audit_id']) if action.endswith(('permissions', 'position', 'update')) else row['target_id'] for row in records})
        if quantity >= limit:
            attacks.append(action)
        count = max(count, quantity)
    combined = [row for row in fresh if (now-row['occurred_at']).total_seconds() <= settings['mixed_window']]
    multiplier = settings['authorized_multiplier'] if combined and all(row.get('authorized', authorized) for row in combined) else 1
    mixed = len({row['audit_id'] for row in combined}) >= settings['mixed_count'] * multiplier and len({row['action'] for row in combined}) >= 2
    return Detection(bool(attacks) or mixed, count if not mixed else len(combined), tuple(sorted(attacks or {row['action'] for row in combined})),
                     tuple(sorted({row['target_id'] for row in fresh if row['target_id'] is not None}))[:100], mixed)
