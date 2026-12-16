import copy
import re
from datetime import timedelta

from protection.common.actions import position, timeout_allowed
from security.policy import SecurityError, is_security_owner, is_moderation_exempt

DEFAULTS = dict(log_channel_id=None, timeout_removal_channel_id=None, ban_roles=[], mute_roles=[], ban_users=[], mute_users=[],
    require_evidence=True, notify_dm=True)
LABELS = dict(ban='Banimento', unban='Desbanimento', timeout='Timeout', untimeout='Remoção de timeout')
STATUSES = dict(pending='Preparando aplicação', applied='Aplicado', preserved='Timeout maior preservado',
    failed='Não aplicado', uncertain='Resultado incerto; confira o Discord antes de repetir')


def validate(changes):
    if not isinstance(changes, dict) or changes.keys() - DEFAULTS.keys():
        raise SecurityError('Configuração de moderação desconhecida.')
    for key, value in changes.items():
        if key in {'require_evidence', 'notify_dm'}:
            valid = type(value) is bool
        elif key in {'log_channel_id', 'timeout_removal_channel_id'}:
            valid = value is None or type(value) is int and 0 < value < 2**63
        else:
            valid = isinstance(value, list) and len(value) <= 25 and all(type(item) is int and 0 < item < 2**63 for item in value)
        if not valid:
            raise SecurityError(f'Valor inválido para {key}.')
    return copy.deepcopy(changes)


def authorized(guild, actor, action, settings):
    if is_security_owner(guild, actor.id):
        return True
    kind = 'ban' if action in {'ban', 'unban'} else 'mute'
    return actor.id in settings[f'{kind}_users'] or any(role.id in settings[f'{kind}_roles'] for role in actor.roles)


def duration(value):
    if len(value) > 32:
        raise SecurityError('Duração inválida. O máximo é 28 dias.')
    match = re.fullmatch(r'\s*(\d+)\s*([mhd])\s*', value.lower())
    if not match:
        raise SecurityError('Use uma duração como 10m, 2h ou 7d (máximo de 28 dias).')
    minutes = int(match[1]) * {'m': 1, 'h': 60, 'd': 1440}[match[2]]
    if not 1 <= minutes <= 28 * 1440:
        raise SecurityError('O timeout deve durar de 1 minuto a 28 dias.')
    return timedelta(minutes=minutes)


def reason_text(reason):
    reason = reason.strip()
    if not 3 <= len(reason) <= 1000:
        raise SecurityError('Informe um motivo com 3 a 1.000 caracteres.')
    return reason


def target_allowed(guild, actor, target, me, action):
    if target.id in {actor.id, me.id} or is_moderation_exempt(guild, target.id):
        raise SecurityError('Você não pode punir a si mesmo, este bot ou um membro com isenção de moderação.')
    if position(me.top_role) <= position(target.top_role):
        raise SecurityError('O alvo precisa estar abaixo do cargo mais alto do bot.')
    if actor.id != guild.owner_id and position(actor.top_role) <= position(target.top_role):
        raise SecurityError('Você só pode moderar membros abaixo do seu cargo mais alto.')
    if action == 'ban' and not me.guild_permissions.ban_members:
        raise SecurityError('O bot precisa de Banir membros.')
    if action in {'timeout', 'untimeout'} and not timeout_allowed(guild, target, me):
        raise SecurityError('O timeout exige Moderar membros e não pode atingir bots ou administradores.')
