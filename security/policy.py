from __future__ import annotations

import discord
import config

SENSITIVE = ('administrator', 'manage_roles', 'manage_guild', 'manage_channels',
             'manage_webhooks', 'ban_members', 'kick_members', 'moderate_members',
             'mention_everyone')
SENSITIVE_MASK = sum(getattr(discord.Permissions(**{name: True}), 'value') for name in SENSITIVE)


class SecurityError(Exception):
    """Safe message that can be shown to a Discord user."""


def is_own_action(bot, actor_id: int | None) -> bool:
    """Ignore only a positively identified executor matching this bot."""
    return type(actor_id) is int and actor_id == getattr(getattr(bot, 'user', None), 'id', None)


def snowflake(value: int) -> int:
    if type(value) is not int or not 0 < value < 2**63:
        raise SecurityError('ID inválido.')
    return value


def is_security_owner(guild: discord.Guild, actor_id: int) -> bool:
    if type(actor_id) is not int or not 0 < actor_id < 2**63:
        return False
    return actor_id == guild.owner_id or any(
        type(value) is int and value == actor_id for value in config.SECURITY_OWNER_IDS
    )


def has_moderation_bypass(guild: discord.Guild, user_id: int | None) -> bool:
    from security.bypass import registry
    return registry.contains(getattr(guild, 'id', None), user_id)


def is_moderation_exempt(guild: discord.Guild, user_id: int | None) -> bool:
    return is_security_owner(guild, user_id) or has_moderation_bypass(guild, user_id)


def owner(guild: discord.Guild, actor_id: int) -> None:
    if not is_security_owner(guild, actor_id):
        raise SecurityError('Somente o dono do servidor ou um proprietário configurado do Security pode realizar esta operação.')


def hierarchy(guild: discord.Guild, actor: discord.Member, target: discord.Member,
              role: discord.Role, *, enforce_actor: bool = True) -> None:
    if actor.guild.id != guild.id or target.guild.id != guild.id or role.guild.id != guild.id:
        raise SecurityError('Os participantes e o cargo devem pertencer ao mesmo servidor.')
    if role.is_default() or role.managed:
        raise SecurityError('Não é permitido alterar cargos de integração ou @everyone.')
    if target.id == guild.owner_id:
        raise SecurityError('O proprietário do servidor não pode ser alterado pelo sistema.')
    me = guild.me
    if me is None or not me.guild_permissions.manage_roles or role >= me.top_role or target.top_role >= me.top_role:
        raise SecurityError('Permissão Gerenciar cargos ou hierarquia do bot insuficiente.')
    if enforce_actor and actor.id != guild.owner_id and (role >= actor.top_role or target.top_role >= actor.top_role):
        raise SecurityError('O cargo e o membro precisam estar abaixo da sua hierarquia.')


def sensitive(role: discord.Role) -> bool:
    return bool(role.permissions.value & SENSITIVE_MASK)


def may_restore(role: discord.Role) -> bool:
    # Channel overwrites are checked separately by the event handler.
    return not sensitive(role)
