from dataclasses import dataclass

import discord

from security.policy import SecurityError, is_security_owner


def exempt(guild, user_id, bot_id, *, source):
    # AntiRaid intentionally also contains a compromised configured Security owner.
    return user_id in {guild.owner_id, bot_id} or (
        source != 'antiraid' and is_security_owner(guild, user_id))


def position(role):
    return getattr(role, 'position', role)


@dataclass(frozen=True)
class PowerChange:
    resource: str
    original: int | bool
    applied: int | bool


def power_change(target, role, *, top, can_manage, mask):
    if role.is_default() or not can_manage or position(role) >= position(top):
        raise SecurityError('Cargo fora da hierarquia gerenciável pelo bot.')
    if role.managed:
        if not (getattr(target, 'bot', False) and getattr(getattr(role, 'tags', None), 'bot_id', None) == target.id):
            raise SecurityError('Cargo gerenciado não pertence exclusivamente ao bot atacante.')
        return PowerChange('attacker_permissions', role.permissions.value, role.permissions.value & ~mask)
    return PowerChange('attacker_role', True, False)


async def apply_power_change(target, role, change, *, reason):
    """Call only after the caller has committed its durable action intent."""
    if change.resource == 'attacker_permissions':
        return await role.edit(permissions=discord.Permissions(change.applied), reason=reason)
    await target.remove_roles(role, reason=reason, atomic=True)
    return role


def timeout_allowed(guild, target, me):
    return (target.id != guild.owner_id and not getattr(target, 'bot', False)
        and not target.guild_permissions.administrator and me is not None
        and me.guild_permissions.moderate_members and position(me.top_role) > position(target.top_role))


async def apply_timeout(guild, target, me, deadline, *, reason, before):
    current = target.timed_out_until
    if current and current >= deadline:
        return 'preserved'
    if not timeout_allowed(guild, target, me):
        return 'blocked'
    await before(current, deadline)
    await target.timeout(deadline, reason=reason)
    return 'applied'
