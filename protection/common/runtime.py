def cleaner_for(bot):
    runtime = getattr(bot, 'protection_runtime', None)
    if runtime is not None:
        return runtime.cleaner
    # Compatibility for standalone cogs and existing integrations.
    cog = bot.get_cog('Automod') if hasattr(bot, 'get_cog') else None
    return getattr(cog, 'cleaner', None) if cog else None


def accepts_automod(message):
    return bool(message.guild and not getattr(message.author, 'bot', False) and not getattr(message, 'webhook_id', None))


async def structural_owner(bot, guild_id):
    nuke = bot.get_cog('AntiNuke') if hasattr(bot, 'get_cog') else None
    if nuke is not None and nuke.ready:
        settings = await nuke.repo.settings(guild_id)
        if settings['enabled'] and not settings['observe']:
            return 'antinuke'
    cog = bot.get_cog('AntiRaid') if hasattr(bot, 'get_cog') else None
    if cog is None or not cog.ready:
        return 'roles'
    try:
        settings = await cog.repo.settings(guild_id)
    except Exception:
        return 'roles'
    return 'antiraid' if settings['enabled'] and not settings['observe'] else 'roles'
