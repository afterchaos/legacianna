import asyncio
import logging
import discord
from security.audit import embed
log = logging.getLogger("legacianna.security")

def response_state(interaction):
    extras = getattr(interaction, 'extras', None)
    if not isinstance(extras, dict):
        extras = {}
        interaction.extras = extras
    if 'legacy_response' not in extras:
        extras['legacy_response'] = {'lock': asyncio.Lock(), 'status': 'new'}
    return extras['legacy_response']


async def acknowledge(interaction: discord.Interaction) -> bool:
    state = response_state(interaction)
    async with state['lock']:
        if state['status'] == 'failed':
            return False
        if state['status'] == 'owned' or interaction.response.is_done():
            return True
        try:
            await interaction.response.defer(ephemeral=True)
        except discord.InteractionResponded:
            state['status'] = 'owned' if interaction.response.is_done() else 'failed'
            return state['status'] == 'owned'
        except discord.HTTPException as error:
            state['status'] = 'failed'
            log.warning('security_interaction_ack_failed guild=%s code=%s status=%s',
                        interaction.guild_id, error.code, error.status)
            return False
        state['status'] = 'owned'
        return True


async def respond(interaction: discord.Interaction, text: str, *, title='Operação concluída',
                  error=False, fields=None, neutral=False, footer=None, warning=False, critical=False):
    if error and title == 'Operação concluída':
        title = 'Operação não realizada'
    kwargs = dict(embed=embed(title, text, critical=error or critical, warning=warning,
                             fields=fields, neutral=neutral, footer=footer), ephemeral=True,
                  allowed_mentions=discord.AllowedMentions.none())
    state = response_state(interaction)
    async with state['lock']:
        if state['status'] == 'failed':
            return
        try:
            if state['status'] == 'owned' or interaction.response.is_done():
                await interaction.followup.send(**kwargs)
            else:
                await interaction.response.send_message(**kwargs)
                state['status'] = 'owned'
        except discord.HTTPException as failure:
            state['status'] = 'failed'
            log.warning('security_interaction_response_failed guild=%s code=%s status=%s',
                        interaction.guild_id, failure.code, failure.status)


