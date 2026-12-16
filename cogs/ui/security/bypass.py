import discord

from protection.common.interactions import acknowledge, respond
from security.policy import owner, SecurityError


class BypassConfirmation(discord.ui.View):
    def __init__(self, user_id, apply):
        super().__init__(timeout=90)
        self.user_id = user_id
        self.apply = apply
        self.used = False

    async def interaction_check(self, interaction):
        if interaction.user.id != self.user_id:
            await respond(interaction, 'Esta confirmação pertence a outra pessoa.', error=True)
            return False
        owner(interaction.guild, interaction.user.id)
        return True

    async def on_error(self, interaction, error, item):
        await respond(interaction, str(error) if isinstance(error, SecurityError) else
                      'Não foi possível salvar o bypass. Confira o banco e tente novamente.', error=True)

    @discord.ui.button(label='Confirmar alteração', style=discord.ButtonStyle.danger)
    async def confirm(self, interaction, button):
        owner(interaction.guild, interaction.user.id)
        if self.used or self.is_finished():
            await respond(interaction, 'Esta confirmação expirou ou já foi utilizada.', error=True)
            return
        self.used = True
        if not await acknowledge(interaction):
            self.stop()
            return
        try:
            await self.apply(interaction)
        finally:
            self.stop()
            for item in self.children:
                item.disabled = True

    @discord.ui.button(label='Cancelar', style=discord.ButtonStyle.secondary)
    async def cancel(self, interaction, button):
        self.used = True
        self.stop()
        await respond(interaction, 'Alteração de bypass cancelada.')
