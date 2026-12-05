from __future__ import annotations

import discord


class PanelButton(discord.ui.Button):
    def __init__(self, action, **kwargs):
        super().__init__(**kwargs)
        self.action = action

    async def callback(self, interaction):
        await self.action(interaction)


class PanelSelect(discord.ui.Select):
    def __init__(self, action, **kwargs):
        super().__init__(**kwargs)
        self.action = action

    async def callback(self, interaction):
        await self.action(interaction, self.values[0])


class PanelRoleSelect(discord.ui.RoleSelect):
    def __init__(self, action, *, selected_id: int | None = None, **kwargs):
        if selected_id is not None:
            kwargs['default_values'] = [discord.SelectDefaultValue(id=selected_id,type=discord.SelectDefaultValueType.role)]
        super().__init__(**kwargs)
        self.action = action

    async def callback(self, interaction):
        await self.action(interaction, self.values[0])


