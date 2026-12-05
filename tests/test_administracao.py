from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

import discord

from cogs.administracao import Administracao
from helpers import SecurityFixture, member


class AdministrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = SecurityFixture()
        await self.fixture.asyncSetUp()
        self.cog = Administracao()
        self.ctx = NS(guild=self.fixture.guild, author=self.fixture.actor, reply=AsyncMock())

    async def test_only_nickname_reset_remains_registered(self):
        self.assertEqual([command.name for command in self.cog.get_commands()], ['resetarnomes'])

    async def test_reset_preserves_hierarchy_and_skips_members_without_nicknames(self):
        target, bot, owner = self.fixture.target, self.fixture.bot_member, self.fixture.proprietor
        high = member(self.fixture.guild, 6, 11)
        unnamed = member(self.fixture.guild, 7, 1)
        for item in (target, bot, owner, high, unnamed):
            item.nick = None if item is unnamed else 'nickname'
            item.edit = AsyncMock()
        async def members(**kwargs):
            self.assertIsNone(kwargs['limit'])
            for item in (target, bot, owner, high, unnamed):
                yield item
        self.fixture.guild.fetch_members = members
        with patch('cogs.administracao.asyncio.sleep', new=AsyncMock()):
            await self.cog.resetar_nomes.callback(self.cog, self.ctx)
        target.edit.assert_awaited_once()
        bot.edit.assert_awaited_once()
        owner.edit.assert_not_awaited()
        high.edit.assert_not_awaited()
        unnamed.edit.assert_not_awaited()
        self.assertFalse(self.cog.em_execucao)
        self.assertIn('Alterados: 2', self.ctx.reply.await_args.args[0])

    async def test_missing_nickname_permission_stops_reset(self):
        self.fixture.bot_member.guild_permissions = discord.Permissions.none()
        await self.cog.resetar_nomes.callback(self.cog, self.ctx)
        self.assertIn('Gerenciar apelidos', self.ctx.reply.await_args.args[0])
        self.assertFalse(self.cog.em_execucao)

    async def test_failed_initial_response_releases_execution_lock(self):
        self.ctx.reply.side_effect = discord.HTTPException(NS(status=500, reason='Unavailable'), 'offline')
        with self.assertRaises(discord.HTTPException):
            await self.cog.resetar_nomes.callback(self.cog, self.ctx)
        self.assertFalse(self.cog.em_execucao)
