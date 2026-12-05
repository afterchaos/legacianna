import asyncio
import logging

import discord
from discord.ext import commands

from utils.permissoes import eh_autorizado

log = logging.getLogger('legacianna.administracao')
SEM_MENCOES = discord.AllowedMentions.none()


class Administracao(commands.Cog):
    def __init__(self):
        self.em_execucao: set[int] = set()

    async def responder(self, ctx, texto):
        await ctx.reply(texto, mention_author=False, allowed_mentions=SEM_MENCOES)

    async def cog_check(self, ctx):
        if ctx.guild is None:
            await self.responder(ctx, 'Use este comando dentro de um servidor.')
            return False
        if not eh_autorizado(ctx.author):
            await self.responder(ctx, 'Só administradores ou IDs autorizados podem usar este comando.')
            return False
        return True

    @commands.command(name='resetarnomes')
    async def resetar_nomes(self, ctx: commands.Context):
        """Remove os apelidos de todos no servidor, inclusive bots, quando permitido."""
        guild, bot = ctx.guild, ctx.guild.me
        if guild.id in self.em_execucao:
            await self.responder(ctx, 'Já há uma alteração em massa em andamento neste servidor.')
            return
        if not bot.guild_permissions.manage_nicknames:
            await self.responder(ctx, 'Preciso da permissão Gerenciar apelidos.')
            return
        self.em_execucao.add(guild.id)
        alterados = ignorados = falhas = 0
        interrompido = False
        try:
            await self.responder(ctx, 'Iniciando: Redefinir apelidos. Isso pode demorar em servidores grandes.')
            try:
                async for member in guild.fetch_members(limit=None):
                    if member.nick is None:
                        ignorados += 1
                        continue
                    if member.id == guild.owner_id or (member.id != bot.id and member.top_role >= bot.top_role):
                        falhas += 1
                        continue
                    try:
                        await member.edit(nick=None, reason=f'Redefinir apelidos solicitado por {ctx.author.id}')
                        alterados += 1
                    except discord.HTTPException as error:
                        falhas += 1
                        log.warning('Falha ao redefinir apelido do membro %s: %s', member.id, error)
                    await asyncio.sleep(0.5)
            except (discord.HTTPException, discord.ClientException) as error:
                interrompido = True
                log.warning('Listagem de membros interrompida: %s', error)
            estado = 'Interrompido ao listar membros' if interrompido else 'Concluído'
            await self.responder(ctx,
                f'{estado}: Redefinir apelidos. Alterados: {alterados}; já estavam como solicitado: {ignorados}; '
                f'sem permissão ou com erro: {falhas}.' +
                (' Confira a permissão de listar membros e o Server Members Intent.' if interrompido else ''))
        finally:
            self.em_execucao.discard(guild.id)


async def setup(bot: commands.Bot):
    await bot.add_cog(Administracao())
