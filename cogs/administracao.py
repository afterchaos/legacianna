import asyncio
import logging

import discord
from discord.ext import commands

import config
from utils.permissoes import eh_autorizado

log = logging.getLogger("legacianna.administracao")
SEM_MENCOES = discord.AllowedMentions.none()


class Administracao(commands.Cog):
    def __init__(self):
        self.em_execucao: set[int] = set()

    async def responder(self, ctx, texto):
        await ctx.reply(texto, mention_author=False, allowed_mentions=SEM_MENCOES)

    async def cog_check(self, ctx):
        if ctx.guild is None:
            await self.responder(ctx, "Use este comando dentro de um servidor.")
            return False
        if not eh_autorizado(ctx.author):
            await self.responder(ctx, "Só administradores ou IDs autorizados podem usar este comando.")
            return False
        return True

    @commands.command(name="resetarnomes")
    async def resetar_nomes(self, ctx: commands.Context):
        """Remove os apelidos de todos no servidor, inclusive bots, quando permitido."""
        await self.executar(ctx)

    @commands.command(name="adicionarcargo")
    async def adicionar_cargo(self, ctx: commands.Context, *, cargo: discord.Role):
        """+adicionarcargo <@cargo, ID ou nome> — adiciona o cargo em todos."""
        await self.executar(ctx, cargo=cargo, adicionar=True)

    @commands.command(name="removercargo")
    async def remover_cargo(self, ctx: commands.Context, *, cargo: discord.Role):
        """+removercargo <@cargo, ID ou nome> — remove o cargo de todos."""
        await self.executar(ctx, cargo=cargo, adicionar=False)

    async def executar(self, ctx, cargo=None, adicionar=False):
        guild = ctx.guild
        bot = guild.me
        if guild.id in self.em_execucao:
            await self.responder(ctx, "Já há uma alteração em massa em andamento neste servidor.")
            return
        if cargo is None:
            if not bot.guild_permissions.manage_nicknames:
                await self.responder(ctx, "Preciso da permissão Gerenciar apelidos.")
                return
            acao = "Redefinir apelidos"
        else:
            if not bot.guild_permissions.manage_roles:
                await self.responder(ctx, "Preciso da permissão Gerenciar cargos.")
                return
            if cargo.is_default() or cargo.managed:
                await self.responder(ctx, "Não posso alterar @everyone nem cargos gerenciados por integrações.")
                return
            if cargo >= bot.top_role:
                await self.responder(ctx, "O cargo escolhido precisa estar abaixo do meu cargo mais alto.")
                return
            if ctx.author.id != guild.owner_id and cargo >= ctx.author.top_role:
                await self.responder(ctx, "Escolha um cargo abaixo do seu cargo mais alto.")
                return
            acao = f"{'Adicionar' if adicionar else 'Remover'} cargo {cargo.name}"

        self.em_execucao.add(guild.id)
        alterados = ignorados = falhas = 0
        interrompido = False
        motivo = f"{acao} solicitado por {ctx.author.id}"[:512]
        try:
            await self.responder(ctx, f"Iniciando: {acao}. Isso pode demorar em servidores grandes.")
            try:
                # Consulta todos os membros, inclusive os ausentes do cache local.
                async for member in guild.fetch_members(limit=None):
                    if cargo is None:
                        if member.nick is None:
                            ignorados += 1
                            continue
                        if member.id == guild.owner_id or (
                            member.id != bot.id and member.top_role >= bot.top_role
                        ):
                            falhas += 1
                            continue
                    elif (cargo in member.roles) == adicionar:
                        ignorados += 1
                        continue
                    try:
                        if cargo is None:
                            await member.edit(nick=None, reason=motivo)
                        elif adicionar:
                            await member.add_roles(cargo, reason=motivo, atomic=True)
                        else:
                            await member.remove_roles(cargo, reason=motivo, atomic=True)
                        alterados += 1
                    except discord.HTTPException as error:
                        falhas += 1
                        log.warning("Falha em %s para membro %s: %s", acao, member.id, error)
                    await asyncio.sleep(0.5)
            except (discord.HTTPException, discord.ClientException) as error:
                interrompido = True
                log.warning("Listagem de membros interrompida: %s", error)
            estado = "Interrompido ao listar membros" if interrompido else "Concluído"
            await self.responder(
                ctx,
                f"{estado}: {acao}. Alterados: {alterados}; "
                f"já estavam como solicitado: {ignorados}; sem permissão ou com erro: {falhas}."
                + (" Confira a permissão de listar membros e o Server Members Intent." if interrompido else ""),
            )
        finally:
            self.em_execucao.discard(guild.id)

    async def cog_command_error(self, ctx, error):
        if isinstance(error, (commands.MissingRequiredArgument, commands.BadArgument)):
            await self.responder(
                ctx,
                f"Use `{config.PREFIX}{ctx.command.name} <@cargo, ID ou nome do cargo>`. "
                "O cargo precisa existir neste servidor.",
            )


async def setup(bot: commands.Bot):
    await bot.add_cog(Administracao())
