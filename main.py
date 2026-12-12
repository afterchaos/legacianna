import logging
import discord
from discord.ext import commands
from database import connect_database, close_database
import config

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-8s %(name)s %(message)s")

EXTENSOES = ("cogs.protection_runtime", "cogs.security", "cogs.automod", "cogs.media", "cogs.profile", "cogs.antiraid", "cogs.security_administration", "cogs.seguranca", "cogs.apelidos", "cogs.status", "cogs.ia", "cogs.ensinar", "cogs.roubos", "cogs.administracao", "cogs.bemvindo", "cogs.levels", "cogs.moderation")


class Legacianna(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        intents.members = True          # ativar também no Developer Portal
        intents.moderation = True
        intents.message_content = True  # ativar também no Developer Portal
        super().__init__(command_prefix=config.PREFIX, intents=intents, help_command=None)

    async def setup_hook(self):
        await connect_database()
        for ext in EXTENSOES:
            await self.load_extension(ext)

    async def close(self):
        try:
            for extension in reversed(tuple(self.extensions)):
                await self.unload_extension(extension)
            await super().close()
        finally:
            await close_database()

    async def on_ready(self):
        print(f"{self.user} está online! 🍞💖")

    async def on_command_error(self, ctx, error):
        if isinstance(error, commands.CommandNotFound):
            return
        logging.getLogger("legacianna").error("Erro no comando %s: %s", ctx.command, error)

def main():
    if not config.DISCORD_BOT_TOKEN:
        raise SystemExit("DISCORD_BOT_TOKEN não encontrado no .env")
    if not config.GROQ_API_KEY:
        logging.getLogger('legacianna').warning('GROQ_API_KEY ausente: IA indisponível; filtros locais continuam ativos.')
    Legacianna().run(config.DISCORD_BOT_TOKEN, log_handler=None)


if __name__ == "__main__":
    main()
