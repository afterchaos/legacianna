import asyncio
from discord.ext import commands

from protection.common.cleanup import MessageCleaner
from protection.common.coordination import coordinator


class ProtectionRuntime(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        self.cleaner = MessageCleaner()
        self.actions = coordinator(bot)
        self.workers = []

    async def cog_load(self):
        from security.bypass import registry
        await registry.load()
        self.bot.protection_runtime = self
        self.workers = [asyncio.create_task(self.cleaner.worker()) for _ in range(2)]

    async def cog_unload(self):
        self.cleaner.close()
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)
        self.bot.protection_runtime = None


async def setup(bot):
    await bot.add_cog(ProtectionRuntime(bot))
