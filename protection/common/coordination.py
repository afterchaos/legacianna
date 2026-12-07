import asyncio
from collections import OrderedDict
from contextlib import asynccontextmanager
from contextvars import ContextVar
from time import monotonic
from uuid import uuid4

correlation = ContextVar('protection_correlation', default=None)


class ActionCoordinator:
    """Serialize each actor across modules; retain a bounded incident correlation window."""
    def __init__(self):
        self.locks = [asyncio.Lock() for _ in range(128)]
        self.slots = asyncio.Semaphore(2)
        self.incidents = OrderedDict()

    @asynccontextmanager
    async def actor(self, guild_id, user_id):
        async with self.locks[(guild_id ^ user_id) % len(self.locks)]:
            key, now = (guild_id, user_id), monotonic()
            previous = self.incidents.get(key)
            number = previous[1] if previous and now - previous[0] < 60 else uuid4().hex
            self.incidents[key] = (now, number)
            self.incidents.move_to_end(key)
            while len(self.incidents) > 4096:
                self.incidents.popitem(last=False)
            token = correlation.set(number)
            try:
                async with self.slots:
                    async with self.database_actor(guild_id, user_id):
                        yield number
            finally:
                correlation.reset(token)

    @asynccontextmanager
    async def database_actor(self, guild_id, user_id):
        import database
        from security.policy import SecurityError
        if database.pool is None:
            # Standalone tests/adapters may use an in-memory journal. Real adapters
            # still require their durable intent to succeed before any mutation.
            yield
            return
        async with database.pool.acquire(timeout=10) as connection:
            async with connection.transaction():
                acquired = await connection.fetchval('SELECT pg_try_advisory_xact_lock(hashtext($1),hashtext($2))',
                    f'legacy:containment:{guild_id}', str(user_id))
                if not acquired:
                    raise SecurityError('A contenção deste membro já está sendo executada por outra instância.')
                yield


def coordinator(bot):
    value = getattr(bot, 'protection_actions', None)
    if value is None:
        value = bot.protection_actions = ActionCoordinator()
    return value
