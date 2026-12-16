import asyncio
import time
from urllib.parse import quote

import aiohttp


class DiscordError(RuntimeError):
    pass


class DiscordAPI:
    def __init__(self, settings):
        self.settings = settings
        self.session = None
        self.lock = asyncio.Lock()
        self.ready_at = 0.0

    async def close(self):
        if self.session:
            await self.session.close()

    async def request(self, method, path, payload=None, reason=None):
        if method != 'GET' and not self.settings.writes:
            raise DiscordError('Discord writes are disabled')
        async with self.lock:
            if self.session is None:
                self.session = aiohttp.ClientSession(
                    headers={'Authorization': f'Bot {self.settings.token}',
                             'User-Agent': 'DiscordBot (https://github.com/discord/discord-api-docs, 1.0)'},
                    timeout=aiohttp.ClientTimeout(total=45))
            for attempt in range(5):
                await asyncio.sleep(max(0, self.ready_at - time.monotonic()))
                headers = {'X-Audit-Log-Reason': quote(reason, safe='')} if reason else {}
                try:
                    async with self.session.request(method, 'https://discord.com/api/v10' + path,
                                                    json=payload, headers=headers) as response:
                        if response.headers.get('X-RateLimit-Remaining') == '0':
                            self.ready_at = time.monotonic() + float(response.headers.get('X-RateLimit-Reset-After', '1'))
                        if response.status == 429:
                            data = await response.json()
                            self.ready_at = time.monotonic() + max(float(data.get('retry_after', 1)), 0.1)
                            continue
                        if response.status >= 500 and method == 'GET' and attempt < 4:
                            self.ready_at = time.monotonic() + 2**attempt
                            continue
                        if response.status >= 400:
                            raise DiscordError(f'Discord HTTP {response.status}; verify permissions, hierarchy and parameters')
                        return await response.json() if response.status != 204 else None
                except (aiohttp.ClientError, asyncio.TimeoutError) as error:
                    raise DiscordError('Discord transport failure; mutation outcome may be unknown; inspect before retrying') from error
            raise DiscordError('Discord rate limit retry budget exceeded')
