import asyncio

from media_moderation.files import Unverifiable


class CommandFailed(Unverifiable):
    def __init__(self, returncode):
        self.returncode = returncode
        super().__init__(f'Processamento encerrado com código {returncode}')


async def command(*args, input_data=None, limit=2 * 1024 * 1024, timeout=8, environment=None):
    process = await asyncio.create_subprocess_exec(*args,
        stdin=asyncio.subprocess.PIPE if input_data else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env=environment)

    async def read():
        data = bytearray()
        while chunk := await process.stdout.read(65536):
            data.extend(chunk)
            if len(data) > limit:
                raise Unverifiable('Saída do processamento excede o limite')
        return bytes(data)

    async def write():
        if input_data:
            process.stdin.write(input_data)
            await process.stdin.drain()
            process.stdin.close()

    tasks = [asyncio.create_task(read()), asyncio.create_task(write())]
    try:
        async with asyncio.timeout(timeout):
            output, _ = await asyncio.gather(*tasks)
            returncode = await process.wait()
            if returncode:
                raise CommandFailed(returncode)
            return output
    finally:
        for task in tasks:
            task.cancel()
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await asyncio.gather(*tasks, return_exceptions=True)
        await process.wait()
