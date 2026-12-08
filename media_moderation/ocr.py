import asyncio
import os
from time import monotonic

import config
from media_moderation.files import Unverifiable
from media_moderation.process import command


class LocalOCR:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.language = None
        self.retry_at = 0

    async def extract(self, frames):
        async with self.lock:
            if monotonic() < self.retry_at:
                raise Unverifiable('OCR local temporariamente indisponível')
            if not 1 <= len(frames) <= 12:
                raise Unverifiable('Quantidade de quadros excede o limite do OCR local')
            environment = {**os.environ, 'OMP_THREAD_LIMIT': '1'}
            try:
                async with asyncio.timeout(20):
                    if self.language is None:
                        output = await command('tesseract', '--list-langs', limit=4096,
                            timeout=3, environment=environment)
                        available = set(output.decode('utf-8', errors='replace').splitlines())
                        selected = [value for value in config.MEDIA_OCR_LANG.split('+') if value in available]
                        if not selected and 'eng' in available:
                            selected = ['eng']
                        if not selected:
                            raise Unverifiable('Idioma do Tesseract indisponível')
                        self.language = '+'.join(selected)
                    parts = []
                    for frame in frames:
                        output = await command('tesseract', 'stdin', 'stdout', '-l', self.language,
                            input_data=frame, limit=16384, timeout=5, environment=environment)
                        parts.append(output.decode('utf-8', errors='replace'))
                        if sum(len(part) for part in parts) > 12000:
                            raise Unverifiable('Texto do OCR excede o limite')
                    return ' '.join(' '.join(parts).split())
            except (OSError, TimeoutError, Unverifiable):
                self.retry_at = monotonic() + 60
                raise Unverifiable('OCR local indisponível; confira APT=tesseract e os idiomas instalados') from None
