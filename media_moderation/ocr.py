import asyncio
import os
from time import monotonic

import config
from media_moderation.files import Unverifiable
from media_moderation.process import command, CommandFailed


class LocalOCR:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.language = None
        self.retry_at = 0
        self.last_error = 'OCR local temporariamente indisponível'

    async def extract(self, frames):
        async with self.lock:
            if monotonic() < self.retry_at:
                raise Unverifiable(self.last_error + '; nova tentativa em até 60 segundos')
            if not 1 <= len(frames) <= 12:
                raise Unverifiable('Quantidade de quadros excede o limite do OCR local')
            environment = {**os.environ, 'OMP_THREAD_LIMIT': '1'}
            stage = 'verificação dos idiomas'
            try:
                async with asyncio.timeout(20):
                    if self.language is None:
                        output = await command('tesseract', '--list-langs', limit=4096,
                            timeout=3, environment=environment)
                        available = {line.strip() for line in output.decode('utf-8', errors='replace').splitlines()}
                        selected = [value for value in config.MEDIA_OCR_LANG.split('+') if value in available]
                        if not selected and 'eng' in available:
                            selected = ['eng']
                        if not selected:
                            raise Unverifiable('Idioma do Tesseract indisponível')
                        self.language = '+'.join(selected)
                    parts = []
                    stage = 'leitura da imagem'
                    for frame in frames:
                        output = await command('tesseract', 'stdin', 'stdout', '-l', self.language,
                            input_data=frame, limit=16384, timeout=5, environment=environment)
                        parts.append(output.decode('utf-8', errors='replace'))
                        if sum(len(part) for part in parts) > 12000:
                            raise Unverifiable('Texto do OCR excede o limite')
                    return ' '.join(' '.join(parts).split())
            except FileNotFoundError:
                reason = 'Tesseract não encontrado na hospedagem; reimplante o bot com APT=tesseract'
            except PermissionError:
                reason = 'Tesseract sem permissão de execução na hospedagem'
            except TimeoutError:
                reason = f'OCR local excedeu o tempo limite durante {stage}'
            except CommandFailed as error:
                reason = f'Tesseract falhou durante {stage} (código {error.returncode}); verifique a instalação e os idiomas'
                self.language = None
            except Unverifiable as error:
                reason = str(error)
            except OSError as error:
                reason = f'Falha de sistema ao executar Tesseract (código {error.errno})'
            self.last_error = reason
            self.retry_at = monotonic() + 60
            raise Unverifiable(reason) from None
