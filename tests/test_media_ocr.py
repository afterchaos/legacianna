import asyncio
import sys
import unittest
from unittest.mock import AsyncMock, patch

from media_moderation.files import Unverifiable
from media_moderation.ocr import LocalOCR
from media_moderation.process import command, CommandFailed


class LocalOCRTests(unittest.IsolatedAsyncioTestCase):
    async def test_detects_languages_and_reuses_configuration(self):
        ocr = LocalOCR()
        with patch('config.MEDIA_OCR_LANG', 'por+eng'), patch('media_moderation.ocr.command', AsyncMock(side_effect=[
                b'List of available languages (2):\neng\npor\n', b'vendo conta\n discord dm!!', b'oi pessoal'])) as run:
            self.assertEqual(await ocr.extract([b'jpeg']), 'vendo conta discord dm!!')
            self.assertEqual(await ocr.extract([b'jpeg']), 'oi pessoal')
        self.assertEqual(run.await_count, 3)
        self.assertIn('por+eng', run.await_args_list[1].args)
        self.assertEqual(run.await_args_list[1].kwargs['environment']['OMP_THREAD_LIMIT'], '1')
        self.assertEqual(run.await_args_list[1].kwargs['input_data'], b'jpeg')

    async def test_falls_back_to_installed_english(self):
        with patch('config.MEDIA_OCR_LANG', 'por+eng'), patch('media_moderation.ocr.command', AsyncMock(side_effect=[
                b'List of available languages (2):\neng\nosd\n', b'vendo conta discord'])) as run:
            self.assertEqual(await LocalOCR().extract([b'jpeg']), 'vendo conta discord')
        self.assertIn('eng', run.await_args.args)

    async def test_missing_binary_uses_backoff(self):
        ocr = LocalOCR()
        with patch('media_moderation.ocr.command', AsyncMock(side_effect=FileNotFoundError)) as run:
            for _ in range(2):
                with self.assertRaisesRegex(Unverifiable, 'Tesseract não encontrado'):
                    await ocr.extract([b'jpeg'])
        run.assert_awaited_once()

    async def test_timeout_is_not_an_empty_success(self):
        ocr = LocalOCR()
        ocr.language = 'eng'
        with patch('media_moderation.ocr.command', AsyncMock(side_effect=TimeoutError)):
            with self.assertRaisesRegex(Unverifiable, 'tempo limite durante leitura da imagem'):
                await ocr.extract([b'jpeg'])

    async def test_missing_language_is_distinct_from_missing_binary(self):
        with patch('media_moderation.ocr.command', AsyncMock(return_value=b'List of available languages (0):\n')):
            with self.assertRaisesRegex(Unverifiable, 'Idioma do Tesseract indisponível'):
                await LocalOCR().extract([b'jpeg'])

    async def test_exit_code_is_reported_without_image_or_process_output(self):
        ocr = LocalOCR()
        ocr.language = 'eng'
        with patch('media_moderation.ocr.command', AsyncMock(side_effect=CommandFailed(1))):
            with self.assertRaisesRegex(Unverifiable, r'leitura da imagem \(código 1\)'):
                await ocr.extract([b'private image data'])
        self.assertNotIn('private image data', ocr.last_error)
        self.assertIsNone(ocr.language)

    async def test_language_list_strips_surrounding_whitespace(self):
        with patch('media_moderation.ocr.command', AsyncMock(side_effect=[b'  eng  \r\n', b'oi'])):
            self.assertEqual(await LocalOCR().extract([b'jpeg']), 'oi')

    async def test_frames_are_processed_serially(self):
        ocr = LocalOCR()
        ocr.language = 'eng'
        active = peak = 0
        async def run(*args, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0)
            active -= 1
            return b'oi'
        with patch('media_moderation.ocr.command', side_effect=run):
            await asyncio.gather(ocr.extract([b'one', b'two']), ocr.extract([b'three']))
        self.assertEqual(peak, 1)

    async def test_text_limit_and_frame_limit_are_enforced(self):
        ocr = LocalOCR()
        ocr.language = 'eng'
        with patch('media_moderation.ocr.command', AsyncMock(return_value=b'a' * 12001)):
            with self.assertRaises(Unverifiable):
                await ocr.extract([b'jpeg'])
        with self.assertRaises(Unverifiable):
            await LocalOCR().extract([b'jpeg'] * 13)


class ProcessTests(unittest.IsolatedAsyncioTestCase):
    async def test_nonzero_exit_preserves_status_without_sensitive_stderr(self):
        with self.assertRaises(CommandFailed) as raised:
            await command(sys.executable, '-c', 'import sys; sys.stderr.write("sensitive data"); sys.exit(2)')
        self.assertEqual(raised.exception.returncode, 2)
        self.assertNotIn('sensitive data', str(raised.exception))

    async def test_command_streams_input_and_output_without_shell(self):
        result = await command(sys.executable, '-c', 'import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())', input_data=b'benign')
        self.assertEqual(result, b'benign')

    async def test_output_limit_stops_process(self):
        with self.assertRaises(Unverifiable):
            await command(sys.executable, '-c', 'print("a" * 2000)', limit=100)

    async def test_timeout_kills_and_reaps_process(self):
        original = asyncio.create_subprocess_exec
        processes = []
        async def start(*args, **kwargs):
            process = await original(*args, **kwargs)
            processes.append(process)
            return process
        with patch('media_moderation.process.asyncio.create_subprocess_exec', side_effect=start):
            with self.assertRaises(TimeoutError):
                await command(sys.executable, '-c', 'import time; time.sleep(5)', timeout=.05)
        self.assertIsNotNone(processes[0].returncode)

    async def test_cancellation_kills_and_reaps_process(self):
        original = asyncio.create_subprocess_exec
        processes = []
        ready = asyncio.Event()
        async def start(*args, **kwargs):
            process = await original(*args, **kwargs)
            processes.append(process)
            ready.set()
            return process
        with patch('media_moderation.process.asyncio.create_subprocess_exec', side_effect=start):
            task = asyncio.create_task(command(sys.executable, '-c', 'import time; time.sleep(5)'))
            await ready.wait()
            await asyncio.sleep(0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertIsNotNone(processes[0].returncode)
