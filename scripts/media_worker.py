"""Run outside Discloud: python -m scripts.media_worker (see docs/MEDIA.md)."""
import asyncio
import base64
import hmac
import json
import os
import tempfile
from pathlib import Path

from aiohttp import web

from media_moderation.files import detect, image_frames, Unverifiable
from media_moderation.rules import DEFAULTS, validate
from media_moderation.service import child_suspected

MAX_BODY = 20 * 1024 * 1024


async def command(*args, input_data=None, limit=2 * 1024 * 1024):
    process = await asyncio.create_subprocess_exec(*args, stdin=asyncio.subprocess.PIPE if input_data else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    async def read():
        data = bytearray()
        while chunk := await process.stdout.read(65536):
            data.extend(chunk)
            if len(data) > limit:
                raise Unverifiable('Worker output limit')
        return bytes(data)
    async def write():
        if input_data:
            process.stdin.write(input_data)
            await process.stdin.drain()
            process.stdin.close()
    try:
        async with asyncio.timeout(8):
            output, _ = await asyncio.gather(read(), write())
            if await process.wait():
                raise Unverifiable('Worker command failed')
            return output
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


async def video_frames(data, settings):
    # Temporary storage exists only on the isolated worker, and is removed on every exit.
    with tempfile.TemporaryDirectory(prefix='legacy-media-') as folder:
        path = Path(folder) / 'input.bin'
        path.write_bytes(data)
        metadata = json.loads(await command('ffprobe', '-v', 'error', '-protocol_whitelist', 'file',
            '-show_entries', 'format=duration:stream=width,height,codec_type', '-of', 'json', str(path), limit=65536))
        duration = float(metadata['format']['duration'])
        streams = [x for x in metadata['streams'] if x.get('codec_type') == 'video']
        if (not 0 < duration <= settings['max_seconds'] or len(streams) != 1 or
                streams[0]['width'] * streams[0]['height'] > settings['max_pixels']):
            raise Unverifiable('Video limits exceeded')
        frames = []
        for index in range(settings['frames']):
            position = max(0, duration - .1) * index / (settings['frames'] - 1)
            frame = await command('ffmpeg', '-v', 'error', '-threads', '1', '-protocol_whitelist', 'file',
                '-ss', str(position), '-i', str(path), '-frames:v', '1', '-vf',
                'scale=1280:1280:force_original_aspect_ratio=decrease', '-f', 'image2pipe', '-c:v', 'mjpeg', '-threads', '1', 'pipe:1')
            if not frame:
                raise Unverifiable('Incomplete video sampling')
            if not frames or frame != frames[-1]:
                frames.append(frame)
        return frames


def qr_values(frame):
    import cv2
    import numpy as np
    image = cv2.imdecode(np.frombuffer(frame, dtype=np.uint8), cv2.IMREAD_COLOR)
    detector = cv2.QRCodeDetector()
    success, values, _, _ = detector.detectAndDecodeMulti(image)
    return [str(x)[:2000] for x in values if x] if success else []


async def analyze(data, settings):
    kind = detect(data)
    if kind == 'video':
        frames = await video_frames(data, settings)
    elif kind in {'image', 'gif'}:
        frames, _ = await asyncio.to_thread(image_frames, data, settings)
    else:
        raise Unverifiable('Unsupported input')
    text, qr = [], []
    for frame in frames:
        output = await command('tesseract', 'stdin', 'stdout', '-l', os.getenv('MEDIA_OCR_LANG', 'por+eng'),
            input_data=frame, limit=16384)
        text.append(output.decode('utf-8', errors='replace'))
        qr.extend(await asyncio.to_thread(qr_values, frame))
        if child_suspected(' '.join(text + qr)):
            return {'suspected_child_safety': True}
    return dict(frames=[base64.b64encode(frame).decode('ascii') for frame in frames],
        text='\n'.join(text)[:12000], qr=list(dict.fromkeys(qr))[:30], ocr_complete=True, qr_complete=True,
        suspected_child_safety=False)


async def handle(request):
    token = os.getenv('MEDIA_WORKER_TOKEN', '')
    if not token or not hmac.compare_digest(request.headers.get('Authorization', ''), f'Bearer {token}'):
        raise web.HTTPUnauthorized()
    if request.app['busy']:
        raise web.HTTPServiceUnavailable()
    request.app['busy'] = True
    try:
        changes = {key: int(value) for key, value in request.query.items()}
        if changes.keys() - {'frames', 'max_pixels', 'max_seconds', 'max_bytes'}:
            raise ValueError('Invalid limits')
        validate(changes)
        settings = {**DEFAULTS, **changes}
        async with asyncio.timeout(24):
            data = await request.read()
            if len(data) > settings['max_bytes']:
                raise Unverifiable('Body limit')
            return web.json_response(await analyze(data, settings))
    except (ValueError, KeyError, OSError, TimeoutError, Unverifiable):
        raise web.HTTPUnprocessableEntity(text='Mídia não verificável') from None
    finally:
        request.app['busy'] = False


def create_app():
    app = web.Application(client_max_size=MAX_BODY)
    app['busy'] = False
    app.router.add_post('/analyze', handle)
    return app


if __name__ == '__main__':
    web.run_app(create_app(), host='127.0.0.1', port=int(os.getenv('MEDIA_WORKER_PORT', '8080')), access_log=None)
