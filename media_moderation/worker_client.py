import base64
import json
from urllib.parse import urlsplit

import aiohttp

import config
from media_moderation.files import PublicResolver, Unverifiable, image_frames, url_host


async def extract(data, settings):
    parsed = urlsplit(config.MEDIA_WORKER_URL)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or not config.MEDIA_WORKER_TOKEN:
        raise Unverifiable('Worker de vídeo, OCR e QR não configurado')
    url_host(config.MEDIA_WORKER_URL, [parsed.hostname])
    connector = aiohttp.TCPConnector(resolver=PublicResolver(), use_dns_cache=False)
    async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=25), trust_env=False) as session:
        async with session.post(config.MEDIA_WORKER_URL, data=data, params={key: settings[key] for key in
                ('frames', 'max_pixels', 'max_seconds', 'max_bytes')}, headers={
                    'Authorization': f'Bearer {config.MEDIA_WORKER_TOKEN}', 'Content-Type': 'application/octet-stream'},
                allow_redirects=False) as response:
            if response.status != 200:
                raise Unverifiable('Worker indisponível; mídia não verificada')
            body = bytearray()
            async for chunk in response.content.iter_chunked(65536):
                body.extend(chunk)
                if len(body) > 12 * 1024 * 1024:
                    raise Unverifiable('Resposta do worker excede o limite')
    try:
        raw = json.loads(body)
        if raw.get('suspected_child_safety') is True:
            return [], '', [], True
        if raw.get('ocr_complete') is not True or raw.get('qr_complete') is not True:
            raise Unverifiable('OCR ou QR incompletos')
        text, qr, frames = raw['text'], raw['qr'], raw['frames']
        if not isinstance(text, str) or len(text) > 12000 or not isinstance(qr, list) or len(qr) > 30 or not all(
                isinstance(x, str) and len(x) <= 2000 for x in qr):
            raise ValueError('Invalid extracted text')
        if not isinstance(frames, list) or not 1 <= len(frames) <= settings['frames']:
            raise ValueError('Invalid frames')
        images = []
        for value in frames:
            content = base64.b64decode(value, validate=True)
            # Validate even output from the configured worker before sending it to a provider.
            decoded, animated = image_frames(content, settings)
            if animated:
                raise ValueError('Worker must return still frames')
            images.extend(decoded)
        return images, text, qr, False
    except (KeyError, TypeError, ValueError):
        raise Unverifiable('Resposta do worker inválida') from None
