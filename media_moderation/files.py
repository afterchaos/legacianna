import asyncio
import hashlib
import io
import ipaddress
import socket
import warnings
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

import aiohttp
from PIL import Image, ImageOps


class Unverifiable(ValueError):
    pass


@dataclass(frozen=True)
class Media:
    url: str
    filename: str
    kind: str
    size: int = 0


def extension(name):
    return PurePosixPath(unquote(name).lower()).suffix.lstrip('.')


def kind_for(name):
    suffix = extension(name)
    return ('gif' if suffix == 'gif' else 'image' if suffix in {'png', 'jpg', 'jpeg', 'webp', 'bmp'} else
        'video' if suffix in {'mp4', 'webm', 'mov', 'mkv'} else 'file')


def collect(message):
    def filename(url):
        try:
            return urlsplit(str(url)).path.rsplit('/', 1)[-1]
        except ValueError:
            return ''
    found = []
    for item in getattr(message, 'attachments', ()):
        found.append(Media(str(item.url), item.filename, kind_for(item.filename), getattr(item, 'size', 0)))
    for item in getattr(message, 'stickers', ()):
        found.append(Media(str(item.url), filename(item.url), 'sticker'))
    for embed in getattr(message, 'embeds', ()):
        for key in ('image', 'thumbnail', 'video'):
            url = getattr(getattr(embed, key, None), 'url', None)
            if url:
                found.append(Media(str(url), filename(url), 'embed'))
    import re
    for url in re.findall(r'https://[^\s<>]+', getattr(message, 'content', ''))[:10]:
        url = url.rstrip(').,!?')
        name = filename(url)
        if kind_for(name) != 'file':
            found.append(Media(url, name, 'embed'))
    return list({item.url: item for item in reversed(found)}.values())


def url_host(url, domains):
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or '').encode('idna').decode('ascii').lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and not address.is_global:
            raise Unverifiable('Endereço interno proibido')
        if (parsed.scheme != 'https' or parsed.username or parsed.password or parsed.port not in (None, 443) or
                not any(host == domain or host.endswith('.' + domain) for domain in domains)):
            raise Unverifiable('Origem da mídia não autorizada')
        return host
    except (ValueError, UnicodeError):
        raise Unverifiable('URL da mídia inválida') from None


class PublicResolver(aiohttp.abc.AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        records = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM, family=family)
        if not records or any(not ipaddress.ip_address(record[4][0]).is_global for record in records):
            raise OSError('Non-public origin')
        return [dict(hostname=host, host=record[4][0], port=port, family=record[0],
                     proto=record[2], flags=socket.AI_NUMERICHOST) for record in records]

    async def close(self):
        pass


async def download(media, settings):
    url_host(media.url, ['cdn.discordapp.com', 'media.discordapp.net', *settings['domains']])
    if media.size > settings['max_bytes']:
        raise Unverifiable('Arquivo excede o limite de tamanho')
    connector = aiohttp.TCPConnector(resolver=PublicResolver(), use_dns_cache=False, limit=2)
    try:
        async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=15),
                auto_decompress=False, trust_env=False) as session:
            async with session.get(media.url, allow_redirects=False) as response:
                if response.status != 200 or response.headers.get('Content-Encoding', 'identity') != 'identity':
                    raise Unverifiable('Download indisponível ou redirecionado')
                if response.content_length and response.content_length > settings['max_bytes']:
                    raise Unverifiable('Arquivo excede o limite de tamanho')
                data = bytearray()
                async for chunk in response.content.iter_chunked(65536):
                    data.extend(chunk)
                    if len(data) > settings['max_bytes']:
                        raise Unverifiable('Arquivo excede o limite de tamanho')
                return bytes(data)
    except (aiohttp.ClientError, OSError, TimeoutError):
        raise Unverifiable('Falha no download seguro') from None


def detect(data):
    if data.startswith((b'MZ', b'\x7fELF', b'#!', b'\xca\xfe\xba\xbe')):
        return 'dangerous'
    if data.startswith((b'PK\x03\x04', b'Rar!', b'7z\xbc\xaf\x27\x1c', b'\x1f\x8b')):
        return 'archive'
    if data.startswith(b'%PDF-'):
        return 'file'
    if (len(data) >= 12 and data[4:8] == b'ftyp') or data.startswith(b'\x1aE\xdf\xa3'):
        return 'video'
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as image:
                if image.format not in {'PNG', 'JPEG', 'GIF', 'WEBP', 'BMP'}:
                    return 'unknown'
                return 'gif' if getattr(image, 'is_animated', False) else 'image'
    except (OSError, ValueError, Image.DecompressionBombError, Image.DecompressionBombWarning):
        return 'unknown'


def image_frames(data, settings):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as image:
                if image.width * image.height > settings['max_pixels']:
                    raise Unverifiable('Resolução excede o limite')
                count = getattr(image, 'n_frames', 1)
                if count > 300 or count * image.width * image.height > 60000000:
                    raise Unverifiable('Animação excede o limite de processamento')
                durations = []
                for index in range(count):
                    image.seek(index)
                    durations.append(max(10, image.info.get('duration', 100)))
                duration = sum(durations)
                if count > 1 and duration > settings['max_seconds'] * 1000:
                    raise Unverifiable('Animação excede o limite de duração')
                selected = {0, count - 1}
                elapsed = 0
                targets = [duration * i / (settings['frames'] - 1) for i in range(settings['frames'])]
                for index, milliseconds in enumerate(durations):
                    if any(elapsed <= target < elapsed + milliseconds for target in targets):
                        selected.add(index)
                    elapsed += milliseconds
                frames, previous = [], None
                for index in sorted(selected):
                    image.seek(index)
                    frame = ImageOps.exif_transpose(image.convert('RGB'))
                    frame.thumbnail((1280, 1280))
                    output = io.BytesIO()
                    frame.save(output, 'JPEG', quality=85)
                    content = output.getvalue()
                    digest = hashlib.sha256(content).digest()
                    if digest != previous:
                        frames.append(content)
                    previous = digest
                return frames, count > 1
    except Unverifiable:
        raise
    except (OSError, ValueError, EOFError, Image.DecompressionBombError, Image.DecompressionBombWarning):
        raise Unverifiable('Imagem corrompida ou formato inválido') from None
