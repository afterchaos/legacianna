"""Identify animated media from Discord metadata without fetching its contents."""
from urllib.parse import urlsplit

from automod.rules import link_targets


def gif_url(value):
    try:
        return urlsplit(str(value)).path.lower().endswith('.gif')
    except ValueError:
        return False


def animated_media(message):
    """Return additional animated units and their origins, avoiding URL/embed duplicates."""
    count = 0
    targets = []
    text_targets = set(link_targets(getattr(message, 'content', '')))
    for attachment in getattr(message, 'attachments', ()):
        if ((getattr(attachment, 'content_type', '') or '').split(';', 1)[0].strip().lower() == 'image/gif' or
                (getattr(attachment, 'filename', '') or '').lower().endswith('.gif')):
            count += 1
            targets.extend(link_targets(str(getattr(attachment, 'url', '') or '')))
    for embed in getattr(message, 'embeds', ()):
        media_urls = [getattr(getattr(embed, key, None), 'url', None) for key in ('image', 'thumbnail', 'video')]
        if getattr(embed, 'type', None) == 'gifv' or any(url and gif_url(url) for url in media_urls):
            source = getattr(embed, 'url', None) or next((url for url in media_urls if url), '')
            sources = link_targets(str(source))
            if not sources or not any(target in text_targets for target in sources):
                count += 1
            targets.extend(sources)
    for sticker in getattr(message, 'stickers', ()):
        format_type = getattr(sticker, 'format', None)
        if getattr(format_type, 'value', format_type) in {2, 3, 4}:
            count += 1
            targets.extend(link_targets(str(getattr(sticker, 'url', '') or '')))
    return count, targets


def rich_message_text(message):
    parts = [getattr(message, 'content', '')[:4000]]
    for embed in getattr(message, 'embeds', ())[:10]:
        parts.extend(str(value)[:1500] for value in (getattr(embed, 'title', None),
            getattr(embed, 'description', None), getattr(embed, 'url', None)) if value)
        for field in getattr(embed, 'fields', ())[:5]:
            parts.append(str(getattr(field, 'value', ''))[:500])
        for key in ('image', 'thumbnail'):
            url = getattr(getattr(embed, key, None), 'url', None)
            if url:
                parts.append(str(url)[:500])
    return '\n'.join(parts)[:12000]
