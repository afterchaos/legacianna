"""Identify GIF uploads and embeds; native Discord stickers are not links."""
from urllib.parse import urlsplit

from automod.rules import link_targets


def sticker_only(message):
    return bool(getattr(message, 'stickers', ())) and not (
        getattr(message, 'content', '').strip() or getattr(message, 'attachments', ()) or
        getattr(message, 'embeds', ()))


def gif_url(value):
    try:
        return urlsplit(str(value)).path.lower().endswith('.gif')
    except ValueError:
        return False


def gif_permission_targets(message):
    def provider(host):
        return any(host == domain or host.endswith('.' + domain) for domain in ('tenor.com', 'giphy.com'))

    def gif_target(host, path):
        path = path.lower()
        return (provider(host) and (path.startswith(('/view/', '/gifs/')) or path.endswith(('.gif', '.mp4', '.webm'))) or
            host in {'cdn.discordapp.com', 'media.discordapp.net'} and path.endswith('.gif'))

    targets = {target for target in link_targets(getattr(message, 'content', '')) if gif_target(*target)}
    for attachment in getattr(message, 'attachments', ()):
        if ((getattr(attachment, 'content_type', '') or '').split(';', 1)[0].strip().lower() == 'image/gif' or
                (getattr(attachment, 'filename', '') or '').lower().endswith('.gif')):
            targets.update(target for target in link_targets(str(getattr(attachment, 'url', ''))) if
                target[0] in {'cdn.discordapp.com', 'media.discordapp.net'})
    for embed in getattr(message, 'embeds', ()):
        sources = link_targets(str(getattr(embed, 'url', '') or ''))
        if any(gif_target(*target) for target in sources):
            targets.update(target for target in sources if gif_target(*target))
            for key in ('image', 'thumbnail', 'video'):
                url = getattr(getattr(embed, key, None), 'url', None)
                targets.update(target for target in link_targets(str(url or '')) if provider(target[0]))
    return targets


def animated_media(message):
    """Return GIF units and origins without counting native stickers or duplicate embeds."""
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
