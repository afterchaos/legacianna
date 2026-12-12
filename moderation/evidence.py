import io
import re

import discord

from security.policy import SecurityError

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024
MESSAGE_LINK = re.compile(r'https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/channels/(\d+)/(\d+)/(\d+)\Z')


async def collect(guild, actor, attachments, message_link=None):
    attachments = [item for item in attachments if item is not None]
    source = {}
    if message_link:
        match = MESSAGE_LINK.fullmatch(message_link.strip())
        if not match or int(match[1]) != guild.id:
            raise SecurityError('Informe um link de mensagem deste servidor.')
        channel = guild.get_channel_or_thread(int(match[2]))
        if channel is None:
            raise SecurityError('Canal da mensagem não encontrado.')
        for member in (actor, guild.me):
            permissions = channel.permissions_for(member)
            if not permissions.view_channel or not permissions.read_message_history:
                raise SecurityError('Você e o bot precisam de acesso ao histórico do canal da prova.')
        message = await channel.fetch_message(int(match[3]))
        source = dict(message_id=message.id, channel_id=channel.id, author_id=message.author.id,
            url=message.jump_url, content=message.content[:4000],
            stickers=[dict(id=sticker.id, name=sticker.name) for sticker in message.stickers])
        attachments.extend(message.attachments[:max(0, 3 - len(attachments))])
    if len(attachments) > 3:
        raise SecurityError('Envie no máximo três arquivos por registro.')
    total, files, metadata = 0, [], []
    for index, attachment in enumerate(attachments, 1):
        if attachment.size > min(MAX_FILE_BYTES, guild.filesize_limit):
            raise SecurityError('Cada prova deve ter no máximo 8 MB e respeitar o limite de upload do servidor.')
        data = await attachment.read()
        total += len(data)
        if len(data) > min(MAX_FILE_BYTES, guild.filesize_limit) or total > MAX_TOTAL_BYTES:
            raise SecurityError('As provas excedem o limite de 8 MB por arquivo ou 20 MB no total.')
        suffix = re.search(r'\.[a-zA-Z0-9]{1,8}\Z', attachment.filename)
        filename = f'prova-{index}{suffix[0].lower() if suffix else ".bin"}'
        files.append(discord.File(io.BytesIO(data), filename=filename))
        metadata.append(dict(filename=attachment.filename[:200], stored_filename=filename,
            size=len(data), content_type=attachment.content_type))
    return files, metadata, source
