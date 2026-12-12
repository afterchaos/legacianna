import io
import re

import discord

from security.policy import SecurityError

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024


async def collect(guild, attachments):
    attachments = [item for item in attachments if item is not None]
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
    return files, metadata
