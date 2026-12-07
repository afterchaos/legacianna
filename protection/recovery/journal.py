from __future__ import annotations
import logging
from datetime import timedelta
import discord
from antiraid.repository import decoded
from security.policy import SecurityError
from protection.recovery.template import inventory_channels
log = logging.getLogger("legacianna.antiraid.recovery")

class RecoveryJournal:
    async def checkpoint(self, job):
        if job['guild_id'] in self.disturbed or job['id'] in self.loss:
            raise SecurityError('Nova atividade estrutural ou perda de conexão: a recuperação foi pausada.')
        await self.repo.heartbeat(job['id'])


    async def reconcile(self, guild, job, row, intent):
        if row['operation'] == 'create_message':
            channel = await guild.fetch_channel(intent['channel_id'])
            matches = [message.id async for message in channel.history(limit=20)
                       if message.author.id == self.cog.bot.user.id and message.content == intent['name']]
            if len(matches) == 1:
                return {'id': matches[0]}
            raise SecurityError('A publicação da verificação tem resultado incerto; revise o canal antes de retomar.')
        reason = f'Legacy restore {job["id"]} {row["step_key"]}'
        found = set()
        async for entry in guild.audit_logs(limit=100, after=row['created_at']-timedelta(seconds=5)):
            actor = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
            if actor == self.cog.bot.user.id and entry.reason == reason and getattr(entry.target, 'id', None):
                found.add(entry.target.id)
        if len(found) == 1:
            number = found.pop()
            existing = await guild.fetch_roles() if row['operation'] == 'create_role' else await inventory_channels(
                guild, {r.id: r for r in await guild.fetch_roles()})
            target = next((item for item in existing if item.id == number), None)
            if target is not None and target.name == intent['name']:
                return {'id': number}
        raise SecurityError(f'Etapa {row["step_key"]} com resultado incerto. Nenhuma criação será repetida às cegas; revise a auditoria.')


    async def step(self, guild, job, key, operation, intent, action):
        await self.checkpoint(job)
        row = await self.repo.step(job['id'], key, operation, intent)
        if row is None:
            row = await self.repo.get_step(job['id'], key)
            if row['status'] == 'applied':
                return decoded(row['result'])
            if row['status'] == 'pending' and operation.startswith('create_'):
                result = await self.reconcile(guild, job, row, intent)
                await self.repo.finish_step(job['id'], key, result)
                return result
        reason = f'Legacy restore {job["id"]} {key}'
        if guild.id in self.disturbed or job['id'] in self.loss:
            raise SecurityError('Reconstrução interrompida antes da próxima modificação.')
        try:
            result = await action(reason)
        except discord.NotFound:
            if operation.startswith('delete_'):
                result = {'deleted': True}
            else:
                raise
        except discord.HTTPException as error:
            if 400 <= error.status < 500 and error.status != 429:
                await self.repo.fail_step(job['id'], key, f'HTTP {error.status} / {error.code}')
            raise
        result = {'id': result.id} if hasattr(result, 'id') else result or {'done': True}
        await self.repo.finish_step(job['id'], key, result)
        return result


