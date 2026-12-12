import asyncio
import logging

import aiohttp
import discord

from moderation.evidence import collect
from moderation.rules import LABELS, STATUSES, authorized, reason_text, target_allowed
from protection.common.actions import apply_timeout
from protection.common.coordination import coordinator
from protection.common.log_channels import private_log_channel
from security.policy import SecurityError

log = logging.getLogger('legacianna.moderation')


def case_embed(case):
    status = case['status']
    color = 0xe7b640 if status in {'applied', 'preserved'} else 0xed4245 if status in {'failed', 'uncertain'} else 0x5865f2
    card = discord.Embed(title=f'Caso #{case["id"]} • {LABELS[case["action"]]}', color=color,
        description=discord.utils.escape_mentions(case['reason'])[:1000], timestamp=case['created_at'])
    card.add_field(name='Membro', value=f'<@{case["target_id"]}>\n`{case["target_id"]}`')
    card.add_field(name='Responsável', value=f'<@{case["actor_id"]}>\n`{case["actor_id"]}`')
    card.add_field(name='Resultado', value=STATUSES[status], inline=False)
    if case.get('deadline'):
        card.add_field(name='Fim do timeout', value=f'<t:{int(case["deadline"].timestamp())}:F> • <t:{int(case["deadline"].timestamp())}:R>', inline=False)
    source = case.get('source') or {}
    if source.get('url'):
        card.add_field(name='Mensagem registrada', value=f'[Abrir mensagem original]({source["url"]})\nAutor: `{source["author_id"]}`', inline=False)
        if source.get('content'):
            card.add_field(name='Conteúdo preservado', value=discord.utils.escape_mentions(source['content'])[:1000], inline=False)
        if source.get('stickers'):
            card.add_field(name='Stickers da mensagem', value='\n'.join(f'{item["name"]} (`{item["id"]}`)' for item in source['stickers'])[:1000], inline=False)
    evidence = case.get('evidence') or []
    links = list(dict.fromkeys(item['message_url'] for item in evidence if item.get('message_url')))
    if links:
        card.add_field(name='Provas preservadas', value='\n'.join(f'[Registro {index}]({url})' for index, url in enumerate(links[-10:], 1)), inline=False)
    elif evidence:
        card.add_field(name='Provas', value='Arquivos anexados a este registro.', inline=False)
    elif not source:
        card.add_field(name='Provas', value='Não anexadas. Use /moderacao provas para complementar o caso.', inline=False)
    if case.get('error'):
        card.add_field(name='Detalhes', value=case['error'][:500], inline=False)
    card.set_footer(text='Legacianna • moderação e evidências')
    return card


async def send_proof_files(channel, case_id, files, record):
    if not files:
        return record
    return await channel.send(content=f'Provas do caso **#{case_id}**', files=files,
        allowed_mentions=discord.AllowedMentions.none())


class ModerationService:
    def __init__(self, bot, repository):
        self.bot, self.repo = bot, repository
        self.case_locks = [asyncio.Lock() for _ in range(64)]

    def log_channel(self, guild, settings, action=None):
        channel_id = (settings.get('timeout_removal_channel_id') if action == 'untimeout' else None) or settings['log_channel_id']
        channel = guild.get_channel(channel_id)
        if not private_log_channel(guild, channel) or (action != 'untimeout' and not channel.permissions_for(guild.me).attach_files):
            raise SecurityError('Configure um canal privado de logs acessível ao bot, com Enviar mensagens, Inserir links e Anexar arquivos.')
        return channel

    async def access(self, guild, actor_id, action):
        settings = await self.repo.settings(guild.id, fresh=True)
        actor = await guild.fetch_member(actor_id)
        if not authorized(guild, actor, action, settings):
            raise SecurityError('Você não está autorizado a banir.' if action in {'ban', 'unban'} else 'Você não está autorizado a aplicar ou remover timeout.')
        return actor, settings

    async def execute(self, guild, actor_id, target_id, action, reason, request_id, attachments=(), message_link=None, delta=None):
        reason = reason_text(reason)
        async with coordinator(self.bot).actor(guild.id, target_id):
            actor, settings = await self.access(guild, actor_id, action)
            me = await guild.fetch_member(self.bot.user.id)
            channel = self.log_channel(guild, settings, action)
            if action == 'unban':
                if not me.guild_permissions.ban_members:
                    raise SecurityError('O bot precisa de Banir membros para remover banimentos.')
                target = (await guild.fetch_ban(discord.Object(id=target_id))).user
            else:
                target = await guild.fetch_member(target_id)
                target_allowed(guild, actor, target, me, action)
            files, evidence, source = await collect(guild, actor, attachments, message_link)
            if action in {'ban', 'timeout'} and settings['require_evidence'] and not (files or source):
                raise SecurityError('Anexe pelo menos uma prova ou informe o link da mensagem.')
            previous = getattr(target, 'timed_out_until', None)
            deadline = discord.utils.utcnow() + delta if delta else None
            if action == 'untimeout' and not target.is_timed_out():
                raise SecurityError('Este membro não está em timeout.')
            case = await self.repo.claim(guild.id, request_id, actor.id, target_id, action, reason,
                deadline=deadline, previous=previous, source=source)
            if case is None:
                raise SecurityError('Esta solicitação já foi registrada. Consulte o histórico antes de repetir.')
            try:
                proof_log = await channel.send(embed=case_embed({**case, 'evidence': evidence}), allowed_mentions=discord.AllowedMentions.none())
                await self.repo.set_log(case['id'], channel.id, proof_log.id, [])
                case.update(log_channel_id=channel.id, log_message_id=proof_log.id)
                photos = await send_proof_files(channel, case['id'], files, proof_log)
                stored = [dict(item, message_url=photos.jump_url, added_by=actor.id, request_id=request_id) for item in evidence]
                await self.repo.set_log(case['id'], channel.id, proof_log.id, stored)
                case.update(log_channel_id=channel.id, log_message_id=proof_log.id, evidence=stored)
            except Exception:
                await self.repo.finish(case['id'], 'failed', 'Falha ao preservar as provas; punição não executada.')
                raise SecurityError('Não foi possível registrar as provas. Nenhuma punição foi executada.') from None
            audit_reason = f'Legacianna Mod #{case["id"]} • responsável {actor.id} • {reason}'[:500]
            try:
                # Recheck permissions and hierarchy after uploading evidence.
                actor, settings = await self.access(guild, actor_id, action)
                me = await guild.fetch_member(self.bot.user.id)
                if action != 'unban':
                    target = await guild.fetch_member(target_id)
                    target_allowed(guild, actor, target, me, action)
                if action == 'ban':
                    await guild.ban(target, reason=audit_reason, delete_message_seconds=0)
                    status = 'applied'
                elif action == 'unban':
                    if not me.guild_permissions.ban_members:
                        raise SecurityError('O bot perdeu a permissão Banir membros.')
                    await guild.unban(target, reason=audit_reason)
                    status = 'applied'
                elif action == 'untimeout':
                    await target.timeout(None, reason=audit_reason)
                    status = 'applied'
                else:
                    async def before(current, until):
                        return None
                    result = await apply_timeout(guild, target, me, deadline, reason=audit_reason, before=before)
                    if result == 'blocked':
                        raise SecurityError('O Discord não permite aplicar timeout a este membro.')
                    status = 'preserved' if result == 'preserved' else 'applied'
                    if status == 'preserved':
                        case['deadline'] = target.timed_out_until
                error = None
            except SecurityError as failure:
                status, error = 'failed', str(failure)
            except discord.HTTPException as failure:
                status = 'uncertain' if failure.status >= 500 else 'failed'
                error = f'Discord HTTP {failure.status}, código {failure.code}. Confira permissões, hierarquia e estado do membro.'
            except (aiohttp.ClientError, OSError, TimeoutError):
                status, error = 'uncertain', 'Conexão interrompida. Confira o estado do membro antes de repetir.'
            await self.repo.finish(case['id'], status, error, deadline=case.get('deadline'))
            case.update(status=status, error=error)
            await self.sync_log(guild, case)
            if status == 'applied' and settings['notify_dm']:
                try:
                    await target.send(f'**{guild.name} • {LABELS[action]}**\nCaso #{case["id"]}\nMotivo: {reason}' +
                        (f'\nAté <t:{int(deadline.timestamp())}:F>.' if deadline else ''), allowed_mentions=discord.AllowedMentions.none())
                except discord.HTTPException:
                    log.info('moderation_dm_unavailable case=%s', case['id'])
            return case

    async def sync_log(self, guild, case):
        async with self.case_locks[case['id'] % len(self.case_locks)]:
            await self._sync_log(guild, case)

    async def _sync_log(self, guild, case):
        try:
            latest = await self.repo.get(guild.id, case['id'])
            if latest is not None:
                case = latest
            channel = guild.get_channel(case.get('log_channel_id')) if case.get('log_channel_id') else self.log_channel(guild, await self.repo.settings(guild.id), case['action'])
            if not private_log_channel(guild, channel):
                raise SecurityError('Canal de registros indisponível ou público.')
            if case.get('log_message_id'):
                message = channel.get_partial_message(case['log_message_id'])
                await message.edit(embed=case_embed(case), allowed_mentions=discord.AllowedMentions.none())
            else:
                message = await channel.send(embed=case_embed(case), allowed_mentions=discord.AllowedMentions.none())
                await self.repo.set_log(case['id'], channel.id, message.id, case['evidence'])
            await self.repo.synced(case['id'])
        except Exception:
            log.exception('moderation_log_pending case=%s', case['id'])

    async def add_proofs(self, guild, actor_id, case_id, request_id, attachments, message_link=None):
        async with self.case_locks[case_id % len(self.case_locks)]:
            case = await self.repo.get(guild.id, case_id)
            if case is None:
                raise SecurityError('Caso não encontrado neste servidor.')
            actor, settings = await self.access(guild, actor_id, case['action'])
            if case['status'] == 'pending':
                raise SecurityError('Aguarde a conclusão da punição antes de complementar as provas.')
            if any(item.get('request_id') == request_id for item in case['evidence']):
                raise SecurityError('Estas provas já foram registradas.')
            files, evidence, source = await collect(guild, actor, attachments, message_link)
            if not files and not source:
                raise SecurityError('Anexe uma prova ou informe o link de uma mensagem.')
            channel = self.log_channel(guild, settings)
            proof_case = {**case, 'reason': f'Complemento de provas • caso #{case_id}', 'source': source, 'evidence': evidence}
            record = await channel.send(embed=case_embed(proof_case), allowed_mentions=discord.AllowedMentions.none())
            message = await send_proof_files(channel, case_id, files, record)
            evidence = [dict(item, message_url=message.jump_url, added_by=actor_id, request_id=request_id, source=source) for item in evidence or [{}]]
            await self.repo.add_evidence(guild.id, case_id, evidence, request_id)
            case = await self.repo.get(guild.id, case_id)
            await self._sync_log(guild, case)
            return case

    async def audit(self, entry):
        action = None
        if entry.action == discord.AuditLogAction.ban:
            action = 'ban'
        elif entry.action == discord.AuditLogAction.unban:
            action = 'unban'
        elif entry.action == discord.AuditLogAction.member_update:
            before = getattr(entry.before, 'timed_out_until', None)
            after = getattr(entry.after, 'timed_out_until', None)
            if before != after:
                action = 'timeout' if after else 'untimeout'
        actor_id = getattr(entry, 'user_id', None) or getattr(getattr(entry, 'user', None), 'id', None)
        target_id = getattr(entry.target, 'id', None)
        if action is None or actor_id is None or target_id is None:
            return
        if actor_id == self.bot.user.id and (entry.reason or '').startswith('Legacianna Mod #'):
            return
        settings = await self.repo.settings(entry.guild.id)
        if not (settings['log_channel_id'] or action == 'untimeout' and settings.get('timeout_removal_channel_id')):
            return
        deadline = getattr(entry.after, 'timed_out_until', None) if action == 'timeout' else None
        case = await self.repo.claim(entry.guild.id, f'audit:{entry.id}', actor_id, target_id, action,
            entry.reason or 'Ação registrada na auditoria do Discord; motivo não informado.', deadline=deadline)
        if case:
            await self.repo.finish(case['id'], 'applied')
            case.update(status='applied')
            await self.sync_log(entry.guild, case)
