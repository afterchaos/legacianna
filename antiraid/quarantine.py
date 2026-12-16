from __future__ import annotations
"""Legacy journal support. Quarantine is no longer called by live protection or UI.

Keep old snapshot operations readable so restrictions can be retired safely.
"""
import logging
from datetime import datetime
import discord
from antiraid.repository import decoded
from security.policy import SecurityError, SENSITIVE_MASK, is_security_owner, is_moderation_exempt
from protection.common.permissions import BLOCKED, restore_fields
log = logging.getLogger("legacianna.antiraid")

class QuarantineService:
    async def read(self, guild, resource, channel_id, target_id):
        if resource == 'quarantine_roles':
            member = await guild.fetch_member(target_id)
            return {'roles': sorted(role.id for role in member.roles if not role.managed and not role.is_default())}
        if resource == 'invites':
            fresh = await self.bot.fetch_guild(guild.id)
            return {'value': 'INVITES_DISABLED' in fresh.features}
        if resource == 'role':
            member = await guild.fetch_member(target_id)
            return {'value': any(role.id == channel_id for role in member.roles)}
        channel = await guild.fetch_channel(channel_id)
        if resource == 'slowmode':
            return {'value': channel.slowmode_delay}
        target = guild.get_role(target_id) or await guild.fetch_member(target_id)
        overwrite = channel.overwrites_for(target)
        return {**dict(overwrite), 'view_channel': overwrite.view_channel,
                '_exists': target in channel.overwrites}


    async def write(self, guild, resource, channel_id, target_id, values, *, remove_empty=False, restoring=False):
        reason = 'Legacy Security • AntiRaid'
        if resource == 'quarantine_roles':
            member = await guild.fetch_member(target_id)
            roles = {role.id: role for role in await guild.fetch_roles()}
            if not restoring and (len(values['roles']) != 1 or values['roles'][0] not in roles or
                    roles[values['roles'][0]].managed or roles[values['roles'][0]].permissions.value):
                raise SecurityError('O cargo de quarentena não está disponível ou deixou de ser um cargo dedicado sem permissões.')
            me = guild.me
            if not restoring and any((r.managed or r.is_default()) and r.permissions.administrator for r in member.roles):
                raise SecurityError('Administrador permanece em um cargo que não pode ser removido.')
            top = max((roles[r.id].position for r in me.roles if r.id in roles), default=0)
            if member.id in {guild.owner_id, me.id} or any(
                    roles[r.id].position >= top for r in member.roles if r.id in roles and not roles[r.id].is_default()):
                raise SecurityError('Hierarquia insuficiente para trocar os cargos do membro.')
            desired = [roles[number] for number in values['roles'] if number in roles
                       and not roles[number].managed and not roles[number].is_default()
                       and roles[number].position < top and not roles[number].permissions.value & SENSITIVE_MASK]
            # Managed roles cannot be removed. Never overwrite their membership or @everyone.
            kept = [r for r in member.roles if r.managed and not r.is_default()]
            await member.edit(roles=kept + desired, reason=reason)
            return
        if resource == 'invites':
            await guild.edit(invites_disabled=values['value'], reason=reason)
            return
        if resource == 'role':
            member = await guild.fetch_member(target_id)
            role = guild.get_role(channel_id)
            if role is None or guild.me is None or role >= guild.me.top_role or member.top_role >= guild.me.top_role:
                raise SecurityError('Hierarquia insuficiente para alterar quarentena.')
            if values['value'] and (role.permissions.value or role.managed or role.is_default()):
                raise SecurityError('O cargo de quarentena deixou de ser um cargo dedicado sem permissões.')
            method = member.add_roles if values['value'] else member.remove_roles
            await method(role, reason=reason, atomic=True)
            return
        channel = await guild.fetch_channel(channel_id)
        if resource == 'slowmode':
            await channel.edit(slowmode_delay=values['value'], reason=reason)
            return
        target = guild.get_role(target_id) or await guild.fetch_member(target_id)
        overwrite = channel.overwrites_for(target)
        overwrite.update(**{key: value for key, value in values.items() if not key.startswith('_')})
        await channel.set_permissions(target, overwrite=None if remove_empty and overwrite.is_empty() else overwrite, reason=reason)


    async def change(self, guild, settings, scope, resource, channel_id, target_id, values):
        current = await self.read(guild, resource, channel_id, target_id)
        unchanged = all(current.get(key) == value for key, value in values.items())
        if unchanged and resource != 'quarantine_roles':
            return
        original = {key: current.get(key) for key in values}
        if resource == 'quarantine_roles':
            original['roles'] = [number for number in original['roles'] if number not in values['roles']]
        original['_exists'] = current.get('_exists', True)
        row = await self.repo.snapshot(guild.id, scope, resource, channel_id, target_id, original, values)
        if row is None:
            return
        try:
            if not unchanged:
                await self.write(guild, resource, channel_id, target_id, values)
        except Exception as error:
            await self.repo.mark(row['id'], 'failed', type(error).__name__)
            await self.failure(guild, settings, f'Aplicação de {resource}', error)
        else:
            await self.repo.mark(row['id'], 'applied')


    async def restore(self, guild, settings, scope):
        failures, conflicts = 0, 0
        for row in await self.repo.snapshots(guild.id, scope):
            try:
                original, applied = decoded(row['original']), decoded(row['applied'])
                current = await self.read(guild, row['resource'], row['channel_id'], row['target_id'])
                values, changed = restore_fields(current, original, applied)
                if values:
                    if row['resource'] == 'quarantine_roles':
                        roles = {role.id: role for role in await guild.fetch_roles()}
                        withheld = [number for number in values['roles'] if number in roles
                                    and roles[number].permissions.value & SENSITIVE_MASK]
                        if withheld:
                            await self.notify(guild, settings, 'AntiRaid • cargos de poder não devolvidos',
                                f'Membro `{row["target_id"]}` • cargos `{withheld}` exigem atribuição manual após revisão.')
                    await self.write(guild, row['resource'], row['channel_id'], row['target_id'], values,
                                     remove_empty=not original.get('_exists', True), restoring=True)
                await self.repo.mark(row['id'], 'conflict' if changed else 'restored')
                conflicts += bool(changed)
            except discord.NotFound:
                # Deleted resources and departed members need no permission rollback.
                await self.repo.mark(row['id'], 'restored', 'resource_absent')
            except Exception as error:
                failures += 1
                await self.repo.mark(row['id'], 'failed', type(error).__name__)
                await self.failure(guild, settings, f'Restauração de {row["resource"]}', error)
        if conflicts:
            await self.notify(guild, settings, 'AntiRaid • alterações preservadas',
                              f'{conflicts} configurações foram alteradas durante a contenção e exigem revisão.')
        return failures, conflicts


    async def quarantine(self, member, settings, state, *, review, reason, effective_permissions=None):
        if is_moderation_exempt(member.guild, member.id):
            return
        guild = member.guild
        row = await self.repo.quarantine(guild.id, member.id)
        if row and (effective_permissions is None or row['status'] == 'active'):
            current_roles = {r.id for r in member.roles if not r.managed and not r.is_default()}
            if row['status'] != 'uncontainable' and current_roles != {row['role_id']}:
                await self.rejoin(member, settings, row)
            return
        degraded = False
        try:
            self.validate_setup(guild, settings)
            role = guild.get_role(settings['quarantine_role_id'])
            if role is None or role.is_default() or role.managed or role.permissions.value or role >= guild.me.top_role:
                raise SecurityError('Cargo legado indisponível para reprodução do registro antigo.')
        except SecurityError:
            if effective_permissions is None or not settings['quarantine_role_id']:
                raise
            if guild.me is None:
                raise SecurityError('O membro do bot ainda não está disponível para validar a hierarquia.') from None
            # A confirmed attacker must still be isolated when the attack deleted our control channels/role.
            role = guild.get_role(settings['quarantine_role_id'])
            if role and (role.managed or role.permissions.value or role >= guild.me.top_role):
                role = None
            degraded = True
        managed_admin = any((r.managed or r.is_default()) and r.permissions.administrator for r in member.roles)
        if member.id in {guild.owner_id, guild.me.id} or managed_admin or member.top_role >= guild.me.top_role:
            await self.repo.create_quarantine(member, role.id if role else settings['quarantine_role_id'], state.get('incident_id'), True, reason)
            await self.repo.quarantine_status(guild.id, member.id, 'uncontainable')
            await self.failure(guild, settings, f'Quarentena do membro {member.id}', SecurityError('Administrador ou hierarquia incompatível'))
            return
        scope = f'quarantine:{member.id}'
        await self.repo.reset_scope(guild.id, scope)
        await self.repo.create_quarantine(member, role.id if role else settings['quarantine_role_id'], state.get('incident_id'), review or member.bot, reason)
        await self.apply_quarantine(member, settings, scope, role, degraded=degraded)


    async def apply_quarantine(self, member, settings, scope, role, *, degraded=False):
        guild = member.guild
        failures = 0
        if role is not None:
            # One durable intent and one member PATCH replace all removable roles.
            await self.change(guild, settings, scope, 'quarantine_roles', 0, member.id, {'roles': [role.id]})
        # The quarantine role is configured once per channel, shared by all isolated members.
        for channel in guild.channels:
            if isinstance(channel, discord.CategoryChannel):
                continue
            try:
                if role is not None:
                    await self.protect_quarantine_channel(channel, settings, role)
                    # Explicit member/managed-role allows override a role denial on Discord.
                    targets = [member] + [item for item in member.roles if item.managed]
                    if any(any(getattr(channel.overwrites_for(target), key) is True for key in BLOCKED)
                           for target in targets):
                        await self.change(guild, settings, scope, 'overwrite', channel.id, member.id,
                                          self.quarantine_permissions(channel.id, settings))
                else:
                    # Emergency fallback when a structural attack destroyed the quarantine role.
                    values = self.quarantine_permissions(channel.id, settings)
                    await self.change(guild, settings, scope, 'overwrite', channel.id, member.id, values)
            except Exception as error:
                failures += 1
                await self.failure(guild, settings, f'Quarentena no canal {channel.id}', error)
        try:
            if member.voice and member.voice.channel:
                await member.move_to(None, reason='Legacy Security • AntiRaid')
        except Exception as error:
            failures += 1
            await self.failure(guild, settings, 'Cargo ou desconexão de voz', error)
        pending = await self.repo.snapshots(guild.id, scope)
        if role is not None:
            pending += await self.repo.snapshots(guild.id, f'quarantine-role:{role.id}')
        partial = degraded or failures or any(r['status'] in {'pending', 'failed', 'conflict'} for r in pending)
        await self.repo.quarantine_status(guild.id, member.id, 'partial' if partial else 'active')
        await self.notify(guild, settings, 'AntiRaid • quarentena',
            f'Membro `{member.id}` • {"contenção parcial; revisar" if partial else "acesso restrito"}. Use /seguranca quarentena acao:liberar para revisão.')

    def quarantine_permissions(self, channel_id, settings):
        values = {**BLOCKED, 'view_channel': channel_id == settings['verification_channel_id']}
        if channel_id == settings['verification_channel_id']:
            values.update(read_message_history=True, use_application_commands=True)
        return values

    async def protect_quarantine_channel(self, channel, settings, role):
        values = self.quarantine_permissions(channel.id, settings)
        current = channel.overwrites_for(role)
        if all(getattr(current, key) == value for key, value in values.items()):
            return
        await self.change(channel.guild, settings, f'quarantine-role:{role.id}', 'overwrite', channel.id, role.id, values)


    async def rejoin(self, member, settings, row):
        if is_moderation_exempt(member.guild, member.id):
            return
        guild = member.guild
        role = guild.get_role(row['role_id'])
        if role is None or role.permissions.value or role.managed or role.is_default():
            raise SecurityError('Revise o cargo de quarentena antes de reaplicar as restrições.')
        if member.top_role >= guild.me.top_role or any(
                (r.managed or r.is_default()) and r.permissions.administrator for r in member.roles):
            await self.repo.quarantine_status(guild.id, member.id, 'uncontainable')
            await self.failure(guild, settings, 'Reentrada de membro em quarentena', SecurityError('Hierarquia ou Administrador'))
            return
        scope = f'quarantine:{member.id}'
        for snapshot in await self.repo.snapshots(guild.id, scope):
            try:
                original, applied = decoded(snapshot['original']), decoded(snapshot['applied'])
                if snapshot['resource'] == 'quarantine_roles':
                    await self.repo.mark(snapshot['id'], 'pending')
                    await self.write(guild, snapshot['resource'], 0, member.id, applied)
                    await self.repo.mark(snapshot['id'], 'applied')
                    continue
                current = await self.read(guild, snapshot['resource'], snapshot['channel_id'], snapshot['target_id'])
                values = {key: value for key, value in applied.items()
                          if current.get(key) != value and current.get(key) == original.get(key)}
                conflict = any(current.get(key) not in (value, original.get(key)) for key, value in applied.items())
                if values:
                    await self.repo.mark(snapshot['id'], 'pending')
                    await self.write(guild, snapshot['resource'], snapshot['channel_id'], snapshot['target_id'], values)
                await self.repo.mark(snapshot['id'], 'conflict' if conflict else 'applied')
            except Exception as error:
                await self.repo.mark(snapshot['id'], 'failed', type(error).__name__)
                await self.failure(guild, settings, 'Reaplicação de quarentena na reentrada', error)
        await self.apply_quarantine(member, settings, scope, role)


    async def release(self, guild, user_id, settings, *, automatic=False):
        row = await self.repo.quarantine(guild.id, user_id)
        if not row:
            raise SecurityError('Este membro não está em quarentena.')
        if automatic:
            member = await guild.fetch_member(user_id)
            now = discord.utils.utcnow()
            if row['manual_review'] or row['status'] != 'active' or member.bot or member.guild_permissions.administrator:
                raise SecurityError('Este caso exige aprovação manual da equipe.')
            if (now - max(row['created_at'], member.joined_at)).total_seconds() < settings['minimum_stay']:
                raise SecurityError('Aguarde o tempo mínimo de permanência antes de verificar novamente.')
            if (now - member.created_at).total_seconds() < settings['verification_days'] * 86400:
                raise SecurityError('Sua conta exige aprovação manual da equipe; idade sozinha não confirma abuso.')
            state = await self.repo.state(guild.id)
            if state['level'] >= 2:
                raise SecurityError('Aguarde o fim da contenção ou solicite aprovação manual da equipe.')
        failures, conflicts = await self.restore(guild, settings, f'quarantine:{user_id}')
        if failures or conflicts:
            await self.repo.quarantine_status(guild.id, user_id, 'review')
            raise SecurityError('Restauração parcial. Revise as permissões do membro antes de encerrar a quarentena.')
        if not automatic:
            await self.release_timeout(guild, user_id, settings)
        await self.repo.quarantine_status(guild.id, user_id, 'released')
        await self.notify(guild, settings, 'AntiRaid • liberação', f'Membro `{user_id}` liberado após {"verificação das condições" if automatic else "aprovação manual"}.')


    async def release_timeout(self, guild, user_id, settings):
        for row in await self.repo.attacker_timeouts(guild.id, user_id):
            try:
                target = await guild.fetch_member(user_id)
                applied = datetime.fromisoformat(decoded(row['applied'])['until'])
                if target.timed_out_until is None or abs((target.timed_out_until - applied).total_seconds()) > .001:
                    await self.repo.mark(row['id'], 'conflict')
                    continue
                previous = decoded(row['original'])['until']
                previous = datetime.fromisoformat(previous) if previous else None
                await target.timeout(previous if previous and previous > discord.utils.utcnow() else None,
                                     reason='Legacy Security • liberação manual após revisão')
                await self.repo.mark(row['id'], 'restored')
            except discord.HTTPException as error:
                await self.repo.mark(row['id'], 'failed', type(error).__name__)
                await self.failure(guild, settings, 'Liberação de timeout', error)
                raise SecurityError('Não foi possível liberar o timeout; corrija as permissões e tente novamente.') from None


