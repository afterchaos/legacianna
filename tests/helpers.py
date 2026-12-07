"""Shared Discord and database doubles for the current protection tests."""
import asyncio
import copy
from contextlib import asynccontextmanager
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock

import discord

from cogs.security import Security
from cogs.protection_panel import ProtectionPanel
from security.repository import Repository
from security.service import SecurityService


class Role:
    def __init__(self, guild, role_id=20, position=3, managed=False, permissions=0):
        self.guild, self.id, self.position, self.managed = guild, role_id, position, managed
        self.permissions = discord.Permissions(permissions)

    def is_default(self):
        return False

    def __ge__(self, other):
        return self.position >= other.position


def member(guild, number, position, roles=None):
    result = NS(guild=guild, id=number, top_role=Role(guild, number+100, position),
                roles=roles or [], guild_permissions=discord.Permissions.all())
    async def add(role, **kwargs):
        if role not in result.roles:
            result.roles.append(role)
    async def remove(role, **kwargs):
        if role in result.roles:
            result.roles.remove(role)
    result.add_roles = AsyncMock(side_effect=add)
    result.remove_roles = AsyncMock(side_effect=remove)
    return result


class MemoryRepository(Repository):
    def __init__(self):
        self.config = dict(enabled=True, log_channel_id=70, block_admin_activation=False,
                           mass_threshold=5, restore_removals=False, approval_channel_id=71)
        self.users = {2: 2, 3: 2}
        self.protections, self.authorizations, self.logs = {}, {}, []
        self.lock = asyncio.Lock()
        self.failed = False

    @asynccontextmanager
    async def transaction(self, guild_id):
        if self.failed:
            raise OSError('simulated database outage')
        async with self.lock:
            snapshot = copy.deepcopy((self.config, self.users, self.protections, self.authorizations, self.logs))
            try:
                yield self
            except BaseException:
                self.config, self.users, self.protections, self.authorizations, self.logs = snapshot
                raise

    async def settings(self, c, guild_id):
        return self.config.copy()

    async def protected(self, c, guild_id, role_id):
        return self.protections.get(role_id)

    async def log(self, c, guild_id, actor_id, action, **kwargs):
        self.logs.append((guild_id, actor_id, action, kwargs))
        return len(self.logs)

    async def fetchrow(self, sql, *args):
        if sql.startswith('SELECT s.enabled'):
            permission = self.authorizations.get((args[1], args[2]), {})
            return dict(enabled=self.config['enabled'], observe=self.config.get('observe', False), log_channel_id=self.config['log_channel_id'],
                        is_protected=args[2] in self.protections,
                        can_grant=permission.get('can_grant', False), can_revoke=permission.get('can_revoke', False))
        if 'FROM role_permissions' in sql:
            return self.authorizations.get((args[1], args[2]))
        if 'FROM trusted_users' in sql:
            return {'trust_level': self.users[args[1]]} if args[1] in self.users else None
        raise AssertionError(sql)

    async def fetch(self, sql, *args):
        if 'FROM role_permissions' in sql:
            rows = [{'user_id': user_id, **value} for (user_id, role_id), value in sorted(self.authorizations.items())
                    if role_id == args[1] and (value['can_grant'] or value['can_revoke'])]
            return rows[args[3]:args[3]+args[2]]
        if 'FROM protected_roles' in sql:
            rows = [{'role_id': role_id, **value} for role_id, value in sorted(self.protections.items())]
            if 'ANY($2' in sql:
                return [row for row in rows if row['role_id'] in args[1]] if self.config['enabled'] else []
            return rows[args[2]:args[2]+args[1]]
        if 'FROM security_logs' in sql:
            rows = [dict(id=index+1, executor_id=actor_id, target_id=details.get('target_id'),
                         role_id=details.get('role_id'), action=action, created_at=discord.utils.utcnow(),
                         result=details.get('details', {}).get('result'))
                    for index, (_, actor_id, action, details) in enumerate(self.logs)]
            return rows[args[2]:args[2]+args[1]]
        raise AssertionError(sql)

    async def execute(self, sql, *args):
        if sql.startswith('INSERT INTO security_settings'):
            return
        if sql.startswith('UPDATE security_settings SET '):
            key = sql.split(' SET ', 1)[1].split('=', 1)[0]
            self.config[key] = args[1]
        elif sql.startswith('INSERT INTO protected_roles'):
            self.protections.setdefault(args[1], {'requires_approval': args[2]})
        elif sql.startswith('DELETE FROM protected_roles'):
            self.protections.pop(args[1], None)
            self.authorizations = {key: value for key, value in self.authorizations.items() if key[1] != args[1]}
        elif sql.startswith('INSERT INTO role_permissions'):
            self.authorizations[(args[1], args[2])] = {'can_grant': args[3], 'can_revoke': args[4]}
        elif sql.startswith('DELETE FROM role_permissions'):
            self.authorizations.pop((args[1], args[2]), None)
        elif sql.startswith('INSERT INTO trusted_users'):
            self.users.setdefault(args[1], args[2])
        elif sql.startswith('DELETE FROM trusted_users'):
            self.users.pop(args[1], None)
            self.authorizations = {key: value for key, value in self.authorizations.items() if key[0] != args[1]}
        else:
            raise AssertionError(sql)


class SecurityFixture:
    async def asyncSetUp(self):
        self.guild = NS(id=10, owner_id=1, channels=[])
        self.actor = member(self.guild, 2, 8)
        self.reviewer = member(self.guild, 3, 9)
        self.target = member(self.guild, 4, 1)
        self.proprietor = member(self.guild, 1, 12)
        self.bot_member = member(self.guild, 99, 10)
        self.guild.me = self.bot_member
        self.role = Role(self.guild)
        self.members = {item.id: item for item in (self.actor, self.reviewer, self.target, self.proprietor, self.bot_member)}
        self.guild.fetch_member = AsyncMock(side_effect=lambda number: self.members[number])
        self.guild.fetch_roles = AsyncMock(side_effect=lambda: [self.role])
        self.bot = NS(user=NS(id=99), intents=NS(members=True), security_log_channels={}, security_overflow=False)
        self.repo = MemoryRepository()
        self.audit = Mock()
        self.service = SecurityService(self.bot, self.repo, self.audit)


class PanelFixture:
    async def asyncSetUp(self):
        self.fixture = SecurityFixture()
        await self.fixture.asyncSetUp()
        self.repo, self.guild = self.fixture.repo, self.fixture.guild
        self.guild.get_member = Mock(side_effect=lambda user_id: self.fixture.members.get(user_id))
        self.guild.get_role = Mock(side_effect=lambda role_id: self.fixture.role if role_id == self.fixture.role.id else None)
        self.channel = Mock(spec=discord.TextChannel)
        self.channel.id = 70
        self.channel.permissions_for = Mock(return_value=discord.Permissions.all())
        self.guild.get_channel = Mock(return_value=self.channel)
        self.guild.roles = [self.fixture.role]
        self.security = Security(self.fixture.bot)
        self.security.ready = True
        self.security.repo = self.repo
        self.security.service = self.fixture.service
        self.fixture.bot.get_cog = Mock(side_effect=lambda name: self.security if name == 'Security' else None)
        self.panel = ProtectionPanel(self.security, self.guild, 1)
        self.interaction = NS(guild=self.guild, guild_id=self.guild.id, user=self.fixture.proprietor,
            response=NS(is_done=Mock(return_value=True), defer=AsyncMock(), send_modal=AsyncMock()),
            edit_original_response=AsyncMock(), followup=NS(send=AsyncMock()))
        await self.panel.load()

    async def asyncTearDown(self):
        self.panel.stop()
        self.security.view.stop()
        for panel in self.security.panels:
            panel.stop()
