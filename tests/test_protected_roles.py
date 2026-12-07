from datetime import timedelta
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

import discord

import helpers as controls
import helpers as base
from cogs.protected_roles_panel import ProtectedRolesPanel
from security.guard import RoleGuard
from security.policy import SecurityError


class ProtectedRolesTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        f = controls.PanelFixture()
        await f.asyncSetUp()
        self.f = f
        self.core, self.repo, self.guild = f.security, f.repo, f.guild
        self.role, self.target, self.actor = f.fixture.role, f.fixture.target, f.fixture.actor
        self.interaction = f.interaction
        self.repo.config.update(enabled=True, mass_threshold=100)
        self.panel = ProtectedRolesPanel(self.core, self.guild, 1)
        self.guard = RoleGuard(self.core.service)
        self.number = 800
        await self.panel.load()

    async def asyncTearDown(self):
        self.panel.stop()
        await self.f.asyncTearDown()

    def item(self, row):
        if row == 0:
            return next(item for item in self.panel.children if isinstance(item, discord.ui.RoleSelect))
        if row == 1:
            return next(item for item in self.panel.children if getattr(item, 'label', None) in ('Proteger cargo', 'Desproteger cargo'))
        if row == 2:
            return next(item for item in self.panel.children if isinstance(item, discord.ui.UserSelect))
        return next(item for item in self.panel.children if item.row == 2 and isinstance(item, discord.ui.Select))

    def button(self, label):
        return next(item for item in self.panel.children if getattr(item, 'label', None) == label)

    async def protect(self):
        await self.item(0).action(self.interaction, self.role)
        await self.item(1).action(self.interaction)

    async def person(self, member):
        if self.panel.section != 'people':
            await self.panel.children[0].action(self.interaction, 'people')
        self.item(2)._values = [member]
        await self.item(2).callback(self.interaction)

    async def event(self, grant, actor=2, observed=None):
        before = NS(guild=self.guild, id=4, roles=[] if grant else [self.role])
        self.target.roles = [self.role] if grant else []
        observed = observed or discord.utils.utcnow()
        self.number += 1
        entry = NS(id=self.number, user=NS(id=actor), target=NS(id=4), reason=None, created_at=observed,
            before=NS(roles=[] if grant else [self.role]), after=NS(roles=[self.role] if grant else []))
        async def entries(**kwargs):
            yield entry
        self.guild.audit_logs = entries
        await self.guard.member(before, self.target, observed)

    async def test_register_role_and_permission_from_panel_without_whitelist_step(self):
        before = dict(self.repo.protections)
        await self.item(0).action(self.interaction, self.role)
        self.assertEqual(self.repo.protections, before)
        await self.item(1).action(self.interaction)
        self.assertIn(20, self.repo.protections)
        await self.person(self.target)
        self.assertNotIn((4, 20), self.repo.authorizations)
        await self.item(3).action(self.interaction, 'yes')
        self.assertEqual(self.repo.authorizations[(4, 20)], {'can_grant': True, 'can_revoke': True})
        self.assertEqual(self.repo.users[4], 1)
        await self.panel.children[0].action(self.interaction, 'role')
        self.assertEqual(self.item(0).default_values[0].id, 20)
        await self.panel.children[0].action(self.interaction, 'people')
        self.assertEqual(self.item(2).default_values[0].id, 4)
        self.assertTrue(next(option for option in self.item(3).options if option.value == 'yes').default)
        self.assertIn('<@4>', str(self.panel.card().to_dict()))

    async def test_single_unauthorized_grant_is_removed_below_mass_limit(self):
        await self.protect()
        await self.event(True)
        self.target.remove_roles.assert_awaited_once()
        self.assertEqual(self.target.roles, [])
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'success')

    async def test_single_unauthorized_removal_is_restored_even_if_mass_restore_off(self):
        await self.protect()
        self.repo.config['restore_removals'] = False
        await self.event(False)
        self.target.add_roles.assert_awaited_once()
        self.assertIn(self.role, self.target.roles)

    async def test_mass_removal_returns_only_protected_role_even_with_old_restore_flag(self):
        await self.protect()
        other = base.Role(self.guild, role_id=21)
        self.repo.config.update(mass_threshold=2, restore_removals=True)
        self.guild.fetch_roles = AsyncMock(return_value=[self.role, other])
        now = discord.utils.utcnow()
        entry = NS(id=2700, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
                   before=NS(roles=[self.role, other]), after=NS(roles=[]))
        async def entries(**kwargs):
            yield entry
        self.guild.audit_logs = entries
        self.target.roles = []
        await self.guard.member(NS(guild=self.guild, id=4, roles=[self.role, other]), self.target, now)
        self.assertEqual(self.target.roles, [self.role])
        self.target.add_roles.assert_awaited_once()
        self.assertTrue(any(row[2] == 'mass_role_attack' for row in self.repo.logs))

    async def test_explicit_permission_allows_grant_and_revoke(self):
        await self.protect()
        await self.core.service.authorize_protected(self.guild, self.interaction.user, 2, self.role, True)
        await self.event(True)
        await self.event(False)
        self.target.add_roles.assert_not_awaited()
        self.target.remove_roles.assert_not_awaited()

    async def test_permission_is_only_for_selected_person_and_role(self):
        await self.protect()
        await self.core.service.authorize_protected(self.guild, self.interaction.user, 3, self.role, True)
        await self.event(True, actor=2)
        self.target.remove_roles.assert_awaited_once()
        decision = await self.repo.protected_decision(self.repo, self.guild.id, 3, 99)
        self.assertFalse(decision['is_protected'])
        self.assertFalse(decision['can_grant'])

    async def test_revocation_only_removes_permission_for_selected_role(self):
        await self.protect()
        self.repo.authorizations[(2, 99)] = {'can_grant': True, 'can_revoke': True}
        await self.core.service.authorize_protected(self.guild, self.interaction.user, 2, self.role, True)
        await self.core.service.authorize_protected(self.guild, self.interaction.user, 2, self.role, False)
        self.assertIn((2, 99), self.repo.authorizations)
        self.assertIn(2, self.repo.users)
        await self.event(False)
        self.target.add_roles.assert_awaited_once()

    async def test_removing_protection_clears_linked_permissions(self):
        await self.protect()
        await self.person(self.actor)
        await self.item(3).action(self.interaction, 'yes')
        await self.panel.children[0].action(self.interaction, 'role')
        await self.item(1).action(self.interaction)
        self.assertNotIn(20, self.repo.protections)
        self.assertNotIn((2, 20), self.repo.authorizations)
        await self.event(False)
        self.target.add_roles.assert_not_awaited()

    async def test_owners_and_bot_are_exempt(self):
        await self.protect()
        await self.event(False, actor=1)
        await self.event(True, actor=99)
        self.target.add_roles.assert_not_awaited()
        self.target.remove_roles.assert_not_awaited()

    async def test_unknown_actor_does_not_guess_permission_or_punish(self):
        await self.protect()
        with patch('security.guard.match_role_audit', new=AsyncMock(return_value=None)):
            await self.event(False)
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][2], 'role_changes_unidentified')

    async def test_sensitive_role_removal_alerts_but_never_restores_privileges(self):
        await self.protect()
        self.role.permissions = discord.Permissions(administrator=True)
        await self.event(False)
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'unsafe_restore_skipped')
        await self.panel.load()
        self.assertIn('não são devolvidos automaticamente', str(self.panel.card().to_dict()))

    async def test_sensitive_role_unauthorized_grant_is_still_removed(self):
        await self.protect()
        self.role.permissions = discord.Permissions(administrator=True)
        await self.event(True)
        self.target.remove_roles.assert_awaited_once()

    async def test_expired_event_is_not_replayed(self):
        await self.protect()
        await self.event(False, observed=discord.utils.utcnow() - timedelta(seconds=60))
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'stale')

    async def test_old_ui_callback_cannot_change_new_selection(self):
        await self.protect()
        await self.person(self.actor)
        old = self.item(3)
        await self.person(self.target)
        with self.assertRaises(SecurityError):
            await old.action(self.interaction, 'yes')
        self.assertEqual(self.repo.authorizations, {})

    async def test_nonowner_cannot_protect_or_authorize(self):
        with self.assertRaises(SecurityError):
            await self.core.service.protect(self.guild, self.actor, self.role, True, 'test')
        with self.assertRaises(SecurityError):
            await self.core.service.authorize_protected(self.guild, self.actor, 3, self.role, True)

    async def test_authorization_write_is_rolled_back_if_log_fails(self):
        await self.protect()
        self.repo.log = AsyncMock(side_effect=OSError('offline'))
        with self.assertRaises(OSError):
            await self.core.service.authorize_protected(self.guild, self.interaction.user, 4, self.role, True)
        self.assertNotIn(4, self.repo.users)
        self.assertNotIn((4, 20), self.repo.authorizations)

    async def test_integration_and_unmanageable_roles_cannot_be_registered(self):
        self.role.managed = True
        with self.assertRaises(SecurityError):
            await self.protect()
        self.role.managed = False
        self.role.position = 15
        with self.assertRaises(SecurityError):
            await self.protect()

    async def test_panel_components_fit_and_owner_selection_shows_allowed(self):
        await self.protect()
        await self.person(self.f.fixture.proprietor)
        self.assertLessEqual(len(self.panel.to_components()), 5)
        self.assertLessEqual(len(self.panel.card()), 6000)
        self.assertTrue(self.item(3).disabled)
        self.assertTrue(next(option for option in self.item(3).options if option.value == 'yes').default)
        self.assertFalse(any(isinstance(item, discord.ui.Button) for item in self.panel.children))
        self.assertNotIn('emoji', str(self.panel.to_components()))

    async def test_unauthorized_add_then_remove_does_not_grant_membership(self):
        await self.protect()
        now = discord.utils.utcnow()
        entry_add = NS(id=1100, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
            before=NS(roles=[]), after=NS(roles=[self.role]))
        entry_remove = NS(id=1101, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
            before=NS(roles=[self.role]), after=NS(roles=[]))
        async def entries(**kwargs):
            yield entry_add
            yield entry_remove
        self.guild.audit_logs = entries
        self.target.roles = []
        await self.guard.member(NS(guild=self.guild, id=4, roles=[]), NS(guild=self.guild, id=4, roles=[self.role]), now)
        await self.guard.member(NS(guild=self.guild, id=4, roles=[self.role]), self.target, now)
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.target.roles, [])

    async def test_authorized_person_is_still_contained_for_mass_changes(self):
        await self.protect()
        other = base.Role(self.guild, role_id=21)
        power = base.Role(self.guild, role_id=80, position=8, permissions=discord.Permissions(administrator=True).value)
        self.actor.roles = [power]
        self.guild.fetch_roles = AsyncMock(return_value=[self.role, other, power])
        await self.core.service.protect(self.guild, self.interaction.user, other, True, 'test')
        for role in (self.role, other):
            await self.core.service.authorize_protected(self.guild, self.interaction.user, 2, role, True)
        self.repo.config['mass_threshold'] = 2
        now = discord.utils.utcnow()
        entry = NS(id=1200, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
            before=NS(roles=[self.role, other]), after=NS(roles=[]))
        async def entries(**kwargs):
            yield entry
        self.guild.audit_logs = entries
        self.target.roles = []
        await self.guard.member(NS(guild=self.guild, id=4, roles=[self.role, other]), self.target, now)
        self.actor.remove_roles.assert_awaited_once()
        self.assertEqual(self.actor.roles, [])

    async def test_pagination_shows_all_authorized_people_and_fits_discord(self):
        await self.protect()
        for user_id in range(100, 113):
            self.repo.authorizations[(user_id, 20)] = {'can_grant': True, 'can_revoke': True}
        await self.panel.load()
        self.assertEqual([row['user_id'] for row in self.panel.people], list(range(100, 106)))
        await self.panel.children[0].action(self.interaction, 'list')
        for _ in range(2):
            await next(item for item in self.panel.children if item.row == 1 and isinstance(item, discord.ui.Select)).action(self.interaction, 'next')
        self.assertEqual([row['user_id'] for row in self.panel.people], [112])
        self.assertLessEqual(len(self.panel.to_components()), 5)

    async def test_duplicate_protected_event_does_not_repeat_restoration(self):
        await self.protect()
        now = discord.utils.utcnow()
        entry = NS(id=1300, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
            before=NS(roles=[self.role]), after=NS(roles=[]))
        async def entries(**kwargs):
            yield entry
        self.guild.audit_logs = entries
        before = NS(guild=self.guild, id=4, roles=[self.role])
        self.target.roles = []
        await self.guard.member(before, self.target, now)
        await self.guard.member(before, self.target, now)
        self.target.add_roles.assert_awaited_once()

    async def test_reversal_keeps_bounded_reads_and_final_permission_check(self):
        await self.protect()
        self.repo.settings = AsyncMock(wraps=self.repo.settings)
        self.repo.protected_ids = AsyncMock(wraps=self.repo.protected_ids)
        self.repo.protected_decision = AsyncMock(wraps=self.repo.protected_decision)
        self.repo.protected = AsyncMock(side_effect=AssertionError('Duplicate protection query'))
        await self.event(False)
        self.target.add_roles.assert_awaited_once()
        self.assertEqual(self.repo.settings.await_count + self.repo.protected_ids.await_count + self.repo.protected_decision.await_count, 6)
        self.assertEqual(self.repo.protected_decision.await_count, 2)
        self.assertGreaterEqual(self.repo.logs[-1][3]['details']['elapsed_ms'], 0)

    async def test_permission_given_during_rest_read_prevents_reversal(self):
        await self.protect()
        original = self.core.service.fresh
        async def fresh(guild, user_id):
            self.repo.authorizations[(2, 20)] = {'can_grant': True, 'can_revoke': True}
            return await original(guild, user_id)
        self.core.service.fresh = fresh
        await self.event(False)
        self.target.add_roles.assert_not_awaited()
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'authorized')

    async def test_protection_disabled_during_rest_read_prevents_reversal(self):
        await self.protect()
        original = self.core.service.fresh
        async def fresh(guild, user_id):
            self.repo.config['enabled'] = False
            return await original(guild, user_id)
        self.core.service.fresh = fresh
        await self.event(False)
        self.target.add_roles.assert_not_awaited()

    async def test_first_delayed_audit_retry_is_250_ms_and_returns_the_role(self):
        await self.protect()
        now = discord.utils.utcnow()
        entry = NS(id=1500, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
            before=NS(roles=[self.role]), after=NS(roles=[]))
        calls = []
        async def entries(**kwargs):
            calls.append(kwargs)
            if len(calls) == 2:
                yield entry
        self.guild.audit_logs = entries
        self.target.roles = []
        with patch('security.guard.asyncio.sleep', new=AsyncMock()) as sleep:
            await self.guard.member(NS(guild=self.guild, id=4, roles=[self.role]), self.target, now)
        sleep.assert_awaited_once_with(0.25)
        self.target.add_roles.assert_awaited_once()

    async def test_available_audit_does_not_add_artificial_sleep(self):
        await self.protect()
        with patch('security.guard.asyncio.sleep', new=AsyncMock(side_effect=AssertionError('Unneeded audit delay'))):
            await self.event(False)
        self.target.add_roles.assert_awaited_once()

    async def test_repeated_grants_with_accumulated_audit_history_are_all_removed(self):
        await self.protect()
        self.repo.config['mass_threshold'] = 100
        history = []
        async def entries(**kwargs):
            for entry in reversed(history):
                yield entry
        self.guild.audit_logs = entries
        with patch('security.guard.asyncio.sleep', new=AsyncMock(side_effect=AssertionError('Existing evidence must not wait'))):
            for index in range(12):
                now = discord.utils.utcnow()
                history.append(NS(id=2000+index, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
                    before=NS(roles=[]), after=NS(roles=[self.role])))
                self.target.roles = [self.role]
                await self.guard.member(NS(guild=self.guild, id=4, roles=[]), self.target, now)
                self.assertEqual(self.target.roles, [])
        self.assertEqual(self.target.remove_roles.await_count, 12)

    async def test_continuous_regrants_keep_being_removed_after_mass_containment(self):
        await self.protect()
        self.repo.config['mass_threshold'] = 3
        power = base.Role(self.guild, role_id=80, position=8, permissions=discord.Permissions(administrator=True).value)
        self.actor.roles = [power]
        self.guild.fetch_roles = AsyncMock(return_value=[self.role, power])
        history = []
        async def entries(**kwargs):
            for entry in reversed(history):
                yield entry
        self.guild.audit_logs = entries
        for index in range(12):
            now = discord.utils.utcnow()
            history.append(NS(id=2400+index, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
                before=NS(roles=[]), after=NS(roles=[self.role])))
            self.target.roles = [self.role]
            await self.guard.member(NS(guild=self.guild, id=4, roles=[]), self.target, now)
            self.assertEqual(self.target.roles, [])
        self.assertEqual(self.target.remove_roles.await_count, 12)
        self.actor.remove_roles.assert_awaited_once()

    async def test_same_executor_backlog_is_processed_without_stalling(self):
        await self.protect()
        now = discord.utils.utcnow()
        history = [NS(id=2100+i, user=NS(id=2), target=NS(id=4), reason=None, created_at=now,
            before=NS(roles=[]), after=NS(roles=[self.role])) for i in range(3)]
        async def entries(**kwargs):
            for entry in history:
                yield entry
        self.guild.audit_logs = entries
        with patch('security.guard.asyncio.sleep', new=AsyncMock(side_effect=AssertionError('Same executor is known'))):
            for index in range(3):
                self.target.roles = [self.role]
                await self.guard.member(NS(guild=self.guild, id=4, roles=[]), self.target, now + timedelta(microseconds=index))
                self.assertEqual(self.target.roles, [])
        self.assertEqual(self.target.remove_roles.await_count, 3)

    async def test_reused_audit_id_does_not_hide_a_new_protected_attempt(self):
        await self.protect()
        check = self.guard.mass_protection.protected_guard.check
        now = discord.utils.utcnow()
        entry = NS(id=2200, user=NS(id=2), target=NS(id=4), reason=None)
        for index in range(3):
            self.target.roles = [self.role]
            await check(self.target, [(self.role, True)], {(20, True): entry}, now + timedelta(microseconds=index))
        self.assertEqual(self.target.remove_roles.await_count, 3)

    async def test_mass_containment_corrects_protected_role_before_other_rollback(self):
        await self.protect()
        self.repo.config['mass_threshold'] = 2
        self.target.roles = [self.role]
        now = discord.utils.utcnow()
        protection = self.guard.mass_protection
        protection.strip_powers = AsyncMock(return_value=([], []))
        async def rollback(*args):
            self.assertNotIn(self.role, self.target.roles)
            return 0, 0, 0
        protection.rollback = AsyncMock(side_effect=rollback)
        entry = NS(id=2300, user=NS(id=2), target=NS(id=4), reason=None)
        # The callback runs after removing powers, before the potentially long
        # restoration of other members affected by the same executor.
        async def correct():
            await protection.protected_guard.check(self.target, [(self.role, True)], {(20, True): entry}, now)
        await protection.record(self.guild, 2, [(2300, 4, 20, True, now.timestamp()),
            (2301, 5, 21, True, now.timestamp())], now, before_rollback=correct)
        protection.rollback.assert_awaited_once()

    async def test_temporary_discord_failure_retries_without_a_new_gateway_event(self):
        await self.protect()
        original = self.target.remove_roles.side_effect
        calls = []
        async def remove(role, **kwargs):
            calls.append(role.id)
            if len(calls) == 1:
                raise discord.HTTPException(NS(status=503, reason='Unavailable'), {'code': 0, 'message': 'Unavailable'})
            await original(role, **kwargs)
        self.target.remove_roles.side_effect = remove
        with patch('security.protected_roles.asyncio.sleep', new=AsyncMock()) as sleep:
            await self.event(True)
        self.assertEqual(self.target.roles, [])
        self.assertEqual(self.target.remove_roles.await_count, 2)
        sleep.assert_awaited_once_with(0.25)

    async def test_retry_rechecks_permission_before_touching_the_role(self):
        await self.protect()
        self.target.remove_roles.side_effect = discord.HTTPException(NS(status=503, reason='Unavailable'), {'code': 0, 'message': 'Unavailable'})
        async def grant_access(_):
            self.repo.authorizations[(2, 20)] = {'can_grant': True, 'can_revoke': True}
        with patch('security.protected_roles.asyncio.sleep', new=AsyncMock(side_effect=grant_access)):
            await self.event(True)
        self.target.remove_roles.assert_awaited_once()
        self.assertIn(self.role, self.target.roles)
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'authorized')

    def equip_power_roles(self):
        admin = base.Role(self.guild, role_id=80, position=8, permissions=discord.Permissions(administrator=True).value)
        manager = base.Role(self.guild, role_id=81, position=7, permissions=discord.Permissions(manage_roles=True).value)
        ordinary = base.Role(self.guild, role_id=82, position=2)
        self.actor.roles = [admin, manager, ordinary]
        self.guild.fetch_roles = AsyncMock(return_value=[self.role, admin, manager, ordinary])
        return admin, manager, ordinary

    async def protected_batch(self, roles):
        for role in roles:
            self.repo.protections[role.id] = {'requires_approval': False}
        now = discord.utils.utcnow()
        entry = NS(id=2600, user=NS(id=2), target=NS(id=4), reason=None)
        self.target.roles = []
        await self.guard.mass_protection.protected_guard.check(
            self.target, [(role, False) for role in roles],
            {(role.id, False): entry for role in roles}, now)

    async def test_bulk_protected_removal_contains_executor_once_per_event(self):
        roles = [base.Role(self.guild, role_id=20+i) for i in range(12)]
        admin, manager, ordinary = self.equip_power_roles()
        self.guild.fetch_roles = AsyncMock(return_value=[*roles, admin, manager, ordinary])
        self.guild.fetch_member.reset_mock()
        await self.protected_batch(roles)
        self.assertEqual({role.id for role in self.target.roles}, {role.id for role in roles})
        self.assertEqual(self.actor.roles, [ordinary])
        # One containment read plus one fresh safety check for every reversal.
        self.assertEqual(self.guild.fetch_roles.await_count, 13)
        self.assertEqual(sum(call.args[0] == 2 for call in self.guild.fetch_member.await_args_list), 1)
        self.assertEqual(self.target.add_roles.await_count, 12)
        # A later event must recheck powers, even for the same executor.
        self.actor.roles = [admin, manager, ordinary]
        await self.protected_batch(roles)
        self.assertEqual(self.actor.roles, [ordinary])
        self.assertEqual(self.actor.remove_roles.await_count, 4)

    async def test_bulk_retries_partial_containment_for_next_protected_role(self):
        roles = [self.role, base.Role(self.guild, role_id=21)]
        admin, manager, ordinary = self.equip_power_roles()
        self.guild.fetch_roles = AsyncMock(return_value=[*roles, admin, manager, ordinary])
        original = self.actor.remove_roles.side_effect
        failed = False
        async def remove(role, **kwargs):
            nonlocal failed
            if role.id == admin.id and not failed:
                failed = True
                raise discord.Forbidden(NS(status=403, reason='Forbidden'), 'denied')
            await original(role, **kwargs)
        self.actor.remove_roles.side_effect = remove
        await self.protected_batch(roles)
        self.assertEqual(self.actor.roles, [ordinary])
        self.assertEqual(self.actor.remove_roles.await_count, 3)
        self.assertEqual(self.target.add_roles.await_count, 2)

    async def test_bulk_checks_authorization_again_before_each_reversal(self):
        roles = [self.role, base.Role(self.guild, role_id=21)]
        self.guild.fetch_roles = AsyncMock(return_value=roles)
        original = self.target.add_roles.side_effect
        async def restore(role, **kwargs):
            await original(role, **kwargs)
            self.repo.authorizations[(2, 21)] = {'can_grant': True, 'can_revoke': True}
        self.target.add_roles.side_effect = restore
        await self.protected_batch(roles)
        self.target.add_roles.assert_awaited_once()
        self.assertEqual(self.target.roles, [self.role])
        self.assertEqual(self.repo.logs[-1][3]['details']['result'], 'authorized')

    async def test_first_protected_grant_strips_power_without_waiting_for_threshold(self):
        await self.protect()
        admin, manager, ordinary = self.equip_power_roles()
        order = []
        strip = self.actor.remove_roles.side_effect
        reverse = self.target.remove_roles.side_effect
        async def remove_power(role, **kwargs):
            order.append('power')
            await strip(role, **kwargs)
        async def remove_grant(role, **kwargs):
            order.append('protected')
            await reverse(role, **kwargs)
        self.actor.remove_roles.side_effect = remove_power
        self.target.remove_roles.side_effect = remove_grant
        await self.event(True)
        self.assertEqual(self.actor.roles, [ordinary])
        self.assertEqual(order, ['power', 'power', 'protected'])
        self.assertEqual(self.repo.config['mass_threshold'], 100)
        self.assertFalse(any(row[2] == 'mass_role_attack' for row in self.repo.logs))
        results = [row for row in self.repo.logs if row[2] == 'protected_actor_contained']
        self.assertEqual(results[-1][3]['details']['removed_power_roles'], [80, 81])

    async def test_first_protected_removal_also_strips_power(self):
        await self.protect()
        _, _, ordinary = self.equip_power_roles()
        await self.event(False)
        self.assertEqual(self.actor.roles, [ordinary])
        self.target.add_roles.assert_awaited_once()

    async def test_authorized_person_keeps_power_for_individual_changes(self):
        await self.protect()
        roles = self.equip_power_roles()
        await self.core.service.authorize_protected(self.guild, self.interaction.user, 2, self.role, True)
        await self.event(True)
        await self.event(False)
        self.assertEqual(self.actor.roles, list(roles))
        self.actor.remove_roles.assert_not_awaited()

    async def test_configured_owner_keeps_power_for_protected_changes(self):
        await self.protect()
        roles = self.equip_power_roles()
        with patch('config.SECURITY_OWNER_IDS', [2]):
            await self.event(True)
        self.assertEqual(self.actor.roles, list(roles))
        self.actor.remove_roles.assert_not_awaited()

    async def test_permission_changed_before_penalty_prevents_power_removal(self):
        await self.protect()
        roles = self.equip_power_roles()
        original = self.core.service.fresh
        async def fresh(guild, user_id):
            self.repo.authorizations[(2, 20)] = {'can_grant': True, 'can_revoke': True}
            return await original(guild, user_id)
        self.core.service.fresh = fresh
        await self.event(True)
        self.assertEqual(self.actor.roles, list(roles))
        self.actor.remove_roles.assert_not_awaited()
        self.target.remove_roles.assert_not_awaited()

    async def test_unremovable_power_roles_do_not_stop_protected_reversal(self):
        await self.protect()
        roles = self.equip_power_roles()
        self.actor.remove_roles.side_effect = discord.Forbidden(NS(status=403, reason='Forbidden'), {'code': 50013, 'message': 'Missing Permissions'})
        await self.event(True)
        self.assertEqual(self.actor.roles, list(roles))
        self.target.remove_roles.assert_awaited_once()
        result = next(row for row in self.repo.logs if row[2] == 'protected_actor_contained')
        self.assertEqual(result[3]['details']['failed_power_roles'], [80, 81])
        self.assertEqual(result[3]['details']['result'], 'partial')

    async def test_observation_logs_protected_change_without_punishing_or_reversing(self):
        await self.protect()
        self.equip_power_roles()
        self.repo.config['observe'] = True
        await self.event(True)
        self.actor.remove_roles.assert_not_awaited()
        self.target.remove_roles.assert_not_awaited()
        self.target.add_roles.assert_not_awaited()
        self.assertTrue(any(action == 'protected_role_blocked' and details['details']['result'] == 'observed_only'
                            for _, _, action, details in self.repo.logs))
