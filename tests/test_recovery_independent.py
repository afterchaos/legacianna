"""Recovery must work even when raid damage removed all configured operational resources."""
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

from security.policy import SecurityError
from cogs.seguranca import Seguranca
import test_antiraid_recovery as recovery_fixtures
import test_protection as protection_fixtures


class IndependentRecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = recovery_fixtures.RecoveryTests()
        await self.fixture.asyncSetUp()
        self.engine = self.fixture.engine
        self.guild = self.fixture.guild
        self.fixture.config.update(enabled=False, observe=True, recovery_enabled=False,
            log_channel_id=None, verification_channel_id=None, quarantine_role_id=None, lockdown_channels=[])
        self.guild.roles.pop(21)
        self.fixture.state.update(level=0, incident_id=None)
        self.engine.repo.job.update(incident_id=None, progress={'manual_requested_by': 1})

    async def run_job(self):
        with patch('protection.common.lockdown.claims', new=AsyncMock(return_value=[])):
            await self.engine.run(self.guild, self.engine.repo.job)

    async def test_manual_reset_without_configured_channels_or_quarantine(self):
        await self.run_job()
        job = self.engine.repo.job
        self.assertEqual(job['status'], 'completed', job.get('error'))
        operations = job['progress']['operations']
        self.assertIn(operations['log_channel_id'], self.guild.channels)
        self.assertIn(operations['verification_channel_id'], self.guild.channels)
        self.assertNotEqual(operations['log_channel_id'], operations['verification_channel_id'])
        self.assertEqual(self.guild.roles[operations['quarantine_role_id']].permissions.value, 0)
        self.assertFalse(self.fixture.config['enabled'])
        self.assertFalse(self.fixture.config['recovery_enabled'])
        self.assertEqual(job['progress']['manual_requested_by'], 1)
        self.fixture.service.transition.assert_not_awaited()

    async def test_automatic_reset_still_requires_active_protection_and_authorization(self):
        self.engine.repo.job['progress'] = {}
        await self.run_job()
        self.assertFalse(self.guild.actions)

    async def test_manual_reset_revalidates_owner_before_mutation(self):
        self.engine.repo.job['progress']['manual_requested_by'] = 123
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertFalse(self.guild.actions)

    async def test_manual_reset_does_not_bypass_backup_failure(self):
        self.engine.repo.fail_backup = True
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertFalse(self.guild.actions)

    async def test_manual_reset_preserves_existing_lockdown(self):
        self.fixture.state['level'] = 3
        await self.run_job()
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertFalse(self.guild.actions)

    async def test_manual_reset_preserves_antinuke_claim(self):
        with patch('protection.common.lockdown.claims', new=AsyncMock(return_value=[{'source': 'antinuke'}])):
            await self.engine.run(self.guild, self.engine.repo.job)
        self.assertEqual(self.engine.repo.job['status'], 'paused')
        self.assertFalse(self.guild.actions)


class RecoveryConfigurationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture = protection_fixtures.ConfigurationTests()
        await self.fixture.asyncSetUp()
        self.fixture.current['antiraid']['enabled'] = True
        self.anti = self.fixture.cogs['AntiRaid']
        self.anti.recovery.plan = AsyncMock()
        self.fixture.configuration.issues.side_effect = AssertionError('Unrelated protection setup was validated')

    async def test_recovery_authorization_does_not_validate_quarantine_setup(self):
        await self.fixture.configuration.update(self.fixture.guild, self.fixture.actor, {'antiraid': {'recovery_enabled': True}})
        self.anti.recovery.plan.assert_awaited_once()
        self.fixture.connection.execute.assert_awaited()

    async def test_recovery_can_be_authorized_during_an_incident(self):
        self.anti.repo.state.return_value = {'level': 3}
        await self.fixture.configuration.update(self.fixture.guild, self.fixture.actor, {'antiraid': {'recovery_enabled': True}})
        self.anti.recovery.plan.assert_awaited_once()

    async def test_invalid_recovery_preflight_prevents_commit(self):
        self.anti.recovery.plan.side_effect = SecurityError('Hierarchy insufficient')
        with self.assertRaises(SecurityError):
            await self.fixture.configuration.update(self.fixture.guild, self.fixture.actor, {'antiraid': {'recovery_enabled': True}})
        self.fixture.connection.execute.assert_not_awaited()

    async def test_manual_command_requires_confirmation(self):
        cog = Seguranca(self.fixture.bot)
        cog.anti_access = AsyncMock(return_value=self.anti)
        self.anti.recovery.manual = AsyncMock()
        with self.assertRaisesRegex(SecurityError, 'confirmar'):
            await cog.recovery.callback(cog, NS(guild=self.fixture.guild, user=self.fixture.actor), 'iniciar', False)
        self.anti.recovery.manual.assert_not_awaited()

    async def test_manual_command_schedules_without_protection_setup(self):
        cog = Seguranca(self.fixture.bot)
        cog.anti_access = AsyncMock(return_value=self.anti)
        self.anti.recovery.ready = True
        self.anti.recovery.template = {'code': 'qUBprXShaCNH'}
        self.anti.repo.settings = AsyncMock(return_value=self.fixture.current['antiraid'])
        self.anti.recovery.repo = NS(manual=AsyncMock(return_value=42))
        self.anti.service.notify = AsyncMock()
        with patch('protection.common.lockdown.claims', new=AsyncMock(return_value=[])), patch('cogs.seguranca.respond', new=AsyncMock()):
            await cog.recovery.callback(cog, NS(guild=self.fixture.guild, user=self.fixture.actor), 'iniciar', True)
        self.anti.recovery.repo.manual.assert_awaited_once_with(10, self.anti.recovery.template, 1, [])
        self.fixture.configuration.issues.assert_not_called()
