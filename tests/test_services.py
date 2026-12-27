"""Service-manager contracts; every external command is intercepted (except in the classes that run real child
processes: OwnerRunContract, ExecuteContract, TerminationContract, OwnerScopeContract)."""
import fcntl
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch


SPEC = importlib.util.spec_from_file_location(
    'service_manager', Path(__file__).parents[1] / 'services/service-manager.py')
manager = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(manager)


def unit_output(name='n8n.service', **changes):
    fields = dict(Id=name, Description='Workflow service', LoadState='loaded',
                  ActiveState='active', SubState='running', UnitFileState='enabled',
                  FragmentPath='/etc/systemd/system/' + name, SourcePath='',
                  CanStart='yes', CanStop='yes', Result='success')
    fields.update(changes)
    return '\n'.join(f'{key}={value}' for key, value in fields.items()) + '\n'


class ServiceManagerContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lock_dir = Path(self.temp.name) / 'locks'
        self.replace(manager, 'LOCK_DIR', self.lock_dir)
        # Every command goes through execute() (bounded reading, ExecuteContract runs it for real); nothing else may
        # start a process.
        self.process = self.replace(manager, 'execute', side_effect=AssertionError(
            'Unexpected external command: supply a mocked response'))
        self.replace(manager.subprocess, 'Popen', side_effect=AssertionError('Unexpected process'))
        self.replace(manager.subprocess, 'run', side_effect=AssertionError('Unexpected process'))
        self.euid = self.replace(manager.os, 'geteuid', return_value=0)
        self.account = SimpleNamespace(pw_name='alice', pw_uid=1042, pw_gid=1042,
                                       pw_dir='/home/alice')
        self.lookup = self.replace(manager.pwd, 'getpwnam', return_value=self.account)
        self.config = Mock(spec=Path)
        self.config.is_symlink.return_value = False
        self.config.stat.return_value = SimpleNamespace(st_uid=0, st_mode=0o100644)
        self.config.read_text.return_value = json.dumps({'owners': ['alice']})
        self.replace(manager, 'CONFIG', self.config)
        self.runtime = MagicMock(spec=Path)
        self.runtime.is_dir.return_value = True
        (self.runtime / 'bus').exists.return_value = True
        self.replace(manager, 'Path', return_value=self.runtime)

    def replace(self, target, name, *args, **kwargs):
        replacement = patch.object(target, name, *args, **kwargs)
        result = replacement.start()
        self.addCleanup(replacement.stop)
        return result

    def outputs(self, replies):
        """Route fixed executable/verb tokens, failing closed on unknown commands."""
        def execute(argv, **kwargs):
            for token, reply in replies.items():
                if token in argv:
                    if isinstance(reply, Exception):
                        raise reply
                    if isinstance(reply, subprocess.CompletedProcess):
                        return reply
                    return subprocess.CompletedProcess(argv, 0, reply, '')
            self.fail(f'Unexpected external command: {argv!r}')
        self.process.reset_mock()
        self.process.side_effect = execute

    def commands(self, token):
        return [call.args[0] for call in self.process.call_args_list if token in call.args[0]]

    def test_entry_requires_root_and_rejects_unknown_commands_scopes_and_verbs(self):
        self.euid.return_value = 1042
        with self.assertRaises(manager.ServiceError):
            manager.main(['scopes'])
        self.config.read_text.assert_not_called()
        self.process.assert_not_called()

        self.euid.return_value = 0
        requests = [[], ['shell', 'system'], ['inventory', 'system', 'extra']]
        requests += [['inventory', scope] for scope in
                     ('', 'root', 'user:root', 'user:mallory', 'user:alice;id')]
        requests += [['action', 'system', 'n8n.service', verb] for verb in
                     ('enable', 'disable', 'daemon-reload', 'kill', 'restart;id', '--help')]
        for argv in requests:
            with self.subTest(argv=argv), self.assertRaises(manager.ServiceError):
                manager.main(argv)
        self.process.assert_not_called()
        self.assertFalse(self.lock_dir.exists())

    def test_malicious_names_and_bare_templates_fail_before_any_command(self):
        bad_names = ('../n8n.service', '/etc/n8n.service', '--help.service',
                     'n8n.service;id', '$(id).service', 'n8n*.service',
                     'n8n.service\n', 'n8n\x00.service', 'n8n.socket',
                     'x' * 300 + '.service', '', None, 'worker@.service')
        for name in bad_names:
            for command in ('details', 'logs', 'action'):
                argv = [command, 'system', name] + (['start'] if command == 'action' else [])
                with self.subTest(name=name, command=command), self.assertRaises(manager.ServiceError):
                    manager.main(argv)
        self.process.assert_not_called()

    def test_protected_units_aliases_and_unsupported_actions_cannot_mutate(self):
        protected = ('cockpit.service', 'dbus.service', 'systemd-logind.service',
                     'cockpit-session@42.service', 'cockpit-wsinstance-https.service',
                     'user@1042.service')
        for canonical in protected:
            for requested in (canonical, 'innocent-alias.service'):
                for verb in ('start', 'stop', 'restart'):
                    with self.subTest(unit=canonical, requested=requested, verb=verb):
                        self.outputs({'show': unit_output(canonical)})
                        with self.assertRaises(manager.ServiceError):
                            manager.main(['action', 'system', requested, verb])
                        self.assertTrue(self.commands('show'))
                        self.assertFalse(self.commands(verb))
        for verb, capabilities in (('start', {'CanStart': 'no'}), ('stop', {'CanStop': 'no'}),
                                   ('restart', {'CanStart': 'no'}), ('restart', {'CanStop': 'no'})):
            with self.subTest(verb=verb, capabilities=capabilities):
                self.outputs({'show': unit_output(**capabilities)})
                with self.assertRaises(manager.ServiceError):
                    manager.main(['action', 'system', 'n8n.service', verb])
                self.assertFalse(self.commands(verb))
        self.assertFalse(self.lock_dir.exists())

    def test_config_ownership_permissions_and_owners_control_available_scopes(self):
        for uid, mode, symlink in ((1042, 0o100644, False), (0, 0o100664, False),
                                   (0, 0o100646, False), (0, 0o100644, True)):
            with self.subTest(uid=uid, mode=oct(mode), symlink=symlink):
                self.config.stat.return_value = SimpleNamespace(st_uid=uid, st_mode=mode)
                self.config.is_symlink.return_value = symlink
                with self.assertRaises(manager.ServiceError):
                    manager.main(['scopes'])
        self.config.read_text.assert_not_called()
        self.config.stat.return_value = SimpleNamespace(st_uid=0, st_mode=0o100600)
        self.config.is_symlink.return_value = False
        invalid = ([], {'owners': 'alice'}, {'owners': ['root']}, {'owners': ['alice;id']},
                   {'owners': [None]}, {'owners': ['alice'] * 33})
        for config in invalid:
            with self.subTest(config=config), self.assertRaises(manager.ServiceError):
                self.config.read_text.return_value = json.dumps(config)
                manager.main(['scopes'])
        self.config.read_text.return_value = json.dumps({'owners': ['alice']})
        for uid in (0, None):
            with self.subTest(owner_uid=uid):
                self.account.pw_uid = uid
                self.lookup.side_effect = KeyError('alice') if uid is None else None
                with self.assertRaises(manager.ServiceError):
                    manager.main(['scopes'])
        self.account.pw_uid = 1042
        self.lookup.side_effect = None
        self.config.read_text.return_value = json.dumps({'owners': ['alice', 'alice'],
                                                        'command': '/tmp/untrusted'})
        result = manager.main(['scopes'])
        self.assertEqual([(s['id'], s['uid']) for s in result['scopes']],
                         [('system', 0), ('user:alice', 1042)])
        self.assertEqual(result['default_scope'], 'user:alice')
        self.config.read_text.return_value = '{}'
        result = manager.main(['scopes'])
        self.assertEqual([s['id'] for s in result['scopes']], ['system'])
        self.assertEqual(result['default_scope'], 'system')
        self.process.assert_not_called()

    def test_user_commands_have_fixed_runuser_argv_and_clean_environment(self):
        self.outputs({'show': unit_output(), '/usr/bin/podman': '[]'})
        hostile = {'PATH': '/tmp/attacker', 'LD_PRELOAD': '/tmp/evil.so',
                   'PYTHONPATH': '/tmp/python', 'API_TOKEN': 'secret',
                   'XDG_RUNTIME_DIR': '/run/user/0', 'DBUS_SESSION_BUS_ADDRESS': 'evil'}
        with patch.dict(os.environ, hostile, clear=True):
            scope = manager.Scope('user:alice', {'owners': ['alice']})
            manager.unit_details(scope, 'n8n.service')
            manager.container_inventory(scope)
        prefix = ['/usr/sbin/runuser', '-u', 'alice', '--', '/usr/bin/env',
                  'XDG_RUNTIME_DIR=/run/user/1042',
                  'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1042/bus']
        show = self.commands('show')[0]
        self.assertEqual(show[:len(prefix) + 3], prefix + ['/usr/bin/systemctl', '--user', 'show'])
        self.assertEqual(show[show.index('--', len(prefix)) + 1:], ['n8n.service'])
        self.assertEqual(self.commands('/usr/bin/podman'),
                         [prefix + ['/usr/bin/podman', 'ps', '--all', '--format=json']])
        for call in self.process.call_args_list:
            env = call.kwargs['env']
            self.assertEqual(set(env), {'PATH', 'LANG', 'LC_ALL', 'SYSTEMD_COLORS', 'SYSTEMD_PAGER'})
            self.assertEqual(env['PATH'], '/usr/sbin:/usr/bin:/sbin:/bin')
            self.assertEqual(env['SYSTEMD_PAGER'], 'cat')
            self.assertFalse(call.kwargs.get('shell', False))
            self.assertGreater(call.kwargs['timeout'], 0)
            # What the owner's units and containers make these tools print is read up to a limit, never whole.
            self.assertEqual(call.kwargs['limit'], manager.READ_LIMIT)
            self.assertFalse(call.kwargs.get('tail'))
        for directory, bus in ((False, True), (True, False)):
            with self.subTest(directory=directory, bus=bus):
                self.runtime.is_dir.return_value = directory
                (self.runtime / 'bus').exists.return_value = bus
                self.process.reset_mock()
                with self.assertRaises(manager.ServiceError):
                    manager.main(['inventory', 'user:alice'])
                self.process.assert_not_called()

    def test_logs_select_system_or_owner_journal_and_bound_output(self):
        for scope in ('system', 'user:alice'):
            with self.subTest(scope=scope):
                self.outputs({'show': unit_output(), '/usr/bin/journalctl': 'x' * 110000 + 'tail'})
                result = manager.main(['logs', scope, 'n8n.service'])
                command, = self.commands('/usr/bin/journalctl')
                journal, = [call for call in self.process.call_args_list if call.args[0] == command]
                # Only the end of the journal is kept while reading (a hundred lines can be large).
                self.assertEqual((journal.kwargs['limit'], journal.kwargs['tail']), (manager.LOG_TAIL, True))
                self.assertIn('--lines=100', command)
                self.assertIn('--no-pager', command)
                if scope == 'system':
                    self.assertIn('--unit=n8n.service', command)
                    self.assertFalse(any(arg.startswith(('--user-unit=', '_UID=')) for arg in command))
                else:
                    self.assertEqual(command[:4], ['/usr/sbin/runuser', '-u', 'alice', '--'])
                    self.assertIn('--user', command)
                    self.assertIn('--unit=n8n.service', command)
                self.assertLessEqual(len(result['logs']), 100000)
                self.assertTrue(result['logs'].endswith('tail'))

    def test_successful_command_with_failed_unit_is_not_reported_as_success(self):
        before = dict(line.split('=', 1) for line in unit_output().splitlines())
        after = dict(before, ActiveState='failed', SubState='failed', Result='exit-code')
        self.replace(manager, 'unit_details', side_effect=[before, after])
        self.outputs({'stop': '', '/usr/bin/logger': ''})
        with self.assertRaisesRegex(manager.ServiceError, '失敗狀態'):
            manager.main(['action', 'system', 'n8n.service', 'stop'])
        self.assertEqual(len(self.commands('stop')), 1)

    def test_inventory_preserves_stopped_generated_units_skips_templates_and_filters_secrets(self):
        secret = 'DO-NOT-EXPOSE-THIS-TOKEN'
        self.outputs({
            'list-units': json.dumps([{'unit': 'cockpit.service'}, {'unit': 'backup@daily.service'}]),
            'list-unit-files': json.dumps([{'unit_file': name} for name in
                                          ('foo@.service', 'n8n.service', 'stopped.service',
                                           'n8n.socket', '../bad.service')]),
            'show': '\n'.join((unit_output('cockpit.service'), unit_output('backup@daily.service'),
                               unit_output('stopped.service', ActiveState='inactive', SubState='dead',
                                           UnitFileState='disabled'),
                               unit_output('n8n.service', ActiveState='inactive', SubState='dead',
                                           UnitFileState='generated', SourcePath='/etc/containers/systemd/n8n.container',
                                           FragmentPath='/run/systemd/generator/n8n.service', Environment=secret))),
            '/usr/bin/podman': json.dumps([
                {'Id': 'abc123', 'Names': ['workflow'], 'Image': 'example/n8n:1', 'State': 'exited',
                 'Status': 'Exited', 'Labels': {'PODMAN_SYSTEMD_UNIT': 'n8n.service', 'password': secret},
                 'Env': [secret], 'Command': [secret], 'Mounts': [{'Source': secret}],
                 'Ports': [{'host_ip': '127.0.0.1', 'host_port': 5678, 'container_port': 5678, 'protocol': 'tcp'}]},
                {'Id': 'def456', 'Names': 'unmanaged', 'Labels': {'PODMAN_SYSTEMD_UNIT': 'bad;id.service'}}]),
        })
        result = manager.main(['inventory', 'system'])
        services = {row['id']: row for row in result['services']}
        self.assertEqual(set(services), {'cockpit.service', 'backup@daily.service', 'n8n.service', 'stopped.service'})
        self.assertEqual((services['n8n.service']['kind'], services['n8n.service']['enabled'],
                          services['n8n.service']['active']), ('quadlet', 'generated', 'inactive'))
        self.assertEqual(services['stopped.service']['active'], 'inactive')
        self.assertTrue(services['backup@daily.service']['can_start'])
        self.assertTrue(services['cockpit.service']['protected'])
        self.assertFalse(services['cockpit.service']['can_start'])
        self.assertFalse(services['cockpit.service']['can_stop'])
        self.assertEqual(services['n8n.service']['containers'], ['workflow'])
        containers = {row['name']: row for row in result['containers']}
        self.assertEqual(containers['workflow']['unit'], 'n8n.service')
        self.assertEqual(containers['workflow']['state'], 'exited')
        self.assertIn('5678', containers['workflow']['ports'])
        self.assertIsNone(containers['unmanaged']['unit'])
        for row in result['containers']:
            self.assertEqual(set(row), {'id', 'name', 'image', 'state', 'status', 'unit', 'ports'})
        self.assertNotIn(secret, json.dumps(result))
        show, = self.commands('show')
        self.assertNotIn('foo@.service', show)
        self.assertNotIn('../bad.service', show)
        self.assertNotIn('n8n.socket', show)
        self.assertIn('n8n.service', show)
        self.assertIn('--all', self.commands('list-units')[0])
        self.assertIn('--all', self.commands('/usr/bin/podman')[0])

    def test_aliases_use_canonical_units_for_details_logs_and_actions(self):
        for operation in ('details', 'logs', 'action'):
            with self.subTest(operation=operation):
                self.outputs({'show': unit_output(), '/usr/bin/journalctl': 'canonical journal',
                              '/usr/bin/logger': '', 'restart': ''})
                argv = [operation, 'system', 'workflow-alias.service']
                result = manager.main(argv + (['restart'] if operation == 'action' else []))
                if operation == 'action':
                    self.assertTrue(result['ok'])
                    self.assertEqual(result['unit'], 'n8n.service')
                    self.assertEqual(result['active'], 'active')
                    self.assertEqual(self.commands('restart'),
                                     [['/usr/bin/systemctl', 'restart', '--', 'n8n.service']])
                else:
                    if operation == 'details':
                        self.assertEqual(result['unit']['id'], 'n8n.service')
                    journal, = self.commands('/usr/bin/journalctl')
                    self.assertIn('--unit=n8n.service', journal)
                    self.assertNotIn('--unit=workflow-alias.service', journal)
                    self.assertEqual(result['logs'], 'canonical journal')

    def test_failed_timed_out_or_locked_actions_never_report_success_or_retry(self):
        failures = (subprocess.CompletedProcess([], 1, '', 'systemctl refused action'),
                    subprocess.TimeoutExpired('systemctl', 45), FileNotFoundError(2, 'tool missing'))
        for failure in failures:
            with self.subTest(failure=repr(failure)):
                self.outputs({'show': unit_output(), '/usr/bin/logger': '', 'restart': failure})
                with self.assertRaises(manager.ServiceError) as error:
                    manager.main(['action', 'system', 'n8n.service', 'restart'])
                self.assertTrue(str(error.exception))
                self.assertEqual(len(self.commands('restart')), 1)
                audit = ' '.join(' '.join(cmd) for cmd in self.commands('/usr/bin/logger'))
                self.assertIn('result=unconfirmed', audit)
                self.assertNotIn('result=active', audit)
                self.assertNotIn('systemctl refused action', audit)
        self.outputs({'show': unit_output()})
        with patch.object(manager.fcntl, 'flock', side_effect=BlockingIOError):
            with self.assertRaises(manager.ServiceError):
                manager.main(['action', 'system', 'n8n.service', 'restart'])
        self.assertFalse(self.commands('restart'))
        # Failure must release the lock so a later explicit request can succeed.
        self.outputs({'show': unit_output(), '/usr/bin/logger': '', 'restart': ''})
        self.assertTrue(manager.main(['action', 'system', 'n8n.service', 'restart'])['ok'])

    def test_inventory_warns_for_podman_failure_but_rejects_partial_or_missing_units(self):
        replies = {'list-units': '[{"unit":"n8n.service"}]', 'list-unit-files': '[]',
                   'show': unit_output()}
        # (stdout None: execute() stopped reading at its limit, see ExecuteContract)
        for failure in (subprocess.CompletedProcess([], 125, '', 'podman unavailable'),
                        subprocess.TimeoutExpired('podman', 20), 'invalid JSON', subprocess.CompletedProcess([], 0, None, '')):
            with self.subTest(podman=repr(failure)):
                self.outputs({**replies, '/usr/bin/podman': failure})
                result = manager.main(['inventory', 'system'])
                self.assertEqual([row['id'] for row in result['services']], ['n8n.service'])
                self.assertEqual(result['containers'], [])
                self.assertTrue(result['warnings'])
        for listing in ('list-units', 'list-unit-files', 'show'):
            with self.subTest(too_much=listing):
                self.outputs({**replies, listing: subprocess.CompletedProcess([], 0, None, '')})
                with self.assertRaisesRegex(manager.ServiceError, '超過上限'):
                    manager.main(['inventory', 'user:alice'])
        for show in (subprocess.CompletedProcess([], 1, unit_output(), 'partial show failure'),
                     unit_output(LoadState='not-found'), unit_output(LoadState='error'), ''):
            with self.subTest(show=repr(show)):
                self.outputs({**replies, 'show': show})
                with self.assertRaises(manager.ServiceError):
                    manager.main(['inventory', 'system'])
                self.assertFalse(self.commands('/usr/bin/podman'))



class AppSettingsContract(unittest.TestCase):
    """app-settings-*: the owner's own package answers; this helper only routes and checks shapes."""
    replace = ServiceManagerContract.replace
    outputs = ServiceManagerContract.outputs
    commands = ServiceManagerContract.commands
    APP = 'omnigent-server.service'

    def setUp(self):
        ServiceManagerContract.setUp(self)
        # The owner's command answers through the execute mock (OwnerRunContract runs the real owner_run); the scope
        # it would run in is stopped (killed) or released through stop_scope and release_scope, recorded here.
        self.stopped, self.released = [], []
        self.replace(manager, 'stop_scope', side_effect=self.stopped.append)
        self.replace(manager, 'release_scope', side_effect=self.released.append)
        self.replace(manager, 'owner_run', side_effect=self.owner_run)
        self.replace(manager.secrets, 'token_hex', return_value='f00df00df00df00d')

    def owner_run(self, command, payload, timeout, limit, stop, release):
        """owner_run's contract without processes: killed (stop) on any failure or too much output, released after a
        normal end."""
        try:
            reply = self.process(command, input=payload, env=manager.ENV, timeout=timeout)
        except BaseException:
            stop()
            raise
        output = reply.stdout.encode() if isinstance(reply.stdout, str) else reply.stdout
        if len(output) > limit:
            stop()
            return reply.returncode, None
        release()
        return reply.returncode, output

    UNIT = 'woowtech-app-settings-1042-f00df00df00df00d.scope'

    def command(self, package, *args):
        """The owner's scripts/settings.py <args>, as the helper runs it: in a transient scope, as the owner."""
        return ['/usr/bin/systemd-run', '--scope', '--quiet', '--collect', f'--unit={self.UNIT}',
                '--slice=user-1042.slice', '--property=MemoryMax=256M', '--property=MemorySwapMax=0',
                '--property=TasksMax=256', '--property=KillSignal=SIGKILL', '--property=TimeoutStopSec=5',
                f'--property=RuntimeMaxSec={manager.SETTINGS_TIMEOUT[args[0]] + 15}', '--',
                '/usr/sbin/runuser', '-u', 'alice', '--', '/usr/bin/env', 'XDG_RUNTIME_DIR=/run/user/1042',
                'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1042/bus', 'HOME=/home/alice', '/usr/bin/python3', '-I',
                '-c', manager.SETTINGS_LAUNCHER, 'woowtech-app-settings', package, *args]

    def main_with_stdin(self, argv, text):
        with patch.object(manager.sys, 'stdin', io.StringIO(text)):
            return manager.main(argv)

    def test_get_and_show_password_run_the_owners_package_with_a_fixed_argv(self):
        answer = {'ok': True, 'settings': {'admin_username': 'admin'}, 'admin': {'password': 'current'}}
        self.outputs({'woowtech-app-settings': json.dumps(answer), '/usr/bin/logger': ''})
        hostile = {'PATH': '/tmp/attacker', 'PYTHONPATH': '/tmp/python', 'HOME': '/root'}
        with patch.dict(os.environ, hostile, clear=True):
            self.assertEqual(manager.main(['app-settings-get', 'user:alice', self.APP]), answer)
            manager.main(['app-settings-show-password', 'user:alice', self.APP])
        calls = self.commands('woowtech-app-settings')
        self.assertEqual(calls, [self.command('omnigent', 'get'), self.command('omnigent', 'show-password')])
        for call in self.process.call_args_list:
            if 'woowtech-app-settings' not in call.args[0]:
                continue
            self.assertEqual(set(call.kwargs['env']), {'PATH', 'LANG', 'LC_ALL', 'SYSTEMD_COLORS', 'SYSTEMD_PAGER'})
            self.assertIsNone(call.kwargs['input'])
            self.assertGreater(call.kwargs['timeout'], 0)
        audits = self.commands('/usr/bin/logger')
        self.assertEqual(len(audits), 1)  # get is not audited; show-password is
        self.assertIn('action=settings-show-password', audits[0][-1])

    def test_apply_passes_changes_on_stdin_only_and_audits_field_names(self):
        self.outputs({'woowtech-app-settings': '{"ok": true, "started": true, "id": "x"}', '/usr/bin/logger': ''})
        request = {'admin_password': 'Secret-Value-1', 'base_url': 'https://omni.example.com'}
        self.assertTrue(self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], json.dumps(request))['started'])
        call = next(c for c in self.process.call_args_list if 'woowtech-app-settings' in c.args[0])
        self.assertEqual(call.args[0], self.command('omnigent', 'apply'))
        self.assertEqual(json.loads(call.kwargs['input']), request)
        for every in self.process.call_args_list:
            self.assertFalse(any('Secret-Value-1' in arg for arg in every.args[0]), every.args[0])
        audit = self.commands('/usr/bin/logger')[0][-1]
        self.assertIn('action=settings-apply[admin_password,base_url]', audit)
        self.assertIn('result=started', audit)
        # {} runs a failed apply again; the package decides whether there is one
        self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{}')
        last = [c for c in self.process.call_args_list if 'woowtech-app-settings' in c.args[0]][-1]
        self.assertEqual(json.loads(last.kwargs['input']), {})
        self.assertIn('action=settings-apply[again]', self.commands('/usr/bin/logger')[-1][-1])

    def test_unknown_apps_system_scope_and_bad_payloads_fail_before_any_command(self):
        self.outputs({})
        for argv in (['app-settings-get', 'user:alice', 'immich-server.service'], ['app-settings-get', 'system', self.APP],
                     ['app-settings-get', 'user:alice'], ['app-settings-delete', 'user:alice', self.APP],
                     ['app-settings-show-password', 'user:alice', 'n8n.service']):
            with self.subTest(argv=argv), self.assertRaises(manager.ServiceError):
                manager.main(argv)
        bad = ('not json', '[]', '{"admin_password": 5}', '{"unknown": "x"}', json.dumps({'base_url': 'x' * (64 * 1024)}),
               json.dumps({'features': 'a' * 2000, 'admin_password': 5}), json.dumps({'features': 'a' * 2000, 'x': 'y'}))
        for text in bad:
            with self.subTest(text=text[:30]), self.assertRaises(manager.ServiceError) as caught:
                self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], text)
            self.assertNotIsInstance(caught.exception, manager.FieldRefusal)
        self.process.assert_not_called()

    def test_values_longer_than_the_helper_takes_get_the_fields_own_refusal(self):
        """A value over the helper's size (or with a NUL) is refused as the package refuses it, with the field, so the
        page marks the field and explains it; nothing is sent to the package, and the attempt is audited."""
        page = (Path(__file__).parents[1] / 'apps-catalog/omnigent-settings.js').read_text(encoding='utf-8')
        refusals = dict(re.findall(r"^    '([a-z-]+)': '([^']*)',?$", page, re.M))
        full = '\uff0c'.join(['a'] * 513)  # 1025 characters: what the page sends for 'a，' typed 513 times
        cases = ((json.dumps({'features': full}), 'features', 'features-invalid'),
                 (json.dumps({'features': 'usage_page,' + 'n' * 1014}), 'features', 'features-invalid'),
                 (json.dumps({'features': 'usage' + chr(0) + '_page'}), 'features', 'features-invalid'),
                 (json.dumps({'base_url': 'https://omni.example.com', 'features': ','.join(['abc'] * 300)}), 'features',
                  'features-invalid'),
                 (json.dumps({'admin_password': 'x' * 1025}), 'admin_password', 'password-too-long'),
                 (json.dumps({'admin_password': 'Secret' + chr(0) + 'Value'}), 'admin_password', 'password-control'),
                 (json.dumps({'admin_username': 'a' * 129}), 'admin_username', 'username-invalid'),
                 (json.dumps({'base_url': 'https://' + 'h' * 2041}), 'base_url', 'url-invalid'),
                 (json.dumps({'mcp_public_base_url': 'https://a' + chr(0)}), 'mcp_public_base_url', 'url-invalid'))
        for text, field, code in cases:
            with self.subTest(field=field, code=code, size=len(text)):
                self.outputs({'/usr/bin/logger': ''})
                got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], text)
                self.assertEqual(got, {'ok': False, 'code': code, 'field': field, 'message': refusals[code]})
                self.assertNotIn('error', got)  # an answer, not a helper failure the page reports as unconfirmed
                self.assertFalse(self.commands('woowtech-app-settings'))
                audit, = self.commands('/usr/bin/logger')
                names = ','.join(sorted(json.loads(text)))
                self.assertIn(f'action=settings-apply[{names}]', audit[-1])
                self.assertIn(f'result=refused:{code}', audit[-1])
                self.assertNotIn('Secret', ' '.join(audit))
        # The sizes are the package's own: exactly at the limit the value goes to the package, which decides.
        self.outputs({'woowtech-app-settings': '{"ok": false, "code": "features-invalid", "field": "features", '
                                               '"error": "bad"}', '/usr/bin/logger': ''})
        got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], json.dumps({'features': 'a' * 1024}))
        self.assertEqual((got['code'], got['message']), ('features-invalid', 'bad'))
        self.assertEqual(len(self.commands('woowtech-app-settings')), 1)

    def test_refusals_old_packages_garbage_and_timeouts(self):
        refusal = {'ok': False, 'code': 'password-too-short', 'field': 'admin_password', 'error': 'too short'}
        self.outputs({'woowtech-app-settings': json.dumps(refusal), '/usr/bin/logger': ''})
        got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"admin_password": "short"}')
        self.assertEqual(got, {'ok': False, 'code': 'password-too-short', 'field': 'admin_password',
                               'message': 'too short'})
        self.assertNotIn('error', got)  # the page explains a refusal; it is not a helper failure
        self.assertIn('result=refused:password-too-short', self.commands('/usr/bin/logger')[0][-1])
        for reply, message in ((subprocess.CompletedProcess([], 3, '', ''), '沒有設定功能'),
                               (subprocess.CompletedProcess([], 0, 'garbage', ''), '沒有回傳'),
                               (subprocess.CompletedProcess([], 1, '{"settings": 1}', ''), '沒有回傳'),
                               (subprocess.TimeoutExpired(['x'], 1), '逾時')):
            with self.subTest(message=message):
                self.outputs({'woowtech-app-settings': reply})
                with self.assertRaises(manager.ServiceError) as caught:
                    manager.main(['app-settings-get', 'user:alice', self.APP])
                self.assertIn(message, str(caught.exception))


FIELDS = [
    {'key': 'log_level', 'type': 'select', 'options': [{'value': 'info', 'label': 'info'}]},
    {'key': 'smtp_host', 'type': 'text', 'maxlength': 253, 'confirm_change': 'Mail stops until it is right.'},
    {'key': 'smtp_port', 'type': 'number', 'min': 1, 'max': 65535},
    {'key': 'smtp_ssl', 'type': 'boolean'},
    {'key': 'smtp_password', 'type': 'password', 'maxlength': 1024, 'clearable': True},
    {'key': 'api_key', 'type': 'password', 'maxlength': 1024, 'clearable': False},
    {'key': 'admin_email', 'type': 'email', 'maxlength': 254},
    {'key': 'env_vars', 'type': 'env_list', 'maxlength': 4096, 'max_items': 3},
]
V2_GET = {'ok': True, 'schema': 2, 'app': 'n8n', 'package_version': '2.43.6', 'fields': FIELDS,
          'values': {'log_level': 'info', 'smtp_host': '', 'smtp_port': 465, 'smtp_ssl': True,
                     'smtp_password': {'set': True}, 'api_key': {'set': False}, 'admin_email': '', 'env_vars': []},
          'actions': [{'id': 'clear-redis', 'label': 'Clear Redis', 'available': True}], 'apply': {'state': 'idle'},
          'docs': {'guide': 'README.md', 'changelog': 'CHANGELOG.md'}}


class AppSettingsV2Contract(unittest.TestCase):
    """Protocol 2 (app-settings/README.md): every package but Omnigent's. The helper checks shapes and that every
    key is a field of the package's own fresh get; the package checks the values."""
    setUp = AppSettingsContract.setUp
    replace = ServiceManagerContract.replace
    commands = ServiceManagerContract.commands
    owner_run = AppSettingsContract.owner_run
    command = AppSettingsContract.command
    UNIT = AppSettingsContract.UNIT
    main_with_stdin = AppSettingsContract.main_with_stdin
    APP = 'n8n.service'

    def package(self, get=V2_GET, apply=None, action=None, doc=None):
        """Answers of the owner's scripts/settings.py by verb; every other command fails the test."""
        answers = {'get': get, 'apply': apply or {'ok': True, 'started': True, 'id': 'r1', 'changes': []},
                   'action': action or {'ok': True, 'started': True, 'id': 'r2', 'action': 'clear-redis'},
                   'doc': doc or {'ok': True, 'doc': 'guide', 'path': 'README.md', 'markdown': '# n8n', 'truncated': False}}

        def execute(argv, **kwargs):
            if argv[0] == '/usr/bin/logger':
                return subprocess.CompletedProcess(argv, 0, '', '')
            if 'woowtech-app-settings' not in argv:
                self.fail(f'Unexpected external command: {argv!r}')
            reply = answers[argv[argv.index('woowtech-app-settings') + 2]]
            if isinstance(reply, (subprocess.CompletedProcess, BaseException)):
                if isinstance(reply, BaseException):
                    raise reply
                return reply
            return subprocess.CompletedProcess(argv, 0 if reply.get('ok') else 1, 'progress line\n' + json.dumps(reply), '')
        self.process.reset_mock()
        self.process.side_effect = execute

    def settings_calls(self):
        return [call for call in self.process.call_args_list if 'woowtech-app-settings' in call.args[0]]

    def test_get_runs_the_owners_package_and_never_returns_a_password(self):
        leaked = dict(V2_GET, values=dict(V2_GET['values'], smtp_password='Leaked-Secret-1',
                                          api_key={'set': True, 'value': 'Leaked-Secret-2'}))
        self.package(get=leaked)
        result = manager.main(['app-settings-get', 'user:alice', self.APP])
        self.assertEqual(result['values']['smtp_password'], {'set': True})
        self.assertEqual(result['values']['api_key'], {'set': True})
        self.assertNotIn('Leaked-Secret', json.dumps(result))
        self.assertEqual(result['values']['smtp_port'], 465)
        call, = self.settings_calls()
        self.assertEqual(call.args[0], self.command('n8n', 'get'))
        self.assertIsNone(call.kwargs['input'])
        self.assertFalse(self.commands('/usr/bin/logger'))  # reading is not audited
        # Every app of the catalogue reaches its own package; the configuration directory names the package.
        for app, package in manager.APP_SETTINGS.items():
            if app in manager.SCHEMA1_APPS:
                continue
            with self.subTest(app=app):
                self.package()
                manager.main(['app-settings-get', 'user:alice', app])
                self.assertEqual(self.settings_calls()[0].args[0], self.command(package, 'get'))

    def test_apply_checks_the_request_against_a_fresh_get_and_sends_it_on_stdin_only(self):
        self.package()
        request = {'set': {'smtp_host': 'smtp.example.com', 'smtp_port': 587, 'smtp_ssl': False,
                           'env_vars': [{'name': 'N8N_DEFAULT_LOCALE', 'value': 'zh-TW'}],
                           'api_key': 'Typed-Secret-9'},
                   'clear': ['smtp_password'], 'confirm': ['smtp_host']}
        self.assertTrue(self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], json.dumps(request))['started'])
        get, apply = self.settings_calls()
        self.assertEqual(get.args[0], self.command('n8n', 'get'))
        self.assertEqual(apply.args[0], self.command('n8n', 'apply'))
        self.assertEqual(json.loads(apply.kwargs['input']), request)
        for every in self.process.call_args_list:
            self.assertFalse(any('Typed-Secret-9' in arg for arg in every.args[0]), every.args[0])
        audit, = self.commands('/usr/bin/logger')
        self.assertIn('action=settings-apply[api_key,env_vars,smtp_host,smtp_port,smtp_ssl,smtp_password:clear]', audit[-1])
        self.assertIn('result=started', audit[-1])
        self.assertNotIn('Typed-Secret-9', audit[-1])
        self.assertNotIn('smtp.example.com', audit[-1])

    def test_a_refusal_of_the_package_is_an_answer_audited_by_code_without_values(self):
        self.package(apply={'ok': False, 'code': 'pattern', 'field': 'smtp_host', 'error': 'SMTP 主機的格式不正確。'})
        got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP],
                                   json.dumps({'set': {'smtp_host': 'bad host!', 'api_key': 'Typed-Secret-9'}}))
        self.assertEqual(got, {'ok': False, 'code': 'pattern', 'field': 'smtp_host', 'message': 'SMTP 主機的格式不正確。'})
        audit, = self.commands('/usr/bin/logger')
        self.assertIn('action=settings-apply[api_key,smtp_host] result=refused:pattern', audit[-1])
        self.assertNotIn('bad host', audit[-1])
        self.assertNotIn('Typed-Secret-9', audit[-1])
        # Output that is not one JSON object with a boolean ok is a failure of the package, not an answer.
        for reply in (subprocess.CompletedProcess([], 0, 'garbage', ''), subprocess.CompletedProcess([], 0, '[1]', ''),
                      subprocess.CompletedProcess([], 0, json.dumps({'ok': 'yes'}), ''),
                      subprocess.CompletedProcess([], 0, json.dumps(dict(V2_GET, pad='x' * (256 * 1024))), '')):
            with self.subTest(reply=reply.stdout[:20]):
                self.package(get=reply)
                with self.assertRaisesRegex(manager.ServiceError, '沒有回傳'):
                    manager.main(['app-settings-get', 'user:alice', self.APP])

    def test_empty_request_runs_the_last_failed_apply_again_without_a_get(self):
        self.package()
        self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{}')
        apply, = self.settings_calls()
        self.assertEqual(apply.args[0][-1], 'apply')
        self.assertEqual(json.loads(apply.kwargs['input']), {})
        self.assertIn('action=settings-apply[again]', self.commands('/usr/bin/logger')[0][-1])

    def test_bad_shapes_fail_before_any_command(self):
        self.package()
        bad = ('', 'not json', '[]', '{"set": []}', '{"set": {"Bad-Key": 1}}', '{"unknown": 1}',
               '{"set": {}, "clear": "smtp_password"}', '{"clear": ["smtp_password", "smtp_password"]}',
               '{"set": {}, "set": {"smtp_host": "x"}}', '{"set": {"smtp_port": NaN}}', '{"confirm": [5]}',
               '{"admin_password": "Typed-Secret-9"}', json.dumps({'set': {'smtp_host': 'x' * (64 * 1024)}}))
        for text in bad:
            with self.subTest(text=text[:40]), self.assertRaises(manager.ServiceError):
                self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], text)
        self.process.assert_not_called()

    def test_keys_and_values_must_fit_the_fields_the_package_declares(self):
        bad = ({'set': {'unknown': 'x'}}, {'set': {'smtp_host': 5}}, {'set': {'smtp_ssl': 'true'}},
               {'set': {'smtp_port': '587'}}, {'set': {'smtp_port': True}}, {'set': {'smtp_host': 'x' * 254}},
               {'set': {'smtp_host': 'a' + chr(0) + 'b'}}, {'set': {'log_level': ['info']}},
               {'set': {'env_vars': [{'name': 'A'}]}}, {'set': {'env_vars': [{'name': 'A', 'value': 1}]}},
               {'set': {'env_vars': [{'name': f'A{n}', 'value': 'x'} for n in range(4)]}},
               {'set': {'env_vars': {'name': 'A', 'value': 'x'}}}, {'clear': ['api_key']}, {'clear': ['smtp_host']},
               {'clear': ['unknown']}, {'confirm': ['unknown']})
        for request in bad:
            with self.subTest(request=request):
                self.package()
                with self.assertRaises(manager.ServiceError):
                    self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], json.dumps(request))
                self.assertEqual([call.args[0][-1] for call in self.settings_calls()], ['get'])
        # Surrounding blanks are trimmed by the package and do not count against the length.
        self.package()
        self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], json.dumps({'set': {'smtp_host': ' ' + 'x' * 253 + ' '}}))
        self.assertEqual([call.args[0][-1] for call in self.settings_calls()], ['get', 'apply'])

    def test_a_refused_get_old_packages_and_protocol_1_stop_the_apply(self):
        refusal = {'ok': False, 'code': 'not-installed', 'error': '這個帳號還沒有安裝 n8n。'}
        self.package(get=refusal)
        got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"set": {"smtp_host": "x"}}')
        self.assertEqual(got, {'ok': False, 'code': 'not-installed', 'field': '', 'message': '這個帳號還沒有安裝 n8n。'})
        self.assertEqual([call.args[0][-1] for call in self.settings_calls()], ['get'])
        self.assertIn('action=settings-apply[smtp_host] result=refused:not-installed', self.commands('/usr/bin/logger')[0][-1])
        for get, message in ((dict(V2_GET, schema=1), '設定格式不同'), (dict(V2_GET, fields=None), '設定格式不同'),
                             (subprocess.CompletedProcess([], 3, '', ''), '沒有設定功能')):
            with self.subTest(message=message):
                self.package(get=get)
                with self.assertRaisesRegex(manager.ServiceError, message):
                    self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"set": {"smtp_host": "x"}}')
                self.assertEqual([call.args[0][-1] for call in self.settings_calls()], ['get'])
        # Omnigent keeps protocol 1; a protocol 2 request reaches its package only through the fresh get.
        self.package(get={'ok': True, 'schema': 1, 'settings': {}})
        with self.assertRaisesRegex(manager.ServiceError, '設定格式不同'):
            self.main_with_stdin(['app-settings-apply', 'user:alice', 'omnigent-server.service'], '{"set": {"base_url": "x"}}')
        self.assertEqual([call.args[0][-2:] for call in self.settings_calls()], [['omnigent', 'get']])

    def test_actions_are_declared_confirmed_on_stdin_and_audited_by_id(self):
        self.package()
        result = self.main_with_stdin(['app-settings-action', 'user:alice', self.APP, 'clear-redis'], '{"confirm": true}')
        self.assertTrue(result['started'])
        get, action = self.settings_calls()
        self.assertEqual(get.args[0][-1], 'get')
        self.assertEqual(action.args[0], self.command('n8n', 'action', 'clear-redis'))
        self.assertEqual(json.loads(action.kwargs['input']), {'confirm': True})
        self.assertIn('action=settings-action[clear-redis] result=started', self.commands('/usr/bin/logger')[0][-1])
        self.package(action={'ok': False, 'code': 'unavailable', 'error': '目前無法使用。'})
        got = self.main_with_stdin(['app-settings-action', 'user:alice', self.APP, 'clear-redis'], '{}')
        self.assertEqual(got['code'], 'unavailable')
        self.assertEqual(json.loads(self.settings_calls()[-1].kwargs['input']), {})
        self.assertIn('result=refused:unavailable', self.commands('/usr/bin/logger')[-1][-1])
        # Undeclared actions run nothing; bad ids, inputs, apps and scopes fail before any command.
        self.package()
        with self.assertRaisesRegex(manager.ServiceError, '沒有這個維護動作'):
            self.main_with_stdin(['app-settings-action', 'user:alice', self.APP, 'reset-everything'], '{}')
        self.assertEqual([call.args[0][-1] for call in self.settings_calls()], ['get'])
        self.package()
        for argv, text in ([[self.APP, '../clear'], '{}'], [[self.APP, 'Clear'], '{}'], [[self.APP, ''], '{}'],
                           [[self.APP, 'x' * 49], '{}'], [[self.APP, 'clear-redis'], '[]'],
                           [[self.APP, 'clear-redis'], '{"confirm": "yes"}'], [[self.APP, 'clear-redis'], '{"argv": ["x"]}'],
                           [['immich-server.service', 'clear-redis'], '{}']):
            with self.subTest(argv=argv, text=text), self.assertRaises(manager.ServiceError):
                self.main_with_stdin(['app-settings-action', 'user:alice', *argv], text)
        with self.assertRaises(manager.ServiceError):
            self.main_with_stdin(['app-settings-action', 'system', self.APP, 'clear-redis'], '{}')
        self.assertFalse(self.settings_calls())

    def test_documents_are_bounded_text_with_a_larger_output_limit(self):
        big = 'x' * (600 * 1024)
        self.package(doc={'ok': True, 'doc': 'changelog', 'path': 'CHANGELOG.md', 'markdown': big, 'truncated': True,
                          'extra': '<script>'})
        got = manager.main(['app-settings-doc', 'user:alice', self.APP, 'changelog'])
        self.assertEqual(got, {'ok': True, 'doc': 'changelog', 'path': 'CHANGELOG.md', 'markdown': big, 'truncated': True})
        call, = self.settings_calls()
        self.assertEqual(call.args[0], self.command('n8n', 'doc', 'changelog'))
        self.assertIsNone(call.kwargs['input'])
        self.assertFalse(self.commands('/usr/bin/logger'))
        self.package(doc={'ok': False, 'code': 'doc-missing', 'error': '套件沒有提供這份文件。'})
        self.assertEqual(manager.main(['app-settings-doc', 'user:alice', self.APP, 'guide'])['code'], 'doc-missing')
        for doc, message in (({'ok': True, 'markdown': 5}, '文件'), ({'ok': True, 'markdown': 'x' * (2 * 1024 * 1024)}, '沒有回傳')):
            with self.subTest(message=message):
                self.package(doc=doc)
                with self.assertRaisesRegex(manager.ServiceError, message):
                    manager.main(['app-settings-doc', 'user:alice', self.APP, 'guide'])
        self.package()
        for argv in (['app-settings-doc', 'user:alice', self.APP, 'readme'], ['app-settings-doc', 'user:alice', self.APP, '../x'],
                     ['app-settings-doc', 'user:alice', 'immich-server.service', 'guide'],
                     ['app-settings-doc', 'system', self.APP, 'guide'], ['app-settings-doc', 'user:alice', self.APP]):
            with self.subTest(argv=argv), self.assertRaises(manager.ServiceError):
                manager.main(argv)
        self.assertFalse(self.settings_calls())


    def test_every_call_runs_in_a_scope_of_its_own_released_after_a_normal_end_and_killed_otherwise(self):
        self.package()
        manager.main(['app-settings-get', 'user:alice', self.APP])
        # A normal end kills nothing (rootless podman's pause process may live in the scope): the scope is released.
        self.assertEqual((self.stopped, self.released), ([], [self.UNIT]))
        call, = self.settings_calls()
        self.assertEqual(call.args[0][:13], ['/usr/bin/systemd-run', '--scope', '--quiet', '--collect',
                                             f'--unit={self.UNIT}', '--slice=user-1042.slice',
                                             '--property=MemoryMax=256M', '--property=MemorySwapMax=0',
                                             '--property=TasksMax=256', '--property=KillSignal=SIGKILL',
                                             '--property=TimeoutStopSec=5',
                                             f'--property=RuntimeMaxSec={manager.SETTINGS_TIMEOUT["get"] + 15}', '--'])
        self.assertEqual(call.args[0][13:17], ['/usr/sbin/runuser', '-u', 'alice', '--'])
        self.package()
        self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"set": {"smtp_host": "x"}}')
        self.assertEqual((len(self.stopped), len(self.released)), (0, 3))  # the fresh get and the apply: a scope each
        # a timeout or too much output kills the scope
        self.package(get=subprocess.TimeoutExpired(['x'], 1))
        with self.assertRaisesRegex(manager.ServiceError, '逾時'):
            manager.main(['app-settings-get', 'user:alice', self.APP])
        self.package(get=subprocess.CompletedProcess([], 0, 'x' * (manager.SETTINGS_OUTPUT + 1), ''))
        with self.assertRaisesRegex(manager.ServiceError, '沒有回傳'):
            manager.main(['app-settings-get', 'user:alice', self.APP])
        self.assertEqual((len(self.stopped), len(self.released)), (2, 3))

    def test_one_owner_runs_at_most_three_settings_calls_at_once(self):
        """Three places per owner (flock files in the root-only lock directory): a fourth call waits, then is refused
        without running anything; another owner is not affected by alice's."""
        self.package()
        self.replace(manager, 'SETTINGS_SLOT_WAIT', 0.3)
        self.lock_dir.mkdir(mode=0o700)
        held = []
        for slot in range(manager.SETTINGS_SLOTS):
            fd = os.open(self.lock_dir / f'settings-1042-{slot}', os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(fd)
        started = time.monotonic()
        with self.assertRaisesRegex(manager.ServiceError, '同時進行中的應用設定操作太多'):
            manager.main(['app-settings-get', 'user:alice', self.APP])
        self.assertGreaterEqual(time.monotonic() - started, 0.3)
        self.assertFalse(self.settings_calls())
        os.close(held.pop())  # a place frees up
        self.assertTrue(manager.main(['app-settings-get', 'user:alice', self.APP])['ok'])
        self.assertEqual(len(self.settings_calls()), 1)
        for fd in held:
            os.close(fd)
        self.assertEqual(sorted(path.name for path in self.lock_dir.iterdir()),
                         [f'settings-1042-{slot}' for slot in range(manager.SETTINGS_SLOTS)])
        for path in self.lock_dir.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        # the place is given back when the call fails too
        self.package(get=subprocess.TimeoutExpired(['x'], 1))
        for _ in range(manager.SETTINGS_SLOTS + 1):
            with self.assertRaisesRegex(manager.ServiceError, '逾時'):
                manager.main(['app-settings-get', 'user:alice', self.APP])

    def test_an_apply_or_action_stopped_at_its_deadline_is_audited_and_answered_as_unconfirmed(self):
        self.package(apply=subprocess.TimeoutExpired(['x'], 90), action=subprocess.TimeoutExpired(['x'], 90))
        got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"set": {"smtp_host": "x"}}')
        self.assertEqual(got, {'ok': False, 'code': 'unconfirmed', 'field': '', 'message': manager.UNCONFIRMED['apply']})
        self.assertIn('結果未確認', got['message'])
        self.assertIn('重新讀取設定', got['message'])
        got = self.main_with_stdin(['app-settings-action', 'user:alice', self.APP, 'clear-redis'], '{"confirm": true}')
        self.assertEqual((got['code'], got['message']), ('unconfirmed', manager.UNCONFIRMED['action']))
        lines = [command[-1] for command in self.commands('/usr/bin/logger')]
        self.assertEqual(len(lines), 2)
        self.assertRegex(lines[0], r'action=settings-apply\[smtp_host\] result=unconfirmed\Z')
        self.assertRegex(lines[1], r'action=settings-action\[clear-redis\] result=unconfirmed\Z')
        self.assertEqual(len(self.stopped), 2)  # each stopped call's scope was killed
        # A get that overruns is an error, not an answer; nothing is audited for reading.
        self.package(get=subprocess.TimeoutExpired(['x'], 120))
        with self.assertRaisesRegex(manager.ServiceError, '逾時'):
            manager.main(['app-settings-get', 'user:alice', self.APP])
        self.assertFalse(self.commands('/usr/bin/logger'))
        # The helper ended (SIGTERM from Cockpit) during an apply: audited as unconfirmed, then the helper exits.
        self.package(apply=SystemExit(143))
        with self.assertRaises(SystemExit):
            self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"set": {"smtp_host": "x"}}')
        self.assertRegex(self.commands('/usr/bin/logger')[-1][-1], r'settings-apply\[smtp_host\] result=unconfirmed\Z')

    def test_change_with_unreadable_result_is_unconfirmed_and_audited(self):
        # The package can change state before returning invalid or excessive output.
        for verb in ('apply', 'action'):
            with self.subTest(verb=verb), patch.object(manager, 'run_settings', side_effect=manager.ServiceError('bad output')), \
                    patch.object(manager, 'audit') as log:
                result = manager.changing(None, 'n8n.service', 'settings-' + verb, 'n8n', [verb], '{}')
                self.assertEqual(result['code'], 'unconfirmed')
                self.assertIn('結果未確認', result['error'])
                log.assert_called_once_with(None, 'n8n.service', 'settings-' + verb, 'unconfirmed')

    def test_output_too_deep_too_large_or_not_finite_is_no_answer_never_a_crash(self):
        deep = '[' * 100000 + ']' * 100000
        nested = json.dumps(dict(V2_GET, pad=json.loads('[' * 40 + ']' * 40)))
        huge = json.dumps(V2_GET)[:-1] + ', "pad": ' + '9' * 70 + '}'
        for text in (deep, nested, huge, json.dumps(V2_GET)[:-1] + ', "pad": NaN}',
                     json.dumps(V2_GET)[:-1] + ', "pad": 1e400}'):
            for argv in (['app-settings-get', 'user:alice', self.APP], ['app-settings-doc', 'user:alice', self.APP, 'guide']):
                with self.subTest(text=text[:30], argv=argv[0]):
                    self.package(get=subprocess.CompletedProcess([], 0, text, ''),
                                 doc=subprocess.CompletedProcess([], 0, text, ''))
                    with self.assertRaisesRegex(manager.ServiceError, '沒有回傳'):
                        manager.main(argv)
        shallow = dict(V2_GET, pad=json.loads('[' * 30 + ']' * 30))  # deep enough for any real answer
        self.package(get=shallow)
        self.assertEqual(manager.main(['app-settings-get', 'user:alice', self.APP])['pad'], shallow['pad'])
        # The checks stay linear: unterminated strings full of escapes, 2 MiB of them, answer at once.
        started = time.monotonic()
        for text in ('"\\' * (1024 * 1024), '"' + '\\"' * (1024 * 1024), '[' * (1024 * 1024)):
            self.assertIsNone(manager.owner_answer(text.encode()))
        self.assertLess(time.monotonic() - started, 5)

    def test_requests_with_numbers_or_nesting_beyond_reason_are_refused_before_any_command(self):
        self.package()
        for text in ('{"set": {"smtp_port": ' + '9' * 400 + '}}', '{"set": {"smtp_port": 1e400}}',
                     '{"set": ' + '[' * 30000 + ']' * 30000 + '}'):
            with self.subTest(text=text[:40]), self.assertRaisesRegex(manager.ServiceError, '格式不正確'):
                self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], text)
        self.process.assert_not_called()
        for number in (10 ** 60, -(10 ** 60), manager.MAX_NUMBER + 1):  # a number the page cannot have sent
            with self.subTest(number=str(number)[:20]):
                self.package()
                with self.assertRaisesRegex(manager.ServiceError, '設定項目不符'):
                    self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP],
                                         json.dumps({'set': {'smtp_port': number}}))
                self.assertEqual([call.args[0][-1] for call in self.settings_calls()], ['get'])
        # protocol 1 (Omnigent): the same guards
        with self.assertRaisesRegex(manager.ServiceError, '格式不正確'):
            self.main_with_stdin(['app-settings-apply', 'user:alice', 'omnigent-server.service'],
                                 '[' * 30000 + ']' * 30000)

    def test_a_package_code_cannot_forge_an_audit_line(self):
        forged = 'x\nscope=system unit=a action=stop result=ok\r' + 'y' * 100
        self.package(apply={'ok': False, 'code': forged, 'error': 'no'},
                     action={'ok': False, 'code': forged, 'error': 'no'})
        self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"set": {"smtp_host": "x"}}')
        self.main_with_stdin(['app-settings-action', 'user:alice', self.APP, 'clear-redis'], '{}')
        lines = [command[-1] for command in self.commands('/usr/bin/logger')]
        self.assertEqual(len(lines), 2)
        for line in lines:
            with self.subTest(line=line):
                self.assertNotRegex(line, r'[\x00-\x1f\x7f]')
                self.assertEqual(re.findall(r'(\w+)=', line), ['scope', 'unit', 'action', 'result'])
                self.assertRegex(line, r'result=refused:[A-Za-z0-9_.:-]{1,40}\Z')
        self.assertEqual(manager.audit_code('a b=c\n'), 'abc')
        self.assertEqual(manager.audit_code(None), 'unknown')
        self.assertEqual(manager.audit_text('n8n.service\nscope=system x', 64), 'n8n.service_scope=system_x')

    RUN = '20261209-101500-4242'
    FAILED = dict(V2_GET, engine='2.0.3', apply={'id': RUN, 'kind': 'settings', 'changes': ['smtp_host'], 'state': 'failed',
                                 'code': 'restart-failed'})

    def test_omnigent_explicit_action_requires_capability_and_forwards_exact_payload(self):
        request = {'operation': 'sync-admin', 'id': None, 'state': 'idle', 'admin': 'pending', 'username': 'admin'}
        for capability in (None, 0, True, '1', 2):
            with self.subTest(capability=capability):
                self.package(get={'ok': True, 'schema': 1, 'bound_actions': capability})
                result = self.main_with_stdin(['app-settings-omnigent-action', 'user:alice', 'omnigent-server.service'], json.dumps(request))
                self.assertEqual(result['code'], 'action-unsupported')
                self.assertEqual([c.args[0][-1] for c in self.settings_calls()], ['get'])
        self.package(get={'ok': True, 'schema': 1, 'bound_actions': 1})
        result = self.main_with_stdin(['app-settings-omnigent-action', 'user:alice', 'omnigent-server.service'], json.dumps(request))
        self.assertTrue(result['ok'])
        self.assertEqual([c.args[0][-1] for c in self.settings_calls()], ['get', 'action'])
        self.assertEqual(json.loads(self.settings_calls()[-1].kwargs['input']), request)

    def test_omnigent_explicit_action_reports_stale_after_check(self):
        self.package(get={'ok': True, 'schema': 1, 'bound_actions': 1},
                     action={'ok': False, 'code': 'stale-run', 'error': 'run changed'})
        result = self.main_with_stdin(['app-settings-omnigent-action', 'user:alice', 'omnigent-server.service'],
                                      json.dumps({'operation': 'retry', 'id': self.RUN}))
        self.assertEqual(result['code'], 'stale-run')
        self.assertIn('result=refused:stale-run', self.commands('/usr/bin/logger')[-1][-1])

    def test_bound_replay_requires_a_known_engine_and_never_downgrades(self):
        for version in (None, '', '2.0.2', '2.0.3-rc1', '2.0.4-rc1', '2.0.5-rc1', '2.0.6-rc1', '2.0.7-rc1', '2.0.8-rc1', '2.0.9', '3.0.0', 203, [], '2.0.03',
                        ' 2.0.5', '2.0.5 '):
            with self.subTest(version=version):
                self.package(get=dict(self.FAILED, engine=version))
                got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP],
                                           json.dumps({'id': self.RUN, 'confirm': True}))
                self.assertEqual(got['code'], 'replay-unsupported')
                self.assertEqual([c.args[0][-1] for c in self.settings_calls()], ['get'])
                self.assertIn('result=refused:replay-unsupported', self.commands('/usr/bin/logger')[-1][-1])

    def test_bound_replay_accepts_each_audited_engine(self):
        for version in ('2.0.3', '2.0.4', '2.0.5', '2.0.6', '2.0.7', '2.0.8'):
            with self.subTest(version=version):
                self.package(get=dict(self.FAILED, engine=version))
                got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP],
                                           json.dumps({'id': self.RUN, 'confirm': True}))
                self.assertTrue(got['started'])
                self.assertEqual([c.args[0][-1] for c in self.settings_calls()], ['get', 'apply'])
                self.assertEqual(json.loads(self.settings_calls()[-1].kwargs['input']),
                                 {'id': self.RUN, 'confirm': True})

    def test_engine_stale_refusal_is_forwarded_after_race(self):
        self.package(get=self.FAILED, apply={'ok': False, 'code': 'stale-run', 'error': 'run changed'})
        result = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP],
                                      json.dumps({'id': self.RUN, 'confirm': True}))
        self.assertEqual((result['code'], result['message']), ('stale-run', 'run changed'))
        self.assertEqual(json.loads(self.settings_calls()[-1].kwargs['input']), {'id': self.RUN, 'confirm': True})
        self.assertIn('result=refused:stale-run', self.commands('/usr/bin/logger')[-1][-1])

    def test_a_replay_confirms_with_true_only_for_the_failed_run_the_page_showed(self):
        # The page names the run it showed; the helper checks it is still the last one, failed or interrupted, then
        # asks the package (whose own confirm: true answers whatever run is last) without the id.
        for state in ('failed', 'interrupted'):
            with self.subTest(state=state):
                self.package(get=dict(self.FAILED, apply=dict(self.FAILED['apply'], state=state)))
                got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP],
                                           json.dumps({'confirm': True, 'id': self.RUN}))
                self.assertTrue(got['started'])
                get, apply = self.settings_calls()
                self.assertEqual((get.args[0][-1], apply.args[0][-1]), ('get', 'apply'))
                self.assertEqual(json.loads(apply.kwargs['input']), {'confirm': True, 'id': self.RUN})
                self.assertIn(f'action=settings-apply[again:{self.RUN},confirmed] result=started',
                              self.commands('/usr/bin/logger')[-1][-1])
        self.package(get=self.FAILED)
        self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], json.dumps({'id': self.RUN}))
        self.assertEqual(json.loads(self.settings_calls()[-1].kwargs['input']), {'id': self.RUN})
        self.assertIn(f'action=settings-apply[again:{self.RUN}] result=started', self.commands('/usr/bin/logger')[-1][-1])
        # A stale tab: another run is the last one now, or the shown one was replayed (succeeded) or is running.
        for last in (dict(self.FAILED['apply'], id='20261209-103000-777'), dict(self.FAILED['apply'], state='succeeded'),
                     dict(self.FAILED['apply'], state='running'), {'state': 'idle'}, 'damaged'):
            with self.subTest(last=last):
                self.package(get=dict(self.FAILED, apply=last))
                got = self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP],
                                           json.dumps({'confirm': True, 'id': self.RUN}))
                self.assertEqual(got, {'ok': False, 'code': 'stale-run', 'field': '', 'message': manager.STALE_RUN})
                self.assertEqual([call.args[0][-1] for call in self.settings_calls()], ['get'])  # nothing replayed
                self.assertIn(f'settings-apply[again:{self.RUN},confirmed] result=refused:stale-run',
                              self.commands('/usr/bin/logger')[-1][-1])
        # confirm: true without the run it answers for is refused before any command (a page from before this rule).
        self.package(get=self.FAILED)
        with self.assertRaisesRegex(manager.ServiceError, '指明是哪一次作業'):
            self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"confirm": true}')
        for text in ('{"set": {"smtp_host": "x"}, "confirm": true}', '{"clear": ["smtp_password"], "confirm": true}',
                     '{"confirm": false}', '{"confirm": "true"}', json.dumps({'set': {'smtp_host': 'x'}, 'id': self.RUN}),
                     json.dumps({'set': {}, 'id': self.RUN}), json.dumps({'clear': [], 'id': self.RUN}),
                     '{"id": 5}', '{"id": ""}', '{"id": "a b"}', json.dumps({'id': 'x' * 65}), '{"id": "-x"}',
                     json.dumps({'confirm': True, 'id': self.RUN + chr(10)})):
            with self.subTest(text=text), self.assertRaisesRegex(manager.ServiceError, '格式不正確'):
                self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], text)
        self.assertFalse(self.settings_calls())
        # A replay that answers with field names goes through the fresh get like any change.
        self.package()
        self.main_with_stdin(['app-settings-apply', 'user:alice', self.APP], '{"confirm": ["smtp_host"]}')
        self.assertEqual([call.args[0][-1] for call in self.settings_calls()], ['get', 'apply'])
        # Omnigent's protocol 1 package refuses any protocol 2 request through the fresh get
        self.package(get={'ok': True, 'schema': 1, 'settings': {}})
        with self.assertRaisesRegex(manager.ServiceError, '設定格式不同'):
            self.main_with_stdin(['app-settings-apply', 'user:alice', 'omnigent-server.service'],
                                 json.dumps({'confirm': True, 'id': self.RUN}))


class OwnerRunContract(unittest.TestCase):
    """owner_run for real, with plain child processes in place of the scoped owner command: bounded reading, stdin,
    the deadline, a process left behind, stop() and the process group kill on every way out but a normal end, and
    release() after a normal end."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.stops = self.releases = 0

    def stop(self):
        self.stops += 1

    def release(self):
        self.releases += 1

    def run_owner(self, code, payload=None, timeout=30, limit=4096):
        return manager.owner_run(self.child(code), payload, timeout, limit, self.stop, self.release)

    def child(self, code):
        return [sys.executable, '-I', '-c', code]

    @staticmethod
    def gone(pid_file):
        """The process whose pid the child wrote is gone (or a zombie nobody waits for) within a few seconds."""
        pid = int(Path(pid_file).read_text())
        for _ in range(50):
            try:
                with open(f'/proc/{pid}/stat', encoding='ascii') as handle:
                    if handle.read().rsplit(')', 1)[1].split()[0] == 'Z':
                        return True
            except (FileNotFoundError, ProcessLookupError):
                return True
            time.sleep(0.1)
        return False

    @staticmethod
    def alive(pid_file):
        """The process whose pid the child wrote runs (exists and is not a zombie), right now."""
        try:
            with open(f'/proc/{int(Path(pid_file).read_text())}/stat', encoding='ascii') as handle:
                return handle.read().rsplit(')', 1)[1].split()[0] != 'Z'
        except (FileNotFoundError, ProcessLookupError):
            return False

    def test_output_and_exit_code_pass_through_with_stdin_or_dev_null(self):
        code = ('import json, os, sys\n'
                'print("progress")\n'
                'print(json.dumps({"ok": True, "stdin": sys.stdin.read(), "fd0": os.path.realpath("/proc/self/fd/0")}))\n'
                'sys.exit(4)\n')
        status, output = self.run_owner(code, '{"confirm": true}')
        self.assertEqual(status, 4)
        self.assertEqual(json.loads(output.decode().splitlines()[-1])['stdin'], '{"confirm": true}')
        status, output = self.run_owner(code)
        self.assertEqual(json.loads(output.decode().splitlines()[-1])['fd0'], '/dev/null')  # get and doc read nothing
        self.assertEqual((self.stops, self.releases), (0, 2))  # normal ends: released, nothing killed

    def test_output_beyond_the_limit_is_cut_off_at_once_and_the_command_killed(self):
        pid = Path(self.temp.name) / 'pid'
        code = (f'import os, sys\nopen({str(pid)!r}, "w").write(str(os.getpid()))\n'
                'block = b"A" * 1048576\nwhile True:\n    sys.stdout.buffer.write(block)\n')
        started = time.monotonic()
        status, output = self.run_owner(code, timeout=60, limit=256 * 1024)
        self.assertIsNone(output)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual((self.stops, self.releases), (1, 0))
        self.assertTrue(self.gone(pid))

    def test_the_deadline_kills_the_command_and_what_it_started(self):
        pid = Path(self.temp.name) / 'pid'
        code = (f'import subprocess, time\nchild = subprocess.Popen(["sleep", "60"])\n'
                f'open({str(pid)!r}, "w").write(str(child.pid))\ntime.sleep(60)\n')
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_owner(code, timeout=1)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual((self.stops, self.releases), (1, 0))
        self.assertTrue(self.gone(pid))

    def test_a_normal_end_leaves_what_the_command_started_but_a_stopped_call_kills_it(self):
        """Rootless podman's pause process starts inside the caller and must outlive the call. A process the
        command left (here in its own process group, not holding the output) keeps running after a normal end; the
        same process is killed when the call overruns its deadline or prints too much."""
        pid = Path(self.temp.name) / 'pid'
        start = (f'import subprocess, sys, time\nchild = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL, '
                 f'stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\nopen({str(pid)!r}, "w").write(str(child.pid))\n')
        status, output = self.run_owner(start + 'print(\'{"ok": true}\')\n')
        self.assertEqual((status, output.strip()), (0, b'{"ok": true}'))
        self.assertEqual((self.stops, self.releases), (0, 1))
        left = int(pid.read_text())
        self.addCleanup(lambda: subprocess.run(['kill', '-9', str(left)], stderr=subprocess.DEVNULL))
        time.sleep(0.5)
        self.assertTrue(self.alive(pid), 'a normal end kills nothing')
        for name, tail, timeout, limit in (('deadline', 'time.sleep(60)\n', 3, 4096),
                                           ('too much output', 'sys.stdout.write("A" * 65536 * 8)\ntime.sleep(60)\n', 30, 4096)):
            with self.subTest(name):
                pid.unlink()  # the child of this run writes its own
                stops = self.stops
                if name == 'deadline':
                    with self.assertRaises(subprocess.TimeoutExpired):
                        self.run_owner(start + tail, timeout=timeout, limit=limit)
                else:
                    self.assertIsNone(self.run_owner(start + tail, timeout=timeout, limit=limit)[1])
                self.assertEqual((self.stops, self.releases), (stops + 1, 1))
                self.assertTrue(pid.exists(), f'{name}: the command started its child before it was stopped')
                self.assertTrue(self.gone(pid), f'{name}: what the command started is killed')

    def test_a_process_left_holding_the_output_does_not_hold_the_answer(self):
        pid = Path(self.temp.name) / 'pid'
        code = (f'import subprocess\nchild = subprocess.Popen(["sleep", "60"])\n'
                f'open({str(pid)!r}, "w").write(str(child.pid))\nprint(\'{{"ok": true}}\', flush=True)\n')
        started = time.monotonic()
        status, output = self.run_owner(code, timeout=60)
        self.assertEqual((status, output.strip()), (0, b'{"ok": true}'))
        self.assertLess(time.monotonic() - started, manager.SETTINGS_LINGER + 5)
        # Holding the helper's output after the command ended is not a normal end: the call is stopped.
        self.assertEqual((self.stops, self.releases), (1, 0))
        self.assertTrue(self.gone(pid))

    def test_a_command_that_reads_no_stdin_or_closes_its_output_early(self):
        status, output = self.run_owner('print("done")', 'x' * (1024 * 1024))
        self.assertEqual((status, output), (0, b'done\n'))  # a large payload nobody reads blocks nothing
        code = 'import os, sys, time\nprint("bye", flush=True)\nos.close(1)\ntime.sleep(1)\nsys.exit(5)\n'
        started = time.monotonic()
        status, output = self.run_owner(code)
        self.assertEqual((status, output), (5, b'bye\n'))  # it was waited for, not killed when the output closed
        self.assertGreaterEqual(time.monotonic() - started, 0.9)
        self.assertEqual((self.stops, self.releases), (0, 2))

    def test_a_command_that_cannot_start_stops_its_scope(self):
        with self.assertRaises(OSError):
            manager.owner_run(['/nonexistent/woowtech-test'], None, 30, 4096, self.stop, self.release)
        self.assertEqual((self.stops, self.releases), (1, 0))

    def test_stop_scope_kills_and_release_scope_abandons_the_scope_and_neither_fails(self):
        unit = 'woowtech-app-settings-1042-f00d.scope'
        with patch.object(manager, 'execute', return_value=subprocess.CompletedProcess([], 1, '', 'not loaded')) as run:
            manager.stop_scope(unit)
            manager.release_scope(unit)
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [['/usr/bin/systemctl', 'kill', '--signal=SIGKILL', '--', unit],
                          ['/usr/bin/busctl', 'call', 'org.freedesktop.systemd1', '/org/freedesktop/systemd1',
                           'org.freedesktop.systemd1.Manager', 'AbandonScope', 's', unit]])
        for failure in (subprocess.TimeoutExpired('systemctl', 15), FileNotFoundError(2, 'missing')):
            with patch.object(manager, 'execute', side_effect=failure):
                manager.stop_scope('x.scope')  # no exception
                manager.release_scope('x.scope')


class ExecuteContract(unittest.TestCase):
    """execute() for real: every other command of the helper (systemctl, podman, journalctl as the owner) is read as it
    comes, up to a limit, with the start of its stderr; the deadline and too much output kill its process group."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def child(self, code):
        return [sys.executable, '-I', '-c', code]

    def test_output_exit_code_and_the_start_of_stderr(self):
        code = 'import sys\nprint("out")\nsys.stderr.write("E" * 100000)\nsys.exit(3)\n'
        result = manager.execute(self.child(code), env=manager.ENV, timeout=30, limit=1024)
        self.assertEqual((result.returncode, result.stdout), (3, 'out\n'))
        self.assertEqual(result.stderr, 'E' * manager.ERROR_LIMIT)

    def test_output_beyond_the_limit_stops_reading_at_once_and_kills_the_group(self):
        pid = Path(self.temp.name) / 'pid'
        code = (f'import subprocess, sys\nchild = subprocess.Popen(["sleep", "60"])\nopen({str(pid)!r}, "w").write(str(child.pid))\n'
                'block = "A" * 1048576\nwhile True:\n    sys.stdout.write(block)\n')
        started = time.monotonic()
        result = manager.execute(self.child(code), env=manager.ENV, timeout=60, limit=4 * 1024 * 1024)
        self.assertIsNone(result.stdout)
        self.assertLess(time.monotonic() - started, 10)
        self.assertTrue(self.gone(pid))
        with self.assertRaisesRegex(manager.ServiceError, '超過上限'):
            manager.run(self.child('import sys\nsys.stdout.write("A" * 70000)\n'), limit=65536)

    def test_tail_keeps_only_the_end(self):
        code = 'import sys\nfor n in range(200000):\n    sys.stdout.write(f"line {n}\\n")\n'
        result = manager.execute(self.child(code), env=manager.ENV, timeout=60, limit=1000, tail=True)
        self.assertEqual(len(result.stdout), 1000)
        self.assertTrue(result.stdout.endswith('line 199999\n'))
        self.assertEqual(manager.run(self.child(code), limit=manager.LOG_TAIL, tail=True)[-12:], 'line 199999\n')

    def test_the_deadline_kills_the_group(self):
        pid = Path(self.temp.name) / 'pid'
        code = (f'import subprocess, time\nchild = subprocess.Popen(["sleep", "60"])\n'
                f'open({str(pid)!r}, "w").write(str(child.pid))\ntime.sleep(60)\n')
        with self.assertRaises(subprocess.TimeoutExpired):
            manager.execute(self.child(code), env=manager.ENV, timeout=1, limit=1024)
        self.assertTrue(self.gone(pid))
        with self.assertRaisesRegex(manager.ServiceError, '逾時'):
            manager.run(self.child('import time\ntime.sleep(60)\n'), timeout=1)

    gone = staticmethod(OwnerRunContract.gone)


class TerminationContract(unittest.TestCase):
    """SIGTERM (Cockpit closing the channel) during a settings call kills the call's scope (stop) and its process
    group at once, instead of leaving them to RuntimeMaxSec."""

    def test_sigterm_during_a_call_stops_its_scope_and_ends_the_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            pid, marker = Path(directory) / 'pid', Path(directory) / 'marker'
            program = (
                'import importlib.util, sys\n'
                'spec = importlib.util.spec_from_file_location("manager", sys.argv[1])\n'
                'manager = importlib.util.module_from_spec(spec)\n'
                'spec.loader.exec_module(manager)\n'
                'manager.on_termination()\n'
                'code = "import subprocess, sys, time\\nchild = subprocess.Popen([\'sleep\', \'60\'])\\n" \\\n'
                '       "open(sys.argv[1], \'w\').write(str(child.pid))\\ntime.sleep(60)\\n"\n'
                'mark = lambda word: open(sys.argv[3], "a").write(word)\n'
                'manager.owner_run([sys.executable, "-I", "-c", code, sys.argv[2]], None, 60, 4096,\n'
                '                  lambda: mark("stopped"), lambda: mark("released"))\n')
            helper = subprocess.Popen([sys.executable, '-I', '-c', program, str(manager.__file__), str(pid), str(marker)])
            try:
                for _ in range(300):
                    if pid.exists() and pid.read_text():
                        break
                    time.sleep(0.1)
                self.assertTrue(pid.exists(), 'the call started its child')
                started = time.monotonic()
                helper.send_signal(signal.SIGTERM)
                self.assertEqual(helper.wait(timeout=20), 128 + signal.SIGTERM)
                self.assertLess(time.monotonic() - started, 10)
            finally:
                helper.kill()
                helper.wait()
            self.assertEqual(marker.read_text(), 'stopped')
            self.assertTrue(OwnerRunContract.gone(pid))


def user_manager():
    """A user systemd to run real scopes in (not in CI)."""
    if not shutil.which('systemd-run') or not shutil.which('busctl') or os.geteuid() == 0 or \
            not os.environ.get('XDG_RUNTIME_DIR'):
        return False
    try:
        state = subprocess.run(['systemctl', '--user', 'is-system-running'], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return state.stdout.strip() in ('running', 'degraded')


@unittest.skipUnless(user_manager(), 'needs a user systemd manager (systemd-run --user)')
class OwnerScopeContract(unittest.TestCase):
    """The same scope properties (SETTINGS_SCOPE) and calls with a real transient scope, in the test user's own
    systemd instead of root's: a normal end abandons the scope and what is left outlives its RuntimeMaxSec; the
    deadline kills the whole scope; RuntimeMaxSec with KillSignal=SIGKILL ends a process that ignores SIGTERM at once
    when the helper itself is gone."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.unit = f'woowtech-settings-test-{os.getpid()}-{time.monotonic_ns()}.scope'
        self.addCleanup(subprocess.run, ['systemctl', '--user', 'kill', '--signal=SIGKILL', '--', self.unit],
                        capture_output=True)

    def scoped(self, code, runtime):
        # owner_run gives the command the helper's fixed environment: the user bus is named the way the helper names
        # the owner's (/usr/bin/env XDG_RUNTIME_DIR=...).
        bus = [f'{name}={os.environ[name]}' for name in ('XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS') if name in os.environ]
        return ['/usr/bin/env', *bus, 'systemd-run', '--user', '--scope', '--quiet', '--collect', f'--unit={self.unit}',
                *(f'--property={item}' for item in manager.SETTINGS_SCOPE), f'--property=RuntimeMaxSec={runtime}', '--',
                sys.executable, '-I', '-c', code]

    def stop(self):
        subprocess.run(['systemctl', '--user', 'kill', '--signal=SIGKILL', '--', self.unit], capture_output=True)

    def release(self):
        subprocess.run(['busctl', '--user', 'call', 'org.freedesktop.systemd1', '/org/freedesktop/systemd1',
                        'org.freedesktop.systemd1.Manager', 'AbandonScope', 's', self.unit], capture_output=True)

    def daemon(self, pid, then, ignore_term=False):
        """Code that starts a daemon of its own session (stdio /dev/null, like podman's pause process), then `then`."""
        inner = 'import signal, time\\n' + ('signal.signal(signal.SIGTERM, signal.SIG_IGN)\\n' if ignore_term else '') + \
            'time.sleep(120)\\n'
        return (f'import subprocess, sys, time\nchild = subprocess.Popen([sys.executable, "-c", "{inner}"], start_new_session=True, '
                f'stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n'
                f'open({str(pid)!r}, "w").write(str(child.pid))\n' + then)

    def test_a_normal_end_abandons_the_scope_and_its_deadline(self):
        pid = Path(self.temp.name) / 'pid'
        status, output = manager.owner_run(self.scoped(self.daemon(pid, 'print("{}")\n'), 3), None, 30, 4096,
                                           self.stop, self.release)
        self.assertEqual((status, output), (0, b'{}\n'))
        state = subprocess.run(['systemctl', '--user', 'show', '-p', 'SubState', '--value', '--', self.unit],
                               capture_output=True, text=True).stdout.strip()
        self.assertEqual(state, 'abandoned')
        time.sleep(5)  # past RuntimeMaxSec=3
        self.assertTrue(OwnerRunContract.alive(pid), 'what a normal call left outlives the scope deadline')

    def test_the_deadline_kills_the_whole_scope(self):
        pid = Path(self.temp.name) / 'pid'
        with self.assertRaises(subprocess.TimeoutExpired):
            manager.owner_run(self.scoped(self.daemon(pid, 'time.sleep(60)\n'), 30), None, 4, 4096, self.stop, self.release)
        self.assertTrue(OwnerRunContract.gone(pid), 'its own session does not save it: the scope is killed')

    def test_runtime_max_sec_kills_a_process_that_ignores_sigterm_at_once(self):
        pid = Path(self.temp.name) / 'pid'
        started = time.monotonic()
        subprocess.run(self.scoped(self.daemon(pid, '', ignore_term=True), 2), check=True, timeout=30)
        self.assertTrue(OwnerRunContract.alive(pid))  # the command ended; its daemon is left in the scope
        while OwnerRunContract.alive(pid) and time.monotonic() - started < 30:
            time.sleep(0.1)
        self.assertLess(time.monotonic() - started, 12, 'KillSignal=SIGKILL: no 90 s wait for a SIGTERM ignorer')


class SettingsLauncherContract(unittest.TestCase):
    """The owner-side launcher runs for real here: a fixed Python program (no shell) that finds the owner's package
    through ~/.config/<package>/package-dir and executes its scripts/settings.py; exit 3 = no settings contract."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / 'home'
        self.package = Path(self.temp.name) / 'checkout'
        (self.home / '.config/n8n').mkdir(parents=True)
        (self.package / 'scripts').mkdir(parents=True)
        (self.package / 'scripts/settings.py').write_text(
            'import json, sys\nprint(json.dumps({"ok": True, "argv": sys.argv[1:], "stdin": sys.stdin.read(),'
            ' "isolated": sys.flags.isolated}))\n')

    def launch(self, *args, stdin=''):
        return subprocess.run(['/usr/bin/python3', '-I', '-c', manager.SETTINGS_LAUNCHER, 'woowtech-app-settings', 'n8n',
                               *args], input=stdin, capture_output=True, text=True, timeout=30,
                              env={'HOME': str(self.home), 'PATH': '/usr/bin:/bin'})

    def test_runs_the_recorded_package_with_the_verb_and_stdin(self):
        (self.home / '.config/n8n/package-dir').write_text(f'{self.package}\n')
        result = self.launch('action', 'clear-redis', stdin='{"confirm": true}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {'ok': True, 'argv': ['action', 'clear-redis'],
                                                     'stdin': '{"confirm": true}', 'isolated': 1})

    def test_missing_or_unusable_package_records_exit_3(self):
        record = self.home / '.config/n8n/package-dir'
        cases = {'missing': None, 'no newline': f'{self.package}', 'relative': 'checkout\n', 'empty': '',
                 'no settings.py': f'{self.package}/scripts\n', 'nul': f'{self.package}' + chr(0) + 'x\n'}
        for name, content in cases.items():
            with self.subTest(case=name):
                if record.exists():
                    record.unlink()
                if content is not None:
                    record.write_bytes(content.encode())
                self.assertEqual(self.launch('get').returncode, 3)
        record.unlink()
        record.mkdir()
        self.assertEqual(self.launch('get').returncode, 3)


class AppRuntimeContract(unittest.TestCase):
    """app-stats and app-boot-get: systemd properties only (never the journal), for the app's explicit units."""
    setUp = ServiceManagerContract.setUp
    replace = ServiceManagerContract.replace
    outputs = ServiceManagerContract.outputs
    commands = ServiceManagerContract.commands

    def test_stats_sample_memory_and_cpu_of_the_stack_without_the_journal(self):
        show = '\n'.join((unit_output('n8n.service', MemoryCurrent='536870912', CPUUsageNSec='42000000000'),
                          unit_output('n8n-postgres.service', MemoryCurrent='[not set]', CPUUsageNSec='18446744073709551615'),
                          unit_output('n8n-worker.service', LoadState='not-found', MemoryCurrent='7')))
        self.outputs({'show': show})
        result = manager.main(['app-stats', 'user:alice', 'n8n.service'])
        self.assertEqual(result['units'], [
            {'id': 'n8n.service', 'active': 'active', 'memory': 536870912, 'cpu_nsec': 42000000000},
            {'id': 'n8n-postgres.service', 'active': 'active', 'memory': None, 'cpu_nsec': None}])
        self.assertIsInstance(result['sampled_ns'], int)
        self.assertGreaterEqual(result['cpus'], 1)
        command, = self.commands('show')
        self.assertIn('--property=Id,LoadState,ActiveState,MemoryCurrent,CPUUsageNSec', command)
        self.assertEqual(command[command.index('--', 10) + 1:], list(manager.STACKS['n8n.service']))
        self.assertEqual(command[:4], ['/usr/sbin/runuser', '-u', 'alice', '--'])
        self.assertFalse(any('journalctl' in ' '.join(call.args[0]) for call in self.process.call_args_list))
        # An app outside the catalogue is its main service alone.
        self.outputs({'show': unit_output('custom.service', MemoryCurrent='1024', CPUUsageNSec='5')})
        result = manager.main(['app-stats', 'system', 'custom.service'])
        self.assertEqual(self.commands('show')[0][-2:], ['--', 'custom.service'])
        self.assertEqual(result['units'][0]['memory'], 1024)
        self.outputs({})
        for name in ('../n8n.service', 'n8n.socket', 'worker@.service', '--all.service', ''):
            with self.subTest(name=name), self.assertRaises(manager.ServiceError):
                manager.main(['app-stats', 'user:alice', name])
        self.process.assert_not_called()

    def test_boot_follows_wanted_by_to_the_boot_target_and_reports_linger_and_restart(self):
        main = unit_output('n8n.service', UnitFileState='generated', SourcePath='/home/alice/.config/containers/systemd/n8n.container',
                           WantedBy='default.target', RequiredBy='', Restart='always', RestartUSec='10s', NRestarts='2')
        for linger in (True, False):
            with self.subTest(linger=linger):
                self.outputs({'show': main})
                with patch.object(manager.os.path, 'exists', return_value=linger) as exists:
                    result = manager.main(['app-boot-get', 'user:alice', 'n8n.service'])
                exists.assert_called_once_with('/var/lib/systemd/linger/alice')
                self.assertEqual(result, {'unit': 'n8n.service', 'kind': 'quadlet', 'unit_file_state': 'generated',
                                          'wanted_by': ['default.target'], 'boot_target': 'default.target',
                                          'linger': linger, 'starts_at_boot': linger, 'restart': 'always',
                                          'restart_sec': '10s', 'restarts': 2})
                self.assertFalse(self.commands('enable') or self.commands('/usr/bin/journalctl'))
        # Wanted by the app's own target, which the boot target wants.
        replies = iter([unit_output('n8n.service', WantedBy='n8n.target', Restart='on-failure'),
                        'Id=n8n.target\nWantedBy=default.target\nRequiredBy=\n'])
        self.process.reset_mock()
        self.process.side_effect = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, next(replies), '')
        with patch.object(manager.os.path, 'exists', return_value=True):
            result = manager.main(['app-boot-get', 'user:alice', 'n8n.service'])
        self.assertEqual((result['boot_target'], result['starts_at_boot'], result['restart']), ('default.target', True, 'on-failure'))
        self.assertEqual(self.process.call_args_list[1].args[0][-2:], ['--', 'n8n.target'])
        # No [Install]: never at boot. The system scope has no linger.
        self.outputs({'show': unit_output('n8n.service', WantedBy='', RequiredBy='')})
        with patch.object(manager.os.path, 'exists', return_value=True):
            self.assertEqual(manager.main(['app-boot-get', 'user:alice', 'n8n.service'])['starts_at_boot'], False)
        self.outputs({'show': unit_output('cups.service', WantedBy='multi-user.target', Restart='on-failure')})
        result = manager.main(['app-boot-get', 'system', 'cups.service'])
        self.assertEqual((result['boot_target'], result['linger'], result['starts_at_boot']), ('multi-user.target', None, True))
        self.outputs({'show': unit_output('gone.service', LoadState='not-found')})
        with self.assertRaises(manager.ServiceError):
            manager.main(['app-boot-get', 'user:alice', 'gone.service'])

    def test_boot_reading_is_bounded_and_refuses_bad_names_before_any_command(self):
        # Targets that want each other never reach the boot target: each is read once, then "not at boot".
        replies = iter([unit_output('n8n.service', WantedBy='a.target other.service', RequiredBy=''),
                        'Id=a.target\nWantedBy=b.target\nRequiredBy=\n', 'Id=b.target\nWantedBy=a.target\nRequiredBy=\n'])
        self.process.reset_mock()
        self.process.side_effect = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, next(replies, 'Id=x.target\n'), '')
        with patch.object(manager.os.path, 'exists', return_value=True):
            result = manager.main(['app-boot-get', 'user:alice', 'n8n.service'])
        self.assertEqual((result['boot_target'], result['starts_at_boot']), ('', False))
        self.assertEqual(result['wanted_by'], ['a.target', 'other.service'])
        shows = [call.args[0] for call in self.process.call_args_list]
        self.assertEqual(len(shows), 3)  # the unit, a.target, b.target; a.target is not read twice
        self.assertFalse(any('other.service' in argv[argv.index('--') + 1:] for argv in shows[1:]), 'only targets are followed')
        # A longer chain stops after three levels of targets.
        chain = iter([unit_output('n8n.service', WantedBy='t1.target', RequiredBy='')] +
                     [f'Id=t{n}.target\nWantedBy=t{n + 1}.target\nRequiredBy=\n' for n in range(1, 9)])
        self.process.reset_mock()
        self.process.side_effect = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, next(chain), '')
        with patch.object(manager.os.path, 'exists', return_value=True):
            self.assertEqual(manager.main(['app-boot-get', 'user:alice', 'n8n.service'])['starts_at_boot'], False)
        self.assertEqual(self.process.call_count, 4)
        self.outputs({})
        for name in ('../n8n.service', 'n8n.socket', 'worker@.service', '--all.service', '', 'a b.service'):
            with self.subTest(name=name), self.assertRaises(manager.ServiceError):
                manager.main(['app-boot-get', 'user:alice', name])
        for argv in (['app-boot-get', 'user:alice'], ['app-boot-get', 'user:alice', 'n8n.service', 'on'],
                     ['app-boot-set', 'user:alice', 'n8n.service', 'on'], ['app-stats', 'user:alice', 'n8n.service', 'x']):
            with self.subTest(argv=argv), self.assertRaises(manager.ServiceError):
                manager.main(argv)
        self.process.assert_not_called()

    def test_page_and_helper_name_the_same_apps_and_components(self):
        catalog = Path(__file__).parents[1] / 'apps-catalog'
        stacks = (catalog / 'stacks.js').read_text()
        lists = {name: re.findall(r"'([^']+)'", members)
                 for name, members in re.findall(r"'([^']+)':\[([^\]]*)\]", stacks.split('const stacks', 1)[1].split('};', 1)[0])}
        primaries = dict(re.findall(r"\{name:'([^']+)',[^}]*?primary:'([^']+)'", (catalog / 'apps.js').read_text()))
        self.assertEqual(set(lists), set(primaries))
        self.assertEqual({primaries[name]: tuple(units) for name, units in lists.items()}, manager.STACKS)
        for name, units in lists.items():
            self.assertEqual(units[0], primaries[name], name)
        packages = re.search(r'const PACKAGES = \[([^\]]*)\]', (catalog / 'app-settings.js').read_text()).group(1)
        self.assertEqual(sorted(re.findall(r"'([^']+)'", packages)), sorted(manager.APP_SETTINGS))
        self.assertTrue(set(manager.APP_SETTINGS) <= set(manager.STACKS))


class ApplicationLinksContract(unittest.TestCase):
    def test_persist_isolate_clear_and_validate(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(manager, 'APP_LINKS', Path(directory) / 'state' / 'links.json'), patch.object(manager, 'LOCK_DIR', Path(directory) / 'locks'):
                user = SimpleNamespace(key='user:alice')
                other = SimpleNamespace(key='user:bob')
                self.assertEqual(manager.app_links(user, 'n8n.service'), {'internal': '', 'external': ''})
                links = ['http://192.168.2.46:15678/', 'https://workflow.example.com/path']
                self.assertEqual(manager.app_links(user, 'n8n.service', links), dict(zip(('internal','external'), links)))
                self.assertEqual(manager.app_links(user, 'n8n.service')['external'], links[1])
                self.assertEqual(manager.app_links(other, 'n8n.service')['external'], '')
                self.assertEqual(manager.APP_LINKS.stat().st_mode & 0o777, 0o600)
                for invalid in ('http://evil.example', 'javascript:alert(1)', 'https://user:password@example.com', 'https://example.com\\@evil.com', 'https://example.com\n'):
                    with self.subTest(url=invalid), self.assertRaises(manager.ServiceError):
                        manager.app_links(user, 'n8n.service', ['', invalid])
                self.assertEqual(manager.app_links(user, 'n8n.service')['external'], links[1])
                with self.assertRaises(manager.ServiceError): manager.app_links(user, '../bad')
                manager.app_links(user, 'n8n.service', ['', ''])
                self.assertEqual(manager.app_links(user, 'n8n.service')['external'], '')

    def test_symlink_file_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'other').write_text('{}')
            (root / 'links').symlink_to(root / 'other')
            with patch.object(manager, 'APP_LINKS', root / 'links'), patch.object(manager, 'LOCK_DIR', root / 'locks'):
                with self.assertRaises(manager.ServiceError): manager.app_links(SimpleNamespace(key='system'), 'n8n.service')


if __name__ == '__main__':
    unittest.main()
