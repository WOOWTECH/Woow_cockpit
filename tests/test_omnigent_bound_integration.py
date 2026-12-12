"""Cross-worktree helper + actual Omnigent scripts in temporary fake packages; no live services."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
OMNIGENT_ROOT = os.environ.get('OMNIGENT_N4_ROOT')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(OMNIGENT_ROOT, 'set OMNIGENT_N4_ROOT to the candidate package worktree')
class OmnigentBoundIntegration(unittest.TestCase):
    def setUp(self):
        self.package_tests = load('omnigent_contract_fixture', Path(OMNIGENT_ROOT) / 'tests/test_settings.py')
        self.fixture = self.package_tests.SettingsContract('test_get_reports_settings_info_admin_state_and_default_features')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.helper = load('omnigent_helper', ROOT / 'services/service-manager.py')
        self.fixture.status_json('{"ok":true,"username":"admin","password":"pending"}')
        self.request = {'operation': 'sync-admin', 'id': None, 'state': 'idle', 'admin': 'pending', 'username': 'admin'}
        self.audit = []

    def call(self, before_action=lambda: None):
        def route(scope, package, args, payload=None, **kwargs):
            if args[0] == 'action':
                before_action()
            proc = subprocess.run([sys.executable, '-I', str(self.fixture.repo / 'scripts/settings.py'), *args],
                                  input=payload, capture_output=True, text=True, env=self.fixture.env, timeout=60)
            result = self.helper.owner_answer(proc.stdout.encode())
            if result is None:
                raise self.helper.ServiceError('no readable package answer')
            return result
        with patch.object(self.helper, 'settings_package', return_value='omnigent'), \
             patch.object(self.helper, 'run_settings', side_effect=route), \
             patch.object(self.helper, 'audit', side_effect=lambda *args: self.audit.append(args[-1])):
            return self.helper.omnigent_bound_action(SimpleNamespace(), 'omnigent-server.service', json.dumps(self.request))

    def test_new_package_runs_explicit_admin_action(self):
        result = self.call()
        self.assertTrue(result['started'])
        request = json.loads((self.fixture.state_dir / 'settings-request.json').read_text())
        self.assertEqual(request['set'], {})
        self.assertEqual(self.audit[-1], 'started')

    def test_legacy_helper_empty_apply_is_refused_by_new_package(self):
        self.assertTrue(self.fixture.settings('apply', {'features': 'usage_page'})[1]['started'])
        status = self.fixture.state_dir / 'settings-apply.json'
        previous = json.loads(status.read_text())
        previous['state'] = 'failed'
        status.write_text(json.dumps(previous))
        before = sum(c.startswith('systemd-run') for c in self.fixture.calls())

        def route(scope, package, args, payload=None, **kwargs):
            proc = subprocess.run([sys.executable, '-I', str(self.fixture.repo / 'scripts/settings.py'), *args],
                                  input=payload, capture_output=True, text=True, env=self.fixture.env, timeout=60)
            return self.helper.owner_answer(proc.stdout.encode())

        with patch.object(self.helper, 'settings_package', return_value='omnigent'), \
             patch.object(self.helper, 'run_settings', side_effect=route), \
             patch.object(self.helper, 'audit', side_effect=lambda *args: self.audit.append(args[-1])):
            result = self.helper.app_settings(SimpleNamespace(), 'omnigent-server.service', 'apply', '{}')
        self.assertEqual(result['code'], 'bound-action-required')
        self.assertIn('請更新 Cockpit 和 Omnigent 套件', result['message'])
        self.assertEqual(json.loads(status.read_text()), previous)
        self.assertEqual(sum(c.startswith('systemd-run') for c in self.fixture.calls()), before)

    def test_replacement_with_old_package_never_replays(self):
        old = subprocess.check_output(['git', '-C', OMNIGENT_ROOT, 'show', 'b53624b55b29fa761b10c77f311152178b590cfc:scripts/settings.py'])
        def downgrade():
            (self.fixture.repo / 'scripts/settings.py').write_bytes(old)
        result = self.call(downgrade)
        self.assertEqual(result['code'], 'unconfirmed')
        self.assertIn('結果未確認', result['message'])
        self.assertFalse(any(c.startswith('systemd-run') for c in self.fixture.calls()))

    def test_retry_run_changes_after_get_is_refused_under_lock(self):
        self.assertTrue(self.fixture.settings('apply', {'features': 'usage_page'})[1]['started'])
        path = self.fixture.state_dir / 'settings-apply.json'
        status = json.loads(path.read_text())
        status['state'] = 'failed'
        path.write_text(json.dumps(status))
        self.request = {'operation': 'retry', 'id': status['id']}
        before = sum(c.startswith('systemd-run') for c in self.fixture.calls())
        def changed():
            status['id'] = '20261209-101500-999'
            path.write_text(json.dumps(status))
        result = self.call(changed)
        self.assertEqual(result['code'], 'stale-run')
        self.assertEqual(sum(c.startswith('systemd-run') for c in self.fixture.calls()), before)

    def test_admin_state_changes_after_get_is_refused_under_lock(self):
        def changed():
            self.fixture.status_json('{"ok":true,"username":"admin","password":"missing"}')
        result = self.call(changed)
        self.assertEqual(result['code'], 'stale-admin')
        self.assertEqual(self.audit[-1], 'refused:stale-admin')
        self.assertFalse(any(c.startswith('systemd-run') for c in self.fixture.calls()))
