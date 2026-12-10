"""Cross-worktree N4 integration; N4_ENGINE_ROOT selects the candidate engine checkout.

Uses the real helper orchestration and a real settings.py in a temporary fake package. OS/systemd and
podman remain test shims. The helper's scoped launcher is replaced by a router to that package.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ENGINE_ROOT = os.environ.get('N4_ENGINE_ROOT')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(ENGINE_ROOT, 'set N4_ENGINE_ROOT to the engine candidate worktree')
class ReplayIntegration(unittest.TestCase):
    def setUp(self):
        self.fixture = load('n4_fixture', Path(ENGINE_ROOT) / 'tests/test_app_settings.py')
        self.helper = load('n4_helper', ROOT / 'services/service-manager.py')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.pkg = self.fixture.Package(self.temp.name, copy.deepcopy(self.fixture.N8N), self.fixture.N8N_ENV)
        (self.pkg.home / 'install-exit').write_text('3')
        code, _ = self.pkg.run('apply', stdin={'set': {'timezone': 'UTC'}})
        self.assertEqual(code, 0)
        self.run_id = self.pkg.status()['id']
        self.assertEqual(self.pkg.status()['state'], 'failed')
        self.audits = []
        self.sent = []

    def call_helper(self, before_apply):
        def route(scope, package, args, payload=None, **kwargs):
            if args[0] == 'apply':
                self.sent.append(json.loads(payload))
                before_apply()
            _, result = self.pkg.run(args[0], stdin=json.loads(payload) if payload is not None else None)
            return result
        with patch.object(self.helper, 'settings_package', return_value='n8n'), \
             patch.object(self.helper, 'run_settings', side_effect=route), \
             patch.object(self.helper, 'audit', side_effect=lambda *args: self.audits.append(args[-1])):
            return self.helper.app_settings(SimpleNamespace(), 'n8n.service', 'apply', json.dumps({'id': self.run_id}))

    def test_status_changes_between_get_and_locked_apply(self):
        def replace_status():
            status = self.pkg.status()
            status['id'] = '20261209-101500-4242'
            (self.pkg.state / 'settings-apply.json').write_text(json.dumps(status))
        result = self.call_helper(replace_status)
        self.assertEqual(result['code'], 'stale-run')
        self.assertEqual(self.sent, [{'id': self.run_id}])
        self.assertEqual(self.audits[-1], 'refused:stale-run')
        self.assertEqual(len(self.pkg.script_calls('install')), 1)

    def test_engine_replaced_after_get_by_202_does_not_replay(self):
        def downgrade():
            old = subprocess.check_output(['git', '-C', str(ROOT), 'show',
                                           'd52d08f5ff9390b71260ecc42db027561e540738:app-settings/woow_app_settings.py'])
            self.assertNotEqual(old, (Path(ENGINE_ROOT) / 'app-settings/woow_app_settings.py').read_bytes())
            (self.pkg.pkg / 'scripts/lib/woow_app_settings.py').write_bytes(old)
        result = self.call_helper(downgrade)
        self.assertEqual(result['code'], 'input')
        self.assertEqual(self.sent, [{'id': self.run_id}])
        self.assertEqual(self.audits[-1], 'refused:input')
        self.assertEqual(len(self.pkg.script_calls('install')), 1)
        self.assertEqual(self.pkg.status()['id'], self.run_id)


if __name__ == '__main__':
    unittest.main()
