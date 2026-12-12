"""Legacy checked-in UI and helper through the actual new package, with fake host commands."""
import importlib.util
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = os.environ.get('OMNIGENT_N4_ROOT')


@unittest.skipUnless(PACKAGE, 'set OMNIGENT_N4_ROOT to the candidate package worktree')
class BoundBrowser(unittest.TestCase):
    def test_bound_ui_helper_and_new_package_start_explicit_admin_action(self):
        spec = importlib.util.spec_from_file_location('package_fixture', Path(PACKAGE) / 'tests/test_settings.py')
        fixture_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture_module)
        fixture = fixture_module.SettingsContract('test_get_reports_settings_info_admin_state_and_default_features')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.status_json('{"ok":true,"username":"admin","password":"pending"}')
        before = sum(c.startswith('systemd-run') for c in fixture.calls())
        with tempfile.TemporaryDirectory() as tmp:
            helper_file = Path(tmp) / 'old_helper.py'
            helper_file.write_bytes((ROOT / 'services/service-manager.py').read_bytes())
            spec = importlib.util.spec_from_file_location('legacy_service_manager', helper_file)
            helper = importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)
            legacy_ui = (ROOT / 'apps-catalog/omnigent-settings.js').read_bytes()
            seen = []

            def run_settings(scope, package, args, payload=None, **kwargs):
                proc = subprocess.run([sys.executable, '-I', str(fixture.repo / 'scripts/settings.py'), *args],
                                      input=payload, capture_output=True, text=True, env=fixture.env, timeout=60)
                return helper.owner_answer(proc.stdout.encode())

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args): pass
                def do_POST(self):
                    raw = self.rfile.read(int(self.headers['Content-Length'])).decode()
                    seen.append(raw)
                    with patch.object(helper, 'settings_package', return_value='omnigent'), \
                         patch.object(helper, 'run_settings', side_effect=run_settings), \
                         patch.object(helper, 'audit'):
                        result = helper.omnigent_bound_action(SimpleNamespace(), 'omnigent-server.service', raw)
                    data = json.dumps(result).encode(); self.send_response(200); self.end_headers(); self.wfile.write(data)
                def do_GET(self):
                    name = self.path.split('?')[0].rsplit('/',1)[-1] or 'index.html'
                    if name == 'cockpit.js': data = b''
                    elif name == 'omnigent-settings.js': data = legacy_ui
                    elif name.endswith('.css') and self.path.startswith('/static/'): data = b''
                    elif name in {'index.html','apps.css','apps.js','stacks.js','theme.js','markdown.js','app-settings.js','app-docs.js','app-info.js'}:
                        data = (ROOT / 'apps-catalog' / name).read_bytes()
                    else: self.send_error(404); return
                    self.send_response(200)
                    self.send_header('Content-Type','text/javascript' if name.endswith('.js') else 'text/css' if name.endswith('.css') else 'text/html')
                    self.end_headers(); self.wfile.write(data)

            server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            try:
                env = {**os.environ, 'LEGACY_TEST_URL': f'http://127.0.0.1:{server.server_port}/woowtechapps/index.html'}
                subprocess.run(['node', 'tests/omnigent-bound-ui-e2e.mjs'], cwd=ROOT, env=env, check=True, timeout=45)
            finally:
                server.shutdown(); server.server_close(); thread.join()
            self.assertEqual(json.loads(seen[0]), {'operation':'sync-admin','id':None,'state':'idle','admin':'pending','username':'admin'})
            self.assertEqual(sum(c.startswith('systemd-run') for c in fixture.calls()), before + 1)
