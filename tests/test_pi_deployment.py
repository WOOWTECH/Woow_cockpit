"""Explicit mode selection, rendered trust boundaries and fail-before-write checks."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('pi_deploy', ROOT / 'pi-web-integration/deploy.py')
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)
spec = importlib.util.spec_from_file_location('pi_pwa_render', ROOT / 'pwa-gateway/render.py')
pwa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pwa)
from scripts import pi_web_mode

PUBLIC = ['--mode', 'cloudflare', '--cockpit-origin', 'https://cockpit.example.test']
VPN = ['--mode', 'vpn', '--cockpit-origin', 'https://cockpit.example.test', '--vpn-origin', 'https://host.tail123.ts.net']


class PiDeployment(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='woow-pi-mode-')
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)

    def run_cli(self, args):
        return subprocess.run([sys.executable, str(ROOT / 'pi-web-integration/deploy.py'), *args],
                              cwd=ROOT, text=True, capture_output=True, timeout=15)

    def test_missing_invalid_duplicate_and_mixed_modes_fail_without_output(self):
        bad = [[], ['--mode', 'lan'], PUBLIC + ['--mode', 'vpn'], VPN + ['--mode', 'vpn'],
               PUBLIC + ['--vpn-origin', 'https://host.tail123.ts.net'],
               ['--mode', 'vpn', '--cockpit-origin', 'https://cockpit.example.test'],
               ['192.168.2.46', '19094']]
        for argv in bad:
            with self.subTest(argv=argv):
                output = self.tmp / 'bundle'
                result = self.run_cli(argv + ['--output', str(output)])
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists(), result.stdout)

    def test_strict_origins_reject_injection_mixed_content_and_same_origin_vpn(self):
        bad = ['http://host.test', 'https://host.test/', 'https://host.test/path',
               'https://host.test?x=1', 'https://name:secret@host.test', 'https://host.test:443',
               'https://host.test; return 200;', 'https://host.test\n', 'https://*.test',
               'https://127.0.0.1', 'https://bad..test', 'https://UPPER.test']
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                pi_web_mode.origin(value)
        result = self.run_cli(['--mode', 'vpn', '--cockpit-origin', 'https://same.test', '--vpn-origin', 'https://same.test'])
        self.assertNotEqual(result.returncode, 0)

    def test_public_bundle_has_only_same_origin_and_authenticated_loopback_service(self):
        args = deploy.parse(PUBLIC)
        files = deploy.render(args, 'woowtech')
        manifest = json.loads(files[deploy.PACKAGE/'manifest.json'])
        self.assertIn("frame-src 'self';", manifest['content-security-policy'])
        self.assertNotIn('http://', manifest['content-security-policy'])
        js = files[deploy.PACKAGE/'app.js'].decode()
        self.assertIn("const allowed=['',''].filter(Boolean)", js)
        self.assertIn('https://cockpit.example.test', js)
        self.assertNotIn('__PUBLIC_ORIGIN__', js)
        unit = files[Path('/etc/systemd/system')/deploy.PUBLIC_UNIT].decode()
        self.assertIn('PI_GATEWAY_BIND=127.0.0.1', unit)
        self.assertIn('PI_GATEWAY_PUBLIC_ORIGIN=https://cockpit.example.test', unit)
        self.assertNotIn(deploy.PACKAGE/'config.js', files)
        self.assertNotIn(Path('/etc/systemd/system/woowtech-piweb-gateway.service'), files)

    def test_vpn_bundle_is_parameterized_and_contains_no_public_gateway(self):
        for brand in ('woowtech', 'apporo'):
            files = deploy.render(deploy.parse(VPN + ['--tailnet-label', 'Team "A" <private>']), brand)
            self.assertFalse(any('systemd/system' in str(p) or 'libexec' in str(p) for p in files))
            manifest = json.loads(files[deploy.PACKAGE/'manifest.json'])
            self.assertIn('frame-src https://host.tail123.ts.net;', manifest['content-security-policy'])
            self.assertIn('connect-src', manifest['content-security-policy'])
            self.assertEqual(manifest['tools']['index']['label'], 'Pi Agent')
            self.assertIn(deploy.PACKAGE/'theme.js', files)
            config = files[deploy.PACKAGE/'config.js'].decode()
            self.assertIn('host.tail123.ts.net', config)
            self.assertIn('\\"A\\"', config)
            self.assertNotIn('designsmart.com.tw', b''.join(files.values()).decode())
            self.assertNotIn('woow-ubuntu-e2-01', b''.join(files.values()).decode())
            proxy = files[Path('/etc/woowtech-cockpit/pi-web/vpn-nginx.conf')].decode()
            self.assertIn('listen 127.0.0.1:19095;', proxy)
            self.assertIn("frame-ancestors 'self' https://cockpit.example.test", proxy)
            self.assertNotIn('proxy_hide_header Content-Security-Policy;', proxy)
            if brand == 'apporo':
                self.assertIn('--brand-primary: #C49E53', files[deploy.PACKAGE/'style.css'].decode())

    def test_cli_plan_is_read_only_and_render_bundle_cannot_be_mixed(self):
        plan = self.run_cli(VPN)
        self.assertEqual(plan.returncode, 0, plan.stderr)
        self.assertEqual(json.loads(plan.stdout)['action'], 'plan')
        output = self.tmp/'bundle'
        result = self.run_cli(VPN + ['--output', str(output)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((output/'usr/local/share/cockpit/woowpiweb/theme.js').is_file())
        before = {p.relative_to(output):p.read_bytes() for p in output.rglob('*') if p.is_file()}
        result = self.run_cli(PUBLIC + ['--output', str(output)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(before, {p.relative_to(output):p.read_bytes() for p in output.rglob('*') if p.is_file()})

    def test_mode_state_requires_migration_and_damaged_state_fails_closed(self):
        state = self.tmp/'mode.json'
        pi_web_mode.check_state('vpn', state)
        for contents in ('null', '{}', '{', '{"schema":1,"mode":"cloudflare"}'):
            state.write_text(contents)
            with self.assertRaises((ValueError, TypeError)):
                pi_web_mode.check_state('vpn', state)
        state.write_text('{"schema":1,"mode":"vpn"}')
        pi_web_mode.check_state('vpn', state)

    def test_pwa_both_modes_and_tampering_detection(self):
        for mode in ('cloudflare', 'vpn'):
            out = self.tmp/mode
            pwa.render('woowtech', out, mode)
            nginx = out/'nginx.conf'
            with self.assertRaises(ValueError):
                pi_web_mode.check_pwa(nginx, mode)  # rendering alone is not a deployed PWA
            pi_web_mode.record_installed_pwa(nginx, mode)
            pi_web_mode.check_pwa(nginx, mode)
            text = nginx.read_text()
            self.assertIn('proxy_pass http://127.0.0.1:9090;', text)
            if mode == 'vpn':
                self.assertNotIn('19095', text)
                self.assertNotIn('30141', text)
                self.assertNotIn('@piweb', text)
                self.assertIn('location ^~ /pi-web/ { return 404; }', text)
            else:
                self.assertIn('proxy_pass http://127.0.0.1:19095;', text)
            with self.assertRaises(ValueError):
                pi_web_mode.check_pwa(nginx, 'vpn' if mode == 'cloudflare' else 'cloudflare')
            nginx.write_text(text+'\n# drift\n')
            with self.assertRaises(ValueError):
                pi_web_mode.check_pwa(nginx, mode)

    def test_pwa_renderer_missing_or_duplicate_mode_never_writes(self):
        for modes in ([], ['--pi-web-mode','vpn','--pi-web-mode','cloudflare']):
            output = self.tmp/'output'
            result = subprocess.run([sys.executable, 'pwa-gateway/render.py', '--brand', 'woowtech', '--output', str(output), *modes], cwd=ROOT, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_vpn_preflight_rejects_any_live_old_gateway(self):
        args = deploy.parse(VPN)
        args.pwa_config = self.tmp/'pwa/nginx.conf'
        pwa.render('woowtech', args.pwa_config.parent, 'vpn')
        pi_web_mode.record_installed_pwa(args.pwa_config, 'vpn')
        for running in ('woowtech-piweb-gateway.service', 'woowtech-piweb-gateway-vpn.service', deploy.PUBLIC_UNIT):
            with self.subTest(running=running), patch.object(deploy, 'check_state'), patch.object(deploy, 'active', side_effect=lambda u: u == running):
                with self.assertRaisesRegex(ValueError, 'Legacy listener|Public Pi gateway'):
                    deploy.preflight(args)

    def test_missing_pwa_preflight_refuses_before_any_installation(self):
        with patch.object(deploy, 'check_state'):
            for argv in (PUBLIC, VPN):
                with self.assertRaisesRegex(ValueError, '--pwa-config'):
                    deploy.preflight(deploy.parse(argv))

    def test_apply_retains_backup_and_restores_files_when_service_restart_fails(self):
        old = self.tmp/'installed/old.js'
        new = self.tmp/'installed/new.json'
        old.parent.mkdir()
        old.write_bytes(b'previous')
        commands = []
        def command(argv, **kwargs):
            commands.append(argv)
            if argv[:2] == ['systemctl', 'restart']:
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 1 if 'is-enabled' in argv else 0)
        with ExitStack() as stack:
            for target, value in [('BACKUPS', self.tmp/'backups'), ('LOCK', self.tmp/'install.lock')]:
                stack.enter_context(patch.object(deploy, target, value))
            stack.enter_context(patch.object(deploy.os, 'geteuid', return_value=0))
            stack.enter_context(patch.object(deploy, 'preflight'))
            stack.enter_context(patch.object(deploy, 'active', return_value=False))
            stack.enter_context(patch.object(deploy.subprocess, 'run', side_effect=command))
            with self.assertRaises(subprocess.CalledProcessError):
                deploy.apply(deploy.parse(PUBLIC), {old:b'updated', new:b'new'})
        self.assertEqual(old.read_bytes(), b'previous')
        self.assertFalse(new.exists())
        self.assertEqual(len(list((self.tmp/'backups').glob('*/manifest.json'))), 1)
        self.assertIn(['systemctl','stop',deploy.PUBLIC_UNIT], commands)

    def test_apply_vpn_writes_files_without_service_or_network_mutation(self):
        dest = self.tmp/'installed/app.js'
        with ExitStack() as stack:
            stack.enter_context(patch.object(deploy, 'BACKUPS', self.tmp/'backups'))
            stack.enter_context(patch.object(deploy, 'LOCK', self.tmp/'install.lock'))
            stack.enter_context(patch.object(deploy.os, 'geteuid', return_value=0))
            stack.enter_context(patch.object(deploy, 'preflight'))
            run = stack.enter_context(patch.object(deploy.subprocess, 'run'))
            backup = deploy.apply(deploy.parse(VPN), {dest:b'vpn page'})
            run.assert_not_called()
        self.assertEqual(dest.read_bytes(), b'vpn page')
        self.assertTrue((Path(backup)/'manifest.json').is_file())

    def test_public_parallel_cli_also_requires_explicit_cloudflare_choice(self):
        for flags in ([], ['--pi-web-mode','vpn'], ['--pi-web-mode','cloudflare','--pi-web-mode','cloudflare']):
            result = subprocess.run([sys.executable, 'parallel-ingress/manage.py', 'plan', *flags], cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('--pi-web-mode cloudflare exactly once', result.stderr)


if __name__ == '__main__':
    unittest.main()
