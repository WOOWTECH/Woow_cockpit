#!/usr/bin/env python3
"""Render/install exactly one Cockpit Pi entrance; VPN transport remains explicit."""
import argparse
import datetime
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / 'scripts'))
import brand_profile
from pi_web_mode import MODES, STATE, check_pwa, check_state, origin
from runtime_brand import selected_brand

PACKAGE = Path('/usr/local/share/cockpit/woowpiweb')
PUBLIC_UNIT = 'woowtech-piweb-gateway-public.service'
BACKUPS = Path('/var/backups/woowtech-pi-web')
LOCK = Path('/run/lock/woowtech-pi-web-install.lock')


def parse(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--mode', choices=MODES, required=True, action='append')
    parser.add_argument('--cockpit-origin', required=True)
    parser.add_argument('--vpn-origin')
    parser.add_argument('--tailnet-label', default='部署指定的 VPN 網路')
    parser.add_argument('--pwa-config', type=Path, help='Installed PWA nginx.conf, required for --apply.')
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--plan', action='store_true', help='Print files/requirements; no changes (default).')
    action.add_argument('--apply', action='store_true')
    action.add_argument('--output', type=Path, help='Render an offline bundle; no runtime installation.')
    args = parser.parse_args(argv)
    if len(args.mode) != 1:
        parser.error('--mode must be supplied exactly once; do not combine methods.')
    args.mode = args.mode[0]
    try:
        origin(args.cockpit_origin)
        if args.mode == 'vpn':
            origin(args.vpn_origin)
            if args.vpn_origin == args.cockpit_origin:
                raise ValueError('VPN mode needs a separate private HTTPS origin.')
        elif args.vpn_origin or args.tailnet_label != '部署指定的 VPN 網路':
            raise ValueError('VPN options cannot be combined with cloudflare mode.')
        if not 1 <= len(args.tailnet_label) <= 120 or any(ord(c) < 32 for c in args.tailnet_label):
            raise ValueError('Invalid tailnet label.')
    except ValueError as error:
        parser.error(str(error))
    return args


def render(args, brand):
    files = {}
    profile = brand_profile.load_profile(brand, source_root=ROOT)
    if args.mode == 'cloudflare':
        for name in ('index.html', 'style.css'):
            files[PACKAGE / name] = brand_profile.render_file(
                'pi-web-integration/package/' + name, (HERE / 'package' / name).read_bytes(), profile)
        js = (HERE / 'package/app.js').read_text()
        for old, new in [('__GATEWAY_HOST__', ''), ('__VPN_HOST__', ''),
                         ('__GATEWAY_PORT__', '19094'), ('__PUBLIC_ORIGIN__', args.cockpit_origin)]:
            js = js.replace(old, new)
        files[PACKAGE / 'app.js'] = js.encode()
        manifest = json.loads((HERE / 'package/manifest.json').read_text())
        manifest['content-security-policy'] = "default-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'"
        files[Path('/usr/local/libexec/woowtech-piweb-gateway.mjs')] = (HERE / 'gateway.mjs').read_bytes()
        files[Path('/etc/systemd/system') / PUBLIC_UNIT] = (HERE / PUBLIC_UNIT).read_text().replace('__PUBLIC_ORIGIN__', args.cockpit_origin).encode()
    else:
        for name in ('index.html', 'app.js', 'style.css'):
            content = (HERE / 'vpn-package' / name).read_bytes()
            if name == 'style.css':
                # Reuse the same reviewed theme renderer as the original Pi package.
                content = brand_profile.render_file('pi-web-integration/package/style.css', content, profile)
            files[PACKAGE / name] = content
        files[PACKAGE / 'theme.js'] = (ROOT / 'apps-catalog/theme.js').read_bytes()
        config = {'cockpit_origin': args.cockpit_origin, 'vpn_origin': args.vpn_origin, 'tailnet_label': args.tailnet_label}
        files[PACKAGE / 'config.js'] = ('window.WOOW_PI_VPN_CONFIG = Object.freeze(' + json.dumps(config, ensure_ascii=True) + ');\n').encode()
        manifest = {'version': 1, 'requires': {'cockpit': '362'}, 'tools': {'index': {'label': 'Pi Agent', 'order': 46}},
                    'content-security-policy': f"default-src 'self'; connect-src 'self' {args.vpn_origin}; frame-src {args.vpn_origin}; base-uri 'none'; form-action 'self'; object-src 'none'"}
        files[Path('/etc/woowtech-cockpit/pi-web/vpn-nginx.conf')] = (HERE / 'vpn-nginx.conf').read_text().replace('__COCKPIT_ORIGIN__', args.cockpit_origin).replace('__VPN_ORIGIN__', args.vpn_origin).encode()
        files[Path('/usr/local/share/woowtech-cockpit/pi-web/woow-pi-vpn-proxy.container')] = (HERE / 'woow-pi-vpn-proxy.container').read_bytes()
    files[PACKAGE / 'manifest.json'] = (json.dumps(manifest, ensure_ascii=False, indent=2) + '\n').encode()
    state = {'schema': 1, 'mode': args.mode, 'cockpit_origin': args.cockpit_origin}
    if args.mode == 'vpn':
        state['vpn_origin'] = args.vpn_origin
    files[STATE] = (json.dumps(state, indent=2) + '\n').encode()
    return files


def active(unit):
    return subprocess.run(['systemctl', 'is-active', '--quiet', unit], check=False).returncode == 0


def preflight(args):
    check_state(args.mode)
    if not args.pwa_config:
        raise ValueError('--apply requires --pwa-config pointing to the installed, matching PWA nginx.conf.')
    check_pwa(args.pwa_config, args.mode)
    # Existing legacy LAN/VPN listeners are not silently disabled or ignored.
    for unit in ('woowtech-piweb-gateway.service', 'woowtech-piweb-gateway-vpn.service'):
        if active(unit):
            raise ValueError(f'Legacy listener {unit} is active. Retire that entrance in a maintenance window first.')
    if args.mode == 'vpn':
        if active(PUBLIC_UNIT):
            raise ValueError('Public Pi gateway is still active; retire it before selecting VPN.')
        parallel = Path('/etc/cockpit/parallel-ingress')
        if parallel.exists() and any(parallel.iterdir()):
            raise ValueError('Parallel public ingresses exist. Review/retire their Pi routes before VPN migration.')
        return
    if not Path('/usr/bin/node').is_file():
        raise ValueError('Install Node.js 20+ at /usr/bin/node before the public gateway.')
    version = subprocess.check_output(['/usr/bin/node', '--version'], text=True).strip()
    if int(version.removeprefix('v').split('.')[0]) < 20:
        raise ValueError('Public gateway requires Node.js 20+.')
    if not active(PUBLIC_UNIT):
        with socket.socket() as probe:
            try:
                probe.bind(('127.0.0.1', 19095))
            except OSError as error:
                raise ValueError('Port 19095 is in use; do not replace a VPN proxy with a public gateway.') from error
    # No proxy environment or redirects: this preflight must only read local Pi.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *unused):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open('http://127.0.0.1:30141/api/web-auth', timeout=5) as response:
        if json.loads(response.read(65536)).get('enabled') is not True:
            raise ValueError('Enable Pi independent web authentication before exposing the public entrance.')


def write_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd, temporary = tempfile.mkstemp(prefix='.pi-web-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def apply(args, files):
    if os.geteuid() != 0:
        raise ValueError('Run --apply with sudo.')
    # Serialize this installer's own changes; no claimed platform-wide lock.
    with open(LOCK, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        preflight(args)
        for path in files:
            if path.is_symlink() or any(p.is_symlink() for p in path.parents):
                raise ValueError(f'Refusing a symlink deployment destination: {path}')
        before = {p: p.read_bytes() if p.exists() else None for p in files}
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        backup = BACKUPS / stamp
        backup.mkdir(parents=True, mode=0o700)
        for path, content in before.items():
            if content is not None:
                write_file(backup / path.relative_to('/'), content)
        write_file(backup / 'manifest.json', json.dumps({'mode': args.mode, 'files': {str(p): data is not None for p, data in before.items()}}).encode())
        was_active = active(PUBLIC_UNIT) if args.mode == 'cloudflare' else False
        was_enabled = (subprocess.run(['systemctl', 'is-enabled', '--quiet', PUBLIC_UNIT], check=False).returncode == 0) if args.mode == 'cloudflare' else False
        try:
            for path, content in files.items():
                write_file(path, content)
            if args.mode == 'cloudflare':
                subprocess.run(['systemctl', 'daemon-reload'], check=True)
                subprocess.run(['systemctl', 'enable', PUBLIC_UNIT], check=True)
                subprocess.run(['systemctl', 'restart', PUBLIC_UNIT], check=True)
                if not active(PUBLIC_UNIT):
                    raise ValueError('Public gateway failed to start.')
        except Exception:
            for path, content in before.items():
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    write_file(path, content)
            if args.mode == 'cloudflare':
                if not was_enabled:
                    subprocess.run(['systemctl', 'disable', PUBLIC_UNIT], check=False)
                subprocess.run(['systemctl', 'daemon-reload'], check=False)
                subprocess.run(['systemctl', 'restart' if was_active else 'stop', PUBLIC_UNIT], check=False)
            raise
    return str(backup)


def main(argv=None):
    args = parse(argv)
    try:
        brand = selected_brand(os.environ.get('BRAND'))
        files = render(args, brand)
        result = {'mode': args.mode, 'brand': brand, 'files': [str(p) for p in files], 'action': 'plan'}
        if args.output:
            if args.output.exists() and any(args.output.iterdir()):
                raise ValueError('--output must be empty; do not mix deployment bundles.')
            for path, content in files.items():
                write_file(args.output / path.relative_to('/'), content)
            result['action'] = 'rendered'
        elif args.apply:
            result['backup'] = apply(args, files)
            result['action'] = 'installed'
        result['transport'] = ('External prerequisite: private HTTPS via Tailscale Serve, ACL and VPN nginx proxy. This installer does not enable Serve, Funnel, routes or firewall rules.' if args.mode == 'vpn' else 'External prerequisite: matching PWA proxy, Cloudflare Tunnel route and Cockpit Origins; independent Pi login stays mandatory.')
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'Pi deployment refused: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
