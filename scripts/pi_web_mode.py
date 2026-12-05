"""Shared, explicit Pi Web deployment selection. No network or runtime mutation."""
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

MODES = ('cloudflare', 'vpn')
STATE = Path('/etc/woowtech-cockpit/pi-web-mode.json')


def mode(value):
    if value not in MODES:
        raise ValueError('Choose exactly one Pi Web mode: cloudflare or vpn; there is no default.')
    return value


def origin(value):
    if not isinstance(value, str):
        raise ValueError('Use an exact HTTPS DNS origin, without credentials, port or path.')
    parsed = urlsplit(value)
    labels = parsed.netloc.split('.')
    if (parsed.scheme != 'https' or value != 'https://' + parsed.netloc
            or len(labels) < 2 or len(parsed.netloc) > 253
            or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels)
            or re.fullmatch(r'[0-9.]+', parsed.netloc)):
        raise ValueError('Use an exact lowercase HTTPS DNS origin, without credentials, port or path.')
    return value


def check_state(selected, path=STATE):
    mode(selected)
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Pi mode state must not be a symlink.')
    if path.exists():
        record = json.loads(path.read_text())
        if not isinstance(record, dict) or type(record.get('schema')) is not int or record['schema'] != 1 or record.get('mode') != selected:
            raise ValueError('Installed Pi mode differs or is invalid. Retire the old ingress and follow the documented mode migration first.')


def check_pwa(config, selected):
    """Require a matching rendered source, not merely a caller-supplied mode flag."""
    config = Path(config)
    record = json.loads((config.parent / 'pi-web-mode.json').read_text())
    if (not isinstance(record, dict) or type(record.get('schema')) is not int or record['schema'] != 1 or record.get('mode') != selected
            or record.get('installed') is not True
            or record.get('nginx_sha256') != hashlib.sha256(config.read_bytes()).hexdigest()):
        raise ValueError('PWA route mode/hash differs. Render and install the matching PWA configuration first.')
    if selected == 'vpn' and (b'127.0.0.1:19095' in config.read_bytes() or b'@piweb' in config.read_bytes()):
        raise ValueError('VPN mode must not publish the Pi upstream through PWA.')


def record_installed_pwa(config, selected):
    config = Path(config)
    record = {'schema': 1, 'mode': mode(selected), 'installed': True,
              'nginx_sha256': hashlib.sha256(config.read_bytes()).hexdigest()}
    pending = config.parent / '.pi-web-mode.json.pending'
    pending.write_text(json.dumps(record, indent=2) + '\n')
    pending.replace(config.parent / 'pi-web-mode.json')


if __name__ == '__main__':
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--mode', choices=MODES, required=True, action='append')
    parser.add_argument('--record-pwa', type=Path, help='Record only after the PWA installer has restarted and checked its service.')
    args = parser.parse_args()
    if len(args.mode) != 1:
        parser.error('--mode must be supplied exactly once.')
    try:
        check_state(args.mode[0])
        if args.record_pwa:
            record_installed_pwa(args.record_pwa, args.mode[0])
    except (ValueError, OSError) as error:
        print(f'Pi mode preflight failed: {error}', file=sys.stderr)
        sys.exit(1)
