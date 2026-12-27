#!/usr/bin/python3 -I
"""Cockpit privileged service operations. Fixed commands, configured user scopes."""
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

CONFIG = Path('/etc/woowtech-cockpit/services.json')
LOCK_DIR = Path('/run/woowtech-cockpit-services')
APP_LINKS = Path('/var/lib/woowtech-cockpit/app-links.json')
LINGER_DIR = '/var/lib/systemd/linger'
# Apps whose own Podman package provides the settings contract (scripts/settings.py, one JSON object on stdout;
# app-settings/README.md), keyed by the app's main service: the package records its checkout in
# ~/.config/<package>/package-dir. Runs as the scope owner, never as root. The page keeps the same list
# (PACKAGES in apps-catalog/app-settings.js; tests/test_services.py compares them).
APP_SETTINGS = {'pi-web.service': 'pi-agent', 'emqx.service': 'emqx', 'n8n.service': 'n8n',
                'nextcloud-app.service': 'nextcloud', 'odoo.service': 'odoo18', 'litellm.service': 'litellm',
                'hermes-agent.service': 'hermes', 'omnigent-server.service': 'omnigent',
                'open-design.service': 'open-design', 'code-server.service': 'woow-code-server',
                'headscale.service': 'headscale', 'woow-cf-tunnel.service': 'woow-cf-tunnel',
                'woowtechbot.service': 'woowtechbot', 'woow-tailscale.service': 'woow-tailscale'}
# Protocol 1 (Woow_podman_omnigent_package PR #16): a flat {field: text} apply of these fields and sizes, and
# show-password. Every other package speaks protocol 2 ({"set", "clear", "confirm"}, actions, documents).
SCHEMA1_APPS = frozenset({'omnigent-server.service'})
SETTINGS_FIELDS = {'admin_username': 128, 'admin_password': 1024, 'base_url': 2048, 'mcp_public_base_url': 2048,
                   'features': 1024}
# A value longer than its size above or with a NUL is not passed on: the helper answers with the refusal the package
# (scripts/settings.py) gives that field for it -- each size is at or above the package's own limit -- so the page
# explains the field instead of reporting a helper error, which it must treat as an unconfirmed result.
SETTINGS_FIELD_REFUSALS = {
    'admin_username': ('username-invalid', '管理員帳號只能使用小寫英文字母、數字、「.」「_」「-」（最多 64 字），可再加上 @網域。'),
    'admin_password': ('password-too-long', '密碼最多 1024 個字元。'),
    'base_url': ('url-invalid', '網址需以 http:// 或 https:// 開頭並含主機名稱，且不能含帳密、空白、引號、反斜線、$ 或 %。'),
    'mcp_public_base_url': ('url-invalid', '網址需以 http:// 或 https:// 開頭並含主機名稱，且不能含帳密、空白、引號、反斜線、$ 或 %。'),
    'features': ('features-invalid', '功能旗標以逗號分隔，只能使用小寫英文字母、數字和底線；要關閉預設功能請寫 -名稱。')}
SETTINGS_PASSWORD_CONTROL = ('password-control', '密碼不能包含換行或控制字元。')
# Runs as the owner without a shell: finds the package the owner installed (~/.config/<package>/package-dir, one
# absolute path ending in a newline, written by its install.sh) and executes its scripts/settings.py with the verb.
# argv: woowtech-app-settings <package> <verb> [argument]. Exit 3 = this package has no settings contract.
SETTINGS_LAUNCHER = r'''import os, sys
path = os.path.join(os.environ['HOME'], '.config', sys.argv[2], 'package-dir')
if not os.path.isfile(path):
    sys.exit(3)
try:
    with open(path, 'rb') as handle:
        line = handle.readline(65536)
except OSError:
    sys.exit(3)
if not line.endswith(b'\n') or 0 in line:
    sys.exit(3)
package = os.fsdecode(line[:-1])
script = os.path.join(package, 'scripts', 'settings.py')
if not package.startswith('/') or not os.path.isfile(script):
    sys.exit(3)
os.execv('/usr/bin/python3', ['/usr/bin/python3', '-I', script] + sys.argv[3:])
'''
# apply and action: the package's own part of the call (checks, storing the values, starting its background run with
# systemd-run --user) normally answers within two seconds; past 90 s the call is stopped and its result is unconfirmed
# (UNCONFIRMED). The background run itself is not part of the call.
SETTINGS_TIMEOUT = {'get': 120, 'apply': 90, 'show-password': 120, 'action': 90, 'doc': 60}
SETTINGS_OUTPUT = 256 * 1024
DOC_OUTPUT = 2 * 1024 * 1024  # a 256 KiB document can grow when escaped into JSON
SETTINGS_INPUT = 64 * 1024
# The owner's code runs in a transient scope of its own (systemd-run --scope, as root) in the owner's user-<uid>.slice:
# the owner's per-user limits apply and its memory and tasks are capped. runuser starts the command in a session of its
# own (a PAM session), so a process group of this helper never reaches it; the scope's cgroup reaches everything it
# started. The scope is killed when the call overruns its time, prints more than the helper reads, keeps its output open
# after the command ended, or this helper fails or is ended (SIGTERM, see on_termination()). After a normal end it is
# left alone (owner_run() says why). RuntimeMaxSec ends a call's scope when this helper is killed outright; KillSignal=
# SIGKILL makes that end immediate (by default systemd sends SIGTERM and waits 90 s for a process that ignores it).
# Memory: the settings engine peaks at about 21 MiB for get and doc; apply and get run podman (secret inspect/create)
# inside the same scope, which takes a few tens of MiB more. 256 MiB leaves ample room for both and keeps what one
# hostile call can hold small; SETTINGS_SLOTS bounds how many run at once for one owner.
SETTINGS_SCOPE = ('MemoryMax=256M', 'MemorySwapMax=0', 'TasksMax=256', 'KillSignal=SIGKILL', 'TimeoutStopSec=5')
SETTINGS_GRACE = 15   # seconds RuntimeMaxSec adds to the helper's own timeout
SETTINGS_LINGER = 2   # seconds the output may stay open after the command ended (held by a process it left behind)
# Settings calls of one owner running at once (the page runs up to three when an app opens: get, guide, changelog), so
# active calls occupy at most SETTINGS_SLOTS scopes; abandoned scopes can remain and are not covered by this limit.
# A further call waits for a free
# place for up to SETTINGS_SLOT_WAIT seconds, then is refused.
SETTINGS_SLOTS = 3
SETTINGS_SLOT_WAIT = 10
# Every other command the helper runs (systemctl, podman, journalctl, logger; for a user scope as the owner, whose
# units, containers and journal decide how much they print) is read as it comes too: stdout up to READ_LIMIT (an
# inventory of a few thousand units; more is refused), the start of stderr up to ERROR_LIMIT (an error shows 1500
# characters). The journal keeps only its last LOG_TAIL bytes (the page shows the last 100000 characters).
READ_LIMIT = 4 * 1024 * 1024
ERROR_LIMIT = 16 * 1024
LOG_TAIL = 512 * 1024
# A run id of the engine (20261209-101500-4242), as the page sends it back to say which failed run it replays.
RUN_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z')
# Exact releases audited to enforce replay ID inside the engine lock; unknown versions fail closed. 2.0.5 keeps the
# replay and lock code of 2.0.4 unchanged (it only compares custom env names more strictly); 2.0.8 keeps those of 2.0.7
# (it only watches units after a restart and leaves units that need no restart out of pending_restart).
BOUND_REPLAY_ENGINES = ('2.0.3', '2.0.4', '2.0.5', '2.0.6', '2.0.7', '2.0.8')
REPLAY_UNSUPPORTED = '這個套件的設定引擎不支援安全的指定作業重新套用；請更新套件後再試。'
UNCONFIRMED = {
    'apply': '結果未確認：未能取得可靠的套用結果，設定可能已經保存或背景作業已開始。'
             '請按「重新讀取設定」確認目前的值與上次作業狀態，再決定下一步。',
    'action': '結果未確認：未能取得可靠的維護動作結果，動作可能已經開始或完成。'
              '請按「重新讀取設定」確認上次作業狀態，確認前不要重複執行。'}
STALE_RUN = '上次的作業已經不是頁面顯示的那一次（可能已在其他分頁或由其他人重新套用、或有新的作業）；這次沒有執行。已重新讀取狀態，請確認後再操作。'
OWNER_JSON_DEPTH = 32  # nesting of the owner's answer; a get answer nests 4 deep
OWNER_JSON_DIGITS = 64  # digits of one number in the owner's answer or the page's request
MAX_NUMBER = 2 ** 53  # numbers the page (JavaScript) holds exactly; the settings engine refuses larger ones too
# What an audit line may hold of the text it is given (unit names, field names, codes): nothing that could end the
# line or start a key=value pair of its own.
AUDIT_UNSAFE = re.compile(r'[^A-Za-z0-9_.:@,\[\]\\+=-]')
AUDIT_CODE_UNSAFE = re.compile(r'[^A-Za-z0-9_.:-]')
FIELD_KEY = re.compile(r'[a-z][a-z0-9_]{0,63}\Z')
ACTION_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,47}\Z')
TEXT_TYPES = ('text', 'password', 'select', 'url', 'email')
# The explicit components of each app by main service, the same lists as apps-catalog/stacks.js (compared by
# tests/test_services.py). app-stats reads these units only; any other service is an app of its own.
STACKS = {
    'pi-web.service': ('pi-web.service',),
    'homeassistant.service': ('homeassistant.service', 'homeassistant-matter.service', 'homeassistant-mcp.service'),
    'emqx.service': ('emqx.service', 'emqx-entrance.service', 'emqx-ngrok.service', 'emqx-mcp-admin.service'),
    'n8n.service': ('n8n.service', 'n8n-postgres.service', 'n8n-valkey.service', 'n8n-runners.service',
                    'n8n-webhook.service', 'n8n-worker.service', 'n8n-worker-runners.service', 'n8n-mcp-admin.service'),
    'nextcloud-app.service': ('nextcloud-app.service', 'nextcloud-db.service', 'nextcloud-redis.service',
                              'nextcloud-office.service', 'nextcloud-gateway.service', 'nextcloud-mcp-admin.service'),
    'odoo.service': ('odoo.service', 'odoo-db.service', 'odoo-gateway.service', 'odoo-mcp-admin.service'),
    'litellm.service': ('litellm.service', 'litellm-postgres.service', 'litellm-mcp-admin.service'),
    'hermes-agent.service': ('hermes-agent.service', 'hermes-postgres.service', 'hermes-redis.service',
                             'hermes-mcp-admin.service', 'hermes-provision.service'),
    'omnigent-server.service': ('omnigent-server.service', 'omnigent-postgres.service', 'omnigent-runner.service'),
    'open-design.service': ('open-design.service', 'open-design-mcp.service', 'open-design-nginx.service',
                            'open-design-terminal.service', 'opendesign-mcp-admin.service'),
    'code-server.service': ('code-server.service', 'woow-tailscale-code-server.service'),
    'headscale.service': ('headscale.service', 'headplane.service', 'headscale-entrance.service',
                          'headscale-ngrok.service', 'headscale-mcp-admin.service'),
    'woow-cf-tunnel.service': ('woow-cf-tunnel.service', 'woow-cf-tunnel-auth.service'),
    'immich-server.service': ('immich-server.service', 'immich-machine-learning.service', 'immich-postgres.service',
                              'immich-redis.service'),
    'woowtechbot.service': ('woowtechbot.service', 'woowtechbot-tunnel.service', 'woowtechbot-apps-tunnel.service'),
    'woow-tailscale.service': ('woow-tailscale.service',),
}
STAT_PROPERTIES = 'Id,LoadState,ActiveState,MemoryCurrent,CPUUsageNSec'
BOOT_PROPERTIES = 'Id,LoadState,UnitFileState,SourcePath,FragmentPath,WantedBy,RequiredBy,Restart,RestartUSec,NRestarts'
# The targets a manager reaches when it starts: the user manager starts with the owner's login or, with linger, at boot.
BOOT_TARGETS = {'user': frozenset({'default.target'}),
                'system': frozenset({'default.target', 'multi-user.target', 'graphical.target', 'basic.target',
                                     'sysinit.target'})}
APP_ID = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,239}\Z')
UNIT = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:@\\-]{0,239}\.service\Z')
TARGET = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:@\\-]{0,239}\.target\Z')
OWNER = re.compile(r'[a-z_][a-z0-9_-]{0,31}\$?\Z')
METRICS = ('MainPID', 'MemoryCurrent', 'CPUUsageNSec', 'TasksCurrent', 'NRestarts',
           'ActiveEnterTimestamp', 'InactiveEnterTimestamp', 'ExecMainStatus', 'Type', 'Restart', 'Requires', 'Wants', 'After', 'TriggeredBy',
           'RequiredBy', 'BoundBy', 'ConsistsOf')
PROPERTIES = 'Id,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,SourcePath,CanStart,CanStop,Result,' + ','.join(METRICS)
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'SYSTEMD_COLORS': '0', 'SYSTEMD_PAGER': 'cat'}


class ServiceError(Exception):
    pass


class FieldRefusal(ServiceError):
    """A protocol 1 value the helper does not pass on, refused the way the package refuses it: the page explains the
    field. Nothing has run, so this is an answer, not an unconfirmed result."""

    def __init__(self, field, code, message, names):
        super().__init__(message)
        self.field, self.code, self.names = field, code, names

    def answer(self):
        return {'ok': False, 'code': self.code, 'field': self.field, 'message': str(self)}


def validate_unit(unit):
    if not isinstance(unit, str) or not UNIT.fullmatch(unit):
        raise ServiceError('服務名稱格式不正確。')
    return unit


def load_config():
    if CONFIG.is_symlink():
        raise ServiceError('服務管理設定不可使用符號連結。')
    st = CONFIG.stat()
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise ServiceError('服務管理設定必須由 root 擁有，且不可讓其他帳號寫入。')
    config = json.loads(CONFIG.read_text())
    if not isinstance(config, dict):
        raise ServiceError('服務管理設定格式不正確。')
    owners = config.get('owners', [])
    if not isinstance(owners, list) or len(owners) > 32:
        raise ServiceError('服務擁有者設定不正確。')
    for name in owners:
        if not isinstance(name, str) or not OWNER.fullmatch(name) or name == 'root':
            raise ServiceError('服務擁有者名稱不正確。')
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            raise ServiceError(f'找不到服務擁有者：{name}') from None
        if entry.pw_uid == 0:
            raise ServiceError('Root 服務請使用本機系統範圍。')
    return {'owners': list(dict.fromkeys(owners))}


def scopes(config):
    result = [{'id': 'system', 'label': '本機系統', 'owner': 'root', 'uid': 0}]
    result.extend({'id': f'user:{name}', 'label': f'{name} 的服務', 'owner': name, 'uid': pwd.getpwnam(name).pw_uid} for name in config['owners'])
    return {'scopes': result, 'default_scope': result[1 if config['owners'] else 0]['id']}


class Scope:
    def __init__(self, key, config):
        self.key = key
        self.user = None
        if key == 'system':
            self.owner = 'root'
        elif key.startswith('user:') and key[5:] in config['owners']:
            self.owner = key[5:]
            self.user = pwd.getpwnam(self.owner)
            runtime = Path(f'/run/user/{self.user.pw_uid}')
            if not runtime.is_dir() or not (runtime / 'bus').exists():
                raise ServiceError('此使用者的服務管理器尚未啟動，請先登入該帳號或配置 linger。')
        else:
            raise ServiceError('此服務範圍未設定為可管理。')

    def command(self, program, *args, home=False):
        command = [program, *args]
        if self.user:
            command = ['/usr/sbin/runuser', '-u', self.owner, '--', '/usr/bin/env',
                       f'XDG_RUNTIME_DIR=/run/user/{self.user.pw_uid}',
                       f'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{self.user.pw_uid}/bus',
                       *([f'HOME={self.user.pw_dir}'] if home else []), *command]
        return command

    def systemctl(self, *args):
        return self.command('/usr/bin/systemctl', *(['--user'] if self.user else []), *args)


def ended(process):
    """True once the process has ended, without reaping it: until it is reaped its id (and process group id) cannot
    be given to another process, so killing its group stays safe."""
    try:
        return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def read_bounded(process, pending, deadline, limit, tail=False, err_limit=0):
    """What the command prints, read as it comes, while `pending` (its stdin) is written without blocking: at most
    `limit` bytes of stdout (None as soon as it printed more; with tail, only its last `limit` bytes are kept and
    reading goes on) and, when stderr is a pipe, its first `err_limit` bytes (the rest is read and dropped).
    Returns (stdout, stderr, closed) once the command ended and closed its output, or SETTINGS_LINGER seconds after it
    ended (closed False: a process it left behind holds the output); subprocess.TimeoutExpired at the deadline."""
    out, err, ended_at = bytearray(), bytearray(), None
    streams = [stream for stream in (process.stdout, process.stderr) if stream is not None]
    with selectors.DefaultSelector() as selector:
        for stream in streams:
            selector.register(stream, selectors.EVENT_READ)
        if pending is not None:
            os.set_blocking(process.stdin.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE)
        while True:
            now = time.monotonic()
            if ended_at is None and ended(process):
                ended_at = now
            if ended_at is not None and (not streams or now - ended_at >= SETTINGS_LINGER):
                return bytes(out), bytes(err), not streams
            if now >= deadline:
                raise subprocess.TimeoutExpired(process.args, 0)
            wait = min(0.1, deadline - now)  # the end of the command is polled, the pipes are waited on
            if not selector.get_map():  # output closed, the command still runs
                time.sleep(wait)
                continue
            for key, _ in selector.select(wait):
                if key.fileobj is process.stdin:
                    try:
                        pending = pending[os.write(process.stdin.fileno(), pending[:65536]):]
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        pending = pending[:0]  # it does not read its stdin
                    if not pending:
                        selector.unregister(process.stdin)
                        process.stdin.close()
                    continue
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    streams.remove(key.fileobj)
                elif key.fileobj is process.stderr:
                    err += chunk[:max(0, err_limit - len(err))]
                else:
                    out += chunk
                    if len(out) > limit:
                        if not tail:
                            return None, bytes(err), False
                        del out[:len(out) - limit]


def execute(command, *, env, timeout, limit, tail=False):
    """A fixed command with nothing on stdin: subprocess.CompletedProcess with its exit code, stdout (None when it
    printed more than `limit` bytes; see read_bounded() for tail) and the start of its stderr, both as text. Nothing
    beyond `limit` bytes of stdout and ERROR_LIMIT bytes of stderr is held in memory. Its process group is killed
    unless it ended and closed its output: too much output, output held open, the deadline (TimeoutExpired), an error.
    For a user scope the command is runuser, whose target runs in a session of its own: that one gets EPIPE at its next
    write once the pipes are closed."""
    process, closed, out, err = None, False, None, b''
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=env, start_new_session=True)
        out, err, closed = read_bounded(process, None, time.monotonic() + timeout, limit, tail, ERROR_LIMIT)
    finally:
        if process is not None:
            if not closed:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(process.pid, signal.SIGKILL)
            for stream in (process.stdout, process.stderr):
                with contextlib.suppress(OSError):
                    stream.close()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=10)
    return subprocess.CompletedProcess(command, process.returncode,
                                       None if out is None else out.decode('utf-8', errors='replace'),
                                       err.decode('utf-8', errors='replace'))


def run(command, timeout=20, allow_failure=False, limit=READ_LIMIT, tail=False):
    """The stdout of a fixed command (bounded, see execute()); its stderr is the error when it fails."""
    try:
        result = execute(command, env=ENV, timeout=timeout, limit=limit, tail=tail)
    except subprocess.TimeoutExpired:
        raise ServiceError('操作逾時，結果尚未確認；請重新整理狀態後再決定是否重試。') from None
    except OSError as error:
        raise ServiceError(f'無法執行管理工具：{error.strerror}') from None
    if result.stdout is None:
        raise ServiceError('管理工具的輸出超過上限，已停止讀取；請在主機上檢查這個範圍的服務、容器或日誌是否異常地多或大。')
    if result.returncode != 0 and not allow_failure:
        raise ServiceError(result.stderr.strip()[:1500] or '系統管理操作失敗。')
    return result.stdout


def show_units(scope, names):
    names = sorted({validate_unit(name) for name in names})
    if not names:
        return {}
    output = run(scope.systemctl('show', '--no-pager', f'--property={PROPERTIES}', '--', *names))
    records = {}
    for block in output.strip().split('\n\n'):
        fields = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        name = fields.get('Id', '')
        if not UNIT.fullmatch(name) or fields.get('LoadState') in ('not-found', 'error'):
            continue
        records[name] = fields
    if not records:
        raise ServiceError('找不到可讀取的服務；請重新整理服務清單。')
    return records


def unit_details(scope, name):
    validate_unit(name)
    if '@.service' in name:
        raise ServiceError('請選擇已命名的服務實例。')
    records = show_units(scope, [name])
    fields = records.get(name) or next(iter(records.values()))  # systemd may resolve an alias.
    return fields


def protected(name):
    return name in {'cockpit.service', 'dbus.service', 'systemd-logind.service'} or name.startswith(('cockpit-session@', 'cockpit-wsinstance-', 'user@'))


def kind(fields):
    source = fields.get('SourcePath', '')
    fragment = fields.get('FragmentPath', '')
    if source.endswith(('.container', '.pod', '.kube', '.network', '.volume', '.image', '.build')):
        return 'quadlet'
    if fragment.startswith(('/etc/systemd/', '/usr/local/')) or '/.config/systemd/user/' in fragment:
        return 'local'
    return 'system'


def container_inventory(scope):
    data = json.loads(run(scope.command('/usr/bin/podman', 'ps', '--all', '--format=json')))
    result = []
    for row in data:
        names = row.get('Names', [])
        name = names[0] if isinstance(names, list) and names else names
        unit = (row.get('Labels') or {}).get('PODMAN_SYSTEMD_UNIT')
        if not isinstance(unit, str) or not UNIT.fullmatch(unit):
            unit = None
        ports = row.get('Ports') or []
        port_text = ', '.join(f'{p.get("host_ip", "")}:{p.get("host_port", "")} → {p.get("container_port", "")}/{p.get("protocol", "tcp")}' for p in ports if isinstance(p, dict))
        result.append({'id': row.get('Id', ''), 'name': str(name or row.get('Id', '')[:12]),
                       'image': row.get('Image', ''), 'state': row.get('State', ''),
                       'status': row.get('Status', ''), 'unit': unit, 'ports': port_text})
    return sorted(result, key=lambda row: row['name'])


def inventory(scope):
    loaded = json.loads(run(scope.systemctl('list-units', '--all', '--type=service', '--no-pager', '--output=json')))
    installed = json.loads(run(scope.systemctl('list-unit-files', '--type=service', '--no-pager', '--output=json')))
    names = {row['unit'] for row in loaded} | {row['unit_file'] for row in installed}
    # Bare templates make systemctl show abort the remaining batch. Enumerate
    # concrete service instances only, including inactive/generated instances.
    fields = show_units(scope, [name for name in names if UNIT.fullmatch(name) and '@.service' not in name])
    warnings = []
    try:
        containers = container_inventory(scope)
    except (ServiceError, ValueError):
        containers = []
        warnings.append('此範圍的 Podman 清單暫時無法讀取；服務清單仍可使用。')
    services = []
    for name, row in fields.items():
        services.append({'id': name, 'name': name.removesuffix('.service'), 'description': row.get('Description', name),
                         'active': row.get('ActiveState', 'unknown'), 'sub': row.get('SubState', 'unknown'),
                         'enabled': row.get('UnitFileState', ''), 'kind': kind(row),
                         'can_start': row.get('CanStart') == 'yes' and not protected(name) and '@.service' not in name,
                         'can_stop': row.get('CanStop') == 'yes' and not protected(name),
                         'protected': protected(name),
                         'containers': [c['name'] for c in containers if c['unit'] == name]})
    return {'scope': scope.key, 'owner': scope.owner, 'services': sorted(services, key=lambda s: s['id']),
            'containers': containers, 'warnings': warnings, 'captured_at': datetime.now(timezone.utc).isoformat()}


def logs(scope, name):
    name = unit_details(scope, name)['Id']
    # --user-unit under root implicitly selects root's user journal. Execute
    # as the actual owner, just as for systemctl, to preserve journal scope.
    command = scope.command('/usr/bin/journalctl', *(['--user'] if scope.user else []),
                            '--no-pager', '--output=short-iso', '--lines=100', f'--unit={name}')
    # A hundred lines can still be large (an app may log whole payloads): only the end is kept while reading.
    return {'logs': run(command, limit=LOG_TAIL, tail=True)[-100000:]}


def details(scope, name):
    f = unit_details(scope, name)
    resolved = f['Id']
    return {'unit': {'id': resolved, 'description': f.get('Description', resolved), 'active': f.get('ActiveState'),
                     'sub': f.get('SubState'), 'enabled': f.get('UnitFileState', ''),
                     'source': f.get('SourcePath', ''), 'fragment': f.get('FragmentPath', ''),
                     'can_start': f.get('CanStart') == 'yes' and not protected(resolved) and '@.service' not in resolved,
                     'can_stop': f.get('CanStop') == 'yes' and not protected(resolved),
                     'metrics': {key: f.get(key, '') for key in METRICS}, 'result': f.get('Result', '')}, **logs(scope, resolved)}


def audit_text(value, limit):
    """Text for one key=value of an audit line: only characters that cannot end the line or start another pair."""
    return AUDIT_UNSAFE.sub('_', str(value))[:limit] or '_'


def audit_code(code):
    """The code of a package's refusal, as an audit result: the package chose it, so only [A-Za-z0-9_.:-], 40 at most."""
    return AUDIT_CODE_UNSAFE.sub('', str(code if code is not None else ''))[:40] or 'unknown'


def audit(scope, name, verb, result):
    # The elevated Cockpit session owns authentication; never log credentials or command output. Every part is cleaned:
    # a package's code or a crafted name must not forge a second line or another key=value pair.
    message = (f'scope={audit_text(scope.key, 64)} unit={audit_text(name, 256)} action={audit_text(verb, 2048)} '
               f'result={audit_text(result, 64)}')
    try:
        run(['/usr/bin/logger', '-t', 'woowtech-cockpit-services', '--', message], timeout=3)
    except ServiceError:
        pass


def action(scope, name, verb):
    if verb not in ('start', 'stop', 'restart'):
        raise ServiceError('不支援此服務操作。')
    f = unit_details(scope, name)
    name = f['Id']
    if protected(name):
        raise ServiceError('管理連線依賴此服務；請使用本機維護終端處理。')
    if '@.service' in name:
        raise ServiceError('請選擇已命名的服務實例。')
    if (verb != 'stop' and f.get('CanStart') != 'yes') or (verb != 'start' and f.get('CanStop') != 'yes'):
        raise ServiceError('此服務不支援要求的操作。')
    lock_dir = LOCK_DIR
    lock_dir.mkdir(mode=0o700, exist_ok=True)
    key = hashlib.sha256(f'{scope.key}/{name}'.encode()).hexdigest()
    fd = os.open(lock_dir / key, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ServiceError('此服務已有操作正在執行，請稍後重新整理。') from None
        audit(scope, name, verb, 'requested')
        try:
            run(scope.systemctl(verb, '--', name), timeout=45)
        except ServiceError:
            audit(scope, name, verb, 'unconfirmed')
            raise
        f = unit_details(scope, name)
        audit(scope, name, verb, f.get('ActiveState', 'unknown'))
        if f.get('ActiveState') == 'failed':
            raise ServiceError(f'操作後 {name} 處於失敗狀態，請查看服務日誌；不會自動重試。')
        if verb == 'stop' and f.get('ActiveState') != 'inactive':
            raise ServiceError(f'{name} 尚未進入停止狀態，請重新整理確認。')
    return {'ok': True, 'unit': name, 'action': verb, 'active': f.get('ActiveState'), 'sub': f.get('SubState')}



def validate_app_link(url, external=False):
    if not isinstance(url, str) or len(url) > 2048 or any(ord(c) < 33 or ord(c) == 127 or c == "\\" for c in url):
        raise ServiceError('網址格式不正確。')
    if not url:
        return ''
    try:
        parsed = urlsplit(url)
        port = parsed.port
        if parsed.scheme not in (('https',) if external else ('http', 'https')) or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ValueError()
        if not parsed.hostname.isascii() or any(c in parsed.hostname for c in '/%?#') or (port is not None and not 1 <= port <= 65535):
            raise ValueError()
    except ValueError:
        raise ServiceError('請輸入有效的 HTTPS 對外網址。' if external else '請輸入有效的 HTTP 或 HTTPS 區網網址。') from None
    return url


def app_links(scope, app_id, values=None):
    if not isinstance(app_id, str) or not APP_ID.fullmatch(app_id):
        raise ServiceError('應用識別名稱不正確。')
    if values is not None:
        values = {'internal': validate_app_link(values[0]), 'external': validate_app_link(values[1], True)}
    LOCK_DIR.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(LOCK_DIR / 'app-links', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = {}
        if APP_LINKS.is_symlink():
            raise ServiceError('應用網址設定不可使用符號連結。')
        if APP_LINKS.exists():
            st = APP_LINKS.stat()
            if st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > 1024 * 1024:
                raise ServiceError('應用網址設定檔權限或大小不正確。')
            data = json.loads(APP_LINKS.read_text())
            if not isinstance(data, dict):
                raise ServiceError('應用網址設定格式不正確。')
        key = scope.key + '/' + app_id
        if values is not None:
            if any(values.values()): data[key] = values
            else: data.pop(key, None)
            APP_LINKS.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            descriptor, name = tempfile.mkstemp(prefix='.app-links-', dir=APP_LINKS.parent)
            try:
                with os.fdopen(descriptor, 'w') as output:
                    json.dump(data, output, ensure_ascii=False, indent=2)
                    output.write('\n'); output.flush(); os.fsync(output.fileno())
                os.replace(name, APP_LINKS)
            finally:
                if os.path.exists(name): os.unlink(name)
        value = data.get(key, {})
        if not isinstance(value, dict): raise ServiceError('應用網址設定格式不正確。')
        return {'internal': validate_app_link(value.get('internal', '')), 'external': validate_app_link(value.get('external', ''), True)}


def nesting(value, limit):
    """How deep lists and objects nest in a parsed JSON value, counted without recursion and only up to limit + 1
    (str(), json.dumps() and the checks recurse into a deep value)."""
    deepest, stack = 0, [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            deepest = max(deepest, depth)
            if deepest > limit:
                break
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))
    return deepest


def _json_int(text):
    if len(text) > OWNER_JSON_DIGITS:
        raise ValueError('number too long')
    return int(text)


def _json_float(text):
    if len(text) > OWNER_JSON_DIGITS:
        raise ValueError('number too long')
    value = float(text)
    if not math.isfinite(value):
        raise ValueError('number out of range')
    return value


def _json_constant(name):
    raise ValueError(f'{name} is not allowed')


def bounded_json(text, **hooks):
    """json.loads of text nested at most OWNER_JSON_DEPTH deep, without NaN, Infinity, numbers out of range or numbers
    of more than OWNER_JSON_DIGITS characters. ValueError for anything else, never RecursionError or OverflowError.
    The parser is linear in the text and stops a deep document with RecursionError; the depth of what it returns is
    counted afterwards, without recursion."""
    try:
        data = json.loads(text, parse_int=_json_int, parse_float=_json_float, parse_constant=_json_constant, **hooks)
    except (RecursionError, OverflowError, MemoryError) as error:
        raise ValueError(type(error).__name__) from None
    if nesting(data, OWNER_JSON_DEPTH) > OWNER_JSON_DEPTH:
        raise ValueError('nested too deeply')
    return data


def settings_payload(raw):
    """Protocol 1 (Omnigent): the changes the page sends, checked for shape and size only; the package checks the
    values. An empty object asks the package to run a failed apply again."""
    if len(raw) > SETTINGS_INPUT:
        raise ServiceError('設定內容過大。')
    try:
        data = bounded_json(raw)
    except ValueError:
        raise ServiceError('設定內容格式不正確。') from None
    if not isinstance(data, dict) or set(data) - set(SETTINGS_FIELDS):
        raise ServiceError('設定內容格式不正確。')
    if not all(isinstance(value, str) for value in data.values()):
        raise ServiceError('設定內容格式不正確。')
    for key, value in data.items():
        if len(value) > SETTINGS_FIELDS[key] or chr(0) in value:
            code, message = SETTINGS_PASSWORD_CONTROL if key == 'admin_password' and chr(0) in value \
                else SETTINGS_FIELD_REFUSALS[key]
            raise FieldRefusal(key, code, message, ','.join(sorted(data)))
    return json.dumps(data, ensure_ascii=False)


def strict_object(raw):
    """One JSON object of at most 64 KiB: no duplicate keys, no NaN or Infinity."""
    if len(raw) > SETTINGS_INPUT:
        raise ServiceError('設定內容過大。')

    def unique(pairs):
        keys = [key for key, _ in pairs]
        if len(set(keys)) != len(keys):
            raise ValueError('duplicate key')
        return dict(pairs)

    try:
        data = bounded_json(raw, object_pairs_hook=unique)
    except ValueError:
        raise ServiceError('設定內容格式不正確。') from None
    if not isinstance(data, dict):
        raise ServiceError('設定內容格式不正確。')
    return data


def replay(request):
    """A protocol 2 apply that changes nothing: it asks the package to run its last failed or interrupted run again."""
    return not request.get('set') and not request.get('clear')


def settings_request(data):
    """Protocol 2: {"set": {field: value}, "clear": [field], "confirm": [field]}, shape only. A replay (neither set nor
    clear) may name the failed run it replays, {"id": "<run id>"}, as the page showed it; answering that run's
    questions with "confirm": true needs the id. Bound replay requires a known engine that checks the id under its lock.
    Unbound legacy replay remains available and does not provide that guarantee."""
    bad = ServiceError('設定內容格式不正確。')
    if set(data) - {'set', 'clear', 'confirm', 'id'} or not isinstance(data.get('set', {}), dict):
        raise bad
    if not all(isinstance(key, str) and FIELD_KEY.fullmatch(key) for key in data.get('set', {})):
        raise bad
    if 'id' in data and (not replay(data) or 'set' in data or 'clear' in data
                         or not isinstance(data['id'], str) or not RUN_ID.fullmatch(data['id'])):
        raise bad
    for name in ('clear', 'confirm'):
        names = data.get(name, [])
        if name == 'confirm' and names is True and replay(data):
            if 'id' not in data:
                raise ServiceError('重新套用要指明是哪一次作業；請重新整理頁面後再試。')
            continue
        if not isinstance(names, list) or len(names) > 64 or len(set(map(str, names))) != len(names) or \
                not all(isinstance(key, str) and FIELD_KEY.fullmatch(key) for key in names):
            raise bad
    return data


def plausible(field, value):
    """The value has the JSON type of its field and a sane size; the package checks the value itself."""
    kind = field.get('type')
    if kind in TEXT_TYPES:
        limit = field.get('maxlength') if isinstance(field.get('maxlength'), int) else 4096
        text = value if kind in ('password', 'select') or not isinstance(value, str) else value.strip()
        return isinstance(value, str) and len(text) <= min(limit, 16384) and chr(0) not in value
    if kind == 'boolean':
        return isinstance(value, bool)
    if kind == 'number':  # an int is finite; math.isfinite() of one above 1.8e308 raises OverflowError
        return isinstance(value, (int, float)) and not isinstance(value, bool) and \
            (isinstance(value, int) or math.isfinite(value)) and -MAX_NUMBER <= value <= MAX_NUMBER
    if kind == 'env_list':
        limit = field.get('maxlength') if isinstance(field.get('maxlength'), int) else 4096
        items = field.get('max_items') if isinstance(field.get('max_items'), int) else 256
        return isinstance(value, list) and len(value) <= min(items, 256) and all(
            isinstance(item, dict) and set(item) == {'name', 'value'} and isinstance(item['name'], str) and
            isinstance(item['value'], str) and len(item['name'].strip()) <= 128 and
            len(item['value'].strip()) <= min(limit, 16384) and chr(0) not in item['name'] + item['value']
            for item in value)
    return False


def declared_fields(data):
    """{key: field} of a protocol 2 get answer; anything else is not something this page can change."""
    fields = data.get('fields') if data.get('schema') == 2 else None
    if not isinstance(fields, list):
        raise ServiceError('這台的應用套件設定格式不同，無法在這裡變更；請更新應用套件。')
    return {field['key']: field for field in fields
            if isinstance(field, dict) and isinstance(field.get('key'), str) and isinstance(field.get('type'), str)}


def check_request(request, fields):
    for key, value in request.get('set', {}).items():
        if key not in fields or not plausible(fields[key], value):
            raise ServiceError('設定內容與套件的設定項目不符；請重新讀取設定後再試。')
    for key in request.get('clear', []):
        field = fields.get(key)
        if not field or field.get('type') != 'password' or field.get('clearable') is not True:
            raise ServiceError('設定內容與套件的設定項目不符；請重新讀取設定後再試。')
    confirm = request.get('confirm', [])
    if isinstance(confirm, list) and any(key not in fields for key in confirm):
        raise ServiceError('設定內容與套件的設定項目不符；請重新讀取設定後再試。')


def settings_package(scope, app_id):
    package = APP_SETTINGS.get(app_id) if isinstance(app_id, str) else None
    if package is None:
        raise ServiceError('此應用沒有可在這裡調整的設定。')
    if not scope.user:
        raise ServiceError('應用設定只支援使用者帳號安裝的 Podman 套件。')
    return package


def owner_run(command, payload, timeout, limit, stop, release):
    """Run the owner's command: (exit code, stdout bytes, or None when it printed more than `limit`). stdin is the
    payload or /dev/null, stderr is discarded, nothing is buffered beyond `limit`.

    The call is stopped - stop() kills every process in its scope, and the command's own process group is killed
    before it is reaped - when it overruns its deadline (subprocess.TimeoutExpired), prints more than `limit`, keeps
    its output open SETTINGS_LINGER seconds after the command ended, or this helper fails or is ended (SIGTERM, see
    on_termination()). After a normal end (the command ended and closed its output) nothing is killed: release() takes
    the scope off its deadline and what the command left keeps running in it, as the owner, inside the scope's memory
    and task limits, until it exits. The trade-off: the first podman command of an owner with no running container
    starts rootless podman's pause process (it holds the owner's user namespace for all later podman commands) inside
    the caller; killing it at the end of a call could break the owner's next podman commands. Whatever else a package
    leaves behind is the owner's own process in the owner's slice, which the owner could start anyway (systemd-run
    --user); packages must still not rely on it (it dies with the scope when a call is stopped)."""
    pending = memoryview(payload.encode('utf-8')) if payload is not None else None
    process, closed, output = None, False, None
    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE if pending is not None else subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV, start_new_session=True)
        output, _, closed = read_bounded(process, pending, time.monotonic() + timeout, limit)
    finally:
        if not closed:
            stop()  # by the scope's name: also when the scope exists but Popen did not return
            if process is not None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(process.pid, signal.SIGKILL)
        if process is not None:
            for stream in (process.stdin, process.stdout):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=10)
    if closed:
        release()
    return process.returncode, output


def stop_scope(unit):
    """SIGKILL to every process left in the scope of a settings call that did not end normally."""
    try:
        run(['/usr/bin/systemctl', 'kill', '--signal=SIGKILL', '--', unit], timeout=15, allow_failure=True)
    except ServiceError:
        pass


def release_scope(unit):
    """After a normal end: systemd's AbandonScope takes the scope off its RuntimeMaxSec deadline and keeps its memory
    and task limits; the scope ends by itself when its last process exits. Usually it is gone already (the command
    left nothing), and systemd answers that it is not loaded."""
    try:
        run(['/usr/bin/busctl', 'call', 'org.freedesktop.systemd1', '/org/freedesktop/systemd1',
             'org.freedesktop.systemd1.Manager', 'AbandonScope', 's', unit], timeout=15, allow_failure=True)
    except ServiceError:
        pass


@contextlib.contextmanager
def owner_slot(uid):
    """One of SETTINGS_SLOTS places for a running settings call of this owner: an flock of a root-only file in
    LOCK_DIR, released when the call (or this helper) ends; never inherited by the owner's command."""
    LOCK_DIR.mkdir(mode=0o700, exist_ok=True)
    deadline = time.monotonic() + SETTINGS_SLOT_WAIT
    while True:
        for slot in range(SETTINGS_SLOTS):
            fd = os.open(LOCK_DIR / f'settings-{uid}-{slot}', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                continue
            try:
                yield slot
            finally:
                os.close(fd)
            return
        if time.monotonic() >= deadline:
            raise ServiceError('這個帳號同時進行中的應用設定操作太多，請稍後再試。')
        time.sleep(0.2)


def on_termination():
    """SIGTERM or SIGHUP (Cockpit ends the helper when the page closes the channel or stops waiting) becomes
    SystemExit, so the call being made unwinds: owner_run() kills the scope of a running settings call at once instead
    of leaving it to RuntimeMaxSec, and an apply or action is audited as unconfirmed. Further signals while that
    cleanup runs are ignored (with a handler, not SIG_IGN, which the cleanup's own commands would inherit)."""
    ending = []

    def handler(signum, frame):
        if not ending:
            ending.append(signum)
            raise SystemExit(128 + signum)
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, handler)


def settings_command(scope, package, args):
    """(argv, scope unit) of the owner's scripts/settings.py <args>, run as the owner in a transient scope of its own."""
    uid = scope.user.pw_uid
    unit = f'woowtech-app-settings-{uid}-{secrets.token_hex(8)}.scope'
    command = ['/usr/bin/systemd-run', '--scope', '--quiet', '--collect', f'--unit={unit}', f'--slice=user-{uid}.slice',
               *(f'--property={item}' for item in SETTINGS_SCOPE),
               f'--property=RuntimeMaxSec={SETTINGS_TIMEOUT[args[0]] + SETTINGS_GRACE}', '--',
               *scope.command('/usr/bin/python3', '-I', '-c', SETTINGS_LAUNCHER, 'woowtech-app-settings', package, *args,
                              home=True)]
    return command, unit


def owner_answer(output):
    """The last line of the owner's output as a JSON object with a boolean ok, or None."""
    lines = output.decode('utf-8', errors='replace').strip().splitlines() if output is not None else []
    try:
        data = bounded_json(lines[-1]) if lines else None
    except ValueError:
        return None
    return data if isinstance(data, dict) and isinstance(data.get('ok'), bool) else None


class SettingsTimeout(ServiceError):
    """The owner's command overran its deadline and was stopped."""


def run_settings(scope, package, args, payload=None, limit=SETTINGS_OUTPUT):
    """The owner's scripts/settings.py <args>: its last stdout line, one JSON object with a boolean ok."""
    command, unit = settings_command(scope, package, args)
    try:
        with owner_slot(scope.user.pw_uid):
            code, output = owner_run(command, payload, SETTINGS_TIMEOUT[args[0]], limit, lambda: stop_scope(unit),
                                     lambda: release_scope(unit))
    except subprocess.TimeoutExpired:
        raise SettingsTimeout('設定操作逾時，結果尚未確認；請重新整理後確認。') from None
    except OSError as error:
        raise ServiceError(f'無法執行管理工具：{error.strerror}') from None
    if code == 3:
        raise ServiceError('這台的應用套件版本沒有設定功能；請先更新應用套件並執行一次安裝或升級。')
    data = owner_answer(output)
    if data is None:
        raise ServiceError('應用套件沒有回傳可讀取的設定結果。')
    return data


def refusal(data):
    # A refusal of the package is an answer, not a failure of this helper: the page explains it.
    return {'ok': False, 'code': str(data.get('code', ''))[:64], 'field': str(data.get('field', ''))[:64],
            'message': str(data.get('error', ''))[:1500]}


def masked(data):
    """A protocol 2 get answer with every password value reduced to whether it is set, whatever the package sent."""
    values = data.get('values')
    if data.get('schema') == 2 and isinstance(values, dict) and isinstance(data.get('fields'), list):
        for field in data['fields']:
            if isinstance(field, dict) and field.get('type') == 'password' and field.get('key') in values:
                value = values[field['key']]
                values[field['key']] = {'set': bool(value.get('set')) if isinstance(value, dict) else bool(value)}
    return data


def app_settings(scope, app_id, verb, raw=None):
    package = settings_package(scope, app_id)
    if verb not in ('get', 'apply', 'show-password'):
        raise ServiceError('不支援此設定操作。')
    if verb == 'show-password' and app_id not in SCHEMA1_APPS:
        raise ServiceError('此應用沒有可顯示的密碼。')
    payload, names = None, ''
    if verb == 'apply':
        raw = raw if raw is not None else ''
        data = strict_object(raw) if app_id not in SCHEMA1_APPS else None
        if data is None:
            try:
                legacy = bounded_json(raw) if len(raw) <= SETTINGS_INPUT else None
            except ValueError:
                legacy = None
            if not isinstance(legacy, dict) or not set(legacy) & {'set', 'clear', 'confirm'}:
                try:
                    payload = settings_payload(raw)  # protocol 1, exactly as before
                except FieldRefusal as refused:
                    audit(scope, app_id, f'settings-apply[{refused.names}]', 'refused:' + audit_code(refused.code))
                    return refused.answer()
                names = ','.join(sorted(json.loads(payload))) or 'again'
            else:
                data = strict_object(raw)
        if data is not None:
            request = settings_request(data)
            changed = sorted(request.get('set', {})) + sorted(f'{key}:clear' for key in request.get('clear', []))
            again = 'again' + (f':{request["id"]}' if 'id' in request else '')
            names = ','.join(changed) or (again + ',confirmed' if request.get('confirm') else again)
            confirm = request.get('confirm', [])
            # A replay without an id ({}) needs no fields; a protocol 1 package refuses any protocol 2 request.
            if not replay(request) or 'id' in request or (confirm and confirm is not True) or app_id in SCHEMA1_APPS:
                current = run_settings(scope, package, ['get'])  # the fields this package version declares
                if not current['ok']:
                    audit(scope, app_id, f'settings-apply[{names}]', 'refused:' + audit_code(current.get('code')))
                    return refusal(current)
                check_request(request, declared_fields(current))
                if 'id' in request and current.get('engine') not in BOUND_REPLAY_ENGINES:
                    audit(scope, app_id, f'settings-apply[{names}]', 'refused:replay-unsupported')
                    return {'ok': False, 'code': 'replay-unsupported', 'field': '', 'message': REPLAY_UNSUPPORTED}
                last = current.get('apply') if isinstance(current.get('apply'), dict) else {}
                shown = last.get('id') == request.get('id') and last.get('state') in ('failed', 'interrupted')
                if 'id' in request and not shown:
                    # Another run is the last one now (a second tab or admin replayed it, or a new one failed): the
                    # questions the admin answered were about the run shown. Not replayed. The package is asked the
                    # The engine checks the same id again under its lock after this advisory pre-check.
                    audit(scope, app_id, f'settings-apply[{names}]', 'refused:stale-run')
                    return {'ok': False, 'code': 'stale-run', 'field': '', 'message': STALE_RUN}
            payload = json.dumps(request, ensure_ascii=False)
    if verb == 'get':
        data = run_settings(scope, package, ['get'])
        return masked(data) if data['ok'] else refusal(data)
    label = f'settings-{verb}' + (f'[{names}]' if names else '')
    if verb == 'apply':
        data = changing(scope, app_id, label, package, ['apply'], payload)
    else:
        data = run_settings(scope, package, [verb], payload)
        audit(scope, app_id, label, 'started' if data['ok'] else 'refused:' + audit_code(data.get('code')))
    return data if data['ok'] else refusal(data)


def changing(scope, app_id, label, package, args, payload):
    """run_settings for an apply or action, audited with its outcome. Stopped at its deadline (or with this helper),
    the call may already have changed something (a secret stored, an env file written) without its background run
    having started: the audit says unconfirmed, and the page gets code unconfirmed with how to check."""
    try:
        data = run_settings(scope, package, args, payload)
    except ServiceError:
        # The owner command may have changed state before its output or execution failed.
        audit(scope, app_id, label, 'unconfirmed')
        return {'ok': False, 'code': 'unconfirmed', 'error': UNCONFIRMED[args[0]]}
    except SystemExit:
        audit(scope, app_id, label, 'unconfirmed')
        raise
    audit(scope, app_id, label, 'started' if data['ok'] else 'refused:' + audit_code(data.get('code')))
    return data


def app_settings_action(scope, app_id, action_id, raw):
    """A one-off maintenance action of the package (protocol 2), started in the background by the package."""
    package = settings_package(scope, app_id)
    if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
        raise ServiceError('維護動作名稱不正確。')
    request = strict_object(raw)
    if set(request) - {'confirm'} or not isinstance(request.get('confirm', True), bool):
        raise ServiceError('維護動作的內容格式不正確。')
    current = run_settings(scope, package, ['get'])
    label = f'settings-action[{action_id}]'
    if current['ok']:
        declared_fields(current)  # protocol 2 only
        actions = current.get('actions') if isinstance(current.get('actions'), list) else []
        if not any(isinstance(item, dict) and item.get('id') == action_id for item in actions):
            raise ServiceError('套件沒有這個維護動作；請重新讀取設定後再試。')
        data = changing(scope, app_id, label, package, ['action', action_id], json.dumps(request))
    else:
        data = current
        audit(scope, app_id, label, 'refused:' + audit_code(data.get('code')))
    return data if data['ok'] else refusal(data)


def omnigent_bound_action(scope, app_id, raw):
    """Protocol 1 explicit action; only a package advertising the bound-actions contract may receive it."""
    if app_id != 'omnigent-server.service':
        raise ServiceError('此應用沒有這個設定操作。')
    package = settings_package(scope, app_id)
    request = strict_object(raw)
    op = request.get('operation')
    if op == 'retry':
        if set(request) != {'operation', 'id'} or not isinstance(request['id'], str) or not RUN_ID.fullmatch(request['id']):
            raise ServiceError('設定內容格式不正確。')
    elif op == 'sync-admin':
        if (set(request) != {'operation', 'id', 'state', 'admin', 'username'}
                or request['state'] not in ('idle', 'succeeded', 'failed', 'interrupted')
                or request['admin'] not in ('pending', 'missing')
                or not isinstance(request['username'], str) or not 0 < len(request['username']) <= 254
                or (request['id'] is None and request['state'] != 'idle')
                or (request['id'] is not None and (not isinstance(request['id'], str) or not RUN_ID.fullmatch(request['id'])))):
            raise ServiceError('設定內容格式不正確。')
    else:
        raise ServiceError('設定內容格式不正確。')
    label = f'settings-omnigent[{op}]'
    current = run_settings(scope, package, ['get'])
    if not current['ok']:
        audit(scope, app_id, label, 'refused:' + audit_code(current.get('code')))
        return refusal(current)
    if current.get('schema') != 1 or type(current.get('bound_actions')) is not int or current['bound_actions'] != 1:
        audit(scope, app_id, label, 'refused:action-unsupported')
        return {'ok': False, 'code': 'action-unsupported', 'field': '',
                'message': '這個套件尚不支援安全的指定作業；請更新套件。'}
    data = changing(scope, app_id, label, package, ['action'], json.dumps(request, ensure_ascii=False))
    return data if data['ok'] else refusal(data)


def app_settings_doc(scope, app_id, name):
    """The package's guide or changelog (Markdown, at most 256 KiB); the page renders it as text."""
    package = settings_package(scope, app_id)
    if name not in ('guide', 'changelog'):
        raise ServiceError('不支援此文件。')
    data = run_settings(scope, package, ['doc', name], limit=DOC_OUTPUT)
    if not data['ok']:
        return refusal(data)
    if not isinstance(data.get('markdown'), str):
        raise ServiceError('應用套件沒有回傳可讀取的文件。')
    return {'ok': True, 'doc': name, 'path': str(data.get('path', ''))[:256], 'markdown': data['markdown'],
            'truncated': data.get('truncated') is True}


def counter(value):
    """A systemd counter, or None when it is not tracked ([not set], empty or UINT64_MAX)."""
    return int(value) if isinstance(value, str) and value.isascii() and value.isdigit() and int(value) < 2 ** 64 - 1 \
        else None


def show_blocks(scope, names, properties):
    output = run(scope.systemctl('show', '--no-pager', f'--property={properties}', '--', *names))
    return [dict(line.split('=', 1) for line in block.splitlines() if '=' in line) for block in output.strip().split('\n\n')]


def main_unit(app_id):
    name = validate_unit(app_id)
    if '@.service' in name:
        raise ServiceError('請選擇已命名的服務實例。')
    return name


def app_stats(scope, app_id):
    """Memory and CPU time of the app's own units, read from systemd only (no journal): a light, pollable sample.
    CPU usage is the difference of two samples over sampled_ns (CLOCK_MONOTONIC)."""
    main = main_unit(app_id)
    blocks = show_blocks(scope, STACKS.get(main, (main,)), STAT_PROPERTIES)
    sampled = time.monotonic_ns()
    units = [{'id': f['Id'], 'active': f.get('ActiveState', 'unknown'), 'memory': counter(f.get('MemoryCurrent')),
              'cpu_nsec': counter(f.get('CPUUsageNSec'))}
             for f in blocks if UNIT.fullmatch(f.get('Id', '')) and f.get('LoadState') == 'loaded']
    return {'unit': main, 'units': units, 'cpus': os.cpu_count() or 1, 'sampled_ns': sampled}


def app_boot(scope, app_id):
    """Whether the app's main service starts when the machine boots, and its Restart= policy. Read only: Quadlet
    generates the unit from the package's [Install] section, which only the package's installer may change."""
    main = main_unit(app_id)
    found = [f for f in show_blocks(scope, [main], BOOT_PROPERTIES) if UNIT.fullmatch(f.get('Id', ''))]
    if not found or found[0].get('LoadState') != 'loaded':
        raise ServiceError('找不到可讀取的服務；請重新整理服務清單。')
    f = found[0]
    wanted = sorted(set(f.get('WantedBy', '').split()) | set(f.get('RequiredBy', '').split()))
    boot_targets = BOOT_TARGETS['user' if scope.user else 'system']
    frontier, seen, reached = set(wanted), set(), ''
    for level in range(4):  # the unit's own WantedBy=, then up to three levels of targets that want those targets
        hits = sorted(frontier & boot_targets)
        if hits:
            reached = hits[0]
            break
        targets = sorted(name for name in frontier - seen if TARGET.fullmatch(name))[:32]
        if not targets or level == 3:
            break
        seen.update(targets)
        frontier = {name for block in show_blocks(scope, targets, 'Id,WantedBy,RequiredBy')
                    for name in block.get('WantedBy', '').split() + block.get('RequiredBy', '').split()}
    linger = os.path.exists(os.path.join(LINGER_DIR, scope.owner)) if scope.user else None
    return {'unit': f['Id'], 'kind': kind(f), 'unit_file_state': f.get('UnitFileState', ''),
            'wanted_by': [name for name in wanted if TARGET.fullmatch(name) or UNIT.fullmatch(name)][:20],
            'boot_target': reached, 'linger': linger, 'starts_at_boot': bool(reached) and linger is not False,
            'restart': f.get('Restart', ''), 'restart_sec': f.get('RestartUSec', '')[:40],
            'restarts': counter(f.get('NRestarts'))}


def main(argv):
    if os.geteuid() != 0:
        raise ServiceError('請先在 Cockpit 右上角開啟管理員存取權限。')
    config = load_config()
    if argv == ['scopes']:
        return scopes(config)
    if len(argv) not in (2, 3, 4, 5):
        raise ServiceError('服務管理指令格式不正確。')
    command = argv[0]
    scope = Scope(argv[1], config)
    if command == 'app-links-get' and len(argv) == 3:
        return app_links(scope, argv[2])
    if command == 'app-links-set' and len(argv) == 5:
        return app_links(scope, argv[2], argv[3:])
    if command in ('app-settings-get', 'app-settings-show-password') and len(argv) == 3:
        return app_settings(scope, argv[2], command.removeprefix('app-settings-'))
    if command == 'app-settings-apply' and len(argv) == 3:
        return app_settings(scope, argv[2], 'apply', sys.stdin.read(SETTINGS_INPUT + 1))
    if command == 'app-settings-omnigent-action' and len(argv) == 3:
        return omnigent_bound_action(scope, argv[2], sys.stdin.read(SETTINGS_INPUT + 1))
    if command == 'app-settings-action' and len(argv) == 4:
        return app_settings_action(scope, argv[2], argv[3], sys.stdin.read(SETTINGS_INPUT + 1))
    if command == 'app-settings-doc' and len(argv) == 4:
        return app_settings_doc(scope, argv[2], argv[3])
    if command == 'app-stats' and len(argv) == 3:
        return app_stats(scope, argv[2])
    if command == 'app-boot-get' and len(argv) == 3:
        return app_boot(scope, argv[2])
    if command == 'inventory' and len(argv) == 2:
        return inventory(scope)
    if command == 'details' and len(argv) == 3:
        return details(scope, argv[2])
    if command == 'logs' and len(argv) == 3:
        return logs(scope, argv[2])
    if command == 'action' and len(argv) == 4:
        return action(scope, argv[2], argv[3])
    raise ServiceError('不支援此服務管理指令。')


if __name__ == '__main__':
    on_termination()
    try:
        print(json.dumps(main(sys.argv[1:]), ensure_ascii=False))
    except (ServiceError, OSError, ValueError, KeyError) as error:
        print(json.dumps({'error': str(error)}, ensure_ascii=False))
        sys.exit(1)
    except Exception as error:  # anything unforeseen: still one JSON line for the page, never a traceback
        print(json.dumps({'error': f'服務管理工具發生未預期的錯誤（{type(error).__name__}）。'}, ensure_ascii=False))
        sys.exit(1)
