"""App settings engine, protocol v2 (app-settings/): the manifest, env files, values, and the get/apply/action/doc/run
commands of a fake package run through its scripts/settings.py stub as the Cockpit helper runs it. systemctl,
systemd-run, podman and git are PATH shims; nothing touches the real systemd or Podman."""
import copy
import hashlib
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / 'app-settings'
SPEC = importlib.util.spec_from_file_location('woow_app_settings_under_test', SOURCE / 'woow_app_settings.py')
engine = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(engine)
N8N = json.loads((SOURCE / 'examples/n8n.settings.json').read_text(encoding='utf-8'))
PI = json.loads((SOURCE / 'examples/pi-agent.settings.json').read_text(encoding='utf-8'))
SECRET = 'Pa ss$w`o%r"d\'\\-7f3c1'  # every character a password may hold through podman --env-file
N8N_UNITS = ['n8n.service', 'n8n-worker.service', 'n8n-webhook.service']
# Built from code points so that this file stays plain text: line/paragraph separators, NEL, bidi override, zero
# width space, no-break and ideographic spaces.
LS, PS, NEL, RLO, ZWSP, NBSP, IDEO = (chr(code) for code in (0x2028, 0x2029, 0x85, 0x202e, 0x200b, 0xa0, 0x3000))

# One fake for systemctl, systemd-run, podman and git (symlinked under each name). State: $SHIM_STATE (JSON);
# every call is appended to $SHIM_LOG. systemd-run runs the unit's command at once (mode "exec"), records it only
# ("record") or fails ("fail").
SHIM = r'''
import json, os, subprocess, sys
tool, args = os.path.basename(sys.argv[0]), sys.argv[1:]
with open(os.environ['SHIM_STATE'], encoding='utf-8') as handle:
    state = json.load(handle)

def record(**extra):
    with open(os.environ['SHIM_LOG'], 'a', encoding='utf-8') as handle:
        handle.write(json.dumps({'tool': tool, 'argv': args, 'cwd': os.getcwd(), **extra}) + '\n')

def save():
    with open(os.environ['SHIM_STATE'], 'w', encoding='utf-8') as handle:
        json.dump(state, handle)

if tool == 'systemctl':
    words = [word for word in args if word != '--user']
    record()
    if words[0] == 'is-active':
        sys.exit(0 if words[-1] in state.get('active', []) else 3)
    if words[0] == 'show':
        if '--property=LoadState' in words and '--property=ActiveState' in words:
            if state.get('show_exit'):
                sys.exit(state['show_exit'])
            if 'show_output' in state:
                print(state['show_output'], end='')
                sys.exit(0)
            unit = words[1]
            load = 'loaded' if unit in state.get('active', []) else 'not-found'
            active = 'active' if unit in state.get('active', []) else 'inactive'
            print(f'LoadState={load}\nActiveState={active}')
            sys.exit(0)
        unit = words[-1]
        if '--value' not in words and unit in state.get('props', {}):
            # several properties: the KEY=VALUE lines of the ones the state has for the unit. A unit that crashed after
            # its restart (crash_after_restart) reports NRestarts 0 on the first look, then 1 in auto-restart.
            props = dict(state['props'][unit])
            looks = state.setdefault('looks', {})
            if unit in state.get('crashing', []):
                looks[unit] = looks.get(unit, 0) + 1
                if looks[unit] > 1:
                    props.update(ActiveState='activating', SubState='auto-restart', NRestarts='1')
                save()
            names = [word.split('=', 1)[1] for word in words if word.startswith('--property=')]
            print(''.join(f'{name}={props[name]}\n' for name in names if name in props), end='')
            sys.exit(0)
        prop = next(word.split('=', 1)[1] for word in words if word.startswith('--property='))
        unit = words[-1]
        if prop == 'LoadState':
            print('loaded' if unit in state.get('loaded', []) else 'not-found')
        else:
            print('failed' if unit in state.get('failed', []) else
                  'inactive' if unit in state.get('inactive', []) else 'active')
        sys.exit(0)
    if words[0] in ('restart', 'try-restart'):
        print('systemctl: restarted ' + ' '.join(words[1:]))
        # fail_on_restart: every restart leaves the unit failed; fail_on_restart_once: only the first one
        once = [u for u in words[1:] if u in state.get('fail_on_restart_once', [])]
        failing = set(once) | {u for u in words[1:] if u in state.get('fail_on_restart', [])}
        state['fail_on_restart_once'] = [u for u in state.get('fail_on_restart_once', []) if u not in once]
        state['failed'] = [u for u in state.get('failed', []) if u not in words[1:]] + sorted(failing)
        # crash_after_restart_once: the restart succeeds, then the unit crashes (a crash loop of Restart=); the next
        # restart is healthy and reports no NRestarts (not watched)
        crash = [u for u in words[1:] if u in state.get('crash_after_restart_once', [])]
        state['crash_after_restart_once'] = [u for u in state.get('crash_after_restart_once', []) if u not in crash]
        for unit in words[1:]:
            if unit in state.get('crashing', []):
                state['crashing'].remove(unit)
                state.get('props', {}).get(unit, {}).pop('NRestarts', None)
        state.setdefault('crashing', []).extend(crash)
        state['looks'] = {u: n for u, n in state.get('looks', {}).items() if u not in words[1:]}
        save()
        sys.exit(state.get('restart_exit', 0))
    sys.exit(0)
if tool == 'systemd-run':
    record()
    mode = state.get('systemd_run', 'exec')
    if mode == 'fail':
        print('Failed to start transient service unit: Unit x.service already exists.', file=sys.stderr)
        sys.exit(1)
    if mode == 'exec':
        with open(os.environ['SHIM_RUN_OUT'], 'a', encoding='utf-8') as out:
            subprocess.run(args[args.index('--') + 1:], stdin=subprocess.DEVNULL, stdout=out, stderr=out)
    sys.exit(0)
if tool == 'podman':
    secrets = state.setdefault('secrets', {})  # name -> labels
    if args[:2] == ['secret', 'create']:
        record(stdin=sys.stdin.read())
        # podman 4.9.3 (Ubuntu 24.04): --replace of a missing secret and a plain create of an existing one fail
        if state.pop('appear_before_create', None):  # another program creates the secret meanwhile
            secrets[args[-2]] = {}
            save()
        if '--replace' in args and args[-2] not in secrets:
            print('Error: deleting secret : : no secret data with ID', file=sys.stderr)
            sys.exit(125)
        if '--replace' not in args and args[-2] in secrets:
            print(f'Error: {args[-2]}: secret name in use', file=sys.stderr)
            sys.exit(125)
        if state.get('edit_on_secret_create'):  # another program edits the env file meanwhile
            with open(state['edit_on_secret_create'], 'a', encoding='utf-8') as handle:
                handle.write('# edited by install.sh meanwhile\n')
        if state.get('secret_exit'):
            sys.exit(state['secret_exit'])
        labels = dict(args[i + 1].split('=', 1) for i, word in enumerate(args) if word == '--label')
        secrets[args[-2]] = labels
        save()
        sys.exit(0)
    record()
    if args[:2] == ['secret', 'inspect']:
        if state.get('inspect_error'):  # podman fails (exit 125, as for every podman error)
            print(state['inspect_error'], file=sys.stderr)
            sys.exit(125)
        if args[-1] not in secrets:  # what podman says for a secret that does not exist
            print(f'Error: inspecting secret: no secret with name or id "{args[-1]}": no such secret', file=sys.stderr)
            sys.exit(125)
        print(json.dumps([{'ID': 'f00d', 'Spec': {'Name': args[-1], 'Labels': secrets[args[-1]]}}], indent=4))
        sys.exit(0)
    if args[:2] == ['secret', 'rm']:
        secrets.pop(args[-1], None)
        save()
    sys.exit(0)
record()
if tool == 'git' and 'describe' in args:
    print(state.get('describe', 'v1.2.3-4-gabcdef0'))
    sys.exit(0)
sys.exit(1)
'''

FAKE_SCRIPT = '''#!/bin/bash
# Records its argv, working directory and WOOW_SETTINGS_CHANGES (and its turn in the shim log); exits with the number
# in $HOME/{name}-exit.
printf '%s|%s|%s\\n' "$*" "$PWD" "${{WOOW_SETTINGS_CHANGES-}}" >>"$HOME/{name}-calls"
printf '{{"tool": "{name}", "argv": []}}\\n' >>"$SHIM_LOG"
echo "{name}: rendering units <b>"
code=0
[[ -f $HOME/{name}-exit ]] && code=$(<"$HOME/{name}-exit")
if [[ -f $HOME/{name}-exit-once ]]; then code=$(<"$HOME/{name}-exit-once"); rm -f -- "$HOME/{name}-exit-once"; fi
exit "$code"
'''

# A custom env list for an app that reads every env name with the prefix APP_ as a HOCON config path (the prefix it gives
# hocon as HOCON_ENV_OVERRIDE_PREFIX). The deny list has the shapes such a package uses: whole subtrees (APP_N__*,
# APP_A__B__C__*), exact object-level names that stop an object value for that path while the names below it stay
# settable (APP_N, APP_A, APP_A__B, APP_A__B__C, APP_A__D__E), a wildcard inside a part (APP_A__D__E__F_*) and patterns
# around one word.
APP_DENY = ['PKG_*', '*PASSWORD', '*SECRET', '*TOKEN', '*_KEY', 'APP_AUTH*', 'APP_N', 'APP_N__*', 'APP_A', 'APP_A__B',
            'APP_A__B__C', 'APP_A__B__C__*', 'APP_A__D__E', 'APP_A__D__E__F_*']
APP_ENV = 'APP_LOG__LEVEL=warning\nPKG_BIND=127.0.0.1\nPKG_FLAG=0\n'


def hocon_manifest(**env_list):
    """A manifest for such an app: a log level field on an APP_ key, a package key, and the custom env list."""
    runtime = {'apply': 'runtime', 'restart': ['hocon-app.service']}
    return {'schema': 2, 'app': 'hocon-app', 'env_file': '.config/hocon-app/app.env', 'units': ['hocon-app.service'],
            'fields': [
                {'key': 'log_level', 'label': '記錄等級', 'type': 'select', 'env': 'APP_LOG__LEVEL', **runtime,
                 'options': [{'value': 'warning', 'label': 'warning'}, {'value': 'debug', 'label': 'debug'}]},
                {'key': 'flag', 'label': '選項', 'type': 'boolean', 'env': 'PKG_FLAG', 'default': False,
                 'true_value': '1', 'false_value': '0', **runtime},
                {'key': 'env_vars', 'label': '自訂環境變數', 'type': 'env_list', 'allow_chars': ' "\'\\$`%',
                 'deny': APP_DENY, **runtime, **env_list}]}


def hocon_path(name, prefix='APP_'):
    """How hocon 0.44.0 reads an env override with HOCON_ENV_OVERRIDE_PREFIX set to prefix: hocon_tconf collect_envs/4
    keeps the names that start with the prefix (case-sensitive), env_name_to_path/2 lower-cases the rest, splits it at
    "__" (string:split/3, all: left to right, like str.split) and drops the empty parts; no part left is not a path
    (false). None: not an override at all."""
    if not name.startswith(prefix):
        return None
    return tuple(part for part in name[len(prefix):].lower().split('__') if part) or False


def hocon_spellings(parts, prefix='APP_'):
    """Spellings of one HOCON path under prefix: as joined, lower case, repeated, leading and trailing "__"."""
    joined = '__'.join(parts)
    return (prefix + joined, prefix + joined.lower(), prefix + '____'.join(parts), prefix + '__' + joined,
            prefix + joined + '__', prefix.lower() + '__' + '____'.join(parts).lower() + '__')


N8N_ENV = '''# ~/.config/n8n/n8n.env: the per-host settings of this n8n install (mode 0600).
# Format: KEY=value lines only. No quotes, no "export", no "# comment" after a value.

# ---- Host side (rendered into n8n.container) -------------------------------------
HOST_BIND=127.0.0.1
HOST_PORT=15678
WEBHOOK_PORT=15679

N8N_HOST=localhost
N8N_PROTOCOL=http

# ---- Misc ------------------------------------------------------------------------
GENERIC_TIMEZONE=Asia/Taipei
TZ=Asia/Taipei
not a key line, kept as it is
N8N_RUNNERS_MODE=external
EXECUTIONS_MODE=regular
N8N_BLOCK_ENV_ACCESS_IN_NODE=false
'''


def make_field(**overrides):
    """A validated text field (or another type) for value checks."""
    raw = {'key': 'value', 'label': '值', 'type': 'text', 'apply': 'install', **overrides}
    if raw['type'] != 'env_list' and raw.get('storage', {}).get('kind') != 'podman_secret':
        raw.setdefault('env', 'VALUE')
    manifest = {'schema': 2, 'app': 'demo', 'env_file': '.config/demo/demo.env', 'units': ['demo.service'],
                'install': {'argv': ['scripts/install.sh']}, 'fields': [raw]}
    return engine.validate_manifest(manifest)['fields'][0]


def check(field, value, *, reserved=frozenset(), outside=frozenset()):
    return engine.normalize(field, value, reserved=reserved, outside=outside)


class ManifestValidation(unittest.TestCase):
    def test_reference_manifests_validate(self):
        n8n = engine.validate_manifest(copy.deepcopy(N8N))
        self.assertEqual([f['key'] for f in n8n['fields']], ['timezone', 'log_level', 'smtp_host', 'smtp_port',
                                                            'smtp_ssl', 'smtp_user', 'smtp_password', 'smtp_sender',
                                                            'env_vars'])
        self.assertEqual(n8n['fields'][0]['env'], ['GENERIC_TIMEZONE', 'TZ'])
        self.assertIn('N8N_EMAIL_MODE', n8n['reserved'])
        pi = engine.validate_manifest(copy.deepcopy(PI))
        self.assertEqual(pi['fields'][2]['storage'], {'kind': 'env_block', 'file': '.config/pi-agent/pi-agent-extra.env'})
        self.assertEqual(pi['actions'][0]['restart'], ['pi-web.service'])

    def test_schema_file_names_exactly_what_the_engine_accepts(self):
        schema = json.loads((SOURCE / 'settings.schema.json').read_text(encoding='utf-8'))
        defs = schema['$defs']
        self.assertEqual(set(schema['properties']), set(engine.MANIFEST_KEYS))
        self.assertEqual(set(defs['field']['properties']), set(engine.FIELD_KEYS))
        self.assertEqual(defs['field']['properties']['type']['enum'], list(engine.FIELD_TYPES))
        self.assertEqual(defs['field']['properties']['apply']['enum'], list(engine.APPLY_MODES))
        self.assertEqual(defs['field']['properties']['group']['enum'], list(engine.GROUPS))
        per_type = {rule['if']['properties']['type']['const']: set(rule['then']['propertyNames']['enum'])
                    for rule in defs['field']['allOf'] if 'type' in rule['if']['properties']}
        self.assertEqual(per_type, {kind: set(engine.FIELD_COMMON + keys) for kind, keys in engine.FIELD_BY_TYPE.items()})
        self.assertEqual(set(defs['action']['properties']), set(engine.ACTION_KEYS))
        self.assertEqual(set(defs['action']['properties']['available_when']['properties']), set(engine.AVAILABLE_KEYS))
        self.assertEqual(set(schema['properties']['install']['properties']), set(engine.INSTALL_KEYS))
        self.assertEqual(set(schema['properties']['docs']['properties']), set(engine.DOCS_KEYS))
        self.assertEqual(set(defs['storage']['properties']), set(engine.STORAGE_KEYS))
        self.assertEqual(defs['storage']['properties']['kind']['enum'], list(engine.STORAGE_KINDS))
        self.assertEqual(set(defs['companion']['properties']), set(engine.COMPANION_KEYS))
        self.assertEqual(set(defs['versionSource']['properties']), set(engine.VERSION_SOURCES))

    def test_schema_accepts_the_reference_manifests(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest('jsonschema is not installed (optional cross-check; the engine validates on its own)')
        schema = json.loads((SOURCE / 'settings.schema.json').read_text(encoding='utf-8'))
        jsonschema.Draft202012Validator.check_schema(schema)
        for manifest in (N8N, PI):
            self.assertEqual(list(jsonschema.Draft202012Validator(schema).iter_errors(manifest)), [])

    def test_problems_are_refused_with_their_place(self):
        def field(index, **change):
            def mutate(m):
                m['fields'][index].update(change)
            return mutate

        def drop(index, name):
            def mutate(m):
                del m['fields'][index][name]
            return mutate

        def top(**change):
            return lambda m: m.update(change)

        def action(**change):
            return lambda m: m['actions'][0].update(change)

        cases = [
            (top(extra=1), '(最外層)：不認得的鍵 extra'),
            (top(schema=3), 'schema：'), (top(schema=True), 'schema：'), (top(schema=2.0), 'schema：'),
            (top(app='N8N'), 'app：'), (top(app='a' * 49), 'app：'),
            (top(env_file='../n8n.env'), 'env_file：'), (top(env_file='/home/x/.config/n8n/n8n.env'), 'env_file：'),
            (top(env_file='.config/n8n.env'), 'env_file：'), (top(env_file='.config/../x/y.env'), 'env_file：'),
            (top(units=['dbus.service']), 'units[0]：'), (top(units=['podman.service']), 'units[0]：'),
            (top(units=['n8n@.service']), 'units[0]：'), (top(units=['n8n-settings-apply.service']), 'units[0]：'),
            (top(units=['n8n.target']), 'units[0]：'), (top(units=['n8n.service', 'n8n.service']), 'units：'),
            (top(apply_timeout=10), 'apply_timeout：'), (top(install={'argv': ['../install.sh']}), 'install.argv[0]：'),
            (top(install={'argv': ['scripts/install.sh', 'a\nb']}), 'install.argv[1]：'),
            (top(docs={'guide': 'README.txt'}), 'docs.guide：'), (top(docs={'homepage': 'http://x'}), 'docs.homepage：'),
            (top(version=[{'git': 'log'}]), 'version[0].git：'), (top(version=[{'file': 'A', 'git': 'describe'}]),
                                                                 'version[0]：'),
            (drop(1, 'restart'), 'fields[1].restart：'), (field(0, restart=['n8n.service']), 'fields[0].restart：'),
            (field(1, restart=['other.service']), 'fields[1].restart[0]：'),
            (field(2, key='timezone'), 'fields[2].key：timezone 重複了'),
            (field(5, env='N8N_LOG_LEVEL'), 'fields[5].env：'),
            (field(6, default='x'), 'fields[6].default：'),
            (field(0, default='Mars/Base'), 'fields[0].default：'), (drop(4, 'default'), 'fields[4].default：'),
            (field(8, env='X'), 'fields[8].env：'), (field(2, storage={'kind': 'podman_secret', 'name': 'x'}),
                                                    'fields[2].storage.kind：'),
            (field(2, allow_chars='#'), 'fields[2].allow_chars：'), (field(2, pattern='('), 'fields[2].pattern：'),
            (field(2, companions=[{'env': 'N8N_SMTP_HOST', 'if_set': 'x', 'if_empty': None}]), 'fields[2].companions[0].env：'),
            (field(2, companions=[{'env': 'N8N_SMTP_PORT', 'if_set': 'x', 'if_empty': None}]), 'fields[2].companions：'),
            (field(2, companions=[{'env': 'N8N_EMAIL_MODE', 'if_set': 'a b', 'if_empty': None}]),
             'fields[2].companions[0].if_set：'),
            (field(2, options=[{'value': 'a', 'label': 'A'}]), 'fields[2]：不認得的鍵 options'),
            (field(0, options=[{'value': 'Asia Taipei', 'label': 'x'}], default='Asia Taipei'), 'fields[0].options[0].value：'),
            (field(3, min=10, max=1), 'fields[3].max：'), (field(4, required=True), 'fields[4].required：'),
            (field(1, type='color'), 'fields[1].type：'), (field(1, apply='later'), 'fields[1].apply：'),
            (field(1, group='main'), 'fields[1].group：'), (field(1, label=''), 'fields[1].label：'),
            (field(1, label='a\nb'), 'fields[1].label：'), (field(7, minlength=2000, maxlength=10), 'fields[7].minlength：'),
            (lambda m: m['fields'][0].update(apply='install') or m.pop('install'), 'install：'),
            (action(timeout=1800), 'actions[0].timeout：'), (action(argv=['/bin/sh', '-c', 'x']), 'actions[0].argv[0]：'),
            (action(restart=['n8n-valkey.service']), 'actions[0].restart[0]：'), (action(id='Clear'), 'actions[0].id：'),
            (action(available_when={'env': 'EXECUTIONS_MODE'}), 'actions[0].available_when：缺少 in'),
            (lambda m: m['actions'].append(copy.deepcopy(m['actions'][0])), 'actions[1].id：'),
        ]
        for mutate, expected in cases:
            manifest = copy.deepcopy(N8N)
            mutate(manifest)
            with self.subTest(expected=expected), self.assertRaises(engine.Refusal) as caught:
                engine.validate_manifest(manifest)
            self.assertEqual(caught.exception.code, 'manifest-invalid')
            self.assertIn(expected, str(caught.exception))

    def test_password_secret_storage_and_defaults(self):
        field = make_field(type='password', storage={'kind': 'podman_secret', 'name': 'demo-token'})
        self.assertEqual((field['storage']['kind'], field['env']), ('podman_secret', []))
        for bad in ({'storage': {'kind': 'podman_secret'}}, {'storage': {'kind': 'podman_secret', 'name': 'a b'}},
                    {'storage': {'kind': 'podman_secret', 'name': 'x'}, 'env': 'X'},
                    {'storage': {'kind': 'podman_secret', 'name': 'x', 'file': '.config/demo/x.env'}}):
            with self.subTest(bad=bad), self.assertRaises(engine.Refusal):
                make_field(type='password', **bad)
        self.assertEqual(make_field(type='number', default=5.0)['default'], 5)
        self.assertEqual(make_field(type='boolean', default=False, true_value='1', false_value='0')['false_value'], '0')


class EnvFiles(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'app.env'

    def load(self, text):
        self.path.write_text(text, encoding='utf-8')
        os.chmod(self.path, 0o600)
        return engine.EnvFile.load(self.path, '~/app.env')

    def test_round_trip_changes_only_the_keys_it_sets(self):
        env = self.load(N8N_ENV)
        env.set('TZ', 'UTC')                  # an existing key: same line
        env.set('N8N_LOG_LEVEL', 'debug')     # a new key: appended
        env.remove('N8N_PROTOCOL')
        env.save()
        lines = self.path.read_text(encoding='utf-8').splitlines()
        expected = N8N_ENV.replace('TZ=Asia/Taipei\n', 'TZ=UTC\n').replace('N8N_PROTOCOL=http\n', '').splitlines()
        self.assertEqual(lines, expected + ['N8N_LOG_LEVEL=debug'])
        self.assertIn('not a key line, kept as it is', lines)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(engine.EnvFile.load(self.path, 'x').get('GENERIC_TIMEZONE'), 'Asia/Taipei')

    def test_duplicates_and_blocks(self):
        env = self.load('A=1\n# note\nA=2\nB=x\n')
        self.assertEqual(env.get('A'), '2')  # the last line wins, as for quadlet-lib and podman
        env.set('A', '3')
        self.assertEqual(env.lines, ['A=3', '# note', 'B=x'])
        env.set_block('env_vars', [{'name': 'FOO', 'value': 'bar baz'}, {'name': 'A', 'value': 'shadow'}])
        env.set('NEW', 'n')  # new keys go before the managed block, which stays last
        self.assertEqual(env.lines, ['A=3', '# note', 'B=x', 'NEW=n', engine.BLOCK_BEGIN + 'env_vars', engine.BLOCK_NOTE,
                                     'FOO=bar baz', 'A=shadow', engine.BLOCK_END + 'env_vars'])
        self.assertEqual(env.keys_outside_blocks(), {'A', 'B', 'NEW'})
        env.set('A', '4')  # a copy inside the block would override it: it goes
        self.assertEqual(env.block('env_vars'), [{'name': 'FOO', 'value': 'bar baz'}])
        env.set_block('env_vars', [])
        self.assertEqual(env.lines, ['A=4', '# note', 'B=x', 'NEW=n'])
        for text in (f'{engine.BLOCK_BEGIN}x\nA=1\n', f'{engine.BLOCK_END}x\n',
                     f'{engine.BLOCK_BEGIN}x\n{engine.BLOCK_BEGIN}y\n{engine.BLOCK_END}y\n{engine.BLOCK_END}x\n',
                     f'{engine.BLOCK_BEGIN}Bad Name\n{engine.BLOCK_END}Bad Name\n'):
            with self.subTest(text=text), self.assertRaises(engine.Refusal) as caught:
                self.load(text).set('A', '1')
            self.assertEqual(caught.exception.code, 'env-file-invalid')

    def test_new_file_gets_a_header_and_mode_0600(self):
        env = engine.EnvFile.load(self.path, '~/app.env')
        self.assertFalse(env.exists)
        env.set_block('env_vars', [{'name': 'HTTPS_PROXY', 'value': 'http://proxy:3128'}])
        env.save()
        text = self.path.read_text(encoding='utf-8')
        self.assertTrue(text.startswith('# ~/app.env: written by the app settings page'))
        self.assertIn('\nHTTPS_PROXY=http://proxy:3128\n', text)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_symlinks_other_files_and_concurrent_edits_are_refused(self):
        real = Path(self.temp.name) / 'real.env'
        real.write_text('A=1\n', encoding='utf-8')
        os.symlink(real, self.path)
        with self.assertRaises(engine.Refusal) as caught:
            engine.EnvFile.load(self.path, '~/app.env')
        self.assertEqual(caught.exception.code, 'symlink')
        self.path.unlink()
        os.mkfifo(self.path)
        with self.assertRaises(engine.Refusal) as caught:
            engine.EnvFile.load(self.path, '~/app.env')
        self.assertEqual(caught.exception.code, 'not-a-file')
        self.path.unlink()
        env = self.load('A=1\n')
        env.set('A', '2')
        self.path.write_text('A=1\nB=edited meanwhile\n', encoding='utf-8')
        with self.assertRaises(engine.Refusal) as caught:
            env.save()
        self.assertEqual(caught.exception.code, 'env-file-changed')
        self.assertEqual(self.path.read_text(encoding='utf-8'), 'A=1\nB=edited meanwhile\n')
        env = self.load('A=1\n')
        env.set('A', '2')
        self.path.unlink()
        os.symlink(real, self.path)
        with self.assertRaises(engine.Refusal) as caught:
            env.save()
        self.assertEqual(caught.exception.code, 'symlink')
        self.assertEqual(real.read_text(encoding='utf-8'), 'A=1\n')


class Values(unittest.TestCase):
    def refused(self, field, value, code, **kw):
        with self.assertRaises(engine.Refusal) as caught:
            check(field, value, **kw)
        self.assertEqual(caught.exception.code, code, (value, str(caught.exception)))
        self.assertEqual(caught.exception.field, field['key'])
        return str(caught.exception)

    def test_text_refuses_what_breaks_env_files_and_quadlet_rendering(self):
        field = make_field(maxlength=20)
        self.assertEqual(check(field, '  plain-Value_1.2@x  '), 'plain-Value_1.2@x')
        for value in ('a b', 'a"b', "a'b", 'a\\b', 'a$b', 'a`b', 'a%b', f'a{IDEO}b', f'a{NBSP}b'):
            with self.subTest(value=value):
                self.refused(field, value, 'unsafe-chars')
        for value in ('a\nb', 'a\rb', 'a\x00b', 'a\tb', 'a\x7fb', f'a{RLO}b', f'a{ZWSP}b', f'a{LS}b', f'a{PS}b', f'a{NEL}b'):
            with self.subTest(value=repr(value)):
                self.refused(field, value, 'control-chars')
        self.refused(field, 'x' * 21, 'too-long')
        self.assertEqual(check(field, ''), '')
        self.refused(make_field(required=True), '  ', 'required')
        self.refused(make_field(pattern='[a-z]+'), 'abc1', 'pattern')
        self.refused(make_field(minlength=3), 'ab', 'too-short')
        self.refused(field, 5, 'type')

    def test_allowed_characters_keep_the_rules_that_always_hold(self):
        field = make_field(allow_chars=' "\'\\$`%')
        self.assertEqual(check(field, 'n8n <noreply@x.io> $5 50% a"b'), 'n8n <noreply@x.io> $5 50% a"b')
        self.assertIn('#', self.refused(field, 'a #b', 'unsafe-chars'))
        self.assertIn('引號', self.refused(field, '"quoted"', 'unsafe-chars'))
        self.assertIn('反斜線', self.refused(field, 'a\\', 'unsafe-chars'))
        self.refused(field, 'a\nb', 'control-chars')
        self.assertEqual(check(make_field(allow_chars=' '), 'a b'), 'a b')
        self.refused(make_field(allow_chars=' '), 'a$b', 'unsafe-chars')

    def test_password_values_are_kept_as_typed_and_never_quoted_back(self):
        field = make_field(type='password', allow_chars=' "\'\\$`%')
        self.assertEqual(check(field, SECRET), SECRET)
        strict = make_field(type='password')
        message = self.refused(strict, 'abc$def', 'unsafe-chars')
        self.assertNotIn('$', message.replace('空白、引號、反斜線、$、` 或 %', ''))
        self.refused(field, ' lead', 'unsafe-chars')
        secret = make_field(type='password', storage={'kind': 'podman_secret', 'name': 'demo-token'})
        self.assertEqual(check(secret, ' spaced "quoted" \\ '), ' spaced "quoted" \\ ')
        self.refused(secret, 'two\nlines', 'control-chars')

    def test_types(self):
        number = make_field(type='number', min=1, max=65535)
        self.assertEqual(check(number, 465), 465)
        self.assertEqual(check(number, 465.0), 465)
        self.refused(number, 46.5, 'not-an-integer')
        self.refused(number, 0, 'out-of-range')
        self.refused(number, True, 'type')
        self.refused(number, '465', 'type')
        self.assertEqual(check(make_field(type='number', integer=False), 0.5), 0.5)
        boolean = make_field(type='boolean', default=True)
        self.assertIs(check(boolean, False), False)
        self.refused(boolean, 'true', 'type')
        select = make_field(type='select', options=[{'value': 'info', 'label': 'i'}, {'value': 'debug', 'label': 'd'}])
        self.assertEqual(check(select, ' debug '), 'debug')
        self.refused(select, 'trace', 'not-an-option')
        url = make_field(type='url')
        self.assertEqual(check(url, 'https://n8n.example.com:8443/base/'), 'https://n8n.example.com:8443/base/')
        for value in ('ftp://x', 'https://', 'https://user:pw@x', 'https://x/#frag', 'https://x:99999',
                      'https://bücher.example', 'n8n.example.com'):
            with self.subTest(value=value):
                self.refused(url, value, 'url-invalid')
        self.refused(make_field(type='url', schemes=['https']), 'http://x', 'url-invalid')
        email = make_field(type='email')
        self.assertEqual(check(email, 'ops+n8n@example.com'), 'ops+n8n@example.com')
        for value in ('ops@', '@x.io', 'a b@x.io', 'ops@x', "o'p@x.io"):
            with self.subTest(value=value):
                self.assertIn(self.refused_code(email, value), ('email-invalid', 'unsafe-chars'))

    def refused_code(self, field, value):
        with self.assertRaises(engine.Refusal) as caught:
            check(field, value)
        return caught.exception.code

    def test_numbers_larger_than_the_page_holds_are_refused_never_converted(self):
        number = make_field(type='number')
        for value in (10 ** 400, -(10 ** 400), engine.MAX_NUMBER + 1, 1e300):
            with self.subTest(value=str(value)[:24]):
                self.assertIn(str(engine.MAX_NUMBER), self.refused(number, value, 'out-of-range'))
        self.assertEqual(check(number, engine.MAX_NUMBER), engine.MAX_NUMBER)
        self.assertEqual(check(number, -engine.MAX_NUMBER), -engine.MAX_NUMBER)
        ratio = make_field(type='number', integer=False)
        self.refused(ratio, 1e300, 'out-of-range')
        for value in (float('inf'), float('-inf'), float('nan')):
            with self.subTest(value=value):
                self.refused(ratio, value, 'type')
        bounded = make_field(type='number', min=1, max=65535)  # declared bounds keep their message
        self.assertIn('介於 1 到 65535', self.refused(bounded, 10 ** 400, 'out-of-range'))
        for name, value in (('min', 10 ** 400), ('max', -(10 ** 400)), ('step', 1e300), ('default', 10 ** 400)):
            with self.subTest(name=name), self.assertRaises(engine.Refusal) as caught:
                make_field(type='number', **{name: value})
            self.assertEqual(caught.exception.code, 'manifest-invalid')

    def test_env_lists(self):
        field = make_field(type='env_list', apply='runtime', restart=['demo.service'], deny=['DB_*'], max_items=3,
                           allow_chars=' ')
        self.assertEqual(check(field, [{'name': 'HTTPS_PROXY', 'value': ' http://p:3128 '}]),
                         [{'name': 'HTTPS_PROXY', 'value': 'http://p:3128'}])
        self.refused(field, {'HTTPS_PROXY': 'x'}, 'type')
        self.refused(field, [{'name': 'X', 'value': 1}], 'type')
        self.refused(field, [{'name': 'X', 'value': 'a', 'extra': 1}], 'type')
        self.refused(field, [{'name': '1X', 'value': 'a'}], 'env-name')
        self.refused(field, [{'name': 'X', 'value': 'a'}, {'name': 'X', 'value': 'b'}], 'env-duplicate')
        for name in ('DB_PASSWORD', 'PATH', 'LD_PRELOAD', 'HOME'):
            with self.subTest(name=name):
                self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved')
        self.refused(field, [{'name': 'VALUE', 'value': 'a'}], 'env-reserved', reserved=frozenset({'VALUE'}))
        self.refused(field, [{'name': 'HOST_PORT', 'value': '1'}], 'env-reserved', outside=frozenset({'HOST_PORT'}))
        self.refused(field, [{'name': f'X{i}', 'value': 'a'} for i in range(4)], 'env-too-many')
        self.refused(field, [{'name': 'X', 'value': 'a$b'}], 'unsafe-chars')
        self.assertIn('X', self.refused(field, [{'name': 'X', 'value': 'a\nb'}], 'control-chars'))

    def test_env_names_systemd_would_not_load_are_refused(self):
        # systemd's EnvironmentFile= keeps only env_name_is_valid() names: ASCII letters, digits and "_", not starting
        # with a digit. Nothing else reaches the env file.
        field = make_field(type='env_list', apply='runtime', restart=['demo.service'])
        for name in ('1X', '9', 'A-B', 'A.B', 'A B', 'A=B', 'A:B', 'A$B', '', '   ', 'X' * 129, chr(0xc4),
                     'A' + chr(0xe9), 'A' + chr(0x2028) + 'B', 'A' + ZWSP + 'B', 'A' + chr(0xff21)):
            with self.subTest(name=repr(name)):
                self.refused(field, [{'name': name, 'value': 'a'}], 'env-name')
        names = ['_', '_X', 'a1', 'X' * 128, 'Mixed_Case_9']
        self.assertEqual([e['name'] for e in check(field, [{'name': f' {n} ', 'value': 'a'} for n in names])], names)

    def test_env_lists_refuse_other_spellings_of_a_protected_name(self):
        # Without hocon_prefix (every manifest written for engine 2.0.4): case is ignored and "__" runs are read as
        # path separators with the empty parts dropped, as HOCON does; the name as typed is refused as before.
        field = make_field(type='env_list', apply='runtime', restart=['demo.service'],
                           deny=['DB_*', 'DIRECT_URL', 'APP_A__B__*'])
        taken = {'reserved': frozenset({'VALUE'}), 'outside': frozenset({'HOST_PORT'})}
        listed = '由套件或其他設定項目管理，不能在這裡設定。'
        for name in ('DB_PASSWORD', 'DIRECT_URL', 'VALUE', 'HOST_PORT', 'PATH', 'LD_PRELOAD',
                     'APP_A__B__OPTION', 'APP_A__B__'):
            with self.subTest(name=name):  # refused as typed, with the message of engine 2.0.4
                self.assertEqual(self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved', **taken),
                                 f'環境變數 {name} {listed}')
        for name in ('db_password', 'Db_Password', 'direct_url', 'Direct_Url', 'value', 'host_port', 'path', 'Home',
                     'ld_preload', 'app_a__b__option', 'APP_a__b__option',
                     'App_A__B__Option',  # case
                     'DIRECT_URL__', '__DIRECT_URL', 'DIRECT_URL____', 'VALUE__', '__HOST_PORT', 'PATH__',
                     'APP_A____B__OPTION', 'APP_A______B__X',
                     'app_a____b__x__',  # repeated and trailing "__", and both
                     'db__', 'Db__'):  # DB__ matches DB_* as typed; DB is another name
            with self.subTest(name=name):
                message = self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved', **taken)
                self.assertIn('是同一個設定', message)
        # Legitimate names still pass: deeper or sibling paths, other words, and "___" (HOCON reads "_b", not "b").
        names = ['APP_A__C__OPTION', 'APP_A__BX', 'APP_M__X',
                 'APP_A___B__X', 'DIRECT_URL_TIMEOUT', 'DB', 'HOST_PORTS', 'VALUE_2', 'HTTPS_PROXY',
                 'http_proxy', 'FOO', 'foo']
        self.assertEqual([e['name'] for e in check(field, [{'name': n, 'value': 'a'} for n in names], **taken)], names)
        # Without hocon_prefix the engine does not know where an app's prefix ends, so it does not apply the HOCON path
        # rules (an empty part right after the prefix, X and X__, parents): a list for such an app sets hocon_prefix.
        for name in ('APP___A__B__OPTION', 'APP_A', 'APP_A__B'):
            with self.subTest(name=name):
                self.assertEqual(check(field, [{'name': name, 'value': 'a'}], **taken), [{'name': name, 'value': 'a'}])

    def test_taken_keys_need_not_be_in_canonical_form(self):
        # A field or companion env key or a key outside the block may itself be lower case or have repeated
        # underscores: every spelling of it is the same setting, with and without hocon_prefix.
        taken = {'reserved': frozenset({'Foo____Bar', 'APP_x__y'}),
                 'outside': frozenset({'http_proxy', 'APP_log____level'})}
        for extra in ({}, {'hocon_prefix': 'APP_'}):
            field = make_field(type='env_list', apply='runtime', restart=['demo.service'], **extra)
            for name in ('Foo____Bar', 'APP_x__y', 'http_proxy', 'APP_log____level'):
                with self.subTest(extra=extra, name=name):  # as typed
                    self.assertEqual(self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved', **taken),
                                     f'環境變數 {name} 由套件或其他設定項目管理，不能在這裡設定。')
            for name in ('FOO__BAR', 'foo__bar', 'Foo__Bar__', '__FOO______BAR', 'APP_X__Y', 'app_x____y',
                         'HTTP_PROXY', 'Http_Proxy', 'http_proxy__', 'APP_LOG__LEVEL', 'app_log__level',
                         'APP_Log__Level__'):
                with self.subTest(extra=extra, name=name):
                    self.assertIn('是同一個設定',
                                  self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved', **taken))
            names = ['FOO_BAR', 'FOO___BAR', 'HTTPS_PROXY', 'HTTP_PROXY_X', 'APP_LOG__FORMAT', 'APP_X__Z']
            self.assertEqual([e['name'] for e in check(field, [{'name': n, 'value': 'a'} for n in names], **taken)],
                             names)

    def test_env_lists_with_a_hocon_prefix_compare_config_paths(self):
        field = engine.validate_manifest(hocon_manifest(hocon_prefix='APP_'))['fields'][2]
        taken = {'reserved': frozenset({'APP_LOG__LEVEL', 'PKG_FLAG'}),
                 'outside': frozenset({'APP_LOG__LEVEL', 'PKG_BIND', 'APP_R__SIZE'})}
        same, path = '是同一個設定', '上層或下層'
        cases = {
            # the prefix variants: empty parts right after APP_ are dropped too
            'APP___A__B__C__X': same, 'APP_____N__X': same, 'app___n__x': same, 'APP___AUTH__1__X': same,
            'App_Log__Level': same,
            # X__ is the path X: the root of a protected subtree, an exact entry, and a key in another spelling
            'APP___A__B__C': same, 'APP_a__b__c': same, 'APP_n__': same, 'APP_n': same, 'APP_____N': same,
            'APP___A': same, 'app_a': same,
            'APP_A__B__': same, 'APP_a__d__e': same, 'APP_LOG__LEVEL__': same, 'APP_r____size': same,
            'app_a__d__e__f_x': same, 'APP_A__D__E__F': same,  # APP_A__D__E__F__X matches APP_A__D__E__F_* as typed
            # parents of protected paths (a HOCON value may be a whole object) and parts of a taken key
            'APP_A__D': path, 'APP_a__d__': path, 'APP_LOG': path, 'APP_R': path, 'APP_LOG__LEVEL__X': path,
            'APP_r__size__x__y': path,
        }
        for name, reason in cases.items():
            with self.subTest(name=name):
                self.assertIn(reason, self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved', **taken))
        # An exact entry stops an object value for its path and its parents; the paths below it stay settable unless a
        # wildcard pattern protects them (APP_A, APP_A__B, APP_A__D__E are exact; APP_A__B__C__* is a subtree).
        names = ['APP_A__B__X__Y', 'APP_A__B__X', 'APP_A__Q__X__Y', 'APP_A__D__X', 'APP_A__D__E__G',
                 'APP_A__D__E__G__H', 'APP_A__B__CX', 'APP_A___B__C__X', 'APP_A_B', 'APP_LOG__FORMAT', 'APP_R__COUNT',
                 'APP_M__X', 'APP_', 'APP___', 'APPN', 'HTTPS_PROXY', 'N', 'pkg']
        self.assertEqual([e['name'] for e in check(field, [{'name': n, 'value': 'a'} for n in names], **taken)], names)
        # Two entries for one path: HOCON would apply both, the later name winning; one stays. Without a prefix FOO and
        # foo are two variables, as before.
        message = self.refused(field, [{'name': 'APP_M__X', 'value': '1MB'},
                                       {'name': 'APP_m____x__', 'value': '2MB'}], 'env-duplicate')
        self.assertIn('APP_M__X', message)
        self.assertEqual(len(check(field, [{'name': 'FOO', 'value': 'a'}, {'name': 'foo', 'value': 'b'}])), 2)

    def test_exact_deny_entries_protect_a_path_and_its_parents_but_not_below(self):
        # With hocon_prefix an exact deny entry protects its path in every spelling and every parent of it (an object
        # value there would replace it); the paths below it stay settable. Only a wildcard protects a subtree: X__*
        # protects X, everything below X and the parents of X.
        field = engine.validate_manifest(hocon_manifest(hocon_prefix='APP_'))['fields'][2]
        exact = [entry[len('APP_'):].split('__') for entry in APP_DENY if entry.startswith('APP_') and '*' not in entry]
        subtrees = [entry[len('APP_'):-len('__*')].split('__') for entry in APP_DENY if entry.endswith('__*')]
        self.assertEqual(len(exact), 5)
        self.assertEqual(len(subtrees), 2)
        for parts in exact + subtrees:
            for size in range(1, len(parts) + 1):
                for name in hocon_spellings(parts[:size]):
                    with self.subTest(name=name):
                        self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved')
        for parts in subtrees:
            for name in hocon_spellings(parts + ['X']) + hocon_spellings(parts + ['X', 'Y']):
                with self.subTest(name=name):
                    self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved')
        below = [parts + extra for parts in exact for extra in (['X'], ['Q', 'R'], ['G', 'H', 'I'])
                 if not any((parts + extra)[:len(tree)] == tree for tree in subtrees)]
        self.assertEqual(len(below), 9)
        for name in (name for parts in below for name in hocon_spellings(parts)):
            with self.subTest(name=name):
                self.assertEqual(check(field, [{'name': name, 'value': 'a'}]), [{'name': name, 'value': 'a'}])
        # Each shape alone. An exact entry: the path and its parents. A subtree: its root (X__ is the path X), the
        # parents of the root and what lies below. A wildcard inside the last part (X_*): it also matches X__Y as typed,
        # so the path X is protected as their parent.
        same, path, listed = '是同一個設定', '上層或下層', '由套件或其他設定項目管理，不能'
        shapes = {
            'APP_A__B': ({'APP_A__B': listed, 'app_a__b__': same, 'APP_A': path, 'APP___a__': path},
                         ['APP_A__B__X', 'APP_A__B__X__Y', 'APP_A__C', 'APP_AB']),
            'APP_A__B__*': ({'APP_A__B': same, 'app_a__b__': same, 'APP_A': path, 'APP___a': path,
                             'APP_A__B__X': listed, 'APP_a____b__x': same},
                            ['APP_A__C', 'APP_A__C__X', 'APP_A__BX', 'APP_AB']),
            'APP_A__B_*': ({'APP_A__B_X': listed, 'APP_A__B__X': listed, 'app_a__b_x': same, 'APP_A__B': same,
                            'app_a__b__': same, 'APP_A': path},
                           ['APP_A__C', 'APP_A__BX', 'APP_A___B_X', 'APP_AB']),
        }
        for pattern, (refused, allowed) in shapes.items():
            field = make_field(type='env_list', apply='runtime', restart=['demo.service'], deny=[pattern],
                               hocon_prefix='APP_')
            for name, reason in refused.items():
                with self.subTest(pattern=pattern, name=name):
                    self.assertIn(reason, self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved'))
            with self.subTest(pattern=pattern, allowed=allowed):
                self.assertEqual([e['name'] for e in check(field, [{'name': n, 'value': 'a'} for n in allowed])],
                                 allowed)

    def test_a_wildcard_standing_for_a_separator_matches_as_typed_only(self):
        # A documented limit: a wildcard that may stand for a "__" separator or for a whole part between two
        # separators (APP_A__*__B) matches the spelling as typed only, not the same path in another spelling. Deny
        # lists use X__* for a subtree and wildcards inside one part instead.
        for extra in ({}, {'hocon_prefix': 'APP_'}):
            field = make_field(type='env_list', apply='runtime', restart=['demo.service'], deny=['APP_A__*__B'],
                               **extra)
            for name in ('APP_A__X__B', 'APP_A____B', 'app_a__x__b'):
                with self.subTest(extra=extra, name=name):
                    self.refused(field, [{'name': name, 'value': 'a'}], 'env-reserved')
            with self.subTest(extra=extra, name='APP_A__B'):
                entries = [{'name': 'APP_A__B', 'value': 'a'}]
                self.assertEqual(check(field, entries), entries)

    def test_hocon_prefix_is_optional_and_checked(self):
        plain = engine.validate_manifest(hocon_manifest())['fields'][2]
        self.assertNotIn('hocon_prefix', plain)
        self.assertEqual(engine.validate_manifest(hocon_manifest(hocon_prefix='APP_'))['fields'][2]['hocon_prefix'],
                         'APP_')
        self.assertEqual(make_field(type='env_list', apply='runtime', restart=['demo.service'],
                                    hocon_prefix='MY_APP_')['hocon_prefix'], 'MY_APP_')
        for bad in ('app_', 'APP', 'APP__', '_APP_', 'E', '_', 'MY__APP_', 'APP_ ', 'A' * 32 + '_', '', 1, None):
            with self.subTest(bad=bad), self.assertRaises(engine.Refusal) as caught:
                engine.validate_manifest(hocon_manifest(hocon_prefix=bad))
            self.assertEqual(caught.exception.code, 'manifest-invalid')
            self.assertIn('fields[2].hocon_prefix', str(caught.exception))
        with self.assertRaises(engine.Refusal) as caught:
            make_field(hocon_prefix='APP_')  # env_list only
        self.assertIn('不認得的鍵 hocon_prefix', str(caught.exception))

    def test_canonical_names_follow_hocon(self):
        # The canonical form with prefix APP_ groups names exactly as hocon 0.44.0 groups env overrides with that
        # prefix: every name of up to 7 characters of A, b and _ after APP_.
        by_path, by_form = {}, {}
        for rest in (''.join(chars) for size in range(8) for chars in itertools.product('Ab_', repeat=size)):
            name = 'APP_' + rest
            path, form = hocon_path(name), engine.env_canonical(name, 'APP_')
            by_path.setdefault(path, set()).add(form)
            by_form.setdefault(form, set()).add(path)
        self.assertGreater(len(by_path), 100)
        self.assertEqual({path: forms for path, forms in by_path.items() if len(forms) > 1}, {})
        self.assertEqual({form: paths for form, paths in by_form.items() if len(paths) > 1}, {})
        self.assertEqual(by_path[False], {'APP_'})
        self.assertEqual(engine.env_parts('APP___log____level__', 'APP_'), ('APP_', ('LOG', 'LEVEL')))
        self.assertEqual(engine.env_parts('APP_A___B', 'APP_'), ('APP_', ('A', '_B')))  # "___" is "__" + "_b"
        self.assertEqual(engine.env_parts('app_a', 'APP_'), ('APP_', ('A',)))  # stricter than hocon, never looser
        self.assertEqual(engine.env_parts('APPA', 'APP_'), ('', ('APPA',)))
        self.assertEqual(engine.env_canonical('__db____Host__'), 'DB__HOST')

    def test_decode_reports_values_it_would_refuse(self):
        manifest = engine.validate_manifest(copy.deepcopy(N8N))
        fields = {field['key']: field for field in manifest['fields']}
        self.assertEqual(engine.decode(fields['smtp_port'], None), (465, None))
        self.assertEqual(engine.decode(fields['smtp_port'], ''), (465, None))
        self.assertEqual(engine.decode(fields['smtp_port'], '587'), (587, None))
        self.assertEqual(engine.decode(fields['smtp_port'], 'abc'), ('abc', 'not-a-number'))
        self.assertEqual(engine.decode(fields['smtp_port'], '70000'), (70000, 'invalid-value'))
        self.assertEqual(engine.decode(fields['smtp_ssl'], 'false'), (False, None))
        self.assertEqual(engine.decode(fields['smtp_ssl'], 'yes'), ('yes', 'not-a-boolean'))
        self.assertEqual(engine.decode(fields['timezone'], 'Europe/Berlin'), ('Europe/Berlin', 'not-an-option'))
        self.assertEqual(engine.decode(fields['smtp_host'], 'bad host'), ('bad host', 'invalid-value'))
        self.assertEqual(engine.decode(fields['smtp_host'], 'smtp.x.io '), ('smtp.x.io ', 'invalid-value'))
        # A hand-edited number never fails get: hundreds of digits, full-width digits, more than the page holds.
        for raw in ('9' * 400, '9' * (engine.MAX_NUMBER_TEXT + 1), ''.join(map(chr, (0xff15, 0xff18, 0xff17)))):
            with self.subTest(raw=raw[:20]):
                self.assertEqual(engine.decode(fields['smtp_port'], raw), (raw, 'not-a-number'))
        self.assertEqual(engine.decode(fields['smtp_port'], '9' * 30), ('9' * 30, 'invalid-value'))
        ratio = make_field(type='number', integer=False)
        self.assertEqual(engine.decode(ratio, '1e999'), ('1e999', 'not-a-number'))
        self.assertEqual(engine.decode(ratio, 'nan'), ('nan', 'not-a-number'))
        self.assertEqual(engine.decode(ratio, '1e300'), ('1e300', 'invalid-value'))
        self.assertEqual(engine.decode(ratio, '0.25'), (0.25, None))


class Package:
    """A package checkout (stub, vendored engine, manifest, fake scripts) and its owner's home, with shims."""

    def __init__(self, root, manifest, env_text, *, installed=True):
        self.root = Path(root)
        self.pkg, self.home, self.bin = self.root / 'pkg', self.root / 'home', self.root / 'bin'
        self.manifest = manifest
        app = manifest['app']
        (self.pkg / 'scripts/lib').mkdir(parents=True)
        (self.pkg / 'config').mkdir()
        (self.pkg / 'quadlet').mkdir()
        shutil.copyfile(SOURCE / 'settings-stub.py', self.pkg / 'scripts/settings.py')
        shutil.copyfile(SOURCE / 'woow_app_settings.py', self.pkg / 'scripts/lib/woow_app_settings.py')
        self.write_manifest(manifest)
        for script in ['scripts/install.sh'] + [a['argv'][0] for a in manifest.get('actions', [])]:
            name = Path(script).stem
            (self.pkg / script).write_text(FAKE_SCRIPT.format(name=name), encoding='utf-8')
            os.chmod(self.pkg / script, 0o755)
        (self.pkg / 'quadlet/n8n.container').write_text('[Container]\nImage=docker.io/n8nio/n8n:2.43.6\n')
        (self.pkg / 'README.zh-TW.md').write_text('# n8n\n\n說明 <script>alert(1)</script>\n', encoding='utf-8')
        env_file = self.home / manifest['env_file']
        env_file.parent.mkdir(parents=True, mode=0o700)
        env_file.write_text(env_text, encoding='utf-8')
        os.chmod(env_file, 0o600)
        self.env_file = env_file
        self.quadlet = self.home / '.local/state/woow-quadlet' / manifest.get('quadlet_app', app)
        self.quadlet.mkdir(parents=True)
        if installed:
            (self.quadlet / 'manifest').write_text('abc  /home/x/.config/containers/systemd/n8n.container\n')
        self.state = self.home / '.local/state' / app
        self.bin.mkdir()
        shim = self.bin / 'shim.py'
        shim.write_text(f'#!{sys.executable} -I\n' + SHIM, encoding='utf-8')
        os.chmod(shim, 0o755)
        for tool in ('systemctl', 'systemd-run', 'podman', 'git'):
            os.symlink(shim, self.bin / tool)
        self.shim_state, self.shim_log, self.run_out = self.root / 'shim.json', self.root / 'shim.log', self.root / 'run.out'
        self.set_shim(loaded=list(manifest.get('units', [])))
        self.env = {'HOME': str(self.home), 'PATH': f'{self.bin}:/usr/bin:/bin', 'LANG': 'C.UTF-8',
                    'SHIM_STATE': str(self.shim_state), 'SHIM_LOG': str(self.shim_log), 'SHIM_RUN_OUT': str(self.run_out)}

    def write_manifest(self, manifest):
        self.manifest = manifest
        (self.pkg / 'config/settings.json').write_text(json.dumps(manifest, ensure_ascii=False), encoding='utf-8')

    def set_shim(self, **state):
        self.shim_state.write_text(json.dumps(state), encoding='utf-8')

    def shim(self):
        return json.loads(self.shim_state.read_text(encoding='utf-8'))

    def calls(self, tool=None):
        if not self.shim_log.exists():
            return []
        entries = [json.loads(line) for line in self.shim_log.read_text(encoding='utf-8').splitlines()]
        return [e for e in entries if tool is None or e['tool'] == tool]

    def script_calls(self, name):
        path = self.home / f'{name}-calls'
        return path.read_text(encoding='utf-8').splitlines() if path.exists() else []

    def run(self, *argv, stdin=None, script='scripts/settings.py'):
        result = subprocess.run([sys.executable, '-I', str(self.pkg / script), *argv],
                                input=None if stdin is None else (stdin if isinstance(stdin, str) else json.dumps(stdin)),
                                stdin=subprocess.DEVNULL if stdin is None else None, capture_output=True, text=True,
                                env=self.env, timeout=60, cwd=str(self.root))
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        assert len(lines) == 1, f'expected exactly one JSON line on stdout, got {result.stdout!r} {result.stderr!r}'
        data = json.loads(lines[0])
        assert isinstance(data, dict) and isinstance(data.get('ok'), bool), data
        assert result.returncode == (0 if data['ok'] else data.get('code') == 'usage' and 2 or 1), \
            (result.returncode, data)
        return result.returncode, data

    def status(self):
        return json.loads((self.state / 'settings-apply.json').read_text(encoding='utf-8'))

    def private_files(self):
        """Every file the engine keeps besides the env files; none may ever hold a secret."""
        return {p.name: p.read_bytes() for p in self.state.iterdir() if p.is_file()}


class Commands(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.p = Package(self.temp.name, copy.deepcopy(N8N), N8N_ENV)

    def apply(self, request):
        return self.p.run('apply', stdin=request)

    def assert_no_secret_anywhere(self, secret, stdout=()):
        for name, data in self.p.private_files().items():
            self.assertNotIn(secret.encode(), data, name)
        for entry in self.p.calls():
            self.assertFalse(any(secret in arg for arg in entry['argv']), entry)
        for text in stdout:
            self.assertNotIn(secret, json.dumps(text, ensure_ascii=False))

    def restarts(self):
        """Every systemctl call that restarts or starts something, in order."""
        return [c['argv'] for c in self.p.calls('systemctl') if {'restart', 'try-restart', 'start'} & set(c['argv'])]

    def test_get_describes_fields_values_actions_and_docs_without_secrets(self):
        self.p.set_shim(loaded=N8N_UNITS, secrets={'n8n-smtp-password': {'io.woowtech.app': 'n8n'}})
        with open(self.p.env_file, 'a', encoding='utf-8') as handle:
            # a stale password line nobody reads any more, and a hand-edited value with a line separator: still one
            # stdout line (the helper uses splitlines())
            handle.write(f'N8N_SMTP_PASS={SECRET}\nN8N_SMTP_PORT=587\nN8N_SMTP_SSL=yes\nN8N_SMTP_USER=ops{LS}x\n')
        code, data = self.p.run('get')
        self.assertEqual(code, 0)
        self.assertEqual((data['schema'], data['engine'], data['app'], data['title']), (2, engine.ENGINE_VERSION, 'n8n', 'n8n'))
        self.assertEqual(data['package_version'], '2.43.6')  # no VERSION file: the Image= tag
        self.assertTrue(data['installed'])
        self.assertEqual(data['values']['smtp_password'], {'set': True})
        self.assertNotIn(SECRET, json.dumps(data, ensure_ascii=False))
        self.assertEqual(data['values']['timezone'], 'Asia/Taipei')
        self.assertEqual(data['values']['log_level'], 'info')  # not in the file: the default
        self.assertEqual(data['values']['smtp_port'], 587)
        self.assertEqual(data['values']['env_vars'], [])
        self.assertEqual(data['problems'], {'smtp_ssl': 'not-a-boolean', 'smtp_user': 'invalid-value'})
        self.assertEqual(data['values']['smtp_user'], f'ops{LS}x')
        timezone = data['fields'][0]
        self.assertEqual({k: timezone[k] for k in ('key', 'type', 'apply', 'group', 'required', 'readonly', 'default', 'env')},
                         {'key': 'timezone', 'type': 'select', 'apply': 'install', 'group': 'app', 'required': True,
                          'readonly': False, 'default': 'Asia/Taipei', 'env': 'GENERIC_TIMEZONE'})
        self.assertEqual(len(timezone['options']), 8)
        password = next(f for f in data['fields'] if f['key'] == 'smtp_password')
        self.assertEqual((password['clearable'], password['restart'], 'env' in password), (True, ['n8n.service'], False))
        self.assertNotIn('pattern', next(f for f in data['fields'] if f['key'] == 'smtp_host'))
        self.assertEqual(data['actions'], [{'id': 'clear-redis', 'label': '清除 Redis 快取',
                                            'description': N8N['actions'][0]['description'], 'group': 'app',
                                            'confirm': N8N['actions'][0]['confirm'], 'available': False,
                                            'note': '只在佇列模式（EXECUTIONS_MODE=queue）提供。'}])
        self.assertEqual(data['apply'], {'state': 'idle'})
        self.assertEqual(data['docs'], {'guide': 'README.zh-TW.md', 'homepage': 'https://github.com/WOOWTECH/Woow_podman_n8n'})
        (self.p.pkg / 'VERSION').write_text('\n2.43.6-2\n')
        self.assertEqual(self.p.run('get')[1]['package_version'], '2.43.6-2')
        # get changes nothing, and asks podman about the secret without --showsecret
        self.assertEqual((self.p.calls('systemd-run'), [c['argv'] for c in self.p.calls('podman')]),
                         ([], [['secret', 'inspect', 'n8n-smtp-password']] * 2))
        # A placeholder the package created so that Quadlet's Secret= resolves is not a password someone set.
        self.p.set_shim(loaded=N8N_UNITS, secrets={'n8n-smtp-password': {'io.woowtech.app': 'n8n',
                                                                         'io.woowtech.placeholder': 'true'}})
        self.assertEqual(self.p.run('get')[1]['values']['smtp_password'], {'set': False})

    def test_runtime_apply_writes_the_values_then_try_restarts_the_declared_units_that_exist(self):
        self.p.set_shim(loaded=['n8n.service'])  # regular mode: no worker or webhook processor on this host
        code, data = self.apply({'set': {'log_level': 'debug', 'smtp_host': 'smtp.example.com', 'smtp_password': SECRET,
                                         'smtp_sender': 'n8n <noreply@example.com>', 'smtp_ssl': True, 'smtp_port': 465.0}})
        self.assertEqual(code, 0, data)
        self.assertEqual({k: data[k] for k in ('ok', 'started', 'install', 'restart')},
                         {'ok': True, 'started': True, 'install': False, 'restart': N8N_UNITS})
        self.assertEqual(data['changes'], ['log_level', 'smtp_host', 'smtp_password', 'smtp_sender', 'smtp_ssl', 'smtp_port'])
        text = self.p.env_file.read_text(encoding='utf-8')
        self.assertTrue(text.startswith(N8N_ENV))  # every earlier line kept, in order
        self.assertEqual(text[len(N8N_ENV):].splitlines(), [  # the password is not in the env file
            'N8N_LOG_LEVEL=debug', 'N8N_SMTP_HOST=smtp.example.com', 'N8N_EMAIL_MODE=smtp',
            'N8N_SMTP_SENDER=n8n <noreply@example.com>', 'N8N_SMTP_SSL=true', 'N8N_SMTP_PORT=465'])
        self.assertEqual(stat.S_IMODE(self.p.env_file.stat().st_mode), 0o600)
        create = next(c for c in self.p.calls('podman') if c['argv'][:2] == ['secret', 'create'])
        self.assertEqual((create['argv'], create['stdin']),  # no secret yet: podman 4.9 refuses --replace for it
                         (['secret', 'create', '--label', 'io.woowtech.app=n8n', 'n8n-smtp-password', '-'],
                          SECRET))
        run = next(c for c in self.p.calls('systemd-run'))
        self.assertEqual(run['argv'][:8], ['--user', '--quiet', '--collect', '--unit=n8n-settings-apply.service',
                                           '--property=RuntimeMaxSec=1800',
                                           f'--description=Apply n8n settings ({data["id"]})', '--', sys.executable])
        self.assertEqual(run['argv'][8:], ['-I', str((self.p.pkg / 'scripts/lib/woow_app_settings.py').resolve()), 'run'])
        self.assertEqual(self.restarts(), [['--user', 'try-restart', 'n8n.service']])
        status = self.p.status()
        self.assertEqual({k: status[k] for k in ('id', 'kind', 'state', 'changes', 'install', 'restart')},
                         {'id': data['id'], 'kind': 'settings', 'state': 'succeeded', 'changes': data['changes'],
                          'install': False, 'restart': N8N_UNITS})
        self.assertFalse((self.p.state / 'settings-request.json').exists())
        log = (self.p.state / 'settings-apply.log').read_text(encoding='utf-8')
        self.assertIn('skipped n8n-worker.service: not installed on this host', log)
        self.assertEqual(stat.S_IMODE((self.p.state / 'settings-apply.log').stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.p.state.stat().st_mode), 0o700)
        self.assert_no_secret_anywhere(SECRET, [data])
        got = self.p.run('get')[1]
        self.assertEqual(got['values']['smtp_password'], {'set': True})
        self.assertEqual(got['apply']['state'], 'succeeded')
        # The same values again: nothing to do. A blank password keeps the stored one.
        code, data = self.apply({'set': {'log_level': 'debug', 'smtp_password': '', 'smtp_port': 465}})
        self.assertEqual((code, data['code']), (1, 'no-change'))
        # Clearing the host removes the companion key as well. Clearing the password never removes its podman secret
        # (n8n's Secret= line must resolve): a random placeholder replaces it.
        code, data = self.apply({'set': {'smtp_host': ''}, 'clear': ['smtp_password']})
        self.assertEqual(data['changes'], ['smtp_host', 'smtp_password'])
        text = self.p.env_file.read_text(encoding='utf-8')
        self.assertIn('\nN8N_SMTP_HOST=\n', text)
        self.assertNotIn('N8N_EMAIL_MODE', text)
        placeholder = [c for c in self.p.calls('podman') if c['argv'][:2] == ['secret', 'create']][-1]
        self.assertEqual(placeholder['argv'], ['secret', 'create', '--replace', '--label', 'io.woowtech.app=n8n', '--label',
                                               'io.woowtech.placeholder=true', 'n8n-smtp-password', '-'])
        self.assertGreaterEqual(len(placeholder['stdin']), 32)
        self.assertNotEqual(placeholder['stdin'], SECRET)
        self.assertNotIn(['secret', 'rm', 'n8n-smtp-password'], [c['argv'] for c in self.p.calls('podman')])
        self.assertEqual(self.p.run('get')[1]['values']['smtp_password'], {'set': False})
        self.assertEqual(self.apply({'clear': ['smtp_password']})[1]['code'], 'no-change')  # nothing left to clear

    def test_runtime_changes_never_start_an_app_the_owner_stopped(self):
        self.p.set_shim(loaded=N8N_UNITS, inactive=N8N_UNITS)  # n8n is stopped
        code, data = self.apply({'set': {'log_level': 'debug'}})
        self.assertEqual((code, data['restart']), (0, N8N_UNITS))
        self.assertEqual(self.restarts(), [])  # no try-restart, no restart, no start
        self.assertEqual(self.p.status()['state'], 'succeeded')
        self.assertIn('N8N_LOG_LEVEL=debug', self.p.env_file.read_text(encoding='utf-8'))  # read at the next start
        log = (self.p.state / 'settings-apply.log').read_text(encoding='utf-8')
        self.assertIn('skipped n8n.service: not running; it reads the new settings when it is started', log)
        # Only what runs is restarted, with try-restart; install fields run the installer first, then that.
        self.p.set_shim(loaded=N8N_UNITS, inactive=['n8n-worker.service'])
        code, data = self.apply({'set': {'timezone': 'UTC', 'log_level': 'warn'}})
        self.assertEqual((code, data['install'], data['restart']), (0, True, N8N_UNITS))
        self.assertEqual(self.restarts(), [['--user', 'try-restart', 'n8n.service', 'n8n-webhook.service']])
        order = [c['tool'] for c in self.p.calls() if c['tool'] == 'install' or 'try-restart' in c['argv']]
        self.assertEqual(order, ['install', 'systemctl'])

    def test_install_fields_run_the_installer_after_the_env_file_is_written(self):
        code, data = self.apply({'set': {'timezone': 'Asia/Tokyo'}})
        self.assertEqual((code, data['install'], data['restart']), (0, True, []))
        text = self.p.env_file.read_text(encoding='utf-8')
        self.assertIn('\nGENERIC_TIMEZONE=Asia/Tokyo\nTZ=Asia/Tokyo\n', text)
        self.assertEqual(self.p.script_calls('install'), [f'|{self.p.pkg.resolve()}|timezone'])
        self.assertEqual(self.restarts(), [])  # the installer restarts what it changed
        self.assertEqual(self.p.status()['state'], 'succeeded')
        # install + runtime in one apply: the installer first, then a try-restart of the runtime units only
        code, data = self.apply({'set': {'timezone': 'UTC', 'log_level': 'warn'}})
        self.assertEqual((data['install'], data['restart']), (True, N8N_UNITS))
        self.assertEqual(len(self.p.script_calls('install')), 2)
        self.assertEqual(self.restarts(), [['--user', 'try-restart', *N8N_UNITS]])
        # pass_set: --set KEY=VALUE of the changed install fields
        manifest = copy.deepcopy(N8N)
        manifest['install']['pass_set'] = True
        self.p.write_manifest(manifest)
        self.apply({'set': {'timezone': 'Europe/London'}})
        self.assertEqual(self.p.script_calls('install')[-1].split('|')[0],
                         '--set GENERIC_TIMEZONE=Europe/London --set TZ=Europe/London')

    def test_a_failed_run_is_reported_with_its_log_and_runs_again_with_an_empty_request(self):
        (self.p.home / 'install-exit').write_text('3')
        code, data = self.apply({'set': {'timezone': 'Asia/Tokyo'}})
        self.assertEqual(code, 0)  # started; the run itself failed
        status = self.p.status()
        self.assertEqual({k: status[k] for k in ('state', 'code', 'exit_code')},
                         {'state': 'failed', 'code': 'install-failed', 'exit_code': 3})
        self.assertIn('install: rendering units <b>', status['log_tail'])
        self.assertIn('結束碼 3', status['error'])
        # the rollback put TZ back and ran the installer again, which failed too: the new value stays, 重新套用 works
        self.assertEqual((status['rolled_back'], status['kept']), (False, []))
        self.assertIn('沒有改回套用前的設定', status['error'])
        self.assertEqual(len(self.p.script_calls('install')), 2)
        self.assertIn('TZ=Asia/Tokyo\n', self.p.env_file.read_text(encoding='utf-8'))  # the new value again
        self.assertIn('kept the new values', (self.p.state / 'settings-apply.log').read_text(encoding='utf-8'))
        got = self.p.run('get')[1]['apply']
        self.assertEqual((got['state'], got['code'], got['rolled_back']), ('failed', 'install-failed', False))
        (self.p.home / 'install-exit').unlink()
        code, data = self.apply({})
        self.assertEqual((code, data['again'], data['changes'], data['install']), (0, True, ['timezone'], True))
        self.assertEqual(self.p.status()['state'], 'succeeded')
        self.assertTrue(self.p.status()['again'])
        self.assertEqual(len(self.p.script_calls('install')), 3)
        code, data = self.apply({})  # nothing failed any more
        self.assertEqual((code, data['code']), (1, 'no-change'))
        # a unit that fails after its try-restart (systemctl itself succeeded), and a try-restart that fails
        self.p.set_shim(loaded=N8N_UNITS, fail_on_restart=['n8n.service'])
        self.apply({'set': {'log_level': 'error'}})
        status = self.p.status()
        self.assertEqual((status['state'], status['code']), ('failed', 'restart-failed'))
        self.assertIn('n8n.service', status['error'])
        # the rollback started the unit again with the earlier value; it failed again: the new value stays
        self.assertEqual(status['rolled_back'], False)
        self.assertIn('n8n.service 仍無法啟動', status['error'])
        self.assertIn('N8N_LOG_LEVEL=error\n', self.p.env_file.read_text(encoding='utf-8'))
        self.p.set_shim(loaded=N8N_UNITS, restart_exit=1)
        self.apply({'set': {'log_level': 'warn'}})
        self.assertEqual((self.p.status()['state'], self.p.status()['code']), ('failed', 'restart-failed'))
        self.assertEqual(self.p.status()['rolled_back'], False)

    def test_a_failed_restart_puts_the_key_back_and_starts_the_unit_again(self):
        # try-restart left n8n.service failed; try-restart alone would skip a failed unit, so the rollback restarts it
        self.p.set_shim(loaded=N8N_UNITS, fail_on_restart_once=['n8n.service'])
        code, data = self.apply({'set': {'log_level': 'debug'}})
        self.assertEqual((code, data['restart']), (0, N8N_UNITS))
        status = self.p.status()
        self.assertEqual({k: status[k] for k in ('state', 'code', 'rolled_back', 'kept')},
                         {'state': 'failed', 'code': 'restart-failed', 'rolled_back': True, 'kept': []})
        self.assertIn('已回退', status['error'])
        self.assertNotIn('N8N_LOG_LEVEL=', self.p.env_file.read_text(encoding='utf-8'))
        systemctl = [c['argv'] for c in self.p.calls('systemctl') if 'show' not in c['argv']]
        # the others got the new value from the failed try-restart: try-restarted again with the earlier one
        self.assertEqual(systemctl, [['--user', 'try-restart', *N8N_UNITS], ['--user', 'reset-failed', 'n8n.service'],
                                     ['--user', 'restart', 'n8n.service'],
                                     ['--user', 'try-restart', 'n8n-worker.service', 'n8n-webhook.service']])
        self.assertEqual(self.p.shim()['failed'], [])
        self.assertEqual(self.p.script_calls('install'), [])
        code, data = self.apply({})
        self.assertEqual((code, data['code']), (1, 'no-change'))

    def test_a_unit_that_crashes_after_its_restart_is_rolled_back(self):
        # systemctl try-restart succeeds (a Quadlet service is active once its container starts), then n8n exits on the
        # new value and Restart= keeps starting it: the watch sees auto-restart and a growing NRestarts
        self.p.set_shim(loaded=N8N_UNITS, crash_after_restart_once=['n8n.service'],
                        props={'n8n.service': {'ActiveState': 'active', 'SubState': 'running', 'NRestarts': '0'}})
        code, data = self.apply({'set': {'log_level': 'debug'}})
        self.assertEqual((code, data['restart']), (0, N8N_UNITS))
        status = self.p.status()
        self.assertEqual({k: status[k] for k in ('state', 'code', 'rolled_back', 'kept')},
                         {'state': 'failed', 'code': 'restart-failed', 'rolled_back': True, 'kept': []})
        self.assertIn('n8n.service 重新啟動後隨即停止或不斷重新啟動', status['error'])
        self.assertIn('已回退', status['error'])
        self.assertNotIn('N8N_LOG_LEVEL=', self.p.env_file.read_text(encoding='utf-8'))
        systemctl = [c['argv'] for c in self.p.calls('systemctl') if 'show' not in c['argv']]
        # in auto-restart it still counts as running for try-restart: the rollback restarts it itself
        self.assertEqual(systemctl, [['--user', 'try-restart', *N8N_UNITS], ['--user', 'reset-failed', 'n8n.service'],
                                     ['--user', 'restart', 'n8n.service'],
                                     ['--user', 'try-restart', 'n8n-worker.service', 'n8n-webhook.service']])
        log = (self.p.state / 'settings-apply.log').read_text(encoding='utf-8')
        self.assertIn('watching n8n.service for 15s', log)
        self.assertIn('n8n.service did not stay up: ActiveState=activating SubState=auto-restart NRestarts=0->1', log)
        self.assertIn('cannot watch n8n-worker.service: systemd does not report its restarts', log)
        self.assertIn('rolled back', log)
        code, data = self.apply({})
        self.assertEqual((code, data['code']), (1, 'no-change'))

    def test_pending_restart_leaves_out_units_the_host_does_not_have_and_oneshot_jobs(self):
        (self.p.quadlet / 'manifest').write_text(
            'abc  /home/x/.config/containers/systemd/n8n.container\n'
            'abc  /home/x/.config/containers/systemd/n8n-new.container\n'
            'abc  /home/x/.config/containers/systemd/n8n-data.volume\n'
            'abc  /home/x/.config/containers/systemd/n8n-stack.pod\n'
            'abc  /home/x/.config/containers/systemd/n8n-tools.build\n'
            'abc  /home/x/.config/systemd/user/n8n-backup.service\n'
            'abc  /home/x/.config/n8n/n8n-task-runners.json\n')
        (self.p.quadlet / 'pending-restart').write_text(
            'n8n.service\nn8n-worker-runners.service\nn8n-backup.service\nn8n-new.service\nn8n-data-volume.service\n'
            'n8n-valkey.service\nn8n-provision.service\nn8n-health.service\nn8n-stack-pod.service\n'
            'n8n-tools-build.service\nbad/name\nn8n.service\n')
        self.p.set_shim(loaded=N8N_UNITS, props={
            'n8n.service': {'Type': 'notify', 'LoadState': 'loaded', 'RemainAfterExit': 'no'},
            'n8n-worker-runners.service': {'Type': 'simple', 'LoadState': 'not-found'},  # not on this host
            # its timer runs it: a job that does not stay active, it reads its changed unit file at its next run
            'n8n-backup.service': {'Type': 'oneshot', 'LoadState': 'loaded', 'RemainAfterExit': 'no'},
            'n8n-new.service': {'Type': 'simple', 'LoadState': 'not-found'},  # installed, before a daemon-reload
            # Quadlet's -volume service stays active after it ran (RemainAfterExit=yes): quadlet-lib restarts it
            'n8n-data-volume.service': {'Type': 'oneshot', 'LoadState': 'loaded', 'RemainAfterExit': 'yes'},
            # a provisioning oneshot that stays active (like hermes-provision.service)
            'n8n-provision.service': {'Type': 'oneshot', 'LoadState': 'loaded', 'RemainAfterExit': 'yes'},
            # a oneshot whose RemainAfterExit systemd did not report: not known to need nothing, listed
            'n8n-health.service': {'Type': 'oneshot', 'LoadState': 'loaded'},
            # made by an installed .pod / .build file, before a daemon-reload
            'n8n-stack-pod.service': {'Type': '', 'LoadState': 'not-found'},
            'n8n-tools-build.service': {'Type': '', 'LoadState': 'not-found'}})
        # n8n-valkey.service: systemd answers nothing usable about it, so it stays listed
        code, data = self.p.run('get')
        self.assertEqual(code, 0)
        self.assertEqual(data['pending_restart'], ['n8n-data-volume.service', 'n8n-health.service', 'n8n-new.service',
                                                   'n8n-provision.service', 'n8n-stack-pod.service',
                                                   'n8n-tools-build.service', 'n8n-valkey.service', 'n8n.service'])
        (self.p.quadlet / 'pending-restart').write_text('n8n-worker-runners.service n8n-backup.service\n')
        self.assertNotIn('pending_restart', self.p.run('get')[1])
        # a timer's oneshot job alone is left out; a oneshot that stays active alone is listed
        (self.p.quadlet / 'pending-restart').write_text('n8n-backup.service\n')
        self.assertNotIn('pending_restart', self.p.run('get')[1])
        (self.p.quadlet / 'pending-restart').write_text('n8n-data-volume.service\n')
        self.assertEqual(self.p.run('get')[1]['pending_restart'], ['n8n-data-volume.service'])
        # get only reads the list: the file quadlet-lib restarts from is left as it is
        self.assertEqual((self.p.quadlet / 'pending-restart').read_text(), 'n8n-data-volume.service\n')
        # no readable manifest: a unit systemd does not know is left out only when no installed file makes it
        (self.p.quadlet / 'pending-restart').write_text('n8n-worker-runners.service n8n.service\n')
        (self.p.quadlet / 'manifest').write_text('')
        self.assertEqual(self.p.run('get')[1]['pending_restart'], ['n8n.service'])
        # systemctl fails: every unit is listed, as before 2.0.8
        self.p.set_shim(loaded=N8N_UNITS, show_exit=1)
        (self.p.quadlet / 'pending-restart').write_text('n8n-worker-runners.service n8n-backup.service n8n.service\n')
        self.assertEqual(self.p.run('get')[1]['pending_restart'],
                         ['n8n-backup.service', 'n8n-worker-runners.service', 'n8n.service'])

    def test_a_failed_rollback_after_a_password_change_does_not_say_the_password_went_back(self):
        # only the podman secret changed; n8n.service fails after the restart and again after the rollback's restart
        self.p.set_shim(loaded=N8N_UNITS, secrets={'n8n-smtp-password': {'io.woowtech.app': 'n8n'}},
                        fail_on_restart=['n8n.service'])
        code, data = self.apply({'set': {'smtp_password': SECRET}})
        self.assertEqual(code, 0)
        status = self.p.status()
        self.assertEqual({k: status[k] for k in ('state', 'code', 'rolled_back', 'kept')},
                         {'state': 'failed', 'code': 'restart-failed', 'rolled_back': False, 'kept': ['smtp_password']})
        self.assertIn('改回套用前的設定（密碼除外）後，n8n.service 仍無法啟動。', status['error'])
        self.assertIn('密碼不會改回：「SMTP 密碼」維持這次的變更。', status['error'])
        log = (self.p.state / 'settings-apply.log').read_text(encoding='utf-8')
        self.assertIn("restart n8n.service (stopped or failed after this run's restart)", log)
        self.assertNotIn('stopped by the failed restart', log)
        self.assert_no_secret_anywhere(SECRET, [data])

    def test_a_failed_install_puts_the_changed_keys_back_and_runs_the_installer_again(self):
        (self.p.home / 'install-exit-once').write_text('1')
        code, data = self.apply({'set': {'timezone': 'Asia/Tokyo', 'log_level': 'debug'}})
        self.assertEqual(code, 0)
        status = self.p.status()
        self.assertEqual({k: status[k] for k in ('state', 'code', 'rolled_back', 'kept')},
                         {'state': 'failed', 'code': 'install-failed', 'rolled_back': True, 'kept': []})
        self.assertIn('已自動改回套用前的設定', status['error'])
        text = self.p.env_file.read_text(encoding='utf-8')
        self.assertIn('TZ=Asia/Taipei\n', text)
        self.assertNotIn('N8N_LOG_LEVEL=', text)  # it was not set before: removed again
        calls = self.p.script_calls('install')
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[-1].split('|')[2], 'timezone,log_level')
        log = (self.p.state / 'settings-apply.log').read_text(encoding='utf-8')
        self.assertIn('rolled back', log)
        self.assertFalse([name for name in os.listdir(self.p.state) if name.startswith(('rollback-', 'settings-rollback'))])
        code, data = self.apply({})  # nothing to run again: the values are the earlier ones
        self.assertEqual((code, data['code']), (1, 'no-change'))
        self.assertIn('已改回套用前的設定', data['error'])

    def test_a_rollback_puts_back_only_the_changed_keys_and_never_a_secret(self):
        self.p.set_shim(loaded=N8N_UNITS, secrets={'n8n-smtp-password': {'io.woowtech.app': 'n8n'}})
        (self.p.home / 'install-exit-once').write_text('1')
        with open(self.p.env_file, 'a', encoding='utf-8') as handle:
            handle.write('N8N_EDITOR_BASE_URL=http://old\n')
        code, data = self.apply({'set': {'timezone': 'UTC', 'smtp_password': SECRET}})
        self.assertEqual(code, 0)
        status = self.p.status()
        self.assertEqual((status['rolled_back'], status['kept']), (True, ['smtp_password']))
        self.assertIn('密碼不會改回：「SMTP 密碼」維持這次的變更。', status['error'])
        create = [c for c in self.p.calls('podman') if c['argv'][:2] == ['secret', 'create']]
        self.assertEqual(len(create), 1)  # replaced once, never "restored"
        self.assertEqual(create[0]['argv'][:3], ['secret', 'create', '--replace'])
        text = self.p.env_file.read_text(encoding='utf-8')
        self.assertIn('TZ=Asia/Taipei\n', text)
        self.assertIn('N8N_EDITOR_BASE_URL=http://old\n', text)  # a key the run did not change stays as it is
        self.assert_no_secret_anywhere(SECRET, [data])

    def test_podman_49_gets_replace_only_for_a_secret_that_exists(self):
        self.p.set_shim(loaded=N8N_UNITS)
        code, data = self.apply({'set': {'smtp_password': 'first'}})  # no secret yet
        self.assertEqual(code, 0, data)
        code, data = self.apply({'set': {'smtp_password': 'second'}})  # it exists now
        self.assertEqual(code, 0, data)
        creates = [c['argv'] for c in self.p.calls('podman') if c['argv'][:2] == ['secret', 'create']]
        self.assertEqual([('--replace' in argv) for argv in creates], [False, True])
        # created by someone else between inspect and create: one retry with --replace
        self.p.set_shim(loaded=N8N_UNITS, appear_before_create=True)
        code, data = self.apply({'set': {'smtp_password': 'third'}})
        self.assertEqual(code, 0, data)
        creates = [c['argv'] for c in self.p.calls('podman') if c['argv'][:2] == ['secret', 'create']]
        self.assertEqual([('--replace' in argv) for argv in creates[2:]], [False, True])

    def test_a_run_that_could_not_start_keeps_the_values_and_runs_again(self):
        self.p.set_shim(loaded=N8N_UNITS, systemd_run='fail')
        code, data = self.apply({'set': {'log_level': 'debug'}})
        self.assertEqual((code, data['code']), (1, 'start-failed'))
        self.assertIn('新的值已保存', data['error'])
        self.assertIn('N8N_LOG_LEVEL=debug', self.p.env_file.read_text(encoding='utf-8'))
        status = self.p.status()
        self.assertEqual((status['state'], status['code']), ('failed', 'start-failed'))
        self.assertIn('already exists', status['error'])
        self.assertFalse((self.p.state / 'settings-request.json').exists())
        self.p.set_shim(loaded=N8N_UNITS)
        code, data = self.apply({})
        self.assertEqual((code, data['restart']), (0, N8N_UNITS))
        self.assertEqual(self.p.status()['state'], 'succeeded')

    def test_an_interrupted_run_is_reported_and_runs_again(self):
        self.p.set_shim(loaded=N8N_UNITS, systemd_run='record')
        code, data = self.apply({'set': {'log_level': 'debug'}})
        self.assertEqual(self.p.status()['state'], 'queued')
        self.p.set_shim(loaded=N8N_UNITS, systemd_run='record', active=['n8n-settings-apply.service'])
        self.assertEqual(self.p.run('get')[1]['apply']['state'], 'queued')
        self.assertEqual(self.apply({'set': {'log_level': 'info'}})[1]['code'], 'busy')
        self.p.set_shim(loaded=N8N_UNITS)  # the unit is gone (the host rebooted)
        self.assertEqual(self.p.run('get')[1]['apply']['state'], 'interrupted')
        code, data = self.apply({})
        self.assertEqual((code, data['again']), (0, True))
        self.assertEqual(self.p.status()['state'], 'succeeded')
        # run without a queued request does nothing
        code, data = self.p.run('run')
        self.assertEqual((code, data['code']), (1, 'no-request'))

    def test_unit_state_fail_closed_before_writes_and_preserves_running_status(self):
        self.p.state.mkdir(parents=True, exist_ok=True)
        request_path = self.p.state / 'settings-request.json'
        status_path = self.p.state / 'settings-apply.json'
        request_path.write_text('{"original":"request"}\n')
        status_path.write_text('{"state":"running","id":"old-run"}\n')
        env_before = self.p.env_file.read_bytes()
        request_before, status_before = request_path.read_bytes(), status_path.read_bytes()
        cases = [
            ({'show_exit': 1}, 'systemd-unavailable'),
            ({'show_exit': 124}, 'systemd-unavailable'),
            ({'show_exit': 127}, 'systemd-unavailable'),
            ({'show_output': ''}, 'systemd-unavailable'),
            ({'show_output': 'LoadState=loaded\n'}, 'systemd-unavailable'),
            ({'show_output': 'x' * 1025}, 'systemd-unavailable'),
            ({'show_output': 'LoadState=loaded\nActiveState=inactive\nActiveState=active\n'}, 'systemd-unavailable'),
            ({'show_output': 'LoadState=masked\nActiveState=inactive\n'}, 'systemd-unavailable'),
            ({'show_output': 'LoadState=loaded\nActiveState=unknown\n'}, 'systemd-unavailable'),
            *[({'show_output': f'LoadState=loaded\nActiveState={state}\n'}, 'busy')
              for state in ('active', 'reloading', 'activating', 'deactivating', 'refreshing')],
        ]
        for state, expected in cases:
            with self.subTest(state=state):
                self.p.set_shim(loaded=N8N_UNITS, **state)
                rc, answer = self.apply({'set': {'timezone': 'UTC', 'smtp_password': 'synthetic-password'}})
                self.assertEqual((rc, answer['code']), (1, expected))
                self.assertEqual(self.p.env_file.read_bytes(), env_before)
                self.assertEqual(request_path.read_bytes(), request_before)
                self.assertEqual(status_path.read_bytes(), status_before)
                self.assertFalse(any(c['argv'][:2] == ['secret', 'create'] for c in self.p.calls('podman')))
                self.assertEqual(self.p.calls('systemd-run'), [])
                self.assertEqual(self.p.run('get')[1]['apply']['state'], 'running')
        for output in ('LoadState=not-found\nActiveState=inactive\n',
                       'LoadState=loaded\nActiveState=inactive\n',
                       'LoadState=loaded\nActiveState=failed\n'):
            with self.subTest(output=output):
                self.p.set_shim(loaded=N8N_UNITS, show_output=output, systemd_run='record')
                self.assertEqual(self.p.run('get')[1]['apply']['state'], 'interrupted')

    def test_unavailable_manager_cannot_start_action_or_replay(self):
        manifest = copy.deepcopy(N8N)
        manifest['actions'][0].pop('available_when', None)
        self.p.write_manifest(manifest)
        self.p.state.mkdir(parents=True, exist_ok=True)
        request_path = self.p.state / 'settings-request.json'
        status_path = self.p.state / 'settings-apply.json'
        request_path.write_text('{"original":"request"}\n')
        status_path.write_text(json.dumps({'state': 'failed', 'id': 'old-run', 'kind': 'settings',
                                           'changes': ['timezone'], 'install': True, 'restart': []}))
        before = (self.p.env_file.read_bytes(), request_path.read_bytes(), status_path.read_bytes())
        self.p.set_shim(loaded=N8N_UNITS, show_exit=1)
        for args, request in ((('apply',), {'id': 'old-run'}),
                              (('action', 'clear-redis'), {'confirm': True})):
            with self.subTest(args=args):
                rc, answer = self.p.run(*args, stdin=request)
                self.assertEqual((rc, answer['code']), (1, 'systemd-unavailable'))
                self.assertEqual((self.p.env_file.read_bytes(), request_path.read_bytes(), status_path.read_bytes()), before)
                self.assertFalse(self.p.calls('systemd-run'))

    def test_refusals_are_one_json_line_with_exit_1(self):
        cases = [
            ('not json', 'input'), ('[]', 'input'), ('', 'input'), ('{"set": {}, "other": 1}', 'input'),
            ('{"set": []}', 'input'), ('x' * (64 * 1024 + 1), 'input'), ('{"a": 1, "a": 2}', 'input'),
            ({'set': {'nope': 1}}, 'unknown-field'), ({'clear': ['nope']}, 'unknown-field'),
            ({'set': {'log_level': 'trace'}}, 'not-an-option'), ({'set': {'smtp_port': '25'}}, 'type'),
            ({'set': {'smtp_user': 'a b'}}, 'unsafe-chars'), ({'set': {'smtp_user': 'a$(id)'}}, 'unsafe-chars'),
            ({'set': {'smtp_sender': 'x\nN8N_PORT=1'}}, 'control-chars'), ({'set': {'smtp_host': 'a..b c'}}, 'unsafe-chars'),
            ({'set': {'smtp_password': 'x'}, 'clear': ['smtp_password']}, 'input'),
            ({'clear': ['smtp_user']}, 'not-clearable'), ({'clear': ['smtp_password']}, 'no-change'),
            ({'set': {'timezone': ''}}, 'required'), ({'confirm': 'timezone'}, 'input'),
            ({'set': {'env_vars': [{'name': 'HOST_PORT', 'value': '1'}]}}, 'env-reserved'),
            ({'set': {'env_vars': [{'name': 'N8N_HOST', 'value': 'x'}]}}, 'env-reserved'),
            ({'set': {'env_vars': [{'name': 'N8N_SMTP_PASS', 'value': 'x'}]}}, 'env-reserved'),
            ({'set': {'env_vars': [{'name': 'host_port', 'value': '1'}]}}, 'env-reserved'),
            ({'set': {'env_vars': [{'name': 'N8N_HOST__', 'value': 'x'}]}}, 'env-reserved'),
            ({'set': {'env_vars': [{'name': 'n8n_smtp_pass', 'value': 'x'}]}}, 'env-reserved'),
            ({'set': {'env_vars': [{'name': 'N8N-HOST', 'value': 'x'}]}}, 'env-name'),
        ]
        before = self.p.env_file.read_bytes()
        for request, expected in cases:
            with self.subTest(request=str(request)[:60]):
                code, data = self.p.run('apply', stdin=request)
                self.assertEqual((code, data['ok'], data['code']), (1, False, expected), data)
                self.assertIsInstance(data['error'], str)
        self.assertEqual(self.p.env_file.read_bytes(), before)
        self.assertEqual(self.p.calls('systemd-run'), [])
        code, data = self.p.run()
        self.assertEqual((code, data['code']), (2, 'usage'))
        self.assertEqual(self.p.run('doc', 'readme')[1]['code'], 'usage')
        self.assertEqual(self.p.run('get', 'extra')[1]['code'], 'usage')

    def test_first_only_locks_on_damaged_install_evidence(self):
        manifest = copy.deepcopy(N8N)
        manifest['fields'].append({'key': 'owner_email', 'label': '管理員 Email', 'type': 'email',
                                   'apply': 'first', 'env': 'N8N_FIRST_OWNER_EMAIL'})
        self.p.write_manifest(manifest)
        marker = self.p.quadlet / 'manifest'
        pointer = self.p.env_file.parent / 'package-dir'
        initial = self.p.env_file.read_bytes()
        for kind in ('empty', 'directory', 'symlink', 'pointer'):
            with self.subTest(kind=kind):
                marker.unlink(missing_ok=True)
                if kind == 'empty':
                    marker.touch()
                elif kind == 'directory':
                    marker.mkdir()
                elif kind == 'symlink':
                    marker.symlink_to('missing')
                else:
                    pointer.write_text('/previous/installation\\n')
                code, data = self.p.run('get')
                self.assertEqual(code, 0, data)
                self.assertTrue(next(f for f in data['fields'] if f['key'] == 'owner_email')['readonly'])
                code, data = self.apply({'set': {'owner_email': 'ops@example.com'}})
                self.assertEqual((code, data['code']), (1, 'first-only'))
                self.assertEqual(self.p.env_file.read_bytes(), initial)
                if kind == 'directory':
                    marker.rmdir()
        pointer.unlink()
        self.assertFalse(next(f for f in self.p.run('get')[1]['fields'] if f['key'] == 'owner_email')['readonly'])

    def test_confirm_change_and_first_install_values(self):
        manifest = copy.deepcopy(N8N)
        manifest['fields'][0]['confirm_change'] = '會影響排程觸發的時間。'
        manifest['fields'].append({'key': 'owner_email', 'label': '管理員 Email', 'type': 'email', 'apply': 'first',
                                   'env': 'N8N_FIRST_OWNER_EMAIL'})
        self.p.write_manifest(manifest)
        code, data = self.apply({'set': {'timezone': 'UTC'}})
        self.assertEqual((code, data['code'], data['field']), (1, 'confirm-required', 'timezone'))
        self.assertIn('會影響排程觸發的時間。', data['error'])
        self.assertNotIn('TZ=UTC', self.p.env_file.read_text(encoding='utf-8'))
        self.assertEqual(self.apply({'set': {'timezone': 'Asia/Taipei'}})[1]['code'], 'no-change')  # unchanged: no question
        code, data = self.apply({'set': {'timezone': 'UTC'}, 'confirm': ['timezone']})
        self.assertEqual(code, 0, data)
        got = self.p.run('get')[1]
        owner = next(f for f in got['fields'] if f['key'] == 'owner_email')
        self.assertTrue(owner['readonly'])
        code, data = self.apply({'set': {'owner_email': 'ops@example.com'}})
        self.assertEqual((code, data['code'], data['field']), (1, 'first-only', 'owner_email'))
        (self.p.quadlet / 'manifest').unlink()  # not installed yet: the value is stored for the first install
        self.assertFalse(next(f for f in self.p.run('get')[1]['fields'] if f['key'] == 'owner_email')['readonly'])
        code, data = self.apply({'set': {'owner_email': 'ops@example.com'}})
        self.assertEqual((code, data['started'], data['changes']), (0, False, ['owner_email']))
        self.assertIn('\nN8N_FIRST_OWNER_EMAIL=ops@example.com\n', self.p.env_file.read_text(encoding='utf-8'))
        self.assertEqual(self.p.status()['state'], 'succeeded')

    def test_busy_while_the_package_installer_holds_its_lock(self):
        lock = self.p.quadlet / 'lock.d'
        lock.mkdir()
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        start = Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19]
        (lock / 'owner').write_text(f'{boot}|{os.getpid()}|{start}\napp=n8n\n')
        code, data = self.apply({'set': {'log_level': 'debug'}})
        self.assertEqual((code, data['code']), (1, 'busy'))
        self.assertIn('安裝或升級', data['error'])
        (lock / 'owner').write_text(f'{boot}|{os.getpid()}|1\n')  # a recycled pid: the lock is stale
        self.assertEqual(self.apply({'set': {'log_level': 'debug'}})[0], 0)

    def test_env_lists_are_a_managed_block_at_the_end_of_the_env_file(self):
        entries = [{'name': 'N8N_DEFAULT_LOCALE', 'value': 'zh-TW'}, {'name': 'NODE_FUNCTION_ALLOW_BUILTIN', 'value': 'crypto'}]
        code, data = self.apply({'set': {'env_vars': entries}})
        self.assertEqual((code, data['changes'], data['restart']), (0, ['env_vars'], N8N_UNITS))
        text = self.p.env_file.read_text(encoding='utf-8')
        self.assertTrue(text.startswith(N8N_ENV))
        self.assertEqual(text[len(N8N_ENV):].splitlines(), [engine.BLOCK_BEGIN + 'env_vars', engine.BLOCK_NOTE,
                                                            'N8N_DEFAULT_LOCALE=zh-TW', 'NODE_FUNCTION_ALLOW_BUILTIN=crypto',
                                                            engine.BLOCK_END + 'env_vars'])
        self.assertEqual(self.p.run('get')[1]['values']['env_vars'], entries)
        self.apply({'set': {'log_level': 'debug'}})  # a new key goes before the block
        self.assertTrue(self.p.env_file.read_text(encoding='utf-8').endswith(
            'N8N_LOG_LEVEL=debug\n' + engine.BLOCK_BEGIN + 'env_vars\n' + engine.BLOCK_NOTE +
            '\nN8N_DEFAULT_LOCALE=zh-TW\nNODE_FUNCTION_ALLOW_BUILTIN=crypto\n' + engine.BLOCK_END + 'env_vars\n'))
        code, data = self.apply({'set': {'env_vars': []}})
        self.assertNotIn('woow-app-settings', self.p.env_file.read_text(encoding='utf-8'))

    def test_actions(self):
        code, data = self.p.run('action', 'clear-redis', stdin={'confirm': True})
        self.assertEqual((code, data['code']), (1, 'unavailable'))
        self.assertIn('佇列模式', data['error'])
        text = self.p.env_file.read_text(encoding='utf-8').replace('EXECUTIONS_MODE=regular', 'EXECUTIONS_MODE=queue')
        self.p.env_file.write_text(text, encoding='utf-8')
        self.assertTrue(self.p.run('get')[1]['actions'][0]['available'])
        for request in ({}, {'confirm': False}, {'confirm': 'yes'}):
            code, data = self.p.run('action', 'clear-redis', stdin=request)
            self.assertEqual((code, data['code']), (1, 'confirm-required'))
        self.assertEqual(self.p.run('action', 'clear-redis', stdin={'confirm': True, 'x': 1})[1]['code'], 'input')
        self.assertEqual(self.p.run('action', 'nope', stdin={})[1]['code'], 'unknown-action')
        code, data = self.p.run('action', 'clear-redis', stdin={'confirm': True})
        self.assertEqual((code, data['started'], data['action']), (0, True, 'clear-redis'))
        self.assertEqual(self.p.script_calls('clear-redis'), [f'|{self.p.pkg.resolve()}|'])
        status = self.p.status()
        self.assertEqual({k: status[k] for k in ('kind', 'action', 'state')},
                         {'kind': 'action', 'action': 'clear-redis', 'state': 'succeeded'})
        (self.p.home / 'clear-redis-exit').write_text('5')
        self.p.run('action', 'clear-redis', stdin={'confirm': True})
        self.assertEqual((self.p.status()['state'], self.p.status()['code'], self.p.status()['exit_code']),
                         ('failed', 'action-failed', 5))
        (self.p.home / 'clear-redis-exit').unlink()
        code, data = self.apply({})  # the action asks its question again before it runs again
        self.assertEqual((code, data['code']), (1, 'confirm-required'))
        self.assertIn(N8N['actions'][0]['confirm'], data['error'])
        self.assertEqual(len(self.p.script_calls('clear-redis')), 2)
        code, data = self.apply({'confirm': True})  # runs the failed action again
        self.assertEqual((code, data['action']), (0, 'clear-redis'))
        self.assertEqual(len(self.p.script_calls('clear-redis')), 3)
        self.assertEqual(self.p.status()['state'], 'succeeded')

    def test_documents(self):
        code, data = self.p.run('doc', 'guide')
        self.assertEqual((code, data['doc'], data['path'], data['truncated']), (0, 'guide', 'README.zh-TW.md', False))
        self.assertEqual(data['markdown'], '# n8n\n\n說明 <script>alert(1)</script>\n')  # data: the page renders text
        guide = f'第一行{LS}第二行{NEL}第三行{PS}\n'
        (self.p.pkg / 'README.zh-TW.md').write_text(guide, encoding='utf-8')
        self.assertEqual(self.p.run('doc', 'guide')[1]['markdown'], guide)
        self.assertEqual(self.p.run('doc', 'changelog')[1]['code'], 'doc-missing')
        line = '- 這一行是變更紀錄的內容，用來測試 256 KiB 的上限。\n'
        (self.p.pkg / 'CHANGELOG.md').write_text('# Changelog\n' + line * 6000, encoding='utf-8')
        code, data = self.p.run('doc', 'changelog')
        self.assertEqual((code, data['truncated']), (0, True))
        size = len(data['markdown'].encode('utf-8'))
        self.assertLessEqual(size, engine.MAX_DOC)
        self.assertGreater(size, engine.MAX_DOC - 200)
        self.assertTrue(data['markdown'].endswith(line))  # whole lines only
        self.assertEqual(self.p.run('get')[1]['docs']['changelog'], 'CHANGELOG.md')
        (self.p.pkg / 'CHANGELOG.md').unlink()
        outside = self.p.root / 'outside.md'
        outside.write_text('# not part of the package\n')
        os.symlink(outside, self.p.pkg / 'CHANGELOG.md')
        self.assertEqual(self.p.run('doc', 'changelog')[1]['code'], 'symlink')
        self.assertNotIn('changelog', self.p.run('get')[1]['docs'])
        (self.p.pkg / 'CHANGELOG.md').unlink()
        (self.p.pkg / 'docs').symlink_to(self.p.root)  # a document below a directory that leads outside
        manifest = copy.deepcopy(N8N)
        manifest['docs']['changelog'] = 'docs/outside.md'
        self.p.write_manifest(manifest)
        self.assertEqual(self.p.run('doc', 'changelog')[1]['code'], 'doc-missing')
        self.assertNotIn('changelog', self.p.run('get')[1]['docs'])

    def test_podman_secret_passwords_take_the_value_on_stdin_only(self):
        self.assertEqual(self.p.run('get')[1]['values']['smtp_password'], {'set': False})  # no secret yet
        # the package created a placeholder so that n8n's Secret= line resolves: still not set, nothing to clear
        self.p.set_shim(loaded=N8N_UNITS, secrets={'n8n-smtp-password': {'io.woowtech.placeholder': 'true'}})
        self.assertEqual(self.p.run('get')[1]['values']['smtp_password'], {'set': False})
        self.assertEqual(self.apply({'clear': ['smtp_password']})[1]['code'], 'no-change')
        code, data = self.apply({'set': {'smtp_password': ' ' + SECRET + ' '}})  # kept exactly, blanks included
        self.assertEqual((code, data['changes'], data['restart']), (0, ['smtp_password'], ['n8n.service']))
        create = next(c for c in self.p.calls('podman') if c['argv'][:2] == ['secret', 'create'])
        self.assertEqual(create['argv'], ['secret', 'create', '--replace', '--label', 'io.woowtech.app=n8n',
                                          'n8n-smtp-password', '-'])
        self.assertEqual(create['stdin'], ' ' + SECRET + ' ')
        self.assertNotIn('N8N_SMTP_PASS', self.p.env_file.read_text(encoding='utf-8'))
        self.assert_no_secret_anywhere(SECRET, [data])
        self.assertEqual(self.restarts(), [['--user', 'try-restart', 'n8n.service']])
        self.assertEqual(self.p.run('get')[1]['values']['smtp_password'], {'set': True})
        self.p.set_shim(**{**self.p.shim(), 'secret_exit': 1})
        code, data = self.apply({'set': {'smtp_password': 'another-one', 'log_level': 'debug'}})
        self.assertEqual((code, data['code'], data['field']), (1, 'secret-failed', 'smtp_password'))
        self.assertNotIn('N8N_LOG_LEVEL', self.p.env_file.read_text(encoding='utf-8'))  # nothing else was changed
        self.p.set_shim(**{**self.p.shim(), 'secret_exit': 0})
        code, data = self.apply({'clear': ['smtp_password']})
        self.assertEqual((code, data['changes']), (0, ['smtp_password']))
        self.assertEqual(self.p.shim()['secrets']['n8n-smtp-password'],
                         {'io.woowtech.app': 'n8n', 'io.woowtech.placeholder': 'true'})  # replaced, never removed
        self.assertNotIn('rm', [c['argv'][1] for c in self.p.calls('podman')])
        self.assertEqual(self.p.run('get')[1]['values']['smtp_password'], {'set': False})

    def test_a_podman_that_fails_is_not_a_secret_that_is_not_set(self):
        # podman exits 125 both for a missing secret and for a failure; only "no such secret" means not set.
        self.p.set_shim(loaded=N8N_UNITS, secrets={'n8n-smtp-password': {'io.woowtech.app': 'n8n'}},
                        inspect_error='Error: database is locked')
        code, data = self.p.run('get')
        self.assertEqual((code, data['values']['smtp_password'], data['problems']),
                         (0, {'set': False}, {'smtp_password': 'secret-unknown'}))
        code, data = self.apply({'clear': ['smtp_password']})  # not "no change": the state is unknown
        self.assertEqual((code, data['code'], data['field']), (1, 'secret-failed', 'smtp_password'))
        self.assertEqual([c['argv'][:2] for c in self.p.calls('podman') if c['argv'][1] == 'create'], [])
        self.p.set_shim(loaded=N8N_UNITS)  # podman's own answer for a missing secret
        code, data = self.p.run('get')
        self.assertEqual((data['values']['smtp_password'], 'problems' in data), ({'set': False}, False))
        self.assertEqual(self.apply({'clear': ['smtp_password']})[1]['code'], 'no-change')

    def test_a_huge_number_in_the_env_file_is_a_problem_not_a_failed_get(self):
        with open(self.p.env_file, 'a', encoding='utf-8') as handle:
            handle.write('N8N_SMTP_PORT=' + '9' * 400 + '\n')
        code, data = self.p.run('get')
        self.assertEqual((code, data['problems'], data['values']['smtp_port']),
                         (0, {'smtp_port': 'not-a-number'}, '9' * 400))
        code, data = self.apply({'set': {'smtp_port': 10 ** 400}})
        self.assertEqual((code, data['code'], data['field']), (1, 'out-of-range', 'smtp_port'))
        code, data = self.apply({'set': {'smtp_port': 587}})  # the page can repair it
        self.assertEqual(code, 0, data)
        self.assertEqual(self.p.run('get')[1]['values']['smtp_port'], 587)

    def test_every_check_runs_before_the_first_secret_is_written(self):
        code, data = self.apply({'set': {'smtp_password': SECRET, 'smtp_port': 'x'}})
        self.assertEqual((code, data['code'], data['field']), (1, 'type', 'smtp_port'))
        # save() refuses an env file below a symlinked folder: that check runs before podman stores anything
        folder = self.p.env_file.parent
        shutil.move(str(folder), str(self.p.root / 'real-config'))
        os.symlink(self.p.root / 'real-config', folder)
        code, data = self.apply({'set': {'smtp_password': SECRET, 'log_level': 'debug'}})
        self.assertEqual((code, data['code']), (1, 'state-dir'))
        self.assertTrue(data['error'].startswith('沒有做任何變更：'), data['error'])
        self.assertEqual([c for c in self.p.calls('podman') if c['argv'][:2] == ['secret', 'create']], [])

    def test_a_refusal_after_a_secret_was_stored_says_what_was_stored_and_can_be_finished(self):
        # Another program edits the env file while podman stores the secret: the secret is in place, the env file
        # keeps the other program's edit, and the answer says exactly that.
        self.p.set_shim(loaded=N8N_UNITS, edit_on_secret_create=str(self.p.env_file))
        code, data = self.apply({'set': {'smtp_password': SECRET, 'log_level': 'debug'}})
        self.assertEqual((code, data['code']), (1, 'partial'))
        self.assertIn('已保存「SMTP 密碼」；「記錄等級」沒有保存', data['error'])
        self.assertIn('在套用時被其他程式修改了', data['error'])
        self.assertIn('重新套用', data['error'])
        self.assertNotIn('沒有做任何變更', data['error'])
        text = self.p.env_file.read_text(encoding='utf-8')
        self.assertNotIn('N8N_LOG_LEVEL', text)
        self.assertTrue(text.endswith('# edited by install.sh meanwhile\n'))
        status = self.p.status()
        self.assertEqual({k: status[k] for k in ('state', 'code', 'kind', 'changes', 'install', 'restart')},
                         {'state': 'failed', 'code': 'partial', 'kind': 'settings', 'changes': ['smtp_password'],
                          'install': False, 'restart': ['n8n.service']})
        self.assertEqual(self.p.run('get')[1]['apply']['code'], 'partial')
        self.assert_no_secret_anywhere(SECRET, [data])
        self.p.set_shim(**{**self.p.shim(), 'edit_on_secret_create': ''})
        code, data = self.apply({})  # 重新套用: the stored secret takes effect
        self.assertEqual((code, data['again'], data['changes'], data['restart']),
                         (0, True, ['smtp_password'], ['n8n.service']))
        self.assertEqual(self.restarts(), [['--user', 'try-restart', 'n8n.service']])
        self.assertEqual(self.p.status()['state'], 'succeeded')

    def test_a_replay_asks_the_questions_of_its_run_again(self):
        manifest = copy.deepcopy(N8N)
        manifest['fields'][0]['confirm_change'] = '會影響排程觸發的時間。'
        self.p.write_manifest(manifest)
        (self.p.home / 'install-exit').write_text('3')
        code, data = self.apply({'set': {'timezone': 'UTC'}, 'confirm': ['timezone']})
        self.assertEqual((code, self.p.status()['state']), (0, 'failed'))
        (self.p.home / 'install-exit').unlink()
        for request in ({}, {'confirm': []}, {'confirm': ['log_level']}):
            with self.subTest(request=request):
                code, data = self.apply(request)
                self.assertEqual((code, data['code'], data['field']), (1, 'confirm-required', 'timezone'))
                self.assertIn('會影響排程觸發的時間。', data['error'])
        self.assertEqual(len(self.p.script_calls('install')), 2)  # the run and its rollback; nothing ran again
        self.assertEqual(self.apply({'set': {'log_level': 'debug'}, 'confirm': True})[1]['code'], 'input')
        code, data = self.apply({'confirm': True})
        self.assertEqual((code, data['again'], data['changes']), (0, True, ['timezone']))
        self.assertEqual(self.p.script_calls('install')[-1].split('|')[2], 'timezone')
        (self.p.home / 'install-exit').write_text('3')  # the keys of the questions answer them too
        self.apply({'set': {'timezone': 'Asia/Tokyo'}, 'confirm': ['timezone']})
        (self.p.home / 'install-exit').unlink()
        self.assertEqual(self.apply({'confirm': ['timezone']})[0], 0)
        # a run without questions replays with {}
        (self.p.home / 'install-exit').write_text('3')
        self.apply({'set': {'log_level': 'debug', 'timezone': 'UTC'}, 'confirm': ['timezone']})
        manifest['fields'][0].pop('confirm_change')
        self.p.write_manifest(manifest)
        (self.p.home / 'install-exit').unlink()
        self.assertEqual(self.apply({})[0], 0)

    def test_new_run_ids_have_randomness_even_with_same_time_and_pid(self):
        with patch.object(engine.time, 'strftime', return_value='20261209-101500'), \
             patch.object(engine.os, 'getpid', return_value=4242):
            ids = [engine.new_id() for _ in range(1000)]
        self.assertEqual(len(set(ids)), len(ids))
        for run_id in ids:
            self.assertRegex(run_id, r'^20261209-101500-4242-[0-9a-f]{32}$')
            self.assertLessEqual(len(run_id), 64)

    def test_bound_replay_accepts_historical_time_pid_id(self):
        (self.p.home / 'install-exit').write_text('3')
        self.apply({'set': {'timezone': 'UTC'}})
        status = self.p.status()
        old_id = '20261209-101500-4242'
        status['id'] = old_id
        (self.p.state / 'settings-apply.json').write_text(json.dumps(status))
        (self.p.home / 'install-exit').unlink()
        code, result = self.apply({'id': old_id})
        self.assertEqual((code, result['again']), (0, True))

    def test_bound_replay_rejects_a_changed_run_before_starting(self):
        (self.p.home / 'install-exit').write_text('3')
        self.assertEqual(self.apply({'set': {'timezone': 'UTC'}})[0], 0)
        first = self.p.status()['id']
        self.assertEqual(self.apply({'set': {'timezone': 'Asia/Tokyo'}})[0], 0)
        second = self.p.status()['id']
        self.assertNotEqual(first, second)
        before = self.p.status()
        calls = list(self.p.script_calls('install'))
        code, result = self.apply({'id': first, 'confirm': True})
        self.assertEqual((code, result['code']), (1, 'stale-run'))
        self.assertEqual(self.p.status(), before)
        self.assertEqual(self.p.script_calls('install'), calls)
        (self.p.home / 'install-exit').unlink()
        code, result = self.apply({'id': second})
        self.assertEqual((code, result['again']), (0, True))
        self.assertEqual(self.p.status()['state'], 'succeeded')

    def test_bound_action_replay_still_requires_its_confirmation(self):
        text = self.p.env_file.read_text().replace('EXECUTIONS_MODE=regular', 'EXECUTIONS_MODE=queue')
        self.p.env_file.write_text(text)
        (self.p.home / 'clear-redis-exit').write_text('5')
        self.p.run('action', 'clear-redis', stdin={'confirm': True})
        run_id = self.p.status()['id']
        (self.p.home / 'clear-redis-exit').unlink()
        self.assertEqual(self.apply({'id': run_id})[1]['code'], 'confirm-required')
        self.assertEqual(len(self.p.script_calls('clear-redis')), 1)
        code, result = self.apply({'id': run_id, 'confirm': True})
        self.assertEqual((code, result['action']), (0, 'clear-redis'))
        self.assertEqual(len(self.p.script_calls('clear-redis')), 2)

    def test_bound_replay_refuses_wrong_state_and_invalid_requests(self):
        (self.p.home / 'install-exit').write_text('3')
        self.apply({'set': {'timezone': 'UTC'}})
        run_id = self.p.status()['id']
        for request in ({'id': ''}, {'id': None}, {'id': []}, {'id': 'bad id'},
                        {'id': 'x' * 65}, {'id': run_id, 'set': {}}, {'id': run_id, 'clear': []}):
            with self.subTest(request=request):
                self.assertEqual(self.apply(request)[1]['code'], 'input')
        (self.p.home / 'install-exit').unlink()
        self.assertEqual(self.apply({'id': run_id})[0], 0)
        self.assertEqual(self.apply({'id': run_id})[1]['code'], 'stale-run')

    def test_a_damaged_status_file_never_breaks_get_or_a_replay(self):
        self.p.state.mkdir(parents=True, exist_ok=True)
        (self.p.state / 'settings-apply.json').write_text(json.dumps(
            {'state': 'failed', 'kind': 'settings', 'changes': [{'x': 1}, 'timezone'], 'install': 'yes',
             'restart': 'n8n.service', 'exit_code': 10 ** 30, 'code': 5, 'log_tail': [1, 2], 'error': 'install failed'}))
        code, data = self.p.run('get')
        self.assertEqual((code, data['apply']), (0, {'state': 'failed', 'kind': 'settings', 'error': 'install failed'}))
        code, data = self.apply({})
        self.assertEqual((code, data['again'], data['changes'], data['install'], data['restart']), (0, True, [], False, []))
        (self.p.state / 'settings-apply.json').write_text('{"state": "running", "id": ' + '[' * 30000 + ']' * 30000 + '}')
        self.assertEqual(self.p.run('get')[1]['apply'], {'state': 'idle'})

    def test_env_stored_passwords_stay_in_the_0600_env_file_and_out_of_every_output(self):
        manifest = copy.deepcopy(N8N)  # for an app without a _FILE variable: the env file, mode 0600
        password = next(f for f in manifest['fields'] if f['key'] == 'smtp_password')
        del password['storage']
        password.update(env='N8N_SMTP_PASS', allow_chars=' "\'\\$`%')
        self.p.write_manifest(manifest)
        code, data = self.apply({'set': {'smtp_password': SECRET}})
        self.assertEqual((code, data['changes']), (0, ['smtp_password']))
        self.assertTrue(self.p.env_file.read_text(encoding='utf-8').endswith(f'\nN8N_SMTP_PASS={SECRET}\n'))
        self.assertEqual(stat.S_IMODE(self.p.env_file.stat().st_mode), 0o600)
        self.assertEqual(self.p.calls('podman'), [])
        got = self.p.run('get')[1]
        self.assertEqual(got['values']['smtp_password'], {'set': True})
        self.assert_no_secret_anywhere(SECRET, [data, got])
        self.assertEqual(self.apply({'set': {'smtp_password': SECRET}})[1]['code'], 'no-change')
        code, data = self.apply({'clear': ['smtp_password']})
        self.assertEqual(code, 0, data)
        self.assertNotIn('N8N_SMTP_PASS', self.p.env_file.read_text(encoding='utf-8'))
        self.assertEqual(self.p.run('get')[1]['values']['smtp_password'], {'set': False})

    def test_missing_symlinked_or_foreign_files_are_refused(self):
        real = self.p.root / 'elsewhere.env'
        shutil.copyfile(self.p.env_file, real)
        self.p.env_file.unlink()
        self.assertEqual(self.p.run('get')[1]['code'], 'not-installed')
        os.symlink(real, self.p.env_file)
        self.assertEqual(self.p.run('get')[1]['code'], 'symlink')
        self.assertEqual(self.apply({'set': {'log_level': 'debug'}})[1]['code'], 'symlink')
        self.assertEqual(real.read_text(encoding='utf-8'), N8N_ENV)
        self.p.env_file.unlink()
        shutil.copyfile(real, self.p.env_file)
        (self.p.pkg / 'config/settings.json').write_text('{"schema": 2,')
        code, data = self.p.run('get')
        self.assertEqual((code, data['code']), (1, 'manifest-invalid'))

    def test_the_canonical_copy_refuses_to_run_outside_a_package(self):
        result = subprocess.run([sys.executable, '-I', str(SOURCE / 'woow_app_settings.py'), 'get'], capture_output=True,
                                text=True, env=self.p.env, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)['code'], 'engine-misplaced')
        (self.p.pkg / 'scripts/lib/woow_app_settings.py').unlink()
        code, data = self.p.run('get')
        self.assertEqual((code, data['code']), (1, 'engine-missing'))

    def test_a_tty_on_stdin_is_refused_instead_of_waiting(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        try:
            result = subprocess.run([sys.executable, '-I', str(self.p.pkg / 'scripts/settings.py'), 'apply'],
                                    stdin=slave, capture_output=True, text=True, env=self.p.env, timeout=60)
        finally:
            os.close(slave)
        self.assertEqual((result.returncode, json.loads(result.stdout)['code']), (1, 'input'))


class PiAgentPackage(unittest.TestCase):
    """The second reference manifest: an env_list in its own file and an action that restarts its unit."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.p = Package(self.temp.name, copy.deepcopy(PI), 'PI_TZ=Asia/Taipei\nPI_VIDEO_TOOLS=true\n')
        (self.p.pkg / 'CHANGELOG.md').write_text('# Changelog\n\n## 0.12.0-r10\n\n- notes\n')

    def test_get_apply_and_action(self):
        code, data = self.p.run('get')
        self.assertEqual((code, data['package_version'], data['values']['log_level'], data['values']['video_tools']),
                         (0, '0.12.0-r10', 'info', True))
        self.assertEqual(data['docs']['changelog'], 'CHANGELOG.md')
        code, data = self.p.run('apply', stdin={'set': {'env_vars': [{'name': 'HTTPS_PROXY', 'value': 'http://proxy:3128'}]}})
        self.assertEqual((code, data['restart'], data['install']), (0, ['pi-web.service'], False))
        extra = self.p.home / '.config/pi-agent/pi-agent-extra.env'
        self.assertEqual(stat.S_IMODE(extra.stat().st_mode), 0o600)
        self.assertIn('\nHTTPS_PROXY=http://proxy:3128\n', extra.read_text(encoding='utf-8'))
        self.assertEqual(self.p.env_file.read_text(), 'PI_TZ=Asia/Taipei\nPI_VIDEO_TOOLS=true\n')
        self.assertEqual(self.p.run('apply', stdin={'set': {'env_vars': [{'name': 'PI_WEB_PORT', 'value': '1'}]}})[1]['code'],
                         'env-reserved')
        code, data = self.p.run('apply', stdin={'set': {'video_tools': False}})
        self.assertEqual((code, data['code']), (1, 'confirm-required'))
        code, data = self.p.run('apply', stdin={'set': {'video_tools': False, 'log_level': 'debug'},
                                                'confirm': ['video_tools']})
        self.assertEqual((code, data['install'], data['restart']), (0, True, []))
        self.assertEqual(self.p.env_file.read_text(), 'PI_TZ=Asia/Taipei\nPI_VIDEO_TOOLS=false\nPI_LOG_LEVEL=debug\n')
        self.assertEqual(self.p.script_calls('install')[-1].split('|')[2], 'video_tools,log_level')
        code, data = self.p.run('action', 'reset-video-tools', stdin={'confirm': True})
        self.assertEqual((code, data['code']), (1, 'unavailable'))
        self.p.run('apply', stdin={'set': {'video_tools': True}, 'confirm': ['video_tools']})
        code, data = self.p.run('action', 'reset-video-tools', stdin={'confirm': True})
        self.assertEqual(code, 0, data)
        self.assertEqual(len(self.p.script_calls('reset-video-tools')), 1)
        restarts = [c['argv'] for c in self.p.calls('systemctl') if {'restart', 'try-restart', 'start'} & set(c['argv'])]
        self.assertEqual(restarts[-1], ['--user', 'try-restart', 'pi-web.service'])  # the action's restart list too
        self.assertEqual(self.p.status()['state'], 'succeeded')
        # pi-web stopped by its owner: the action runs, nothing is started
        self.p.set_shim(loaded=['pi-web.service'], inactive=['pi-web.service'])
        self.assertEqual(self.p.run('action', 'reset-video-tools', stdin={'confirm': True})[0], 0)
        self.assertEqual(len(self.p.script_calls('reset-video-tools')), 2)
        after = [c['argv'] for c in self.p.calls('systemctl') if {'restart', 'try-restart', 'start'} & set(c['argv'])]
        self.assertEqual(after, restarts)  # no new restart or start
        self.assertEqual(self.p.status()['state'], 'succeeded')


class HoconPackage(unittest.TestCase):
    """An env list that opts in to HOCON paths (hocon_prefix), applied through the stub like the Cockpit helper."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.p = Package(self.temp.name, hocon_manifest(hocon_prefix='APP_'), APP_ENV)
        self.p.set_shim(loaded=['hocon-app.service'])

    def test_other_spellings_and_parents_of_protected_paths_change_nothing(self):
        before = self.p.env_file.read_bytes()
        for name in ('APP_a__b__c__x', 'APP___A__B__C__X', 'APP_A____B__C__X', 'APP_A__B__C', 'APP_A__B', 'APP_a',
                     'APP_A__D', 'APP_log__level', 'APP_LOG', 'APP_LOG__LEVEL__X', 'APP_n__x', 'pkg_bind'):
            with self.subTest(name=name):
                code, data = self.p.run('apply', stdin={'set': {'env_vars': [{'name': name, 'value': 'false'}]}})
                self.assertEqual((code, data['code'], data['field']), (1, 'env-reserved', 'env_vars'))
                self.assertIn(name, data['error'])
        self.assertEqual(self.p.env_file.read_bytes(), before)
        self.assertEqual(self.p.calls('systemd-run'), [])
        # Names below the exact entries APP_A, APP_A__B and APP_A__D__E are written and applied.
        entries = [{'name': 'APP_M__X', 'value': '2MB'},
                   {'name': 'APP_A__B__X__Y', 'value': '1024'},
                   {'name': 'APP_A__Q__X__BIND', 'value': '0.0.0.0:8883'},
                   {'name': 'APP_A__D__E__G', 'value': '/path'},
                   {'name': 'APP_LOG__FORMAT', 'value': 'json'}]
        code, data = self.p.run('apply', stdin={'set': {'env_vars': entries}})
        self.assertEqual((code, data['changes'], data['restart']), (0, ['env_vars'], ['hocon-app.service']), data)
        code, data = self.p.run('get')
        self.assertEqual((code, data['engine'], data['values']['env_vars']), (0, engine.ENGINE_VERSION, entries))
        self.assertTrue(self.p.env_file.read_text(encoding='utf-8').startswith(APP_ENV))


# Engine 2.0.4 as the reviewed commit of Woow_cockpit PR #34 holds it; its hash must be the one VERSIONS registers.
ENGINE_204 = ('5ecf10e7f8bd1a24b9af36b0caa3783f6041b8df', '2.0.4')
# Names a custom env list is for; none of them may change from engine 2.0.4 to 2.0.5 for a 2.0.4 manifest.
LEGITIMATE = ('HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy', 'LANG', 'N8N_DEFAULT_LOCALE', 'OPENAI_BASE_URL',
              'NODE_FUNCTION_ALLOW_BUILTIN', 'APP_M__X', 'APP_A__B__X__Y', 'APP_A__Q__X__BIND', 'APP_A__D__E__G',
              'APP_LOG__FORMAT', 'PI_EXTRA', 'DB', 'HOST', 'PKG', 'FOO', 'foo', '_X')


def registered_hash(version):
    for line in (SOURCE / 'VERSIONS').read_text(encoding='utf-8').splitlines():
        words = line.split()
        if words and not line.startswith('#') and words[0] == version:
            return words[1]
    return None


def spellings(name):
    """The name and other spellings of it: case, repeated, leading and trailing "__", an empty part after the 1st _."""
    title = '_'.join(part.capitalize() for part in name.split('_'))
    return (name, name.lower(), name.upper(), title, name + '__', '__' + name, name.replace('__', '____'),
            name.replace('_', '___', 1), name.lower() + '__', '__' + title.replace('__', '______'))


class Engine204Manifests(unittest.TestCase):
    """A manifest written for engine 2.0.4 validates to the same manifest, and its custom env list refuses what 2.0.4
    refused, with the same code and message; the only new refusals are other spellings of names 2.0.4 refused."""

    @classmethod
    def setUpClass(cls):
        if not (REPO / '.git').exists():
            raise unittest.SkipTest('not a git checkout: engine 2.0.4 is read from the history')
        commit, version = ENGINE_204
        data = subprocess.run(['git', '-C', str(REPO), 'show', f'{commit}:app-settings/woow_app_settings.py'],
                              capture_output=True, check=True).stdout
        assert hashlib.sha256(data).hexdigest() == registered_hash(version), 'not the registered engine 2.0.4'
        cls.temp = tempfile.TemporaryDirectory()
        path = Path(cls.temp.name) / 'woow_app_settings_204.py'
        path.write_bytes(data)
        spec = importlib.util.spec_from_file_location('woow_app_settings_204', path)
        cls.old = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.old)
        assert cls.old.ENGINE_VERSION == version

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    CASES = (('n8n', N8N, N8N_ENV), ('pi-agent', PI, ''), ('hocon-app', hocon_manifest(), APP_ENV))

    def test_manifests_validate_the_same(self):
        for app, manifest, _ in self.CASES:
            with self.subTest(app=app):
                self.assertEqual(engine.validate_manifest(copy.deepcopy(manifest)),
                                 self.old.validate_manifest(copy.deepcopy(manifest)))
        with self.assertRaises(self.old.Refusal) as caught:  # a manifest that opts in needs engine 2.0.5 or later
            self.old.validate_manifest(hocon_manifest(hocon_prefix='APP_'))
        self.assertEqual(caught.exception.code, 'manifest-invalid')

    @staticmethod
    def outcome(module, manifest, field, outside, entries):
        try:
            module.normalize(field, entries, reserved=manifest['reserved'], outside=outside)
        except module.Refusal as refusal:
            return refusal.code, str(refusal)
        return None

    def test_env_lists_refuse_what_2_0_4_refused_and_other_spellings_of_it(self):
        for app, raw, env_text in self.CASES:
            manifest = engine.validate_manifest(copy.deepcopy(raw))
            field = next(f for f in manifest['fields'] if f['type'] == 'env_list')
            outside = frozenset(m.group(1) for m in map(engine.ENV_LINE.fullmatch, env_text.splitlines()) if m)
            bases = set(manifest['reserved'] | outside) | set(LEGITIMATE)
            for pattern in tuple(field['deny']) + engine.ENGINE_DENY:
                bases.update(pattern.replace('?', 'Q').replace('*', fill) for fill in ('', 'X', 'A__B'))
            names = {name for base in bases for name in spellings(base) if engine.ENV_KEY.fullmatch(name)}

            def old(name):
                return self.outcome(self.old, manifest, field, outside, [{'name': name, 'value': 'a'}])

            def new(name):
                return self.outcome(engine, manifest, field, outside, [{'name': name, 'value': 'a'}])

            added = set()
            for name in sorted(names):
                before, after = old(name), new(name)
                with self.subTest(app=app, name=name):
                    if before is not None:
                        self.assertEqual(after, before)
                    elif after is not None:
                        added.add(name)
                        self.assertEqual(after[0], 'env-reserved')
                        self.assertIn('是同一個設定', after[1])
                        spelled = [old(other) for other in (name.upper(), engine.env_canonical(name)) if other]
                        self.assertTrue(any(o and o[0] == 'env-reserved' for o in spelled), (name, spelled))
            for name in LEGITIMATE:
                with self.subTest(app=app, legitimate=name):
                    self.assertEqual(new(name), old(name))
            self.assertGreater(len(added), 10, app)
            pair = [{'name': 'FOO', 'value': 'a'}, {'name': 'foo', 'value': 'b'}]
            self.assertIsNone(self.outcome(engine, manifest, field, outside, pair))  # still two variables


class WatchUnits(unittest.TestCase):
    """watch_units in this process, with a fake clock and a fake systemctl show."""

    class Ctx:
        def __init__(self, answers):
            self.answers = {unit: list(seq) for unit, seq in answers.items()}
            self.looks = {unit: 0 for unit in answers}

        def unit_properties(self, unit, names):
            self.looks[unit] += 1
            seq = self.answers[unit]
            answer = seq.pop(0) if len(seq) > 1 else seq[0]
            return {name: answer[name] for name in names if name in answer}

    def watch(self, answers, deadline=1000.0, settle=None):
        clock = [0.0]
        ctx, log = self.Ctx(answers), io.StringIO()
        with patch.object(engine.time, 'monotonic', lambda: clock[0]), \
                patch.object(engine.time, 'sleep', lambda seconds: clock.__setitem__(0, clock[0] + seconds)):
            crashed = engine.watch_units(ctx, list(answers), log, deadline, settle)
        return crashed, clock[0], ctx.looks, log.getvalue()

    UP = {'ActiveState': 'active', 'SubState': 'running', 'NRestarts': '2'}

    def test_a_unit_that_stays_up_is_watched_for_the_whole_window(self):
        crashed, elapsed, looks, log = self.watch({'a.service': [self.UP]})
        self.assertEqual((crashed, elapsed), ([], engine.RESTART_SETTLE_SECONDS))
        self.assertEqual(looks['a.service'], engine.RESTART_SETTLE_SECONDS + 2)  # the baseline, then once a second
        self.assertIn('watching a.service for 15s', log)
        # a run whose deadline comes first watches until the deadline only
        self.assertEqual(self.watch({'a.service': [self.UP]}, deadline=4.0)[:2], ([], 4.0))
        self.assertEqual(self.watch({'a.service': [self.UP]}, deadline=0.0)[:3], ([], 0.0, {'a.service': 1}))
        self.assertEqual(self.watch({'a.service': [self.UP]}, settle=0)[:2], ([], 0.0))

    def test_a_unit_that_stops_fails_or_is_restarted_by_systemd_is_reported_at_once(self):
        for later in ({'NRestarts': '3'}, {'SubState': 'auto-restart', 'ActiveState': 'activating'},
                      {'ActiveState': 'inactive', 'SubState': 'dead'}, {'ActiveState': 'failed', 'SubState': 'failed'},
                      {'ActiveState': 'deactivating', 'SubState': 'stop-sigterm'}):
            with self.subTest(later=later):
                crashed, elapsed, _, log = self.watch({'a.service': [self.UP, self.UP, self.UP, {**self.UP, **later}],
                                                       'b.service': [self.UP]})
                self.assertEqual((crashed, elapsed), (['a.service'], 2.0))
                self.assertIn('a.service did not stay up', log)
        # activating after a reload, with the same NRestarts: still up
        busy = {**self.UP, 'ActiveState': 'activating', 'SubState': 'start-post'}
        self.assertEqual(self.watch({'a.service': [self.UP, busy]})[0], [])

    def test_units_systemd_does_not_report_on_are_not_watched(self):
        crashed, elapsed, looks, log = self.watch({'a.service': [{'ActiveState': 'active'}], 'b.service': [{}]})
        self.assertEqual((crashed, elapsed, looks), ([], 0.0, {'a.service': 1, 'b.service': 1}))
        self.assertIn('cannot watch a.service', log)
        self.assertIn('cannot watch b.service', log)
        # a look systemctl does not answer decides nothing; the next one does
        crashed, elapsed, _, _ = self.watch({'a.service': [self.UP, {}, {}, {**self.UP, 'NRestarts': '9'}]})
        self.assertEqual((crashed, elapsed), (['a.service'], 2.0))
        self.assertEqual(self.watch({'a.service': [self.UP, {}]})[:2], ([], engine.RESTART_SETTLE_SECONDS))

    def test_unit_properties_reads_key_value_lines_only(self):
        ctx = engine.Context.__new__(engine.Context)
        for out, expected in (('ActiveState=active\nNRestarts=0\n', {'ActiveState': 'active', 'NRestarts': '0'}),
                              ('NRestarts=0\n\nActiveState=active', {'ActiveState': 'active', 'NRestarts': '0'}),
                              ('active\n', {}), ('Other=1\n', {}), ('NRestarts=0\nNRestarts=1\n', {}),
                              ('NRestarts=' + 'x' * 5000, {})):
            with self.subTest(out=out[:40]), patch.object(ctx, 'call', create=True, return_value=(0, out, '')):
                self.assertEqual(ctx.unit_properties('a.service', ('ActiveState', 'NRestarts')), expected)
        with patch.object(ctx, 'call', create=True, return_value=(1, 'NRestarts=0\n', '')):
            self.assertEqual(ctx.unit_properties('a.service', ('NRestarts',)), {})


class EngineIdentity(unittest.TestCase):
    def test_every_engine_version_is_registered_with_its_hash(self):
        digest = hashlib.sha256((SOURCE / 'woow_app_settings.py').read_bytes()).hexdigest()
        lines = [line.split() for line in (SOURCE / 'VERSIONS').read_text(encoding='utf-8').splitlines()
                 if line.strip() and not line.startswith('#')]
        versions = {}
        for version, sha in lines:
            self.assertNotIn(version, versions, f'{version} is listed twice')
            versions[version] = sha
        self.assertEqual(versions.get(engine.ENGINE_VERSION), digest,
                         f'register the engine: echo "{engine.ENGINE_VERSION}  {digest}" in app-settings/VERSIONS')

    def test_stub_only_runs_the_vendored_engine(self):
        text = (SOURCE / 'settings-stub.py').read_text(encoding='utf-8')
        self.assertTrue(text.startswith('#!/usr/bin/python3 -I\n'))
        self.assertIn("Path(__file__).resolve().parent / 'lib' / 'woow_app_settings.py'", text)
        self.assertIn("os.execv(python, [python, '-I', str(ENGINE), *sys.argv[1:]])", text)


if __name__ == '__main__':
    unittest.main()
