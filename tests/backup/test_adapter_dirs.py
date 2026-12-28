"""Host directories (catalog `data_dirs`) in QuadletPostgresAdapter.

The owner is the stateful fake of test_adapter (podman, systemctl, file helper), except for the host-directory
helper: DIR_HELPER and GNU tar run for real against a temp HOME, with `podman unshare` taken off. Covered: the exact
argv (pack through the relay, unpack/swap after the volumes), symlink refusal, the export check with the owner's ID
map, the writers warning, fresh-mode parents and conflicts, the namespace capacity check, the swap / finish /
discard / rollback rules, interruption recovery at every step (never deleting the only copy), and archives without
`data_dirs`.
"""
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from woowbackup import catalog, nested, podman
from woowbackup.adapters import quadlet_postgres as qp
from woowbackup.errors import BackupError

from .test_adapter import (APP_ID, ID_MAPS, PG_ID, PG_REF, APP_REF, PODMAN, PYTHON, Q, SCOPE, MAINTENANCE, SYSTEMCTL,
                           AdapterCase, FakeOwner, extract_entries, helper, psql)
from .test_catalog import demo_entry, lookup as user_lookup

DIR_HELPER = podman.DIR_HELPER
UNSHARE = [PODMAN, 'unshare', PYTHON, '-I', '-c', DIR_HELPER]
JOB = 'j20261113T020000Z-a1b2c3d4'
ROLLBACK = JOB + '-rollback'
HTML, DATA = '.local/share/woowbk-demo/html', 'woowbk-demo-data'


def dir_call(op, *args):
    return [*UNSHARE, op, *args]


def pack_call(rel):
    return helper('relay', *UNSHARE, 'pack', rel)


def dirs_entry(paths, *, cold=False):
    entry = demo_entry(paths)
    entry['data_dirs'] = [{'path': HTML, 'label': '網站程式'}, {'path': DATA}]
    if cold:  # PostgreSQL kept as files: no pg_dump entry, the database unit is a writer and stops too
        entry.update(postgres=[], writer_units=list(entry['units']))
    return entry


class DirOwner(FakeOwner):
    """FakeOwner whose DIR_HELPER commands run for real (as the current user, HOME = a temp home)."""

    def __init__(self, home, deployed=True):
        super().__init__(deployed)
        self.home = Path(home)
        self.home.mkdir(exist_ok=True)
        self.dir_ops = []
        self.dir_fail = {}  # op -> exit status injected instead of running it
        self.dir_hook = None  # callable(op, args) run before an op (simulates what happens meanwhile)
        self.dir_answers = {}  # (op, first argument) -> what the helper prints instead (bytes, or data as JSON)

    @staticmethod
    def text(inner):
        return ' '.join('HELPER' if part == podman.FILE_HELPER else 'DIRHELPER' if part == DIR_HELPER else part
                        for part in inner)

    def dispatch(self, inner, data, stdout):
        if inner[:6] == UNSHARE:
            return self.dir_helper(inner[6:], data, stdout)
        if inner[:5] == [PYTHON, '-I', '-c', podman.FILE_HELPER, 'relay'] and inner[5:11] == UNSHARE:
            return self.dir_helper(inner[11:], data, stdout)
        return super().dispatch(inner, data, stdout)

    def dir_helper(self, args, data, stdout):
        if args[0] == 'packvol':  # named volumes remain the stateful fixture; host directories run real GNU tar
            return self.out(0, self.volumes[Path(args[1]).parent.name], stdout)
        self.dir_ops.append(list(args))
        if self.dir_hook:
            self.dir_hook(args[0], args[1:])
        if args[0] in self.dir_fail:
            return podman.Result(self.dir_fail[args[0]], b'', b'injected failure\n')
        answer = self.dir_answers.get((args[0], args[1] if len(args) > 1 else None))
        if answer is not None:  # e.g. a helper the owner replaced inside his namespace (review M1)
            return podman.Result(0, answer if isinstance(answer, bytes) else json.dumps(answer).encode(), b'')
        env = {'HOME': str(self.home), 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
        return podman.default_runner([PYTHON, '-I', '-c', DIR_HELPER, *args], input=data, stdout=stdout, env=env,
                                     timeout=120)


def snapshot(root):
    """{path: (kind, mode, content)} of a real directory tree (None when it does not exist)."""
    root = Path(root)
    if not root.exists():
        return None
    rows = {}
    for folder, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(folder) / name
            st = os.lstat(path)
            content = path.read_bytes() if stat.S_ISREG(st.st_mode) else (
                os.readlink(path).encode() if stat.S_ISLNK(st.st_mode) else b'')
            rows[str(path.relative_to(root))] = (stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode), content)
    return rows


class DirCase(AdapterCase):
    cold = False

    def setUp(self):
        super().setUp()
        self.app = catalog.validate_entry(dirs_entry(self.paths, cold=self.cold), paths=self.paths,
                                          user_lookup=user_lookup)
        self.home = self.root / 'home'
        self.owner = self.new_owner()
        self.adapter = self.make_adapter()

    def new_owner(self, deployed=True, populate=True):
        owner = DirOwner(self.home, deployed)
        if populate and not (self.home / HTML).exists():
            self.populate()
        return owner

    def populate(self, marker='v1'):
        """Two directories like an app's; as root (the test runner) some files belong to container users."""
        html = self.home / HTML
        html.mkdir(parents=True)
        (html / 'index.php').write_text(f'<?php echo "{marker}";\n')
        (html / 'config').mkdir(mode=0o750)
        (html / 'config' / 'config.php').write_text(f'secret={marker}\n')
        os.chmod(html / 'config' / 'config.php', 0o640)
        os.symlink('index.php', html / 'current')
        os.symlink('../../../shared.yaml', html / 'outside-link')
        data = self.home / DATA
        data.mkdir()
        (data / 'app.sqlite').write_bytes(b'SQLite format 3\x00' + marker.encode() * 100)
        (data / 'app.sqlite-wal').write_bytes(b'wal-' + marker.encode())
        os.chmod(data, 0o700)
        if os.geteuid() == 0:
            os.chown(data / 'app.sqlite', 70, 70)
            os.chown(html / 'config' / 'config.php', 33, 33)

    def make_adapter(self, owner=None, job_id=JOB):
        adapter = super().make_adapter(owner or self.owner)
        adapter.job_id = job_id
        return adapter


GOLDEN_DIR_BACKUP_TAIL = [
    [PODMAN, 'volume', 'inspect', '--format', '{{.Mountpoint}}', 'woowbk-demo-files'],
    helper('relay', *UNSHARE, 'packvol',
           '/home/appowner/.local/share/containers/storage/volumes/woowbk-demo-files/_data'),
    pack_call(HTML), pack_call(DATA),
    [PODMAN, 'secret', 'inspect', '--showsecret', '--format', '{{.SecretData}}', 'woowbk-demo-db-password'],
    [PODMAN, 'secret', 'inspect', '--showsecret', '--format', '{{.SecretData}}', 'woowbk-demo-app-key'],
    helper('read', '.config/woowbk-demo/app.env', '16777216'),
    [SYSTEMCTL, '--user', 'start', '--', 'woowbk-demo-app.service'],
    *ID_MAPS,  # the volume and directory exports are checked like a restore checks them, after the restart
]


class DirBackupTests(DirCase):
    def test_exports_through_the_relay_and_records_the_directories(self):
        manifest, entries = self.run_backup()
        argvs = self.owner.argvs()
        self.assertEqual(argvs[-len(GOLDEN_DIR_BACKUP_TAIL):], GOLDEN_DIR_BACKUP_TAIL)
        stop = argvs.index([SYSTEMCTL, '--user', 'stop', '--', 'woowbk-demo-app.service'])
        self.assertLess(stop, argvs.index(pack_call(HTML)), 'read while the writers are stopped')
        self.assertEqual(manifest['data_dirs'], [{'path': HTML, 'entry': 'apps/woowbk-demo/dirs/0.tar'},
                                                 {'path': DATA, 'entry': 'apps/woowbk-demo/dirs/1.tar'}])
        paths = [e.path for e in entries]
        self.assertEqual(paths[1:4], ['apps/woowbk-demo/volumes/woowbk-demo-files.tar', 'apps/woowbk-demo/dirs/0.tar',
                                      'apps/woowbk-demo/dirs/1.tar'])
        tar = next(e for e in entries if e.path.endswith('dirs/0.tar'))
        with tarfile.open(tar.source, 'r:') as handle:
            names = handle.getnames()
        self.assertEqual(names[0], '.', 'the root entry carries the directory itself')
        self.assertIn('./config/config.php', names)
        self.assertEqual(stat.S_IMODE(tar.source.stat().st_mode), 0o600)
        logged = self.everything_logged()
        self.assertIn(f'匯出主機資料夾 ~/{HTML}', logged)
        self.assertIn(f'主機資料夾 ~/{HTML} 有 1 個符號連結指向資料夾以外', logged)

    def test_apps_without_directories_keep_the_old_manifest_shape(self):
        app = catalog.validate_entry(demo_entry(self.paths), paths=self.paths, user_lookup=user_lookup)
        adapter = qp.QuadletPostgresAdapter(app, podman.OwnerRunner('appowner', runner=FakeOwner(),
                                                                    user_lookup=user_lookup),
                                            self.logs.append, http_get=self.http, clock=self.clock.now,
                                            sleep=self.clock.sleep, runtime_ready=lambda: True)
        manifest, _ = adapter.backup(self.staging / 'plain', include_images=False)
        self.assertNotIn('data_dirs', manifest, 'older engines can still read archives of apps without directories')

    def test_cold_database_pattern_stops_the_database_too(self):
        self.cold = True
        self.app = catalog.validate_entry(dirs_entry(self.paths, cold=True), paths=self.paths, user_lookup=user_lookup)
        adapter = self.make_adapter()
        manifest, _ = adapter.backup(self.staging / 'cold', include_images=False)
        stops = [a[4:] for a in self.owner.argvs() if a[:3] == [SYSTEMCTL, '--user', 'stop']]
        starts = [a[4:] for a in self.owner.argvs() if a[:3] == [SYSTEMCTL, '--user', 'start']]
        self.assertEqual(stops, [['woowbk-demo-app.service', 'woowbk-demo-db.service']], 'one call, dependents first')
        self.assertEqual(starts, [['woowbk-demo-db.service'], ['woowbk-demo-app.service']], 'the app is After= the db')
        self.assertEqual(manifest['postgres'], [])
        self.assertNotIn('pg_dump', ' '.join(self.owner.text(a) for a in self.owner.argvs()))

    def test_a_symlinked_directory_fails_and_the_writers_run_again(self):
        shutil.rmtree(self.home / DATA)
        os.symlink(self.home / HTML, self.home / DATA)
        with self.assertRaises(BackupError) as caught:
            self.run_backup()
        self.assertEqual(caught.exception.code, 'permission-denied')
        self.assertIn(f'~/{DATA} 不是資料夾，或路徑中含有符號連結', caught.exception.message)
        self.assertEqual(self.owner.units['woowbk-demo-app.service'], 'active')

    def test_owners_outside_the_namespace_fail_the_backup_after_the_restart(self):
        self.owner.id_map = '0 1001 1\n'  # only the owner himself: container users (and the test user) are outside
        with self.assertRaises(BackupError) as caught:
            self.run_backup()
        self.assertEqual(caught.exception.code, 'job-failed')
        self.assertIn('含有還原時無法寫入的內容（擁有者 UID', caught.exception.message)
        self.assertEqual(self.owner.units['woowbk-demo-app.service'], 'active')

    def test_estimate_measures_inside_the_namespace(self):
        total = self.adapter.estimate_bytes()
        self.assertIn(dir_call('measure', HTML), self.owner.argvs())
        self.assertIn(dir_call('measure', DATA), self.owner.argvs())
        self.assertGreater(total, 1024 * 1024 + 8000000)
        shutil.rmtree(self.home / DATA)
        with self.assertRaises(BackupError) as caught:  # before any writer is stopped
            self.adapter.estimate_bytes()
        self.assertEqual(caught.exception.code, 'not-found')

    def test_running_containers_writing_into_a_directory_must_be_stopped(self):
        # Review M5: whatever started it (Quadlet Volume=/Mount=, a pod, by hand), a running container that can write
        # into a host directory and is not a writer stopped by the backup fails it before anything stops. A writer's
        # own container and a read-only mount are fine.
        home = '/home/appowner'
        self.owner.bind_mounts = [
            {'id': 'a' * 12, 'name': 'woowbk-demo-app', 'unit': 'woowbk-demo-app.service', 'source': f'{home}/{HTML}',
             'rw': True},
            {'id': 'b' * 12, 'name': 'viewer', 'unit': None, 'source': f'{home}/{DATA}', 'rw': False}]
        self.run_backup()
        for extra, needle in (
                ({'id': 'c' * 12, 'name': 'sidecar', 'unit': 'other.service', 'source': f'{home}/{DATA}/db', 'rw': True},
                 f'服務 other.service 的容器 sidecar 以可寫入方式掛載了 ~/{DATA}/db（與主機資料夾 ~/{DATA} 重疊）'),
                ({'id': 'd' * 12, 'name': 'shell', 'unit': None, 'source': home, 'rw': True},
                 f'容器 shell 以可寫入方式掛載了整個家目錄（包含主機資料夾 ~/{HTML}）')):
            with self.subTest(extra['name']):
                owner = self.new_owner()
                owner.units['other.service'] = 'active'
                owner.bind_mounts = self.owner.bind_mounts + [extra]
                with self.assertRaises(BackupError) as caught:
                    self.make_adapter(owner).backup(self.staging / extra['name'], include_images=False)
                self.assertEqual(caught.exception.code, 'incompatible')
                self.assertIn(needle, caught.exception.message)
                self.assertIn('請先停止它，或把它的服務加入這個應用的 writer_units', caught.exception.message)
                self.assertFalse(any(a[:3] == [SYSTEMCTL, '--user', 'stop'] for a in owner.argvs()), 'nothing stopped')

    def test_mount_points_fail_the_backup_before_anything_stops(self):
        # Review M2: tar stays on one filesystem, so content below a mount point would be missing, and a restore can
        # neither rename a mount point nor delete the replaced copy without entering the other filesystem.
        for answer, needle in (({'mount_root': True, 'mounts': [], 'more_mounts': 0}, '是掛載點（另外掛載的檔案系統或 bind mount）'),
                               ({'mount_root': False, 'mounts': ['db/disk'], 'more_mounts': 2},
                                f'中有掛載點（~/{DATA}/db/disk等 3 處）')):
            with self.subTest(needle):
                owner = self.new_owner()
                owner.dir_answers = {('measure', DATA): {'bytes': 1, 'members': 1, 'acls': 0, **answer}}
                with self.assertRaises(BackupError) as caught:
                    self.make_adapter(owner).backup(self.staging / str(len(needle)), include_images=False)
                self.assertEqual(caught.exception.code, 'incompatible')
                self.assertIn(needle, caught.exception.message)
                self.assertFalse(any(a[:3] == [SYSTEMCTL, '--user', 'stop'] for a in owner.argvs()), 'nothing stopped')
        owner = self.new_owner()
        owner.dir_answers = {('measure', DATA): {'bytes': 1, 'members': 1, 'acls': 3, 'mount_root': False, 'mounts': [],
                                                 'more_mounts': 0}}
        self.make_adapter(owner).backup(self.staging / 'acls', include_images=False)
        self.assertIn(f'主機資料夾 ~/{DATA} 有 3 個項目設定了 POSIX ACL 權限；備份不包含 ACL', self.everything_logged())

    def test_owner_controlled_answers_are_checked(self):
        # Review M1: the helper runs in a namespace the owner controls; any other shape is a BackupError.
        for bad in (b'[]', b'{"bytes": "1"}', b'[' * 100000 + b']' * 100000, b'\xff', b'{"bytes": true, "members": 1}'):
            with self.subTest(bad[:20]):
                owner = self.new_owner()
                owner.dir_answers = {('measure', DATA): bad}
                with self.assertRaises(BackupError) as caught:
                    self.make_adapter(owner).backup(self.staging / 'bad', include_images=False)
                self.assertEqual(caught.exception.code, 'job-failed')
                self.assertIn('結果格式不正確', caught.exception.message)


class DirRestoreCase(DirCase):
    def setUp(self):
        super().setUp()
        self.manifest, self.entries = self.run_backup()
        self.original = {rel: snapshot(self.home / rel) for rel in (HTML, DATA)}
        self.extract = self.root / 'extract'
        self.extract.mkdir(mode=0o700)
        extract_entries(self.entries, self.extract)
        self.logs.clear()
        self.phases.clear()

    def mutate(self):
        (self.home / HTML / 'index.php').write_text('changed')
        (self.home / HTML / 'added-after-backup.txt').write_text('new file')
        (self.home / DATA / 'app.sqlite').write_bytes(b'changed')

    def siblings(self, rel):
        parent = (self.home / rel).parent
        name = Path(rel).name
        return sorted(p.name[len(name):] for p in parent.iterdir() if p.name.startswith(name + '.woowbk-'))


class DirRestoreTests(DirRestoreCase):
    def test_inplace_exact_argv_order_and_content(self):
        self.mutate()
        owner = self.new_owner()
        adapter = self.make_adapter(owner)
        adapter.restore(self.manifest, self.extract, mode='inplace')
        argvs = owner.argvs()
        unpack_at = argvs.index(dir_call('unpack', HTML, JOB))
        self.assertEqual(argvs[unpack_at + 1], dir_call('unpack', DATA, JOB))
        self.assertLess(argvs.index([SYSTEMCTL, '--user', 'stop', '--', 'woowbk-demo-app.service',
                                     'woowbk-demo-db.service']), unpack_at,
                        'without stage_dirs() the copies are written once every unit is stopped')
        # Review M3: both copies are written before anything that exists changes (secrets, volumes, the database).
        self.assertLess(unpack_at, min(i for i, a in enumerate(argvs) if a[:3] in ([PODMAN, 'secret', 'create'],
                                                                                   [PODMAN, 'volume', 'rm'])))
        import_at = argvs.index([PODMAN, 'volume', 'import', 'woowbk-demo-files', '-'])
        mount = '/home/appowner/.local/share/containers/storage/volumes/woowbk-demo-files/_data'
        self.assertEqual(argvs[import_at + 1:import_at + 9], [
            # the replaced volume's top directory, put back (adapter _apply_volume_root; Podman 6.1.1)
            [PODMAN, 'volume', 'inspect', '--format', '{{.Mountpoint}}', 'woowbk-demo-files'],
            [PODMAN, 'unshare', 'chown', '--no-dereference', '0:0', '--', mount],
            [PODMAN, 'unshare', 'chmod', '0755', '--', mount],
            [PODMAN, 'volume', 'rm', '-f', 'woowbk-demo-pgdata'],
            [PODMAN, 'ps', '--format', '{{.ID}}'],  # no container may still use a directory (review M5)
            dir_call('swap', HTML, JOB, 'inplace'), dir_call('swap', DATA, JOB, 'inplace'),
            [SYSTEMCTL, '--user', 'start', '--', 'woowbk-demo-db.service']])
        unpack = next(c for c in owner.calls if c['argv'] == dir_call('unpack', HTML, JOB))
        self.assertEqual(unpack['kind'], 'stream', 'GNU tar only ever reads the canonical stream')
        for rel in (HTML, DATA):
            self.assertEqual(snapshot(self.home / rel), self.original[rel], rel)
            self.assertEqual(self.siblings(rel), [f'.woowbk-old-{JOB}'], 'the old copy stays until the job succeeded')
        self.assertEqual(snapshot(self.home / (HTML + f'.woowbk-old-{JOB}'))['added-after-backup.txt'][2], b'new file')
        self.assertEqual(adapter.finish_dirs(), [])
        self.assertEqual(owner.argvs()[-2:], [dir_call('drop', HTML, 'old', JOB), dir_call('drop', DATA, 'old', JOB)])
        self.assertEqual((self.siblings(HTML), self.siblings(DATA)), ([], []))
        self.assertIn(f'已刪除 ~/{HTML}.woowbk-old-{JOB}（原內容）', self.everything_logged())

    def test_destructive_flag_and_discard_after_a_failed_extraction(self):
        owner = self.new_owner()
        owner.dir_fail = {'swap': 11}
        adapter = self.make_adapter(owner)
        with self.assertRaises(BackupError):
            adapter.restore(self.manifest, self.extract, mode='inplace')
        self.assertTrue(adapter.destructive_started)
        self.assertEqual(self.siblings(HTML), [f'.woowbk-new-{JOB}'])
        owner.dir_fail = {}
        self.assertEqual(adapter.discard_dirs(), [])
        self.assertEqual(self.siblings(HTML), [])
        self.assertEqual(snapshot(self.home / HTML), self.original[HTML], 'never touched')

    def test_archive_without_data_dirs_is_incompatible_when_the_catalog_declares_them(self):
        manifest = json.loads(json.dumps(self.manifest))
        del manifest['data_dirs']
        owner = self.new_owner()
        with self.assertRaises(BackupError) as caught:
            self.make_adapter(owner).restore(manifest, self.extract, mode='inplace')
        self.assertEqual(caught.exception.code, 'incompatible')
        self.assertIn(f'主機資料夾 ~/{HTML}', caught.exception.message)
        self.assertEqual(owner.dir_ops, [])
        checks = self.make_adapter(self.new_owner()).preflight(manifest, mode='inplace')
        items = next(c for c in checks if c['id'] == 'woowbk-demo/items')
        self.assertEqual(items['status'], 'fail')

    def test_extra_directories_in_the_archive_are_ignored(self):
        manifest = json.loads(json.dumps(self.manifest))
        manifest['data_dirs'].append({'path': '.ssh', 'entry': 'apps/woowbk-demo/dirs/1.tar'})
        owner = self.new_owner()
        self.make_adapter(owner).restore(manifest, self.extract, mode='inplace')
        self.assertFalse((self.home / '.ssh').exists(), 'the local catalog alone decides what is written')
        checks = self.make_adapter(self.new_owner()).preflight(manifest, mode='inplace')
        extra = next(c for c in checks if c['id'] == 'woowbk-demo/extra')
        self.assertIn('主機資料夾 ~/.ssh', extra['message'])

    def test_hostile_directory_tar_is_refused_before_any_change(self):
        victim = self.extract / 'apps/woowbk-demo/dirs/0.tar'
        from .test_nested import gnu_dir_tar
        victim.write_bytes(gnu_dir_tar([{'name': '.', 'type': tarfile.DIRTYPE, 'mode': 0o755},
                                        {'name': './link', 'type': tarfile.SYMTYPE, 'linkname': str(self.home / '.ssh')},
                                        {'name': './link/authorized_keys', 'data': b'ssh-ed25519 AAAA'}]))
        owner = self.new_owner()
        with self.assertRaises(BackupError) as caught:
            self.make_adapter(owner).restore(self.manifest, self.extract, mode='inplace')
        self.assertEqual(caught.exception.code, 'corrupt-archive')
        self.assertFalse(any(a[:3] == [SYSTEMCTL, '--user', 'stop'] for a in owner.argvs()))
        self.assertEqual(owner.dir_ops, [])
        self.assertFalse((self.home / '.ssh').exists())

    def test_namespace_capacity_is_checked_before_any_change(self):
        owner = self.new_owner()
        owner.id_map = '0 1007 1\n1 10500 10\n'  # a target owner whose subordinate range is too small (ids 0-10)
        adapter = self.make_adapter(owner)
        checks = adapter.preflight(self.manifest, mode='inplace', extracted_dir=self.extract,
                                   entry_sizes={e.path: e.size for e in self.entries})
        failing = [c for c in checks if c['status'] == 'fail']
        self.assertTrue(failing and failing[0]['id'] == 'woowbk-demo/dir-archive', checks)
        self.assertIn('超出這台設備應用帳號可用的 ID 範圍', failing[0]['message'])
        with self.assertRaises(BackupError) as caught:
            self.make_adapter(owner).restore(self.manifest, self.extract, mode='inplace')
        self.assertEqual(caught.exception.code, 'incompatible')
        self.assertLessEqual({op[0] for op in owner.dir_ops}, {'state', 'mounts'}, 'only read: nothing was written')

    def test_preflight_reports_target_state_capacity_and_space(self):
        sizes = {e.path: e.size for e in self.entries}
        checks = self.adapter.preflight(self.manifest, mode='inplace', extracted_dir=self.extract, entry_sizes=sizes)
        by_id = {}
        for check in checks:  # ids repeat with a -<n> suffix: woowbk-demo/dir-target, woowbk-demo/dir-target-2
            by_id.setdefault(re.sub(r'-[0-9]+$', '', check['id'].split('/', 1)[1]), []).append(check)
        self.assertEqual([c['status'] for c in by_id['dir-target']], ['ok', 'ok'])
        self.assertIn(f'整個取代主機資料夾 ~/{HTML}', by_id['dir-target'][0]['message'])
        self.assertTrue(all(c['status'] == 'ok' for c in by_id['dir-ids']))
        self.assertIn('最大 UID', by_id['dir-ids'][0]['message'])
        self.assertIn('應用資料所在磁碟空間足夠', by_id['space'][0]['message'])
        self.assertEqual([c['status'] for c in by_id['dir-mounts']] if 'dir-mounts' in by_id else [], [])
        self.assertNotIn('fail', [c['status'] for c in checks], checks)
        inspect = self.adapter.preflight(self.manifest, mode='inplace', entry_sizes=sizes)  # no extracted archive
        ids = [c for c in inspect if c['id'] == 'woowbk-demo/dir-ids']
        self.assertEqual(len(ids), 1)
        self.assertIn('UID 0–0、1–55000', ids[0]['message'])
        shutil.rmtree(self.home / DATA)
        missing = self.adapter.preflight(self.manifest, mode='inplace')
        self.assertEqual([c['status'] for c in missing if c['id'].startswith('woowbk-demo/dir-target')], ['ok', 'warn'])
        os.mkdir(self.home / (HTML + '.woowbk-old-j20261101T000000Z-00000000'))
        leftover = [c for c in self.adapter.preflight(self.manifest, mode='inplace') if 'dir-leftover' in c['id']]
        self.assertEqual(leftover[0]['status'], 'warn')
        self.self_free_space_check(sizes)

    def self_free_space_check(self, sizes):
        need = sum(sizes.values())
        for free, status in ((2 * need + qp.SPACE_RESERVE - 4096, 'fail'), (2 * need + qp.SPACE_RESERVE + 4096, 'ok')):
            self.free = free
            for mode in ('inplace', 'fresh'):
                owner = self.new_owner(deployed=mode == 'inplace')
                space = [c for c in self.make_adapter(owner).preflight(self.manifest, mode=mode, entry_sizes=sizes)
                         if c['id'] == 'woowbk-demo/space']
                # Review M3: a rollback moves the replaced copy back, so no room for a third copy is required.
                self.assertEqual(space[0]['status'], status, (mode, free))

    def test_a_directory_on_another_filesystem_counts_there(self):
        sizes = {e.path: e.size for e in self.entries}
        html = next(path for path in sizes if path.endswith('/dirs/0.tar'))
        adapter = self.make_adapter()
        checks = []
        adapter._dir_space = {HTML: (4242, sizes[html] + qp.SPACE_RESERVE - 1), DATA: (None, None)}
        home = os.stat(self.home)
        with mock.patch.object(qp.os, 'stat', return_value=home):
            adapter._preflight_space(self.manifest, sizes, lambda *check: checks.append(check))
        self.assertEqual(checks[0][1], 'fail', checks)
        self.assertIn(f'~/{HTML} 所在磁碟需要約', checks[0][2])
        self.assertNotIn('家目錄所在磁碟', checks[0][2], 'the home has room for the rest')

    def test_preflight_refuses_mount_points_podman_storage_and_other_users(self):
        home = '/home/appowner'
        row = {'type': 'dir', 'empty': False, 'mount': False, 'dev': 1, 'free': 1 << 40, 'siblings': [], 'more': 0}
        cases = [
            # Review M2: the directory is a mount point (cannot be renamed), or holds one (moved and deleted with it).
            ('state', lambda o: o.dir_answers.update({('state', '-'): [{**row, 'path': HTML, 'mount': True},
                                                                       {**row, 'path': DATA}]}),
             'dir-target', f'~/{HTML} 是掛載點（另外掛載的檔案系統或 bind mount）'),
            ('mounts', lambda o: o.dir_answers.update({('mounts', DATA): {'mount_root': False, 'mounts': ['cache'],
                                                                         'more_mounts': 0}}),
             'dir-mounts', f'主機資料夾 ~/{DATA} 中有掛載點（~/{DATA}/cache）'),
            # Review L1: a storage.conf moved the Podman storage into a declared directory.
            ('storage', lambda o: setattr(o, 'storage', (f'{home}/{DATA}/storage', f'{home}/{DATA}/storage/volumes')),
             'dir-target', f'主機資料夾 ~/{DATA} 與 Podman 的儲存位置 {home}/{DATA}/storage 重疊'),
            # Review M5: another unit's container (even read-only) keeps the replaced copy after the swap.
            ('in-use', lambda o: o.bind_mounts.extend([
                {'id': 'e' * 12, 'name': 'woowbk-demo-app', 'unit': 'woowbk-demo-app.service', 'source': f'{home}/{HTML}',
                 'rw': True},
                {'id': 'f' * 12, 'name': 'viewer', 'unit': None, 'source': f'{home}/{DATA}', 'rw': False}]),
             'dir-in-use', f'容器 viewer 掛載了主機資料夾 ~/{DATA}；還原替換資料夾後它仍會使用被取代的內容'),
        ]
        for name, setup, check_id, needle in cases:
            with self.subTest(name):
                owner = self.new_owner()
                setup(owner)
                checks = self.make_adapter(owner).preflight(self.manifest, mode='inplace')
                failing = [c for c in checks if c['status'] == 'fail']
                self.assertEqual([re.sub(r'-[0-9]+$', '', c['id']) for c in failing], [f'woowbk-demo/{check_id}'], checks)
                self.assertIn(needle, failing[0]['message'])
        owner = self.new_owner()
        owner.dir_answers = {('state', '-'): [{**row, 'path': HTML, 'mount': True}, {**row, 'path': DATA}]}
        with self.assertRaises(BackupError) as caught:  # also when a caller skipped the preflight
            self.make_adapter(owner).restore(self.manifest, self.extract, mode='inplace')
        self.assertIn('是掛載點，無法以替換資料夾的方式還原', caught.exception.message)
        self.assertEqual({op[0] for op in owner.dir_ops}, {'state'}, 'refused before any change')

    def test_a_container_started_meanwhile_stops_the_restore_before_the_swap(self):
        owner = self.new_owner()

        def started(op, args):
            if op == 'unpack' and args[0] == DATA:
                owner.bind_mounts.append({'id': '1' * 12, 'name': 'late', 'unit': None,
                                          'source': f'/home/appowner/{HTML}', 'rw': True})
        owner.dir_hook = started
        adapter = self.make_adapter(owner)
        with self.assertRaises(BackupError) as caught:
            adapter.restore(self.manifest, self.extract, mode='inplace')
        self.assertIn('容器 late 以可寫入方式掛載了主機資料夾', caught.exception.message)
        self.assertTrue(adapter.destructive_started)
        self.assertNotIn('swap', [op[0] for op in owner.dir_ops], 'nothing swapped')
        self.assertEqual(adapter.discard_dirs(), [])
        for rel in (HTML, DATA):
            self.assertEqual(snapshot(self.home / rel), self.original[rel])
            self.assertEqual(self.siblings(rel), [], 'the new copies are discarded')

    def test_symlinked_target_fails_preflight_and_restore(self):
        shutil.rmtree(self.home / DATA)
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        os.symlink(elsewhere, self.home / DATA)
        checks = self.adapter.preflight(self.manifest, mode='inplace')
        failing = [c for c in checks if c['status'] == 'fail']
        self.assertEqual([c['id'] for c in failing], ['woowbk-demo/dir-target-2'])
        owner = self.new_owner()
        with self.assertRaises(BackupError) as caught:
            self.make_adapter(owner).restore(self.manifest, self.extract, mode='inplace')
        self.assertEqual(caught.exception.code, 'incompatible')
        self.assertEqual([op[0] for op in owner.dir_ops], ['state'], 'refused before any change')
        self.assertFalse(any(a[:3] == [SYSTEMCTL, '--user', 'stop'] for a in owner.argvs()))
        self.assertEqual(os.listdir(elsewhere), [], 'nothing written through the link')


class DirStageTests(DirRestoreCase):
    """Host directories are written before anything stops (CONTRACT section 9, 2026-11-13): stage_dirs() runs while the
    apps still run, restore() only swaps; a failure before the restore's first destructive step removes the copies."""

    def test_copies_are_written_before_any_unit_stops_and_only_swapped_later(self):
        self.mutate()
        owner = self.new_owner()
        adapter = self.make_adapter(owner)
        adapter.stage_dirs(self.manifest, self.extract, mode='inplace')
        self.assertEqual(self.siblings(HTML), [f'.woowbk-new-{JOB}'])
        self.assertEqual(owner.units['woowbk-demo-app.service'], 'active', 'the app still runs')
        self.assertFalse([a for a in owner.argvs() if a[:3] == [SYSTEMCTL, '--user', 'stop']])
        self.assertEqual(snapshot(self.home / HTML)['added-after-backup.txt'][2], b'new file', 'nothing existing changed')
        staged = len(owner.argvs())
        adapter.restore(self.manifest, self.extract, mode='inplace')
        later = owner.argvs()[staged:]
        self.assertFalse([a for a in later if a[:len(UNSHARE) + 1] == [*UNSHARE, 'unpack']], 'not written twice')
        swaps = [i for i, a in enumerate(later) if a[:len(UNSHARE) + 1] == [*UNSHARE, 'swap']]
        stop = later.index([SYSTEMCTL, '--user', 'stop', '--', 'woowbk-demo-app.service', 'woowbk-demo-db.service'])
        self.assertTrue(swaps and all(stop < i for i in swaps))
        for rel in (HTML, DATA):
            self.assertEqual(snapshot(self.home / rel), self.original[rel], rel)
        self.assertEqual(adapter.finish_dirs(), [])
        self.assertEqual((self.siblings(HTML), self.siblings(DATA)), ([], []))

    def test_a_failure_before_the_stop_removes_the_copies_and_changes_nothing(self):
        self.mutate()
        before = {rel: snapshot(self.home / rel) for rel in (HTML, DATA)}
        owner = self.new_owner()
        adapter = self.make_adapter(owner)
        adapter.stage_dirs(self.manifest, self.extract, mode='inplace')
        owner.fail = [('image exists', 125)]  # e.g. the restore refuses before its first destructive step
        with self.assertRaises(BackupError):
            adapter.restore(self.manifest, self.extract, mode='inplace')
        self.assertFalse(adapter.destructive_started)
        self.assertEqual(adapter.discard_dirs(), [])
        self.assertEqual((self.siblings(HTML), self.siblings(DATA)), ([], []))
        self.assertEqual({rel: snapshot(self.home / rel) for rel in (HTML, DATA)}, before)
        self.assertEqual(owner.units['woowbk-demo-app.service'], 'active')

    def test_staging_refuses_what_the_restore_would_refuse(self):
        owner = self.new_owner()
        os.rename(self.home / DATA, self.home / 'elsewhere')
        os.symlink(self.home / 'elsewhere', self.home / DATA)
        with self.assertRaises(BackupError):
            self.make_adapter(owner).stage_dirs(self.manifest, self.extract, mode='inplace')
        self.assertEqual(self.siblings(DATA), [])

    def test_files_digest_of_a_host_directory_is_exact_after_the_swap(self):
        def mutate(entry):
            entry['verify'].append({'id': 'html', 'type': 'files-digest', 'data_dir': HTML, 'exclude': ['*.tmp']})
        entry = dirs_entry(self.paths)
        mutate(entry)
        self.app = catalog.validate_entry(entry, paths=self.paths, user_lookup=user_lookup)
        (self.home / HTML / 'scratch.tmp').write_text('not compared')
        owner = self.new_owner()
        manifest, entries = self.make_adapter(owner).backup(self.staging / 'digest', include_images=False)
        item = manifest['verify_digests'][0]
        self.assertEqual((item['target'], item['exclude']), (f'dir:{HTML}', ['*.tmp']))
        extract = self.root / 'job2' / 'extract'
        extract.mkdir(parents=True)
        extract_entries(entries, extract)
        self.mutate()
        (self.home / HTML / 'scratch.tmp').write_text('changed but excluded')
        owner = self.new_owner()
        adapter = self.make_adapter(owner)
        adapter.stage_dirs(manifest, extract, mode='inplace')
        adapter.restore(manifest, extract, mode='inplace')
        result = adapter.digest_results[0]
        self.assertIs(result['match'], True, result)
        self.assertEqual(result['before']['dirs'] + result['before']['files'] + result['before']['symlinks']
                         + result['before']['other'], result['before']['entries'])
        argvs = owner.argvs()
        digest_at = next(i for i, a in enumerate(argvs) if 'digest' in a and HTML in a)
        self.assertLess(max(i for i, a in enumerate(argvs) if a[:len(UNSHARE) + 1] == [*UNSHARE, 'swap']), digest_at)
        self.assertLess(digest_at, next(i for i, a in enumerate(argvs) if a[:3] == [SYSTEMCTL, '--user', 'start']))


class DirFreshTests(DirRestoreCase):
    def setUp(self):
        super().setUp()
        shutil.rmtree(self.home)
        self.home.mkdir()

    def test_fresh_creates_parents_and_the_directories(self):
        owner = self.new_owner(deployed=False, populate=False)
        adapter = self.make_adapter(owner)
        checks = adapter.preflight(self.manifest, mode='fresh')
        targets = [c for c in checks if c['id'].startswith('woowbk-demo/dir-target')]
        self.assertEqual([c['status'] for c in targets], ['ok', 'ok'])
        self.assertIn('上層資料夾不存在時以應用擁有者身分建立', targets[0]['message'])
        adapter.restore(self.manifest, self.extract, mode='fresh')
        self.assertIn(dir_call('swap', HTML, JOB, 'fresh'), owner.argvs())
        for rel in (HTML, DATA):
            self.assertEqual(snapshot(self.home / rel), self.original[rel])
            self.assertEqual(self.siblings(rel), [])
        self.assertEqual(stat.S_IMODE(os.stat(self.home / '.local/share/woowbk-demo').st_mode), 0o700)
        self.assertIn('已以擁有者身分建立資料夾 ~/.local/share/woowbk-demo', self.everything_logged())
        self.assertEqual(adapter.finish_dirs(), [], 'nothing was moved aside')

    def test_existing_empty_directory_is_replaced_and_non_empty_one_conflicts(self):
        (self.home / DATA).mkdir()
        owner = self.new_owner(deployed=False, populate=False)
        statuses = {c['id']: c['status'] for c in self.make_adapter(owner).preflight(self.manifest, mode='fresh')}
        self.assertEqual(statuses['woowbk-demo/dir-target-2'], 'ok')
        (self.home / DATA / 'keep.txt').write_text('user data')
        checks = self.make_adapter(owner).preflight(self.manifest, mode='fresh')
        conflict = [c for c in checks if c['id'] == 'woowbk-demo/dir-conflict']
        self.assertEqual(conflict[0]['status'], 'fail')
        self.assertIn('沒有刪除任何東西', conflict[0]['message'])
        # Even if the preflight was skipped, restore() refuses it before any change (and the swap would too).
        with self.assertRaises(BackupError) as caught:
            self.make_adapter(owner).restore(self.manifest, self.extract, mode='fresh')
        self.assertEqual(caught.exception.code, 'incompatible')
        self.assertEqual([a for a in owner.argvs() if a[:5] == helper('write')], [], 'no template was installed')
        self.assertEqual((self.home / DATA / 'keep.txt').read_text(), 'user data')

    def test_removing_a_failed_fresh_deployment_removes_its_directories_only(self):
        owner = self.new_owner(deployed=False, populate=False)
        adapter = self.make_adapter(owner)
        adapter.restore(self.manifest, self.extract, mode='fresh')
        parent = (self.home / HTML).parent
        for name in ('html.woowbk-new-jx', f'html.woowbk-new-{JOB}', f'html.woowbk-del-{JOB}', 'html.woowbk-old-jy'):
            parent.joinpath(name).mkdir()
        adapter.remove_fresh()
        self.assertFalse((self.home / HTML).exists())
        self.assertFalse((self.home / DATA).exists())
        # Review L3: only this job's copies go; another job's (or a folder of the user named like one) stays, and a
        # moved-aside copy is never removed here.
        self.assertEqual(self.siblings(HTML), ['.woowbk-new-jx', '.woowbk-old-jy'])


class DirRollbackTests(DirRestoreCase):
    """The rollback moves what a directory held before the failed restore back from its `-old-<job>` copy (review M3:
    no third copy, no extraction); the failed restore's data goes to `-old-<job>-rollback` and is deleted once the
    rollback was verified. A directory the failed restore never changed is left alone; one it replaced without such
    a copy is extracted from the safety backup."""

    def failed_restore(self, swapped=True):
        self.mutate()
        self.pre_restore = {rel: snapshot(self.home / rel) for rel in (HTML, DATA)}
        safety_manifest, safety_entries = self.make_adapter(self.new_owner()).backup(self.staging / 'safety',
                                                                                     include_images=False)
        self.safety = self.root / 'safety-extract'
        self.safety.mkdir(mode=0o700)
        extract_entries(safety_entries, self.safety)
        owner = self.new_owner()
        if swapped:  # fails after both directories were swapped in
            owner.fail = [('start -- woowbk-demo-app.service', 1)]
        else:  # fails writing the first directory
            owner.dir_fail = {'unpack': 11}
        adapter = self.make_adapter(owner)
        with self.assertRaises(BackupError):
            adapter.restore(self.manifest, self.extract, mode='inplace')
        owner.fail, owner.dir_fail = [], {}
        return owner, adapter, safety_manifest

    def rollback(self, owner, failed, safety_manifest):
        adapter = self.make_adapter(owner)
        start = len(owner.dir_ops)
        adapter.restore(safety_manifest, self.safety, mode='inplace', rollback=True,
                        replaced_dirs=failed.swapped_dirs())
        return adapter, owner.dir_ops[start:]

    def test_rollback_after_both_directories_were_swapped(self):
        owner, failed, safety_manifest = self.failed_restore()
        self.assertEqual(failed.swapped_dirs(), {HTML, DATA})
        self.assertEqual(failed.discard_dirs(), [])
        rollback, ops = self.rollback(owner, failed, safety_manifest)
        self.assertEqual([op for op in ops if op[0] not in ('state', 'mounts')],
                         [['revert', HTML, JOB, ROLLBACK], ['revert', DATA, JOB, ROLLBACK]], 'nothing extracted')
        for rel in (HTML, DATA):
            self.assertEqual(snapshot(self.home / rel), self.pre_restore[rel], 'what it held before the restore')
            self.assertEqual(self.siblings(rel), [f'.woowbk-old-{ROLLBACK}'], 'the failed data, until verified')
        self.assertEqual(rollback.finish_dirs(), [])
        for rel in (HTML, DATA):
            self.assertEqual(self.siblings(rel), [], 'the failed restore\'s data is deleted after a verified rollback')
        logged = self.everything_logged()
        self.assertIn(f'已把主機資料夾 ~/{HTML} 還原前的內容移回', logged)
        self.assertIn(f'已刪除 ~/{HTML}.woowbk-old-{ROLLBACK}（還原失敗時寫入的內容）', logged)

    def test_rollback_of_directories_the_failed_restore_never_reached(self):
        owner, failed, safety_manifest = self.failed_restore(swapped=False)
        self.assertEqual(failed.swapped_dirs(), set())
        self.assertEqual(failed.discard_dirs(), [])
        self.assertEqual(self.siblings(HTML), [], 'the partial copy is gone')
        rollback, ops = self.rollback(owner, failed, safety_manifest)
        self.assertEqual({op[0] for op in ops}, {'state'}, 'never changed by the failed restore: left alone')
        self.assertEqual(rollback.finish_dirs(), [])
        for rel in (HTML, DATA):
            self.assertEqual(snapshot(self.home / rel), self.pre_restore[rel])
            self.assertEqual(self.siblings(rel), [])
        self.assertIn(f'主機資料夾 ~/{HTML} 沒有被失敗的還原變更，保留原內容', self.everything_logged())

    def test_rollback_extracts_a_replaced_directory_whose_copy_is_gone(self):
        owner, failed, safety_manifest = self.failed_restore()
        shutil.rmtree(self.home / (DATA + f'.woowbk-old-{JOB}'))  # removed by hand meanwhile
        rollback, ops = self.rollback(owner, failed, safety_manifest)
        self.assertIn(['revert', HTML, JOB, ROLLBACK], ops)
        self.assertIn(['unpack', DATA, ROLLBACK], ops)
        self.assertIn(['swap', DATA, ROLLBACK, 'inplace'], ops)
        self.assertEqual(rollback.finish_dirs(), [])
        for rel in (HTML, DATA):
            self.assertEqual(snapshot(self.home / rel), self.pre_restore[rel], 'from the copy, or the safety backup')
            self.assertEqual(self.siblings(rel), [])

    def test_failed_rollback_reports_where_the_copies_are(self):
        owner, failed, safety_manifest = self.failed_restore()
        rollback = self.make_adapter(owner)
        owner.dir_fail = {'revert': 11}
        with self.assertRaises(BackupError):
            rollback.restore(safety_manifest, self.safety, mode='inplace', rollback=True,
                             replaced_dirs=failed.swapped_dirs())
        owner.dir_fail = {}
        self.assertEqual(rollback.discard_dirs(), [])
        notes = failed.dir_leftovers()
        self.assertEqual(len(notes), 2)
        self.assertIn(f'~/{HTML}.woowbk-old-{JOB}（還原前的原內容，處理完成前請勿刪除）', notes[0])
        self.assertTrue((self.home / HTML).is_dir())

    def test_a_revert_cut_between_its_renames_is_put_back_in_process(self):
        owner, failed, safety_manifest = self.failed_restore()
        rollback = self.make_adapter(owner)

        def cut(op, args):  # the helper dies after its first rename: the directory is missing
            if op == 'revert' and args[0] == HTML:
                os.rename(self.home / HTML, self.home / (HTML + f'.woowbk-old-{ROLLBACK}'))
                owner.dir_fail = {'revert': 137}
        owner.dir_hook = cut
        with self.assertRaises(BackupError):
            rollback.restore(safety_manifest, self.safety, mode='inplace', rollback=True,
                             replaced_dirs=failed.swapped_dirs())
        owner.dir_fail, owner.dir_hook = {}, None
        self.assertEqual(rollback.discard_dirs(), [])
        self.assertEqual(snapshot(self.home / HTML), self.pre_restore[HTML], 'the content before the restore first')
        self.assertEqual(self.siblings(HTML), [f'.woowbk-old-{ROLLBACK}'])


class DirRecoveryTests(DirRestoreCase):
    """A job killed at any step (SIGKILL: nothing in-process ran) leaves a state the recovery settles: a missing
    directory gets its moved-aside copy back, new copies go, the only copy of earlier content is never deleted."""

    def kill_at(self, step, rollback=False):
        """Lay out HTML as a job killed at `step` would have left it (real helper, real renames)."""
        owner = self.new_owner()
        adapter = self.make_adapter(owner)
        token = ROLLBACK if rollback else JOB
        path = self.extract / self.manifest['data_dirs'][0]['entry']
        ids = adapter.owner_ids()
        with nested.pipe_from(lambda out: nested.stream_dir(path, out, ids)) as feed:
            adapter.runner.dir_unpack(HTML, token, input=feed)
        base, old = self.home / HTML, self.home / (HTML + f'.woowbk-old-{token}')
        new = self.home / (HTML + f'.woowbk-new-{token}')
        if step == 'during-unpack':
            (new / 'index.php').unlink()  # a partial copy
        elif step == 'between-renames':
            os.rename(base, old)
        elif step == 'after-swap':
            os.rename(base, old)
            os.rename(new, base)
        elif step == 'during-finish':  # drop renames the old copy to `-del-` first, then deletes it (review L4)
            os.rename(base, old)
            os.rename(new, base)
            doomed = self.home / (HTML + f'.woowbk-del-{token}')
            os.rename(old, doomed)
            shutil.rmtree(doomed / 'config')
        return owner

    def recover(self, owner):
        adapter = self.make_adapter(owner)
        notes = adapter.recover_dirs()
        return notes

    def test_every_interruption_point_ends_safe(self):
        restored = self.original[HTML]
        for step, content, kept in (('during-unpack', 'pre', []), ('between-renames', 'pre', []),
                                    ('after-swap', 'restored', [f'.woowbk-old-{JOB}']),
                                    ('during-finish', 'restored', [])):
            with self.subTest(step):
                shutil.rmtree(self.home)
                self.home.mkdir()
                self.populate(marker='pre')
                pre = snapshot(self.home / HTML)
                owner = self.kill_at(step)
                notes = self.recover(owner)
                self.assertEqual(snapshot(self.home / HTML), pre if content == 'pre' else restored)
                self.assertEqual(self.siblings(HTML), kept)
                self.assertEqual(snapshot(self.home / DATA)['app.sqlite'][2][:15], b'SQLite format 3')
                if kept:
                    self.assertIn(f'~/{HTML}.woowbk-old-{JOB}', ' '.join(notes))
                if step == 'between-renames':
                    self.assertIn(f'已把 ~/{HTML} 移回還原前的原內容', ' '.join(notes))
                if step == 'during-finish':
                    self.assertIn(f'已刪除先前沒刪完的 ~/{HTML}.woowbk-del-{JOB}', ' '.join(notes))
                    self.assertNotIn('保留', ' '.join(notes), 'a half-deleted copy is never reported as kept content')
                again = self.recover(self.new_owner(populate=False))
                self.assertEqual(snapshot(self.home / HTML), pre if content == 'pre' else restored, 'idempotent')
                self.assertEqual(self.siblings(HTML), kept)
                self.assertFalse([n for n in again if '已移除' in n or '移回' in n])

    def test_a_dead_rollback_is_undone_step_by_step_and_keeps_every_copy(self):
        shutil.rmtree(self.home)
        self.home.mkdir()
        self.populate(marker='pre')
        pre = snapshot(self.home / HTML)
        owner = self.kill_at('after-swap')  # the restore swapped HTML (the original is the -old-<job> copy)
        failed_content = snapshot(self.home / HTML)
        self.kill_at('between-renames', rollback=True)  # then the rollback was killed between its renames
        notes = ' '.join(self.recover(self.new_owner(populate=False)))
        self.assertEqual(snapshot(self.home / HTML), pre, 'the content before the restore comes back (review L4)')
        self.assertEqual(self.siblings(HTML), [f'.woowbk-old-{ROLLBACK}'])
        self.assertEqual(snapshot(self.home / (HTML + f'.woowbk-old-{ROLLBACK}')), failed_content, 'kept, reported')
        self.assertIn(f'已把 ~/{HTML} 移回還原前的原內容（~/{HTML}.woowbk-old-{JOB}）', notes)
        self.assertIn(f'~/{HTML} 還原失敗時寫入的內容保留在 ~/{HTML}.woowbk-old-{ROLLBACK}', notes)
        self.assertTrue(owner)

    def test_fresh_deployment_killed_during_its_extraction(self):
        shutil.rmtree(self.home)
        self.home.mkdir()
        owner = self.new_owner(deployed=False, populate=False)
        adapter = self.make_adapter(owner)
        path = self.extract / self.manifest['data_dirs'][1]['entry']
        with nested.pipe_from(lambda out: nested.stream_dir(path, out, adapter.owner_ids())) as feed:
            adapter.runner.dir_unpack(DATA, JOB, input=feed)
        notes = self.recover(owner)
        self.assertFalse((self.home / DATA).exists())
        self.assertEqual(self.siblings(DATA), [])
        self.assertIn(f'已移除沒寫完或未換上的 ~/{DATA}.woowbk-new-{JOB}', ' '.join(notes))

    def test_unreadable_state_is_reported_not_guessed(self):
        owner = self.new_owner()
        owner.dir_fail = {'state': 125}
        notes = self.recover(owner)
        self.assertEqual(len(notes), 1)
        self.assertIn('需人工確認', notes[0])
        self.assertEqual([op[0] for op in owner.dir_ops], ['state'])


class DirColdDatabaseTests(DirRestoreCase):
    """The cold pattern: no pg_dump entry; the database unit is a writer and its data directory a host directory."""
    cold = True

    def test_inplace_restore_without_database_steps(self):
        self.mutate()
        owner = self.new_owner()
        adapter = self.make_adapter(owner)
        adapter.restore(self.manifest, self.extract, mode='inplace')
        text = ' '.join(owner.text(a) for a in owner.argvs())
        self.assertNotIn('pg_restore', text)
        self.assertNotIn('pg_isready', text)
        masked = [a for a in owner.argvs() if a[:3] == [SYSTEMCTL, '--user', 'mask']]
        self.assertEqual(masked, [[SYSTEMCTL, '--user', 'mask', '--', 'woowbk-demo-db.service', 'woowbk-demo-app.service']],
                         'without a pg_dump database every unit stays masked until the data is in place')
        starts = [a[-1] for a in owner.argvs() if a[:3] == [SYSTEMCTL, '--user', 'start']]
        self.assertEqual(starts, ['woowbk-demo-db.service', 'woowbk-demo-app.service'])
        self.assertEqual(snapshot(self.home / DATA), self.original[DATA])


if __name__ == '__main__':
    unittest.main()


HOME = '/home/appowner'
BROWSER = {'id': 'a' * 12, 'name': 'woowbk-files', 'unit': 'woowbk-files.service', 'source': HOME, 'rw': True}


class PauseOtherServicesTests(DirRestoreCase):
    """D10 (X-AD-14, X-AD-50; HAOS parity 2026-11-25): the restore of a converted HA backup pauses the other services that use
    what it replaces (a folder, the whole home, a volume), says which in its confirmation, and starts them again; what no
    service started cannot be started again and stops this app, as an ordinary restore does."""

    def setUp(self):
        super().setUp()
        self.owner = self.new_owner()
        self.owner.units['woowbk-files.service'] = 'active'
        self.owner.bind_mounts = [dict(BROWSER)]

    def converted(self, owner=None, planned=('woowbk-files.service',)):
        """An adapter of the restore of a converted HA backup; `planned` is the list the confirmation held (flows hands the job's
        list to every adapter it makes; the adapter of the check sets its own)."""
        adapter = self.make_adapter(owner or self.owner)
        adapter.ha_import = True
        adapter.planned_pauses = frozenset(planned)
        return adapter

    def stops(self, owner=None):
        return [a[4:] for a in (owner or self.owner).argvs() if a[:3] == [SYSTEMCTL, '--user', 'stop']]

    def test_an_ordinary_restore_still_refuses_to_go_on_with_another_service_using_the_data(self):
        checks = self.make_adapter(self.owner).preflight(self.manifest, mode='inplace')
        self.assertEqual([c['status'] for c in checks if c['id'].startswith('woowbk-demo/dir-in-use')], ['fail'])
        adapter = self.make_adapter(self.owner)
        self.assertEqual(adapter.restore_issues, [])
        with self.assertRaises(BackupError) as caught:
            adapter.backup(self.staging / 'ordinary', include_images=False, keep_stopped=True)
        self.assertEqual(caught.exception.code, 'incompatible')
        self.assertEqual(self.stops(), [], 'nothing was paused')

    def test_the_check_lists_the_services_in_one_line_to_confirm_and_names_them(self):
        adapter = self.converted()
        checks = adapter.preflight(self.manifest, mode='inplace')
        mine = [c for c in checks if c['id'].startswith('woowbk-demo/dir-in-use')]
        self.assertEqual([c['status'] for c in mine], ['warn'])
        self.assertIn('woowbk-files', mine[0]['message'])
        self.assertIn('自動啟動', mine[0]['message'])
        self.assertEqual([c['status'] for c in checks if c['status'] == 'fail'], [])
        (issue,) = adapter.restore_issues
        self.assertEqual((issue.id, issue.level, issue.names), ('restore.pauses', 'confirm', ('woowbk-files',)))
        self.assertRegex(issue.key('woowbk-demo'), r'^restore\.pauses:[0-9a-f]{16}$')

    def test_one_more_service_is_another_confirmation_key(self):
        first = self.converted()
        first.preflight(self.manifest, mode='inplace')
        self.owner.units['woowbk-sync.service'] = 'active'
        self.owner.bind_mounts.append({'id': 'b' * 12, 'name': 'woowbk-sync', 'unit': 'woowbk-sync.service',
                                       'source': f'{HOME}/{DATA}', 'rw': False})
        second = self.converted()
        second.preflight(self.manifest, mode='inplace')
        self.assertEqual(second.restore_issues[0].names, ('woowbk-files', 'woowbk-sync'))
        self.assertNotEqual(first.restore_issues[0].key('woowbk-demo'), second.restore_issues[0].key('woowbk-demo'))

    def test_nobody_using_the_data_means_no_line_to_confirm(self):
        self.owner.bind_mounts = []
        adapter = self.converted()
        checks = adapter.preflight(self.manifest, mode='inplace')
        self.assertEqual(adapter.restore_issues, [])
        self.assertEqual([c for c in checks if c['id'].startswith('woowbk-demo/dir-in-use')], [])

    def test_a_volume_another_service_writes_to_is_in_the_same_line(self):
        self.owner.bind_mounts = [{'id': 'c' * 12, 'name': 'woowbk-sync', 'unit': 'woowbk-sync.service',
                                   'volume': 'woowbk-demo-files', 'rw': True},
                                  {'id': 'd' * 12, 'name': 'reader', 'unit': 'reader.service',
                                   'volume': 'woowbk-demo-files', 'rw': False}]
        self.owner.units.update({'woowbk-sync.service': 'active', 'reader.service': 'active'})
        adapter = self.converted()
        adapter.preflight(self.manifest, mode='inplace')
        self.assertEqual(adapter.restore_issues[0].names, ('woowbk-sync',), 'a read-only mount of a volume is no writer')

    def test_a_container_no_service_started_cannot_be_paused_and_stops_this_app(self):
        self.owner.bind_mounts = [{'id': 'e' * 12, 'name': 'viewer', 'unit': None, 'source': f'{HOME}/{DATA}', 'rw': False}]
        adapter = self.converted()
        checks = adapter.preflight(self.manifest, mode='inplace')
        failing = [c for c in checks if c['status'] == 'fail']
        self.assertEqual([c['id'] for c in failing], ['woowbk-demo/dir-in-use'])
        self.assertIn('容器 viewer 不是由服務啟動的，無法自動暫停', failing[0]['message'])
        self.assertEqual(adapter.restore_issues, [])
        with self.assertRaises(BackupError) as caught:
            self.converted().backup(self.staging / 'blocked', include_images=False, keep_stopped=True)
        self.assertEqual(caught.exception.code, 'incompatible')
        self.assertIn('容器 viewer 不是由服務啟動的', caught.exception.message)
        self.assertEqual(self.stops(), [], 'nothing was stopped')

    def test_the_pre_restore_copy_pauses_them_first_and_hands_them_on(self):
        adapter = self.converted()
        adapter.backup(self.staging / 'copy', include_images=False, keep_stopped=True)
        stops = self.stops()
        self.assertEqual(stops[0], ['woowbk-files.service'], 'the other service is paused first, in a call of its own')
        self.assertEqual(self.owner.units['woowbk-files.service'], 'inactive')
        self.assertEqual(adapter.paused, ['woowbk-files.service'])
        self.assertIn('woowbk-files.service', adapter.kept_stopped)
        recorded = [call for call in self.hook_calls if 'paused:woowbk-files.service' in call]
        self.assertTrue(recorded and 'woowbk-demo-app.service' in recorded[0],
                        'it was listed for the recovery before it stopped, together with the writers (marked as paused)')
        self.assertIn('paused:woowbk-files.service', self.hook_calls[-1], 'and stays listed while it is paused')

    def test_a_failing_pre_restore_copy_starts_them_again(self):
        self.owner.fail.append(('pg_dump', 1))
        adapter = self.converted()
        with self.assertRaises(BackupError):
            adapter.backup(self.staging / 'failing', include_images=False, keep_stopped=True)
        self.assertEqual(self.owner.units['woowbk-files.service'], 'active')
        self.assertEqual(adapter.paused, [])
        self.assertEqual(self.hook_calls[-1], [], 'nothing is left in the record')

    def test_the_restore_takes_over_what_the_copy_paused_and_starts_it_again(self):
        copy = self.converted()
        copy.backup(self.staging / 'copy', include_images=False, keep_stopped=True)
        restore = self.converted()
        restore.take_over(copy.kept_stopped, 12.0)
        self.assertEqual(restore.paused, ['woowbk-files.service'])
        self.assertEqual(restore._taken_over, ['woowbk-demo-app.service'])
        restore.restore(self.manifest, self.extract, mode='inplace')
        self.assertEqual(self.owner.units['woowbk-files.service'], 'inactive', 'paused until the app is checked')
        started, failed = restore.resume_paused()
        self.assertEqual((started, failed), (['woowbk-files.service'], []))
        self.assertEqual(self.owner.units['woowbk-files.service'], 'active')
        self.assertEqual(restore.paused, [])
        self.assertEqual(self.hook_calls[-1], [])

    def test_without_a_pre_restore_copy_the_restore_pauses_them_before_the_swap(self):
        adapter = self.converted()
        adapter.preflight(self.manifest, mode='inplace')
        adapter.restore(self.manifest, self.extract, mode='inplace')
        self.assertEqual(adapter.paused, ['woowbk-files.service'])
        argvs = self.owner.argvs()
        pause = argvs.index([SYSTEMCTL, '--user', 'stop', '--', 'woowbk-files.service'])
        self.assertLess(pause, argvs.index(dir_call('swap', HTML, JOB, 'inplace')), 'paused before the first swap')
        self.assertFalse(any('匯入期間有新的服務' in note for note in adapter.warnings),
                         'it was in the confirmation: nothing unexpected to say')

    def test_a_service_that_started_after_the_confirmation_stops_this_app_and_asks_again(self):
        """D10 (X-AD-14): a service the customer never saw is not paused behind their back. The restore stops here, before
        anything has changed, with the new list as the line to confirm."""
        self.owner.bind_mounts = []
        adapter = self.converted()
        adapter.preflight(self.manifest, mode='inplace')  # nobody uses the data yet: the confirmation holds no service ...
        self.assertEqual(adapter.planned_pauses, frozenset())
        self.owner.bind_mounts = [dict(BROWSER)]  # ... and now a service does
        with self.assertRaises(BackupError) as caught:
            adapter.restore(self.manifest, self.extract, mode='inplace')
        self.assertEqual(caught.exception.code, 'confirmation-required')
        (issue,) = caught.exception.issues
        self.assertEqual((issue.id, issue.level, issue.names), ('restore.pauses', 'confirm', ('woowbk-files',)))
        self.assertEqual(caught.exception.details['apps']['woowbk-demo'][0]['items'], ['woowbk-files'])
        self.assertFalse(adapter.destructive_started)
        self.assertEqual(self.stops(), [], 'nothing was stopped, the service runs on')
        self.assertEqual(self.owner.units['woowbk-files.service'], 'active')
        self.assertEqual(adapter.paused, [])

    def test_the_new_line_is_the_one_the_next_check_will_list(self):
        """So that confirming it once is enough: the key of the refusal's line is the key of the next check's line."""
        self.owner.bind_mounts = []
        adapter = self.converted()
        adapter.preflight(self.manifest, mode='inplace')
        self.owner.bind_mounts = [dict(BROWSER)]
        with self.assertRaises(BackupError) as caught:
            adapter.restore(self.manifest, self.extract, mode='inplace')
        again = self.converted()
        again.preflight(self.manifest, mode='inplace')
        self.assertEqual(caught.exception.issues[0].key('woowbk-demo'), again.restore_issues[0].key('woowbk-demo'))

    def test_the_pre_restore_copy_does_not_pause_a_service_that_is_not_in_the_confirmation(self):
        adapter = self.converted(planned=())
        with self.assertRaises(BackupError) as caught:
            adapter.backup(self.staging / 'unconfirmed', include_images=False, keep_stopped=True)
        self.assertEqual(caught.exception.code, 'confirmation-required')
        self.assertEqual(caught.exception.issues[0].names, ('woowbk-files',))
        self.assertEqual(self.stops(), [], 'nothing was stopped, not even the app')
        self.assertEqual(self.owner.units['woowbk-demo-app.service'], 'active')

    def test_a_service_of_the_confirmation_that_stopped_meanwhile_is_no_reason_to_ask_again(self):
        self.owner.bind_mounts = [dict(BROWSER)]
        adapter = self.converted(planned=('woowbk-files.service', 'woowbk-sync.service'))  # woowbk-sync is not running any more
        adapter.backup(self.staging / 'subset', include_images=False, keep_stopped=True)
        self.assertEqual(adapter.paused, ['woowbk-files.service'])

    def test_one_more_service_than_the_confirmation_lists_the_whole_new_list(self):
        self.owner.units['woowbk-sync.service'] = 'active'
        self.owner.bind_mounts.append({'id': 'b' * 12, 'name': 'woowbk-sync', 'unit': 'woowbk-sync.service',
                                       'source': f'{HOME}/{DATA}', 'rw': True})
        adapter = self.converted()  # the confirmation holds woowbk-files only
        with self.assertRaises(BackupError) as caught:
            adapter.backup(self.staging / 'more', include_images=False, keep_stopped=True)
        self.assertEqual(caught.exception.issues[0].names, ('woowbk-files', 'woowbk-sync'))
        self.assertEqual(self.stops(), [])

    def test_a_service_that_starts_in_the_middle_of_the_restore_is_refused_not_paused(self):
        """After the first destructive step the restore cannot ask the customer: the service is not paused behind their back, the
        restore of this app fails and rolls back (as an ordinary restore does for a container that uses a replaced folder)."""
        self.owner.bind_mounts = []
        adapter = self.converted(planned=())
        adapter.preflight(self.manifest, mode='inplace')

        def appears(op, _args):
            if op == 'unpack':
                self.owner.bind_mounts = [dict(BROWSER)]
        self.owner.dir_hook = appears
        with self.assertRaises(BackupError) as caught:
            adapter.restore(self.manifest, self.extract, mode='inplace')
        self.assertEqual(caught.exception.code, 'confirmation-required')
        self.assertTrue(adapter.destructive_started, 'the restore had begun: the job rolls this app back')
        self.assertTrue(self.stops(), 'the app itself was stopped')
        self.assertNotIn('woowbk-files.service', [unit for call in self.stops() for unit in call])
        self.assertEqual(self.owner.units['woowbk-files.service'], 'active')
        self.assertEqual(adapter.paused, [])

    def test_a_rollback_pauses_what_uses_the_data_without_asking(self):
        """A rollback has to finish: it pauses what it finds, the job starts it again afterwards (`strict` False)."""
        strict = self.converted(planned=())
        with self.assertRaises(BackupError) as caught:
            strict.pause_foreign(when='還原')
        self.assertEqual(caught.exception.code, 'confirmation-required')
        self.assertEqual(self.stops(), [])
        rollback = self.converted(planned=())
        self.assertEqual(rollback.pause_foreign(when='還原', strict=False), ['woowbk-files.service'])
        self.assertEqual(rollback.paused, ['woowbk-files.service'])

    def test_a_service_that_cannot_be_paused_stops_this_app_and_runs_on(self):
        self.owner.fail.append(('stop -- woowbk-files.service', 1))
        adapter = self.converted()
        with self.assertRaises(BackupError):
            adapter.backup(self.staging / 'nostop', include_images=False, keep_stopped=True)
        self.assertEqual(self.owner.units['woowbk-demo-app.service'], 'active', 'the app was not stopped')

    def test_what_is_still_stopped_stays_listed_when_it_does_not_start(self):
        adapter = self.converted()
        adapter.backup(self.staging / 'copy', include_images=False, keep_stopped=True)
        self.owner.fail_units.add('woowbk-files.service')
        started, failed = adapter.resume_paused()
        self.assertEqual((started, failed), ([], ['woowbk-files.service']))
        self.assertEqual(adapter.paused, ['woowbk-files.service'])
        self.assertIn('paused:woowbk-files.service', self.hook_calls[-1])

    def test_only_service_names_are_ever_started_again(self):
        adapter = self.converted()
        failed = adapter.start_paused(['woowbk-files.service', '../x.service', 'a b.service', 'timers.target', ''])
        self.assertEqual(failed, ['../x.service', 'a b.service', 'timers.target', ''])
        self.assertEqual(self.owner.units['woowbk-files.service'], 'active')
        self.assertEqual([a[4:] for a in self.owner.argvs() if a[:3] == [SYSTEMCTL, '--user', 'start']],
                         [['woowbk-files.service']])

    def test_a_unit_list_may_name_the_apps_own_units_and_the_paused_ones(self):
        adapter = self.converted()
        self.owner.units['woowbk-files.service'] = 'inactive'
        failed = adapter.start_units(['woowbk-demo-app.service', 'woowbk-files.service'])
        self.assertEqual(failed, [])
        self.assertEqual(self.owner.units['woowbk-files.service'], 'active')
