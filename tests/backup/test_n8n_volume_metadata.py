"""Offline n8n volume boundary. Only the external runner is synthetic."""
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest

from woowbackup import nested, podman
from woowbackup.adapters import quadlet_postgres as qp
from woowbackup.errors import BackupError

NAME = 'mig-n8n-data'
NS = 1700000000123456789


def sample(root=False, stamp='1700000000.123456789'):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.PAX_FORMAT) as tar:
        if root:
            item = tarfile.TarInfo('.')
            item.uid, item.gid, item.mode = os.getuid(), os.getgid(), 0o750
            item.type, item.pax_headers = tarfile.DIRTYPE, {'mtime': stamp}
            tar.addfile(item)
        item = tarfile.TarInfo('fixture')
        item.size, item.mode = 4, 0o600
        tar.addfile(item, io.BytesIO(b'test'))
    return out.getvalue()


class Local:
    """Replace Podman with canned transport. The Python owner helper runs without unshare."""
    def __init__(self, home):
        self.home, self.uid = str(home), os.getuid()
        self.mount = home / '.local/share/containers/storage/volumes' / NAME / '_data'
        # Keep every parent private even when the caller uses umask 0002.
        parent = Path(home)
        for part in self.mount.relative_to(parent).parts:
            parent = parent / part
            parent.mkdir(mode=0o700)
        self.mount.chmod(0o750)
        os.utime(self.mount, ns=(NS, NS))
        self.data = sample()
        self.calls = []

    def podman(self, *args, **kwargs):
        self.calls.append(tuple(args[:2]))
        if args[:2] == ('volume', 'exists'):
            return podman.Result(1, b'', b'')
        if args[:2] in (('volume', 'rm'), ('volume', 'create'), ('unshare', 'chown'), ('unshare', 'chmod')):
            # No engine operation. Never delete, replace, chown, or chmod a volume.
            return podman.Result(0, b'', b'')
        if args[:2] == ('volume', 'import'):
            with tarfile.open(fileobj=io.BytesIO(kwargs['input'].read())) as tar:
                with (self.mount / 'fixture').open('xb') as f:
                    f.write(tar.extractfile('fixture').read())
            return podman.Result(0, b'', b'')
        if args[:2] == ('volume', 'inspect'):
            return podman.Result(0, os.fsencode(self.mount) + b'\n', b'')
        if args[:2] == ('unshare', 'cat'):
            return podman.Result(0, b'0 1100 1\n1 100000 65536\n', b'')
        if args[:2] == ('unshare', podman.PYTHON):
            proc = subprocess.run([sys.executable, '-ISB', *args[args.index('-c'):]],
                                  cwd=self.home, env={'HOME': self.home}, input=b'', capture_output=True, timeout=5)
            if proc.returncode:
                raise BackupError('job-failed', 'root metadata refused')
            return podman.Result(0, proc.stdout, b'')
        raise AssertionError(args[:2])

    def volume_pack(self, mountpoint, *, stdout, **kwargs):
        if mountpoint != str(self.mount):
            raise AssertionError(mountpoint)
        for i in range(0, len(self.data), 257):
            stdout.write(self.data[i:i + 257])


class N8nVolumeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        (self.folder / 'volumes').mkdir()
        self.runner = Local(self.folder)
        app = types.SimpleNamespace(id='mig-n8n', name='fixture', volumes=[{'name': NAME}], postgres=[],
                                    data_dirs=[], secrets=[], config_files=[], units=[], health=[])
        self.adapter = qp.QuadletPostgresAdapter(app, self.runner, lambda msg: None)

    def test_export_preserves_leading_root_nanoseconds_and_body(self):
        exported = self.adapter._export_volume(NAME, self.folder)['file']
        self.assertEqual(nested.volume_root(exported), (os.getuid(), os.getgid(), 0o750))
        with tarfile.open(exported) as tar:
            self.assertEqual(tar.getnames(), ['.', 'fixture'])
            self.assertEqual(tar.getmembers()[0].pax_headers['mtime'], '1700000000.123456789')
            self.assertEqual(tar.extractfile('fixture').read(), b'test')
        self.assertEqual(self.runner.mount.stat().st_mtime_ns, NS)

    def test_restore_root_after_import_preserves_exact_ns(self):
        path = self.folder / 'source.tar'
        path.write_bytes(sample(root=True))
        self.runner.mount.chmod(0o700)
        self.adapter._recreate_volume(NAME, path)
        self.assertEqual((self.runner.mount / 'fixture').read_bytes(), b'test')
        root = self.runner.mount.stat()
        self.assertEqual(root.st_mtime_ns, NS)
        self.assertEqual((root.st_uid, root.st_gid, root.st_mode & 0o777), (os.getuid(), os.getgid(), 0o750))

    def test_export_existing_exact_root_is_not_duplicated(self):
        self.runner.data = sample(root=True)
        tar = self.adapter._export_volume(NAME, self.folder)['file']
        self.assertEqual(tar.read_bytes(), self.runner.data)

    def test_conflicting_existing_root_fails_export(self):
        self.runner.data = sample(root=True, stamp='1700000000.123456788')
        with self.assertRaises(BackupError):
            self.adapter._export_volume(NAME, self.folder)

    def test_legacy_archive_is_readable_but_never_claims_a_root(self):
        path = self.folder / 'legacy.tar'
        path.write_bytes(sample())
        self.adapter._recreate_volume(NAME, path)
        self.assertEqual((self.runner.mount / 'fixture').read_bytes(), b'test')
        self.assertIsNone(nested.volume_root(path))

    def test_fractional_nanoseconds_refuse_before_target_changes(self):
        path = self.folder / 'bad.tar'
        path.write_bytes(sample(root=True, stamp='1700000000.1234567891'))
        with self.assertRaises(BackupError):
            self.adapter._recreate_volume(NAME, path)
        self.assertNotIn(('volume', 'rm'), self.runner.calls)

    def test_mismatched_volume_and_wrong_owner_refused(self):
        self.runner.mount = self.runner.mount.parent / 'other'
        self.runner.mount.mkdir()
        with self.assertRaises(BackupError):
            self.adapter._export_volume(NAME, self.folder)
        self.runner.mount = self.runner.mount.parent / '_data'
        self.runner.uid += 1
        with self.assertRaises(BackupError):
            self.adapter._export_volume(NAME, self.folder)

    def test_linked_volume_refused_before_content_read(self):
        target = self.runner.mount.parent / 'other'
        self.runner.mount.rename(target)
        self.runner.mount.symlink_to(target, target_is_directory=True)
        with self.assertRaises(BackupError):
            self.adapter._export_volume(NAME, self.folder)
        self.assertFalse(any((self.folder / 'volumes').iterdir()))
        self.assertEqual(target.stat().st_mtime_ns, NS)

    def test_linked_parent_refused(self):
        parent = self.runner.mount.parent
        parent.rename(parent.with_name('other'))
        parent.symlink_to('other', target_is_directory=True)
        with self.assertRaises(BackupError):
            self.adapter._export_volume(NAME, self.folder)

    def test_source_change_during_export_fails(self):
        write = self.runner.volume_pack
        def moving(*args, **kwargs):
            write(*args, **kwargs)
            os.utime(self.runner.mount, ns=(NS + 1, NS + 1))
        self.runner.volume_pack = moving
        with self.assertRaises(BackupError):
            self.adapter._export_volume(NAME, self.folder)

    def test_unregistered_volume_cannot_use_a_different_root(self):
        self.adapter.app.volumes = []
        with self.assertRaises(BackupError):
            self.adapter._export_volume(NAME, self.folder)
        self.assertEqual(self.runner.calls, [])

    def test_replaced_target_is_refused_before_metadata_write(self):
        path = self.folder / 'source.tar'
        path.write_bytes(sample(True))
        original = self.runner.podman

        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            if args[:2] == ('volume', 'import'):
                self.runner.mount.rename(self.runner.mount.with_name('retained'))
                self.runner.mount.mkdir(mode=0o700)
            return result

        self.runner.podman = changed
        with self.assertRaises(BackupError):
            self.adapter._recreate_volume(NAME, path)
        self.assertEqual(self.runner.mount.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.runner.mount.with_name('retained') / 'fixture').read_bytes(), b'test')

    def test_export_empty_or_truncated_refused(self):
        self.runner.data = b''
        with self.assertRaises(BackupError):
            self.adapter._export_volume(NAME, self.folder)

    def test_zero_record_volume_still_gets_a_root(self):
        self.runner.data = bytes(1024)
        path = self.adapter._export_volume(NAME, self.folder)['file']
        with tarfile.open(path) as tar:
            self.assertEqual(tar.getnames(), ['.'])
