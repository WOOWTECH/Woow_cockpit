"""Real owner-side PAX export and canonical restore, without a Podman/VM dependency.

Only the runuser/unshare transport is removed. GNU tar, fd walks, metadata, and nested archive checks execute.
The existing adapter tests cover writer recovery and routing of backup/safety/kept copies through this producer.
"""
import hashlib
import io
import os
import socket
import stat
import subprocess
import tarfile
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from woowbackup import nested, podman
from woowbackup.errors import BackupError
from .test_podman import EXPECTED_PREFIX, Recorder, UnshareLocalRunner, owner_lookup


STAMP = 1_700_000_000_123_456_789


def inventory(root):
    """Independent full member inventory; compare inode equivalence by names, never by host inode number."""
    rows, inodes = {}, {}
    for folder, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(folder) / name
            rel = str(path.relative_to(root))
            st = path.lstat()
            inode = (st.st_dev, st.st_ino)
            if not stat.S_ISDIR(st.st_mode):
                inodes.setdefault(inode, []).append(rel)
            rows[rel] = {'type': stat.S_IFMT(st.st_mode), 'mode': stat.S_IMODE(st.st_mode),
                         'uid': st.st_uid, 'gid': st.st_gid, 'mtime_ns': st.st_mtime_ns,
                         'size': st.st_size if stat.S_ISREG(st.st_mode) else 0,
                         'sha256': hashlib.sha256(path.read_bytes()).hexdigest() if stat.S_ISREG(st.st_mode) else '',
                         'link': os.readlink(path) if stat.S_ISLNK(st.st_mode) else '',
                         'xattrs': {k: os.getxattr(path, k, follow_symlinks=False)
                                    for k in os.listxattr(path, follow_symlinks=False) if k.startswith('user.')}}
    for names in inodes.values():
        for name in names:
            rows[name]['hardlinks'] = sorted(names)
    return rows


class VolumePackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.volume = self.home / 'volume'
        self.volume.mkdir()
        self.local = UnshareLocalRunner()
        self.runner = podman.OwnerRunner('appowner', runner=self.local, user_lookup=owner_lookup(str(self.home)))

    def pack(self, path=None, **kwargs):
        dest = self.home / 'export.tar'
        with dest.open('wb') as out:
            self.runner.volume_pack(str(path or self.volume), stdout=out, **kwargs)
        return dest

    def fixture(self):
        # Deliberately create names in the opposite order to the expected hardlink representative.
        (self.volume / 'z-original').write_bytes(b'same-length-content')
        os.link(self.volume / 'z-original', self.volume / 'a-hardlink')
        folder = self.volume / 'middle'
        folder.mkdir(mode=0o2750)
        (folder / 'z-nested').write_bytes(b'nested')
        os.link(folder / 'z-nested', folder / 'a-nested')
        os.symlink('../a-hardlink', folder / 'symlink')
        (self.volume / '.hidden').write_bytes(b'hidden')
        (self.volume / 'empty').mkdir(mode=0o710)
        os.mkfifo(self.volume / 'fifo', 0o640)
        (self.volume / ('L' * 200)).write_bytes(b'long path')
        # An option, line break, and tab are data, never GNU tar options or files-from separators.
        (self.volume / '--checkpoint-action=exec=SHOULD_NOT_RUN').write_bytes(b'option')
        (self.volume / 'line\nbreak\tname').write_bytes(b'newline')
        os.chmod(self.volume / 'z-original', 0o640)
        os.setxattr(self.volume / 'z-original', 'user.fixture', b'kept-with-nanoseconds')
        for folder, dirs, files in os.walk(self.volume):
            for name in dirs + files:
                os.utime(Path(folder) / name, ns=(STAMP, STAMP), follow_symlinks=False)
        # The root has distinct metadata and must not be an archive member.
        os.chmod(self.volume, 0o700)
        os.utime(self.volume, ns=(STAMP - 1, STAMP - 1))

    def test_full_inventory_roundtrip_through_canonical_volume_stream(self):
        self.fixture()
        before = inventory(self.volume)
        packed = self.pack()
        report = nested.check_volume(packed)
        self.assertEqual(report.members, len(before))
        with tarfile.open(packed) as archive:
            rows = archive.getmembers()
            self.assertNotIn('.', [m.name.rstrip('/') for m in rows])
            self.assertNotIn('./', [m.name for m in rows])
            for member in rows:
                self.assertEqual(int(Decimal(member.pax_headers['mtime']) * 10**9), STAMP, member.name)
                self.assertEqual((member.uid, member.gid), (os.getuid(), os.getgid()))
                self.assertFalse({'atime', 'ctime'} & member.pax_headers.keys(),
                                 'export only metadata the unchanged native volume format can restore')
            indexed = {m.name: m for m in rows}
            self.assertTrue(indexed['./a-hardlink'].isreg())
            self.assertEqual(indexed['./z-original'].linkname, './a-hardlink')
            self.assertEqual(indexed['./middle/z-nested'].linkname, './middle/a-nested')
        canonical = self.home / 'canonical.tar'
        with canonical.open('wb') as out:
            nested.stream_volume(packed, out)
        restored = self.home / 'restored'
        restored.mkdir(mode=0o751)
        os.chmod(restored, 0o751)  # independent of the test process's (possibly private-evidence) umask
        subprocess.run(['/usr/bin/tar', '--extract', '--file', str(canonical), '--directory', str(restored),
                        '--numeric-owner', '--preserve-permissions', '--xattrs', '--xattrs-include=user.*',
                        '--no-acls', '--no-selinux'], check=True, capture_output=True)
        self.assertEqual(inventory(restored), before)
        self.assertEqual(stat.S_IMODE(restored.stat().st_mode), 0o751, 'no root header overwrites volume create')
        # A same-size payload alteration must fail the full comparison even when mode/time/owners match.
        victim = restored / '.hidden'
        victim.write_bytes(b'HIDDEN')
        os.utime(victim, ns=(STAMP, STAMP))
        self.assertEqual(victim.stat().st_size, before['.hidden']['size'])
        self.assertNotEqual(inventory(restored), before)

    def test_empty_volume_is_valid_without_root_entry(self):
        packed = self.pack()
        self.assertEqual(nested.check_volume(packed).members, 0)
        with tarfile.open(packed) as archive:
            self.assertEqual(archive.getmembers(), [])

    def test_symlink_mountpoint_and_ancestor_are_refused_before_bytes(self):
        (self.home / 'alias').symlink_to(self.volume, target_is_directory=True)
        (self.volume / 'child').mkdir()
        for path in (self.home / 'alias', self.home / 'alias' / 'child'):
            with self.subTest(path=path), self.assertRaises(BackupError):
                self.pack(path)
            self.assertEqual((self.home / 'export.tar').stat().st_size, 0)

    def test_socket_is_refused_before_bytes(self):
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(self.volume / 'socket'))
            with self.assertRaises(BackupError):
                self.pack()
        self.assertEqual((self.home / 'export.tar').stat().st_size, 0)

    def test_escaping_symlink_is_exported_but_refused_by_unchanged_admission(self):
        (self.home / 'outside').write_bytes(b'not part of volume')
        (self.volume / 'escape').symlink_to('../outside')
        packed = self.pack()
        with tarfile.open(packed) as archive:
            self.assertEqual([(m.name, m.type, m.linkname) for m in archive],
                             [('./escape', tarfile.SYMTYPE, '../outside')])
        with self.assertRaises(BackupError):
            nested.check_volume(packed)

    def test_unmapped_owner_is_refused_by_unchanged_admission(self):
        (self.volume / 'data').write_bytes(b'owned')
        packed = self.pack()
        ids = (nested.IdMap(''), nested.IdMap(''))
        with self.assertRaises(BackupError):
            nested.check_volume(packed, ids)

    def test_output_cap_stops_real_tar_and_leaves_partial_unaccepted_stream(self):
        (self.volume / 'data').write_bytes(os.urandom(128 * 1024))
        with self.assertRaises(BackupError) as error:
            self.pack(max_output=4096)
        self.assertEqual(error.exception.code, 'insufficient-space')

    def helper_injected(self, replacement):
        """Run the actual helper with one explicit test-only primitive injection, before main()."""
        code = podman.DIR_HELPER.rsplit('\nmain()\n', 1)[0] + '\n' + replacement + '\nmain()\n'
        return subprocess.run([podman.PYTHON, '-I', '-c', code, 'packvol', str(self.volume)],
                              capture_output=True, timeout=10, env={'HOME': str(self.home), 'LANG': 'C.UTF-8'})

    def test_member_limit_is_refused_before_bytes(self):
        (self.volume / 'a').touch()
        (self.volume / 'b').touch()
        result = self.helper_injected('MAX_VOLUME_ENTRIES = 1')
        self.assertEqual((result.returncode, result.stdout), (13, b''))

    def test_nested_directory_and_file_mounts_are_refused_before_bytes(self):
        for kind in ('directory', 'file'):
            path = self.volume / kind
            path.mkdir() if kind == 'directory' else path.touch()
            result = self.helper_injected("real_mount_key = mount_key\n"
                "def mount_key(fd, name=''):\n"
                "    dev, mnt = real_mount_key(fd, name)\n"
                f"    return (dev + 1, mnt) if name == {kind!r} else (dev, mnt)\n")
            self.assertEqual((result.returncode, result.stdout), (12, b''))

    def test_nonzero_tar_exit_is_not_success(self):
        (self.volume / 'data').touch()
        result = self.helper_injected("TAR = '/usr/bin/false'")
        self.assertNotEqual(result.returncode, 0)


class VolumePackArgvTests(unittest.TestCase):
    def test_exact_owner_relay_namespace_and_all_runtime_bounds(self):
        rec = Recorder(podman.Result(0, None, b''))
        runner = podman.OwnerRunner('appowner', runner=rec, user_lookup=owner_lookup())
        abort = lambda: None
        sink = io.BytesIO()
        runner.volume_pack('/home/appowner/volume', stdout=sink, timeout=17, max_output=8192, abort=abort)
        argv, kwargs = rec.calls[0]
        self.assertEqual(argv, EXPECTED_PREFIX + [podman.PYTHON, '-I', '-c', podman.FILE_HELPER, 'relay',
                         podman.PODMAN, 'unshare', podman.PYTHON, '-I', '-c', podman.DIR_HELPER,
                         'packvol', '/home/appowner/volume'])
        self.assertEqual((kwargs['timeout'], kwargs['max_output']), (17, 8192))
        self.assertIs(kwargs['stdout'], sink)
        self.assertIs(kwargs['abort'], abort)

    def test_unsafe_mountpoints_never_launch_owner_command(self):
        rec = Recorder()
        runner = podman.OwnerRunner('appowner', runner=rec, user_lookup=owner_lookup())
        for path in (None, '', '/', '//tmp', '/tmp/', 'relative', '/tmp/../x', '/tmp/./x', '/tmp//x',
                     '/tmp\nname', '/tmp\0name', '/' + 'x' * 4096):
            with self.subTest(path=repr(path)), self.assertRaises(BackupError):
                runner.volume_pack(path, stdout=io.BytesIO())
        self.assertEqual(rec.calls, [])

    def test_member_guard_matches_archive_admission(self):
        self.assertIn(f'MAX_VOLUME_ENTRIES = {nested.MAX_VOLUME_MEMBERS}', podman.DIR_HELPER)
