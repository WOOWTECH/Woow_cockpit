"""VPN root metadata: real GNU tar and owner-helper, no Podman runtime."""
import io
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import unittest

from woowbackup import nested, podman
from woowbackup.errors import BackupError

STAMP = 1700000000123456789


class VpnRootMetadataTests(unittest.TestCase):
    def helper(self, operation, path, data=None):
        return subprocess.run([podman.PYTHON, "-I", "-c", podman.DIR_HELPER, operation, str(path)],
                              input=data, capture_output=True, check=True)

    def test_root_metadata_roundtrip_and_scoped_legacy_format(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "source"
            target = Path(folder) / "target"
            root.mkdir(); target.mkdir()
            (root / "child").write_bytes(b"original")
            (target / "child").write_bytes(b"must not be touched")
            os.chmod(root, 0o710)
            os.setxattr(root, "user.vpn-test", b"binary\x00value")
            os.utime(root, ns=(STAMP, STAMP))
            tar = self.helper("packvol-vpn", root).stdout
            legacy = self.helper("packvol", root).stdout
            root_only = self.helper("packvol-root", root).stdout
            path = Path(folder) / "vpn.tar"; path.write_bytes(tar)
            check = Path(folder) / "root.tar"; check.write_bytes(root_only)
            legacy_path = Path(folder) / "legacy.tar"; legacy_path.write_bytes(legacy)
            with tarfile.open(legacy_path) as stream:
                self.assertNotEqual(stream.getmembers()[0].name.rstrip("/"), ".")
            nested.check_volume(path)
            expected, canonical = nested.vpn_root_metadata(path)
            self.assertEqual(expected, nested.vpn_root_metadata(check)[0])
            os.chmod(target, 0o755)
            self.helper("applyvol-root", target, canonical)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o710)
            self.assertEqual((target.stat().st_uid, target.stat().st_gid), (root.stat().st_uid, root.stat().st_gid))
            self.assertEqual(target.stat().st_mtime_ns, STAMP)
            self.assertEqual(os.getxattr(target, "user.vpn-test"), b"binary\x00value")
            self.assertEqual((target / "child").read_bytes(), b"must not be touched")
            after = Path(folder) / "after.tar"
            after.write_bytes(self.helper("packvol-root", target).stdout)
            self.assertEqual(nested.vpn_root_metadata(after)[0], expected)
            with self.assertRaises(BackupError):
                nested.vpn_root_metadata(legacy_path)

    def test_root_only_does_not_scan_children(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / 'src'; root.mkdir()
            code = (podman.DIR_HELPER.rsplit('\nmain()\n', 1)[0] +
                    '\ndef scan(*args, **kwargs): raise RuntimeError("unexpected tree scan")\nmain()\n')
            result = subprocess.run([podman.PYTHON, '-I', '-c', code, 'packvol-root', str(root)],
                                    capture_output=True)
            self.assertEqual(result.returncode, 0)



    def test_vpn_tar_stream_detects_child_mtime_and_user_xattr(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "tree"; root.mkdir()
            child = root / "child"; child.write_bytes(b"same")
            os.utime(child, ns=(STAMP, STAMP))
            before = self.helper("packvol-vpn", root).stdout
            self.assertEqual(before, self.helper("packvol-vpn", root).stdout)
            os.utime(child, ns=(STAMP + 1, STAMP + 1))
            self.assertNotEqual(before, self.helper("packvol-vpn", root).stdout)
            os.utime(child, ns=(STAMP, STAMP))
            os.setxattr(child, "user.vpn-child", b"changed")
            self.assertNotEqual(before, self.helper("packvol-vpn", root).stdout)



    def test_streaming_hash_uses_real_owner_relay_and_detects_child_metadata(self):
        import hashlib
        import types
        from woowbackup.vpn_safety_scope import _hash_current_volume
        from .test_podman import UnshareLocalRunner, owner_lookup
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            root = home / "source"; root.mkdir()
            child = root / "child"; child.write_bytes(b"content")
            os.utime(child, ns=(STAMP, STAMP))
            runner = podman.OwnerRunner("appowner", runner=UnshareLocalRunner(), user_lookup=owner_lookup(str(home)))
            adapter = types.SimpleNamespace(runner=runner, _volume_mountpoint=lambda _name: str(root))
            before = self.helper("packvol-vpn", root).stdout
            size, digest = _hash_current_volume(adapter, "scope-volume", len(before))
            self.assertEqual((size, digest), (len(before), hashlib.sha256(before).hexdigest()))
            os.utime(child, ns=(STAMP + 1, STAMP + 1))
            _, after = _hash_current_volume(adapter, "scope-volume", len(before))
            self.assertNotEqual(after, digest)

    def test_root_only_reemission_discards_children(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "src"; root.mkdir()
            (root / "payload").write_bytes(b"file")
            archive = Path(folder) / "archive.tar"
            archive.write_bytes(self.helper("packvol-vpn", root).stdout)
            _, clean = nested.vpn_root_metadata(archive)
            with tarfile.open(fileobj=io.BytesIO(clean)) as stream:
                self.assertEqual([item.name for item in stream], ["."])


class VpnRootPreflightTests(unittest.TestCase):
    def test_later_old_format_volume_rejected_before_restore(self):
        import types
        from woowbackup.adapters.quadlet_postgres import QuadletPostgresAdapter
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            good, old = root / "good.tar", root / "old.tar"
            with tarfile.open(good, "w") as tar:
                member = tarfile.TarInfo("."); member.type = tarfile.DIRTYPE; tar.addfile(member)
            with tarfile.open(old, "w") as tar:
                member = tarfile.TarInfo("data"); member.size = 0; tar.addfile(member, io.BytesIO())
            seen = []
            fake = types.SimpleNamespace(
                ha_import=False, app=types.SimpleNamespace(id="mig-vpn-hs-return",
                    volumes=[{"name": "first"}, {"name": "later"}], data_dirs=[]),
                container_images=lambda sources: [],
                _check_image_entries=lambda *args: None,
                match_items=lambda manifest: ({"volumes": {"first": {"entry": "good.tar"},
                                                             "later": {"entry": "old.tar"}}}, [], []),
                entry_path=lambda base, entry: Path(base) / entry,
                _check_volume_entry=lambda name, path, log=False: types.SimpleNamespace(warnings=lambda _: []),
                owner_ids=lambda: None)
            QuadletPostgresAdapter._preflight_nested(fake, {}, root, {}, lambda *args: seen.append(args))
            self.assertTrue(any(row[0] == "volume-archive" and row[1] == "fail" for row in seen))
            self.assertFalse(any(row[1] == "ok" and "later" in str(row) for row in seen))
