"""Offline VPN pilot safety scope and real-age fixture; no container runtime."""
import copy
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest

from woowbackup import vpn_safety_scope as scope
from woowbackup.errors import BackupError

TOOLS = Path("/home/woowtechcluster1/work/paas-portability-evidence-20261201/bin")
PINS = {"age": "529450dfeaf3055cb24d76789d0b1f5eb8cd23e03dc4add64f84776df1272b02",
        "age-keygen": "d0396b4f7f9363f600a7093dc72a8641e24995f77436bd9549e3678168d9d144"}

def fixture(app_id):
    volumes, secrets, configs = scope.SCOPES[app_id]
    app = types.SimpleNamespace(id=app_id, config_files=[{"path": f".config/{app_id}/{x}"} for x in configs])
    rows = {"id": app_id, "volumes": [], "secrets": [], "config_files": [], "verify_digests": []}
    paths = []
    for category, values in (("volumes", volumes), ("secrets", secrets)):
        for x in values:
            name = f"{app_id}-{x}"
            path = f"apps/{app_id}/{category}/{name}" + (".tar" if category == "volumes" else "")
            rows[category].append({"name": name, "entry": path}); paths.append(path)
            if category == "volumes":
                check = f"apps/{app_id}/verify/{x}.txt"
                rows["verify_digests"].append({"id": x, "type": "files-digest", "target": "volume:" + name,
                    "exclude": [], "digest": "a" * 64, "entry": check})
                paths.append(check)
    for i, item in enumerate(app.config_files):
        path = f"apps/{app_id}/config/{i}"
        rows["config_files"].append({"path": item["path"], "entry": path}); paths.append(path)
    return app, rows, [types.SimpleNamespace(path=path) for path in paths]


class ScopeTests(unittest.TestCase):
    def test_every_pilot_profile(self):
        for app_id in scope.SCOPES:
            with self.subTest(app=app_id):
                self.assertTrue(scope.check_capture(*fixture(app_id)))

    def test_missing_duplicate_swapped_or_unstable_rejected(self):
        for mutation in ("volume", "secret", "config", "swap", "digest", "exclude", "duplicate", "missing_entry"):
            with self.subTest(mutation=mutation):
                app, rows, entries = fixture("mig-vpn-hs-return")
                if mutation == "volume": rows["volumes"].pop()
                if mutation == "secret": rows["secrets"].pop()
                if mutation == "config": rows["config_files"].pop()
                if mutation == "swap": rows["config_files"][0]["entry"], rows["config_files"][1]["entry"] = rows["config_files"][1]["entry"], rows["config_files"][0]["entry"]
                if mutation == "digest": rows["verify_digests"].pop()
                if mutation == "exclude": rows["verify_digests"][0]["exclude"] = ["*"]
                if mutation == "duplicate": rows["secrets"].append(copy.deepcopy(rows["secrets"][0]))
                if mutation == "missing_entry": entries.pop(0)
                with self.assertRaises(BackupError):
                    scope.check_capture(app, rows, entries)

    def test_existing_age_roundtrip_and_corruption(self):
        for name, pin in PINS.items():
            path = TOOLS / name
            self.assertTrue(path.is_file() and os.access(path, os.X_OK))
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), pin)
        with tempfile.TemporaryDirectory(prefix="vpn-safety-age-") as folder:
            key = Path(folder) / "identity"
            subprocess.run([str(TOOLS / "age-keygen"), "-o", str(key)], check=True, capture_output=True)
            recipient = subprocess.check_output([str(TOOLS / "age-keygen"), "-y", str(key)]).strip().decode()
            sample = b"synthetic vpn fixture only\x00"
            ciphertext = subprocess.run([str(TOOLS / "age"), "-r", recipient], input=sample,
                                        check=True, capture_output=True).stdout
            decoded = subprocess.run([str(TOOLS / "age"), "-d", "-i", str(key)], input=ciphertext,
                                     check=True, capture_output=True).stdout
            self.assertEqual(decoded, sample)
            damaged = bytearray(ciphertext); damaged[-1] ^= 1
            failed = subprocess.run([str(TOOLS / "age"), "-d", "-i", str(key)], input=damaged,
                                    capture_output=True)
            self.assertNotEqual(failed.returncode, 0)


class LockedAgeJobTests(unittest.TestCase):
    """Exercise actual job locking with a synthetic handler, not the VPN provider."""
    def run_fixture(self, tamper):
        import json
        from woowbackup import jobs
        from woowbackup.paths import Paths
        with tempfile.TemporaryDirectory(prefix="vpn-safety-job-") as folder:
            root = Path(folder)
            paths = Paths(base=root)
            store = jobs.JobStore(paths)
            request = "req-vpn-fixture-01"
            params = {"backup_id": "fixture-source", "apps": ["mig-vpn-hs-return"]}
            started = jobs.start_job(paths, "restore", params, request,
                                     launcher=lambda _job: None, unit_active=lambda _unit: False)
            target = root / "target"
            target.write_bytes(b"before")
            key = root / "identity"
            subprocess.run([str(TOOLS / "age-keygen"), "-o", str(key)], check=True, capture_output=True)
            recipient = subprocess.check_output([str(TOOLS / "age-keygen"), "-y", str(key)]).strip().decode()

            def handler(ctx, job_params):
                self.assertFalse(jobs.lock_is_free(paths))
                self.assertIsNone(jobs.acquire_engine_lock(paths, timeout=0))
                record = store.get(ctx.job_id)
                payload = json.dumps({"request_id": record["request_id"], "source": job_params["backup_id"],
                                      "state": hashlib.sha256(target.read_bytes()).hexdigest()},
                                     sort_keys=True).encode()
                sealed = subprocess.run([str(TOOLS / "age"), "-r", recipient], input=payload,
                                        check=True, capture_output=True).stdout
                if tamper:
                    sealed = sealed[:-1] + bytes([sealed[-1] ^ 1])
                opened = subprocess.run([str(TOOLS / "age"), "-d", "-i", str(key)], input=sealed,
                                        capture_output=True)
                if opened.returncode != 0 or opened.stdout != payload:
                    raise BackupError("job-failed", "Synthetic encrypted safety verification failed.")
                bound = json.loads(opened.stdout)
                if bound["request_id"] != record["request_id"] or bound["source"] != job_params["backup_id"] or \
                        bound["state"] != hashlib.sha256(target.read_bytes()).hexdigest():
                    raise BackupError("job-failed", "Synthetic safety binding changed.")
                target.write_bytes(b"after")
                return {"fixture_verified": True}

            record = jobs.run_job(paths, started["job_id"], deps=object(), handlers={"restore": handler})
            self.assertEqual(record["request_id"], request)
            self.assertEqual(record["params"]["backup_id"], params["backup_id"])
            self.assertEqual(target.read_bytes(), b"before" if tamper else b"after")
            self.assertEqual(record["state"], "failed" if tamper else "succeeded")
            self.assertTrue(jobs.lock_is_free(paths))

    def test_locked_job_seals_and_checks_synthetic_request(self):
        self.run_fixture(False)

    def test_locked_job_corruption_does_not_mutate_target(self):
        self.run_fixture(True)

class StoppedComparisonTests(unittest.TestCase):
    def make_case(self, root, changed=None):
        app, manifest, entries = fixture("mig-vpn-hs-return")
        values = {}
        import io
        import tarfile
        for row in manifest["volumes"]:
            path = root / (row["name"] + ".tar")
            with tarfile.open(path, "w") as tar:
                member = tarfile.TarInfo(".")
                member.type = tarfile.DIRTYPE
                member.uid, member.gid, member.mode = 17, 19, 0o750
                if changed != "missing_root":
                    tar.addfile(member)
            item = next(item for item in entries if item.path == row["entry"])
            item.source = path
            item.size = path.stat().st_size
        for item in entries:
            raw = item.source.read_bytes() if hasattr(item, "source") else ("synthetic:" + item.path).encode()
            item.sha256 = hashlib.sha256(raw).hexdigest()
            values[item.path] = raw
        from woowbackup.catalog import digest_target
        specs = [{"id": row["id"], "type": "files-digest",
                  "volume": row["target"].removeprefix("volume:"), "data_dir": None, "exclude": []}
                 for row in manifest["verify_digests"]]
        config_by_path = {row["path"]: row["entry"] for row in manifest["config_files"]}
        secret_by_name = {row["name"]: row["entry"] for row in manifest["secrets"]}
        class Adapter:
            def __init__(self):
                self.app = app
                self.app.units = ["fixture.service"]
                self.runner = self
            def unit_states(self, units):
                if changed == "missing_unit": return {}
                return {unit: {"Id": "wrong.service" if changed == "wrong_unit" else unit,
                               "LoadState": "not-found" if changed == "unloaded" else "loaded",
                               "ActiveState": "active" if changed == "writer" else "inactive",
                               "SubState": "dead"} for unit in units}
            def _require_unused_volumes(self, *, exclude):
                if changed == "foreign":
                    raise BackupError("job-failed", "foreign writer")
            def owner_ids(self): return None
            def _volume_mountpoint(self, name): return name
            def vpn_volume_root(self, name, stdout):
                import tarfile
                member = tarfile.TarInfo(".")
                member.type = tarfile.DIRTYPE
                member.uid, member.gid, member.mode = 17, 19, 0o751 if changed == "root" else 0o750
                if changed == "root_mtime":
                    member.pax_headers["mtime"] = "0.000000001"
                if changed == "root_xattr":
                    member.pax_headers["SCHILY.xattr.user.fixture"] = "changed"
                with tarfile.open(fileobj=stdout, mode="w") as tar:
                    tar.addfile(member)
            def volume_pack(self, name, *, stdout, vpn_root, max_output):
                source = next(item.source for item in entries if item.path.endswith('/' + name + '.tar'))
                content = source.read_bytes()
                if changed == "archive":
                    content = content[:-1] + bytes([content[-1] ^ 1])
                if changed == "grown":
                    content += b"x"
                if changed == "producer":
                    raise BackupError("job-failed", "synthetic export failed")
                stdout.write(content)
            def _read_secret(self, name, directory):
                path = directory / "secrets" / name
                data = values[secret_by_name[name]]
                path.write_bytes(data + (b"changed" if changed == "secret" else b""))
                return {"file": path}
            def _read_config(self, i, config, directory):
                path = directory / "config" / str(i)
                data = values[config_by_path[config["path"]]]
                path.write_bytes(data + (b"changed" if changed == "config" else b""))
                return {"file": path}
            def digest_specs(self, kind): return specs
            def _capture_files_digest(self, spec, dest, directory):
                digest = "b" * 64 if changed == "volume" else "a" * 64
                return {"digest": digest}
        return Adapter(), manifest, entries, root / "compare"

    def test_post_package_comparison_detects_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            for changed in (None, "secret", "config", "volume", "root", "root_mtime", "root_xattr", "missing_root", "archive", "grown", "producer", "writer", "foreign", "missing_unit", "wrong_unit", "unloaded"):
                with self.subTest(changed=changed):
                    args = self.make_case(Path(folder), changed)
                    if changed is None:
                        scope.verify_stopped_after_package(*args)
                    else:
                        with self.assertRaises(BackupError):
                            scope.verify_stopped_after_package(*args)
                    self.assertFalse(args[-1].exists())


class WriterScopeTests(unittest.TestCase):
    def test_exact_pilot_units_and_missing_or_foreign_writer(self):
        for app_id in scope.SCOPES:
            suffixes = ("", "-headplane", "-entrance", "-mcp") if "-hs" in app_id else ("", "-payload")
            units = [app_id + suffix + ".service" for suffix in suffixes]
            app = types.SimpleNamespace(id=app_id, units=units, writer_units=list(units))
            scope.check_writer_scope(app)
            for bad in (units[:-1], units + [app_id + "-foreign.service"], units[:-1] + units[:1]):
                app.writer_units = bad
                with self.assertRaises(BackupError):
                    scope.check_writer_scope(app)
            app.writer_units = units
            app.units = units[:-1]
            with self.assertRaises(BackupError):
                scope.check_writer_scope(app)


    def test_initial_state_rejects_units_that_were_inactive_or_unknown(self):
        unit = "mig-vpn-ts-return.service"
        app = types.SimpleNamespace(units=[unit])
        state = {"Id": unit, "LoadState": "loaded", "ActiveState": "active", "SubState": "running"}
        adapter = types.SimpleNamespace(app=app, unit_states=lambda _: {unit: dict(state)})
        scope.check_initial_writer_state(adapter)
        for field, value in (("ActiveState", "inactive"), ("Id", "other.service"),
                             ("LoadState", "not-found"), ("SubState", "")):
            original = state[field]; state[field] = value
            with self.assertRaises(BackupError):
                scope.check_initial_writer_state(adapter)
            state[field] = original
