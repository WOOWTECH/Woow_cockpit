"""Real native handover + adapter + age with isolated transport, no runtime."""
import hashlib
import os
from pathlib import Path
import subprocess
import types
import unittest
from unittest import mock

from woowbackup import archive, flows, jobs, nested, podman, util, vpn_safety_scope
from woowbackup.adapters.quadlet_postgres import QuadletPostgresAdapter
from woowbackup.keys import KeyInfo, key_id_for
from woowbackup.vpn_native_handover import NativeVpnHandover
from tests.backup.test_flows import FlowCase
from tests.backup.test_podman import UnshareLocalRunner, owner_lookup

TOOLS = Path("/home/woowtechcluster1/work/paas-portability-evidence-20261201/bin")
PINS = {"age": "529450dfeaf3055cb24d76789d0b1f5eb8cd23e03dc4add64f84776df1272b02",
        "age-keygen": "d0396b4f7f9363f600a7093dc72a8641e24995f77436bd9549e3678168d9d144"}


class NativeAdapterHandoverFixture(FlowCase):
    def setUp(self):
        super().setUp()
        for name, digest in PINS.items():
            self.assertEqual(hashlib.sha256((TOOLS / name).read_bytes()).hexdigest(), digest)
        key = self.root / "identity"
        subprocess.run([str(TOOLS / "age-keygen"), "-o", str(key)], check=True, capture_output=True)
        recipient = subprocess.check_output([str(TOOLS / "age-keygen"), "-y", str(key)]).strip().decode()
        self.keys.device = KeyInfo(key_id_for(recipient), recipient, key, "device", "2026-11-01T00:00:00Z")
        self.archive = self.deps.archive = archive
        original = util.find_tool
        patch = mock.patch.object(util, "find_tool",
            side_effect=lambda name: str(TOOLS / name) if name in PINS else original(name))
        patch.start(); self.addCleanup(patch.stop)
        self.source_id = self.backup()["backup_id"]

    def execute_fixture(self, mutate=False):
        app_id = "mig-vpn-hs-return"
        volume_suffixes, secret_suffixes, configs = vpn_safety_scope.SCOPES[app_id]
        units = [app_id + suffix + ".service" for suffix in ("", "-headplane", "-entrance", "-mcp")]
        config_files = [{"path": ".config/" + app_id + "/" + name, "mode": "0644"} for name in configs]
        volumes = [{"name": app_id + "-" + name} for name in volume_suffixes]
        secrets = [{"name": app_id + "-" + name} for name in secret_suffixes]
        specs = [{"id": suffix, "type": "files-digest", "volume": app_id + "-" + suffix,
                  "data_dir": None, "exclude": [], "label": suffix} for suffix in volume_suffixes]
        app = types.SimpleNamespace(id=app_id, name="isolated fixture", units=tuple(units),
            writer_units=tuple(units), volumes=tuple(volumes), secrets=tuple(secrets),
            config_files=tuple(config_files), data_dirs=(), verify=tuple(specs))
        fixture_root = self.root / "isolated"; fixture_root.mkdir()
        paths = {}
        for item in volumes:
            directory = fixture_root / item["name"]; directory.mkdir()
            (directory / "data").write_bytes(("fixture:" + item["name"]).encode())
            os.setxattr(directory / "data", "user.fixture", b"metadata")
            paths[item["name"]] = directory
        for item in config_files:
            path = fixture_root / item["path"]; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture configuration\n")
        values = {item["name"]: ("fixture:" + item["name"]).encode() for item in secrets}

        runner = podman.OwnerRunner("appowner", runner=UnshareLocalRunner(),
                                    user_lookup=owner_lookup(str(fixture_root)))
        runner.read_file = lambda rel: (fixture_root / rel).read_bytes()
        def fake_systemctl(*args, **kwargs):
            names = args[args.index("--") + 1:]
            raw = "\n\n".join("Id=" + name + "\nLoadState=loaded\nActiveState=inactive\nSubState=dead"
                              for name in names).encode()
            return podman.Result(0, raw, b"")
        def fake_podman(*args, **kwargs):
            if args[:3] == ("volume", "inspect", "--format"):
                return podman.Result(0, (str(paths[args[-1]]) + "\n").encode(), b"")
            if args[:2] == ("secret", "inspect"):
                return podman.Result(0, values[args[-1]] + b"\n", b"")
            if args[:1] == ("ps",):
                return podman.Result(0, b"", b"")
            raise AssertionError("unexpected fixture transport operation")
        runner.systemctl, runner.podman = fake_systemctl, fake_podman
        adapter = QuadletPostgresAdapter(app, runner, lambda _line: None)
        ids = nested.IdMap("0 0 4294967295")
        adapter._owner_ids = (ids, ids)
        marker = fixture_root / "target-marker"; marker.write_bytes(b"unchanged")

        store = jobs.JobStore(self.paths)
        params = {"backup_id": self.source_id, "apps": [app_id], "require_encrypted_safety": True}
        rec = store.create("restore", params, request_id="req-real-adapter-0001")
        def handler(ctx, _params):
            staging = Path(ctx.storage.staging_dir(ctx.job_id))
            try:
                source = flows._vpn_source_snapshot(ctx, ctx.storage.archive_path(self.source_id), staging)
                ctx.vpn_source_path = source
                ctx.vpn_source_sha256 = util.sha256_file(source)
                folder = Path(ctx.storage.pending_dir(ctx.job_id))
                data = folder / "data"; data.mkdir(mode=0o700)
                appdir = data / "apps" / app_id; appdir.mkdir(mode=0o700, parents=True)
                for sub in ("volumes", "secrets", "config", "verify"):
                    (appdir / sub).mkdir(mode=0o700)
                entries = []
                def add(path, source):
                    entries.append(archive.entry_from_file(path, source))
                    return path
                manifest = {"id": app_id, "name": app.name, "adapter": "quadlet-postgres", "adapter_version": 1,
                    "catalog_sha256": "b" * 64, "owner": {"name": "appowner", "uid": 1001},
                    "images": [], "postgres": [], "volumes": [], "secrets": [], "config_files": [],
                    "quadlet_files": [], "verify_snapshot": {}, "verify_digests": []}
                for item in volumes:
                    value = adapter._export_volume(item["name"], appdir)
                    entry = add("apps/" + app_id + "/volumes/" + item["name"] + ".tar", value["file"])
                    manifest["volumes"].append({"name": item["name"], "entry": entry})
                for item in secrets:
                    value = adapter._read_secret(item["name"], appdir)
                    entry = add("apps/" + app_id + "/secrets/" + item["name"], value["file"])
                    manifest["secrets"].append({"name": item["name"], "entry": entry})
                for i, item in enumerate(config_files):
                    value = adapter._read_config(i, item, appdir)
                    entry = add("apps/" + app_id + "/config/" + str(i), value["file"])
                    manifest["config_files"].append({"path": item["path"], "mode": item["mode"], "entry": entry})
                for spec in specs:
                    path = appdir / "verify" / (spec["id"] + ".txt")
                    info = adapter._capture_files_digest(spec, path, appdir)
                    entry = add("apps/" + app_id + "/verify/" + spec["id"] + ".txt", path)
                    manifest["verify_digests"].append(adapter._digest_manifest(spec, info, entry))
                vpn_safety_scope.check_writer_scope(app)
                vpn_safety_scope.check_capture(app, manifest, entries)
                staged = {"apps": [app], "manifest_apps": [manifest], "entries": entries,
                          "plain_bytes": sum(e.size for e in entries), "downtime": 0}
                pending = flows._save_pending(ctx, folder, data, staged, backup_id=self.source_id,
                                              note="isolated fixture", key=self.keys.device)
                pending["vpn_compare_after_package"] = True
                result = {}
                flows._package_in_downtime(ctx, pending, result, staging, 0)
                vpn_safety_scope.verify_stopped_after_package(adapter, manifest, entries, staging / "first")
                binding = NativeVpnHandover(ctx, app, self.source_id, pending)
                if mutate:
                    os.setxattr(paths[volumes[0]["name"]] / "data", "user.fixture", b"changed")
                binding.consume(adapter, staging / "second")
                marker.write_bytes(b"changed-after-handover")
                return {"safety_backup_id": binding.safety_id}
            finally:
                flows._cleanup_staging(ctx)
        finished = jobs.run_job(self.paths, rec["id"], deps=self.deps, handlers={"restore": handler})
        self.assertEqual(marker.read_bytes(), b"unchanged" if mutate else b"changed-after-handover")
        self.assertEqual(finished["state"], "failed" if mutate else "succeeded")
        if not mutate:
            binding = finished["vpn_safety_binding"]
            self.assertEqual(binding["state"], "consumed")
            self.assertEqual(binding["request_id"], "req-real-adapter-0001")
            self.assertEqual(archive.read_header(self.storage.archive_path(binding["safety_backup_id"]))["encryption"],
                             "age-x25519")

    def test_actual_provider_adapter_age_isolated_handover(self):
        self.execute_fixture()

    def test_child_metadata_change_refuses_before_target_mutation(self):
        self.execute_fixture(mutate=True)
