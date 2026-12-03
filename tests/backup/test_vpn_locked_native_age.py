"""Actual native restore job and real age, using fake stopped app adapter."""
import hashlib
from pathlib import Path
import subprocess
import unittest
from unittest import mock

from woowbackup import archive, flows, jobs, util, vpn_safety_scope
from woowbackup.errors import BackupError
from woowbackup.keys import KeyInfo, key_id_for
from tests.backup.test_flows import FlowCase

TOOLS = Path("/home/woowtechcluster1/work/paas-portability-evidence-20261201/bin")
PINS = {"age": "529450dfeaf3055cb24d76789d0b1f5eb8cd23e03dc4add64f84776df1272b02",
        "age-keygen": "d0396b4f7f9363f600a7093dc72a8641e24995f77436bd9549e3678168d9d144"}


class LockedNativeAgeTests(FlowCase):
    def setUp(self):
        super().setUp()
        for name, pin in PINS.items():
            self.assertEqual(hashlib.sha256((TOOLS / name).read_bytes()).hexdigest(), pin)
        key = self.root / "test-age-key"
        subprocess.run([str(TOOLS / "age-keygen"), "-o", str(key)], check=True, capture_output=True)
        recipient = subprocess.check_output([str(TOOLS / "age-keygen"), "-y", str(key)]).strip().decode()
        self.keys.device = KeyInfo(key_id_for(recipient), recipient, key, "device", "2026-11-01T00:00:00Z")
        self.archive = self.deps.archive = archive
        original = util.find_tool
        self.tool_patch = mock.patch.object(util, "find_tool",
            side_effect=lambda name: str(TOOLS / name) if name in PINS else original(name))
        self.tool_patch.start(); self.addCleanup(self.tool_patch.stop)
        self.backup_id = self.backup()["backup_id"]
        self.world.data["woowbk-demo"] = b"target-before"
        self.world.events.clear()

    def run_restore_job(self, fail=False, tamper=False, replay=False, rebind=False, rebuild=False, source_tamper=False):
        store = jobs.JobStore(self.paths)
        request_id = "req-vpn-age-0001"
        record = store.create("restore", {"backup_id": self.backup_id, "apps": ["woowbk-demo"],
                                          "require_encrypted_safety": True}, request_id=request_id)
        checks = []
        def compare(*args):
            self.assertFalse(jobs.lock_is_free(self.paths))
            self.assertEqual(store.get(record["id"])["request_id"], request_id)
            self.assertEqual(self.world.data["woowbk-demo"], b"target-before")
            checks.append("compare-after-archive")
            if fail: raise BackupError("job-failed", "fixture changed")
        from woowbackup.vpn_native_handover import NativeVpnHandover
        consume = NativeVpnHandover.consume
        def interrupt(binding, adapter, scratch):
            if tamper:
                path = self.storage.archive_path(binding.safety_id)
                blob = bytearray(path.read_bytes())
                blob[-1] ^= 1
                path.write_bytes(blob)
            if source_tamper:
                path = binding.ctx.vpn_source_path
                blob = bytearray(path.read_bytes())
                blob[-1] ^= 1
                path.write_bytes(blob)
            if rebind:
                changed = store.get(record["id"])
                changed["params"]["backup_id"] = "other-source"
                store.save(changed)
            consume(binding, adapter, scratch)
            if replay:
                consume(binding, adapter, scratch)
            if rebuild:
                NativeVpnHandover(binding.ctx, binding.app, binding.source_id, binding.pending)
        with mock.patch.dict(vpn_safety_scope.SCOPES, {"woowbk-demo": ((), (), ())}), \
             mock.patch.object(vpn_safety_scope, "check_writer_scope"), \
             mock.patch.object(vpn_safety_scope, "check_initial_writer_state"), \
             mock.patch.object(vpn_safety_scope, "check_stopped_handover"), \
             mock.patch.object(vpn_safety_scope, "check_capture"), \
             mock.patch.object(vpn_safety_scope, "verify_stopped_after_package", side_effect=compare), \
             mock.patch.object(NativeVpnHandover, "consume", autospec=True, side_effect=interrupt):
            finished = jobs.run_job(self.paths, record["id"], deps=self.deps, handlers={"restore": flows.run_restore})
        self.assertEqual(checks, ["compare-after-archive"] if fail or tamper or rebind or source_tamper else
                         ["compare-after-archive", "compare-after-archive"])
        self.assertEqual(finished["request_id"], request_id)
        self.assertEqual(finished["params"]["backup_id"], self.backup_id)
        if fail or tamper or replay or rebind or rebuild or source_tamper:
            self.assertEqual(finished["state"], "failed")
            self.assertEqual(self.world.data["woowbk-demo"], b"target-before")
            self.assertFalse(any(event[0] == "restore" for event in self.world.events))
        else:
            self.assertEqual(finished["state"], "succeeded")
            self.assertEqual(self.world.data["woowbk-demo"], b"notes-v1")
            self.assertTrue(finished["result"]["safety_in_downtime"])
            sid = finished["result"]["safety_backup_id"]
            self.assertEqual(archive.read_header(self.storage.archive_path(sid))["encryption"], "age-x25519")
            archive.verify_archive(self.storage.archive_path(sid), [self.keys.device])

    def test_real_age_locked_job_success(self):
        self.run_restore_job()

    def test_real_age_locked_job_fails_before_mutation(self):
        self.run_restore_job(fail=True)

    def test_real_age_tampered_safety_archive_never_starts_restore(self):
        self.run_restore_job(tamper=True)

    def test_single_job_handover_cannot_be_consumed_twice(self):
        self.run_restore_job(replay=True)

    def test_persisted_request_rebinding_never_starts_restore(self):
        self.run_restore_job(rebind=True)

    def test_consumed_handover_cannot_be_reconstructed(self):
        self.run_restore_job(rebuild=True)

    def test_tampered_private_source_snapshot_never_starts_restore(self):
        self.run_restore_job(source_tamper=True)

    def test_unregistered_source_digest_refused_before_stop(self):
        self.storage.index[self.backup_id]["sha256"] = "0" * 64
        store = jobs.JobStore(self.paths)
        record = store.create("restore", {"backup_id": self.backup_id, "apps": ["woowbk-demo"],
                                         "require_encrypted_safety": True}, request_id="req-digest-001")
        with mock.patch.dict(vpn_safety_scope.SCOPES, {"woowbk-demo": ((), (), ())}):
            finished = jobs.run_job(self.paths, record["id"], deps=self.deps, handlers={"restore": flows.run_restore})
        self.assertEqual(finished["state"], "failed")
        self.assertEqual(finished["error"]["code"], "corrupt-archive")
        self.assertEqual(self.world.data["woowbk-demo"], b"target-before")
        self.assertFalse(any(event[0] in ("backup", "kept-stopped", "restore") for event in self.world.events))

    def test_source_snapshot_capacity_refusal_precedes_stop(self):
        store = jobs.JobStore(self.paths)
        record = store.create("restore", {"backup_id": self.backup_id, "apps": ["woowbk-demo"],
                                          "require_encrypted_safety": True}, request_id="req-capacity-001")
        self.storage.free = self.paths.reserve_bytes + self.storage.archive_path(self.backup_id).stat().st_size - 1
        with mock.patch.dict(vpn_safety_scope.SCOPES, {"woowbk-demo": ((), (), ())}):
            finished = jobs.run_job(self.paths, record["id"], deps=self.deps, handlers={"restore": flows.run_restore})
        self.assertEqual(finished["state"], "failed")
        self.assertEqual(finished["error"]["code"], "insufficient-space")
        self.assertEqual(self.world.data["woowbk-demo"], b"target-before")
        self.assertFalse(any(event[0] in ("backup", "kept-stopped", "restore") for event in self.world.events))
