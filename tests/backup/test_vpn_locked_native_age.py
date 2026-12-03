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

    def run_restore_job(self, fail=False):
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
        with mock.patch.dict(vpn_safety_scope.SCOPES, {"woowbk-demo": ((), (), ())}), \
             mock.patch.object(vpn_safety_scope, "check_writer_scope"), \
             mock.patch.object(vpn_safety_scope, "check_capture"), \
             mock.patch.object(vpn_safety_scope, "verify_stopped_after_package", side_effect=compare):
            finished = jobs.run_job(self.paths, record["id"], deps=self.deps, handlers={"restore": flows.run_restore})
        self.assertEqual(checks, ["compare-after-archive"])
        self.assertEqual(finished["request_id"], request_id)
        self.assertEqual(finished["params"]["backup_id"], self.backup_id)
        if fail:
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
