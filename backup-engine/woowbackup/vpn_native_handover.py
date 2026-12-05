"""VPN-specific single-job handover; caller must hold the native engine job lock.

This binds the verified safety archive and a private stopped-copy fingerprint to
the request. It does not claim to fence host processes or external writers.
"""
import hashlib
import hmac
import json
import secrets
import fcntl
import os

from . import util
from .errors import BackupError


class NativeVpnHandover:
    def __init__(self, ctx, app, source_id, pending):
        self.ctx, self.app, self.source_id, self.pending = ctx, app, source_id, pending
        self._key = secrets.token_bytes(32)
        self._consumed = False
        self._check_engine_lock()
        record = self._job_record()
        if record.get("vpn_safety_binding") is not None:
            raise BackupError("job-failed", "VPN safety job already has a handover record.")
        if not isinstance(record, dict) or record.get("id") != ctx.job_id:
            raise BackupError("job-failed", "VPN safety requires a native job record.")
        self.request_id = record.get("request_id")
        params = record.get("params") or {}
        if (not isinstance(self.request_id, str) or not self.request_id
                or params.get("backup_id") != source_id
                or params.get("apps") != [app.id]
                or params.get("require_encrypted_safety") is not True):
            raise BackupError("job-failed", "VPN safety request binding is invalid.")
        if not pending.get("packaged") or pending.get("key") is None:
            raise BackupError("job-failed", "VPN encrypted safety backup is not ready.")
        self.safety_id = pending["record"]["safety_backup_id"]
        if self.safety_id == source_id or pending["record"]["source_backup_id"] != source_id:
            raise BackupError("job-failed", "VPN safety source binding is invalid.")
        self.source_sha256 = getattr(ctx, "vpn_source_sha256", None)
        if (not isinstance(self.source_sha256, str)
                or not hmac.compare_digest(self.source_sha256, util.sha256_file(ctx.vpn_source_path))):
            raise BackupError("job-failed", "VPN source archive binding changed.")
        self.archive_sha256 = self._archive_digest()
        checked = ctx.archive.verify_archive(ctx.storage.archive_path(self.safety_id), [pending["key"]])
        manifest = checked.get("manifest") or {}
        if (manifest.get("backup_id") != self.safety_id or manifest.get("encryption") != "age-x25519"
                or manifest.get("apps") != pending["record"]["manifest_apps"]
                or manifest.get("entries") != pending["record"]["entries"]
                or not hmac.compare_digest(self._archive_digest(), self.archive_sha256)):
            raise BackupError("job-failed", "VPN verified safety scope differs from stopped capture.")
        self.state_hmac = self._fingerprint()
        self._receipt("prepared")

    def _check_engine_lock(self):
        from .jobs import lock_is_free
        fd = getattr(self.ctx, "_engine_lock_fd", None)
        try:
            if (not isinstance(fd, int) or
                    os.fstat(fd).st_ino != os.stat(self.ctx.paths.lock).st_ino or
                    os.fstat(fd).st_dev != os.stat(self.ctx.paths.lock).st_dev or
                    os.pread(fd, 256, 0) != (self.ctx.job_id + "\n").encode() or
                    lock_is_free(self.ctx.paths)):
                raise OSError("engine lock unavailable")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, TypeError, ValueError):
            raise BackupError("job-failed", "VPN safety requires the current native job lock.") from None

    def _job_record(self):
        from .jobs import JobStore
        return JobStore(self.ctx.paths).get(self.ctx.job_id)

    def _archive_digest(self):
        meta = self.ctx.storage.get(self.safety_id)
        digest = util.sha256_file(self.ctx.storage.archive_path(self.safety_id))
        if (meta.get("id") != self.safety_id or meta.get("type") != "safety"
                or meta.get("encrypted") is not True or (meta.get("verified") or {}).get("ok") is not True
                or not hmac.compare_digest(str(meta.get("sha256") or ""), digest)):
            raise BackupError("job-failed", "VPN safety archive is not verified.")
        return digest

    def _fingerprint(self):
        record = self.pending["record"]
        data = json.dumps({"apps": record["apps"], "manifest_apps": record["manifest_apps"],
                           "entries": record["entries"]}, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode()
        return hmac.new(self._key, data, hashlib.sha256).hexdigest()

    def _receipt(self, state):
        self.ctx.reporter.set_partial(vpn_safety_binding={
            "version": 1, "job_id": self.ctx.job_id, "request_id": self.request_id,
            "source_backup_id": self.source_id, "source_sha256": self.source_sha256,
            "safety_backup_id": self.safety_id, "archive_sha256": self.archive_sha256,
            "stopped_state_hmac": self.state_hmac, "state": state})

    def consume(self, adapter, scratch):
        if self._consumed:
            raise BackupError("job-failed", "VPN safety handover was already consumed.")
        # Consume on every attempt, including a failed recheck.
        self._consumed = True
        try:
            self._check_engine_lock()
            record = self._job_record()
            binding = record.get("vpn_safety_binding") or {}
            params = record.get("params") or {}
            if (record.get("id") != self.ctx.job_id or record.get("request_id") != self.request_id
                    or binding.get("state") != "prepared" or binding.get("archive_sha256") != self.archive_sha256
                    or binding.get("stopped_state_hmac") != self.state_hmac
                    or binding.get("request_id") != self.request_id
                    or params.get("backup_id") != self.source_id or params.get("apps") != [self.app.id]
                    or params.get("require_encrypted_safety") is not True
                    or not hmac.compare_digest(self._fingerprint(), self.state_hmac)
                    or not hmac.compare_digest(self._archive_digest(), self.archive_sha256)
                    or not hmac.compare_digest(util.sha256_file(self.ctx.vpn_source_path),
                                               self.source_sha256)):
                raise BackupError("job-failed", "VPN safety handover binding changed.")
            from . import flows, vpn_safety_scope
            flows._check_pending(self.pending)
            vpn_safety_scope.check_writer_scope(self.app)
            vpn_safety_scope.verify_stopped_after_package(
                adapter, self.pending["record"]["manifest_apps"][0], self.pending["entries"], scratch)
            self._receipt("consumed")
        except BaseException:
            try:
                self._receipt("rejected")
            except Exception:
                self.ctx.log("VPN 安全交接失敗收據無法保存。")
            raise
