"""Validate the reviewed VPN pilot scope before publishing a safety backup.

This checks the captured manifest, not a live-state fence; callers must still
independently compare stopped state before authorizing a restore.
"""
import re
from .errors import BackupError

SCOPES = {
    "mig-vpn-hs": (("data", "headplane", "mcp"), ("cookie", "headplane-key", "htpasswd", "mcp-jwt"), ("headscale.yaml", "headplane.yaml", "nginx.conf")),
    "mig-vpn-hs-return": (("data", "headplane", "mcp"), ("cookie", "headplane-key", "htpasswd", "mcp-jwt"), ("headscale.yaml", "headplane.yaml", "nginx.conf")),
    "mig-vpn-ts": (("state", "payload"), ("auth-key",), ("runtime.env",)),
    "mig-vpn-ts-return": (("state", "payload"), ("auth-key",), ("runtime.env",)),
}

def check_writer_scope(app):
    """The fixed pilot's units, not a caller-provided allowlist, define its fence."""
    if app.id not in SCOPES:
        raise BackupError("invalid-request", "Unapproved VPN safety scope.")
    suffixes = ("", "-headplane", "-entrance", "-mcp") if "-hs" in app.id else ("", "-payload")
    expected = {app.id + suffix + ".service" for suffix in suffixes}
    units = list(app.units)
    writers = list(app.writer_units)
    if len(units) != len(expected) or len(writers) != len(expected) or set(units) != expected or set(writers) != expected:
        raise BackupError("job-failed", "VPN pilot writer scope is incomplete.")


def check_initial_writer_state(adapter):
    """Limit this pilot to fully active units, preserving their pre-restore state.

    Native restore starts every app unit after import. Refuse partially stopped
    configurations instead of silently starting a service that was down.
    """
    states = adapter.unit_states(adapter.app.units)
    if any((states.get(unit) or {}).get("Id") != unit
           or (states.get(unit) or {}).get("LoadState") != "loaded"
           or (states.get(unit) or {}).get("ActiveState") != "active"
           or not (states.get(unit) or {}).get("SubState")
           for unit in adapter.app.units):
        raise BackupError("job-failed", "VPN pilot requires all original writers active before restore.")


def check_stopped_handover(app, handover):
    """All previously approved active units must be the units actually stopped."""
    info = handover.get(app.id) or {}
    stopped = info.get("units") or []
    if len(stopped) != len(app.units) or set(stopped) != set(app.units):
        raise BackupError("job-failed", "VPN writer state changed during stop; no restore started.")


def check_capture(app, manifest, entries):
    """Fail closed for missing, duplicated or misbound pilot scope entries."""
    app_id = app.id
    if app_id not in SCOPES or manifest.get("id") != app_id:
        raise BackupError("invalid-request", "Unapproved VPN safety scope.")
    volumes, secrets, configs = SCOPES[app_id]
    expected = {
        "volumes": {app_id + "-" + x: f"apps/{app_id}/volumes/{app_id}-{x}.tar" for x in volumes},
        "secrets": {app_id + "-" + x: f"apps/{app_id}/secrets/{app_id}-{x}" for x in secrets},
        "config_files": {f".config/{app_id}/{x}" for x in configs},
    }
    catalog_configs = [item.get("path") for item in app.config_files]
    if len(catalog_configs) != len(set(catalog_configs)) or set(catalog_configs) != expected["config_files"]:
        raise BackupError("job-failed", "VPN catalog configuration scope is incomplete.")
    config_entries = {path: f"apps/{app_id}/config/{i}" for i, path in enumerate(catalog_configs)}
    by_path = {e.path: e for e in entries}
    if len(by_path) != len(entries):
        raise BackupError("job-failed", "VPN safety contains duplicate entries.")
    for section, field in (("volumes", "name"), ("secrets", "name"), ("config_files", "path")):
        rows = manifest.get(section)
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise BackupError("job-failed", "VPN safety scope is incomplete.")
        names = [row.get(field) for row in rows]
        if len(set(names)) != len(names) or set(names) != set(expected[section]):
            raise BackupError("job-failed", "VPN safety scope is incomplete.")
        for row in rows:
            entry = row.get("entry")
            if section == "config_files":
                if entry != config_entries[row[field]]:
                    raise BackupError("job-failed", "VPN safety configuration entry is invalid.")
            elif entry != expected[section][row[field]]:
                raise BackupError("job-failed", "VPN safety scope entry is invalid.")
            if entry not in by_path:
                raise BackupError("job-failed", "VPN safety entry is missing.")
    checks = manifest.get("verify_digests") or []
    targets = [row.get("target") for row in checks if isinstance(row, dict) and
               row.get("type") == "files-digest" and row.get("exclude") == [] and
               isinstance(row.get("digest"), str) and re.fullmatch(r"[0-9a-f]{64}", row["digest"]) and
               isinstance(row.get("id"), str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", row["id"]) and
               row.get("entry") == f"apps/{app_id}/verify/{row['id']}.txt" and row.get("entry") in by_path]
    if len(targets) != len(volumes) or set(targets) != {"volume:" + name for name in expected["volumes"]}:
        raise BackupError("job-failed", "VPN safety requires a stable complete digest for every volume.")
    return True


def _check_stopped_writers(adapter):
    states = adapter.unit_states(adapter.app.units)
    if any((states.get(unit) or {}).get("Id") != unit
           or (states.get(unit) or {}).get("LoadState") != "loaded"
           or (states.get(unit) or {}).get("ActiveState") not in ("inactive", "failed")
           or not (states.get(unit) or {}).get("SubState")
           for unit in adapter.app.units):
        raise BackupError("job-failed", "VPN pilot writer state is missing, unknown or not stopped.")
    # Also check mounts owned by containers outside the approved unit list.
    adapter._require_unused_volumes(exclude=())


def verify_stopped_after_package(adapter, manifest, entries, scratch):
    """Re-read stopped VPN data after archive verification; do not log secrets.

    A bounded streaming re-export compares all bytes of the native PAX tar,
    including root and child metadata, without a second on-disk volume copy.
    """
    import hmac
    import os
    import shutil
    from pathlib import Path
    from . import util

    _check_stopped_writers(adapter)
    root = Path(scratch)
    os.mkdir(root, 0o700)
    try:
        for name in ("secrets", "config", "verify"):
            os.mkdir(root / name, 0o700)
        entries_by_path = {item.path: item for item in entries}
        from . import nested
        ids = adapter.owner_ids()
        for index, row in enumerate(manifest["volumes"]):
            archived, _ = nested.vpn_root_metadata(entries_by_path[row["entry"]].source, ids)
            captured = root / ("volume-root-" + str(index) + ".tar")
            with captured.open("xb") as output:
                adapter.runner.vpn_volume_root(adapter._volume_mountpoint(row["name"]), stdout=output)
            current, _ = nested.vpn_root_metadata(captured, ids)
            if current != archived:
                raise BackupError("job-failed", "VPN stopped volume root metadata changed after safety capture.")
            entry = entries_by_path[row["entry"]]
            actual_size, actual_hash = _hash_current_volume(adapter, row["name"], entry.size)
            if actual_size != entry.size or not hmac.compare_digest(actual_hash, entry.sha256):
                raise BackupError("job-failed", "VPN stopped volume PAX archive changed after safety capture.")
        for row in manifest["secrets"]:
            fresh = adapter._read_secret(row["name"], root)
            expected = entries_by_path[row["entry"]].sha256
            if not hmac.compare_digest(util.sha256_file(fresh["file"]), expected):
                raise BackupError("job-failed", "VPN stopped secret changed after safety capture.")
        configs = {item["path"]: (index, item) for index, item in enumerate(adapter.app.config_files)}
        for row in manifest["config_files"]:
            index, config = configs[row["path"]]
            fresh = adapter._read_config(index, config, root)
            expected = entries_by_path[row["entry"]].sha256
            if not hmac.compare_digest(util.sha256_file(fresh["file"]), expected):
                raise BackupError("job-failed", "VPN stopped configuration changed after safety capture.")
        expected = {item["id"]: item for item in manifest["verify_digests"]}
        specs = adapter.digest_specs("files-digest")
        if len(specs) != len(expected) or {spec["id"] for spec in specs} != set(expected):
            raise BackupError("job-failed", "VPN stopped volume digest scope changed.")
        for spec in specs:
            row = expected[spec["id"]]
            from .catalog import digest_target
            if (digest_target(spec) != row["target"] or spec["exclude"] != row["exclude"]):
                raise BackupError("job-failed", "VPN stopped volume digest scope changed.")
            actual = adapter._capture_files_digest(spec, root / "verify" / (spec["id"] + ".txt"), root)
            if not hmac.compare_digest(actual["digest"], row["digest"]):
                raise BackupError("job-failed", "VPN stopped volume changed after safety capture.")
        _check_stopped_writers(adapter)
    finally:
        shutil.rmtree(root)


def _hash_current_volume(adapter, name, size):
    """Stream the VPN PAX export into an in-process hash sink without disk or a second pipe."""
    import hashlib

    class HashSink:
        def __init__(self):
            self.size = 0
            self.digest = hashlib.sha256()

        def write(self, data):
            self.digest.update(data)
            self.size += len(data)
            return len(data)

    sink = HashSink()
    adapter.runner.volume_pack(adapter._volume_mountpoint(name), stdout=sink,
                               vpn_root=True, max_output=int(size) + 1)
    return sink.size, sink.digest.hexdigest()
