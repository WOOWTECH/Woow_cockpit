"""Only fetch public, pinned manifest files. Never run code from other repositories."""
import base64
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


@contextmanager
def collect(sources):
    with tempfile.TemporaryDirectory() as dest:
        for name, (repo, revision, paths) in sources.items():
            if not (re.fullmatch(r"(ha|podman)/[a-z0-9-]+", name)
                    and re.fullmatch(r"Woow_[A-Za-z0-9_-]+", repo)
                    and re.fullmatch(r"[0-9a-f]{40}", revision)):
                raise ValueError("unrecognized source")
            for path in paths:
                if name.startswith("ha/") and re.fullmatch(
                        r"[a-zA-Z0-9_-]+/(config\.yaml|translations/zh-Hant\.yaml)", path):
                    local = path.split("/", 1)[1]
                elif name.startswith("podman/") and path in ("config/settings.json", "config/litellm.env.example"):
                    local = path
                else:
                    raise ValueError("invalid manifest path")
                endpoint = f"repos/WOOWTECH/{repo}/contents/{path}?ref={revision}"
                raw = subprocess.check_output(["gh", "api", "--hostname", "github.com", endpoint], timeout=45)
                obj = json.loads(raw)
                data = base64.b64decode(obj["content"])
                blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
                if obj["type"] != "file" or obj["sha"] != blob or len(data) > 1_000_000:
                    raise ValueError("invalid Git blob")
                file = Path(dest) / name / local
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(data)
        yield Path(dest)
