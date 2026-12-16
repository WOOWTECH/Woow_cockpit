"""Root metadata for registered n8n application volumes. No application data is read here."""
import io
import json
import re
import tarfile

from .. import nested, podman
from ..errors import BackupError

APPS = frozenset(('n8n', 'mig-n8n', 'mig-n8n-return', 'mig-n8n-return-ms'))
PREFIX_LIMIT = 65536
HEADER_SIZE = 3 * 512  # PAX extended header + mtime record + directory


def tracked(app, name):
    if app.id not in APPS:
        return False
    if isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}', name):
        if any(item['name'] == name for item in app.volumes):
            return True
        if any(pg.get('data_volume') == name for pg in app.postgres):
            return False  # Database rollback is a different capture and restore path.
    raise BackupError('incompatible', '資料卷不在本機應用清單中。')


def inspect(runner, name, mount, *, apply=None, target=None):
    args = ('unshare', podman.PYTHON, '-I', '-c', podman.DIR_HELPER, 'volroot',
            str(runner.uid), name, mount)
    if apply is not None:
        args += tuple(str(v) for v in (*target[4:6], *apply))
    result = runner.podman(*args, timeout=30, max_output=4096)
    try:
        row = json.loads(result.stdout)
        if type(row) is list and len(row) == 7 and all(type(x) is int for x in row):
            if apply is None or (tuple(row[:len(apply)]) == apply and tuple(row[4:6]) == target[4:6]):
                return tuple(row)
    except (TypeError, ValueError):
        pass
    raise BackupError('job-failed', '無法確認資料卷根目錄。')


def archived(path, ids):
    """A legacy tar can omit the root. Never turn its replacement volume's mtime into source metadata."""
    owner = nested.volume_root(path, ids)
    if owner is None:
        return None
    with tarfile.open(path, 'r:') as tar:
        root = tar.next()
        raw = root.pax_headers.get('mtime', str(root.mtime))
    match = re.fullmatch(r'([0-9]{1,10})(?:\.([0-9]{1,9}))?', raw)
    if match and owner[2] <= 0o777:
        ns = int(match[1]) * 10**9 + int((match[2] or '').ljust(9, '0'))
        if ns < 2**63:
            return (*owner, ns)
    raise BackupError('incompatible', '備份中的資料卷根目錄時間或權限不支援。')


def header(state):
    uid, gid, mode, ns = state[:4]
    if not (0 <= ns < 2**63 and 0 <= mode <= 0o777 and 0 <= uid <= 65535 and 0 <= gid <= 65535):
        raise BackupError('job-failed', '不支援的資料卷根目錄屬性。')
    info = tarfile.TarInfo('.')
    info.type, info.uid, info.gid, info.mode = tarfile.DIRTYPE, uid, gid, mode
    info.pax_headers = {'mtime': '%d.%09d' % divmod(ns, 10**9)}
    return info.tobuf(format=tarfile.PAX_FORMAT)


class RootWriter:
    """Prepend the root only when absent. Never buffer the volume or alter its payload."""
    def __init__(self, output, state):
        self.output = output
        self.state = state
        self.prefix = bytearray()
        self.count = 0

    def write(self, data):
        self.count += len(data)
        if self.prefix is not None:
            part = min(PREFIX_LIMIT - len(self.prefix), len(data))
            self.prefix.extend(data[:part])
            data = data[part:]
            try:
                with tarfile.open(fileobj=io.BytesIO(self.prefix), mode='r:') as tar:
                    first = tar.next()
            except tarfile.TarError:
                if len(self.prefix) < PREFIX_LIMIT:
                    return
                raise BackupError('job-failed', '資料卷首筆 tar 標頭過長或無效。') from None
            if first is None or first.name not in ('.', './'):
                self.output.write(header(self.state))
            self.output.write(self.prefix)
            self.prefix = None
        self.output.write(data)

    def finish(self):
        if self.prefix is not None or self.count < 1024:
            raise BackupError('job-failed', '資料卷匯出不完整。')
