"""Run commands as an application owner (rootless Podman + user systemd). Owner: E2.

Root never opens paths inside the owner's home: file I/O there is executed as the owner.

Every owner command is `runuser -u <owner> -- env -i <fixed environment> <fixed argv>` with the
owner's home as working directory. File access inside the home goes through FILE_HELPER, a fixed
Python snippet run as the owner that walks every path component with O_NOFOLLOW and moves data
over stdin/stdout only. Host directories (files of the owner's subordinate ids) go through DIR_HELPER, run
the same way but inside the owner's user namespace (`podman unshare`). Secrets and keys never appear in argv
or in the environment.

HAOS parity (2026-11-25, lane F3-helpers): a failed command says why in words that cannot carry a secret (`classify`:
one fixed sentence per kind of failure, never the command's own text; X-PD-07), waits and output limits grow with the
data they are about (`scaled_timeout`, `scaled_limit`; the old values are the floor; X-PD-05), a long listing can be read
line by line without being held whole (`LineSink`, `OwnerRunner.stream_lines`; X-PD-04) and an owner whose user manager
is not running is given one (`OwnerRunner.ensure_user_manager`: linger, X-AD-01).
"""
import json
import os
import pwd
import re
import select
import selectors
import signal
import stat
import subprocess
import time
from dataclasses import dataclass

from .errors import BackupError

RUNUSER = '/usr/sbin/runuser'
ENV = '/usr/bin/env'
# Podman's fixed path: the distribution's /usr/bin/podman, else an upstream install in /usr/local/bin (a test machine,
# Debian 12 ARM64 with Podman 6.1.1 built into /usr/local, has no /usr/bin/podman: every owner command failed with
# exit 127 there; lane arm54-2, 2026-11-23). Still one fixed argv[0] (CONTRACT section 10 rule 2), chosen once:
# only a root-owned regular file nobody else may change, below directories only root may write.
PODMAN_PATHS = ('/usr/bin/podman', '/usr/local/bin/podman')


def root_only(path):
    """True for a root-owned regular file without group/other write, whose directories (of the path and of the
    file it resolves to) up to / are root-owned and not group/other-writable."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        return False
    for start in (os.path.dirname(os.path.abspath(path)), os.path.dirname(os.path.realpath(path))):
        directory = start
        while True:
            try:
                st = os.stat(directory)
            except OSError:
                return False
            if st.st_uid != 0 or st.st_mode & 0o022:
                return False
            if directory == '/':
                break
            directory = os.path.dirname(directory)
    return True


def find_podman(paths=PODMAN_PATHS, trusted=root_only):
    """The first trusted candidate; the distribution path when none is (owner commands then fail as before)."""
    return next((path for path in paths if trusted(path)), paths[0])


PODMAN = find_podman()
SYSTEMCTL = '/usr/bin/systemctl'
LOGINCTL = '/usr/bin/loginctl'
PYTHON = '/usr/bin/python3'
SAFE_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
ROOT_ENV = {'PATH': SAFE_PATH, 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}
OWNER_RE = re.compile(r'[a-z_][a-z0-9_-]{0,31}\Z')
REL_SEGMENT_RE = re.compile(r'[A-Za-z0-9._@+-]{1,255}\Z')
DEVNULL = subprocess.DEVNULL
MAX_FILE_BYTES = 16 * 1024 * 1024
# Captured stdout is held in the root helper's memory: never more than this unless a caller asks for
# less (a hostile container can make psql, pg_isready or podman print gigabytes). stderr keeps a tail.
MAX_CAPTURE = MAX_FILE_BYTES + 64 * 1024
STDERR_TAIL = 64 * 1024
READ_CHUNK = 1024 * 1024
SMALL_JSON = 1024 * 1024          # stdout of the directory helper's small operations
SHORT_TIMEOUT = 60
# The account's subordinate ids (X-NS-09, the restore of a converted HA backup widens them; OwnerRunner.widen_subids):
USERMOD = '/usr/sbin/usermod'
CAT = '/usr/bin/cat'
SUBID_FILES = {'uid': '/etc/subuid', 'gid': '/etc/subgid'}
SUBID_BLOCK = 65536      # subordinate ids are added in blocks of this many (what useradd gives an account)
SUBID_MAX_NEED = 16 * SUBID_BLOCK  # an owner id above this is not a container user: nothing is widened for it
# Sibling tokens: a job id (`j<stamp>-<hex>`), optionally with `-rollback`.
TOKEN_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')

# Exit codes of FILE_HELPER, mapped to BackupError codes by OwnerRunner.
HELPER_ERRORS = {3: 'not-found', 4: 'not-regular', 5: 'too-large', 6: 'bad-path', 7: 'bad-mode', 8: 'bad-command'}

# Executed as the owner with `python3 -I -c`. Operations:
#   read <rel> <max>          file bytes -> stdout
#   write <rel> <mode> <max>  stdin -> temp file (O_EXCL|O_NOFOLLOW) -> fchmod -> fsync -> rename
#   remove <rel>              unlink a non-directory ("removed"/"absent" on stdout)
#   stat <rel>...             JSON list of {path,type,size,mode}
#   relay <podman> ...        run podman (one of PODMAN_PATHS) with an owner-created stdout pipe, copied to our stdout
#                             (podman volume export reopens /dev/stdout, which fails on root-owned fds)
FILE_HELPER = r'''
import errno, json, os, stat, subprocess, sys
CODES = {'not-found': 3, 'not-regular': 4, 'too-large': 5, 'bad-path': 6, 'bad-mode': 7, 'bad-command': 8}
def die(code):
    sys.stderr.write(code + '\n')
    sys.exit(CODES.get(code, 1))
def split(rel):
    parts = rel.split('/')
    if not rel or len(rel) > 1024 or rel.startswith('/') or '\0' in rel or any(p in ('', '.', '..') for p in parts):
        die('bad-path')
    return parts
def walk(rel, create=False):
    parts = split(rel)
    fd = os.open(os.environ['HOME'], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    for part in parts[:-1]:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            nfd = os.open(part, flags, dir_fd=fd)
        except FileNotFoundError:
            if not create:
                raise
            os.mkdir(part, 0o700, dir_fd=fd)
            nfd = os.open(part, flags, dir_fd=fd)
        os.close(fd)
        fd = nfd
    return fd, parts[-1]
def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
def op_read(rel, limit):
    dfd, name = walk(rel)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        die('not-regular')
    if st.st_size > limit:
        die('too-large')
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            die('too-large')
        write_all(1, chunk)
def op_write(rel, mode, limit):
    if mode & ~0o644:
        die('bad-mode')
    dfd, name = walk(rel, create=True)
    tmp = '.%s.woowbk-%s' % (name[:200], os.urandom(6).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        total = 0
        while True:
            chunk = os.read(0, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                die('too-large')
            write_all(fd, chunk)
        os.fchmod(fd, mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        os.fsync(dfd)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp is not None:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
def op_remove(rel):
    try:
        dfd, name = walk(rel)
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        sys.stdout.write('absent')
        return
    if stat.S_ISDIR(st.st_mode):
        die('not-regular')
    os.unlink(name, dir_fd=dfd)
    sys.stdout.write('removed')
def op_stat(rels):
    result = []
    for rel in rels:
        try:
            dfd, name = walk(rel)
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            result.append({'path': rel, 'type': 'missing'})
            continue
        except OSError:
            result.append({'path': rel, 'type': 'blocked'})
            continue
        kind = 'file' if stat.S_ISREG(st.st_mode) else 'dir' if stat.S_ISDIR(st.st_mode) else 'link' if stat.S_ISLNK(st.st_mode) else 'other'
        result.append({'path': rel, 'type': kind, 'size': st.st_size, 'mode': stat.S_IMODE(st.st_mode)})
    sys.stdout.write(json.dumps(result))
PODMANS = ('/usr/bin/podman', '/usr/local/bin/podman')
def op_relay(argv):
    if not argv or argv[0] not in PODMANS:
        die('bad-command')
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE)
    while True:
        chunk = os.read(proc.stdout.fileno(), 1 << 16)
        if not chunk:
            break
        write_all(1, chunk)
    sys.exit(proc.wait())
def main():
    op, args = sys.argv[1], sys.argv[2:]
    try:
        if op == 'read':
            op_read(args[0], int(args[1]))
        elif op == 'write':
            op_write(args[0], int(args[1], 8), int(args[2]))
        elif op == 'remove':
            op_remove(args[0])
        elif op == 'stat':
            op_stat(args)
        elif op == 'relay':
            op_relay(args)
        else:
            die('bad-command')
    except FileNotFoundError:
        die('not-found')
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR, errno.ENXIO):
            die('not-regular')
        die('io-error')
main()
'''

# Host directories (catalog `data_dirs`). Executed as `podman unshare /usr/bin/python3 -I -c DIR_HELPER <op> ...`,
# i.e. as the owner inside his rootless user namespace (uid 0 there), so files of his subordinate ids (container
# users such as www-data or postgres) can be read, created with their owners, and removed. It never has more than
# the owner's own rights. The owner also controls that namespace (he can bind-mount over /usr/bin/python3 in it), so
# every answer is untrusted: OwnerRunner checks its shape and turns anything else into a BackupError (review M1).
# Every path component from $HOME down is opened with O_NOFOLLOW (a directory that is a symlink, or lies below one,
# is refused), the directory itself is reached through a directory fd (fchdir) before GNU tar runs, and renames use
# renameat2(RENAME_NOREPLACE). A directory must be on its parent's filesystem and hold no other mount (review M2):
# measure and mounts report mount points, pack stays on one filesystem, swap and revert refuse a mount point, and a
# removal checks every directory's device before deleting anything. Siblings are `<name>.woowbk-new-<token>` (being
# written), `<name>.woowbk-old-<token>` (the replaced copy) and `<name>.woowbk-del-<token>` (an old copy being
# deleted: renamed first, so an interrupted deletion is never taken for content worth keeping). Operations:
#   pack <rel>                     GNU tar (POSIX format, numeric owners, xattrs, one filesystem) of it -> stdout
#   measure <rel>                  {"bytes", "members", "acls", "mount_root", "mounts", "more_mounts"}: apparent size of
#                                  regular files (hard links once), entries, entries with POSIX ACLs, mount points
#   mounts <rel>                   {"mount_root", "mounts", "more_mounts"} (walks directories only)
#   unpack <rel> <token>           stdin tar -> new sibling (missing parents created 0700); {"created": [parents]}
#   swap <rel> <token> inplace|fresh  <name> -> old sibling (inplace) or rmdir an empty <name> (fresh), then
#                                  new sibling -> <name>; {"replaced", "removed_empty"}
#   revert <rel> <token> <rtoken>  a rollback without a copy: <name> -> old sibling of <rtoken>, then the old sibling
#                                  of <token> (the content before the restore) -> <name>; {"replaced"}
#   drop <rel> new|old|del|target <token>  remove a sibling (old: renamed to del first) or <name> itself ("target")
#                                  without following symlinks or crossing into another filesystem
#   back <rel> <token>             old sibling -> <name>, only while <name> is missing
#   state <tokens> <rel>...        JSON list of {path, type, empty, mount, dev, free, siblings: [{kind, token, type}],
#                                  more}; the siblings of the comma-separated <tokens> ("-": none) are always listed,
#                                  other siblings up to 50 (`more` counts the rest; review M4)
#   digest <rel> <flags> [glob...] files-digest of the directory: one line per entry (see digests.py), sorted by path
#   digestvol <abs> <flags> [glob...]  the same for a volume's mount point (an absolute path podman reported)
#   packvol <abs>                    PAX tar of that volume, without a root directory entry
#                                  flags: comma-separated `root` (list the top directory itself), `nosetid` (setuid and
#                                  setgid of non-directories are not compared: a volume restore drops them), or `-`
DIR_HELPER = r'''
import ctypes, errno, json, os, re, shutil, stat, subprocess, sys
TAR = '/usr/bin/tar'
CODES = {'not-found': 3, 'not-dir': 4, 'bad-path': 6, 'bad-command': 8, 'exists': 9, 'not-empty': 10, 'tar': 11,
         'mount': 12, 'limit': 13, 'changed': 14}
MAX_ENTRIES = 2000000
MAX_VOLUME_ENTRIES = 4000000  # nested.MAX_VOLUME_MEMBERS; export and admission have the same bound
SEG = re.compile(r'[A-Za-z0-9._@+-]{1,255}\Z')
TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')
SIBLING = re.compile(r'\.woowbk-(new|old|del)-([A-Za-z0-9][A-Za-z0-9._-]{0,63})\Z')
DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
ACLS = ('system.posix_acl_access', 'system.posix_acl_default')
MAX_SIBLINGS, MAX_MOUNTS = 50, 16
LIBC = ctypes.CDLL(None, use_errno=True)
STATX_MNT_ID, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW = 0x1000, 0x1000, 0x100
def die(code, detail=''):
    sys.stderr.write(code + (': ' + detail if detail else '') + '\n')
    sys.exit(CODES.get(code, 1))
def split(rel):
    parts = rel.split('/')
    if not rel or len(rel) > 1024 or rel.startswith('/') or any(p in ('', '.', '..') or not SEG.fullmatch(p) for p in parts):
        die('bad-path')
    return parts
def check_token(value):
    if not TOKEN.fullmatch(value):
        die('bad-command')
    return value
def parent(rel, create=False):
    parts = split(rel)
    fd = os.open(os.environ['HOME'], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    created = []
    for i, part in enumerate(parts[:-1]):
        try:
            nfd = os.open(part, DIRFLAGS, dir_fd=fd)
        except FileNotFoundError:
            if not create:
                raise
            os.mkdir(part, 0o700, dir_fd=fd)
            created.append('/'.join(parts[:i + 1]))
            nfd = os.open(part, DIRFLAGS, dir_fd=fd)
        os.close(fd)
        fd = nfd
    return fd, parts[-1], created
def sibling(name, kind, token):
    value = '%s.woowbk-%s-%s' % (name, kind, check_token(token))
    if len(value) > 255:
        die('bad-path')
    return value
def kind_of(dfd, name):
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return 'missing'
    return 'dir' if stat.S_ISDIR(st.st_mode) else 'link' if stat.S_ISLNK(st.st_mode) else 'other'
def mount_key(dfd, name=''):
    """(device, mount id) of <name> in dfd, or of dfd itself. A bind mount within one filesystem keeps the device but
    has its own mount id (statx, Linux 5.8); without it the device alone decides."""
    dev = (os.stat(name, dir_fd=dfd, follow_symlinks=False) if name else os.fstat(dfd)).st_dev
    try:
        fn = LIBC.statx
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_char_p]
    except AttributeError:
        return dev, None
    buf = ctypes.create_string_buffer(256)
    if fn(dfd, os.fsencode(name), AT_SYMLINK_NOFOLLOW | (0 if name else AT_EMPTY_PATH), STATX_MNT_ID, buf) != 0:
        return dev, None
    if not int.from_bytes(buf.raw[0:4], sys.byteorder) & STATX_MNT_ID:
        return dev, None
    return dev, int.from_bytes(buf.raw[144:152], sys.byteorder)
def same_mount(a, b):
    return a[0] == b[0] and (a[1] is None or b[1] is None or a[1] == b[1])
def is_mount(dfd, name):
    return not same_mount(mount_key(dfd, name), mount_key(dfd))
def shown(path):
    return path.encode('utf-8', 'surrogateescape').decode('utf-8', 'replace')[:300]
def rename(dfd, old, new):
    try:
        fn = LIBC.renameat2
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    except AttributeError:
        fn = None
    if fn is not None:
        if fn(dfd, os.fsencode(old), dfd, os.fsencode(new), 1) == 0:
            return
        err = ctypes.get_errno()
        if err == errno.EEXIST:
            die('exists', new)
        if err not in (errno.EINVAL, errno.ENOSYS):
            raise OSError(err, os.strerror(err), new)
    if kind_of(dfd, new) != 'missing':
        die('exists', new)
    os.rename(old, new, src_dir_fd=dfd, dst_dir_fd=dfd)
def sync_fs(fd):
    # Only the filesystem being written (review L7): os.sync() waited for every mount, a hung NFS one included.
    try:
        fn = LIBC.syncfs
    except AttributeError:
        os.sync()
        return
    if fn(fd) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
def scan(dfd, files, *, volume=False):
    """Walk the directory open at dfd without following symlinks; a mount point below it is reported and not
    entered. files=True also counts entries, bytes of regular files (hard links once) and entries with ACLs."""
    root = mount_key(dfd)
    out = {'mounts': [], 'more_mounts': 0, 'bytes': 0, 'members': 1, 'acls': 0}
    seen = set()
    for top, dirs, names, fd in os.fwalk('.', dir_fd=dfd, follow_symlinks=False):
        kept = []
        for name in dirs:
            try:
                key = mount_key(fd, name)
            except FileNotFoundError:
                continue
            if same_mount(key, root):
                kept.append(name)
            elif len(out['mounts']) < MAX_MOUNTS:
                out['mounts'].append(shown(os.path.normpath(os.path.join(top, name))))
            else:
                out['more_mounts'] += 1
        dirs[:] = kept
        if not files:
            continue
        out['members'] += len(kept) + len(names)
        if volume and out['members'] - 1 > MAX_VOLUME_ENTRIES:
            die('limit', 'more than %d entries' % MAX_VOLUME_ENTRIES)
        os.fchdir(fd)
        for name in kept + names + (['.'] if top == '.' else []):
            try:
                if any(attr in ACLS for attr in os.listxattr(name, follow_symlinks=False)):
                    out['acls'] += 1
            except OSError:
                pass
        for name in names:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if volume and not same_mount(mount_key(fd, name), root):
                die('mount', shown(os.path.join(top, name)))
            if volume and stat.S_ISSOCK(st.st_mode):
                die('tar', 'socket cannot be archived')
            if stat.S_ISREG(st.st_mode) and (st.st_nlink < 2 or (st.st_dev, st.st_ino) not in seen):
                out['bytes'] += st.st_size
                if st.st_nlink > 1:
                    seen.add((st.st_dev, st.st_ino))
    os.chdir('/')
    return out
def one_filesystem(pfd, name):
    """Refuse, before anything is changed, a tree that is a mount point or holds one."""
    if is_mount(pfd, name):
        die('mount', name)
    dfd = os.open(name, DIRFLAGS, dir_fd=pfd)
    try:
        found = scan(dfd, False)['mounts']
    finally:
        os.close(dfd)
    if found:
        die('mount', found[0])
def remove(pfd, name, checked=False):
    if not checked:
        one_filesystem(pfd, name)
    shutil.rmtree(name, dir_fd=pfd)
    os.fsync(pfd)
def pack_argv():
    return [TAR, '--create', '--file=-', '--format=posix', '--numeric-owner', '--xattrs', '--no-acls',
            '--no-selinux', '--one-file-system']
def op_pack(rel):
    pfd, name, _ = parent(rel)
    dfd = os.open(name, DIRFLAGS, dir_fd=pfd)
    os.fchdir(dfd)
    os.execv(TAR, pack_argv() + ['.'])
def volume_dir(path):
    # Podman supplies the mount point, never archive data. Still walk every component without following links;
    # all opens run as the owner in podman unshare, never as host root.
    if (not path.startswith('/') or path == '/' or path.startswith('//') or os.path.normpath(path) != path
            or len(path) > 4096 or any(ch in path for ch in '\0\n')):
        die('bad-path')
    fd = os.open('/', DIRFLAGS)
    try:
        for part in path[1:].split('/'):
            nfd = os.open(part, DIRFLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise
def op_packvol(path):
    dfd = volume_dir(path)
    try:
        found = scan(dfd, True, volume=True)
        if found['mounts'] or found['more_mounts']:
            die('mount', found['mounts'][0])
        os.fchdir(dfd)
        # A volume's top directory belongs to volume create, not to this archive. Stream its children as NUL
        # names (including dotfiles); no shell, argv-size limit, option interpretation, or temporary tar/list.
        # GNU tar retains ns PAX mtime, hard links and user xattrs, unlike podman volume export's integer mtime.
        # The native volume format retains mtime and user xattrs; atime/ctime have never been restorable
        # (nested._volume_info drops them). Do not introduce those volatile, unrepresentable fields into the
        # producer: a read changes atime and extraction necessarily changes ctime. Keep the exact ns mtime.
        with subprocess.Popen(pack_argv() + ['--pax-option=delete=atime,delete=ctime', '--sort=name',
                                            '--null', '--verbatim-files-from', '--files-from=-'],
                              stdin=subprocess.PIPE) as proc:
            try:
                # Sort both levels: otherwise the first archived name of a hard-linked inode can vary with
                # filesystem insertion order and disagree with an independent canonical inventory.
                for name in sorted(os.listdir(dfd), key=os.fsencode):
                    proc.stdin.write(b'./' + os.fsencode(name) + b'\0')
                proc.stdin.close()
            except BaseException:
                proc.kill()
                proc.wait()
                raise
            if proc.wait() != 0:
                die('tar', 'exit %d' % proc.returncode)
    finally:
        os.close(dfd)
def op_measure(rel, files):
    pfd, name, _ = parent(rel)
    dfd = os.open(name, DIRFLAGS, dir_fd=pfd)
    out = scan(dfd, files)
    out['mount_root'] = not same_mount(mount_key(dfd), mount_key(pfd))
    if not files:
        out = {key: out[key] for key in ('mount_root', 'mounts', 'more_mounts')}
    sys.stdout.write(json.dumps(out))
def op_unpack(rel, token):
    pfd, name, created = parent(rel, create=True)
    new = sibling(name, 'new', token)
    try:
        os.mkdir(new, 0o700, dir_fd=pfd)
    except FileExistsError:
        die('exists', new)
    nfd = os.open(new, DIRFLAGS, dir_fd=pfd)
    os.fchdir(nfd)
    code = subprocess.run([TAR, '--extract', '--file=-', '--numeric-owner', '--preserve-permissions', '--xattrs',
                           '--xattrs-include=user.*', '--no-acls', '--no-selinux'], stdout=subprocess.DEVNULL).returncode
    os.chdir('/')
    if code != 0:
        try:
            shutil.rmtree(new, dir_fd=pfd)
        except OSError:
            pass
        die('tar', 'exit %d' % code)
    sync_fs(nfd)
    sys.stdout.write(json.dumps({'created': created}))
def op_swap(rel, token, mode):
    if mode not in ('inplace', 'fresh'):
        die('bad-command')
    pfd, name, _ = parent(rel)
    new, old = sibling(name, 'new', token), sibling(name, 'old', token)
    if kind_of(pfd, new) != 'dir':
        die('not-found', new)
    current, replaced, removed = kind_of(pfd, name), False, False
    if current == 'dir' and is_mount(pfd, name):
        die('mount', name)
    if current == 'dir' and mode == 'fresh':
        try:
            os.rmdir(name, dir_fd=pfd)
        except OSError as error:
            if error.errno in (errno.ENOTEMPTY, errno.EEXIST):
                die('not-empty', name)
            raise
        removed = True
    elif current == 'dir':
        rename(pfd, name, old)
        replaced = True
    elif current != 'missing':
        die('not-dir', name)
    rename(pfd, new, name)
    os.fsync(pfd)
    sys.stdout.write(json.dumps({'replaced': replaced, 'removed_empty': removed}))
def op_revert(rel, token, rtoken):
    pfd, name, _ = parent(rel)
    old, aside = sibling(name, 'old', token), sibling(name, 'old', rtoken)
    if kind_of(pfd, old) != 'dir':
        die('not-found', old)
    current, replaced = kind_of(pfd, name), False
    if current == 'dir':
        if is_mount(pfd, name):
            die('mount', name)
        rename(pfd, name, aside)
        replaced = True
    elif current != 'missing':
        die('not-dir', name)
    rename(pfd, old, name)
    os.fsync(pfd)
    sys.stdout.write(json.dumps({'replaced': replaced}))
def op_drop(rel, which, token):
    if which not in ('new', 'old', 'del', 'target'):
        die('bad-command')
    try:
        pfd, name, _ = parent(rel)
    except FileNotFoundError:
        sys.stdout.write('absent')
        return
    target = name if which == 'target' else sibling(name, which, token)
    kind = kind_of(pfd, target)
    if kind == 'missing':
        sys.stdout.write('absent')
        return
    if kind != 'dir':
        die('not-dir', target)
    one_filesystem(pfd, target)
    if which == 'old':
        doomed = sibling(name, 'del', token)
        left = kind_of(pfd, doomed)
        if left == 'dir':
            remove(pfd, doomed)  # an earlier deletion of this token was cut short
        elif left != 'missing':
            die('not-dir', doomed)
        rename(pfd, target, doomed)
        os.fsync(pfd)
        target = doomed
    remove(pfd, target, checked=True)
    sys.stdout.write('removed')
def op_back(rel, token):
    pfd, name, _ = parent(rel)
    old = sibling(name, 'old', token)
    if kind_of(pfd, name) != 'missing':
        die('exists', name)
    if kind_of(pfd, old) != 'dir':
        die('not-found', old)
    rename(pfd, old, name)
    os.fsync(pfd)
    sys.stdout.write('restored')
def op_state(tokens, rels):
    wanted = set() if tokens == '-' else {check_token(token) for token in tokens.split(',')}
    rows = []
    for rel in rels:
        row = {'path': rel, 'type': 'missing', 'empty': None, 'mount': False, 'dev': None, 'free': None,
               'siblings': [], 'more': 0}
        rows.append(row)
        try:
            pfd, name, _ = parent(rel)
        except FileNotFoundError:
            continue
        except OSError:
            row['type'] = 'blocked'
            continue
        found = []
        try:
            vfs = os.fstatvfs(pfd)
            row['dev'], row['free'] = os.fstat(pfd).st_dev, vfs.f_bavail * vfs.f_frsize
            row['type'] = kind_of(pfd, name)
            if row['type'] == 'dir':
                try:
                    row['mount'] = is_mount(pfd, name)
                    dfd = os.open(name, DIRFLAGS, dir_fd=pfd)
                    with os.scandir(dfd) as entries:
                        row['empty'] = next(entries, None) is None
                    os.close(dfd)
                except OSError:
                    row['type'], row['empty'] = 'blocked', None
            prefix = name + '.woowbk-'
            with os.scandir(pfd) as entries:
                for entry in entries:
                    match = SIBLING.fullmatch(entry.name[len(name):]) if entry.name.startswith(prefix) else None
                    if match:
                        found.append({'kind': match.group(1), 'token': match.group(2),
                                      'type': 'dir' if entry.is_dir(follow_symlinks=False) else 'other'})
        finally:
            os.close(pfd)
        found.sort(key=lambda item: (item['token'], item['kind']))
        others = [item for item in found if item['token'] not in wanted]
        row['siblings'] = [item for item in found if item['token'] in wanted] + others[:MAX_SIBLINGS]
        row['more'] = max(0, len(others) - MAX_SIBLINGS)
    sys.stdout.write(json.dumps(rows))
def digest_tree(dfd, flags, patterns):
    """files-digest lines of the tree open at dfd: `kind mode uid gid size sha256 target path`, hex for names, sorted
    by path bytes. No symlink is followed, no other mount is entered (refused), sockets are skipped (tar never keeps
    them); a regular file that changes while it is read is refused."""
    import fnmatch, hashlib
    flags = set() if flags == '-' else set(flags.split(','))
    if not flags <= {'root', 'nosetid'}:
        die('bad-command')
    root = mount_key(dfd)
    lines = []
    def excluded(rel):
        text = os.fsdecode(rel)
        base = text.rsplit('/', 1)[-1]
        return any(fnmatch.fnmatchcase(text if '/' in p else base, p) for p in patterns)
    def emit(kind, st, rel, size=0, sha='-', target=None):
        mode = stat.S_IMODE(st.st_mode)
        if 'nosetid' in flags and kind != 'd':
            mode &= ~0o6000
        lines.append((rel, '%s %04o %d %d %d %s %s %s\n' % (kind, mode, st.st_uid, st.st_gid, size, sha,
                                                             target.hex() if target is not None else '-', rel.hex())))
        if len(lines) > MAX_ENTRIES:
            die('limit', 'more than %d entries' % MAX_ENTRIES)
    if 'root' in flags:
        emit('d', os.fstat(dfd), b'.')
    def opendir(rel):
        # Directories are opened when their turn comes, one component at a time without following symlinks, so a
        # tree with many subdirectories never holds more than its depth in open descriptors.
        fd = os.dup(dfd)
        for part in rel.split(b'/') if rel else []:
            try:
                nfd = os.open(part, DIRFLAGS, dir_fd=fd)
            finally:
                os.close(fd)
            fd = nfd
        return fd
    stack = [b'']
    while stack:
        prefix = stack.pop()
        fd = opendir(prefix)
        prefix = prefix + b'/' if prefix else b''
        try:
            for name in sorted(os.listdir(fd), key=os.fsencode):
                rel = prefix + os.fsencode(name)
                if excluded(rel):
                    continue
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    if not same_mount(mount_key(fd, name), root):
                        die('mount', shown(os.fsdecode(rel)))
                    emit('d', st, rel)
                    stack.append(rel)
                elif stat.S_ISREG(st.st_mode):
                    ffd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        fst = os.fstat(ffd)
                        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                            die('changed', shown(os.fsdecode(rel)))
                        digest, size = hashlib.sha256(), 0
                        while True:
                            chunk = os.read(ffd, 1 << 20)
                            if not chunk:
                                break
                            digest.update(chunk)
                            size += len(chunk)
                        if size != fst.st_size or os.fstat(ffd).st_mtime_ns != fst.st_mtime_ns:
                            die('changed', shown(os.fsdecode(rel)))
                    finally:
                        os.close(ffd)
                    emit('f', fst, rel, size, digest.hexdigest())
                elif stat.S_ISLNK(st.st_mode):
                    emit('l', st, rel, target=os.fsencode(os.readlink(name, dir_fd=fd)))
                elif stat.S_ISFIFO(st.st_mode):
                    emit('p', st, rel)
                elif stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
                    emit('c' if stat.S_ISCHR(st.st_mode) else 'b', st, rel)
        finally:
            os.close(fd)
    lines.sort(key=lambda item: item[0])
    out = os.fdopen(1, 'w', buffering=1 << 20, closefd=False)
    for _rel, line in lines:
        out.write(line)
    out.flush()
def op_digest(rel, flags, patterns):
    pfd, name, _ = parent(rel)
    if is_mount(pfd, name):
        die('mount', name)
    digest_tree(os.open(name, DIRFLAGS, dir_fd=pfd), flags, patterns)
def op_volroot(owner, name, path, *apply):
    # Only local named volumes in the verified rootless owner's default storage.
    home = os.environ['HOME']
    if not owner.isdigit() or int(owner) == 0 or not home.startswith('/') or not SEG.fullmatch(name) or name.startswith('.'):
        die('bad-path')
    if os.geteuid() == 0:
        with open('/proc/self/uid_map') as mapping:
            if mapping.readline().split() != ['0', owner, '1']:
                die('bad-path')
    elif os.geteuid() != int(owner):
        die('bad-path')
    rel = '.local/share/containers/storage/volumes/' + name + '/_data'
    if path != home + '/' + rel or len(path) > 4096:
        die('bad-path')
    fd = os.open('/', DIRFLAGS)
    for part in home[1:].split('/'):
        if part in ('', '.', '..'):
            die('bad-path')
        child = os.open(part, DIRFLAGS, dir_fd=fd)
        os.close(fd)
        fd = child
    key = mount_key(fd)
    if key[1] is None:
        die('mount')
    for part in rel.split('/'):
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            die('bad-path')
        child = os.open(part, DIRFLAGS, dir_fd=fd)
        os.close(fd)
        fd = child
        if mount_key(fd) != key:
            die('mount')
    st = os.fstat(fd)
    if st.st_uid == 65534 or st.st_gid == 65534 or (os.geteuid() and st.st_uid != os.geteuid()):
        die('bad-path')
    if apply:
        if len(apply) not in (5, 6) or not all(a.isdecimal() for a in apply):
            die('bad-command')
        dev, ino, uid, gid, mode, *ns = map(int, apply)
        if (dev, ino) != (st.st_dev, st.st_ino) or mode > 0o777 or (ns and ns[0] >= 2**63):
            die('changed')
        if (uid, gid) != (st.st_uid, st.st_gid):
            os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        if ns:
            os.utime(fd, ns=(st.st_atime_ns, ns[0]))
        st = os.fstat(fd)
    print(json.dumps([st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_mtime_ns,
                      st.st_dev, st.st_ino, st.st_ctime_ns]))
def op_digestvol(path, flags, patterns):
    if not path.startswith('/') or os.path.normpath(path) != path or len(path) > 4096:
        die('bad-path')
    digest_tree(os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC), flags, patterns)
def main():
    op, args = sys.argv[1], sys.argv[2:]
    try:
        if op == 'pack' and len(args) == 1:
            op_pack(args[0])
        elif op == 'packvol' and len(args) == 1:
            op_packvol(args[0])
        elif op in ('measure', 'mounts') and len(args) == 1:
            op_measure(args[0], op == 'measure')
        elif op == 'unpack' and len(args) == 2:
            op_unpack(args[0], args[1])
        elif op == 'swap' and len(args) == 3:
            op_swap(*args)
        elif op == 'revert' and len(args) == 3:
            op_revert(*args)
        elif op == 'drop' and len(args) == 3:
            op_drop(*args)
        elif op == 'back' and len(args) == 2:
            op_back(*args)
        elif op == 'state' and len(args) >= 2:
            op_state(args[0], args[1:])
        elif op == 'digest' and len(args) >= 2:
            op_digest(args[0], args[1], args[2:])
        elif op == 'volroot' and len(args) in (3, 8, 9):
            op_volroot(*args)
        elif op == 'digestvol' and len(args) >= 2:
            op_digestvol(args[0], args[1], args[2:])
        else:
            die('bad-command')
    except FileNotFoundError:
        die('not-found')
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            die('not-dir')
        if error.errno in (errno.ENOTEMPTY, errno.EEXIST):
            die('not-empty')
        if error.errno in (errno.EBUSY, errno.EXDEV):
            die('mount', os.strerror(error.errno))
        die('io-error', os.strerror(error.errno or 0))
main()
'''
DIR_HELPER_ERRORS = {3: 'not-found', 4: 'not-dir', 6: 'bad-path', 8: 'bad-command', 9: 'exists', 10: 'not-empty',
                     11: 'tar', 12: 'mount', 13: 'limit', 14: 'changed'}
DIGEST_FLAGS_RE = re.compile(r'(-|(root|nosetid)(,(root|nosetid))?)\Z')
PATTERN_RE = re.compile(r'[^\x00-\x1f\x7f]{1,200}\Z')


@dataclass
class Result:
    returncode: int
    stdout: bytes | None
    stderr: bytes


class CommandError(BackupError):
    """A command run as the owner exited non-zero. `stderr` is kept for diagnostics only. `reason`: the kind of failure
    `classify` told from it (REASONS; None when nothing is known): a short code a caller can act on (retry a busy storage,
    start a database that is not ready); the message already carries its zh-TW sentence."""

    def __init__(self, message, *, returncode, stderr=b'', command='', reason=None):
        extra = {} if reason is None else {'reason': reason}
        super().__init__('job-failed', message, command=command, returncode=returncode, **extra)
        self.returncode = returncode
        self.stderr = stderr or b''
        self.reason = reason


class OutputLimitExceeded(Exception):
    """A child produced more output than its byte budget allowed; its process group was killed.

    `to_file` tells a file budget (disk space) from a capture limit (helper memory) apart.
    """

    def __init__(self, limit, *, to_file):
        super().__init__(f'output exceeded {limit} bytes')
        self.limit = limit
        self.to_file = to_file


def _kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _write_out(target, data):
    if hasattr(target, 'write'):
        view = memoryview(data)
        while view:
            written = target.write(view)
            view = view[written if written is not None else len(view):]
    else:
        view = memoryview(data)
        while view:
            view = view[os.write(target, view):]


ABORT_POLL = 1.0


def default_runner(argv, *, input=None, stdout=None, timeout=None, cwd=None, env=None, max_output=None, abort=None):
    """Subprocess executor: no shell, own process group (killed as a whole on timeout or overflow).

    `stdout`: None captures (at most `max_output`, default MAX_CAPTURE bytes), DEVNULL discards, a
    writable file receives the output through a pipe copied here, so `max_output` (when given) is a
    byte budget for that file. stderr keeps only its last STDERR_TAIL bytes. Nothing the child
    prints can grow this process without bound (CONTRACT section 10, review finding SEC-3).
    `abort`: a callable asked about every second; when it returns an exception, the child's process group is
    killed and that exception raised (a job's watchdog: cancel, no space left; review C-15, HA-SEC-04).
    """
    if input is not None and not isinstance(input, (bytes, bytearray)):
        try:
            input.fileno()
        except (AttributeError, OSError, ValueError):
            input = input.read()  # in-memory file object: feed its bytes through a pipe
    feed = isinstance(input, (bytes, bytearray))
    stdin = subprocess.PIPE if feed else (input if input is not None else subprocess.DEVNULL)
    discard = stdout is subprocess.DEVNULL
    to_file = stdout is not None and not discard
    limit = max_output if max_output is not None else (None if to_file else MAX_CAPTURE)
    proc = subprocess.Popen(argv, stdin=stdin, stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
                            stderr=subprocess.PIPE, cwd=cwd, env=env, close_fds=True, start_new_session=True)
    deadline = None if timeout is None else time.monotonic() + timeout
    chunks, size, err = [], 0, bytearray()
    pending = memoryview(bytes(input)) if feed else None
    selector = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            selector.register(proc.stdout, selectors.EVENT_READ)
        selector.register(proc.stderr, selectors.EVENT_READ)
        if feed:
            if pending:
                selector.register(proc.stdin, selectors.EVENT_WRITE)
            else:
                proc.stdin.close()
        while selector.get_map():
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            if abort is not None:
                stop = abort()
                if stop is not None:
                    raise stop
                remaining = ABORT_POLL if remaining is None else min(remaining, ABORT_POLL)
            for key, _events in selector.select(remaining):
                if key.fileobj is proc.stdin:
                    try:
                        written = os.write(proc.stdin.fileno(), pending[:select.PIPE_BUF])
                    except BrokenPipeError:
                        written, pending = 0, pending[:0]
                    pending = pending[written:]
                    if not pending:
                        selector.unregister(proc.stdin)
                        proc.stdin.close()
                    continue
                data = os.read(key.fd, READ_CHUNK)
                if not data:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                if key.fileobj is proc.stderr:
                    err += data
                    if len(err) > STDERR_TAIL:
                        del err[:-STDERR_TAIL]
                    continue
                size += len(data)
                if limit is not None and size > limit:
                    raise OutputLimitExceeded(limit, to_file=to_file)
                if to_file:
                    _write_out(stdout, data)
                else:
                    chunks.append(data)
        while True:
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            if abort is None:
                proc.wait(timeout=remaining)
                break
            stop = abort()
            if stop is not None:
                raise stop
            try:
                proc.wait(timeout=ABORT_POLL if remaining is None else min(remaining, ABORT_POLL))
                break
            except subprocess.TimeoutExpired:
                if remaining is not None and remaining <= ABORT_POLL:
                    raise
    except BaseException:
        _kill_group(proc)
        proc.wait()
        raise
    finally:
        selector.close()
        for handle in (proc.stdin, proc.stdout, proc.stderr):
            if handle is not None and not handle.closed:
                handle.close()
    return Result(proc.returncode, None if to_file else b''.join(chunks) if not discard else None, bytes(err))


def describe(argv):
    """Short, secret-free description of a command for messages and logs."""
    argv = [str(a) for a in argv]
    if not argv:
        return ''
    name = os.path.basename(argv[0])
    if name.startswith('python3') and len(argv) > 4 and argv[1:3] == ['-I', '-c']:
        op, rest = argv[4], argv[5:]
        if op == 'relay':
            return describe(rest)
        return f'owner-file {op} {rest[0] if rest else ""}'.strip()
    if (name == 'podman' and len(argv) > 6 and argv[1] == 'unshare' and os.path.basename(argv[2]).startswith('python3')
            and argv[3:5] == ['-I', '-c']):
        op, rest = argv[6], argv[7:]
        return f'owner-dir {op} {rest[0] if rest else ""}'.strip()
    words = [name] + [a for a in argv[1:] if not a.startswith('-')][:3]
    return ' '.join(words)[:200]


def stderr_tail(data, lines=3, width=200):
    """Last few stderr lines, without echoed SQL ("Command was:") — for job logs only."""
    text = (data or b'').decode('utf-8', 'replace')
    kept = []
    for line in text.splitlines():
        if line.strip().startswith('Command was:'):
            break
        if line.strip() and 'level=warning' not in line:
            kept.append(line.strip()[:width])
    return kept[-lines:]


# ====================================================================== why a command failed (X-PD-07)

# One fixed sentence per kind of failure, found by the words the command itself used (lower case, `needles` are plain
# substrings, a `re.Pattern` is searched). Only the sentence is ever shown: stderr may hold a password in a registry
# URL, an SQL statement or a row of the customer's data, so none of its words reach a message. First match wins, the
# specific kinds before the general ones. Each sentence says what happened; the page adds what to do (haissues.ACTIONS).
# libpq 14 and later start every failed connection with 'connection to server on socket/at ... failed:', the server's
# refusal after it: the account and name kinds (no retry helps them) come before db-not-ready, which matches those words.
REASONS = (
    ('no-space', '磁碟空間不足。',
     ('no space left on device', 'disk quota exceeded', 'not enough free space', 'insufficient disk space')),
    ('no-user-manager', '這個帳號的使用者服務管理器沒有在執行（沒有開啟 linger）。',
     ('failed to connect to bus', 'xdg_runtime_dir', 'dbus_session_bus_address', 'user scope bus')),
    ('unit-masked', '服務單元被暫時停用（先前的還原可能沒有完成）。', (re.compile(r'unit \S{1,100} is masked'),)),
    ('unit-missing', '找不到這個服務單元。',
     (re.compile(r'unit \S{1,100} (?:not found|could not be found)'), 'no such unit')),
    ('unit-failed', '服務單元啟動失敗（詳情在系統日誌）。', ('job for ', 'control process exited with error code')),
    ('db-auth', '資料庫帳號或密碼和這台的設定不符。',
     ('password authentication failed', 'authentication failed for user', 'no pg_hba.conf entry',
      'peer authentication failed', 'scram authentication')),
    ('db-missing', '資料庫不存在。', (re.compile(r'database "[^"]{0,200}" does not exist'),)),
    ('role-missing', '資料庫帳號不存在。', (re.compile(r'role "[^"]{0,200}" does not exist'),)),
    ('db-not-ready', '資料庫還沒有準備好（還在啟動，或沒有在執行）。',
     ('the database system is starting up', 'the database system is shutting down', 'is not accepting connections',
      'is the server running', 'could not connect to server', 'connection to server on socket',
      'connection to server at', 'pg_isready')),
    ('pull-denied', '映像倉庫拒絕下載（需要登入，或沒有權限）。',
     ('pull access denied', 'authentication required', 'requested access to the resource is denied',
      'unauthorized')),
    ('image-missing', '找不到這個映像。',
     ('image not known', 'no such image', 'manifest unknown', 'name unknown', 'repository does not exist',
      'unable to find image', 'short-name resolution', 'not found: manifest')),
    ('network', '連不上網路（映像倉庫沒有回應）。',
     ('no route to host', 'connection refused', 'i/o timeout', 'tls handshake timeout', 'network is unreachable',
      'temporary failure in name resolution', 'no such host', 'dial tcp', 'context deadline exceeded',
      'timeout awaiting response', 'connection reset by peer', 'unexpected eof')),
    ('no-container', '容器不存在，或沒有在執行。',
     ('no such container', 'no container with name or id', 'container does not exist', 'container state improper',
      'is not running', 'no such object')),
    ('name-in-use', '同名的暫用容器還在，暫時不能再建立。', ('name is already in use', 'is already in use by container')),
    ('permission', '權限不足。',
     ('permission denied', 'operation not permitted', 'eacces', 'access denied', 'interactive authentication required')),
    ('memory', '記憶體不足，命令被中止。', ('out of memory', 'cannot allocate memory', 'oom-kill')),
    ('subid', '這個帳號可用的 subuid／subgid 範圍不夠。',
     ('newuidmap', 'newgidmap', 'no subuid ranges', 'no subgid ranges', 'insufficient uid', 'cannot set up namespace',
      'cannot re-exec process')),
    ('storage-busy', 'Podman 的儲存區正忙著，稍後再試一次。',
     ('resource temporarily unavailable', 'storage.lock', 'timed out waiting for lock', 'database is locked')),
    ('no-program', '容器裡找不到要執行的程式。',
     ('executable file not found', 'command not found', 'no such file or directory: unknown',
      'attempted to invoke a command that was not found')),
    ('runtime', '容器執行環境沒能啟動容器。',
     ('oci runtime', 'runc:', 'crun:', 'container_linux', 'cannot start a container that has stopped',
      'error starting container')),
)
RETRYABLE = frozenset({'network', 'storage-busy', 'db-not-ready', 'name-in-use'})  # worth another try after a pause
BY_EXIT = {126: ('no-program', '容器裡找不到要執行的程式。'), 127: ('no-program', '容器裡找不到要執行的程式。'),
           137: ('memory', '記憶體不足，命令被中止。')}


def classify(stderr, returncode=None):
    """(code, zh-TW sentence) of a failed command (REASONS), or (None, '') when nothing is known. Only the fixed sentence
    is ever to be shown, never `stderr`."""
    text = (stderr or b'')
    text = text.decode('utf-8', 'replace') if isinstance(text, (bytes, bytearray)) else str(text)
    text = text[-STDERR_TAIL:].lower()
    if text.strip():
        for code, sentence, needles in REASONS:
            for needle in needles:
                if (needle.search(text) if hasattr(needle, 'search') else needle in text):
                    return code, sentence
    return BY_EXIT.get(returncode, (None, ''))


SENTENCES = {**{row[0]: row[1] for row in REASONS}, 'timeout': '等待逾時，這台比預期的慢。'}   # code -> the sentence
KNOWN_REASONS = frozenset(SENTENCES)


def reason_code(error):
    """The kind of failure behind a BackupError a podman or systemctl command raised (REASONS, or 'timeout'): the one the
    runner found, else what the error's own stderr says (a CommandError of another runner); None when nothing is known."""
    for code in (getattr(error, 'reason', None), (getattr(error, 'details', None) or {}).get('reason')):
        if code in KNOWN_REASONS:
            return code
    stderr, code = getattr(error, 'stderr', None), getattr(error, 'returncode', None)
    return classify(stderr, code)[0] if (stderr or code is not None) else None


def reason_of(result):
    """The reason code of a command that was run with check=False and failed (None when it did not or nothing is known)."""
    if result is None or result.returncode == 0:
        return None
    return classify(result.stderr, result.returncode)[0]


# ====================================================================== waits and limits that grow with the data (X-PD-05)

SCALE_RATE = 20 * 1024 * 1024        # bytes per second a slow disk on a busy host still manages (export, dump, import)
SCALE_TIMEOUT_CEILING = 24 * 3600    # no command is given longer than a day
SCALE_OUTPUT_CEILING = 1 << 30       # ... or more than 1 GiB of output held in memory


def scaled_timeout(base, nbytes=None, *, rate=SCALE_RATE, ceiling=SCALE_TIMEOUT_CEILING):
    """Seconds a command may take: `base` (what the call always had: the floor), or, when it works through `nbytes` of
    data, `base` plus the time those bytes need at `rate` bytes per second, at most `ceiling`. A wait that is only too
    short for a big app grows with the app (X-PD-05); an unknown size changes nothing."""
    if not isinstance(base, (int, float)) or isinstance(base, bool):
        return base     # no wait at all stays no wait
    if not isinstance(nbytes, (int, float)) or isinstance(nbytes, bool) or nbytes <= 0 or rate <= 0:
        return base
    return int(max(base, min(base + nbytes / rate, ceiling)))


def scaled_limit(base, nbytes=None, *, ratio=1, ceiling=SCALE_OUTPUT_CEILING):
    """Bytes of output a command may print: `base` (the floor) or `ratio` times the data it is about, at most `ceiling`
    (X-PD-04). The ceiling is what keeps a runaway command from filling the engine's memory; real listings stay far below
    it."""
    if not isinstance(nbytes, (int, float)) or isinstance(nbytes, bool) or nbytes <= 0:
        return base
    return int(max(base, min(nbytes * ratio, ceiling)))


# ====================================================================== a long listing, line by line (X-PD-04)

MAX_LINE = 1 << 20           # one line of a stream: a row, a module, a table
MAX_STREAM = 1 << 34         # the whole stream (16 GiB): a runaway command, not a big listing


class LineSink:
    """A writable that `OwnerRunner.run(stdout=...)` copies a command's output into: every complete line goes to
    `on_line(bytes)` (without its newline) as it arrives, so a listing of any length is never held whole (X-PD-04). A
    line longer than `max_line` or a stream longer than `max_total` stops the command (limit-exceeded): those limits
    only keep a runaway out, they are far above what real data needs. `close()` hands over the last line."""

    def __init__(self, on_line, *, max_line=MAX_LINE, max_total=MAX_STREAM, what='命令'):
        self.on_line = on_line
        self.max_line, self.max_total, self.what = int(max_line), int(max_total), what
        self.total = 0
        self.lines = 0
        self._pending = bytearray()

    def write(self, data):
        view = bytes(data)
        self.total += len(view)
        if self.total > self.max_total:
            raise BackupError('limit-exceeded', f'{self.what} 的輸出超過上限，已停止。')
        self._pending += view
        while True:
            end = self._pending.find(b'\n')
            if end < 0:
                break
            line = bytes(self._pending[:end])
            del self._pending[:end + 1]
            self._line(line)
        if len(self._pending) > self.max_line:
            raise BackupError('limit-exceeded', f'{self.what} 的一行輸出超過上限，已停止。')
        return len(view)

    def _line(self, line):
        if len(line) > self.max_line:
            raise BackupError('limit-exceeded', f'{self.what} 的一行輸出超過上限，已停止。')
        self.lines += 1
        self.on_line(line)

    def flush(self):
        return None

    def close(self):
        if self._pending:
            line, self._pending = bytes(self._pending), bytearray()
            self._line(line)


def validate_rel_path(rel):
    if not isinstance(rel, str) or not rel or len(rel) > 1024 or rel.startswith('/'):
        raise BackupError('invalid-request', '檔案路徑不正確。')
    for segment in rel.split('/'):
        if segment in ('.', '..') or not REL_SEGMENT_RE.fullmatch(segment):
            raise BackupError('invalid-request', '檔案路徑不正確。')
    return rel


class OwnerRunner:
    def __init__(self, owner, *, runner=None, user_lookup=None):
        """`runner` injects a fake subprocess executor in tests."""
        if not isinstance(owner, str) or not OWNER_RE.fullmatch(owner) or owner == 'root':
            raise BackupError('invalid-request', '應用擁有者帳號名稱不正確。')
        lookup = user_lookup or pwd.getpwnam
        try:
            account = lookup(owner)
        except KeyError:
            raise BackupError('owner-missing', f'找不到應用擁有者帳號 {owner}。', owner=owner) from None
        if account.pw_uid == 0:
            raise BackupError('invalid-request', '不支援 root 擁有的應用。')
        home = account.pw_dir
        if not isinstance(home, str) or not home.startswith('/') or os.path.normpath(home) != home or '\n' in home:
            raise BackupError('owner-missing', f'帳號 {owner} 的家目錄設定不正確。', owner=owner)
        self.owner = owner
        self.uid = account.pw_uid
        self.gid = account.pw_gid
        self.home = home
        self._runner = runner or default_runner

    @property
    def runtime_dir(self):
        return f'/run/user/{self.uid}'

    def prefix(self):
        return [RUNUSER, '-u', self.owner, '--', ENV, '-i', f'PATH={SAFE_PATH}', f'HOME={self.home}', 'LANG=C.UTF-8',
                f'XDG_RUNTIME_DIR=/run/user/{self.uid}',
                f'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{self.uid}/bus']

    def run(self, argv, *, input=None, stdout=None, timeout=300, check=True, max_output=None, abort=None):
        """Run fixed `argv` as the owner. `input`: bytes or a readable file; `stdout`: None (capture),
        a writable file, or DEVNULL. `max_output` caps captured bytes or, with a file, is its byte
        budget (the child is killed when it is exceeded). `abort`: see default_runner. Returns Result; raises
        CommandError when `check` and exit != 0."""
        argv = [str(arg) for arg in argv]
        if not argv or any('\0' in arg for arg in argv):
            raise BackupError('internal-error', '內部命令格式不正確。')
        what = describe(argv)
        extra = {} if max_output is None else {'max_output': int(max_output)}
        if abort is not None:
            extra['abort'] = abort
        try:
            result = self._runner(self.prefix() + argv, input=input, stdout=stdout, timeout=timeout,
                                  cwd=self.home, env=dict(ROOT_ENV), **extra)
        except OutputLimitExceeded as exceeded:
            if exceeded.to_file:
                raise BackupError('insufficient-space', f'{what} 的輸出超過可用空間（保留 512 MiB 後的上限），已停止。',
                                  command=what) from None
            raise BackupError('limit-exceeded', f'{what} 的輸出超過上限，已停止。', command=what) from None
        except subprocess.TimeoutExpired:
            raise BackupError('job-failed', f'{what} 執行逾時（{timeout} 秒）；資料量大或這台正忙時會需要更久，請稍後再試一次。',
                              command=what, reason='timeout') from None
        except FileNotFoundError:
            raise BackupError('owner-missing', f'無法以帳號 {self.owner} 執行命令（家目錄或工具不存在）。',
                              owner=self.owner) from None
        except OSError:
            raise BackupError('job-failed', f'無法執行 {what}。', command=what) from None
        if check and result.returncode != 0:
            reason, sentence = classify(result.stderr, result.returncode)
            raise CommandError(f'{what} 執行失敗（結束碼 {result.returncode}）' + (f'：{sentence}' if sentence else '。'),
                               returncode=result.returncode, stderr=result.stderr, command=what, reason=reason)
        return result

    def run_root(self, argv, *, timeout=120, check=True, max_output=1024 * 1024):
        """Run fixed `argv` as root (the engine's own account) in `/`; only for the account's subordinate ids (X-NS-09)."""
        argv = [str(arg) for arg in argv]
        what = describe(argv)
        try:
            result = self._runner(argv, input=None, stdout=None, timeout=timeout, cwd='/', env=dict(ROOT_ENV),
                                  max_output=int(max_output))
        except OutputLimitExceeded:
            raise BackupError('limit-exceeded', f'{what} 的輸出超過上限，已停止。', command=what) from None
        except subprocess.TimeoutExpired:
            raise BackupError('job-failed', f'{what} 執行逾時（{timeout} 秒）。', command=what) from None
        except OSError:
            raise BackupError('job-failed', f'無法執行 {what}。', command=what) from None
        if check and result.returncode != 0:
            raise CommandError(f'{what} 執行失敗（結束碼 {result.returncode}）。', returncode=result.returncode,
                               stderr=result.stderr, command=what)
        return result

    def subid_table(self, kind):
        """[(account, first id, count)] of /etc/subuid (kind 'uid') or /etc/subgid ('gid'); lines that are not three fields
        of a name and two numbers are left out."""
        text = (self.run_root([CAT, SUBID_FILES[kind]]).stdout or b'').decode('utf-8', 'replace')
        rows = []
        for line in text.splitlines():
            name, _, rest = line.partition(':')
            first, _, count = rest.partition(':')
            if name and first.isdigit() and count.isdigit() and int(count) > 0:
                rows.append((name, int(first), int(count)))
        return rows

    def widen_subids(self, needed):
        """Give this account subordinate ids up to `needed` inside its user namespace (X-NS-09): uids and gids (the larger of
        the two when they differ are asked for separately), each in a block of SUBID_BLOCK ids no account has: usermod
        --add-subuids/--add-subgids. Returns {'uid': (first, last) or None, 'gid': ...} of what was added; nothing is
        added for a kind the account already covers. The caller makes Podman pick the new ids up (`podman system migrate`)."""
        added, args = {}, []
        for kind, flag in (('uid', '--add-subuids'), ('gid', '--add-subgids')):
            table = self.subid_table(kind)
            have = sum(count for name, _first, count in table if name == self.owner)
            need = int(needed.get(kind, 0))
            if need <= have:
                added[kind] = None
                continue
            extra = -(-(need - have) // SUBID_BLOCK) * SUBID_BLOCK
            top = max([first + count for _name, first, count in table] + [100000])
            first = -(-top // SUBID_BLOCK) * SUBID_BLOCK
            added[kind] = (first, first + extra - 1)
            args += [flag, f'{first}-{first + extra - 1}']
        if args:
            self.run_root([USERMOD, *args, self.owner], timeout=60)
        return added

    def podman(self, *args, **kwargs):
        return self.run([PODMAN, *args], **kwargs)

    def systemctl(self, *args, **kwargs):
        return self.run([SYSTEMCTL, '--user', *args], **kwargs)

    def relay(self, podman_args, *, stdout, timeout=3600, check=True, max_output=None, abort=None):
        """`podman <args>` whose stdout is an owner-created pipe, copied to `stdout` by the helper."""
        return self.run([PYTHON, '-I', '-c', FILE_HELPER, 'relay', PODMAN, *podman_args], stdout=stdout,
                        timeout=timeout, check=check, max_output=max_output, abort=abort)

    def stream_lines(self, argv, on_line, *, timeout=3600, check=True, max_line=MAX_LINE, max_total=MAX_STREAM,
                     abort=None):
        """Run `argv` as the owner and hand every line of its stdout to `on_line(bytes)` as it arrives (LineSink): a long
        listing is never held whole in memory (X-PD-04). Returns the Result (its stdout is None)."""
        sink = LineSink(on_line, max_line=max_line, max_total=max_total, what=describe([str(arg) for arg in argv]))
        result = self.run(argv, stdout=sink, timeout=timeout, check=check, abort=abort)
        sink.close()
        return result

    # ---------------------------------------------------------------- the user manager (X-AD-01)
    def user_manager_ready(self):
        """True while the owner's user manager runs (its D-Bus socket is there: what every `systemctl --user` and every
        Podman unit needs; the adapter's `runtime_ready` asks the same)."""
        return os.path.exists(f'{self.runtime_dir}/bus')

    def ensure_user_manager(self, *, log=None, wait=30.0, root_run=None, trusted=None, sleep=time.sleep,
                            clock=time.monotonic):
        """Make the owner's user manager run, when it does not (X-AD-01): `loginctl enable-linger <owner>` as root, then wait
        up to `wait` seconds for the manager's socket. Returns True when this call had to start it, False when it ran (or
        when this runner cannot act as root: only the real runner does; one made with another executor never touches the
        device). Raises BackupError (job-failed) with the reason when it did not come up: only that app stops. The setting
        stays: it is what keeps the account's apps running without a login."""
        if self.user_manager_ready():
            return False
        root_run = root_run if root_run is not None else (default_runner if self._runner is default_runner else None)
        if root_run is None:
            return False
        say = log or (lambda _text: None)
        if not (trusted or root_only)(LOGINCTL):
            raise BackupError('job-failed', f'帳號 {self.owner} 的使用者服務管理器沒有在執行，這台也找不到可以信任的 loginctl，'
                                            f'無法自動開啟；請在這台設備執行 loginctl enable-linger {self.owner} 後再試一次。',
                              owner=self.owner, reason='no-user-manager')
        say(f'帳號 {self.owner} 的使用者服務管理器沒有在執行，自動開啟它（loginctl enable-linger）；'
            '這個設定會保留，讓這個帳號的應用在沒有人登入時也能執行。')
        try:
            result = root_run([LOGINCTL, 'enable-linger', self.owner], timeout=60, cwd='/', env=dict(ROOT_ENV),
                              max_output=64 * 1024)
        except subprocess.TimeoutExpired:
            result = Result(124, None, b'')
        except OSError:
            result = Result(127, None, b'')
        if result.returncode != 0:
            _code, sentence = classify(result.stderr, result.returncode)
            raise BackupError('job-failed', f'帳號 {self.owner} 的使用者服務管理器沒有在執行，自動開啟失敗'
                                            f'（loginctl 結束碼 {result.returncode}）' + (f'：{sentence}' if sentence
                                                                                          else '。')
                                            + f'請在這台設備執行 loginctl enable-linger {self.owner} 後再試一次。',
                              owner=self.owner, reason='no-user-manager')
        deadline = clock() + max(0.0, float(wait))
        while not self.user_manager_ready():
            if clock() >= deadline:
                raise BackupError('job-failed', f'已為帳號 {self.owner} 開啟 linger，但它的使用者服務管理器在 {int(wait)} 秒內'
                                                '沒有起來；請稍後再試一次，仍然不行時請把作業紀錄交給工程人員。',
                                  owner=self.owner, reason='no-user-manager')
            sleep(0.5)
        return True

    def _helper(self, args, **kwargs):
        result = self.run([PYTHON, '-I', '-c', FILE_HELPER, *args], check=False, **kwargs)
        if result.returncode:
            code = HELPER_ERRORS.get(result.returncode, 'io-error')
            rel = args[1] if len(args) > 1 else ''
            if code == 'not-found':
                raise BackupError('not-found', f'找不到檔案 ~/{rel}。', path=rel)
            if code == 'not-regular':
                raise BackupError('permission-denied', f'~/{rel} 不是一般檔案，或路徑中含有符號連結。', path=rel)
            if code == 'too-large':
                raise BackupError('limit-exceeded', f'~/{rel} 超過大小上限。', path=rel)
            raise BackupError('job-failed', f'無法以擁有者身分存取 ~/{rel}。', path=rel)
        return result

    def read_file(self, rel_path, max_bytes=MAX_FILE_BYTES):
        validate_rel_path(rel_path)
        return self._helper(['read', rel_path, str(int(max_bytes))], timeout=120,
                            max_output=int(max_bytes) + 64 * 1024).stdout or b''

    def write_file(self, rel_path, data, mode):
        """`data`: bytes or a readable binary file; `mode`: int or octal string, subset of 0644."""
        validate_rel_path(rel_path)
        mode = int(mode, 8) if isinstance(mode, str) else int(mode)
        if mode & ~0o644:
            raise BackupError('invalid-request', '檔案權限不可超過 0644。')
        self._helper(['write', rel_path, format(mode, '04o'), str(MAX_FILE_BYTES)], input=data, timeout=120)

    def remove_file(self, rel_path):
        """Remove a regular file or symlink; returns True when something was removed."""
        validate_rel_path(rel_path)
        return (self._helper(['remove', rel_path], timeout=60).stdout or b'').strip() == b'removed'

    def stat_files(self, rel_paths):
        """{rel: {'type': 'file'|'dir'|'link'|'other'|'missing'|'blocked', 'size', 'mode'}}."""
        rel_paths = [validate_rel_path(rel) for rel in rel_paths]
        if not rel_paths:
            return {}
        out = self._helper(['stat', *rel_paths], timeout=60, max_output=1024 * 1024).stdout or b'[]'
        try:
            rows = json.loads(out.decode('utf-8'))
        except ValueError:
            raise BackupError('job-failed', '無法讀取擁有者檔案狀態。') from None
        return {row['path']: row for row in rows if isinstance(row, dict) and row.get('path') in rel_paths}

    # ---------------------------------------------------------------- host directories (DIR_HELPER)
    def _dir_argv(self, op, *args):
        return [PODMAN, 'unshare', PYTHON, '-I', '-c', DIR_HELPER, op, *args]

    @staticmethod
    def _check_token(token):
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise BackupError('internal-error', '內部作業代號格式不正確。')
        return token

    def _dir_failure(self, result, rel, what):
        """BackupError for a failed DIR_HELPER call (the relay passes the helper's exit status through podman)."""
        code = DIR_HELPER_ERRORS.get(result.returncode)
        detail = (result.stderr or b'').decode('utf-8', 'replace').strip().splitlines()
        detail = _printable(detail[-1][:200]) if detail else ''
        if code == 'not-found':
            return BackupError('not-found', f'找不到主機資料夾 ~/{rel}（或它的上層資料夾）。', path=rel)
        if code == 'not-dir':
            return BackupError('permission-denied', f'~/{rel} 不是資料夾，或路徑中含有符號連結；不會跟隨符號連結。', path=rel)
        if code == 'exists':
            return BackupError('job-failed', f'~/{rel} 旁已有同名的資料夾（{detail.split(": ", 1)[-1]}），'
                                             '可能是先前中斷的還原留下的；請先確認後再試。', path=rel)
        if code == 'not-empty':
            return BackupError('incompatible', f'~/{rel} 已存在且不是空的資料夾，為避免覆寫既有資料而停止。', path=rel)
        if code == 'mount':
            return BackupError('incompatible', f'~/{rel} 是掛載點或其中有掛載點；為避免移動或刪除其他掛載的內容，'
                                               f'無法{what}這個主機資料夾。', path=rel)
        if code == 'limit':
            return BackupError('limit-exceeded', f'~/{rel} 的項目超過 2,000,000 個，無法{what}。', path=rel)
        if code == 'changed':
            return BackupError('job-failed', f'~/{rel} 中的檔案在{what}時被修改（{detail.split(": ", 1)[-1]}）；'
                                             '請確認沒有其他程式在寫入。', path=rel)
        return CommandError(f'無法以擁有者身分{what}主機資料夾 ~/{rel}（結束碼 {result.returncode}）。',
                            returncode=result.returncode, stderr=result.stderr, command=f'owner-dir {what}')

    @staticmethod
    def _dir_answer(result, rel, what, check):
        """The JSON a DIR_HELPER call printed, once `check(value)` accepts its shape. The helper runs in the owner's
        namespace, so the answer is untrusted: undecodable or deeply nested JSON and any other shape are a
        BackupError, never a TypeError that would skip a rollback (review M1)."""
        try:
            value = json.loads((result.stdout or b'').decode('utf-8'))
            ok = check(value)
        except (ValueError, RecursionError, TypeError, KeyError, AttributeError):
            ok = False
        if not ok:
            raise BackupError('job-failed', f'主機資料夾 ~/{rel} 的{what}結果格式不正確，已停止。', path=rel)
        return value

    def dir_pack(self, rel_path, *, stdout, timeout=3 * 3600, max_output=None, abort=None):
        """GNU tar of ~/<rel_path>, read as the owner inside his user namespace, through the owner-side relay."""
        validate_rel_path(rel_path)
        result = self.run([PYTHON, '-I', '-c', FILE_HELPER, 'relay', *self._dir_argv('pack', rel_path)],
                          stdout=stdout, timeout=timeout, check=False, max_output=max_output, abort=abort)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '讀取')

    def volume_pack(self, mountpoint, *, stdout, timeout=3 * 3600, max_output=None, abort=None):
        """PAX volume tar, without a root entry, read only inside the owner's user namespace. The caller must
        obtain mountpoint from podman inspect and validate this untrusted stream with nested.check_volume."""
        if (not isinstance(mountpoint, str) or not mountpoint.startswith('/') or mountpoint.startswith('//')
                or mountpoint == '/' or os.path.normpath(mountpoint) != mountpoint
                or len(mountpoint) > 4096 or any(ch in mountpoint for ch in '\0\n')):
            raise BackupError('job-failed', '資料卷的掛載位置格式不正確。')
        result = self.run([PYTHON, '-I', '-c', FILE_HELPER, 'relay', *self._dir_argv('packvol', mountpoint)],
                          stdout=stdout, timeout=timeout, check=False, max_output=max_output, abort=abort)
        if result.returncode:
            code = DIR_HELPER_ERRORS.get(result.returncode)
            if code == 'not-found':
                raise BackupError('not-found', '找不到資料卷的內容。')
            if code == 'limit':
                raise BackupError('limit-exceeded', '資料卷的項目超過 4,000,000 個，無法匯出。')
            if code == 'mount':
                raise BackupError('incompatible', '資料卷中有其他掛載點，無法完整匯出，已停止。')
            raise CommandError(f'無法以擁有者身分匯出資料卷（結束碼 {result.returncode}）。',
                               returncode=result.returncode, stderr=result.stderr, command='owner-dir packvol')

    @staticmethod
    def _digest_args(root, nosetid, exclude):
        flags = ','.join(name for name, on in (('root', root), ('nosetid', nosetid)) if on) or '-'
        patterns = list(exclude or ())
        if not DIGEST_FLAGS_RE.fullmatch(flags) or len(patterns) > 64 or not all(
                isinstance(p, str) and PATTERN_RE.fullmatch(p) for p in patterns):
            raise BackupError('internal-error', '內部命令格式不正確。')
        return [flags, *patterns]

    def dir_digest(self, rel_path, *, stdout, root=True, nosetid=False, exclude=(), timeout=3 * 3600, max_output=None):
        """files-digest lines of ~/<rel_path> (read as the owner inside his namespace) into `stdout`, a file; the
        output is untrusted and parsed by woowbackup.digests."""
        validate_rel_path(rel_path)
        argv = self._dir_argv('digest', rel_path, *self._digest_args(root, nosetid, exclude))
        result = self.run([PYTHON, '-I', '-c', FILE_HELPER, 'relay', *argv], stdout=stdout, timeout=timeout,
                          check=False, max_output=max_output)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '計算摘要')

    def volume_digest(self, mountpoint, *, stdout, nosetid=True, exclude=(), timeout=3 * 3600, max_output=None):
        """files-digest lines of a volume's mount point (as podman reported it); the top directory itself is not
        listed: `podman volume import` creates it anew (0755, owner 0), it never comes from the archive."""
        if (not isinstance(mountpoint, str) or not mountpoint.startswith('/') or os.path.normpath(mountpoint) != mountpoint
                or len(mountpoint) > 4096 or any(ch in mountpoint for ch in '\0\n')):
            raise BackupError('job-failed', '資料卷的掛載位置格式不正確。')
        argv = self._dir_argv('digestvol', mountpoint, *self._digest_args(False, nosetid, exclude))
        result = self.run([PYTHON, '-I', '-c', FILE_HELPER, 'relay', *argv], stdout=stdout, timeout=timeout,
                          check=False, max_output=max_output)
        if result.returncode:
            if DIR_HELPER_ERRORS.get(result.returncode) == 'not-found':
                raise BackupError('not-found', '找不到資料卷的內容。')
            raise CommandError(f'無法以擁有者身分計算資料卷內容的摘要（結束碼 {result.returncode}）。',
                               returncode=result.returncode, stderr=result.stderr, command='owner-dir digestvol')

    def dir_measure(self, rel_path):
        """{'bytes', 'members', 'acls', 'mount_root', 'mounts', 'more_mounts'} of ~/<rel_path>: apparent bytes of the
        regular files, entries, entries with POSIX ACLs (not kept), and mount points at or below it."""
        validate_rel_path(rel_path)
        result = self.run(self._dir_argv('measure', rel_path), timeout=1800, check=False, max_output=SMALL_JSON)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '讀取')
        data = self._dir_answer(result, rel_path, '大小估算', lambda d: isinstance(d, dict) and _mounts_ok(d) and all(
            _count(d[key]) for key in ('bytes', 'members', 'acls')))
        return {key: data[key] for key in ('bytes', 'members', 'acls', 'mount_root', 'mounts', 'more_mounts')}

    def dir_mounts(self, rel_path):
        """{'mount_root', 'mounts', 'more_mounts'}: whether ~/<rel_path> is a mount point, and mount points below it."""
        validate_rel_path(rel_path)
        result = self.run(self._dir_argv('mounts', rel_path), timeout=1800, check=False, max_output=SMALL_JSON)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '讀取')
        data = self._dir_answer(result, rel_path, '掛載檢查', lambda d: isinstance(d, dict) and _mounts_ok(d))
        return {key: data[key] for key in ('mount_root', 'mounts', 'more_mounts')}

    def dir_unpack(self, rel_path, token, *, input, timeout=3 * 3600):
        """Extract a (canonical) tar from `input` into ~/<rel_path>.woowbk-new-<token>, creating missing parents as
        the owner; returns the parent directories it created (relative paths)."""
        validate_rel_path(rel_path)
        result = self.run(self._dir_argv('unpack', rel_path, self._check_token(token)), input=input, timeout=timeout,
                          check=False, max_output=SMALL_JSON)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '寫入')
        parents = {'/'.join(rel_path.split('/')[:i]) for i in range(1, rel_path.count('/') + 1)}
        data = self._dir_answer(result, rel_path, '寫入', lambda d: isinstance(d, dict) and isinstance(
            d['created'], list) and len(set(d['created'])) == len(d['created']) and all(
                isinstance(item, str) and item in parents for item in d['created']))
        return list(data['created'])

    def dir_swap(self, rel_path, token, *, fresh=False):
        """Move ~/<rel_path> aside (`.woowbk-old-<token>`; fresh: remove it when empty) and the new sibling in."""
        validate_rel_path(rel_path)
        result = self.run(self._dir_argv('swap', rel_path, self._check_token(token), 'fresh' if fresh else 'inplace'),
                          timeout=SHORT_TIMEOUT, check=False, max_output=SMALL_JSON)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '替換')
        data = self._dir_answer(result, rel_path, '替換', lambda d: isinstance(d, dict) and set(d) == {
            'replaced', 'removed_empty'} and all(type(value) is bool for value in d.values()))
        return {'replaced': data['replaced'], 'removed_empty': data['removed_empty']}

    def dir_revert(self, rel_path, token, rollback_token):
        """Rollback without a copy: ~/<rel_path> (the failed restore's data) moves to `.woowbk-old-<rollback_token>`,
        and `.woowbk-old-<token>` (what the directory held before the restore) moves back; {'replaced'}."""
        validate_rel_path(rel_path)
        result = self.run(self._dir_argv('revert', rel_path, self._check_token(token),
                                         self._check_token(rollback_token)),
                          timeout=SHORT_TIMEOUT, check=False, max_output=SMALL_JSON)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '移回')
        data = self._dir_answer(result, rel_path, '移回', lambda d: isinstance(d, dict) and set(d) == {'replaced'}
                                and type(d['replaced']) is bool)
        return {'replaced': data['replaced']}

    def dir_drop(self, rel_path, which, token='-'):
        """Remove `<rel>.woowbk-new|old|del-<token>`, or ~/<rel_path> itself ('target'); True if removed. An old copy
        is renamed to `del` first, so an interrupted deletion leaves a name the recovery deletes."""
        validate_rel_path(rel_path)
        if which not in ('new', 'old', 'del', 'target'):
            raise BackupError('internal-error', '內部命令格式不正確。')
        if which != 'target':
            self._check_token(token)
        result = self.run(self._dir_argv('drop', rel_path, which, token if which != 'target' else '-'),
                          timeout=3600, check=False, max_output=SMALL_JSON)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '刪除')
        return (result.stdout or b'').strip() == b'removed'

    def dir_back(self, rel_path, token):
        """Move `<rel>.woowbk-old-<token>` back to ~/<rel_path>, which must be missing."""
        validate_rel_path(rel_path)
        result = self.run(self._dir_argv('back', rel_path, self._check_token(token)), timeout=SHORT_TIMEOUT,
                          check=False, max_output=SMALL_JSON)
        if result.returncode:
            raise self._dir_failure(result, rel_path, '移回')

    def dir_states(self, rel_paths, tokens=()):
        """{rel: {'type': 'dir'|'missing'|'link'|'other'|'blocked', 'empty': bool|None, 'mount': bool,
        'dev': int|None, 'free': int|None, 'siblings': [{'kind': 'new'|'old'|'del', 'token', 'type'}], 'more': int}}
        of host directories, read inside the namespace. The siblings of `tokens` are always listed, others up to 50."""
        rel_paths = [validate_rel_path(rel) for rel in rel_paths]
        if not rel_paths:
            return {}
        tokens = [self._check_token(token) for token in tokens]
        result = self.run(self._dir_argv('state', ','.join(tokens) or '-', *rel_paths), timeout=SHORT_TIMEOUT,
                          check=False, max_output=SMALL_JSON)
        if result.returncode:
            raise self._dir_failure(result, rel_paths[0], '讀取')
        rows = self._dir_answer(result, rel_paths[0], '狀態讀取', lambda d: isinstance(d, list) and sorted(
            row['path'] for row in d) == sorted(rel_paths) and all(_state_ok(row) for row in d))
        return {row['path']: row for row in rows}


def _printable(text):
    """Owner-controlled text (helper stderr, paths) for a message: no control characters."""
    return ''.join(ch if ch.isprintable() else '?' for ch in text)


def _count(value):
    return type(value) is int and value >= 0


def _mounts_ok(data):
    mounts = data['mounts']
    return (type(data['mount_root']) is bool and _count(data['more_mounts']) and isinstance(mounts, list)
            and len(mounts) <= 16 and all(isinstance(item, str) and 0 < len(item) <= 300 for item in mounts))


STATE_TYPES = ('dir', 'missing', 'link', 'other', 'blocked')
STATE_KEYS = {'path', 'type', 'empty', 'mount', 'dev', 'free', 'siblings', 'more'}


def _state_ok(row):
    """One row of the `state` answer, checked field by field (review M1)."""
    if not isinstance(row, dict) or set(row) != STATE_KEYS or row['type'] not in STATE_TYPES:
        return False
    if not (row['empty'] is None or type(row['empty']) is bool) or type(row['mount']) is not bool \
            or not _count(row['more']):
        return False
    if not all(row[key] is None or _count(row[key]) for key in ('dev', 'free')):
        return False
    siblings = row['siblings']
    return isinstance(siblings, list) and len(siblings) <= 64 and all(
        isinstance(item, dict) and set(item) == {'kind', 'token', 'type'} and item['kind'] in ('new', 'old', 'del')
        and isinstance(item['token'], str) and TOKEN_RE.fullmatch(item['token']) and item['type'] in ('dir', 'other')
        for item in siblings)
