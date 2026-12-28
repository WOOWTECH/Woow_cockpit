# VPN pilot root metadata and locked-age offline evidence

Base: helper 2238b6b5f241bad91456e48dcbd39c3dd0ae7032 and VPN
68c9dca896829cbb335136113b3add5b6ae0870c. Development worktrees only.

The four explicitly named VPN pilot app IDs select packvol-vpn; other app IDs
continue to use packvol. VPN tar has a root directory entry first. The existing
strict parser validates the volume and owner mapping; vpn_root_metadata creates
a root-only canonical PAX tar retaining UID, GID, mode, nanosecond mtime and
SCHILY user.* xattrs. VPN restore validates every volume root before its first
mutation, imports the volume, applies that sanitized root-only tar inside the
owner namespace, then repacks and compares root metadata. Missing roots,
unmapped owners, apply errors and readback differences fail. Old VPN archives
without root metadata fail preflight rather than being guessed. ACL, SELinux,
non-user xattrs, atime and ctime are outside this metadata contract.

The offline GNU tar fixture exercises root preservation and root-only apply
with a local directory, including user xattr and nanosecond mtime. It does not
invoke Podman or prove actual owner namespace/ID mappings. A multiple-volume
fixture confirms an old rootless later volume is rejected at preflight.
Negative fixture comparisons reject root mode, mtime and xattr changes.
The reviewer found root-only readback unnecessarily scanned the entire tree;
it now reads only the safely opened root, with a regression fixture.

The native job test runs actual jobs.run_job and flows.run_restore under the
engine lock with actual native archive and pre-existing pinned age binaries;
the app adapter and VPN scope/state comparator are injected fakes. It exercises
success and failure before app mutation, not the real VPN provider, external
writer fence or Podman. Existing guard remains in both VPN in-place callers.

Review observations retained: files-digest excludes child mtime/xattrs;
archive-versus-live full fingerprint is not independently reconstructed;
engine lock is not an external writer fence; request/source/archive fingerprint
one-time binding and durable crash receipt remain unimplemented. A reviewed
native in-job provider must resolve these and be exercised under explicitly
granted runtime before the guard can be lifted. No runtime was started.
