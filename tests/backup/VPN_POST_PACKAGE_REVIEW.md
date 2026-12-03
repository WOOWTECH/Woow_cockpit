# VPN safety follow-up offline evidence

Base helper 029de81 and VPN 75c1cf943. Separate development worktrees; no
installed helper, runtime, services or real credentials were used.

Helper strict VPN capture keeps the staged copy until after safety packaging,
then re-reads secrets, config bytes, volume digest listings and volume-root
uid/gid/mode from the stopped target, comparing against the packaged entries
and manifest. Scratch copies of re-read secrets are private and cleaned.
Changes or missing root entries refuse before adapter.restore. The native
job reporter gets a non-secret failure receipt (source, job, phase, optional
registered safety ID); it is best-effort, not a crash-durable journal. Existing
safety archives are not pruned in strict mode. Strict errors no longer advise
skipping safety.

The original native producer omits the root directory from volume archives,
so the added root comparison fails closed for its current output. An attempted
global producer change was withdrawn after independent review: Podman import
does not necessarily restore root mtime/xattrs and native _apply_volume_root
only applies uid/gid/mode. A safe implementation must add a versioned canonical
root metadata format, preserve supported nanosecond mtime and user xattrs,
apply metadata within the owner namespace after import, validate ID mappings
and error handling, and compare this metadata after authenticated extraction.
Do not interpret the scoped code as a complete provider.

Both VPN in-place callers retain the existing refusal before transport and
explicitly request require_encrypted_safety on their eventual restore call.
They remain unusable until a reviewed provider binds archive, stopped state,
source and request, consumes that binding once under the native job lock, and
holds an effective writer fence through mutation. The engine lock alone does
not fence external writers. No cross-process enqueue is a fence handover.

The reviewer independently audited the base and uncommitted changes. Findings:
root mtime/xattrs do not round-trip; files-digest lacks mtime/xattrs; post
package comparison is not a complete independently reconstructed archive/state
fingerprint; engine lock is not an external writer fence; failure receipt is
best effort and SIGKILL/recovery reconciliation is missing. The provider guard
must stay.

Offline tests: helper fixtures exercise comparison success and synthetic
secret/config/root/volume drift, missing root, no-restore failure and receipt;
prior locked job fixture uses real existing age and synthetic handler, not the
VPN provider. Native archive real age round-trip is separate. VPN tests verify
both guards and strict request fields. Full latest command results belong in
the change report; no runtime acceptance has been performed.
