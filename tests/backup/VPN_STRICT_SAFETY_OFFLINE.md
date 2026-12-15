# VPN native safety offline implementation

Base: native helper 1bd258b957138378ba1658e7492a1ff8f19bda85.
This is an isolated development worktree, not an installed helper.

The restore-start request accepts require_encrypted_safety for one in-place
app. The same native restore job obtains the device key, captures stopped
writers, writes and verifies an age-encrypted safety archive before any
adapter restore, and refuses insufficient space or packaging failures. The
source backup id is recorded in the safety note; the restore request and
source are recorded by the existing job machinery. Strict mode does not prune
old safety backups, nor accept allow_no_safety.

The tests use fake adapters and fake archive operations; they establish
ordering and failure behavior, not real age encryption or the VPN scope.

Do not remove the VPN provider fail-closed guard yet. Outstanding requirements:
- independently verify complete VPN catalog scope: all five trees and all
  original credentials, and compare a full stopped-state fingerprint with
  the authenticated archive immediately before handover;
- preserve partial evidence on failures (native safety cleanup currently
  removes its own failed staging and pending copy);
- independently exercise real age/archive verification, native job locking,
  request binding, failure paths and rollback with small fixtures;
- install and pin the reviewed helper capability before wiring the VPN pilot,
  with explicit runtime authorization before any service operation.

No runtime, service, original secret or production data was used.
