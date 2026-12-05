# VPN safety scope offline evidence

This is a development worktree based on native helper 75da7cc, not an installed helper.

The existing pilot profiles define Headscale's three volumes, four secrets and
three config files, and Tailscale's two volumes, one secret and one config file.
These are pilot catalog definitions, not evidence about a production system.

Strict safety capture for a recognized pilot app now checks its manifest
against the exact pilot volume/secret/config scope, exact native archive entry
mapping and one non-excluded stable files-digest per volume. It refuses a
missing or unstable digest. The enclosing native restore job stops before
adapter.restore on this refusal. Only one app is restored per strict job.

Offline verification:
- synthetic scope fixtures cover both source and return names for both apps;
  negatives cover missing, duplicate, swapped, excluded and missing entries;
- a real age encrypted archive round trip uses pinned pre-existing absolute
  tools; the native v2 archive round trip separately tests write/verify/extract;
- a synthetic handler inside the actual native job lock encrypts request,
  source and file-state bindings and checks tampering leaves its fixture
  unchanged. It does not implement or exercise the VPN provider;
- run tests using PYTHONPATH=backup-engine python3 -m unittest
  tests.backup.test_vpn_safety_scope tests.backup.test_flows
  tests.backup.test_ha_cli tests.backup.test_jobs.StartJobTests
  tests.backup.test_jobs.RunJobTests
- run native archive test using PYTHONPATH=.:backup-engine python3
  tests/backup/vpn_real_age_roundtrip.py

Remaining blockers before removing the VPN provider refusal:
1. Native volume digest omits volume root metadata and strips setuid/setgid;
   it does not establish the provider's complete five-tree metadata fingerprint.
2. Native backup reads each secret and config once; it does not compare live
   secret/config state after capture and immediately after verified packaging.
3. The pilot scope check currently checks captured manifests, not an
   independently authenticated stopped-state-to-archive fingerprint after
   packaging. The test handler's binding is only synthetic.
4. Failed pending/staging evidence is cleaned by the native helper. Preserve
   safely without leaving plaintext indefinitely or changing other data.
5. Demonstrate an installed, reviewed helper with real VPN catalog and the
   single locked restore/rollback operation once runtime is explicitly granted.

No secrets or runtime were used. Keep the VPN fail-closed guard.
