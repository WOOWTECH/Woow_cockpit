# VPN safety candidate validation, 2026-12-05

The complete helper candidate descends from native PAX PR #28 and contains
the scoped encrypted-safety source snapshot, root metadata and locked handover
changes through a5ec3c8e9bd02b34e69a3e29d1c9e97d4b3ea2b7. This follow-up only
removes machine-specific age-tool paths from tests. Production tool lookup,
scope restrictions and encryption requirements stay unchanged.

The first full backup regression executed 3,836 tests in 544 seconds, with
12 failures, 47 errors and 41 skips. Its sparse checkout, incomplete branch
history, missing Node PATH and an 8 GiB RAM scratch filesystem were unsuitable
for some existing tests. After restoring the full checkout and all public
branch histories and reusing Node 22.23.1, 243 affected tests ran with only the
three physical-capacity/child-tool cases still failing and two real-fixture
skips. Those three then passed on the physical filesystem with more than 25 GB
available, preserving their 12 GiB guard and binding actual pre-existing age
tools in the spawned test interpreters. No assertions, storage guards or
production tool lookup were relaxed. Initial failed logs remain in the private
task evidence; this is a composite regression result, not a new all-green full
suite. Real external backup fixtures remain separate acceptance requirements.

Actual age/keygen were used; app containers, PostgreSQL clusters and VPN
services were not started. This validation does not establish installed-helper
deployment, external writer fencing, crash recovery, Headplane acceptance,
PaaS roundtrip or second-host restoration. Keep the upstream PR as a draft and
keep PaaS's unsupported-helper guard until installed-package/live acceptance.

Clean GitHub CI then executed 4,086 repository tests (15 optional real-fixture skips) and found three more age calls in test_vpn_safety_scope still bound to the old host. This follow-up uses the same portable real-tool lookup there; the complete safety-scope module is rechecked before publication. Production helper bytes remain unchanged from a5ec.
