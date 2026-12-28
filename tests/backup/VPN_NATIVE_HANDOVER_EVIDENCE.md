# VPN native handover offline evidence

Base: 5b778c4. No source service, container, volume, or runtime was operated.
The VPN product guard remains in place; this change is not permission to run a restore.

The native restore job holds its existing exclusive job lock while it snapshots the
selected source archive privately and compares its SHA-256 with the registered backup metadata before stopping writers, checks the known writer scope and initial unit
states, stops the units, packages and verifies the age-encrypted safety archive,
rechecks stopped state and source/safety digests, and consumes a request-bound
handover immediately before restore. The receipt binds the job, request, source
and safety archive digests, and authenticated safety manifest using an ephemeral
HMAC key. Replay or a mismatched receipt is rejected. Preparation failure resumes
only units actually stopped. Deployments with a known unit not initially active,
a changed writer scope, or a stopped-unit mismatch fail closed.

Offline verification:

    PYTHONPATH=backup-engine python3 -m unittest tests.backup.test_vpn_locked_native_age tests.backup.test_vpn_provider_real_adapter tests.backup.test_vpn_safety_scope tests.backup.test_flows

274 tests passed. The small isolated provider fixture uses real age, the actual
QuadletPostgresAdapter and native archive/provider code with local synthetic data;
its systemd and Podman transports are substitutes and it does not establish a
real service fence or exercise a live mount namespace. Other flow tests use test
adapters. The source snapshot needs additional private disk space equal to the
source archive plus the configured reserve, in addition to safety staging and
ciphertext; a runtime operation requires a fresh capacity check and retained
rollback budget.

Remaining boundary: the helper lock serializes helper jobs, not independent host
writers or service restarts. Real operator-controlled fencing and verification of
all inventoried writers/mounts for the entire restore, restoration of original
service state, actual installed helper/version integration, and isolated recovery
acceptance still require an exclusive authorized runtime slot. Do not remove the
product guard based on these fixtures. A partially stopped original deployment is
refused rather than automatically brought to a different state.
