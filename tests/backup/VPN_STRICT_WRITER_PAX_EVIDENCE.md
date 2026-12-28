# VPN strict safety follow-up: offline scope

Base f0658f96e809df10b74068b0e24020943d09228e; development helper worktree
only. No installed helper or source runtime was operated.

For the four explicit pilot app IDs, strict preflight requires the exact
catalog unit and writer set: Headscale, headplane, entrance and MCP (four);
Tailscale and payload (two). The native adapter already stops only units it
observed active and resumes its stopped units on pre-mutation failure. During
post-package checking, service state and other containers' writable volume
mounts are checked before and after capture, with matching Id and loaded state;
missing or unknown status fails. These probes are not an exclusive
fence against a new external writer or a privileged host process.

For each app's three or two volumes, the VPN safety comparison performs a
second VPN-specific PAX export into an in-process hash sink, with the prior
archive entry size as a budget. It compares the size and SHA-256 of the tar
entry authenticated by the encrypted archive. The same producer is required:
any nondeterminism fails closed. The format covers children and roots,
contents, links, mode, numeric owner, nanosecond mtime and user.* xattrs.
ACL, SELinux, non-user xattrs, atime and ctime are outside that contract.
Secrets and config bytes are independently re-read and compared; values and
secret-derived hashes are not emitted in the result or logs. Pilot catalog
declares four Headscale secrets and one Tailscale secret.

Strict restore request deduplication compares saved and incoming parameters,
refusing changes to source, app or strict flags under the same request ID.
It does not bind raw key content, authenticated archive hash, stopped-state
fingerprint or prove non-replay beyond the job system's retention window.

Tests exercise real GNU tar metadata change detection, owner relay without
Podman (UnshareLocalRunner), writer scope and stopped/foreign-writer negatives,
request rebinding, native job with pinned real age and mocked app/scope
comparison. The real VPN provider + actual adapter/Podman has not been
integrated or tested: there is no authorized runtime slot and the helper is not
installed. Guard remains. A safe completion needs a reviewed available helper
version, verified ownership/mount fence that survives until mutation, native
single-job provider handover and a real age test using the actual provider and
adapter; these cannot be inferred from simulated adapter tests.

Reviewer identified unknown systemd unit responses being defaulted to inactive;
the VPN path now requires exact loaded Id and SubState. Reviewer also identified
an earlier extra-pipe backpressure risk. The current hash
sink runs inside the existing supervised runner without the extra pipe or
consumer thread. Review also cautioned deterministic PAX byte comparison may
produce safe false refusals and that engine lock does not fence outsiders.
