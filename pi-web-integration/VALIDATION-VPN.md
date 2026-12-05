# Explicit Pi modes / VPN package validation — 2026-12-05

## Change and scope

The GCP private-HTTPS iframe implementation is parameterized for other hosts. Pi and PWA deployment entry points require exactly one explicitly selected mode. The public parallel-ingress entry point requires an explicit cloudflare choice and rejects installation on a recorded VPN host. Existing running hosts are not automatically migrated by this source change.

VPN mode prepares the Cockpit package, private Nginx config and a rootless Quadlet template. Starting the proxy, configuring Tailscale Serve/ACLs, and checking all external routes are separate documented operations. An installer success is not a live VPN connectivity verdict.

## Local checks

- `python3 -m unittest tests.test_pi_deployment tests.test_pwa_brand tests.test_runtime_brand tests.test_parallel_ingress tests.test_parallel_lifecycle -v`: 59 passed.
- `node --test pi-web-integration/tests/*.mjs`: 17 passed, including the unchanged public gateway authentication tests and new VPN package behavior.
- `python3 scripts/check_source.py`: passed.
- Bash syntax for both installers, Node syntax for the VPN package, and `git diff --check`: passed.
- Headless Chromium, generated package with its actual CSP, mocked HTTPS Cockpit and VPN origins: WOOW and Apporo at 1365, 360 and 320px. Successful iframe, failed connection, retry, connection instructions, custom Tailnet text, and no horizontal page overflow passed. No page JavaScript errors. Browser and fixture processes were closed.

The browser check uses fixture Pi content, not real cloud/VPN credentials or an actual model conversation. Test screenshots and logs are task-local under `.local/pi-vpn-validation/` and are not production data.

## Cases covered

- Missing, invalid, repeated or mixed deployment modes and legacy positional invocations reject without output writes.
- HTTPS origin validation rejects paths, credentials, wildcard/injection strings and identical Cockpit/VPN origins.
- Cloudflare bundle includes only same-origin embedding and the authenticated loopback public gateway; no new legacy LAN/VPN gateways.
- VPN bundle has no public gateway service, includes the theme dependency, parameterizes origins, and preserves both supported brands.
- VPN PWA has no Pi upstream or iframe/RSC Pi routing. `/pi-web/` is explicitly refused. PWA mode/hash drift and an offline-only render are not accepted as an installed receipt.
- Recorded mode conflicts and active legacy/public gateways reject VPN installation.
- Public restart failure restores fixture files and preserves a backup; VPN file installation does not invoke service mutation.
- VPN reachability uses `credentials: omit`; failed requests expose retry and pagehide aborts stale work.

## Deployment checks still required per host

Run the README's live acceptance steps after deploying: real Cockpit and Pi login, TLS, private DNS, Tailnet ACLs, Funnel disabled for the Pi entrance, all Cloudflare routes, WebSocket/SSE, direct vs embedded access, denied device, and VPN-disconnected behavior. The generated private Nginx/Quadlet and Tailscale configuration were not newly installed on GCP or OpenClaw during this repository update. Existing GCP browser verification motivated this implementation but does not replace testing the new generic deployment on each target.
