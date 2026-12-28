## Isolated volume experiment (pending hardware validation)
Use disposable Linux lab data only. Install requirements-lab.txt in a virtual environment and OS cryptsetup, e2fsprogs. Keep the privileged tool and its interpreter root-owned. Do not run Flask as root.
- On a fresh host, run backend/volume_lab.py create --scheme shamir (or xor on a separate fresh setup) as root. The tool exclusively creates /var/lib/portal-quorum-lab and a 128 MiB regular image. No existing target accepted. Keep the root-owned manifest trusted and immutable to the portal user.
- Provisioning temporarily centralizes all shares. Transfer each to its separate holder over host-key-verified SSH, verify copies and remove staging shares before measuring. Never include these in evidence or Git. Grant only traversal of the lab parent to the portal user and read access to disposable test files on the mounted filesystem via ACL. Do not expose the unmounted directory. Stop the portal before close.
- Run backend/volume_lab.py close as root. For open provide a JSON array of consenting holders' records through a private stdin pipe over authenticated SSH. Never use shell arguments for secrets. All supplied records must be consistent. This is operator-assisted recovery. No unattended share server.
- Run backend/app.py unprivileged with PORTAL_VOLUME_LAB=1, unique ADMIN_PASSWORD, separate writable DATABASE path and loopback SSH tunnel. The legacy peer endpoints are disabled. Verify locked access, authorized access after recovery, revocation and relocking. This experiment excludes the hotspot/firewall scripts.
- Measure all subsets, repeated generations, cold versus warm opens, resource cost and time to serve a verified fixture. Threshold recovery does not ensure service availability if the host or backing image fails. A compromised coordinator during provisioning or recovery is outside the threat model.

See the [physical evidence and limitations](evidence/README.md). Run the unit suite with pytest in an isolated environment after installing requirements-lab.txt. The example uses a 32-byte secret and requires a library version supporting that length.

## Access and standby validation

Registration is the only enrollment operation. Login can update the address of an already owned device but cannot transfer it, recreate a deleted enrollment or reverse revocation. A revoked user may still authenticate. File reads require the active user and an authorized matching device on every request. File responses are marked private and no-store. The directory listing omits symbolic links and limits recursion to 24 levels and 2,000 inspected entries.

The test client supplies a fixture device header. Deploying beyond loopback requires an independently authenticated device identity and a trusted ingress that removes caller-supplied identity headers. This experiment does not establish real hotspot enforcement. Keep fixture storage immutable while serving files.

### Operator-controlled cold standby

1. Stop access to the primary and close its disposable lab volume. The transfer source must remain quiescent.
2. Run `volume_lab.py fingerprint` on A using the root-owned lab interpreter. Record the digest with the protected run metadata. A digest sent alongside an untrusted image is insufficient.
3. Transfer only lab.img and manifest.json over authenticated SSH. Keep both files root-owned under the same fixed lab folder on B with an empty secure_store directory. Do not copy share files. Use a fresh folder and never overwrite an active deployment.
4. Verify the trusted digest on B. Supply the two authorized holder records as a JSON array on a private stdin pipe to `volume_lab.py restore --expected DIGEST`. The command validates the snapshot before opening a read-only mapper and mounting ext4 read-only without journal replay. No privileged HTTP endpoint or remotely callable share service is introduced.
5. Check filesystem mount options and the known fixture. Run the loopback probe unprivileged from the repository root. Stop the probe, close the volume, and verify the snapshot digest again.

This recovers the encrypted file snapshot only. The primary's mutable portal database, sessions and device revocations are separate. A production failover design would also need synchronized identity state, a freshness policy, fencing and a trusted recovery authority. Never serve a stale authorization database as a substitute for the live one.

### Two-board recovery check

A [fresh pass over the eight holder combinations](evidence/retest-shamir.json) on the primary opened the volume for all four combinations containing at least two shares. The other four stayed locked. The [standby trial](evidence/standby-check.json) copied the closed lab image and its manifest to the second Pi. An incorrect trusted digest was rejected. Using only holder 2 and the operator share, the second Pi opened the snapshot read-only three times. Elapsed times of 8.743, 3.578 and 3.542 seconds include command transport, verification and mounting. They exclude snapshot transfer and HTTP checks. Three attempts on one snapshot do not estimate a service recovery deadline.

The loopback probe read the fixture after registration, received HTTP 403 after revocation and again after login, and regained access after explicit authorization. With the volume closed the read returned 503. The fingerprint remained unchanged. This used a fixture, temporary identity state and a simulated device identity. The primary stayed powered. No Wi-Fi admission, physical outage or automatic failover is claimed.

## Automatic file failover with a central gateway

A single Flask gateway owns the SQLite account, device authorization and audit state. Users contact only this gateway. It checks access before fetching data and again before logging and returning it, so revocation during a slow download can take effect. There are no independent authorization copies to become stale. The gateway remains a single point of failure.

1. Mount two verified snapshots with the read-only restore procedure above. Keep both online, with the same approved files. This is warm standby. It does not collect shares or unlock volumes unattended.
2. Install backend/snapshot_reader.py as a root-owned, non-writable /opt/portal/snapshot_reader.py on each storage Pi. Use dedicated unprivileged SSH accounts with read access to the fixtures. Restrict their authorized keys to the fixed command `python3 -I /opt/portal/snapshot_reader.py` with forwarding and PTY disabled. Pin both SSH host keys independently. Test the aliases with BatchMode enabled from the gateway service account.
3. On the trusted gateway create a private JSON policy outside the served tree, for example `{"hosts":["pi-a","pi-b"],"expires":0,"files":{"reading.txt":"REPLACE_WITH_APPROVED_SHA256"}}`. Replace the digest with the lowercase SHA-256 of the known good fixture and set an approved future Unix expiry in seconds. Use a synchronized gateway clock. Replace the file atomically on updates. Never calculate trust from a responding replica.
4. Set PORTAL_READ_POLICY to its absolute path. Supply unique ADMIN_PASSWORD and SECRET_KEY values and a dedicated DATABASE path. Run backend/app.py on the gateway. Keep the loopback binding and use a trusted front end that strips client-supplied device headers before injecting verified device identity. Direct header input is for isolated testing only.
5. The catalog lists approved flat filenames, not storage health. A download tries the primary, then the standby on unavailability or digest mismatch. A matching file is served only while the same policy remains valid. The audit log identifies primary_read and standby_read. A missing or expired policy or no valid copy returns 503. Files are limited to 2 MiB each and four concurrent reads per gateway process. Each SSH command has a four-second timeout.

This route supports immutable file reads only. It does not replicate mutable files, admit Wi-Fi clients, or keep the gateway available through its own outage. The helper requires a read-only mount of the expected mapper. All encrypted volume operations remain outside the web process.

### Live fallback check

The [HTTP and audit outcomes](evidence/gateway-check.json) were collected using a Flask test client, a laptop gateway and a Pi 4 standby. The primary SSH endpoint was unreachable. An independently provisioned LUKS2 image on the standby held the approved six-byte fixture. Its read-only mount was verified by the storage helper. The gateway used an existing host-key-checked SSH session for the helper and a timed TCP check for the unreachable primary. A separate subprocess test exercised the adapter with a fixture command, including oversized output and nonzero exit. The default OpenSSH deployment was not tested end to end. The client identity was a fixture.

The standby served an authorized download (200), refused the revoked device (403), served it after explicit reauthorization (200), and returned unavailable after the standby volume closed (503). Both successful downloads were logged as standby reads. This tests the fallback and authorization path. It does not time an automatic transition between two running production services.

### Two-board live HTTP switch

Both Pi 4 boards mounted the same closed LUKS2 snapshot read-only. The transfer used a sparse archive in 1 MiB chunks. The archive checksums matched, and the snapshot fingerprints matched before opening and after closing. This was an isolated lab fixture. The original host retained the provisioning shares during the test, so this run does not demonstrate separate custody.

A laptop gateway served actual loopback HTTP requests. The [recorded sequence](evidence/two-board-gateway.json) shows a primary download (200), a standby download after closing the primary volume (200), denied access after revocation (403), a second standby download after reauthorization (200), and service unavailable after closing both volumes (503). Each successful response contained the expected six bytes. Every download response carried no-store. The test used the storage helper over existing host-key-verified SSH sessions through the transport hook and a simulated device header. It did not interrupt the hotspot, shut down either board or measure a failover time guarantee.

To repeat with the default OpenSSH adapter, configure the two approved hosts as described above and mount both disposable volumes. Run `python tests/gateway_probe.py /path/to/fixture-policy.json` from the repository root. The program creates a temporary database and binds to loopback. Close only the specified lab volume at each prompt. The probe verifies the fixture, authorization and audit sequence. It never closes a volume itself in interactive mode.
