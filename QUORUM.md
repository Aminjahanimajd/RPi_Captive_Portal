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
