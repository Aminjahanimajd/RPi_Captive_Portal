# Physical recovery pilot · 28 December 2026

Two Raspberry Pi 4 boards (4 GB, Debian 13 ARM64) and an operator laptop held one share each. The operator collected selected shares over host-key-verified SSH, with the laptop share in memory. Pi A hosted a 128 MiB disposable LUKS2 image and an ext4 filesystem. A loopback Flask server exercised the authenticated file route. No production data was used.

| Available holders | XOR opened | Shamir opened |
|---|---:|---:|
| None | 0/5 | 0/5 |
| One | 0/15 | 0/15 |
| Two | 0/15 | 15/15 |
| Three | 5/5 | 5/5 |

Each of the eight subsets was requested once per block in shuffled order (seed 2812), five blocks per scheme. XOR ran first. One fresh key and image per scheme were reused across its repetitions. For each success the operator read back an exact fixture, closed the volume, and checked that both the mount and mapping were gone. Each denial had to be explicit. Transport errors were not treated as denials.

The first successful open per scheme also ran a loopback HTTP test. Guest redirect, registration, authorized file read, revocation (403), and reauthorization (200) passed. With the image closed the registered client received 503. Each HTTP probe started a fresh local application and database. These checks cover file authorization using a fixture client identifier. Hotspot enforcement, network identity and recovery after total host loss were outside this test.

## Reading the evidence

[recovery.csv](recovery.csv) encodes Pi A, Pi B and laptop as mask bits 1, 2 and 4. For example, 6 withholds A's share while A still runs. Fetch times include operator transport. Request times start immediately before serializing recovery input and end at the SSH command response. They include SSH, privilege handling, process startup, key recovery and, for successes, LUKS open and mount. They exclude fixture verification, HTTP startup and unmount. Median successful request duration was 2.644 s for XOR (5) and 2.665 s for Shamir (20). The groups differ in size and order. The experiment cannot rank algorithm speed.

[rejected.json](rejected.json) records six additional checks of the recovery function on Pi A, with duplicate indices, malformed share lengths and mismatched generations. These were separate input validation checks. No share material is included.

## Reproduction and limits

Follow [the setup](../QUORUM.md). Use Python 3.13, PyCryptodome 4.8.1 and cryptsetup 2.7.5. Run tests/volume_probe.py 200 when mounted with a readable file named reading.txt containing exactly the six bytes sample, and 503 when closed. Run as the unprivileged portal account with assertions enabled. Keep the privileged interpreter outside the app directory. The reusable tests/recovery_matrix.py runner accepts site-specific fetch, open, verification, close, mount check and evidence callbacks. It mirrors the operator workflow without embedding credentials or privileged remote commands.

The result validates the configured threshold under controlled share withholding. A live operator coordinated all holders. A malicious operator, secure erasure on flash, autonomous recovery, cold boot, network partitions and replicated encrypted storage remain outside these claims. The HMAC consistency check requires a trusted manifest and does not authenticate a remote holder.
