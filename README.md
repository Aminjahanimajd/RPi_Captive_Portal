# WiFi Captive Portal with Federated Filesystem Security

[Physical LUKS2 recovery study](evidence/README.md) · [Lab setup and automatic read failover](QUORUM.md) · [80 recovery trials](evidence/recovery.csv)

In the separate hardware experiment, any two of three Shamir shares unlocked the test image in 15/15 two-holder trials. The 3-of-3 XOR baseline opened in 0/15. The original Docker demonstration still uses a simulated storage marker.

> **Integrated project** — Web Programming (WP1) + System Security (SEC-PRJ-2_23)  
> Platform: Raspberry Pi · Docker · Python/Flask · SQLite

## When should a connected device be allowed to read a file?

I built a Flask and SQLite portal to register devices, manage user access and record file operations. A separate two-node Docker demo models how storage availability depends on peer participation. The portal checks account, device and storage state before serving a file.

[Access-control tests](tests/test_access.py) | [HTTP routes](backend/app.py) | [Federation model](backend/federation.py)

### Repeat the six policy checks

From the repository root in an isolated Python 3.11+ environment, run:

```sh
python -m pip install -r backend/requirements.txt
python -B -m unittest discover -s tests -v
```

| Scenario | Expected observation |
| --- | --- |
| Guest or logged-out session | Both file endpoints redirect to sign-in |
| Active account, authorized device and mounted store | Listing and download return 200 and each adds an audit record |
| Store unavailable | Both return 503 with no successful file event |
| Admin revokes and restores a device | Both change from 403 to 200 after restoration |
| Ordinary user attempts an admin action | Redirect and unchanged device authorization |
| Admin deactivates the account | Both file endpoints return 403 |

Each test uses a fresh temporary database and a small sample file. Flask handles requests in process. Mount state is mocked and the federation worker stays offline. The checks cover application behaviour only. They do not measure Wi-Fi isolation, identify the physical client, verify disk encryption or assess production security. Treat the demo as a local teaching environment.

## Overview

This project contains a **WiFi captive portal** intended for a Raspberry Pi hotspot.  
The hotspot and iptables scripts route connected devices to a Flask login/register page.
The Docker demonstration models two-node key-shard exchange and an AES-GCM marker file.
A separate Raspberry Pi script covers LUKS partition creation and mounting; the Docker demo does not mount a LUKS filesystem.

```
Client device
    │
    │ WiFi (wlan0 / hostapd)
    ▼
Raspberry Pi  ─── iptables DNAT ──►  Captive Portal (Flask :5000)
                                              │
                              ┌───────────────┤
                              │               │
                         Register /        Admin
                          Login             Panel
                              │
                    Authorised MAC recorded in SQLite
                              │
                  Federation Agent ──► neighbouring nodes
                              │         (shard exchange)
                              ▼
                   Simulated store ready (Docker)
```

---

## Project Structure

```
Captive_Portal/
├── README.md
├── tests/test_access.py       # isolated Flask policy checks
├── docker-compose.yml         # two-node demo (portal + neighbour)
│
├── backend/
│   ├── app.py                 # Flask application (all routes)
│   ├── federation.py          # Federation agent + crypto key lifecycle
│   ├── schema.sql             # SQLite schema
│   ├── requirements.txt
│   ├── Dockerfile
│   ├── templates/
│   │   ├── base.html
│   │   ├── portal.html        # Captive portal (login / register)
│   │   ├── dashboard.html     # Authenticated user view
│   │   └── admin.html         # Administrator panel
│   └── static/
│       ├── css/style.css
│       └── js/app.js
│
└── scripts/
    ├── setup_hotspot.sh       # Configure hostapd + dnsmasq
    ├── setup_iptables.sh      # Captive-portal iptables rules
    └── mount_secure_fs.sh     # LUKS partition lifecycle
```

---

## Features

### Web Programming (WP1)

| Requirement | Implementation |
|---|---|
| Register & login with SQL database | `POST /portal/register`, `POST /portal/login` — SQLite via Flask |
| Backend API | Python / Flask exposing REST endpoints |
| Frontend | HTML5 + Bootstrap 5 + vanilla JS (no build step needed) |
| Administrator interface | `/admin` — manage users, devices, federation nodes |
| User interface | `/dashboard` — device status, connection info, security status |

### System Security (SEC-PRJ-2_23)

| Requirement | Implementation |
|---|---|
| Encrypted storage demonstration | Docker uses an AES-GCM marker; a separate Pi setup script covers a LUKS partition |
| Edge federation — ask neighbours for key | `FederationAgent.bootstrap()` — POST to `/federation/provide-shard` |
| Trusted neighbour communication | `federation_nodes` DB table; only `is_trusted=1` nodes can exchange shards |
| Docker container-based | `Dockerfile` + `docker-compose.yml` (two-node setup) |
| MPU / Raspberry Pi | Tested on Raspberry Pi OS Bookworm; scripts use `cryptsetup`, `hostapd` |
| Key splitting | XOR N-of-N demo. No Shamir threshold implementation. |

---

## Quick Start (Docker Demo)

### Prerequisites

- Docker + Docker Compose installed on your machine

### Run

```bash
cd Captive_Portal
docker compose up --build
```

- **Captive portal** → http://localhost:5000
- **Neighbour node** → http://localhost:5001
- **Admin login**: `admin` / `admin123`

The two nodes will automatically exchange key shards on startup and each
will "mount" its simulated secure partition (AES-GCM encrypted marker file).

---

## Raspberry Pi Deployment

See `instructions.txt` for the complete step-by-step guide.  The short version:

```bash
# 1. Flash Raspberry Pi OS on your SD card and boot.

# 2. Clone / copy the project to the Pi.
scp -r Captive_Portal pi@<pi-ip>:~/

# 3. Set up the WiFi hotspot.
sudo bash scripts/setup_hotspot.sh

# 4. Configure captive-portal iptables rules.
sudo bash scripts/setup_iptables.sh

# 5. Launch the portal containers.
cd Captive_Portal
docker compose up -d

# 6. (First boot) Initialise the LUKS secure partition.
sudo bash scripts/mount_secure_fs.sh create
```

---

## API Reference

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/portal` | — | Captive portal page |
| POST | `/portal/register` | — | Register & authorise device |
| POST | `/portal/login` | — | Login & authorise device |
| GET | `/logout` | session | Logout |
| GET | `/dashboard` | user | User dashboard |
| GET | `/admin` | admin | Admin panel |
| POST | `/admin/users/<id>/toggle` | admin | Activate / deactivate user |
| POST | `/admin/users/<id>/delete` | admin | Delete user |
| POST | `/admin/devices/<mac>/authorize` | admin | Authorise device |
| POST | `/admin/devices/<mac>/revoke` | admin | Revoke device access |
| POST | `/admin/nodes` | admin | Add federation node |
| POST | `/admin/nodes/<id>/trust` | admin | Toggle node trust |
| GET | `/federation/info` | — | Node public key info |
| POST | `/federation/provide-shard` | node | Receive key shard (boot) |
| POST | `/federation/request-shard` | node | Request shard for a neighbour |
| GET | `/api/status` | — | JSON health check |

---

## Security Considerations

- **Passwords** are stored as bcrypt-compatible hashes via Werkzeug.
- **Sessions** use Flask's signed cookie with a randomly generated `SECRET_KEY`.
- **MAC spoofing** is a known limitation of MAC-based captive portals; combine
  with WPA2 credentials for higher assurance.
- **Key shards** are XOR-split (N-of-N); all shares are needed. Shamir threshold sharing is a possible extension only.
- **TLS**: the Flask server should be placed behind an nginx reverse proxy with
  a self-signed or Let's Encrypt certificate for HTTPS.
- **Production** `SECRET_KEY` and `ADMIN_PASSWORD` must be changed via environment
  variables before deployment.

---

## Technologies Used

| Layer | Technology | Reason |
|---|---|---|
| Language | Python 3.11 | Widely available on Pi; rich crypto ecosystem |
| Web framework | Flask 3 | Lightweight, minimal boilerplate |
| Database | SQLite | No separate server process; ideal for embedded |
| Cryptography | `cryptography` library | RSA key pairs, AES-GCM, LUKS-compatible keys |
| Frontend | Bootstrap 5 + Bootstrap Icons | Responsive, no build tooling required |
| Containers | Docker + Compose | Reproducible deployment; multi-node demo |
| Networking | hostapd + dnsmasq + iptables | Standard Raspberry Pi AP stack |
| Filesystem encryption | LUKS (cryptsetup) | Partition setup script for the Pi; not used by the Docker demo |

---

## License

See repository root for license details.  Datasets and dependencies are subject
to their own licenses.

