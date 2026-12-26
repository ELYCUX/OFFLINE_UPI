# OfflinePay — Offline Payment Request Relay System

> **Portfolio / Educational Engineering Demonstration**  
> OfflinePay is an independent Python web application demonstrating how encrypted payment requests can propagate across a **simulated Bluetooth mesh network** until an internet-connected bridge relays them to a backend settlement engine.  
> **Transparency Note:** Bluetooth LE transport and demo bank accounts are **simulated in software**. Cryptographic operations (X25519, HKDF-SHA256, AES-256-GCM, Ed25519), replay protection, persistent nonces, database idempotency constraints, concurrency control, and double-entry ledger accounting are **real implementations**. This is not a live UPI integration or real banking system.

---

## 1. Problem Statement

When a payer is inside a basement, subway, disaster zone, or rural dead-zone with no cellular/Wi-Fi access, conventional cloud payment apps cannot submit requests directly. Yet nearby devices often form transient peer-to-peer reachability, and at least one peer may have internet access.

**OfflinePay** solves three hard distributed systems & security problems inherent to offline-to-online payment relays:
1. **Confidentiality & Integrity over Untrusted Relays**: Intermediate devices forward opaque encrypted packets without reading or modifying payment amounts or recipients.
2. **Duplicate Multi-Bridge Delivery**: Gossip propagation can deliver the *same* payment request to multiple internet bridges simultaneously. Without strict idempotency & row locking, the sender could be debited multiple times.
3. **Replay & Nonce Reuse Attacks**: Captured packets replayed later—even inside a valid TTL—must be rejected using persistent nonce tracking separate from idempotency and TTL checks.

Inspired architecturally by [perryvegehan/UPI_Without_Internet](https://github.com/perryvegehan/UPI_Without_Internet), rebuilt independently in Python/FastAPI with upgraded modern cryptography (X25519 + Ed25519), persistent SQL schema + Alembic migrations, double-entry ledger accounting, interactive Cytoscape.js mesh simulation, Security Lab, and multi-threaded concurrency benchmarks.

---

## 2. Architecture Diagram

```mermaid
flowchart LR
    S["Rahul's Device (Offline)"] -->|"1. X25519 + AES-256-GCM + Ed25519"| R1["Relay / Peer Nodes"]
    R1 -->|"2. Gossip + TTL - 1 + Dedup"| B1["Internet Bridge 1"]
    R1 -->|"2. Alternate Route"| B2["Internet Bridge 2"]
    B1 -->|"3. POST Encrypted Packet"| API["FastAPI Backend"]
    B2 -.->|"Duplicate Arrival (Safely Deduplicated)"| API
    API -->|"4. Verify Ed25519 & Decrypt GCM"| SEC["Replay & Nonce Guard"]
    SEC -->|"5. UNIQUE(idempotency_key, nonce)"| DB[("PostgreSQL / SQLite WAL")]
    DB -->|"6. ACID Double-Entry Ledger"| TX["DEBIT + CREDIT"]
    API -.->|"7. Signed Receipt Return Path"| S
```

---

## 3. Technology Stack

- **Backend**: Python 3.11+, FastAPI, SQLAlchemy 2.x, Pydantic v2, Alembic
- **Database**: PostgreSQL 16 (Docker Compose / production) with automatic SQLite WAL compatibility for zero-setup local development
- **Cryptography**: `cryptography` library — **X25519** (ephemeral ECDH), **HKDF-SHA256**, **AES-256-GCM** (authenticated encryption with AAD), **Ed25519** (digital signatures & server receipts)
- **Frontend**: HTML5, CSS3 (custom dark fintech theme), Vanilla JS, Jinja2 templates, **Cytoscape.js** (mesh graph), **Chart.js** (statistics & latency charts)
- **Real-Time**: FastAPI WebSockets (`/ws/live`, `/ws/mesh`, `/ws/experiments`)
- **Testing & Load**: Pytest, HTTPX TestClient, `threading.Barrier` + `ThreadPoolExecutor`, Locust
- **Deployment**: Docker & Docker Compose

---

## 4. Database Schema (10 Normalized Tables)

| Table | Purpose | Key Constraints |
|---|---|---|
| `users` | Fictional demo customers | `UNIQUE(username)`, `UNIQUE(email)` |
| `accounts` | INR balances stored in **integer paise** (`BIGINT`) | `UNIQUE(account_number)`, `CHECK(balance_paise >= 0)` |
| `devices` | Mesh peers & registered public keys (no private keys!) | `UNIQUE(device_code)` |
| `payment_requests` | Encrypted packet envelopes & lifecycle states | `UNIQUE(request_id)`, `UNIQUE(idempotency_key)`, `UNIQUE(nonce)`, `CHECK(amount_paise > 0)` |
| `packets` | Mesh hop metadata, TTL, path JSON | `UNIQUE(packet_id)`, FK to `payment_requests` |
| `transactions` | Settled/failed execution records | `UNIQUE(payment_request_id)`, `UNIQUE(idempotency_key)` |
| `nonces` | Persistent consumed nonce registry | `UNIQUE(nonce)` |
| `ledger_entries` | Immutable double-entry postings (`DEBIT`/`CREDIT`) | `CHECK(entry_type IN ('DEBIT','CREDIT'))`, `CHECK(balance_after_paise >= 0)` |
| `security_events` | Crypto, tamper, replay, nonce, and settlement audit log | Indexed by `(created_at, severity)` |
| `mesh_events` | Gossip forwarding, TTL drop, partition, and bridge events | Indexed by `(created_at, packet_id)` |

---

## 5. Cryptography & Trust Model

1. **Key Provisioning**: Each virtual device gets an **Ed25519** signing keypair and **X25519** encryption keypair. The server holds a static **X25519** keypair (for ephemeral ECDH) and **Ed25519** keypair (for signing receipts).
   - Private keys live strictly inside the backend `KeyVault` (`.local_keys/keystore.json`, gitignored, mode `0600`) simulating hardware enclaves/KMS. They are **never** stored in the database, logged, or returned via any API.
   - Only authenticated **public keys** are stored in the `devices` table and distributed over `/api/health`.
2. **Encryption Flow (`app/crypto/engine.py`)**:
   - Generate a fresh ephemeral X25519 keypair per packet (forward secrecy).
   - Compute ECDH shared secret with server's X25519 public key.
   - Derive a 256-bit AES key via **HKDF-SHA256** salted with `SHA-256(packet_id:request_id)`.
   - Serialize payment payload using canonical JSON (`sort_keys=True, separators=(',',':')`).
   - Bind routing context (`version`, `key_id`, `packet_id`, `request_id`, `sender_device_code`) as AES-256-GCM **AAD**.
   - Encrypt with **AES-256-GCM** using a 12-byte CSPRNG IV and 16-byte authentication tag.
   - Sign the canonical envelope digest with the sender device's **Ed25519** private key.
3. **Verification Flow**: Signature is checked **first** against the authenticated DB public key before decryption; AES-256-GCM then validates tag and AAD integrity.

---

## 6. Idempotency & Replay Attack Protection

OfflinePay enforces **three independent layers**:
1. **Freshness & Expiration**: Every packet embeds UTC `created_at` and `expires_at` inside the encrypted payload; expired packets or excessive future clock skew are rejected.
2. **Persistent Nonce Tracking**: Every logical payment carries a CSPRNG `nonce` inserted into `nonces` (`UNIQUE(nonce)`) inside the settlement transaction. Reusing a consumed nonce—even with a brand-new `request_id` and `idempotency_key`—is rejected with `NONCE_REJECTED`.
3. **Idempotency + Atomic Locking**: `transactions` enforces `UNIQUE(idempotency_key)` and `UNIQUE(payment_request_id)`. On PostgreSQL, `SELECT ... FOR UPDATE` locks accounts in ascending ID order to eliminate deadlocks. On SQLite fallback, `BEGIN IMMEDIATE` + mutex serializes settlement atomically. Duplicate submissions return the original transaction reference with **zero additional debits**.

---

## 7. Quick Start (Local Development)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Configure environment
cp .env.example .env

# 3. Run database migrations
alembic upgrade head

# 4. Start the server
uvicorn app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser. Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

### Running with Docker Compose + PostgreSQL 16

```bash
docker compose up --build
```

---

## 8. Environment Variables

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./offlinepay.db` | PostgreSQL (`postgresql+psycopg://...`) or SQLite URL |
| `TEST_DATABASE_URL` | `sqlite:///./offlinepay_test.db` | Isolated test database URL for Pytest |
| `PAYMENT_TTL_SECONDS` | `300` | Default payment request validity window |
| `FRESHNESS_MAX_SKEW_SECONDS` | `60` | Allowed future clock skew on `created_at` |
| `DEFAULT_MESH_TTL` | `5` | Default hop limit for simulated mesh packets |
| `SERVER_X25519_PRIVATE_KEY_B64` | *(auto-generated)* | Optional base64 server static X25519 private key |
| `KEYSTORE_PATH` | `./.local_keys/keystore.json` | Backend-only simulated enclave/KMS path |

---

## 9. Key REST & WebSocket Endpoints

- `GET /api/health` — service status, DB backend, and server public key bundle
- `GET /api/dashboard/stats` — real DB KPIs, chart series, recent transactions & security events
- `GET /api/accounts` / `GET /api/accounts/{id}/balance` — demo account balances (integer paise + INR)
- `POST /api/payments/create` — generate, encrypt, and sign a payment request
- `POST /api/payments/{request_id}/inject` — gossip-propagate through virtual mesh & settle via bridge
- `POST /api/payments/bridge-submit` — direct encrypted envelope submission endpoint
- `GET /api/transactions` / `GET /api/ledger` — transaction history & double-entry ledger
- `GET /api/mesh/nodes` / `POST /api/mesh/nodes` / `PATCH /api/mesh/nodes/{code}` / `DELETE /api/mesh/nodes/{code}`
- `POST /api/mesh/simulate` / `POST /api/mesh/pause` / `POST /api/mesh/partition` / `POST /api/mesh/reset`
- `POST /api/security/run` / `POST /api/security/tamper` / `POST /api/security/replay` / `GET /api/security/nonces`
- `POST /api/experiments/concurrency` / `POST /api/experiments/stop`
- `GET /api/logs?kind=all|security|mesh`
- WebSockets: `/ws/live`, `/ws/mesh`, `/ws/experiments`

---

## 10. Automated Tests

```bash
pytest -v
```

For PostgreSQL concurrency verification:
```bash
TEST_DATABASE_URL=postgresql+psycopg://offlinepay:offlinepay@localhost:5432/offlinepay_test pytest -v
```

Includes optional Locust load testing:
```bash
locust -f locustfile.py --host http://127.0.0.1:8000
```

### Verified Test Results (Local Execution)
- **Command**: `python -m pytest -v`
- **Database Backend in this environment**: SQLite (WAL) (Docker and PostgreSQL are not installed on this machine; PostgreSQL 16 + `SELECT ... FOR UPDATE` is configured and ready via `docker-compose.yml` and `TEST_DATABASE_URL`)
- **Result**: **30 passed, 0 failed** (10.87s)
  - All 7 HTML pages render HTTP 200
  - Full API end-to-end payment + mesh injection + settlement + balance verification
  - Hybrid crypto round-trip, tampered ciphertext/tag/AAD, forged Ed25519 signature, malformed packet, invalid X25519 key, signed receipt verification
  - Mesh forwarding, duplicate suppression, TTL=1 expiration, network partition isolation, offline origin rejection
  - Atomic double-entry debit/credit, insufficient balance failure, expired packet, replay attack, reused nonce (with distinct request_id)
  - Synchronized concurrency tests with **2, 10, 50, and 100 simultaneous threads**: exactly 1 debit, 1 credit, 1 transaction reference every time
- **Live Server Smoke Check**: `uvicorn app.main:app --host 127.0.0.1 --port 8011` verified `200 OK` on `/api/health`, `/api/accounts` (4 seeded), `/api/mesh/nodes` (9 nodes, 2 bridges), and all 7 UI routes.

---

## 11. Limitations & Future Improvements

- **Simulated RF Layer**: Mesh links use software BFS gossip with configurable loss & latency instead of real BLE GATT / Wi-Fi Aware hardware radios.
- **Simulated Banking Ledger**: Balances are fictional INR demo accounts without NPCI/UPI rails, KYC, or real bank APIs.
- **Key Distribution**: Production systems require hardware-backed attestation (Android StrongBox / iOS Secure Enclave) and a signed certificate authority / CRL for device key rotation.
- **Future Enhancements**: Store-and-forward offline delay queues with periodic background sync, QR/NFC handoff payloads, Prometheus/OpenTelemetry metrics, and distributed multi-node Redis Streams / Kafka bridge workers.
