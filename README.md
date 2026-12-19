# VaxGuard: Tamper-Aware Cold-Chain Ledger for Vaccines

VaxGuard is a runnable, offline-ready IoT cold-chain integrity platform combining **SHA-256 hash chaining**, **per-device HMAC-SHA256 signatures**, an **atomic external anchor (`anchor.json`)**, and **Arrhenius Mean Kinetic Temperature (MKT)** analytics inside a dark-mode mission-control dashboard.

## Project Structure

```text
vaxguard-ledger/
├── main.py              # FastAPI app, validation, REST & demo endpoints
├── ledger.py            # Pure stdlib logic: hashing, HMAC, SQLite append, verify, MKT/excursions
├── simulator.py         # Standalone virtual IoT sensor node (signs & POSTs to /api/log)
├── test_ledger.py       # Comprehensive pytest suite (unit + concurrency + API tests)
├── static/
│   ├── index.html       # Self-contained dark-mode IoT Operations Dashboard
│   └── vendor/
│       ├── chart.umd.min.js   # Vendored Chart.js 4.4.7
│       └── tailwind.js        # Vendored Tailwind Play CDN 3.4.17
├── requirements.txt
└── README.md
```

## Quick Start

```bash
cd vaxguard-ledger
pip install -r requirements.txt
uvicorn main:app --port 8000
```

Open **http://localhost:8000** in your browser.

### Optional: Run the Standalone IoT Node Simulator

In a second terminal:

```bash
# Continuous normal readings every 3s
python simulator.py --device NODE-MCU-01 --batch VAX-COV-2026-A

# Trigger simulated heat breach readings after 5 normal readings
python simulator.py --device NODE-MCU-02 --batch VAX-POLIO-2026-B --heat-after 5
```

### Run the Test Suite

```bash
python -m pytest -v
```

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `VAXGUARD_KEY_NODE_MCU_01` | Demo default in `ledger.py` | HMAC secret for `NODE-MCU-01` |
| `VAXGUARD_KEY_NODE_MCU_02` | Demo default in `ledger.py` | HMAC secret for `NODE-MCU-02` |
| `DEMO_MODE` | `"1"` | Set to `"0"` to disable all `/api/demo/*` routes (returns HTTP 404) and hide Threat Lab |

> **Never commit real production keys.** Secrets are loaded strictly from environment variables and are never stored in SQLite.

## Live Demo Walkthrough

1. **Fresh State**: Launch the app — 5 validly signed readings (`3.5°C` – `6.2°C`) are automatically seeded from genesis block `#0`. Notice the Integrity Pill starts grey (**`NOT VERIFIED`**).
2. **Verify Baseline**: Click **`Verify Integrity`**. The pill glows emerald (`LEDGER VERIFIED • SHA-256 + SIGNATURES INTACT`), and all chain visualizer nodes and table badges (`Hash`, `Link`, `Sig`) turn green.
3. **Cold-Chain Telemetry & Scenarios**:
   - Click **`Log Normal Reading`**, **`Simulate Heat Breach (11.5°C)`**, or run **`Door Open` / `Compressor Failure` / `Power Cut`**.
   - Toggle **`Auto-Stream IoT Sensor`** to stream a realistic random walk every 3s.
   - Watch the KPI strip, MKT (°C), excursions timeline, Chart.js safe-zone graph, and Hash-Chain Visualizer update live.
4. **Attack 1 — Naive SQLite Edit**: Click block `#2` in the Hash-Chain Visualizer (auto-fills Threat Lab & highlights its table row), click **`Edit Value`**, then click **`Verify Integrity`**. Block `#2` pulses crimson (`hash_mismatch` + `bad_signature`).
5. **Attack 2 — Smart Attacker (Rehash + Overwrite Anchor)**: Click **`Reset Demo`**, target block `#2`, click **`Edit + Recompute Chain (Smart Attacker)`**, then **`Verify Integrity`**. Notice `Hash` and `Link` badges stay green — **only `Sig` fails (`bad_signature`)**, catching the attacker who lacked the device key!
6. **Attack 3 — Middle Block Deletion**: Click **`Reset Demo`**, target block `#2`, click **`Delete Block`**, then **`Verify Integrity`**. A glowing **`MISSING #2`** ghost node appears in the visualizer and a red **`MISSING BLOCK #2`** row appears in the table, with `#3` showing `link_broken`.
7. **Attack 4 — Tail Truncation**: Click **`Reset Demo`**, click **`Delete Last Block`**, then **`Verify Integrity`**. Even though the remaining chain is internally consistent, **`anchor.json`** detects the missing tail block (`anchor_mismatch`).
8. **Export Audit Report**: Click **`Export Audit JSON`** to download `vaxguard-audit-report.json`.

## Threat Model & Honest Production Limitations

| Attack Vector | VaxGuard Defense | Honest Limitation & Production Upgrade |
| --- | --- | --- |
| Direct SQLite field modification (`temp_c`, `status`, etc.) | Canonical SHA-256 `current_hash` + `prev_hash` chain detects `hash_mismatch` immediately. | Requires periodic verification against trusted state or real-time auditing. |
| Smart attacker edits DB, recomputes entire hash chain, and overwrites `anchor.json` | Per-reading `device_sig` (HMAC-SHA256) fails with `bad_signature` because the attacker lacks the device key. | **Shared-secret limitation**: HMAC means the server holds the same secret as the device. Production must use **Ed25519 asymmetric keys** stored inside a hardware secure element (e.g., ATECC608A) so the server holds only public keys. |
| Middle block deletion | Sequential `block_index` gap check flags `missing_block`, and the following block fails `link_broken`. | Full recovery requires replicated/immutable backups of historical blocks. |
| Tail truncation (deleting latest blocks) | Atomic `anchor.json` tracks `{block_count, head_hash}` outside SQLite and flags `anchor_mismatch`. | **Local anchor limitation**: An attacker with full host root access can overwrite local `anchor.json`. Production must publish head hashes to an **external append-only store** (S3 Object Lock / WORM, RFC 3161 TSA, or public blockchain). |
| Replay / spoofed timestamps | Server enforces ±10 minute UTC window, finite ranges, and server-side `status` calculation. | Add per-device monotonic sequence numbers / nonces to prevent within-window replays. |
| Physical sensor tampering / thermal spoofing | Out of cryptographic scope (digital ledger guarantees integrity *after* signing). | Mitigate with calibrated dual-sensor probes, tamper-evident enclosures, and anomaly detection. |
