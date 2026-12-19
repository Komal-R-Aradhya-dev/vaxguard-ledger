# VaxGuard: Tamper-Aware Cold-Chain Ledger for Vaccines
### Complete Project Guide — From Basics & Problem Statement to Architecture, Cryptography & Live Demo

> **One-line summary:** VaxGuard is an offline-ready IoT cold-chain security platform that pairs **live 3D thermal monitoring** with a **three-layer cryptographic ledger** (`SHA-256` hash chain + `HMAC-SHA256` device signatures + atomic external head anchor) so no one can secretly edit, forge, or delete vaccine temperature logs.

---

## 1. Executive Summary (30-Second Pitch)

Vaccines must stay strictly between **2.0°C and 8.0°C** from depot to clinic. If a refrigerated truck suffers a cooling fault mid-route, the vials can lose potency with **no visible change** — a dangerous problem called *silent spoilage*. Worse, standard IoT dashboards simply read whatever is stored in their database: if an insider with database access edits `12.4°C` down to `4.5°C` and flips `HEAT_BREACH` to `SAFE`, the dashboard cheerfully turns green and certifies compromised vaccines as safe.

**VaxGuard solves this without heavy blockchain infrastructure.** Every reading is canonically serialized, signed at the IoT device with a secret key never stored in SQLite, chained with SHA-256 hashes from genesis block `#0`, and mirrored into an atomic external anchor (`anchor.json`). The dashboard presents live telemetry inside a **NASA Open MCT / Linear-inspired 3D Aerospace Security Console** powered by **Three.js 0.187.0**, **Chart.js 4.4.7**, and **Tailwind CSS 3.4.17** — all vendored locally so the entire platform runs **100% offline**.

**Key numbers:**
- **0** external CDN requests at runtime (fully offline vendored assets)
- **0** `innerHTML` usages (strict XSS-safe DOM rendering)
- **3** independent cryptographic defense layers (`[H]` Hash, `[L]` Link, `[S]` Signature + Anchor)
- **14 / 14** automated `pytest` tests passing (including a **50-thread concurrent append** stress test)
- **3:05** narrated `1920x1080` demo walkthrough video with a 38-second animated Problem Statement intro

---

## 2. Problem Statement (From Basics)

### 2.1 What Is the Vaccine Cold Chain?
A **cold chain** is a temperature-controlled supply line transporting heat-sensitive medical goods from central manufacturing/storage hubs (e.g., **Bengaluru Hub**) to rural clinics (e.g., **Tumakuru Clinic**). Under World Health Organization (WHO) guidelines, standard vaccines must remain within the **2.0°C – 8.0°C safe envelope**:

- **Below 2.0°C (`COLD_BREACH`)**: Freeze damage can irreversibly denature adjuvanted vaccines.
- **2.0°C – 8.0°C (`SAFE`)**: Nominal cold-chain storage; vaccine potency preserved.
- **Above 8.0°C (`HEAT_BREACH`)**: Accelerated chemical degradation causes *silent potency loss*.

### 2.2 Why Silent Spoilage Is Dangerous
Unlike spoiled food, a heat-damaged vaccine **looks completely clear and normal** inside its glass vial. Without trustworthy digital evidence, healthcare workers may unknowingly administer ineffective doses to patients.

### 2.3 Why Standard IoT Dashboards Fail Against Tampering
Most IoT monitoring apps only solve *sensing*, not *trust*. They suffer from four classic insider/database attack vectors:

| Attack Vector | What the Attacker Does | What a Standard Dashboard Shows |
| --- | --- | --- |
| **1. Naive Edit** | Runs `UPDATE readings SET temp_c = 4.5, status = 'SAFE' WHERE id = 2;` | **Green / All Clear** — completely blind |
| **2. Smart Rehash** | Edits `temp_c`, recomputes every hash in the chain, and overwrites metadata | **Green / All Clear** if there are no device signatures |
| **3. Middle Deletion** | Runs `DELETE FROM readings WHERE id = 2;` to erase a breach row | Missing gap ignored; breach disappears |
| **4. Tail Truncation** | Deletes the latest rows at the end of the database table | Remaining chain still looks internally consistent |

---

## 3. The Three-Layer Cryptographic Defense

VaxGuard turns an ordinary SQLite database (`cold_chain.db`) into a **tamper-aware ledger** using three independent mathematical layers. Even if an attacker gains direct SQLite write access, **at least one layer catches them**.

### Layer 0: Canonical Serialization & Server-Side Truth
Before hashing or signing anything, VaxGuard eliminates two subtle bugs:
1. **Never trust client-supplied status:** The server always computes `status` strictly from canonical `temp_c` (`> 8.0` → `"HEAT_BREACH"`, `< 2.0` → `"COLD_BREACH"`, else `"SAFE"`).
2. **Prevent float round-trip hash mismatches:** Floating-point numbers can serialize inconsistently across JSON and SQLite (e.g., `4.5` vs `4.50` vs `-0.0`). Every `temp_c` and `humidity` value is validated finite, rounded to 2 decimals (`-0.0` normalized to `0.0`), and serialized as a **canonical 2-decimal string** via `f"{val:.2f}"` inside sorted, compact JSON (`sort_keys=True, separators=(",", ":")`).

### Layer 1: SHA-256 Hash Chain (`[H]` Hash & `[L]` Link)
- **Genesis block:** `block_index = 0`, `prev_hash = "0" * 64`.
- Every block stores `current_hash`, computed as the **SHA-256 hex digest** of all 10 stored fields:
  ```json
  {
    "batch_id": "VAX-COV-2026-A",
    "block_index": 2,
    "device_id": "NODE-MCU-01",
    "device_sig": "<hex>",
    "humidity": "54.00",
    "location": "Bengaluru Hub -> Tumakuru Clinic",
    "prev_hash": "<previous_block_current_hash>",
    "status": "SAFE",
    "temp_c": "4.80",
    "timestamp": "2026-12-19T10:05:24Z"
  }
  ```
- **What it catches:**
  - Changing even 0.01°C or flipping `status` triggers **`hash_mismatch`** (`[H]` turns red).
  - Deleting a middle block leaves a sequence gap (**`missing_block`**) and breaks the successor's **`prev_hash`** pointer (**`link_broken`**, `[L]` turns red).

### Layer 2: Per-Device HMAC-SHA256 Signatures (`[S]` Signature)
Suppose a **smart attacker** modifies block `#2` AND writes a script to recompute `prev_hash` and `current_hash` for block `#2` and every block after it, AND overwrites `anchor.json`. Layer 1 alone would stay green!

VaxGuard stops this with **`device_sig`**:
```text
reading_payload = json.dumps(
    {"timestamp", "batch_id", "device_id", "location", "temp_c", "humidity"},
    sort_keys=True, separators=(",", ":")
).encode("utf-8")

device_sig = HMAC-SHA256(device_secret, reading_payload).hexdigest()
```
- Verified in **constant time** via `hmac.compare_digest`.
- Device secrets are loaded from environment variables (`VAXGUARD_KEY_NODE_MCU_01`, `VAXGUARD_KEY_NODE_MCU_02`) — **never stored inside SQLite**.
- **What it catches:** Because the attacker lacks the device's secret key, they cannot forge a valid `device_sig` for the altered temperature. `[H]` and `[L]` stay green, **but `[S]` snaps red with `bad_signature`**!
- **Production upgrade path:** Replace shared HMAC secrets with **Ed25519 asymmetric keys** inside a hardware secure element (e.g., ATECC608A). The server then stores *only* public keys, so even a compromised server cannot forge device readings.

### Layer 3: Atomic External Head Anchor (`anchor.json`)
If an attacker simply runs `DELETE FROM ledger_blocks WHERE block_index = 4;` (truncating the **end** of the table), blocks `#0..#3` remain 100% internally valid — every hash, link, and signature checks out!

VaxGuard catches tail truncation using **`anchor.json`**, updated atomically after every append via **temp file → `flush()` → `os.fsync()` → `os.replace()`**:
```json
{
  "block_count": 5,
  "head_hash": "963f9c8cf9...",
  "updated_at": "2026-12-19T10:07:24Z"
}
```
- **What it catches:** If the database row count or latest `current_hash` diverges from `anchor.json`, `verify_ledger()` flags `anchor_ok: false`, **`anchor_mismatch`**, and lists every missing tail index as **`MISSING`**.
- **Production upgrade path:** Ship each anchored `{block_count, head_hash}` off-host to an **immutable WORM store** (Amazon S3 Object Lock, append-only syslog/ledger, RFC 3161 Timestamp Authority, or public blockchain) so even full host root access cannot erase history.

---

## 4. System Architecture & End-to-End Data Flow

```mermaid
flowchart LR
    IOT["IoT Sensor Node<br/>(simulator.py / ESP32)"] -->|"Signed JSON<br/>POST /api/log"| API["FastAPI Server<br/>(main.py)"]
    API -->|"Validate + Ingest"| CORE["Core Ledger Logic<br/>(ledger.py — stdlib only)"]
    CORE -->|"threading.Lock()<br/>BEGIN IMMEDIATE"| DB[("SQLite WAL<br/>cold_chain.db")]
    CORE -->|"fsync + os.replace"| ANC[("External Anchor<br/>anchor.json")]
    API -->|"GET /api/ledger<br/>GET /api/verify<br/>GET /api/export"| UI["3D Telemetry Console<br/>(static/index.html)"]
    VENDOR["Offline Vendor Assets<br/>Tailwind + Chart.js + Three.js"] --> UI
    DEMO["Demo Red-Team API<br/>(/api/demo/*)<br/>Gated by DEMO_MODE"] --> API
```

### Step-by-Step Lifecycle of a Single Reading
1. **Create & Sign:** Device builds `{timestamp, batch_id, device_id, location, temp_c, humidity}`, formats numbers as 2-decimal strings, and computes `device_sig` with its HMAC key.
2. **Validate (API boundary):** `main.py` validates with Pydantic (`temp_c` in `[-40, 60]`, `humidity` in `[0, 100]`, finite numbers only, registered `device_id`, `timestamp` within **±10 minutes** of server UTC). Custom exception handling sanitizes `NaN`/`Inf` so invalid payloads always return clean HTTP `422` instead of `500`.
3. **Authenticate & Classify:** `ledger.py` verifies `device_sig` in constant time (HTTP `401` on mismatch) and computes `status` server-side.
4. **Atomic Append:** Acquires process-level `_LEDGER_LOCK`, opens a fresh SQLite WAL connection (`busy_timeout=30000`), starts `BEGIN IMMEDIATE`, reads last block's index/hash, computes `current_hash`, inserts, commits, and atomically writes `anchor.json`.
5. **Live Display & Manual Audit:** Dashboard polls `GET /api/ledger?limit=200` every 2 seconds with render-key diffing (zero flicker, preserves expanded rows). **New readings or tampering never auto-flip the Integrity Status Strip** — only clicking `Verify Integrity` (or enabling `Auto-Verify 10s`) runs `GET /api/verify` and triggers the left-to-right scan sweep.

---

## 5. Cold-Chain Pharmaceutical Science & Metrics

Beyond security, VaxGuard computes real pharmaceutical compliance metrics directly in `ledger.py`:

| Metric | How It Works | Why It Matters |
| --- | --- | --- |
| **Status Classification** | Server-side check against `[2.0, 8.0]` °C: `SAFE`, `HEAT_BREACH`, or `COLD_BREACH`. | Prevents client spoofing of compliance status. |
| **Time in Range (%)** | `(safe_blocks / total_blocks) * 100`, rounded to 1 decimal. | Instant visual SLA compliance score. |
| **Excursion Intervals** | Groups consecutive non-SAFE readings into `{start_block, end_block, peak_temp, duration_seconds, kind, block_count}`. Peak temp is the reading furthest outside `[2.0, 8.0]`. | Distinguishes a brief door opening from sustained compressor failure. |
| **Mean Kinetic Temp (MKT)** | Uses the Arrhenius activation energy equation with $\Delta H = 83.144\text{ kJ/mol}$ and $R = 0.0083144\text{ kJ/(mol}\cdot\text{K)}$. | Weights **heat spikes exponentially** because chemical degradation accelerates non-linearly at high temperatures. |

### The Arrhenius MKT Formula (Simplified Intuition)
$$T_{\text{MKT}} = \frac{\Delta H / R}{-\ln\!\left(\frac{1}{n}\sum_{i=1}^{n} e^{-\Delta H / (R \cdot T_i)}\right)} - 273.15$$

Where each $T_i$ is the recorded temperature converted to Kelvin ($T_i = \text{temp\_c}_i + 273.15$). Because of the exponential term, **a single 12°C spike raises MKT much more than a simple arithmetic average** — reflecting true biological damage to vaccines.

---

## 6. File-by-File Project Walkthrough

```text
vaxguard-ledger/
├── ledger.py                   # Pure Python stdlib core (zero FastAPI imports)
├── main.py                     # FastAPI REST API + Pydantic validation + demo mode gating
├── simulator.py                # Standalone virtual IoT node CLI
├── test_ledger.py              # 14 automated pytest tests (unit + 50-thread + API)
├── static/
│   ├── index.html              # 3D Aerospace / Security Telemetry Console (zero innerHTML)
│   └── vendor/
│       ├── tailwind.js         # Tailwind Play CDN 3.4.17 (offline)
│       ├── chart.umd.min.js    # Chart.js 4.4.7 (offline)
│       ├── three.module.min.js # Three.js 0.187.0 ES module (offline)
│       └── three.core.min.js   # Three.js 0.187.0 core module (offline, mapped via importmap)
├── ps_explainer.html           # 4-beat animated Problem Statement motion-graphics page
├── generate_demo_video.py      # Automated Playwright + edge-tts + FFmpeg video generator
├── vaxguard_demo_walkthrough.mp4 # Final 3:05 1080p narrated demo video
├── cold_chain.db               # SQLite WAL ledger database (auto-created + seeded)
├── anchor.json                 # External atomic head anchor (auto-updated)
├── requirements.txt            # Python runtime & test dependencies
└── README.md                   # Quickstart, demo script & threat model
```

### Key File Highlights
- **`ledger.py`:** Strictly zero FastAPI imports so it can be reused anywhere (CLI, tests, background workers). Seeds 5 validly signed normal readings (`3.5°C`–`6.2°C`, batch `VAX-COV-2026-A`, device `NODE-MCU-01`, route `Bengaluru Hub -> Tumakuru Clinic`) when the table is empty.
- **`main.py`:** Exposes `/`, `/api/ledger`, `/api/log`, `/api/verify`, `/api/export` (downloadable `vaxguard-audit-report.json`), and `DEMO_MODE`-gated `/api/demo/*` endpoints (`status`, `reading`, `scenario/{name}`, `tamper`, `reset`). Setting `DEMO_MODE=0` returns HTTP `404` for all demo routes and hides the Red-Team Threat Lab in the UI automatically.
- **`static/index.html`:** Designed with **Linear Dark Surface Hierarchy** (`#0B0D10` dot-grid, `#111419`/`#171C24` stepped panels, `1px` `#1F242D` hairlines, `4px` corners), **NASA Open MCT** high-density 12-column bento layout (tabular monospace numerals, cursor-reactive `220px` spotlight sheen), **Grafana Play** monochrome color discipline (90% monochrome; saturated color strictly for state), **interactive procedural Three.js 3D Thermal Digital Twin** (3×2 vaccine vial rack inside translucent cryo-box, counter-rotating security rings, 110 cryo/heat particles, drag-to-orbit + zoom, live thermal & tamper state binding), **50ms-per-block verification scan sweep**, Chart.js safe-zone chart, and high-density expandable table with `[H] [L] [S]` badges. Uses `<script type="importmap">` so Three.js 0.187.0 loads `./three.core.min.js` completely offline.
- **`simulator.py`:** Standalone CLI IoT node that signs readings with the device key and POSTs to `/api/log`. Supports `--device`, `--batch`, `--location`, `--url`, `--interval`, `--heat-after N`, and `--count N`.
- **`test_ledger.py`:** Covers genesis & linking, SQLite float round-trip hash stability, naive `temp_c` edit, `status` flip, smart-attacker `edit_rehash`, middle deletion, tail truncation, **50 concurrent threaded appends**, invalid inputs (`temp=999`, `NaN`, `Inf`, unknown device, bad HMAC), MKT & excursion math, FastAPI validation/401/422, all demo endpoints, and `DEMO_MODE=0` 404 gating.
- **`ps_explainer.html` & `generate_demo_video.py`:** Generates a single seamless `1920x1080` MP4 (`vaxguard_demo_walkthrough.mp4`) combining a **38.3s animated 4-beat Problem Statement Explainer** (`window.goToBeat(1..4)`) with a `0.6s` FFmpeg `xfade` into the **147.8s live 3D console walkthrough**, all narrated by `en-US-AndrewNeural`.

---

## 7. Live Demo & Red-Team Attack Walkthrough

Follow this exact sequence when presenting VaxGuard:

| Step | Action in Console | Expected Visual & Cryptographic Result |
| --- | --- | --- |
| **1. Baseline** | Open `http://localhost:8000` | 5 seeded blocks (`#0`–`#4`), amber `NOT VERIFIED` strip, 3D Digital Twin glows icy-cyan/emerald (`NOMINAL`). |
| **2. Verify Baseline** | Click **`Verify Integrity`** | 50ms/block left-to-right scan sweep locks all nodes emerald: `VERIFIED • SHA-256 + HMAC + ANCHOR OK`. |
| **3. Thermal Stress** | Click **`Heat Breach 11.5°C`** & run **`Door Open`** | Gauge needle jumps past `8°`, 3D Twin pulses crimson (`HEAT BREACH`), Chart.js plots spike/recovery, MKT & Excursion Events update. |
| **4. Attack 1: Naive Edit** | Click node **`#2`** → **`Edit Value`** → **`Verify Integrity`** | Crimson reticles appear, 3D Twin shows `INTEGRITY COMPROMISED`, `#2` flashes **`HASH MISMATCH`**, table shows `[H]` red, `[L]` green, `[S]` red. |
| **5. Attack 2: Smart Rehash** | **`Reset Demo`** → set `BLK # = 2` → **`Edit + Recompute Chain`** → **`Verify Integrity`** | **Signature defense showcase:** `[H]` and `[L]` stay **green**, only **`[S]` turns red (`BAD SIGNATURE`)** — attacker caught without the device key! |
| **6. Attack 3: Middle Delete** | **`Reset Demo`** → `BLK # = 2` → **`Delete Block`** → **`Verify Integrity`** | Dashed crimson **`MISSING #2`** node in pipeline, red **`MISSING BLOCK #2`** row in table, `#3` flagged **`LINK BROKEN`**. |
| **7. Attack 4: Tail Truncation** | **`Reset Demo`** → **`Truncate Tail`** → **`Verify Integrity`** | Even though `#0`–`#3` are internally valid, `anchor.json` catches **`ANCHOR GAP`** / **`MISSING BLOCK #4`**. |
| **8. Audit Export** | **`Reset Demo`** → **`Verify Integrity`** → **`Export Audit JSON`** | Downloads `vaxguard-audit-report.json` with `generated_at`, `head_hash`, full `blocks`, and `verification`. |

---

## 8. Threat Model & Honest Production Limitations

| Attack Vector | VaxGuard Defense | Honest Limitation & Production Upgrade |
| --- | --- | --- |
| Direct SQLite row edit | Canonical SHA-256 hash chain (`hash_mismatch`). | Requires verification runs; add real-time background auditor in prod. |
| Smart attacker recomputes entire chain + anchor | Per-device HMAC-SHA256 signature (`bad_signature`). | HMAC shares secrets between device and server. **Upgrade:** Ed25519 asymmetric keys in hardware secure elements (e.g., ATECC608A) so server only holds public keys. |
| Middle block deletion | `block_index` gap check (`missing_block`) + `link_broken`. | Full historical recovery requires replicated immutable backups. |
| Tail truncation (deleting latest rows) | Atomic external `anchor.json` (`anchor_mismatch`). | Root access on the same host can overwrite local `anchor.json`. **Upgrade:** Publish anchors off-host to WORM storage (S3 Object Lock), RFC 3161 TSA, or a public blockchain. |
| Replay / backdated telemetry | ±10 min UTC clock-skew window & range checks. | Add per-device monotonic sequence counters / nonces against in-window replays. |
| Physical sensor tampering / thermal spoofing | Outside cryptographic scope (digital ledger protects integrity *after* signing). | Mitigate with dual calibrated probes, tamper-evident seals, and anomaly detection. |

---

## 9. Exact Commands Cheat Sheet

```bash
# 1. Install dependencies & run the server
cd d:\corsit\vaxguard-ledger
pip install -r requirements.txt
python -m uvicorn main:app --port 8000

# 2. Run the full automated test suite (14 tests)
python -m pytest -v

# 3. Run the standalone virtual IoT sensor node (in a second terminal)
python simulator.py --device NODE-MCU-01 --batch VAX-COV-2026-A
python simulator.py --device NODE-MCU-02 --batch VAX-POLIO-2026-B --heat-after 5

# 4. Run in production mode (disables all /api/demo/* routes & hides Threat Lab)
$env:DEMO_MODE="0"; python -m uvicorn main:app --port 8000

# 5. Re-generate the 1080p narrated demo walkthrough video
python generate_demo_video.py
```

---

## 10. Judge / Viva Q&A Cheat Sheet

1. **Why didn't you use a blockchain?**
   Full blockchains add consensus latency, node operations, and gas/cost overhead that isn't necessary for single-operator cold-chain accountability. A hash-chained SQLite ledger + asymmetric device signatures + external immutable anchor gives the exact same **tamper-evidence** guarantees in milliseconds, at zero cost, and runs offline on modest hardware.

2. **Why do you need HMAC signatures if you already have SHA-256 hashes?**
   Hashes are **publicly computable** — anyone with SQLite access can edit a temperature and recalculate every hash in milliseconds. Only the device holds the secret key required to compute a valid `device_sig`. Attack 2 (`Edit + Recompute Chain`) proves this live.

3. **Why round and format numbers as strings (`f"{x:.2f}"`) before hashing?**
   Floating-point values can round-trip subtly differently across JSON parsers and SQLite (`REAL`), producing a different byte sequence and false `hash_mismatch`. Canonical 2-decimal strings guarantee deterministic hashes across every platform.

4. **Why show Mean Kinetic Temperature (MKT) instead of a simple average?**
   A simple average treats a brief `12°C` spike and a gentle `5°C` drift linearly. In pharmaceutical chemistry, degradation follows the **Arrhenius equation** — exponential with temperature. MKT exposes thermal stress that averages hide.

5. **How do you prevent race conditions if 50 sensors POST at the exact same moment?**
   `ledger.py` serializes writes using a process-level `threading.Lock()` plus SQLite `WAL` mode (`busy_timeout=30000`) and `BEGIN IMMEDIATE` transactions, and atomically updates `anchor.json` via `fsync` + `os.replace`. Verified by `test_50_concurrent_threaded_appends`.

6. **How can the app claim to be "100% offline" with Tailwind, Chart.js, and Three.js?**
   All four runtime files (`tailwind.js`, `chart.umd.min.js`, `three.module.min.js`, `three.core.min.js`) are vendored locally inside `static/vendor/` and wired with a native browser `<script type="importmap">`. Zero external CDN calls occur when the dashboard runs.

7. **Why doesn't the Integrity Status Strip turn red automatically right after you click "Edit Value"?**
   That is an intentional design choice for realism: a real attacker modifies the database *silently*. Keeping the strip static until the operator clicks **`Verify Integrity`** (or turns on **`Auto-Verify 10s`**) faithfully demonstrates how cryptographic auditing catches silent tampering after the fact.
