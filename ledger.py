"""VaxGuard tamper-aware cold-chain ledger core logic.

Pure Python standard-library module (no FastAPI imports):
- Canonical number & JSON serialization for stable SHA-256 / HMAC digests
- Device HMAC-SHA256 signature verification
- Concurrency-safe SQLite append-only ledger with atomic external anchor
- Multi-layer integrity verification (hash, chain link, signature, gaps, anchor)
- Cold-chain compliance metrics (Mean Kinetic Temperature, excursions, % in range)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Configuration & Device Registry
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "cold_chain.db"
DEFAULT_ANCHOR_PATH = BASE_DIR / "anchor.json"
GENESIS_PREV_HASH = "0" * 64

SAFE_TEMP_MIN_C = 2.0
SAFE_TEMP_MAX_C = 8.0
TEMP_VALID_MIN_C = -40.0
TEMP_VALID_MAX_C = 60.0
HUMIDITY_VALID_MIN = 0.0
HUMIDITY_VALID_MAX = 100.0

# Arrhenius constants for Mean Kinetic Temperature (MKT)
DELTA_H_KJ_PER_MOL = 83.144
GAS_CONSTANT_KJ_PER_MOL_K = 0.0083144

# NOTE FOR PRODUCTION:
# Shared HMAC secrets are used here so the demo runs with zero external key infra.
# In production, IoT nodes should use Ed25519 asymmetric keys stored inside a
# hardware secure element (e.g., ATECC608A) so the server only holds public keys
# and cannot forge device signatures even if compromised.
# Secrets are NEVER stored in SQLite.
DEVICE_REGISTRY: dict[str, str] = {
    "NODE-MCU-01": os.getenv(
        "VAXGUARD_KEY_NODE_MCU_01",
        "demo-secret-node-mcu-01-vaxguard-2026",
    ),
    "NODE-MCU-02": os.getenv(
        "VAXGUARD_KEY_NODE_MCU_02",
        "demo-secret-node-mcu-02-vaxguard-2026",
    ),
}

DEFAULT_BATCH_ID = "VAX-COV-2026-A"
DEFAULT_DEVICE_ID = "NODE-MCU-01"
DEFAULT_LOCATION = "Bengaluru Hub -> Tumakuru Clinic"

_LEDGER_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class LedgerValidationError(ValueError):
    """Raised when telemetry input fails schema or range validation."""


class UnknownDeviceError(LedgerValidationError):
    """Raised when device_id is not registered in DEVICE_REGISTRY."""


class SignatureError(ValueError):
    """Raised when a device HMAC-SHA256 signature fails verification."""


# ---------------------------------------------------------------------------
# Canonical Serialization, Hashing & Signing
# ---------------------------------------------------------------------------

def canonical_float(val: Any) -> float:
    """Validate finite numeric value, round to 2 decimals, normalize -0.0."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise LedgerValidationError(f"Expected numeric value, got {type(val).__name__}")
    fval = float(val)
    if not math.isfinite(fval):
        raise LedgerValidationError("Non-finite number (NaN/Inf) is not allowed")
    rounded = round(fval, 2)
    return 0.0 if rounded == 0.0 else rounded


def fmt_canonical(val: Any) -> str:
    """Serialize numeric field canonically as a 2-decimal string."""
    return f"{canonical_float(val):.2f}"


def compute_status(temp_c: Any) -> str:
    """Compute cold-chain status strictly from canonical temperature."""
    t = canonical_float(temp_c)
    if t > SAFE_TEMP_MAX_C:
        return "HEAT_BREACH"
    if t < SAFE_TEMP_MIN_C:
        return "COLD_BREACH"
    return "SAFE"


def parse_iso_utc(timestamp: str) -> datetime:
    """Parse an ISO-8601 timestamp string into an aware UTC datetime."""
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise LedgerValidationError("timestamp must be a non-empty ISO-8601 string")
    raw = timestamp.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise LedgerValidationError(f"Invalid ISO-8601 timestamp: {timestamp}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_iso_utc(dt: datetime | None = None) -> str:
    """Return an ISO-8601 UTC timestamp string ending with 'Z'."""
    target = (dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return target.isoformat().replace("+00:00", "Z")


def validate_reading_fields(
    timestamp: str,
    batch_id: str,
    device_id: str,
    location: str,
    temp_c: Any,
    humidity: Any,
) -> tuple[float, float]:
    """Validate all reading fields and return canonical (temp_c, humidity)."""
    parse_iso_utc(timestamp)
    for label, text in (("batch_id", batch_id), ("device_id", device_id), ("location", location)):
        if not isinstance(text, str) or not text.strip():
            raise LedgerValidationError(f"{label} must be a non-empty string")
    if device_id not in DEVICE_REGISTRY:
        raise UnknownDeviceError(f"Unknown device_id: {device_id}")
    temp = canonical_float(temp_c)
    hum = canonical_float(humidity)
    if not (TEMP_VALID_MIN_C <= temp <= TEMP_VALID_MAX_C):
        raise LedgerValidationError(
            f"temp_c {temp:.2f} out of valid range [{TEMP_VALID_MIN_C}, {TEMP_VALID_MAX_C}]"
        )
    if not (HUMIDITY_VALID_MIN <= hum <= HUMIDITY_VALID_MAX):
        raise LedgerValidationError(
            f"humidity {hum:.2f} out of valid range [{HUMIDITY_VALID_MIN}, {HUMIDITY_VALID_MAX}]"
        )
    return temp, hum


def serialize_reading_payload(
    timestamp: str,
    batch_id: str,
    device_id: str,
    location: str,
    temp_c: Any,
    humidity: Any,
) -> bytes:
    """Build canonical UTF-8 JSON bytes signed by the IoT device."""
    payload = {
        "timestamp": timestamp,
        "batch_id": batch_id,
        "device_id": device_id,
        "location": location,
        "temp_c": fmt_canonical(temp_c),
        "humidity": fmt_canonical(humidity),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_reading(reading: dict[str, Any], device_secret: str) -> str:
    """Compute HMAC-SHA256 hex digest over the canonical reading payload."""
    payload_bytes = serialize_reading_payload(
        timestamp=reading["timestamp"],
        batch_id=reading["batch_id"],
        device_id=reading["device_id"],
        location=reading["location"],
        temp_c=reading["temp_c"],
        humidity=reading["humidity"],
    )
    return hmac.new(
        device_secret.encode("utf-8"),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()


def verify_device_signature(reading: dict[str, Any], device_sig: str) -> bool:
    """Verify HMAC-SHA256 signature against DEVICE_REGISTRY in constant time."""
    if not isinstance(device_sig, str) or not device_sig:
        return False
    device_id = reading.get("device_id")
    secret = DEVICE_REGISTRY.get(device_id) if isinstance(device_id, str) else None
    if secret is None:
        return False
    try:
        expected = sign_reading(reading, secret)
    except LedgerValidationError:
        return False
    return hmac.compare_digest(expected, device_sig)


def compute_block_hash(
    block_index: int,
    timestamp: str,
    batch_id: str,
    device_id: str,
    location: str,
    temp_c: Any,
    humidity: Any,
    status: str,
    device_sig: str,
    prev_hash: str,
) -> str:
    """Compute SHA-256 hex hash covering every stored block column except current_hash."""
    payload = {
        "block_index": int(block_index),
        "timestamp": timestamp,
        "batch_id": batch_id,
        "device_id": device_id,
        "location": location,
        "temp_c": fmt_canonical(temp_c),
        "humidity": fmt_canonical(humidity),
        "status": status,
        "device_sig": device_sig,
        "prev_hash": prev_hash,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# SQLite & Atomic Anchor Helpers
# ---------------------------------------------------------------------------

def _as_path(path: str | Path) -> Path:
    return Path(path)


def _connect(db_path: str | Path) -> sqlite3.Connection:
    path = _as_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    return conn


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ledger_blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            block_index INTEGER UNIQUE NOT NULL,
            timestamp TEXT NOT NULL,
            batch_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            location TEXT NOT NULL,
            temp_c REAL NOT NULL,
            humidity REAL NOT NULL,
            status TEXT NOT NULL,
            device_sig TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            current_hash TEXT NOT NULL
        )
        """
    )


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "block_index": int(row["block_index"]),
        "timestamp": row["timestamp"],
        "batch_id": row["batch_id"],
        "device_id": row["device_id"],
        "location": row["location"],
        "temp_c": float(row["temp_c"]),
        "humidity": float(row["humidity"]),
        "status": row["status"],
        "device_sig": row["device_sig"],
        "prev_hash": row["prev_hash"],
        "current_hash": row["current_hash"],
    }


def _write_anchor_atomic(anchor_path: str | Path, block_count: int, head_hash: str) -> dict[str, Any]:
    path = _as_path(anchor_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    anchor_data = {
        "block_count": int(block_count),
        "head_hash": head_hash,
        "updated_at": format_iso_utc(),
    }
    encoded = json.dumps(anchor_data, indent=2).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".anchor_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(encoded)
            f.flush()
            os.fsync(f.fileno())
        last_err: Exception | None = None
        for attempt in range(5):
            try:
                os.replace(tmp_name, path)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.02 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except Exception:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass
        raise
    return anchor_data


def _read_anchor(anchor_path: str | Path) -> dict[str, Any] | None:
    path = _as_path(anchor_path)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if not isinstance(data.get("block_count"), int) or isinstance(data.get("block_count"), bool):
        return None
    if not isinstance(data.get("head_hash"), str):
        return None
    return data


# ---------------------------------------------------------------------------
# Ledger Operations
# ---------------------------------------------------------------------------

def _append_block_unlocked(
    timestamp: str,
    batch_id: str,
    device_id: str,
    location: str,
    temp_c: float,
    humidity: float,
    status: str,
    device_sig: str,
    db_path: str | Path,
    anchor_path: str | Path,
) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        _ensure_schema(conn)
        conn.execute("BEGIN IMMEDIATE")
        try:
            last = conn.execute(
                "SELECT block_index, current_hash FROM ledger_blocks ORDER BY block_index DESC LIMIT 1"
            ).fetchone()
            if last is None:
                block_index = 0
                prev_hash = GENESIS_PREV_HASH
            else:
                block_index = int(last["block_index"]) + 1
                prev_hash = last["current_hash"]

            current_hash = compute_block_hash(
                block_index=block_index,
                timestamp=timestamp,
                batch_id=batch_id,
                device_id=device_id,
                location=location,
                temp_c=temp_c,
                humidity=humidity,
                status=status,
                device_sig=device_sig,
                prev_hash=prev_hash,
            )
            cursor = conn.execute(
                """
                INSERT INTO ledger_blocks (
                    block_index, timestamp, batch_id, device_id, location,
                    temp_c, humidity, status, device_sig, prev_hash, current_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    block_index,
                    timestamp,
                    batch_id,
                    device_id,
                    location,
                    temp_c,
                    humidity,
                    status,
                    device_sig,
                    prev_hash,
                    current_hash,
                ),
            )
            row_id = int(cursor.lastrowid)
            total_count = int(conn.execute("SELECT COUNT(*) AS cnt FROM ledger_blocks").fetchone()["cnt"])
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()

    _write_anchor_atomic(anchor_path, total_count, current_hash)
    return {
        "id": row_id,
        "block_index": block_index,
        "timestamp": timestamp,
        "batch_id": batch_id,
        "device_id": device_id,
        "location": location,
        "temp_c": temp_c,
        "humidity": humidity,
        "status": status,
        "device_sig": device_sig,
        "prev_hash": prev_hash,
        "current_hash": current_hash,
    }


def append_block(
    timestamp: str,
    batch_id: str,
    device_id: str,
    location: str,
    temp_c: float,
    humidity: float,
    device_sig: str,
    db_path: str | Path = DEFAULT_DB_PATH,
    anchor_path: str | Path = DEFAULT_ANCHOR_PATH,
) -> dict[str, Any]:
    """Validate, verify signature, compute status, append block, and update anchor."""
    temp, hum = validate_reading_fields(timestamp, batch_id, device_id, location, temp_c, humidity)
    reading = {
        "timestamp": timestamp,
        "batch_id": batch_id,
        "device_id": device_id,
        "location": location,
        "temp_c": temp,
        "humidity": hum,
    }
    if not verify_device_signature(reading, device_sig):
        raise SignatureError("Invalid device HMAC-SHA256 signature")

    status = compute_status(temp)
    with _LEDGER_LOCK:
        return _append_block_unlocked(
            timestamp=timestamp,
            batch_id=batch_id,
            device_id=device_id,
            location=location,
            temp_c=temp,
            humidity=hum,
            status=status,
            device_sig=device_sig,
            db_path=db_path,
            anchor_path=anchor_path,
        )


def _seed_initial_blocks_unlocked(
    db_path: str | Path,
    anchor_path: str | Path,
) -> list[dict[str, Any]]:
    temps = [3.5, 4.2, 4.8, 5.6, 6.2]
    humidities = [52.0, 53.5, 54.0, 55.2, 54.8]
    now = datetime.now(timezone.utc).replace(microsecond=0)
    secret = DEVICE_REGISTRY[DEFAULT_DEVICE_ID]
    created: list[dict[str, Any]] = []
    for i, (t, h) in enumerate(zip(temps, humidities)):
        ts = format_iso_utc(now - timedelta(minutes=(len(temps) - 1 - i)))
        reading = {
            "timestamp": ts,
            "batch_id": DEFAULT_BATCH_ID,
            "device_id": DEFAULT_DEVICE_ID,
            "location": DEFAULT_LOCATION,
            "temp_c": t,
            "humidity": h,
        }
        sig = sign_reading(reading, secret)
        status = compute_status(t)
        block = _append_block_unlocked(
            timestamp=ts,
            batch_id=DEFAULT_BATCH_ID,
            device_id=DEFAULT_DEVICE_ID,
            location=DEFAULT_LOCATION,
            temp_c=t,
            humidity=h,
            status=status,
            device_sig=sig,
            db_path=db_path,
            anchor_path=anchor_path,
        )
        created.append(block)
    return created


def init_db(
    db_path: str | Path = DEFAULT_DB_PATH,
    anchor_path: str | Path = DEFAULT_ANCHOR_PATH,
    seed: bool = True,
) -> None:
    """Ensure SQLite schema exists and seed 5 valid readings if table is empty."""
    with _LEDGER_LOCK:
        conn = _connect(db_path)
        try:
            _ensure_schema(conn)
            count = int(conn.execute("SELECT COUNT(*) AS cnt FROM ledger_blocks").fetchone()["cnt"])
        finally:
            conn.close()
        if seed and count == 0:
            _seed_initial_blocks_unlocked(db_path, anchor_path)


def get_blocks(
    db_path: str | Path = DEFAULT_DB_PATH,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Fetch blocks in block_index ASC order (optionally the latest `limit` blocks)."""
    conn = _connect(db_path)
    try:
        _ensure_schema(conn)
        if limit is None:
            rows = conn.execute("SELECT * FROM ledger_blocks ORDER BY block_index ASC").fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM (
                    SELECT * FROM ledger_blocks ORDER BY block_index DESC LIMIT ?
                ) sub
                ORDER BY block_index ASC
                """,
                (int(limit),),
            ).fetchall()
    finally:
        conn.close()
    return [_row_to_dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Integrity Verification
# ---------------------------------------------------------------------------

def _add_detail(details: dict[str, list[str]], index: int, reason: str) -> None:
    key = str(index)
    bucket = details.setdefault(key, [])
    if reason not in bucket:
        bucket.append(reason)


def verify_ledger(
    db_path: str | Path = DEFAULT_DB_PATH,
    anchor_path: str | Path = DEFAULT_ANCHOR_PATH,
) -> dict[str, Any]:
    """Verify hashes, chain links, HMAC signatures, sequence gaps, and anchor.json."""
    conn = _connect(db_path)
    try:
        _ensure_schema(conn)
        rows = [_row_to_dict(r) for r in conn.execute("SELECT * FROM ledger_blocks ORDER BY block_index ASC").fetchall()]
    finally:
        conn.close()

    details: dict[str, list[str]] = {}
    tampered_set: set[int] = set()
    missing_set: set[int] = set()

    expected_index = 0
    prev_row: dict[str, Any] | None = None

    for row in rows:
        idx = row["block_index"]

        # Sequence gap detection (deleted middle or genesis blocks)
        while expected_index < idx:
            missing_set.add(expected_index)
            _add_detail(details, expected_index, "missing_block")
            expected_index += 1

        # Chain link verification
        if idx == 0:
            if row["prev_hash"] != GENESIS_PREV_HASH:
                _add_detail(details, idx, "link_broken")
                tampered_set.add(idx)
        elif prev_row is not None and prev_row["block_index"] == idx - 1:
            if row["prev_hash"] != prev_row["current_hash"]:
                _add_detail(details, idx, "link_broken")
                tampered_set.add(idx)
        else:
            # Immediate predecessor is missing
            _add_detail(details, idx, "link_broken")
            tampered_set.add(idx)

        # Stored block hash verification
        try:
            recomputed = compute_block_hash(
                block_index=idx,
                timestamp=row["timestamp"],
                batch_id=row["batch_id"],
                device_id=row["device_id"],
                location=row["location"],
                temp_c=row["temp_c"],
                humidity=row["humidity"],
                status=row["status"],
                device_sig=row["device_sig"],
                prev_hash=row["prev_hash"],
            )
            if recomputed != row["current_hash"]:
                _add_detail(details, idx, "hash_mismatch")
                tampered_set.add(idx)
        except LedgerValidationError:
            _add_detail(details, idx, "hash_mismatch")
            tampered_set.add(idx)

        # Device HMAC signature verification
        if not verify_device_signature(row, row["device_sig"]):
            _add_detail(details, idx, "bad_signature")
            tampered_set.add(idx)

        prev_row = row
        expected_index = idx + 1

    # External anchor verification (catches tail truncation & full-chain replacement)
    anchor = _read_anchor(anchor_path)
    anchor_ok = True
    if anchor is None:
        if rows:
            anchor_ok = False
            last_idx = rows[-1]["block_index"]
            _add_detail(details, last_idx, "anchor_mismatch")
            tampered_set.add(last_idx)
        else:
            anchor_ok = True
    else:
        expected_count = anchor["block_count"]
        expected_head = anchor["head_hash"]
        actual_count = len(rows)
        actual_head = rows[-1]["current_hash"] if rows else GENESIS_PREV_HASH

        if actual_count != expected_count or (actual_count > 0 and actual_head != expected_head):
            anchor_ok = False
            last_present = rows[-1]["block_index"] if rows else -1
            if actual_count < expected_count and last_present < expected_count - 1:
                for tail_idx in range(last_present + 1, expected_count):
                    missing_set.add(tail_idx)
                    _add_detail(details, tail_idx, "missing_block")
                    _add_detail(details, tail_idx, "anchor_mismatch")
            elif rows:
                _add_detail(details, last_present, "anchor_mismatch")
                tampered_set.add(last_present)
            else:
                missing_set.add(0)
                _add_detail(details, 0, "missing_block")
                _add_detail(details, 0, "anchor_mismatch")

    tampered_blocks = sorted(tampered_set)
    missing_blocks = sorted(missing_set)
    all_issues = sorted(tampered_set | missing_set)
    first_broken_index = all_issues[0] if all_issues else None
    valid = not tampered_blocks and not missing_blocks and anchor_ok

    reason = _build_verification_reason(
        valid=valid,
        rows_count=len(rows),
        tampered_blocks=tampered_blocks,
        missing_blocks=missing_blocks,
        details=details,
        first_broken_index=first_broken_index,
        anchor_ok=anchor_ok,
    )

    return {
        "valid": valid,
        "blocks_checked": len(rows),
        "tampered_blocks": tampered_blocks,
        "missing_blocks": missing_blocks,
        "details": details,
        "first_broken_index": first_broken_index,
        "anchor_ok": anchor_ok,
        "reason": reason,
    }


def _build_verification_reason(
    valid: bool,
    rows_count: int,
    tampered_blocks: list[int],
    missing_blocks: list[int],
    details: dict[str, list[str]],
    first_broken_index: int | None,
    anchor_ok: bool,
) -> str:
    if valid:
        return f"All {rows_count} blocks passed SHA-256 hash chain, HMAC signature, and anchor checks."

    all_reasons = {r for items in details.values() for r in items}
    first = first_broken_index

    if (
        "bad_signature" in all_reasons
        and "hash_mismatch" not in all_reasons
        and "link_broken" not in all_reasons
        and "missing_block" not in all_reasons
        and anchor_ok
    ):
        return (
            f"Hash chain intact, but device HMAC signature invalid at block #{first} "
            "— smart attacker caught!"
        )
    if "missing_block" in all_reasons and not anchor_ok and "link_broken" not in all_reasons:
        return (
            f"Tail truncation detected at block #{first} "
            "— external anchor block count and head hash do not match ledger."
        )
    if "missing_block" in all_reasons:
        linked = next(
            (int(k) for k, v in sorted(details.items(), key=lambda kv: int(kv[0])) if "link_broken" in v),
            None,
        )
        if linked is not None:
            return (
                f"Missing block #{first} detected — hash chain link broken at block #{linked}."
            )
        return f"Missing block #{first} detected in ledger sequence."
    if "hash_mismatch" in all_reasons:
        return (
            f"Hash mismatch detected at block #{first} "
            "— stored telemetry was modified directly in SQLite."
        )
    if "link_broken" in all_reasons:
        return f"Broken hash chain link detected at block #{first}."
    if "bad_signature" in all_reasons:
        return f"Invalid device HMAC signature detected at block #{first}."
    if not anchor_ok:
        return f"External anchor mismatch detected at block #{first} — ledger state diverged from anchor.json."
    return f"Integrity check failed at block #{first}."


# ---------------------------------------------------------------------------
# Cold-Chain Metrics (MKT, Excursions, Time-in-Range)
# ---------------------------------------------------------------------------

def compute_mkt_c(blocks: list[dict[str, Any]]) -> float | None:
    """Compute Mean Kinetic Temperature (°C) via Arrhenius equation."""
    if not blocks:
        return None
    exponent_terms = [
        math.exp(-DELTA_H_KJ_PER_MOL / (GAS_CONSTANT_KJ_PER_MOL_K * (float(b["temp_c"]) + 273.15)))
        for b in blocks
    ]
    mean_exp = sum(exponent_terms) / len(exponent_terms)
    mkt_k = (DELTA_H_KJ_PER_MOL / GAS_CONSTANT_KJ_PER_MOL_K) / (-math.log(mean_exp))
    return round(mkt_k - 273.15, 2)


def compute_excursions(blocks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group consecutive non-SAFE readings into excursion intervals."""
    excursions: list[dict[str, Any]] = []
    current: list[dict[str, Any]] = []

    def flush(run: list[dict[str, Any]]) -> None:
        if not run:
            return
        # Peak temperature is the reading furthest outside [2.0, 8.0]
        def severity(b: dict[str, Any]) -> float:
            t = float(b["temp_c"])
            if t > SAFE_TEMP_MAX_C:
                return t - SAFE_TEMP_MAX_C
            if t < SAFE_TEMP_MIN_C:
                return SAFE_TEMP_MIN_C - t
            return 0.0

        peak_block = max(run, key=severity)
        try:
            start_dt = parse_iso_utc(run[0]["timestamp"])
            end_dt = parse_iso_utc(run[-1]["timestamp"])
            duration_s = max(0, int(round((end_dt - start_dt).total_seconds())))
        except LedgerValidationError:
            duration_s = 0

        kinds = {b["status"] for b in run}
        kind = next(iter(kinds)) if len(kinds) == 1 else "MIXED_BREACH"
        excursions.append(
            {
                "start_block": run[0]["block_index"],
                "end_block": run[-1]["block_index"],
                "peak_temp": round(float(peak_block["temp_c"]), 2),
                "duration_seconds": duration_s,
                "kind": kind,
                "start_time": run[0]["timestamp"],
                "end_time": run[-1]["timestamp"],
                "block_count": len(run),
            }
        )

    for block in blocks:
        if block["status"] != "SAFE":
            current.append(block)
        else:
            flush(current)
            current = []
    flush(current)
    return excursions


def compute_metrics(blocks: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute dashboard summary metrics from an ordered list of blocks."""
    total = len(blocks)
    if total == 0:
        return {
            "total_blocks": 0,
            "breach_count": 0,
            "latest_temp": None,
            "latest_status": None,
            "time_in_range_pct": 100.0,
            "mkt_c": None,
            "excursions": [],
            "head_hash": GENESIS_PREV_HASH,
            "active_batch": DEFAULT_BATCH_ID,
            "active_device": DEFAULT_DEVICE_ID,
        }

    safe_count = sum(1 for b in blocks if b["status"] == "SAFE")
    breach_count = total - safe_count
    latest = blocks[-1]
    return {
        "total_blocks": total,
        "breach_count": breach_count,
        "latest_temp": round(float(latest["temp_c"]), 2),
        "latest_status": latest["status"],
        "time_in_range_pct": round((safe_count / total) * 100.0, 1),
        "mkt_c": compute_mkt_c(blocks),
        "excursions": compute_excursions(blocks),
        "head_hash": latest["current_hash"],
        "active_batch": latest["batch_id"],
        "active_device": latest["device_id"],
    }


# ---------------------------------------------------------------------------
# Demo Tamper & Reset Helpers (Direct SQLite Simulation)
# ---------------------------------------------------------------------------

def tamper_edit(
    block_index: int,
    new_temp_c: float | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
    anchor_path: str | Path = DEFAULT_ANCHOR_PATH,
) -> dict[str, Any]:
    """Raw SQL UPDATE of temp_c only, leaving hashes and signatures untouched."""
    del anchor_path  # Intentionally untouched
    with _LEDGER_LOCK:
        conn = _connect(db_path)
        try:
            _ensure_schema(conn)
            row = conn.execute(
                "SELECT * FROM ledger_blocks WHERE block_index = ?",
                (int(block_index),),
            ).fetchone()
            if row is None:
                raise LookupError(f"Block #{block_index} not found")
            current_temp = float(row["temp_c"])
            target_temp = (
                canonical_float(new_temp_c)
                if new_temp_c is not None
                else (4.0 if (current_temp > SAFE_TEMP_MAX_C or current_temp < SAFE_TEMP_MIN_C) else 14.8)
            )
            if target_temp == canonical_float(current_temp):
                target_temp = round(target_temp + 2.5, 2)
            conn.execute(
                "UPDATE ledger_blocks SET temp_c = ? WHERE block_index = ?",
                (target_temp, int(block_index)),
            )
            updated = conn.execute(
                "SELECT * FROM ledger_blocks WHERE block_index = ?",
                (int(block_index),),
            ).fetchone()
            return _row_to_dict(updated)
        finally:
            conn.close()


def tamper_edit_rehash(
    block_index: int,
    new_temp_c: float | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
    anchor_path: str | Path = DEFAULT_ANCHOR_PATH,
) -> dict[str, Any]:
    """Simulate a smart attacker without the device key: edit temp, rehash chain, overwrite anchor."""
    with _LEDGER_LOCK:
        conn = _connect(db_path)
        try:
            _ensure_schema(conn)
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows = [
                    _row_to_dict(r)
                    for r in conn.execute("SELECT * FROM ledger_blocks ORDER BY block_index ASC").fetchall()
                ]
                pos = next((i for i, r in enumerate(rows) if r["block_index"] == int(block_index)), None)
                if pos is None:
                    raise LookupError(f"Block #{block_index} not found")

                current_temp = rows[pos]["temp_c"]
                target_temp = (
                    canonical_float(new_temp_c)
                    if new_temp_c is not None
                    else (4.0 if (current_temp > SAFE_TEMP_MAX_C or current_temp < SAFE_TEMP_MIN_C) else 14.8)
                )
                if target_temp == canonical_float(current_temp):
                    target_temp = round(target_temp + 2.5, 2)

                rows[pos]["temp_c"] = target_temp
                rows[pos]["status"] = compute_status(target_temp)

                for i in range(pos, len(rows)):
                    r = rows[i]
                    r["prev_hash"] = GENESIS_PREV_HASH if i == 0 else rows[i - 1]["current_hash"]
                    r["current_hash"] = compute_block_hash(
                        block_index=r["block_index"],
                        timestamp=r["timestamp"],
                        batch_id=r["batch_id"],
                        device_id=r["device_id"],
                        location=r["location"],
                        temp_c=r["temp_c"],
                        humidity=r["humidity"],
                        status=r["status"],
                        device_sig=r["device_sig"],  # Attacker lacks device secret!
                        prev_hash=r["prev_hash"],
                    )
                    conn.execute(
                        """
                        UPDATE ledger_blocks
                        SET temp_c = ?, status = ?, prev_hash = ?, current_hash = ?
                        WHERE block_index = ?
                        """,
                        (r["temp_c"], r["status"], r["prev_hash"], r["current_hash"], r["block_index"]),
                    )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

        _write_anchor_atomic(anchor_path, len(rows), rows[-1]["current_hash"])
        return rows[pos]


def tamper_delete_block(
    block_index: int,
    db_path: str | Path = DEFAULT_DB_PATH,
    anchor_path: str | Path = DEFAULT_ANCHOR_PATH,
) -> dict[str, Any]:
    """Raw SQL DELETE of a specific block (anchor left untouched)."""
    del anchor_path
    with _LEDGER_LOCK:
        conn = _connect(db_path)
        try:
            _ensure_schema(conn)
            row = conn.execute(
                "SELECT * FROM ledger_blocks WHERE block_index = ?",
                (int(block_index),),
            ).fetchone()
            if row is None:
                raise LookupError(f"Block #{block_index} not found")
            conn.execute("DELETE FROM ledger_blocks WHERE block_index = ?", (int(block_index),))
            return _row_to_dict(row)
        finally:
            conn.close()


def tamper_truncate_tail(
    db_path: str | Path = DEFAULT_DB_PATH,
    anchor_path: str | Path = DEFAULT_ANCHOR_PATH,
) -> dict[str, Any]:
    """Raw SQL DELETE of the last block while leaving anchor.json untouched."""
    del anchor_path
    with _LEDGER_LOCK:
        conn = _connect(db_path)
        try:
            _ensure_schema(conn)
            row = conn.execute(
                "SELECT * FROM ledger_blocks ORDER BY block_index DESC LIMIT 1"
            ).fetchone()
            if row is None:
                raise LookupError("Ledger is empty; no tail block to truncate")
            conn.execute("DELETE FROM ledger_blocks WHERE block_index = ?", (int(row["block_index"]),))
            return _row_to_dict(row)
        finally:
            conn.close()


def reset_ledger(
    db_path: str | Path = DEFAULT_DB_PATH,
    anchor_path: str | Path = DEFAULT_ANCHOR_PATH,
) -> list[dict[str, Any]]:
    """Wipe database table and anchor file, then re-seed 5 clean blocks."""
    with _LEDGER_LOCK:
        conn = _connect(db_path)
        try:
            conn.execute("DROP TABLE IF EXISTS ledger_blocks")
            _ensure_schema(conn)
        finally:
            conn.close()
        path = _as_path(anchor_path)
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass
        return _seed_initial_blocks_unlocked(db_path, anchor_path)
