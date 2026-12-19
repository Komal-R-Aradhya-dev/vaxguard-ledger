"""VaxGuard FastAPI application and REST routes."""

from __future__ import annotations

import json
import math
import os
import random
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

import ledger

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
MAX_CLOCK_SKEW_SECONDS = 600  # ±10 minutes


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------

class TelemetryInput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    timestamp: str
    batch_id: str = Field(..., min_length=1, max_length=128)
    device_id: str = Field(..., min_length=1, max_length=128)
    location: str = Field(..., min_length=1, max_length=256)
    temp_c: float
    humidity: float
    device_sig: str = Field(..., min_length=1, max_length=256)

    @field_validator("temp_c")
    @classmethod
    def validate_temp(cls, v: float) -> float:
        if isinstance(v, bool) or not math.isfinite(v):
            raise ValueError("temp_c must be a finite number")
        if not (ledger.TEMP_VALID_MIN_C <= v <= ledger.TEMP_VALID_MAX_C):
            raise ValueError(
                f"temp_c must be between {ledger.TEMP_VALID_MIN_C} and {ledger.TEMP_VALID_MAX_C}"
            )
        return round(float(v), 2)

    @field_validator("humidity")
    @classmethod
    def validate_humidity(cls, v: float) -> float:
        if isinstance(v, bool) or not math.isfinite(v):
            raise ValueError("humidity must be a finite number")
        if not (ledger.HUMIDITY_VALID_MIN <= v <= ledger.HUMIDITY_VALID_MAX):
            raise ValueError(
                f"humidity must be between {ledger.HUMIDITY_VALID_MIN} and {ledger.HUMIDITY_VALID_MAX}"
            )
        return round(float(v), 2)

    @field_validator("device_id")
    @classmethod
    def validate_device_id(cls, v: str) -> str:
        if v not in ledger.DEVICE_REGISTRY:
            raise ValueError(f"Unregistered device_id: {v}")
        return v

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, v: str) -> str:
        try:
            dt = ledger.parse_iso_utc(v)
        except ledger.LedgerValidationError as exc:
            raise ValueError(str(exc)) from exc
        now = datetime.now(timezone.utc)
        if abs((now - dt).total_seconds()) > MAX_CLOCK_SKEW_SECONDS:
            raise ValueError("timestamp must be within 10 minutes of server UTC time")
        return v


class DemoReadingRequest(BaseModel):
    kind: Literal["normal", "heat_breach", "cold_breach", "auto"] = "normal"


class DemoTamperRequest(BaseModel):
    mode: Literal["edit", "edit_rehash", "delete_block", "truncate_tail"]
    block_index: int | None = None
    new_temp_c: float | None = None

    @field_validator("new_temp_c")
    @classmethod
    def validate_new_temp(cls, v: float | None) -> float | None:
        if v is None:
            return None
        if not math.isfinite(v):
            raise ValueError("new_temp_c must be a finite number")
        if not (ledger.TEMP_VALID_MIN_C <= v <= ledger.TEMP_VALID_MAX_C):
            raise ValueError(
                f"new_temp_c must be between {ledger.TEMP_VALID_MIN_C} and {ledger.TEMP_VALID_MAX_C}"
            )
        return round(float(v), 2)


# ---------------------------------------------------------------------------
# App Lifecycle & Shared Helpers
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(application: FastAPI):
    if not hasattr(application.state, "db_path"):
        application.state.db_path = ledger.DEFAULT_DB_PATH
    if not hasattr(application.state, "anchor_path"):
        application.state.anchor_path = ledger.DEFAULT_ANCHOR_PATH
    ledger.init_db(application.state.db_path, application.state.anchor_path, seed=True)
    yield


app = FastAPI(
    title="VaxGuard: Tamper-Aware Cold-Chain Ledger",
    version="2.1.0",
    lifespan=lifespan,
)
app.state.db_path = ledger.DEFAULT_DB_PATH
app.state.anchor_path = ledger.DEFAULT_ANCHOR_PATH


def _sanitize_json(obj: Any) -> Any:
    if isinstance(obj, float) and not math.isfinite(obj):
        return str(obj)
    if isinstance(obj, dict):
        return {k: _sanitize_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_json(item) for item in obj]
    if isinstance(obj, Exception):
        return str(obj)
    return obj


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    del request
    return JSONResponse(status_code=422, content={"detail": _sanitize_json(exc.errors())})

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _paths() -> tuple[Path, Path]:
    return Path(app.state.db_path), Path(app.state.anchor_path)


def _require_demo_mode() -> None:
    if os.getenv("DEMO_MODE", "1") == "0":
        raise HTTPException(status_code=404, detail="Demo mode is disabled")


def ingest_telemetry(payload: TelemetryInput, db_path: Path, anchor_path: Path) -> dict[str, Any]:
    """Single canonical ingestion path shared by /api/log and demo endpoints."""
    try:
        return ledger.append_block(
            timestamp=payload.timestamp,
            batch_id=payload.batch_id,
            device_id=payload.device_id,
            location=payload.location,
            temp_c=payload.temp_c,
            humidity=payload.humidity,
            device_sig=payload.device_sig,
            db_path=db_path,
            anchor_path=anchor_path,
        )
    except ledger.SignatureError as exc:
        raise HTTPException(status_code=401, detail="Invalid device HMAC signature") from exc
    except ledger.LedgerValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _build_signed_demo_payload(
    temp_c: float,
    humidity: float | None = None,
    timestamp: str | None = None,
    device_id: str = ledger.DEFAULT_DEVICE_ID,
    batch_id: str = ledger.DEFAULT_BATCH_ID,
    location: str = ledger.DEFAULT_LOCATION,
) -> TelemetryInput:
    ts = timestamp or ledger.format_iso_utc()
    hum = round(humidity if humidity is not None else random.uniform(49.0, 58.0), 2)
    reading = {
        "timestamp": ts,
        "batch_id": batch_id,
        "device_id": device_id,
        "location": location,
        "temp_c": round(float(temp_c), 2),
        "humidity": hum,
    }
    secret = ledger.DEVICE_REGISTRY[device_id]
    reading["device_sig"] = ledger.sign_reading(reading, secret)
    return TelemetryInput(**reading)


# ---------------------------------------------------------------------------
# Core Routes
# ---------------------------------------------------------------------------

@app.get("/")
def serve_dashboard() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard file not found")
    return FileResponse(index_path)


@app.get("/api/ledger")
def api_get_ledger(limit: int = Query(200, ge=1, le=2000)) -> dict[str, Any]:
    db_path, _ = _paths()
    all_blocks = ledger.get_blocks(db_path)
    summary = ledger.compute_metrics(all_blocks)
    blocks = all_blocks[-limit:] if len(all_blocks) > limit else all_blocks
    return {"blocks": blocks, "summary": summary}


@app.post("/api/log")
def api_log_reading(payload: TelemetryInput) -> dict[str, Any]:
    db_path, anchor_path = _paths()
    return ingest_telemetry(payload, db_path, anchor_path)


@app.get("/api/verify")
def api_verify_ledger() -> dict[str, Any]:
    db_path, anchor_path = _paths()
    return ledger.verify_ledger(db_path, anchor_path)


@app.get("/api/export")
def api_export_audit() -> Response:
    db_path, anchor_path = _paths()
    blocks = ledger.get_blocks(db_path)
    verification = ledger.verify_ledger(db_path, anchor_path)
    head_hash = blocks[-1]["current_hash"] if blocks else ledger.GENESIS_PREV_HASH
    report = {
        "generated_at": ledger.format_iso_utc(),
        "head_hash": head_hash,
        "blocks": blocks,
        "verification": verification,
    }
    body = json.dumps(report, indent=2)
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="vaxguard-audit-report.json"',
        },
    )


# ---------------------------------------------------------------------------
# Demo Routes (disabled when DEMO_MODE=0)
# ---------------------------------------------------------------------------

@app.get("/api/demo/status")
def api_demo_status() -> dict[str, Any]:
    _require_demo_mode()
    return {"demo_mode": True}


@app.post("/api/demo/reading")
def api_demo_reading(req: DemoReadingRequest) -> dict[str, Any]:
    _require_demo_mode()
    db_path, anchor_path = _paths()

    if req.kind == "normal":
        temp_c = round(random.uniform(3.2, 6.8), 2)
    elif req.kind == "heat_breach":
        temp_c = 11.5
    elif req.kind == "cold_breach":
        temp_c = 0.5
    else:  # "auto" random walk from last temperature
        existing = ledger.get_blocks(db_path, limit=1)
        last_temp = float(existing[-1]["temp_c"]) if existing else 4.8
        # Gentle mean-reverting random walk toward 5.0°C with occasional mild drift
        drift = (5.0 - last_temp) * 0.18 + random.uniform(-0.85, 0.85)
        temp_c = round(max(0.2, min(12.5, last_temp + drift)), 2)

    payload = _build_signed_demo_payload(temp_c=temp_c)
    return ingest_telemetry(payload, db_path, anchor_path)


SCENARIO_PROFILES: dict[str, tuple[list[float], int]] = {
    "door_open": ([5.4, 7.6, 9.2, 8.9, 6.8, 5.1], 15),
    "compressor_failure": ([5.2, 6.4, 7.6, 8.8, 10.0, 11.2, 12.4, 13.6], 15),
    "power_cut": ([5.0, 6.2, 7.5, 8.7, 9.9, 11.1, 12.1], 20),
}


@app.post("/api/demo/scenario/{name}")
def api_demo_scenario(name: str) -> dict[str, Any]:
    _require_demo_mode()
    profile = SCENARIO_PROFILES.get(name)
    if profile is None:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scenario '{name}'. Valid options: {', '.join(SCENARIO_PROFILES)}",
        )
    temps, step_seconds = profile
    db_path, anchor_path = _paths()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    appended: list[dict[str, Any]] = []
    for i, t in enumerate(temps):
        ts = ledger.format_iso_utc(now - timedelta(seconds=(len(temps) - 1 - i) * step_seconds))
        hum = round(52.0 + i * 1.1, 2)
        payload = _build_signed_demo_payload(temp_c=t, humidity=hum, timestamp=ts)
        appended.append(ingest_telemetry(payload, db_path, anchor_path))
    return {"scenario": name, "count": len(appended), "blocks": appended}


@app.post("/api/demo/tamper")
def api_demo_tamper(req: DemoTamperRequest) -> dict[str, Any]:
    _require_demo_mode()
    db_path, anchor_path = _paths()

    if req.mode in {"edit", "edit_rehash", "delete_block"} and req.block_index is None:
        raise HTTPException(status_code=422, detail=f"block_index is required for mode '{req.mode}'")

    try:
        if req.mode == "edit":
            block = ledger.tamper_edit(req.block_index, req.new_temp_c, db_path, anchor_path)
            return {"ok": True, "mode": req.mode, "block_index": req.block_index, "block": block}
        if req.mode == "edit_rehash":
            block = ledger.tamper_edit_rehash(req.block_index, req.new_temp_c, db_path, anchor_path)
            return {"ok": True, "mode": req.mode, "block_index": req.block_index, "block": block}
        if req.mode == "delete_block":
            block = ledger.tamper_delete_block(req.block_index, db_path, anchor_path)
            return {"ok": True, "mode": req.mode, "block_index": req.block_index, "block": block}
        if req.mode == "truncate_tail":
            block = ledger.tamper_truncate_tail(db_path, anchor_path)
            return {"ok": True, "mode": req.mode, "block_index": block["block_index"], "block": block}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ledger.LedgerValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    raise HTTPException(status_code=400, detail=f"Unsupported tamper mode: {req.mode}")


@app.post("/api/demo/reset")
def api_demo_reset() -> dict[str, Any]:
    _require_demo_mode()
    db_path, anchor_path = _paths()
    blocks = ledger.reset_ledger(db_path, anchor_path)
    return {"ok": True, "count": len(blocks), "blocks": blocks}
