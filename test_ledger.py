"""Comprehensive pytest suite for VaxGuard cold-chain ledger (Phase 1)."""

from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import ledger


def _make_signed_reading(
    temp_c: float = 4.5,
    humidity: float = 55.0,
    device_id: str = "NODE-MCU-01",
    batch_id: str = "VAX-TEST-001",
    location: str = "Bengaluru Hub -> Tumakuru Clinic",
    timestamp: str | None = None,
) -> dict:
    ts = timestamp or ledger.format_iso_utc(datetime.now(timezone.utc))
    reading = {
        "timestamp": ts,
        "batch_id": batch_id,
        "device_id": device_id,
        "location": location,
        "temp_c": temp_c,
        "humidity": humidity,
    }
    reading["device_sig"] = ledger.sign_reading(reading, ledger.DEVICE_REGISTRY[device_id])
    return reading


def _paths(tmp_path: Path) -> tuple[Path, Path]:
    return tmp_path / "test_cold_chain.db", tmp_path / "test_anchor.json"


def test_genesis_linking_and_seeded_blocks(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=True)

    blocks = ledger.get_blocks(db_path)
    assert len(blocks) == 5
    assert blocks[0]["block_index"] == 0
    assert blocks[0]["prev_hash"] == "0" * 64
    assert blocks[0]["batch_id"] == "VAX-COV-2026-A"
    assert blocks[0]["device_id"] == "NODE-MCU-01"
    assert blocks[0]["location"] == "Bengaluru Hub -> Tumakuru Clinic"

    for i in range(1, len(blocks)):
        assert blocks[i]["block_index"] == i
        assert blocks[i]["prev_hash"] == blocks[i - 1]["current_hash"]
        assert 3.5 <= blocks[i]["temp_c"] <= 6.2
        assert blocks[i]["status"] == "SAFE"

    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert anchor["block_count"] == 5
    assert anchor["head_hash"] == blocks[-1]["current_hash"]

    result = ledger.verify_ledger(db_path, anchor_path)
    assert result["valid"] is True
    assert result["blocks_checked"] == 5
    assert result["tampered_blocks"] == []
    assert result["missing_blocks"] == []
    assert result["first_broken_index"] is None
    assert result["anchor_ok"] is True


def test_sqlite_float_round_trip_hash_stability(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=False)

    edge_values = [
        (3.10, 50.00),
        (5.00, 60.10),
        (7.99, 100.00),
        (-0.0, 0.0),
        (2.00, 45.55),
        (8.00, 33.33),
        (8.01, 40.00),
        (1.99, 41.20),
    ]
    for temp, hum in edge_values:
        r = _make_signed_reading(temp_c=temp, humidity=hum)
        ledger.append_block(**r, db_path=db_path, anchor_path=anchor_path)

    blocks = ledger.get_blocks(db_path)
    assert len(blocks) == len(edge_values)
    assert blocks[3]["temp_c"] == 0.0
    assert blocks[4]["status"] == "SAFE"
    assert blocks[5]["status"] == "SAFE"
    assert blocks[6]["status"] == "HEAT_BREACH"
    assert blocks[7]["status"] == "COLD_BREACH"

    res = ledger.verify_ledger(db_path, anchor_path)
    assert res["valid"] is True
    assert res["anchor_ok"] is True


def test_raw_temp_edit_detection(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=True)

    ledger.tamper_edit(2, new_temp_c=14.5, db_path=db_path, anchor_path=anchor_path)
    res = ledger.verify_ledger(db_path, anchor_path)

    assert res["valid"] is False
    assert res["first_broken_index"] == 2
    assert 2 in res["tampered_blocks"]
    assert "hash_mismatch" in res["details"]["2"]
    assert "bad_signature" in res["details"]["2"]


def test_raw_status_flip_detection(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=True)

    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE ledger_blocks SET status = 'HEAT_BREACH' WHERE block_index = 1")
    conn.commit()
    conn.close()

    res = ledger.verify_ledger(db_path, anchor_path)
    assert res["valid"] is False
    assert res["first_broken_index"] == 1
    assert "hash_mismatch" in res["details"]["1"]
    assert "bad_signature" not in res["details"]["1"]


def test_smart_attacker_edit_rehash_caught_by_signature(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=True)

    ledger.tamper_edit_rehash(2, new_temp_c=12.9, db_path=db_path, anchor_path=anchor_path)
    res = ledger.verify_ledger(db_path, anchor_path)

    assert res["valid"] is False
    assert res["anchor_ok"] is True
    assert res["missing_blocks"] == []
    assert res["tampered_blocks"] == [2]
    assert res["first_broken_index"] == 2
    assert res["details"]["2"] == ["bad_signature"]
    assert "signature" in res["reason"].lower()


def test_middle_block_deletion_detection(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=True)

    ledger.tamper_delete_block(2, db_path=db_path, anchor_path=anchor_path)
    res = ledger.verify_ledger(db_path, anchor_path)

    assert res["valid"] is False
    assert res["anchor_ok"] is False
    assert 2 in res["missing_blocks"]
    assert "missing_block" in res["details"]["2"]
    assert "link_broken" in res["details"]["3"]
    assert res["first_broken_index"] == 2


def test_tail_truncation_caught_by_anchor(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=True)

    ledger.tamper_truncate_tail(db_path=db_path, anchor_path=anchor_path)
    res = ledger.verify_ledger(db_path, anchor_path)

    assert res["valid"] is False
    assert res["anchor_ok"] is False
    assert 4 in res["missing_blocks"]
    assert "anchor_mismatch" in res["details"]["4"]
    assert "missing_block" in res["details"]["4"]
    assert res["first_broken_index"] == 4


def test_50_concurrent_threaded_appends(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=False)

    base_time = datetime.now(timezone.utc).replace(microsecond=0)

    def worker(i: int) -> dict:
        device_id = "NODE-MCU-01" if i % 2 == 0 else "NODE-MCU-02"
        reading = _make_signed_reading(
            temp_c=round(3.0 + (i % 40) * 0.1, 2),
            humidity=round(45.0 + (i % 20) * 0.5, 2),
            device_id=device_id,
            timestamp=ledger.format_iso_utc(base_time + timedelta(seconds=i)),
        )
        return ledger.append_block(**reading, db_path=db_path, anchor_path=anchor_path)

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(worker, range(50)))

    assert len(results) == 50
    blocks = ledger.get_blocks(db_path)
    assert len(blocks) == 50
    assert [b["block_index"] for b in blocks] == list(range(50))

    res = ledger.verify_ledger(db_path, anchor_path)
    assert res["valid"] is True
    assert res["blocks_checked"] == 50
    assert res["anchor_ok"] is True


def test_invalid_inputs_rejected(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=False)

    # Temp 999
    with pytest.raises(ledger.LedgerValidationError):
        r = _make_signed_reading(temp_c=999.0)
        ledger.append_block(**r, db_path=db_path, anchor_path=anchor_path)

    # NaN / Inf
    for bad_temp in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ledger.LedgerValidationError):
            ledger.append_block(
                timestamp=ledger.format_iso_utc(),
                batch_id="VAX-1",
                device_id="NODE-MCU-01",
                location="Hub",
                temp_c=bad_temp,
                humidity=50.0,
                device_sig="0" * 64,
                db_path=db_path,
                anchor_path=anchor_path,
            )

    # Humidity out of range
    with pytest.raises(ledger.LedgerValidationError):
        r = _make_signed_reading(humidity=150.0)
        ledger.append_block(**r, db_path=db_path, anchor_path=anchor_path)

    # Unknown device
    with pytest.raises(ledger.UnknownDeviceError):
        ledger.append_block(
            timestamp=ledger.format_iso_utc(),
            batch_id="VAX-1",
            device_id="ROGUE-DEVICE-99",
            location="Hub",
            temp_c=4.0,
            humidity=50.0,
            device_sig="0" * 64,
            db_path=db_path,
            anchor_path=anchor_path,
        )

    # Bad signature
    r = _make_signed_reading(temp_c=4.0)
    r["device_sig"] = "a" * 64
    with pytest.raises(ledger.SignatureError):
        ledger.append_block(**r, db_path=db_path, anchor_path=anchor_path)

    assert len(ledger.get_blocks(db_path)) == 0


def test_cold_chain_metrics_mkt_and_excursions(tmp_path: Path) -> None:
    db_path, anchor_path = _paths(tmp_path)
    ledger.init_db(db_path, anchor_path, seed=False)

    # Constant temp MKT identity
    base = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
    const_blocks = []
    for i in range(4):
        r = _make_signed_reading(temp_c=5.0, timestamp=ledger.format_iso_utc(base + timedelta(minutes=i)))
        const_blocks.append(ledger.append_block(**r, db_path=db_path, anchor_path=anchor_path))

    assert ledger.compute_mkt_c(const_blocks) == 5.0

    # Add an excursion run (heat breach) and a recovery block
    excursion_temps = [9.0, 11.5, 10.2, 5.4, 0.8]
    for i, t in enumerate(excursion_temps, start=4):
        r = _make_signed_reading(temp_c=t, timestamp=ledger.format_iso_utc(base + timedelta(minutes=i)))
        ledger.append_block(**r, db_path=db_path, anchor_path=anchor_path)

    blocks = ledger.get_blocks(db_path)
    metrics = ledger.compute_metrics(blocks)
    arith_mean = sum(b["temp_c"] for b in blocks) / len(blocks)

    assert metrics["total_blocks"] == 9
    assert metrics["breach_count"] == 4
    assert metrics["latest_temp"] == 0.8
    assert metrics["mkt_c"] > arith_mean
    assert metrics["time_in_range_pct"] == round((5 / 9) * 100.0, 1)

    excursions = metrics["excursions"]
    assert len(excursions) == 2
    assert excursions[0]["start_block"] == 4
    assert excursions[0]["end_block"] == 6
    assert excursions[0]["peak_temp"] == 11.5
    assert excursions[0]["duration_seconds"] == 120
    assert excursions[0]["kind"] == "HEAT_BREACH"
    assert excursions[1]["start_block"] == 8
    assert excursions[1]["end_block"] == 8
    assert excursions[1]["peak_temp"] == 0.8
    assert excursions[1]["kind"] == "COLD_BREACH"


# ---------------------------------------------------------------------------
# Phase 2: FastAPI Backend & Demo Endpoint Tests
# ---------------------------------------------------------------------------

def _make_test_client(tmp_path: Path):
    from fastapi.testclient import TestClient
    import main

    db_path, anchor_path = _paths(tmp_path)
    main.app.state.db_path = db_path
    main.app.state.anchor_path = anchor_path
    ledger.reset_ledger(db_path, anchor_path)
    return TestClient(main.app), db_path, anchor_path


def test_api_ledger_and_export(tmp_path: Path) -> None:
    client, _, _ = _make_test_client(tmp_path)
    resp = client.get("/api/ledger?limit=200")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["blocks"]) == 5
    summary = data["summary"]
    for key in (
        "total_blocks",
        "breach_count",
        "latest_temp",
        "time_in_range_pct",
        "mkt_c",
        "excursions",
        "head_hash",
        "active_batch",
        "active_device",
    ):
        assert key in summary
    assert summary["total_blocks"] == 5

    exp = client.get("/api/export")
    assert exp.status_code == 200
    assert "attachment" in exp.headers.get("content-disposition", "").lower()
    report = exp.json()
    assert set(report.keys()) == {"generated_at", "head_hash", "blocks", "verification"}
    assert len(report["blocks"]) == 5
    assert report["verification"]["valid"] is True


def test_api_log_validation_and_security(tmp_path: Path) -> None:
    client, _, _ = _make_test_client(tmp_path)

    # Valid reading with spoofed client status -> server must ignore and compute SAFE
    valid = _make_signed_reading(temp_c=4.4, humidity=50.5)
    valid["status"] = "COLD_BREACH"
    r = client.post("/api/log", json=valid)
    assert r.status_code == 200
    assert r.json()["status"] == "SAFE"
    assert r.json()["block_index"] == 5

    # Invalid signature -> 401
    bad_sig = _make_signed_reading(temp_c=4.4)
    bad_sig["device_sig"] = "f" * 64
    assert client.post("/api/log", json=bad_sig).status_code == 401

    # Stale timestamp (>10 min) -> 422
    stale_ts = ledger.format_iso_utc(datetime.now(timezone.utc) - timedelta(minutes=15))
    stale = _make_signed_reading(temp_c=4.4, timestamp=stale_ts)
    assert client.post("/api/log", json=stale).status_code == 422

    # Out of range temp -> 422
    hot = _make_signed_reading(temp_c=95.0)
    assert client.post("/api/log", json=hot).status_code == 422

    # Out of range humidity -> 422
    wet = _make_signed_reading(humidity=120.0)
    assert client.post("/api/log", json=wet).status_code == 422

    # Unknown device -> 422
    unknown = _make_signed_reading(temp_c=4.4)
    unknown["device_id"] = "NODE-FAKE-99"
    assert client.post("/api/log", json=unknown).status_code == 422

    # NaN temp in JSON body -> 422
    nan_resp = client.post(
        "/api/log",
        content='{"timestamp":"%s","batch_id":"B","device_id":"NODE-MCU-01","location":"L","temp_c":NaN,"humidity":50,"device_sig":"abc"}'
        % ledger.format_iso_utc(),
        headers={"Content-Type": "application/json"},
    )
    assert nan_resp.status_code == 422


def test_api_demo_readings_scenarios_tamper_and_reset(tmp_path: Path) -> None:
    client, _, _ = _make_test_client(tmp_path)

    assert client.get("/api/demo/status").json()["demo_mode"] is True

    # Normal, heat_breach, cold_breach, auto readings
    assert client.post("/api/demo/reading", json={"kind": "normal"}).json()["status"] == "SAFE"
    assert client.post("/api/demo/reading", json={"kind": "heat_breach"}).json()["status"] == "HEAT_BREACH"
    assert client.post("/api/demo/reading", json={"kind": "cold_breach"}).json()["status"] == "COLD_BREACH"
    assert client.post("/api/demo/reading", json={"kind": "auto"}).status_code == 200
    assert client.get("/api/verify").json()["valid"] is True

    # Scenarios
    for name in ("door_open", "compressor_failure", "power_cut"):
        resp = client.post(f"/api/demo/scenario/{name}")
        assert resp.status_code == 200
        assert resp.json()["count"] >= 6
    assert client.post("/api/demo/scenario/nonexistent").status_code == 400
    assert client.get("/api/verify").json()["valid"] is True

    # Tamper: edit
    assert client.post("/api/demo/reset").status_code == 200
    assert client.post("/api/demo/tamper", json={"mode": "edit", "block_index": 2}).status_code == 200
    v_edit = client.get("/api/verify").json()
    assert v_edit["valid"] is False
    assert "hash_mismatch" in v_edit["details"]["2"]

    # Tamper: edit_rehash (smart attacker)
    assert client.post("/api/demo/reset").status_code == 200
    assert client.post("/api/demo/tamper", json={"mode": "edit_rehash", "block_index": 2}).status_code == 200
    v_rehash = client.get("/api/verify").json()
    assert v_rehash["valid"] is False
    assert v_rehash["anchor_ok"] is True
    assert v_rehash["details"]["2"] == ["bad_signature"]

    # Tamper: delete_block
    assert client.post("/api/demo/reset").status_code == 200
    assert client.post("/api/demo/tamper", json={"mode": "delete_block", "block_index": 2}).status_code == 200
    v_del = client.get("/api/verify").json()
    assert v_del["valid"] is False
    assert 2 in v_del["missing_blocks"]

    # Tamper: truncate_tail
    assert client.post("/api/demo/reset").status_code == 200
    assert client.post("/api/demo/tamper", json={"mode": "truncate_tail"}).status_code == 200
    v_tail = client.get("/api/verify").json()
    assert v_tail["valid"] is False
    assert v_tail["anchor_ok"] is False
    assert 4 in v_tail["missing_blocks"]


def test_api_demo_mode_disabled_returns_404(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, _ = _make_test_client(tmp_path)
    monkeypatch.setenv("DEMO_MODE", "0")

    assert client.get("/api/demo/status").status_code == 404
    assert client.post("/api/demo/reading", json={"kind": "normal"}).status_code == 404
    assert client.post("/api/demo/scenario/door_open").status_code == 404
    assert client.post("/api/demo/tamper", json={"mode": "truncate_tail"}).status_code == 404
    assert client.post("/api/demo/reset").status_code == 404
