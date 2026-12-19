"""Standalone virtual IoT node simulator for VaxGuard Cold-Chain Ledger.

Signs telemetry readings with HMAC-SHA256 using the device secret and POSTs
them to /api/log at a fixed interval.

Examples:
    python simulator.py
    python simulator.py --device NODE-MCU-02 --batch VAX-POLIO-2026-B --heat-after 5
    python simulator.py --count 3 --interval 1.0 --heat-after 1
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import time
from datetime import datetime, timezone

import requests

import ledger


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="VaxGuard virtual IoT cold-chain sensor node")
    parser.add_argument(
        "--device",
        default=ledger.DEFAULT_DEVICE_ID,
        help=f"Registered device ID (default: {ledger.DEFAULT_DEVICE_ID})",
    )
    parser.add_argument(
        "--batch",
        default=ledger.DEFAULT_BATCH_ID,
        help=f"Vaccine batch ID (default: {ledger.DEFAULT_BATCH_ID})",
    )
    parser.add_argument(
        "--location",
        default=ledger.DEFAULT_LOCATION,
        help="Transit route / location label",
    )
    parser.add_argument(
        "--url",
        default="http://localhost:8000",
        help="Base URL of the VaxGuard server (default: http://localhost:8000)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=3.0,
        help="Seconds between readings (default: 3.0)",
    )
    parser.add_argument(
        "--heat-after",
        type=int,
        default=0,
        help="Optional: switch to heat breach temps (10.5–12.5°C) after N normal readings (0 = never)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Optional: stop after sending N readings (0 = run continuously)",
    )
    return parser.parse_args()


def resolve_device_secret(device_id: str) -> str:
    env_name = "VAXGUARD_KEY_" + device_id.replace("-", "_").upper()
    env_val = os.getenv(env_name)
    if env_val:
        return env_val
    secret = ledger.DEVICE_REGISTRY.get(device_id)
    if secret is None:
        raise ValueError(
            f"Unknown device '{device_id}'. Registered devices: {', '.join(ledger.DEVICE_REGISTRY)}"
        )
    return secret


def main() -> int:
    args = parse_args()
    try:
        secret = resolve_device_secret(args.device)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    endpoint = args.url.rstrip("/") + "/api/log"
    print(f"[VaxGuard Simulator] device={args.device} batch={args.batch} -> {endpoint}")
    if args.heat_after > 0:
        print(f"[VaxGuard Simulator] Will trigger HEAT_BREACH readings after {args.heat_after} normal reading(s).")

    sent = 0
    temp_c = random.uniform(3.8, 5.8)

    try:
        while args.count == 0 or sent < args.count:
            sent += 1
            if args.heat_after > 0 and sent > args.heat_after:
                temp_c = round(random.uniform(10.5, 12.5), 2)
            else:
                drift = (4.8 - temp_c) * 0.25 + random.uniform(-0.55, 0.55)
                temp_c = round(max(2.3, min(7.7, temp_c + drift)), 2)

            humidity = round(random.uniform(49.0, 58.0), 2)
            ts = ledger.format_iso_utc(datetime.now(timezone.utc))
            reading = {
                "timestamp": ts,
                "batch_id": args.batch,
                "device_id": args.device,
                "location": args.location,
                "temp_c": temp_c,
                "humidity": humidity,
            }
            reading["device_sig"] = ledger.sign_reading(reading, secret)

            try:
                resp = requests.post(endpoint, json=reading, timeout=10)
                if resp.status_code == 200:
                    block = resp.json()
                    print(
                        f"[{sent}] Block #{block['block_index']} | "
                        f"{block['temp_c']:.2f}°C | {block['status']} | "
                        f"hash={block['current_hash'][:12]}..."
                    )
                else:
                    print(f"[{sent}] HTTP {resp.status_code}: {resp.text}", file=sys.stderr)
            except requests.RequestException as exc:
                print(f"[{sent}] Connection error: {exc}", file=sys.stderr)

            if args.count == 0 or sent < args.count:
                time.sleep(max(0.05, args.interval))
    except KeyboardInterrupt:
        print("\n[VaxGuard Simulator] Stopped by user.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
