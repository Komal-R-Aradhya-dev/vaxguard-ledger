"""Generate VaxGuard's complete 1080p demo walkthrough video.

Opens with a crisp ~40-second animated Problem Statement Explainer
(`ps_explainer.html`) synced to neural TTS voiceover, crossfades seamlessly
into the live 3D Aerospace Telemetry Console (`http://localhost:8000`), and
produces `vaxguard_demo_walkthrough.mp4` (1920x1080, AAC audio, <= 5:00).

Usage:
    python generate_demo_video.py
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

import edge_tts
import imageio_ffmpeg
import requests
from playwright.sync_api import Page, sync_playwright

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
EXPLAINER_HTML = BASE_DIR / "ps_explainer.html"
OUTPUT_MP4 = BASE_DIR / "vaxguard_demo_walkthrough.mp4"
BUILD_DIR = BASE_DIR / "_video_build"
SERVER_URL = "http://localhost:8000"

VOICE_NAME = "en-US-AndrewNeural"
VOICE_RATE = "+5%"
XFADE_SEC = 0.6

WIDTH = 1920
HEIGHT = 1080
FPS = 30

# 4 Animated Problem Statement Explainer Beats (~40s total)
EXPLAINER_BEATS: list[dict] = [
    {
        "id": "beat1",
        "beat_num": 1,
        "min_sec": 9.2,
        "text": (
            "Vaccines traveling from Bengaluru Hub to Tumakuru Clinic must stay "
            "strictly between two and eight degrees Celsius to remain potent."
        ),
    },
    {
        "id": "beat2",
        "beat_num": 2,
        "min_sec": 9.5,
        "text": (
            "When a cooling unit fails mid-route, temperatures surge past twelve degrees. "
            "The vials look identical, causing silent potency loss."
        ),
    },
    {
        "id": "beat3",
        "beat_num": 3,
        "min_sec": 10.5,
        "text": (
            "Worse, anyone with database access can rewrite twelve-point-four back to four-point-five "
            "and flip the status to safe. Standard dashboards are blind to tampering."
        ),
    },
    {
        "id": "beat4",
        "beat_num": 4,
        "min_sec": 10.5,
        "text": (
            "Enter VaxGuard: three locking layers—a SHA-256 hash chain, HMAC device signatures, "
            "and an external head anchor. Let's jump straight into the live console."
        ),
    },
]

# 6 Live Dashboard Walkthrough Scenes (concise, zero repetition of Problem Statement)
DASHBOARD_SCENES: list[dict] = [
    {
        "id": "scene1",
        "text": (
            "Here is the live VaxGuard telemetry console running completely offline. "
            "On the right, our interactive Three.js cold-box digital twin mirrors the six-vial cargo array. "
            "Dragging orbits smoothly in real time. "
            "At the top, the instrument strip shows five seeded readings holding at 6.20 degrees Celsius. "
            "Clicking Verify Integrity launches a left-to-right scan sweep, locking all five blocks emerald."
        ),
    },
    {
        "id": "scene2",
        "text": (
            "Now let's trigger a thermal breach. "
            "Logging a heat breach at 11.5 degrees swings the envelope gauge needle past the eight-degree limit "
            "and shifts the 3D digital twin into pulsing crimson heat-breach mode. "
            "Running the Door Open scenario appends a realistic spike and recovery onto the Chart.js series, "
            "updating Mean Kinetic Temperature and recording both excursions immediately."
        ),
    },
    {
        "id": "scene3",
        "text": (
            "Time for Red-Team Attack one: a naive database edit. "
            "Clicking block two in the hash-chain pipeline loads it into the Threat Lab and expands its cryptographic drawer. "
            "Editing the stored value directly in SQLite and running Verify Integrity triggers crimson corner reticles, "
            "flips the 3D twin to Integrity Compromised, and flags block two with both hash mismatch and bad signature."
        ),
    },
    {
        "id": "scene4",
        "text": (
            "Attack two simulates a smart insider who edits block two, recomputes every downstream hash, "
            "and even overwrites the external anchor. "
            "When we verify, the hash and link badges stay green—but the signature badge snaps red on block two. "
            "Because the attacker lacks the IoT device's secret key, VaxGuard catches the forgery immediately."
        ),
    },
    {
        "id": "scene5",
        "text": (
            "Next, deletion attacks. "
            "Deleting block two leaves an obvious gap in the pipeline, flashing missing block two "
            "and breaking the link at block three. "
            "Resetting and truncating the final block is caught by our external anchor file, "
            "exposing the missing tail block even when the remaining chain looks internally valid."
        ),
    },
    {
        "id": "scene6",
        "text": (
            "Finally, after resetting to a clean baseline and confirming full verification, "
            "one click exports a complete JSON audit report containing every block and cryptographic proof. "
            "VaxGuard combines live 3D telemetry with verifiable integrity, end to end. Thanks for watching."
        ),
    },
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_ffmpeg() -> str:
    return imageio_ffmpeg.get_ffmpeg_exe()


def find_chromium_executable() -> str | None:
    local_app = os.environ.get("LOCALAPPDATA", "")
    candidates = [
        Path(local_app) / "ms-playwright" / "chromium-1254" / "chrome-win64" / "chrome.exe",
        Path(local_app) / "ms-playwright" / "chromium-1254" / "chrome-win" / "chrome.exe",
    ]
    ms_dir = Path(local_app) / "ms-playwright"
    if ms_dir.exists():
        for exe in sorted(ms_dir.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            candidates.insert(0, exe)
    for path in candidates:
        if path.exists():
            return str(path)
    return None


def probe_duration(path: Path) -> float:
    ff = get_ffmpeg()
    proc = subprocess.run(
        [ff, "-hide_banner", "-i", str(path)],
        capture_output=True,
        text=True,
    )
    match = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", proc.stderr)
    if not match:
        raise RuntimeError(f"Could not parse duration for {path}:\n{proc.stderr}")
    hours, minutes, seconds = int(match.group(1)), int(match.group(2)), float(match.group(3))
    return hours * 3600 + minutes * 60 + seconds


def probe_media_info(path: Path) -> str:
    ff = get_ffmpeg()
    proc = subprocess.run([ff, "-hide_banner", "-i", str(path)], capture_output=True, text=True)
    return proc.stderr


def wait_until(target_wall: float) -> None:
    remaining = target_wall - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)


def ensure_server() -> subprocess.Popen | None:
    try:
        r = requests.get(f"{SERVER_URL}/api/ledger?limit=5", timeout=2)
        if r.status_code == 200:
            print(f"[Server] Using already-running server at {SERVER_URL}")
            return None
    except requests.RequestException:
        pass

    print(f"[Server] Starting uvicorn at {SERVER_URL}...")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "main:app", "--port", "8000"],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(40):
        time.sleep(0.25)
        try:
            r = requests.get(f"{SERVER_URL}/api/ledger?limit=5", timeout=2)
            if r.status_code == 200:
                print("[Server] Ready.")
                return proc
        except requests.RequestException:
            continue
    proc.terminate()
    raise RuntimeError("Timed out waiting for VaxGuard FastAPI server to start.")


def reset_demo_state() -> None:
    r = requests.post(f"{SERVER_URL}/api/demo/reset", timeout=10)
    r.raise_for_status()


# ---------------------------------------------------------------------------
# Voiceover Synthesis (edge-tts)
# ---------------------------------------------------------------------------

async def _synthesize_one(text: str, out_path: Path) -> None:
    communicate = edge_tts.Communicate(text=text, voice=VOICE_NAME, rate=VOICE_RATE)
    await communicate.save(str(out_path))


async def synthesize_all_voiceovers(audio_dir: Path) -> tuple[dict[str, Path], dict[str, float]]:
    audio_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    durations: dict[str, float] = {}

    all_items = EXPLAINER_BEATS + DASHBOARD_SCENES
    print(f"[TTS] Synthesizing {len(all_items)} voiceover clips with {VOICE_NAME}...")
    for item in all_items:
        cid = item["id"]
        out_path = audio_dir / f"{cid}.mp3"
        await _synthesize_one(item["text"], out_path)
        dur = probe_duration(out_path)
        paths[cid] = out_path
        durations[cid] = dur
        print(f"  - {cid}: {dur:.2f}s")
    return paths, durations


# ---------------------------------------------------------------------------
# Browser Recording Helpers
# ---------------------------------------------------------------------------

def smooth_orbit_drag(page: Page, dx: float = 160, dy: float = -22, steps: int = 24) -> None:
    vp = page.locator("#twin-viewport")
    box = vp.bounding_box()
    if not box:
        return
    sx = box["x"] + box["width"] * 0.5
    sy = box["y"] + box["height"] * 0.5
    page.mouse.move(sx, sy)
    page.mouse.down()
    for i in range(1, steps + 1):
        t = i / steps
        page.mouse.move(sx + dx * t, sy + dy * t)
        time.sleep(0.03)
    page.mouse.up()


def record_explainer(browser, video_dir: Path, durations: dict[str, float]) -> tuple[Path, list[tuple[str, float]]]:
    print("[Record] Recording Clip A — Animated Problem Statement Explainer (1920x1080)...")
    ctx_dir = video_dir / "explainer_raw"
    ctx_dir.mkdir(parents=True, exist_ok=True)

    context = browser.new_context(
        viewport={"width": WIDTH, "height": HEIGHT},
        record_video_dir=str(ctx_dir),
        record_video_size={"width": WIDTH, "height": HEIGHT},
    )
    page = context.new_page()
    t_video_start = time.monotonic()
    page.goto(EXPLAINER_HTML.as_uri(), wait_until="load")
    time.sleep(0.25)

    events: list[tuple[str, float]] = []
    for beat in EXPLAINER_BEATS:
        cid = beat["id"]
        num = beat["beat_num"]
        beat_len = max(beat["min_sec"], durations[cid] + 0.55)
        beat_start = time.monotonic()
        offset = beat_start - t_video_start
        events.append((cid, offset))
        print(f"  - Beat {num} start @ {offset:.2f}s (hold {beat_len:.2f}s, voice {durations[cid]:.2f}s)")
        page.evaluate(f"window.goToBeat({num})")
        wait_until(beat_start + beat_len)

    # Brief tail pad for smooth xfade
    time.sleep(0.6)
    video_path = Path(page.video.path())
    context.close()
    print(f"  -> Saved raw explainer video: {video_path.name}")
    return video_path, events


def record_dashboard(browser, video_dir: Path, durations: dict[str, float]) -> tuple[Path, list[tuple[str, float]]]:
    print("[Record] Recording Clip B — Live 3D Telemetry Console Walkthrough (1920x1080)...")
    reset_demo_state()

    ctx_dir = video_dir / "dashboard_raw"
    ctx_dir.mkdir(parents=True, exist_ok=True)

    context = browser.new_context(
        viewport={"width": WIDTH, "height": HEIGHT},
        record_video_dir=str(ctx_dir),
        record_video_size={"width": WIDTH, "height": HEIGHT},
        accept_downloads=True,
    )
    page = context.new_page()
    t_video_start = time.monotonic()
    page.goto(SERVER_URL, wait_until="networkidle")
    page.wait_for_selector("#chain-node-4", timeout=15000)
    page.wait_for_selector("#twin-viewport canvas", timeout=15000)
    time.sleep(0.6)

    events: list[tuple[str, float]] = []

    def run_scene(cid: str, actions: Callable[[float], None]) -> None:
        s_start = time.monotonic()
        offset = s_start - t_video_start
        events.append((cid, offset))
        target_len = durations[cid] + 0.85
        print(f"  - {cid} start @ {offset:.2f}s (target {target_len:.2f}s, voice {durations[cid]:.2f}s)")
        actions(s_start)
        wait_until(s_start + target_len)

    # Scene 1: 3D Digital Twin orbit + baseline Verify Integrity scan sweep
    def scene1_actions(t0: float) -> None:
        wait_until(t0 + 3.2)
        smooth_orbit_drag(page, dx=175, dy=-28, steps=32)
        wait_until(t0 + 7.5)
        smooth_orbit_drag(page, dx=-110, dy=20, steps=24)
        wait_until(t0 + 13.0)
        page.click("#btn-verify")

    # Scene 2: Heat Breach 11.5°C + Door Open scenario
    def scene2_actions(t0: float) -> None:
        wait_until(t0 + 1.4)
        page.click("#btn-log-heat")
        wait_until(t0 + 5.5)
        smooth_orbit_drag(page, dx=120, dy=-15, steps=22)
        wait_until(t0 + 9.2)
        page.select_option("#scenario-select", "door_open")
        page.click("#btn-run-scenario")

    # Scene 3: Attack 1 — Naive DB edit on #2 + Verify Integrity
    def scene3_actions(t0: float) -> None:
        wait_until(t0 + 1.4)
        page.click("#chain-node-2")
        wait_until(t0 + 6.0)
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")
        wait_until(t0 + 7.2)
        page.click("#btn-tamper-edit")
        wait_until(t0 + 9.2)
        page.click("#btn-verify")
        wait_until(t0 + 13.5)
        page.evaluate("window.scrollTo({ top: 380, behavior: 'smooth' })")

    # Scene 4: Attack 2 — Smart attacker Edit + Recompute Chain on #2
    def scene4_actions(t0: float) -> None:
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")
        wait_until(t0 + 0.8)
        page.click("#btn-reset")
        page.wait_for_selector("#chain-node-4", timeout=10000)
        wait_until(t0 + 2.2)
        page.fill("#tamper-block-index", "2")
        page.click("#btn-tamper-rehash")
        wait_until(t0 + 4.4)
        page.click("#btn-verify")
        wait_until(t0 + 7.2)
        page.click("#ledger-row-2")
        page.evaluate("window.scrollTo({ top: 520, behavior: 'smooth' })")

    # Scene 5: Attack 3 — Delete Block #2 + Truncate Tail
    def scene5_actions(t0: float) -> None:
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")
        wait_until(t0 + 0.7)
        page.click("#btn-reset")
        page.wait_for_selector("#chain-node-4", timeout=10000)
        wait_until(t0 + 1.8)
        page.fill("#tamper-block-index", "2")
        page.click("#btn-tamper-delete")
        wait_until(t0 + 3.2)
        page.click("#btn-verify")
        wait_until(t0 + 7.4)
        page.click("#btn-reset")
        page.wait_for_selector("#chain-node-4", timeout=10000)
        wait_until(t0 + 8.6)
        page.click("#btn-tamper-tail")
        wait_until(t0 + 9.8)
        page.click("#btn-verify")

    # Scene 6: Clean Reset + Verify + Export Audit JSON + 3D Twin orbit sign-off
    def scene6_actions(t0: float) -> None:
        page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")
        wait_until(t0 + 0.8)
        page.click("#btn-reset")
        page.wait_for_selector("#chain-node-4", timeout=10000)
        wait_until(t0 + 2.2)
        page.click("#btn-verify")
        wait_until(t0 + 4.6)
        with page.expect_download():
            page.click("#btn-export")
        wait_until(t0 + 7.2)
        smooth_orbit_drag(page, dx=190, dy=-25, steps=34)

    run_scene("scene1", scene1_actions)
    run_scene("scene2", scene2_actions)
    run_scene("scene3", scene3_actions)
    run_scene("scene4", scene4_actions)
    run_scene("scene5", scene5_actions)
    run_scene("scene6", scene6_actions)

    time.sleep(0.5)
    video_path = Path(page.video.path())
    context.close()
    reset_demo_state()
    print(f"  -> Saved raw dashboard video: {video_path.name}")
    return video_path, events


# ---------------------------------------------------------------------------
# FFmpeg Normalize, Crossfade Stitch & Voiceover Mix
# ---------------------------------------------------------------------------

def normalize_clip(src: Path, dst: Path) -> float:
    ff = get_ffmpeg()
    subprocess.run(
        [
            ff, "-y", "-hide_banner", "-loglevel", "error",
            "-i", str(src),
            "-vf", f"scale={WIDTH}:{HEIGHT}:force_original_aspect_ratio=decrease,"
                   f"pad={WIDTH}:{HEIGHT}:(ow-iw)/2:(oh-ih)/2:color=#0B0D10,fps={FPS},format=yuv420p",
            "-an",
            "-c:v", "libx264", "-crf", "18", "-preset", "veryfast",
            str(dst),
        ],
        check=True,
    )
    return probe_duration(dst)


def assemble_final_mp4(
    explainer_norm: Path,
    dashboard_norm: Path,
    explainer_dur: float,
    dashboard_dur: float,
    audio_paths: dict[str, Path],
    explainer_events: list[tuple[str, float]],
    dashboard_events: list[tuple[str, float]],
    out_mp4: Path,
) -> float:
    ff = get_ffmpeg()
    xfade_offset = max(0.0, explainer_dur - XFADE_SEC)

    # Collect all audio inputs in exact order with final timeline delay (ms)
    audio_schedule: list[tuple[Path, int]] = []
    for cid, offset in explainer_events:
        audio_schedule.append((audio_paths[cid], max(0, int(round(offset * 1000)))))
    for cid, offset in dashboard_events:
        audio_schedule.append((audio_paths[cid], max(0, int(round((xfade_offset + offset) * 1000)))))

    cmd = [ff, "-y", "-hide_banner", "-loglevel", "warning", "-i", str(explainer_norm), "-i", str(dashboard_norm)]
    for ap, _ in audio_schedule:
        cmd.extend(["-i", str(ap)])

    filter_parts: list[str] = [
        f"[0:v][1:v]xfade=transition=fade:duration={XFADE_SEC}:offset={xfade_offset:.3f},format=yuv420p[vout]"
    ]
    mix_labels: list[str] = []
    for idx, (_, delay_ms) in enumerate(audio_schedule):
        in_idx = idx + 2
        lbl = f"a{idx}"
        filter_parts.append(f"[{in_idx}:a]aresample=48000,adelay={delay_ms}|{delay_ms}[{lbl}]")
        mix_labels.append(f"[{lbl}]")

    n_audio = len(audio_schedule)
    filter_parts.append(
        "".join(mix_labels) + f"amix=inputs={n_audio}:normalize=0:dropout_transition=0[aout]"
    )

    total_expected = xfade_offset + dashboard_dur
    print(f"[FFmpeg] Stitching {explainer_dur:.2f}s explainer + {dashboard_dur:.2f}s dashboard "
          f"(xfade @ {xfade_offset:.2f}s -> expected {total_expected:.2f}s)...")

    cmd.extend([
        "-filter_complex", ";".join(filter_parts),
        "-map", "[vout]",
        "-map", "[aout]",
        "-c:v", "libx264", "-crf", "20", "-preset", "medium", "-pix_fmt", "yuv420p",
        "-c:a", "aac", "-b:a", "192k", "-ac", "2", "-ar", "48000",
        "-movflags", "+faststart",
        str(out_mp4),
    ])
    subprocess.run(cmd, check=True)
    return probe_duration(out_mp4)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def main() -> int:
    if not EXPLAINER_HTML.exists():
        print(f"[ERROR] Missing explainer file: {EXPLAINER_HTML}", file=sys.stderr)
        return 1

    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR, ignore_errors=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    server_proc = ensure_server()
    try:
        audio_paths, audio_durations = asyncio.run(synthesize_all_voiceovers(BUILD_DIR / "audio"))
        explainer_audio_total = sum(audio_durations[b["id"]] for b in EXPLAINER_BEATS)
        dashboard_audio_total = sum(audio_durations[s["id"]] for s in DASHBOARD_SCENES)
        print(f"[TTS] Total voiceover: explainer={explainer_audio_total:.1f}s, "
              f"dashboard={dashboard_audio_total:.1f}s, combined={explainer_audio_total + dashboard_audio_total:.1f}s")

        chromium_exe = find_chromium_executable()
        launch_kwargs = {
            "headless": True,
            "args": [
                "--enable-webgl",
                "--ignore-gpu-blocklist",
                "--enable-unsafe-swiftshader",
                "--use-gl=angle",
                "--use-angle=swiftshader",
                "--disable-dev-shm-usage",
            ],
        }
        if chromium_exe:
            launch_kwargs["executable_path"] = chromium_exe
            print(f"[Playwright] Using cached Chromium: {chromium_exe}")

        with sync_playwright() as p:
            browser = p.chromium.launch(**launch_kwargs)
            try:
                raw_explainer, exp_events = record_explainer(browser, BUILD_DIR / "video", audio_durations)
                raw_dashboard, dash_events = record_dashboard(browser, BUILD_DIR / "video", audio_durations)
            finally:
                browser.close()

        print("[FFmpeg] Normalizing clips to 1920x1080 @ 30fps...")
        exp_norm = BUILD_DIR / "explainer_norm.mp4"
        dash_norm = BUILD_DIR / "dashboard_norm.mp4"
        exp_dur = normalize_clip(raw_explainer, exp_norm)
        dash_dur = normalize_clip(raw_dashboard, dash_norm)

        final_dur = assemble_final_mp4(
            exp_norm, dash_norm, exp_dur, dash_dur,
            audio_paths, exp_events, dash_events, OUTPUT_MP4,
        )

        size_mb = OUTPUT_MP4.stat().st_size / (1024 * 1024)
        print("\n=== VAXGUARD DEMO VIDEO COMPLETE ===")
        print(f"Output   : {OUTPUT_MP4}")
        print(f"Size     : {size_mb:.2f} MB")
        print(f"Duration : {final_dur:.2f}s ({int(final_dur // 60)}:{final_dur % 60:05.2f})")
        print(f"Intro    : {exp_dur:.2f}s (4 animated beats, voice={VOICE_NAME})")
        print(f"Live Demo: {dash_dur:.2f}s (6 scenes)")

        info = probe_media_info(OUTPUT_MP4)
        for line in info.splitlines():
            if "Stream #" in line or "Duration:" in line:
                print(" ", line.strip())

        if final_dur > 300.0:
            print(f"[WARN] Video duration {final_dur:.2f}s exceeded 300s target!", file=sys.stderr)
            return 2

        if "--keep-temp" not in sys.argv:
            shutil.rmtree(BUILD_DIR, ignore_errors=True)
        return 0
    finally:
        if server_proc is not None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server_proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
