import argparse
import hashlib
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_WATCH_DIR = str(Path(__file__).resolve().parent.parent / "monitored_files")
API_BASE = os.environ.get("SIEM_API_URL", "http://127.0.0.1:8000").rstrip("/")
EVENTS_URL = f"{API_BASE}/api/v1/events/"
HEARTBEAT_URL = f"{API_BASE}/api/v1/collectors/heartbeat"
BASELINE_URL = f"{API_BASE}/api/v1/fim/baseline"

HEARTBEAT_INTERVAL = 10
SCAN_INTERVAL = 2

state_lock = threading.Lock()
collector_state = {
    "status": "online",
    "events_sent": 0,
    "last_error": None,
}
stop_event = threading.Event()


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        body = response.read().decode("utf-8", errors="replace")
        return response.status, body


def set_state(status=None, last_error=..., inc_events=False):
    with state_lock:
        if status is not None:
            collector_state["status"] = status
        if last_error is not ...:
            collector_state["last_error"] = last_error
        if inc_events:
            collector_state["events_sent"] += 1


def send_heartbeat(watch_dir, override_status=None):
    with state_lock:
        payload = {
            "collector_name": "fim_collector",
            "collector_type": "file_integrity",
            "hostname": socket.gethostname(),
            "target": watch_dir,
            "status": override_status or collector_state["status"],
            "events_sent": collector_state["events_sent"],
            "last_error": collector_state["last_error"],
        }

    try:
        post_json(HEARTBEAT_URL, payload)
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        print(f"[HEARTBEAT ERROR] Could not send FIM heartbeat: {error}")


def heartbeat_loop(watch_dir):
    send_heartbeat(watch_dir)
    while not stop_event.wait(HEARTBEAT_INTERVAL):
        send_heartbeat(watch_dir)


def hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total_size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
            total_size += len(chunk)
    return digest.hexdigest(), total_size


def scan_directory(watch_dir: Path) -> dict[str, dict]:
    snapshot = {}
    if not watch_dir.exists():
        return snapshot

    for root, _, filenames in os.walk(watch_dir):
        for name in filenames:
            full_path = Path(root) / name
            try:
                sha256_hash, file_size = hash_file(full_path)
            except OSError:
                continue
            rel_path = full_path.relative_to(watch_dir).as_posix()
            snapshot[rel_path] = {
                "file_path": rel_path,
                "sha256_hash": sha256_hash,
                "file_size": file_size,
            }
    return snapshot


def sync_baseline(items: list[dict]):
    if not items:
        return
    try:
        post_json(BASELINE_URL, {"files": items})
        set_state(status="online", last_error=None)
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        set_state(status="degraded", last_error=str(error))
        print(f"[FIM ERROR] Could not sync baseline: {error}")


def send_fim_event(event_type: str, severity: str, file_path: str, message: str, raw_log: str):
    payload = {
        "event_type": event_type,
        "source": "fim_agent",
        "source_ip": "127.0.0.1",
        "username": socket.gethostname(),
        "severity": severity,
        "message": message,
        "raw_log": raw_log,
        "timestamp": utc_now_iso(),
    }
    try:
        status, _ = post_json(EVENTS_URL, payload)
        set_state(status="online", last_error=None, inc_events=True)
        print(f"[FIM EVENT] {event_type} | {file_path} | HTTP {status}")
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        set_state(status="degraded", last_error=str(error))
        print(f"[FIM ERROR] Could not send event: {error}")


def monitor(watch_dir_str: str):
    watch_dir = Path(watch_dir_str).resolve()
    watch_dir.mkdir(parents=True, exist_ok=True)

    print(f"[FIM STARTED] Watching directory: {watch_dir}")
    print(f"[FIM API] {API_BASE}")

    hb_thread = threading.Thread(target=heartbeat_loop, args=(str(watch_dir),), daemon=True)
    hb_thread.start()

    baseline = scan_directory(watch_dir)
    initial_items = [
        {**meta, "last_status": "ok"}
        for meta in baseline.values()
    ]
    sync_baseline(initial_items)
    print(f"[FIM BASELINE] Indexed {len(baseline)} file(s).")

    while not stop_event.wait(SCAN_INTERVAL):
        current = scan_directory(watch_dir)
        updates = []

        # Detect created and modified files
        for rel_path, meta in current.items():
            prev = baseline.get(rel_path)
            if prev is None:
                send_fim_event(
                    event_type="fim_file_created",
                    severity="medium",
                    file_path=rel_path,
                    message=f"File created: {rel_path} (sha256: {meta['sha256_hash'][:12]}...)",
                    raw_log=f"CREATED path={rel_path} size={meta['file_size']} sha256={meta['sha256_hash']}",
                )
                updates.append({**meta, "last_status": "created"})
                baseline[rel_path] = meta
            elif prev["sha256_hash"] != meta["sha256_hash"]:
                send_fim_event(
                    event_type="fim_file_modified",
                    severity="high",
                    file_path=rel_path,
                    message=(
                        f"File modified: {rel_path} "
                        f"({prev['sha256_hash'][:8]}... -> {meta['sha256_hash'][:8]}...)"
                    ),
                    raw_log=(
                        f"MODIFIED path={rel_path} old_sha256={prev['sha256_hash']} "
                        f"new_sha256={meta['sha256_hash']} size={meta['file_size']}"
                    ),
                )
                updates.append({**meta, "last_status": "modified"})
                baseline[rel_path] = meta

        # Detect deleted files
        deleted_paths = [p for p in list(baseline.keys()) if p not in current]
        for rel_path in deleted_paths:
            prev = baseline.pop(rel_path)
            send_fim_event(
                event_type="fim_file_deleted",
                severity="critical",
                file_path=rel_path,
                message=f"File deleted: {rel_path} (last sha256: {prev['sha256_hash'][:12]}...)",
                raw_log=f"DELETED path={rel_path} last_sha256={prev['sha256_hash']}",
            )
            updates.append({**prev, "last_status": "deleted"})

        if updates:
            sync_baseline(updates)


def main():
    parser = argparse.ArgumentParser(description="Shield SIEM Lite File Integrity Monitor")
    parser.add_argument(
        "--watch-dir",
        default=os.environ.get("FIM_WATCH_DIR", DEFAULT_WATCH_DIR),
        help="Directory to monitor for file integrity changes",
    )
    args = parser.parse_args()

    try:
        monitor(args.watch_dir)
    except KeyboardInterrupt:
        print("\n[STOPPED] FIM collector stopped.")
    finally:
        stop_event.set()
        send_heartbeat(str(Path(args.watch_dir).resolve()), override_status="offline")


if __name__ == "__main__":
    main()
