import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request

LOG_FILE = os.environ.get("SSH_LOG_FILE", "/var/log/auth.log")
API_BASE = os.environ.get("SIEM_API_URL", "http://127.0.0.1:8000").rstrip("/")
API_URL = f"{API_BASE}/api/v1/events/"
HEARTBEAT_URL = f"{API_BASE}/api/v1/collectors/heartbeat"
HEARTBEAT_INTERVAL = 10

FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from ([\d.]+|[0-9a-fA-F:]+) port"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from ([\d.]+|[0-9a-fA-F:]+) port"
)

TIMESTAMP_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{2}:\d{2})"
)

state_lock = threading.Lock()
collector_state = {
    "status": "online",
    "events_sent": 0,
    "last_error": None,
}
stop_event = threading.Event()


def post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.status


def send_heartbeat(override_status=None):
    with state_lock:
        payload = {
            "collector_name": "ssh_collector",
            "collector_type": "ssh_auth",
            "hostname": socket.gethostname(),
            "target": LOG_FILE,
            "status": override_status or collector_state["status"],
            "events_sent": collector_state["events_sent"],
            "last_error": collector_state["last_error"],
        }

    try:
        post_json(HEARTBEAT_URL, payload)
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        print(f"[HEARTBEAT ERROR] Could not send heartbeat: {error}")


def heartbeat_loop():
    send_heartbeat()
    while not stop_event.wait(HEARTBEAT_INTERVAL):
        send_heartbeat()


def set_state(status=None, last_error=..., inc_events=False):
    with state_lock:
        if status is not None:
            collector_state["status"] = status
        if last_error is not ...:
            collector_state["last_error"] = last_error
        if inc_events:
            collector_state["events_sent"] += 1


def parse_ssh_log(line):
    timestamp_match = TIMESTAMP_PATTERN.search(line)

    if not timestamp_match:
        return None

    failed = FAILED_PATTERN.search(line)
    success = SUCCESS_PATTERN.search(line)

    if failed:
        event_type = "ssh_login_failed"
        username, source_ip = failed.groups()
        severity = "medium"

    elif success:
        event_type = "ssh_login_success"
        username, source_ip = success.groups()
        severity = "low"

    else:
        return None

    return {
        "event_type": event_type,
        "source": "linux_auth",
        "source_ip": source_ip,
        "username": username,
        "severity": severity,
        "message": f"SSH login {'failed' if failed else 'succeeded'} for {username} from {source_ip}",
        "raw_log": line.strip(),
        "timestamp": timestamp_match.group(1),
    }


def send_event(event):
    try:
        status = post_json(API_URL, event)
        set_state(status="online", last_error=None, inc_events=True)
        print(f"[SENT] {event['event_type']} | {event['source_ip']} | HTTP {status}")
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        set_state(status="degraded", last_error=str(error))
        print(f"[ERROR] Could not send event: {error}")


def follow_log():
    print(f"[STARTED] Monitoring {LOG_FILE}")
    print(f"[API] {API_URL}")

    hb_thread = threading.Thread(target=heartbeat_loop, daemon=True)
    hb_thread.start()

    while not stop_event.is_set():
        if not os.path.exists(LOG_FILE):
            msg = f"Log file not found: {LOG_FILE}"
            set_state(status="degraded", last_error=msg)
            print(f"[WARN] {msg}. Retrying in 5s...")
            stop_event.wait(5)
            continue

        try:
            with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as log:
                set_state(status="online", last_error=None)
                print("[INFO] Waiting for new SSH authentication events...")
                log.seek(0, 2)

                while not stop_event.is_set():
                    line = log.readline()

                    if not line:
                        time.sleep(0.5)
                        continue

                    event = parse_ssh_log(line)

                    if event:
                        send_event(event)
        except OSError as error:
            set_state(status="degraded", last_error=str(error))
            print(f"[ERROR] Failed reading {LOG_FILE}: {error}. Retrying in 5s...")
            stop_event.wait(5)


if __name__ == "__main__":
    try:
        follow_log()
    except KeyboardInterrupt:
        print("\n[STOPPED] SSH log collector stopped.")
    finally:
        stop_event.set()
        send_heartbeat(override_status="offline")
