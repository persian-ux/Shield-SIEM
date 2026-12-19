
import json
import re
import time
import urllib.request
import urllib.error

LOG_FILE = "/var/log/auth.log"
API_URL = "http://127.0.0.1:8000/api/v1/events/"

FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from ([\d.]+|[0-9a-fA-F:]+) port"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from ([\d.]+|[0-9a-fA-F:]+) port"
)

TIMESTAMP_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{2}:\d{2})"
)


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
        "timestamp": timestamp_match.group(1)
    }


def send_event(event):
    payload = json.dumps(event).encode("utf-8")

    request = urllib.request.Request(
        API_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            print(f"[SENT] {event['event_type']} | {event['source_ip']} | HTTP {response.status}")

    except (urllib.error.URLError, TimeoutError) as error:
        print(f"[ERROR] Could not send event: {error}")


def follow_log():
    print(f"[STARTED] Monitoring {LOG_FILE}")
    print(f"[API] {API_URL}")
    print("[INFO] Waiting for new SSH authentication events...")

    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as log:
        log.seek(0, 2)

        while True:
            line = log.readline()

            if not line:
                time.sleep(0.5)
                continue

            event = parse_ssh_log(line)

            if event:
                send_event(event)


if __name__ == "__main__":
    try:
        follow_log()
    except KeyboardInterrupt:
        print("\n[STOPPED] SSH log collector stopped.")
