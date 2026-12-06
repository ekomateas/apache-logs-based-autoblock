#!/usr/bin/env python3

import argparse
import copy
import json
import subprocess
from pathlib import Path
from datetime import datetime, timedelta, UTC
import re

# ==========================================================
# Configuration
# ==========================================================

PROJECT_DIR = "/home/ek/ekomateas.dev/apache-logs-based-autoblock"

STATE_FILE = f"{PROJECT_DIR}/state.json"

CONF_FILE = "/etc/apache2/conf-available/logs-based-autoblock.conf"

ACCESS_LOGS = [
    {"vhost": "localhost", "path": "/var/log/apache2/access.log"},
    {
        "vhost": "dev.mixup.pictures",
        "path": "/var/www/dev.mixup.pictures/__apache_logs/access.log",
    },
]

ERROR_LOGS = [
    {"vhost": "localhost", "path": "/var/log/apache2/error.log"},
    {
        "vhost": "dev.mixup.pictures",
        "path": "/var/www/dev.mixup.pictures/__apache_logs/error.log",
    },
]


DEFAULT_STATE = {"version": 1, "logs": {}, "blocked_ips": {}, "ip_stats": {}}

BLOCK_AFTER_UNAUTHORIZED_RESPONSES = 10
UNAUTHORIZED_WINDOW_HOURS = 24
BLOCK_RETENTION_DAYS = 30

APACHE_DATE_RE = re.compile(r"\[(.*?)\]")


def extract_log_timestamp(line):

    match = APACHE_DATE_RE.search(line)

    if not match:
        return None

    try:
        return datetime.strptime(match.group(1), "%d/%b/%Y:%H:%M:%S %z")

    except ValueError as exc:
        print(f"[WARN] Failed to parse Apache timestamp: {match.group(1)} ({exc})")

        return None


# ==========================================================
# State
# ==========================================================


def expire_old_blocks(state):

    now = datetime.now(UTC)

    expired = []

    for ip, info in state.get("blocked_ips", {}).items():
        blocked_at = info.get("blocked_at")

        if not blocked_at:
            continue

        try:
            blocked_time = datetime.fromisoformat(blocked_at)
            if blocked_time.tzinfo is None:
                blocked_time = blocked_time.replace(tzinfo=UTC)

        except ValueError as exc:
            print(f"[WARN] Invalid block timestamp for {ip}: {blocked_at} ({exc})")

            continue

        age = (now - blocked_time).days

        if age >= BLOCK_RETENTION_DAYS:
            expired.append(ip)

    for ip in expired:
        del state["blocked_ips"][ip]
        state.get("ip_stats", {}).pop(ip, None)
        print(f"[EXPIRE] {ip}")


def load_state():

    file = Path(STATE_FILE)

    if not file.exists():
        return copy.deepcopy(DEFAULT_STATE)

    try:
        with open(file, "r", encoding="utf-8") as f:
            return json.load(f)

    except (
        OSError,
        json.JSONDecodeError,
    ) as exc:
        print(f"[WARN] Unable to load state: {exc}")

        return copy.deepcopy(DEFAULT_STATE)


def save_state(state):

    Path(PROJECT_DIR).mkdir(parents=True, exist_ok=True)

    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=4, ensure_ascii=False)


# ==========================================================
# Log processing
# ==========================================================


def get_new_lines(log_path, state):

    log_state = state["logs"].get(log_path, {})

    last_line = log_state.get("last_processed_line")

    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

    except (
        OSError,
        UnicodeDecodeError,
    ) as exc:
        print(f"[WARN] Cannot read {log_path}: {exc}")

        return []

    if not lines:
        return []

    if not last_line:
        state["logs"][log_path] = {"last_processed_line": lines[-1].strip()}

        return lines

    found = False
    new_lines = []

    for line in lines:
        clean = line.strip()

        if found:
            new_lines.append(line)

        elif clean == last_line:
            found = True

    if not found:
        new_lines = lines

    state["logs"][log_path] = {"last_processed_line": lines[-1].strip()}

    return new_lines


# ==========================================================
# Statistics
# ==========================================================


def process_access_logs(state):

    stats = {"lines": 0, "connect_requests": 0, "unauthorized": 0}

    for entry in ACCESS_LOGS:
        vhost = entry["vhost"]
        path = entry["path"]

        lines = get_new_lines(path, state)

        stats["lines"] += len(lines)

        for line in lines:
            parts = line.split()

            if not parts:
                continue

            ip = parts[0]

            if '"CONNECT ' in line:
                stats["connect_requests"] += 1

                block_ip(state, ip, "CONNECT scan", vhost, path, line.strip())

            if " 401 " in line:
                stats["unauthorized"] += 1
                event_time = extract_log_timestamp(line)
                count = register_401(state, ip, event_time)
                if count >= BLOCK_AFTER_UNAUTHORIZED_RESPONSES:
                    block_ip(
                        state,
                        ip,
                        f"{count} x 401 in last {UNAUTHORIZED_WINDOW_HOURS}h",
                        vhost,
                        path,
                        line.strip(),
                    )

    return stats


def process_error_logs(state):

    stats = {"lines": 0}

    for entry in ERROR_LOGS:
        path = entry["path"]

        lines = get_new_lines(path, state)

        stats["lines"] += len(lines)

    return stats


# ==========================================================
# Apache Config
# ==========================================================


def generate_conf(state):

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "# =====================================",
        "# AUTO GENERATED FILE",
        "# apache-logs-based-autoblock",
        f"# Generated: {generated}",
        "# =====================================",
        "",
        "<Location />",
        "    <RequireAll>",
        "        Require all granted",
        "",
    ]

    for ip in sorted(state.get("blocked_ips", {})):
        info = state["blocked_ips"].get(ip, {})

        reason = info.get("reason", "Unknown")

        vhost = info.get("vhost", "Unknown")

        blocked_at = info.get("blocked_at", "Unknown")
        source_log = info.get("source_log", "Unknown")
        lines.append(f"        # Source: {source_log}")
        lines.append(f"        # Reason: {reason}")
        lines.append(f"        # VHost: {vhost}")
        lines.append(f"        # Blocked: {blocked_at}")
        lines.append(f"        Require not ip {ip}")
        lines.append("")

    lines.extend(
        [
            "    </RequireAll>",
            "</Location>",
        ]
    )
    return "\n".join(lines)


def write_conf(content):

    file = Path(CONF_FILE)

    current = ""

    if file.exists():
        current = file.read_text(encoding="utf-8")

    if current == content:
        return False

    file.write_text(content, encoding="utf-8")

    return True


def block_ip(state, ip, reason, vhost, source_log, sample):

    if ip in state["blocked_ips"]:
        return

    now = datetime.now(UTC).isoformat()

    state["blocked_ips"][ip] = {
        "blocked_at": now,
        "reason": reason,
        "vhost": vhost,
        "source_log": source_log,
        "sample": sample,
    }

    print(f"[BLOCK] {ip} ({reason})")


def register_401(state, ip, event_time):

    if event_time is None:
        return 0

    cutoff = event_time - timedelta(hours=UNAUTHORIZED_WINDOW_HOURS)

    stats = state.setdefault("ip_stats", {})

    if ip not in stats:
        stats[ip] = {"unauthorized_events": []}

    events = stats[ip]["unauthorized_events"]

    events.append(event_time.isoformat())

    fresh_events = []

    for item in events:
        try:
            ts = datetime.fromisoformat(item)

        except ValueError as exc:
            print(f"[WARN] Invalid timestamp for {ip}: {item} ({exc})")

            continue

        if ts >= cutoff:
            fresh_events.append(item)

    stats[ip]["unauthorized_events"] = fresh_events

    return len(fresh_events)


# ==========================================================
# Apache
# ==========================================================


def apache_config_test():

    result = subprocess.run(["apachectl", "configtest"], capture_output=True, text=True)

    return (result.returncode == 0, result.stdout, result.stderr)


def apache_graceful():

    subprocess.run(["apachectl", "graceful"])


# ==========================================================
# Main
# ==========================================================


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--new-state",
        action="store_true",
        help=("Discard state.json and process all logs from scratch"),
    )

    args = parser.parse_args()

    print()
    print("Apache Logs Based Autoblock")
    print("Version 0.1")
    print()

    if args.new_state:
        print("[INFO] Starting with fresh state")

        if Path(STATE_FILE).exists():
            Path(STATE_FILE).unlink()

            print(f"[INFO] Deleted {STATE_FILE}")

        state = copy.deepcopy(DEFAULT_STATE)

    else:
        state = load_state()

    access_stats = process_access_logs(state)

    error_stats = process_error_logs(state)

    print(f"Access lines: {access_stats['lines']}")

    print(f"CONNECT requests: {access_stats['connect_requests']}")

    print(f"401 responses: {access_stats['unauthorized']}")

    print(f"Error lines: {error_stats['lines']}")

    expire_old_blocks(state)

    conf = generate_conf(state)

    changed = write_conf(conf)

    if changed:
        ok, out, err = apache_config_test()

        if ok:
            apache_graceful()

            print("[OK] Apache gracefully reloaded")

        else:
            print("[ERROR] Apache configtest failed")

            print(out)
            print(err)

    save_state(state)

    print("[OK] State saved")


if __name__ == "__main__":
    main()
