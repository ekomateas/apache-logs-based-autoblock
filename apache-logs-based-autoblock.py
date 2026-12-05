#!/usr/bin/env python3

#!/usr/bin/env python3

"""
apache-logs-based-autoblock.py

Version: 0.1
Status : Skeleton / Discovery Engine

Apache Logs Based Autoblock
https://github.com/ekomateas/apache-logs-based-autoblock
"""

import json
import re
import subprocess
from pathlib import Path
from pprint import pprint


# ------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------

PROJECT_DIR = "/opt/apache-logs-based-autoblock"

STATE_FILE = f"{PROJECT_DIR}/state.json"

CONF_FILE = "/etc/apache2/conf-available/logs-based-autoblock.conf"

SITES_ENABLED_DIR = "/etc/apache2/sites-enabled"


# ------------------------------------------------------------------
# State
# ------------------------------------------------------------------

DEFAULT_STATE = {
    "version": 1,
    "logs": {},
    "blocked_ips": {}
}


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def load_state():
    """
    Load state.json.
    """

    path = Path(STATE_FILE)

    if not path.exists():
        return DEFAULT_STATE.copy()

    try:

        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    except Exception as e:

        print(f"[WARN] Failed loading state: {e}")
        return DEFAULT_STATE.copy()


def save_state(state):
    """
    Save state.json.
    """

    Path(PROJECT_DIR).mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        STATE_FILE,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            state,
            f,
            indent=4,
            ensure_ascii=False
        )


def expand_variables(text, variables):
    """
    Replace ${VAR} expressions.
    """

    for key, value in variables.items():

        text = text.replace(
            f"${{{key}}}",
            value
        )

    return text


# ------------------------------------------------------------------
# Apache Discovery
# ------------------------------------------------------------------

def discover_virtual_hosts():

    virtual_hosts = []

    conf_files = sorted(
        Path(SITES_ENABLED_DIR).glob("*.conf")
    )

    for config_file in conf_files:

        try:

            content = config_file.read_text(
                encoding="utf-8",
                errors="ignore"
            )

        except Exception as e:

            print(
                f"[WARN] Cannot read "
                f"{config_file}: {e}"
            )

            continue

        variables = {}

        for match in re.finditer(
            r"^\s*Define\s+(\S+)\s+(.+)$",
            content,
            re.MULTILINE
        ):

            name = match.group(1)
            value = match.group(2).strip()

            variables[name] = value

        server_name = None
        access_log = None
        error_log = None

        match = re.search(
            r"^\s*ServerName\s+(.+)$",
            content,
            re.MULTILINE
        )

        if match:
            server_name = match.group(
                1
            ).strip()

        match = re.search(
            r"^\s*CustomLog\s+(\S+)",
            content,
            re.MULTILINE
        )

        if match:

            access_log = expand_variables(
                match.group(1),
                variables
            )

        match = re.search(
            r"^\s*ErrorLog\s+(\S+)",
            content,
            re.MULTILINE
        )

        if match:

            error_log = expand_variables(
                match.group(1),
                variables
            )

        virtual_hosts.append(
            {
                "config_file":
                    str(config_file),

                "server_name":
                    server_name,

                "access_log":
                    access_log,

                "error_log":
                    error_log,

                "defines":
                    variables,
            }
        )

    return virtual_hosts


# ------------------------------------------------------------------
# Log Discovery
# ------------------------------------------------------------------

def discover_access_logs(vhosts):

    logs = []

    for vhost in vhosts:

        logfile = vhost.get(
            "access_log"
        )

        if logfile:

            logs.append(
                {
                    "vhost":
                        vhost.get(
                            "server_name"
                        ),

                    "path":
                        logfile
                }
            )

    return logs


def discover_error_logs(vhosts):

    logs = []

    for vhost in vhosts:

        logfile = vhost.get(
            "error_log"
        )

        if logfile:

            logs.append(
                {
                    "vhost":
                        vhost.get(
                            "server_name"
                        ),

                    "path":
                        logfile
                }
            )

    return logs


# ------------------------------------------------------------------
# Apache Config
# ------------------------------------------------------------------

def generate_conf(ips=None):

    if ips is None:
        ips = []

    lines = [
        "# ==================================================",
        "# AUTO GENERATED FILE",
        "# apache-logs-based-autoblock.py",
        "# ==================================================",
        "",
    ]

    for ip in sorted(ips):

        lines.append(
            f"Require not ip {ip}"
        )

    lines.append("")

    return "\n".join(lines)


def write_conf(content):

    Path(CONF_FILE).parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        CONF_FILE,
        "w",
        encoding="utf-8"
    ) as f:

        f.write(content)


def apache_config_test():

    result = subprocess.run(
        [
            "apachectl",
            "configtest"
        ],
        capture_output=True,
        text=True
    )

    return result


# ------------------------------------------------------------------
# Main
# ------------------------------------------------------------------

def main():

    print()
    print(
        "Apache Logs Based Autoblock"
    )
    print(
        "Version 0.1"
    )
    print()

    state = load_state()

    print("[OK] State loaded")

    vhosts = discover_virtual_hosts()

    print(
        f"[OK] Found "
        f"{len(vhosts)} "
        f"virtual hosts"
    )

    access_logs = (
        discover_access_logs(
            vhosts
        )
    )

    error_logs = (
        discover_error_logs(
            vhosts
        )
    )

    print(
        f"[OK] Found "
        f"{len(access_logs)} "
        f"access logs"
    )

    print(
        f"[OK] Found "
        f"{len(error_logs)} "
        f"error logs"
    )

    print()
    print("Virtual Hosts")
    print("-------------")

    pprint(vhosts)

    print()

    conf_content = generate_conf()

    write_conf(conf_content)

    print(
        f"[OK] Generated:"
    )

    print(
        f"     {CONF_FILE}"
    )

    result = apache_config_test()

    if result.returncode == 0:

        print(
            "[OK] Apache config test passed"
        )

    else:

        print(
            "[ERROR] Apache config test failed"
        )

        print(result.stdout)
        print(result.stderr)

    save_state(state)

    print("[OK] State saved")


if __name__ == "__main__":
    main()
