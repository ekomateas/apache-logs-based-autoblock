# Apache Logs Based Autoblock

A lightweight Apache-native alternative to Fail2Ban.

Apache Logs Based Autoblock monitors Apache access logs, detects abusive clients, automatically generates Apache mod_rewrite blocking rules and reloads Apache when needed.

The project was created for simple self-hosted environments where transparency, simplicity and maintainability are preferred over complex firewall-based solutions.

---

## Features

- Automatic CONNECT scan detection
- Automatic 401 Unauthorized tracking
- Rolling time window detection
- Automatic IP blocking
- Automatic block expiration
- Stateful log processing
- Incremental log scanning
- Apache config validation before reload
- Automatic Apache graceful reload
- Human-readable generated configuration
- No external dependencies
- Pure Python 3

---

## How It Works

```text
Apache Access Logs
        |
        v
   Scan Engine
        |
        v
 Detection Rules
        |
        v
  Blocked IP List
        |
        v
Apache mod_rewrite Rules
        |
        v
 apachectl configtest
        |
        v
 apachectl graceful
```

---

## Current Detection Rules

### CONNECT Scan Detection

Immediately blocks clients issuing CONNECT requests.

Example:

```text
138.2.225.106 - - [05/Dec/2026:03:34:55 +0200]
"CONNECT ip.ifconfig.dpdns.org:443 HTTP/1.1"
```

Reason:

```text
CONNECT scan
```

---

### Repeated 401 Responses

Tracks unauthorized requests per IP using a rolling time window.

Default configuration:

```python
BLOCK_AFTER_UNAUTHORIZED_RESPONSES = 10
UNAUTHORIZED_WINDOW_HOURS = 24
```

Example:

```text
10 failed requests within 24 hours
```

Reason:

```text
10 x 401 in last 24h
```

---

## Generated Apache Configuration

Example:

```apache
# =====================================
# AUTO GENERATED FILE
# apache-logs-based-autoblock
# Generated: 2026-12-06 20:58:42
# =====================================

<Directory /var/www/>
    <RequireAll>
        Require all granted

        # Source: /var/log/apache2/access.log
        # Reason: CONNECT scan
        # VHost: localhost
        # Blocked: 2026-12-05T13:04:46.454923+00:00
        Require not ip 138.2.225.106
```

---

## Block Expiration

Blocked IPs automatically expire after a configurable number of days.

Default:

```python
BLOCK_RETENTION_DAYS = 30
```

Expired IPs are automatically removed from both:

- state.json
- generated Apache configuration

---

## Configuration

### Access Logs

```python
ACCESS_LOGS = [
    {
        "vhost": "localhost",
        "path": "/var/log/apache2/access.log"
    }
]
```

### Error Logs

```python
ERROR_LOGS = [
    {
        "vhost": "localhost",
        "path": "/var/log/apache2/error.log"
    }
]
```

---

## State File

State information is stored in:

```text
state.json
```

The state file contains:

```json
{
    "version": 1,
    "logs": {},
    "blocked_ips": {},
    "ip_stats": {}
}
```

Stored information:

- Last processed log line
- Blocked IPs
- Detection reasons
- Block timestamps
- Rolling 401 history

---

## Usage

Run normally:

```bash
sudo ./scan.py
```

Process only new log entries since the last run.

---

Rebuild state and scan everything from scratch:

```bash
sudo ./scan.py --new-state
```

This will:

- Remove existing state information
- Reprocess all configured logs
- Regenerate the Apache configuration

---

## Apache Integration

Enable the generated Apache configuration once:

```bash
sudo a2enconf logs-based-autoblock
sudo apachectl graceful
```

The script automatically runs:

```bash
apachectl configtest
```

before applying any changes.

---

## Philosophy

This project intentionally favors:

- simplicity
- transparency
- maintainability
- easy debugging

over:

- firewalls
- IDS systems
- complex rule engines
- external dependencies

The goal is for a system administrator to understand the entire project in less than one hour.

---

## Requirements

- Python 3.11+
- Apache 2.4+
- mod_rewrite enabled

---

## License

MIT License
