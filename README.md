# Apache Logs Based Autoblock

A lightweight, Apache-native alternative to Fail2Ban.

Apache Logs Based Autoblock analyzes Apache access and error logs, detects abusive IP addresses, generates Apache deny rules, and automatically reloads Apache when changes are detected.

The project was designed for simple self-hosted environments where transparency, simplicity and maintainability are preferred over complex firewall-based solutions.

## Features

- Automatic Apache VirtualHost discovery
- Automatic access and error log discovery
- Supports multiple VirtualHosts
- Supports Apache `Define` variables
- Incremental log processing
- Automatic detection of suspicious activity
- Automatic generation of Apache blocking rules
- Config validation before reload
- Automatic expiration of old blocks
- JSON-based state and audit history
- No external dependencies
- No firewall required
- No daemon required

## Why?

Most solutions rely on:

- Fail2Ban
- iptables
- nftables
- custom firewall rules

While these solutions are powerful, they also add complexity.

This project follows a simpler approach:

```text
Apache Logs
     ↓
Detection Engine
     ↓
JSON State
     ↓
Apache Config Generation
     ↓
apachectl graceful
```

The blocked IPs become part of Apache's own configuration.

## Current Status

Project status: Early Development (v0.x)

The current focus is:

1. VirtualHost discovery
2. Log discovery
3. State management
4. Incremental processing
5. Blocking engine

## Configuration

The generated Apache configuration file:

```text
/etc/apache2/conf-available/logs-based-autoblock.conf
```

After creating the file, enable it once:

```bash
sudo a2enconf logs-based-autoblock
sudo apachectl graceful
```

## Project Structure

```text
/opt/apache-logs-based-autoblock/
│
├── apache-logs-based-autoblock.py
├── state.json
└── README.md
```

Generated Apache configuration:

```text
/etc/apache2/conf-available/logs-based-autoblock.conf
```

## Planned Detection Rules

### HTTP CONNECT scans

A client issuing HTTP CONNECT requests against a normal Apache web server is very often probing for an open proxy.

Example:

```text
CONNECT ip.ifconfig.dpdns.org:443 HTTP/1.1
```

Can be configured for immediate blocking.

### Repeated Unauthorized Requests

Repeated HTTP 401 responses from the same IP can indicate brute-force or automated scanning activity.

Configurable threshold.

### Error Log Analysis

Optional analysis of Apache error logs.

Examples:

```text
authentication failure
AH01617
client denied by server configuration
```

## State File

State information is stored in JSON format.

Example:

```json
{
  "version": 1,
  "logs": {},
  "blocked_ips": {}
}
```

The state file contains:

- last processed log positions
- blocked IP metadata
- detection reasons
- source VirtualHost
- source log file
- timestamps

## Philosophy

This project intentionally favors:

- simplicity
- transparency
- maintainability
- easy debugging

over:

- maximum performance
- firewall integration
- complex rule engines

The goal is for a system administrator to fully understand the entire project within a few minutes.

## License

MIT License
