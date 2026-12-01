"""Expresiones regulares compiladas para parsing de logs de seguridad reales y sintéticos."""

from __future__ import annotations

import re

# Marcador explícito del laboratorio de pruebas sintéticas
SYNTHETIC_MARKER_RE = re.compile(r"\[SYNTHETIC_TEST_DATA\]\s*", re.IGNORECASE)

# Timestamp ISO-8601 o Syslog clásico (e.g., "2026-11-30T03:14:22Z" o "Nov 30 03:14:22")
SYSLOG_HEADER_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)|"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+"
    r"(?P<service>[A-Za-z0-9._/-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<body>.+)$"
)

# SSH Auth: Failed password / Invalid user
SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\w+)\s+for\s+(?P<invalid>invalid\s+user\s+)?(?P<user>[A-Za-z0-9._@-]+)\s+"
    r"from\s+(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\s+port\s+(?P<src_port>\d+)",
    re.IGNORECASE,
)

# SSH Auth: Accepted password / publickey
SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\w+)\s+for\s+(?P<user>[A-Za-z0-9._@-]+)\s+"
    r"from\s+(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\s+port\s+(?P<src_port>\d+)",
    re.IGNORECASE,
)

# Sudo / Privilege Escalation
SUDO_RE = re.compile(
    r"(?P<user>[A-Za-z0-9._-]+)\s*:\s*(?:(?P<err>user NOT in sudoers|3 incorrect password attempts).*)?"
    r"TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$",
    re.IGNORECASE,
)

# Firewall / iptables / UFW
FIREWALL_ACTION_RE = re.compile(r"\b(?P<action>BLOCK|DENY|DROP|REJECT|ALLOW|ACCEPT)\b", re.IGNORECASE)
KV_SRC_RE = re.compile(r"\bSRC=(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\b")
KV_DST_RE = re.compile(r"\bDST=(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3})\b")
KV_SPT_RE = re.compile(r"\bSPT=(?P<src_port>\d+)\b")
KV_DPT_RE = re.compile(r"\bDPT=(?P<dst_port>\d+)\b")
KV_PROTO_RE = re.compile(r"\bPROTO=(?P<proto>[A-Za-z0-9]+)\b")

# Web Access Log (Apache / Nginx combined)
WEB_ACCESS_RE = re.compile(
    r'^(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\s+\S+\s+(?P<user>\S+)\s+'
    r'\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# Severidad explícita en syslog/eventos del sistema
SEVERITY_HINT_RE = re.compile(
    r"\b(?P<sev>CRITICAL|CRIT|ALERT|EMERGENCY|HIGH|ERROR|ERR|WARNING|WARN|MEDIUM|INFO|LOW)\b",
    re.IGNORECASE,
)

# IP genérica en texto libre
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
