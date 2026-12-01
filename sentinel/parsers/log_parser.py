"""Motor de parsing y normalización multilínea para logs heterogéneos."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sentinel.parsers.regex_patterns import (
    FIREWALL_ACTION_RE,
    IPV4_RE,
    KV_DPT_RE,
    KV_DST_RE,
    KV_PROTO_RE,
    KV_SPT_RE,
    KV_SRC_RE,
    SEVERITY_HINT_RE,
    SSH_ACCEPTED_RE,
    SSH_FAILED_RE,
    SUDO_RE,
    SYNTHETIC_MARKER_RE,
    SYSLOG_HEADER_RE,
    WEB_ACCESS_RE,
)
from sentinel.parsers.schema import NormalizedEvent


@dataclass
class ParseSummary:
    """Resumen de una operación de parsing."""

    total_lines: int = 0
    parsed_count: int = 0
    skipped_count: int = 0
    error_count: int = 0
    events: list[NormalizedEvent] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _parse_timestamp(raw_ts: str | None) -> datetime:
    if not raw_ts:
        return datetime.now(timezone.utc)
    cleaned = raw_ts.strip()

    # ISO-8601
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    # Nginx/Apache: 30/Nov/2026:03:14:22 +0000
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    # Syslog clásico sin año: Nov 30 03:14:22
    try:
        year = datetime.now(timezone.utc).year
        dt = datetime.strptime(f"{year} {cleaned}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


class LogParser:
    """Parser unificado con detección automática de formato y normalización ECS."""

    def parse_line(
        self,
        raw_line: str,
        *,
        source_name: str = "manual_input",
        collector: str = "file_collector",
        force_synthetic: bool = False,
    ) -> NormalizedEvent | None:
        """Parsea una línea de texto o JSON y retorna un ``NormalizedEvent``."""
        line = raw_line.strip()
        if not line or line.startswith("#"):
            return None

        is_synthetic = force_synthetic or bool(SYNTHETIC_MARKER_RE.search(line))
        clean_line = SYNTHETIC_MARKER_RE.sub("", line).strip()
        tags = ["synthetic_test_data"] if is_synthetic else []

        # 1. JSON estructurado (JSONL)
        if clean_line.startswith("{") and clean_line.endswith("}"):
            try:
                obj = json.loads(clean_line)
                return self.normalize_dict(
                    obj,
                    raw_log=line,
                    source_name=source_name,
                    collector=collector,
                    force_synthetic=is_synthetic,
                )
            except json.JSONDecodeError:
                pass

        # 2. Web Access Log (Apache / Nginx)
        web_match = WEB_ACCESS_RE.match(clean_line)
        if web_match:
            return self._build_web_event(web_match, line, source_name, collector, is_synthetic, tags)

        # 3. Syslog (SSH, sudo, firewall, sistema)
        syslog_match = SYSLOG_HEADER_RE.match(clean_line)
        if syslog_match:
            return self._build_syslog_event(syslog_match, line, source_name, collector, is_synthetic, tags)

        # 4. Firewall sin encabezado syslog estándar
        if KV_SRC_RE.search(clean_line) and KV_DST_RE.search(clean_line):
            return self._build_firewall_event(
                timestamp=datetime.now(timezone.utc),
                host="firewall-gw",
                service="firewall",
                body=clean_line,
                raw_line=line,
                source_name=source_name,
                collector=collector,
                is_synthetic=is_synthetic,
                tags=tags,
            )

        # 5. Fallback genérico con extracción de IP y severidad
        sev_match = SEVERITY_HINT_RE.search(clean_line)
        ip_match = IPV4_RE.search(clean_line)
        return NormalizedEvent(
            source_type="generic_text",
            collector=collector,
            source_name=source_name,
            host="unknown-host",
            service="syslog",
            category="system",
            action="generic_log",
            outcome="unknown",
            severity=sev_match.group("sev") if sev_match else "low",
            source_ip=ip_match.group(0) if ip_match else None,
            message=clean_line,
            raw_log=line,
            tags=tags + ["unstructured"],
            is_synthetic=is_synthetic,
        )

    def normalize_dict(
        self,
        payload: dict[str, Any],
        *,
        raw_log: str = "",
        source_name: str = "api",
        collector: str = "api_collector",
        force_synthetic: bool = False,
    ) -> NormalizedEvent:
        """Normaliza un diccionario JSON/CSV al esquema ``NormalizedEvent``."""
        msg = str(payload.get("message") or payload.get("msg") or "")
        is_syn = bool(
            force_synthetic
            or payload.get("is_synthetic")
            or SYNTHETIC_MARKER_RE.search(msg)
            or SYNTHETIC_MARKER_RE.search(raw_log)
        )
        clean_msg = SYNTHETIC_MARKER_RE.sub("", msg).strip()
        tags = list(payload.get("tags") or [])
        if is_syn and "synthetic_test_data" not in tags:
            tags.append("synthetic_test_data")

        def _int_or_none(val: Any) -> int | None:
            if val is None or val == "":
                return None
            try:
                return int(val)
            except (TypeError, ValueError):
                return None

        return NormalizedEvent(
            event_id=payload.get("event_id") or NormalizedEvent.model_fields["event_id"].default_factory(),
            timestamp=_parse_timestamp(str(payload.get("timestamp"))) if payload.get("timestamp") else datetime.now(timezone.utc),
            source_type=str(payload.get("source_type") or "structured_json"),
            collector=str(payload.get("collector") or collector),
            source_name=str(payload.get("source_name") or source_name),
            host=str(payload.get("host") or payload.get("hostname") or "unknown-host"),
            service=str(payload.get("service") or payload.get("process") or "system"),
            category=str(payload.get("category") or "system").lower(),
            action=str(payload.get("action") or "event_recorded").lower(),
            outcome=str(payload.get("outcome") or "unknown").lower(),
            severity=str(payload.get("severity") or payload.get("level") or "low"),
            source_ip=payload.get("source_ip") or payload.get("src_ip") or payload.get("ip"),
            destination_ip=payload.get("destination_ip") or payload.get("dst_ip"),
            source_port=_int_or_none(payload.get("source_port") or payload.get("src_port")),
            destination_port=_int_or_none(payload.get("destination_port") or payload.get("dst_port")),
            protocol=payload.get("protocol"),
            username=payload.get("username") or payload.get("user"),
            message=clean_msg or f"{payload.get('service', 'system')}: {payload.get('action', 'event')}",
            raw_log=raw_log or json.dumps(payload, ensure_ascii=False, default=str),
            tags=tags,
            metadata=dict(payload.get("metadata") or {}),
            is_synthetic=is_syn,
        )

    def parse_content(
        self,
        content: str,
        *,
        filename: str = "upload.log",
        collector: str = "file_collector",
        force_synthetic: bool = False,
        max_events: int = 10_000,
    ) -> ParseSummary:
        """Parsea el contenido completo de un archivo (.log, .txt, .json, .jsonl, .csv)."""
        summary = ParseSummary()
        lower_name = filename.lower()

        # JSON array o dict único
        stripped = content.strip()
        if lower_name.endswith(".json") and stripped.startswith("["):
            try:
                records = json.loads(stripped)
                if isinstance(records, list):
                    summary.total_lines = len(records)
                    for idx, item in enumerate(records[:max_events], start=1):
                        if isinstance(item, dict):
                            ev = self.normalize_dict(
                                item,
                                source_name=filename,
                                collector=collector,
                                force_synthetic=force_synthetic,
                            )
                            summary.events.append(ev)
                            summary.parsed_count += 1
                        else:
                            summary.error_count += 1
                            summary.errors.append(f"Registro #{idx}: objeto JSON inválido.")
                    return summary
            except json.JSONDecodeError as exc:
                summary.error_count += 1
                summary.errors.append(f"JSON inválido: {exc}")
                return summary

        # CSV estructurado
        if lower_name.endswith(".csv"):
            reader = csv.DictReader(io.StringIO(content))
            for idx, row in enumerate(reader, start=1):
                if idx > max_events:
                    break
                summary.total_lines += 1
                try:
                    ev = self.normalize_dict(
                        row,
                        raw_log=",".join(str(v or "") for v in row.values()),
                        source_name=filename,
                        collector=collector,
                        force_synthetic=force_synthetic,
                    )
                    summary.events.append(ev)
                    summary.parsed_count += 1
                except Exception as exc:
                    summary.error_count += 1
                    summary.errors.append(f"Fila CSV #{idx}: {exc}")
            return summary

        # Línea a línea (.log, .txt, .jsonl)
        for idx, line in enumerate(content.splitlines(), start=1):
            if summary.parsed_count >= max_events:
                break
            summary.total_lines += 1
            if not line.strip() or line.strip().startswith("#"):
                summary.skipped_count += 1
                continue
            try:
                ev = self.parse_line(
                    line,
                    source_name=filename,
                    collector=collector,
                    force_synthetic=force_synthetic,
                )
                if ev:
                    summary.events.append(ev)
                    summary.parsed_count += 1
                else:
                    summary.skipped_count += 1
            except Exception as exc:
                summary.error_count += 1
                summary.errors.append(f"Línea #{idx}: {exc}")

        return summary

    # ------------------------------------------------------------------
    # Builders específicos por formato
    # ------------------------------------------------------------------
    def _build_syslog_event(
        self,
        match: Any,
        raw_line: str,
        source_name: str,
        collector: str,
        is_synthetic: bool,
        tags: list[str],
    ) -> NormalizedEvent:
        ts = _parse_timestamp(match.group("ts"))
        host = match.group("host")
        service = match.group("service").lower()
        pid = int(match.group("pid")) if match.group("pid") else None
        body = match.group("body").strip()
        meta: dict[str, Any] = {"pid": pid} if pid is not None else {}

        # 1) SSH Failed password
        ssh_fail = SSH_FAILED_RE.search(body)
        if ssh_fail:
            invalid = bool(ssh_fail.group("invalid"))
            meta["auth_method"] = ssh_fail.group("method")
            meta["invalid_user"] = invalid
            return NormalizedEvent(
                timestamp=ts,
                source_type="ssh_auth",
                collector=collector,
                source_name=source_name,
                host=host,
                service=service,
                category="authentication",
                action="login_failed",
                outcome="failure",
                severity="medium" if invalid else "low",
                source_ip=ssh_fail.group("src_ip"),
                source_port=int(ssh_fail.group("src_port")),
                destination_port=22,
                protocol="tcp",
                username=ssh_fail.group("user"),
                message=body,
                raw_log=raw_line,
                tags=tags + ["ssh", "auth"],
                metadata=meta,
                is_synthetic=is_synthetic,
            )

        # 2) SSH Accepted password/publickey
        ssh_ok = SSH_ACCEPTED_RE.search(body)
        if ssh_ok:
            meta["auth_method"] = ssh_ok.group("method")
            return NormalizedEvent(
                timestamp=ts,
                source_type="ssh_auth",
                collector=collector,
                source_name=source_name,
                host=host,
                service=service,
                category="authentication",
                action="login_success",
                outcome="success",
                severity="low",
                source_ip=ssh_ok.group("src_ip"),
                source_port=int(ssh_ok.group("src_port")),
                destination_port=22,
                protocol="tcp",
                username=ssh_ok.group("user"),
                message=body,
                raw_log=raw_line,
                tags=tags + ["ssh", "auth"],
                metadata=meta,
                is_synthetic=is_synthetic,
            )

        # 3) Sudo / Privilege Escalation
        sudo_match = SUDO_RE.search(body)
        if service == "sudo" or sudo_match:
            if sudo_match:
                is_denied = bool(sudo_match.group("err"))
                meta.update(
                    {
                        "tty": sudo_match.group("tty"),
                        "pwd": sudo_match.group("pwd"),
                        "target_user": sudo_match.group("target_user"),
                        "command": sudo_match.group("cmd").strip(),
                    }
                )
                return NormalizedEvent(
                    timestamp=ts,
                    source_type="sudo_audit",
                    collector=collector,
                    source_name=source_name,
                    host=host,
                    service="sudo",
                    category="privilege_escalation",
                    action="sudo_denied" if is_denied else "sudo_command",
                    outcome="failure" if is_denied else "success",
                    severity="high" if is_denied or sudo_match.group("target_user") == "root" else "medium",
                    username=sudo_match.group("user"),
                    message=body,
                    raw_log=raw_line,
                    tags=tags + ["sudo", "privilege"],
                    metadata=meta,
                    is_synthetic=is_synthetic,
                )

        # 4) Firewall / iptables / UFW embebido en syslog
        if KV_SRC_RE.search(body) and (KV_DST_RE.search(body) or KV_DPT_RE.search(body)):
            return self._build_firewall_event(
                timestamp=ts,
                host=host,
                service=service,
                body=body,
                raw_line=raw_line,
                source_name=source_name,
                collector=collector,
                is_synthetic=is_synthetic,
                tags=tags,
            )

        # 5) Syslog del sistema general
        sev_match = SEVERITY_HINT_RE.search(body)
        ip_match = IPV4_RE.search(body)
        severity = sev_match.group("sev") if sev_match else "low"
        outcome = "failure" if any(k in body.lower() for k in ("fail", "error", "denied", "critical")) else "success"
        return NormalizedEvent(
            timestamp=ts,
            source_type="syslog",
            collector=collector,
            source_name=source_name,
            host=host,
            service=service,
            category="system",
            action="system_event",
            outcome=outcome,
            severity=severity,
            source_ip=ip_match.group(0) if ip_match else None,
            message=body,
            raw_log=raw_line,
            tags=tags + ["syslog"],
            metadata=meta,
            is_synthetic=is_synthetic,
        )

    def _build_firewall_event(
        self,
        *,
        timestamp: datetime,
        host: str,
        service: str,
        body: str,
        raw_line: str,
        source_name: str,
        collector: str,
        is_synthetic: bool,
        tags: list[str],
    ) -> NormalizedEvent:
        act_match = FIREWALL_ACTION_RE.search(body)
        raw_action = act_match.group("action").upper() if act_match else "BLOCK"
        is_blocked = raw_action in {"BLOCK", "DENY", "DROP", "REJECT"}

        src_m = KV_SRC_RE.search(body)
        dst_m = KV_DST_RE.search(body)
        spt_m = KV_SPT_RE.search(body)
        dpt_m = KV_DPT_RE.search(body)
        proto_m = KV_PROTO_RE.search(body)

        dst_port = int(dpt_m.group("dst_port")) if dpt_m else None
        sensitive = dst_port in {22, 23, 135, 139, 445, 1433, 3389, 4444, 5900, 6379}
        severity = "high" if (is_blocked and sensitive) else ("medium" if is_blocked else "low")

        return NormalizedEvent(
            timestamp=timestamp,
            source_type="firewall",
            collector=collector,
            source_name=source_name,
            host=host,
            service=service,
            category="network",
            action="connection_blocked" if is_blocked else "connection_allowed",
            outcome="blocked" if is_blocked else "success",
            severity=severity,
            source_ip=src_m.group("src_ip") if src_m else None,
            destination_ip=dst_m.group("dst_ip") if dst_m else None,
            source_port=int(spt_m.group("src_port")) if spt_m else None,
            destination_port=dst_port,
            protocol=proto_m.group("proto").lower() if proto_m else "tcp",
            message=body,
            raw_log=raw_line,
            tags=tags + ["firewall", "network"],
            metadata={"firewall_action": raw_action},
            is_synthetic=is_synthetic,
        )

    def _build_web_event(
        self,
        match: Any,
        raw_line: str,
        source_name: str,
        collector: str,
        is_synthetic: bool,
        tags: list[str],
    ) -> NormalizedEvent:
        status = int(match.group("status"))
        path = match.group("path")
        method = match.group("method")
        user = match.group("user")
        if user == "-":
            user = None

        suspicious_uri = any(
            token in path.lower()
            for token in ("../", "/etc/passwd", "union+select", "<script", "/wp-admin", "/.env", "cmd=")
        )
        if suspicious_uri:
            severity = "high"
            action = "web_suspicious_request"
            outcome = "blocked" if status in (401, 403) else "failure"
        elif status in (401, 403):
            severity = "medium"
            action = "web_auth_denied"
            outcome = "failure"
        elif status >= 500:
            severity = "medium"
            action = "web_server_error"
            outcome = "failure"
        else:
            severity = "low"
            action = "web_request"
            outcome = "success" if status < 400 else "failure"

        return NormalizedEvent(
            timestamp=_parse_timestamp(match.group("ts")),
            source_type="web_access",
            collector=collector,
            source_name=source_name,
            host="web-edge",
            service="nginx",
            category="web",
            action=action,
            outcome=outcome,
            severity=severity,
            source_ip=match.group("src_ip"),
            destination_port=443,
            protocol="http",
            username=user,
            message=f"{method} {path} -> HTTP {status}",
            raw_log=raw_line,
            tags=tags + ["web", "http"],
            metadata={
                "http_method": method,
                "http_path": path,
                "http_status": status,
                "user_agent": match.group("ua"),
            },
            is_synthetic=is_synthetic,
        )
