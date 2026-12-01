"""Generador reproducible de logs sintéticos marcados con [SYNTHETIC_TEST_DATA].

Todas las direcciones IP externas pertenecen estrictamente a bloques RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) y los dominios usan RFC 2606 (.invalid).
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

LAB_MARKER = "[SYNTHETIC_TEST_DATA]"


def generate_synthetic_dataset(
    *,
    base_time: datetime | None = None,
    seed: int = 42,
    normal_events_count: int = 120,
) -> dict[str, list[str]]:
    """Genera un escenario realista con tráfico benigno + amenazas simuladas + casos de falso positivo."""
    rng = random.Random(seed)
    ref_day = (base_time or datetime.now(timezone.utc)).replace(
        hour=9, minute=0, second=0, microsecond=0, tzinfo=timezone.utc
    )

    auth_lines: list[str] = [
        f"# {LAB_MARKER} Archivo de logs sintéticos de autenticación para demostración SENTINEL SIEM"
    ]
    firewall_lines: list[str] = [
        f"# {LAB_MARKER} Archivo de logs sintéticos de firewall/red para demostración SENTINEL SIEM"
    ]
    system_jsonl: list[str] = []

    normal_users = ["ana.lopez", "carlos.mendez", "laura.silva", "diego.ruiz", "sofia.torres", "martin.gomez"]
    internal_ips = [f"10.0.10.{i}" for i in range(15, 35)]
    hosts = ["auth-srv-01", "app-srv-02", "db-srv-01", "bastion-01"]

    # 1. Tráfico normal de línea base (horario laboral 08:00 - 18:00)
    for i in range(normal_events_count):
        hour_offset = rng.uniform(0, 9.5)  # 09:00 a 18:30
        ts = ref_day + timedelta(hours=hour_offset)
        ts_iso = ts.isoformat()
        user = rng.choice(normal_users)
        ip = rng.choice(internal_ips)
        host = rng.choice(hosts)
        port = rng.randint(40000, 62000)

        if i % 3 == 0:
            auth_lines.append(
                f"{LAB_MARKER} {ts_iso} {host} sshd[{3000 + i}]: Accepted publickey for {user} from {ip} port {port} ssh2"
            )
        elif i % 3 == 1:
            dst_port = rng.choice([80, 443, 5432, 8080])
            firewall_lines.append(
                f"{LAB_MARKER} {ts_iso} fw-edge-01 kernel: [UFW ALLOW] IN=eth0 OUT=eth1 SRC={ip} DST=10.0.20.10 PROTO=TCP SPT={port} DPT={dst_port}"
            )
        else:
            system_jsonl.append(
                json.dumps(
                    {
                        "timestamp": ts_iso,
                        "host": host,
                        "service": rng.choice(["systemd", "nginx", "postgres", "cron"]),
                        "category": "system",
                        "action": "health_check",
                        "outcome": "success",
                        "severity": "low",
                        "source_ip": ip,
                        "username": user,
                        "message": f"{LAB_MARKER} Periodic service health check passed",
                        "is_synthetic": True,
                    }
                )
            )

    # 2. Caso de control de falsos positivos (NO debe disparar fuerza bruta ni off-hours):
    #    - 2 errores tipográficos aislados de usuario legítimo en horario laboral (< umbral 5)
    typo_ts = ref_day + timedelta(hours=2, minutes=10)
    for attempt in range(2):
        t = (typo_ts + timedelta(seconds=attempt * 20)).isoformat()
        auth_lines.append(
            f"{LAB_MARKER} {t} auth-srv-01 sshd[{4100 + attempt}]: Failed password for ana.lopez from 10.0.10.20 port {51000 + attempt} ssh2"
        )
    auth_lines.append(
        f"{LAB_MARKER} {(typo_ts + timedelta(seconds=50)).isoformat()} auth-srv-01 sshd[4105]: Accepted password for ana.lopez from 10.0.10.20 port 51005 ssh2"
    )
    #    - Cuenta de servicio programada 'backup-svc' en madrugada (excluida en ignored_users)
    backup_ts = ref_day.replace(hour=2, minute=30)
    auth_lines.append(
        f"{LAB_MARKER} {backup_ts.isoformat()} db-srv-01 sshd[4110]: Accepted publickey for backup-svc from 10.0.10.5 port 44120 ssh2"
    )

    # 3. Escenario de amenaza simulada A: Fuerza bruta SSH (>5 intentos fallidos + IP en IOC RFC 5737)
    bf_start = ref_day + timedelta(hours=3, minutes=5)
    for attempt in range(14):
        t = (bf_start + timedelta(seconds=attempt * 12)).isoformat()
        target_user = "root" if attempt % 2 == 0 else "admin"
        invalid_prefix = "invalid user " if target_user == "admin" else ""
        auth_lines.append(
            f"{LAB_MARKER} {t} bastion-01 sshd[{5000 + attempt}]: Failed password for {invalid_prefix}{target_user} from 198.51.100.42 port {55000 + attempt} ssh2"
        )

    # 4. Escenario de amenaza simulada B: Múltiples accesos exitosos del mismo usuario desde 4 IPs distintas
    multi_start = ref_day + timedelta(hours=4)
    multi_ips = ["10.0.10.18", "198.51.100.88", "203.0.113.19", "192.0.2.54"]
    for idx, src_ip in enumerate(multi_ips):
        t = (multi_start + timedelta(minutes=idx * 8)).isoformat()
        auth_lines.append(
            f"{LAB_MARKER} {t} auth-srv-01 sshd[{5200 + idx}]: Accepted password for carlos.mendez from {src_ip} port {47000 + idx} ssh2"
        )

    # 5. Escenario de amenaza simulada C: Actividad en horario inusual (03:15 AM) + escalamiento sudo
    off_ts = ref_day.replace(hour=3, minute=15)
    auth_lines.append(
        f"{LAB_MARKER} {off_ts.isoformat()} db-srv-01 sshd[5301]: Accepted password for diego.ruiz from 203.0.113.77 port 58221 ssh2"
    )
    auth_lines.append(
        f"{LAB_MARKER} {(off_ts + timedelta(minutes=2)).isoformat()} db-srv-01 sudo: diego.ruiz : TTY=pts/0 ; PWD=/home/diego ; USER=root ; COMMAND=/bin/cat /etc/shadow"
    )

    # 6. Escenario de amenaza simulada D: Escaneo de puertos sensibles / conexiones sospechosas bloqueadas
    scan_start = ref_day + timedelta(hours=5, minutes=12)
    sensitive_ports = [23, 135, 445, 1433, 3389, 4444, 5900, 6379]
    for idx, dpt in enumerate(sensitive_ports):
        t = (scan_start + timedelta(seconds=idx * 15)).isoformat()
        firewall_lines.append(
            f"{LAB_MARKER} {t} fw-edge-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.99 DST=10.0.20.15 PROTO=TCP SPT={60100 + idx} DPT={dpt}"
        )

    # 7. Escenario de amenaza simulada E: Ráfaga de eventos repetitivos de alta criticidad
    burst_start = ref_day + timedelta(hours=6)
    for idx in range(5):
        t = (burst_start + timedelta(minutes=idx * 2)).isoformat()
        system_jsonl.append(
            json.dumps(
                {
                    "timestamp": t,
                    "host": "app-srv-02",
                    "service": "edr-agent",
                    "category": "security",
                    "action": "integrity_violation",
                    "outcome": "failure",
                    "severity": "critical" if idx < 3 else "high",
                    "source_ip": "203.0.113.77",
                    "username": "svc-web",
                    "message": f"{LAB_MARKER} Repeated critical policy violation detected referencing malicious-beacon.test.invalid",
                    "is_synthetic": True,
                }
            )
        )

    # 8. Anomalía estadística adicional (ráfaga masiva de solicitudes HTTP/red anómala sin regla directa de fuerza bruta)
    anom_start = ref_day + timedelta(hours=7)
    for idx in range(28):
        t = (anom_start + timedelta(seconds=idx * 5)).isoformat()
        firewall_lines.append(
            f"{LAB_MARKER} {t} fw-edge-01 kernel: [UFW ALLOW] IN=eth0 OUT=eth1 SRC=198.51.100.120 DST=10.0.20.50 PROTO=TCP SPT={49000 + idx} DPT={8000 + idx}"
        )

    return {
        "synthetic_auth.log": auth_lines,
        "synthetic_firewall.log": firewall_lines,
        "synthetic_system.jsonl": system_jsonl,
    }


def write_sample_log_files(output_dir: str | Path | None = None) -> dict[str, Path]:
    """Escribe los archivos de logs sintéticos en ``lab/sample_logs``."""
    target = Path(output_dir) if output_dir else Path(__file__).resolve().parent / "sample_logs"
    target.mkdir(parents=True, exist_ok=True)
    dataset = generate_synthetic_dataset()
    written: dict[str, Path] = {}
    for filename, lines in dataset.items():
        file_path = target / filename
        file_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written[filename] = file_path
    return written


def build_synthetic_raw_bundle() -> list[tuple[str, bytes]]:
    """Retorna los archivos sintéticos en memoria listos para ingesta directa."""
    dataset = generate_synthetic_dataset()
    return [(name, ("\n".join(lines) + "\n").encode("utf-8")) for name, lines in dataset.items()]


def dataset_summary_metadata() -> dict[str, Any]:
    return {
        "marker": LAB_MARKER,
        "ip_ranges": ["192.0.2.0/24 (RFC 5737)", "198.51.100.0/24 (RFC 5737)", "203.0.113.0/24 (RFC 5737)", "10.0.0.0/16 (RFC 1918)"],
        "scenarios": [
            "Tráfico normal de línea base (SSH, firewall, sistema)",
            "Falsos positivos de control (2 typos de contraseña y backup-svc programado)",
            "Fuerza bruta SSH desde IP en IOC (198.51.100.42)",
            "Múltiples accesos del usuario carlos.mendez desde 4 IPs distintas",
            "Acceso en horario inusual (03:15 AM) + sudo /etc/shadow",
            "Escaneo de puertos sensibles bloqueado por firewall (192.0.2.99)",
            "Ráfaga de eventos críticos repetitivos con dominio IOC",
            "Anomalía estadística de comportamiento de red (198.51.100.120)",
        ],
    }


if __name__ == "__main__":
    paths = write_sample_log_files()
    for name, path in paths.items():
        print(f"Generado: {name} -> {path}")
