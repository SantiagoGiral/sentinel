"""Pruebas de parsers Regex, normalización ECS y colectores de archivos/API."""

from __future__ import annotations

from sentinel.collectors.api_collector import APICollector
from sentinel.collectors.auth_collector import AuthCollector
from sentinel.collectors.file_collector import FileCollector
from sentinel.collectors.system_collector import SystemCollector
from sentinel.database.mongodb import EventDocumentStore
from sentinel.parsers.log_parser import LogParser


def test_parse_ssh_failed_and_accepted_lines() -> None:
    parser = LogParser()
    fail_line = (
        "[SYNTHETIC_TEST_DATA] 2026-11-30T03:14:22Z bastion-01 sshd[4120]: "
        "Failed password for invalid user admin from 198.51.100.42 port 55214 ssh2"
    )
    ev = parser.parse_line(fail_line)
    assert ev is not None
    assert ev.is_synthetic is True
    assert ev.category == "authentication"
    assert ev.action == "login_failed"
    assert ev.outcome == "failure"
    assert ev.source_ip == "198.51.100.42"
    assert ev.username == "admin"
    assert ev.destination_port == 22

    ok_line = (
        "2026-11-30T10:05:00Z auth-srv-01 sshd[4200]: "
        "Accepted publickey for ana.lopez from 10.0.10.20 port 49010 ssh2"
    )
    ev2 = parser.parse_line(ok_line)
    assert ev2 is not None
    assert ev2.is_synthetic is False
    assert ev2.action == "login_success"
    assert ev2.outcome == "success"
    assert ev2.username == "ana.lopez"


def test_parse_firewall_sudo_and_web_logs() -> None:
    parser = LogParser()

    fw = parser.parse_line(
        "[SYNTHETIC_TEST_DATA] 2026-11-30T14:12:00Z fw-edge kernel: [UFW BLOCK] "
        "IN=eth0 OUT= SRC=192.0.2.99 DST=10.0.20.15 PROTO=TCP SPT=60100 DPT=3389"
    )
    assert fw is not None
    assert fw.category == "network"
    assert fw.outcome == "blocked"
    assert fw.destination_port == 3389
    assert fw.severity == "high"

    sudo = parser.parse_line(
        "2026-11-30T03:17:00Z db-srv-01 sudo: diego.ruiz : TTY=pts/0 ; PWD=/home/diego ; "
        "USER=root ; COMMAND=/bin/cat /etc/shadow"
    )
    assert sudo is not None
    assert sudo.category == "privilege_escalation"
    assert sudo.username == "diego.ruiz"
    assert sudo.severity == "high"

    web = parser.parse_line(
        '198.51.100.15 - - [30/Nov/2026:12:00:00 +0000] "GET /../../etc/passwd HTTP/1.1" 403 512 "-" "curl/8.0"'
    )
    assert web is not None
    assert web.category == "web"
    assert web.action == "web_suspicious_request"
    assert web.severity == "high"


def test_collectors_store_normalized_and_raw_events(event_store: EventDocumentStore) -> None:
    fc = FileCollector(event_store)
    csv_data = (
        b"timestamp,host,service,category,action,outcome,severity,source_ip,username,message\n"
        b"2026-11-30T11:00:00Z,app-01,auth,authentication,login_failed,failure,medium,198.51.100.10,bob,[SYNTHETIC_TEST_DATA] failed\n"
    )
    summary = fc.ingest_bytes("sample.csv", csv_data)
    assert summary.parsed_count == 1
    assert event_store.count_events() == 1

    ac = AuthCollector(event_store)
    ac.ingest_auth_lines(["2026-11-30T11:01:00Z host-1 sshd[10]: Accepted password for alice from 10.0.10.2 port 40000 ssh2"])
    assert event_store.count_events() == 2

    sc = SystemCollector(event_store)
    sc.record_system_event(service="sentinel-core", action="startup", message="Servicio inicializado")
    assert event_store.count_events() == 3

    api_c = APICollector(event_store)
    api_c.ingest_structured_events([{"service": "api", "action": "ping", "message": "ok", "source_ip": "10.0.0.1"}])
    assert event_store.count_events() == 4
