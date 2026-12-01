"""Colectores de eventos de seguridad para fuentes autorizadas."""

from sentinel.collectors.api_collector import APICollector
from sentinel.collectors.auth_collector import AuthCollector
from sentinel.collectors.file_collector import FileCollector
from sentinel.collectors.system_collector import SystemCollector

__all__ = ["APICollector", "AuthCollector", "FileCollector", "SystemCollector"]
