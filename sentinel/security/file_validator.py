"""Validación estricta de archivos de log subidos al colector."""

from __future__ import annotations

import re
from pathlib import Path

ALLOWED_EXTENSIONS = {".log", ".txt", ".json", ".jsonl", ".csv"}
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class FileValidationError(ValueError):
    """Excepción lanzada cuando un archivo incumple las políticas de seguridad."""


def validate_uploaded_log(
    filename: str,
    content: bytes,
    *,
    max_bytes: int = 5 * 1024 * 1024,
) -> tuple[str, str]:
    """Valida nombre, extensión, tamaño y contenido textual seguro del archivo.

    Retorna ``(nombre_sanitizado, contenido_utf8)``.
    """
    if not filename or not filename.strip():
        raise FileValidationError("El nombre del archivo es obligatorio.")

    # Previene path traversal (../, rutas absolutas o separadores)
    if "/" in filename or "\\" in filename or ".." in filename:
        raise FileValidationError("Nombre de archivo inválido: no se permiten rutas ni '..'.")

    clean_name = Path(filename).name
    if not SAFE_FILENAME_RE.match(clean_name):
        raise FileValidationError(
            "Nombre de archivo con caracteres no permitidos. Use letras, números, '.', '_' o '-'."
        )

    ext = Path(clean_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise FileValidationError(
            f"Extensión '{ext or 'sin extensión'}' no permitida. Permitidas: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        )

    if not content:
        raise FileValidationError("El archivo de log está vacío.")

    if len(content) > max_bytes:
        raise FileValidationError(
            f"El archivo excede el tamaño máximo permitido ({max_bytes // (1024 * 1024)} MB)."
        )

    # Rechaza ejecutables o archivos binarios (bytes nulos o firmas mágicas comunes)
    if b"\x00" in content[:4096]:
        raise FileValidationError("Contenido binario detectado; solo se aceptan archivos de log en texto plano.")

    for magic in (b"MZ", b"\x7fELF", b"PK\x03\x04", b"%PDF"):
        if content.startswith(magic):
            raise FileValidationError("Formato binario/empaquetado rechazado por política de seguridad.")

    try:
        decoded = content.decode("utf-8")
    except UnicodeDecodeError:
        try:
            decoded = content.decode("latin-1")
        except Exception as exc:
            raise FileValidationError("No se pudo decodificar el archivo como texto legible.") from exc

    return clean_name, decoded
