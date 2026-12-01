# SENTINEL — Guía de API REST

La documentación interactiva OpenAPI (Swagger UI y ReDoc) está disponible automáticamente en:
- **Swagger UI**: `http://localhost:8000/api/docs`
- **ReDoc**: `http://localhost:8000/api/redoc`

---

## 1. Autenticación y Sesiones

### Obtener Token JWT
```bash
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "soclead", "password": "SentinelLead!2026"}'
```

### Usuarios Demo Pre-cargados (RBAC)
| Usuario | Contraseña | Rol | Capacidades clave |
|---|---|---|---|
| `admin` | `SentinelAdmin!2026` | `admin` | Control total, gestión de usuarios, sesiones y auditoría |
| `soclead` | `SentinelLead!2026` | `soc_lead` | Reglas, IOCs, incidentes, confirmación de amenazas, laboratorio |
| `analyst` | `SentinelAnalyst!2026` | `analyst` | Ingesta de logs, triage, incidentes, ejecución ML, laboratorio |
| `viewer` | `SentinelViewer!2026` | `viewer` | Solo lectura de dashboard, eventos, alertas e incidentes |

---

## 2. Endpoints Principales

### Recopilación de Eventos
- `POST /api/v1/events/ingest` — Ingesta JSON batch o líneas crudas vía API.
- `POST /api/v1/events/upload` — Subida segura de archivos `.log`, `.txt`, `.json`, `.jsonl`, `.csv`.
- `POST /api/v1/events/system` — Registro de eventos del sistema.
- `GET /api/v1/events` — Consulta filtrada por categoría, severidad, IP, usuario o búsqueda textual.

### Motor de Reglas
- `GET /api/v1/rules` — Lista reglas activas y sus umbrales.
- `POST /api/v1/rules` — Crea una nueva regla configurable.
- `PATCH /api/v1/rules/{rule_id}` — Activa/desactiva o ajusta umbrales (`parameters`) en tiempo real.
- `POST /api/v1/rules/evaluate` — Re-evalúa las reglas sobre los eventos almacenados.

### Inteligencia Artificial (ML)
- `POST /api/v1/analytics/run` — Ejecuta `IsolationForest` + `KMeans` + explicador sobre los eventos.
- `GET /api/v1/analytics/latest` — Obtiene el último informe explicable con clusters y factores z-score.

### Alertas e Incidentes
- `GET /api/v1/alerts` — Lista alertas filtrables por severidad, estado o tipo (`statistical_anomaly`, `rule_detection`, `confirmed_threat`).
- `PATCH /api/v1/alerts/{alert_id}/triage` — Marca `triaging`, `false_positive`, `closed` o `confirmed` (requiere `alerts:confirm`).
- `POST /api/v1/alerts/{alert_id}/promote` — Promueve una alerta a incidente formal.
- `GET /api/v1/incidents` / `POST /api/v1/incidents` / `PATCH /api/v1/incidents/{id}` — Gestión completa e historial de resolución.

### Inteligencia de Amenazas y Laboratorio
- `GET /api/v1/threat-intel/ip/{ip}` — Perfil de red, reputación IOC y telemetría observada de una IP.
- `GET /api/v1/threat-intel/iocs` / `POST /api/v1/threat-intel/iocs` — Administración de indicadores de compromiso.
- `POST /api/v1/lab/load-synthetic` — Carga el escenario sintético `[SYNTHETIC_TEST_DATA]` completo.
- `DELETE /api/v1/lab/clear-synthetic` — Limpia los datos de prueba sintéticos.
