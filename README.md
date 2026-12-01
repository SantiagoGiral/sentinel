# SENTINEL — Plataforma Inteligente de Monitoreo de Ciberseguridad (SIEM / SOC)

**SENTINEL** es una plataforma defensiva de monitoreo, correlación de eventos, detección de amenazas y analítica con Machine Learning explicable, diseñada e inspirada en entornos reales de **Blue Team, SOC y SIEM**.

> **Alcance ético y defensivo**: SENTINEL opera exclusivamente sobre registros, activos y redes debidamente autorizados. No contiene módulos ofensivos, explotación ni acceso no autorizado. Todos los datos del laboratorio están marcados con `[SYNTHETIC_TEST_DATA]` y utilizan rangos reservados RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) y RFC 2606 (`.invalid`).

---

## Arquitectura y Stack Tecnológico

| Capa | Tecnologías |
|---|---|
| **Backend & API** | Python 3.12, FastAPI, SQLAlchemy 2.0, Pydantic v2, PyJWT, Uvicorn |
| **Persistencia Políglota** | PostgreSQL 16 (relacional/transaccional) + MongoDB 7 (logs crudos, eventos normalizados y análisis ML) |
| **Procesamiento & IA/ML** | Pandas, NumPy, Scikit-learn (`IsolationForest`, `KMeans`), Regex compilado |
| **Frontend SOC** | HTML5, CSS3 (Dark Mode SOC), JavaScript modular, Chart.js (con fallback offline) |
| **Infraestructura & QA** | Docker, Docker Compose, Pytest, HTTPX, Linux container non-root |

---

## Módulos Principales

1. **Gestión de Usuarios y Seguridad (`sentinel/security/`)**:
   - Login con contraseñas protegidas mediante `PBKDF2-HMAC-SHA256` (salt aleatorio + comparación en tiempo constante).
   - Tokens JWT (`HS256`) respaldados por sesiones persistidas en PostgreSQL con revocación inmediata (`POST /api/v1/auth/logout`).
   - Control de acceso **RBAC** (`admin`, `soc_lead`, `analyst`, `viewer`).
   - Limitador de tasa (Rate Limiter de ventana deslizante), validación estricta de archivos subidos, cabeceras HTTP defensivas y registro inmutable de auditoría (`audit_logs`).
2. **Recopilación y Parsing (`sentinel/collectors/`, `sentinel/parsers/`)**:
   - Colectores para archivos (`.log`, `.txt`, `.json`, `.jsonl`, `.csv`), registros de autenticación, eventos del sistema e ingesta API batch.
   - Parsers con Regex para SSH/auth.log, sudo, UFW/iptables firewall, Nginx/Apache web logs, syslog y JSON/CSV normalizados a un esquema unificado tipo ECS.
3. **Motor de Detección Configurable (`sentinel/detection_engine/rules_engine.py`)**:
   - Fuerza bruta / intentos fallidos repetitivos (`>N` en ventana deslizante).
   - Múltiples accesos de un mismo usuario desde diferentes direcciones IP.
   - Actividad en horarios inusuales (con exclusión de cuentas de servicio como `backup-svc` para evitar falsos positivos).
   - Ráfagas repetitivas de eventos de alta criticidad.
   - Conexiones sospechosas bloqueadas hacia puertos sensibles/administrativos.
   - Umbrales y ventanas editables en vivo desde API o Dashboard.
4. **Inteligencia de Amenazas (`sentinel/detection_engine/threat_intel.py`)**:
   - Analizador de direcciones IP (alcance de red, puntaje de riesgo transparente, telemetría local y coincidencias IOC).
   - Gestión de listas de Indicadores de Compromiso (`ip`, `domain`, `hash`, `pattern`).
5. **IA / Machine Learning Explicable (`sentinel/analytics/`)**:
   - Ingeniería de 10 características conductuales con Pandas.
   - `IsolationForest` para detección de comportamientos atípicos + `KMeans` para agrupación de entidades + clasificación de patrón operativo.
   - **Explicabilidad por z-scores**: detalla exactamente qué métricas provocaron la alerta.
   - **Rigor analítico**: toda alerta ML se etiqueta como `statistical_anomaly` (`is_confirmed_threat = false`) con aviso explícito; nunca se afirma amenaza confirmada únicamente por una anomalía estadística.
6. **Gestión de Alertas e Incidentes (`sentinel/alert_manager/`)**:
   - Deduplicación por `fingerprint`, flujo de triage (`open`, `triaging`, `false_positive`, `confirmed`, `closed`).
   - Promoción a incidentes formales (`INC-YYYY-NNNN`), asignación de responsables, causa raíz, acciones de contención e historial de resolución inmutable.
7. **Dashboard SOC Interactivo (`sentinel/dashboard/`)**:
   - KPIs de eventos, alertas activas, incidentes críticos, anomalías estadísticas vs. amenazas confirmadas.
   - Gráficos interactivos: actividad por hora (UTC), eventos por categoría, tendencias de alertas y top IPs origen.

---

## Estructura del Proyecto

```text
sentinel/
├── sentinel/
│   ├── api/                # FastAPI REST API, OpenAPI y middleware de seguridad
│   ├── collectors/         # FileCollector, AuthCollector, SystemCollector, APICollector
│   ├── parsers/            # Esquema ECS, patrones Regex y normalizador multilínea
│   ├── detection_engine/   # Motor de reglas configurables + Threat Intel (IP/IOC)
│   ├── analytics/          # Pandas features + Isolation Forest + K-Means + Explicabilidad
│   ├── alert_manager/      # Deduplicación, triage de alertas y ciclo de vida de incidentes
│   ├── database/           # Modelos PostgreSQL (SQLAlchemy), cliente MongoDB y datos semilla
│   ├── security/           # Auth PBKDF2/JWT, RBAC, Rate Limit, File Validator, Auditoría
│   └── dashboard/          # Consola SOC en HTML, CSS y JavaScript + Chart.js
├── lab/                    # Generador y muestras de logs [SYNTHETIC_TEST_DATA]
├── tests/                  # Suite automatizada Pytest (seguridad, reglas, ML, E2E, rendimiento)
├── docs/                   # Arquitectura, Modelo de Datos, Detección/ML y Guía API
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## Inicio Rápido

### Opción A — Docker Compose (PostgreSQL 16 + MongoDB 7 + SENTINEL)
```bash
cp .env.example .env
docker compose up --build
```
- **Dashboard SOC**: `http://localhost:8000/`
- **Swagger OpenAPI**: `http://localhost:8000/api/docs`
- **ReDoc**: `http://localhost:8000/api/redoc`

### Opción B — Ejecución Local en Python (Desarrollo / Demo Rápida)
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Generar archivos de logs sintéticos de muestra en lab/sample_logs/
python -m lab.generator

# Iniciar servidor FastAPI + Dashboard SOC (usa SQLite + store JSON local por defecto)
uvicorn sentinel.api.main:app --reload --port 8000
```

### Credenciales Demo Pre-cargadas (RBAC)
| Rol | Usuario | Contraseña |
|---|---|---|
| Administrador | `admin` | `SentinelAdmin!2026` |
| Líder SOC | `soclead` | `SentinelLead!2026` |
| Analista SOC | `analyst` | `SentinelAnalyst!2026` |
| Solo Lectura | `viewer` | `SentinelViewer!2026` |

---

## Laboratorio de Demostración y Pruebas Automatizadas

1. Inicia sesión en el Dashboard (`http://localhost:8000/`) o vía API.
2. Pulsa **"Cargar Lab Sintético"** para ingerir los registros sintéticos (`synthetic_auth.log`, `synthetic_firewall.log`, `synthetic_system.jsonl`), disparar las reglas deterministas y ejecutar `IsolationForest` + `KMeans`.
3. Inspecciona las alertas en **Alertas & Triage** y observa la separación explícita entre **Anomalía Estadística (ML)**, **Regla / IOC** y **Amenaza Confirmada**.

### Ejecutar la Suite de Pruebas (`pytest`)
```bash
pytest
```
La suite verifica:
- Autenticación, sesiones revocables, RBAC, auditoría, rate limiting y validación segura de archivos.
- Parsing y normalización de SSH, sudo, firewall, Nginx/Apache, JSONL y CSV.
- Detección de fuerza bruta, múltiples IPs, horario inusual, ráfagas críticas, conexiones sospechosas e IOCs.
- Prevención de falsos positivos (`ana.lopez` con 2 fallos aislados y cuenta programada `backup-svc`).
- Explicabilidad de `IsolationForest` + `KMeans` y garantía de que ML nunca confirma amenazas automáticamente.
- Rendimiento del parser + motor de reglas procesando **5,000 eventos en menos de 5 segundos**.

---

## Documentación Técnica
- [Arquitectura Técnica](docs/ARCHITECTURE.md)
- [Modelo de Datos (PostgreSQL + MongoDB)](docs/DATA_MODEL.md)
- [Motor de Detección e IA Explicable](docs/DETECTION_AND_ML.md)
- [Guía de API REST](docs/API_GUIDE.md)
