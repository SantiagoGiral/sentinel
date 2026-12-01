# SENTINEL — Arquitectura Técnica del Sistema

## 1. Propósito y Alcance Defensivo

**SENTINEL** es una plataforma inteligente de monitoreo y análisis de ciberseguridad inspirada en plataformas **SIEM (Security Information and Event Management)** y flujos reales de un **SOC (Security Operations Center)**.

> **Principio de uso autorizado**: SENTINEL es una plataforma estrictamente defensiva y educativa. Opera únicamente sobre registros, activos y redes debidamente autorizados. No contiene módulos ofensivos, explotación de vulnerabilidades, robo de credenciales ni acceso no autorizado.

> **Principio de rigor analítico**: Una anomalía detectada por Machine Learning representa una desviación estadística respecto a una línea base de comportamiento, **nunca** una confirmación automática de compromiso o ataque. SENTINEL diferencia formalmente entre:
> - `statistical_anomaly` (Anomalía estadística pendiente de triage)
> - `rule_detection` (Coincidencia con regla determinista o IOC)
> - `confirmed_threat` (Amenaza confirmada únicamente tras correlación verificada y validación del analista SOC)

---

## 2. Arquitectura de Componentes

La plataforma separa responsabilidades en capas independientes y comprobables:

```mermaid
flowchart LR
    subgraph Sources["Fuentes Autorizadas & Lab Sintético"]
        F1["Archivos de Logs<br/>(auth.log, syslog, firewall, JSONL)"]
        F2["Ingesta vía API<br/>(REST JSON Batch)"]
        F3["Eventos de Sistema<br/>& Autenticación"]
    end

    subgraph Ingestion["Collectors & Parsers"]
        C["Collectors<br/>(Validación, límites, etiquetado)"]
        P["Parsers & Normalizador<br/>(Regex + Esquema ECS-like)"]
    end

    subgraph Storage["Persistencia Híbrida"]
        PG[("PostgreSQL<br/>Usuarios, RBAC, Sesiones,<br/>Reglas, Alertas, Incidentes,<br/>IOCs, Auditoría")]
        MG[("MongoDB<br/>Logs crudos, Eventos<br/>normalizados, Análisis ML")]
    end

    subgraph Intelligence["Detección & Analítica IA"]
        RE["Detection Engine<br/>(Reglas configurables<br/>con umbrales dinámicos)"]
        TI["Threat Intelligence<br/>(Análisis IP, listas IOC,<br/>patrones sospechosos)"]
        ML["Analytics ML<br/>(Isolation Forest, K-Means,<br/>Clasificador + Explicador)"]
    end

    subgraph Operations["Operaciones SOC"]
        AM["Alert Manager<br/>(Deduplicación, severidad,<br/>confianza, triage)"]
        IM["Incident Manager<br/>(Clasificación, asignación,<br/>historial de resolución)"]
        API["FastAPI REST API<br/>(JWT, RBAC, Rate Limit,<br/>OpenAPI Docs)"]
        UI["Dashboard SOC<br/>(HTML/CSS/JS + Gráficos)"]
    end

    F1 --> C
    F2 --> C
    F3 --> C
    C --> P
    P --> MG
    P --> RE
    P --> TI
    MG --> ML
    RE --> AM
    TI --> AM
    ML --> AM
    AM --> PG
    AM --> IM
    IM --> PG
    PG --> API
    MG --> API
    API --> UI
```

---

## 3. Responsabilidades por Módulo

| Módulo | Ruta | Responsabilidad |
|---|---|---|
| **API** | `sentinel/api/` | Endpoints REST en FastAPI, documentación OpenAPI/Swagger, inyección de dependencias, CORS, manejo centralizado de errores. |
| **Security** | `sentinel/security/` | Autenticación JWT con sesiones revocables, hashing PBKDF2-HMAC-SHA256, control de acceso RBAC, limitación de tasa (rate limiting), validación de archivos y auditoría. |
| **Collectors** | `sentinel/collectors/` | Ingesta controlada de archivos de log, registros de autenticación, eventos del sistema y payloads API con trazabilidad de origen. |
| **Parsers** | `sentinel/parsers/` | Detección de formato (SSH/auth.log, syslog, firewall, web access, JSON/JSONL, CSV), extracción vía Regex y normalización a un esquema unificado (`NormalizedEvent`). |
| **Detection Engine** | `sentinel/detection_engine/` | Motor de reglas deterministas configurables (fuerza bruta, múltiples IPs, horarios inusuales, ráfagas críticas, conexiones sospechosas) y enriquecimiento con Inteligencia de Amenazas (IOCs e IPs). |
| **Analytics (IA/ML)** | `sentinel/analytics/` | Ingeniería de características con Pandas, detección de anomalías con `IsolationForest`, agrupación con `KMeans`, clasificación de riesgo y módulo de explicabilidad por característica. |
| **Alert Manager** | `sentinel/alert_manager/` | Correlación/deduplicación de alertas, etiquetado estricto de naturaleza (`statistical_anomaly` vs `rule_detection` vs `confirmed_threat`) y gestión completa de incidentes con historial auditable. |
| **Database** | `sentinel/database/` | Persistencia relacional en PostgreSQL (SQLAlchemy 2.0) y documental en MongoDB (`pymongo`), con soporte de almacenamiento en memoria para pruebas unitarias aisladas. |
| **Dashboard** | `sentinel/dashboard/` | Interfaz web SOC en HTML5, CSS3 y JavaScript modular con gráficos interactivos de actividad por hora, categorías, tendencias, triage de alertas, gestión de reglas e incidentes. |
| **Lab** | `lab/` | Generador reproducible de logs sintéticos identificados explícitamente como `SYNTHETIC_TEST_DATA` para demostración y validación controlada. |
| **Tests** | `tests/` | Suite automatizada con `pytest` cubriendo seguridad, parsers, reglas, ML, falsos positivos, API e indicadores de rendimiento. |

---

## 4. Flujo de Procesamiento de Eventos (Pipeline SIEM)

```mermaid
sequenceDiagram
    participant Src as Fuente / Analista
    participant API as FastAPI + Security
    participant Col as Collector + Validator
    participant Prs as Parser + Normalizer
    participant DB as MongoDB / PostgreSQL
    participant Eng as Detection Engine + TI
    participant ML as ML Analytics
    participant Alert as Alert Manager

    Src->>API: Envía log / archivo / evento JSON (JWT)
    API->>API: Verifica JWT, RBAC, Rate Limit y archivo
    API->>Col: Delega ingesta segura
    Col->>Prs: Extrae y normaliza cada registro
    Prs->>DB: Persiste raw_log y normalized_event (MongoDB)
    Prs->>Eng: Evalúa reglas configurables + IOCs
    Eng->>Alert: Genera alertas tipo rule_detection (si aplica)
    Alert->>DB: Deduplica y guarda alerta (PostgreSQL)
    Note over ML,DB: Bajo demanda o tras lote de eventos
    ML->>DB: Lee eventos normalizados (Pandas)
    ML->>ML: IsolationForest + KMeans + Explicador
    ML->>Alert: Emite statistical_anomaly con explicación detallada
    Alert->>DB: Persiste alerta sin marcarla como amenaza confirmada
```

---

## 5. Controles de Seguridad Integrados

1. **Autenticación y Sesiones**: Tokens JWT firmados (`HS256`) respaldados por registros de sesión en PostgreSQL (`user_sessions`), lo que permite revocación inmediata (logout real) e inspección de sesiones activas.
2. **Contraseñas**: Hashing con `PBKDF2-HMAC-SHA256` (310,000+ iteraciones y salt criptográfico aleatorio por usuario) y comparación en tiempo constante (`hmac.compare_digest`).
3. **RBAC (Control de Acceso Basado en Roles)**:
   - `admin`: Control total, usuarios, auditoría, configuración.
   - `soc_lead`: Gestión de reglas, incidentes, confirmación de amenazas, IOCs, laboratorio.
   - `analyst`: Ingesta de logs, triage de alertas, actualización de incidentes, ejecución ML.
   - `viewer`: Lectura de dashboard, eventos, alertas e incidentes (sin mutaciones).
4. **Validación de Archivos**: Lista blanca de extensiones (`.log`, `.txt`, `.json`, `.jsonl`, `.csv`), límite de tamaño configurable (por defecto 5 MB), detección de bytes nulos/binarios y prevención de path traversal.
5. **Rate Limiting**: Limitador de ventana deslizante por cliente IP/usuario con cabeceras `X-RateLimit-*` y respuestas HTTP `429 Too Many Requests`.
6. **Auditoría y Registro de Errores**: Toda acción crítica (login exitoso/fallido, cambio de regla, promoción de incidente, carga de archivos, confirmación de amenaza) queda registrada en `audit_logs` y en logs estructurados JSON.
