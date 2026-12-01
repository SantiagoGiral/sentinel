# SENTINEL — Modelo de Datos

SENTINEL adopta una **arquitectura de persistencia políglota**, igual que los SIEM modernos:
- **PostgreSQL (SQLAlchemy)**: Datos estructurados, transaccionales y auditables (usuarios, sesiones, reglas, alertas, incidentes, historial, IOCs, auditoría).
- **MongoDB**: Datos semiestructurados de alto volumen y esquema flexible (logs crudos, eventos normalizados, resultados de corridas de Machine Learning).

---

## 1. Modelo Relacional (PostgreSQL)

```mermaid
erDiagram
    USERS ||--o{ USER_SESSIONS : "mantiene"
    USERS ||--o{ AUDIT_LOGS : "genera"
    USERS ||--o{ INCIDENTS : "asignado_a"
    USERS ||--o{ INCIDENT_HISTORY : "registra"
    SECURITY_RULES ||--o{ ALERTS : "dispara"
    INCIDENTS ||--o{ ALERTS : "agrupa"
    INCIDENTS ||--o{ INCIDENT_HISTORY : "documenta"

    USERS {
        int id PK
        string username UK
        string email UK
        string full_name
        string password_hash
        string role
        boolean is_active
        datetime created_at
        datetime last_login_at
    }

    USER_SESSIONS {
        string id PK
        int user_id FK
        string token_jti UK
        string ip_address
        string user_agent
        boolean is_revoked
        datetime created_at
        datetime expires_at
    }

    AUDIT_LOGS {
        int id PK
        int user_id FK
        string username
        string action
        string resource_type
        string resource_id
        string ip_address
        string status
        json details
        datetime created_at
    }

    SECURITY_RULES {
        int id PK
        string code UK
        string name
        string description
        string rule_type
        string severity
        boolean enabled
        json parameters
        datetime created_at
        datetime updated_at
    }

    ALERTS {
        int id PK
        string fingerprint
        string title
        string description
        string category
        string severity
        string status
        string detection_source
        string classification_type
        float confidence_score
        string source_ip
        string username_target
        int rule_id FK
        int incident_id FK
        json event_ids
        json explanation
        boolean is_synthetic
        datetime created_at
        datetime updated_at
    }

    INCIDENTS {
        int id PK
        string code UK
        string title
        string description
        string category
        string severity
        string status
        int assigned_to_id FK
        string root_cause
        string containment_actions
        datetime created_at
        datetime updated_at
        datetime resolved_at
    }

    INCIDENT_HISTORY {
        int id PK
        int incident_id FK
        int actor_id FK
        string actor_username
        string previous_status
        string new_status
        string note
        datetime created_at
    }

    THREAT_IOCS {
        int id PK
        string ioc_type
        string value UK
        string threat_level
        string category
        string source
        string description
        boolean is_active
        boolean is_synthetic
        datetime created_at
    }
```

### Semántica clave en `ALERTS`
- `detection_source`: `rule_engine` | `threat_intel` | `ml_isolation_forest` | `hybrid`
- `classification_type`:
  - `statistical_anomaly`: Desviación estadística detectada por IA (NO confirmada como ataque).
  - `rule_detection`: Coincidencia con una regla configurable o indicador IOC.
  - `confirmed_threat`: Confirmación explícita tras triage humano / evidencia correlacionada.
- `status`: `open` | `triaging` | `escalated` | `confirmed` | `false_positive` | `closed`

---

## 2. Modelo Documental (MongoDB)

### Colección `raw_logs`
Almacena el registro original sin pérdida para preservación de evidencia y re-parsing:
```json
{
  "event_id": "evt-9f2c3a...",
  "source_name": "synthetic_auth.log",
  "collector": "file_collector",
  "raw_message": "[SYNTHETIC_TEST_DATA] Nov 30 03:14:22 auth-srv sshd[4120]: Failed password for invalid user admin from 198.51.100.42 port 55214 ssh2",
  "ingested_at": "2026-11-30T03:14:23Z",
  "is_synthetic": true
}
```

### Colección `normalized_events`
Esquema normalizado inspirado en **Elastic Common Schema (ECS)**:
```json
{
  "event_id": "evt-9f2c3a...",
  "timestamp": "2026-11-30T03:14:22+00:00",
  "source_type": "ssh_auth",
  "collector": "file_collector",
  "source_name": "synthetic_auth.log",
  "host": "auth-srv",
  "service": "sshd",
  "category": "authentication",
  "action": "login_failed",
  "outcome": "failure",
  "severity": "medium",
  "source_ip": "198.51.100.42",
  "destination_ip": "10.0.10.5",
  "source_port": 55214,
  "destination_port": 22,
  "protocol": "tcp",
  "username": "admin",
  "message": "Failed password for invalid user admin from 198.51.100.42 port 55214 ssh2",
  "tags": ["auth", "ssh", "synthetic_test_data"],
  "metadata": {
    "invalid_user": true,
    "pid": 4120
  },
  "is_synthetic": true
}
```

### Colección `ml_analyses`
Persiste los resultados explicables de cada ejecución del motor de Machine Learning:
```json
{
  "run_id": "ml-20261130-001",
  "executed_at": "2026-11-30T22:30:00Z",
  "total_events_analyzed": 420,
  "entities_profiled": 18,
  "anomalies_detected": 3,
  "model_info": {
    "anomaly_model": "IsolationForest",
    "clustering_model": "KMeans",
    "classifier_model": "HeuristicRiskClassifier"
  },
  "clusters": [...],
  "findings": [
    {
      "entity_key": "198.51.100.42",
      "anomaly_score": -0.24,
      "risk_probability": 0.87,
      "cluster_id": 2,
      "predicted_class": "credential_attack_pattern",
      "classification_type": "statistical_anomaly",
      "confirmation_disclaimer": "Anomalía estadística detectada por Isolation Forest; requiere verificación de analista o correlación determinista antes de considerarse amenaza confirmada.",
      "top_contributing_features": [
        {"feature": "failed_auth_count", "value": 18, "baseline_mean": 1.2, "z_score": 4.9, "reason": "Volumen inusualmente alto de autenticaciones fallidas"}
      ]
    }
  ]
}
```
