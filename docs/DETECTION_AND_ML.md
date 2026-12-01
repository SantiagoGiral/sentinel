# SENTINEL — Motor de Detección y Analítica de IA/ML

## 1. Motor de Reglas Deterministas Configurables

Todas las reglas se persisten en la tabla `security_rules` de PostgreSQL y permiten activar/desactivar y ajustar umbrales en caliente desde la API o el Dashboard SOC sin reiniciar el servicio:

| Código | Tipo | Qué detecta | Parámetros configurables |
|---|---|---|---|
| `RULE-BRUTE-FORCE-001` | `failed_login_threshold` | Más de $N$ intentos fallidos en ventana deslizante | `threshold` (5), `window_minutes` (15), `group_by` (`source_ip`) |
| `RULE-MULTI-IP-002` | `multi_ip_user` | Un mismo usuario autenticándose desde múltiples IPs | `distinct_ip_threshold` (3), `window_minutes` (60), `include_failed` |
| `RULE-OFFHOURS-003` | `unusual_hours` | Actividad sensible en horarios inusuales | `start_hour` (0), `end_hour` (5), `monitored_categories`, `ignored_users` |
| `RULE-HIGH-CRIT-BURST-004` | `high_criticality_burst` | Ráfagas repetitivas de alta criticidad | `threshold` (3), `window_minutes` (30), `severities` |
| `RULE-SUSPICIOUS-CONN-005` | `suspicious_connection` | Conexiones bloqueadas hacia puertos sensibles | `sensitive_ports`, `min_blocked_connections` (3), `window_minutes` (30) |

### Prevención de Falsos Positivos
- La regla `RULE-OFFHOURS-003` incluye `ignored_users` (por defecto `backup-svc`, `cron-daemon`) para excluir tareas programadas legítimas.
- La regla `RULE-BRUTE-FORCE-001` usa una ventana deslizante estricta (`> threshold`), evitando dispararse por 1 o 2 errores tipográficos aislados.

---

## 2. Inteligencia Artificial Explicable (Isolation Forest + K-Means)

El módulo `sentinel/analytics/` transforma los eventos normalizados mediante **Pandas** en 10 características conductuales por entidad (`source_ip` / `host`):
1. `event_count` — Volumen total de eventos
2. `failed_auth_count` — Intentos fallidos de autenticación
3. `failure_ratio` — Tasa de fallos
4. `blocked_ratio` — Tasa de conexiones bloqueadas
5. `unique_users` — Usuarios distintos contactados
6. `unique_dst_ports` — Puertos destino distintos
7. `unique_hosts` — Hosts distintos alcanzados
8. `off_hours_ratio` — Proporción en horario inusual (00:00–05:59 UTC)
9. `high_severity_ratio` — Proporción de eventos `high` / `critical`
10. `events_per_minute` — Intensidad de ráfaga

### Pipeline de Modelos (Scikit-learn)
1. **Normalización**: `StandardScaler` para eliminar sesgos de escala.
2. **Detección de Anomalías**: `IsolationForest(n_estimators=150, contamination=0.15)` identifica entidades estadísticamente aisladas.
3. **Agrupación de Comportamientos**: `KMeans` segmenta las entidades en clústeres operativos (línea base, alto volumen, clúster atípico).
4. **Clasificación y Explicabilidad**: Calcula z-scores por característica contra la línea base y construye explicaciones comprensibles para el analista SOC.

---

## 3. Separación estricta: Anomalía Estadística vs. Amenaza Confirmada

SENTINEL aplica una política rigurosa en datos, API e interfaz:
- Toda alerta generada por Machine Learning se clasifica obligatoriamente como `classification_type = "statistical_anomaly"` con `is_confirmed_threat = false`.
- Una alerta solo pasa a `classification_type = "confirmed_threat"` y `status = "confirmed"` cuando un usuario con permiso `alerts:confirm` (`soc_lead` o `admin`) verifica la evidencia y realiza el triage formal.
