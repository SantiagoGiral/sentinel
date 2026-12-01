/**
 * Controlador principal de la interfaz SOC de SENTINEL SIEM.
 */
(() => {
  const state = {
    user: null,
    currentView: "overview",
    alertsCache: [],
  };

  const VIEW_META = {
    overview: ["Dashboard SOC", "Eventos recibidos, alertas activas, incidentes críticos y tendencias"],
    alerts: ["Alertas & Triage", "Diferenciación estricta entre anomalías estadísticas (ML), reglas deterministas y amenazas confirmadas"],
    events: ["Eventos & Ingesta", "Importación segura de archivos de log, colector API y exploración normalizada"],
    analytics: ["Analítica IA (Machine Learning)", "Isolation Forest, K-Means y explicabilidad por característica"],
    incidents: ["Gestión de Incidentes", "Clasificación, criticidad, estados de investigación e historial de resolución"],
    rules: ["Reglas Configurables", "Ajuste dinámico de umbrales y ventanas temporales"],
    "threat-intel": ["Inteligencia de Amenazas", "Análisis de direcciones IP y gestión de listas IOC"],
    lab: ["Laboratorio Sintético & Auditoría", "Datos de prueba controlados [SYNTHETIC_TEST_DATA] y registro auditable"],
  };

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toast(message, isError = false) {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast${isError ? " error" : ""}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function sevBadge(sev) {
    const s = (sev || "low").toLowerCase();
    return `<span class="badge sev-${esc(s)}">${esc(s)}</span>`;
  }

  function clsBadge(cls) {
    const labels = {
      statistical_anomaly: "Anomalía Estadística (ML)",
      rule_detection: "Regla / IOC",
      confirmed_threat: "Amenaza Confirmada",
    };
    return `<span class="badge cls-${esc(cls)}">${esc(labels[cls] || cls)}</span>`;
  }

  function hasPerm(perm) {
    return state.user && Array.isArray(state.user.permissions) && state.user.permissions.includes(perm);
  }

  // ------------------------------------------------------------------
  // Navegación & Autenticación
  // ------------------------------------------------------------------
  function switchView(viewName) {
    state.currentView = viewName;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    const [title, sub] = VIEW_META[viewName] || ["SENTINEL", ""];
    document.getElementById("view-title").textContent = title;
    document.getElementById("view-subtitle").textContent = sub;
    loadActiveView();
  }

  async function loadActiveView() {
    try {
      switch (state.currentView) {
        case "overview":
          await loadOverview();
          break;
        case "alerts":
          await loadAlerts();
          break;
        case "events":
          await loadEvents();
          break;
        case "analytics":
          await loadMLAnalytics();
          break;
        case "incidents":
          await loadIncidents();
          break;
        case "rules":
          await loadRules();
          break;
        case "threat-intel":
          await loadThreatIntel();
          break;
        case "lab":
          await loadLabAndAudit();
          break;
      }
    } catch (err) {
      if (err.status === 401) {
        handleSessionExpired();
      } else {
        toast(err.message, true);
      }
    }
  }

  function handleSessionExpired() {
    SentinelAPI.setToken("");
    state.user = null;
    document.getElementById("app-shell").classList.add("hidden");
    document.getElementById("login-view").classList.remove("hidden");
  }

  async function enterApp(user) {
    state.user = user;
    document.getElementById("current-user-name").textContent = `${user.full_name} (@${user.username})`;
    document.getElementById("current-user-role").textContent = `Rol: ${user.role}`;
    document.getElementById("login-view").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    await loadOverview();
  }

  // ------------------------------------------------------------------
  // 1. Overview SOC
  // ------------------------------------------------------------------
  async function loadOverview() {
    const data = await SentinelAPI.dashboardSummary();
    const k = data.kpis;
    document.getElementById("kpi-events").textContent = k.total_events;
    document.getElementById("kpi-active-alerts").textContent = k.active_alerts;
    document.getElementById("kpi-total-alerts-meta").textContent = `${k.total_alerts} alertas totales`;
    document.getElementById("kpi-critical-incidents").textContent = k.critical_incidents;
    document.getElementById("kpi-open-incidents-meta").textContent = `${k.open_incidents} incidentes abiertos`;
    document.getElementById("kpi-anomalies").textContent = k.statistical_anomalies_active;
    document.getElementById("kpi-confirmed").textContent = k.confirmed_threats;
    document.getElementById("kpi-fp-meta").textContent = `${k.false_positives} falsos positivos`;
    document.getElementById("kpi-rules-iocs").textContent = `${k.active_rules} / ${k.active_iocs}`;
    SentinelCharts.renderDashboardCharts(data);
  }

  // ------------------------------------------------------------------
  // 2. Alertas & Triage
  // ------------------------------------------------------------------
  async function loadAlerts() {
    const alerts = await SentinelAPI.listAlerts({
      severity: document.getElementById("filter-alert-severity").value,
      classification_type: document.getElementById("filter-alert-classification").value,
      status_filter: document.getElementById("filter-alert-status").value,
    });
    state.alertsCache = alerts;
    const tbody = document.getElementById("alerts-tbody");
    if (!alerts.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted">No hay alertas para los filtros seleccionados.</td></tr>`;
      return;
    }

    tbody.innerHTML = alerts
      .map(
        (a) => `
      <tr>
        <td><code>#${a.id}</code></td>
        <td>${sevBadge(a.severity)}</td>
        <td>${clsBadge(a.classification_type)}</td>
        <td>
          <strong>${esc(a.title)}</strong>
          ${a.is_synthetic ? '<span class="badge status-badge">SYNTHETIC</span>' : ""}
        </td>
        <td><code>${esc(a.source_ip || "—")}</code></td>
        <td>${Math.round((a.confidence_score || 0) * 100)}%</td>
        <td><span class="badge status-badge">${esc(a.status)}</span></td>
        <td>
          <button class="btn btn-secondary btn-sm" data-inspect-alert="${a.id}">Inspeccionar</button>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-inspect-alert]").forEach((btn) => {
      btn.addEventListener("click", () => inspectAlert(Number(btn.dataset.inspectAlert)));
    });
  }

  function inspectAlert(alertId) {
    const a = state.alertsCache.find((item) => item.id === alertId);
    if (!a) return;
    const panel = document.getElementById("alert-detail-panel");
    panel.classList.remove("hidden");
    document.getElementById("alert-detail-title").textContent = `Alerta #${a.id} — ${a.title}`;

    const exp = a.explanation || {};
    const factors = Array.isArray(exp.top_contributing_features) ? exp.top_contributing_features : [];

    const factorsHtml = factors.length
      ? `<ul>${factors.map((f) => `<li><strong>${esc(f.label)}:</strong> ${esc(f.reason)}</li>`).join("")}</ul>`
      : `<p class="muted">${esc(exp.trigger_reason || exp.assessment_note || "Sin factores adicionales.")}</p>`;

    const disclaimerHtml = exp.confirmation_disclaimer
      ? `<div class="policy-callout" style="margin: 0.75rem 0;">${esc(exp.confirmation_disclaimer)}</div>`
      : "";

    document.getElementById("alert-detail-body").innerHTML = `
      <div style="display:flex; gap:0.5rem; flex-wrap:wrap; margin-bottom:0.75rem;">
        ${sevBadge(a.severity)} ${clsBadge(a.classification_type)}
        <span class="badge status-badge">Origen: ${esc(a.detection_source)}</span>
        <span class="badge status-badge">Ocurrencias: ${a.occurrence_count}</span>
      </div>
      <p style="margin-bottom:0.75rem;">${esc(a.description)}</p>
      ${disclaimerHtml}
      <div class="item-card" style="margin: 0.75rem 0;">
        <strong>Explicación de detección:</strong>
        <div style="margin-top:0.4rem;">${factorsHtml}</div>
      </div>
      <div class="inline-form" style="margin-top:0.85rem;">
        <input type="text" id="triage-note" placeholder="Nota del analista SOC..." style="flex:1; min-width:220px;" />
        ${
          hasPerm("alerts:triage")
            ? `<button class="btn btn-secondary btn-sm" id="btn-triage-ing">En Triage</button>
               <button class="btn btn-ghost btn-sm" id="btn-triage-fp">Falso Positivo</button>`
            : ""
        }
        ${
          hasPerm("alerts:confirm")
            ? `<button class="btn btn-danger-outline btn-sm" id="btn-triage-confirm">Confirmar Amenaza</button>`
            : ""
        }
        ${
          hasPerm("incidents:write")
            ? `<button class="btn btn-primary btn-sm" id="btn-promote-inc">Promover a Incidente</button>`
            : ""
        }
      </div>
    `;

    const doTriage = async (statusVal, confirm = false) => {
      try {
        const note = document.getElementById("triage-note").value;
        await SentinelAPI.triageAlert(a.id, { status: statusVal, confirm_threat: confirm, note });
        toast(`Alerta #${a.id} actualizada a '${statusVal}'.`);
        await loadAlerts();
        inspectAlert(a.id);
      } catch (err) {
        toast(err.message, true);
      }
    };

    document.getElementById("btn-triage-ing")?.addEventListener("click", () => doTriage("triaging"));
    document.getElementById("btn-triage-fp")?.addEventListener("click", () => doTriage("false_positive"));
    document.getElementById("btn-triage-confirm")?.addEventListener("click", () => doTriage("confirmed", true));
    document.getElementById("btn-promote-inc")?.addEventListener("click", async () => {
      try {
        const note = document.getElementById("triage-note").value;
        const res = await SentinelAPI.promoteAlert(a.id, { note });
        toast(`Incidente creado: ${res.incident_code}`);
        await loadAlerts();
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  // ------------------------------------------------------------------
  // 3. Eventos & Ingesta
  // ------------------------------------------------------------------
  async function loadEvents() {
    const res = await SentinelAPI.listEvents({
      search: document.getElementById("filter-event-search").value,
      category: document.getElementById("filter-event-category").value,
      limit: 120,
    });
    const tbody = document.getElementById("events-tbody");
    const items = res.events || [];
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted">Sin eventos registrados. Usa "Cargar Lab Sintético" o sube un archivo de log.</td></tr>`;
      return;
    }
    tbody.innerHTML = items
      .map(
        (e) => `
      <tr>
        <td><code>${esc((e.timestamp || "").replace("T", " ").slice(0, 19))}</code></td>
        <td><span class="badge status-badge">${esc(e.category)}</span></td>
        <td>${sevBadge(e.severity)}</td>
        <td><code>${esc(e.action)}</code></td>
        <td><code>${esc(e.source_ip || "—")}</code></td>
        <td>${esc(e.username || "—")}</td>
        <td>${esc(e.message)} ${e.is_synthetic ? '<span class="badge status-badge">TEST</span>' : ""}</td>
      </tr>`
      )
      .join("");
  }

  // ------------------------------------------------------------------
  // 4. Analítica IA (ML)
  // ------------------------------------------------------------------
  async function loadMLAnalytics() {
    const report = await SentinelAPI.latestML();
    renderMLReport(report);
  }

  function renderMLReport(report) {
    const metaEl = document.getElementById("ml-summary-meta");
    const clustersEl = document.getElementById("ml-clusters-grid");
    const findingsEl = document.getElementById("ml-findings-list");

    if (!report || report.status === "no_runs_yet") {
      metaEl.textContent = "Aún no se ha ejecutado el pipeline ML. Carga el laboratorio y pulsa 'Ejecutar Pipeline ML'.";
      clustersEl.innerHTML = "";
      findingsEl.innerHTML = "";
      return;
    }

    metaEl.innerHTML = `Corrida <code>${esc(report.run_id)}</code> · Estado: <strong>${esc(report.status)}</strong> · Eventos analizados: <strong>${report.total_events_analyzed || 0}</strong> · Entidades perfiladas: <strong>${report.entities_profiled || 0}</strong> · Anomalías estadísticas: <strong>${report.anomalies_detected || 0}</strong>`;

    clustersEl.innerHTML = (report.clusters || [])
      .map(
        (c) => `
      <div class="item-card">
        <div class="item-card-header">
          <strong>Cluster #${c.cluster_id}</strong>
          <span class="badge status-badge">${c.entity_count} entidades</span>
        </div>
        <p class="muted" style="margin-bottom:0.45rem;">${esc(c.label)}</p>
        <div style="font-size:0.8rem;">
          Promedio eventos: <strong>${c.avg_event_count}</strong> · Fallos auth: <strong>${c.avg_failed_auth}</strong> · Anomalías: <strong>${c.anomalies_in_cluster}</strong>
        </div>
      </div>`
      )
      .join("");

    const findings = report.findings || [];
    if (!findings.length) {
      findingsEl.innerHTML = `<div class="muted">No se detectaron anomalías estadísticas en la última corrida.</div>`;
      return;
    }

    findingsEl.innerHTML = findings
      .map((f) => {
        const exp = f.explanation || {};
        const feats = (exp.top_contributing_features || [])
          .map((ft) => `<li><code>${esc(ft.feature)}</code>: ${esc(ft.reason)}</li>`)
          .join("");
        return `
        <div class="item-card">
          <div class="item-card-header">
            <div>
              <strong>Entidad: <code>${esc(f.entity_key)}</code></strong>
              <span style="margin-left:0.5rem;">${clsBadge("statistical_anomaly")}</span>
              ${sevBadge(f.severity)}
            </div>
            <span class="muted">Score IF: <code>${f.anomaly_score}</code> · Cluster #${f.cluster_id}</span>
          </div>
          <p style="margin-bottom:0.5rem;">${esc(exp.summary || "")}</p>
          <ul style="padding-left:1.2rem; font-size:0.84rem; margin-bottom:0.5rem;">${feats}</ul>
          <div class="muted" style="font-size:0.78rem;">⚠ ${esc(f.confirmation_disclaimer || "")}</div>
        </div>`;
      })
      .join("");
  }

  // ------------------------------------------------------------------
  // 5. Incidentes
  // ------------------------------------------------------------------
  async function loadIncidents() {
    const items = await SentinelAPI.listIncidents();
    const container = document.getElementById("incidents-list");
    if (!items.length) {
      container.innerHTML = `<div class="muted">No hay incidentes abiertos. Puedes promover una alerta o crear uno arriba.</div>`;
      return;
    }
    container.innerHTML = items
      .map(
        (inc) => `
      <div class="item-card">
        <div class="item-card-header">
          <div>
            <code>${esc(inc.code)}</code> <strong>${esc(inc.title)}</strong>
          </div>
          <div style="display:flex; gap:0.4rem;">
            ${sevBadge(inc.severity)}
            <span class="badge status-badge">${esc(inc.status)}</span>
          </div>
        </div>
        <p class="muted" style="margin-bottom:0.65rem;">${esc(inc.description)}</p>
        <div class="inline-form" style="margin-bottom:0.75rem;">
          <select data-inc-status="${inc.id}">
            ${["open", "triaging", "investigating", "contained", "resolved", "false_positive"]
              .map((st) => `<option value="${st}" ${inc.status === st ? "selected" : ""}>${st}</option>`)
              .join("")}
          </select>
          <input type="text" data-inc-note="${inc.id}" placeholder="Nota / acción de contención..." style="flex:1; min-width:200px;" />
          <button class="btn btn-secondary btn-sm" data-save-inc="${inc.id}">Guardar Estado</button>
        </div>
        <div style="font-size:0.8rem;" class="muted">
          <strong>Historial de resolución (${inc.history.length}):</strong>
          ${inc.history
            .slice(-4)
            .map(
              (h) =>
                `<div>• [${esc(h.created_at.slice(0, 19).replace("T", " "))}] <strong>${esc(h.actor_username)}</strong> → <code>${esc(h.new_status)}</code>: ${esc(h.note)}</div>`
            )
            .join("")}
        </div>
      </div>`
      )
      .join("");

    container.querySelectorAll("[data-save-inc]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.saveInc);
        const newStatus = container.querySelector(`[data-inc-status="${id}"]`).value;
        const note = container.querySelector(`[data-inc-note="${id}"]`).value;
        try {
          await SentinelAPI.updateIncident(id, { status: newStatus, note: note || undefined });
          toast(`Incidente #${id} actualizado a '${newStatus}'.`);
          await loadIncidents();
        } catch (err) {
          toast(err.message, true);
        }
      });
    });
  }

  // ------------------------------------------------------------------
  // 6. Reglas Configurables
  // ------------------------------------------------------------------
  async function loadRules() {
    const rules = await SentinelAPI.listRules();
    const container = document.getElementById("rules-list");
    container.innerHTML = rules
      .map(
        (r) => `
      <div class="item-card">
        <div class="item-card-header">
          <div>
            <code>${esc(r.code)}</code> <strong>${esc(r.name)}</strong>
            <span style="margin-left:0.5rem;">${sevBadge(r.severity)}</span>
          </div>
          <label class="checkbox-row">
            <input type="checkbox" data-rule-enabled="${r.id}" ${r.enabled ? "checked" : ""} />
            <span>Habilitada</span>
          </label>
        </div>
        <p class="muted" style="margin-bottom:0.65rem;">${esc(r.description)}</p>
        <div class="inline-form">
          <textarea data-rule-params="${r.id}" rows="2" style="flex:1; min-width:260px;">${esc(JSON.stringify(r.parameters))}</textarea>
          <button class="btn btn-primary btn-sm" data-save-rule="${r.id}">Guardar Umbrales</button>
        </div>
      </div>`
      )
      .join("");

    container.querySelectorAll("[data-save-rule]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.saveRule);
        const enabled = container.querySelector(`[data-rule-enabled="${id}"]`).checked;
        const rawParams = container.querySelector(`[data-rule-params="${id}"]`).value;
        try {
          const parsed = JSON.parse(rawParams);
          await SentinelAPI.updateRule(id, { enabled, parameters: parsed });
          toast("Regla actualizada correctamente.");
          await loadRules();
        } catch (err) {
          toast(`Error al actualizar regla: ${err.message}`, true);
        }
      });
    });
  }

  // ------------------------------------------------------------------
  // 7. Threat Intel & IOCs
  // ------------------------------------------------------------------
  async function loadThreatIntel() {
    const iocs = await SentinelAPI.listIocs();
    const tbody = document.getElementById("iocs-tbody");
    tbody.innerHTML = iocs
      .map(
        (i) => `
      <tr>
        <td><code>${esc(i.ioc_type)}</code></td>
        <td><code>${esc(i.value)}</code></td>
        <td>${sevBadge(i.threat_level)}</td>
        <td>${esc(i.category)}</td>
        <td>${esc(i.source)}</td>
        <td>${esc(i.description)}</td>
      </tr>`
      )
      .join("");
  }

  // ------------------------------------------------------------------
  // 8. Laboratorio & Auditoría
  // ------------------------------------------------------------------
  async function loadLabAndAudit() {
    const info = await SentinelAPI.labInfo();
    document.getElementById("lab-scenarios-list").innerHTML = `
      <div class="item-card">
        <strong>Rangos seguros utilizados:</strong> ${info.ip_ranges.map((r) => `<code>${esc(r)}</code>`).join(" ")}
        <ul style="padding-left:1.25rem; margin-top:0.65rem;">
          ${info.scenarios.map((s) => `<li>${esc(s)}</li>`).join("")}
        </ul>
      </div>`;

    const auditTbody = document.getElementById("audit-tbody");
    if (!hasPerm("audit:read")) {
      auditTbody.innerHTML = `<tr><td colspan="6" class="muted">Tu rol actual (${esc(state.user.role)}) no tiene permiso para consultar auditoría.</td></tr>`;
      return;
    }
    const logs = await SentinelAPI.auditLogs();
    auditTbody.innerHTML = logs
      .map(
        (l) => `
      <tr>
        <td><code>${esc(l.created_at.slice(0, 19).replace("T", " "))}</code></td>
        <td><strong>${esc(l.username)}</strong></td>
        <td><code>${esc(l.action)}</code></td>
        <td>${esc(l.resource_type)} ${l.resource_id ? `<code>${esc(l.resource_id)}</code>` : ""}</td>
        <td><code>${esc(l.ip_address || "—")}</code></td>
        <td><span class="badge status-badge">${esc(l.status)}</span></td>
      </tr>`
      )
      .join("");
  }

  // ------------------------------------------------------------------
  // Event Listeners Iniciales
  // ------------------------------------------------------------------
  document.addEventListener("DOMContentLoaded", async () => {
    // Quick role buttons
    document.querySelectorAll(".pill-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("login-username").value = btn.dataset.user;
        document.getElementById("login-password").value = btn.dataset.pass;
      });
    });

    // Login
    document.getElementById("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errBox = document.getElementById("login-error");
      errBox.classList.add("hidden");
      try {
        const res = await SentinelAPI.login(
          document.getElementById("login-username").value.trim(),
          document.getElementById("login-password").value
        );
        SentinelAPI.setToken(res.access_token);
        await enterApp(res.user);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    // Logout
    document.getElementById("logout-btn").addEventListener("click", async () => {
      try {
        await SentinelAPI.logout();
      } catch {
        // Ignorar si ya expiró
      }
      handleSessionExpired();
    });

    // Nav items
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    // Topbar actions
    document.getElementById("refresh-all-btn").addEventListener("click", loadActiveView);

    const runLoadSynthetic = async () => {
      try {
        toast("Cargando escenario sintético y ejecutando reglas + Isolation Forest...");
        const res = await SentinelAPI.loadSyntheticLab();
        toast(
          `Lab cargado: ${res.total_events_ingested} eventos, ${res.rule_alerts_processed} alertas de reglas y ${res.ml_anomalies_detected} anomalías ML.`
        );
        await loadActiveView();
      } catch (err) {
        toast(err.message, true);
      }
    };

    document.getElementById("quick-load-lab-btn").addEventListener("click", runLoadSynthetic);
    document.getElementById("lab-load-btn").addEventListener("click", runLoadSynthetic);

    document.getElementById("lab-clear-btn").addEventListener("click", async () => {
      try {
        const res = await SentinelAPI.clearSyntheticLab();
        toast(`Limpiados ${res.removed_synthetic_events} eventos y ${res.removed_synthetic_alerts} alertas sintéticas.`);
        await loadActiveView();
      } catch (err) {
        toast(err.message, true);
      }
    });

    const triggerML = async () => {
      try {
        const cont = Number(document.getElementById("ml-contamination").value || 0.15);
        const report = await SentinelAPI.runML(cont);
        toast(report.message);
        renderMLReport(report);
        if (state.currentView === "overview") await loadOverview();
      } catch (err) {
        toast(err.message, true);
      }
    };

    document.getElementById("quick-run-ml-btn").addEventListener("click", triggerML);
    document.getElementById("run-ml-btn").addEventListener("click", triggerML);

    // Filtros alertas
    ["filter-alert-severity", "filter-alert-classification", "filter-alert-status"].forEach((id) => {
      document.getElementById(id).addEventListener("change", loadAlerts);
    });
    document.getElementById("close-alert-detail").addEventListener("click", () => {
      document.getElementById("alert-detail-panel").classList.add("hidden");
    });

    // Subida de archivos de log
    document.getElementById("upload-log-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("log-file-input");
      if (!input.files.length) return;
      try {
        const res = await SentinelAPI.uploadLogFile(
          input.files[0],
          document.getElementById("upload-is-synthetic").checked
        );
        toast(`Archivo '${res.filename}': ${res.parsed_count} eventos parseados, ${res.alerts_generated} alertas.`);
        input.value = "";
        await loadEvents();
      } catch (err) {
        toast(err.message, true);
      }
    });

    // Ingesta manual
    document.getElementById("manual-ingest-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const rawLine = document.getElementById("manual-raw-line").value.trim();
      if (!rawLine) return;
      try {
        const res = await SentinelAPI.ingestEvents({
          events: [{ raw_line: rawLine }],
          source_name: "dashboard_manual",
          run_detection: true,
        });
        toast(`Evento ingerido (${res.ingested_count}); alertas disparadas: ${res.alerts_generated}.`);
        document.getElementById("manual-raw-line").value = "";
        await loadEvents();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById("search-events-btn").addEventListener("click", loadEvents);

    // Crear incidente
    document.getElementById("create-incident-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const inc = await SentinelAPI.createIncident({
          title: document.getElementById("inc-title").value.trim(),
          severity: document.getElementById("inc-severity").value,
          category: document.getElementById("inc-category").value.trim() || "unauthorized_access",
          description: document.getElementById("inc-desc").value.trim(),
        });
        toast(`Incidente ${inc.code} registrado.`);
        e.target.reset();
        await loadIncidents();
      } catch (err) {
        toast(err.message, true);
      }
    });

    // Re-evaluar reglas
    document.getElementById("evaluate-rules-btn").addEventListener("click", async () => {
      try {
        const res = await SentinelAPI.evaluateRules();
        toast(`Reglas evaluadas sobre ${res.events_evaluated} eventos (${res.alerts_processed} alertas).`);
      } catch (err) {
        toast(err.message, true);
      }
    });

    // Threat Intel IP Lookup
    document.getElementById("ip-analyze-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const ip = document.getElementById("ip-lookup-input").value.trim();
      try {
        const info = await SentinelAPI.analyzeIp(ip);
        const box = document.getElementById("ip-analysis-result");
        if (!info.valid) {
          box.innerHTML = `<div class="error-box">${esc(info.summary)}</div>`;
          return;
        }
        box.innerHTML = `
          <div class="item-card">
            <div class="item-card-header">
              <strong><code>${esc(info.ip)}</code> (${esc(info.network.scope)})</strong>
              <span>Riesgo: <strong>${info.risk_score}/100</strong> ${sevBadge(info.risk_level)}</span>
            </div>
            <div class="muted" style="margin-bottom:0.5rem;">
              Eventos: <strong>${info.telemetry.total_events}</strong> · Fallos Auth: <strong>${info.telemetry.failed_auth_count}</strong> · Bloqueos FW: <strong>${info.telemetry.blocked_connections}</strong>
            </div>
            <ul style="padding-left:1.2rem; font-size:0.84rem;">
              ${info.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}
            </ul>
          </div>`;
      } catch (err) {
        toast(err.message, true);
      }
    });

    // Crear IOC
    document.getElementById("create-ioc-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await SentinelAPI.createIoc({
          ioc_type: document.getElementById("ioc-type").value,
          threat_level: document.getElementById("ioc-level").value,
          value: document.getElementById("ioc-value").value.trim(),
          description: document.getElementById("ioc-desc").value.trim(),
        });
        toast("Indicador IOC agregado.");
        e.target.reset();
        await loadThreatIntel();
      } catch (err) {
        toast(err.message, true);
      }
    });

    // Restaurar sesión si existe JWT
    if (SentinelAPI.getToken()) {
      try {
        const user = await SentinelAPI.me();
        await enterApp(user);
      } catch {
        handleSessionExpired();
      }
    }
  });
})();
