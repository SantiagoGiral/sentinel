/**
 * Cliente HTTP modular para comunicarse con la API REST de SENTINEL SIEM.
 */
window.SentinelAPI = (() => {
  const BASE = "/api/v1";
  let token = localStorage.getItem("sentinel_jwt") || "";

  function setToken(newToken) {
    token = newToken || "";
    if (token) {
      localStorage.setItem("sentinel_jwt", token);
    } else {
      localStorage.removeItem("sentinel_jwt");
    }
  }

  function getToken() {
    return token;
  }

  async function request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const res = await fetch(`${BASE}${path}`, { ...options, headers });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { detail: text };
    }

    if (!res.ok) {
      const msg = (data && data.detail) || `Error HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  return {
    setToken,
    getToken,
    login: (username, password) =>
      request("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
    logout: () => request("/auth/logout", { method: "POST" }),
    me: () => request("/auth/me"),
    dashboardSummary: () => request("/dashboard/summary"),
    listEvents: (params = {}) => {
      const qs = new URLSearchParams(
        Object.entries(params).filter(([, v]) => v !== "" && v !== null && v !== undefined)
      ).toString();
      return request(`/events${qs ? `?${qs}` : ""}`);
    },
    ingestEvents: (payload) =>
      request("/events/ingest", { method: "POST", body: JSON.stringify(payload) }),
    uploadLogFile: (file, isSynthetic) => {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("run_detection", "true");
      fd.append("is_synthetic", isSynthetic ? "true" : "false");
      return request("/events/upload", { method: "POST", body: fd });
    },
    listAlerts: (params = {}) => {
      const qs = new URLSearchParams(
        Object.entries(params).filter(([, v]) => v !== "" && v !== null && v !== undefined)
      ).toString();
      return request(`/alerts${qs ? `?${qs}` : ""}`);
    },
    triageAlert: (id, payload) =>
      request(`/alerts/${id}/triage`, { method: "PATCH", body: JSON.stringify(payload) }),
    promoteAlert: (id, payload = {}) =>
      request(`/alerts/${id}/promote`, { method: "POST", body: JSON.stringify(payload) }),
    listIncidents: () => request("/incidents"),
    createIncident: (payload) =>
      request("/incidents", { method: "POST", body: JSON.stringify(payload) }),
    updateIncident: (id, payload) =>
      request(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
    listRules: () => request("/rules"),
    updateRule: (id, payload) =>
      request(`/rules/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
    evaluateRules: () => request("/rules/evaluate", { method: "POST" }),
    analyzeIp: (ip) => request(`/threat-intel/ip/${encodeURIComponent(ip)}`),
    listIocs: () => request("/threat-intel/iocs"),
    createIoc: (payload) =>
      request("/threat-intel/iocs", { method: "POST", body: JSON.stringify(payload) }),
    runML: (contamination = 0.15) =>
      request("/analytics/run", {
        method: "POST",
        body: JSON.stringify({ contamination, create_alerts: true }),
      }),
    latestML: () => request("/analytics/latest"),
    labInfo: () => request("/lab/info"),
    loadSyntheticLab: () => request("/lab/load-synthetic?run_ml=true", { method: "POST" }),
    clearSyntheticLab: () => request("/lab/clear-synthetic", { method: "DELETE" }),
    auditLogs: () => request("/audit-logs?limit=80"),
  };
})();
