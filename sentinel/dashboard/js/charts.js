/**
 * Gráficos interactivos del Dashboard SOC (Chart.js + fallback Canvas offline).
 */
window.SentinelCharts = (() => {
  const instances = {};

  function destroyIfExists(id) {
    if (instances[id]) {
      instances[id].destroy();
      delete instances[id];
    }
  }

  function renderFallbackBars(canvasId, labels, values, color = "#38bdf8") {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const w = (canvas.width = canvas.parentElement.clientWidth || 400);
    const h = (canvas.height = 240);
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px sans-serif";
    if (!values.length || Math.max(...values) === 0) {
      ctx.fillText("Sin datos disponibles — carga el Laboratorio Sintético", 20, h / 2);
      return;
    }
    const maxVal = Math.max(...values, 1);
    const barW = Math.max(8, (w - 40) / values.length - 6);
    values.forEach((v, i) => {
      const barH = ((h - 50) * v) / maxVal;
      const x = 20 + i * (barW + 6);
      const y = h - 30 - barH;
      ctx.fillStyle = color;
      ctx.fillRect(x, y, barW, barH);
      ctx.fillStyle = "#94a3b8";
      ctx.fillText(String(labels[i]).slice(0, 8), x, h - 10);
    });
  }

  function renderDashboardCharts(summary) {
    const hourly = summary.activity_by_hour || [];
    const cats = summary.events_by_category || [];
    const trends = summary.security_trends || {};
    const topIps = summary.top_source_ips || [];

    if (typeof window.Chart === "undefined") {
      renderFallbackBars("chart-hourly", hourly.map((h) => h.hour), hourly.map((h) => h.total_events));
      renderFallbackBars("chart-categories", cats.map((c) => c.category), cats.map((c) => c.count), "#a855f7");
      renderFallbackBars(
        "chart-trends",
        ["Reglas/IOC", "Anomalía ML", "Confirmada"],
        [
          (trends.alerts_by_classification || {}).rule_detection || 0,
          (trends.alerts_by_classification || {}).statistical_anomaly || 0,
          (trends.alerts_by_classification || {}).confirmed_threat || 0,
        ],
        "#f59e0b"
      );
      renderFallbackBars("chart-top-ips", topIps.map((i) => i.ip), topIps.map((i) => i.events), "#10b981");
      return;
    }

    const gridColor = "rgba(148, 163, 184, 0.12)";
    const textColor = "#94a3b8";

    // 1. Actividad por hora
    destroyIfExists("chart-hourly");
    instances["chart-hourly"] = new Chart(document.getElementById("chart-hourly"), {
      type: "line",
      data: {
        labels: hourly.map((h) => h.hour),
        datasets: [
          {
            label: "Eventos totales",
            data: hourly.map((h) => h.total_events),
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.18)",
            fill: true,
            tension: 0.35,
          },
          {
            label: "Alta / Crítica severidad",
            data: hourly.map((h) => h.high_critical_events),
            borderColor: "#ef4444",
            backgroundColor: "rgba(239, 68, 68, 0.16)",
            fill: true,
            tension: 0.35,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: textColor } } },
        scales: {
          x: { ticks: { color: textColor }, grid: { color: gridColor } },
          y: { beginAtZero: true, ticks: { color: textColor }, grid: { color: gridColor } },
        },
      },
    });

    // 2. Eventos por categoría
    destroyIfExists("chart-categories");
    instances["chart-categories"] = new Chart(document.getElementById("chart-categories"), {
      type: "doughnut",
      data: {
        labels: cats.length ? cats.map((c) => c.category) : ["Sin datos"],
        datasets: [
          {
            data: cats.length ? cats.map((c) => c.count) : [1],
            backgroundColor: ["#38bdf8", "#a855f7", "#10b981", "#f59e0b", "#ef4444", "#6366f1"],
            borderColor: "#151f32",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "bottom", labels: { color: textColor } } },
      },
    });

    // 3. Tendencias de alertas (Severidad + Clasificación)
    const sev = trends.alerts_by_severity || {};
    const cls = trends.alerts_by_classification || {};
    destroyIfExists("chart-trends");
    instances["chart-trends"] = new Chart(document.getElementById("chart-trends"), {
      type: "bar",
      data: {
        labels: ["Critical", "High", "Medium", "Low", "Anomalía ML", "Regla/IOC", "Confirmada"],
        datasets: [
          {
            label: "Alertas",
            data: [
              sev.critical || 0,
              sev.high || 0,
              sev.medium || 0,
              sev.low || 0,
              cls.statistical_anomaly || 0,
              cls.rule_detection || 0,
              cls.confirmed_threat || 0,
            ],
            backgroundColor: [
              "#ef4444",
              "#f97316",
              "#f59e0b",
              "#38bdf8",
              "#a855f7",
              "#0ea5e9",
              "#dc2626",
            ],
            borderRadius: 5,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: textColor }, grid: { display: false } },
          y: { beginAtZero: true, ticks: { color: textColor, precision: 0 }, grid: { color: gridColor } },
        },
      },
    });

    // 4. Top Source IPs
    destroyIfExists("chart-top-ips");
    instances["chart-top-ips"] = new Chart(document.getElementById("chart-top-ips"), {
      type: "bar",
      data: {
        labels: topIps.map((i) => i.ip),
        datasets: [
          {
            label: "Eventos",
            data: topIps.map((i) => i.events),
            backgroundColor: "#10b981",
            borderRadius: 5,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, ticks: { color: textColor }, grid: { color: gridColor } },
          y: { ticks: { color: textColor }, grid: { display: false } },
        },
      },
    });
  }

  return { renderDashboardCharts };
})();
