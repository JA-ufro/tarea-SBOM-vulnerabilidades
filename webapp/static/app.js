(function () {
  let repoChart = null;
  const chartInstances = [];

  function $(sel) {
    return document.querySelector(sel);
  }

  function parseCanvasData(canvas, key) {
    if (!canvas) return [];
    try {
      return JSON.parse(canvas.dataset[key] || "[]");
    } catch (_) {
      return [];
    }
  }

  function renderRepoComparisonChart() {
    const canvas = $("#repo-comparison-chart");
    if (!canvas || typeof window.Chart === "undefined") return;

    const rows = parseCanvasData(canvas, "byRepo");

    if (!Array.isArray(rows) || rows.length === 0) return;

    const labels = rows.map((r) => r.repo);
    const dependencies = rows.map((r) => Number(r.total_dependencies || 0));
    const grype = rows.map((r) => Number(r.total_grype_vulns || 0));
    const codeql = rows.map((r) => Number(r.total_codeql_issues || 0));
    const zizmor = rows.map((r) => Number(r.total_zizmor_findings || 0));

    if (repoChart) {
      repoChart.destroy();
    }

    repoChart = new Chart(canvas, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "total_dependencies",
            data: dependencies,
            backgroundColor: "rgba(37, 99, 235, 0.85)",
          },
          {
            label: "total_grype_vulns",
            data: grype,
            backgroundColor: "rgba(249, 115, 22, 0.9)",
          },
            {
              label: "total_codeql_issues",
              data: codeql,
              backgroundColor: "rgba(22, 163, 74, 0.9)",
            },
            {
              label: "total_zizmor_findings",
              data: zizmor,
              backgroundColor: "rgba(168, 85, 247, 0.85)",
            },
          ],
        },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          title: {
            display: true,
            text: "Comparacion por repositorio",
          },
        },
        scales: {
          x: {
            title: {
              display: true,
              text: "repo",
            },
          },
          y: {
            beginAtZero: true,
            title: {
              display: true,
              text: "Cantidad",
            },
          },
        },
      },
    });
    chartInstances.push(repoChart);

    document.querySelectorAll("#chart-metric-filters input[type='checkbox']").forEach((box) => {
      box.addEventListener("change", () => {
        const idx = Number(box.dataset.dataset);
        if (!Number.isInteger(idx) || !repoChart || !repoChart.data.datasets[idx]) return;
        repoChart.data.datasets[idx].hidden = !box.checked;
        repoChart.update();
      });
    });
  }

  function renderTopBarChart(canvasSelector, labelKey, valueKey, datasetLabel, color, title, maxBars) {
    const canvas = $(canvasSelector);
    if (!canvas || typeof window.Chart === "undefined") return;

    let points = parseCanvasData(canvas, "points");
    if (Number.isInteger(maxBars) && maxBars > 0 && Array.isArray(points)) {
      points = points.slice(0, maxBars);
    }

    if (!Array.isArray(points) || points.length === 0) return;

    const labels = points.map((p) => String(p[labelKey] || "unknown"));
    const values = points.map((p) => Number(p[valueKey] || 0));

    const chart = new Chart(canvas, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: datasetLabel,
            data: values,
            backgroundColor: color,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          title: {
            display: true,
            text: title,
          },
          legend: {
            display: false,
          },
        },
        scales: {
          x: {
            ticks: {
              maxRotation: 65,
              minRotation: 25,
            },
          },
          y: {
            beginAtZero: true,
            title: {
              display: true,
              text: "Cantidad",
            },
          },
        },
      },
    });

    chartInstances.push(chart);
  }

  function renderWorkflowsByRepoChart() {
    const canvas = $("#workflows-by-repo-chart");
    if (!canvas || typeof window.Chart === "undefined") return;

    const points = parseCanvasData(canvas, "points");
    if (!Array.isArray(points) || points.length === 0) return;

    const labels = points.map((p) => String(p.repo || "unknown"));
    const sbom = points.map((p) => Number(p.sbom || 0));
    const grype = points.map((p) => Number(p.grype || 0));
    const codeql = points.map((p) => Number(p.codeql || 0));
    const zizmor = points.map((p) => Number(p.zizmor || 0));

    const chart = new Chart(canvas, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "sbom",
            data: sbom,
            backgroundColor: "rgba(37, 99, 235, 0.85)",
          },
          {
            label: "grype",
            data: grype,
            backgroundColor: "rgba(249, 115, 22, 0.9)",
          },
          {
            label: "codeql",
            data: codeql,
            backgroundColor: "rgba(22, 163, 74, 0.9)",
          },
          {
            label: "zizmor",
            data: zizmor,
            backgroundColor: "rgba(168, 85, 247, 0.85)",
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          title: {
            display: true,
            text: "Hallazgos por repositorio y fuente",
          },
        },
        scales: {
          y: {
            beginAtZero: true,
            title: {
              display: true,
              text: "Cantidad",
            },
          },
        },
      },
    });

    chartInstances.push(chart);
  }

  function bindCollapsibleCards() {
    document.querySelectorAll(".collapse-card").forEach((card) => {
      const btn = card.querySelector(".collapse-toggle");
      if (!btn) return;

      btn.addEventListener("click", () => {
        const collapsed = card.classList.toggle("is-collapsed");
        btn.setAttribute("aria-expanded", String(!collapsed));

        if (!collapsed) {
          setTimeout(() => {
            chartInstances.forEach((chart) => {
              if (chart && typeof chart.resize === "function") {
                chart.resize();
              }
            });
          }, 220);
        }
      });
    });
  }

  async function postForm(url, data) {
    const body = new URLSearchParams(data);
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    return resp.json();
  }

  async function refreshPipeline() {
    const statusNode = $("#pipeline-status-chip");
    if (!statusNode) return;

    const resp = await fetch("/pipeline/status");
    const data = await resp.json();

    statusNode.textContent = data.status;
    statusNode.className = `chip ${data.status}`;

    const step = $("#pipeline-step");
    const start = $("#pipeline-start");
    const end = $("#pipeline-end");
    const logs = $("#pipeline-logs");

    if (step) step.textContent = data.current_step || "sin actividad";
    if (start) start.textContent = data.started_at || "-";
    if (end) end.textContent = data.finished_at || "-";
    if (logs) {
      logs.textContent = (data.logs || []).join("\n");
      logs.scrollTop = logs.scrollHeight;
    }
  }

  document.querySelectorAll("button[data-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const action = btn.dataset.action;
      if (action === "sync") {
        const ok = window.confirm(
          "Sincronizar repos puede eliminar submodulos no listados en data/repos.json. Continuar?"
        );
        if (!ok) return;
      }
      await postForm("/pipeline/start", { action });
      await refreshPipeline();
    });
  });

  const reimportBtn = $("#reimport-btn");
  if (reimportBtn) {
    reimportBtn.addEventListener("click", async () => {
      const data = await postForm("/results/reimport", {});
      if (data.ok) {
        window.location.href = `/?tab=analysis&run_id=${data.run_id}`;
      }
    });
  }

  if ($("#pipeline-status-chip")) {
    refreshPipeline();
    setInterval(refreshPipeline, 2500);
  }

  bindCollapsibleCards();
  renderRepoComparisonChart();
  renderTopBarChart(
    "#grype-repo-chart",
    "repo",
    "count",
    "vulnerabilities",
    "rgba(217, 119, 6, 0.9)",
    "Vulnerabilidades por repositorio"
  );
  renderTopBarChart(
    "#grype-package-chart",
    "package_name",
    "count",
    "vulnerabilities",
    "rgba(249, 115, 22, 0.9)",
    "Frecuencia de vulnerabilidades por paquete",
    10
  );
  renderTopBarChart(
    "#codeql-rule-chart",
    "rule_id",
    "count",
    "issues",
    "rgba(22, 163, 74, 0.9)",
    "Frecuencia de problemas por regla en CodeQL",
    10
  );
  renderTopBarChart(
    "#codeql-repo-chart",
    "repo",
    "count",
    "issues",
    "rgba(21, 128, 61, 0.9)",
    "Problemas CodeQL por repositorio"
  );
  renderTopBarChart(
    "#workflows-zizmor-rule-chart",
    "rule_id",
    "count",
    "findings",
    "rgba(37, 99, 235, 0.85)",
    "Frecuencia de hallazgos por regla en zizmor",
    10
  );
  renderTopBarChart(
    "#workflows-sbom-repo-chart",
    "repo",
    "count",
    "componentes",
    "rgba(14, 116, 144, 0.9)",
    "Dependencias de workflows por repositorio"
  );
  renderTopBarChart(
    "#workflows-grype-repo-chart",
    "repo",
    "count",
    "vulnerabilities",
    "rgba(249, 115, 22, 0.9)",
    "Hallazgos Grype de workflows por repositorio"
  );
  renderTopBarChart(
    "#workflows-codeql-repo-chart",
    "repo",
    "count",
    "issues",
    "rgba(22, 163, 74, 0.9)",
    "Hallazgos CodeQL de workflows por repositorio"
  );
  renderWorkflowsByRepoChart();
})();
