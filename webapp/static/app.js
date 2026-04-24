(function () {
  let repoChart = null;

  function $(sel) {
    return document.querySelector(sel);
  }

  function renderRepoComparisonChart() {
    const canvas = $("#repo-comparison-chart");
    if (!canvas || typeof window.Chart === "undefined") return;

    let rows = [];
    try {
      rows = JSON.parse(canvas.dataset.byRepo || "[]");
    } catch (_) {
      rows = [];
    }

    if (!Array.isArray(rows) || rows.length === 0) return;

    const labels = rows.map((r) => r.repo);
    const dependencies = rows.map((r) => Number(r.total_dependencies || 0));
    const grype = rows.map((r) => Number(r.total_grype_vulns || 0));
    const codeql = rows.map((r) => Number(r.total_codeql_issues || 0));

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

    document.querySelectorAll("#chart-metric-filters input[type='checkbox']").forEach((box) => {
      box.addEventListener("change", () => {
        const idx = Number(box.dataset.dataset);
        if (!Number.isInteger(idx) || !repoChart || !repoChart.data.datasets[idx]) return;
        repoChart.data.datasets[idx].hidden = !box.checked;
        repoChart.update();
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

  renderRepoComparisonChart();
})();
