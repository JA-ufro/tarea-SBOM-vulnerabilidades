from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Form, Query, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .db import ensure_db
from .ingest import has_results_files, import_results
from .pipeline import MANAGER
from .queries import (
    codeql_issues_by_repo,
    codeql_rules_distribution_global,
    codeql_issue_details,
    codeql_rules,
    codeql_distribution,
    grype_vulnerabilities_by_repo,
    grype_packages_distribution,
    grouped_vulnerabilities,
    latest_run_id,
    list_runs,
    repo_options,
    repo_summaries,
    run_summary,
    severity_distribution,
    workflow_findings,
    workflow_findings_by_repo,
    workflow_sbom_components_by_repo,
    workflow_sbom_grouped,
    workflow_source_distribution,
    workflow_source_by_repo,
    workflow_zizmor_severity_distribution,
    workflow_zizmor_grouped,
    zizmor_rules_distribution_global,
)


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = Jinja2Templates(directory=str(ROOT / "webapp" / "templates"))

app = FastAPI(title="SBOM Vulnerability Dashboard", version="0.1.0")
app.mount("/static", StaticFiles(directory=str(ROOT / "webapp" / "static")), name="static")


@app.on_event("startup")
def startup_bootstrap() -> None:
    ensure_db()
    if latest_run_id() is None and has_results_files():
        import_results(trigger="auto-import", notes="bootstrap from existing data/results")


@app.get("/")
def home(
    request: Request,
    tab: str = Query(default="analysis"),
    run_id: int | None = Query(default=None),
    grype_repo: str = Query(default="all"),
    codeql_repo: str = Query(default="all"),
    workflows_repo: str = Query(default="all"),
):
    chosen_run_id = run_id or latest_run_id()
    runs = list_runs()
    analysis_ready = chosen_run_id is not None
    selected_grype_repo = None if grype_repo == "all" else grype_repo
    selected_codeql_repo = None if codeql_repo == "all" else codeql_repo
    selected_workflows_repo = None if workflows_repo == "all" else workflows_repo

    summary = {
        "total_dependencies": 0,
        "total_grype_vulns": 0,
        "total_codeql_issues": 0,
        "total_zizmor_findings": 0,
        "repos_count": 0,
    }
    by_repo = []
    grype_severity = []
    codeql_levels = []
    grype_vulns = []
    codeql_rules_rows = []
    codeql_issue_rows = []
    workflows_source = []
    workflows_zizmor_severity = []
    workflows_zizmor = []
    workflows_sbom = []
    workflows_grype = []
    workflows_codeql = []
    grype_by_repo = []
    codeql_by_repo = []
    workflows_by_repo = []
    workflows_sbom_by_repo = []
    workflows_grype_by_repo = []
    workflows_codeql_by_repo = []
    grype_packages_global = []
    codeql_rules_global = []
    workflows_zizmor_rules_global = []
    repos = []
    if analysis_ready and chosen_run_id is not None:
        summary = run_summary(chosen_run_id)
        by_repo = repo_summaries(chosen_run_id)
        grype_severity = severity_distribution(chosen_run_id, selected_grype_repo)
        codeql_levels = codeql_distribution(chosen_run_id, selected_codeql_repo)
        grype_vulns = grouped_vulnerabilities(chosen_run_id, selected_grype_repo, limit=120)
        codeql_rules_rows = codeql_rules(chosen_run_id, selected_codeql_repo, limit=50)
        codeql_issue_rows = codeql_issue_details(chosen_run_id, selected_codeql_repo, limit=150)
        workflows_source = workflow_source_distribution(chosen_run_id, selected_workflows_repo)
        workflows_zizmor_severity = workflow_zizmor_severity_distribution(chosen_run_id, selected_workflows_repo)
        workflows_zizmor = workflow_zizmor_grouped(chosen_run_id, selected_workflows_repo, limit=120)
        workflows_sbom = workflow_sbom_grouped(chosen_run_id, selected_workflows_repo, limit=120)
        workflows_grype = workflow_findings(chosen_run_id, selected_workflows_repo, source="grype", limit=120)
        workflows_codeql = workflow_findings(chosen_run_id, selected_workflows_repo, source="codeql", limit=120)
        grype_by_repo = grype_vulnerabilities_by_repo(chosen_run_id, selected_grype_repo)
        codeql_by_repo = codeql_issues_by_repo(chosen_run_id, selected_codeql_repo)
        workflows_by_repo = workflow_source_by_repo(chosen_run_id, selected_workflows_repo)
        workflows_sbom_by_repo = workflow_sbom_components_by_repo(chosen_run_id, selected_workflows_repo)
        workflows_grype_by_repo = workflow_findings_by_repo(chosen_run_id, source="grype", repo=selected_workflows_repo)
        workflows_codeql_by_repo = workflow_findings_by_repo(chosen_run_id, source="codeql", repo=selected_workflows_repo)
        grype_packages_global = grype_packages_distribution(chosen_run_id, selected_grype_repo, limit=15)
        codeql_rules_global = codeql_rules_distribution_global(chosen_run_id, selected_codeql_repo, limit=15)
        workflows_zizmor_rules_global = zizmor_rules_distribution_global(chosen_run_id, limit=15)
        repos = repo_options(chosen_run_id)

    context = {
        "request": request,
        "tab": tab,
        "analysis_ready": analysis_ready,
        "selected_run": chosen_run_id,
        "selected_grype_repo": grype_repo,
        "selected_codeql_repo": codeql_repo,
        "selected_workflows_repo": workflows_repo,
        "runs": runs,
        "summary": summary,
        "by_repo": by_repo,
        "grype_severity": grype_severity,
        "codeql_levels": codeql_levels,
        "grype_vulns": grype_vulns,
        "codeql_rules": codeql_rules_rows,
        "codeql_issues": codeql_issue_rows,
        "workflows_source": workflows_source,
        "workflows_zizmor_severity": workflows_zizmor_severity,
        "workflows_zizmor": workflows_zizmor,
        "workflows_sbom": workflows_sbom,
        "workflows_grype": workflows_grype,
        "workflows_codeql": workflows_codeql,
        "grype_by_repo": grype_by_repo,
        "codeql_by_repo": codeql_by_repo,
        "workflows_by_repo": workflows_by_repo,
        "workflows_sbom_by_repo": workflows_sbom_by_repo,
        "workflows_grype_by_repo": workflows_grype_by_repo,
        "workflows_codeql_by_repo": workflows_codeql_by_repo,
        "grype_packages_global": grype_packages_global,
        "codeql_rules_global": codeql_rules_global,
        "workflows_zizmor_rules_global": workflows_zizmor_rules_global,
        "repo_options": repos,
        "pipeline": MANAGER.snapshot(),
    }
    return TEMPLATES.TemplateResponse(
        request=request,
        name="index.html",
        context=context,
    )


@app.post("/pipeline/start")
def pipeline_start(action: str = Form(...)):
    ok = MANAGER.start(action)
    if not ok:
        return JSONResponse(
            status_code=409,
            content={"ok": False, "message": "Ya hay una ejecucion en curso."},
        )
    return {"ok": True, "message": f"Pipeline iniciado ({action})."}


@app.get("/pipeline/status")
def pipeline_status():
    return MANAGER.snapshot()


@app.post("/results/reimport")
def reimport_results():
    if not has_results_files():
        return JSONResponse(
            status_code=404,
            content={"ok": False, "message": "No se encontraron archivos en data/results."},
        )
    run_id = import_results(trigger="manual-import", notes="reimport requested from frontend")
    return {"ok": True, "run_id": run_id}
