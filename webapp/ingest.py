from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .db import ROOT, get_conn


RESULTS_DIR = ROOT / "data" / "results"
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_repo(file_name: str, suffix: str) -> str:
    return file_name[: -len(suffix)]


def _extract_cve_and_description(raw_match: dict[str, Any]) -> tuple[str | None, str]:
    vuln = raw_match.get("vulnerability", {})
    description = vuln.get("description") or ""

    related = raw_match.get("relatedVulnerabilities") or []
    for rel in related:
        rel_id = str(rel.get("id", "")).upper()
        if rel_id.startswith("CVE-"):
            return rel_id, (rel.get("description") or description)

    primary_id = str(vuln.get("id", ""))
    match = _CVE_PATTERN.search(primary_id)
    if match:
        return match.group(0).upper(), description

    for url in vuln.get("urls", []) or []:
        match = _CVE_PATTERN.search(str(url))
        if match:
            return match.group(0).upper(), description

    return None, description


def _is_workflow_path(path: str | None) -> bool:
    if not path:
        return False
    normalized = str(path).replace("\\", "/")
    lower = normalized.lower()
    return (
        "/.github/workflows/" in lower
        or lower.startswith(".github/workflows/")
        or lower.endswith("/action.yml")
        or lower.endswith("/action.yaml")
        or lower == "action.yml"
        or lower == "action.yaml"
    )


def _extract_workflow_path_from_locations(locations: Any) -> str:
    if not isinstance(locations, list):
        return ""
    for loc in locations:
        if not isinstance(loc, dict):
            continue
        candidate = str(loc.get("path") or loc.get("accessPath") or "")
        if _is_workflow_path(candidate):
            return candidate
    return ""


def import_results(trigger: str = "manual-import", notes: str = "") -> int:
    """Import JSON artifacts from data/results into SQLite.

    Returns created run id.
    """
    run_started = _now_iso()
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO scan_runs(started_at, status, trigger, notes) VALUES(?, ?, ?, ?)",
            (run_started, "running", trigger, notes),
        )
        run_id = int(cur.lastrowid)

    repos: set[str] = set()
    dep_count: dict[str, int] = defaultdict(int)
    grype_count: dict[str, int] = defaultdict(int)
    codeql_count: dict[str, int] = defaultdict(int)
    codeql_levels: dict[str, Counter] = defaultdict(Counter)
    codeql_issue_rows: list[tuple[Any, ...]] = []
    workflow_rows: list[tuple[Any, ...]] = []

    raw_lookup: dict[str, list[dict[str, Any]]] = {}
    if RESULTS_DIR.exists():
        for raw_path in RESULTS_DIR.glob("*-grype-raw.json"):
            repo = _extract_repo(raw_path.name, "-grype-raw.json")
            try:
                data = _load_json(raw_path)
                raw_lookup[repo] = data.get("matches", []) or []
            except Exception:
                raw_lookup[repo] = []

    vulnerabilities_rows: list[tuple[Any, ...]] = []

    if RESULTS_DIR.exists():
        for sbom_path in RESULTS_DIR.glob("*-sbom.json"):
            repo = _extract_repo(sbom_path.name, "-sbom.json")
            repos.add(repo)
            try:
                data = _load_json(sbom_path)
                artifacts = data.get("artifacts", []) or []
                dep_count[repo] = len(artifacts)

                for artifact in artifacts:
                    if not isinstance(artifact, dict):
                        continue
                    artifact_type = str(artifact.get("type") or "").lower()
                    workflow_file = _extract_workflow_path_from_locations(artifact.get("locations"))
                    if artifact_type != "github-action" and not workflow_file:
                        continue

                    package_name = str(artifact.get("name") or "")
                    version = str(artifact.get("version") or "")
                    purl = str(artifact.get("purl") or "")
                    finding_id = purl or f"{package_name}@{version}".strip("@") or package_name
                    message = (
                        f"Componente de workflow detectado por SBOM: {package_name}@{version}"
                        if package_name or version
                        else "Componente de workflow detectado por SBOM"
                    )

                    workflow_rows.append(
                        (
                            run_id,
                            repo,
                            "sbom",
                            finding_id,
                            "unknown",
                            "unknown",
                            workflow_file,
                            None,
                            package_name,
                            None,
                            0.0,
                            "N/A",
                            message,
                            "",
                            json.dumps(
                                {
                                    "artifact_type": artifact.get("type"),
                                    "version": version,
                                    "purl": purl,
                                    "found_by": artifact.get("foundBy"),
                                },
                                ensure_ascii=False,
                            ),
                        )
                    )
            except Exception:
                dep_count[repo] = 0

        for codeql_path in RESULTS_DIR.glob("*-codeql.json"):
            repo = _extract_repo(codeql_path.name, "-codeql.json")
            repos.add(repo)
            try:
                data = _load_json(codeql_path)
                issues = data.get("issues", []) or []
                codeql_count[repo] = len(issues)
                for issue in issues:
                    level = str(issue.get("level") or "warning").lower()
                    file_path = str(issue.get("file") or "")
                    codeql_levels[repo][level] += 1
                    codeql_issue_rows.append(
                        (
                            run_id,
                            repo,
                            issue.get("rule_id") or "unknown",
                            level,
                            file_path,
                            _extract_start_line(issue.get("region")),
                            issue.get("message") or "",
                        )
                    )

                    if _is_workflow_path(file_path):
                        workflow_rows.append(
                            (
                                run_id,
                                repo,
                                "codeql",
                                issue.get("rule_id") or "unknown",
                                level,
                                "unknown",
                                file_path,
                                _extract_start_line(issue.get("region")),
                                "",
                                None,
                                0.0,
                                "N/A",
                                issue.get("message") or "",
                                "",
                                json.dumps(
                                    {
                                        "kind": issue.get("kind"),
                                        "properties": issue.get("properties") or {},
                                    },
                                    ensure_ascii=False,
                                ),
                            )
                        )
            except Exception:
                codeql_count[repo] = 0

        for grype_path in RESULTS_DIR.glob("*-grype.json"):
            repo = _extract_repo(grype_path.name, "-grype.json")
            repos.add(repo)
            try:
                data = _load_json(grype_path)
                vulns = data.get("vulnerabilities", []) or []
            except Exception:
                vulns = []

            grype_count[repo] = len(vulns)
            raw_matches = raw_lookup.get(repo, [])
            raw_by_vuln: dict[str, dict[str, Any]] = {}
            for m in raw_matches:
                vid = str((m.get("vulnerability") or {}).get("id") or "")
                pkg = str((m.get("artifact") or {}).get("name") or "")
                if vid and pkg:
                    raw_by_vuln[f"{vid}::{pkg}"] = m
                elif vid:
                    raw_by_vuln.setdefault(vid, m)

            for vuln in vulns:
                package_name = vuln.get("package_name")
                vuln_id = vuln.get("vuln_id")
                lookup_key = f"{vuln_id}::{package_name}"
                raw_match = raw_by_vuln.get(lookup_key) or raw_by_vuln.get(str(vuln_id), {})
                cve_id, description = _extract_cve_and_description(raw_match)
                if not description:
                    description = str(vuln.get("message") or "")

                severity = str(vuln.get("vuln_severity") or "unknown").lower()
                if severity not in SEVERITY_ORDER:
                    severity = "unknown"

                cvss = vuln.get("cvss_score", 0)
                try:
                    cvss_score = float(cvss)
                except (TypeError, ValueError):
                    cvss_score = 0.0

                vulnerabilities_rows.append(
                    (
                        run_id,
                        repo,
                        package_name,
                        vuln_id,
                        cve_id,
                        severity,
                        cvss_score,
                        vuln.get("fix_version") or "N/A",
                        description,
                        "grype",
                    )
                )

                artifact = raw_match.get("artifact") or {}
                workflow_file = _extract_workflow_path_from_locations(artifact.get("locations"))
                artifact_type = str(artifact.get("type") or "").lower()
                if workflow_file or artifact_type == "github-action":
                    workflow_rows.append(
                        (
                            run_id,
                            repo,
                            "grype",
                            vuln_id or "unknown",
                            severity,
                            "unknown",
                            workflow_file,
                            None,
                            str(package_name or artifact.get("name") or ""),
                            cve_id,
                            cvss_score,
                            vuln.get("fix_version") or "N/A",
                            description,
                            str(((raw_match.get("vulnerability") or {}).get("dataSource")) or ""),
                            json.dumps(
                                {
                                    "namespace": (raw_match.get("vulnerability") or {}).get("namespace"),
                                    "artifact_type": artifact.get("type"),
                                },
                                ensure_ascii=False,
                            ),
                        )
                    )

        for workflows_path in RESULTS_DIR.glob("*-workflows.json"):
            repo = _extract_repo(workflows_path.name, "-workflows.json")
            repos.add(repo)
            try:
                data = _load_json(workflows_path)
            except Exception:
                continue

            findings = data.get("findings", []) or []
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                metadata = finding.get("raw") if isinstance(finding.get("raw"), dict) else finding
                start_line = finding.get("start_line")
                try:
                    parsed_line = int(start_line) if start_line is not None else None
                except (TypeError, ValueError):
                    parsed_line = None

                workflow_rows.append(
                    (
                        run_id,
                        repo,
                        "zizmor",
                        str(finding.get("rule_id") or "unknown"),
                        str(finding.get("severity") or "unknown").lower(),
                        str(finding.get("confidence") or "unknown"),
                        str(finding.get("workflow_file") or ""),
                        parsed_line,
                        "",
                        None,
                        0.0,
                        "N/A",
                        str(finding.get("message") or ""),
                        str(finding.get("url") or ""),
                        json.dumps(metadata, ensure_ascii=False),
                    )
                )

    with get_conn() as conn:
        if repos:
            conn.executemany(
                """
                INSERT INTO repo_summary(run_id, repo, total_dependencies, total_grype_vulns, total_codeql_issues)
                VALUES(?, ?, ?, ?, ?)
                """,
                [
                    (
                        run_id,
                        repo,
                        dep_count.get(repo, 0),
                        grype_count.get(repo, 0),
                        codeql_count.get(repo, 0),
                    )
                    for repo in sorted(repos)
                ],
            )

        if vulnerabilities_rows:
            conn.executemany(
                """
                INSERT INTO vulnerabilities(
                    run_id, repo, package_name, vuln_id, cve_id, severity,
                    cvss_score, fix_version, description, source
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                vulnerabilities_rows,
            )

        level_rows: list[tuple[Any, ...]] = []
        for repo, counters in codeql_levels.items():
            for level, count in counters.items():
                level_rows.append((run_id, repo, level, int(count)))
        if level_rows:
            conn.executemany(
                "INSERT INTO codeql_levels(run_id, repo, level, count) VALUES(?, ?, ?, ?)",
                level_rows,
            )

        if codeql_issue_rows:
            conn.executemany(
                """
                INSERT INTO codeql_issues(run_id, repo, rule_id, level, file, start_line, message)
                VALUES(?, ?, ?, ?, ?, ?, ?)
                """,
                codeql_issue_rows,
            )

        if workflow_rows:
            conn.executemany(
                """
                INSERT INTO workflow_findings(
                    run_id, repo, source, finding_id, severity, confidence, workflow_file,
                    start_line, package_name, cve_id, cvss_score, fix_version,
                    message, url, metadata_json
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                workflow_rows,
            )

        conn.execute(
            "UPDATE scan_runs SET status=?, finished_at=? WHERE id=?",
            ("success", _now_iso(), run_id),
        )

    return run_id


def has_results_files() -> bool:
    if not RESULTS_DIR.exists():
        return False
    patterns = ("*-sbom.json", "*-codeql.json", "*-grype.json", "*-workflows.json")
    for pattern in patterns:
        if any(RESULTS_DIR.glob(pattern)):
            return True
    return False


def _extract_start_line(region: Any) -> int | None:
    if not isinstance(region, dict):
        return None
    value = region.get("startLine")
    try:
        line = int(value)
    except (TypeError, ValueError):
        return None
    return line if line > 0 else None
