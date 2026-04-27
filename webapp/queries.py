from __future__ import annotations

from typing import Any

from .db import get_conn


SEVERITY_RANK_SQL = (
    "CASE severity "
    "WHEN 'critical' THEN 4 "
    "WHEN 'high' THEN 3 "
    "WHEN 'medium' THEN 2 "
    "WHEN 'low' THEN 1 "
    "ELSE 0 END"
)


def list_runs() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, started_at, finished_at, status, trigger, notes
            FROM scan_runs
            ORDER BY id DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


def latest_run_id() -> int | None:
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM scan_runs WHERE status='success' ORDER BY id DESC LIMIT 1").fetchone()
    return int(row[0]) if row else None


def run_summary(run_id: int) -> dict[str, Any]:
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT
                COALESCE(SUM(total_dependencies), 0) AS total_dependencies,
                COALESCE(SUM(total_grype_vulns), 0) AS total_grype_vulns,
                COALESCE(SUM(total_codeql_issues), 0) AS total_codeql_issues,
                (
                    SELECT COUNT(*)
                    FROM workflow_findings wf
                    WHERE wf.run_id = ? AND wf.source='zizmor'
                ) AS total_zizmor_findings,
                COUNT(*) AS repos_count
            FROM repo_summary
            WHERE run_id=?
            """,
            (run_id, run_id),
        ).fetchone()
    return dict(row) if row else {
        "total_dependencies": 0,
        "total_grype_vulns": 0,
        "total_codeql_issues": 0,
        "total_zizmor_findings": 0,
        "repos_count": 0,
    }


def repo_summaries(run_id: int) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT
                rs.repo,
                rs.total_dependencies,
                rs.total_grype_vulns,
                rs.total_codeql_issues,
                COALESCE(wz.total_zizmor_findings, 0) AS total_zizmor_findings
            FROM repo_summary rs
            LEFT JOIN (
                SELECT repo, COUNT(*) AS total_zizmor_findings
                FROM workflow_findings
                WHERE run_id=? AND source='zizmor'
                GROUP BY repo
            ) wz ON wz.repo = rs.repo
            WHERE rs.run_id=?
            ORDER BY rs.repo
            """,
            (run_id, run_id),
        ).fetchall()
    return [dict(r) for r in rows]


def severity_distribution(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = (
        "SELECT severity, COUNT(*) AS count "
        "FROM vulnerabilities WHERE run_id=? "
    )
    params: list[Any] = [run_id]
    if repo:
        query += "AND repo=? "
        params.append(repo)
    query += "GROUP BY severity ORDER BY " + SEVERITY_RANK_SQL + " DESC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def repo_options(run_id: int) -> list[str]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT repo FROM (
                SELECT DISTINCT repo FROM repo_summary WHERE run_id=?
                UNION
                SELECT DISTINCT repo FROM workflow_findings WHERE run_id=?
            )
            ORDER BY repo
            """,
            (run_id, run_id),
        ).fetchall()
    return [str(r[0]) for r in rows]


def grouped_vulnerabilities(run_id: int, repo: str | None = None, limit: int = 60) -> list[dict[str, Any]]:
    query = (
        "SELECT repo, package_name, vuln_id, cve_id, severity, cvss_score, fix_version, description "
        "FROM vulnerabilities WHERE run_id=?"
    )
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()

    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
    groups: dict[str, dict[str, Any]] = {}

    for row in rows:
        row_data = dict(row)
        vuln_id = (row_data.get("vuln_id") or "").strip()
        cve_id = (row_data.get("cve_id") or "").strip()
        key = cve_id or vuln_id
        if not key:
            continue

        severity = (row_data.get("severity") or "unknown").lower()
        rank = severity_rank.get(severity, 0)
        try:
            cvss_score = float(row_data.get("cvss_score") or 0.0)
        except (TypeError, ValueError):
            cvss_score = 0.0

        if key not in groups:
            groups[key] = {
                "canonical_id": key,
                "vuln_id": vuln_id or "-",
                "cve_id": cve_id or None,
                "severity": severity,
                "severity_rank": rank,
                "cvss_score": cvss_score,
                "fix_version": row_data.get("fix_version") or "N/A",
                "description": row_data.get("description") or "",
                "repos_set": set([row_data.get("repo") or ""]),
                "packages_set": set([row_data.get("package_name") or ""]),
            }
            continue

        existing = groups[key]
        existing["repos_set"].add(row_data.get("repo") or "")
        existing["packages_set"].add(row_data.get("package_name") or "")

        if rank > existing["severity_rank"] or (
            rank == existing["severity_rank"] and cvss_score > float(existing["cvss_score"])
        ):
            existing["severity"] = severity
            existing["severity_rank"] = rank

        if cvss_score > float(existing["cvss_score"]):
            existing["cvss_score"] = cvss_score

        fix_version = row_data.get("fix_version") or "N/A"
        if existing["fix_version"] in {"", "N/A"} and fix_version not in {"", "N/A"}:
            existing["fix_version"] = fix_version

        description = row_data.get("description") or ""
        if len(description) > len(existing["description"]):
            existing["description"] = description

    items: list[dict[str, Any]] = []
    for group in groups.values():
        repos = sorted([r for r in group["repos_set"] if r])
        packages = sorted([p for p in group["packages_set"] if p])
        items.append(
            {
                "canonical_id": group["canonical_id"],
                "vuln_id": group["vuln_id"],
                "cve_id": group["cve_id"],
                "severity": group["severity"],
                "cvss_score": float(group["cvss_score"]),
                "fix_version": group["fix_version"],
                "description": group["description"],
                "repos": repos,
                "repos_text": ", ".join(repos) if repos else "-",
                "packages_text": ", ".join(packages[:5]) if packages else "-",
                "repeated_count": len(repos),
                "severity_rank": group["severity_rank"],
            }
        )

    items.sort(
        key=lambda x: (
            int(x["severity_rank"]),
            float(x["cvss_score"]),
            int(x["repeated_count"]),
            str(x["canonical_id"]),
        ),
        reverse=True,
    )
    return items[:limit]


def codeql_distribution(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = """
        SELECT level, SUM(count) AS count
        FROM codeql_levels
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)

    query += """
        GROUP BY level
        ORDER BY CASE level WHEN 'error' THEN 3 WHEN 'warning' THEN 2 WHEN 'note' THEN 1 ELSE 0 END DESC
    """

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def codeql_rules(run_id: int, repo: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
    query = """
        SELECT rule_id, level, COUNT(*) AS count
        FROM codeql_issues
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)

    query += """
        GROUP BY rule_id, level
        ORDER BY count DESC
        LIMIT ?
    """
    params.append(limit)

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def codeql_issue_details(run_id: int, repo: str | None = None, limit: int = 120) -> list[dict[str, Any]]:
    query = """
        SELECT repo, rule_id, level, file, start_line, message
        FROM codeql_issues
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)

    query += """
        ORDER BY
            CASE level WHEN 'error' THEN 3 WHEN 'warning' THEN 2 WHEN 'note' THEN 1 ELSE 0 END DESC,
            rule_id ASC,
            file ASC
        LIMIT ?
    """
    params.append(limit)

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_source_distribution(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = "SELECT source, COUNT(*) AS count FROM workflow_findings WHERE run_id=?"
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += " GROUP BY source ORDER BY count DESC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_severity_distribution(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = "SELECT severity, COUNT(*) AS count FROM workflow_findings WHERE run_id=?"
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += " GROUP BY severity ORDER BY " + SEVERITY_RANK_SQL + " DESC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_findings(
    run_id: int,
    repo: str | None = None,
    source: str | None = None,
    limit: int = 120,
) -> list[dict[str, Any]]:
    query = """
        SELECT
            repo, source, finding_id, severity, confidence,
            workflow_file, start_line, package_name, cve_id, cvss_score,
            fix_version, message, url
        FROM workflow_findings
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    if source:
        query += " AND source=?"
        params.append(source)

    query += (
        " ORDER BY "
        "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, "
        "repo ASC, source ASC, finding_id ASC "
        "LIMIT ?"
    )
    params.append(limit)

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_zizmor_grouped(run_id: int, repo: str | None = None, limit: int = 120) -> list[dict[str, Any]]:
    rows = workflow_findings(run_id, repo=repo, source="zizmor", limit=5000)
    groups: dict[tuple[str, str, str, str, str, str, str], dict[str, Any]] = {}

    for row in rows:
        key = (
            str(row.get("repo") or ""),
            str(row.get("finding_id") or "unknown"),
            str(row.get("severity") or "unknown").lower(),
            str(row.get("confidence") or "unknown"),
            str(row.get("workflow_file") or ""),
            str(row.get("message") or ""),
            str(row.get("url") or ""),
        )

        if key not in groups:
            groups[key] = {
                "repo": key[0],
                "finding_id": key[1],
                "severity": key[2],
                "confidence": key[3],
                "workflow_file": key[4],
                "message": key[5],
                "url": key[6],
                "lines": set(),
            }

        line = row.get("start_line")
        try:
            line_number = int(line)
        except (TypeError, ValueError):
            line_number = None
        if line_number and line_number > 0:
            groups[key]["lines"].add(line_number)

    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
    items: list[dict[str, Any]] = []
    for item in groups.values():
        sorted_lines = sorted(item["lines"])
        item["lines_text"] = ", ".join(str(n) for n in sorted_lines) if sorted_lines else "-"
        item["occurrences"] = len(sorted_lines) if sorted_lines else 1
        item["severity_rank"] = severity_rank.get(item["severity"], 0)
        del item["lines"]
        items.append(item)

    items.sort(
        key=lambda x: (
            int(x["severity_rank"]),
            int(x["occurrences"]),
            str(x["repo"]),
            str(x["finding_id"]),
            str(x["workflow_file"]),
        ),
        reverse=True,
    )
    return items[:limit]


def grype_packages_distribution(run_id: int, repo: str | None = None, limit: int = 15) -> list[dict[str, Any]]:
    query = """
        SELECT COALESCE(package_name, 'unknown') AS package_name, COUNT(*) AS count
        FROM vulnerabilities
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += """
        GROUP BY COALESCE(package_name, 'unknown')
        ORDER BY count DESC, package_name ASC
        LIMIT ?
    """
    params.append(limit)

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def grype_vulnerabilities_by_repo(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = """
        SELECT repo, COUNT(*) AS count
        FROM vulnerabilities
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += " GROUP BY repo ORDER BY count DESC, repo ASC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def codeql_issues_by_repo(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = """
        SELECT repo, COUNT(*) AS count
        FROM codeql_issues
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += " GROUP BY repo ORDER BY count DESC, repo ASC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_source_by_repo(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = """
        SELECT
            repo,
            SUM(CASE WHEN source='sbom' THEN 1 ELSE 0 END) AS sbom,
            SUM(CASE WHEN source='grype' THEN 1 ELSE 0 END) AS grype,
            SUM(CASE WHEN source='codeql' THEN 1 ELSE 0 END) AS codeql,
            SUM(CASE WHEN source='zizmor' THEN 1 ELSE 0 END) AS zizmor
        FROM workflow_findings
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += " GROUP BY repo ORDER BY repo ASC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_zizmor_severity_distribution(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = "SELECT severity, COUNT(*) AS count FROM workflow_findings WHERE run_id=? AND source='zizmor'"
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += " GROUP BY severity ORDER BY " + SEVERITY_RANK_SQL + " DESC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_findings_by_repo(run_id: int, source: str, repo: str | None = None) -> list[dict[str, Any]]:
    query = "SELECT repo, COUNT(*) AS count FROM workflow_findings WHERE run_id=? AND source=?"
    params: list[Any] = [run_id, source]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += " GROUP BY repo ORDER BY count DESC, repo ASC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_sbom_components_by_repo(run_id: int, repo: str | None = None) -> list[dict[str, Any]]:
    query = """
        SELECT
            repo,
            COUNT(DISTINCT COALESCE(NULLIF(package_name, ''), NULLIF(finding_id, ''), 'unknown')) AS count
        FROM workflow_findings
        WHERE run_id=? AND source='sbom'
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += " GROUP BY repo ORDER BY count DESC, repo ASC"

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def workflow_sbom_grouped(run_id: int, repo: str | None = None, limit: int = 120) -> list[dict[str, Any]]:
    rows = workflow_findings(run_id, repo=repo, source="sbom", limit=5000)
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}

    for row in rows:
        component = str(row.get("package_name") or row.get("finding_id") or "unknown")
        detail = str(row.get("message") or "")
        key = (str(row.get("repo") or ""), component, detail)
        if key not in groups:
            groups[key] = {
                "repo": key[0],
                "component": key[1],
                "message": key[2],
                "workflow_files": set(),
            }

        wf = str(row.get("workflow_file") or "").strip()
        if wf:
            groups[key]["workflow_files"].add(wf)

    items: list[dict[str, Any]] = []
    for grouped in groups.values():
        files = sorted(grouped["workflow_files"])
        items.append(
            {
                "repo": grouped["repo"],
                "component": grouped["component"],
                "message": grouped["message"],
                "workflow_files": files,
                "workflow_count": len(files),
            }
        )

    items.sort(key=lambda x: (x["repo"], -int(x["workflow_count"]), x["component"], x["message"]))
    return items[:limit]


def codeql_rules_distribution_global(
    run_id: int,
    repo: str | None = None,
    limit: int = 15,
) -> list[dict[str, Any]]:
    query = """
        SELECT COALESCE(rule_id, 'unknown') AS rule_id, COUNT(*) AS count
        FROM codeql_issues
        WHERE run_id=?
    """
    params: list[Any] = [run_id]
    if repo:
        query += " AND repo=?"
        params.append(repo)
    query += """
        GROUP BY COALESCE(rule_id, 'unknown')
        ORDER BY count DESC, rule_id ASC
        LIMIT ?
    """
    params.append(limit)

    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def zizmor_rules_distribution_global(run_id: int, limit: int = 15) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT COALESCE(finding_id, 'unknown') AS rule_id, COUNT(*) AS count
            FROM workflow_findings
            WHERE run_id=? AND source='zizmor'
            GROUP BY COALESCE(finding_id, 'unknown')
            ORDER BY count DESC, rule_id ASC
            LIMIT ?
            """,
            (run_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]
