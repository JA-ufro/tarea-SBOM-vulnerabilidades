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
                COUNT(*) AS repos_count
            FROM repo_summary
            WHERE run_id=?
            """,
            (run_id,),
        ).fetchone()
    return dict(row) if row else {
        "total_dependencies": 0,
        "total_grype_vulns": 0,
        "total_codeql_issues": 0,
        "repos_count": 0,
    }


def repo_summaries(run_id: int) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT repo, total_dependencies, total_grype_vulns, total_codeql_issues
            FROM repo_summary
            WHERE run_id=?
            ORDER BY repo
            """,
            (run_id,),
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
            "SELECT DISTINCT repo FROM repo_summary WHERE run_id=? ORDER BY repo",
            (run_id,),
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
