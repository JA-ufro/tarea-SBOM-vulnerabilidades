from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
DB_PATH = DATA_DIR / "frontend.sqlite3"


def ensure_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                status TEXT NOT NULL,
                trigger TEXT NOT NULL,
                notes TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS repo_summary (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                repo TEXT NOT NULL,
                total_dependencies INTEGER NOT NULL DEFAULT 0,
                total_grype_vulns INTEGER NOT NULL DEFAULT 0,
                total_codeql_issues INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (run_id) REFERENCES scan_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                repo TEXT NOT NULL,
                package_name TEXT,
                vuln_id TEXT,
                cve_id TEXT,
                severity TEXT,
                cvss_score REAL,
                fix_version TEXT,
                description TEXT,
                source TEXT NOT NULL DEFAULT 'grype',
                FOREIGN KEY (run_id) REFERENCES scan_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS codeql_levels (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                repo TEXT NOT NULL,
                level TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (run_id) REFERENCES scan_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS codeql_issues (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                repo TEXT NOT NULL,
                rule_id TEXT,
                level TEXT,
                file TEXT,
                message TEXT,
                FOREIGN KEY (run_id) REFERENCES scan_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS workflow_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                repo TEXT NOT NULL,
                source TEXT NOT NULL,
                finding_id TEXT,
                severity TEXT,
                confidence TEXT,
                workflow_file TEXT,
                start_line INTEGER,
                package_name TEXT,
                cve_id TEXT,
                cvss_score REAL,
                fix_version TEXT,
                message TEXT,
                url TEXT,
                metadata_json TEXT,
                FOREIGN KEY (run_id) REFERENCES scan_runs(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_repo_summary_run ON repo_summary(run_id, repo);
            CREATE INDEX IF NOT EXISTS idx_vulns_run_repo ON vulnerabilities(run_id, repo);
            CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities(severity);
            CREATE INDEX IF NOT EXISTS idx_vulns_cvss ON vulnerabilities(cvss_score DESC);
            CREATE INDEX IF NOT EXISTS idx_vulns_cve ON vulnerabilities(cve_id);
            CREATE INDEX IF NOT EXISTS idx_codeql_levels_run ON codeql_levels(run_id, repo, level);
            CREATE INDEX IF NOT EXISTS idx_codeql_issues_run_repo ON codeql_issues(run_id, repo);
            CREATE INDEX IF NOT EXISTS idx_codeql_issues_rule ON codeql_issues(run_id, rule_id);
            CREATE INDEX IF NOT EXISTS idx_workflow_findings_run_repo ON workflow_findings(run_id, repo, source);
            CREATE INDEX IF NOT EXISTS idx_workflow_findings_severity ON workflow_findings(severity);
            """
        )

        _ensure_column(conn, "codeql_issues", "start_line", "INTEGER")


@contextmanager
def get_conn() -> sqlite3.Connection:
    ensure_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, column_type: str) -> None:
    columns = {
        row[1]
        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column in columns:
        return
    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")
