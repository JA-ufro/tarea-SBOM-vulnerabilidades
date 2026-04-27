from __future__ import annotations

import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .db import ROOT, get_conn
from .ingest import import_results


@dataclass
class PipelineState:
    status: str = "idle"
    current_step: str = ""
    started_at: str | None = None
    finished_at: str | None = None
    logs: list[str] = field(default_factory=list)
    last_run_id: int | None = None


class PipelineManager:
    def __init__(self, root: Path):
        self.root = root
        self.state = PipelineState()
        self._lock = threading.Lock()

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "status": self.state.status,
                "current_step": self.state.current_step,
                "started_at": self.state.started_at,
                "finished_at": self.state.finished_at,
                "logs": list(self.state.logs[-200:]),
                "last_run_id": self.state.last_run_id,
            }

    def start(self, action: str) -> bool:
        with self._lock:
            if self.state.status == "running":
                return False
            self.state = PipelineState(
                status="running",
                current_step="Preparando...",
                started_at=_now_iso(),
                logs=[f"[{_now_iso()}] Pipeline iniciado: {action}"],
            )

        thread = threading.Thread(target=self._run, args=(action,), daemon=True)
        thread.start()
        return True

    def _log(self, message: str) -> None:
        with self._lock:
            self.state.logs.append(f"[{_now_iso()}] {message}")

    def _set_step(self, step: str) -> None:
        with self._lock:
            self.state.current_step = step

    def _finish(self, status: str, last_run_id: int | None = None) -> None:
        with self._lock:
            self.state.status = status
            self.state.finished_at = _now_iso()
            self.state.last_run_id = last_run_id

    def _run_command(self, cmd: list[str], label: str) -> None:
        self._set_step(label)
        self._log(f"Ejecutando: {' '.join(cmd)}")
        proc = subprocess.run(
            cmd,
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.stdout.strip():
            self._log(proc.stdout.strip())
        if proc.stderr.strip():
            self._log(proc.stderr.strip())
        if proc.returncode != 0:
            raise RuntimeError(f"Fallo en {label} con codigo {proc.returncode}")

    def _command(self, script_path: str) -> list[str]:
        if shutil.which("uv"):
            return ["uv", "run", script_path]
        return [sys.executable, script_path]

    def _run(self, action: str) -> None:
        run_id: int | None = None
        with get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO scan_runs(started_at, status, trigger, notes) VALUES(?, ?, ?, ?)",
                (_now_iso(), "running", "pipeline", action),
            )
            db_run_id = int(cur.lastrowid)
        try:
            if action in {"sync", "all"}:
                self._run_command(self._command("scripts/add_submodules.py"), "Sincronizando repos")
            if action in {"sbom", "all"}:
                self._run_command(self._command("scripts/generate_sboms.py"), "Generando SBOM")
            if action in {"codeql", "all"}:
                self._run_command(self._command("scripts/generate_codeql.py"), "Ejecutando CodeQL")
            if action in {"grype", "all"}:
                self._run_command(self._command("scripts/generate_grype.py"), "Ejecutando Grype")
            if action in {"workflows", "all"}:
                self._run_command(
                    self._command("scripts/generate_workflows.py"),
                    "Analizando workflows (zizmor)",
                )

            self._set_step("Importando resultados a base de datos")
            run_id = import_results(trigger="pipeline", notes=f"action={action}")
            self._log(f"Importacion completada. run_id={run_id}")

            with get_conn() as conn:
                conn.execute(
                    "UPDATE scan_runs SET status=?, finished_at=?, notes=? WHERE id=?",
                    ("success", _now_iso(), f"pipeline-ok; imported_run_id={run_id}", db_run_id),
                )

            self._finish("success", last_run_id=run_id)
        except Exception as exc:
            self._log(f"Error: {exc}")
            with get_conn() as conn:
                conn.execute(
                    "UPDATE scan_runs SET status=?, finished_at=?, notes=? WHERE id=?",
                    ("failed", _now_iso(), str(exc), db_run_id),
                )
            self._finish("failed", last_run_id=run_id)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


MANAGER = PipelineManager(ROOT)
