from __future__ import annotations

import argparse
import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import Any


RUTA_BASE = Path(__file__).resolve().parents[1]
RUTA_REPOS_POR_DEFECTO = RUTA_BASE / "data" / "repos"
RUTA_RESULTADOS_POR_DEFECTO = RUTA_BASE / "data" / "results"
SUFIJO_WORKFLOWS = "-workflows.json"

if not logging.getLogger().handlers:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
LOGGER = logging.getLogger(__name__)


class WorkflowsAnalyzer:
    def __init__(self, repos_path: str, output_path: str):
        self.repos_path = Path(repos_path).expanduser().resolve()
        self.output_path = Path(output_path).expanduser().resolve()
        self.project_root = Path(__file__).resolve().parents[1]
        self.zizmor_bin = "zizmor"
        self.zizmor_path: str | None = None
        self.dry_run = False

    def discover_repositories(self) -> list[Path]:
        if not self.repos_path.exists():
            raise FileNotFoundError(f"El directorio de repositorios no existe: {self.repos_path}")
        if not self.repos_path.is_dir():
            raise NotADirectoryError(f"La ruta de repositorios no es un directorio: {self.repos_path}")
        return sorted([p for p in self.repos_path.iterdir() if p.is_dir()], key=lambda p: p.name)

    def discover_workflow_files(self, repo_path: Path) -> list[Path]:
        workflows_dir = repo_path / ".github" / "workflows"
        if not workflows_dir.exists() or not workflows_dir.is_dir():
            return []
        files = [*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")]
        return sorted([f for f in files if f.is_file()], key=lambda p: p.name)

    def _resolver_zizmor(self) -> str | None:
        return shutil.which(self.zizmor_bin)

    def _run_zizmor(self, repo_path: Path) -> list[dict[str, Any]]:
        if not self.zizmor_path:
            return []

        cmd = [
            self.zizmor_path,
            "--format=json",
            "--collect=workflows",
            str(repo_path),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        # zizmor usa codigos 11-14 para findings y 3 para sin inputs.
        acceptable = {0, 3, 11, 12, 13, 14}
        if result.returncode not in acceptable:
            stderr = result.stderr.strip() or "sin stderr"
            LOGGER.warning("zizmor fallo en %s (code=%s): %s", repo_path.name, result.returncode, stderr)
            return []

        payload = result.stdout.strip()
        if not payload:
            return []

        try:
            findings = json.loads(payload)
        except json.JSONDecodeError:
            LOGGER.warning("No se pudo parsear JSON de zizmor para %s", repo_path.name)
            return []

        if not isinstance(findings, list):
            return []
        return [f for f in findings if isinstance(f, dict)]

    def _normalize_findings(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        for finding in findings:
            determinations = finding.get("determinations") or {}
            locations = finding.get("locations") or []
            first_loc = locations[0] if isinstance(locations, list) and locations else {}
            concrete = first_loc.get("concrete") if isinstance(first_loc, dict) else {}
            location = concrete.get("location") if isinstance(concrete, dict) else {}
            start_point = location.get("start_point") if isinstance(location, dict) else {}
            symbolic = first_loc.get("symbolic") if isinstance(first_loc, dict) else {}
            key = symbolic.get("key") if isinstance(symbolic, dict) else {}

            workflow_file = ""
            if isinstance(key, dict):
                local = key.get("Local") or {}
                if isinstance(local, dict):
                    workflow_file = str(local.get("given_path") or "")

            normalized.append(
                {
                    "rule_id": str(finding.get("ident") or "unknown"),
                    "severity": str(determinations.get("severity") or "unknown").lower(),
                    "confidence": str(determinations.get("confidence") or "unknown"),
                    "message": str(finding.get("desc") or ""),
                    "url": str(finding.get("url") or ""),
                    "workflow_file": workflow_file,
                    "start_line": int(start_point.get("row") or 0) + 1 if isinstance(start_point, dict) else None,
                    "raw": finding,
                }
            )
        return normalized

    def save_analysis(self, repo_name: str, workflows_scanned: int, findings: list[dict[str, Any]]) -> Path:
        self.output_path.mkdir(parents=True, exist_ok=True)
        path = self.output_path / f"{repo_name}{SUFIJO_WORKFLOWS}"
        payload = {
            "tool": "zizmor",
            "repo": repo_name,
            "workflows_scanned": workflows_scanned,
            "total_findings": len(findings),
            "findings": findings,
        }
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    def run(self) -> None:
        repos = self.discover_repositories()
        if self.output_path.exists() and not self.output_path.is_dir():
            raise NotADirectoryError(f"La ruta de salida no es un directorio: {self.output_path}")

        if self.dry_run:
            for repo in repos:
                workflows = self.discover_workflow_files(repo)
                if workflows:
                    LOGGER.info("Dry-run: se analizaria %s (%s workflows)", repo.name, len(workflows))
            return

        self.zizmor_path = self._resolver_zizmor()
        if not self.zizmor_path:
            LOGGER.warning(
                "zizmor no esta instalado en PATH. Se omite analisis de workflows por zizmor (continuando sin fallo)."
            )
            return

        LOGGER.info("Usando zizmor: %s", self.zizmor_path)
        for repo in repos:
            workflows = self.discover_workflow_files(repo)
            if not workflows:
                continue

            raw_findings = self._run_zizmor(repo)
            normalized = self._normalize_findings(raw_findings)
            out = self.save_analysis(repo.name, len(workflows), normalized)
            LOGGER.info(
                "Workflows analizados en %s: findings=%s (%s)",
                repo.name,
                len(normalized),
                out.relative_to(self.project_root),
            )

    def diagnose(self) -> None:
        zizmor_path = self._resolver_zizmor()
        if not zizmor_path:
            LOGGER.warning("✗ zizmor no encontrado en PATH")
            LOGGER.info("Instalacion: https://docs.zizmor.sh/installation/")
            return

        LOGGER.info("✓ zizmor: %s", zizmor_path)
        result = subprocess.run([zizmor_path, "--version"], capture_output=True, text=True, check=False)
        version = (result.stdout or result.stderr or "").strip()
        if version:
            LOGGER.info("Version: %s", version)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analiza workflows de GitHub Actions con zizmor y guarda resultados JSON por repositorio."
    )
    parser.add_argument(
        "--repos-path",
        default=str(RUTA_REPOS_POR_DEFECTO),
        help="Ruta al directorio padre que contiene repositorios.",
    )
    parser.add_argument(
        "--output-path",
        default=str(RUTA_RESULTADOS_POR_DEFECTO),
        help="Ruta al directorio donde se guardaran resultados de workflows.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Muestra que repositorios/workflows se analizarian sin ejecutar zizmor.",
    )
    parser.add_argument(
        "--diagnose",
        action="store_true",
        help="Diagnostica disponibilidad de zizmor.",
    )
    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    analyzer = WorkflowsAnalyzer(args.repos_path, args.output_path)
    analyzer.dry_run = args.dry_run

    try:
        if args.diagnose:
            analyzer.diagnose()
        else:
            analyzer.run()
    except Exception as error:
        LOGGER.error("%s", error)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
