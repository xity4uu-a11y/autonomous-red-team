"""Optional Phase 2 bridges for Semgrep static taint seeds and Tree-sitter AST parsing.

Gracefully degrades to the zero-dependency Tier-0 Python AST analyzer whenever optional
binaries/packages are not installed on the local runner.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from core.schemas import ASTSignal, Severity, VulnerabilityCategory

SEMGREP_SEVERITY_MAP = {
    "ERROR": Severity.CRITICAL,
    "WARNING": Severity.HIGH,
    "INFO": Severity.MEDIUM,
}


@dataclass(slots=True)
class StaticBridgeStatus:
    semgrep_available: bool
    tree_sitter_available: bool
    langgraph_available: bool


def inspect_phase2_tooling() -> StaticBridgeStatus:
    """Report which optional Phase 2 engines are active in the current runtime."""
    semgrep_ok = shutil.which("semgrep") is not None
    try:
        import tree_sitter  # type: ignore  # noqa: F401

        ts_ok = True
    except ImportError:
        ts_ok = False
    try:
        import langgraph  # type: ignore  # noqa: F401

        lg_ok = True
    except ImportError:
        lg_ok = False
    return StaticBridgeStatus(
        semgrep_available=semgrep_ok,
        tree_sitter_available=ts_ok,
        langgraph_available=lg_ok,
    )


class SemgrepBridge:
    """Executes custom AI-code Semgrep rules when `semgrep` CLI is installed."""

    def __init__(self, rules_path: str | Path = ".semgrep/ai-code-rules.yml") -> None:
        self.rules_path = Path(rules_path)

    @property
    def is_available(self) -> bool:
        return shutil.which("semgrep") is not None and self.rules_path.is_file()

    def scan_file(self, file_path: str | Path, timeout_seconds: int = 20) -> list[ASTSignal]:
        if not self.is_available:
            return []

        cmd = [
            "semgrep",
            "--config",
            str(self.rules_path),
            "--json",
            "--quiet",
            str(file_path),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except Exception:
            return []

        if proc.returncode not in {0, 1}:
            return []

        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return []

        signals: list[ASTSignal] = []
        for finding in data.get("results", []):
            extra = finding.get("extra", {})
            meta = extra.get("metadata", {})
            raw_sev = str(extra.get("severity", "WARNING")).upper()
            severity = SEMGREP_SEVERITY_MAP.get(raw_sev, Severity.HIGH)
            category = str(
                meta.get("aegis_category", VulnerabilityCategory.BUSINESS_LOGIC_FLAW)
            )
            start_line = int(finding.get("start", {}).get("line", 1))
            end_line = int(finding.get("end", {}).get("line", start_line))
            signals.append(
                ASTSignal(
                    kind=category,
                    severity=severity,
                    line_start=start_line,
                    line_end=end_line,
                    symbol=str(finding.get("check_id", "semgrep-rule")),
                    snippet=str(extra.get("lines", "")).strip(),
                    detail=f"[Semgrep] {extra.get('message', 'Rule matched')}",
                )
            )
        return signals
