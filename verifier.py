"""Judge / Sandbox Agent (The Verifier).

Orchestrates isolated verification of Blue Agent patches against 4 gates:
1. AST Syntax Parse (`ast.parse`)
2. Bytecode Compile (`python -I -m py_compile`)
3. Static Security Delta (ASTAnalyzer confirms critical/high sinks removed)
4. Exploit Neutralization & Regression Smoke Harness (isolated subprocess / Docker+gVisor)
"""

from __future__ import annotations

from core.schemas import BluePatchResult, RedAuditReport, VerificationReport
from sandbox.base import SandboxBackend
from sandbox.docker_runner import DockerGVisorSandbox
from sandbox.local_runner import LocalSubprocessSandbox


class JudgeVerifier:
    """Verifies that a self-healing patch fixes vulnerabilities without breaking the build."""

    def __init__(
        self,
        backend: str | SandboxBackend = "local",
        timeout_seconds: int = 10,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        if isinstance(backend, SandboxBackend):
            self.sandbox: SandboxBackend = backend
        elif backend == "local":
            self.sandbox = LocalSubprocessSandbox()
        elif backend == "docker":
            self.sandbox = DockerGVisorSandbox()
        else:
            raise ValueError(f"Unsupported sandbox backend '{backend}'. Choose 'local' or 'docker'.")

    def verify(
        self,
        *,
        red_report: RedAuditReport,
        blue_patch: BluePatchResult,
    ) -> VerificationReport:
        """Run all verification gates inside the configured sandbox backend."""
        return self.sandbox.verify_patch(
            target_file=blue_patch.target_file,
            original_code=blue_patch.original_code,
            patched_code=blue_patch.patched_code,
            red_report=red_report,
            timeout_seconds=self.timeout_seconds,
        )
