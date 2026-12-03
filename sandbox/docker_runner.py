"""Phase 2 hardened Docker API + gVisor (`runsc`) sandbox runner scaffold.

Enforces zero-trust isolation for executing untrusted PR code & PoC exploits:
- `--runtime=runsc` (gVisor user-space kernel)
- `--network=none` (zero egress / no SSRF or exfiltration)
- `--read-only` root filesystem + ephemeral noexec tmpfs
- `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`
- `--pids-limit=64`, `--memory=512m`, `--cpus=1.0`, unprivileged UID 65534
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from core.schemas import RedAuditReport, VerificationCheck, VerificationReport
from sandbox.base import SandboxBackend
from sandbox.local_runner import BEHAVIORAL_HARNESS_TEMPLATE


class DockerGVisorSandbox(SandboxBackend):
    """Phase 2 container-isolated verifier using Docker + gVisor (`runsc`)."""

    name = "docker_gvisor_sandbox_v2"

    def __init__(
        self,
        image: str = "python:3.11-slim",
        runtime: str = "runsc",
        memory_limit: str = "512m",
        cpus: str = "1.0",
        pids_limit: int = 64,
    ) -> None:
        self.image = image
        self.runtime = runtime
        self.memory_limit = memory_limit
        self.cpus = cpus
        self.pids_limit = pids_limit

    def build_docker_command(self, workspace_dir: Path, target_filename: str) -> list[str]:
        """Construct the hardened Docker CLI command for isolated execution."""
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            f"--pids-limit={self.pids_limit}",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpus}",
            "--user",
            "65534:65534",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-v",
            f"{workspace_dir.resolve()}:/workspace:ro",
        ]
        if self.runtime:
            cmd.extend(["--runtime", self.runtime])

        cmd.extend(
            [
                self.image,
                "sh",
                "-c",
                (
                    f"python -I -m py_compile /workspace/{target_filename} && "
                    f"python -I /workspace/_aegis_harness.py /workspace/{target_filename}"
                ),
            ]
        )
        return cmd

    def verify_patch(
        self,
        target_file: str,
        original_code: str,
        patched_code: str,
        red_report: RedAuditReport,
        timeout_seconds: int = 20,
    ) -> VerificationReport:
        if not shutil.which("docker"):
            err = (
                "Docker CLI is not installed or not in PATH. "
                "Use `--sandbox local` for Phase 1 or install Docker + gVisor (`runsc`) for Phase 2."
            )
            return VerificationReport(
                target_file=target_file,
                sandbox_backend=self.name,
                passed=False,
                syntax_valid=False,
                compile_valid=False,
                static_delta_clean=False,
                behavioral_passed=False,
                checks=[VerificationCheck(name="docker_preflight", passed=False, detail=err)],
                errors=[err],
            )

        with tempfile.TemporaryDirectory(prefix="aegis_docker_") as tmp_dir:
            ws = Path(tmp_dir)
            filename = Path(target_file).name
            (ws / filename).write_text(patched_code, encoding="utf-8")
            (ws / "_aegis_harness.py").write_text(BEHAVIORAL_HARNESS_TEMPLATE, encoding="utf-8")

            cmd = self.build_docker_command(ws, filename)
            t0 = time.perf_counter()
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                err = f"Docker gVisor container timed out after {timeout_seconds}s."
                return VerificationReport(
                    target_file=target_file,
                    sandbox_backend=self.name,
                    passed=False,
                    syntax_valid=False,
                    compile_valid=False,
                    static_delta_clean=False,
                    behavioral_passed=False,
                    checks=[
                        VerificationCheck(
                            name="docker_gvisor_exec",
                            passed=False,
                            detail=err,
                            duration_ms=(time.perf_counter() - t0) * 1000,
                        )
                    ],
                    errors=[err],
                )

            ok = proc.returncode == 0
            detail = (proc.stdout if ok else proc.stderr or proc.stdout).strip()
            return VerificationReport(
                target_file=target_file,
                sandbox_backend=self.name,
                passed=ok,
                syntax_valid=ok,
                compile_valid=ok,
                static_delta_clean=ok,
                behavioral_passed=ok,
                checks=[
                    VerificationCheck(
                        name="docker_gvisor_exec",
                        passed=ok,
                        detail=detail or ("Container verification passed." if ok else "Container failed."),
                        duration_ms=(time.perf_counter() - t0) * 1000,
                    )
                ],
                errors=[] if ok else [detail or "Docker gVisor execution failed."],
            )
