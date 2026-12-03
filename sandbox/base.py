"""Abstract contract for isolated patch verification sandboxes."""

from __future__ import annotations

from abc import ABC, abstractmethod

from core.schemas import RedAuditReport, VerificationReport


class SandboxBackend(ABC):
    """Common interface shared between Phase 1 LocalSubprocessSandbox and Phase 2 Docker+gVisor."""

    name: str = "abstract"

    @abstractmethod
    def verify_patch(
        self,
        target_file: str,
        original_code: str,
        patched_code: str,
        red_report: RedAuditReport,
        timeout_seconds: int = 10,
    ) -> VerificationReport:
        """Execute syntax, compile, static delta, and behavioral security checks on patched code."""
