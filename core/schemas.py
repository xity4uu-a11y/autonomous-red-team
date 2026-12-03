"""Typed data contracts shared across Red Agent, Blue Agent, Judge Verifier, and CLI."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class VulnerabilityCategory(StrEnum):
    SQL_INJECTION = "SQL_INJECTION"
    HARDCODED_SECRET = "HARDCODED_SECRET"
    BROKEN_ACCESS_CONTROL = "BROKEN_ACCESS_CONTROL"
    INSECURE_DESERIALIZATION = "INSECURE_DESERIALIZATION"
    COMMAND_INJECTION = "COMMAND_INJECTION"
    WEAK_CRYPTOGRAPHY = "WEAK_CRYPTOGRAPHY"
    INSECURE_DEPENDENCY = "INSECURE_DEPENDENCY"
    BUSINESS_LOGIC_FLAW = "BUSINESS_LOGIC_FLAW"


class PipelineStatus(StrEnum):
    CLEAN = "CLEAN"
    PATCHED_AND_VERIFIED = "PATCHED_AND_VERIFIED"
    PATCH_FAILED_VERIFICATION = "PATCH_FAILED_VERIFICATION"
    AUDIT_ONLY = "AUDIT_ONLY"
    ERROR = "ERROR"


@dataclass(slots=True)
class ASTSignal:
    """Deterministic pre-analysis signal produced by Python AST inspection."""

    kind: str
    severity: Severity
    line_start: int
    line_end: int
    symbol: str
    snippet: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = str(self.severity)
        return data


@dataclass(slots=True)
class Vulnerability:
    """Structured security finding produced by the Red Agent."""

    id: str
    title: str
    category: str
    severity: str
    cwe: str
    file_path: str
    line_start: int
    line_end: int
    symbol: str
    ai_smell_signature: str
    description: str
    attack_vector: str
    poc_payload: str
    remediation_guidance: str
    confidence: float = 0.95

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RedAuditReport:
    """Complete Red Agent audit output for a single target file."""

    target_file: str
    file_hash: str
    provider: str
    model_used: str
    ast_signals_count: int
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    summary: str = ""
    prompt_tokens_est: int = 0
    completion_tokens_est: int = 0
    raw_prompt: str = ""

    def to_dict(self, include_prompt: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "target_file": self.target_file,
            "file_hash": self.file_hash,
            "provider": self.provider,
            "model_used": self.model_used,
            "ast_signals_count": self.ast_signals_count,
            "vulnerability_count": len(self.vulnerabilities),
            "summary": self.summary,
            "token_estimates": {
                "prompt_tokens": self.prompt_tokens_est,
                "completion_tokens": self.completion_tokens_est,
            },
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
        }
        if include_prompt:
            payload["raw_prompt"] = self.raw_prompt
        return payload

    def to_json(self, indent: int = 2, include_prompt: bool = False) -> str:
        return json.dumps(self.to_dict(include_prompt=include_prompt), indent=indent)


@dataclass(slots=True)
class BluePatchResult:
    """Complete Blue Agent self-healing patch output for a single target file."""

    target_file: str
    provider: str
    model_used: str
    attempt: int
    original_code: str
    patched_code: str
    unified_diff: str
    addressed_vuln_ids: list[str] = field(default_factory=list)
    patch_rationale: str = ""
    lines_added: int = 0
    lines_removed: int = 0
    blast_radius_pct: float = 0.0
    raw_prompt: str = ""

    def to_dict(self, include_code: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "target_file": self.target_file,
            "provider": self.provider,
            "model_used": self.model_used,
            "attempt": self.attempt,
            "addressed_vuln_ids": self.addressed_vuln_ids,
            "patch_rationale": self.patch_rationale,
            "diff_stats": {
                "lines_added": self.lines_added,
                "lines_removed": self.lines_removed,
                "blast_radius_pct": round(self.blast_radius_pct, 2),
            },
            "unified_diff": self.unified_diff,
        }
        if include_code:
            payload["patched_code"] = self.patched_code
        return payload


@dataclass(slots=True)
class VerificationCheck:
    """Individual gate result recorded by JudgeVerifier."""

    name: str
    passed: bool
    detail: str
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "duration_ms": round(self.duration_ms, 2),
        }


@dataclass(slots=True)
class VerificationReport:
    """Judge/Sandbox verification verdict for a Blue Agent patch."""

    target_file: str
    sandbox_backend: str
    passed: bool
    syntax_valid: bool
    compile_valid: bool
    static_delta_clean: bool
    behavioral_passed: bool
    checks: list[VerificationCheck] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_file": self.target_file,
            "sandbox_backend": self.sandbox_backend,
            "passed": self.passed,
            "gates": {
                "syntax_valid": self.syntax_valid,
                "compile_valid": self.compile_valid,
                "static_delta_clean": self.static_delta_clean,
                "behavioral_passed": self.behavioral_passed,
            },
            "checks": [c.to_dict() for c in self.checks],
            "errors": self.errors,
        }


@dataclass(slots=True)
class PRContext:
    """Simulated or real Git PR trigger metadata."""

    trigger_mode: str
    target_input: str
    repo_root: str
    branch: str
    commit_sha: str
    files: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FileAuditPipelineResult:
    """End-to-end Red -> Blue -> Judge result for one file."""

    target_file: str
    status: PipelineStatus
    attempts: int
    red_report: RedAuditReport
    blue_patch: BluePatchResult | None = None
    verification: VerificationReport | None = None
    applied_to_disk: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_file": self.target_file,
            "status": str(self.status),
            "attempts": self.attempts,
            "applied_to_disk": self.applied_to_disk,
            "red_audit": self.red_report.to_dict(),
            "blue_patch": self.blue_patch.to_dict() if self.blue_patch else None,
            "verification": self.verification.to_dict() if self.verification else None,
        }


@dataclass(slots=True)
class PipelineRunSummary:
    """Aggregate report for an entire simulated PR run."""

    pr_context: PRContext
    results: list[FileAuditPipelineResult]
    exit_code: int

    def to_dict(self) -> dict[str, Any]:
        total_vulns = sum(len(r.red_report.vulnerabilities) for r in self.results)
        verified_files = sum(
            1 for r in self.results if r.status == PipelineStatus.PATCHED_AND_VERIFIED
        )
        failed_files = sum(
            1
            for r in self.results
            if r.status in {PipelineStatus.PATCH_FAILED_VERIFICATION, PipelineStatus.ERROR}
        )
        return {
            "pr_context": self.pr_context.to_dict(),
            "metrics": {
                "files_scanned": len(self.results),
                "total_vulnerabilities_found": total_vulns,
                "files_patched_and_verified": verified_files,
                "files_failed_gate": failed_files,
            },
            "exit_code": self.exit_code,
            "files": [r.to_dict() for r in self.results],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
