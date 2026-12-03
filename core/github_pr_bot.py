"""GitHub Pull Request Bot formatter & REST API commenter (zero external dependencies)."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

from core.schemas import PipelineRunSummary, PipelineStatus


def format_pr_markdown(summary: PipelineRunSummary) -> str:
    """Render an executive GitHub Pull Request comment with findings, diff, and Judge proof."""
    metrics = summary.to_dict()["metrics"]
    passed = summary.exit_code == 0
    badge = "PASS — Self-Healed & Verified" if passed else "BLOCKED — Unverified Vulnerabilities"
    if passed and metrics["total_vulnerabilities_found"] == 0:
        badge = "PASS — Clean PR"

    lines: list[str] = [
        "## Aegis Red-Blue: Autonomous AI-Code Security Audit",
        "",
        f"**Verdict:** `{badge}` | **Files Scanned:** `{metrics['files_scanned']}` | "
        f"**Vulnerabilities Found:** `{metrics['total_vulnerabilities_found']}` | "
        f"**Verified Patches:** `{metrics['files_patched_and_verified']}`",
        "",
    ]

    for file_res in summary.results:
        vulns = file_res.red_report.vulnerabilities
        if not vulns:
            continue

        lines.append(f"### Target: `{file_res.target_file}` (`{file_res.status}`)")
        lines.append("")
        lines.append("| ID | Severity | CWE | Symbol | Line | Finding |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for v in vulns:
            lines.append(
                f"| `{v.id}` | **{v.severity}** | `{v.cwe}` | `{v.symbol}` | `L{v.line_start}` | {v.title} |"
            )
        lines.append("")

        if file_res.verification:
            lines.append("#### Judge / Sandbox Verification Gates")
            for chk in file_res.verification.checks:
                status_icon = "PASS" if chk.passed else "FAIL"
                lines.append(f"- **[{status_icon}]** `{chk.name}` ({chk.duration_ms:.1f}ms): {chk.detail}")
            lines.append("")

        if file_res.blue_patch and file_res.blue_patch.unified_diff:
            bp = file_res.blue_patch
            lines.append(
                f"<details><summary>Verified Self-Healing Git Diff (+{bp.lines_added}/-{bp.lines_removed} lines, "
                f"blast radius {bp.blast_radius_pct:.1f}%)</summary>"
            )
            lines.append("")
            lines.append("```diff")
            lines.append(bp.unified_diff.rstrip())
            lines.append("```")
            lines.append("")
            lines.append("</details>")
            lines.append("")

    if metrics["total_vulnerabilities_found"] == 0:
        lines.append("No AI-generated security vulnerabilities or business-logic flaws detected in this PR.")

    lines.append("---")
    lines.append("*Automated by Aegis Red-Blue (Red Auditor -> Blue Patcher -> Judge Sandbox Verifier)*")
    return "\n".join(lines)


def build_inline_review_comments(summary: PipelineRunSummary) -> list[dict[str, Any]]:
    """Produce GitHub Pull Request inline review comment payloads per vulnerable line."""
    comments: list[dict[str, Any]] = []
    for file_res in summary.results:
        for v in file_res.red_report.vulnerabilities:
            body = (
                f"**[Aegis Red Agent | {v.severity} | {v.cwe}] {v.title}**\n\n"
                f"- **AI Smell:** {v.ai_smell_signature}\n"
                f"- **Attack Vector:** {v.attack_vector}\n"
                f"- **PoC:** `{v.poc_payload}`\n"
                f"- **Fix Guidance:** {v.remediation_guidance}\n"
                f"- **Self-Heal Status:** `{file_res.status}`"
            )
            comments.append(
                {
                    "path": file_res.target_file,
                    "line": max(1, v.line_start),
                    "side": "RIGHT",
                    "body": body,
                }
            )
    return comments


def post_pr_comment(
    *,
    summary: PipelineRunSummary,
    repo: str | None = None,
    pr_number: int | str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Post formatted audit summary comment to a GitHub PR via REST API."""
    gh_token = token or os.environ.get("GITHUB_TOKEN", "")
    gh_repo = repo or os.environ.get("GITHUB_REPOSITORY", "")
    gh_pr = pr_number or os.environ.get("GITHUB_PR_NUMBER", "")

    if not (gh_token and gh_repo and gh_pr):
        raise RuntimeError(
            "Missing GITHUB_TOKEN, GITHUB_REPOSITORY, or GITHUB_PR_NUMBER to post PR comment."
        )

    url = f"https://api.github.com/repos/{gh_repo}/issues/{gh_pr}/comments"
    payload = json.dumps({"body": format_pr_markdown(summary)}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Authorization": f"Bearer {gh_token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "aegis-red-blue-pr-bot",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))
