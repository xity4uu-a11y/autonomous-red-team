"""Aegis Red-Blue CLI (Phase 1 + Phase 2 PR-Hook Swarm Engine).

Simulates or executes a Pull Request security hook:
  PR Trigger -> Context Slicer + AST/Semgrep Pre-Analysis -> Red Agent (Auditor)
             -> Blue Agent (Self-Healing Patcher) -> Judge/Sandbox Agent (4-Gate Verifier)
             -> SQLite Ledger + SARIF 2.1.0 + GitHub PR Bot Comment + Unified Patch

Exit Codes (CI / GitHub Actions compatible):
  0 -> Clean PR OR all vulnerabilities patched and verified by Judge/Sandbox
  1 -> Vulnerabilities detected without a verified passing patch (CI Gate Blocked)
  2 -> Usage, I/O, or provider runtime error
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from agents import BlueAgent, LLMRouter, RedAgent
from core.checkpoint_store import CheckpointStore
from core.diff_engine import DiffEngine
from core.github_pr_bot import format_pr_markdown, post_pr_comment
from core.policy import AegisPolicy, load_policy
from core.pr_trigger import PRTrigger
from core.sarif import export_sarif_json
from core.schemas import (
    FileAuditPipelineResult,
    PipelineRunSummary,
    PipelineStatus,
)
from core.swarm_graph import SwarmOrchestrator
from verifier import JudgeVerifier


class Ansi:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    CYAN = "\033[36m"

    @classmethod
    def wrap(cls, text: str, style: str, enabled: bool) -> str:
        return f"{style}{text}{cls.RESET}" if enabled else text


def run_file_pipeline(
    *,
    file_path: str,
    display_path: str,
    red_agent: RedAgent,
    blue_agent: BlueAgent,
    verifier: JudgeVerifier,
    max_retries: int,
    audit_only: bool,
    apply_patch: bool,
    workspace_root: str | Path = ".",
    policy: AegisPolicy | None = None,
    trace_out: list[dict[str, Any]] | None = None,
) -> FileAuditPipelineResult:
    """Execute the cyclic Red -> Blue -> Judge swarm graph for a single Python file."""
    orchestrator = SwarmOrchestrator(
        red_agent=red_agent,
        blue_agent=blue_agent,
        verifier=verifier,
        workspace_root=workspace_root,
        policy=policy,
    )
    result, trace = orchestrator.run_file(
        file_path=file_path,
        display_path=display_path,
        max_retries=max_retries,
        audit_only=audit_only,
        apply_patch=apply_patch,
    )
    if trace_out is not None:
        trace_out.extend(trace)
    return result


def _print_result(
    res: FileAuditPipelineResult,
    *,
    use_color: bool,
    show_json: bool,
    show_prompts: bool,
    trace: list[dict[str, Any]] | None = None,
) -> None:
    sep = "=" * 78
    print(f"\n{Ansi.wrap(sep, Ansi.DIM, use_color)}")
    print(
        f"{Ansi.wrap('[TARGET]', Ansi.BOLD + Ansi.CYAN, use_color)} {res.target_file} "
        f"(sha256:{res.red_report.file_hash})"
    )

    # 1. Red Agent Output
    red = res.red_report
    print(
        f"\n{Ansi.wrap('[RED AGENT - AUDITOR]', Ansi.BOLD + Ansi.RED, use_color)} "
        f"provider={red.provider} model={red.model_used} "
        f"ast_signals={red.ast_signals_count} findings={len(red.vulnerabilities)}"
    )
    print(f"Summary: {red.summary}")

    if show_prompts and red.raw_prompt:
        print(Ansi.wrap("\n--- RED AGENT PROMPT ---", Ansi.DIM, use_color))
        print(red.raw_prompt)

    if red.vulnerabilities:
        for v in red.vulnerabilities:
            sev_color = Ansi.RED if v.severity == "CRITICAL" else Ansi.YELLOW
            sev_tag = Ansi.wrap(f"[{v.severity}]", Ansi.BOLD + sev_color, use_color)
            print(
                f"  - {v.id} {sev_tag} {v.title} ({v.cwe}) "
                f"@ L{v.line_start}-L{v.line_end} `{v.symbol}`"
            )
            print(f"      AI Smell : {v.ai_smell_signature}")
            print(f"      Attack   : {v.attack_vector}")
            print(f"      PoC      : {v.poc_payload}")

        if show_json:
            print(Ansi.wrap("\n[RED AGENT STRUCTURED JSON]", Ansi.BOLD, use_color))
            print(red.to_json(indent=2))

    # 2. Blue Agent Output
    if res.blue_patch:
        blue = res.blue_patch
        print(
            f"\n{Ansi.wrap('[BLUE AGENT - SELF-HEALING PATCHER]', Ansi.BOLD + Ansi.BLUE, use_color)} "
            f"attempt={blue.attempt} addressed={','.join(blue.addressed_vuln_ids)} "
            f"(+{blue.lines_added}/-{blue.lines_removed} lines, blast_radius={blue.blast_radius_pct:.1f}%)"
        )
        print(f"Rationale: {blue.patch_rationale}")

        if show_prompts and blue.raw_prompt:
            print(Ansi.wrap("\n--- BLUE AGENT PROMPT ---", Ansi.DIM, use_color))
            print(blue.raw_prompt)

        print(Ansi.wrap("\n--- UNIFIED GIT DIFF ---", Ansi.BOLD, use_color))
        print(DiffEngine.colorize_diff(blue.unified_diff, use_color=use_color))

    # 3. Judge / Sandbox Output
    if res.verification:
        ver = res.verification
        badge = (
            Ansi.wrap("VERIFIED PASS", Ansi.BOLD + Ansi.GREEN, use_color)
            if ver.passed
            else Ansi.wrap("VERIFICATION FAILED", Ansi.BOLD + Ansi.RED, use_color)
        )
        print(
            f"\n{Ansi.wrap('[JUDGE / SANDBOX VERIFIER]', Ansi.BOLD + Ansi.CYAN, use_color)} "
            f"backend={ver.sandbox_backend} verdict={badge}"
        )
        for chk in ver.checks:
            mark = (
                Ansi.wrap("[PASS]", Ansi.GREEN, use_color)
                if chk.passed
                else Ansi.wrap("[FAIL]", Ansi.RED, use_color)
            )
            print(f"  {mark} {chk.name} ({chk.duration_ms:.1f}ms) - {chk.detail}")
        if res.applied_to_disk:
            print(Ansi.wrap("  [APPLIED] Verified patch written to disk.", Ansi.GREEN, use_color))

    if trace:
        chain = " -> ".join(f"{t['node']}({t['duration_ms']}ms)" for t in trace)
        print(Ansi.wrap(f"\n[SWARM TRACE] {chain}", Ansi.DIM, use_color))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-red-blue",
        description="PR-triggered AI-Code Auditor & Verified Self-Healing Patcher.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Path to a Python file or directory to audit (simulates PR commit hook).",
    )
    parser.add_argument(
        "--git-diff",
        dest="git_diff_base",
        default=None,
        help="Audit only Python files changed relative to a git ref (e.g., HEAD~1 or origin/main).",
    )
    parser.add_argument(
        "--provider",
        choices=["mock", "ollama", "openai", "anthropic"],
        default="mock",
        help="LLM inference provider (default: mock deterministic engine).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Override model name for the selected provider.",
    )
    parser.add_argument(
        "--sandbox",
        choices=["local", "docker"],
        default="local",
        help="Verification sandbox backend (default: local; Phase 2: docker with gVisor).",
    )
    parser.add_argument(
        "--policy",
        default="aegis.policy.json",
        help="Path to Aegis policy JSON file (default: aegis.policy.json).",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=None,
        help="Maximum Blue Agent <-> Judge retry iterations per file (defaults to policy).",
    )
    parser.add_argument(
        "--audit-only",
        action="store_true",
        help="Run Red Agent audit only without generating patches.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write verified patches to disk in-place (only when Judge/Sandbox passes).",
    )
    parser.add_argument(
        "--save-patch",
        default=None,
        help="Write combined unified git diff to a .patch file.",
    )
    parser.add_argument(
        "--output-json",
        default=None,
        help="Export complete structured pipeline report to a JSON file.",
    )
    parser.add_argument(
        "--output-sarif",
        default=None,
        help="Export OASIS SARIF 2.1.0 report for GitHub Code Scanning.",
    )
    parser.add_argument(
        "--output-pr-comment",
        default=None,
        help="Write rendered GitHub PR markdown comment to a file.",
    )
    parser.add_argument(
        "--post-pr-comment",
        action="store_true",
        help="Post audit summary comment directly to GitHub PR (requires GITHUB_TOKEN/REPO/PR_NUMBER).",
    )
    parser.add_argument(
        "--record-ledger",
        action="store_true",
        help="Persist run telemetry into local SQLite ledger (data/aegis_ledger.db) for CISO dashboard.",
    )
    parser.add_argument(
        "--show-red-json",
        action="store_true",
        help="Print Red Agent's full structured JSON payload directly to stdout.",
    )
    parser.add_argument(
        "--show-prompts",
        action="store_true",
        help="Print exact structured system/user prompts sent to Red & Blue agents.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes (recommended for plain CI logs).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.target and not args.git_diff_base:
        parser.print_help()
        print("\nExample: python main.py test_vulnerable_code.py --show-red-json")
        return 2

    use_color = (not args.no_color) and sys.stdout.isatty()
    workspace = Path.cwd().resolve()
    policy = load_policy(args.policy)
    max_retries = args.max_retries if args.max_retries is not None else policy.max_retries

    try:
        pr_ctx = PRTrigger(workspace_root=workspace).collect(
            target=args.target,
            git_diff_base=args.git_diff_base,
        )
    except Exception as exc:
        print(f"[ERROR] PR Trigger failed: {exc}", file=sys.stderr)
        return 2

    print(
        Ansi.wrap(
            "AEGIS RED-BLUE | Autonomous AI-Code Auditor & Self-Healing Patcher",
            Ansi.BOLD + Ansi.CYAN,
            use_color,
        )
    )
    print(
        f"Trigger: {pr_ctx.trigger_mode} | Branch: {pr_ctx.branch} ({pr_ctx.commit_sha}) | "
        f"Files: {len(pr_ctx.files)} | Provider: {args.provider} | Sandbox: {args.sandbox}"
    )

    if not pr_ctx.files:
        print("[INFO] No Python files matched for PR audit. Gate PASS.")
        return 0

    try:
        router = LLMRouter(provider=args.provider, model=args.model)
        red_agent = RedAgent(router=router)
        blue_agent = BlueAgent(router=router)
        verifier = JudgeVerifier(backend=args.sandbox)
    except Exception as exc:
        print(f"[ERROR] Swarm initialization failed: {exc}", file=sys.stderr)
        return 2

    results: list[FileAuditPipelineResult] = []
    combined_diffs: list[str] = []
    graph_traces: dict[str, list[dict[str, Any]]] = {}

    for abs_file in pr_ctx.files:
        try:
            display_path = str(Path(abs_file).relative_to(workspace).as_posix())
        except ValueError:
            display_path = Path(abs_file).name

        file_trace: list[dict[str, Any]] = []
        try:
            res = run_file_pipeline(
                file_path=abs_file,
                display_path=display_path,
                red_agent=red_agent,
                blue_agent=blue_agent,
                verifier=verifier,
                max_retries=max(1, max_retries),
                audit_only=args.audit_only,
                apply_patch=args.apply,
                workspace_root=workspace,
                policy=policy,
                trace_out=file_trace,
            )
        except Exception as exc:
            print(f"[ERROR] Pipeline failed for {display_path}: {exc}", file=sys.stderr)
            return 2

        results.append(res)
        graph_traces[display_path] = file_trace
        if res.blue_patch and res.blue_patch.unified_diff:
            combined_diffs.append(res.blue_patch.unified_diff)

        _print_result(
            res,
            use_color=use_color,
            show_json=args.show_red_json,
            show_prompts=args.show_prompts,
            trace=file_trace,
        )

    gate_failed = any(
        r.status in {PipelineStatus.PATCH_FAILED_VERIFICATION, PipelineStatus.AUDIT_ONLY}
        for r in results
    )
    if policy.enforcement_mode == "advisory":
        exit_code = 0
    else:
        exit_code = 1 if gate_failed else 0

    summary = PipelineRunSummary(pr_context=pr_ctx, results=results, exit_code=exit_code)

    if args.record_ledger:
        run_id = CheckpointStore().record_run(
            summary,
            provider=args.provider,
            sandbox_backend=verifier.sandbox.name,
            graph_traces=graph_traces,
        )
        print(f"\n[LEDGER] Persisted run checkpoint -> {run_id}")

    if args.save_patch and combined_diffs:
        Path(args.save_patch).write_text("\n".join(combined_diffs), encoding="utf-8")
        print(f"[ARTIFACT] Saved unified git patch -> {args.save_patch}")

    if args.output_json:
        Path(args.output_json).write_text(summary.to_json(indent=2), encoding="utf-8")
        print(f"[ARTIFACT] Saved JSON pipeline report -> {args.output_json}")

    if args.output_sarif:
        Path(args.output_sarif).write_text(export_sarif_json(summary), encoding="utf-8")
        print(f"[ARTIFACT] Saved SARIF 2.1.0 report -> {args.output_sarif}")

    if args.output_pr_comment:
        Path(args.output_pr_comment).write_text(
            format_pr_markdown(summary), encoding="utf-8"
        )
        print(f"[ARTIFACT] Saved GitHub PR comment markdown -> {args.output_pr_comment}")

    if args.post_pr_comment:
        try:
            posted = post_pr_comment(summary=summary)
            print(f"[PR-BOT] Posted review summary -> {posted.get('html_url', 'ok')}")
        except Exception as exc:
            print(f"[PR-BOT] Skipped live PR post: {exc}", file=sys.stderr)

    metrics = summary.to_dict()["metrics"]
    if exit_code == 0 and metrics["total_vulnerabilities_found"] == 0:
        verdict_label = "PR GATE PASS (CLEAN PR)"
    elif exit_code == 0:
        verdict_label = "PR GATE PASS (SELF-HEALED & VERIFIED)"
    else:
        verdict_label = "PR GATE BLOCKED (ACTION REQUIRED)"

    verdict_text = Ansi.wrap(
        verdict_label,
        Ansi.BOLD + (Ansi.GREEN if exit_code == 0 else Ansi.RED),
        use_color,
    )
    print("\n" + "=" * 78)
    print(
        f"FINAL VERDICT: {verdict_text} | "
        f"Files={metrics['files_scanned']} | "
        f"Vulns={metrics['total_vulnerabilities_found']} | "
        f"VerifiedPatches={metrics['files_patched_and_verified']} | "
        f"Failed={metrics['files_failed_gate']}"
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
