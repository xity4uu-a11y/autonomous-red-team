"""Stateful cyclic multi-agent swarm orchestrator (LangGraph-compatible).

Graph Topology:
  context_slice -> red_audit -> [clean? -> finalize]
                             -> [vulns -> blue_patch -> judge_verify]
                                  ^                         |
                                  |---- retry_feedback <----| (if failed & attempt < max_retries)
                                                            v (if passed or retries exhausted)
                                                         finalize

Automatically compiles through `langgraph.graph.StateGraph` when `langgraph` is installed,
and runs the exact same deterministic node transitions in stdlib-only environments.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, TypedDict

from agents import BlueAgent, RedAgent
from core.context_slicer import ContextSlicer
from core.policy import AegisPolicy
from core.schemas import (
    BluePatchResult,
    FileAuditPipelineResult,
    PipelineStatus,
    RedAuditReport,
    VerificationReport,
)
from core.static_bridges import SemgrepBridge
from verifier import JudgeVerifier


class SwarmState(TypedDict, total=False):
    file_path: str
    display_path: str
    source_code: str
    context_files: list[str]
    semgrep_signals: int
    red_report: RedAuditReport | None
    blue_patch: BluePatchResult | None
    verification: VerificationReport | None
    attempt: int
    max_retries: int
    audit_only: bool
    apply_patch: bool
    applied_to_disk: bool
    previous_errors: list[str]
    status: PipelineStatus
    trace: list[dict[str, Any]]


class SwarmOrchestrator:
    """Executes the stateful Red -> Blue -> Judge cyclic graph for a single PR file."""

    def __init__(
        self,
        *,
        red_agent: RedAgent,
        blue_agent: BlueAgent,
        verifier: JudgeVerifier,
        workspace_root: str | Path = ".",
        policy: AegisPolicy | None = None,
    ) -> None:
        self.red_agent = red_agent
        self.blue_agent = blue_agent
        self.verifier = verifier
        self.policy = policy or AegisPolicy()
        self.slicer = ContextSlicer(
            workspace_root=workspace_root,
            max_chars=self.policy.context_slice_max_chars,
        )
        self.semgrep = SemgrepBridge()
        self._langgraph_app = self._try_build_langgraph()

    @property
    def engine_name(self) -> str:
        return "langgraph_state_graph" if self._langgraph_app is not None else "deterministic_state_graph"

    def _try_build_langgraph(self) -> Any:
        try:
            from langgraph.graph import END, StateGraph  # type: ignore
        except ImportError:
            return None

        graph = StateGraph(SwarmState)
        graph.add_node("context_slice", self._node_context_slice)
        graph.add_node("red_audit", self._node_red_audit)
        graph.add_node("blue_patch", self._node_blue_patch)
        graph.add_node("judge_verify", self._node_judge_verify)
        graph.add_node("finalize", self._node_finalize)

        graph.set_entry_point("context_slice")
        graph.add_edge("context_slice", "red_audit")
        graph.add_conditional_edges(
            "red_audit",
            self._route_after_red,
            {"finalize": "finalize", "blue_patch": "blue_patch"},
        )
        graph.add_edge("blue_patch", "judge_verify")
        graph.add_conditional_edges(
            "judge_verify",
            self._route_after_judge,
            {"blue_patch": "blue_patch", "finalize": "finalize"},
        )
        graph.add_edge("finalize", END)
        return graph.compile()

    def run_file(
        self,
        *,
        file_path: str,
        display_path: str,
        source_code: str | None = None,
        max_retries: int | None = None,
        audit_only: bool = False,
        apply_patch: bool = False,
    ) -> tuple[FileAuditPipelineResult, list[dict[str, Any]]]:
        raw_source = (
            source_code
            if source_code is not None
            else Path(file_path).read_text(encoding="utf-8")
        )
        state: SwarmState = {
            "file_path": file_path,
            "display_path": display_path,
            "source_code": raw_source,
            "context_files": [],
            "semgrep_signals": 0,
            "red_report": None,
            "blue_patch": None,
            "verification": None,
            "attempt": 0,
            "max_retries": max(1, max_retries or self.policy.max_retries),
            "audit_only": audit_only,
            "apply_patch": apply_patch,
            "applied_to_disk": False,
            "previous_errors": [],
            "status": PipelineStatus.CLEAN,
            "trace": [],
        }

        if self._langgraph_app is not None:
            final_state = self._langgraph_app.invoke(state)
        else:
            final_state = self._invoke_native(state)

        assert final_state["red_report"] is not None
        result = FileAuditPipelineResult(
            target_file=display_path,
            status=final_state["status"],
            attempts=final_state["attempt"],
            red_report=final_state["red_report"],
            blue_patch=final_state.get("blue_patch"),
            verification=final_state.get("verification"),
            applied_to_disk=bool(final_state.get("applied_to_disk", False)),
        )
        return result, list(final_state.get("trace", []))

    def _invoke_native(self, state: SwarmState) -> SwarmState:
        state = {**state, **self._node_context_slice(state)}
        state = {**state, **self._node_red_audit(state)}
        if self._route_after_red(state) == "blue_patch":
            while True:
                state = {**state, **self._node_blue_patch(state)}
                state = {**state, **self._node_judge_verify(state)}
                if self._route_after_judge(state) != "blue_patch":
                    break
        state = {**state, **self._node_finalize(state)}
        return state

    def _append_trace(
        self, state: SwarmState, node: str, detail: str, duration_ms: float
    ) -> list[dict[str, Any]]:
        trace = list(state.get("trace", []))
        trace.append(
            {
                "node": node,
                "detail": detail,
                "duration_ms": round(duration_ms, 2),
                "engine": self.engine_name,
            }
        )
        return trace

    def _node_context_slice(self, state: SwarmState) -> dict[str, Any]:
        t0 = time.perf_counter()
        ctx_slice = self.slicer.build_slice(state["file_path"], state["source_code"])
        semgrep_count = 0
        if self.policy.enable_semgrep_bridge and Path(state["file_path"]).is_file():
            semgrep_count = len(self.semgrep.scan_file(state["file_path"]))
        ms = (time.perf_counter() - t0) * 1000
        return {
            "context_files": ctx_slice.related_files,
            "semgrep_signals": semgrep_count,
            "trace": self._append_trace(
                state,
                "context_slice",
                f"Indexed {len(ctx_slice.related_files)} sibling modules, {semgrep_count} semgrep seeds",
                ms,
            ),
        }

    def _node_red_audit(self, state: SwarmState) -> dict[str, Any]:
        t0 = time.perf_counter()
        red_report = self.red_agent.audit(
            file_path=state["display_path"],
            source_code=state["source_code"],
        )
        ms = (time.perf_counter() - t0) * 1000
        return {
            "red_report": red_report,
            "trace": self._append_trace(
                state,
                "red_audit",
                f"Detected {len(red_report.vulnerabilities)} vulnerabilities ({red_report.ast_signals_count} AST signals)",
                ms,
            ),
        }

    def _route_after_red(self, state: SwarmState) -> str:
        red = state.get("red_report")
        if red is None or not red.vulnerabilities or state.get("audit_only"):
            return "finalize"
        return "blue_patch"

    def _node_blue_patch(self, state: SwarmState) -> dict[str, Any]:
        t0 = time.perf_counter()
        attempt = int(state.get("attempt", 0)) + 1
        assert state["red_report"] is not None
        blue_patch = self.blue_agent.generate_patch(
            file_path=state["display_path"],
            source_code=state["source_code"],
            red_report=state["red_report"],
            attempt=attempt,
            previous_verification_errors=state.get("previous_errors", []),
        )
        ms = (time.perf_counter() - t0) * 1000
        return {
            "attempt": attempt,
            "blue_patch": blue_patch,
            "trace": self._append_trace(
                state,
                "blue_patch",
                f"Attempt {attempt}: +{blue_patch.lines_added}/-{blue_patch.lines_removed} lines (blast={blue_patch.blast_radius_pct:.1f}%)",
                ms,
            ),
        }

    def _node_judge_verify(self, state: SwarmState) -> dict[str, Any]:
        t0 = time.perf_counter()
        assert state["red_report"] is not None
        assert state["blue_patch"] is not None
        verification = self.verifier.verify(
            red_report=state["red_report"],
            blue_patch=state["blue_patch"],
        )
        ms = (time.perf_counter() - t0) * 1000
        return {
            "verification": verification,
            "previous_errors": [] if verification.passed else list(verification.errors),
            "trace": self._append_trace(
                state,
                "judge_verify",
                f"{'PASS' if verification.passed else 'FAIL'} via {verification.sandbox_backend}",
                ms,
            ),
        }

    def _route_after_judge(self, state: SwarmState) -> str:
        ver = state.get("verification")
        if ver and ver.passed:
            return "finalize"
        if int(state.get("attempt", 0)) < int(state.get("max_retries", 2)):
            return "blue_patch"
        return "finalize"

    def _node_finalize(self, state: SwarmState) -> dict[str, Any]:
        t0 = time.perf_counter()
        red = state.get("red_report")
        ver = state.get("verification")
        blue = state.get("blue_patch")
        applied = False

        if red is None or not red.vulnerabilities:
            status = PipelineStatus.CLEAN
        elif state.get("audit_only"):
            status = PipelineStatus.AUDIT_ONLY
        elif ver and ver.passed and blue is not None:
            status = PipelineStatus.PATCHED_AND_VERIFIED
            if state.get("apply_patch") and Path(state["file_path"]).is_file():
                Path(state["file_path"]).write_text(blue.patched_code, encoding="utf-8")
                applied = True
        else:
            status = PipelineStatus.PATCH_FAILED_VERIFICATION

        ms = (time.perf_counter() - t0) * 1000
        return {
            "status": status,
            "applied_to_disk": applied,
            "trace": self._append_trace(state, "finalize", f"Terminal status: {status}", ms),
        }
