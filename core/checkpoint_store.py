"""SQLite persistence ledger for audit runs, checkpoints, and CISO dashboard telemetry."""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from core.policy import estimate_cost_usd
from core.schemas import PipelineRunSummary


class CheckpointStore:
    """Durable SQLite audit ledger backing Phase 2 checkpoints and Phase 3 UI telemetry."""

    def __init__(self, db_path: str | Path = "data/aegis_ledger.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_runs (
                    run_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    trigger_mode TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    sandbox_backend TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    vulns_found INTEGER NOT NULL,
                    files_verified INTEGER NOT NULL,
                    files_failed INTEGER NOT NULL,
                    exit_code INTEGER NOT NULL,
                    estimated_cost_usd REAL NOT NULL,
                    avg_gate_ms REAL NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record_run(
        self,
        summary: PipelineRunSummary,
        *,
        provider: str,
        sandbox_backend: str,
        graph_traces: dict[str, list[dict[str, Any]]] | None = None,
    ) -> str:
        run_id = f"run_{uuid.uuid4().hex[:12]}"
        created_at = datetime.now(timezone.utc).isoformat()
        data = summary.to_dict()
        metrics = data["metrics"]

        total_cost = 0.0
        gate_durations: list[float] = []
        for file_res in summary.results:
            total_cost += estimate_cost_usd(
                file_res.red_report.model_used,
                file_res.red_report.prompt_tokens_est,
                file_res.red_report.completion_tokens_est,
            )
            if file_res.verification:
                gate_durations.append(
                    sum(c.duration_ms for c in file_res.verification.checks)
                )

        avg_gate_ms = (
            round(sum(gate_durations) / len(gate_durations), 2)
            if gate_durations
            else 0.0
        )

        enriched_payload = {
            "run_id": run_id,
            "created_at": created_at,
            "provider": provider,
            "sandbox_backend": sandbox_backend,
            "estimated_cost_usd": round(total_cost, 6),
            "avg_gate_ms": avg_gate_ms,
            "graph_traces": graph_traces or {},
            **data,
        }

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_runs (
                    run_id, created_at, trigger_mode, branch, commit_sha,
                    provider, sandbox_backend, files_scanned, vulns_found,
                    files_verified, files_failed, exit_code, estimated_cost_usd,
                    avg_gate_ms, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    created_at,
                    summary.pr_context.trigger_mode,
                    summary.pr_context.branch,
                    summary.pr_context.commit_sha,
                    provider,
                    sandbox_backend,
                    metrics["files_scanned"],
                    metrics["total_vulnerabilities_found"],
                    metrics["files_patched_and_verified"],
                    metrics["files_failed_gate"],
                    summary.exit_code,
                    round(total_cost, 6),
                    avg_gate_ms,
                    json.dumps(enriched_payload),
                ),
            )
            conn.commit()
        return run_id

    def list_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, created_at, trigger_mode, branch, commit_sha,
                       provider, sandbox_backend, files_scanned, vulns_found,
                       files_verified, files_failed, exit_code, estimated_cost_usd,
                       avg_gate_ms
                FROM audit_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM audit_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if not row:
            return None
        return json.loads(row["payload_json"])

    def get_overview_metrics(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json, vulns_found, files_verified, files_failed, estimated_cost_usd, avg_gate_ms, exit_code FROM audit_runs ORDER BY created_at DESC"
            ).fetchall()

        total_runs = len(rows)
        total_vulns = sum(r["vulns_found"] for r in rows)
        total_verified = sum(r["files_verified"] for r in rows)
        total_failed = sum(r["files_failed"] for r in rows)
        total_cost = round(sum(r["estimated_cost_usd"] for r in rows), 4)
        gate_times = [r["avg_gate_ms"] for r in rows if r["avg_gate_ms"] > 0]
        avg_gate_ms = round(sum(gate_times) / len(gate_times), 1) if gate_times else 0.0

        severity_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        category_counts: dict[str, int] = {}

        for r in rows:
            payload = json.loads(r["payload_json"])
            for f in payload.get("files", []):
                for v in f.get("red_audit", {}).get("vulnerabilities", []):
                    sev = str(v.get("severity", "HIGH")).upper()
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1
                    cat = str(v.get("category", "OTHER"))
                    category_counts[cat] = category_counts.get(cat, 0) + 1

        heal_denominator = total_verified + total_failed
        self_heal_rate = (
            round((total_verified / heal_denominator) * 100.0, 1)
            if heal_denominator > 0
            else 100.0
        )

        return {
            "total_runs": total_runs,
            "total_vulnerabilities_intercepted": total_vulns,
            "verified_patches": total_verified,
            "blocked_or_failed_gates": total_failed,
            "self_heal_success_rate_pct": self_heal_rate,
            "avg_sandbox_gate_ms": avg_gate_ms,
            "total_estimated_cost_usd": total_cost,
            "severity_breakdown": severity_counts,
            "category_breakdown": category_counts,
        }
