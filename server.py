"""Phase 3 Enterprise Control Plane HTTP API (zero external runtime dependencies).

Serves real-time telemetry from SQLite CheckpointStore and executes live Red -> Blue -> Judge
swarm audits on demand for the Next.js CISO Command Center (`/ui`).

Run:
  python server.py
Default address:
  http://127.0.0.1:8000
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import textwrap
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from agents import BlueAgent, LLMRouter, RedAgent
from core.checkpoint_store import CheckpointStore
from core.github_pr_bot import format_pr_markdown
from core.policy import AegisPolicy, load_policy, save_policy
from core.sarif import build_sarif_report
from core.schemas import PipelineRunSummary, PipelineStatus, PRContext
from core.static_bridges import inspect_phase2_tooling
from core.swarm_graph import SwarmOrchestrator
from verifier import JudgeVerifier

REPO_ROOT = Path(__file__).resolve().parent
POLICY_PATH = REPO_ROOT / "aegis.policy.json"
LEDGER_PATH = REPO_ROOT / "data" / "aegis_ledger.db"


DEVOPS_WORKER_SAMPLE = textwrap.dedent(
    '''
    """AI-generated DevOps export helper containing classic CI/CD security flaws."""

    from __future__ import annotations

    import hashlib
    import pickle
    import sqlite3
    import subprocess

    STRIPE_API_KEY = "sk-example-placeholder-000000000000"


    def export_tenant_report(conn: sqlite3.Connection, tenant_slug: str) -> list[tuple]:
        cursor = conn.cursor()
        cursor.execute(f"SELECT id, amount FROM reports WHERE tenant = '{tenant_slug}'")
        return cursor.fetchall()


    def load_pipeline_state(raw_bytes: bytes) -> dict:
        return pickle.loads(raw_bytes)


    def compress_archive(filename: str) -> int:
        proc = subprocess.run(["tar", "-czf", "/tmp/out.tgz", filename], shell=True, check=False)
        return proc.returncode


    def hash_webhook_secret(secret: str) -> str:
        return hashlib.sha1(secret.encode("utf-8")).hexdigest()
    '''
).lstrip()


CLEAN_SERVICE_SAMPLE = textwrap.dedent(
    '''
    """Clean, security-hardened service module (control test with zero vulnerabilities)."""

    from __future__ import annotations

    import os
    import sqlite3
    from typing import Any


    def get_service_region() -> str:
        return os.environ.get("AEGIS_REGION", "us-east-1")


    def get_scoped_invoice(
        conn: sqlite3.Connection,
        invoice_id: int,
        requester_id: int,
        requester_role: str = "user",
    ) -> dict[str, Any] | None:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, owner_id, amount_cents FROM invoices WHERE id = ?",
            (invoice_id,),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        invoice = dict(row)
        if invoice["owner_id"] != requester_id and requester_role != "admin":
            raise PermissionError("Unauthorized cross-tenant invoice access")
        return invoice
    '''
).lstrip()


def get_code_samples() -> list[dict[str, str]]:
    billing_path = REPO_ROOT / "test_vulnerable_code.py"
    billing_code = billing_path.read_text(encoding="utf-8") if billing_path.is_file() else ""
    return [
        {
            "id": "billing_auth",
            "name": "Billing & Auth Service (5 Vuln Classes)",
            "filename": "test_vulnerable_code.py",
            "description": "Hardcoded AWS keys, SQLi f-string, cross-tenant IDOR/BOLA business logic flaw, pickle RCE, and unsalted MD5.",
            "code": billing_code,
        },
        {
            "id": "devops_worker",
            "name": "DevOps Export Worker (CI/CD Flaws)",
            "filename": "devops_export_worker.py",
            "description": "Hardcoded API key, inline SQLi, unsafe pickle.loads(), subprocess shell=True, and unsalted SHA1.",
            "code": DEVOPS_WORKER_SAMPLE,
        },
        {
            "id": "clean_service",
            "name": "Hardened Invoice Service (Clean PR)",
            "filename": "clean_invoice_service.py",
            "description": "Parameterized SQL, environment-bound config, and strict ownership guard — verifies zero false positives.",
            "code": CLEAN_SERVICE_SAMPLE,
        },
    ]


class ControlPlaneService:
    """Thread-safe service layer executing audits and reading/writing SQLite ledger."""

    def __init__(
        self,
        ledger_path: Path = LEDGER_PATH,
        policy_path: Path = POLICY_PATH,
    ) -> None:
        self.store = CheckpointStore(db_path=ledger_path)
        self.policy_path = policy_path
        self._seed_initial_run_if_empty()

    def _seed_initial_run_if_empty(self) -> None:
        if self.store.list_runs(limit=1):
            return
        fixture = REPO_ROOT / "test_vulnerable_code.py"
        if fixture.is_file():
            self.run_live_audit(
                filename="test_vulnerable_code.py",
                code=fixture.read_text(encoding="utf-8"),
                provider="mock",
                sandbox="local",
                trigger_mode="pr_webhook_seed",
                branch="feat/ai-billing-endpoints",
            )

    def health(self) -> dict[str, Any]:
        tooling = inspect_phase2_tooling()
        policy = load_policy(self.policy_path)
        return {
            "status": "ok",
            "service": "aegis-red-blue-control-plane",
            "version": "0.3.0",
            "orchestration_engine": (
                "langgraph_state_graph" if tooling.langgraph_available else "deterministic_state_graph"
            ),
            "capabilities": {
                "python_ast_tier0": True,
                "local_subprocess_sandbox": True,
                "docker_cli_available": shutil.which("docker") is not None,
                "semgrep_available": tooling.semgrep_available,
                "tree_sitter_available": tooling.tree_sitter_available,
                "langgraph_available": tooling.langgraph_available,
            },
            "active_policy_mode": policy.enforcement_mode,
        }

    def run_live_audit(
        self,
        *,
        filename: str,
        code: str,
        provider: str = "mock",
        model: str | None = None,
        sandbox: str = "local",
        audit_only: bool = False,
        trigger_mode: str = "dashboard_live_arena",
        branch: str = "pr/interactive-arena",
    ) -> dict[str, Any]:
        policy = load_policy(self.policy_path)
        safe_name = Path(filename or "snippet.py").name
        if not safe_name.endswith(".py"):
            safe_name += ".py"

        router = LLMRouter(provider=provider, model=model or None)
        red = RedAgent(router=router)
        blue = BlueAgent(router=router)
        verifier = JudgeVerifier(backend=sandbox)
        orchestrator = SwarmOrchestrator(
            red_agent=red,
            blue_agent=blue,
            verifier=verifier,
            workspace_root=REPO_ROOT,
            policy=policy,
        )

        with tempfile.TemporaryDirectory(prefix="aegis_api_") as tmp_dir:
            tmp_file = Path(tmp_dir) / safe_name
            tmp_file.write_text(code, encoding="utf-8")
            result, trace = orchestrator.run_file(
                file_path=str(tmp_file),
                display_path=safe_name,
                source_code=code,
                max_retries=policy.max_retries,
                audit_only=audit_only,
                apply_patch=False,
            )

        gate_failed = result.status in {
            PipelineStatus.PATCH_FAILED_VERIFICATION,
            PipelineStatus.AUDIT_ONLY,
        }
        exit_code = 0 if (policy.enforcement_mode == "advisory" or not gate_failed) else 1

        pr_ctx = PRContext(
            trigger_mode=trigger_mode,
            target_input=safe_name,
            repo_root=str(REPO_ROOT),
            branch=branch,
            commit_sha="live-arena",
            files=[safe_name],
        )
        summary = PipelineRunSummary(pr_context=pr_ctx, results=[result], exit_code=exit_code)
        graph_traces = {safe_name: trace}
        run_id = self.store.record_run(
            summary,
            provider=provider,
            sandbox_backend=verifier.sandbox.name,
            graph_traces=graph_traces,
        )

        stored = self.store.get_run(run_id) or {}
        return {
            "run_id": run_id,
            "run": stored,
            "pr_markdown": format_pr_markdown(summary),
            "sarif": build_sarif_report(summary),
        }


def make_handler(service: ControlPlaneService) -> type[BaseHTTPRequestHandler]:
    class AegisAPIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if os.environ.get("AEGIS_QUIET_LOGS") != "1":
                super().log_message(format, *args)

        def _send_cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self._send_cors_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            body = self.rfile.read(length).decode("utf-8")
            return json.loads(body)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_cors_headers()
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"

            try:
                if path in {"/", "/api/health"}:
                    self._send_json(service.health())
                elif path == "/api/overview":
                    self._send_json(service.store.get_overview_metrics())
                elif path == "/api/runs":
                    self._send_json({"runs": service.store.list_runs(limit=50)})
                elif path.startswith("/api/runs/"):
                    run_id = path.split("/api/runs/", 1)[1]
                    record = service.store.get_run(run_id)
                    if record is None:
                        self._send_json({"error": f"Run '{run_id}' not found"}, HTTPStatus.NOT_FOUND)
                    else:
                        self._send_json(record)
                elif path == "/api/samples":
                    self._send_json({"samples": get_code_samples()})
                elif path == "/api/policy":
                    self._send_json(load_policy(service.policy_path).to_dict())
                else:
                    self._send_json({"error": f"Unknown route: {path}"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/")

            try:
                if path == "/api/audit":
                    body = self._read_json_body()
                    code = str(body.get("code", ""))
                    if not code.strip():
                        self._send_json({"error": "`code` must be non-empty Python source."}, HTTPStatus.BAD_REQUEST)
                        return
                    out = service.run_live_audit(
                        filename=str(body.get("filename", "pr_target.py")),
                        code=code,
                        provider=str(body.get("provider", "mock")),
                        model=body.get("model"),
                        sandbox=str(body.get("sandbox", "local")),
                        audit_only=bool(body.get("audit_only", False)),
                    )
                    self._send_json(out, HTTPStatus.OK)
                else:
                    self._send_json({"error": f"Unknown route: {path}"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

        def do_PUT(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/")

            try:
                if path == "/api/policy":
                    body = self._read_json_body()
                    updated = AegisPolicy.from_dict(body)
                    save_policy(updated, service.policy_path)
                    self._send_json(updated.to_dict())
                else:
                    self._send_json({"error": f"Unknown route: {path}"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    return AegisAPIHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    ledger_path: Path = LEDGER_PATH,
    policy_path: Path = POLICY_PATH,
) -> ThreadingHTTPServer:
    service = ControlPlaneService(ledger_path=ledger_path, policy_path=policy_path)
    return ThreadingHTTPServer((host, port), make_handler(service))


def main() -> None:
    host = os.environ.get("AEGIS_HOST", "127.0.0.1")
    port = int(os.environ.get("AEGIS_PORT", "8000"))
    server = create_server(host=host, port=port)
    print(f"[AEGIS CONTROL PLANE] Listening on http://{host}:{port} (SQLite ledger: {LEDGER_PATH})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[AEGIS CONTROL PLANE] Shutting down cleanly.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
