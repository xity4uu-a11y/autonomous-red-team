"""End-to-end tests covering Phase 1 CLI, Phase 2 Swarm/SARIF/PR-Bot/Ledger, and Phase 3 API."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from agents import BlueAgent, LLMRouter, RedAgent
from core.checkpoint_store import CheckpointStore
from core.context_slicer import ContextSlicer
from core.github_pr_bot import build_inline_review_comments, format_pr_markdown
from core.sarif import build_sarif_report
from core.schemas import PipelineRunSummary, PipelineStatus, PRContext, VulnerabilityCategory
from core.swarm_graph import SwarmOrchestrator
from main import main as cli_main
from main import run_file_pipeline
from sandbox.docker_runner import DockerGVisorSandbox
from server import ControlPlaneService, create_server, get_code_samples
from verifier import JudgeVerifier

REPO_ROOT = Path(__file__).resolve().parent.parent
VULN_FIXTURE = REPO_ROOT / "test_vulnerable_code.py"


class TestAegisPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.router = LLMRouter(provider="mock")
        self.red = RedAgent(router=self.router)
        self.blue = BlueAgent(router=self.router)
        self.verifier = JudgeVerifier(backend="local")

    def test_red_blue_judge_end_to_end_on_vulnerable_fixture(self) -> None:
        trace: list[dict] = []
        res = run_file_pipeline(
            file_path=str(VULN_FIXTURE),
            display_path="test_vulnerable_code.py",
            red_agent=self.red,
            blue_agent=self.blue,
            verifier=self.verifier,
            max_retries=2,
            audit_only=False,
            apply_patch=False,
            trace_out=trace,
        )

        categories = {v.category for v in res.red_report.vulnerabilities}
        self.assertIn(VulnerabilityCategory.HARDCODED_SECRET, categories)
        self.assertIn(VulnerabilityCategory.SQL_INJECTION, categories)
        self.assertIn(VulnerabilityCategory.BROKEN_ACCESS_CONTROL, categories)
        self.assertIn(VulnerabilityCategory.INSECURE_DESERIALIZATION, categories)
        self.assertIn(VulnerabilityCategory.WEAK_CRYPTOGRAPHY, categories)

        self.assertEqual(res.status, PipelineStatus.PATCHED_AND_VERIFIED)
        self.assertIsNotNone(res.blue_patch)
        self.assertIsNotNone(res.verification)
        assert res.blue_patch is not None
        assert res.verification is not None

        self.assertTrue(res.blue_patch.unified_diff.startswith("diff --git a/test_vulnerable_code.py"))
        self.assertTrue(res.verification.passed)
        self.assertTrue(res.verification.syntax_valid)
        self.assertTrue(res.verification.compile_valid)
        self.assertTrue(res.verification.static_delta_clean)
        self.assertTrue(res.verification.behavioral_passed)

        node_names = [t["node"] for t in trace]
        self.assertEqual(
            node_names,
            ["context_slice", "red_audit", "blue_patch", "judge_verify", "finalize"],
        )

    def test_clean_file_returns_clean_status(self) -> None:
        clean_code = (
            'import os\n'
            'def greet(name: str) -> str:\n'
            '    return f"Hello, {name}!"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "clean_module.py"
            p.write_text(clean_code, encoding="utf-8")
            res = run_file_pipeline(
                file_path=str(p),
                display_path="clean_module.py",
                red_agent=self.red,
                blue_agent=self.blue,
                verifier=self.verifier,
                max_retries=2,
                audit_only=False,
                apply_patch=False,
            )
            self.assertEqual(res.status, PipelineStatus.CLEAN)
            self.assertEqual(len(res.red_report.vulnerabilities), 0)
            self.assertIsNone(res.blue_patch)

    def test_judge_rejects_broken_syntax_patch(self) -> None:
        source = VULN_FIXTURE.read_text(encoding="utf-8")
        red_report = self.red.audit("test_vulnerable_code.py", source)
        broken_patch = self.blue.generate_patch(
            file_path="test_vulnerable_code.py",
            source_code=source,
            red_report=red_report,
        )
        broken_patch.patched_code = "def broken(:\n    pass\n"
        ver = self.verifier.verify(red_report=red_report, blue_patch=broken_patch)
        self.assertFalse(ver.passed)
        self.assertFalse(ver.syntax_valid)
        self.assertTrue(any("SyntaxError" in e for e in ver.errors))

    def test_cli_exports_json_sarif_pr_comment_and_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "report.json"
            out_patch = Path(tmp) / "fix.patch"
            out_sarif = Path(tmp) / "aegis.sarif"
            out_md = Path(tmp) / "pr.md"
            rc = cli_main(
                [
                    str(VULN_FIXTURE),
                    "--no-color",
                    "--output-json",
                    str(out_json),
                    "--save-patch",
                    str(out_patch),
                    "--output-sarif",
                    str(out_sarif),
                    "--output-pr-comment",
                    str(out_md),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_patch.is_file())
            self.assertTrue(out_sarif.is_file())
            self.assertTrue(out_md.is_file())

            report_data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report_data["exit_code"], 0)
            self.assertEqual(report_data["metrics"]["files_patched_and_verified"], 1)
            self.assertIn("diff --git", out_patch.read_text(encoding="utf-8"))

            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 6)

            md = out_md.read_text(encoding="utf-8")
            self.assertIn("Aegis Red-Blue", md)
            self.assertIn("CWE-639", md)

    def test_cli_audit_only_blocks_pr_gate_with_exit_1(self) -> None:
        rc = cli_main([str(VULN_FIXTURE), "--audit-only", "--no-color"])
        self.assertEqual(rc, 1)

    def test_docker_gvisor_command_hardening_flags(self) -> None:
        sandbox = DockerGVisorSandbox()
        cmd = sandbox.build_docker_command(Path("/tmp/demo"), "app.py")
        self.assertIn("--runtime", cmd)
        self.assertIn("runsc", cmd)
        self.assertIn("--network=none", cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--security-opt=no-new-privileges:true", cmd)

    def test_context_slicer_resolves_local_imports(self) -> None:
        slicer = ContextSlicer(workspace_root=REPO_ROOT)
        src = (REPO_ROOT / "verifier.py").read_text(encoding="utf-8")
        sliced = slicer.build_slice(REPO_ROOT / "verifier.py", src)
        self.assertTrue(any("core/schemas.py" in f for f in sliced.related_files))
        self.assertGreater(sliced.char_count, 50)

    def test_checkpoint_store_and_pr_bot_inline_comments(self) -> None:
        orchestrator = SwarmOrchestrator(
            red_agent=self.red,
            blue_agent=self.blue,
            verifier=self.verifier,
            workspace_root=REPO_ROOT,
        )
        res, trace = orchestrator.run_file(
            file_path=str(VULN_FIXTURE),
            display_path="test_vulnerable_code.py",
        )
        summary = PipelineRunSummary(
            pr_context=PRContext(
                trigger_mode="unit_test",
                target_input="test_vulnerable_code.py",
                repo_root=str(REPO_ROOT),
                branch="feat/test",
                commit_sha="abc1234",
                files=["test_vulnerable_code.py"],
            ),
            results=[res],
            exit_code=0,
        )
        sarif = build_sarif_report(summary)
        self.assertEqual(sarif["version"], "2.1.0")
        comments = build_inline_review_comments(summary)
        self.assertEqual(len(comments), 6)
        self.assertIn("PASS", format_pr_markdown(summary))

        with tempfile.TemporaryDirectory() as tmp:
            store = CheckpointStore(db_path=Path(tmp) / "ledger.db")
            run_id = store.record_run(
                summary,
                provider="mock",
                sandbox_backend="local_subprocess_sandbox_v1",
                graph_traces={"test_vulnerable_code.py": trace},
            )
            loaded = store.get_run(run_id)
            self.assertIsNotNone(loaded)
            overview = store.get_overview_metrics()
            self.assertEqual(overview["total_runs"], 1)
            self.assertEqual(overview["total_vulnerabilities_intercepted"], 6)
            self.assertEqual(overview["verified_patches"], 1)

    def test_control_plane_http_api_and_all_samples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "api_ledger.db"
            policy_path = Path(tmp) / "policy.json"
            policy_path.write_text(
                (REPO_ROOT / "aegis.policy.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            server = create_server(
                host="127.0.0.1",
                port=0,
                ledger_path=db_path,
                policy_path=policy_path,
            )
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with urllib.request.urlopen(f"{base}/api/health", timeout=5) as r:
                    health = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(health["status"], "ok")

                # Execute live POST /api/audit across every built-in sample preset
                for sample in get_code_samples():
                    req = urllib.request.Request(
                        f"{base}/api/audit",
                        data=json.dumps(
                            {
                                "filename": sample["filename"],
                                "code": sample["code"],
                                "provider": "mock",
                                "sandbox": "local",
                            }
                        ).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        out = json.loads(resp.read().decode("utf-8"))
                        self.assertEqual(out["run"]["exit_code"], 0, f"Sample failed: {sample['id']}")
                        self.assertIn("sarif", out)
                        self.assertIn("pr_markdown", out)

                with urllib.request.urlopen(f"{base}/api/overview", timeout=5) as r:
                    ov = json.loads(r.read().decode("utf-8"))
                    # 1 seeded run + 3 live sample runs = 4 runs
                    self.assertEqual(ov["total_runs"], 4)
                    self.assertGreaterEqual(ov["verified_patches"], 3)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
