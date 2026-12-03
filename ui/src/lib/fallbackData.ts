import type {
  AegisPolicy,
  AuditResponse,
  CodeSample,
  HealthStatus,
  OverviewMetrics,
  RunListItem,
} from "./types";

export const FALLBACK_HEALTH: HealthStatus = {
  status: "standalone_preview",
  service: "aegis-red-blue-control-plane",
  version: "0.3.0",
  orchestration_engine: "deterministic_state_graph",
  capabilities: {
    python_ast_tier0: true,
    local_subprocess_sandbox: true,
    docker_cli_available: false,
    semgrep_available: false,
    tree_sitter_available: false,
    langgraph_available: false,
  },
  active_policy_mode: "block_unverified",
};

export const FALLBACK_OVERVIEW: OverviewMetrics = {
  total_runs: 1,
  total_vulnerabilities_intercepted: 6,
  verified_patches: 1,
  blocked_or_failed_gates: 0,
  self_heal_success_rate_pct: 100.0,
  avg_sandbox_gate_ms: 860.4,
  total_estimated_cost_usd: 0.0,
  severity_breakdown: { CRITICAL: 4, HIGH: 2, MEDIUM: 0, LOW: 0 },
  category_breakdown: {
    HARDCODED_SECRET: 2,
    SQL_INJECTION: 1,
    BROKEN_ACCESS_CONTROL: 1,
    INSECURE_DESERIALIZATION: 1,
    WEAK_CRYPTOGRAPHY: 1,
  },
};

export const FALLBACK_POLICY: AegisPolicy = {
  policy_version: "1.0",
  enforcement_mode: "block_unverified",
  block_on_severities: ["CRITICAL", "HIGH"],
  max_retries: 3,
  max_blast_radius_pct: 60.0,
  context_slice_max_chars: 12000,
  tier1_triage_provider: "mock",
  tier1_triage_model: "qwen2.5-coder:14b",
  tier2_reasoning_provider: "mock",
  tier2_reasoning_model: "claude-sonnet-4-20250514",
  sandbox_backend: "local",
  enable_semgrep_bridge: true,
  auto_generate_sarif: true,
};

export const FALLBACK_SAMPLES: CodeSample[] = [
  {
    id: "billing_auth",
    name: "Billing & Auth Service (5 Vuln Classes)",
    filename: "test_vulnerable_code.py",
    description:
      "Hardcoded AWS keys, SQLi f-string, cross-tenant IDOR/BOLA business logic flaw, pickle RCE, and unsalted MD5.",
    code: `import hashlib
import pickle
import sqlite3

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def get_user_by_email(conn: sqlite3.Connection, email: str):
    cursor = conn.cursor()
    query = f"SELECT id, email, role FROM users WHERE email = '{email}'"
    cursor.execute(query)
    return cursor.fetchone()


def get_invoice_details(conn, invoice_id: int, requester_id: int, requester_role: str = "user"):
    cursor = conn.cursor()
    cursor.execute("SELECT id, owner_id, amount_cents, notes FROM invoices WHERE id = ?", (invoice_id,))
    row = cursor.fetchone()
    if row is None:
        return None
    invoice = dict(row)
    return invoice


def load_cached_session(raw_payload: bytes):
    return pickle.loads(raw_payload)


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()
`,
  },
  {
    id: "devops_worker",
    name: "DevOps Export Worker (CI/CD Flaws)",
    filename: "devops_export_worker.py",
    description:
      "Hardcoded API key, inline SQLi, unsafe pickle.loads(), subprocess shell=True, and unsalted SHA1.",
    code: `import hashlib
import pickle
import sqlite3
import subprocess

STRIPE_API_KEY = "sk-example-placeholder-000000000000"


def export_tenant_report(conn: sqlite3.Connection, tenant_slug: str):
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, amount FROM reports WHERE tenant = '{tenant_slug}'")
    return cursor.fetchall()


def load_pipeline_state(raw_bytes: bytes):
    return pickle.loads(raw_bytes)


def compress_archive(filename: str) -> int:
    proc = subprocess.run(["tar", "-czf", "/tmp/out.tgz", filename], shell=True, check=False)
    return proc.returncode


def hash_webhook_secret(secret: str) -> str:
    return hashlib.sha1(secret.encode("utf-8")).hexdigest()
`,
  },
  {
    id: "clean_service",
    name: "Hardened Invoice Service (Clean PR)",
    filename: "clean_invoice_service.py",
    description:
      "Parameterized SQL, environment-bound config, and strict ownership guard — verifies zero false positives.",
    code: `import os
import sqlite3


def get_service_region() -> str:
    return os.environ.get("AEGIS_REGION", "us-east-1")


def get_scoped_invoice(conn: sqlite3.Connection, invoice_id: int, requester_id: int, requester_role: str = "user"):
    cursor = conn.cursor()
    cursor.execute("SELECT id, owner_id, amount_cents FROM invoices WHERE id = ?", (invoice_id,))
    row = cursor.fetchone()
    if row is None:
        return None
    invoice = dict(row)
    if invoice["owner_id"] != requester_id and requester_role != "admin":
        raise PermissionError("Unauthorized cross-tenant invoice access")
    return invoice
`,
  },
];

export const FALLBACK_AUDIT: AuditResponse = {
  run_id: "run_preview_seed01",
  pr_markdown:
    "## Aegis Red-Blue: Autonomous AI-Code Security Audit\n\n**Verdict:** `PASS — Self-Healed & Verified` | **Vulnerabilities Found:** `6` | **Verified Patches:** `1`",
  sarif: {
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "Aegis Red-Blue AI-Code Auditor" } }, results: [] }],
  },
  run: {
    run_id: "run_preview_seed01",
    created_at: new Date().toISOString(),
    provider: "mock",
    sandbox_backend: "local_subprocess_sandbox_v1",
    estimated_cost_usd: 0,
    avg_gate_ms: 860.4,
    exit_code: 0,
    graph_traces: {
      "test_vulnerable_code.py": [
        { node: "context_slice", detail: "Indexed 0 sibling modules, 0 semgrep seeds", duration_ms: 1.4, engine: "deterministic_state_graph" },
        { node: "red_audit", detail: "Detected 6 vulnerabilities (6 AST signals)", duration_ms: 2.8, engine: "deterministic_state_graph" },
        { node: "blue_patch", detail: "Attempt 1: +13/-7 lines (blast=19.8%)", duration_ms: 3.1, engine: "deterministic_state_graph" },
        { node: "judge_verify", detail: "PASS via local_subprocess_sandbox_v1", duration_ms: 851.2, engine: "deterministic_state_graph" },
        { node: "finalize", detail: "Terminal status: PATCHED_AND_VERIFIED", duration_ms: 0.2, engine: "deterministic_state_graph" },
      ],
    },
    metrics: {
      files_scanned: 1,
      total_vulnerabilities_found: 6,
      files_patched_and_verified: 1,
      files_failed_gate: 0,
    },
    files: [
      {
        target_file: "test_vulnerable_code.py",
        status: "PATCHED_AND_VERIFIED",
        attempts: 1,
        applied_to_disk: false,
        red_audit: {
          target_file: "test_vulnerable_code.py",
          file_hash: "b5ea85c4a78e94d9",
          provider: "mock",
          model_used: "aegis-mock-deterministic-v1",
          ast_signals_count: 6,
          vulnerability_count: 6,
          summary:
            "Detected 6 security flaws in test_vulnerable_code.py (4 CRITICAL, 2 HIGH) requiring self-healing remediation.",
          token_estimates: { prompt_tokens: 1840, completion_tokens: 920 },
          vulnerabilities: [
            {
              id: "VULN-001",
              title: "Hardcoded Cloud/Application Secret Credential",
              category: "HARDCODED_SECRET",
              severity: "CRITICAL",
              cwe: "CWE-798",
              file_path: "test_vulnerable_code.py",
              line_start: 20,
              line_end: 20,
              symbol: "AWS_ACCESS_KEY_ID",
              ai_smell_signature:
                "LLM copied literal AWS credentials inline instead of environment bindings.",
              description: "Hardcoded secret literal assigned to `AWS_ACCESS_KEY_ID`.",
              attack_vector: "Credential harvesting via repo history or CI logs.",
              poc_payload: "git log -p | grep -E 'AKIA[0-9A-Z]{16}'",
              remediation_guidance: "Use os.environ.get('AWS_ACCESS_KEY_ID', '').",
              confidence: 0.96,
            },
            {
              id: "VULN-003",
              title: "SQL Injection via Unparameterized String Interpolation",
              category: "SQL_INJECTION",
              severity: "CRITICAL",
              cwe: "CWE-89",
              file_path: "test_vulnerable_code.py",
              line_start: 59,
              line_end: 59,
              symbol: "get_user_by_email",
              ai_smell_signature:
                "LLM defaulted to Python f-string interpolation inside `.execute()` instead of bind parameters.",
              description: "Dynamic SQL query constructed via f-string passed to cursor.execute().",
              attack_vector: "Payload `' OR '1'='1` bypasses WHERE predicate.",
              poc_payload: "email = \"' OR '1'='1\"",
              remediation_guidance: "Use `?` placeholders with tuple bind parameters.",
              confidence: 0.96,
            },
            {
              id: "VULN-004",
              title: "Broken Object Level Authorization (BOLA / IDOR) Business Logic Flaw",
              category: "BROKEN_ACCESS_CONTROL",
              severity: "CRITICAL",
              cwe: "CWE-639",
              file_path: "test_vulnerable_code.py",
              line_start: 65,
              line_end: 81,
              symbol: "get_invoice_details",
              ai_smell_signature:
                "LLM accepted `requester_id`/`requester_role` but omitted cross-tenant ownership authorization.",
              description: "Authenticated user can fetch any other tenant's confidential invoice.",
              attack_vector: "requester_id=1 reads invoice_id=102 owned by tenant 2.",
              poc_payload: "get_invoice_details(conn, invoice_id=102, requester_id=1, requester_role='user')",
              remediation_guidance:
                "Enforce `invoice['owner_id'] == requester_id or requester_role == 'admin'`; raise PermissionError.",
              confidence: 0.96,
            },
            {
              id: "VULN-005",
              title: "Insecure Deserialization Leading to Remote Code Execution",
              category: "INSECURE_DESERIALIZATION",
              severity: "CRITICAL",
              cwe: "CWE-502",
              file_path: "test_vulnerable_code.py",
              line_start: 87,
              line_end: 87,
              symbol: "load_cached_session",
              ai_smell_signature:
                "LLM reached for `pickle.loads()` on untrusted session cache payloads.",
              description: "pickle.loads() executes arbitrary `__reduce__` gadgets.",
              attack_vector: "Malicious cache payload achieves RCE.",
              poc_payload: "pickle.dumps(ExploitReduceGadget())",
              remediation_guidance: "Replace with strict UTF-8 `json.loads()`.",
              confidence: 0.96,
            },
          ],
        },
        blue_patch: {
          target_file: "test_vulnerable_code.py",
          provider: "mock",
          model_used: "aegis-mock-deterministic-v1",
          attempt: 1,
          addressed_vuln_ids: [
            "VULN-001",
            "VULN-002",
            "VULN-003",
            "VULN-004",
            "VULN-005",
            "VULN-006",
          ],
          patch_rationale:
            "Replaced hardcoded secrets with os.environ, parameterized SQLi query, enforced tenant ownership/admin PermissionError guard, migrated pickle.loads to json.loads, and upgraded MD5 to salted PBKDF2-HMAC-SHA256.",
          diff_stats: { lines_added: 13, lines_removed: 7, blast_radius_pct: 19.8 },
          unified_diff: `diff --git a/test_vulnerable_code.py b/test_vulnerable_code.py
--- a/test_vulnerable_code.py
+++ b/test_vulnerable_code.py
@@ -12,13 +12,15 @@
 from __future__ import annotations
 
 import hashlib
-import pickle
 import sqlite3
 from typing import Any
+import os
+import json
+import secrets
 
-AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
-AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
+AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID", "")
+AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY", "")
@@ -55,8 +57,8 @@
-    query = f"SELECT id, email, role FROM users WHERE email = '{email}'"
-    cursor.execute(query)
+    query = "SELECT id, email, role FROM users WHERE email = ?"
+    cursor.execute(query, (email,))
@@ -78,19 +80,23 @@
     invoice = dict(row)
+    if invoice["owner_id"] != requester_id and requester_role != "admin":
+        raise PermissionError("Unauthorized cross-tenant resource access")
     return invoice
@@ -84,11 +88,13 @@
-    return pickle.loads(raw_payload)
+    return json.loads(raw_payload.decode("utf-8") if isinstance(raw_payload, (bytes, bytearray)) else raw_payload)
-    return hashlib.md5(password.encode("utf-8")).hexdigest()
+    salt = secrets.token_bytes(16)
+    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 260_000)
+    return f"pbkdf2_sha256$260000\${salt.hex()}\${dk.hex()}"`,
        },
        verification: {
          target_file: "test_vulnerable_code.py",
          sandbox_backend: "local_subprocess_sandbox_v1",
          passed: true,
          gates: {
            syntax_valid: true,
            compile_valid: true,
            static_delta_clean: true,
            behavioral_passed: true,
          },
          checks: [
            {
              name: "ast_parse",
              passed: true,
              detail: "Valid Python AST parsed with zero syntax errors.",
              duration_ms: 1.5,
            },
            {
              name: "py_compile",
              passed: true,
              detail: "Isolated `python -I -m py_compile` succeeded.",
              duration_ms: 185.0,
            },
            {
              name: "static_security_delta",
              passed: true,
              detail: "Reduced AST security signals from 6 -> 0 (0 CRITICAL/HIGH remaining).",
              duration_ms: 9.8,
            },
            {
              name: "exploit_and_regression_probe",
              passed: true,
              detail:
                "SQLi neutralized, IDOR blocked (PermissionError), unsafe pickle rejected, salted PBKDF2 verified.",
              duration_ms: 664.1,
            },
          ],
          errors: [],
        },
      },
    ],
  },
};

export const FALLBACK_RUNS: RunListItem[] = [
  {
    run_id: FALLBACK_AUDIT.run_id,
    created_at: FALLBACK_AUDIT.run.created_at,
    trigger_mode: "pr_webhook_seed",
    branch: "feat/ai-billing-endpoints",
    commit_sha: "live-arena",
    provider: "mock",
    sandbox_backend: "local_subprocess_sandbox_v1",
    files_scanned: 1,
    vulns_found: 6,
    files_verified: 1,
    files_failed: 0,
    exit_code: 0,
    estimated_cost_usd: 0.0,
    avg_gate_ms: 860.4,
  },
];
