export interface HealthStatus {
  status: string;
  service: string;
  version: string;
  orchestration_engine: string;
  capabilities: {
    python_ast_tier0: boolean;
    local_subprocess_sandbox: boolean;
    docker_cli_available: boolean;
    semgrep_available: boolean;
    tree_sitter_available: boolean;
    langgraph_available: boolean;
  };
  active_policy_mode: string;
}

export interface OverviewMetrics {
  total_runs: number;
  total_vulnerabilities_intercepted: number;
  verified_patches: number;
  blocked_or_failed_gates: number;
  self_heal_success_rate_pct: number;
  avg_sandbox_gate_ms: number;
  total_estimated_cost_usd: number;
  severity_breakdown: Record<string, number>;
  category_breakdown: Record<string, number>;
}

export interface RunListItem {
  run_id: string;
  created_at: string;
  trigger_mode: string;
  branch: string;
  commit_sha: string;
  provider: string;
  sandbox_backend: string;
  files_scanned: number;
  vulns_found: number;
  files_verified: number;
  files_failed: number;
  exit_code: number;
  estimated_cost_usd: number;
  avg_gate_ms: number;
}

export interface Vulnerability {
  id: string;
  title: string;
  category: string;
  severity: string;
  cwe: string;
  file_path: string;
  line_start: number;
  line_end: number;
  symbol: string;
  ai_smell_signature: string;
  description: string;
  attack_vector: string;
  poc_payload: string;
  remediation_guidance: string;
  confidence: number;
}

export interface VerificationCheck {
  name: string;
  passed: boolean;
  detail: string;
  duration_ms: number;
}

export interface FileAuditRecord {
  target_file: string;
  status: string;
  attempts: number;
  applied_to_disk: boolean;
  red_audit: {
    target_file: string;
    file_hash: string;
    provider: string;
    model_used: string;
    ast_signals_count: number;
    vulnerability_count: number;
    summary: string;
    token_estimates: {
      prompt_tokens: number;
      completion_tokens: number;
    };
    vulnerabilities: Vulnerability[];
  };
  blue_patch: {
    target_file: string;
    provider: string;
    model_used: string;
    attempt: number;
    addressed_vuln_ids: string[];
    patch_rationale: string;
    diff_stats: {
      lines_added: number;
      lines_removed: number;
      blast_radius_pct: number;
    };
    unified_diff: string;
  } | null;
  verification: {
    target_file: string;
    sandbox_backend: string;
    passed: boolean;
    gates: {
      syntax_valid: boolean;
      compile_valid: boolean;
      static_delta_clean: boolean;
      behavioral_passed: boolean;
    };
    checks: VerificationCheck[];
    errors: string[];
  } | null;
}

export interface TraceNode {
  node: string;
  detail: string;
  duration_ms: number;
  engine: string;
}

export interface RunDetailRecord {
  run_id: string;
  created_at: string;
  provider: string;
  sandbox_backend: string;
  estimated_cost_usd: number;
  avg_gate_ms: number;
  exit_code: number;
  graph_traces: Record<string, TraceNode[]>;
  metrics: {
    files_scanned: number;
    total_vulnerabilities_found: number;
    files_patched_and_verified: number;
    files_failed_gate: number;
  };
  files: FileAuditRecord[];
}

export interface AuditResponse {
  run_id: string;
  run: RunDetailRecord;
  pr_markdown: string;
  sarif: Record<string, unknown>;
}

export interface CodeSample {
  id: string;
  name: string;
  filename: string;
  description: string;
  code: string;
}

export interface AegisPolicy {
  policy_version: string;
  enforcement_mode: string;
  block_on_severities: string[];
  max_retries: number;
  max_blast_radius_pct: number;
  context_slice_max_chars: number;
  tier1_triage_provider: string;
  tier1_triage_model: string;
  tier2_reasoning_provider: string;
  tier2_reasoning_model: string;
  sandbox_backend: string;
  enable_semgrep_bridge: boolean;
  auto_generate_sarif: boolean;
}
