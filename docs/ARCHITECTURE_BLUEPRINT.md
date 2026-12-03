# Aegis Red-Blue: Autonomous AI-Code Auditor & Self-Healing Patcher

**System Architecture, Technical Blueprint & Phased Build Plan**
**Wedge:** PR-Triggered AI-Generated Code Auditor + Proof-of-Exploit Verified Self-Healing Patcher
**Workspace:** `d:\RED TEAM`

---

## 1. Strategic Wedge & Threat Model

Traditional SAST/DAST tools (SonarQube, Snyk, Checkmarx) match static AST regex patterns and emit high-noise alert queues. AI-generated code (Copilot, Cursor, Claude Code, autonomous coding agents) introduces a distinct failure profile: **syntactically clean, locally plausible code that violates cross-file security invariants**.

### 1.1 Target AI-Code Vulnerability Taxonomy

| Class | AI Failure Signature | Why Legacy SAST Misses It | Aegis Detection Strategy |
| :--- | :--- | :--- | :--- |
| **BOLA / IDOR (Business Logic)** | Endpoint fetches resource by ID (`invoice_id`) without verifying `resource.owner_id == requester.id` | Valid SQL/ORM syntax; no tainted sink | AST symbol/parameter extraction + LLM authorization-invariant reasoning + PoC verification |
| **Workflow & State Bypass** | Missing state transition checks (e.g., refunding an unpaid order, skipping MFA flag) | Requires domain state-machine understanding | Cross-file call-graph slice + Red Agent adversarial path synthesis |
| **Parameterized-Query Drift (SQLi)** | AI interpolates f-strings inside dynamic `WHERE`/`ORDER BY` clauses | Sometimes caught, often missed across helper wrappers | Tree-sitter/AST sink taint + Red Agent payload exploit confirmation |
| **Unsafe Deserialization / Exec** | `pickle.loads`, `yaml.load`, `eval`, `subprocess(..., shell=True)` copied from legacy training examples | Caught as warning, zero exploit proof or safe rewrite | AST sink detection + Blue Agent structural refactor (e.g., `json.loads` / `yaml.safe_load`) |
| **Hardcoded Secrets & Weak Crypto** | Placeholder AWS keys (`AKIA...`), JWT secrets, unsalted `md5`/`sha1` password hashes | Alert-only; devs ignore or silence rule | Deterministic entropy/AST pre-filter + env-var/PBKDF2 auto-patch |
| **Slopsquatting / Insecure Deps** | Hallucinated package names or outdated vulnerable packages imported by LLMs | Traditional SCA only checks known CVEs in lockfiles | Registry existence + age/maintainer heuristic + import audit |

### 1.2 Core Engineering Invariant: Zero Blind Auto-Deploys

Enterprises will not permit an autonomous agent to push unverified code straight to `main`.
The product loop terminates in a **Verified Self-Healing Pull Request**:

1. **Prove Vulnerability** (baseline exploit probe succeeds or deterministic critical sink confirmed).
2. **Synthesize Minimal Patch** (strict blast-radius cap; preserve public signatures).
3. **Prove Fix & Zero Regression** (isolated sandbox verifies syntax, static delta, exploit neutralization, and existing test suite).
4. **Emit PR Artifact** (unified `git diff`, structured JSON/SARIF report, regression test case).

---

## 2. Multi-Agent Swarm Architecture (The Core)

### 2.1 Execution Topology (LangGraph Cyclic State Machine)

```mermaid
flowchart TD
    A["PR Trigger / Commit Diff<br/>(GitHub Webhook or Local CLI)"] --> B["Deterministic Pre-Analyzer<br/>(Tree-sitter AST + Semgrep + Secret/Dep Scan)"]
    B --> C["Context Slicer & Token Budgeter<br/>(PR Diff + 2-Hop Call Graph + Auth Middleware)"]
    C --> D["Red Agent (Attacker / ARTEX-Style)<br/>Finds Logic Flaws, Vulns & Synthesizes PoC"]
    D --> E{"Findings > 0?"}
    E -- No --> Z1["CI PASS: Clean PR"]
    E -- Yes --> F["Baseline Exploit Check (Optional Phase 2)<br/>Confirm PoC Fails Unpatched Code"]
    F --> G["Blue Agent (Self-Healing Patcher)<br/>Generates Minimal Secure Patch + Git Diff"]
    G --> H["Judge / Sandbox Agent (Verifier)<br/>gVisor Docker: AST + Compile + Exploit Re-Run + Tests"]
    H --> I{"Verification Passed?"}
    I -- Yes --> Z2["Emit Verified Patch PR + SARIF + Regression Test"]
    I -- No --> J{"retry_count < max_retries (3)?"}
    J -- Yes --> K["Inject Verification Failure Trace<br/>into Blue Agent Feedback State"]
    K --> G
    J -- No --> Z3["Escalate: Open Advisory Issue + Block PR Gate"]
```

### 2.2 Agent Specifications & Strict Contracts

#### A. Red Agent (Attacker — ARTEX Paradigm)
- **Inputs:** Target source code (or PR diff hunk + 2-hop dependency context), `ASTSignal[]` from deterministic pre-analysis, repo security invariants (`SECURITY_INVARIANTS.md` if present).
- **Responsibilities:**
  1. Perform adversarial code review across business logic, auth boundaries, data sinks, cryptography, and dependencies.
  2. Suppress low-signal style nitpicks; prioritize exploitable findings (`CRITICAL`, `HIGH`, `MEDIUM`).
  3. Generate concrete `attack_vector` and executable `poc_payload` specifications for every finding.
- **Output Contract (`RedAuditReport` JSON):**
  - Strictly validated JSON array of `Vulnerability` objects containing `id`, `title`, `category`, `severity`, `cwe`, `file_path`, `line_start`, `line_end`, `symbol`, `ai_smell_signature`, `description`, `attack_vector`, `poc_payload`, `remediation_guidance`, `confidence`.

#### B. Blue Agent (Self-Healing Defender)
- **Inputs:** Original source code, validated `RedAuditReport`, optional `previous_verification_errors[]` (when retrying after Judge rejection).
- **Responsibilities:**
  1. Remediate every targeted vulnerability without altering public function signatures or breaking legitimate call paths.
  2. Avoid introducing new unapproved third-party dependencies unless explicitly permitted by repo policy.
  3. Produce minimal, idiomatic code changes verified against a blast-radius threshold.
- **Output Contract (`BluePatchResult`):**
  - `patched_code`, Git-compliant `unified_diff`, `addressed_vuln_ids`, `patch_rationale`, `lines_added`, `lines_removed`.

#### C. Judge / Sandbox Agent (The Verifier)
- **Inputs:** Original code, patched code, `RedAuditReport`, repo test commands / security probes.
- **4-Stage Verification Gate:**
  1. **Syntax & Bytecode Gate:** `ast.parse()` + `py_compile` (Python), `tsc --noEmit` (TS), `go vet` (Go).
  2. **Static Security Delta Gate:** Re-run AST/Semgrep analyzers on patched code; verify targeted sinks are eliminated and **0 new critical sinks** were introduced.
  3. **Exploit Neutralization Gate (PoC Re-Run):** Execute Red Agent's exploit probe in isolated sandbox; exploit **must be blocked** (e.g., SQLi returns 0 unauthorized rows, IDOR raises `PermissionError`, untrusted pickle rejected).
  4. **Functional Regression Gate:** Execute legitimate smoke tests / project `pytest` suite; **0 regressions** allowed.
- **Output Contract (`VerificationReport`):**
  - Structured pass/fail per gate, stdout/stderr diagnostics (sanitized), duration telemetry, and actionable error trace fed back to Blue Agent on retry.

---

## 3. Tech Stack & Infrastructure Decisions

### 3.1 Orchestration: LangGraph vs. AutoGen

| Criterion | LangGraph (Selected) | AutoGen |
| :--- | :--- | :--- |
| **Control Flow** | Explicit directed cyclic graph (`StateGraph`) with deterministic edges | Conversational agent-to-agent chat loops |
| **Production Predictability** | Bounded retry loops (`retry_count < 3`), typed state transitions, easy CI timeouts | Prone to infinite debate loops and non-deterministic tool routing |
| **Auditability & Replay** | Built-in checkpoint persistence (Postgres/SQLite) for enterprise compliance replay | Harder to replay single failed verification nodes |
| **CI/CD Fit** | Native fit for PR webhook state machines | Better suited for open-ended interactive research |

*Phase 1 uses a pure-Python deterministic state loop (`main.py` -> `RedAgent` -> `BlueAgent` -> `JudgeVerifier`) with identical typed state schemas (`core/schemas.py`), making Phase 2 migration to LangGraph `StateGraph` a thin wrapper with zero agent rewrites.*

### 3.2 Code Analysis Pipeline (Deterministic + Semantic)

1. **Tree-sitter (Phase 2 multi-language) / Python `ast` (Phase 1):**
   - Sub-50ms AST parsing for Python, TypeScript, Go, Java.
   - Extracts function definitions, auth decorators/middleware, call edges, string interpolation in SQL sinks, secret literals, and deserialization primitives.
   - Builds a **2-hop Call-Graph Context Slice** around PR-modified functions so the LLM sees the caller's auth middleware and callee's DB query without stuffing the entire monorepo into the prompt.
2. **Semgrep (Phase 2 Static Taint Seeds):**
   - Runs custom AI-code rulesets in <2s per PR to supply deterministic taint paths (`source -> sanitizer? -> sink`) into the Red Agent's context window.

### 3.3 Tiered LLM Routing & Token Economics

Stuffing millions of lines of code into a frontier model on every commit is economically unviable and degrades recall ("lost in the middle"). Aegis uses a **3-Tier Funnel**:

| Tier | Engine | Responsibility | Cost / Latency Profile |
| :--- | :--- | :--- | :--- |
| **Tier 0 (Deterministic)** | Python `ast` / Tree-sitter / Semgrep / Entropy scan | Parse AST, extract diff symbols, flag obvious sinks & secrets, check dependency registry | **$0** / `< 200ms` |
| **Tier 1 (Local Fast Triage)** | Local **Ollama** (`qwen2.5-coder:14b` or `llama3.1:8b`) | Classify PR risk level, filter non-security boilerplate diffs, pre-rank suspicious files | **~$0** (self-hosted GPU) / `1–3s` |
| **Tier 2 (Frontier Reasoning)** | **Claude 3.7/4 Sonnet** or **GPT-4o** | Cross-file business-logic attack synthesis (Red), PoC construction, surgical minimal patch generation (Blue), failure diagnosis | **~$0.08–$0.35 / PR** (15k–45k tokens targeted slice) |

**Token Budget Guardrails:**
- Max context slice per target file: `32k` input tokens (diff hunk + symbol definitions + 2-hop callers/callees + AST signals).
- Hard retry ceiling: `max_retries = 3` per file.
- Prompt caching on static system prompts + enterprise security policy headers (cuts repeat PR token cost by 60–80%).

### 3.4 Zero-Trust Sandbox Execution (Docker API + gVisor)

Untrusted code and Red Agent PoC payloads must never execute directly on the host runner.

- **Phase 1 (Local CLI MVP):** Ephemeral `tempfile.TemporaryDirectory()` + isolated `python -I` subprocess with stripped environment variables (`PATH`/`SYSTEMROOT` minimal) and strict wall-clock timeout (`10s`).
- **Phase 2 (Production Sandbox):** Docker Engine API with **gVisor (`--runtime=runsc`)** user-space kernel isolation:

```bash
docker run --rm \
  --runtime=runsc \
  --network=none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --pids-limit=64 \
  --memory=512m \
  --cpus=1.0 \
  --user 65534:65534 \
  -v /ephemeral/workspace:/workspace:ro \
  aegis-sandbox-py311:latest \
  python -I /runner/verify_entry.py
```

**Security Boundaries:**
- No outbound egress (`--network=none`) prevents SSRF, DNS exfiltration, or reverse shells during PoC execution.
- Read-only rootfs + unprivileged `nobody` UID (`65534`) prevents container filesystem tampering.
- Ephemeral container destroyed immediately (`--rm`) after capturing bounded stdout/stderr (max 64KB).

---

## 4. Phased Build Plan (0 to Enterprise MVP)

### Phase 1 (Weeks 1–2): Local CLI MVP & Core Swarm Engine — *[Implemented Now]*
- **Goal:** Working local Python CLI simulating a PR hook end-to-end with zero external infrastructure friction.
- **Capabilities:**
  - Accepts a single Python file, directory, or `--git-diff <base_ref>` changed file list.
  - Deterministic Python `ast` pre-analyzer feeding structured signals into `RedAgent`.
  - `RedAgent` outputs strict JSON vulnerability report (`Vulnerability[]` with CWE, severity, AI smell signature, attack vector, PoC).
  - `BlueAgent` generates patched source + clean Git-formatted unified diff (`difflib`) with blast-radius metrics.
  - `JudgeVerifier` executes `ast.parse`, `py_compile`, static security delta check, and isolated subprocess dynamic exploit + regression checks.
  - Closed-loop retry (`BlueAgent` <-> `JudgeVerifier`) on verification failure.
  - Pluggable `LLMRouter` supporting `mock` (offline deterministic engine), `ollama`, `openai`, and `anthropic`.
  - CI-ready exit codes (`0` clean/verified, `1` unpatched/failed gate, `2` usage/error) + JSON report & `.patch` artifact export.

### Phase 2 (Weeks 3–4): Automated gVisor Sandbox, LangGraph & GitHub Actions CI/CD — *[Implemented]*
- **Goal:** Production-grade automated PR interceptor running on every GitHub Pull Request.
- **Delivered:**
  - `core/swarm_graph.py`: LangGraph-compatible cyclic `SwarmOrchestrator` (`context_slice -> red_audit -> blue_patch <-> judge_verify -> finalize`) with SQLite checkpoint persistence (`core/checkpoint_store.py`).
  - `sandbox/docker_runner.py`, `sandbox/Dockerfile.sandbox`, `sandbox/docker-compose.gvisor.yml`: Hardened Docker + gVisor (`runsc`) container runner & non-root UID `65534` image.
  - `core/context_slicer.py`, `core/static_bridges.py`, `.semgrep/ai-code-rules.yml`: Cross-file 2-hop AST context slicer + optional Semgrep & Tree-sitter bridges.
  - `core/policy.py` & `aegis.policy.json`: Enterprise merge-gate enforcement, blast-radius cap, and token cost estimator.
  - `core/sarif.py`, `core/github_pr_bot.py`, `ci/workflows/ai-code-auditor.yml`: OASIS SARIF 2.1.0 Code Scanning exporter and GitHub PR review comment bot (copy `ci/workflows/*.yml` into `.github/workflows/` to enable live GitHub Actions).

### Phase 3 (Month 2): Enterprise Control Plane & CISO Dashboard — *[Implemented]*
- **Goal:** Multi-repo enterprise visibility, governance, and live Red-vs-Blue immune-system telemetry.
- **Delivered:**
  - **Control Plane API (`server.py`):** Thread-safe HTTP REST API backed by SQLite `CheckpointStore` supporting live interactive swarm execution (`POST /api/audit`), KPI telemetry (`GET /api/overview`), run history (`GET /api/runs`), and live policy persistence (`GET/PUT /api/policy`).
  - **Next.js 15 CISO Command Center (`/ui`):** Dark-ops TypeScript + Tailwind CSS dashboard featuring Command Overview KPIs, Live Red-Blue Arena (code editor, state-graph trace, colorized unified git diff viewer, 4-gate Judge proofs, SARIF & PR Bot previews), Policy & CI Gate Studio, and Swarm Architecture view.

---

## 5. Repository & File Structure (`d:\RED TEAM`)

```text
d:\RED TEAM\
├── main.py                              # PR-hook CLI entrypoint (exit 0/1/2 CI gate)
├── agents.py                            # RedAgent, BlueAgent, LLMRouter (mock/ollama/openai/anthropic), prompts
├── verifier.py                          # JudgeVerifier orchestrating 4-gate sandbox verification
├── server.py                            # Phase 3 Control Plane REST API + live swarm runner
├── test_vulnerable_code.py              # Intentionally vulnerable AI-style billing/auth service fixture
├── aegis.policy.json                    # Enterprise merge-gate, blast-radius & LLM routing policy
├── pyproject.toml                       # Package definition, CLI entry point, optional Phase 2 deps
├── requirements.txt                     # Zero-dep core + optional Phase 2 libraries
├── core/
│   ├── __init__.py
│   ├── schemas.py                       # Strictly typed dataclasses & JSON contracts
│   ├── ast_analyzer.py                  # Deterministic Tier-0 Python AST security analyzer
│   ├── context_slicer.py                # 2-hop cross-file AST symbol context slicer
│   ├── diff_engine.py                   # Git-style unified diff generator, ANSI colorizer, blast-radius guard
│   ├── pr_trigger.py                    # Local file/dir collector + `git diff` PR file resolver
│   ├── swarm_graph.py                   # LangGraph-compatible cyclic state machine
│   ├── checkpoint_store.py              # SQLite durable audit ledger & overview metrics
│   ├── policy.py                        # Policy loader/saver & token cost estimator
│   ├── sarif.py                         # OASIS SARIF 2.1.0 Code Scanning exporter
│   ├── github_pr_bot.py                 # GitHub PR Markdown comment & inline review bot
│   └── static_bridges.py                # Optional Semgrep & Tree-sitter bridges
├── sandbox/
│   ├── __init__.py
│   ├── base.py                          # SandboxBackend abstract contract
│   ├── local_runner.py                  # Isolated temp-dir subprocess 4-gate verifier
│   ├── docker_runner.py                 # Hardened Docker API + gVisor (`runsc`) runner
│   ├── Dockerfile.sandbox               # Non-root UID 65534 minimal sandbox image
│   └── docker-compose.gvisor.yml        # Self-hosted enterprise gVisor runner stack
├── ui/                                  # Phase 3 Next.js 15 Enterprise CISO Command Center
├── .semgrep/
│   └── ai-code-rules.yml                # Custom Semgrep ruleset targeting AI-generated flaws
├── ci/workflows/
│   ├── ai-code-auditor.yml              # Automated PR Auditor + SARIF + PR Bot workflow template
│   └── ci.yml                           # Python test suite + Next.js production build CI template
├── docs/
│   └── ARCHITECTURE_BLUEPRINT.md        # This document
└── tests/
    └── test_pipeline.py                 # End-to-end Phase 1/2/3 automated verification tests
```

> **Phase 2 Scaling Note:** In Phase 1, `agents.py` and `verifier.py` live directly at the repository root for immediate readability and frictionless execution (`python main.py test_vulnerable_code.py`). In Phase 2, when LangGraph nodes expand across multiple specialized attack sub-agents (AuthZ Red Agent, Injection Red Agent, Dependency Red Agent), `agents.py` becomes a backward-compatible facade re-exporting modular sub-agents from `core/swarm/`.
