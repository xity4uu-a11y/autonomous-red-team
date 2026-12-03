# Aegis Red-Blue: Autonomous Red Team & Self-Healing AI-Code Auditor

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Try%20Interactive%20Swarm-0EA5E9?style=for-the-badge&logo=githubpages&logoColor=white)](https://xity4uu-a11y.github.io/autonomous-red-team/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![Next.js 15](https://img.shields.io/badge/Dashboard-Next.js%2015-000000.svg?style=for-the-badge&logo=nextdotjs&logoColor=white)](ui/README.md)

> **Try it live in your browser before installing:** **[https://xity4uu-a11y.github.io/autonomous-red-team/](https://xity4uu-a11y.github.io/autonomous-red-team/)**
> Open **Live Red-Blue Arena** to run the Red Agent auditor, inspect colorized self-healing Git diffs, verify 4-gate Judge proofs, and export `.patch` / SARIF 2.1.0 reports directly on presets or your own Python code.

**The Enterprise Immune System for AI-Generated Code.**
Aegis Red-Blue intercepts Pull Requests before merge, hunts subtle business-logic flaws and AI-generated vulnerabilities (**BOLA/IDOR**, **SQLi**, **unsafe deserialization**, **hardcoded credentials**, **weak cryptography**, **command injection**), generates minimal self-healing patches, and **proves both exploit neutralization and zero regressions** in an isolated sandbox before emitting a verified PR patch + SARIF 2.1.0 report.

---

## Why Aegis Red-Blue?

Traditional SAST tools flood engineering teams with regex warnings and miss business-logic flaws written by coding assistants (Copilot, Cursor, autonomous coding agents). Aegis flips the model:

1. **AI-Code Blind-Spot Focus:** Combines deterministic AST/Semgrep signal extraction with adversarial Red-Team reasoning to catch cross-tenant IDOR/BOLA, parameterized-query drift, unsafe `pickle.loads`/`yaml.load`, shell injection, and weak crypto.
2. **Proof-of-Exploit Verification (Zero Alert Fatigue):** Every Blue Agent patch passes a 4-gate **Judge/Sandbox Verifier** (`ast.parse` -> isolated `py_compile` -> static security delta -> dynamic exploit-neutralization & legitimate regression harness) with bounded automatic self-correction retries.
3. **Never Blind Auto-Deploy:** Outputs verified `git diff` patches, GitHub PR review comments, and OASIS SARIF 2.1.0 Code Scanning alerts — ready for one-click merge.
4. **3-Tier Token Funnel:** Deterministic Tier-0 AST + 2-hop cross-file `ContextSlicer` + Tier-1 local Ollama triage + Tier-2 frontier reasoning (Claude / GPT-4o) keeps PR costs predictable without stuffing monorepos into raw LLM prompts.

---

## Architecture Overview

```mermaid
flowchart LR
    PR["PR Trigger<br/>(CLI / git diff / GitHub Actions)"] --> T0["Tier-0 Pre-Analyzer<br/>(AST + ContextSlicer + Semgrep)"]
    T0 --> RED["Red Agent (Auditor)<br/>Finds Vulns + PoCs"]
    RED --> BLUE["Blue Agent (Patcher)<br/>Minimal Secure Patch + Git Diff"]
    BLUE --> JUDGE["Judge / Sandbox Verifier<br/>(Local Isolated / Docker+gVisor runsc)"]
    JUDGE -- "Fail (retry < max)" --> BLUE
    JUDGE -- "4-Gate PASS" --> OUT["Verified .patch + SARIF 2.1.0<br/>+ GitHub PR Bot + SQLite Ledger"]
    OUT --> UI["Next.js CISO Command Center<br/>(Live Arena + KPIs + Policy Studio)"]
```

Full technical specification, token economics, and LangGraph / gVisor design: **[docs/ARCHITECTURE_BLUEPRINT.md](docs/ARCHITECTURE_BLUEPRINT.md)**.

---

## What's Included (Phases 1, 2 & 3)

| Phase | Capabilities | Key Files |
| :--- | :--- | :--- |
| **Phase 1: Local PR-Hook CLI** | Zero-dependency Python 3.11+ CLI, Tier-0 AST analyzer, Red/Blue agents, unified Git diff, 4-gate isolated local sandbox verifier, vulnerable test fixture | `main.py`, `agents.py`, `verifier.py`, `test_vulnerable_code.py`, `core/ast_analyzer.py`, `core/diff_engine.py` |
| **Phase 2: Swarm, Sandbox & CI/CD** | LangGraph-compatible cyclic `SwarmOrchestrator`, 2-hop `ContextSlicer`, SQLite `CheckpointStore`, policy engine (`aegis.policy.json`), Semgrep custom ruleset, hardened Docker+gVisor (`runsc`) runner & Dockerfile, SARIF 2.1.0 exporter, GitHub PR Bot & Workflows | `core/swarm_graph.py`, `core/checkpoint_store.py`, `core/sarif.py`, `core/github_pr_bot.py`, `sandbox/docker_runner.py`, `sandbox/Dockerfile.sandbox`, `.semgrep/ai-code-rules.yml`, `ci/workflows/ai-code-auditor.yml` |
| **Phase 3: Enterprise CISO Dashboard** | Thread-safe Python Control Plane REST API + Next.js 15 / TypeScript / Tailwind dark-ops CISO Command Center with Live Red-Blue Arena, diff viewer, SQLite run history, and Policy Studio | `server.py`, `ui/src/components/SwarmDashboard.tsx`, `ui/src/components/DiffViewer.tsx` |

---

## Quickstart

### 1. Run the Phase 1/2 PR-Hook CLI (Zero Install Needed)

```bash
# Confirm live exploits succeed on the intentionally vulnerable AI-style service
python test_vulnerable_code.py

# Run the full Red -> Blue -> Judge self-healing PR loop (offline deterministic mock mode)
python main.py test_vulnerable_code.py

# Export CI artifacts: JSON report, unified .patch, SARIF 2.1.0, and GitHub PR Markdown
python main.py test_vulnerable_code.py \
  --save-patch aegis-self-heal.patch \
  --output-json audit-report.json \
  --output-sarif aegis.sarif \
  --output-pr-comment pr-comment.md \
  --record-ledger

# Audit a real Git PR diff or directory
python main.py --git-diff origin/main
python main.py ./core

# Switch to local Ollama or frontier LLMs (no code changes)
python main.py test_vulnerable_code.py --provider ollama --model qwen2.5-coder:14b
python main.py test_vulnerable_code.py --provider openai --model gpt-4o
python main.py test_vulnerable_code.py --provider anthropic --model claude-sonnet-4-20250514
```

### 2. Launch the Phase 3 Control Plane & Next.js CISO Dashboard

**Terminal 1 — Python Control Plane API (`http://127.0.0.1:8000`):**
```bash
python server.py
```

**Terminal 2 — Next.js CISO Command Center (`http://localhost:3000`):**
```bash
cd ui
npm install
npm run dev
```

### 3. Docker + gVisor (`runsc`) Sandbox Runner (Linux / CI Hosts)

```bash
docker compose -f sandbox/docker-compose.gvisor.yml build
python main.py test_vulnerable_code.py --sandbox docker
```

### 4. Run Automated Tests

```bash
python -m unittest discover -s tests -v
```

---

## Repository Layout

```text
autonomous-red-team/
├── main.py                              # PR-hook CLI entrypoint (exit 0/1/2 CI gate)
├── agents.py                            # RedAgent, BlueAgent, LLMRouter (mock/ollama/openai/anthropic)
├── verifier.py                          # JudgeVerifier orchestrator
├── server.py                            # Phase 3 Control Plane REST API
├── test_vulnerable_code.py              # Intentionally vulnerable fixture (5 vulnerability classes)
├── aegis.policy.json                    # Merge-gate & LLM routing policy
├── core/
│   ├── schemas.py                       # Typed contracts across all agents & APIs
│   ├── ast_analyzer.py                  # Tier-0 Python AST security analyzer
│   ├── context_slicer.py                # 2-hop cross-file symbol context slicer
│   ├── diff_engine.py                   # Git unified diff & blast-radius calculator
│   ├── pr_trigger.py                    # File / directory / `git diff` target resolver
│   ├── swarm_graph.py                   # LangGraph-compatible cyclic state machine
│   ├── checkpoint_store.py              # SQLite durable audit ledger
│   ├── policy.py                        # Policy loader & token cost estimator
│   ├── sarif.py                         # OASIS SARIF 2.1.0 exporter
│   ├── github_pr_bot.py                 # GitHub PR comment & inline review bot
│   └── static_bridges.py                # Optional Semgrep & Tree-sitter bridges
├── sandbox/
│   ├── base.py                          # SandboxBackend abstract contract
│   ├── local_runner.py                  # Isolated temp-dir subprocess 4-gate verifier
│   ├── docker_runner.py                 # Hardened Docker + gVisor (`runsc`) runner
│   ├── Dockerfile.sandbox               # Non-root UID 65534 sandbox base image
│   └── docker-compose.gvisor.yml        # Self-hosted enterprise runner compose stack
├── ui/                                  # Phase 3 Next.js 15 CISO Command Center
├── .semgrep/ai-code-rules.yml           # Custom Semgrep ruleset for AI-generated flaws
├── ci/workflows/
│   ├── ai-code-auditor.yml              # PR Auditor + SARIF + PR Bot workflow template (copy to .github/workflows/)
│   └── ci.yml                           # Automated Python test + Next.js build CI template
├── docs/ARCHITECTURE_BLUEPRINT.md       # System Architecture & Phased Build Plan
└── tests/test_pipeline.py               # Full Phase 1/2/3 automated test suite
```

## License

MIT License — see [LICENSE](LICENSE).
