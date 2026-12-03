# Phase 3: Aegis Red-Blue CISO Command Center (`/ui`)

Next.js 15 + TypeScript + Tailwind CSS enterprise dashboard connected to the Python Control Plane API (`../server.py`).

## Run Locally

Terminal 1 — start the Python Control Plane API (port `8000`):
```powershell
cd "d:\RED TEAM"
python server.py
```

Terminal 2 — start the Next.js CISO Command Center (port `3000`):
```powershell
cd "d:\RED TEAM\ui"
npm install
npm run dev
```

Open `http://localhost:3000`.

### Features
- **Command Overview**: Live KPI telemetry from SQLite audit ledger (`data/aegis_ledger.db`), severity & AI-code vulnerability breakdowns, and clickable PR run history.
- **Live Red-Blue Arena**: Execute the real Red -> Blue -> Judge swarm on custom or preset Python PRs, inspect state-graph traces, colorized Git unified diffs, 4-gate Judge proofs, GitHub PR Bot Markdown, and SARIF 2.1.0 output.
- **Policy & CI Gate Studio**: Edit and persist `aegis.policy.json` merge-gate thresholds and inspect the GitHub Actions workflow.
- **Swarm Architecture**: 3-tier token funnel and Docker + gVisor (`runsc`) zero-trust sandbox spec.
