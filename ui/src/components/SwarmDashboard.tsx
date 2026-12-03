"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FileCode2,
  GitPullRequest,
  Layers,
  Play,
  RefreshCw,
  Save,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from "lucide-react";

import { aegisApi } from "@/lib/api";
import { runBrowserSwarmAudit } from "@/lib/browserSwarmEngine";
import {
  FALLBACK_AUDIT,
  FALLBACK_HEALTH,
  FALLBACK_OVERVIEW,
  FALLBACK_POLICY,
  FALLBACK_RUNS,
  FALLBACK_SAMPLES,
} from "@/lib/fallbackData";
import type {
  AegisPolicy,
  AuditResponse,
  CodeSample,
  FileAuditRecord,
  HealthStatus,
  OverviewMetrics,
  RunDetailRecord,
  RunListItem,
  TraceNode,
} from "@/lib/types";
import { DiffViewer } from "./DiffViewer";

type TabId = "overview" | "arena" | "policy" | "architecture";
type ArenaSubView = "diff" | "red_json" | "pr_bot" | "sarif";

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  HIGH: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  MEDIUM: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  LOW: "border-slate-500/40 bg-slate-500/15 text-slate-300",
};

const GITHUB_ACTION_SNIPPET = `name: Aegis Red-Blue PR Auditor
on:
  pull_request:
    paths: ["**/*.py"]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  ai-code-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: actions/setup-python@v5
        with: { python-version: "3.11" }
      - name: Run Red -> Blue -> Judge Swarm
        run: |
          python main.py \\
            --git-diff "origin/\${{ github.base_ref }}" \\
            --provider "\${{ vars.AEGIS_PROVIDER || 'mock' }}" \\
            --output-sarif aegis.sarif \\
            --save-patch aegis-self-heal.patch \\
            --post-pr-comment --no-color
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: aegis.sarif }`;

export function SwarmDashboard() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [connected, setConnected] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const [health, setHealth] = useState<HealthStatus>(FALLBACK_HEALTH);
  const [overview, setOverview] = useState<OverviewMetrics>(FALLBACK_OVERVIEW);
  const [runs, setRuns] = useState<RunListItem[]>(FALLBACK_RUNS);
  const [samples, setSamples] = useState<CodeSample[]>(FALLBACK_SAMPLES);
  const [policy, setPolicy] = useState<AegisPolicy>(FALLBACK_POLICY);

  // Selected run detail / arena result + browser-mode history map
  const [activeAudit, setActiveAudit] = useState<AuditResponse>(FALLBACK_AUDIT);
  const [browserRunCache, setBrowserRunCache] = useState<Record<string, AuditResponse>>({
    [FALLBACK_AUDIT.run_id]: FALLBACK_AUDIT,
  });
  const [arenaFilename, setArenaFilename] = useState<string>(FALLBACK_SAMPLES[0].filename);
  const [arenaCode, setArenaCode] = useState<string>(FALLBACK_SAMPLES[0].code);
  const [arenaProvider, setArenaProvider] = useState<string>("mock");
  const [arenaAuditOnly, setArenaAuditOnly] = useState<boolean>(false);
  const [arenaRunning, setArenaRunning] = useState<boolean>(false);
  const [arenaError, setArenaError] = useState<string | null>(null);
  const [arenaSubView, setArenaSubView] = useState<ArenaSubView>("diff");

  // Policy save feedback
  const [policySaving, setPolicySaving] = useState<boolean>(false);
  const [policyMessage, setPolicyMessage] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [h, ov, r, smp, pol] = await Promise.all([
        aegisApi.health(),
        aegisApi.overview(),
        aegisApi.runs(),
        aegisApi.samples(),
        aegisApi.policy(),
      ]);
      setConnected(true);
      setHealth(h);
      setOverview(ov);
      setRuns(r.runs);
      if (smp.samples.length > 0) {
        setSamples(smp.samples);
        setArenaFilename((prev) => prev || smp.samples[0].filename);
        setArenaCode((prev) => prev || smp.samples[0].code);
      }
      setPolicy(pol);

      if (r.runs.length > 0) {
        const latest: RunDetailRecord = await aegisApi.runDetail(r.runs[0].run_id);
        setActiveAudit((prev) => ({
          ...prev,
          run_id: latest.run_id,
          run: latest,
        }));
      }
    } catch {
      setConnected(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSelectRun = async (runId: string) => {
    if (!connected) {
      const cached = browserRunCache[runId];
      if (cached) setActiveAudit(cached);
      setActiveTab("arena");
      return;
    }
    try {
      const detail = await aegisApi.runDetail(runId);
      setActiveAudit((prev) => ({
        ...prev,
        run_id: detail.run_id,
        run: detail,
      }));
      setActiveTab("arena");
    } catch {
      setActiveTab("arena");
    }
  };

  const handleSelectSample = (sample: CodeSample) => {
    setArenaFilename(sample.filename);
    setArenaCode(sample.code);
    setArenaError(null);
  };

  const handleRunArena = async () => {
    setArenaError(null);
    if (!arenaCode.trim()) {
      setArenaError("Provide non-empty Python source code to audit.");
      return;
    }
    setArenaRunning(true);
    try {
      if (!connected) {
        // Execute interactive client-side Red -> Blue -> Judge engine (GitHub Pages / standalone live demo)
        const resp = runBrowserSwarmAudit({
          filename: arenaFilename,
          code: arenaCode,
          provider: arenaProvider,
          auditOnly: arenaAuditOnly,
          policy,
        });
        setActiveAudit(resp);
        setBrowserRunCache((prev) => ({ ...prev, [resp.run_id]: resp }));
        setArenaSubView("diff");

        const fileRec = resp.run.files[0];
        const newRunItem: RunListItem = {
          run_id: resp.run_id,
          created_at: resp.run.created_at,
          trigger_mode: "browser_live_arena",
          branch: `pr/${arenaFilename.replace(/\.py$/, "")}`,
          commit_sha: "web-demo",
          provider: "browser-demo",
          sandbox_backend: resp.run.sandbox_backend,
          files_scanned: 1,
          vulns_found: resp.run.metrics.total_vulnerabilities_found,
          files_verified: resp.run.metrics.files_patched_and_verified,
          files_failed: resp.run.metrics.files_failed_gate,
          exit_code: resp.run.exit_code,
          estimated_cost_usd: 0,
          avg_gate_ms: resp.run.avg_gate_ms,
        };
        setRuns((prev) => [newRunItem, ...prev]);

        setOverview((prev) => {
          const nextSev = { ...prev.severity_breakdown };
          const nextCat = { ...prev.category_breakdown };
          for (const v of fileRec?.red_audit.vulnerabilities || []) {
            nextSev[v.severity] = (nextSev[v.severity] || 0) + 1;
            nextCat[v.category] = (nextCat[v.category] || 0) + 1;
          }
          const nextVerified = prev.verified_patches + resp.run.metrics.files_patched_and_verified;
          const nextFailed = prev.blocked_or_failed_gates + resp.run.metrics.files_failed_gate;
          const denom = nextVerified + nextFailed;
          return {
            ...prev,
            total_runs: prev.total_runs + 1,
            total_vulnerabilities_intercepted:
              prev.total_vulnerabilities_intercepted + resp.run.metrics.total_vulnerabilities_found,
            verified_patches: nextVerified,
            blocked_or_failed_gates: nextFailed,
            self_heal_success_rate_pct: denom > 0 ? Number(((nextVerified / denom) * 100).toFixed(1)) : 100.0,
            severity_breakdown: nextSev,
            category_breakdown: nextCat,
          };
        });
        return;
      }

      const resp = await aegisApi.runAudit({
        filename: arenaFilename,
        code: arenaCode,
        provider: arenaProvider,
        sandbox: "local",
        audit_only: arenaAuditOnly,
      });
      setActiveAudit(resp);
      setArenaSubView("diff");
      const [ov, r] = await Promise.all([aegisApi.overview(), aegisApi.runs()]);
      setOverview(ov);
      setRuns(r.runs);
    } catch (err) {
      setArenaError(err instanceof Error ? err.message : "Swarm execution failed.");
    } finally {
      setArenaRunning(false);
    }
  };

  const handleSavePolicy = async () => {
    setPolicyMessage(null);
    if (!connected) {
      setPolicyMessage(
        "Policy applied to active browser session (run `python server.py` locally to persist to aegis.policy.json)."
      );
      return;
    }
    setPolicySaving(true);
    try {
      const saved = await aegisApi.savePolicy(policy);
      setPolicy(saved);
      setPolicyMessage("Policy persisted to aegis.policy.json and active on next PR run.");
    } catch (err) {
      setPolicyMessage(err instanceof Error ? err.message : "Failed to save policy.");
    } finally {
      setPolicySaving(false);
    }
  };

  const toggleSeverity = (sev: string) => {
    setPolicy((prev) => {
      const exists = prev.block_on_severities.includes(sev);
      return {
        ...prev,
        block_on_severities: exists
          ? prev.block_on_severities.filter((s) => s !== sev)
          : [...prev.block_on_severities, sev],
      };
    });
  };

  const primaryFile: FileAuditRecord | undefined = activeAudit.run.files[0];
  const primaryTrace: TraceNode[] = primaryFile
    ? activeAudit.run.graph_traces?.[primaryFile.target_file] || []
    : [];

  const totalCategoryVulns = Math.max(
    1,
    Object.values(overview.category_breakdown).reduce((a, b) => a + b, 0)
  );

  return (
    <div className="min-h-screen flex flex-col">
      {/* Top Executive Navigation Header */}
      <header className="sticky top-0 z-30 border-b border-obsidian-800 bg-obsidian-950/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-rose-500/40 bg-gradient-to-br from-rose-500/20 to-sky-500/20">
              <Shield className="h-5 w-5 text-sky-300" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-bold tracking-wide text-white">
                  AEGIS RED-BLUE
                </h1>
                <span className="rounded border border-obsidian-700 bg-obsidian-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-sky-300">
                  v{health.version}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Autonomous PR AI-Code Auditor &amp; Verified Self-Healing Patcher
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[11px] ${
                connected
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-sky-500/40 bg-sky-500/10 text-sky-300"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  connected ? "bg-emerald-400 animate-pulse" : "bg-sky-400 animate-pulse"
                }`}
              />
              {connected ? "Control Plane Live (:8000)" : "Interactive Browser Demo"}
            </span>

            <button
              type="button"
              onClick={() => void loadAll()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-obsidian-700 bg-obsidian-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-sky-500/50 hover:text-white"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Sync
            </button>

            <button
              type="button"
              onClick={() => setActiveTab("arena")}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-sky-400"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              Launch Swarm Arena
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-5">
          {(
            [
              { id: "overview", label: "Command Overview", icon: Activity },
              { id: "arena", label: "Live Red-Blue Arena", icon: Terminal },
              { id: "policy", label: "Policy & CI Gate", icon: GitPullRequest },
              { id: "architecture", label: "Swarm Architecture", icon: Layers },
            ] as const
          ).map(({ id, label, icon: Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setActiveTab(id)}
                className={`inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-xs font-medium transition whitespace-nowrap ${
                  active
                    ? "border-sky-400 text-white"
                    : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </button>
            );
          })}
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 px-5 py-6">
        {!connected && (
          <div className="mb-5 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-100">
            <span>
              <strong>Interactive Browser Swarm Active:</strong> Open{" "}
              <button
                type="button"
                onClick={() => setActiveTab("arena")}
                className="underline font-semibold text-sky-300 hover:text-white"
              >
                Live Red-Blue Arena
              </button>{" "}
              to test presets or paste your own Python PR code right here. Run{" "}
              <code className="rounded bg-obsidian-950 px-1.5 py-0.5 font-mono text-sky-200">
                python server.py
              </code>{" "}
              locally for Python 3.11 subprocess / Docker gVisor sandboxing.
            </span>
            <a
              href="https://github.com/xity4uu-a11y/autonomous-red-team"
              target="_blank"
              rel="noreferrer"
              className="font-mono text-[11px] text-sky-300 underline hover:text-white"
            >
              GitHub Repo -&gt;
            </a>
          </div>
        )}

        {/* TAB 1: COMMAND OVERVIEW */}
        {activeTab === "overview" && (
          <div className="space-y-6">
            {/* KPI Strip */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
              <KpiCard
                label="PRs Audited"
                value={String(overview.total_runs)}
                sub="SQLite Checkpoint Ledger"
                accent="text-white"
              />
              <KpiCard
                label="AI Vulns Intercepted"
                value={String(overview.total_vulnerabilities_intercepted)}
                sub={`${overview.severity_breakdown.CRITICAL || 0} Critical / ${overview.severity_breakdown.HIGH || 0} High`}
                accent="text-rose-400"
              />
              <KpiCard
                label="Self-Heal Verified Rate"
                value={`${overview.self_heal_success_rate_pct.toFixed(1)}%`}
                sub={`${overview.verified_patches} verified patch PRs`}
                accent="text-emerald-400"
              />
              <KpiCard
                label="Avg Sandbox Gate"
                value={`${overview.avg_sandbox_gate_ms.toFixed(0)}ms`}
                sub="4-Gate Judge Verification"
                accent="text-sky-400"
              />
              <KpiCard
                label="Total Token Spend"
                value={`$${overview.total_estimated_cost_usd.toFixed(4)}`}
                sub="3-Tier Funnel Routing"
                accent="text-slate-100"
              />
            </div>

            {/* Severity + AI-Code Vulnerability Breakdown */}
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
              <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/80 p-5 lg:col-span-5">
                <div className="mb-4 flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-white">Severity Distribution</h2>
                  <span className="font-mono text-[11px] text-slate-400">Red Agent Findings</span>
                </div>
                <div className="space-y-3">
                  {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((sev) => {
                    const count = overview.severity_breakdown[sev] || 0;
                    const pct = Math.min(
                      100,
                      (count / Math.max(1, overview.total_vulnerabilities_intercepted)) * 100
                    );
                    const barColor =
                      sev === "CRITICAL"
                        ? "bg-rose-500"
                        : sev === "HIGH"
                        ? "bg-amber-400"
                        : sev === "MEDIUM"
                        ? "bg-sky-400"
                        : "bg-slate-400";
                    return (
                      <div key={sev} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-mono font-medium text-slate-300">{sev}</span>
                          <span className="font-mono text-slate-400">{count}</span>
                        </div>
                        <div className="h-2 w-full overflow-hidden rounded-full bg-obsidian-950">
                          <div
                            className={`h-full rounded-full ${barColor}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>

              <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/80 p-5 lg:col-span-7">
                <div className="mb-4 flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-white">
                    AI-Generated Vulnerability Taxonomy
                  </h2>
                  <span className="font-mono text-[11px] text-slate-400">
                    Intercepted Before Merge
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {Object.entries(overview.category_breakdown).length === 0 ? (
                    <p className="text-xs text-slate-400">No findings recorded yet.</p>
                  ) : (
                    Object.entries(overview.category_breakdown)
                      .sort((a, b) => b[1] - a[1])
                      .map(([cat, count]) => (
                        <div
                          key={cat}
                          className="rounded-lg border border-obsidian-800 bg-obsidian-950/70 p-3"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate font-mono text-[11px] font-semibold text-slate-200">
                              {cat}
                            </span>
                            <span className="font-mono text-xs font-bold text-rose-400">
                              {count}
                            </span>
                          </div>
                          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-obsidian-800">
                            <div
                              className="h-full rounded-full bg-gradient-to-r from-rose-500 to-sky-400"
                              style={{
                                width: `${Math.round((count / totalCategoryVulns) * 100)}%`,
                              }}
                            />
                          </div>
                        </div>
                      ))
                  )}
                </div>
              </section>
            </div>

            {/* Persisted PR Swarm Audit Ledger */}
            <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/80 overflow-hidden">
              <div className="flex items-center justify-between border-b border-obsidian-800 px-5 py-3.5">
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    PR Swarm Audit Ledger (Live History)
                  </h2>
                  <p className="text-xs text-slate-400">
                    Click any audit run to inspect Red Agent findings, Blue unified diff, and Judge sandbox proofs.
                  </p>
                </div>
                <span className="font-mono text-[11px] text-slate-400">
                  {runs.length} recorded run(s)
                </span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-obsidian-800 bg-obsidian-950/60 font-mono text-[11px] uppercase text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5">Run ID</th>
                      <th className="px-4 py-2.5">Branch / Trigger</th>
                      <th className="px-4 py-2.5">Provider</th>
                      <th className="px-4 py-2.5">Vulns</th>
                      <th className="px-4 py-2.5">Sandbox</th>
                      <th className="px-4 py-2.5">Verdict</th>
                      <th className="px-4 py-2.5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-obsidian-800/80">
                    {runs.map((run) => {
                      const pass = run.exit_code === 0;
                      return (
                        <tr
                          key={run.run_id}
                          onClick={() => void handleSelectRun(run.run_id)}
                          className="cursor-pointer transition hover:bg-obsidian-850/70"
                        >
                          <td className="px-4 py-3 font-mono text-sky-300">{run.run_id}</td>
                          <td className="px-4 py-3">
                            <div className="font-medium text-slate-200">{run.branch}</div>
                            <div className="font-mono text-[11px] text-slate-500">
                              {run.trigger_mode}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-300">{run.provider}</td>
                          <td className="px-4 py-3 font-mono font-semibold text-rose-400">
                            {run.vulns_found}
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-400">
                            {run.avg_gate_ms.toFixed(0)}ms
                          </td>
                          <td className="px-4 py-3">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                                pass
                                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                                  : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                              }`}
                            >
                              {pass ? (
                                <CheckCircle2 className="h-3 w-3" />
                              ) : (
                                <XCircle className="h-3 w-3" />
                              )}
                              {pass ? "VERIFIED PASS" : "GATE BLOCKED"}
                            </span>
                          </td>
                          <td className="px-4 py-3 text-right font-mono text-[11px] text-sky-400">
                            Inspect -&gt;
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {/* TAB 2: LIVE RED-BLUE ARENA */}
        {activeTab === "arena" && (
          <div className="space-y-6">
            {/* Code Input & Controls */}
            <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/85 p-5">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                    <FileCode2 className="h-4 w-4 text-sky-400" />
                    Simulated Pull Request Input
                  </h2>
                  <p className="text-xs text-slate-400">
                    Pick a curated vulnerable service preset or paste Python code to run the live Red -&gt; Blue -&gt; Judge loop.
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  {samples.map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => handleSelectSample(s)}
                      className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                        arenaFilename === s.filename
                          ? "border-sky-500/60 bg-sky-500/15 text-sky-200"
                          : "border-obsidian-700 bg-obsidian-950 text-slate-300 hover:border-slate-500"
                      }`}
                    >
                      {s.name}
                    </button>
                  ))}
                </div>
              </div>

              <div className="mb-3 grid grid-cols-1 gap-3 md:grid-cols-4">
                <div className="md:col-span-2">
                  <label className="mb-1 block font-mono text-[11px] text-slate-400">
                    Target File Path
                  </label>
                  <input
                    type="text"
                    value={arenaFilename}
                    onChange={(e) => setArenaFilename(e.target.value)}
                    className="w-full rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-mono text-[11px] text-slate-400">
                    LLM Provider
                  </label>
                  <select
                    value={arenaProvider}
                    onChange={(e) => setArenaProvider(e.target.value)}
                    className="w-full rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                  >
                    <option value="mock">mock (Deterministic AST+Patch)</option>
                    <option value="ollama">ollama (Local qwen2.5-coder)</option>
                    <option value="openai">openai (GPT-4o)</option>
                    <option value="anthropic">anthropic (Claude Sonnet)</option>
                  </select>
                </div>
                <div className="flex items-end justify-between gap-2">
                  <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer pb-2">
                    <input
                      type="checkbox"
                      checked={arenaAuditOnly}
                      onChange={(e) => setArenaAuditOnly(e.target.checked)}
                      className="rounded border-obsidian-700 bg-obsidian-950"
                    />
                    Audit-only
                  </label>
                  <button
                    type="button"
                    onClick={() => void handleRunArena()}
                    disabled={arenaRunning}
                    className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-rose-500 to-sky-500 px-4 py-2 text-xs font-bold text-slate-950 shadow-lg transition hover:brightness-110 disabled:opacity-50"
                  >
                    <Play className="h-3.5 w-3.5 fill-current" />
                    {arenaRunning ? "Swarm Running..." : "Run Swarm"}
                  </button>
                </div>
              </div>

              <textarea
                value={arenaCode}
                onChange={(e) => setArenaCode(e.target.value)}
                rows={11}
                spellCheck={false}
                className="w-full rounded-xl border border-obsidian-700 bg-[#070b13] p-3.5 font-mono text-xs leading-5 text-slate-200 focus:border-sky-500 focus:outline-none"
              />

              {arenaError && (
                <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
                  {arenaError}
                </div>
              )}
            </section>

            {/* Swarm Trace Strip */}
            {primaryTrace.length > 0 && (
              <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/75 p-4">
                <div className="mb-2.5 flex items-center justify-between">
                  <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Swarm State-Graph Execution Trace ({activeAudit.run_id})
                  </span>
                  <span className="font-mono text-[11px] text-sky-300">
                    engine: {primaryTrace[0].engine}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {primaryTrace.map((t, idx) => (
                    <div
                      key={`${t.node}-${idx}`}
                      className="flex items-center gap-2 rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-1.5"
                    >
                      <span className="font-mono text-[11px] font-bold text-sky-300">
                        {t.node}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">
                        {t.duration_ms.toFixed(1)}ms
                      </span>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Results: Red Agent + Judge Verifier + Blue Diff */}
            {primaryFile && (
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                {/* Left Column: Red Findings + Judge Gates */}
                <div className="space-y-5 lg:col-span-5">
                  <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/85 p-4">
                    <div className="mb-3 flex items-center justify-between">
                      <h3 className="flex items-center gap-2 text-sm font-semibold text-rose-300">
                        <ShieldAlert className="h-4 w-4" />
                        Red Agent Findings ({primaryFile.red_audit.vulnerability_count})
                      </h3>
                      <span className="font-mono text-[11px] text-slate-400">
                        {primaryFile.red_audit.ast_signals_count} AST signals
                      </span>
                    </div>
                    <p className="mb-3 text-xs text-slate-400">
                      {primaryFile.red_audit.summary}
                    </p>
                    <div className="space-y-2.5 max-h-[420px] overflow-auto pr-1">
                      {primaryFile.red_audit.vulnerabilities.length === 0 ? (
                        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                          Zero exploitable vulnerabilities detected. Clean PR.
                        </div>
                      ) : (
                        primaryFile.red_audit.vulnerabilities.map((v) => (
                          <div
                            key={v.id}
                            className="rounded-lg border border-obsidian-700 bg-obsidian-950/90 p-3 space-y-1.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-[11px] font-bold text-slate-200">
                                {v.id} &middot; {v.cwe} &middot; L{v.line_start}
                              </span>
                              <span
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                                  SEVERITY_BADGE[v.severity] || SEVERITY_BADGE.HIGH
                                }`}
                              >
                                {v.severity}
                              </span>
                            </div>
                            <div className="text-xs font-semibold text-white">{v.title}</div>
                            <div className="text-[11px] text-slate-400">
                              <strong className="text-slate-300">AI Smell:</strong>{" "}
                              {v.ai_smell_signature}
                            </div>
                            <div className="rounded bg-obsidian-900 px-2 py-1 font-mono text-[10px] text-rose-300">
                              PoC: {v.poc_payload}
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  </section>

                  {/* Judge 4-Gate Sandbox Proof */}
                  {primaryFile.verification && (
                    <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/85 p-4">
                      <div className="mb-3 flex items-center justify-between">
                        <h3 className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                          <ShieldCheck className="h-4 w-4" />
                          Judge / Sandbox 4-Gate Verdict
                        </h3>
                        <span
                          className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                            primaryFile.verification.passed
                              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                              : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                          }`}
                        >
                          {primaryFile.verification.passed ? "ALL GATES PASS" : "GATE FAILED"}
                        </span>
                      </div>

                      <div className="space-y-2">
                        {primaryFile.verification.checks.map((chk) => (
                          <div
                            key={chk.name}
                            className="rounded-lg border border-obsidian-700 bg-obsidian-950/90 p-2.5"
                          >
                            <div className="flex items-center justify-between">
                              <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-slate-100">
                                {chk.passed ? (
                                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                                ) : (
                                  <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
                                )}
                                {chk.name}
                              </span>
                              <span className="font-mono text-[10px] text-slate-400">
                                {chk.duration_ms.toFixed(1)}ms
                              </span>
                            </div>
                            <p className="mt-1 break-words font-mono text-[11px] text-slate-400">
                              {chk.detail}
                            </p>
                          </div>
                        ))}
                      </div>
                    </section>
                  )}
                </div>

                {/* Right Column: Blue Diff / Raw JSON / PR Bot / SARIF */}
                <div className="space-y-3 lg:col-span-7">
                  <div className="flex flex-wrap gap-1.5">
                    {(
                      [
                        { id: "diff", label: "Blue Agent Git Diff" },
                        { id: "red_json", label: "Red Agent JSON" },
                        { id: "pr_bot", label: "GitHub PR Bot Preview" },
                        { id: "sarif", label: "SARIF 2.1.0" },
                      ] as const
                    ).map((tab) => (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setArenaSubView(tab.id)}
                        className={`rounded-lg border px-3 py-1.5 font-mono text-[11px] font-medium transition ${
                          arenaSubView === tab.id
                            ? "border-sky-500/60 bg-sky-500/15 text-sky-200"
                            : "border-obsidian-800 bg-obsidian-900 text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        {tab.label}
                      </button>
                    ))}
                  </div>

                  {arenaSubView === "diff" &&
                    (primaryFile.blue_patch ? (
                      <DiffViewer
                        diff={primaryFile.blue_patch.unified_diff}
                        filename={primaryFile.target_file}
                        linesAdded={primaryFile.blue_patch.diff_stats.lines_added}
                        linesRemoved={primaryFile.blue_patch.diff_stats.lines_removed}
                        blastRadiusPct={primaryFile.blue_patch.diff_stats.blast_radius_pct}
                        rationale={primaryFile.blue_patch.patch_rationale}
                      />
                    ) : (
                      <div className="rounded-xl border border-obsidian-800 bg-obsidian-900/80 p-6 text-xs text-slate-400">
                        No patch generated (file is clean or executed in audit-only mode).
                      </div>
                    ))}

                  {arenaSubView === "red_json" && (
                    <pre className="max-h-[520px] overflow-auto rounded-xl border border-obsidian-700 bg-[#070b13] p-4 font-mono text-xs text-slate-200">
                      {JSON.stringify(primaryFile.red_audit, null, 2)}
                    </pre>
                  )}

                  {arenaSubView === "pr_bot" && (
                    <pre className="max-h-[520px] overflow-auto whitespace-pre-wrap rounded-xl border border-obsidian-700 bg-[#070b13] p-4 font-mono text-xs text-slate-200">
                      {activeAudit.pr_markdown}
                    </pre>
                  )}

                  {arenaSubView === "sarif" && (
                    <pre className="max-h-[520px] overflow-auto rounded-xl border border-obsidian-700 bg-[#070b13] p-4 font-mono text-xs text-slate-200">
                      {JSON.stringify(activeAudit.sarif, null, 2)}
                    </pre>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 3: POLICY & CI GATE */}
        {activeTab === "policy" && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/85 p-5 lg:col-span-6 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    Repository Merge-Gate Policy (aegis.policy.json)
                  </h2>
                  <p className="text-xs text-slate-400">
                    Controls CI exit gating, blast-radius guardrails, and tiered LLM routing.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void handleSavePolicy()}
                  disabled={policySaving}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  <Save className="h-3.5 w-3.5" />
                  {policySaving ? "Saving..." : "Save Policy"}
                </button>
              </div>

              {policyMessage && (
                <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-200">
                  {policyMessage}
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block font-mono text-[11px] text-slate-400">
                    Enforcement Mode
                  </label>
                  <select
                    value={policy.enforcement_mode}
                    onChange={(e) =>
                      setPolicy({ ...policy, enforcement_mode: e.target.value })
                    }
                    className="w-full rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-slate-100"
                  >
                    <option value="block_unverified">block_unverified (CI Gate)</option>
                    <option value="advisory">advisory (Comment Only)</option>
                  </select>
                </div>

                <div>
                  <label className="mb-1 block font-mono text-[11px] text-slate-400">
                    Sandbox Backend
                  </label>
                  <select
                    value={policy.sandbox_backend}
                    onChange={(e) =>
                      setPolicy({ ...policy, sandbox_backend: e.target.value })
                    }
                    className="w-full rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-slate-100"
                  >
                    <option value="local">local (Isolated Subprocess v1)</option>
                    <option value="docker">docker (Docker + gVisor runsc v2)</option>
                  </select>
                </div>

                <div>
                  <label className="mb-1 block font-mono text-[11px] text-slate-400">
                    Max Blue-&gt;Judge Retries
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={5}
                    value={policy.max_retries}
                    onChange={(e) =>
                      setPolicy({ ...policy, max_retries: Number(e.target.value) || 2 })
                    }
                    className="w-full rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-slate-100"
                  />
                </div>

                <div>
                  <label className="mb-1 block font-mono text-[11px] text-slate-400">
                    Max Patch Blast Radius (%)
                  </label>
                  <input
                    type="number"
                    min={10}
                    max={100}
                    value={policy.max_blast_radius_pct}
                    onChange={(e) =>
                      setPolicy({
                        ...policy,
                        max_blast_radius_pct: Number(e.target.value) || 60,
                      })
                    }
                    className="w-full rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-slate-100"
                  />
                </div>
              </div>

              <div>
                <span className="mb-2 block font-mono text-[11px] text-slate-400">
                  Block PR Merge on Unpatched Severities
                </span>
                <div className="flex flex-wrap gap-2">
                  {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => {
                    const active = policy.block_on_severities.includes(sev);
                    return (
                      <button
                        key={sev}
                        type="button"
                        onClick={() => toggleSeverity(sev)}
                        className={`rounded-lg border px-3 py-1.5 font-mono text-xs font-semibold transition ${
                          active
                            ? SEVERITY_BADGE[sev]
                            : "border-obsidian-700 bg-obsidian-950 text-slate-500"
                        }`}
                      >
                        {sev}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 border-t border-obsidian-800 pt-4 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block font-mono text-[11px] text-slate-400">
                    Tier-1 Triage Model (Ollama)
                  </label>
                  <input
                    type="text"
                    value={policy.tier1_triage_model}
                    onChange={(e) =>
                      setPolicy({ ...policy, tier1_triage_model: e.target.value })
                    }
                    className="w-full rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-slate-200"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-mono text-[11px] text-slate-400">
                    Tier-2 Deep Reasoning Model
                  </label>
                  <input
                    type="text"
                    value={policy.tier2_reasoning_model}
                    onChange={(e) =>
                      setPolicy({ ...policy, tier2_reasoning_model: e.target.value })
                    }
                    className="w-full rounded-lg border border-obsidian-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-slate-200"
                  />
                </div>
              </div>
            </section>

            <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/85 p-5 lg:col-span-6 space-y-3">
              <h2 className="text-sm font-semibold text-white">
                GitHub Actions PR Interceptor (.github/workflows/ai-code-auditor.yml)
              </h2>
              <p className="text-xs text-slate-400">
                Runs on every Python PR, publishes SARIF 2.1.0 to GitHub Security Code Scanning, and posts verified self-healing diffs directly on the PR.
              </p>
              <pre className="overflow-auto rounded-xl border border-obsidian-700 bg-[#070b13] p-4 font-mono text-xs leading-5 text-sky-100">
                {GITHUB_ACTION_SNIPPET}
              </pre>
            </section>
          </div>
        )}

        {/* TAB 4: SWARM ARCHITECTURE */}
        {activeTab === "architecture" && (
          <div className="space-y-5">
            <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/85 p-5">
              <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-white">
                <Cpu className="h-4 w-4 text-sky-400" />
                3-Tier Token Funnel &amp; Multi-Agent Swarm Topology
              </h2>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                <ArchCard
                  tier="TIER 0 · DETERMINISTIC ($0 / <200ms)"
                  title="AST + Call-Graph Slicer + Semgrep"
                  accent="border-slate-600/50"
                  points={[
                    "Python AST / Tree-sitter extracts functions, auth guards, and tainted SQL/exec sinks.",
                    "2-hop ContextSlicer resolves sibling imports within a strict 12k–32k token budget.",
                    "Optional Semgrep AI-code ruleset injects deterministic taint seeds.",
                  ]}
                />
                <ArchCard
                  tier="TIER 1 · LOCAL TRIAGE (OLLAMA)"
                  title="Fast Diff Classification"
                  accent="border-sky-500/40"
                  points={[
                    "Local qwen2.5-coder:14b / llama3.1:8b filters boilerplate PR noise.",
                    "Keeps routine diffs off external APIs with zero marginal token spend.",
                    "Escalates security-critical auth, billing, and data paths to Tier 2.",
                  ]}
                />
                <ArchCard
                  tier="TIER 2 · FRONTIER SWARM (RED / BLUE / JUDGE)"
                  title="Proof-of-Exploit Self-Healing Loop"
                  accent="border-rose-500/40"
                  points={[
                    "Red Agent (ARTEX-style) finds BOLA/IDOR, SQLi, RCE, and weak crypto with PoCs.",
                    "Blue Agent synthesizes minimal patches preserving public APIs.",
                    "Judge verifies syntax, static delta, exploit neutralization & zero regressions (max 3 retries).",
                  ]}
                />
              </div>
            </section>

            <section className="rounded-xl border border-obsidian-800 bg-obsidian-900/85 p-5">
              <h2 className="mb-3 text-sm font-semibold text-white">
                Zero-Trust Sandbox Hardening Specification (Docker API + gVisor `runsc`)
              </h2>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  ["--runtime=runsc", "gVisor user-space kernel isolation"],
                  ["--network=none", "Zero outbound egress / no SSRF"],
                  ["--read-only", "Immutable root filesystem"],
                  ["--cap-drop=ALL", "Zero Linux capabilities"],
                  ["no-new-privileges", "Blocks setuid privilege escalation"],
                  ["--user 65534:65534", "Unprivileged nobody UID/GID"],
                  ["--pids-limit=64", "Fork-bomb protection"],
                  ["--memory=512m", "Strict OOM & CPU quota"],
                ].map(([flag, desc]) => (
                  <div
                    key={flag}
                    className="rounded-lg border border-obsidian-700 bg-obsidian-950 p-3"
                  >
                    <div className="font-mono text-xs font-semibold text-emerald-300">
                      {flag}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-400">{desc}</div>
                  </div>
                ))}
              </div>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}

function KpiCard({
  label,
  value,
  sub,
  accent,
}: {
  label: string;
  value: string;
  sub: string;
  accent: string;
}) {
  return (
    <div className="rounded-xl border border-obsidian-800 bg-obsidian-900/85 p-4">
      <div className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
        {label}
      </div>
      <div className={`mt-2 font-mono text-2xl font-bold ${accent}`}>{value}</div>
      <div className="mt-1 text-[11px] text-slate-500">{sub}</div>
    </div>
  );
}

function ArchCard({
  tier,
  title,
  accent,
  points,
}: {
  tier: string;
  title: string;
  accent: string;
  points: string[];
}) {
  return (
    <div className={`rounded-xl border ${accent} bg-obsidian-950/90 p-4 space-y-2.5`}>
      <div className="font-mono text-[10px] font-bold tracking-wider text-sky-400">
        {tier}
      </div>
      <h3 className="text-sm font-semibold text-white">{title}</h3>
      <ul className="space-y-1.5 text-xs text-slate-400">
        {points.map((pt) => (
          <li key={pt} className="flex items-start gap-2">
            <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-sky-400" />
            <span>{pt}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
