"use client";

import { useState } from "react";
import { Check, Copy, Download, GitCompare } from "lucide-react";

interface DiffViewerProps {
  diff: string;
  filename: string;
  linesAdded: number;
  linesRemoved: number;
  blastRadiusPct: number;
  rationale?: string;
}

export function DiffViewer({
  diff,
  filename,
  linesAdded,
  linesRemoved,
  blastRadiusPct,
  rationale,
}: DiffViewerProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(diff);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = () => {
    const blob = new Blob([diff], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${filename.replace(/\.py$/, "")}.self-heal.patch`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const diffLines = diff.split("\n");

  return (
    <div className="rounded-xl border border-obsidian-700 bg-obsidian-900/90 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-obsidian-700 bg-obsidian-850 px-4 py-3">
        <div className="flex items-center gap-2.5">
          <GitCompare className="h-4 w-4 text-sky-400" />
          <span className="font-mono text-xs font-semibold text-slate-200">
            {filename}
          </span>
          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[11px] font-medium text-emerald-300">
            +{linesAdded}
          </span>
          <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[11px] font-medium text-rose-300">
            -{linesRemoved}
          </span>
          <span className="rounded border border-obsidian-700 bg-obsidian-900 px-2 py-0.5 font-mono text-[11px] text-slate-400">
            blast radius {blastRadiusPct.toFixed(1)}%
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-md border border-obsidian-700 bg-obsidian-900 px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-sky-500/60 hover:text-sky-200"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy Diff
              </>
            )}
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-200 transition hover:bg-sky-500/20"
          >
            <Download className="h-3.5 w-3.5" />
            .patch
          </button>
        </div>
      </div>

      {rationale && (
        <div className="border-b border-obsidian-800 bg-sky-950/20 px-4 py-2.5 text-xs text-sky-100/90">
          <span className="font-semibold text-sky-300">Patch Rationale: </span>
          {rationale}
        </div>
      )}

      <div className="max-h-[420px] overflow-auto bg-[#070b13] p-3 font-mono text-xs leading-5">
        {diffLines.map((line, idx) => {
          let rowClass = "text-slate-300";
          if (line.startsWith("diff --git") || line.startsWith("---") || line.startsWith("+++")) {
            rowClass = "text-slate-400 font-semibold";
          } else if (line.startsWith("@@")) {
            rowClass = "bg-sky-500/10 text-sky-300";
          } else if (line.startsWith("+")) {
            rowClass = "bg-emerald-500/12 text-emerald-300";
          } else if (line.startsWith("-")) {
            rowClass = "bg-rose-500/12 text-rose-300";
          }

          return (
            <div key={idx} className={`whitespace-pre px-2 py-0.5 rounded-sm ${rowClass}`}>
              {line || " "}
            </div>
          );
        })}
      </div>
    </div>
  );
}
