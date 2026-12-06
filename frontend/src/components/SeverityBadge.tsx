"use client";

import type { Severity } from "@/lib/types";

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: "bg-red-500/15 text-red-400 border-red-500/40",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
  info: "bg-slate-700/40 text-slate-300 border-slate-600/50",
};

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const key = (severity in SEVERITY_STYLES ? severity : "info") as Severity;
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono uppercase tracking-wider border ${SEVERITY_STYLES[key]}`}
    >
      {severity}
    </span>
  );
}
