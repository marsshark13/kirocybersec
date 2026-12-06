"use client";

import type { Severity } from "@/lib/types";

const SEVERITY_STYLES: Record<Severity, { cls: string; dot: string }> = {
  critical: {
    cls: "bg-red-500/20 text-red-300 border-red-500/50 font-bold badge-critical-pulse",
    dot: "bg-red-400",
  },
  high: {
    cls: "bg-orange-500/15 text-orange-300 border-orange-500/40 font-semibold",
    dot: "bg-orange-400",
  },
  medium: {
    cls: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    dot: "bg-amber-400",
  },
  low: {
    cls: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
    dot: "bg-cyan-400",
  },
  info: {
    cls: "bg-slate-700/40 text-slate-300 border-slate-600/50",
    dot: "bg-slate-500",
  },
};

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const key = (severity in SEVERITY_STYLES ? severity : "info") as Severity;
  const { cls, dot } = SEVERITY_STYLES[key];
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono uppercase tracking-wider border ${cls}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dot}`} />
      {severity}
    </span>
  );
}
