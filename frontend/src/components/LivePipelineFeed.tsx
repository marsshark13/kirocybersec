"use client";

import { Eye, GitBranch, Shield, Waves } from "lucide-react";

import { relativeTime } from "@/lib/time";
import { SeverityBadge } from "./SeverityBadge";

export interface PipelineEvent {
  eventId: string;
  ts: string;
  sourceIp: string;
  action: string;
  target: string;
  severity: string;
  risk: number;
  origin: string;
  rules: string[];
  incidentId: string | null;
  incidentSeverity: string | null;
  incidentRisk: number | null;
  incidentObjective: string | null;
  canaryLabel: string | null;
  adaptationActions: string[];
}

function StageChip({
  stage,
  label,
  detail,
  accent,
  active,
}: {
  stage: string;
  label: string;
  detail: string;
  accent: "cyan" | "purple" | "emerald";
  active: boolean;
}) {
  const accents = {
    cyan: "border-cyan-500/40 bg-cyan-950/20 text-cyan-300",
    purple: "border-purple-500/40 bg-purple-950/20 text-purple-300",
    emerald: "border-emerald-500/40 bg-emerald-950/20 text-emerald-300",
  } as const;
  const dim = "border-slate-800 bg-[#0B1120] text-slate-500";

  return (
    <div
      className={`rounded-lg border px-3 py-2 flex-1 min-w-[200px] transition-colors duration-700 ${
        active ? accents[accent] : dim
      }`}
    >
      <div className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-widest opacity-90">
        {stage === "SPOT" && <Eye className="w-3 h-3" />}
        {stage === "UNDERSTAND" && <GitBranch className="w-3 h-3" />}
        {stage === "RESPOND" && <Shield className="w-3 h-3" />}
        {stage} · {label}
      </div>
      <div
        className={`text-[11px] leading-snug mt-1 ${
          active ? "text-slate-200" : "text-slate-600"
        }`}
      >
        {detail}
      </div>
    </div>
  );
}

export function LivePipelineFeed({
  items,
  live,
}: {
  items: PipelineEvent[];
  live: boolean;
}) {
  return (
    <section className="rounded-xl border border-slate-800 bg-[#0B1120] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Waves
            className={`w-4 h-4 ${live ? "text-cyan-400" : "text-slate-600"}`}
          />
          <h2 className="text-sm font-semibold text-slate-100">
            Live Intelligence Pipeline
          </h2>
          <span className="text-[11px] text-slate-500">
            real-time SPOT → UNDERSTAND → RESPOND processing
          </span>
        </div>
        {live && (
          <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
            streaming
          </span>
        )}
      </div>

      {items.length === 0 ? (
        <div className="py-8 text-center space-y-2">
          <p className="text-xs text-slate-500">
            Pipeline idle — run a scenario or probe a decoy to watch events
            processed in real time.
          </p>
        </div>
      ) : (
        <div className="space-y-2.5">
          {items.map((ev, i) => (
            <div
              key={ev.eventId}
              className={`rounded-lg border px-3.5 py-3 space-y-2.5 transition-all duration-500 ${
                i === 0
                  ? "border-cyan-500/50 bg-cyan-950/10"
                  : "border-slate-800/80 bg-[#060911] opacity-75"
              }`}
            >
              {/* Event header */}
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-slate-200 font-medium">
                    {ev.action}
                  </span>
                  <span className="font-mono text-cyan-300">
                    {ev.target}
                  </span>
                  <span className="font-mono text-slate-500">
                    from {ev.sourceIp}
                  </span>
                  <span
                    className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${
                      ev.origin === "simulated_scenario"
                        ? "bg-purple-500/10 border-purple-500/30 text-purple-300"
                        : "bg-cyan-500/10 border-cyan-500/30 text-cyan-300"
                    }`}
                  >
                    {ev.origin === "simulated_scenario"
                      ? "SIMULATED"
                      : ev.origin.toUpperCase()}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {relativeTime(ev.ts)}
                </span>
              </div>

              {/* Three-stage pipeline */}
              <div className="flex flex-col sm:flex-row gap-2">
                <StageChip
                  stage="SPOT"
                  label="detect"
                  accent="cyan"
                  active
                  detail={
                    ev.rules.length > 0
                      ? `${ev.rules.join(", ")} · risk ${ev.risk}/100`
                      : `no rules matched · risk ${ev.risk}/100`
                  }
                />
                <StageChip
                  stage="UNDERSTAND"
                  label="correlate"
                  accent="purple"
                  active={!!ev.incidentId}
                  detail={
                    ev.incidentId
                      ? `${ev.incidentObjective?.replace(/_/g, " ") ?? "correlated"}${
                          ev.incidentRisk != null
                            ? ` · ${ev.incidentRisk}/100`
                            : ""
                        }${ev.canaryLabel ? ` · canary "${ev.canaryLabel}"` : ""}`
                      : "below promotion threshold — noise filtered"
                  }
                />
                <StageChip
                  stage="RESPOND"
                  label="adapt"
                  accent="emerald"
                  active={ev.adaptationActions.length > 0}
                  detail={
                    ev.adaptationActions.length > 0
                      ? ev.adaptationActions.join(", ")
                      : "no adaptation triggered"
                  }
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
