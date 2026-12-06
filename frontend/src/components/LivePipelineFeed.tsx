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
  detail,
  accent,
  active,
}: {
  stage: string;
  detail: string;
  accent: "cyan" | "purple" | "emerald";
  active: boolean;
}) {
  const accents = {
    cyan: "border-cyan-500/40 bg-cyan-950/20 text-cyan-300",
    purple: "border-purple-500/40 bg-purple-950/20 text-purple-300",
    emerald: "border-emerald-500/40 bg-emerald-950/20 text-emerald-300",
  } as const;
  const dim = "border-slate-800 panel-glass text-slate-500";
  const icons = { cyan: Eye, purple: GitBranch, emerald: Shield } as const;
  const Icon = icons[accent];

  return (
    <div
      className={`rounded-lg border px-3 py-2 flex-1 min-w-[190px] transition-colors duration-700 ${
        active ? accents[accent] : dim
      }`}
    >
      <div className="flex items-center gap-1.5 text-xs font-medium">
        <Icon className="w-3.5 h-3.5" />
        {stage}
      </div>
      <div
        className={`text-xs leading-snug mt-1 ${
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
    <section className="rounded-xl border border-slate-800 panel-glass p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Waves
            className={`w-4 h-4 ${live ? "text-cyan-400" : "text-slate-600"}`}
          />
          <h2 className="text-base font-semibold text-slate-100">
            Just happened
          </h2>
          <span className="text-xs text-slate-500">
            newest activity, as MIRAGE saw it
          </span>
        </div>
        {live && (
          <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
            live
          </span>
        )}
      </div>

      {items.length === 0 ? (
        <div className="py-8 text-center">
          <p className="text-sm text-slate-500">
            Nothing yet — simulate an attack above to watch MIRAGE catch it in
            real time.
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
                  : "border-slate-800/80 bg-[#030712]/70 opacity-75"
              }`}
            >
              {/* Event header */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <SeverityBadge severity={ev.severity} />
                  <span className="text-slate-200 font-medium">
                    {ev.action.replace(/_/g, " ")}
                  </span>
                  <span className="text-cyan-300">{ev.target}</span>
                  <span
                    className={`text-xs px-1.5 py-0.5 rounded border ${
                      ev.origin === "simulated_scenario"
                        ? "bg-purple-500/10 border-purple-500/30 text-purple-300"
                        : "bg-cyan-500/10 border-cyan-500/30 text-cyan-300"
                    }`}
                  >
                    {ev.origin === "simulated_scenario"
                      ? "demo"
                      : "real probe"}
                  </span>
                  {ev.canaryLabel && (
                    <span className="text-xs px-1.5 py-0.5 rounded bg-red-500/15 border border-red-500/35 text-red-300">
                      bait stolen: {ev.canaryLabel}
                    </span>
                  )}
                </div>
                <span className="text-xs text-slate-500">
                  {relativeTime(ev.ts)}
                </span>
              </div>

              {/* Three plain-language stages */}
              <div className="flex flex-col sm:flex-row gap-2">
                <StageChip
                  stage="Detected"
                  accent="cyan"
                  active
                  detail={`Suspicious activity spotted · danger ${ev.risk}/100`}
                />
                <StageChip
                  stage="Connected"
                  accent="purple"
                  active={!!ev.incidentId}
                  detail={
                    ev.incidentId
                      ? "Part of a bigger attack pattern — grouped into one alert"
                      : "Not threatening enough to raise an alarm"
                  }
                />
                <StageChip
                  stage="Responded"
                  accent="emerald"
                  active={ev.adaptationActions.length > 0}
                  detail={
                    ev.adaptationActions.length > 0
                      ? "Fake targets adjusted automatically"
                      : "No change needed"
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
