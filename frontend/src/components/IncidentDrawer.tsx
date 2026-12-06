"use client";

import { useEffect, useState } from "react";
import {
  Activity,
  Bot,
  CheckCircle2,
  ChevronDown,
  FileSearch,
  GitBranch,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";

import { api } from "@/lib/api";
import { relativeTime } from "@/lib/time";
import type { BehaviouralGraph as BehaviouralGraphData, IncidentDetail } from "@/lib/types";
import { BehaviouralGraph } from "./BehaviouralGraph";
import { SeverityBadge } from "./SeverityBadge";

function plainObjective(objective: string): string {
  const map: Record<string, string> = {
    credential_harvesting_and_canary_abuse: "Tried to steal planted passwords",
    reconnaissance_and_probing: "Snooping around",
    brute_force_attempt: "Guessing passwords",
    lateral_movement: "Moving between fake systems",
    privilege_escalation: "Trying to gain admin access",
    data_exfiltration: "Trying to steal data",
  };
  return (
    map[objective] ??
    objective.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase())
  );
}

function Disclosure({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="pt-1">
      <button
        onClick={() => setOpen(!open)}
        className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-slate-300 transition"
      >
        <ChevronDown
          className={`w-3.5 h-3.5 transition-transform ${open ? "rotate-180" : ""}`}
        />
        {open ? "Hide technical details" : title}
      </button>
      {open && <div className="mt-3 space-y-3 animate-fade-in-up">{children}</div>}
    </div>
  );
}

export function IncidentDrawer({
  incidentId,
  onUpdated,
}: {
  incidentId: string;
  onUpdated: () => void;
}) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [graph, setGraph] = useState<BehaviouralGraphData | null>(null);
  const [loading, setLoading] = useState(true);
  const [investigating, setInvestigating] = useState(false);
  const [decidingId, setDecidingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [d, g] = await Promise.all([
        api.getIncidentDetail(incidentId),
        api.getIncidentGraph(incidentId),
      ]);
      setDetail(d);
      setGraph(g);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load incident");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incidentId]);

  const handleInvestigate = async () => {
    setInvestigating(true);
    setError(null);
    try {
      await api.investigateIncident(incidentId);
      await load();
      onUpdated();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Investigation failed");
    } finally {
      setInvestigating(false);
    }
  };

  const handleDecision = async (recId: string, decision: "approved" | "rejected") => {
    setDecidingId(recId);
    setError(null);
    try {
      await api.decideRecommendation(incidentId, recId, decision);
      await load();
      onUpdated();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Decision update failed");
    } finally {
      setDecidingId(null);
    }
  };

  const handleStatusChange = async (status: string) => {
    try {
      await api.updateIncidentStatus(incidentId, status);
      await load();
      onUpdated();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update status");
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        {[96, 64, 80].map((h, i) => (
          <div
            key={i}
            className={`rounded-xl border border-slate-800 panel-glass animate-pulse`}
            style={{ height: `${h * 2}px` }}
          />
        ))}
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="rounded-xl border border-red-900/50 panel-glass p-6 text-sm text-red-400">
        {error || "Incident unavailable"}
      </div>
    );
  }

  const { incident, events, investigations, recommendations, adaptations } = detail;
  const chapters = incident.attack_story?.chapters || [];
  const latestInv = investigations[0];
  const statusLabels: Record<string, string> = {
    open: "Open",
    investigating: "Being investigated",
    contained: "Contained",
    closed: "Closed",
  };

  return (
    <div className="space-y-5">
      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Header */}
      <div className="rounded-xl border border-slate-800 panel-glass p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityBadge severity={incident.severity} />
              <span className="text-sm text-slate-400">
                Danger level {incident.risk_score}/100
              </span>
            </div>
            <h2 className="text-xl font-semibold text-slate-100 leading-snug">
              {plainObjective(incident.suspected_objective)}
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              An attacker at address <span className="font-mono text-cyan-300">{incident.primary_actor_ip}</span>{" "}
              touched {events.length > 1 ? `${events.length} fake systems` : "a fake system"}{" "}
              {relativeTime(incident.last_seen_at)}. {incident.summary}
            </p>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <select
              value={incident.status}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#030712]/70 px-3 py-1.5 text-sm text-slate-200 focus:border-cyan-500/60 focus:outline-none transition"
            >
              {Object.entries(statusLabels).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <button
              onClick={handleInvestigate}
              disabled={investigating}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500/15 border border-cyan-400/35 px-3.5 py-1.5 text-sm font-medium text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50 transition"
            >
              <Bot className="w-4 h-4" />
              {investigating ? "Investigating…" : "Ask the AI detective"}
            </button>
          </div>
        </div>
      </div>

      {/* Attack story */}
      <div className="rounded-xl border border-slate-800 panel-glass p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <Activity className="w-4 h-4 text-purple-400" />
            What happened, step by step
          </div>
          <span className="text-xs text-slate-500">
            left = caught on camera · right = our best guess
          </span>
        </div>

        <div className="space-y-3">
          {chapters.map((ch) => (
            <div
              key={ch.event_id}
              className="rounded-lg border border-slate-800/90 bg-[#030712]/70 p-4 space-y-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-cyan-300 font-medium">
                    Step {ch.step}
                  </span>
                  <SeverityBadge severity={ch.severity} />
                  <span className="text-sm font-medium text-slate-200">
                    {ch.asset_name}
                  </span>
                </div>
                <span className="text-xs text-slate-500">
                  {relativeTime(ch.timestamp)}
                </span>
              </div>

              <div className="grid md:grid-cols-2 gap-3 text-sm">
                <div className="rounded bg-cyan-950/15 border border-cyan-900/35 p-3">
                  <div className="text-xs font-medium text-cyan-400 mb-1">
                    👁 Caught on camera
                  </div>
                  <p className="text-slate-300 leading-relaxed">{ch.observation}</p>
                </div>
                <div className="rounded bg-purple-950/15 border border-purple-900/35 p-3">
                  <div className="text-xs font-medium text-purple-400 mb-1">
                    💡 Our best guess
                  </div>
                  <p className="text-slate-300 leading-relaxed">{ch.inference}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Attack map for this incident */}
      {graph && (
        <div className="rounded-xl border border-slate-800 panel-glass p-5 space-y-3">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <GitBranch className="w-4 h-4 text-cyan-400" />
            Their path through the fake systems
          </div>
          <BehaviouralGraph graph={graph} />
        </div>
      )}

      {/* AI investigation + recommendations */}
      <div className="grid lg:grid-cols-2 gap-5">
        <div className="rounded-xl border border-slate-800 panel-glass p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
              <FileSearch className="w-4 h-4 text-cyan-400" />
              AI detective&apos;s report
            </div>
            {latestInv && (
              <span
                className={`text-xs px-2 py-0.5 rounded border ${
                  latestInv.grounding_verified
                    ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/35"
                    : "bg-amber-500/10 text-amber-300 border-amber-500/35"
                }`}
              >
                {latestInv.grounding_verified
                  ? "✓ backed by real evidence"
                  : "partial evidence"}
              </span>
            )}
          </div>

          {!latestInv ? (
            <div className="space-y-3">
              <p className="text-sm text-slate-500 leading-relaxed">
                No investigation yet. The AI detective reads only the recorded
                evidence — it never guesses.
              </p>
              <button
                onClick={handleInvestigate}
                disabled={investigating}
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-500/15 border border-cyan-400/35 px-3.5 py-1.5 text-sm font-medium text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50 transition"
              >
                <Bot className="w-4 h-4" />
                {investigating ? "Investigating…" : "Run investigation"}
              </button>
            </div>
          ) : (
            <div className="space-y-3 text-sm">
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-slate-500">
                  Why this is suspicious
                </div>
                <ul className="space-y-1.5 list-disc list-inside text-slate-300">
                  {(latestInv.structured_report.why_suspicious || []).map((item, i) => (
                    <li key={i} className="leading-relaxed">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>

              <Disclosure title="How the AI investigated (technical)">
                <div className="flex flex-wrap gap-1.5">
                  {latestInv.tool_calls_log.map((tc, i) => (
                    <span
                      key={i}
                      className="font-mono text-[10px] px-2 py-0.5 rounded bg-[#030712]/70 border border-slate-800 text-cyan-300"
                    >
                      {tc.tool}() → {tc.result_count}
                    </span>
                  ))}
                </div>
              </Disclosure>
            </div>
          )}
        </div>

        {/* Recommendations */}
        <div className="rounded-xl border border-slate-800 panel-glass p-5 space-y-3">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <ShieldAlert className="w-4 h-4 text-purple-400" />
            Suggested next moves
          </div>

          {recommendations.length === 0 ? (
            <p className="text-sm text-slate-500 leading-relaxed">
              Run the investigation to get suggested responses.
            </p>
          ) : (
            <div className="space-y-2.5">
              {recommendations.map((rec) => (
                <div
                  key={rec.id}
                  className="rounded-lg border border-slate-800 bg-[#030712]/70 p-3.5 text-sm space-y-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="font-medium text-slate-200">{rec.title}</div>
                    <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 shrink-0">
                      {rec.status === "approved"
                        ? "approved"
                        : rec.status === "rejected"
                        ? "rejected"
                        : rec.status === "executed_safe_deception"
                        ? "applied"
                        : "waiting for you"}
                    </span>
                  </div>
                  <p className="text-slate-400 leading-relaxed">{rec.rationale}</p>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    {rec.status === "pending" && (
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleDecision(rec.id, "approved")}
                          disabled={decidingId === rec.id}
                          className="inline-flex items-center gap-1 rounded px-2.5 py-1 bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50 text-xs"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Approve
                        </button>
                        <button
                          onClick={() => handleDecision(rec.id, "rejected")}
                          disabled={decidingId === rec.id}
                          className="inline-flex items-center gap-1 rounded px-2.5 py-1 bg-red-500/15 border border-red-500/40 text-red-300 hover:bg-red-500/25 disabled:opacity-50 text-xs"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          Reject
                        </button>
                      </div>
                    )}
                    {rec.status === "executed_safe_deception" && (
                      <span className="inline-flex items-center gap-1 text-cyan-300 text-xs">
                        <ShieldCheck className="w-3.5 h-3.5" /> Applied to fake targets
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
