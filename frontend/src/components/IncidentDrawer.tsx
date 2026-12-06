"use client";

import { useEffect, useState } from "react";
import {
  Activity,
  Bot,
  CheckCircle2,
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
            className={`rounded-xl border border-slate-800 bg-[#0B1120] animate-pulse`}
            style={{ height: `${h * 2}px` }}
          />
        ))}
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="rounded-xl border border-red-900/50 bg-[#0B1120] p-6 text-sm text-red-400">
        {error || "Incident unavailable"}
      </div>
    );
  }

  const { incident, events, investigations, recommendations, adaptations } = detail;
  const chapters = incident.attack_story?.chapters || [];
  const latestInv = investigations[0];

  return (
    <div className="space-y-5">
      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2 text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Header */}
      <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityBadge severity={incident.severity} />
              <span className="font-mono text-xs text-cyan-400">RISK {incident.risk_score}/100</span>
              <span className="font-mono text-xs text-purple-300">
                CONF {Math.round(incident.confidence * 100)}%
              </span>
              <span className="font-mono text-[11px] text-slate-600">#{incident.id.slice(0, 8)}</span>
            </div>
            <h2 className="text-lg font-semibold text-slate-100 leading-snug">{incident.title}</h2>
            <p className="text-xs text-slate-400 leading-relaxed">{incident.summary}</p>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <select
              value={incident.status}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-1.5 text-xs font-mono text-slate-200 focus:border-cyan-500/60 focus:outline-none transition"
            >
              <option value="open">open</option>
              <option value="investigating">investigating</option>
              <option value="contained">contained</option>
              <option value="closed">closed</option>
            </select>
            <button
              onClick={handleInvestigate}
              disabled={investigating}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500/15 border border-cyan-400/35 px-3.5 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-50 transition"
            >
              <Bot className="w-3.5 h-3.5" />
              {investigating ? "Investigating…" : "AI Investigation"}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-slate-800/70 text-xs">
          <div>
            <div className="text-slate-600 font-mono text-[10px] uppercase tracking-wider">Actor IP</div>
            <div className="font-mono text-slate-200 mt-0.5">{incident.primary_actor_ip}</div>
          </div>
          <div>
            <div className="text-slate-600 font-mono text-[10px] uppercase tracking-wider">Objective</div>
            <div className="text-purple-300 font-medium mt-0.5">
              {incident.suspected_objective.replace(/_/g, " ")}
            </div>
          </div>
          <div>
            <div className="text-slate-600 font-mono text-[10px] uppercase tracking-wider">Events</div>
            <div className="font-mono text-slate-200 mt-0.5">{events.length}</div>
          </div>
          <div>
            <div className="text-slate-600 font-mono text-[10px] uppercase tracking-wider">Adaptations</div>
            <div className="font-mono text-cyan-300 mt-0.5">{adaptations.length}</div>
          </div>
        </div>
      </div>

      {/* Incident Behavioural Graph */}
      {graph && (
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <GitBranch className="w-4 h-4 text-cyan-400" />
            Incident Behavioural Intelligence Graph
          </div>
          <BehaviouralGraph graph={graph} />
        </div>
      )}

      {/* Attack Story Reconstruction */}
      <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Activity className="w-4 h-4 text-purple-400" />
            Attack Story ({chapters.length} steps)
          </div>
          <span className="text-[11px] font-mono text-slate-600">Observed telemetry vs. inferred intent</span>
        </div>

        <div className="space-y-3">
          {chapters.map((ch) => (
            <div
              key={ch.event_id}
              className="rounded-lg border border-slate-800/90 bg-[#060911] p-3.5 space-y-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                    STEP {ch.step}
                  </span>
                  <SeverityBadge severity={ch.severity} />
                  <span className="text-xs font-medium text-slate-200">{ch.asset_name}</span>
                  <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-400">
                    {ch.telemetry_origin}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-slate-500">
                  {relativeTime(ch.timestamp)} · ev:{ch.event_id.slice(0, 8)}
                </span>
              </div>

              <div className="grid md:grid-cols-2 gap-3 text-xs">
                <div className="rounded bg-cyan-950/15 border border-cyan-900/35 p-2.5">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-400 mb-1">Observed Evidence</div>
                  <p className="text-slate-300 leading-relaxed">{ch.observation}</p>
                </div>
                <div className="rounded bg-purple-950/15 border border-purple-900/35 p-2.5">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-purple-400 mb-1">
                    Inferred ({Math.round(ch.confidence * 100)}% conf.)
                  </div>
                  <p className="text-slate-300 leading-relaxed">{ch.inference}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* AI Investigator & Recommendations */}
      <div className="grid lg:grid-cols-2 gap-5">
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <FileSearch className="w-4 h-4 text-cyan-400" />
              AI Investigation Report
            </div>
            {latestInv && (
              <div className="flex items-center gap-2">
                <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-400">
                  {latestInv.provider}
                </span>
                <span
                  className={`font-mono text-[10px] px-2 py-0.5 rounded border ${
                    latestInv.grounding_verified
                      ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/35"
                      : "bg-amber-500/10 text-amber-300 border-amber-500/35"
                  }`}
                >
                  {latestInv.grounding_verified ? "GROUNDED" : "PARTIAL"}
                </span>
              </div>
            )}
          </div>

          {!latestInv ? (
            <p className="text-xs text-slate-500 leading-relaxed">
              No investigation run yet. Click <strong className="text-slate-300">AI Investigation</strong> above to inspect evidence via structured tool calling.
            </p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="space-y-1.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">Why Suspicious</div>
                <ul className="space-y-1.5 list-disc list-inside text-slate-300">
                  {(latestInv.structured_report.why_suspicious || []).map((item, i) => (
                    <li key={i} className="leading-relaxed">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-1.5 pt-2 border-t border-slate-800/70">
                <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Tool Call Provenance ({latestInv.tool_calls_log.length} queries)
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {latestInv.tool_calls_log.map((tc, i) => (
                    <span
                      key={i}
                      className="font-mono text-[10px] px-2 py-0.5 rounded bg-[#060911] border border-slate-800 text-cyan-300"
                    >
                      {tc.tool}() → {tc.result_count}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Defensive Recommendations */}
        <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <ShieldAlert className="w-4 h-4 text-purple-400" />
            Defensive Recommendations
          </div>

          {recommendations.length === 0 ? (
            <p className="text-xs text-slate-500 leading-relaxed">Run investigation to generate grounded defensive recommendations.</p>
          ) : (
            <div className="space-y-2.5">
              {recommendations.map((rec) => (
                <div
                  key={rec.id}
                  className="rounded-lg border border-slate-800 bg-[#060911] p-3 text-xs space-y-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="font-medium text-slate-200">{rec.title}</div>
                    <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-slate-800 text-slate-300 shrink-0">
                      {rec.status}
                    </span>
                  </div>
                  <p className="text-slate-400 leading-relaxed">{rec.rationale}</p>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <span className="font-mono text-[10px] text-slate-500">
                      Evidence: {rec.evidence_event_ids.map((id) => id.slice(0, 8)).join(", ")}
                    </span>
                    {rec.status === "pending" && (
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleDecision(rec.id, "approved")}
                          disabled={decidingId === rec.id}
                          className="inline-flex items-center gap-1 rounded px-2.5 py-1 bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          Approve
                        </button>
                        <button
                          onClick={() => handleDecision(rec.id, "rejected")}
                          disabled={decidingId === rec.id}
                          className="inline-flex items-center gap-1 rounded px-2.5 py-1 bg-red-500/15 border border-red-500/40 text-red-300 hover:bg-red-500/25 disabled:opacity-50"
                        >
                          <XCircle className="w-3 h-3" />
                          Reject
                        </button>
                      </div>
                    )}
                    {rec.status === "executed_safe_deception" && (
                      <span className="inline-flex items-center gap-1 text-cyan-300 font-mono text-[10px]">
                        <ShieldCheck className="w-3.5 h-3.5" /> Safe Deception Applied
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
