"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Crosshair,
  Database,
  Eye,
  GitBranch,
  KeyRound,
  Lock,
  Play,
  RefreshCw,
  Server,
  Shield,
  Sliders,
  Sparkles,
  Terminal,
  Zap,
} from "lucide-react";

import { API_BASE, api, getAuthToken, setAuthToken } from "@/lib/api";
import type {
  AdaptationLog,
  BehaviouralGraph as BehaviouralGraphData,
  CanaryToken,
  DeceptionPolicy,
  DecoyAsset,
  HealthStatus,
  Incident,
  SecurityEvent,
} from "@/lib/types";
import { BehaviouralGraph } from "./BehaviouralGraph";
import { IncidentDrawer } from "./IncidentDrawer";
import { SeverityBadge } from "./SeverityBadge";

type TabId = "overview" | "graph" | "incidents" | "assets" | "adaptations";

export function MirageDashboard() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [assets, setAssets] = useState<DecoyAsset[]>([]);
  const [canaries, setCanaries] = useState<CanaryToken[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [graph, setGraph] = useState<BehaviouralGraphData>({ nodes: [], edges: [] });
  const [policies, setPolicies] = useState<DeceptionPolicy[]>([]);
  const [adaptations, setAdaptations] = useState<AdaptationLog[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);

  // Optional Operator Login modal
  const [showLoginModal, setShowLoginModal] = useState(false);
  const [operatorInfo, setOperatorInfo] = useState<{ username: string; role: string; is_demo_session: boolean } | null>(null);
  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("");

  // Create Asset / Canary forms
  const [newAssetName, setNewAssetName] = useState("");
  const [newAssetSlug, setNewAssetSlug] = useState("");
  const [newAssetType, setNewAssetType] = useState("api");
  const [newCanaryLabel, setNewCanaryLabel] = useState("");
  const [newCanaryType, setNewCanaryType] = useState("api_key");
  const [newCanaryLocation, setNewCanaryLocation] = useState("");
  const [createdCanarySecret, setCreatedCanarySecret] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      const [h, me, a, c, e, inc, g, p, ad] = await Promise.all([
        api.health(),
        api.me(),
        api.listAssets(),
        api.listCanaries(),
        api.listEvents(80),
        api.listIncidents(),
        api.getOverviewGraph(),
        api.listPolicies(),
        api.listAdaptations(),
      ]);
      setHealth(h);
      setOperatorInfo(me);
      setAssets(a);
      setCanaries(c);
      setEvents(e);
      setIncidents(inc);
      setGraph(g);
      setPolicies(p);
      setAdaptations(ad);
      setSelectedIncidentId((prev) => prev || (inc[0]?.id ?? null));
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to reach MIRAGE backend");
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  // Live SSE telemetry stream
  useEffect(() => {
    let es: EventSource | null = null;
    try {
      es = new EventSource(`${API_BASE}/api/v1/events/stream`);
      es.onopen = () => setSseConnected(true);
      es.onerror = () => setSseConnected(false);
      es.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data);
          if (parsed.type === "security_event") {
            refreshAll();
          }
        } catch {
          // ignore keepalive
        }
      };
    } catch {
      setSseConnected(false);
    }
    return () => {
      es?.close();
    };
  }, [refreshAll]);

  const handleRunScenario = async (scenarioId: string) => {
    setBusyAction(scenarioId);
    setBannerMsg(null);
    try {
      const res = await api.runScenario(scenarioId);
      setBannerMsg(
        `Scenario "${res.scenario_name}" executed (${res.events_generated} simulated events, ` +
          `${res.incident_ids.length} incident(s), ${res.canaries_triggered} canary hit(s), ` +
          `${res.adaptations_triggered.length} deception adaptation(s)).`
      );
      await refreshAll();
      if (res.incident_ids[0]) {
        setSelectedIncidentId(res.incident_ids[0]);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setBusyAction(null);
    }
  };

  const handleLiveDecoyProbe = async (kind: "env" | "db_canary") => {
    setBusyAction(kind);
    setBannerMsg(null);
    try {
      if (kind === "env") {
        const res = await api.probeLiveDecoyEnv();
        setBannerMsg(
          `Live Decoy Sensor captured /.env probe (event ${String(res._mirage_telemetry_event_id).slice(0, 8)}). ` +
            `Lure returned synthetic canary: ${res.BILLING_API_KEY}`
        );
      } else {
        const res = await api.probeLiveDecoyDbWithCanary();
        setBannerMsg(
          `Live Decoy DB captured canary credential reuse + SQL probe (event ${String(res._mirage_telemetry_event_id).slice(0, 8)}).`
        );
      }
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Live decoy probe failed");
    } finally {
      setBusyAction(null);
    }
  };

  const handleTogglePolicy = async (policy: DeceptionPolicy) => {
    try {
      await api.togglePolicy(policy.id, !policy.enabled);
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to toggle policy");
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAssetName.trim() || !newAssetSlug.trim()) return;
    try {
      await api.createAsset({
        name: newAssetName.trim(),
        asset_type: newAssetType,
        protocol: newAssetType === "database" ? "postgres" : "http",
        endpoint_slug: newAssetSlug.trim().toLowerCase().replace(/[^a-z0-9-]/g, "-"),
        exposure_level: "medium",
      });
      setNewAssetName("");
      setNewAssetSlug("");
      setBannerMsg("New deceptive asset deployed.");
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Asset creation failed");
    }
  };

  const handleDeployCanary = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newCanaryLabel.trim() || !newCanaryLocation.trim()) return;
    try {
      const created = await api.deployCanary({
        asset_id: assets[0]?.id ?? null,
        token_type: newCanaryType,
        label: newCanaryLabel.trim(),
        placement_location: newCanaryLocation.trim(),
      });
      setCreatedCanarySecret(created.synthetic_token_value);
      setNewCanaryLabel("");
      setNewCanaryLocation("");
      setBannerMsg(`Synthetic canary "${created.label}" deployed.`);
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Canary deployment failed");
    }
  };

  const handleOperatorLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api.login(loginUser, loginPass);
      setAuthToken(res.access_token);
      setShowLoginModal(false);
      setLoginPass("");
      setBannerMsg(`Signed in as operator "${res.username}" (${res.role}).`);
      await refreshAll();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Login failed");
    }
  };

  const metrics = useMemo(() => {
    const adaptedAssets = assets.filter((a) => a.status === "adapted").length;
    const triggeredCanaries = canaries.filter((c) => c.trigger_count > 0).length;
    const criticalHighIncidents = incidents.filter((i) => i.severity === "critical" || i.severity === "high").length;
    const noiseFiltered = events.filter((e) => !e.incident_id && e.risk_score < 25).length;
    return { adaptedAssets, triggeredCanaries, criticalHighIncidents, noiseFiltered };
  }, [assets, canaries, incidents, events]);

  return (
    <div className="min-h-screen bg-[#060911] text-slate-200 flex flex-col">
      {/* Top Command Header */}
      <header className="border-b border-slate-800/90 bg-[#0B1120]/90 backdrop-blur sticky top-0 z-30">
        <div className="max-w-[1440px] mx-auto px-5 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500/25 to-purple-600/25 border border-cyan-400/40 flex items-center justify-center">
              <Crosshair className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-base font-bold tracking-wider text-slate-100">MIRAGE</h1>
                <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-400/30 text-cyan-300">
                  Signal in the Noise
                </span>
                {health?.public_demo_mode && (
                  <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-purple-500/15 border border-purple-400/30 text-purple-300">
                    Public Judge Access · No Login Required
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400">
                Don&apos;t just detect the threat. Make the threat reveal itself.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <span
              className={`inline-flex items-center gap-1.5 font-mono text-[11px] px-2.5 py-1 rounded-md border ${
                sseConnected
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                  : "bg-slate-800/70 border-slate-700 text-slate-400"
              }`}
            >
              <span className={`w-1.5 h-1.5 rounded-full ${sseConnected ? "bg-emerald-400 animate-pulse" : "bg-slate-500"}`} />
              {sseConnected ? "LIVE STREAM" : "SYNCED"}
            </span>

            {health && (
              <span className="font-mono text-[11px] px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-slate-300">
                AI: {health.ai_provider_mode}
              </span>
            )}

            <button
              onClick={refreshAll}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>

            {getAuthToken() ? (
              <button
                onClick={() => {
                  setAuthToken(null);
                  refreshAll();
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-purple-500/40 bg-purple-500/10 px-2.5 py-1 font-mono text-[11px] text-purple-300"
              >
                <Lock className="w-3 h-3" />
                {operatorInfo?.username} ({operatorInfo?.role}) · Sign out
              </button>
            ) : (
              <button
                onClick={() => setShowLoginModal(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-400 hover:text-slate-200"
              >
                <Lock className="w-3 h-3" />
                Operator Login
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-[1440px] w-full mx-auto px-5 py-5 space-y-5">
        {/* Interactive Judge Simulation & Live Trap Bar */}
        <section className="rounded-xl border border-slate-800 bg-gradient-to-r from-[#0B1120] via-[#0d1428] to-[#121026] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Interactive Threat &amp; Deception Sandbox
              </span>
              <span className="text-[11px] text-slate-400">
                Trigger controlled scenarios or probe live decoy endpoints to watch SPOT → UNDERSTAND → RESPOND in real time.
              </span>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => handleRunScenario("recon_to_canary_exfil")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/15 border border-cyan-400/40 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {busyAction === "recon_to_canary_exfil" ? "Running..." : "Simulate: Recon → Canary Exfil"}
            </button>

            <button
              onClick={() => handleRunScenario("credential_stuffing_pivot")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-purple-500/15 border border-purple-400/40 px-3 py-1.5 text-xs font-medium text-purple-200 hover:bg-purple-500/25 disabled:opacity-50"
            >
              <Zap className="w-3.5 h-3.5" />
              {busyAction === "credential_stuffing_pivot" ? "Running..." : "Simulate: Brute-Force → Admin Pivot"}
            </button>

            <button
              onClick={() => handleRunScenario("benign_healthcheck_noise")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-700 disabled:opacity-50"
            >
              <Activity className="w-3.5 h-3.5" />
              {busyAction === "benign_healthcheck_noise" ? "Running..." : "Simulate: Benign Noise (FP Check)"}
            </button>

            <div className="h-7 w-px bg-slate-800 hidden sm:block mx-1" />

            <button
              onClick={() => handleLiveDecoyProbe("env")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500/15 border border-amber-400/40 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
            >
              <Crosshair className="w-3.5 h-3.5" />
              Live Probe: Decoy /.env Trap
            </button>

            <button
              onClick={() => handleLiveDecoyProbe("db_canary")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-red-500/15 border border-red-400/40 px-3 py-1.5 text-xs font-medium text-red-200 hover:bg-red-500/25 disabled:opacity-50"
            >
              <Database className="w-3.5 h-3.5" />
              Live Probe: Canary Reuse on Decoy DB
            </button>
          </div>

          {bannerMsg && (
            <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/30 px-3.5 py-2 text-xs text-cyan-200 font-mono">
              {bannerMsg}
            </div>
          )}
          {errorMsg && (
            <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-3.5 py-2 text-xs text-red-300 font-mono">
              {errorMsg}
            </div>
          )}
        </section>

        {/* KPI Cards */}
        <section className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Decoy Assets</span>
              <Server className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100">{assets.length}</span>
              <span className="text-xs font-mono text-cyan-400">{metrics.adaptedAssets} adapted</span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Canary Traps</span>
              <KeyRound className="w-4 h-4 text-red-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100">{canaries.length}</span>
              <span className="text-xs font-mono text-red-400">{metrics.triggeredCanaries} triggered</span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Active Incidents</span>
              <AlertTriangle className="w-4 h-4 text-amber-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100">{incidents.length}</span>
              <span className="text-xs font-mono text-amber-300">{metrics.criticalHighIncidents} high/crit</span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Noise Filtered</span>
              <Eye className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100">{metrics.noiseFiltered}</span>
              <span className="text-xs font-mono text-slate-400">low-risk suppressed</span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4 col-span-2 lg:col-span-1">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Adaptive Responses</span>
              <Sparkles className="w-4 h-4 text-purple-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100">{adaptations.length}</span>
              <span className="text-xs font-mono text-purple-300">
                {policies.filter((p) => p.enabled).length} policies active
              </span>
            </div>
          </div>
        </section>

        {/* Navigation Tabs */}
        <nav className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-2">
          {(
            [
              ["overview", "Command Overview", Shield],
              ["graph", "Behavioural Graph", GitBranch],
              ["incidents", "Incidents & Attack Stories", AlertTriangle],
              ["assets", "Decoy Assets & Canaries", Server],
              ["adaptations", "Adaptations & Policies", Sliders],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
                activeTab === id
                  ? "bg-cyan-500/15 text-cyan-300 border border-cyan-400/40"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent"
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {label}
            </button>
          ))}
        </nav>

        {/* Tab Content */}
        {activeTab === "overview" && (
          <div className="grid lg:grid-cols-12 gap-5">
            {/* Correlated Incidents */}
            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0B1120] p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Correlated Threat Incidents (SPOT → UNDERSTAND)</h2>
                <span className="font-mono text-[11px] text-slate-500">{incidents.length} total</span>
              </div>
              <div className="space-y-2.5 max-h-[540px] overflow-y-auto pr-1">
                {incidents.length === 0 ? (
                  <p className="text-xs text-slate-500 py-6 text-center">No incidents correlated yet.</p>
                ) : (
                  incidents.map((inc) => (
                    <button
                      key={inc.id}
                      onClick={() => {
                        setSelectedIncidentId(inc.id);
                        setActiveTab("incidents");
                      }}
                      className="w-full text-left rounded-lg border border-slate-800/90 bg-[#060911] hover:border-cyan-500/50 p-3.5 space-y-2 transition"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={inc.severity} />
                          <span className="font-mono text-[11px] text-cyan-400">RISK {inc.risk_score}</span>
                        </div>
                        <span className="font-mono text-[10px] uppercase text-slate-400">{inc.status}</span>
                      </div>
                      <div className="text-xs font-semibold text-slate-100">{inc.title}</div>
                      <p className="text-[11px] text-slate-400 line-clamp-2">{inc.summary}</p>
                      <div className="flex items-center justify-between text-[10px] font-mono text-purple-300 pt-1">
                        <span>Objective: {inc.suspected_objective.replace(/_/g, " ")}</span>
                        <span>Conf: {Math.round(inc.confidence * 100)}%</span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            </div>

            {/* Live Telemetry Stream */}
            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0B1120] p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">Live Deception Telemetry Stream</h2>
                <span className="font-mono text-[11px] text-slate-500">Latest {events.length} events</span>
              </div>
              <div className="space-y-2 max-h-[540px] overflow-y-auto pr-1">
                {events.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-lg border border-slate-800/80 bg-[#060911] px-3.5 py-2.5 text-xs flex flex-col gap-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={ev.severity} />
                        <span className="font-mono text-slate-200 font-medium">{ev.action}</span>
                        <span className="font-mono text-cyan-300">{ev.target_resource}</span>
                        <span
                          className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${
                            ev.telemetry_origin === "simulated_scenario"
                              ? "bg-purple-500/10 border-purple-500/30 text-purple-300"
                              : "bg-cyan-500/10 border-cyan-500/30 text-cyan-300"
                          }`}
                        >
                          {ev.telemetry_origin === "simulated_scenario" ? "SIMULATED" : ev.telemetry_origin.toUpperCase()}
                        </span>
                        {ev.canary_id && (
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-red-500/20 border border-red-500/40 text-red-300">
                            CANARY HIT
                          </span>
                        )}
                      </div>
                      <span className="font-mono text-[11px] text-slate-500">
                        {ev.source_ip} · score {ev.risk_score}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                      <span className="font-mono">
                        Rules: {(ev.matched_rules || []).map((r) => r.rule_id).join(", ") || "none"}
                      </span>
                      <span className="font-mono text-slate-500">{new Date(ev.timestamp).toLocaleTimeString()}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === "graph" && (
          <section className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Global Behavioural Intelligence Graph</h2>
                <p className="text-xs text-slate-400">
                  Correlates threat actors, deceptive assets, triggered canary credentials, and inferred objectives.
                </p>
              </div>
            </div>
            <BehaviouralGraph graph={graph} />
          </section>
        )}

        {activeTab === "incidents" && (
          <div className="grid lg:grid-cols-12 gap-5">
            <div className="lg:col-span-4 space-y-2.5">
              {incidents.map((inc) => (
                <button
                  key={inc.id}
                  onClick={() => setSelectedIncidentId(inc.id)}
                  className={`w-full text-left rounded-xl border p-3.5 space-y-1.5 transition ${
                    selectedIncidentId === inc.id
                      ? "border-cyan-400/60 bg-cyan-950/20"
                      : "border-slate-800 bg-[#0B1120] hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <SeverityBadge severity={inc.severity} />
                    <span className="font-mono text-[11px] text-slate-400">Risk {inc.risk_score}</span>
                  </div>
                  <div className="text-xs font-semibold text-slate-100">{inc.title}</div>
                  <div className="text-[11px] font-mono text-slate-500">
                    {inc.primary_actor_ip} · {inc.status}
                  </div>
                </button>
              ))}
            </div>
            <div className="lg:col-span-8">
              {selectedIncidentId ? (
                <IncidentDrawer incidentId={selectedIncidentId} onUpdated={refreshAll} />
              ) : (
                <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-8 text-center text-xs text-slate-500">
                  Select an incident on the left or run an attack simulation above.
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === "assets" && (
          <div className="grid lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 space-y-4">
              <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">Deceptive Assets Registry</h2>
                <div className="space-y-3">
                  {assets.map((asset) => (
                    <div
                      key={asset.id}
                      className="rounded-lg border border-slate-800 bg-[#060911] p-4 space-y-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <span className="font-semibold text-slate-100">{asset.name}</span>
                          <span className="ml-2 font-mono text-[11px] text-cyan-400">/{asset.endpoint_slug}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                            {asset.asset_type} · {asset.protocol}
                          </span>
                          <span
                            className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                              asset.status === "adapted"
                                ? "bg-purple-500/20 border-purple-400/40 text-purple-300"
                                : "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                            }`}
                          >
                            {asset.status}
                          </span>
                        </div>
                      </div>
                      <pre className="rounded bg-[#0B1120] border border-slate-800/80 p-2.5 text-[11px] font-mono text-slate-300 overflow-x-auto">
                        {JSON.stringify(asset.deception_profile, null, 2)}
                      </pre>
                    </div>
                  ))}
                </div>
              </div>

              <form onSubmit={handleCreateAsset} className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Deploy New Deceptive Asset
                </h3>
                <div className="grid sm:grid-cols-3 gap-2.5 text-xs">
                  <input
                    value={newAssetName}
                    onChange={(e) => setNewAssetName(e.target.value)}
                    placeholder="Asset Name (e.g. HR Payroll API)"
                    className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-slate-200 focus:border-cyan-500 focus:outline-none"
                    required
                  />
                  <input
                    value={newAssetSlug}
                    onChange={(e) => setNewAssetSlug(e.target.value)}
                    placeholder="slug (e.g. hr-payroll-api)"
                    className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
                    required
                  />
                  <select
                    value={newAssetType}
                    onChange={(e) => setNewAssetType(e.target.value)}
                    className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-slate-200 focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="api">API Decoy</option>
                    <option value="database">Database Decoy</option>
                    <option value="server">Server Decoy</option>
                    <option value="identity">Identity / SSO Decoy</option>
                  </select>
                </div>
                <button
                  type="submit"
                  className="rounded-lg bg-cyan-500/20 border border-cyan-400/40 px-4 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/30"
                >
                  Deploy Deceptive Asset
                </button>
              </form>
            </div>

            <div className="lg:col-span-5 space-y-4">
              <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">Canary Intelligence Vault</h2>
                <div className="space-y-2.5">
                  {canaries.map((c) => (
                    <div
                      key={c.id}
                      className="rounded-lg border border-slate-800 bg-[#060911] p-3.5 text-xs space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-100">{c.label}</span>
                        <span
                          className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                            c.trigger_count > 0
                              ? "bg-red-500/20 border-red-500/40 text-red-300"
                              : "bg-cyan-500/10 border-cyan-500/30 text-cyan-300"
                          }`}
                        >
                          {c.status} ({c.trigger_count} hits)
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-amber-300">{c.token_preview}</div>
                      <div className="text-[11px] text-slate-400 font-mono">Placed: {c.placement_location}</div>
                    </div>
                  ))}
                </div>
              </div>

              <form onSubmit={handleDeployCanary} className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Mint Synthetic Canary Credential
                </h3>
                <div className="space-y-2.5 text-xs">
                  <input
                    value={newCanaryLabel}
                    onChange={(e) => setNewCanaryLabel(e.target.value)}
                    placeholder="Label (e.g. CI/CD Deploy Token Lure)"
                    className="w-full rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-slate-200 focus:border-cyan-500 focus:outline-none"
                    required
                  />
                  <div className="grid grid-cols-2 gap-2.5">
                    <select
                      value={newCanaryType}
                      onChange={(e) => setNewCanaryType(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-slate-200"
                    >
                      <option value="api_key">API Key</option>
                      <option value="db_credential">DB Credential</option>
                      <option value="aws_style_key">Cloud IAM Key</option>
                      <option value="document">Canary Document</option>
                    </select>
                    <input
                      value={newCanaryLocation}
                      onChange={(e) => setNewCanaryLocation(e.target.value)}
                      placeholder="Placement path"
                      className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 font-mono text-slate-200"
                      required
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  className="rounded-lg bg-purple-500/20 border border-purple-400/40 px-4 py-1.5 text-xs font-medium text-purple-200 hover:bg-purple-500/30"
                >
                  Mint Canary Token
                </button>
                {createdCanarySecret && (
                  <div className="rounded bg-amber-950/30 border border-amber-500/40 p-2.5 font-mono text-[11px] text-amber-200 break-all">
                    Synthetic Token Value (test against any decoy endpoint): {createdCanarySecret}
                  </div>
                )}
              </form>
            </div>
          </div>
        )}

        {activeTab === "adaptations" && (
          <div className="grid lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-100">Configurable Deception Policies</h2>
              <div className="space-y-3">
                {policies.map((pol) => (
                  <div
                    key={pol.id}
                    className="rounded-lg border border-slate-800 bg-[#060911] p-3.5 text-xs space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-cyan-300">{pol.name}</span>
                      <button
                        onClick={() => handleTogglePolicy(pol)}
                        className={`font-mono text-[10px] uppercase px-2.5 py-1 rounded border ${
                          pol.enabled
                            ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                            : "bg-slate-800 border-slate-700 text-slate-400"
                        }`}
                      >
                        {pol.enabled ? "ENABLED" : "DISABLED"}
                      </button>
                    </div>
                    <p className="text-slate-400">{pol.description}</p>
                    <div className="font-mono text-[10px] text-slate-500">
                      Action: {String(pol.adaptation_action?.type)} · Cooldown: {pol.cooldown_seconds}s
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-100">Adaptive Deception Audit History</h2>
              <div className="space-y-3 max-h-[600px] overflow-y-auto pr-1">
                {adaptations.length === 0 ? (
                  <p className="text-xs text-slate-500 py-6 text-center">No deception adaptations executed yet.</p>
                ) : (
                  adaptations.map((ad) => (
                    <div
                      key={ad.id}
                      className="rounded-lg border border-slate-800 bg-[#060911] p-4 text-xs space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-purple-300">{ad.action_taken}</span>
                        <span className="font-mono text-[11px] text-slate-500">
                          {ad.triggered_by} · {new Date(ad.created_at).toLocaleTimeString()}
                        </span>
                      </div>
                      <p className="text-slate-300">{ad.reason}</p>
                      <div className="grid sm:grid-cols-2 gap-2.5 font-mono text-[10px]">
                        <div className="rounded bg-[#0B1120] border border-slate-800 p-2 overflow-x-auto">
                          <div className="text-slate-500 mb-1">PREVIOUS CONFIG</div>
                          <pre className="text-slate-400">{JSON.stringify(ad.previous_config, null, 2)}</pre>
                        </div>
                        <div className="rounded bg-[#0B1120] border border-purple-900/40 p-2 overflow-x-auto">
                          <div className="text-purple-400 mb-1">ADAPTED CONFIG</div>
                          <pre className="text-cyan-200">{JSON.stringify(ad.new_config, null, 2)}</pre>
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        )}
      </main>

      {/* Optional Operator Sign-In Modal */}
      {showLoginModal && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <form
            onSubmit={handleOperatorLogin}
            className="w-full max-w-sm rounded-xl border border-slate-700 bg-[#0B1120] p-5 space-y-4"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-100">Optional Operator Sign-In</h3>
              <button
                type="button"
                onClick={() => setShowLoginModal(false)}
                className="text-xs text-slate-500 hover:text-slate-200"
              >
                Close
              </button>
            </div>
            <p className="text-xs text-slate-400">
              Public Judge Mode is active so no login is needed. Operators can optionally sign in with RBAC credentials.
            </p>
            <input
              value={loginUser}
              onChange={(e) => setLoginUser(e.target.value)}
              placeholder="Username"
              className="w-full rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-xs text-slate-200"
            />
            <input
              type="password"
              value={loginPass}
              onChange={(e) => setLoginPass(e.target.value)}
              placeholder="Password"
              className="w-full rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-xs text-slate-200"
            />
            <button
              type="submit"
              className="w-full rounded-lg bg-cyan-500/20 border border-cyan-400/40 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-500/30"
            >
              Sign In
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
