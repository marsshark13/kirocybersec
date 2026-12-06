"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
import { relativeTime } from "@/lib/time";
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
import { ErrorBoundary, PanelErrorFallback } from "./ErrorBoundary";
import { IncidentDrawer } from "./IncidentDrawer";
import { LivePipelineFeed, type PipelineEvent } from "./LivePipelineFeed";
import { SeverityBadge } from "./SeverityBadge";

type TabId = "overview" | "graph" | "incidents" | "assets" | "adaptations";

// â”€â”€ Skeleton helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function Skeleton({ className }: { className?: string }) {
  return (
    <div
      className={`animate-pulse rounded bg-slate-800/60 ${className ?? ""}`}
    />
  );
}

function KpiSkeleton() {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4 space-y-2">
      <Skeleton className="h-3 w-20" />
      <Skeleton className="h-7 w-12" />
    </div>
  );
}

// â”€â”€ Risk score bar â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
function RiskBar({ score }: { score: number }) {
  const colour =
    score >= 80
      ? "bg-red-500"
      : score >= 55
      ? "bg-orange-500"
      : score >= 30
      ? "bg-amber-400"
      : "bg-cyan-500";
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1 rounded-full bg-slate-800">
        <div
          className={`h-1 rounded-full transition-all duration-700 ${colour}`}
          style={{ width: `${score}%` }}
        />
      </div>
      <span className="font-mono text-[11px] text-slate-400 w-8 text-right tabular-nums">
        {score}
      </span>
    </div>
  );
}

export function MirageDashboard() {
  const [initialLoaded, setInitialLoaded] = useState(false);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [assets, setAssets] = useState<DecoyAsset[]>([]);
  const [canaries, setCanaries] = useState<CanaryToken[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [graph, setGraph] = useState<BehaviouralGraphData>({
    nodes: [],
    edges: [],
  });
  const [policies, setPolicies] = useState<DeceptionPolicy[]>([]);
  const [adaptations, setAdaptations] = useState<AdaptationLog[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(
    null
  );
  const [newEventIds, setNewEventIds] = useState<Set<string>>(new Set());
  const [pipelineFeed, setPipelineFeed] = useState<PipelineEvent[]>([]);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);

  // Cold-start / backend waking up
  const [backendWaking, setBackendWaking] = useState(false);
  const retryCountRef = useRef(0);

  // Operator login modal
  const [showLoginModal, setShowLoginModal] = useState(false);
  const [operatorInfo, setOperatorInfo] = useState<{
    username: string;
    role: string;
    is_demo_session: boolean;
  } | null>(null);
  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("");
  const [loginError, setLoginError] = useState<string | null>(null);

  // Create Asset / Canary forms
  const [newAssetName, setNewAssetName] = useState("");
  const [newAssetSlug, setNewAssetSlug] = useState("");
  const [newAssetType, setNewAssetType] = useState("api");
  const [newCanaryLabel, setNewCanaryLabel] = useState("");
  const [newCanaryType, setNewCanaryType] = useState("api_key");
  const [newCanaryLocation, setNewCanaryLocation] = useState("");
  const [createdCanarySecret, setCreatedCanarySecret] = useState<string | null>(
    null
  );

  // Debounce ref for SSE-triggered refreshes
  const sseRefreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      const [h, me, a, c, e, inc, g, p, ad] = await Promise.all([
        api.health(),
        api.me().catch(() => null),
        api.listAssets(),
        api.listCanaries(),
        api.listEvents(80),
        api.listIncidents(),
        api.getOverviewGraph(),
        api.listPolicies(),
        api.listAdaptations(),
      ]);
      setHealth(h);
      if (me) setOperatorInfo(me);
      setAssets(a);
      setCanaries(c);

      setEvents((prev) => {
        const prevIds = new Set(prev.map((ev) => ev.id));
        const brandNew = new Set(
          e.filter((ev) => !prevIds.has(ev.id)).map((ev) => ev.id)
        );
        if (brandNew.size > 0) {
          setNewEventIds(brandNew);
          setTimeout(() => setNewEventIds(new Set()), 2500);
        }
        return e;
      });

      setIncidents(inc);
      setGraph(g);
      setPolicies(p);
      setAdaptations(ad);
      setSelectedIncidentId((prev) => prev || inc[0]?.id || null);
      setErrorMsg(null);
      setBackendWaking(false);
      retryCountRef.current = 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Cannot reach MIRAGE backend";
      // Detect cold-start (503, network error, or connection refused)
      const isColdStart =
        msg.includes("503") ||
        msg.includes("Failed to fetch") ||
        msg.includes("ECONNREFUSED") ||
        msg.includes("NetworkError");

      if (isColdStart && retryCountRef.current < 10) {
        retryCountRef.current += 1;
        setBackendWaking(true);
        setErrorMsg(null);
        // Exponential backoff: 3s, 5s, 8s, …
        const delay = Math.min(3000 + retryCountRef.current * 2000, 15000);
        setTimeout(() => refreshAll(), delay);
      } else {
        setBackendWaking(false);
        setErrorMsg(msg);
      }
    } finally {
      setInitialLoaded(true);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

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
            const p = parsed.payload ?? {};
            // Capture the full pipeline outcome for the live feed
            const card: PipelineEvent = {
              eventId: String(p.event_id ?? crypto.randomUUID()),
              ts: String(p.timestamp ?? new Date().toISOString()),
              sourceIp: String(p.source_ip ?? "unknown"),
              action: String(p.action ?? "event"),
              target: String(p.target_resource ?? ""),
              severity: String(p.severity ?? "info"),
              risk: Number(p.risk_score ?? 0),
              origin: String(p.telemetry_origin ?? "decoy_sensor"),
              rules: Array.isArray(p.matched_rules) ? p.matched_rules : [],
              incidentId: p.incident_id ?? null,
              incidentSeverity: p.incident_severity ?? null,
              incidentRisk: p.incident_risk_score ?? null,
              incidentObjective: p.incident_objective ?? null,
              canaryLabel: p.canary_label ?? null,
              adaptationActions: Array.isArray(p.adaptation_actions)
                ? p.adaptation_actions
                : [],
            };
            setPipelineFeed((prev) => [card, ...prev].slice(0, 8));

            if (sseRefreshTimer.current)
              clearTimeout(sseRefreshTimer.current);
            sseRefreshTimer.current = setTimeout(() => refreshAll(), 600);
          }
        } catch {
          // ignore keepalive pings
        }
      };
    } catch {
      setSseConnected(false);
    }
    return () => {
      es?.close();
      if (sseRefreshTimer.current) clearTimeout(sseRefreshTimer.current);
    };
  }, [refreshAll]);

  // â”€â”€ Handlers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  const handleRunScenario = async (scenarioId: string) => {
    setBusyAction(scenarioId);
    setBannerMsg(null);
    setErrorMsg(null);
    try {
      const res = await api.runScenario(scenarioId, undefined, 1.4);
      setBannerMsg(
        `"${res.scenario_name}" â€” ${res.events_generated} events Â· ` +
          `${res.incident_ids.length} incident(s) Â· ${res.canaries_triggered} canary hit(s) Â· ` +
          `${res.adaptations_triggered.length} adaptation(s).`
      );
      await refreshAll();
      if (res.incident_ids[0]) {
        setSelectedIncidentId(res.incident_ids[0]);
        if (res.incident_ids.length > 0) setActiveTab("incidents");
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
    setErrorMsg(null);
    try {
      if (kind === "env") {
        const res = await api.probeLiveDecoyEnv();
        setBannerMsg(
          `/.env probe captured (ev:${String(
            res._mirage_telemetry_event_id
          ).slice(0, 8)}). Canary returned: ${res.BILLING_API_KEY}`
        );
      } else {
        const res = await api.probeLiveDecoyDbWithCanary();
        setBannerMsg(
          `Canary reuse + SQLi captured (ev:${String(
            res._mirage_telemetry_event_id
          ).slice(0, 8)}).`
        );
      }
      await refreshAll();
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Live decoy probe failed"
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleTogglePolicy = async (policy: DeceptionPolicy) => {
    setErrorMsg(null);
    try {
      await api.togglePolicy(policy.id, !policy.enabled);
      await refreshAll();
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Failed to toggle policy"
      );
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAssetName.trim() || !newAssetSlug.trim()) return;
    setErrorMsg(null);
    try {
      await api.createAsset({
        name: newAssetName.trim(),
        asset_type: newAssetType,
        protocol: newAssetType === "database" ? "postgres" : "http",
        endpoint_slug: newAssetSlug
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9-]/g, "-"),
        exposure_level: "medium",
      });
      setNewAssetName("");
      setNewAssetSlug("");
      setBannerMsg("Deceptive asset deployed.");
      await refreshAll();
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Asset creation failed"
      );
    }
  };

  const handleDeployCanary = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newCanaryLabel.trim() || !newCanaryLocation.trim()) return;
    setErrorMsg(null);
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
      setBannerMsg(`Canary "${created.label}" deployed.`);
      await refreshAll();
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Canary deployment failed"
      );
    }
  };

  const handleOperatorLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError(null);
    try {
      const res = await api.login(loginUser, loginPass);
      setAuthToken(res.access_token);
      setShowLoginModal(false);
      setLoginPass("");
      setBannerMsg(`Signed in as ${res.username} (${res.role}).`);
      await refreshAll();
    } catch {
      setLoginError("Invalid credentials.");
    }
  };

  // â”€â”€ Derived metrics â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  const metrics = useMemo(() => {
    const adaptedAssets = assets.filter((a) => a.status === "adapted").length;
    const triggeredCanaries = canaries.filter(
      (c) => c.trigger_count > 0
    ).length;
    const criticalHighIncidents = incidents.filter(
      (i) => i.severity === "critical" || i.severity === "high"
    ).length;
    const noiseFiltered = events.filter(
      (e) => !e.incident_id && e.risk_score < 25
    ).length;
    return {
      adaptedAssets,
      triggeredCanaries,
      criticalHighIncidents,
      noiseFiltered,
    };
  }, [assets, canaries, incidents, events]);

  // ── Loading skeleton ─────────────────────────────────────────────────────────
  if (!initialLoaded) {
    return (
      <div className="min-h-screen bg-[#060911] text-slate-200 flex flex-col">
        <header className="border-b border-slate-800/90 bg-[#0B1120]/90 h-14" />
        <main className="flex-1 max-w-[1440px] w-full mx-auto px-5 py-5 space-y-5">
          {backendWaking && (
            <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 px-4 py-3 flex items-center gap-3 text-xs animate-fade-in-up">
              <span className="w-2 h-2 rounded-full bg-amber-400 live-dot shrink-0" />
              <span className="text-amber-200 font-mono">
                Backend is waking up (Render free tier cold start) — retrying automatically…
              </span>
            </div>
          )}
          <div className="rounded-xl border border-slate-800 bg-[#0B1120] h-24 animate-pulse" />
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
            {Array.from({ length: 5 }).map((_, i) => (
              <KpiSkeleton key={i} />
            ))}
          </div>
          <div className="grid lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0B1120] h-96 animate-pulse" />
            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0B1120] h-96 animate-pulse" />
          </div>
        </main>
      </div>
    );
  }

  // â”€â”€ Render â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
  return (
    <div className="min-h-screen bg-[#060911] text-slate-200 flex flex-col">
      {/* â”€â”€ Header â”€â”€ */}
      <header className="border-b border-slate-800/90 bg-[#0B1120]/95 backdrop-blur sticky top-0 z-30">
        {/* accent line */}
        <div className="h-[2px] w-full bg-gradient-to-r from-transparent via-cyan-500/60 to-transparent" />
        <div className="max-w-[1440px] mx-auto px-5 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500/20 to-purple-600/20 border border-cyan-400/30 flex items-center justify-center glow-cyan">
              <Crosshair className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-base font-bold tracking-widest text-slate-100 uppercase">
                  MIRAGE
                </h1>
                <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-400/25 text-cyan-400">
                  Signal in the Noise
                </span>
                {health?.public_demo_mode && (
                  <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-purple-500/10 border border-purple-400/25 text-purple-300">
                    Public Demo Â· No Login Required
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-500 mt-0.5">
                Don&apos;t just detect the threat â€” make the threat reveal itself.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span
              className={`inline-flex items-center gap-1.5 font-mono text-[11px] px-2.5 py-1 rounded-md border ${
                sseConnected
                  ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                  : "bg-slate-800/70 border-slate-700 text-slate-500"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  sseConnected ? "bg-emerald-400 live-dot" : "bg-slate-600"
                }`}
              />
              {sseConnected ? "LIVE" : "OFFLINE"}
            </span>

            {health && (
              <span className="font-mono text-[11px] px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-slate-400">
                {health.ai_provider_mode}
              </span>
            )}

            <button
              onClick={refreshAll}
              title="Refresh all data"
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-400 hover:border-cyan-500/40 hover:text-cyan-300 transition"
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
                className="inline-flex items-center gap-1.5 rounded-md border border-purple-500/35 bg-purple-500/10 px-2.5 py-1 font-mono text-[11px] text-purple-300 hover:bg-purple-500/15 transition"
              >
                <Lock className="w-3 h-3" />
                {operatorInfo?.username} Â· {operatorInfo?.role} Â· Sign out
              </button>
            ) : (
              <button
                onClick={() => setShowLoginModal(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-400 hover:text-slate-200 hover:border-slate-600 transition"
              >
                <Lock className="w-3 h-3" />
                Operator Login
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-[1440px] w-full mx-auto px-5 py-5 space-y-5">
        {/* â”€â”€ Sandbox Bar â”€â”€ */}
        <section className="rounded-xl border border-slate-800/80 bg-gradient-to-r from-[#0B1120] via-[#0d1428] to-[#0e1020] p-4 space-y-3">
          <div className="flex items-center gap-2.5">
            <Terminal className="w-4 h-4 text-cyan-400 shrink-0" />
            <span className="text-xs font-semibold tracking-wide text-slate-200">
              Threat &amp; Deception Sandbox
            </span>
            <span className="text-[11px] text-slate-500 hidden sm:block">
              Trigger a controlled scenario or probe a live decoy to see SPOT â†’ UNDERSTAND â†’ RESPOND in real time.
            </span>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => handleRunScenario("recon_to_canary_exfil")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/10 border border-cyan-400/35 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-40 transition"
            >
              <Play className="w-3.5 h-3.5" />
              {busyAction === "recon_to_canary_exfil"
                ? "Runningâ€¦"
                : "Recon â†’ Canary Exfil"}
            </button>

            <button
              onClick={() => handleRunScenario("credential_stuffing_pivot")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-purple-500/10 border border-purple-400/35 px-3 py-1.5 text-xs font-medium text-purple-200 hover:bg-purple-500/20 disabled:opacity-40 transition"
            >
              <Zap className="w-3.5 h-3.5" />
              {busyAction === "credential_stuffing_pivot"
                ? "Runningâ€¦"
                : "Brute-Force â†’ Admin Pivot"}
            </button>

            <button
              onClick={() => handleRunScenario("ssh_lateral_movement")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-orange-500/10 border border-orange-400/35 px-3 py-1.5 text-xs font-medium text-orange-200 hover:bg-orange-500/20 disabled:opacity-40 transition"
            >
              <Server className="w-3.5 h-3.5" />
              {busyAction === "ssh_lateral_movement"
                ? "Runningâ€¦"
                : "SSH Lateral Movement"}
            </button>

            <button
              onClick={() => handleRunScenario("benign_healthcheck_noise")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-700 disabled:opacity-40 transition"
            >
              <Activity className="w-3.5 h-3.5" />
              {busyAction === "benign_healthcheck_noise"
                ? "Runningâ€¦"
                : "Benign Noise (FP check)"}
            </button>

            <div className="h-7 w-px bg-slate-800 hidden sm:block self-center mx-1" />

            <button
              onClick={() => handleLiveDecoyProbe("env")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500/10 border border-amber-400/35 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/20 disabled:opacity-40 transition"
            >
              <Crosshair className="w-3.5 h-3.5" />
              Probe: Decoy /.env
            </button>

            <button
              onClick={() => handleLiveDecoyProbe("db_canary")}
              disabled={busyAction !== null}
              className="inline-flex items-center gap-1.5 rounded-lg bg-red-500/10 border border-red-400/35 px-3 py-1.5 text-xs font-medium text-red-200 hover:bg-red-500/20 disabled:opacity-40 transition"
            >
              <Database className="w-3.5 h-3.5" />
              Probe: Canary DB Reuse
            </button>
          </div>

          {bannerMsg && (
            <div className="rounded-lg border border-cyan-500/25 bg-cyan-950/25 px-3.5 py-2 text-xs text-cyan-200 font-mono leading-relaxed animate-fade-in-up">
              âœ“ {bannerMsg}
            </div>
          )}
          {errorMsg && (
            <div className="rounded-lg border border-red-500/35 bg-red-950/25 px-3.5 py-2 text-xs text-red-300 font-mono animate-fade-in-up">
              âœ— {errorMsg}
            </div>
          )}
        </section>

        {/* â”€â”€ KPI Cards â”€â”€ */}
        <section className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Decoy Assets</span>
              <Server className="w-3.5 h-3.5 text-cyan-400" />
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100 tabular-nums">
                {assets.length}
              </span>
              <span className="text-xs font-mono text-cyan-400">
                {metrics.adaptedAssets} adapted
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Canary Traps</span>
              <KeyRound className="w-3.5 h-3.5 text-red-400" />
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100 tabular-nums">
                {canaries.length}
              </span>
              <span
                className={`text-xs font-mono ${
                  metrics.triggeredCanaries > 0 ? "text-red-400" : "text-slate-600"
                }`}
              >
                {metrics.triggeredCanaries} triggered
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Active Incidents</span>
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100 tabular-nums">
                {incidents.length}
              </span>
              <span
                className={`text-xs font-mono ${
                  metrics.criticalHighIncidents > 0 ? "text-red-400" : "text-slate-600"
                }`}
              >
                {metrics.criticalHighIncidents} high/crit
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Noise Suppressed</span>
              <Eye className="w-3.5 h-3.5 text-slate-500" />
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100 tabular-nums">
                {metrics.noiseFiltered}
              </span>
              <span className="text-xs font-mono text-slate-500">events</span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-4 col-span-2 lg:col-span-1 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Adaptations</span>
              <Sparkles className="w-3.5 h-3.5 text-purple-400" />
            </div>
            <div className="mt-2.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-slate-100 tabular-nums">
                {adaptations.length}
              </span>
              <span className="text-xs font-mono text-purple-300">
                {policies.filter((p) => p.enabled).length} policies on
              </span>
            </div>
          </div>
        </section>

        {/* â”€â”€ Navigation Tabs â”€â”€ */}
        <nav className="flex flex-wrap gap-1.5 border-b border-slate-800/80 pb-2">
          {(
            [
              ["overview", "Overview", Shield],
              ["graph", "Behaviour Graph", GitBranch],
              ["incidents", "Incidents", AlertTriangle],
              ["assets", "Assets & Canaries", Server],
              ["adaptations", "Adaptations", Sliders],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
                activeTab === id
                  ? "bg-cyan-500/12 text-cyan-300 border border-cyan-400/35"
                  : "text-slate-500 hover:text-slate-200 hover:bg-slate-900/60 border border-transparent"
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {label}
              {id === "incidents" && incidents.length > 0 && (
                <span
                  className={`font-mono text-[10px] px-1.5 py-0.5 rounded-full ${
                    metrics.criticalHighIncidents > 0
                      ? "bg-red-500/20 text-red-300"
                      : "bg-slate-800 text-slate-400"
                  }`}
                >
                  {incidents.length}
                </span>
              )}
            </button>
          ))}
        </nav>

        {/* â”€â”€ Tab: Overview â”€â”€ */}
        {activeTab === "overview" && (
          <div className="space-y-5 animate-fade-in-up">
            <LivePipelineFeed items={pipelineFeed} live={sseConnected} />
            <div className="grid lg:grid-cols-12 gap-5">
            {/* Incidents column */}
            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0B1120] p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">
                  Threat Incidents
                </h2>
                <span className="font-mono text-[10px] text-slate-600 uppercase tracking-wider">
                  SPOT â†’ UNDERSTAND
                </span>
              </div>
              <div className="space-y-2.5 max-h-[540px] overflow-y-auto pr-1">
                {incidents.length === 0 ? (
                  <div className="py-12 text-center space-y-3">
                    <div className="w-10 h-10 mx-auto rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
                      <Shield className="w-5 h-5 text-slate-600" />
                    </div>
                    <p className="text-xs text-slate-500">
                      No incidents yet â€” run a scenario above.
                    </p>
                  </div>
                ) : (
                  incidents.map((inc) => (
                    <button
                      key={inc.id}
                      onClick={() => {
                        setSelectedIncidentId(inc.id);
                        setActiveTab("incidents");
                      }}
                      className="w-full text-left rounded-lg border border-slate-800/80 bg-[#060911] hover:border-cyan-500/40 hover:bg-cyan-950/10 p-3.5 space-y-2.5 transition"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <SeverityBadge severity={inc.severity} />
                        <span className="font-mono text-[10px] uppercase text-slate-600">
                          {inc.status}
                        </span>
                      </div>
                      <div className="text-xs font-semibold text-slate-100 leading-snug">
                        {inc.title}
                      </div>
                      <RiskBar score={inc.risk_score} />
                      <div className="flex items-center justify-between text-[10px] font-mono">
                        <span className="text-purple-300">
                          {inc.suspected_objective.replace(/_/g, " ")}
                        </span>
                        <span className="text-slate-600">
                          conf {Math.round(inc.confidence * 100)}%
                        </span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            </div>

            {/* Event stream column */}
            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0B1120] p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">
                  Deception Telemetry
                </h2>
                <span className="font-mono text-[11px] text-slate-600">
                  latest {events.length}
                </span>
              </div>
              <div className="space-y-1.5 max-h-[540px] overflow-y-auto pr-1">
                {events.length === 0 ? (
                  <div className="py-12 text-center space-y-3">
                    <div className="w-10 h-10 mx-auto rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
                      <Activity className="w-5 h-5 text-slate-600" />
                    </div>
                    <p className="text-xs text-slate-500">
                      Waiting for telemetry. Probe a decoy or run a scenario.
                    </p>
                  </div>
                ) : (
                  events.map((ev) => (
                    <div
                      key={ev.id}
                      className={`rounded-lg border px-3.5 py-2.5 text-xs flex flex-col gap-1.5 transition-all duration-500 ${
                        newEventIds.has(ev.id)
                          ? "border-cyan-500/50 bg-cyan-950/15"
                          : "border-slate-800/70 bg-[#060911]"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={ev.severity} />
                          <span className="font-mono text-slate-200 font-medium">
                            {ev.action}
                          </span>
                          <span className="font-mono text-cyan-300">
                            {ev.target_resource}
                          </span>
                          <span
                            className={`font-mono text-[10px] px-1.5 py-0.5 rounded border ${
                              ev.telemetry_origin === "simulated_scenario"
                                ? "bg-purple-500/10 border-purple-500/25 text-purple-300"
                                : ev.telemetry_origin === "opencanary"
                                ? "bg-orange-500/10 border-orange-500/25 text-orange-300"
                                : "bg-cyan-500/10 border-cyan-500/25 text-cyan-300"
                            }`}
                          >
                            {ev.telemetry_origin === "simulated_scenario"
                              ? "SIM"
                              : ev.telemetry_origin.toUpperCase()}
                          </span>
                          {ev.canary_id && (
                            <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-red-500/15 border border-red-500/35 text-red-300 animate-pulse">
                              âš¡ CANARY HIT
                            </span>
                          )}
                        </div>
                        <span className="font-mono text-[11px] text-slate-600">
                          {ev.source_ip}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <span className="font-mono text-slate-600">
                          {(ev.matched_rules || [])
                            .map((r) => r.rule_id)
                            .join(", ") || "no rules matched"}
                        </span>
                        <div className="flex items-center gap-2">
                          <span
                            className={`font-mono text-[11px] font-semibold tabular-nums ${
                              ev.risk_score >= 80
                                ? "text-red-400"
                                : ev.risk_score >= 55
                                ? "text-orange-400"
                                : ev.risk_score >= 30
                                ? "text-amber-400"
                                : "text-slate-600"
                            }`}
                          >
                            {ev.risk_score}
                          </span>
                          <span className="text-slate-700 font-mono">
                            {relativeTime(ev.timestamp)}
                          </span>
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
            </div>
          </div>
        )}

        {/* â”€â”€ Tab: Graph â”€â”€ */}
        {activeTab === "graph" && (
          <section className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-4 animate-fade-in-up">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Global Behaviour Graph
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Correlates threat actors, deceptive assets, triggered canary credentials, and inferred objectives across all incidents.
              </p>
            </div>
            <ErrorBoundary fallback={<PanelErrorFallback />}>
              <BehaviouralGraph graph={graph} />
            </ErrorBoundary>
          </section>
        )}

        {/* â”€â”€ Tab: Incidents â”€â”€ */}
        {activeTab === "incidents" && (
          <div className="grid lg:grid-cols-12 gap-5 animate-fade-in-up">
            <div className="lg:col-span-4 space-y-2">
              {incidents.length === 0 ? (
                <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-8 text-center space-y-3">
                  <div className="w-10 h-10 mx-auto rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
                    <Shield className="w-5 h-5 text-slate-600" />
                  </div>
                  <p className="text-xs text-slate-500">No incidents yet.</p>
                </div>
              ) : (
                incidents.map((inc) => (
                  <button
                    key={inc.id}
                    onClick={() => setSelectedIncidentId(inc.id)}
                    className={`w-full text-left rounded-xl border p-3.5 space-y-2 transition ${
                      selectedIncidentId === inc.id
                        ? "border-cyan-400/50 bg-cyan-950/15"
                        : "border-slate-800 bg-[#0B1120] hover:border-slate-700 hover:bg-slate-900/40"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <SeverityBadge severity={inc.severity} />
                      <span className="font-mono text-[10px] text-slate-600 uppercase">
                        {inc.status}
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-slate-100 leading-snug">
                      {inc.title}
                    </div>
                    <RiskBar score={inc.risk_score} />
                    <div className="text-[11px] font-mono text-slate-600">
                      {inc.primary_actor_ip} Â· {relativeTime(inc.last_seen_at)}
                    </div>
                  </button>
                ))
              )}
            </div>
            <div className="lg:col-span-8">
              {selectedIncidentId ? (
                <ErrorBoundary fallback={<PanelErrorFallback />}>
                  <IncidentDrawer
                    incidentId={selectedIncidentId}
                    onUpdated={refreshAll}
                  />
                </ErrorBoundary>
              ) : (
                <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-8 text-center text-xs text-slate-500">
                  Select an incident to investigate.
                </div>
              )}
            </div>
          </div>
        )}

        {/* â”€â”€ Tab: Assets â”€â”€ */}
        {activeTab === "assets" && (
          <div className="grid lg:grid-cols-12 gap-5 animate-fade-in-up">
            <div className="lg:col-span-7 space-y-4">
              {/* Asset registry */}
              <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">
                  Deceptive Assets
                </h2>
                <div className="space-y-3">
                  {assets.map((asset) => (
                    <div
                      key={asset.id}
                      className="rounded-lg border border-slate-800 bg-[#060911] p-4 space-y-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <span className="font-semibold text-slate-100">
                            {asset.name}
                          </span>
                          <span className="ml-2 font-mono text-[11px] text-cyan-400">
                            /{asset.endpoint_slug}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-slate-800 text-slate-400">
                            {asset.asset_type} Â· {asset.protocol}
                          </span>
                          <span
                            className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                              asset.status === "adapted"
                                ? "bg-purple-500/15 border-purple-400/35 text-purple-300"
                                : asset.status === "quarantined"
                                ? "bg-red-500/15 border-red-400/35 text-red-300"
                                : asset.status === "disabled"
                                ? "bg-slate-700/60 border-slate-600 text-slate-500"
                                : "bg-emerald-500/10 border-emerald-500/35 text-emerald-300"
                            }`}
                          >
                            {asset.status}
                          </span>
                          <span
                            className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded ${
                              asset.exposure_level === "high"
                                ? "bg-red-500/10 text-red-400"
                                : asset.exposure_level === "medium"
                                ? "bg-amber-500/10 text-amber-400"
                                : "bg-slate-800 text-slate-500"
                            }`}
                          >
                            {asset.exposure_level} exposure
                          </span>
                        </div>
                      </div>
                      <pre className="rounded bg-[#0B1120] border border-slate-800/70 p-2.5 text-[11px] font-mono text-slate-400 overflow-x-auto">
                        {JSON.stringify(asset.deception_profile, null, 2)}
                      </pre>
                    </div>
                  ))}
                </div>
              </div>

              {/* Deploy new asset */}
              <form
                onSubmit={handleCreateAsset}
                className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3"
              >
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Deploy New Asset
                </h3>
                <div className="grid sm:grid-cols-3 gap-2.5 text-xs">
                  <input
                    value={newAssetName}
                    onChange={(e) => setNewAssetName(e.target.value)}
                    placeholder="Name (e.g. HR Payroll API)"
                    className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                    required
                  />
                  <input
                    value={newAssetSlug}
                    onChange={(e) => setNewAssetSlug(e.target.value)}
                    placeholder="slug (e.g. hr-payroll)"
                    className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 font-mono text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                    required
                  />
                  <select
                    value={newAssetType}
                    onChange={(e) => setNewAssetType(e.target.value)}
                    className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-slate-200 focus:border-cyan-500/60 focus:outline-none transition"
                  >
                    <option value="api">API Decoy</option>
                    <option value="database">Database Decoy</option>
                    <option value="server">Server Decoy</option>
                    <option value="identity">Identity / SSO Decoy</option>
                  </select>
                </div>
                <button
                  type="submit"
                  className="rounded-lg bg-cyan-500/15 border border-cyan-400/35 px-4 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 transition"
                >
                  Deploy
                </button>
              </form>
            </div>

            {/* Canary vault */}
            <div className="lg:col-span-5 space-y-4">
              <div className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-100">
                  Canary Vault
                </h2>
                {canaries.length === 0 ? (
                  <div className="py-10 text-center space-y-3">
                    <div className="w-10 h-10 mx-auto rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
                      <KeyRound className="w-5 h-5 text-slate-600" />
                    </div>
                    <p className="text-xs text-slate-500">
                      No canary tokens deployed.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {canaries.map((c) => (
                      <div
                        key={c.id}
                        className={`rounded-lg border bg-[#060911] p-3.5 text-xs space-y-1.5 transition ${
                          c.trigger_count > 0
                            ? "border-red-500/35"
                            : "border-slate-800"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-100">
                            {c.label}
                          </span>
                          <span
                            className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                              c.trigger_count > 0
                                ? "bg-red-500/15 border-red-500/35 text-red-300"
                                : "bg-cyan-500/10 border-cyan-500/25 text-cyan-300"
                            }`}
                          >
                            {c.status} Â· {c.trigger_count} hits
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-amber-300">
                          {c.token_preview}
                        </div>
                        <div className="font-mono text-[11px] text-slate-600">
                          {c.placement_location}
                        </div>
                        {c.last_triggered_at && (
                          <div className="font-mono text-[10px] text-red-400">
                            Last hit {relativeTime(c.last_triggered_at)}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Mint canary */}
              <form
                onSubmit={handleDeployCanary}
                className="rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3"
              >
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Mint Canary Credential
                </h3>
                <div className="space-y-2.5 text-xs">
                  <input
                    value={newCanaryLabel}
                    onChange={(e) => setNewCanaryLabel(e.target.value)}
                    placeholder="Label (e.g. CI/CD Deploy Token)"
                    className="w-full rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                    required
                  />
                  <div className="grid grid-cols-2 gap-2.5">
                    <select
                      value={newCanaryType}
                      onChange={(e) => setNewCanaryType(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-slate-200 focus:border-cyan-500/60 focus:outline-none transition"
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
                      className="rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 font-mono text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                      required
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  className="rounded-lg bg-purple-500/15 border border-purple-400/35 px-4 py-1.5 text-xs font-medium text-purple-200 hover:bg-purple-500/25 transition"
                >
                  Mint Token
                </button>
                {createdCanarySecret && (
                  <div className="rounded bg-amber-950/25 border border-amber-500/35 p-2.5 font-mono text-[11px] text-amber-200 break-all animate-fade-in-up">
                    <span className="text-amber-400 font-semibold">
                      Synthetic token
                    </span>{" "}
                    (use against any decoy endpoint):{" "}
                    {createdCanarySecret}
                  </div>
                )}
              </form>
            </div>
          </div>
        )}

        {/* â”€â”€ Tab: Adaptations â”€â”€ */}
        {activeTab === "adaptations" && (
          <div className="grid lg:grid-cols-12 gap-5 animate-fade-in-up">
            {/* Policies */}
            <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-100">
                Deception Policies
              </h2>
              {policies.length === 0 ? (
                <div className="py-8 text-center space-y-3">
                  <div className="w-10 h-10 mx-auto rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
                    <Sliders className="w-5 h-5 text-slate-600" />
                  </div>
                  <p className="text-xs text-slate-500">No policies loaded.</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {policies.map((pol) => (
                    <div
                      key={pol.id}
                      className="rounded-lg border border-slate-800 bg-[#060911] p-3.5 text-xs space-y-2"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-cyan-300">
                          {pol.name}
                        </span>
                        <button
                          onClick={() => handleTogglePolicy(pol)}
                          className={`font-mono text-[10px] uppercase px-2.5 py-1 rounded border transition ${
                            pol.enabled
                              ? "bg-emerald-500/10 border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/20"
                              : "bg-slate-800/60 border-slate-700 text-slate-500 hover:bg-slate-700/60"
                          }`}
                        >
                          {pol.enabled ? "â— ON" : "â—‹ OFF"}
                        </button>
                      </div>
                      <p className="text-slate-400 leading-relaxed">
                        {pol.description}
                      </p>
                      <div className="flex items-center gap-3 font-mono text-[10px] text-slate-600">
                        <span>
                          action:{" "}
                          <span className="text-purple-300">
                            {String(pol.adaptation_action?.type)}
                          </span>
                        </span>
                        <span>cooldown: {pol.cooldown_seconds}s</span>
                        <span>priority: {pol.priority}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Adaptation audit log */}
            <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0B1120] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100">
                  Adaptation History
                </h2>
                <span className="font-mono text-[11px] text-slate-600">
                  {adaptations.length} recorded
                </span>
              </div>

              {adaptations.length === 0 ? (
                <div className="py-12 text-center space-y-3">
                  <div className="w-10 h-10 mx-auto rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
                    <Sparkles className="w-5 h-5 text-slate-600" />
                  </div>
                  <p className="text-xs text-slate-500">
                    No adaptations triggered yet.
                  </p>
                  <p className="text-[11px] text-slate-600">
                    Run an attack scenario â€” the deception engine will respond automatically.
                  </p>
                </div>
              ) : (
                <div className="space-y-3 max-h-[600px] overflow-y-auto pr-1">
                  {adaptations.map((ad) => (
                    <div
                      key={ad.id}
                      className="rounded-lg border border-slate-800 bg-[#060911] p-4 text-xs space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-purple-300">
                          {ad.action_taken}
                        </span>
                        <div className="flex items-center gap-2 font-mono text-[11px] text-slate-600">
                          <span>{ad.triggered_by}</span>
                          <span>Â·</span>
                          <span>{relativeTime(ad.created_at)}</span>
                        </div>
                      </div>
                      <p className="text-slate-300 leading-relaxed">
                        {ad.reason}
                      </p>
                      <div className="grid sm:grid-cols-2 gap-2.5 font-mono text-[10px]">
                        <div className="rounded bg-[#0B1120] border border-slate-800 p-2 overflow-x-auto">
                          <div className="text-slate-600 mb-1 uppercase tracking-wider">
                            Before
                          </div>
                          <pre className="text-slate-400">
                            {JSON.stringify(ad.previous_config, null, 2)}
                          </pre>
                        </div>
                        <div className="rounded bg-[#0B1120] border border-purple-900/35 p-2 overflow-x-auto">
                          <div className="text-purple-400 mb-1 uppercase tracking-wider">
                            After
                          </div>
                          <pre className="text-cyan-200">
                            {JSON.stringify(ad.new_config, null, 2)}
                          </pre>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </main>

      {/* â”€â”€ Operator Login Modal â”€â”€ */}
      {showLoginModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleOperatorLogin}
            className="w-full max-w-sm rounded-xl border border-slate-700/80 bg-[#0B1120] p-6 space-y-4 shadow-2xl animate-fade-in-up"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="w-7 h-7 rounded-lg bg-cyan-500/15 border border-cyan-400/30 flex items-center justify-center">
                  <Lock className="w-3.5 h-3.5 text-cyan-400" />
                </div>
                <h3 className="text-sm font-semibold text-slate-100">
                  Operator Sign-In
                </h3>
              </div>
              <button
                type="button"
                onClick={() => {
                  setShowLoginModal(false);
                  setLoginError(null);
                }}
                className="text-xs text-slate-600 hover:text-slate-200 font-mono transition"
              >
                âœ•
              </button>
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              Public demo mode is active â€” login is optional. Sign in with RBAC credentials for full write access.
            </p>
            <div className="space-y-2.5">
              <input
                value={loginUser}
                onChange={(e) => setLoginUser(e.target.value)}
                placeholder="Username"
                className="w-full rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-xs text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                autoComplete="username"
              />
              <input
                type="password"
                value={loginPass}
                onChange={(e) => setLoginPass(e.target.value)}
                placeholder="Password"
                className="w-full rounded-lg border border-slate-700 bg-[#060911] px-3 py-2 text-xs text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                autoComplete="current-password"
              />
            </div>
            {loginError && (
              <p className="text-xs text-red-400 font-mono animate-fade-in-up">
                {loginError}
              </p>
            )}
            <button
              type="submit"
              className="w-full rounded-lg bg-cyan-500/15 border border-cyan-400/35 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 transition"
            >
              Sign In
            </button>
            <p className="text-[11px] text-slate-600 text-center font-mono">
              demo: admin / mirage-admin-demo!
            </p>
          </form>
        </div>
      )}
    </div>
  );
}
