"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  Crosshair,
  Fish,
  GitBranch,
  KeyRound,
  Lock,
  Map as MapIcon,
  Play,
  RefreshCw,
  Server,
  Shield,
} from "lucide-react";

import { API_BASE, api, getAuthToken, setAuthToken } from "@/lib/api";
import { relativeTime } from "@/lib/time";
import type {
  AdaptationLog,
  BehaviouralGraph as BehaviouralGraphData,
  CanaryToken,
  DecoyAsset,
  DeceptionPolicy,
  HealthStatus,
  Incident,
  SecurityEvent,
} from "@/lib/types";
import { BehaviouralGraph } from "./BehaviouralGraph";
import { ErrorBoundary, PanelErrorFallback } from "./ErrorBoundary";
import { IncidentDrawer } from "./IncidentDrawer";
import { LivePipelineFeed, type PipelineEvent } from "./LivePipelineFeed";
import { SeverityBadge } from "./SeverityBadge";

type TabId = "alerts" | "map" | "targets";

// Scenarios shown to the user in plain language; ids are backend identifiers.
const SCENARIOS: { id: string; plain: string; hint: string }[] = [
  {
    id: "ssh_lateral_movement",
    plain: "Attacker breaks into a fake server",
    hint: "Brute-forces the SSH bastion, steals a planted password, escalates",
  },
  {
    id: "recon_to_canary_exfil",
    plain: "Attacker snoops around and takes the bait",
    hint: "Probes a fake API, finds a planted password, tries it on a fake database",
  },
  {
    id: "credential_stuffing_pivot",
    plain: "Attacker guesses passwords on a fake login page",
    hint: "Repeated login attempts, then tries to reach an admin panel",
  },
  {
    id: "benign_healthcheck_noise",
    plain: "Check for false alarms",
    hint: "Routine scanner traffic — MIRAGE should ignore all of it",
  },
];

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

// ── Small shared pieces ───────────────────────────────────────────────────────
function Skeleton({ className }: { className?: string }) {
  return (
    <div
      className={`animate-pulse rounded bg-slate-800/60 ${className ?? ""}`}
    />
  );
}

function KpiSkeleton() {
  return (
    <div className="rounded-xl border border-slate-800 panel-glass p-4 space-y-2">
      <Skeleton className="h-3 w-20" />
      <Skeleton className="h-7 w-12" />
    </div>
  );
}

function DangerLevel({ score }: { score: number }) {
  const colour =
    score >= 80
      ? "bg-red-500"
      : score >= 55
      ? "bg-orange-500"
      : score >= 30
      ? "bg-amber-400"
      : "bg-slate-600";
  const label =
    score >= 80
      ? "Critical"
      : score >= 55
      ? "High"
      : score >= 30
      ? "Moderate"
      : "Low";
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1.5 rounded-full bg-slate-800">
        <div
          className={`h-1.5 rounded-full transition-all duration-700 ${colour}`}
          style={{ width: `${score}%` }}
        />
      </div>
      <span className="text-xs text-slate-400 w-16 text-right">
        {label} ({score})
      </span>
    </div>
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
    <div className="pt-2">
      <button
        onClick={() => setOpen(!open)}
        className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-slate-300 transition"
      >
        <ChevronDown
          className={`w-3.5 h-3.5 transition-transform ${open ? "rotate-180" : ""}`}
        />
        {open ? "Hide advanced" : title}
      </button>
      {open && <div className="mt-3 space-y-3 animate-fade-in-up">{children}</div>}
    </div>
  );
}

export function MirageDashboard() {
  const [initialLoaded, setInitialLoaded] = useState(false);
  const [activeTab, setActiveTab] = useState<TabId>("alerts");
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
  const [pipelineFeed, setPipelineFeed] = useState<PipelineEvent[]>([]);
  const [scenarioOpen, setScenarioOpen] = useState(false);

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

  // Close the scenario dropdown when clicking anywhere else
  useEffect(() => {
    if (!scenarioOpen) return;
    const close = () => setScenarioOpen(false);
    window.addEventListener("click", close);
    return () => window.removeEventListener("click", close);
  }, [scenarioOpen]);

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
      setEvents(e);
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
      const isColdStart =
        msg.includes("503") ||
        msg.includes("Failed to fetch") ||
        msg.includes("ECONNREFUSED") ||
        msg.includes("NetworkError");

      if (isColdStart && retryCountRef.current < 10) {
        retryCountRef.current += 1;
        setBackendWaking(true);
        setErrorMsg(null);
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

  // ── Handlers ─────────────────────────────────────────────────────────────────

  const handleRunScenario = async (scenarioId: string) => {
    setBusyAction(scenarioId);
    setBannerMsg(null);
    setErrorMsg(null);
    setScenarioOpen(false);
    try {
      const res = await api.runScenario(scenarioId, undefined, 1.4);
      const plain = SCENARIOS.find((s) => s.id === scenarioId)?.plain ?? res.scenario_name;
      setBannerMsg(
        `Demo finished: "${plain}" — ${res.incident_ids.length} attack alert(s) raised, ` +
          `${res.canaries_triggered} bait password(s) stolen, ${res.adaptations_triggered.length} trap change(s).`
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
    setErrorMsg(null);
    try {
      if (kind === "env") {
        await api.probeLiveDecoyEnv();
        setBannerMsg(
          "Someone just looked at a fake secrets file — MIRAGE caught it instantly."
        );
      } else {
        await api.probeLiveDecoyDbWithCanary();
        setBannerMsg(
          "A planted password was used on a fake database — caught and traced."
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
      setBannerMsg("New fake target deployed.");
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
      setBannerMsg(`Bait "${created.label}" planted.`);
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
      setBannerMsg(`Signed in as ${res.username}.`);
      await refreshAll();
    } catch {
      setLoginError("Invalid credentials.");
    }
  };

  // ── Derived metrics ──────────────────────────────────────────────────────────
  const metrics = useMemo(() => {
    const triggeredCanaries = canaries.filter(
      (c) => c.trigger_count > 0
    ).length;
    const seriousIncidents = incidents.filter(
      (i) => i.severity === "critical" || i.severity === "high"
    ).length;
    const noiseFiltered = events.filter(
      (e) => !e.incident_id && e.risk_score < 25
    ).length;
    const trapChanges = adaptations.length;
    return { triggeredCanaries, seriousIncidents, noiseFiltered, trapChanges };
  }, [canaries, incidents, events, adaptations]);

  // ── Loading skeleton ─────────────────────────────────────────────────────────
  if (!initialLoaded) {
    return (
      <div className="min-h-screen bg-transparent text-slate-200 flex flex-col">
        <header className="border-b border-slate-800/90 panel-glass h-14" />
        <main className="flex-1 max-w-[1100px] w-full mx-auto px-5 py-5 space-y-5">
          {backendWaking && (
            <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 px-4 py-3 flex items-center gap-3 text-sm animate-fade-in-up">
              <span className="w-2 h-2 rounded-full bg-amber-400 live-dot shrink-0" />
              <span className="text-amber-200">
                Connecting to MIRAGE… retrying automatically.
              </span>
            </div>
          )}
          <div className="rounded-xl border border-slate-800 panel-glass h-24 animate-pulse" />
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
            {Array.from({ length: 4 }).map((_, i) => (
              <KpiSkeleton key={i} />
            ))}
          </div>
          <div className="rounded-xl border border-slate-800 panel-glass h-96 animate-pulse" />
        </main>
      </div>
    );
  }

  const selectedIncident = incidents.find((i) => i.id === selectedIncidentId);

  // ── Render ───────────────────────────────────────────────────────────────────
  return (
    <div className="min-h-screen bg-transparent text-slate-200 flex flex-col">
      {/* ── Header ── */}
      <header className="border-b border-slate-800/90 panel-glass backdrop-blur sticky top-0 z-30">
        <div className="h-[2px] w-full bg-gradient-to-r from-transparent via-cyan-400/80 via-sky-400/40 to-transparent shadow-[0_0_12px_rgba(34,211,238,0.6)]" />
        <div className="max-w-[1100px] mx-auto px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500/20 to-purple-600/20 border border-cyan-400/30 flex items-center justify-center glow-cyan">
              <Crosshair className="w-5 h-5 text-cyan-400" />
            </div>
            <div className="min-w-0">
              <h1 className="text-base font-bold tracking-wide text-slate-100">
                MIRAGE
              </h1>
              <p className="text-xs text-slate-500 hidden sm:block truncate">
                We set fake targets. Attackers take the bait. You see everything.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 text-sm shrink-0">
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-xs ${
                sseConnected
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300 shadow-[0_0_12px_rgba(52,211,153,0.25)]"
                  : "bg-slate-800/70 border-slate-700 text-slate-500"
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  sseConnected ? "bg-emerald-400 live-dot" : "bg-slate-600"
                }`}
              />
              {sseConnected ? "Live" : "Offline"}
            </span>

            <button
              onClick={refreshAll}
              title="Refresh data"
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
                className="inline-flex items-center gap-1.5 rounded-md border border-purple-500/35 bg-purple-500/10 px-2.5 py-1 text-xs text-purple-300 hover:bg-purple-500/15 transition"
              >
                <Lock className="w-3 h-3" />
                {operatorInfo?.username} · Sign out
              </button>
            ) : (
              <button
                onClick={() => setShowLoginModal(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-400 hover:text-slate-200 hover:border-slate-600 transition"
              >
                <Lock className="w-3 h-3" />
                Sign in
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-[1100px] w-full mx-auto px-5 py-5 space-y-5">
        {/* ── Demo attack launcher ── */}
        <section className="rounded-xl border border-slate-800/80 bg-gradient-to-r from-[#071124] via-[#0a1630] to-[#0c1029] p-4 space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            {/* Simulate attack dropdown */}
            <div className="relative">
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  setScenarioOpen(!scenarioOpen);
                }}
                disabled={busyAction !== null}
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-500/15 border border-cyan-400/40 px-4 py-2 text-sm font-medium text-cyan-200 hover:bg-cyan-500/25 hover:shadow-glow-cyan disabled:opacity-40 transition"
              >
                <Play className="w-4 h-4" />
                {busyAction && busyAction !== "env" && busyAction !== "db_canary"
                  ? "Running attack…"
                  : "Simulate an attack"}
                <ChevronDown className="w-4 h-4" />
              </button>
              {scenarioOpen && (
                <div className="absolute left-0 top-full mt-2 w-72 sm:w-80 max-w-[calc(100vw-2.5rem)] rounded-xl border border-slate-700 panel-glass shadow-2xl z-40 overflow-hidden animate-fade-in-up">
                  {SCENARIOS.map((s) => (
                    <button
                      key={s.id}
                      onClick={(e) => {
                        e.stopPropagation();
                        handleRunScenario(s.id);
                      }}
                      className="w-full text-left px-4 py-3 hover:bg-slate-800/60 border-b border-slate-800/60 last:border-b-0 transition"
                    >
                      <div className="text-sm font-medium text-slate-100">
                        {s.plain}
                      </div>
                      <div className="text-xs text-slate-500 mt-0.5">
                        {s.hint}
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <p className="text-xs text-slate-500 flex-1 min-w-[200px]">
              Watch MIRAGE catch a fake attacker step by step — nothing real is
              harmed.
            </p>
          </div>

          {bannerMsg && (
            <div className="rounded-lg border border-cyan-500/25 bg-cyan-950/25 px-3.5 py-2 text-sm text-cyan-200 animate-fade-in-up">
              ✓ {bannerMsg}
            </div>
          )}
          {errorMsg && (
            <div className="rounded-lg border border-red-500/35 bg-red-950/25 px-3.5 py-2 text-sm text-red-300 animate-fade-in-up">
              ✗ {errorMsg}
            </div>
          )}
        </section>

        {/* ── KPI cards ── */}
        <section className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
          <div className="rounded-xl border border-slate-800 panel-glass p-4 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-sm text-slate-500">
              <span>Open attacks</span>
              <AlertTriangle
                className={`w-4 h-4 ${
                  metrics.seriousIncidents > 0
                    ? "text-red-400"
                    : "text-slate-600"
                }`}
              />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold text-slate-100 tabular-nums">
                {incidents.length}
              </span>
              {metrics.seriousIncidents > 0 && (
                <span className="text-xs text-red-400">
                  {metrics.seriousIncidents} serious
                </span>
              )}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 panel-glass p-4 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-sm text-slate-500">
              <span>Bait stolen</span>
              <KeyRound
                className={`w-4 h-4 ${
                  metrics.triggeredCanaries > 0
                    ? "text-red-400"
                    : "text-slate-600"
                }`}
              />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold text-slate-100 tabular-nums">
                {metrics.triggeredCanaries}
              </span>
              <span className="text-xs text-slate-500">
                of {canaries.length} planted
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 panel-glass p-4 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-sm text-slate-500">
              <span>False alarms</span>
              <Shield className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold text-emerald-400 tabular-nums">
                0
              </span>
              <span className="text-xs text-slate-500 truncate">
                {metrics.noiseFiltered} harmless events ignored
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 panel-glass p-4 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-sm text-slate-500">
              <span>Fake targets</span>
              <Server className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold text-slate-100 tabular-nums">
                {assets.length}
              </span>
              <span className="text-xs text-purple-300">
                {metrics.trapChanges} trap changes
              </span>
            </div>
          </div>
        </section>

        {/* ── Navigation tabs ── */}
        <nav className="flex flex-wrap gap-2 border-b border-slate-800/80 pb-2">
          {(
            [
              ["alerts", "Attacks", AlertTriangle],
              ["map", "Attack Map", MapIcon],
              ["targets", "Fake Targets", Fish],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setActiveTab(id)}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition ${
                activeTab === id
                  ? "bg-cyan-500/12 text-cyan-300 border border-cyan-400/40 shadow-glow-cyan"
                  : "text-slate-500 hover:text-slate-200 hover:bg-slate-900/60 border border-transparent"
              }`}
            >
              <Icon className="w-4 h-4" />
              {label}
              {id === "alerts" && incidents.length > 0 && (
                <span
                  className={`text-xs px-1.5 py-0.5 rounded-full ${
                    metrics.seriousIncidents > 0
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

        {/* ── Tab: Attacks ── */}
        {activeTab === "alerts" && (
          <div className="space-y-5 animate-fade-in-up">
            <LivePipelineFeed items={pipelineFeed} live={sseConnected} />

            <div className="grid lg:grid-cols-12 gap-5 items-start">
              {/* Attack list */}
              <div className="lg:col-span-5 space-y-2.5 lg:sticky lg:top-20 lg:max-h-[calc(100vh-6rem)] lg:overflow-y-auto lg:pr-1">
                {incidents.length === 0 ? (
                  <div className="rounded-xl border border-slate-800 panel-glass p-10 text-center space-y-3">
                    <div className="w-12 h-12 mx-auto rounded-full bg-slate-800/60 border border-slate-700 flex items-center justify-center">
                      <Shield className="w-6 h-6 text-slate-600" />
                    </div>
                    <p className="text-sm text-slate-400">
                      No attacks caught yet.
                    </p>
                    <p className="text-xs text-slate-500">
                      Try “Simulate an attack” above — MIRAGE will catch it.
                    </p>
                  </div>
                ) : (
                  incidents.map((inc) => (
                    <button
                      key={inc.id}
                      onClick={() => setSelectedIncidentId(inc.id)}
                      className={`w-full text-left rounded-xl border p-4 space-y-2.5 transition ${
                        selectedIncidentId === inc.id
                          ? "border-cyan-400/60 bg-cyan-950/15 shadow-glow-cyan"
                          : "border-slate-800 panel-glass hover:border-slate-700 hover:bg-slate-900/40"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <SeverityBadge severity={inc.severity} />
                        <span className="text-xs text-slate-500">
                          {relativeTime(inc.last_seen_at)}
                        </span>
                      </div>
                      <div className="text-sm font-semibold text-slate-100 leading-snug">
                        {plainObjective(inc.suspected_objective)}
                      </div>
                      <div className="text-xs text-slate-500">
                        Attacker {inc.primary_actor_ip} · {inc.title}
                      </div>
                      <DangerLevel score={inc.risk_score} />
                    </button>
                  ))
                )}
              </div>

              {/* Incident detail */}
              <div className="lg:col-span-7">
                {selectedIncidentId ? (
                  <ErrorBoundary fallback={<PanelErrorFallback />}>
                    <IncidentDrawer
                      incidentId={selectedIncidentId}
                      onUpdated={refreshAll}
                    />
                  </ErrorBoundary>
                ) : (
                  <div className="rounded-xl border border-slate-800 panel-glass p-10 text-center text-sm text-slate-500">
                    {incidents.length > 0
                      ? "Pick an attack on the left to see the full story."
                      : "Attack details will appear here."}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* ── Tab: Attack Map ── */}
        {activeTab === "map" && (
          <section className="rounded-xl border border-slate-800 panel-glass p-5 space-y-4 animate-fade-in-up">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Attack Map
              </h2>
              <p className="text-sm text-slate-500 mt-0.5">
                How the attacker moved through our fake systems. Solid lines =
                caught on camera. Dashed lines = our best guess.
              </p>
            </div>
            <ErrorBoundary fallback={<PanelErrorFallback />}>
              <BehaviouralGraph graph={graph} />
            </ErrorBoundary>
          </section>
        )}

        {/* ── Tab: Fake Targets ── */}
        {activeTab === "targets" && (
          <div className="space-y-5 animate-fade-in-up">
            {/* Fake targets */}
            <div className="rounded-xl border border-slate-800 panel-glass p-5 space-y-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Fake Targets
                </h2>
                <p className="text-sm text-slate-500 mt-0.5">
                  Decoy systems nobody legitimate would ever touch. Any contact
                  is an intruder.
                </p>
              </div>
              <div className="grid md:grid-cols-2 gap-3">
                {assets.map((asset) => (
                  <div
                    key={asset.id}
                    className="rounded-lg border border-slate-800 bg-[#030712]/70 p-4 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-100 text-sm">
                        {asset.name}
                      </span>
                      <span
                        className={`text-xs px-2 py-0.5 rounded border ${
                          asset.status === "adapted"
                            ? "bg-purple-500/15 border-purple-400/35 text-purple-300"
                            : asset.status === "quarantined"
                            ? "bg-red-500/15 border-red-400/35 text-red-300"
                            : asset.status === "disabled"
                            ? "bg-slate-700/60 border-slate-600 text-slate-500"
                            : "bg-emerald-500/10 border-emerald-500/35 text-emerald-300"
                        }`}
                      >
                        {asset.status === "adapted"
                          ? "trap changed"
                          : asset.status === "quarantined"
                          ? "locked down"
                          : asset.status === "disabled"
                          ? "paused"
                          : "active"}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500">
                      {asset.asset_type === "database"
                        ? "Fake database"
                        : asset.asset_type === "identity"
                        ? "Fake login page"
                        : asset.asset_type === "server"
                        ? "Fake server"
                        : "Fake API"}{" "}
                      · {canaries.filter((c) => c.asset_id === asset.id).length}{" "}
                      bait(s) planted
                    </div>
                    <Disclosure title="Show technical details">
                      <pre className="rounded panel-glass border border-slate-800/70 p-2.5 text-[11px] font-mono text-slate-400 overflow-x-auto">
                        {JSON.stringify(asset.deception_profile, null, 2)}
                      </pre>
                    </Disclosure>
                  </div>
                ))}
              </div>

              {/* Advanced: create forms */}
              <Disclosure title="Show advanced: add a fake target or bait password">
                <div className="grid md:grid-cols-2 gap-4">
                  <form
                    onSubmit={handleCreateAsset}
                    className="rounded-xl border border-slate-800 bg-[#030712]/70 p-4 space-y-3"
                  >
                    <h3 className="text-sm font-semibold text-slate-300">
                      Add a fake target
                    </h3>
                    <div className="space-y-2.5 text-sm">
                      <input
                        value={newAssetName}
                        onChange={(e) => setNewAssetName(e.target.value)}
                        placeholder="Name (e.g. HR Payroll API)"
                        className="w-full rounded-lg border border-slate-700 panel-glass px-3 py-2 text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                        required
                      />
                      <input
                        value={newAssetSlug}
                        onChange={(e) => setNewAssetSlug(e.target.value)}
                        placeholder="Short code (e.g. hr-payroll)"
                        className="w-full rounded-lg border border-slate-700 panel-glass px-3 py-2 font-mono text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                        required
                      />
                      <select
                        value={newAssetType}
                        onChange={(e) => setNewAssetType(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 panel-glass px-3 py-2 text-slate-200 focus:border-cyan-500/60 focus:outline-none transition"
                      >
                        <option value="api">Fake API</option>
                        <option value="database">Fake database</option>
                        <option value="server">Fake server</option>
                        <option value="identity">Fake login page</option>
                      </select>
                    </div>
                    <button
                      type="submit"
                      className="rounded-lg bg-cyan-500/15 border border-cyan-400/35 px-4 py-1.5 text-sm font-medium text-cyan-200 hover:bg-cyan-500/25 transition"
                    >
                      Deploy
                    </button>
                  </form>

                  <form
                    onSubmit={handleDeployCanary}
                    className="rounded-xl border border-slate-800 bg-[#030712]/70 p-4 space-y-3"
                  >
                    <h3 className="text-sm font-semibold text-slate-300">
                      Plant a bait password
                    </h3>
                    <div className="space-y-2.5 text-sm">
                      <input
                        value={newCanaryLabel}
                        onChange={(e) => setNewCanaryLabel(e.target.value)}
                        placeholder="Label (e.g. CI/CD Deploy Token)"
                        className="w-full rounded-lg border border-slate-700 panel-glass px-3 py-2 text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                        required
                      />
                      <input
                        value={newCanaryLocation}
                        onChange={(e) => setNewCanaryLocation(e.target.value)}
                        placeholder="Where to hide it (path)"
                        className="w-full rounded-lg border border-slate-700 panel-glass px-3 py-2 font-mono text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                        required
                      />
                      <select
                        value={newCanaryType}
                        onChange={(e) => setNewCanaryType(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 panel-glass px-3 py-2 text-slate-200 focus:border-cyan-500/60 focus:outline-none transition"
                      >
                        <option value="api_key">Fake API key</option>
                        <option value="db_credential">Fake database password</option>
                        <option value="aws_style_key">Fake cloud key</option>
                        <option value="document">Fake document</option>
                      </select>
                    </div>
                    <button
                      type="submit"
                      className="rounded-lg bg-purple-500/15 border border-purple-400/35 px-4 py-1.5 text-sm font-medium text-purple-200 hover:bg-purple-500/25 transition"
                    >
                      Plant bait
                    </button>
                    {createdCanarySecret && (
                      <div className="rounded bg-amber-950/25 border border-amber-500/35 p-2.5 font-mono text-[11px] text-amber-200 break-all animate-fade-in-up">
                        <span className="text-amber-400 font-semibold">
                          Bait created
                        </span>{" "}
                        (fake value, safe to share): {createdCanarySecret}
                      </div>
                    )}
                  </form>
                </div>
              </Disclosure>
            </div>

            {/* Trap changes */}
            <div className="rounded-xl border border-slate-800 panel-glass p-5 space-y-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Automatic Trap Changes
                </h2>
                <p className="text-sm text-slate-500 mt-0.5">
                  When an attack happens, MIRAGE changes the fake targets to
                  learn more — safely, and always logged.
                </p>
              </div>

              {policies.length > 0 && (
                <div className="flex flex-wrap gap-2 pb-1">
                  {policies.map((pol) => (
                    <button
                      key={pol.id}
                      onClick={() => handleTogglePolicy(pol)}
                      title={pol.description}
                      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs border transition ${
                        pol.enabled
                          ? "bg-emerald-500/10 border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/20"
                          : "bg-slate-800/60 border-slate-700 text-slate-500 hover:bg-slate-700/60"
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          pol.enabled ? "bg-emerald-400" : "bg-slate-600"
                        }`}
                      />
                      {pol.enabled ? "On" : "Off"}
                    </button>
                  ))}
                </div>
              )}

              {adaptations.length === 0 ? (
                <p className="text-sm text-slate-500 py-6 text-center">
                  No trap changes yet — run a simulated attack to see MIRAGE
                  respond.
                </p>
              ) : (
                <div className="space-y-3 max-h-[500px] overflow-y-auto pr-1">
                  {adaptations.map((ad) => (
                    <div
                      key={ad.id}
                      className="rounded-lg border border-slate-800 bg-[#030712]/70 p-4 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-sm font-semibold text-purple-300">
                          {ad.action_taken.replace(/_/g, " ")}
                        </span>
                        <span className="text-xs text-slate-500">
                          {relativeTime(ad.created_at)}
                        </span>
                      </div>
                      <p className="text-sm text-slate-300 leading-relaxed">
                        {ad.reason}
                      </p>
                      <Disclosure title="Show what changed">
                        <div className="grid sm:grid-cols-2 gap-2.5 font-mono text-[11px]">
                          <div className="rounded panel-glass border border-slate-800 p-2 overflow-x-auto">
                            <div className="text-slate-600 mb-1 uppercase tracking-wider">
                              Before
                            </div>
                            <pre className="text-slate-400">
                              {JSON.stringify(ad.previous_config, null, 2)}
                            </pre>
                          </div>
                          <div className="rounded panel-glass border border-purple-900/35 p-2 overflow-x-auto">
                            <div className="text-purple-400 mb-1 uppercase tracking-wider">
                              After
                            </div>
                            <pre className="text-cyan-200">
                              {JSON.stringify(ad.new_config, null, 2)}
                            </pre>
                          </div>
                        </div>
                      </Disclosure>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </main>

      {/* ── Operator Login Modal ── */}
      {showLoginModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleOperatorLogin}
            className="w-full max-w-sm rounded-xl border border-slate-700/80 panel-glass p-6 space-y-4 shadow-2xl animate-fade-in-up"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-100">
                Operator Sign-In
              </h3>
              <button
                type="button"
                onClick={() => {
                  setShowLoginModal(false);
                  setLoginError(null);
                }}
                className="text-slate-600 hover:text-slate-200 transition"
              >
                ✕
              </button>
            </div>
            <p className="text-sm text-slate-500 leading-relaxed">
              Not needed for the demo — this is only for security operators
              managing the platform.
            </p>
            <div className="space-y-2.5">
              <input
                value={loginUser}
                onChange={(e) => setLoginUser(e.target.value)}
                placeholder="Username"
                className="w-full rounded-lg border border-slate-700 bg-[#030712]/70 px-3 py-2 text-sm text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                autoComplete="username"
              />
              <input
                type="password"
                value={loginPass}
                onChange={(e) => setLoginPass(e.target.value)}
                placeholder="Password"
                className="w-full rounded-lg border border-slate-700 bg-[#030712]/70 px-3 py-2 text-sm text-slate-200 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none transition"
                autoComplete="current-password"
              />
            </div>
            {loginError && (
              <p className="text-sm text-red-400 animate-fade-in-up">
                {loginError}
              </p>
            )}
            <button
              type="submit"
              className="w-full rounded-lg bg-cyan-500/15 border border-cyan-400/35 py-2 text-sm font-medium text-cyan-200 hover:bg-cyan-500/25 transition"
            >
              Sign In
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
