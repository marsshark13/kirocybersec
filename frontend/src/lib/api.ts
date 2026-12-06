import type {
  AdaptationLog,
  AIInvestigation,
  BehaviouralGraph,
  CanaryToken,
  DeceptionPolicy,
  DecoyAsset,
  HealthStatus,
  Incident,
  IncidentDetail,
  RecommendedAction,
  ScenarioInfo,
  SecurityEvent,
} from "./types";

export const API_BASE = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/$/, "");

let authToken: string | null = null;

export function setAuthToken(token: string | null) {
  authToken = token;
}

export function getAuthToken(): string | null {
  return authToken;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    cache: "no-store",
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => res.statusText);
    throw new Error(`API ${res.status}: ${errText}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<HealthStatus>("/api/v1/health"),
  me: () => request<{ username: string; role: string; is_demo_session: boolean }>("/api/v1/auth/me"),
  login: (username: string, password: string) =>
    request<{ access_token: string; username: string; role: string }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),

  listAssets: () => request<DecoyAsset[]>("/api/v1/assets"),
  createAsset: (payload: {
    name: string;
    asset_type: string;
    protocol: string;
    endpoint_slug: string;
    exposure_level: string;
  }) =>
    request<DecoyAsset>("/api/v1/assets", {
      method: "POST",
      body: JSON.stringify({ ...payload, deception_profile: { banner: "mirage-custom-decoy/1.0" } }),
    }),

  listCanaries: () => request<CanaryToken[]>("/api/v1/canaries"),
  deployCanary: (payload: {
    asset_id: string | null;
    token_type: string;
    label: string;
    placement_location: string;
  }) =>
    request<CanaryToken & { synthetic_token_value: string }>("/api/v1/canaries", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listEvents: (limit = 100) => request<SecurityEvent[]>(`/api/v1/events?limit=${limit}`),
  listIncidents: () => request<Incident[]>("/api/v1/incidents"),
  getIncidentDetail: (id: string) => request<IncidentDetail>(`/api/v1/incidents/${id}`),
  updateIncidentStatus: (id: string, status: string) =>
    request<Incident>(`/api/v1/incidents/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),

  getOverviewGraph: () => request<BehaviouralGraph>("/api/v1/graph/overview"),
  getIncidentGraph: (id: string) => request<BehaviouralGraph>(`/api/v1/incidents/${id}/graph`),

  investigateIncident: (id: string) =>
    request<AIInvestigation>(`/api/v1/incidents/${id}/investigate`, { method: "POST" }),
  decideRecommendation: (incidentId: string, recId: string, decision: "approved" | "rejected") =>
    request<RecommendedAction>(`/api/v1/incidents/${incidentId}/recommendations/${recId}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    }),

  listPolicies: () => request<DeceptionPolicy[]>("/api/v1/policies"),
  togglePolicy: (id: string, enabled: boolean) =>
    request<DeceptionPolicy>(`/api/v1/policies/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  listAdaptations: () => request<AdaptationLog[]>("/api/v1/adaptations"),

  listScenarios: () => request<ScenarioInfo[]>("/api/v1/simulations/scenarios"),
  runScenario: (scenario_id: string, actor_ip?: string, stepDelaySeconds = 0) =>
    request<{
      scenario_id: string;
      scenario_name: string;
      events_generated: number;
      incident_ids: string[];
      adaptations_triggered: string[];
      canaries_triggered: number;
    }>("/api/v1/simulations/run", {
      method: "POST",
      body: JSON.stringify({
        scenario_id,
        actor_ip: actor_ip || null,
        step_delay_seconds: stepDelaySeconds,
      }),
    }),

  probeLiveDecoyEnv: () => fetch(`${API_BASE}/decoy/api/corp-billing-api/.env`).then((r) => r.json()),
  probeLiveDecoyDbWithCanary: () =>
    fetch(`${API_BASE}/decoy/db/ledger-replica-db/query`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "billing_ro_svc",
        token: "mrg_canary_api_billing_9f3a7c21e804",
        query: "SELECT table_name FROM information_schema.tables UNION SELECT usename FROM pg_shadow",
      }),
    }).then((r) => r.json()),
};
