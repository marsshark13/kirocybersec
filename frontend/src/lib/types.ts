export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface HealthStatus {
  status: string;
  app_name: string;
  public_demo_mode: boolean;
  database_dialect: string;
  detection_engine: string;
  ai_provider_mode: string;
  ai_model?: string | null;
}

export interface DecoyAsset {
  id: string;
  name: string;
  asset_type: string;
  protocol: string;
  endpoint_slug: string;
  status: string;
  exposure_level: string;
  deception_profile: Record<string, unknown>;
  source_mode: string;
  created_at: string;
  updated_at: string;
}

export interface CanaryToken {
  id: string;
  asset_id: string | null;
  token_type: string;
  label: string;
  token_preview: string;
  placement_location: string;
  status: string;
  trigger_count: number;
  last_triggered_at: string | null;
  created_at: string;
}

export interface MatchedRule {
  rule_id: string;
  title: string;
  weight: number;
  evidence: string;
}

export interface SecurityEvent {
  id: string;
  asset_id: string | null;
  canary_id: string | null;
  incident_id: string | null;
  timestamp: string;
  source_ip: string;
  source_port: number | null;
  actor_fingerprint: string;
  session_id: string;
  protocol: string;
  action: string;
  target_resource: string;
  telemetry_origin: "simulated_scenario" | "decoy_sensor" | "opencanary";
  severity: Severity;
  risk_score: number;
  matched_rules: MatchedRule[];
  normalized_details: Record<string, unknown>;
}

export interface AttackStoryChapter {
  step: number;
  event_id: string;
  timestamp: string;
  asset_id: string | null;
  asset_name: string;
  severity: Severity;
  risk_score: number;
  telemetry_origin: string;
  matched_rules: string[];
  observation: string;
  inference: string;
  confidence: number;
}

export interface Incident {
  id: string;
  title: string;
  status: string;
  severity: Severity;
  risk_score: number;
  confidence: number;
  primary_actor_ip: string;
  actor_fingerprint: string;
  suspected_objective: string;
  summary: string;
  attack_story: {
    incident_id?: string;
    actor_ip?: string;
    suspected_objective?: string;
    overall_confidence?: number;
    total_events?: number;
    distinct_assets_touched?: number;
    narrative_summary?: string;
    chapters?: AttackStoryChapter[];
  };
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface RecommendedAction {
  id: string;
  incident_id: string;
  investigation_id: string | null;
  title: string;
  action_type: string;
  rationale: string;
  evidence_event_ids: string[];
  status: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_at: string;
}

export interface AIInvestigation {
  id: string;
  incident_id: string;
  provider: string;
  model_name: string;
  status: string;
  tool_calls_log: Array<{ tool: string; args: Record<string, unknown>; result_count: number }>;
  findings_markdown: string;
  structured_report: {
    why_suspicious?: string[];
    inferred_objectives?: Array<{
      objective: string;
      confidence: number;
      supporting_event_ids: string[];
      reasoning: string;
    }>;
    evidence_citations?: string[];
    confidence_assessment?: { score: number; basis: string };
  };
  grounding_verified: boolean;
  created_at: string;
}

export interface AdaptationLog {
  id: string;
  policy_id: string | null;
  asset_id: string;
  incident_id: string | null;
  trigger_event_ids: string[];
  action_taken: string;
  previous_config: Record<string, unknown>;
  new_config: Record<string, unknown>;
  reason: string;
  triggered_by: string;
  created_at: string;
}

export interface IncidentDetail {
  incident: Incident;
  events: SecurityEvent[];
  recommendations: RecommendedAction[];
  investigations: AIInvestigation[];
  adaptations: AdaptationLog[];
}

export interface GraphNode {
  id: string;
  node_type: string;
  label: string;
  data: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship_type: string;
  provenance: "observed" | "inferred";
  confidence: number;
  evidence_event_ids: string[];
  explanation: string;
}

export interface BehaviouralGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface DeceptionPolicy {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  trigger_condition: Record<string, unknown>;
  adaptation_action: Record<string, unknown>;
  cooldown_seconds: number;
  created_at: string;
}

export interface ScenarioInfo {
  id: string;
  name: string;
  description: string;
  category: "attack" | "benign_noise";
  step_count: number;
}
