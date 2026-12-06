"""Pydantic request and response models defining MIRAGE API contracts."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


Severity = Literal["info", "low", "medium", "high", "critical"]
Role = Literal["admin", "analyst", "viewer", "demo_judge"]
TelemetryOrigin = Literal["simulated_scenario", "decoy_sensor", "opencanary"]


class HealthResponse(BaseModel):
    status: str
    app_name: str
    public_demo_mode: bool
    database_dialect: str
    detection_engine: str
    ai_provider_mode: str
    ai_model: Optional[str] = None


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str


class UserOut(BaseModel):
    id: str
    username: str
    email: str
    role: str
    is_active: bool
    is_demo_session: bool = False


class DecoyAssetCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    asset_type: Literal["server", "database", "api", "filesystem", "identity"]
    protocol: Literal["http", "ssh", "postgres", "smb", "custom"]
    endpoint_slug: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-z0-9-]+$")
    exposure_level: Literal["low", "medium", "high"] = "medium"
    deception_profile: Dict[str, Any] = Field(default_factory=dict)
    source_mode: Literal["simulated", "opencanary"] = "simulated"


class DecoyAssetUpdate(BaseModel):
    status: Optional[Literal["active", "adapted", "quarantined", "disabled"]] = None
    exposure_level: Optional[Literal["low", "medium", "high"]] = None
    deception_profile: Optional[Dict[str, Any]] = None


class DecoyAssetOut(BaseModel):
    id: str
    name: str
    asset_type: str
    protocol: str
    endpoint_slug: str
    status: str
    exposure_level: str
    deception_profile: Dict[str, Any]
    source_mode: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class CanaryCreate(BaseModel):
    asset_id: Optional[str] = None
    token_type: Literal["api_key", "db_credential", "jwt_secret", "document", "aws_style_key"]
    label: str = Field(..., min_length=2, max_length=128)
    placement_location: str = Field(..., min_length=2, max_length=256)
    token_value: Optional[str] = Field(default=None, min_length=8, max_length=256)


class CanaryOut(BaseModel):
    id: str
    asset_id: Optional[str]
    token_type: str
    label: str
    token_preview: str
    placement_location: str
    status: str
    trigger_count: int
    last_triggered_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class CanaryCreateResponse(CanaryOut):
    synthetic_token_value: str


class EventIngestRequest(BaseModel):
    asset_id: Optional[str] = None
    asset_slug: Optional[str] = None
    source_ip: str = Field(..., min_length=3, max_length=64)
    source_port: Optional[int] = Field(default=None, ge=1, le=65535)
    session_id: Optional[str] = Field(default=None, max_length=128)
    user_agent: Optional[str] = Field(default=None, max_length=256)
    protocol: str = Field(default="http", max_length=32)
    action: str = Field(..., min_length=2, max_length=64)
    target_resource: str = Field(..., min_length=1, max_length=256)
    telemetry_origin: TelemetryOrigin = "decoy_sensor"
    is_simulated: bool = False
    submitted_token: Optional[str] = Field(default=None, max_length=256)
    details: Dict[str, Any] = Field(default_factory=dict)
    raw_payload: Optional[Dict[str, Any]] = None
    timestamp: Optional[datetime] = None


class OpenCanaryPayload(BaseModel):
    dst_host: Optional[str] = None
    dst_port: Optional[int] = None
    local_time: Optional[str] = None
    logdata: Dict[str, Any] = Field(default_factory=dict)
    logtype: int
    node_id: str = "opencanary-node-1"
    src_host: str = "203.0.113.50"
    src_port: Optional[int] = None


class SecurityEventOut(BaseModel):
    id: str
    asset_id: Optional[str]
    canary_id: Optional[str]
    incident_id: Optional[str]
    timestamp: datetime
    source_ip: str
    source_port: Optional[int]
    actor_fingerprint: str
    session_id: str
    protocol: str
    action: str
    target_resource: str
    telemetry_origin: str
    severity: str
    risk_score: int
    matched_rules: List[Dict[str, Any]]
    normalized_details: Dict[str, Any]

    model_config = {"from_attributes": True}


class EventIngestResponse(BaseModel):
    event: SecurityEventOut
    incident_id: Optional[str] = None
    canary_triggered: bool = False
    adaptations_triggered: List[str] = Field(default_factory=list)


class GraphNodeOut(BaseModel):
    id: str
    node_type: str
    label: str
    data: Dict[str, Any] = Field(default_factory=dict)


class GraphEdgeOut(BaseModel):
    id: str
    source: str
    target: str
    relationship_type: str
    provenance: Literal["observed", "inferred"]
    confidence: float
    evidence_event_ids: List[str]
    explanation: str


class BehaviouralGraphResponse(BaseModel):
    nodes: List[GraphNodeOut]
    edges: List[GraphEdgeOut]


class IncidentUpdate(BaseModel):
    status: Literal["open", "investigating", "contained", "closed"]


class IncidentOut(BaseModel):
    id: str
    title: str
    status: str
    severity: str
    risk_score: int
    confidence: float
    primary_actor_ip: str
    actor_fingerprint: str
    suspected_objective: str
    summary: str
    attack_story: Dict[str, Any]
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class RecommendedActionOut(BaseModel):
    id: str
    incident_id: str
    investigation_id: Optional[str]
    title: str
    action_type: str
    rationale: str
    evidence_event_ids: List[str]
    status: str
    reviewed_by: Optional[str]
    reviewed_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class RecommendationDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]


class AIInvestigationOut(BaseModel):
    id: str
    incident_id: str
    provider: str
    model_name: str
    status: str
    tool_calls_log: List[Dict[str, Any]]
    findings_markdown: str
    structured_report: Dict[str, Any]
    grounding_verified: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class IncidentDetailOut(BaseModel):
    incident: IncidentOut
    events: List[SecurityEventOut]
    recommendations: List[RecommendedActionOut]
    investigations: List[AIInvestigationOut]
    adaptations: List["AdaptationLogOut"]


class DeceptionPolicyCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    description: str = Field(..., min_length=4, max_length=500)
    enabled: bool = True
    priority: int = Field(default=10, ge=1, le=100)
    trigger_condition: Dict[str, Any]
    adaptation_action: Dict[str, Any]
    cooldown_seconds: int = Field(default=30, ge=0, le=86400)


class DeceptionPolicyUpdate(BaseModel):
    enabled: Optional[bool] = None
    priority: Optional[int] = Field(default=None, ge=1, le=100)
    cooldown_seconds: Optional[int] = Field(default=None, ge=0, le=86400)


class DeceptionPolicyOut(BaseModel):
    id: str
    name: str
    description: str
    enabled: bool
    priority: int
    trigger_condition: Dict[str, Any]
    adaptation_action: Dict[str, Any]
    cooldown_seconds: int
    created_at: datetime

    model_config = {"from_attributes": True}


class AdaptationLogOut(BaseModel):
    id: str
    policy_id: Optional[str]
    asset_id: str
    incident_id: Optional[str]
    trigger_event_ids: List[str]
    action_taken: str
    previous_config: Dict[str, Any]
    new_config: Dict[str, Any]
    reason: str
    triggered_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ScenarioInfo(BaseModel):
    id: str
    name: str
    description: str
    category: Literal["attack", "benign_noise"]
    step_count: int


class SimulationRunRequest(BaseModel):
    scenario_id: str = Field(..., min_length=2, max_length=64)
    actor_ip: Optional[str] = Field(default=None, max_length=64)
    step_delay_seconds: float = Field(default=0.0, ge=0.0, le=5.0, description=(
        "Delay between replayed attack steps so the intelligence pipeline is "
        "visible in real time on the live dashboard."
    ))


class SimulationRunResponse(BaseModel):
    scenario_id: str
    scenario_name: str
    events_generated: int
    event_ids: List[str]
    incident_ids: List[str]
    adaptations_triggered: List[str]
    canaries_triggered: int
    telemetry_origin: str = "simulated_scenario"


class AuditLogOut(BaseModel):
    id: str
    actor_user_id: Optional[str]
    actor_type: str
    action: str
    resource_type: str
    resource_id: str
    details: Dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


IncidentDetailOut.model_rebuild()
