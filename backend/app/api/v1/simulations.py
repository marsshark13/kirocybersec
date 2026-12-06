"""Controlled Synthetic Scenario Simulator routes."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_current_principal, require_analyst
from app.db.session import get_db
from app.schemas.models import ScenarioInfo, SimulationRunRequest, SimulationRunResponse
from app.services.audit import record_audit_log
from app.services.simulator import list_scenarios, run_simulation_scenario

router = APIRouter(prefix="/simulations", tags=["simulations"])


@router.get("/scenarios", response_model=List[ScenarioInfo])
def get_scenarios(
    _principal: Principal = Depends(get_current_principal),
) -> List[ScenarioInfo]:
    return list_scenarios()


@router.post("/run", response_model=SimulationRunResponse)
def run_scenario(
    payload: SimulationRunRequest,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> SimulationRunResponse:
    try:
        res = run_simulation_scenario(
            db,
            payload.scenario_id,
            actor_ip=payload.actor_ip,
            step_delay=payload.step_delay_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))

    record_audit_log(
        db,
        actor_type="user",
        actor_user_id=principal.id,
        action="simulation_executed",
        resource_type="simulation_scenario",
        resource_id=payload.scenario_id,
        details={
            "events_generated": res["events_generated"],
            "incident_ids": res["incident_ids"],
            "step_delay_seconds": payload.step_delay_seconds,
        },
    )
    db.commit()
    return SimulationRunResponse(**res)
