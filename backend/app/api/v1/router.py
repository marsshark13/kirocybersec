"""Master v1 API router."""

from fastapi import APIRouter

from app.api.v1 import (
    assets,
    audit,
    auth,
    canaries,
    events,
    health,
    incidents,
    policies,
    simulations,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(assets.router)
api_router.include_router(canaries.router)
api_router.include_router(events.router)
api_router.include_router(incidents.router)
api_router.include_router(policies.router)
api_router.include_router(simulations.router)
api_router.include_router(audit.router)
