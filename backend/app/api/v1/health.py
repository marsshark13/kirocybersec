"""Health and system status endpoint."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import engine, get_db
from app.schemas.models import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    settings = get_settings()
    db.execute(text("SELECT 1"))
    ai_mode = f"{settings.llm_provider}:{settings.llm_model}" if settings.llm_api_key and settings.llm_provider else "deterministic_fallback"
    return HealthResponse(
        status="healthy",
        app_name=settings.app_name,
        public_demo_mode=settings.public_demo_mode,
        database_dialect=engine.dialect.name,
        detection_engine="deterministic_rules_v1",
        ai_provider_mode=ai_mode,
        ai_model=settings.llm_model if settings.llm_api_key else "mirage-evidence-synthesizer-v1",
    )
