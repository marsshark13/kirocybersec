"""FastAPI application entrypoint for Project MIRAGE."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.decoys.router import router as decoys_router
from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.logging import get_logger, setup_logging
from app.db.session import SessionLocal, init_db
from app.services.seed import seed_initial_state

setup_logging()
logger = get_logger("main")


def create_app(run_startup_seed: bool = True) -> FastAPI:
    settings = get_settings()

    if settings.is_production:
        logger.info("Starting MIRAGE in PRODUCTION mode (env=%s).", settings.app_env)
    else:
        logger.warning(
            "MIRAGE running in %s mode; do not deploy with development defaults.",
            settings.app_env,
        )

    @asynccontextmanager
    async def app_lifespan(_app: FastAPI):
        if run_startup_seed:
            logger.info("Initializing MIRAGE intelligence database and seeding initial assets...")
            init_db()
            with SessionLocal() as db:
                seed_initial_state(db, run_demo_baseline=True)
            logger.info("MIRAGE backend ready.")
        yield

    app = FastAPI(
        title="MIRAGE — Adaptive Cyber Deception & Threat Intelligence Platform",
        version="1.0.0",
        lifespan=app_lifespan,
    )

    origins = settings.cors_origin_list
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=("*" not in origins),
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(api_router)
    app.include_router(decoys_router)

    @app.get("/")
    def root():
        return {
            "service": "MIRAGE Backend",
            "tagline": "Don't just detect the threat. Make the threat reveal itself.",
            "docs": "/docs",
            "health": "/api/v1/health",
        }

    return app


app = create_app()
