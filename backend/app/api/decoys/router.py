"""Live Isolated Deceptive Trap Endpoints (/decoy/...).

Every interaction with these synthetic endpoints is captured as real local
decoy sensor telemetry (`telemetry_origin="decoy_sensor"`), scored by the
deterministic detection engine, correlated into incidents, and used to drive
adaptive deception responses.
"""

import asyncio
from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.models import EventIngestRequest
from app.services.assets import get_asset_by_slug
from app.services.collector import ingest_security_event

router = APIRouter(prefix="/decoy", tags=["decoys"])


async def _apply_safe_tarpit(profile: Dict[str, Any]) -> None:
    delay_ms = int(profile.get("tarpit_delay_ms") or 0)
    if delay_ms > 0:
        await asyncio.sleep(min(delay_ms, 1500) / 1000.0)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


@router.api_route("/api/{asset_slug}/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def decoy_api_endpoint(
    asset_slug: str,
    path: str,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    asset = get_asset_by_slug(db, asset_slug)
    if not asset or asset.status == "disabled":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service unavailable")

    profile = asset.deception_profile or {}
    await _apply_safe_tarpit(profile)
    response.headers["Server"] = str(profile.get("banner", "nginx/1.24.0"))

    norm_path = "/" + path.lstrip("/")
    auth_header = request.headers.get("authorization", "")
    submitted_token = auth_header.replace("Bearer ", "").strip() if auth_header else request.headers.get("x-api-key")

    action = "http_probe"
    if norm_path in {"/health", "/healthz", "/robots.txt", "/favicon.ico"}:
        action = "http_healthcheck"
    elif any(k in norm_path.lower() for k in (".env", "admin/config", "export", "secrets", "tokens")):
        action = "sensitive_file_probe"
    elif request.headers.get("x-admin-override"):
        action = "priv_esc_attempt"

    ingest_res = ingest_security_event(
        db,
        EventIngestRequest(
            asset_id=asset.id,
            source_ip=_client_ip(request),
            source_port=request.client.port if request.client else None,
            user_agent=request.headers.get("user-agent"),
            protocol="http",
            action=action,
            target_resource=norm_path,
            telemetry_origin="decoy_sensor",
            is_simulated=False,
            submitted_token=submitted_token,
            details={
                "method": request.method,
                "privilege_claim": request.headers.get("x-admin-override"),
                "lure_depth": profile.get("lure_depth", "standard"),
            },
        ),
    )

    if norm_path == "/.env":
        return {
            "service": asset.name,
            "APP_ENV": "staging-mirror",
            "BILLING_API_KEY": "mrg_canary_api_billing_9f3a7c21e804",
            "LEDGER_DB_HOST": "ledger-replica-db.internal:5432",
            "_mirage_telemetry_event_id": ingest_res["event"].id,
        }

    if norm_path == "/admin/config":
        return {
            "cluster": "corp-billing-staging",
            "lure_depth": profile.get("lure_depth", "standard"),
            "exposed_routes": profile.get("exposed_routes", []),
            "db_readonly_token": "mrg_canary_db_ledger_44c91b02a711",
            "_mirage_telemetry_event_id": ingest_res["event"].id,
        }

    if norm_path in {"/health", "/healthz"}:
        return {"status": "ok", "service": asset.endpoint_slug}

    return {
        "service": asset.name,
        "path": norm_path,
        "banner": profile.get("banner"),
        "lure_depth": profile.get("lure_depth", "standard"),
        "available_endpoints": profile.get("exposed_routes", ["/v1/status"]),
        "_mirage_telemetry_event_id": ingest_res["event"].id,
    }


@router.post("/db/{asset_slug}/query")
async def decoy_db_query(
    asset_slug: str,
    request: Request,
    payload: Dict[str, Any] = Body(...),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    asset = get_asset_by_slug(db, asset_slug)
    if not asset or asset.status == "disabled":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Database unreachable")

    profile = asset.deception_profile or {}
    await _apply_safe_tarpit(profile)

    query = str(payload.get("query", ""))
    token = payload.get("token") or request.headers.get("x-api-key")
    username = str(payload.get("username", "anonymous"))

    ingest_res = ingest_security_event(
        db,
        EventIngestRequest(
            asset_id=asset.id,
            source_ip=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            protocol="postgres",
            action="sql_probe" if query else "db_auth_failure",
            target_resource="/query",
            telemetry_origin="decoy_sensor",
            is_simulated=False,
            submitted_token=str(token) if token else None,
            details={"query": query, "username": username},
        ),
    )

    return {
        "engine": profile.get("banner", "PostgreSQL 15.4"),
        "tables": profile.get("fake_tables", ["customers_synthetic", "ledger_entries_decoy"]),
        "rows": [
            {"id": 1001, "account": "SYNTHETIC-CORP-01", "balance_usd": "0.00"},
        ],
        "_mirage_telemetry_event_id": ingest_res["event"].id,
    }


@router.post("/auth/{asset_slug}/login")
async def decoy_auth_login(
    asset_slug: str,
    request: Request,
    payload: Dict[str, Any] = Body(...),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    asset = get_asset_by_slug(db, asset_slug)
    if not asset or asset.status == "disabled":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Portal unavailable")

    profile = asset.deception_profile or {}
    await _apply_safe_tarpit(profile)

    username = str(payload.get("username", "unknown"))
    secret: Optional[str] = payload.get("password") or payload.get("token")

    ingest_res = ingest_security_event(
        db,
        EventIngestRequest(
            asset_id=asset.id,
            source_ip=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            protocol="http",
            action="auth_failure",
            target_resource="/login",
            telemetry_origin="decoy_sensor",
            is_simulated=False,
            submitted_token=str(secret) if secret else None,
            details={"username": username},
        ),
    )

    return {
        "authenticated": False,
        "error": "invalid_credentials",
        "portal_banner": profile.get("banner"),
        "_mirage_telemetry_event_id": ingest_res["event"].id,
    }
