"""Audit trail service recording operator, policy, and system actions."""

from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.db.models import AuditLog


def record_audit_log(
    db: Session,
    *,
    actor_type: str,
    action: str,
    resource_type: str,
    resource_id: str,
    actor_user_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    entry = AuditLog(
        actor_user_id=actor_user_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details or {},
    )
    db.add(entry)
    return entry
