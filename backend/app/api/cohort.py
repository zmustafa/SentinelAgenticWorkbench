"""Bulk Compromised-Cohort Assessment API (`/api/cohort/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.permissions import accepted_permission_keys
from app.cohort import service
from app.core.db import get_db
from app.core.security import Principal, get_principal
from app.core.uploads import read_upload_limited
from app.models import AuditLog

router = APIRouter(prefix="/cohort", tags=["cohort"])

MAX_COHORT_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB


async def require_hunt_or_chat(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.is_admin:
        return principal
    for perm in ("hunt.kql", "chat.use"):
        if any(principal.has(k) for k in accepted_permission_keys(perm)):
            return principal
    raise HTTPException(status_code=403, detail="Missing permission: hunt.kql")


class CohortAssessRequest(BaseModel):
    workspace_id: str | None = None
    indicators: list[str] | None = None
    raw_text: str | None = None
    anchor_time_local: str
    timezone_name: str | None = "America/Chicago"
    baseline_days: int | None = Field(default=14, ge=1, le=90)
    incident_window_hours: int | None = Field(default=12, ge=1, le=720)


@router.post("/parse-upload")
async def parse_cohort_upload_endpoint(
    file: UploadFile = File(...),
    _: Principal = Depends(require_hunt_or_chat),
) -> dict[str, Any]:
    raw_bytes = await read_upload_limited(file, MAX_COHORT_UPLOAD_BYTES)
    return service.parse_cohort_upload_bytes(file.filename or "cohort.txt", raw_bytes)


@router.post("/assess")
async def assess_cohort_endpoint(
    payload: CohortAssessRequest,
    principal: Principal = Depends(require_hunt_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    result = await service.assess_cohort(
        workspace_id=payload.workspace_id,
        indicators=payload.indicators,
        raw_text=payload.raw_text,
        anchor_time_local=payload.anchor_time_local,
        timezone_name=payload.timezone_name,
        baseline_days=payload.baseline_days,
        incident_window_hours=payload.incident_window_hours,
        db=db,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="cohort.assess",
            target=result["workspace_id"],
            metadata_json={
                "total_assessed": result["summary"]["total_assessed"],
                "abused_in_window": result["summary"]["abused_in_window"],
                "active_post_containment": result["summary"]["active_post_containment"],
                "t0_utc": result["t0_utc"],
            },
        )
    )
    await db.commit()
    return result
