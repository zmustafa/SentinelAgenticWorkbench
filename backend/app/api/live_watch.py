""""Attack in Progress?" Live Campaign & Wave Monitor API (`/api/live-watch/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.live_watch import service
from app.models import AuditLog

router = APIRouter(prefix="/live-watch", tags=["live-watch"])

read_poll_dep = require_permission("chat.use")
write_dep = require_permission("cases.write")


class CampaignCreateRequest(BaseModel):
    workspace_id: str | None = None
    name: str = Field(..., min_length=1, max_length=200)
    description: str | None = ""
    watched_hosts: list[str] = Field(default_factory=list)
    watched_accounts: list[str] = Field(default_factory=list)
    watched_ips: list[str] = Field(default_factory=list)
    poll_interval_sec: int | None = Field(default=60, ge=10, le=86400)


class CampaignUpdateRequest(BaseModel):
    workspace_id: str | None = None
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    watched_hosts: list[str] | None = None
    watched_accounts: list[str] | None = None
    watched_ips: list[str] | None = None
    poll_interval_sec: int | None = Field(default=None, ge=10, le=86400)
    enabled: bool | None = None


class CampaignPollRequest(BaseModel):
    window_minutes: int | None = Field(default=None, ge=1, le=10080)
    since_utc: str | None = None


@router.get("/campaigns")
async def list_live_watch_campaigns(
    workspace_id: str | None = None,
    principal: Principal = Depends(read_poll_dep),
) -> dict[str, Any]:
    ws_filter = workspace_id if isinstance(workspace_id, str) and workspace_id else None
    campaigns = service.list_campaigns(principal.tenant_id, workspace_id=ws_filter)
    return {"campaigns": campaigns}


@router.post("/campaigns")
async def create_live_watch_campaign(
    payload: CampaignCreateRequest,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    campaign = service.create_campaign(
        principal.tenant_id,
        name=payload.name,
        workspace_id=payload.workspace_id,
        description=payload.description,
        watched_hosts=payload.watched_hosts,
        watched_accounts=payload.watched_accounts,
        watched_ips=payload.watched_ips,
        poll_interval_sec=payload.poll_interval_sec,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="live_watch.campaign.create",
            target=campaign["id"],
            metadata_json={"name": campaign["name"], "workspace_id": campaign["workspace_id"]},
        )
    )
    await db.commit()
    return {"campaign": campaign}


@router.put("/campaigns/{campaign_id}")
async def update_live_watch_campaign(
    campaign_id: str,
    payload: CampaignUpdateRequest,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    updates = payload.model_dump(exclude_unset=True)
    campaign = service.update_campaign(principal.tenant_id, campaign_id, updates)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="live_watch.campaign.update",
            target=campaign_id,
            metadata_json={"updated_fields": sorted(updates.keys())},
        )
    )
    await db.commit()
    return {"campaign": campaign}


@router.delete("/campaigns/{campaign_id}")
async def delete_live_watch_campaign(
    campaign_id: str,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    service.delete_campaign(principal.tenant_id, campaign_id)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="live_watch.campaign.delete",
            target=campaign_id,
            metadata_json={},
        )
    )
    await db.commit()
    return {"ok": True}


@router.post("/campaigns/{campaign_id}/poll")
async def poll_live_watch_campaign(
    campaign_id: str,
    payload: CampaignPollRequest | None = Body(default=None),
    principal: Principal = Depends(read_poll_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    win_mins = payload.window_minutes if isinstance(payload, CampaignPollRequest) else None
    since_val = payload.since_utc if isinstance(payload, CampaignPollRequest) else None
    result = await service.poll_campaign(
        principal.tenant_id,
        campaign_id,
        window_minutes=win_mins,
        since_utc=since_val,
        db=db,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="live_watch.campaign.poll",
            target=campaign_id,
            metadata_json={
                "status": result["status"],
                "total_events": result["total_events"],
                "findings_count": len(result["findings"]),
            },
        )
    )
    await db.commit()
    return result
