"""Live Campaign & Wave Monitor package (`app.live_watch`)."""
from __future__ import annotations

from app.live_watch.service import (
    DEMO_CAMPAIGN_ID,
    DEMO_CAMPAIGN_NAME,
    create_campaign,
    delete_campaign,
    get_campaign,
    list_campaigns,
    poll_campaign,
    update_campaign,
)

__all__ = [
    "DEMO_CAMPAIGN_ID",
    "DEMO_CAMPAIGN_NAME",
    "create_campaign",
    "delete_campaign",
    "get_campaign",
    "list_campaigns",
    "poll_campaign",
    "update_campaign",
]
