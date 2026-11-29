"""Pydantic v2 contracts for the SOC War Room (`app/warroom/`)."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class KillChainStep(BaseModel):
    timestamp_utc: datetime
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    summary: str
    entities_involved: list[str] = Field(default_factory=list)
    evidence_kql: str = ""
    source_table: str = ""


class SkepticCheck(BaseModel):
    benign_hypothesis: str
    verification_query: str
    outcome: Literal["refuted", "plausible", "confirmed_benign"]
    explanation: str


class SpecialistReport(BaseModel):
    specialist_id: Literal[
        "scout",
        "network_cloud",
        "identity_ueba",
        "endpoint_host",
        "threat_intel",
        "skeptic",
    ]
    specialist_name: str
    icon: str = ""
    domain: str = ""
    status: Literal["completed", "partial", "error"] = "completed"
    summary: str
    findings: list[str] = Field(default_factory=list)
    queries_executed: list[dict[str, Any]] = Field(default_factory=list)
    entities_discovered: list[str] = Field(default_factory=list)
    raw_evidence: dict[str, Any] = Field(default_factory=dict)
    duration_ms: int = 0


class WarRoomFinalReport(BaseModel):
    verdict: Literal["true_positive", "benign_positive", "false_positive", "inconclusive"]
    confidence_pct: int = Field(ge=0, le=100)
    severity_recommendation: Literal["Informational", "Low", "Medium", "High"]
    executive_summary: str
    kill_chain: list[KillChainStep] = Field(default_factory=list)
    confirmed_iocs: list[dict[str, Any]] = Field(default_factory=list)
    blast_radius_assets: list[dict[str, Any]] = Field(default_factory=list)
    skeptic_checks: list[SkepticCheck] = Field(default_factory=list)
    missing_telemetry: list[str] = Field(default_factory=list)
    proposed_soar_actions: list[dict[str, Any]] = Field(default_factory=list)
