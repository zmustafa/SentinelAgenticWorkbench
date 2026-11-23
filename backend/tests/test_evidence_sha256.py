"""M3 tests for SHA-256 Forensic Evidence Locker, tamper detection, STIX 2.1, PDF report, and Sentinel sync."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pytest
from pypdf import PdfReader
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import cases as cases_api
from app.api import evidence as ev_api
from app.auth.permissions import ALL_PERMISSIONS
from app.core.crypto import encrypt, is_encrypted
from app.core.db import Base
from app.core.security import Principal
from app.demo_catalog import ATTACKER_IP, DEMO_CUSTOMER_ID, DEMO_WORKSPACE_ID, VICTIM_UPN
from app.evidence import hasher, registry


def _principal(tenant: str = "t-m3-ev", perms: list[str] | None = None) -> Principal:
    return Principal(
        subject="analyst-ev",
        email="analyst-ev@contoso.com",
        tenant_id=tenant,
        role="soc_analyst",
        permissions=frozenset(perms if perms is not None else ALL_PERMISSIONS),
    )


@pytest.fixture
async def m3_ev_db(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(registry, "_INDEX", tmp_path / "evidence_locker.json")
    monkeypatch.setattr(registry, "_BLOB_DIR", tmp_path / "evidence")
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'm3_evidence.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


def test_canonical_envelope_deterministic_serialization():
    env = hasher.build_canonical_envelope(
        workspace_customer_id=DEMO_CUSTOMER_ID,
        kql_query="  SigninLogs | where IPAddress == '198.51.100.77'  ",
        timespan_start="2026-11-21T18:00:00+00:00",
        timespan_end="2026-11-22T18:00:00+00:00",
        captured_at="2026-11-22T18:00:00+00:00",
        columns=[{"name": "UserPrincipalName", "type": "string"}, {"name": "Hits", "type": "long"}],
        rows=[{"Hits": 19, "UserPrincipalName": VICTIM_UPN}],
    )
    b1 = hasher.serialize_canonical_envelope(env)
    # Reordered dict keys must serialize byte-identically
    reordered = dict(reversed(list(env.items())))
    b2 = hasher.serialize_canonical_envelope(reordered)
    assert b1 == b2
    expected_bytes = json.dumps(
        env, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert b1 == expected_bytes
    assert hasher.hash_canonical_bytes(b1) == hashlib.sha256(expected_bytes).hexdigest()


@pytest.mark.asyncio
async def test_capture_kql_verify_pass_and_tamper_detection(m3_ev_db):
    principal = _principal()

    async with m3_ev_db() as db:
        # 1. Capture live Demo KQL result into encrypted SHA-256 evidence locker
        cap_res = await ev_api.capture_kql_endpoint(
            ev_api.CaptureKqlRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                title="CloudPivot SigninLogs Brute-Force Proof",
                kql_query=f'SigninLogs | where IPAddress == "{ATTACKER_IP}" | summarize Hits=count() by UserPrincipalName',
                timespan="P7D",
            ),
            principal=principal,
            db=db,
        )
        item = cap_res["item"]
        digest = cap_res["sha256_digest"]
        assert len(digest) == 64
        assert item["sha256_digest"] == digest
        assert item["workspace_id"] == DEMO_WORKSPACE_ID
        assert item["row_count"] == 1
        assert item["scanned_bytes"] > 0

        # Confirm on-disk blob is encrypted at rest via app.core.crypto (no plaintext rows on disk!)
        bpath = registry.blob_path(item["id"])
        raw_disk_text = bpath.read_text(encoding="utf-8")
        assert VICTIM_UPN not in raw_disk_text
        raw_disk_json = json.loads(raw_disk_text)
        assert is_encrypted(raw_disk_json["encrypted_envelope"])

        # 2. Verify SHA-256 passes cleanly
        ver_ok = await ev_api.verify_sha256_endpoint(item["id"], principal=principal, db=db)
        assert ver_ok["verified"] is True
        assert ver_ok["expected_sha256"] == digest
        assert ver_ok["computed_sha256"] == digest
        assert ver_ok["row_count"] == 1
        assert ver_ok["captured_at"]

        # 3. Tamper Case A: Corrupt encrypted ciphertext bytes on disk -> verification FAILS
        orig_token = raw_disk_json["encrypted_envelope"]
        flipped_char = "A" if orig_token[-2] != "A" else "B"
        tampered_cipher = orig_token[:-2] + flipped_char + orig_token[-1]
        bpath.write_text(
            json.dumps({"schema": "kql_envelope_v1", "encrypted_envelope": tampered_cipher}),
            encoding="utf-8",
        )
        ver_corrupt = await ev_api.verify_sha256_endpoint(item["id"], principal=principal, db=db)
        assert ver_corrupt["verified"] is False
        assert ver_corrupt["expected_sha256"] == digest

        # 4. Tamper Case B: Re-encrypt altered row content with valid Fernet key -> digest mismatch FAILS
        forged_envelope = hasher.build_canonical_envelope(
            workspace_customer_id=DEMO_CUSTOMER_ID,
            kql_query=item["kql_query"],
            timespan_start=item["timespan_start"],
            timespan_end=item["timespan_end"],
            captured_at=item["captured_at"],
            columns=[{"name": "UserPrincipalName", "type": "string"}, {"name": "Hits", "type": "long"}],
            rows=[{"UserPrincipalName": "forged@contoso.com", "Hits": 999}],
        )
        forged_bytes = hasher.serialize_canonical_envelope(forged_envelope)
        bpath.write_text(
            json.dumps({"schema": "kql_envelope_v1", "encrypted_envelope": encrypt(forged_bytes.decode("utf-8"))}),
            encoding="utf-8",
        )
        ver_forged = await ev_api.verify_sha256_endpoint(item["id"], principal=principal, db=db)
        assert ver_forged["verified"] is False
        assert ver_forged["expected_sha256"] == digest
        assert ver_forged["computed_sha256"] != digest


@pytest.mark.asyncio
async def test_case_stix21_pdf_report_and_sentinel_sync(m3_ev_db):
    principal = _principal()

    async with m3_ev_db() as db:
        # Create forensic Case with MITRE tactics/techniques & IOCs
        created = await cases_api.create_case(
            cases_api.CaseCreate(
                title="Case #4821 — Operation CloudPivot Intrusion",
                summary="Multi-cloud credential theft from AWS EC2 IMDSv1 to Entra ID and Key Vault.",
                severity="critical",
                verdict="true_positive",
                workspace_id=DEMO_WORKSPACE_ID,
                workspace_name="Contoso Demo SecOps",
                sentinel_incident_number=4821,
                sentinel_incident_arm_id=(
                    "/subscriptions/00000000-0000-4000-8000-00000000a1b2/resourceGroups/rg-contoso-secops-demo"
                    f"/providers/Microsoft.OperationalInsights/workspaces/{DEMO_WORKSPACE_ID}"
                    "/providers/Microsoft.SecurityInsights/incidents/00000000-0000-4000-8000-000000004821"
                ),
                mitre_tactics_json=["InitialAccess", "CredentialAccess", "Exfiltration"],
                mitre_techniques_json=["T1190", "T1552.005", "T1530"],
                iocs_json=[
                    {"value": ATTACKER_IP, "type": "ipv4", "confidence": 96},
                    {"value": "https://entra-token-sync.evil.example/oauth", "type": "url", "confidence": 91},
                    {"value": VICTIM_UPN, "type": "upn", "confidence": 85},
                ],
                risk_score=95,
                confidence=94,
                assignee="soc-lead@contoso.com",
            ),
            principal=principal,
            db=db,
        )
        case_id = created["id"]
        assert created["workspace_id"] == DEMO_WORKSPACE_ID
        assert created["sentinel_incident_number"] == 4821
        assert created["verdict"] == "true_positive"

        # Pin forensic KQL evidence directly onto the Case
        ev_cap = await ev_api.capture_kql_endpoint(
            ev_api.CaptureKqlRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                title="IMDSv1 Credential Theft Process Event",
                kql_query="DeviceProcessEvents | where ProcessCommandLine has '169.254.169.254'",
                timespan="P7D",
                case_id=case_id,
            ),
            principal=principal,
            db=db,
        )
        ev_digest = ev_cap["sha256_digest"]

        # Stage Sentinel writeback SOAR actions from the Case
        sync_res = await cases_api.sync_case_to_sentinel(
            case_id,
            cases_api.SyncSentinelRequest(
                update_incident=True,
                status="Active",
                severity="High",
            ),
            principal=principal,
            db=db,
        )
        assert sync_res["ok"] is True
        assert len(sync_res["actions"]) == 2
        assert {a["action_type"] for a in sync_res["actions"]} == {"incident_comment", "incident_update"}

        # Export OASIS STIX 2.1 Bundle
        stix = await cases_api.export_case_stix(case_id, principal=principal, db=db)
        assert stix["type"] == "bundle"
        assert stix["id"].startswith("bundle--")
        obj_types = [o["type"] for o in stix["objects"]]
        assert "incident" in obj_types
        assert obj_types.count("indicator") == 3
        assert obj_types.count("attack-pattern") == 3
        assert "relationship" in obj_types
        assert all(o["spec_version"] == "2.1" for o in stix["objects"])
        patterns = [o["pattern"] for o in stix["objects"] if o["type"] == "indicator"]
        assert f"[ipv4-addr:value = '{ATTACKER_IP}']" in patterns

        # Export Case PDF Report via xhtml2pdf
        pdf_resp = await cases_api.export_case_pdf(case_id, principal=principal, db=db)
        assert pdf_resp.media_type == "application/pdf"
        pdf_bytes = bytes(pdf_resp.body)
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 1500

        reader = PdfReader(io.BytesIO(pdf_bytes))
        extracted_text = "\n".join((page.extract_text() or "") for page in reader.pages)
        assert "Operation CloudPivot" in extracted_text
        assert "T1552.005" in extracted_text
        # Defanged IOC verification (never clickable raw IP/URL)
        assert "198[.]51[.]100[.]77" in extracted_text
        assert ev_digest[:16] in extracted_text
