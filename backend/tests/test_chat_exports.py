"""Unit and endpoint tests for configurable Chat exports (.md, .docx, .pdf)."""
from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import xml.etree.ElementTree as ET
import zipfile

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import chats as chats_api
from app.cases.chat_report_export import (
    collect_chat_export_bundle,
    render_chat_export_docx,
    render_chat_export_markdown,
    render_chat_export_pdf,
)
from app.core.db import Base
from app.core.security import Principal
from app.models import AuditLog, Chat, Message, ToolCall


@pytest.fixture
async def export_session_factory(tmp_path):
    db_file = tmp_path / "chat_export.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    yield factory
    await engine.dispose()


def _principal() -> Principal:
    return Principal(
        subject="dev-user",
        email="dev@example.com",
        tenant_id="default",
        role="admin",
        permissions=frozenset({"chat.use", "cases.write"}),
    )


def _sample_markdown() -> str:
    return (
        "## Assessment\n\n"
        "Observed activity from **198.51.100.77** targeting `jordan.taylor@contoso.com` "
        "and `https://evil.example.com/login`.\n\n"
        "| Source | Events |\n"
        "|---|---|\n"
        "| `SigninLogs` | 34 |\n"
        "| `OfficeActivity` | 489 |\n\n"
        "```kql\n"
        "SigninLogs\n"
        "| where UserPrincipalName =~ \"jordan.taylor@contoso.com\"\n"
        "| take 10\n"
        "```\n\n"
        "```mermaid\n"
        "flowchart LR\n"
        "    A[Attacker IP] --> B[User Sign-In]\n"
        "    B --> C[SharePoint Access]\n"
        "```\n\n"
        "### Next steps\n\n"
        "1. Verify Conditional Access policy coverage.\n"
        "2. Review recent MFA device updates.\n"
    )


@pytest.mark.asyncio
async def test_chat_export_options_and_all_three_formats(export_session_factory):
    now = datetime(2026, 11, 24, 15, 30, tzinfo=timezone.utc)
    async with export_session_factory() as db:
        chat = Chat(
            id="chat-exp-1",
            tenant_id="default",
            user_id="dev-user",
            title="Identity Compromise Triage",
            provider="openai",
            model="gpt-6-astra",
            workspace_id="contoso-secops-prod",
            thinking_level="deep",
            created_at=now,
        )
        u1 = Message(
            id="m-u1",
            chat_id=chat.id,
            role="user",
            content="Check earlier baseline for contoso.",
            created_at=now,
        )
        a1 = Message(
            id="m-a1",
            chat_id=chat.id,
            role="assistant",
            content="Earlier turn baseline looks normal.",
            provider="openai",
            model="gpt-6-astra",
            duration_ms=4200,
            created_at=now,
        )
        u2 = Message(
            id="m-u2",
            chat_id=chat.id,
            role="user",
            content="Profile jordan.taylor@contoso.com over 7 days.",
            created_at=now,
        )
        a2 = Message(
            id="m-a2",
            chat_id=chat.id,
            role="assistant",
            content=_sample_markdown(),
            provider="openai",
            model="gpt-6-astra",
            duration_ms=65300,
            investigation_json={
                "hypotheses": [
                    {
                        "agent": "identity_ueba",
                        "title": "Token replay from untrusted network",
                        "status": "refuted",
                        "evidence": "All 70043/70044 codes match expected session expiry.",
                    }
                ]
            },
            created_at=now,
        )
        tc_kql = ToolCall(
            id="tc-1",
            message_id=a2.id,
            chat_id=chat.id,
            tenant_id="default",
            tool_name="sentinel_query_kql",
            arguments_json={
                "workspace_id": "contoso-secops-prod",
                "timespan": "P7D",
                "purpose": "Aggregate interactive sign-in failures",
                "kql": 'SigninLogs\n| where TimeGenerated >= ago(7d)\n| summarize count() by ResultType',
            },
            result_json={"summary": "KQL returned 4 row(s) in 812 ms · 1.2 MB scanned", "is_error": False},
            kind="read",
            status="succeeded",
            duration_ms=812,
            created_at=now,
        )
        tc_prof = ToolCall(
            id="tc-2",
            message_id=a2.id,
            chat_id=chat.id,
            tenant_id="default",
            tool_name="sentinel_profile_identity_or_principal",
            arguments_json={"principal": "jordan.taylor@contoso.com", "lookback": "7d"},
            result_json={"summary": "Identity/Principal profile: 23884 events", "is_error": False},
            kind="read",
            status="succeeded",
            duration_ms=5180,
            created_at=now,
        )
        db.add_all([chat, u1, a1, u2, a2, tc_kql, tc_prof])
        await db.commit()

        # 1. Executive Clean Markdown (single message, NO prompt, NO KQL, NO tool trace, defanged IOCs)
        exec_resp = await chats_api.export_chat_report(
            chat.id,
            chats_api.ChatExportRequest(
                format="md",
                scope="message",
                message_id=a2.id,
                include_prompts=False,
                include_kql=False,
                include_tool_trace=False,
                include_metadata=False,
                defang_iocs=True,
            ),
            principal=_principal(),
            db=db,
        )
        exec_md = exec_resp.body.decode("utf-8")
        assert "Profile jordan" not in exec_md
        assert "Earlier turn baseline" not in exec_md
        assert "```kql" not in exec_md
        assert "Executed KQL Queries Appendix" not in exec_md
        assert "Tool Execution Trace" not in exec_md
        assert "198[.]51[.]100[.]77" in exec_md
        assert "hxxps[:]//evil[.]example[.]com/login" in exec_md
        assert "jordan.taylor[@]contoso.com" in exec_md

        # 2. Full Forensic Word (.docx) across full chat with prompts, KQL, tool trace & embedded Mermaid PNG
        docx_resp = await chats_api.export_chat_report(
            chat.id,
            chats_api.ChatExportRequest(
                format="docx",
                scope="chat",
                include_prompts=True,
                include_kql=True,
                include_tool_trace=True,
                include_metadata=True,
            ),
            principal=_principal(),
            db=db,
        )
        assert docx_resp.media_type == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        assert docx_resp.headers["X-Export-Filename"].endswith(".docx")
        with zipfile.ZipFile(io.BytesIO(docx_resp.body)) as zf:
            names = set(zf.namelist())
            assert {"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml"} <= names
            # Mermaid diagram rendered and embedded as word/media/diagram_1.png
            assert "word/media/diagram_1.png" in names
            doc_xml = zf.read("word/document.xml").decode("utf-8")
            ET.fromstring(doc_xml)  # Validates strict XML well-formedness
            assert "Earlier turn baseline looks normal." in doc_xml
            assert "Profile jordan.taylor@contoso.com over 7 days." in doc_xml
            assert "Aggregate interactive sign-in failures" in doc_xml
            assert "Token replay from untrusted network" in doc_xml
            assert "sentinel_profile_identity_or_principal" in doc_xml

        # 3. Analyst PDF (.pdf) with prompt + KQL appendix
        pdf_resp = await chats_api.export_chat_report(
            chat.id,
            chats_api.ChatExportRequest(
                format="pdf",
                scope="message",
                message_id=a2.id,
                include_prompts=True,
                include_kql=True,
                include_tool_trace=True,
                include_metadata=True,
            ),
            principal=_principal(),
            db=db,
        )
        assert pdf_resp.media_type == "application/pdf"
        assert pdf_resp.body.startswith(b"%PDF-")
        assert len(pdf_resp.body) > 2500

        # AuditLog entries recorded for all 3 exports
        from sqlalchemy import select
        audits = (await db.execute(select(AuditLog).where(AuditLog.action == "chat.export"))).scalars().all()
        assert len(audits) == 3


def test_mermaid_server_renderer_and_client_hidpi_override():
    import base64
    from app.connectors.mermaid_render import render_mermaid_png
    from app.cases.chat_report_export import ChatExportBundle, ExportedTurn, render_chat_export_docx, render_chat_export_pdf

    # Complex real-world flowchart with <br/>, Unicode arrow, dotted mid-labels, pipe labels, and subgraph
    src = (
        "flowchart LR\n"
        '    subgraph APP["Compromised Web Tier"]\n'
        '        A["cntsaemapp02t<br/>Nov 19 payloads"]\n'
        '        K["edge-gated payloads<br/>logged on web01p"]\n'
        "    end\n"
        '    A -->|"HTTP curl: Base64 command payload"| B["SQL Server 10.10.20.38 → DB"]\n'
        '    K -. "execution unresolved" .-> B\n'
    )
    server_png = render_mermaid_png(src)
    assert server_png is not None and server_png.startswith(b"\x89PNG\r\n\x1a\n")
    w_px = int.from_bytes(server_png[16:20], "big")
    h_px = int.from_bytes(server_png[20:24], "big")
    assert w_px > 600 and h_px > 180

    # Verify client-supplied 3x HiDPI mermaid_images override is embedded centered & aspect-locked
    b64 = base64.b64encode(server_png).decode("ascii")
    bundle = ChatExportBundle(
        chat_id="c-mmd",
        title="Mermaid Precision Check",
        workspace_id="contoso-secops-prod",
        incident_ref="",
        thinking_level="normal",
        scope="message",
        include_prompts=False,
        include_kql=False,
        include_tool_trace=False,
        include_metadata=True,
        defang_iocs=False,
        timezone_name="UTC",
        generated_at=datetime(2026, 11, 24, 17, 0, tzinfo=timezone.utc),
        sha256_digest="a" * 64,
        turns=[
            ExportedTurn(
                turn_index=1,
                assistant_id="a-1",
                assistant_markdown=f"```mermaid\n{src}```\n",
            )
        ],
        mermaid_images={
            src.strip(): {"png_base64": b64, "width": 720, "height": 340},
        },
    )
    docx_bytes = render_chat_export_docx(bundle)
    with zipfile.ZipFile(io.BytesIO(docx_bytes)) as zf:
        assert zf.read("word/media/diagram_1.png") == server_png
        doc_xml = zf.read("word/document.xml").decode("utf-8")
        assert 'val="center"' in doc_xml

    pdf_bytes = render_chat_export_pdf(bundle)
    assert pdf_bytes.startswith(b"%PDF-")

