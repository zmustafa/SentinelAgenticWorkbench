"""End-to-end tests for Folder Workspaces, FTS5/regex search, tabular SQL, versioning, and bidirectional ws_* agent tools."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.auth.permissions import SYSTEM_ROLES
from app.connectors.base import ConnectorToolset
from app.core.db import Base
from app.core.security import Principal
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.folder_workspaces import service as fw_service
from app.folder_workspaces.agent_tools import register_folder_workspace_tools

_ROLE_PERMS: dict[str, frozenset[str]] = {
    name: frozenset(perms) for name, _desc, perms in SYSTEM_ROLES
}


def _principal(role: str = "soc_analyst", subject: str = "analyst-1", tenant: str = "t-fw") -> Principal:
    return Principal(
        subject=subject,
        email=f"{subject}@contoso.com",
        tenant_id=tenant,
        role=role,
        permissions=_ROLE_PERMS[role],
    )


@pytest.fixture
async def fw_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    blobs_dir = tmp_path / "fw_blobs"
    blobs_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SAW_FOLDER_WORKSPACES_DIR", str(blobs_dir))

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'fw.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.exec_driver_sql(
            "CREATE VIRTUAL TABLE IF NOT EXISTS folder_workspace_fts USING fts5("
            "workspace_id UNINDEXED, file_id UNINDEXED, path, "
            "start_line UNINDEXED, end_line UNINDEXED, content, tokenize='unicode61')"
        )
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    yield maker, blobs_dir
    await engine.dispose()


@pytest.mark.asyncio
async def test_path_traversal_rejection_and_zip_unpack_indexing(fw_env):
    maker, _ = fw_env
    alice = _principal("soc_analyst", "alice")

    # 1. Path traversal, drive letters, and null/control chars must be rejected
    for bad in ("../etc/passwd", "logs/../../secret.key", "C:\\Windows\\win.ini", "a\x00b.txt", ""):
        with pytest.raises(HTTPException) as exc:
            fw_service.normalize_virtual_path(bad)
        assert exc.value.status_code == 400

    async with maker() as db:
        ws = await fw_service.create_folder_workspace(
            db,
            alice,
            name="IR-4821 Investigation",
            description="AEM Java + VPN logs",
        )

        # 2. Build an in-memory .zip archive with nested folders, Markdown + IOCs, and CSV log
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr(
                "runbooks/aem-containment.md",
                "# AEM Containment\nBlock C2 IP 198.51.100.77 and patch CVE-2024-38816 (T1190 / T1059.004) for alex@contoso.com.\n",
            )
            zf.writestr(
                "logs/vpn_events.csv",
                "ts,src_ip,user_upn,outcome,bytes\n"
                "2026-11-24T01:00:00Z,198.51.100.77,alex@contoso.com,FAIL,400\n"
                "2026-11-24T01:01:00Z,198.51.100.77,alex@contoso.com,FAIL,410\n"
                "2026-11-24T01:02:00Z,198.51.100.77,alex@contoso.com,SUCCESS,18200\n"
                "2026-11-24T01:05:00Z,203.0.113.10,bob@contoso.com,FAIL,300\n",
            )
        imported = await fw_service.unpack_zip_into_workspace(
            db, ws, zbuf.getvalue(), actor_id=alice.subject
        )
        assert len(imported) == 2

        all_nodes = await fw_service.list_workspace_files(db, ws)
        paths = {n["path"] for n in all_nodes}
        assert {"runbooks", "runbooks/aem-containment.md", "logs", "logs/vpn_events.csv"} <= paths

        md_node = next(n for n in all_nodes if n["path"] == "runbooks/aem-containment.md")
        assert "198.51.100.77" in md_node["extracted_iocs"]["ips"]
        assert "CVE-2024-38816" in md_node["extracted_iocs"]["cves"]
        assert "T1059.004" in md_node["extracted_iocs"]["mitre_techniques"]

        # 3. Hybrid Regex + FTS5 BM25 search
        s_exact = await fw_service.search_workspace_files(db, ws, "CVE-2024-38816")
        assert s_exact["total_matches"] == 1
        assert s_exact["matches"][0]["path"] == "runbooks/aem-containment.md"
        assert s_exact["matches"][0]["line"] == 2

        s_fts = await fw_service.search_workspace_files(db, ws, "Containment patch", mode="fts")
        assert s_fts["total_matches"] >= 1

        # 4. Sandboxed read-only SQLite tabular SQL query + mutation block
        tab = await fw_service.query_tabular_file(
            db,
            ws,
            "logs/vpn_events.csv",
            sql_query="SELECT src_ip, COUNT(*) AS fail_hits FROM data WHERE outcome = 'FAIL' GROUP BY src_ip ORDER BY fail_hits DESC",
        )
        assert tab["rows"] == [
            {"src_ip": "198.51.100.77", "fail_hits": 2},
            {"src_ip": "203.0.113.10", "fail_hits": 1},
        ]

        for forbidden_sql in (
            "DROP TABLE data",
            "SELECT * FROM data; DELETE FROM data",
            "ATTACH DATABASE ':memory:' AS other",
        ):
            with pytest.raises(HTTPException) as sql_exc:
                await fw_service.query_tabular_file(db, ws, "logs/vpn_events.csv", sql_query=forbidden_sql)
            assert sql_exc.value.status_code == 400


@pytest.mark.asyncio
async def test_bidirectional_agent_ws_tools_version_diff_restore_and_rbac(fw_env):
    maker, _ = fw_env
    alice = _principal("soc_analyst", "alice", tenant="t-agent-ws")
    bob = _principal("soc_analyst", "bob", tenant="t-agent-ws")
    other_tenant_user = _principal("soc_analyst", "mallory", tenant="t-other")

    emitted_events: list[dict] = []

    async with maker() as db:
        # Ensure Demo Sentinel schema exists in this test DB so ws_save_kql_results can run KQL
        from app.demo_catalog import seed_demo_db_records_async

        await seed_demo_db_records_async(db, tenant_id=alice.tenant_id)
        await db.commit()

        ws = await fw_service.create_folder_workspace(
            db,
            alice,
            name="Agent-Collaborative-Tree",
            visibility="private",
            write_policy="auto_versioned",
            sentinel_workspace_id=DEMO_WORKSPACE_ID,
        )

        # Private workspace blocks Bob (same tenant) & Mallory (different tenant)
        with pytest.raises(HTTPException) as bob_exc:
            await fw_service.get_accessible_workspace(db, ws.id, bob)
        assert bob_exc.value.status_code == 403

        with pytest.raises(HTTPException) as mal_exc:
            await fw_service.get_accessible_workspace(db, ws.id, other_tenant_user)
        assert mal_exc.value.status_code == 404

    toolset = ConnectorToolset()
    register_folder_workspace_tools(
        toolset,
        folder_workspace_id=ws.id,
        principal=alice,
        sentinel_workspace_id=DEMO_WORKSPACE_ID,
        chat_id="chat-test-1",
        session_factory=maker,
        on_file_event=lambda e: emitted_events.append(e),
    )
    tool_names = set(toolset.tool_names())
    assert {
        "ws_list_files",
        "ws_search_files",
        "ws_read_file",
        "ws_query_tabular",
        "ws_write_file",
        "ws_edit_file",
        "ws_save_kql_results",
        "ws_mkdir_or_move",
    } <= tool_names

    # 1. Agent writes v1 report
    w_res = await toolset.call(
        "ws_write_file",
        {
            "path": "reports/postmortem.md",
            "content": "# Incident Postmortem\nStatus: Investigating\nPrimary IP: 198.51.100.77\n",
            "change_summary": "Drafted initial postmortem",
        },
    )
    assert not w_res.get("isError")
    assert json.loads(w_res["content"][0])["version_num"] == 1

    # 2. Agent surgically edits report -> v2
    e_res = await toolset.call(
        "ws_edit_file",
        {
            "path": "reports/postmortem.md",
            "old_str": "Status: Investigating",
            "new_str": "Status: Contained\nOwner: SOC Tier-3",
            "change_summary": "Marked contained",
        },
    )
    assert not e_res.get("isError")
    e_payload = json.loads(e_res["content"][0])
    assert e_payload["version_num"] == 2
    assert e_payload["added_lines"] == 2
    assert e_payload["removed_lines"] == 1

    # 3. Agent exports live Demo Sentinel KQL directly to CSV inside Folder Workspace
    kql_res = await toolset.call(
        "ws_save_kql_results",
        {
            "path": "exports/demo_signins.csv",
            "kql": "SigninLogs | take 5",
            "format": "csv",
            "timespan": "P7D",
        },
    )
    assert not kql_res.get("isError")
    kql_payload = json.loads(kql_res["content"][0])
    assert kql_payload["rows_exported"] >= 1

    # 4. Agent queries its own exported CSV via ws_query_tabular!
    q_res = await toolset.call(
        "ws_query_tabular",
        {
            "path": "exports/demo_signins.csv",
            "sql_query": "SELECT COUNT(*) AS cnt FROM data",
        },
    )
    assert not q_res.get("isError")
    assert json.loads(q_res["content"][0])["rows"][0]["cnt"] == kql_payload["rows_exported"]

    assert [e["kind"] for e in emitted_events] == ["created", "edited", "kql_export"]

    # 5. Verify Version Diff (v1 -> v2) and 1-click Restore (back to v1 -> creates v3)
    async with maker() as db:
        ws_refreshed = await fw_service.get_accessible_workspace(db, ws.id, alice)
        diff = await fw_service.diff_file_versions(
            db, ws_refreshed, "reports/postmortem.md", from_version=1, to_version=2
        )
        assert "+Status: Contained" in diff["unified_diff"]
        assert "-Status: Investigating" in diff["unified_diff"]

        restored = await fw_service.restore_file_version(
            db, ws_refreshed, "reports/postmortem.md", 1, actor_id=alice.subject
        )
        assert restored.version_num == 3
        assert "Status: Investigating" in restored.extracted_text

        # Export workspace as .zip and verify both files are inside
        zip_out = await fw_service.build_workspace_zip_bytes(db, ws_refreshed)
        with zipfile.ZipFile(io.BytesIO(zip_out)) as zf:
            assert {"reports/postmortem.md", "exports/demo_signins.csv"} <= set(zf.namelist())


@pytest.mark.asyncio
async def test_native_xlsx_docx_pdf_generation_autocompile_and_incident_export(fw_env):
    from openpyxl import load_workbook
    from pypdf import PdfReader
    from sqlalchemy import select as sa_select
    from app.models import FolderWorkspaceFile

    maker, _ = fw_env
    alice = _principal("soc_analyst", "alice", tenant="t-native-docs")

    async with maker() as db:
        from app.demo_catalog import seed_demo_db_records_async

        await seed_demo_db_records_async(db, tenant_id=alice.tenant_id)
        await db.commit()
        ws = await fw_service.create_folder_workspace(
            db,
            alice,
            name="Native-Office-Suite",
            sentinel_workspace_id=DEMO_WORKSPACE_ID,
        )

    toolset = ConnectorToolset()
    register_folder_workspace_tools(
        toolset,
        folder_workspace_id=ws.id,
        principal=alice,
        sentinel_workspace_id=DEMO_WORKSPACE_ID,
        session_factory=maker,
    )
    assert {"ws_create_excel", "ws_create_document", "ws_export_incidents"} <= set(toolset.tool_names())

    # 1. Multi-sheet native .xlsx creation with numbers, hyperlinks, formula-injection guard, and multi-sheet SQL
    xl_res = await toolset.call(
        "ws_create_excel",
        {
            "path": "exports/triage_workbook.xlsx",
            "title": "SOC Triage Workbook",
            "sheets": [
                {
                    "name": "Incidents",
                    "rows": [
                        {
                            "Incident Number": 10401,
                            "Title": "DET-10042; Auth Failure",
                            "Severity": "High",
                            "Status": "Active",
                            "CLI": "=CMD|' /C calc'!A0",
                            "Incident URL": "https://security.microsoft.com/incident2/900101/overview",
                        },
                        {
                            "Incident Number": 10402,
                            "Title": "Password Spray",
                            "Severity": "High",
                            "Status": "Closed",
                            "CLI": "-EncodedCommand ZWNobyBoZWxsbw==",
                            "Incident URL": "https://security.microsoft.com/incident2/900102/overview",
                        },
                    ],
                },
                {
                    "name": "Summary",
                    "columns": ["Metric", "Count"],
                    "rows": [["Total High", 2], ["Closed", 1]],
                },
            ],
        },
    )
    assert not xl_res.get("isError")

    async with maker() as db:
        ws_cur = await fw_service.get_accessible_workspace(db, ws.id, alice)
        f_xl = (
            await db.execute(
                sa_select(FolderWorkspaceFile).where(
                    FolderWorkspaceFile.workspace_id == ws.id,
                    FolderWorkspaceFile.path == "exports/triage_workbook.xlsx",
                )
            )
        ).scalar_one()
        raw_xl = fw_service.read_blob_bytes(f_xl.storage_blob_key)
        assert raw_xl[:4] == b"PK\x03\x04"

        wb = load_workbook(io.BytesIO(raw_xl))
        assert wb.sheetnames == ["Incidents", "Summary"]
        s_inc = wb["Incidents"]
        assert s_inc.freeze_panes == "A2"
        assert s_inc["A2"].value == 10401 and isinstance(s_inc["A2"].value, int)
        # Formula injection string is stored strictly as plain string ('s'), never executable formula ('f')
        assert s_inc["E2"].data_type == "s"
        assert s_inc["E3"].data_type == "s"
        assert s_inc["F2"].hyperlink is not None

        # Multi-sheet SQL + semicolon inside SQL string literal (`'%DET-10042;%'`)
        q_sheet1 = await fw_service.query_tabular_file(
            db,
            ws_cur,
            "exports/triage_workbook.xlsx",
            sql_query="SELECT Status, COUNT(*) AS cnt FROM data WHERE Title LIKE '%DET-10042;%' GROUP BY Status",
            sheet_name="Incidents",
        )
        assert q_sheet1["available_sheets"] == ["Incidents", "Summary"]
        assert q_sheet1["rows"] == [{"Status": "Active", "cnt": 1}]

        q_sheet2 = await fw_service.query_tabular_file(
            db,
            ws_cur,
            "exports/triage_workbook.xlsx",
            sql_query="SELECT Metric, Count FROM data",
            sheet_name="Summary",
        )
        assert q_sheet2["rows"] == [
            {"Metric": "Total High", "Count": 2},
            {"Metric": "Closed", "Count": 1},
        ]

    # 2. Native .docx AND .pdf creation + table text indexing + full-text search
    docx_res = await toolset.call(
        "ws_create_document",
        {
            "path": "reports/executive_postmortem.docx",
            "title": "Operation CloudPivot Postmortem",
            "tlp": "TLP:AMBER",
            "markdown": "# Executive Summary\nConfirmed C2 beacon to `198.51.100.77` by `alex@contoso.com`.",
            "tables": [
                {
                    "title": "Confirmed Indicators",
                    "columns": ["Indicator", "Type", "Verdict"],
                    "rows": [["198.51.100.77", "IPv4", "Malicious C2"]],
                }
            ],
        },
    )
    assert not docx_res.get("isError")

    pdf_res = await toolset.call(
        "ws_create_document",
        {
            "path": "reports/executive_postmortem.pdf",
            "format": "pdf",
            "title": "Operation CloudPivot PDF",
            "markdown": "# PDF Report\nCritical remediation completed for CVE-2024-38816.",
        },
    )
    assert not pdf_res.get("isError")

    # 3. Auto-compilation guard when LLM calls `ws_write_file` on `.xlsx` (with SpreadsheetML XML!), `.docx`, or `.pdf`
    spreadsheetml_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<?mso-application progid="Excel.Sheet"?>\n'
        '<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">\n'
        '<Worksheet ss:Name="Open High Incidents"><Table>\n'
        '<Row><Cell><Data ss:Type="String">Incident Number</Data></Cell><Cell><Data ss:Type="String">Severity</Data></Cell></Row>\n'
        '<Row><Cell><Data ss:Type="Number">10401</Data></Cell><Cell><Data ss:Type="String">High</Data></Cell></Row>\n'
        '</Table></Worksheet></Workbook>'
    )
    auto_xl_res = await toolset.call(
        "ws_write_file",
        {"path": "exports/from_xml_fallback.xlsx", "content": spreadsheetml_xml},
    )
    assert not auto_xl_res.get("isError")

    # 4. Direct 1-call `ws_export_incidents` & `ws_save_kql_results` to native `.xlsx`
    inc_exp = await toolset.call(
        "ws_export_incidents",
        {
            "path": "exports/all_demo_high_incidents.xlsx",
            "severity": "High,Critical",
            "lookback": "90d",
        },
    )
    assert not inc_exp.get("isError")
    assert json.loads(inc_exp["content"][0])["incidents_exported"] >= 1

    kql_xl = await toolset.call(
        "ws_save_kql_results",
        {
            "path": "exports/signins_native.xlsx",
            "kql": "SigninLogs | take 4",
        },
    )
    assert not kql_xl.get("isError")
    assert json.loads(kql_xl["content"][0])["format"] == "xlsx"

    async with maker() as db:
        ws_cur = await fw_service.get_accessible_workspace(db, ws.id, alice)
        # Verify `.docx` is genuine ZIP/OOXML AND extracted table row is searchable
        f_docx = (
            await db.execute(
                sa_select(FolderWorkspaceFile).where(
                    FolderWorkspaceFile.workspace_id == ws.id,
                    FolderWorkspaceFile.path == "reports/executive_postmortem.docx",
                )
            )
        ).scalar_one()
        raw_docx = fw_service.read_blob_bytes(f_docx.storage_blob_bytes if hasattr(f_docx, "storage_blob_bytes") else f_docx.storage_blob_key)
        assert raw_docx[:4] == b"PK\x03\x04"
        assert "| Indicator | Type | Verdict |" in f_docx.extracted_text

        # Verify `.pdf` starts with `%PDF-` and is readable by pypdf
        f_pdf = (
            await db.execute(
                sa_select(FolderWorkspaceFile).where(
                    FolderWorkspaceFile.workspace_id == ws.id,
                    FolderWorkspaceFile.path == "reports/executive_postmortem.pdf",
                )
            )
        ).scalar_one()
        raw_pdf = fw_service.read_blob_bytes(f_pdf.storage_blob_key)
        assert raw_pdf.startswith(b"%PDF-")
        assert len(PdfReader(io.BytesIO(raw_pdf)).pages) >= 1

        # Verify `from_xml_fallback.xlsx` auto-compiled SpreadsheetML XML into a real `.xlsx`!
        f_auto = (
            await db.execute(
                sa_select(FolderWorkspaceFile).where(
                    FolderWorkspaceFile.workspace_id == ws.id,
                    FolderWorkspaceFile.path == "exports/from_xml_fallback.xlsx",
                )
            )
        ).scalar_one()
        raw_auto = fw_service.read_blob_bytes(f_auto.storage_blob_key)
        assert raw_auto[:4] == b"PK\x03\x04"
        wb_auto = load_workbook(io.BytesIO(raw_auto))
        assert wb_auto.sheetnames == ["Open High Incidents"]
        assert wb_auto["Open High Incidents"]["A2"].value == 10401

        # Verify FTS/hybrid search finds indicators inside both `.docx` and `.pdf`
        s_docx = await fw_service.search_workspace_files(db, ws_cur, "Malicious C2")
        assert any(m["path"] == "reports/executive_postmortem.docx" for m in s_docx["matches"])
        s_pdf = await fw_service.search_workspace_files(db, ws_cur, "CVE-2024-38816")
        assert any(m["path"] == "reports/executive_postmortem.pdf" for m in s_pdf["matches"])


@pytest.mark.asyncio
async def test_copy_duplicate_batch_move_delete_zip_and_version_history_continuity(fw_env):
    maker, _ = fw_env
    alice = _principal("soc_analyst", "alice-1", "t-fw-ops")

    async with maker() as db:
        ws_a = await fw_service.create_folder_workspace(db, alice, name="IR-Ops-A")
        ws_b = await fw_service.create_folder_workspace(db, alice, name="IR-Ops-B")

        # Create v1 then edit to v2 on queries/imds.kql
        await fw_service.upsert_file_bytes(
            db, ws_a, "queries/imds.kql", b"DeviceProcessEvents | take 5\n", actor_id=alice.subject
        )
        await fw_service.upsert_file_bytes(
            db, ws_a, "queries/imds.kql", b"DeviceProcessEvents | where FileName == 'curl'\n", actor_id=alice.subject
        )
        await fw_service.upsert_file_bytes(
            db, ws_a, "logs/vpn.csv", b"ip,user\n198.51.100.77,alex@contoso.com\n", actor_id=alice.subject
        )

        # 1. Duplicate in same folder auto-renames (`(copy)` and `(copy 2)`)
        dup1 = await fw_service.copy_nodes(
            db, ws_a, ["queries/imds.kql"], target_dir="queries", on_conflict="rename", actor_id=alice.subject
        )
        assert dup1["paths"] == ["queries/imds (copy).kql"]
        dup2 = await fw_service.copy_nodes(
            db, ws_a, ["queries/imds (copy).kql"], target_dir="queries", on_conflict="rename", actor_id=alice.subject
        )
        assert dup2["paths"] == ["queries/imds (copy 2).kql"]

        # 2. Move/rename preserves full version history (v1 -> v2) and unified diff at the new path
        mv = await fw_service.move_or_rename_node(
            db, ws_a, "queries/imds.kql", "archive/imds-renamed.kql", actor_id=alice.subject
        )
        assert mv["path"] == "archive/imds-renamed.kql"
        vers = await fw_service.list_file_versions(db, ws_a, "archive/imds-renamed.kql")
        assert [v["version_num"] for v in vers] == [2, 1]
        diff = await fw_service.diff_file_versions(
            db, ws_a, "archive/imds-renamed.kql", from_version=1, to_version=2
        )
        assert "curl" in diff["unified_diff"]

        # 3. Recursive folder copy into another workspace (`source_ws`)
        cross_cp = await fw_service.copy_nodes(
            db, ws_b, ["queries", "logs"], target_dir="imported", source_ws=ws_a, actor_id=alice.subject
        )
        assert set(cross_cp["paths"]) == {"imported/queries", "imported/logs"}
        b_files = {f["path"] for f in await fw_service.list_workspace_files(db, ws_b)}
        assert "imported/logs/vpn.csv" in b_files
        assert "imported/queries/imds (copy).kql" in b_files

        # 4. Selection & subfolder .zip export
        sel_zip = await fw_service.build_workspace_zip_bytes(
            db, ws_b, selected_paths=["imported/logs"]
        )
        with zipfile.ZipFile(io.BytesIO(sel_zip)) as zf:
            assert zf.namelist() == ["imported/logs/vpn.csv"]

        # 5. Batch move & batch delete with ancestor+descendant deduplication
        bmv = await fw_service.batch_move_nodes(
            db, ws_a, ["queries", "queries/imds (copy).kql"], "staging", actor_id=alice.subject
        )
        assert bmv["paths"] == ["staging/queries"]
        deleted_n = await fw_service.batch_delete_nodes(
            db, ws_a, ["staging", "staging/queries/imds (copy).kql"]
        )
        assert deleted_n >= 3
        remaining = {f["path"] for f in await fw_service.list_workspace_files(db, ws_a)}
        assert not any(p.startswith("staging") for p in remaining)
        assert "archive/imds-renamed.kql" in remaining


@pytest.mark.asyncio
async def test_pinning_folder_and_inline_at_folder_mention_context(fw_env):
    maker, _ = fw_env
    alice = _principal("soc_analyst", subject="alice-pin")

    async with maker() as db:
        ws = await fw_service.create_folder_workspace(db, alice, name="AEM Investigation")
        await fw_service.upsert_file_bytes(
            db,
            ws,
            "entry-verdict/01-baseline.kql",
            b"CommonSecurityLog | where DestinationPort == 443 | count",
            actor_id=alice.subject,
        )
        await fw_service.upsert_file_bytes(
            db,
            ws,
            "entry-verdict/README.md",
            b"# Entry Verdict\nAuthenticated JSP upload on author node.",
            actor_id=alice.subject,
        )
        await fw_service.upsert_file_bytes(
            db,
            ws,
            "all-hosts-replay.html",
            b"<html><body>Host replay summary</body></html>",
            actor_id=alice.subject,
        )

        # 1. Explicit folder pin (`entry-verdict/`) embeds folder manifest + descendant file contents
        _, ctx_folder = await fw_service.build_agent_workspace_context(
            db,
            ws.id,
            alice,
            pinned_paths=["entry-verdict/", "entry-verdict/README.md"],
        )
        assert '<workspace_folder path="entry-verdict/" file_count="2"' in ctx_folder
        assert "entry-verdict/01-baseline.kql" in ctx_folder
        assert "Authenticated JSP upload on author node." in ctx_folder
        # Deduplicated: README.md is not emitted twice when both folder and child file are pinned
        assert ctx_folder.count('<workspace_file path="entry-verdict/README.md"') == 1
        assert '<workspace_file path="all-hosts-replay.html"' not in ctx_folder

        # 2. Inline `@entry-verdict/` typed directly in message_text resolves folder even with empty pinned_paths
        _, ctx_inline = await fw_service.build_agent_workspace_context(
            db,
            ws.id,
            alice,
            pinned_paths=[],
            message_text="Summarize everything inside @entry-verdict/ please.",
        )
        assert '<workspace_folder path="entry-verdict/" file_count="2"' in ctx_inline
        assert "CommonSecurityLog | where DestinationPort == 443" in ctx_inline

        # 3. Root `@/` attaches the entire workspace
        _, ctx_root = await fw_service.build_agent_workspace_context(
            db,
            ws.id,
            alice,
            pinned_paths=["/"],
        )
        assert '<workspace_folder path="/" file_count="3"' in ctx_root
        assert "all-hosts-replay.html" in ctx_root



