"""Pure-Python OOXML Microsoft Word (``.docx``) Incident & War Room Briefing exporter.

Constructs a standards-compliant Open Packaging Conventions (OPC) ZIP archive containing
``[Content_Types].xml``, ``_rels/.rels``, ``word/_rels/document.xml.rels``, ``word/styles.xml``,
and ``word/document.xml`` using only the Python standard library (``zipfile`` +
``xml.etree.ElementTree``).
"""
from __future__ import annotations

from datetime import datetime, timezone
import io
import re
from typing import Any
import xml.etree.ElementTree as ET
import zipfile
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
REL_PKG_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"

ET.register_namespace("w", W_NS)


def _w(tag: str) -> str:
    return f"{{{W_NS}}}{tag}"


def _clean_xml_text(value: Any) -> str:
    """Strip ASCII control chars disallowed by XML 1.0 so Microsoft Word opens cleanly."""
    if value is None:
        return ""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(value))


def format_dual_tz(
    dt_or_iso: datetime | str | None,
    timezone_name: str = "America/Chicago",
) -> tuple[str, str]:
    """Return ``(local_str, utc_str)`` formatted timestamps for ``timezone_name`` and ``UTC``."""
    parsed: datetime | None = None
    if isinstance(dt_or_iso, datetime):
        parsed = dt_or_iso if dt_or_iso.tzinfo else dt_or_iso.replace(tzinfo=timezone.utc)
    elif isinstance(dt_or_iso, str) and dt_or_iso.strip():
        s = dt_or_iso.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(s)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return _clean_xml_text(dt_or_iso), _clean_xml_text(dt_or_iso)

    if parsed is None:
        return "—", "—"

    utc_dt = parsed.astimezone(timezone.utc)
    utc_str = utc_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    try:
        tz = ZoneInfo(timezone_name or "America/Chicago")
    except (ZoneInfoNotFoundError, KeyError, ValueError):
        tz = timezone.utc

    local_dt = utc_dt.astimezone(tz)
    tz_abbr = local_dt.strftime("%Z") or timezone_name
    local_str = f"{local_dt.strftime('%Y-%m-%d %H:%M:%S')} {tz_abbr}"
    return local_str, utc_str


def _content_types_xml() -> bytes:
    types = ET.Element(f"{{{CT_NS}}}Types")
    ET.SubElement(
        types,
        f"{{{CT_NS}}}Default",
        {"Extension": "rels", "ContentType": "application/vnd.openxmlformats-package.relationships+xml"},
    )
    ET.SubElement(
        types,
        f"{{{CT_NS}}}Default",
        {"Extension": "xml", "ContentType": "application/xml"},
    )
    ET.SubElement(
        types,
        f"{{{CT_NS}}}Override",
        {
            "PartName": "/word/document.xml",
            "ContentType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        },
    )
    ET.SubElement(
        types,
        f"{{{CT_NS}}}Override",
        {
            "PartName": "/word/styles.xml",
            "ContentType": "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml",
        },
    )
    return ET.tostring(types, encoding="utf-8", xml_declaration=True)


def _root_rels_xml() -> bytes:
    rels = ET.Element(f"{{{REL_PKG_NS}}}Relationships")
    ET.SubElement(
        rels,
        f"{{{REL_PKG_NS}}}Relationship",
        {
            "Id": "rId1",
            "Type": "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
            "Target": "word/document.xml",
        },
    )
    return ET.tostring(rels, encoding="utf-8", xml_declaration=True)


def _document_rels_xml() -> bytes:
    rels = ET.Element(f"{{{REL_PKG_NS}}}Relationships")
    ET.SubElement(
        rels,
        f"{{{REL_PKG_NS}}}Relationship",
        {
            "Id": "rIdStyles",
            "Type": "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
            "Target": "styles.xml",
        },
    )
    return ET.tostring(rels, encoding="utf-8", xml_declaration=True)


def _styles_xml() -> bytes:
    styles = ET.Element(_w("styles"))

    # Default paragraph + character defaults
    doc_defaults = ET.SubElement(styles, _w("docDefaults"))
    rpr_def = ET.SubElement(ET.SubElement(doc_defaults, _w("rPrDefault")), _w("rPr"))
    ET.SubElement(
        rpr_def,
        _w("rFonts"),
        {_w("ascii"): "Calibri", _w("hAnsi"): "Calibri", _w("cs"): "Calibri"},
    )
    ET.SubElement(rpr_def, _w("sz"), {_w("val"): "21"})
    ET.SubElement(rpr_def, _w("color"), {_w("val"): "111827"})

    def _add_pstyle(
        style_id: str,
        name: str,
        *,
        size_half_pt: str = "21",
        color: str = "111827",
        bold: bool = False,
        space_before: str = "80",
        space_after: str = "80",
        font: str = "Calibri",
    ) -> None:
        st = ET.SubElement(styles, _w("style"), {_w("type"): "paragraph", _w("styleId"): style_id})
        ET.SubElement(st, _w("name"), {_w("val"): name})
        ppr = ET.SubElement(st, _w("pPr"))
        ET.SubElement(ppr, _w("spacing"), {_w("before"): space_before, _w("after"): space_after})
        rpr = ET.SubElement(st, _w("rPr"))
        ET.SubElement(rpr, _w("rFonts"), {_w("ascii"): font, _w("hAnsi"): font})
        if bold:
            ET.SubElement(rpr, _w("b"))
        ET.SubElement(rpr, _w("color"), {_w("val"): color})
        ET.SubElement(rpr, _w("sz"), {_w("val"): size_half_pt})

    _add_pstyle("Normal", "Normal", size_half_pt="21", color="111827", space_before="40", space_after="80")
    _add_pstyle("Heading1", "heading 1", size_half_pt="28", color="312E81", bold=True, space_before="220", space_after="90")
    _add_pstyle("Heading2", "heading 2", size_half_pt="24", color="1E293B", bold=True, space_before="160", space_after="60")
    _add_pstyle("CodeBlock", "Code Block", size_half_pt="18", color="0F172A", space_before="40", space_after="60", font="Consolas")
    return ET.tostring(styles, encoding="utf-8", xml_declaration=True)


def _add_paragraph(
    parent: ET.Element,
    text: str,
    *,
    style: str = "Normal",
    bold: bool = False,
    color: str | None = None,
    font: str | None = None,
    size_half_pt: str | None = None,
) -> ET.Element:
    p = ET.SubElement(parent, _w("p"))
    ppr = ET.SubElement(p, _w("pPr"))
    ET.SubElement(ppr, _w("pStyle"), {_w("val"): style})

    r = ET.SubElement(p, _w("r"))
    if bold or color or font or size_half_pt:
        rpr = ET.SubElement(r, _w("rPr"))
        if font:
            ET.SubElement(rpr, _w("rFonts"), {_w("ascii"): font, _w("hAnsi"): font})
        if bold:
            ET.SubElement(rpr, _w("b"))
        if color:
            ET.SubElement(rpr, _w("color"), {_w("val"): color.lstrip("#")})
        if size_half_pt:
            ET.SubElement(rpr, _w("sz"), {_w("val"): size_half_pt})

    t = ET.SubElement(r, _w("t"), {XML_SPACE: "preserve"})
    t.text = _clean_xml_text(text)
    return p


def _add_banner_table(
    body: ET.Element,
    *,
    title: str,
    subtitle: str,
    meta_pairs: list[tuple[str, str]],
) -> None:
    tbl = ET.SubElement(body, _w("tbl"))
    tbl_pr = ET.SubElement(tbl, _w("tblPr"))
    ET.SubElement(tbl_pr, _w("tblW"), {_w("w"): "5000", _w("type"): "pct"})
    borders = ET.SubElement(tbl_pr, _w("tblBorders"))
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        ET.SubElement(
            borders,
            _w(side),
            {_w("val"): "single", _w("sz"): "6", _w("space"): "0", _w("color"): "312E81"},
        )

    # Row 1: Indigo executive banner
    tr1 = ET.SubElement(tbl, _w("tr"))
    tc1 = ET.SubElement(tr1, _w("tc"))
    tc1_pr = ET.SubElement(tc1, _w("tcPr"))
    ET.SubElement(tc1_pr, _w("gridSpan"), {_w("val"): "4"})
    ET.SubElement(tc1_pr, _w("shd"), {_w("val"): "clear", _w("color"): "auto", _w("fill"): "1E1B4B"})
    _add_paragraph(tc1, "SENTINEL AGENTIC WORKBENCH · EXECUTIVE FORENSIC BRIEFING", bold=True, color="A5B4FC", size_half_pt="18")
    _add_paragraph(tc1, title, bold=True, color="FFFFFF", size_half_pt="32")
    _add_paragraph(tc1, subtitle, color="E2E8F0", size_half_pt="20")

    # Metadata rows (2 key/value pairs per row = 4 cells)
    for idx in range(0, len(meta_pairs), 2):
        chunk = meta_pairs[idx : idx + 2]
        while len(chunk) < 2:
            chunk.append(("", ""))
        tr = ET.SubElement(tbl, _w("tr"))
        for k, v in chunk:
            tc_k = ET.SubElement(tr, _w("tc"))
            tc_k_pr = ET.SubElement(tc_k, _w("tcPr"))
            ET.SubElement(tc_k_pr, _w("shd"), {_w("val"): "clear", _w("color"): "auto", _w("fill"): "EEF2FF"})
            _add_paragraph(tc_k, k, bold=True, color="312E81", size_half_pt="19")

            tc_v = ET.SubElement(tr, _w("tc"))
            _add_paragraph(tc_v, v, color="0F172A", size_half_pt="19")


def _add_grid_table(
    body: ET.Element,
    headers: list[str],
    rows: list[list[str]],
    *,
    empty_note: str = "None recorded.",
) -> None:
    if not rows:
        _add_paragraph(body, empty_note, color="64748B")
        return

    tbl = ET.SubElement(body, _w("tbl"))
    tbl_pr = ET.SubElement(tbl, _w("tblPr"))
    ET.SubElement(tbl_pr, _w("tblW"), {_w("w"): "5000", _w("type"): "pct"})
    borders = ET.SubElement(tbl_pr, _w("tblBorders"))
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        ET.SubElement(
            borders,
            _w(side),
            {_w("val"): "single", _w("sz"): "4", _w("space"): "0", _w("color"): "CBD5E1"},
        )

    tr_head = ET.SubElement(tbl, _w("tr"))
    for h_txt in headers:
        tc = ET.SubElement(tr_head, _w("tc"))
        tc_pr = ET.SubElement(tc, _w("tcPr"))
        ET.SubElement(tc_pr, _w("shd"), {_w("val"): "clear", _w("color"): "auto", _w("fill"): "1E293B"})
        _add_paragraph(tc, h_txt, bold=True, color="F8FAFC", size_half_pt="19")

    for r_idx, row in enumerate(rows):
        tr = ET.SubElement(tbl, _w("tr"))
        fill = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
        for cell_val in row:
            tc = ET.SubElement(tr, _w("tc"))
            tc_pr = ET.SubElement(tc, _w("tcPr"))
            ET.SubElement(tc_pr, _w("shd"), {_w("val"): "clear", _w("color"): "auto", _w("fill"): fill})
            _add_paragraph(tc, cell_val, color="0F172A", size_half_pt="18")


def build_briefing_docx(
    *,
    title: str,
    record_id: str,
    workspace_id: str,
    severity: str,
    status: str,
    verdict: str,
    confidence: int | str | None,
    executive_summary: str,
    kill_chain: list[dict[str, Any]],
    defanged_iocs: list[dict[str, Any]],
    soar_actions: list[dict[str, Any]],
    evidence_items: list[dict[str, Any]] | None = None,
    uploaded_files: list[dict[str, Any]] | None = None,
    saved_queries: list[dict[str, Any]] | None = None,
    linked_chats: list[dict[str, Any]] | None = None,
    skeptic_checks: list[dict[str, Any]] | None = None,
    prompts_and_kql: list[dict[str, str]] | None = None,
    include_prompts: bool = True,
    timezone_name: str = "America/Chicago",
    incident_number: int | None = None,
    lead_analyst: str = "SOC Team",
    opened_at: datetime | str | None = None,
) -> bytes:
    """Build a styled OOXML ``.docx`` briefing archive and return its raw bytes."""
    doc = ET.Element(_w("document"))
    body = ET.SubElement(doc, _w("body"))

    now_local, now_utc = format_dual_tz(datetime.now(timezone.utc), timezone_name)
    open_local, open_utc = format_dual_tz(opened_at, timezone_name)
    inc_str = f"#{incident_number}" if incident_number is not None else "—"
    conf_str = f"{confidence}%" if confidence is not None and str(confidence) != "" else "—"

    _add_banner_table(
        body,
        title=title or "Incident Briefing",
        subtitle=f"Generated {now_local}  |  {now_utc}",
        meta_pairs=[
            ("Record ID", record_id),
            ("Sentinel Incident", inc_str),
            ("Workspace", workspace_id or "default"),
            ("Severity", str(severity or "info").upper()),
            ("Status", str(status or "open").upper()),
            ("Verdict & Confidence", f"{verdict} ({conf_str})"),
            ("Opened (Local / UTC)", f"{open_local} | {open_utc}"),
            ("Lead Analyst / Triggered By", lead_analyst or "SOC Team"),
        ],
    )

    # 1. Executive Summary
    _add_paragraph(body, "1. Executive Summary", style="Heading1")
    for para in (executive_summary or "No executive summary recorded.").split("\n"):
        if para.strip():
            _add_paragraph(body, para.strip())

    # 2. Dual-TZ MITRE ATT&CK Kill-Chain Table
    _add_paragraph(
        body,
        f"2. Chronological MITRE ATT&CK Kill-Chain ({timezone_name} & UTC)",
        style="Heading1",
    )
    kc_rows: list[list[str]] = []
    for step in kill_chain[:40]:
        ts_local, ts_utc = format_dual_tz(step.get("timestamp_utc") or step.get("timestamp"), timezone_name)
        tactic = str(step.get("mitre_tactic") or step.get("tactic") or "")
        tech = str(step.get("mitre_technique_id") or step.get("technique_id") or "")
        tname = str(step.get("mitre_technique_name") or "")
        tech_cell = f"{tech} ({tname})" if tname else tech
        ents = ", ".join(str(x) for x in (step.get("entities_involved") or [])[:4])
        kc_rows.append([
            ts_local,
            ts_utc,
            tactic,
            tech_cell,
            str(step.get("summary") or step.get("description") or ""),
            ents or str(step.get("source_table") or "—"),
        ])
    _add_grid_table(
        body,
        [f"Local Time ({timezone_name})", "Timestamp (UTC)", "Tactic", "Technique", "Activity Summary", "Entities"],
        kc_rows,
        empty_note="No chronological kill-chain steps recorded.",
    )

    # 3. Defanged Indicators of Compromise
    _add_paragraph(body, "3. Confirmed Indicators of Compromise (Defanged)", style="Heading1")
    ioc_rows = [
        [
            str(i.get("type") or "indicator").upper(),
            str(i.get("defanged") or i.get("value") or ""),
            f"{i.get('confidence', 85)}%",
        ]
        for i in defanged_iocs[:60]
    ]
    _add_grid_table(
        body,
        ["Indicator Type", "Defanged Indicator", "Confidence"],
        ioc_rows,
        empty_note="No confirmed IOCs attached.",
    )

    # 4. Devil's Advocate (`skeptic`) Falsification Checks (when present)
    if skeptic_checks:
        _add_paragraph(body, "4. Devil's Advocate Baseline Falsification Checks", style="Heading1")
        sk_rows = [
            [
                str(ck.get("outcome") or "").upper(),
                str(ck.get("benign_hypothesis") or ""),
                str(ck.get("explanation") or ""),
            ]
            for ck in skeptic_checks[:20]
        ]
        _add_grid_table(body, ["Outcome", "Benign Hypothesis", "30-Day Telemetry Verification"], sk_rows)

    # 5. SOAR Containment & Response Actions
    soar_sec_num = 5 if skeptic_checks else 4
    _add_paragraph(body, f"{soar_sec_num}. SOAR Containment & Response Actions", style="Heading1")
    soar_rows = [
        [
            str(a.get("action_type") or ""),
            str(a.get("defanged_target") or a.get("target_id") or a.get("target") or ""),
            str(a.get("status") or "proposed").upper(),
            "Reversible" if a.get("reversible", True) else "One-way",
            str(a.get("rationale") or a.get("applied_by") or a.get("requested_by") or ""),
        ]
        for a in soar_actions[:40]
    ]
    _add_grid_table(
        body,
        ["Action Type", "Defanged Target", "Status", "Reversibility", "Operator / Rationale"],
        soar_rows,
        empty_note="No SOAR actions recorded.",
    )

    # 6. Forensic Evidence SHA-256 Chain-of-Custody Manifest
    ev_sec_num = soar_sec_num + 1
    _add_paragraph(body, f"{ev_sec_num}. Forensic Evidence SHA-256 Manifest", style="Heading1")
    ev_rows = [
        [
            str(ev.get("id") or ""),
            str(ev.get("title") or ev.get("name") or "Evidence Snapshot"),
            str(ev.get("row_count", (ev.get("section_counts") or {}).get("kql", 0))),
            str(ev.get("sha256_digest") or ev.get("sha256") or "—"),
        ]
        for ev in (evidence_items or [])[:40]
    ]
    _add_grid_table(
        body,
        ["Evidence ID", "Snapshot Title", "Rows", "SHA-256 Integrity Digest"],
        ev_rows,
        empty_note="No Evidence Locker snapshots pinned.",
    )

    cur_sec_num = ev_sec_num
    if uploaded_files:
        cur_sec_num += 1
        _add_paragraph(body, f"{cur_sec_num}. Uploaded Forensic Files & Screenshots Manifest", style="Heading1")
        f_rows = [
            [
                str(f.get("filename") or ""),
                str(f.get("category") or "artifact").upper(),
                f"{int(f.get('size_bytes') or 0):,} B",
                str(f.get("uploaded_by") or "—"),
                str(f.get("sha256") or "—"),
            ]
            for f in uploaded_files[:50]
        ]
        _add_grid_table(
            body,
            ["Filename", "Category", "Size", "Uploaded By", "SHA-256 Digest"],
            f_rows,
            empty_note="No uploaded files attached.",
        )

    if linked_chats:
        cur_sec_num += 1
        _add_paragraph(body, f"{cur_sec_num}. Linked Analyst Hunt Chats", style="Heading1")
        c_rows = [
            [
                str(ch.get("title") or "Hunt Chat"),
                str(ch.get("analyst") or "—"),
                str(ch.get("message_count") or 0),
                str(ch.get("kql_query_count") or 0),
                str(ch.get("latest_finding_preview") or "—")[:180],
            ]
            for ch in linked_chats[:30]
        ]
        _add_grid_table(
            body,
            ["Chat Title", "Analyst", "Turns", "KQL Queries", "Latest Finding Summary"],
            c_rows,
        )

    if saved_queries:
        cur_sec_num += 1
        _add_paragraph(body, f"{cur_sec_num}. Saved Query Playbook Appendix", style="Heading1")
        for sq in saved_queries[:40]:
            q_lang = str(sq.get("language") or "kql").upper()
            q_outcome = str(sq.get("outcome") or "unverified").upper()
            q_rows_lbl = f" · {sq['last_row_count']} rows" if sq.get("last_row_count") is not None else ""
            _add_paragraph(
                body,
                f"[{q_lang} · {q_outcome}{q_rows_lbl}] {sq.get('title') or 'Saved Query'}",
                style="Heading2",
            )
            if sq.get("description"):
                _add_paragraph(body, str(sq["description"]), color="475569")
            _add_paragraph(body, str(sq.get("query_text") or ""), style="CodeBlock", font="Consolas")

    # 7. Optional Prompts & KQL Proof Appendix
    if include_prompts and prompts_and_kql:
        app_sec_num = cur_sec_num + 1
        _add_paragraph(
            body,
            f"{app_sec_num}. Investigation Prompts & KQL Proof Appendix",
            style="Heading1",
        )
        for item in prompts_and_kql[:35]:
            lbl = str(item.get("label") or "Investigation Artifact")
            content = str(item.get("content") or "")
            _add_paragraph(body, lbl, style="Heading2")
            _add_paragraph(body, content, style="CodeBlock", font="Consolas")

    # Landscape widescreen page setup (15840 x 12240 twips = 11" x 8.5")
    sect_pr = ET.SubElement(body, _w("sectPr"))
    ET.SubElement(
        sect_pr,
        _w("pgSz"),
        {_w("w"): "15840", _w("h"): "12240", _w("orient"): "landscape"},
    )
    ET.SubElement(
        sect_pr,
        _w("pgMar"),
        {
            _w("top"): "720",
            _w("right"): "720",
            _w("bottom"): "720",
            _w("left"): "720",
            _w("header"): "360",
            _w("footer"): "360",
            _w("gutter"): "0",
        },
    )

    doc_bytes = ET.tostring(doc, encoding="utf-8", xml_declaration=True)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _content_types_xml())
        zf.writestr("_rels/.rels", _root_rels_xml())
        zf.writestr("word/_rels/document.xml.rels", _document_rels_xml())
        zf.writestr("word/styles.xml", _styles_xml())
        zf.writestr("word/document.xml", doc_bytes)
    return buf.getvalue()
