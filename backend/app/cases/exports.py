"""OASIS STIX 2.1 serializer, Widescreen HTML/SVG, Word (.docx), and Bookmarked PDF exports."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
import io
import json
import re
from typing import Any
import uuid
import zipfile

from app.cases.docx_export import build_briefing_docx, format_dual_tz
from app.cases.svg_diagrams import (
    render_killchain_svg,
    render_mermaid_to_inline_svg,
    replace_mermaid_fences_with_svg,
)
from app.core.pdf_common import BRAND, INK, LINE, MUTED, base_css, esc, esc_breakable, fmt_date, sev_chip
from app.models import Case
from app.sentinel_mcp.ioc_sweeper import classify_indicator


def _stix_ts(dt: datetime | str | None) -> str:
    if isinstance(dt, str) and dt.strip():
        try:
            parsed = datetime.fromisoformat(dt.replace("Z", "+00:00"))
            dt = parsed
        except ValueError:
            dt = None
    if not isinstance(dt, datetime):
        dt = datetime.now(timezone.utc)
    elif dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _det_uuid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://saw.local/stix/{seed}"))


def defang_ioc(value: str) -> str:
    """Defang IPs, URLs, emails, and domains for safe inclusion in forensic PDF reports."""
    s = (value or "").strip()
    if not s:
        return ""
    s = re.sub(r"^https://", "hxxps[:]//", s, flags=re.IGNORECASE)
    s = re.sub(r"^http://", "hxxp[:]//", s, flags=re.IGNORECASE)
    if "@" in s and not s.startswith("arn:"):
        s = s.replace("@", "[@]")
    # Defang dots in IPv4, domains, and URLs (leave ARN colons intact)
    if "." in s and not s.startswith("/subscriptions/"):
        s = s.replace(".", "[.]")
    return s


def _stix_pattern_for_ioc(raw_val: str, explicit_type: str = "") -> tuple[str, str]:
    clean_val, detected = classify_indicator(raw_val)
    itype = (explicit_type or detected).strip().lower()
    escaped = clean_val.replace("\\", "\\\\").replace("'", "\\'")
    if itype in ("ipv4", "ip", "cidr") and ":" not in clean_val:
        return f"[ipv4-addr:value = '{escaped}']", "ipv4"
    if itype in ("ipv6",) or (itype == "cidr" and ":" in clean_val):
        return f"[ipv6-addr:value = '{escaped}']", "ipv6"
    if itype == "domain":
        return f"[domain-name:value = '{escaped}']", "domain"
    if itype == "url":
        return f"[url:value = '{escaped}']", "url"
    if itype == "sha256":
        return f"[file:hashes.'SHA-256' = '{escaped}']", "sha256"
    if itype == "sha1":
        return f"[file:hashes.'SHA-1' = '{escaped}']", "sha1"
    if itype == "md5":
        return f"[file:hashes.MD5 = '{escaped}']", "md5"
    if itype in ("upn", "email", "user", "account"):
        return f"[user-account:user_id = '{escaped}']", "user"
    return f"[artifact:mime_type = 'text/plain' AND artifact:url = '{escaped}']", itype or "resource"


def _normalize_ioc_entries(iocs_raw: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in iocs_raw or []:
        if isinstance(item, str):
            val = item.strip()
            itype = ""
            conf = 85
        elif isinstance(item, dict):
            val = str(item.get("value") or item.get("indicator") or item.get("id") or "").strip()
            itype = str(item.get("type") or item.get("indicator_type") or "").strip()
            conf = int(item.get("confidence") or 85)
        else:
            continue
        if not val or val.lower() in seen:
            continue
        seen.add(val.lower())
        _, detected = classify_indicator(val)
        out.append({
            "value": val,
            "type": itype or detected,
            "confidence": conf,
        })
    return out


def _tactic_slug(tactic: str) -> str:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", (tactic or "").strip())
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "execution"


def build_case_stix_bundle(case: Case) -> dict[str, Any]:
    """Generate a spec-compliant OASIS STIX 2.1 bundle for ``case``."""
    created_ts = _stix_ts(case.opened_at)
    modified_ts = _stix_ts(case.updated_at or case.opened_at)

    inc_sdo_id = f"incident--{_det_uuid(f'incident:{case.id}')}"
    labels = [s for s in (case.severity, case.status, case.verdict) if s]
    ext_refs: list[dict[str, Any]] = []
    if case.sentinel_incident_number is not None:
        ext_refs.append({
            "source_name": "Microsoft Sentinel",
            "external_id": str(case.sentinel_incident_number),
            "description": f"Workspace {case.workspace_id or 'default'} Incident #{case.sentinel_incident_number}",
        })

    incident_sdo: dict[str, Any] = {
        "type": "incident",
        "spec_version": "2.1",
        "id": inc_sdo_id,
        "created": created_ts,
        "modified": modified_ts,
        "name": case.title,
        "description": case.summary or case.title,
        "labels": labels,
    }
    if ext_refs:
        incident_sdo["external_references"] = ext_refs

    objects: list[dict[str, Any]] = [incident_sdo]
    relationships: list[dict[str, Any]] = []

    # Indicators (IOCs)
    for ioc in _normalize_ioc_entries(case.iocs_json or []):
        pattern, norm_type = _stix_pattern_for_ioc(ioc["value"], ioc["type"])
        ioc_low = ioc["value"].lower()
        ind_id = f"indicator--{_det_uuid(f'ioc:{case.id}:{ioc_low}')}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": created_ts,
            "modified": modified_ts,
            "valid_from": created_ts,
            "name": f"{norm_type.upper()}: {ioc['value']}",
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "confidence": max(0, min(100, int(ioc.get("confidence") or case.confidence or 85))),
        })
        relationships.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{_det_uuid(f'rel:{ind_id}:{inc_sdo_id}')}",
            "created": created_ts,
            "modified": modified_ts,
            "relationship_type": "indicates",
            "source_ref": ind_id,
            "target_ref": inc_sdo_id,
        })

    # MITRE ATT&CK Attack Patterns
    tactics = [str(t) for t in (case.mitre_tactics_json or []) if str(t).strip()]
    kill_chain_phases = [
        {"kill_chain_name": "mitre-attack", "phase_name": _tactic_slug(t)}
        for t in tactics
    ]
    techniques_raw = list(case.mitre_techniques_json or [])
    for tech in techniques_raw:
        if isinstance(tech, dict):
            tech_id = str(tech.get("id") or tech.get("technique_id") or "").strip()
            tech_name = str(tech.get("name") or tech_id).strip()
        else:
            tech_id = str(tech or "").strip()
            tech_name = tech_id
        if not tech_id:
            continue
        ap_id = f"attack-pattern--{_det_uuid(f'mitre:{tech_id.upper()}')}"
        ap_obj: dict[str, Any] = {
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": created_ts,
            "modified": modified_ts,
            "name": tech_name if tech_name != tech_id else f"MITRE ATT&CK {tech_id}",
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": tech_id.upper(),
                    "url": f"https://attack.mitre.org/techniques/{tech_id.upper().replace('.', '/')}/",
                }
            ],
        }
        if kill_chain_phases:
            ap_obj["kill_chain_phases"] = kill_chain_phases
        objects.append(ap_obj)
        relationships.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{_det_uuid(f'rel:{inc_sdo_id}:{ap_id}')}",
            "created": created_ts,
            "modified": modified_ts,
            "relationship_type": "uses",
            "source_ref": inc_sdo_id,
            "target_ref": ap_id,
        })

    objects.extend(relationships)
    return {
        "type": "bundle",
        "id": f"bundle--{_det_uuid(f'bundle:{case.id}')}",
        "objects": objects,
    }


def _add_pdf_bookmarks(raw_pdf: bytes) -> bytes:
    """Post-process xhtml2pdf output with pypdf outline items and ``/PageMode /UseOutlines``."""
    from pypdf import PdfReader, PdfWriter

    reader = PdfReader(io.BytesIO(raw_pdf))
    writer = PdfWriter()
    page_texts: list[str] = []
    for page in reader.pages:
        writer.add_page(page)
        try:
            page_texts.append(page.extract_text() or "")
        except Exception:  # noqa: BLE001
            page_texts.append("")

    bookmark_targets = [
        ("Cover & Verdict", ("Forensic Incident Report", "Severity", "Verdict")),
        ("Executive Summary", ("1. Executive Summary", "Executive Summary")),
        ("MITRE Kill-Chain", ("2. MITRE ATT&CK Kill-Chain", "MITRE ATT&CK Kill-Chain")),
        ("Confirmed IOCs", ("3. Confirmed Indicators of Compromise", "Confirmed Indicators")),
        ("Forensic Evidence Manifest", ("5. Forensic Evidence SHA-256", "Chain-of-Custody Manifest")),
    ]

    last_page = 0
    total_pages = max(1, len(reader.pages))
    for title, needles in bookmark_targets:
        found_idx: int | None = None
        for idx, txt in enumerate(page_texts):
            if any(n.lower() in txt.lower() for n in needles):
                found_idx = idx
                break
        if found_idx is None:
            found_idx = min(last_page, total_pages - 1)
        else:
            last_page = max(last_page, found_idx)
        writer.add_outline_item(title=title, page_number=found_idx)

    writer.page_mode = "/UseOutlines"
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def generate_case_pdf(
    case_dict: dict[str, Any],
    *,
    timeline: list[dict[str, Any]] | None = None,
    soar_actions: list[dict[str, Any]] | None = None,
    evidence_items: list[dict[str, Any]] | None = None,
    kill_chain: list[dict[str, Any]] | None = None,
    saved_queries: list[dict[str, Any]] | None = None,
    uploaded_files: list[dict[str, Any]] | None = None,
    linked_chats: list[dict[str, Any]] | None = None,
) -> bytes:
    """Render an executive & forensic SOC Case Report PDF with clickable PDF Bookmarks."""
    from xhtml2pdf import pisa

    timeline = list(timeline or [])
    soar_actions = list(soar_actions or [])
    evidence_items = list(evidence_items or [])
    saved_queries = list(saved_queries or [])
    uploaded_files = list(uploaded_files or [])
    linked_chats = list(linked_chats or [])

    generated_iso = datetime.now(timezone.utc).isoformat()
    inc_num = case_dict.get("sentinel_incident_number")
    inc_label = f"#{inc_num}" if inc_num is not None else "—"
    verdict_label = str(case_dict.get("verdict") or "Under Investigation").replace("_", " ").title()
    lead_analyst = str(case_dict.get("assignee") or case_dict.get("opened_by") or "SOC Team")

    # 1. MITRE Kill-Chain / Tactics & Techniques HTML
    kc_steps = list(kill_chain or [])
    if kc_steps:
        kc_rows = "".join(
            f"<tr>"
            f"<td>{esc(s.get('timestamp_utc', ''))}</td>"
            f"<td><b>{esc(s.get('mitre_tactic', ''))}</b></td>"
            f"<td>{esc(s.get('mitre_technique_id', ''))}</td>"
            f"<td>{esc(s.get('summary', s.get('description', '')))}</td>"
            f"</tr>"
            for s in kc_steps[:30]
        )
        mitre_html = (
            '<table class="grid" cellpadding="0" cellspacing="0">'
            "<tr><th>Timestamp (UTC)</th><th>Tactic</th><th>Technique</th><th>Activity</th></tr>"
            f"{kc_rows}</table>"
        )
    else:
        tactics = ", ".join(str(x) for x in (case_dict.get("mitre_tactics_json") or [])) or "None recorded"
        techs = ", ".join(
            (str(x.get("id") or x) if isinstance(x, dict) else str(x))
            for x in (case_dict.get("mitre_techniques_json") or [])
        ) or "None recorded"
        mitre_html = (
            '<table class="meta" cellpadding="0" cellspacing="0">'
            f'<tr><td class="k">MITRE Tactics</td><td class="v">{esc(tactics)}</td></tr>'
            f'<tr><td class="k">MITRE Techniques</td><td class="v">{esc(techs)}</td></tr>'
            "</table>"
        )

    # 2. Defanged IOCs Table
    norm_iocs = _normalize_ioc_entries(case_dict.get("iocs_json") or [])
    if norm_iocs:
        ioc_rows = "".join(
            f"<tr>"
            f"<td>{esc(i['type'].upper())}</td>"
            f"<td><b>{esc_breakable(defang_ioc(i['value']), width=48)}</b></td>"
            f'<td class="num">{esc(i.get("confidence", 85))}%</td>'
            f"</tr>"
            for i in norm_iocs[:60]
        )
        iocs_html = (
            '<table class="grid" cellpadding="0" cellspacing="0">'
            "<tr><th>Type</th><th>Defanged Indicator</th><th class='num'>Confidence</th></tr>"
            f"{ioc_rows}</table>"
        )
    else:
        iocs_html = '<p class="muted">No confirmed IOCs attached to this case.</p>'

    # 3. SOAR Containment Actions Table
    if soar_actions:
        soar_rows = "".join(
            f"<tr>"
            f"<td><b>{esc(a.get('action_type', ''))}</b></td>"
            f"<td>{esc_breakable(defang_ioc(str(a.get('target_id', ''))), width=36)}</td>"
            f"<td>{esc(str(a.get('status', '')).upper())}</td>"
            f"<td>{'Yes' if a.get('reversible') else 'One-way'}</td>"
            f"<td>{esc(a.get('applied_by') or a.get('requested_by') or '')}</td>"
            f"</tr>"
            for a in soar_actions[:40]
        )
        soar_html = (
            '<table class="grid" cellpadding="0" cellspacing="0">'
            "<tr><th>Action Type</th><th>Target</th><th>Status</th><th>Reversible</th><th>Operator</th></tr>"
            f"{soar_rows}</table>"
        )
    else:
        soar_html = '<p class="muted">No SOAR containment actions recorded for this case.</p>'

    # 4. Forensic Evidence SHA-256 Manifest
    if evidence_items:
        ev_rows = "".join(
            f"<tr>"
            f"<td>{esc_breakable(str(ev.get('id', '')), width=18)}</td>"
            f"<td>{esc(ev.get('title') or ev.get('name') or 'Evidence')}</td>"
            f"<td>{esc_breakable(str(ev.get('kql_query') or (ev.get('scope') or {}).get('kql_query') or ''), width=32)}</td>"
            f'<td class="num">{esc(ev.get("row_count", (ev.get("section_counts") or {}).get("kql", 0)))}</td>'
            f"<td>{esc_breakable(str(ev.get('sha256_digest') or ev.get('sha256') or ''), width=32)}</td>"
            f"</tr>"
            for ev in evidence_items[:40]
        )
        evidence_html = (
            '<table class="grid compact" cellpadding="0" cellspacing="0">'
            "<tr><th>Evidence ID</th><th>Title</th><th>KQL Query</th><th class='num'>Rows</th><th>SHA-256 Digest</th></tr>"
            f"{ev_rows}</table>"
        )
    else:
        evidence_html = '<p class="muted">No forensic KQL evidence snapshots pinned to this case.</p>'

    # 5. Case Timeline Highlights
    if timeline:
        tl_rows = "".join(
            f"<tr>"
            f"<td>{fmt_date(str(t.get('created_at') or ''))}</td>"
            f"<td>{esc(t.get('kind', ''))}</td>"
            f"<td>{esc(t.get('actor', ''))}</td>"
            f"<td>{esc(t.get('message', ''))}</td>"
            f"</tr>"
            for t in timeline[:25]
        )
        tl_html = (
            '<table class="grid compact" cellpadding="0" cellspacing="0">'
            "<tr><th>When</th><th>Event</th><th>Actor</th><th>Detail</th></tr>"
            f"{tl_rows}</table>"
        )
    else:
        tl_html = '<p class="muted">No timeline events recorded.</p>'

    # 6. Saved Query Playbook & Uploaded Files Appendices (when present)
    extra_pdf_sections = ""
    if linked_chats:
        ch_rows = "".join(
            f"<tr>"
            f"<td><b>{esc(c.get('title', 'Hunt Chat'))}</b></td>"
            f"<td>{esc(c.get('analyst', ''))}</td>"
            f'<td class="num">{esc(c.get("message_count", 0))}</td>'
            f'<td class="num">{esc(c.get("kql_query_count", 0))}</td>'
            f"<td>{esc(str(c.get('latest_finding_preview', ''))[:180])}</td>"
            f"</tr>"
            for c in linked_chats[:25]
        )
        extra_pdf_sections += (
            "<h1>6. Linked Analyst Hunt Chats</h1>"
            '<table class="grid compact" cellpadding="0" cellspacing="0">'
            "<tr><th>Chat Title</th><th>Analyst</th><th class='num'>Turns</th><th class='num'>Queries</th><th>Latest Finding</th></tr>"
            f"{ch_rows}</table>"
        )
    if saved_queries:
        sq_rows = "".join(
            f"<tr>"
            f"<td><b>{esc(str(q.get('language', 'kql')).upper())}</b></td>"
            f"<td>{esc(q.get('title', 'Saved Query'))}</td>"
            f"<td>{esc(str(q.get('outcome', 'unverified')).upper())}</td>"
            f'<td class="num">{esc(q.get("last_row_count") if q.get("last_row_count") is not None else "—")}</td>'
            f"<td>{esc_breakable(str(q.get('query_text', ''))[:260], width=42)}</td>"
            f"</tr>"
            for q in saved_queries[:35]
        )
        extra_pdf_sections += (
            "<h1>Saved Query Playbook Appendix</h1>"
            '<table class="grid compact" cellpadding="0" cellspacing="0">'
            "<tr><th>Lang</th><th>Title</th><th>Outcome</th><th class='num'>Rows</th><th>Query Excerpt</th></tr>"
            f"{sq_rows}</table>"
        )
    if uploaded_files:
        uf_rows = "".join(
            f"<tr>"
            f"<td><b>{esc_breakable(str(f.get('filename', '')), width=28)}</b></td>"
            f"<td>{esc(str(f.get('category', 'artifact')).upper())}</td>"
            f'<td class="num">{int(f.get("size_bytes") or 0):,}</td>'
            f"<td>{esc(f.get('uploaded_by', ''))}</td>"
            f"<td>{esc_breakable(str(f.get('sha256', '')), width=32)}</td>"
            f"</tr>"
            for f in uploaded_files[:40]
        )
        extra_pdf_sections += (
            "<h1>Uploaded Forensic Files &amp; Screenshots SHA-256 Manifest</h1>"
            '<table class="grid compact" cellpadding="0" cellspacing="0">'
            "<tr><th>Filename</th><th>Category</th><th class='num'>Bytes</th><th>Uploaded By</th><th>SHA-256 Digest</th></tr>"
            f"{uf_rows}</table>"
        )

    body = f"""
    <div id="headerContent">
      <span class="brand">Sentinel Agentic Workbench</span> &middot; Forensic Incident Case Report &middot; {esc(case_dict.get('id', ''))}
    </div>
    <div id="footerContent">
      Confidential SOC Forensic Record &middot; Generated {fmt_date(generated_iso)}
    </div>

    <div style="border:1px solid {LINE}; padding:14px; margin-bottom:14px; background-color:#f9fafb;">
      <div style="font-size:18px; font-weight:bold; color:{BRAND}; margin-bottom:4px;">
        Forensic Incident Report &mdash; {esc(case_dict.get('title', 'Case File'))}
      </div>
      <div style="font-size:9.5px; color:{MUTED}; margin-bottom:8px;">
        Case ID: <b style="color:{INK};">{esc(case_dict.get('id', ''))}</b>
        &nbsp;|&nbsp; Sentinel Incident: <b style="color:{INK};">{esc(inc_label)}</b>
        &nbsp;|&nbsp; Workspace: <b style="color:{INK};">{esc(case_dict.get('workspace_id') or case_dict.get('workload_name') or 'default')}</b>
      </div>
      <table class="cover-meta" cellpadding="0" cellspacing="0">
        <tr>
          <td class="k">Severity</td><td class="v">{sev_chip(str(case_dict.get('severity', 'info')))}</td>
          <td class="k">Status</td><td class="v">{esc(str(case_dict.get('status', 'open')).upper())}</td>
          <td class="k">Verdict</td><td class="v">{esc(verdict_label)}</td>
        </tr>
        <tr>
          <td class="k">Lead Analyst</td><td class="v">{esc(lead_analyst)}</td>
          <td class="k">Opened</td><td class="v">{fmt_date(str(case_dict.get('opened_at') or ''))}</td>
          <td class="k">Risk Score</td><td class="v">{esc(case_dict.get('risk_score') if case_dict.get('risk_score') is not None else '—')}</td>
        </tr>
      </table>
    </div>

    <h1>1. Executive Summary</h1>
    <p>{esc(case_dict.get('summary') or 'No executive summary provided.')}</p>

    <h2>Investigation Timeline</h2>
    {tl_html}

    <h1>2. MITRE ATT&amp;CK Kill-Chain</h1>
    {mitre_html}

    <h1>3. Confirmed Indicators of Compromise (Defanged)</h1>
    {iocs_html}

    <h1>4. SOAR Containment &amp; Response Actions</h1>
    {soar_html}

    <h1>5. Forensic Evidence SHA-256 Chain-of-Custody Manifest</h1>
    {evidence_html}

    {extra_pdf_sections}
    """

    html_doc = f"<html><head><style>{base_css()}</style></head><body>{body}</body></html>"
    buf = io.BytesIO()
    result = pisa.CreatePDF(src=html_doc, dest=buf, encoding="utf-8")
    if result.err:
        raise RuntimeError(f"Case PDF generation failed with {result.err} error(s)")
    return _add_pdf_bookmarks(buf.getvalue())


def build_case_pdf_report(
    case_dict: dict[str, Any],
    *,
    timeline: list[dict[str, Any]],
    soar_actions: list[dict[str, Any]],
    evidence_items: list[dict[str, Any]],
    kill_chain: list[dict[str, Any]] | None = None,
) -> bytes:
    """Backward-compatible entry point delegating to :func:`generate_case_pdf`."""
    return generate_case_pdf(
        case_dict,
        timeline=timeline,
        soar_actions=soar_actions,
        evidence_items=evidence_items,
        kill_chain=kill_chain,
    )


# --------------------------------------------------------------------------- Widescreen HTML & DOCX Helpers
_MERMAID_EXTRACT_RE = re.compile(
    r"(?:```|~~~)\s*mermaid\b[^\n]*\n(?P<body>.*?)(?:```|~~~)",
    re.IGNORECASE | re.DOTALL,
)


def _render_markdown_block_with_svg(raw_text: str, theme: str = "dark") -> str:
    """Safely render Markdown text while converting all fenced Mermaid blocks to inline ``<svg>``."""
    if not raw_text:
        return "<p>No narrative recorded.</p>"

    svg_placeholders: dict[str, str] = {}

    def _stash_mermaid(match: re.Match[str]) -> str:
        token = f"@@SAW_MERMAID_SVG_{len(svg_placeholders)}@@"
        svg = render_mermaid_to_inline_svg(match.group("body"), theme=theme)
        svg_placeholders[token] = f'<figure class="saw-mermaid-figure">{svg}</figure>'
        return f"\n{token}\n"

    staged = _MERMAID_EXTRACT_RE.sub(_stash_mermaid, raw_text)

    blocks: list[str] = []
    in_code = False
    code_lines: list[str] = []
    for line in staged.replace("\r\n", "\n").split("\n"):
        stripped = line.strip()
        if stripped.startswith("```"):
            if in_code:
                blocks.append(f"<pre class=\"kql-pre\"><code>{html.escape(chr(10).join(code_lines))}</code></pre>")
                code_lines = []
                in_code = False
            else:
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue
        if stripped in svg_placeholders:
            blocks.append(svg_placeholders[stripped])
            continue
        if not stripped:
            continue
        safe = html.escape(stripped)
        safe = re.sub(r"`([^`]+)`", r"<code>\1</code>", safe)
        safe = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", safe)
        if safe.startswith(("- ", "* ")):
            blocks.append(f"<div class=\"narrative-bullet\">&bull; {safe[2:]}</div>")
        elif safe.startswith("### "):
            blocks.append(f"<h4>{safe[4:]}</h4>")
        elif safe.startswith("## "):
            blocks.append(f"<h3>{safe[3:]}</h3>")
        else:
            blocks.append(f"<p>{safe}</p>")

    if code_lines:
        blocks.append(f"<pre class=\"kql-pre\"><code>{html.escape(chr(10).join(code_lines))}</code></pre>")

    joined = "\n".join(blocks)
    for token, fig in svg_placeholders.items():
        joined = joined.replace(html.escape(token), fig).replace(token, fig)
    return replace_mermaid_fences_with_svg(joined, theme=theme)


def _synthesize_topology_mermaid(
    *,
    title: str,
    kill_chain: list[dict[str, Any]],
    iocs: list[dict[str, Any]],
    attack_graph: dict[str, Any] | None = None,
) -> str:
    """Build a Mermaid ``flowchart LR`` topology string from AttackGraph or Kill-Chain entities."""
    lines: list[str] = ["flowchart LR"]
    if attack_graph and (attack_graph.get("nodes") or []):
        nodes = list(attack_graph.get("nodes") or [])[:12]
        edges = list(attack_graph.get("edges") or [])[:16]
        id_map: dict[str, str] = {}
        for idx, nd in enumerate(nodes):
            raw_id = str(nd.get("id") or f"n{idx}")
            alias = f"G{idx}"
            id_map[raw_id] = alias
            lbl = str(nd.get("label") or raw_id).replace('"', "'")[:34]
            kind = str(nd.get("kind") or "entity").replace('"', "'")[:18]
            lines.append(f'{alias}["{lbl} ({kind})"]')
        for edge in edges:
            src = id_map.get(str(edge.get("source") or edge.get("src") or ""))
            dst = id_map.get(str(edge.get("target") or edge.get("dst") or ""))
            if src and dst:
                rel = str(edge.get("relation") or edge.get("label") or "").replace("|", "/").replace('"', "'")[:22]
                if rel:
                    lines.append(f"{src} -->|{rel}| {dst}")
                else:
                    lines.append(f"{src} --> {dst}")
        if len(lines) > 2:
            return "\n".join(lines)

    seen_chain: list[tuple[str, str]] = []
    for idx, step in enumerate(kill_chain[:8]):
        ents = [str(e) for e in (step.get("entities_involved") or []) if str(e).strip()]
        tactic = str(step.get("mitre_tactic") or "Stage").replace("|", "/")[:20]
        tech = str(step.get("mitre_technique_id") or "").replace("|", "/")[:12]
        node_lbl = (ents[0] if ents else f"{tactic} {tech}").replace('"', "'")[:34]
        alias = f"S{idx}"
        lines.append(f'{alias}["{node_lbl}"]')
        seen_chain.append((alias, f"{tech or tactic}"))

    if len(seen_chain) >= 2:
        for idx in range(len(seen_chain) - 1):
            lines.append(f"{seen_chain[idx][0]} -->|{seen_chain[idx + 1][1]}| {seen_chain[idx + 1][0]}")
        return "\n".join(lines)

    root_lbl = (title or "Incident Scope").replace('"', "'")[:34]
    lines.append(f'R0["{root_lbl}"]')
    for idx, ioc in enumerate(iocs[:6]):
        val = defang_ioc(str(ioc.get("value") or "")).replace('"', "'")[:32]
        itype = str(ioc.get("type") or "ioc").upper()[:12]
        lines.append(f'I{idx}(["{itype}: {val}"])')
        lines.append(f"I{idx} -->|indicates| R0")
    return "\n".join(lines)


def _widescreen_css(theme: str) -> str:
    is_light = (theme or "dark").strip().lower() == "light"
    if is_light:
        v = {
            "bg": "#f1f5f9",
            "surface": "#ffffff",
            "surface_alt": "#f8fafc",
            "border": "#cbd5e1",
            "text": "#0f172a",
            "muted": "#475569",
            "accent": "#4f46e5",
            "accent_soft": "#eef2ff",
            "code_bg": "#0f172a",
            "code_fg": "#e2e8f0",
        }
    else:
        v = {
            "bg": "#060b16",
            "surface": "#0f172a",
            "surface_alt": "#111827",
            "border": "#1e293b",
            "text": "#f8fafc",
            "muted": "#94a3b8",
            "accent": "#6366f1",
            "accent_soft": "#1e1b4b",
            "code_bg": "#090d16",
            "code_fg": "#e2e8f0",
        }
    return f"""
    :root {{
      --bg: {v['bg']};
      --surface: {v['surface']};
      --surface-alt: {v['surface_alt']};
      --border: {v['border']};
      --text: {v['text']};
      --muted: {v['muted']};
      --accent: {v['accent']};
      --accent-soft: {v['accent_soft']};
      --code-bg: {v['code_bg']};
      --code-fg: {v['code_fg']};
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 24px 28px 56px;
      background: var(--bg);
      color: var(--text);
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.55;
    }}
    .widescreen-shell {{
      max-width: 1680px;
      margin: 0 auto;
    }}
    .hero-banner {{
      background: linear-gradient(135deg, var(--surface) 0%, var(--accent-soft) 100%);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 24px 28px;
      margin-bottom: 22px;
    }}
    .hero-eyebrow {{
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 1.2px;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 6px;
    }}
    .hero-title {{
      font-size: 26px;
      font-weight: 800;
      margin: 0 0 12px;
    }}
    .meta-strip {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 12px;
      margin-top: 14px;
    }}
    .meta-card {{
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 14px;
    }}
    .meta-card .k {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.6px;
      color: var(--muted);
    }}
    .meta-card .v {{
      font-size: 13.5px;
      font-weight: 700;
      margin-top: 3px;
      word-break: break-word;
    }}
    .section-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px 24px;
      margin-bottom: 20px;
    }}
    .section-card h2 {{
      margin: 0 0 14px;
      font-size: 17px;
      font-weight: 700;
      border-bottom: 1px solid var(--border);
      padding-bottom: 8px;
    }}
    .two-col {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(560px, 1fr));
      gap: 20px;
    }}
    .saw-mermaid-figure {{
      margin: 12px 0;
      padding: 0;
    }}
    table.data-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    table.data-table th {{
      text-align: left;
      padding: 9px 10px;
      background: var(--surface-alt);
      color: var(--muted);
      border-bottom: 1px solid var(--border);
      font-size: 11.5px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }}
    table.data-table td {{
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      word-break: break-word;
    }}
    .mono {{
      font-family: Consolas, "SFMono-Regular", Menlo, monospace;
      font-size: 12px;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      background: var(--accent-soft);
      border: 1px solid var(--accent);
    }}
    details.kql-proof {{
      border: 1px solid var(--border);
      border-radius: 10px;
      background: var(--surface-alt);
      margin-bottom: 10px;
      padding: 10px 14px;
    }}
    details.kql-proof summary {{
      cursor: pointer;
      font-weight: 600;
      font-size: 13px;
    }}
    .kql-toolbar {{
      display: flex;
      justify-content: flex-end;
      margin-top: 8px;
    }}
    button.copy-kql-btn {{
      background: var(--accent);
      color: #ffffff;
      border: none;
      border-radius: 6px;
      padding: 4px 10px;
      font-size: 11.5px;
      font-weight: 600;
      cursor: pointer;
    }}
    pre.kql-pre {{
      background: var(--code-bg);
      color: var(--code-fg);
      padding: 12px 14px;
      border-radius: 8px;
      overflow-x: auto;
      font-family: Consolas, "SFMono-Regular", Menlo, monospace;
      font-size: 12px;
      margin: 8px 0 0;
      white-space: pre-wrap;
    }}
    .footer-note {{
      text-align: center;
      color: var(--muted);
      font-size: 12px;
      margin-top: 24px;
    }}
    """


def export_widescreen_html(
    case_or_run: dict[str, Any],
    *,
    timeline: list[dict[str, Any]] | None = None,
    soar_actions: list[dict[str, Any]] | None = None,
    evidence_items: list[dict[str, Any]] | None = None,
    kill_chain: list[dict[str, Any]] | None = None,
    skeptic_checks: list[dict[str, Any]] | None = None,
    specialist_reports: dict[str, Any] | None = None,
    attack_graph: dict[str, Any] | None = None,
    prompts: list[dict[str, str]] | None = None,
    saved_queries: list[dict[str, Any]] | None = None,
    uploaded_files: list[dict[str, Any]] | None = None,
    linked_chats: list[dict[str, Any]] | None = None,
    embedded_images: list[dict[str, str]] | None = None,
    include_prompts: bool = True,
    timezone_name: str = "America/Chicago",
    theme: str = "dark",
    report_kind: str = "Forensic Incident Case Report",
) -> str:
    """Generate a standalone, offline-ready, full-widescreen (``max-width: 1680px``) HTML5 report."""
    eff_theme = "light" if (theme or "dark").strip().lower() == "light" else "dark"
    tz_name = (timezone_name or "America/Chicago").strip() or "America/Chicago"

    record_id = str(case_or_run.get("id") or "")
    title = str(
        case_or_run.get("title")
        or (f"War Room Investigation — Incident #{case_or_run['incident_number']}" if case_or_run.get("incident_number") else "")
        or "SOC Forensic Investigation Briefing"
    )
    inc_num = case_or_run.get("sentinel_incident_number")
    if inc_num is None:
        inc_num = case_or_run.get("incident_number")
    inc_label = f"#{inc_num}" if inc_num is not None else "—"
    workspace_label = str(
        case_or_run.get("workspace_id") or case_or_run.get("workspace_name") or "default"
    )
    severity = str(
        case_or_run.get("severity") or case_or_run.get("severity_recommendation") or "info"
    ).upper()
    status_label = str(case_or_run.get("status") or "open").upper()
    verdict_raw = str(case_or_run.get("verdict") or "investigating").replace("_", " ").title()
    conf = case_or_run.get("confidence")
    if conf is None:
        conf = case_or_run.get("confidence_pct")
    conf_suffix = f" ({conf}%)" if conf is not None else ""
    lead_analyst = str(
        case_or_run.get("assignee")
        or case_or_run.get("opened_by")
        or case_or_run.get("triggered_by")
        or "SOC Team"
    )

    gen_local, gen_utc = format_dual_tz(datetime.now(timezone.utc), tz_name)
    opened_raw = case_or_run.get("opened_at") or case_or_run.get("started_at")
    open_local, open_utc = format_dual_tz(opened_raw, tz_name)

    # Enrich kill-chain steps with dual-TZ labels for both SVG and HTML table
    raw_kc = list(kill_chain if kill_chain is not None else (case_or_run.get("kill_chain") or case_or_run.get("kill_chain_json") or []))
    enriched_kc: list[dict[str, Any]] = []
    kql_proof_entries: list[tuple[str, str]] = []
    for idx, step in enumerate(raw_kc):
        s_copy = dict(step)
        s_local, s_utc = format_dual_tz(step.get("timestamp_utc") or step.get("timestamp"), tz_name)
        s_copy["timestamp_local"] = s_local
        s_copy["timestamp_utc_fmt"] = s_utc
        enriched_kc.append(s_copy)
        ev_kql = str(step.get("evidence_kql") or "").strip()
        if ev_kql:
            tactic_lbl = str(step.get("mitre_tactic") or "Stage")
            tech_lbl = str(step.get("mitre_technique_id") or "")
            kql_proof_entries.append((f"Stage #{idx + 1} · {tactic_lbl} ({tech_lbl})", ev_kql))

    for ev in evidence_items or []:
        ev_q = str(ev.get("kql_query") or (ev.get("scope") or {}).get("kql_query") or "").strip()
        if ev_q:
            ev_title = str(ev.get("title") or ev.get("name") or ev.get("id") or "Evidence Snapshot")
            kql_proof_entries.append((f"Evidence Snapshot · {ev_title}", ev_q))

    for sid, rep in (specialist_reports or {}).items():
        if isinstance(rep, dict):
            for qd in (rep.get("queries_executed") or [])[:4]:
                if isinstance(qd, dict) and str(qd.get("executed_kql") or qd.get("kql") or "").strip():
                    q_txt = str(qd.get("executed_kql") or qd.get("kql") or "").strip()
                    p_lbl = str(qd.get("purpose") or sid)
                    kql_proof_entries.append((f"Specialist ({sid}) · {p_lbl}", q_txt))

    for sq in saved_queries or []:
        sq_txt = str(sq.get("query_text") or "").strip()
        if sq_txt:
            sq_lang = str(sq.get("language") or "kql").upper()
            sq_out = str(sq.get("outcome") or "unverified").upper()
            sq_rows = f" · {sq['last_row_count']} rows" if sq.get("last_row_count") is not None else ""
            kql_proof_entries.append((f"Saved {sq_lang} [{sq_out}{sq_rows}] · {sq.get('title') or 'Query'}", sq_txt))

    iocs_source = case_or_run.get("iocs_json") or case_or_run.get("confirmed_iocs") or []
    norm_iocs = _normalize_ioc_entries(list(iocs_source))

    # Inline SVGs (MITRE Kill-Chain Swimlane + Attack Topology)
    kc_svg = render_killchain_svg(enriched_kc, theme=eff_theme)
    topo_mmd = _synthesize_topology_mermaid(
        title=title,
        kill_chain=enriched_kc,
        iocs=norm_iocs,
        attack_graph=attack_graph,
    )
    topo_svg = render_mermaid_to_inline_svg(topo_mmd, theme=eff_theme)

    summary_raw = str(
        case_or_run.get("summary")
        or case_or_run.get("executive_summary")
        or "No executive summary provided."
    )
    summary_html = _render_markdown_block_with_svg(summary_raw, theme=eff_theme)

    # Kill-Chain dual-TZ table
    if enriched_kc:
        kc_rows_html = "".join(
            "<tr>"
            f"<td class=\"mono\">{html.escape(s['timestamp_local'])}</td>"
            f"<td class=\"mono\">{html.escape(s['timestamp_utc_fmt'])}</td>"
            f"<td><span class=\"badge\">{html.escape(str(s.get('mitre_tactic') or ''))}</span></td>"
            f"<td class=\"mono\">{html.escape(str(s.get('mitre_technique_id') or ''))}"
            f"{(' · ' + html.escape(str(s.get('mitre_technique_name')))) if s.get('mitre_technique_name') else ''}</td>"
            f"<td>{_render_markdown_block_with_svg(str(s.get('summary') or s.get('description') or ''), theme=eff_theme)}</td>"
            f"<td class=\"mono\">{html.escape(', '.join(str(x) for x in (s.get('entities_involved') or [])[:5]) or str(s.get('source_table') or '—'))}</td>"
            "</tr>"
            for s in enriched_kc[:40]
        )
        kc_table_html = (
            '<table class="data-table">'
            f"<thead><tr><th>Local ({html.escape(tz_name)})</th><th>UTC</th><th>Tactic</th>"
            "<th>Technique</th><th>Activity</th><th>Entities / Source</th></tr></thead>"
            f"<tbody>{kc_rows_html}</tbody></table>"
        )
    else:
        kc_table_html = "<p>No chronological kill-chain steps recorded.</p>"

    # Defanged IOCs table
    if norm_iocs:
        ioc_rows_html = "".join(
            "<tr>"
            f"<td><span class=\"badge\">{html.escape(i['type'].upper())}</span></td>"
            f"<td class=\"mono\"><strong>{html.escape(defang_ioc(i['value']))}</strong></td>"
            f"<td>{html.escape(str(i.get('confidence', 85)))}%</td>"
            "</tr>"
            for i in norm_iocs[:60]
        )
        iocs_html = (
            '<table class="data-table">'
            "<thead><tr><th>Type</th><th>Defanged Indicator</th><th>Confidence</th></tr></thead>"
            f"<tbody>{ioc_rows_html}</tbody></table>"
        )
    else:
        iocs_html = "<p>No confirmed IOCs attached.</p>"

    # Skeptic checks section (optional)
    sk_list = list(skeptic_checks if skeptic_checks is not None else (case_or_run.get("skeptic_checks") or []))
    skeptic_section_html = ""
    if sk_list:
        sk_rows = "".join(
            "<tr>"
            f"<td><span class=\"badge\">{html.escape(str(ck.get('outcome') or '').upper())}</span></td>"
            f"<td>{html.escape(str(ck.get('benign_hypothesis') or ''))}</td>"
            f"<td>{_render_markdown_block_with_svg(str(ck.get('explanation') or ''), theme=eff_theme)}</td>"
            "</tr>"
            for ck in sk_list[:20]
        )
        skeptic_section_html = (
            '<section class="section-card">'
            "<h2>Devil's Advocate Baseline Falsification Checks</h2>"
            '<table class="data-table"><thead><tr><th>Outcome</th><th>Benign Hypothesis</th>'
            f"<th>30-Day Telemetry Verification</th></tr></thead><tbody>{sk_rows}</tbody></table>"
            "</section>"
        )

    # SOAR Actions
    soar_list = list(soar_actions if soar_actions is not None else (case_or_run.get("proposed_soar_actions") or []))
    if soar_list:
        soar_rows_html = "".join(
            "<tr>"
            f"<td class=\"mono\"><strong>{html.escape(str(a.get('action_type') or ''))}</strong></td>"
            f"<td class=\"mono\">{html.escape(defang_ioc(str(a.get('target_id') or a.get('target') or '')))}</td>"
            f"<td><span class=\"badge\">{html.escape(str(a.get('status') or 'proposed').upper())}</span></td>"
            f"<td>{'Reversible' if a.get('reversible', True) else 'One-way'}</td>"
            f"<td>{html.escape(str(a.get('rationale') or a.get('applied_by') or a.get('requested_by') or '—'))}</td>"
            "</tr>"
            for a in soar_list[:40]
        )
        soar_html = (
            '<table class="data-table">'
            "<thead><tr><th>Action Type</th><th>Defanged Target</th><th>Status</th>"
            "<th>Reversibility</th><th>Operator / Rationale</th></tr></thead>"
            f"<tbody>{soar_rows_html}</tbody></table>"
        )
    else:
        soar_html = "<p>No SOAR containment actions recorded.</p>"

    # SHA-256 Evidence Manifest
    ev_list = list(evidence_items or [])
    if ev_list:
        ev_rows_html = "".join(
            "<tr>"
            f"<td class=\"mono\">{html.escape(str(ev.get('id') or ''))}</td>"
            f"<td>{html.escape(str(ev.get('title') or ev.get('name') or 'Evidence'))}</td>"
            f"<td>{html.escape(str(ev.get('row_count', (ev.get('section_counts') or {}).get('kql', 0))))}</td>"
            f"<td class=\"mono\">{html.escape(str(ev.get('sha256_digest') or ev.get('sha256') or '—'))}</td>"
            "</tr>"
            for ev in ev_list[:40]
        )
        ev_html = (
            '<table class="data-table">'
            "<thead><tr><th>Evidence ID</th><th>Title</th><th>Rows</th><th>SHA-256 Digest</th></tr></thead>"
            f"<tbody>{ev_rows_html}</tbody></table>"
        )
    else:
        ev_html = "<p>No forensic Evidence Locker snapshots pinned.</p>"

    # Timeline (when present)
    tl_list = list(timeline or [])
    timeline_section_html = ""
    if tl_list:
        tl_rows_html = ""
        for t in tl_list[:30]:
            tl_loc, tl_utc = format_dual_tz(t.get("created_at"), tz_name)
            tl_msg = _render_markdown_block_with_svg(str(t.get("message") or ""), theme=eff_theme)
            tl_rows_html += (
                "<tr>"
                f"<td class=\"mono\">{html.escape(tl_loc)}<br/>{html.escape(tl_utc)}</td>"
                f"<td><span class=\"badge\">{html.escape(str(t.get('kind') or 'event'))}</span></td>"
                f"<td>{html.escape(str(t.get('actor') or ''))}</td>"
                f"<td>{tl_msg}</td>"
                "</tr>"
            )
        timeline_section_html = (
            '<section class="section-card">'
            "<h2>Case Investigation Timeline</h2>"
            f'<table class="data-table"><thead><tr><th>Timestamp ({html.escape(tz_name)} / UTC)</th>'
            f"<th>Event</th><th>Actor</th><th>Detail</th></tr></thead><tbody>{tl_rows_html}</tbody></table>"
            "</section>"
        )

    # Collapsible KQL proof queries with copy buttons
    if kql_proof_entries:
        kql_details_html = ""
        for idx_q, (q_label, q_code) in enumerate(kql_proof_entries[:25]):
            q_id = f"kql-proof-{idx_q}"
            kql_details_html += (
                '<details class="kql-proof">'
                f"<summary>{html.escape(q_label)}</summary>"
                f'<div class="kql-toolbar"><button type="button" class="copy-kql-btn" '
                f'data-target="{q_id}">Copy KQL</button></div>'
                f'<pre id="{q_id}" class="kql-pre">{html.escape(q_code)}</pre>'
                "</details>"
            )
    else:
        kql_details_html = "<p>No KQL proof queries attached.</p>"

    # Prompts section controlled by include_prompts
    prompts_section_html = ""
    if include_prompts:
        prompt_items: list[tuple[str, str]] = []
        seed_p = str(case_or_run.get("seed_prompt") or "").strip()
        if seed_p:
            prompt_items.append(("War Room Seed Prompt", seed_p))
        for p_entry in prompts or []:
            lbl = str(p_entry.get("label") or "Investigation Prompt")
            cnt = str(p_entry.get("content") or "").strip()
            if cnt:
                prompt_items.append((lbl, cnt))
        if prompt_items:
            p_blocks = "".join(
                '<details class="kql-proof" open>'
                f"<summary>{html.escape(lbl)}</summary>"
                f"<div>{_render_markdown_block_with_svg(cnt, theme=eff_theme)}</div>"
                "</details>"
                for lbl, cnt in prompt_items[:20]
            )
            prompts_section_html = (
                '<section class="section-card" id="investigation-prompts">'
                "<h2>Investigation Prompts &amp; Operator Hypotheses</h2>"
                f"{p_blocks}</section>"
            )

    copy_script = """
    <script>
    document.addEventListener('click', function(ev) {
      var btn = ev.target.closest('.copy-kql-btn');
      if (!btn) return;
      var target = document.getElementById(btn.getAttribute('data-target'));
      if (!target) return;
      var text = target.textContent || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function() {
          var prev = btn.textContent;
          btn.textContent = 'Copied!';
          setTimeout(function() { btn.textContent = prev; }, 1400);
        });
      }
    });
    </script>
    """

    final_html = f"""<!DOCTYPE html>
<html lang="en" data-theme="{eff_theme}">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>{html.escape(title)} — Sentinel Agentic Workbench</title>
  <style>{_widescreen_css(eff_theme)}</style>
</head>
<body>
  <main class="widescreen-shell">
    <header class="hero-banner">
      <div class="hero-eyebrow">Sentinel Agentic Workbench &middot; {html.escape(report_kind)}</div>
      <h1 class="hero-title">{html.escape(title)}</h1>
      <div class="meta-strip">
        <div class="meta-card"><div class="k">Record ID</div><div class="v mono">{html.escape(record_id)}</div></div>
        <div class="meta-card"><div class="k">Sentinel Incident</div><div class="v">{html.escape(inc_label)}</div></div>
        <div class="meta-card"><div class="k">Workspace</div><div class="v mono">{html.escape(workspace_label)}</div></div>
        <div class="meta-card"><div class="k">Severity &amp; Status</div><div class="v">{html.escape(severity)} &middot; {html.escape(status_label)}</div></div>
        <div class="meta-card"><div class="k">Verdict</div><div class="v">{html.escape(verdict_raw + conf_suffix)}</div></div>
        <div class="meta-card"><div class="k">Analyst / Triggered By</div><div class="v">{html.escape(lead_analyst)}</div></div>
        <div class="meta-card"><div class="k">Opened ({html.escape(tz_name)} / UTC)</div><div class="v mono">{html.escape(open_local)}<br/>{html.escape(open_utc)}</div></div>
        <div class="meta-card"><div class="k">Exported ({html.escape(tz_name)} / UTC)</div><div class="v mono">{html.escape(gen_local)}<br/>{html.escape(gen_utc)}</div></div>
      </div>
    </header>

    <section class="section-card" id="executive-summary">
      <h2>1. Executive Summary</h2>
      {summary_html}
    </section>

    <section class="section-card" id="mitre-killchain">
      <h2>2. MITRE ATT&amp;CK Kill-Chain Swimlane &amp; Dual-Timezone Timeline</h2>
      <figure class="saw-mermaid-figure">{kc_svg}</figure>
      {kc_table_html}
    </section>

    <section class="section-card" id="attack-topology">
      <h2>3. Attack &amp; Blast-Radius Topology</h2>
      <figure class="saw-mermaid-figure">{topo_svg}</figure>
    </section>

    <div class="two-col">
      <section class="section-card" id="confirmed-iocs">
        <h2>4. Confirmed Indicators of Compromise (Defanged)</h2>
        {iocs_html}
      </section>

      <section class="section-card" id="soar-actions">
        <h2>5. SOAR Containment &amp; Response Actions</h2>
        {soar_html}
      </section>
    </div>

    {skeptic_section_html}
    {timeline_section_html}

    <section class="section-card" id="evidence-manifest">
      <h2>6. Forensic Evidence SHA-256 Chain-of-Custody Manifest</h2>
      {ev_html}
    </section>

    <section class="section-card" id="kql-proofs">
      <h2>7. Collapsible KQL &amp; Saved Query Playbook</h2>
      {kql_details_html}
    </section>

    {_render_html_hub_sections(linked_chats=linked_chats, uploaded_files=uploaded_files, embedded_images=embedded_images)}

    {prompts_section_html}

    <footer class="footer-note">
      Standalone Offline Forensic Briefing &middot; Generated {html.escape(gen_local)} ({html.escape(gen_utc)})
    </footer>
  </main>
  {copy_script}
</body>
</html>"""
    return replace_mermaid_fences_with_svg(final_html, theme=eff_theme)


def _render_html_hub_sections(
    *,
    linked_chats: list[dict[str, Any]] | None,
    uploaded_files: list[dict[str, Any]] | None,
    embedded_images: list[dict[str, str]] | None,
) -> str:
    sections: list[str] = []
    if linked_chats:
        c_rows = "".join(
            "<tr>"
            f"<td><strong>{html.escape(str(c.get('title') or 'Hunt Chat'))}</strong></td>"
            f"<td>{html.escape(str(c.get('analyst') or '—'))}</td>"
            f"<td class=\"mono\">{html.escape(str(c.get('message_count') or 0))}</td>"
            f"<td class=\"mono\">{html.escape(str(c.get('kql_query_count') or 0))}</td>"
            f"<td>{html.escape(str(c.get('latest_finding_preview') or '—')[:240])}</td>"
            "</tr>"
            for c in linked_chats[:30]
        )
        sections.append(
            '<section class="section-card" id="linked-chats">'
            "<h2>Linked Analyst Hunt Chats</h2>"
            '<table class="data-table"><thead><tr><th>Chat Title</th><th>Analyst</th>'
            f"<th>Turns</th><th>Queries</th><th>Latest Finding</th></tr></thead><tbody>{c_rows}</tbody></table>"
            "</section>"
        )

    if uploaded_files:
        f_rows = "".join(
            "<tr>"
            f"<td class=\"mono\"><strong>{html.escape(str(f.get('filename') or ''))}</strong></td>"
            f"<td><span class=\"badge\">{html.escape(str(f.get('category') or 'artifact').upper())}</span></td>"
            f"<td class=\"mono\">{int(f.get('size_bytes') or 0):,} B</td>"
            f"<td>{html.escape(str(f.get('uploaded_by') or '—'))}</td>"
            f"<td class=\"mono\">{html.escape(str(f.get('sha256') or '—'))}</td>"
            "</tr>"
            for f in uploaded_files[:50]
        )
        gallery_html = ""
        if embedded_images:
            imgs = "".join(
                '<figure style="margin:10px 0; padding:12px; border:1px solid var(--border); border-radius:10px; background:var(--surface-alt);">'
                f'<img src="{html.escape(img["data_uri"])}" alt="{html.escape(img["filename"])}" style="max-width:100%; max-height:520px; border-radius:8px; display:block;" />'
                f'<figcaption class="mono" style="margin-top:8px; font-size:11.5px; color:var(--muted);">{html.escape(img["filename"])} &middot; SHA-256: {html.escape(img["sha256"])}</figcaption>'
                "</figure>"
                for img in embedded_images[:12]
            )
            gallery_html = f'<div style="margin-top:16px;"><h3>Embedded Forensic Screenshots</h3>{imgs}</div>'
        sections.append(
            '<section class="section-card" id="uploaded-files">'
            "<h2>Uploaded Forensic Files &amp; Screenshots Manifest</h2>"
            '<table class="data-table"><thead><tr><th>Filename</th><th>Category</th>'
            f"<th>Size</th><th>Uploaded By</th><th>SHA-256 Digest</th></tr></thead><tbody>{f_rows}</tbody></table>"
            f"{gallery_html}</section>"
        )
    return "\n".join(sections)


def export_case_or_warroom_docx(
    case_or_run: dict[str, Any],
    *,
    soar_actions: list[dict[str, Any]] | None = None,
    evidence_items: list[dict[str, Any]] | None = None,
    kill_chain: list[dict[str, Any]] | None = None,
    skeptic_checks: list[dict[str, Any]] | None = None,
    prompts: list[dict[str, str]] | None = None,
    saved_queries: list[dict[str, Any]] | None = None,
    uploaded_files: list[dict[str, Any]] | None = None,
    linked_chats: list[dict[str, Any]] | None = None,
    include_prompts: bool = True,
    timezone_name: str = "America/Chicago",
) -> bytes:
    """Build a styled Word ``.docx`` briefing for either a Case or a War Room Run."""
    record_id = str(case_or_run.get("id") or "")
    inc_num = case_or_run.get("sentinel_incident_number")
    if inc_num is None:
        inc_num = case_or_run.get("incident_number")
    title = str(
        case_or_run.get("title")
        or (f"War Room Investigation — Incident #{inc_num}" if inc_num is not None else "")
        or "SOC Forensic Investigation Briefing"
    )
    iocs_source = case_or_run.get("iocs_json") or case_or_run.get("confirmed_iocs") or []
    norm_iocs = [
        {**i, "defanged": defang_ioc(i["value"])}
        for i in _normalize_ioc_entries(list(iocs_source))
    ]
    raw_soar = list(soar_actions if soar_actions is not None else (case_or_run.get("proposed_soar_actions") or []))
    defanged_soar = [
        {
            **a,
            "defanged_target": defang_ioc(str(a.get("target_id") or a.get("target") or "")),
        }
        for a in raw_soar
    ]

    raw_kc = list(
        kill_chain
        if kill_chain is not None
        else (case_or_run.get("kill_chain") or case_or_run.get("kill_chain_json") or [])
    )

    appendix_items: list[dict[str, str]] = []
    seed_p = str(case_or_run.get("seed_prompt") or "").strip()
    if seed_p:
        appendix_items.append({"label": "War Room Seed Prompt", "content": seed_p})
    for p_entry in prompts or []:
        if str(p_entry.get("content") or "").strip():
            appendix_items.append({
                "label": str(p_entry.get("label") or "Investigation Prompt"),
                "content": str(p_entry.get("content") or "").strip(),
            })
    for idx, step in enumerate(raw_kc):
        ev_kql = str(step.get("evidence_kql") or "").strip()
        if ev_kql:
            appendix_items.append({
                "label": f"Kill-Chain Stage #{idx + 1} Proof KQL ({step.get('mitre_technique_id') or step.get('mitre_tactic') or 'KQL'})",
                "content": ev_kql,
            })

    conf = case_or_run.get("confidence")
    if conf is None:
        conf = case_or_run.get("confidence_pct")

    return build_briefing_docx(
        title=title,
        record_id=record_id,
        workspace_id=str(case_or_run.get("workspace_id") or case_or_run.get("workspace_name") or "default"),
        severity=str(case_or_run.get("severity") or case_or_run.get("severity_recommendation") or "info"),
        status=str(case_or_run.get("status") or "open"),
        verdict=str(case_or_run.get("verdict") or "Under Investigation").replace("_", " ").title(),
        confidence=conf,
        executive_summary=str(case_or_run.get("summary") or case_or_run.get("executive_summary") or ""),
        kill_chain=raw_kc,
        defanged_iocs=norm_iocs,
        soar_actions=defanged_soar,
        evidence_items=list(evidence_items or []),
        uploaded_files=list(uploaded_files or []),
        saved_queries=list(saved_queries or []),
        linked_chats=list(linked_chats or []),
        skeptic_checks=list(skeptic_checks if skeptic_checks is not None else (case_or_run.get("skeptic_checks") or [])),
        prompts_and_kql=appendix_items,
        include_prompts=include_prompts,
        timezone_name=timezone_name or "America/Chicago",
        incident_number=inc_num,
        lead_analyst=str(
            case_or_run.get("assignee")
            or case_or_run.get("opened_by")
            or case_or_run.get("triggered_by")
            or "SOC Team"
        ),
        opened_at=case_or_run.get("opened_at") or case_or_run.get("started_at"),
    )


def build_query_pack_export(
    case_dict: dict[str, Any],
    queries: list[dict[str, Any]],
    *,
    fmt: str = "kql",
) -> tuple[bytes, str, str]:
    """Export all saved Incident Workspace queries as `.kql`, `.md`, or `.json`."""
    short_id = str(case_dict.get("id") or "case")[:8]
    title = str(case_dict.get("title") or "Incident Workspace")
    inc_num = case_dict.get("sentinel_incident_number")
    inc_tag = f"Incident #{inc_num} — " if inc_num is not None else ""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    norm_fmt = (fmt or "kql").strip().lower()
    if norm_fmt == "json":
        payload = {
            "case_id": case_dict.get("id"),
            "title": title,
            "sentinel_incident_number": inc_num,
            "workspace_id": case_dict.get("workspace_id"),
            "exported_at_utc": now_iso,
            "query_count": len(queries),
            "queries": queries,
        }
        return (
            json.dumps(payload, indent=2, default=str).encode("utf-8"),
            "application/json",
            f"incident-{short_id}-queries.json",
        )

    if norm_fmt in ("md", "markdown"):
        md_lines = [
            f"# {inc_tag}{title} — Saved Query Playbook",
            "",
            f"- **Case ID:** `{case_dict.get('id')}`",
            f"- **Workspace:** `{case_dict.get('workspace_id') or 'default'}`",
            f"- **Exported:** `{now_iso}`",
            f"- **Total Saved Queries:** `{len(queries)}`",
            "",
            "---",
            "",
        ]
        if not queries:
            md_lines.append("_No saved queries attached to this Incident Workspace yet._")
        for idx, q in enumerate(queries, start=1):
            lang = str(q.get("language") or "kql").lower()
            outcome = str(q.get("outcome") or "unverified").upper()
            rows_str = f" · `{q['last_row_count']} rows`" if q.get("last_row_count") is not None else ""
            pin_str = " 📌" if q.get("pinned") else ""
            md_lines.append(f"## {idx}. {q.get('title') or 'Saved Query'}{pin_str}")
            md_lines.append(
                f"- **Language:** `{lang.upper()}` · **Outcome:** `{outcome}`{rows_str} · **Saved by:** `{q.get('saved_by') or 'SOC'}`"
            )
            if q.get("tables_touched"):
                md_lines.append(f"- **Tables:** {', '.join(f'`{t}`' for t in q['tables_touched'])}")
            if q.get("description"):
                md_lines.append(f"- **Notes:** {q['description']}")
            md_lines.append("")
            md_lines.append(f"```{lang}")
            md_lines.append(str(q.get("query_text") or "").rstrip())
            md_lines.append("```")
            md_lines.append("")
        return (
            "\n".join(md_lines).encode("utf-8"),
            "text/markdown; charset=utf-8",
            f"incident-{short_id}-playbook.md",
        )

    # Default: Sentinel / Log Analytics ready `.kql` script
    kql_lines = [
        "// =============================================================================",
        f"// Sentinel Agentic Workbench — Incident Query Playbook: {inc_tag}{title}",
        f"// Case ID: {case_dict.get('id')} | Workspace: {case_dict.get('workspace_id') or 'default'}",
        f"// Exported: {now_iso} | Queries: {len(queries)}",
        "// =============================================================================",
        "",
    ]
    if not queries:
        kql_lines.append("// No saved queries attached to this Incident Workspace yet.")
    for idx, q in enumerate(queries, start=1):
        lang = str(q.get("language") or "kql").upper()
        outcome = str(q.get("outcome") or "unverified").upper()
        rows_lbl = f" | Rows: {q['last_row_count']}" if q.get("last_row_count") is not None else ""
        kql_lines.append(f"// --- [{idx}] {q.get('title') or 'Saved Query'} ({lang} | {outcome}{rows_lbl}) ---")
        if q.get("description"):
            for d_line in str(q["description"]).splitlines():
                kql_lines.append(f"// {d_line}")
        if lang == "KQL":
            kql_lines.append(str(q.get("query_text") or "").rstrip())
        else:
            kql_lines.append(f"/* Non-KQL ({lang}) query preserved for reference:")
            kql_lines.append(str(q.get("query_text") or "").rstrip())
            kql_lines.append("*/")
        kql_lines.append("")
    return (
        "\n".join(kql_lines).encode("utf-8"),
        "text/plain; charset=utf-8",
        f"incident-{short_id}-queries.kql",
    )


def build_case_evidence_zip_bundle(
    *,
    case_dict: dict[str, Any],
    stix_bundle: dict[str, Any],
    pdf_bytes: bytes,
    html_str: str,
    docx_bytes: bytes,
    timeline: list[dict[str, Any]],
    queries: list[dict[str, Any]],
    chat_transcripts: list[dict[str, Any]],
    file_entries: list[tuple[dict[str, Any], bytes | None]],
) -> bytes:
    """Build a portable forensic `.zip` Incident Bundle with cryptographic `SHA256SUMS.txt`."""
    kql_bytes, _, _ = build_query_pack_export(case_dict, queries, fmt="kql")
    md_bytes, _, _ = build_query_pack_export(case_dict, queries, fmt="md")
    qjson_bytes, _, _ = build_query_pack_export(case_dict, queries, fmt="json")

    archive_files: list[tuple[str, bytes]] = []
    case_json_payload = {
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "case": case_dict,
        "timeline": timeline,
        "saved_queries_count": len(queries),
        "linked_chats_count": len(chat_transcripts),
        "uploaded_files": [meta for meta, _ in file_entries],
    }
    archive_files.append(("case.json", json.dumps(case_json_payload, indent=2, default=str).encode("utf-8")))
    archive_files.append(("stix-bundle.json", json.dumps(stix_bundle, indent=2, default=str).encode("utf-8")))
    archive_files.append(("report.pdf", pdf_bytes))
    archive_files.append(("briefing.html", html_str.encode("utf-8")))
    archive_files.append(("briefing.docx", docx_bytes))
    archive_files.append(("queries/playbook.kql", kql_bytes))
    archive_files.append(("queries/playbook.md", md_bytes))
    archive_files.append(("queries/queries.json", qjson_bytes))

    for idx, tr in enumerate(chat_transcripts, start=1):
        ch_meta = tr.get("chat") or {}
        safe_title = re.sub(r"[^A-Za-z0-9._-]+", "_", str(ch_meta.get("title") or f"chat_{idx}")).strip("_")[:60] or f"chat_{idx}"
        md_lines = [
            f"# Linked Hunt Chat #{idx}: {ch_meta.get('title') or 'Hunt Chat'}",
            "",
            f"- **Chat ID:** `{ch_meta.get('id')}`",
            f"- **Analyst:** `{ch_meta.get('analyst') or 'SOC'}`",
            f"- **Model:** `{ch_meta.get('provider') or ''}/{ch_meta.get('model') or ''}`",
            f"- **Workspace:** `{ch_meta.get('workspace_id') or 'default'}`",
            "",
            "---",
            "",
        ]
        for m in tr.get("messages") or []:
            role = str(m.get("role") or "user").upper()
            md_lines.append(f"### {role} ({m.get('created_at') or ''})")
            md_lines.append("")
            md_lines.append(str(m.get("content") or ""))
            md_lines.append("")
            for step in m.get("activity") or []:
                if isinstance(step, dict) and step.get("kind") == "tool":
                    args = step.get("args") if isinstance(step.get("args"), dict) else {}
                    if args.get("kql") or args.get("query"):
                        md_lines.append(f"**Executed Tool (`{step.get('name')}`):**")
                        md_lines.append("```kql")
                        md_lines.append(str(args.get("kql") or args.get("query") or ""))
                        md_lines.append("```")
                        md_lines.append("")
        archive_files.append((f"chats/{idx:02d}_{safe_title}.md", "\n".join(md_lines).encode("utf-8")))

    used_names: set[str] = set()
    for f_meta, raw_bytes in file_entries:
        if raw_bytes is None:
            continue
        fname = re.sub(r"[^A-Za-z0-9._-]+", "_", str(f_meta.get("filename") or "artifact.bin"))[:140] or "artifact.bin"
        subdir = "files/quarantined" if f_meta.get("is_quarantined") else "files"
        rel_name = f"{subdir}/{fname}"
        if rel_name in used_names:
            rel_name = f"{subdir}/{str(f_meta.get('id') or '')[:8]}_{fname}"
        used_names.add(rel_name)
        archive_files.append((rel_name, raw_bytes))

    sha_lines = [
        f"{hashlib.sha256(content).hexdigest()}  {arcname}"
        for arcname, content in archive_files
    ]
    archive_files.append(("SHA256SUMS.txt", ("\n".join(sha_lines) + "\n").encode("utf-8")))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, content in archive_files:
            zf.writestr(arcname, content)
    return buf.getvalue()


