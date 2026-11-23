"""OASIS STIX 2.1 bundle serializer and xhtml2pdf Forensic Case Report builder."""
from __future__ import annotations

import io
import re
import uuid
from datetime import datetime, timezone
from typing import Any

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


def build_case_pdf_report(
    case_dict: dict[str, Any],
    *,
    timeline: list[dict[str, Any]],
    soar_actions: list[dict[str, Any]],
    evidence_items: list[dict[str, Any]],
    kill_chain: list[dict[str, Any]] | None = None,
) -> bytes:
    """Render an executive & forensic SOC Case Report PDF via xhtml2pdf."""
    from xhtml2pdf import pisa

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

    body = f"""
    <div id="headerContent">
      <span class="brand">Sentinel Agent Workbench</span> &middot; Forensic Incident Case Report &middot; {esc(case_dict.get('id', ''))}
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
    """

    html_doc = f"<html><head><style>{base_css()}</style></head><body>{body}</body></html>"
    buf = io.BytesIO()
    result = pisa.CreatePDF(src=html_doc, dest=buf, encoding="utf-8")
    if result.err:
        raise RuntimeError(f"Case PDF generation failed with {result.err} error(s)")
    return buf.getvalue()
