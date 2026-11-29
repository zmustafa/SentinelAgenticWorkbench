"""Configurable Chat & Deep Investigation Report Exporter (.md, .docx, .pdf).

Supports exporting either a single assistant response turn (``scope="message"``) or
an entire conversation thread (``scope="chat"``) into:
  * **Markdown (``.md``)** — clean GitHub-flavored Markdown with optional metadata,
    analyst prompt(s), tool/War-Room trace, and executed KQL appendix.
  * **Microsoft Word (``.docx``)** — pure-Python OpenXML archive with SAW executive
    banner, Heading 1–3 styles, rich inline runs (bold/italic/code), bullet & numbered
    lists, zebra-striped Markdown tables, Consolas code blocks, and embedded 2x PNG
    Mermaid flowcharts.
  * **PDF (``.pdf``)** — pure-Python ``xhtml2pdf`` executive report with cover metadata,
    tables, bullet & numbered lists, 2x PNG Mermaid flowcharts, KQL appendix, and
    running integrity footer.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import base64
import hashlib
import html
import io
import json
import re
from typing import Any
import xml.etree.ElementTree as ET
import zipfile

from app.cases.docx_export import (
    CT_NS,
    REL_PKG_NS,
    W_NS,
    XML_SPACE,
    _add_banner_table,
    _add_grid_table,
    _add_paragraph,
    _clean_xml_text,
    format_dual_tz,
)
from app.sentinel_mcp.kql_guard import build_kql_portal_deeplink
from app.workspaces.registry import resolve_workspace

WP_NS = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
PIC_NS = "http://schemas.openxmlformats.org/drawingml/2006/picture"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

for _pfx, _uri in (("wp", WP_NS), ("a", A_NS), ("pic", PIC_NS), ("r", R_NS)):
    ET.register_namespace(_pfx, _uri)

_KQL_FENCE_RE = re.compile(
    r"\n?(?:```|~~~)\s*kql\b[^\n]*\n.*?(?:```|~~~)[ \t]*\n?",
    re.IGNORECASE | re.DOTALL,
)
_INLINE_TOKEN_RE = re.compile(
    r"(`[^`]+`|\*\*[^*\n]+\*\*|(?<!\*)\*[^*\n]+\*(?!\*)|\[[^\]]+\]\([^)]+\))"
)
_BARE_URL_RE = re.compile(r"\bhttps?://[^\s<>)\]`\"']+", re.IGNORECASE)
_BARE_IPV4_RE = re.compile(
    r"(?<![\d.\[])\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b(?![\d.\]])"
)
_BARE_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def _w(tag: str) -> str:
    return f"{{{W_NS}}}{tag}"


@dataclass
class ExportedKqlItem:
    kql: str
    purpose: str = ""
    workspace_id: str = ""
    timespan: str = ""
    row_count: int | None = None
    scanned_mb: float | None = None
    duration_ms: int | None = None
    status: str = "succeeded"
    portal_deeplink: str = ""


@dataclass
class ExportedToolStep:
    tool_name: str
    status: str
    duration_ms: int | None = None
    summary: str = ""


@dataclass
class ExportedTurn:
    turn_index: int
    assistant_id: str
    prompt_text: str = ""
    prompt_created_at: datetime | str | None = None
    assistant_markdown: str = ""
    assistant_created_at: datetime | str | None = None
    provider: str = ""
    model: str = ""
    duration_ms: int | None = None
    kql_queries: list[ExportedKqlItem] = field(default_factory=list)
    tool_steps: list[ExportedToolStep] = field(default_factory=list)
    hypotheses: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ChatExportBundle:
    chat_id: str
    title: str
    workspace_id: str
    incident_ref: str
    thinking_level: str
    scope: str
    include_prompts: bool
    include_kql: bool
    include_tool_trace: bool
    include_metadata: bool
    defang_iocs: bool
    timezone_name: str
    generated_at: datetime
    sha256_digest: str
    turns: list[ExportedTurn]
    mermaid_images: dict[str, dict[str, Any]] = field(default_factory=dict)


def safe_export_filename(title: str, ext: str, *, generated_at: datetime | None = None) -> str:
    stamp = (generated_at or datetime.now(timezone.utc)).strftime("%Y%m%d-%H%M")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", (title or "investigation-report")).strip("-._")[:56]
    if not slug:
        slug = "investigation-report"
    clean_ext = ext.lstrip(".").lower()
    return f"saw-{slug.lower()}-{stamp}.{clean_ext}"


def _defang_markdown_safely(md: str) -> str:
    """Defang raw URLs, IPv4s, and emails outside fenced ``mermaid`` blocks without double-defanging."""
    if not md:
        return ""
    lines = md.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    in_mermaid = False
    for line in lines:
        s = line.strip()
        if s.startswith(("```", "~~~")):
            if in_mermaid:
                in_mermaid = False
            elif re.match(r"^(?:```|~~~)\s*mermaid\b", s, re.IGNORECASE):
                in_mermaid = True
            out.append(line)
            continue
        if in_mermaid:
            out.append(line)
            continue

        def _url_sub(m: re.Match[str]) -> str:
            u = m.group(0)
            u = re.sub(r"^https://", "hxxps[:]//", u, flags=re.IGNORECASE)
            u = re.sub(r"^http://", "hxxp[:]//", u, flags=re.IGNORECASE)
            return u.replace(".", "[.]")

        transformed = _BARE_URL_RE.sub(_url_sub, line)
        transformed = _BARE_IPV4_RE.sub(lambda m: m.group(0).replace(".", "[.]"), transformed)
        transformed = _BARE_EMAIL_RE.sub(r"\1[@]\2", transformed)
        out.append(transformed)
    return "\n".join(out)


def _strip_kql_fences(md: str) -> str:
    if not md:
        return ""
    cleaned = _KQL_FENCE_RE.sub("\n", md)
    return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def _format_duration_human(ms: int | None) -> str:
    if ms is None or ms < 0:
        return "—"
    if ms < 1000:
        return f"{ms} ms"
    sec = ms / 1000.0
    if sec < 60:
        return f"{sec:.1f}s"
    mins = int(sec // 60)
    rem = int(round(sec % 60))
    return f"{mins}m {rem:02d}s"


def _parse_json_dict(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val.strip().startswith("{"):
        try:
            obj = json.loads(val)
            return obj if isinstance(obj, dict) else {}
        except ValueError:
            return {}
    return {}


def _parse_json_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return val
    if isinstance(val, str) and val.strip().startswith("["):
        try:
            obj = json.loads(val)
            return obj if isinstance(obj, list) else []
        except ValueError:
            return []
    return []


def _extract_kql_and_steps_for_message(
    msg: Any,
    tc_rows: list[Any],
    default_workspace_id: str,
) -> tuple[list[ExportedKqlItem], list[ExportedToolStep]]:
    kql_items: list[ExportedKqlItem] = []
    seen_kql: set[str] = set()
    steps: list[ExportedToolStep] = []

    activity_list = _parse_json_list(getattr(msg, "activity_json", None))
    activity_by_name_idx: dict[str, list[dict[str, Any]]] = {}
    for act in activity_list:
        if isinstance(act, dict) and act.get("kind") == "tool":
            nm = str(act.get("name") or "")
            activity_by_name_idx.setdefault(nm, []).append(act)

    used_act_counts: dict[str, int] = {}

    for tc in tc_rows:
        tname = str(getattr(tc, "tool_name", "") or "")
        args = _parse_json_dict(getattr(tc, "arguments_json", None))
        res = _parse_json_dict(getattr(tc, "result_json", None))
        dur = getattr(tc, "duration_ms", None)
        status = str(getattr(tc, "status", "") or ("failed" if res.get("is_error") else "succeeded"))
        summary = str(res.get("summary") or "")

        idx_in_name = used_act_counts.get(tname, 0)
        used_act_counts[tname] = idx_in_name + 1
        matching_acts = activity_by_name_idx.get(tname) or []
        act_entry = matching_acts[idx_in_name] if idx_in_name < len(matching_acts) else {}
        kql_stats = _parse_json_dict(act_entry.get("kql_stats"))

        if tname != "search_tools" and tname != "load_tool_bundle":
            steps.append(
                ExportedToolStep(
                    tool_name=tname,
                    status=status,
                    duration_ms=int(dur) if isinstance(dur, (int, float)) else None,
                    summary=summary,
                )
            )

        if tname in ("sentinel_query_kql", "query_kql") and args.get("kql"):
            raw_kql = str(args.get("kql") or "").strip()
            norm_key = re.sub(r"\s+", " ", raw_kql)
            if not raw_kql or norm_key in seen_kql:
                continue
            seen_kql.add(norm_key)

            wid = str(
                args.get("workspace_id")
                or kql_stats.get("workspace_id")
                or default_workspace_id
                or ""
            ).strip()
            timespan = str(args.get("timespan") or "P1D").strip()
            purpose = str(args.get("purpose") or "").strip()

            row_cnt = kql_stats.get("row_count")
            if row_cnt is None:
                m_rc = re.search(r"returned\s+(\d+)\s+row", summary, re.IGNORECASE)
                if m_rc:
                    row_cnt = int(m_rc.group(1))

            scanned_mb = kql_stats.get("scanned_mb")
            if scanned_mb is None:
                m_mb = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*MB\s+scanned", summary, re.IGNORECASE)
                if m_mb:
                    scanned_mb = float(m_mb.group(1))

            deeplink = str(kql_stats.get("portal_deeplink") or "")
            if not deeplink and wid:
                ws_obj = resolve_workspace(wid)
                if ws_obj:
                    deeplink = build_kql_portal_deeplink(ws_obj, raw_kql)

            kql_items.append(
                ExportedKqlItem(
                    kql=raw_kql,
                    purpose=purpose,
                    workspace_id=wid,
                    timespan=timespan,
                    row_count=int(row_cnt) if isinstance(row_cnt, (int, float)) else None,
                    scanned_mb=float(scanned_mb) if isinstance(scanned_mb, (int, float)) else None,
                    duration_ms=int(dur) if isinstance(dur, (int, float)) else None,
                    status=status,
                    portal_deeplink=deeplink,
                )
            )

    # Fallback if tool_calls table had no rows but activity_json had steps
    if not tc_rows and activity_list:
        for act in activity_list:
            if not isinstance(act, dict) or act.get("kind") != "tool" or act.get("discovery"):
                continue
            tname = str(act.get("name") or "")
            args = _parse_json_dict(act.get("args"))
            kstats = _parse_json_dict(act.get("kql_stats"))
            st = "failed" if act.get("status") == "error" else "succeeded"
            dur = act.get("duration")
            steps.append(
                ExportedToolStep(
                    tool_name=tname,
                    status=st,
                    duration_ms=int(dur) if isinstance(dur, (int, float)) else None,
                    summary=str(act.get("summary") or ""),
                )
            )
            if tname in ("sentinel_query_kql", "query_kql") and args.get("kql"):
                raw_kql = str(args.get("kql") or "").strip()
                norm_key = re.sub(r"\s+", " ", raw_kql)
                if raw_kql and norm_key not in seen_kql:
                    seen_kql.add(norm_key)
                    wid = str(args.get("workspace_id") or kstats.get("workspace_id") or default_workspace_id or "")
                    kql_items.append(
                        ExportedKqlItem(
                            kql=raw_kql,
                            purpose=str(args.get("purpose") or ""),
                            workspace_id=wid,
                            timespan=str(args.get("timespan") or "P1D"),
                            row_count=int(kstats["row_count"]) if isinstance(kstats.get("row_count"), (int, float)) else None,
                            scanned_mb=float(kstats["scanned_mb"]) if isinstance(kstats.get("scanned_mb"), (int, float)) else None,
                            duration_ms=int(dur) if isinstance(dur, (int, float)) else None,
                            status=st,
                            portal_deeplink=str(kstats.get("portal_deeplink") or ""),
                        )
                    )

    return kql_items, steps


def collect_chat_export_bundle(
    chat: Any,
    messages: list[Any],
    tool_calls: list[Any],
    *,
    scope: str = "message",
    message_id: str | None = None,
    include_prompts: bool = True,
    include_kql: bool = True,
    include_tool_trace: bool = False,
    include_metadata: bool = True,
    defang_iocs: bool = False,
    timezone_name: str = "America/Chicago",
    generated_at: datetime | None = None,
    mermaid_images: dict[str, dict[str, Any]] | None = None,
) -> ChatExportBundle:
    """Assemble and filter canonical turns, KQL queries, and tool traces for export."""
    now = generated_at or datetime.now(timezone.utc)
    default_wid = str(getattr(chat, "workspace_id", None) or getattr(chat, "connection_id", None) or "").strip()

    tc_by_msg: dict[str, list[Any]] = {}
    for tc in tool_calls:
        mid = str(getattr(tc, "message_id", "") or "")
        if mid:
            tc_by_msg.setdefault(mid, []).append(tc)

    ordered_msgs = [m for m in messages if str(getattr(m, "role", "")) in ("user", "assistant")]
    turns: list[ExportedTurn] = []

    pending_user: Any | None = None
    turn_counter = 0
    for m in ordered_msgs:
        role = str(getattr(m, "role", ""))
        if role == "user":
            pending_user = m
            continue
        if role == "assistant":
            turn_counter += 1
            raw_md = str(getattr(m, "content", "") or "")
            if not include_kql:
                raw_md = _strip_kql_fences(raw_md)
            if defang_iocs:
                raw_md = _defang_markdown_safely(raw_md)

            prompt_txt = str(getattr(pending_user, "content", "") or "") if pending_user is not None else ""
            if defang_iocs and prompt_txt:
                prompt_txt = _defang_markdown_safely(prompt_txt)

            kql_list, step_list = _extract_kql_and_steps_for_message(
                m,
                tc_by_msg.get(str(getattr(m, "id", "")), []),
                default_wid,
            )
            inv_dict = _parse_json_dict(getattr(m, "investigation_json", None))
            hyps = [
                h for h in (inv_dict.get("hypotheses") or [])
                if isinstance(h, dict) and h.get("title")
            ]

            turns.append(
                ExportedTurn(
                    turn_index=turn_counter,
                    assistant_id=str(getattr(m, "id", "")),
                    prompt_text=prompt_txt,
                    prompt_created_at=getattr(pending_user, "created_at", None) if pending_user is not None else None,
                    assistant_markdown=raw_md,
                    assistant_created_at=getattr(m, "created_at", None),
                    provider=str(getattr(m, "provider", None) or getattr(chat, "provider", None) or ""),
                    model=str(getattr(m, "model", None) or getattr(chat, "model", None) or ""),
                    duration_ms=getattr(m, "duration_ms", None),
                    kql_queries=kql_list if include_kql else [],
                    tool_steps=step_list if include_tool_trace else [],
                    hypotheses=hyps if include_tool_trace else [],
                )
            )
            pending_user = None

    norm_scope = "chat" if str(scope or "").lower() == "chat" else "message"
    if norm_scope == "message" and turns:
        if message_id:
            matched = [t for t in turns if t.assistant_id == message_id]
            turns = matched if matched else [turns[-1]]
        else:
            turns = [turns[-1]]

    # Re-index selected turns 1..N
    for i, t in enumerate(turns, start=1):
        t.turn_index = i

    title = str(getattr(chat, "title", "") or "").strip()
    if not title:
        first_prompt = next((t.prompt_text for t in turns if t.prompt_text), "")
        title = first_prompt.splitlines()[0][:100] if first_prompt else "SOC Investigation Report"

    digest_src = json.dumps(
        {
            "chat_id": str(getattr(chat, "id", "")),
            "scope": norm_scope,
            "turns": [
                {
                    "id": t.assistant_id,
                    "prompt": t.prompt_text if include_prompts else "",
                    "body": t.assistant_markdown,
                    "kql_count": len(t.kql_queries),
                }
                for t in turns
            ],
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    sha256_hex = hashlib.sha256(digest_src).hexdigest()

    return ChatExportBundle(
        chat_id=str(getattr(chat, "id", "")),
        title=title,
        workspace_id=default_wid or "default",
        incident_ref=str(getattr(chat, "incident_ref", "") or ""),
        thinking_level=str(getattr(chat, "thinking_level", "") or "normal"),
        scope=norm_scope,
        include_prompts=include_prompts,
        include_kql=include_kql,
        include_tool_trace=include_tool_trace,
        include_metadata=include_metadata,
        defang_iocs=defang_iocs,
        timezone_name=timezone_name or "America/Chicago",
        generated_at=now,
        sha256_digest=sha256_hex,
        turns=turns,
        mermaid_images=dict(mermaid_images or {}),
    )


# ===========================================================================
# 1. MARKDOWN (.md) RENDERER
# ===========================================================================
def render_chat_export_markdown(bundle: ChatExportBundle) -> bytes:
    lines: list[str] = [f"# {bundle.title}", ""]
    gen_local, gen_utc = format_dual_tz(bundle.generated_at, bundle.timezone_name)

    if bundle.include_metadata:
        mode_lbl = "Deep Investigation (War Room)" if bundle.thinking_level == "deep" else "Threat Hunt"
        primary_turn = bundle.turns[-1] if bundle.turns else None
        model_lbl = (
            " · ".join(x for x in (primary_turn.provider, primary_turn.model) if x)
            if primary_turn
            else "—"
        ) or "—"
        dur_lbl = _format_duration_human(primary_turn.duration_ms if primary_turn else None)
        lines.extend([
            "| Field | Value |",
            "|---|---|",
            f"| **Workspace** | `{bundle.workspace_id}` |",
            f"| **Mode** | {mode_lbl} |",
            f"| **Model** | `{model_lbl}` |",
            f"| **Duration** | {dur_lbl} |",
            f"| **Generated ({bundle.timezone_name})** | {gen_local} |",
            f"| **Generated (UTC)** | {gen_utc} |",
            f"| **SHA-256 Digest** | `{bundle.sha256_digest}` |",
            "",
        ])
        if bundle.incident_ref:
            lines.insert(5, f"| **Linked Incident** | `{bundle.incident_ref}` |")

    multi = len(bundle.turns) > 1
    for t in bundle.turns:
        if multi:
            lines.extend(["---", "", f"## Turn {t.turn_index}", ""])

        if bundle.include_prompts and t.prompt_text.strip():
            p_local, p_utc = format_dual_tz(t.prompt_created_at, bundle.timezone_name)
            ts_note = f" *({p_local} / {p_utc})*" if p_local != "—" else ""
            lines.append(f"### Analyst Prompt{ts_note}")
            lines.append("")
            for pl in t.prompt_text.strip().splitlines():
                lines.append(f"> {pl}")
            lines.append("")

        if t.assistant_markdown.strip():
            lines.append(t.assistant_markdown.strip())
            lines.append("")

        if bundle.include_tool_trace and (t.hypotheses or t.tool_steps):
            if t.hypotheses:
                lines.extend([
                    "### Specialist Hypotheses & Verdicts",
                    "",
                    "| Specialist | Hypothesis | Status | Evidence Summary |",
                    "|---|---|---|---|",
                ])
                for h in t.hypotheses:
                    ag = str(h.get("agent") or "lead")
                    ht = str(h.get("title") or "").replace("|", "\\|")
                    st = str(h.get("status") or "").upper()
                    ev = str(h.get("evidence") or h.get("description") or "").replace("\n", " ").replace("|", "\\|")[:220]
                    lines.append(f"| `{ag}` | {ht} | **{st}** | {ev} |")
                lines.append("")

            if t.tool_steps:
                lines.extend([
                    "### Tool Execution Trace",
                    "",
                    "| # | Tool | Status | Duration | Summary |",
                    "|---|---|---|---|---|",
                ])
                for idx, stp in enumerate(t.tool_steps, start=1):
                    sm = (stp.summary or "—").replace("\n", " ").replace("|", "\\|")
                    lines.append(
                        f"| {idx} | `{stp.tool_name}` | {stp.status} | "
                        f"{_format_duration_human(stp.duration_ms)} | {sm} |"
                    )
                lines.append("")

        if bundle.include_kql and t.kql_queries:
            lines.extend(["### Executed KQL Queries Appendix", ""])
            for q_idx, q in enumerate(t.kql_queries, start=1):
                hdr = q.purpose or f"KQL Query {q_idx}"
                meta_bits = [f"Workspace: `{q.workspace_id}`" if q.workspace_id else ""]
                if q.timespan:
                    meta_bits.append(f"Timespan: `{q.timespan}`")
                if q.row_count is not None:
                    meta_bits.append(f"Rows: **{q.row_count}**")
                if q.scanned_mb is not None:
                    meta_bits.append(f"Scanned: `{q.scanned_mb} MB`")
                if q.duration_ms is not None:
                    meta_bits.append(f"Duration: `{_format_duration_human(q.duration_ms)}`")
                if q.status != "succeeded":
                    meta_bits.append(f"Status: **{q.status.upper()}**")
                if q.portal_deeplink:
                    meta_bits.append(f"[Open in Azure Portal]({q.portal_deeplink})")
                meta_line = " · ".join(b for b in meta_bits if b)

                lines.append(f"#### {q_idx}. {hdr}")
                if meta_line:
                    lines.append(meta_line)
                lines.append("")
                lines.append("```kql")
                lines.append(q.kql)
                lines.append("```")
                lines.append("")

    return ("\n".join(lines).rstrip() + "\n").encode("utf-8")


# ===========================================================================
# SHARED MARKDOWN BLOCK PARSER (FOR DOCX & PDF)
# ===========================================================================
def _split_md_table_row(line: str) -> list[str]:
    t = line.strip()
    if t.startswith("|"):
        t = t[1:]
    if t.endswith("|"):
        t = t[:-1]
    cells = re.split(r"(?<!\\)\|", t)
    return [c.replace("\\|", "|").strip() for c in cells]


def _is_md_table_sep(line: str) -> bool:
    if "|" not in line and "-" not in line:
        return False
    cells = _split_md_table_row(line)
    return (
        bool(cells)
        and all(re.fullmatch(r":?-{1,}:?", c.strip()) for c in cells if c.strip() != "")
        and any(c.strip() for c in cells)
    )


def _parse_markdown_blocks(md: str) -> list[dict[str, Any]]:
    """Parse GFM Markdown into structured blocks: heading, paragraph, ul, ol, table, code, quote, hr."""
    lines = (md or "").replace("\r\n", "\n").split("\n")
    blocks: list[dict[str, Any]] = []
    i = 0
    n = len(lines)

    while i < n:
        raw = lines[i]
        stripped = raw.strip()

        if not stripped:
            i += 1
            continue

        # Fenced code block (``` or ~~~)
        m_fence = re.match(r"^(`{3,}|~{3,})\s*([^\s`~]*)", stripped)
        if m_fence:
            fence_marker = m_fence.group(1)[:3]
            lang = (m_fence.group(2) or "").strip()
            code_buf: list[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith(fence_marker):
                code_buf.append(lines[i])
                i += 1
            if i < n:
                i += 1
            blocks.append({"kind": "code", "lang": lang, "code": "\n".join(code_buf)})
            continue

        # Horizontal rule
        if re.fullmatch(r"(?:-{3,}|\*{3,}|_{3,})", stripped):
            blocks.append({"kind": "hr"})
            i += 1
            continue

        # GFM Table
        if "|" in stripped and i + 1 < n and _is_md_table_sep(lines[i + 1]):
            headers = _split_md_table_row(stripped)
            ncol = max(1, len(headers))
            rows: list[list[str]] = []
            i += 2
            while i < n and "|" in lines[i] and lines[i].strip():
                r_cells = _split_md_table_row(lines[i])
                rows.append((r_cells + [""] * ncol)[:ncol])
                i += 1
            blocks.append({"kind": "table", "headers": headers, "rows": rows})
            continue

        # ATX Heading (# .. ######)
        m_h = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if m_h:
            blocks.append({"kind": "heading", "level": len(m_h.group(1)), "text": m_h.group(2).strip()})
            i += 1
            continue

        # Blockquote (> ...)
        if stripped.startswith(">"):
            q_lines: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(re.sub(r"^>\s?", "", lines[i].strip()))
                i += 1
            blocks.append({"kind": "quote", "text": "\n".join(q_lines).strip()})
            continue

        # Unordered list
        if re.match(r"^\s*[-*+]\s+", raw):
            items: list[str] = []
            while i < n:
                m_li = re.match(r"^\s*[-*+]\s+(.*)$", lines[i])
                if not m_li:
                    break
                items.append(m_li.group(1).strip())
                i += 1
            blocks.append({"kind": "ul", "items": items})
            continue

        # Ordered list (1. 2. ...)
        if re.match(r"^\s*\d+[.)]\s+", raw):
            items_ol: list[str] = []
            while i < n:
                m_ol = re.match(r"^\s*\d+[.)]\s+(.*)$", lines[i])
                if not m_ol:
                    break
                items_ol.append(m_ol.group(1).strip())
                i += 1
            blocks.append({"kind": "ol", "items": items_ol})
            continue

        # Paragraph (accumulate contiguous plain lines)
        p_lines: list[str] = [stripped]
        i += 1
        while i < n:
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith(("```", "~~~", "#", ">"))
                or re.fullmatch(r"(?:-{3,}|\*{3,}|_{3,})", nxt)
                or re.match(r"^\s*[-*+]\s+", lines[i])
                or re.match(r"^\s*\d+[.)]\s+", lines[i])
                or ("|" in nxt and i + 1 < n and _is_md_table_sep(lines[i + 1]))
            ):
                break
            p_lines.append(nxt)
            i += 1
        blocks.append({"kind": "paragraph", "text": " ".join(p_lines)})

    return blocks


def _normalize_mermaid_key(source: str) -> str:
    return (source or "").replace("\r\n", "\n").strip()


def _resolve_mermaid_png(
    source: str,
    mermaid_images: dict[str, dict[str, Any]] | None = None,
) -> tuple[bytes, int, int] | None:
    """Resolve ``(png_bytes, logical_w_px, logical_h_px)`` from browser-rendered ``mermaid.js`` or server Pillow."""
    key = _normalize_mermaid_key(source)
    if mermaid_images and key in mermaid_images:
        entry = mermaid_images[key]
        if isinstance(entry, dict):
            b64_raw = str(entry.get("png_base64") or "").strip()
            if b64_raw.startswith("data:image/png;base64,"):
                b64_raw = b64_raw.split(",", 1)[1]
            if b64_raw and len(b64_raw) <= 12_000_000:
                try:
                    raw = base64.b64decode(b64_raw, validate=False)
                    if raw.startswith(b"\x89PNG\r\n\x1a\n") and len(raw) >= 24:
                        px_w = int.from_bytes(raw[16:20], "big") or 800
                        px_h = int.from_bytes(raw[20:24], "big") or 400
                        lw = int(entry.get("width") or 0) or max(120, px_w // 2)
                        lh = int(entry.get("height") or 0) or max(80, px_h // 2)
                        return raw, lw, lh
                except Exception:  # noqa: BLE001
                    pass

    try:
        from app.connectors.mermaid_render import render_mermaid_png

        png = render_mermaid_png(source)
        if not png or len(png) < 24:
            return None
        w_px = int.from_bytes(png[16:20], "big") or 800
        h_px = int.from_bytes(png[20:24], "big") or 300
        # Server renderer uses _SCALE=2, so logical CSS pixels = w_px // 2, h_px // 2
        return png, max(120, w_px // 2), max(80, h_px // 2)
    except Exception:  # noqa: BLE001
        return None


# ===========================================================================
# 2. MICROSOFT WORD (.docx) RENDERER
# ===========================================================================
def _docx_styles_xml() -> bytes:
    styles = ET.Element(_w("styles"))
    doc_defaults = ET.SubElement(styles, _w("docDefaults"))
    rpr_def = ET.SubElement(ET.SubElement(doc_defaults, _w("rPrDefault")), _w("rPr"))
    ET.SubElement(rpr_def, _w("rFonts"), {_w("ascii"): "Calibri", _w("hAnsi"): "Calibri", _w("cs"): "Calibri"})
    ET.SubElement(rpr_def, _w("sz"), {_w("val"): "21"})
    ET.SubElement(rpr_def, _w("color"), {_w("val"): "111827"})

    def _pstyle(sid: str, name: str, *, sz: str, color: str, bold: bool = False, before: str = "60", after: str = "80", font: str = "Calibri") -> None:
        st = ET.SubElement(styles, _w("style"), {_w("type"): "paragraph", _w("styleId"): sid})
        ET.SubElement(st, _w("name"), {_w("val"): name})
        ppr = ET.SubElement(st, _w("pPr"))
        ET.SubElement(ppr, _w("spacing"), {_w("before"): before, _w("after"): after})
        rpr = ET.SubElement(st, _w("rPr"))
        ET.SubElement(rpr, _w("rFonts"), {_w("ascii"): font, _w("hAnsi"): font})
        if bold:
            ET.SubElement(rpr, _w("b"))
        ET.SubElement(rpr, _w("color"), {_w("val"): color})
        ET.SubElement(rpr, _w("sz"), {_w("val"): sz})

    _pstyle("Normal", "Normal", sz="21", color="111827", before="40", after="80")
    _pstyle("Heading1", "heading 1", sz="30", color="312E81", bold=True, before="240", after="90")
    _pstyle("Heading2", "heading 2", sz="25", color="1E293B", bold=True, before="180", after="70")
    _pstyle("Heading3", "heading 3", sz="22", color="334155", bold=True, before="140", after="50")
    _pstyle("CodeBlock", "Code Block", sz="18", color="0F172A", before="40", after="60", font="Consolas")
    return ET.tostring(styles, encoding="utf-8", xml_declaration=True)


def _strip_inline_md_plain(text: str) -> str:
    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", text or "")
    s = re.sub(r"\*\*([^*]+)\*\*", r"\1", s)
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"\1", s)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    return _clean_xml_text(s)


def _append_inline_runs(
    p: ET.Element,
    text: str,
    *,
    default_color: str = "111827",
    default_size: str = "21",
    force_bold: bool = False,
) -> None:
    parts = _INLINE_TOKEN_RE.split(text or "")
    for part in parts:
        if not part:
            continue
        r = ET.SubElement(p, _w("r"))
        rpr = ET.SubElement(r, _w("rPr"))

        if part.startswith("`") and part.endswith("`") and len(part) >= 2:
            val = part[1:-1]
            ET.SubElement(rpr, _w("rFonts"), {_w("ascii"): "Consolas", _w("hAnsi"): "Consolas"})
            ET.SubElement(rpr, _w("shd"), {_w("val"): "clear", _w("color"): "auto", _w("fill"): "F1F5F9"})
            ET.SubElement(rpr, _w("color"), {_w("val"): "0F172A"})
            ET.SubElement(rpr, _w("sz"), {_w("val"): "19"})
            if force_bold:
                ET.SubElement(rpr, _w("b"))
        elif part.startswith("**") and part.endswith("**") and len(part) >= 4:
            val = part[2:-2]
            ET.SubElement(rpr, _w("b"))
            ET.SubElement(rpr, _w("color"), {_w("val"): default_color})
            ET.SubElement(rpr, _w("sz"), {_w("val"): default_size})
        elif part.startswith("*") and part.endswith("*") and len(part) >= 2:
            val = part[1:-1]
            ET.SubElement(rpr, _w("i"))
            if force_bold:
                ET.SubElement(rpr, _w("b"))
            ET.SubElement(rpr, _w("color"), {_w("val"): default_color})
            ET.SubElement(rpr, _w("sz"), {_w("val"): default_size})
        elif part.startswith("[") and "](" in part and part.endswith(")"):
            m_lnk = re.match(r"^\[([^\]]+)\]\(([^)]+)\)$", part)
            val = f"{m_lnk.group(1)} ({m_lnk.group(2)})" if m_lnk else part
            ET.SubElement(rpr, _w("color"), {_w("val"): "1D4ED8"})
            ET.SubElement(rpr, _w("sz"), {_w("val"): default_size})
        else:
            val = part
            if force_bold:
                ET.SubElement(rpr, _w("b"))
            ET.SubElement(rpr, _w("color"), {_w("val"): default_color})
            ET.SubElement(rpr, _w("sz"), {_w("val"): default_size})

        t_el = ET.SubElement(r, _w("t"), {XML_SPACE: "preserve"})
        t_el.text = _clean_xml_text(val)


def _add_rich_paragraph(
    body: ET.Element,
    text: str,
    *,
    style: str = "Normal",
    left_indent_twips: int = 0,
    prefix: str = "",
    shading_fill: str | None = None,
    border_left_color: str | None = None,
) -> ET.Element:
    p = ET.SubElement(body, _w("p"))
    ppr = ET.SubElement(p, _w("pPr"))
    ET.SubElement(ppr, _w("pStyle"), {_w("val"): style})
    if left_indent_twips > 0:
        ET.SubElement(ppr, _w("ind"), {_w("left"): str(left_indent_twips)})
    if border_left_color:
        pbdr = ET.SubElement(ppr, _w("pBdr"))
        ET.SubElement(
            pbdr,
            _w("left"),
            {_w("val"): "single", _w("sz"): "18", _w("space"): "8", _w("color"): border_left_color.lstrip("#")},
        )
    if shading_fill:
        ET.SubElement(ppr, _w("shd"), {_w("val"): "clear", _w("color"): "auto", _w("fill"): shading_fill.lstrip("#")})

    if prefix:
        r_pre = ET.SubElement(p, _w("r"))
        rpr_pre = ET.SubElement(r_pre, _w("rPr"))
        ET.SubElement(rpr_pre, _w("b"))
        ET.SubElement(rpr_pre, _w("color"), {_w("val"): "4F46E5"})
        ET.SubElement(rpr_pre, _w("sz"), {_w("val"): "21"})
        t_pre = ET.SubElement(r_pre, _w("t"), {XML_SPACE: "preserve"})
        t_pre.text = _clean_xml_text(prefix)

    _append_inline_runs(p, text)
    return p


def _add_code_box(body: ET.Element, code: str, *, label: str = "") -> None:
    tbl = ET.SubElement(body, _w("tbl"))
    tbl_pr = ET.SubElement(tbl, _w("tblPr"))
    ET.SubElement(tbl_pr, _w("tblW"), {_w("w"): "5000", _w("type"): "pct"})
    borders = ET.SubElement(tbl_pr, _w("tblBorders"))
    for side in ("top", "left", "bottom", "right"):
        ET.SubElement(borders, _w(side), {_w("val"): "single", _w("sz"): "6", _w("space"): "0", _w("color"): "CBD5E1"})

    tr = ET.SubElement(tbl, _w("tr"))
    tc = ET.SubElement(tr, _w("tc"))
    tc_pr = ET.SubElement(tc, _w("tcPr"))
    ET.SubElement(tc_pr, _w("shd"), {_w("val"): "clear", _w("color"): "auto", _w("fill"): "F8FAFC"})

    if label:
        _add_paragraph(tc, label.upper(), bold=True, color="475569", size_half_pt="16")
    for ln in (code or "").replace("\r\n", "\n").split("\n"):
        _add_paragraph(tc, ln if ln else " ", style="CodeBlock", font="Consolas", color="0F172A", size_half_pt="18")


def _add_docx_png_drawing(
    body: ET.Element,
    rel_id: str,
    doc_pr_id: int,
    logical_w_px: int,
    logical_h_px: int,
) -> None:
    """Append a centered OOXML ``<w:drawing>`` image paragraph scaled proportionally inside landscape margins."""
    max_width_emu = 8_600_000   # ~9.40" inside 11" landscape page with 0.5" margins
    max_height_emu = 4_900_000  # ~5.35" max vertical height so diagrams never split awkwardly
    cx = max(1_100_000, int(logical_w_px * 9525))
    cy = max(550_000, int(logical_h_px * 9525))
    scale_down = min(1.0, max_width_emu / float(cx), max_height_emu / float(cy))
    if scale_down < 1.0:
        cx = max(900_000, int(cx * scale_down))
        cy = max(450_000, int(cy * scale_down))

    p = ET.SubElement(body, _w("p"))
    ppr = ET.SubElement(p, _w("pPr"))
    ET.SubElement(ppr, _w("jc"), {_w("val"): "center"})
    ET.SubElement(ppr, _w("spacing"), {_w("before"): "140", _w("after"): "140"})
    r = ET.SubElement(p, _w("r"))
    drawing = ET.SubElement(r, _w("drawing"))
    inline = ET.SubElement(
        drawing,
        f"{{{WP_NS}}}inline",
        {"distT": "0", "distB": "0", "distL": "0", "distR": "0"},
    )
    ET.SubElement(inline, f"{{{WP_NS}}}extent", {"cx": str(cx), "cy": str(cy)})
    ET.SubElement(inline, f"{{{WP_NS}}}docPr", {"id": str(doc_pr_id), "name": f"Diagram {doc_pr_id}"})
    c_nv = ET.SubElement(inline, f"{{{WP_NS}}}cNvGraphicFramePr")
    ET.SubElement(c_nv, f"{{{A_NS}}}graphicFrameLocks", {"noChangeAspect": "1"})

    graphic = ET.SubElement(inline, f"{{{A_NS}}}graphic")
    g_data = ET.SubElement(graphic, f"{{{A_NS}}}graphicData", {"uri": PIC_NS})
    pic = ET.SubElement(g_data, f"{{{PIC_NS}}}pic")

    nv_pic = ET.SubElement(pic, f"{{{PIC_NS}}}nvPicPr")
    ET.SubElement(nv_pic, f"{{{PIC_NS}}}cNvPr", {"id": str(doc_pr_id), "name": f"diagram_{doc_pr_id}.png"})
    ET.SubElement(nv_pic, f"{{{PIC_NS}}}cNvPicPr")

    blip_fill = ET.SubElement(pic, f"{{{PIC_NS}}}blipFill")
    ET.SubElement(blip_fill, f"{{{A_NS}}}blip", {f"{{{R_NS}}}embed": rel_id})
    stretch = ET.SubElement(blip_fill, f"{{{A_NS}}}stretch")
    ET.SubElement(stretch, f"{{{A_NS}}}fillRect")

    sp_pr = ET.SubElement(pic, f"{{{PIC_NS}}}spPr")
    xfrm = ET.SubElement(sp_pr, f"{{{A_NS}}}xfrm")
    ET.SubElement(xfrm, f"{{{A_NS}}}off", {"x": "0", "y": "0"})
    ET.SubElement(xfrm, f"{{{A_NS}}}ext", {"cx": str(cx), "cy": str(cy)})
    prst = ET.SubElement(sp_pr, f"{{{A_NS}}}prstGeom", {"prst": "rect"})
    ET.SubElement(prst, f"{{{A_NS}}}avLst")


def render_chat_export_docx(bundle: ChatExportBundle) -> bytes:
    """Render ``bundle`` into a standards-compliant Microsoft Word ``.docx`` archive."""
    doc = ET.Element(_w("document"))
    body = ET.SubElement(doc, _w("body"))
    media_parts: list[tuple[str, str, bytes]] = []  # (rel_id, zip_path, png_bytes)

    gen_local, gen_utc = format_dual_tz(bundle.generated_at, bundle.timezone_name)
    primary_turn = bundle.turns[-1] if bundle.turns else None
    model_lbl = (
        " · ".join(x for x in (primary_turn.provider, primary_turn.model) if x)
        if primary_turn
        else "—"
    ) or "—"
    dur_lbl = _format_duration_human(primary_turn.duration_ms if primary_turn else None)
    mode_lbl = "Deep Investigation (War Room)" if bundle.thinking_level == "deep" else "Threat Hunt"

    if bundle.include_metadata:
        _add_banner_table(
            body,
            title=bundle.title,
            subtitle=f"Generated {gen_local}  |  {gen_utc}",
            meta_pairs=[
                ("Workspace", bundle.workspace_id),
                ("Investigation Mode", mode_lbl),
                ("Provider & Model", model_lbl),
                ("Turn Duration", dur_lbl),
                ("Linked Incident", bundle.incident_ref or "—"),
                ("Export Scope", f"{len(bundle.turns)} turn(s) ({bundle.scope})"),
                ("SHA-256 Digest", bundle.sha256_digest[:32] + "…"),
                ("Full Integrity Hash", bundle.sha256_digest[32:]),
            ],
        )
    else:
        _add_paragraph(body, bundle.title, style="Heading1")

    multi = len(bundle.turns) > 1
    for t in bundle.turns:
        if multi:
            _add_paragraph(body, f"Turn {t.turn_index}", style="Heading1")

        if bundle.include_prompts and t.prompt_text.strip():
            p_local, p_utc = format_dual_tz(t.prompt_created_at, bundle.timezone_name)
            ts_lbl = f" ({p_local} | {p_utc})" if p_local != "—" else ""
            _add_paragraph(body, f"Analyst Prompt{ts_lbl}", style="Heading2")
            for pl in t.prompt_text.strip().splitlines():
                if pl.strip():
                    _add_rich_paragraph(
                        body,
                        pl.strip(),
                        left_indent_twips=240,
                        shading_fill="EEF2FF",
                        border_left_color="4F46E5",
                    )

        for blk in _parse_markdown_blocks(t.assistant_markdown):
            kind = blk["kind"]
            if kind == "heading":
                lvl = int(blk["level"])
                st_name = "Heading1" if lvl <= 1 else ("Heading2" if lvl == 2 else "Heading3")
                _add_paragraph(body, _strip_inline_md_plain(blk["text"]), style=st_name)
            elif kind == "paragraph":
                _add_rich_paragraph(body, blk["text"])
            elif kind == "quote":
                for ql in blk["text"].splitlines():
                    if ql.strip():
                        _add_rich_paragraph(
                            body,
                            ql.strip(),
                            left_indent_twips=240,
                            shading_fill="F8FAFC",
                            border_left_color="64748B",
                        )
            elif kind == "ul":
                for item in blk["items"]:
                    _add_rich_paragraph(body, item, left_indent_twips=320, prefix="•  ")
            elif kind == "ol":
                for idx_ol, item in enumerate(blk["items"], start=1):
                    _add_rich_paragraph(body, item, left_indent_twips=320, prefix=f"{idx_ol}. ")
            elif kind == "table":
                clean_headers = [_strip_inline_md_plain(h) for h in blk["headers"]]
                clean_rows = [[_strip_inline_md_plain(c) for c in r] for r in blk["rows"]]
                _add_grid_table(body, clean_headers, clean_rows)
            elif kind == "code":
                lang = str(blk.get("lang") or "").lower()
                if lang == "mermaid":
                    rendered = _resolve_mermaid_png(blk["code"], bundle.mermaid_images)
                    if rendered is not None:
                        png_bytes, lw_px, lh_px = rendered
                        img_num = len(media_parts) + 1
                        rel_id = f"rIdImg{img_num}"
                        media_parts.append((rel_id, f"media/diagram_{img_num}.png", png_bytes))
                        _add_docx_png_drawing(body, rel_id, img_num, lw_px, lh_px)
                        continue
                _add_code_box(body, blk["code"], label=lang or "code")

        if bundle.include_tool_trace and t.hypotheses:
            _add_paragraph(body, "Specialist Hypotheses & Verdicts", style="Heading2")
            h_rows = [
                [
                    str(h.get("agent") or "lead"),
                    _strip_inline_md_plain(str(h.get("title") or "")),
                    str(h.get("status") or "").upper(),
                    _strip_inline_md_plain(str(h.get("evidence") or h.get("description") or ""))[:260],
                ]
                for h in t.hypotheses[:30]
            ]
            _add_grid_table(body, ["Specialist", "Hypothesis", "Status", "Evidence Summary"], h_rows)

        if bundle.include_tool_trace and t.tool_steps:
            _add_paragraph(body, "Tool Execution Trace", style="Heading2")
            st_rows = [
                [
                    str(idx),
                    stp.tool_name,
                    stp.status.upper(),
                    _format_duration_human(stp.duration_ms),
                    stp.summary or "—",
                ]
                for idx, stp in enumerate(t.tool_steps[:60], start=1)
            ]
            _add_grid_table(body, ["#", "Tool", "Status", "Duration", "Summary"], st_rows)

        if bundle.include_kql and t.kql_queries:
            _add_paragraph(body, "Executed KQL Queries Appendix", style="Heading1")
            for q_idx, q in enumerate(t.kql_queries[:40], start=1):
                hdr = q.purpose or f"Executed KQL Query {q_idx}"
                _add_paragraph(body, f"{q_idx}. {hdr}", style="Heading2")
                meta_parts = [p for p in (
                    f"Workspace: {q.workspace_id}" if q.workspace_id else "",
                    f"Timespan: {q.timespan}" if q.timespan else "",
                    f"Rows: {q.row_count}" if q.row_count is not None else "",
                    f"Scanned: {q.scanned_mb} MB" if q.scanned_mb is not None else "",
                    f"Duration: {_format_duration_human(q.duration_ms)}" if q.duration_ms is not None else "",
                    f"Status: {q.status.upper()}",
                ) if p]
                if meta_parts:
                    _add_paragraph(body, " · ".join(meta_parts), color="475569", size_half_pt="18")
                _add_code_box(body, q.kql, label="KQL")

    sect_pr = ET.SubElement(body, _w("sectPr"))
    ET.SubElement(sect_pr, _w("pgSz"), {_w("w"): "15840", _w("h"): "12240", _w("orient"): "landscape"})
    ET.SubElement(
        sect_pr,
        _w("pgMar"),
        {_w("top"): "720", _w("right"): "720", _w("bottom"): "720", _w("left"): "720", _w("header"): "360", _w("footer"): "360", _w("gutter"): "0"},
    )

    # Assemble OPC [Content_Types].xml and word/_rels/document.xml.rels (including any PNG diagrams)
    ct_el = ET.Element(f"{{{CT_NS}}}Types")
    ET.SubElement(ct_el, f"{{{CT_NS}}}Default", {"Extension": "rels", "ContentType": "application/vnd.openxmlformats-package.relationships+xml"})
    ET.SubElement(ct_el, f"{{{CT_NS}}}Default", {"Extension": "xml", "ContentType": "application/xml"})
    if media_parts:
        ET.SubElement(ct_el, f"{{{CT_NS}}}Default", {"Extension": "png", "ContentType": "image/png"})
    ET.SubElement(ct_el, f"{{{CT_NS}}}Override", {"PartName": "/word/document.xml", "ContentType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"})
    ET.SubElement(ct_el, f"{{{CT_NS}}}Override", {"PartName": "/word/styles.xml", "ContentType": "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"})

    root_rels = ET.Element(f"{{{REL_PKG_NS}}}Relationships")
    ET.SubElement(
        root_rels,
        f"{{{REL_PKG_NS}}}Relationship",
        {"Id": "rId1", "Type": "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument", "Target": "word/document.xml"},
    )

    doc_rels = ET.Element(f"{{{REL_PKG_NS}}}Relationships")
    ET.SubElement(
        doc_rels,
        f"{{{REL_PKG_NS}}}Relationship",
        {"Id": "rIdStyles", "Type": "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles", "Target": "styles.xml"},
    )
    for rel_id, rel_target, _ in media_parts:
        ET.SubElement(
            doc_rels,
            f"{{{REL_PKG_NS}}}Relationship",
            {"Id": rel_id, "Type": "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image", "Target": rel_target},
        )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ET.tostring(ct_el, encoding="utf-8", xml_declaration=True))
        zf.writestr("_rels/.rels", ET.tostring(root_rels, encoding="utf-8", xml_declaration=True))
        zf.writestr("word/_rels/document.xml.rels", ET.tostring(doc_rels, encoding="utf-8", xml_declaration=True))
        zf.writestr("word/styles.xml", _docx_styles_xml())
        zf.writestr("word/document.xml", ET.tostring(doc, encoding="utf-8", xml_declaration=True))
        for _, rel_target, png_bytes in media_parts:
            zf.writestr(f"word/{rel_target}", png_bytes)
    return buf.getvalue()


# ===========================================================================
# 3. PDF (.pdf) RENDERER
# ===========================================================================
def _inline_md_html(text: str) -> str:
    t = html.escape(str(text or ""))
    t = re.sub(r"`([^`]+)`", r'<font face="Courier" color="#0f172a">\1</font>', t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", t)
    t = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<i>\1</i>", t)
    t = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2" color="#1d4ed8">\1</a>', t)
    return t


def _blocks_to_pdf_html(md: str, mermaid_images: dict[str, dict[str, Any]] | None = None) -> str:
    out: list[str] = []
    for blk in _parse_markdown_blocks(md):
        kind = blk["kind"]
        if kind == "heading":
            lvl = min(int(blk["level"]), 4)
            out.append(f'<h{lvl + 1} class="sec-h{lvl}">{_inline_md_html(blk["text"])}</h{lvl + 1}>')
        elif kind == "paragraph":
            out.append(f'<p class="md">{_inline_md_html(blk["text"])}</p>')
        elif kind == "quote":
            q_html = "<br/>".join(_inline_md_html(x) for x in blk["text"].splitlines() if x.strip())
            out.append(f'<div class="quote">{q_html}</div>')
        elif kind == "ul":
            lis = "".join(f"<li>{_inline_md_html(it)}</li>" for it in blk["items"])
            out.append(f'<ul class="md">{lis}</ul>')
        elif kind == "ol":
            lis = "".join(f"<li>{_inline_md_html(it)}</li>" for it in blk["items"])
            out.append(f'<ol class="md">{lis}</ol>')
        elif kind == "table":
            ths = "".join(f"<th>{_inline_md_html(h)}</th>" for h in blk["headers"])
            trs = []
            for idx_r, r in enumerate(blk["rows"]):
                bg = ' style="background-color:#f8fafc;"' if idx_r % 2 == 1 else ""
                tds = "".join(f"<td>{_inline_md_html(c)}</td>" for c in r)
                trs.append(f"<tr{bg}>{tds}</tr>")
            out.append(
                f'<table class="mdtable" repeat="1"><thead><tr>{ths}</tr></thead>'
                f'<tbody>{"".join(trs)}</tbody></table>'
            )
        elif kind == "code":
            lang = str(blk.get("lang") or "").lower()
            if lang == "mermaid":
                rendered = _resolve_mermaid_png(blk["code"], mermaid_images)
                if rendered is not None:
                    png_bytes, lw_px, lh_px = rendered
                    b64 = base64.b64encode(png_bytes).decode("ascii")
                    # Convert logical CSS px to PDF pt (0.75 pt/px), bounded proportionally inside landscape A4
                    w_pt = max(120.0, lw_px * 0.75)
                    h_pt = max(70.0, lh_px * 0.75)
                    fit = min(1.0, 720.0 / w_pt, 370.0 / h_pt)
                    w_int = max(90, int(round(w_pt * fit)))
                    h_int = max(55, int(round(h_pt * fit)))
                    out.append(
                        f'<div class="diagram"><img src="data:image/png;base64,{b64}" '
                        f'width="{w_int}pt" height="{h_int}pt"/></div>'
                    )
                    continue
            out.append(f'<pre class="code">{html.escape(blk["code"])}</pre>')
        elif kind == "hr":
            out.append('<div class="hr"></div>')
    return "\n".join(out)


def render_chat_export_pdf(bundle: ChatExportBundle) -> bytes:
    """Render ``bundle`` to a formatted PDF document via ``xhtml2pdf``."""
    gen_local, gen_utc = format_dual_tz(bundle.generated_at, bundle.timezone_name)
    primary_turn = bundle.turns[-1] if bundle.turns else None
    model_lbl = (
        " · ".join(x for x in (primary_turn.provider, primary_turn.model) if x)
        if primary_turn
        else "—"
    ) or "—"
    dur_lbl = _format_duration_human(primary_turn.duration_ms if primary_turn else None)
    mode_lbl = "Deep Investigation (War Room)" if bundle.thinking_level == "deep" else "Threat Hunt"

    header_html = ""
    if bundle.include_metadata:
        inc_cell = html.escape(bundle.incident_ref or "—")
        header_html = f"""
        <table class="banner" cellpadding="0" cellspacing="0">
          <tr>
            <td colspan="4" style="background-color:#1e1b4b; color:#ffffff; padding:10px 12px;">
              <div style="font-size:8pt; color:#a5b4fc; font-weight:bold;">SENTINEL AGENTIC WORKBENCH &middot; FORENSIC INVESTIGATION REPORT</div>
              <div style="font-size:15pt; font-weight:bold; margin-top:2px;">{html.escape(bundle.title)}</div>
              <div style="font-size:8.5pt; color:#e2e8f0; margin-top:2px;">Generated {html.escape(gen_local)} &nbsp;|&nbsp; {html.escape(gen_utc)}</div>
            </td>
          </tr>
          <tr>
            <td class="bk">Workspace</td><td class="bv">{html.escape(bundle.workspace_id)}</td>
            <td class="bk">Mode</td><td class="bv">{html.escape(mode_lbl)}</td>
          </tr>
          <tr>
            <td class="bk">Model</td><td class="bv">{html.escape(model_lbl)}</td>
            <td class="bk">Duration</td><td class="bv">{html.escape(dur_lbl)}</td>
          </tr>
          <tr>
            <td class="bk">Linked Incident</td><td class="bv">{inc_cell}</td>
            <td class="bk">SHA-256 Digest</td><td class="bv"><font face="Courier" size="7">{html.escape(bundle.sha256_digest[:32])}…</font></td>
          </tr>
        </table>
        """
    else:
        header_html = f'<div class="plain-title">{html.escape(bundle.title)}</div><div class="rule"></div>'

    turn_sections: list[str] = []
    multi = len(bundle.turns) > 1
    for t in bundle.turns:
        sec_parts: list[str] = []
        if multi:
            sec_parts.append(f'<h2 class="sec-h1">Turn {t.turn_index}</h2>')

        if bundle.include_prompts and t.prompt_text.strip():
            p_local, p_utc = format_dual_tz(t.prompt_created_at, bundle.timezone_name)
            ts_txt = f" &middot; {html.escape(p_local)} | {html.escape(p_utc)}" if p_local != "—" else ""
            prompt_html = "<br/>".join(_inline_md_html(ln) for ln in t.prompt_text.strip().splitlines())
            sec_parts.append(
                f'<table class="prompt-card"><tr><td>'
                f'<div class="prompt-lbl">Analyst Prompt{ts_txt}</div>'
                f'<div class="prompt-body">{prompt_html}</div>'
                f"</td></tr></table>"
            )

        if t.assistant_markdown.strip():
            sec_parts.append(_blocks_to_pdf_html(t.assistant_markdown, bundle.mermaid_images))

        if bundle.include_tool_trace and t.hypotheses:
            h_rows = "".join(
                f"<tr><td><font face='Courier'>{html.escape(str(h.get('agent') or 'lead'))}</font></td>"
                f"<td>{html.escape(_strip_inline_md_plain(str(h.get('title') or '')))}</td>"
                f"<td><b>{html.escape(str(h.get('status') or '').upper())}</b></td>"
                f"<td>{html.escape(_strip_inline_md_plain(str(h.get('evidence') or h.get('description') or ''))[:220])}</td></tr>"
                for h in t.hypotheses[:30]
            )
            sec_parts.append(
                '<h3 class="sec-h2">Specialist Hypotheses &amp; Verdicts</h3>'
                '<table class="mdtable" repeat="1"><thead><tr><th>Specialist</th><th>Hypothesis</th><th>Status</th><th>Evidence</th></tr></thead>'
                f"<tbody>{h_rows}</tbody></table>"
            )

        if bundle.include_tool_trace and t.tool_steps:
            st_rows = "".join(
                f"<tr><td>{idx}</td>"
                f"<td><font face='Courier'>{html.escape(s.tool_name)}</font></td>"
                f"<td>{html.escape(s.status.upper())}</td>"
                f"<td>{html.escape(_format_duration_human(s.duration_ms))}</td>"
                f"<td>{html.escape(s.summary or '—')}</td></tr>"
                for idx, s in enumerate(t.tool_steps[:60], start=1)
            )
            sec_parts.append(
                '<h3 class="sec-h2">Tool Execution Trace</h3>'
                '<table class="mdtable" repeat="1"><thead><tr><th>#</th><th>Tool</th><th>Status</th><th>Duration</th><th>Summary</th></tr></thead>'
                f"<tbody>{st_rows}</tbody></table>"
            )

        if bundle.include_kql and t.kql_queries:
            sec_parts.append('<h2 class="sec-h1">Executed KQL Queries Appendix</h2>')
            for q_idx, q in enumerate(t.kql_queries[:40], start=1):
                hdr = html.escape(q.purpose or f"Executed KQL Query {q_idx}")
                meta_bits = [b for b in (
                    f"Workspace: <b>{html.escape(q.workspace_id)}</b>" if q.workspace_id else "",
                    f"Timespan: <b>{html.escape(q.timespan)}</b>" if q.timespan else "",
                    f"Rows: <b>{q.row_count}</b>" if q.row_count is not None else "",
                    f"Scanned: <b>{q.scanned_mb} MB</b>" if q.scanned_mb is not None else "",
                    f"Duration: <b>{html.escape(_format_duration_human(q.duration_ms))}</b>" if q.duration_ms is not None else "",
                ) if b]
                sec_parts.append(
                    f'<div class="kql-hdr">{q_idx}. {hdr}</div>'
                    + (f'<div class="kql-meta">{" &middot; ".join(meta_bits)}</div>' if meta_bits else "")
                    + f'<pre class="code">{html.escape(q.kql)}</pre>'
                )

        turn_sections.append("\n".join(sec_parts))

    doc_html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>
    @page {{ size: A4 landscape; margin: 1.2cm 1.3cm 1.4cm 1.3cm; }}
    body {{ font-family: Helvetica, Arial, sans-serif; color: #111827; font-size: 9.5pt; line-height: 1.38; }}
    .plain-title {{ font-size: 16pt; font-weight: bold; color: #1e1b4b; }}
    .rule {{ border-bottom: 2px solid #4f46e5; margin: 6px 0 12px 0; }}
    table.banner {{ width: 100%; border-collapse: collapse; margin-bottom: 12px; border: 1px solid #312e81; }}
    table.banner td.bk {{ background-color: #eef2ff; color: #312e81; font-weight: bold; font-size: 8pt; padding: 4px 6px; border: 1px solid #c7d2fe; width: 18%; }}
    table.banner td.bv {{ background-color: #ffffff; color: #0f172a; font-size: 8.5pt; padding: 4px 6px; border: 1px solid #c7d2fe; width: 32%; }}
    table.prompt-card {{ width: 100%; background-color: #eff6ff; border-left: 3px solid #2563eb; border-top: 1px solid #bfdbfe; border-right: 1px solid #bfdbfe; border-bottom: 1px solid #bfdbfe; margin: 8px 0; }}
    table.prompt-card td {{ padding: 6px 9px; }}
    .prompt-lbl {{ font-size: 8pt; font-weight: bold; color: #1d4ed8; text-transform: uppercase; margin-bottom: 2px; }}
    .prompt-body {{ font-size: 9.5pt; color: #1e293b; }}
    .sec-h1 {{ font-size: 13pt; font-weight: bold; color: #1e1b4b; margin: 12px 0 4px 0; border-bottom: 1px solid #e2e8f0; padding-bottom: 2px; }}
    .sec-h2 {{ font-size: 11pt; font-weight: bold; color: #1e293b; margin: 9px 0 3px 0; }}
    .sec-h3, .sec-h4 {{ font-size: 10pt; font-weight: bold; color: #334155; margin: 7px 0 2px 0; }}
    p.md {{ margin: 4px 0; }}
    ul.md, ol.md {{ margin: 4px 0 6px 16px; }}
    li {{ margin: 2px 0; }}
    .quote {{ background-color: #f8fafc; border-left: 3px solid #64748b; padding: 5px 8px; margin: 5px 0; color: #334155; font-size: 9pt; }}
    pre.code {{ background-color: #0f172a; color: #e2e8f0; font-family: Courier; font-size: 8pt; padding: 7px 9px; margin: 5px 0; white-space: pre-wrap; border: 1px solid #1e293b; }}
    .diagram {{ margin: 10px 0; padding: 8px; text-align: center; border: 1px solid #e2e8f0; background-color: #ffffff; page-break-inside: avoid; }}
    table.mdtable {{ width: 100%; border-collapse: collapse; margin: 6px 0 8px 0; font-size: 8.2pt; }}
    table.mdtable th {{ background-color: #1e293b; color: #f8fafc; text-align: left; font-weight: bold; border: 1px solid #334155; padding: 4px 6px; }}
    table.mdtable td {{ border: 1px solid #cbd5e1; padding: 4px 6px; vertical-align: top; }}
    .kql-hdr {{ font-size: 9.5pt; font-weight: bold; color: #312e81; margin-top: 7px; }}
    .kql-meta {{ font-size: 7.8pt; color: #475569; margin-bottom: 2px; }}
    .hr {{ border-bottom: 1px solid #cbd5e1; margin: 8px 0; }}
    .footer {{ color: #64748b; font-size: 7.5pt; margin-top: 12px; border-top: 1px solid #e2e8f0; padding-top: 4px; }}
    </style></head><body>
    {header_html}
    {''.join(turn_sections) if turn_sections else '<p class="md">(No report content available)</p>'}
    <div class="footer">Sentinel Agentic Workbench &middot; SHA-256: <font face="Courier">{html.escape(bundle.sha256_digest)}</font></div>
    </body></html>"""

    from xhtml2pdf import pisa

    buf = io.BytesIO()
    res = pisa.CreatePDF(src=doc_html, dest=buf, encoding="utf-8")
    if res.err:
        raise RuntimeError(f"Chat PDF export failed with {res.err} error(s).")
    return buf.getvalue()
