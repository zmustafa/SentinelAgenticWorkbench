"""Pure-Python inline SVG diagram generators for Executive HTML & Forensic Case exports.

Provides zero-dependency, XSS-hardened SVG renderers:
  1. ``render_killchain_svg`` — wide-format multi-row MITRE ATT&CK kill-chain swimlane.
  2. ``render_mermaid_to_inline_svg`` — parses ``flowchart``/``graph`` and ``sequenceDiagram``
     blocks into crisp inline ``<svg>`` diagrams.
  3. ``replace_mermaid_fences_with_svg`` — replaces fenced Mermaid blocks in Markdown/HTML
     with rendered inline ``<svg>`` figures so raw ```` ```mermaid ```` fences never leak.
"""
from __future__ import annotations

from collections import deque
import math
import re
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

_ESCAPE_ENTITIES: dict[str, str] = {'"': "&quot;", "'": "&#x27;"}


def _esc(value: Any) -> str:
    """Escape text/attribute values via ``xml.sax.saxutils.escape`` to prevent SVG/HTML XSS."""
    raw = "" if value is None else str(value)
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", raw)
    return _xml_escape(cleaned, _ESCAPE_ENTITIES)


def _palette(theme: str) -> dict[str, str]:
    if (theme or "dark").strip().lower() == "light":
        return {
            "canvas_bg": "#f8fafc",
            "canvas_border": "#cbd5e1",
            "card_bg": "#ffffff",
            "card_border": "#cbd5e1",
            "text_primary": "#0f172a",
            "text_secondary": "#475569",
            "text_muted": "#64748b",
            "pill_bg": "#eef2ff",
            "pill_border": "#6366f1",
            "pill_text": "#3730a3",
            "entity_bg": "#f1f5f9",
            "entity_border": "#cbd5e1",
            "entity_text": "#334155",
            "edge": "#4f46e5",
            "edge_label_bg": "#ffffff",
            "actor_bg": "#eef2ff",
            "actor_border": "#6366f1",
            "lifeline": "#94a3b8",
        }
    return {
        "canvas_bg": "#0b1120",
        "canvas_border": "#1e293b",
        "card_bg": "#111827",
        "card_border": "#334155",
        "text_primary": "#f8fafc",
        "text_secondary": "#cbd5e1",
        "text_muted": "#94a3b8",
        "pill_bg": "#1e1b4b",
        "pill_border": "#6366f1",
        "pill_text": "#a5b4fc",
        "entity_bg": "#0f172a",
        "entity_border": "#334155",
        "entity_text": "#38bdf8",
        "edge": "#38bdf8",
        "edge_label_bg": "#0f172a",
        "actor_bg": "#1e293b",
        "actor_border": "#38bdf8",
        "lifeline": "#475569",
    }


_TACTIC_COLORS: dict[str, str] = {
    "reconnaissance": "#0ea5e9",
    "resource development": "#0284c7",
    "initial access": "#f59e0b",
    "execution": "#8b5cf6",
    "persistence": "#a855f7",
    "privilege escalation": "#ec4899",
    "defense evasion": "#14b8a6",
    "credential access": "#ef4444",
    "discovery": "#06b6d4",
    "lateral movement": "#f97316",
    "collection": "#eab308",
    "command and control": "#dc2626",
    "commandandcontrol": "#dc2626",
    "exfiltration": "#b91c1c",
    "impact": "#991b1b",
}


def _tactic_color(tactic: str) -> str:
    key = re.sub(r"([a-z])([A-Z])", r"\1 \2", (tactic or "").strip()).lower()
    for name, color in _TACTIC_COLORS.items():
        if name in key:
            return color
    return "#6366f1"


def _wrap_text(text: str, max_chars: int = 34, max_lines: int = 3) -> list[str]:
    cleaned = re.sub(r"<br\s*/?>", "\n", (text or "").strip(), flags=re.IGNORECASE)
    cleaned = re.sub(r"`+", "", cleaned)
    lines: list[str] = []
    for para in cleaned.split("\n"):
        words = para.split()
        if not words:
            continue
        cur = words[0]
        for word in words[1:]:
            if len(cur) + 1 + len(word) <= max_chars:
                cur = f"{cur} {word}"
            else:
                lines.append(cur)
                cur = word[: max_chars + 4]
        lines.append(cur)
    if not lines:
        return ["—"]
    if len(lines) > max_lines:
        kept = lines[:max_lines]
        kept[-1] = (kept[-1][: max(4, max_chars - 1)].rstrip() + "…")
        return kept
    return lines


def _short_ts(step: dict[str, Any]) -> str:
    local_lbl = str(step.get("timestamp_local") or "").strip()
    utc_lbl = str(step.get("timestamp_utc") or step.get("timestamp") or "").strip()
    if local_lbl and utc_lbl:
        return f"{local_lbl} · {utc_lbl}"
    if utc_lbl:
        m = re.search(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)", utc_lbl)
        if m:
            return f"{m.group(1)} {m.group(2)} UTC"
        return utc_lbl[:28]
    return "Chronological Step"


# --------------------------------------------------------------------------- 1. Kill-Chain Swimlane SVG
def render_killchain_svg(steps: list[dict[str, Any]], theme: str = "dark") -> str:
    """Render a wide-format horizontal/multi-row MITRE ATT&CK kill-chain swimlane SVG."""
    pal = _palette(theme)
    if not steps:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 110" width="100%" '
            'role="img" aria-label="MITRE ATT&amp;CK Kill-Chain">'
            f'<rect x="1" y="1" width="958" height="108" rx="12" fill="{pal["canvas_bg"]}" '
            f'stroke="{pal["canvas_border"]}" stroke-width="1.5"/>'
            f'<text x="480" y="60" text-anchor="middle" font-family="Inter, Segoe UI, Arial, sans-serif" '
            f'font-size="14" fill="{pal["text_muted"]}">'
            "No chronological MITRE ATT&amp;CK kill-chain steps recorded."
            "</text></svg>"
        )

    cols = min(4, max(1, len(steps)))
    rows = math.ceil(len(steps) / cols)
    pad_x = 28
    pad_y = 26
    card_w = 340
    card_h = 186
    gap_x = 48
    gap_y = 54

    total_w = pad_x * 2 + cols * card_w + max(0, cols - 1) * gap_x
    total_h = pad_y * 2 + rows * card_h + max(0, rows - 1) * gap_y + 28
    marker_id = "kc-arrow-" + ("light" if (theme or "").lower() == "light" else "dark")

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_w} {total_h}" '
        'width="100%" role="img" aria-label="MITRE ATT&amp;CK Kill-Chain Swimlane">',
        "<defs>",
        f'<marker id="{marker_id}" viewBox="0 0 10 10" refX="8" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">',
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{pal["edge"]}"/>',
        "</marker>",
        "</defs>",
        f'<rect x="1" y="1" width="{total_w - 2}" height="{total_h - 2}" rx="14" '
        f'fill="{pal["canvas_bg"]}" stroke="{pal["canvas_border"]}" stroke-width="1.5"/>',
        f'<text x="{pad_x}" y="22" font-family="Inter, Segoe UI, Arial, sans-serif" '
        f'font-size="12" font-weight="700" letter-spacing="0.8" fill="{pal["text_muted"]}">'
        f"MITRE ATT&amp;CK CHRONOLOGICAL KILL-CHAIN ({len(steps)} STAGE{'S' if len(steps) != 1 else ''})"
        "</text>",
    ]

    coords: list[tuple[int, int, int, int]] = []
    top_offset = pad_y + 18
    for idx in range(len(steps)):
        r = idx // cols
        c = idx % cols
        cx = pad_x + c * (card_w + gap_x)
        cy = top_offset + r * (card_h + gap_y)
        coords.append((cx, cy, r, c))

    # Draw directional arrows between consecutive stages
    for idx in range(len(steps) - 1):
        x1, y1, r1, _c1 = coords[idx]
        x2, y2, r2, _c2 = coords[idx + 1]
        if r1 == r2:
            sx = x1 + card_w + 4
            sy = y1 + card_h // 2
            ex = x2 - 6
            ey = y2 + card_h // 2
            parts.append(
                f'<line x1="{sx}" y1="{sy}" x2="{ex}" y2="{ey}" '
                f'stroke="{pal["edge"]}" stroke-width="2.2" marker-end="url(#{marker_id})"/>'
            )
        else:
            sx = x1 + card_w // 2
            sy = y1 + card_h + 4
            mid_y = y1 + card_h + gap_y // 2
            ex = x2 + card_w // 2
            ey = y2 - 6
            parts.append(
                f'<path d="M {sx} {sy} L {sx} {mid_y} L {ex} {mid_y} L {ex} {ey}" '
                f'fill="none" stroke="{pal["edge"]}" stroke-width="2" stroke-dasharray="6 4" '
                f'marker-end="url(#{marker_id})"/>'
            )

    # Draw stage cards
    for idx, step in enumerate(steps):
        cx, cy, _r, _c = coords[idx]
        tactic = str(step.get("mitre_tactic") or step.get("tactic") or "Execution").strip()
        tech_id = str(step.get("mitre_technique_id") or step.get("technique_id") or "T1059").strip()
        tech_name = str(step.get("mitre_technique_name") or step.get("technique_name") or "").strip()
        summary = str(step.get("summary") or step.get("description") or "").strip()
        entities_raw = step.get("entities_involved") or step.get("entities") or []
        entities = [str(e).strip() for e in entities_raw if str(e).strip()][:3]
        src_tbl = str(step.get("source_table") or "").strip()
        if src_tbl and len(entities) < 3:
            entities.append(src_tbl)

        accent = _tactic_color(tactic)
        ts_badge = _short_ts(step)
        pill_txt = f"{tech_id} · {tech_name[:22]}" if tech_name else tech_id

        parts.extend([
            f'<g transform="translate({cx},{cy})">',
            f'<rect x="0" y="0" width="{card_w}" height="{card_h}" rx="10" '
            f'fill="{pal["card_bg"]}" stroke="{pal["card_border"]}" stroke-width="1.4"/>',
            f'<rect x="0" y="0" width="{card_w}" height="6" rx="3" fill="{accent}"/>',
            # Timestamp badge & stage number
            f'<rect x="12" y="14" width="{card_w - 24}" height="22" rx="5" fill="{pal["entity_bg"]}"/>',
            f'<text x="20" y="29" font-family="Consolas, monospace" font-size="10.5" '
            f'font-weight="600" fill="{pal["text_muted"]}">'
            f"#{idx + 1} · {_esc(ts_badge[:42])}</text>",
            # Tactic header
            f'<text x="14" y="55" font-family="Inter, Segoe UI, Arial, sans-serif" '
            f'font-size="13" font-weight="700" fill="{accent}">{_esc(tactic.upper())}</text>',
            # Technique pill
            f'<rect x="14" y="63" width="{min(card_w - 28, max(88, len(pill_txt) * 7 + 18))}" '
            f'height="22" rx="11" fill="{pal["pill_bg"]}" stroke="{pal["pill_border"]}" stroke-width="1"/>',
            f'<text x="24" y="78" font-family="Consolas, monospace" font-size="11" '
            f'font-weight="700" fill="{pal["pill_text"]}">{_esc(pill_txt)}</text>',
        ])

        # Wrapped activity summary
        summary_lines = _wrap_text(summary, max_chars=44, max_lines=3)
        for l_idx, ln in enumerate(summary_lines):
            parts.append(
                f'<text x="14" y="{104 + l_idx * 16}" '
                f'font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.5" '
                f'fill="{pal["text_primary"]}">{_esc(ln)}</text>'
            )

        # Entity callouts along bottom
        ent_x = 14
        for ent in entities:
            short_ent = ent if len(ent) <= 22 else (ent[:19] + "…")
            chip_w = min(card_w - ent_x - 10, max(56, len(short_ent) * 6 + 16))
            if chip_w < 48:
                break
            parts.extend([
                f'<rect x="{ent_x}" y="{card_h - 30}" width="{chip_w}" height="20" rx="4" '
                f'fill="{pal["entity_bg"]}" stroke="{pal["entity_border"]}" stroke-width="1"/>',
                f'<text x="{ent_x + 8}" y="{card_h - 16}" font-family="Consolas, monospace" '
                f'font-size="10" fill="{pal["entity_text"]}">{_esc(short_ent)}</text>',
            ])
            ent_x += chip_w + 6

        parts.append("</g>")

    parts.append("</svg>")
    return "\n".join(parts)


# --------------------------------------------------------------------------- 2. Mermaid -> Inline SVG
_SHAPES: list[tuple[str, str, str]] = [
    ("([", "])", "stadium"),
    ("[[", "]]", "subroutine"),
    ("[(", ")]", "cylinder"),
    ("((", "))", "circle"),
    ("{{", "}}", "hexagon"),
    ("[", "]", "rect"),
    ("(", ")", "round"),
    ("{", "}", "diamond"),
    (">", "]", "flag"),
]

_FLOW_ARROW_SPLIT_RE = re.compile(
    r"\s*(?P<arrow><--?>|-\.->|-\.-|={2,3}>|-{2,3}>|-{2,3}|--x|--o)\s*(?:\|(?P<lbl>[^|]*)\|\s*)?"
)
_FLOW_MIDLABEL_RE = re.compile(
    r"^(?P<src>.+?)\s+(?:-{2,3}|={2,3}|-\.)\s*(?P<lbl>[^->|]+?)\s*(?:-{1,3}>|={1,3}>|\.->)\s+(?P<dst>.+)$"
)
_SEQ_PARTICIPANT_RE = re.compile(
    r"^(?:participant|actor)\s+(?P<id>[^\s]+?)(?:\s+as\s+(?P<label>.+))?$",
    re.IGNORECASE,
)
_SEQ_MSG_RE = re.compile(
    r"^(?P<src>[^:\-]+?)\s*(?P<arrow><<-->>|<<->>|-->>|->>|-->|->|--x|-x|--\)|-\))\s*(?P<dst>[^:]+?)\s*:\s*(?P<msg>.*)$"
)
_SEQ_NOTE_RE = re.compile(
    r"^note\s+(?:over|left of|right of)\s+(?P<who>[^:]+)\s*:\s*(?P<msg>.*)$",
    re.IGNORECASE,
)


def _parse_node_token(token: str) -> tuple[str, str, str]:
    tok = token.strip().strip(";")
    # Strip trailing Mermaid :::className suffix
    tok = re.sub(r":::[A-Za-z0-9_-]+$", "", tok).strip()
    for opener, closer, shape in _SHAPES:
        pos = tok.find(opener)
        if pos > 0 and tok.endswith(closer):
            nid = tok[:pos].strip().strip('"').strip("'")
            lbl = tok[pos + len(opener) : len(tok) - len(closer)].strip()
            lbl = lbl.strip('"').strip("'").strip()
            return nid, (lbl or nid), shape
    clean = tok.strip('"').strip("'")
    return clean, clean, "rect"


def _render_sequence_svg(lines: list[str], pal: dict[str, str], marker_prefix: str) -> str:
    actors: list[str] = []
    actor_labels: dict[str, str] = {}
    messages: list[tuple[str, str, str, bool]] = []

    def _ensure_actor(raw_id: str, explicit_lbl: str = "") -> str:
        aid = raw_id.strip().strip('"').strip("'")
        if aid.endswith("+") or aid.endswith("-"):
            aid = aid[:-1].strip()
        if not aid:
            return ""
        if aid not in actor_labels:
            actors.append(aid)
            actor_labels[aid] = (explicit_lbl or aid).strip().strip('"').strip("'")
        elif explicit_lbl:
            actor_labels[aid] = explicit_lbl.strip().strip('"').strip("'")
        return aid

    for raw in lines[1:]:
        ln = raw.strip().rstrip(";")
        if not ln or ln.startswith("%%"):
            continue
        if re.match(r"^(autonumber|activate|deactivate|loop|alt|else|opt|par|and|rect|end|title)\b", ln, re.IGNORECASE):
            continue
        pm = _SEQ_PARTICIPANT_RE.match(ln)
        if pm:
            _ensure_actor(pm.group("id"), pm.group("label") or "")
            continue
        nm = _SEQ_NOTE_RE.match(ln)
        if nm:
            who_parts = [w.strip() for w in nm.group("who").split(",") if w.strip()]
            if who_parts:
                s = _ensure_actor(who_parts[0])
                d = _ensure_actor(who_parts[-1])
                if s and d:
                    messages.append((s, d, f"[Note] {nm.group('msg').strip()}", True))
            continue
        mm = _SEQ_MSG_RE.match(ln)
        if mm:
            s = _ensure_actor(mm.group("src"))
            d = _ensure_actor(mm.group("dst"))
            dashed = mm.group("arrow").startswith("--")
            if s and d:
                messages.append((s, d, mm.group("msg").strip(), dashed))

    if not actors:
        actors = ["Source", "Target"]
        actor_labels = {"Source": "Source", "Target": "Target"}

    col_gap = 230
    pad_x = 40
    actor_w = 170
    actor_h = 46
    top_y = 24
    msg_start_y = top_y + actor_h + 36
    row_h = 52
    bottom_y = msg_start_y + max(1, len(messages)) * row_h + 16

    total_w = max(520, pad_x * 2 + (len(actors) - 1) * col_gap + actor_w)
    total_h = bottom_y + actor_h + 24

    centers = {aid: pad_x + idx * col_gap + actor_w // 2 for idx, aid in enumerate(actors)}
    m_solid = f"{marker_prefix}-seq-solid"

    out: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_w} {total_h}" '
        'width="100%" role="img" aria-label="Sequence Diagram">',
        "<defs>",
        f'<marker id="{m_solid}" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">',
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{pal["edge"]}"/>',
        "</marker>",
        "</defs>",
        f'<rect x="1" y="1" width="{total_w - 2}" height="{total_h - 2}" rx="12" '
        f'fill="{pal["canvas_bg"]}" stroke="{pal["canvas_border"]}" stroke-width="1.5"/>',
    ]

    # Lifelines + top/bottom actor boxes
    for aid in actors:
        cx = centers[aid]
        lbl_lines = _wrap_text(actor_labels[aid], max_chars=22, max_lines=2)
        out.append(
            f'<line x1="{cx}" y1="{top_y + actor_h}" x2="{cx}" y2="{bottom_y}" '
            f'stroke="{pal["lifeline"]}" stroke-width="1.5" stroke-dasharray="5 5"/>'
        )
        for box_y in (top_y, bottom_y):
            out.append(
                f'<rect x="{cx - actor_w // 2}" y="{box_y}" width="{actor_w}" height="{actor_h}" '
                f'rx="8" fill="{pal["actor_bg"]}" stroke="{pal["actor_border"]}" stroke-width="1.5"/>'
            )
            if len(lbl_lines) == 1:
                out.append(
                    f'<text x="{cx}" y="{box_y + 28}" text-anchor="middle" '
                    f'font-family="Inter, Segoe UI, Arial, sans-serif" font-size="12" '
                    f'font-weight="700" fill="{pal["text_primary"]}">{_esc(lbl_lines[0])}</text>'
                )
            else:
                out.append(
                    f'<text x="{cx}" y="{box_y + 19}" text-anchor="middle" '
                    f'font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11" '
                    f'font-weight="700" fill="{pal["text_primary"]}">{_esc(lbl_lines[0])}</text>'
                )
                out.append(
                    f'<text x="{cx}" y="{box_y + 35}" text-anchor="middle" '
                    f'font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.5" '
                    f'fill="{pal["text_secondary"]}">{_esc(lbl_lines[1])}</text>'
                )

    # Messages
    for idx, (src, dst, msg, dashed) in enumerate(messages):
        y = msg_start_y + idx * row_h
        x1 = centers[src]
        x2 = centers[dst]
        dash_attr = ' stroke-dasharray="6 4"' if dashed else ""
        msg_short = msg if len(msg) <= 56 else (msg[:53] + "…")
        if x1 == x2:
            out.extend([
                f'<path d="M {x1} {y - 6} L {x1 + 42} {y - 6} L {x1 + 42} {y + 14} L {x1 + 4} {y + 14}" '
                f'fill="none" stroke="{pal["edge"]}" stroke-width="1.8"{dash_attr} '
                f'marker-end="url(#{m_solid})"/>',
                f'<text x="{x1 + 48}" y="{y + 7}" font-family="Inter, Segoe UI, Arial, sans-serif" '
                f'font-size="11" fill="{pal["text_primary"]}">{_esc(msg_short)}</text>',
            ])
        else:
            end_x = x2 - 6 if x2 > x1 else x2 + 6
            mid_x = (x1 + x2) // 2
            pill_w = min(abs(x2 - x1) + 90, max(64, len(msg_short) * 6 + 18))
            out.extend([
                f'<line x1="{x1}" y1="{y}" x2="{end_x}" y2="{y}" '
                f'stroke="{pal["edge"]}" stroke-width="1.9"{dash_attr} '
                f'marker-end="url(#{m_solid})"/>',
                f'<rect x="{mid_x - pill_w // 2}" y="{y - 22}" width="{pill_w}" height="18" rx="4" '
                f'fill="{pal["edge_label_bg"]}" opacity="0.92"/>',
                f'<text x="{mid_x}" y="{y - 9}" text-anchor="middle" '
                f'font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11" '
                f'fill="{pal["text_primary"]}">{_esc(msg_short)}</text>',
            ])

    out.append("</svg>")
    return "\n".join(out)


def _render_flowchart_svg(
    lines: list[str],
    direction: str,
    pal: dict[str, str],
    marker_prefix: str,
) -> str:
    horizontal = direction in ("LR", "RL")
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[tuple[str, str, str, bool]] = []
    order = 0

    def _ensure_node(token: str) -> str:
        nonlocal order
        nid, lbl, shape = _parse_node_token(token)
        if not nid:
            return ""
        existing = nodes.get(nid)
        if existing is None:
            nodes[nid] = {"id": nid, "label": lbl, "shape": shape, "order": order}
            order += 1
        elif lbl and lbl != nid and existing["label"] == nid:
            existing["label"] = lbl
            existing["shape"] = shape
        return nid

    for raw in lines[1:]:
        stmt_line = raw.strip().rstrip(";")
        if not stmt_line or stmt_line.startswith("%%"):
            continue
        if re.match(
            r"^(subgraph|end|classDef|class|style|linkStyle|click|direction)\b",
            stmt_line,
            re.IGNORECASE,
        ):
            continue

        mid_m = _FLOW_MIDLABEL_RE.match(stmt_line)
        if mid_m and _FLOW_ARROW_SPLIT_RE.search(mid_m.group("dst")) is None:
            s = _ensure_node(mid_m.group("src"))
            d = _ensure_node(mid_m.group("dst"))
            if s and d:
                edges.append((s, d, mid_m.group("lbl").strip(), False))
            continue

        # Support chained arrows: A[One] --> B(Two) -->|lbl| C{Three}
        pos = 0
        segments: list[str] = []
        edge_meta: list[tuple[str, bool]] = []
        for m in _FLOW_ARROW_SPLIT_RE.finditer(stmt_line):
            segments.append(stmt_line[pos : m.start()])
            arrow_tok = m.group("arrow")
            edge_lbl = (m.group("lbl") or "").strip()
            edge_meta.append((edge_lbl, "." in arrow_tok))
            pos = m.end()
        segments.append(stmt_line[pos:])

        if len(segments) >= 2 and edge_meta:
            resolved_ids = [_ensure_node(seg) for seg in segments]
            for idx_e, (elbl, is_dashed) in enumerate(edge_meta):
                s_id = resolved_ids[idx_e]
                d_id = resolved_ids[idx_e + 1]
                if s_id and d_id:
                    edges.append((s_id, d_id, elbl, is_dashed))
        else:
            _ensure_node(stmt_line)

    if not nodes:
        nodes["empty"] = {"id": "empty", "label": "Diagram", "shape": "rect", "order": 0}

    # Layer assignment via cycle-safe topological traversal
    adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    indeg: dict[str, int] = {nid: 0 for nid in nodes}
    for s, d, _lbl, _dash in edges:
        if s != d and d not in adj[s]:
            adj[s].append(d)
            indeg[d] += 1

    layer_of: dict[str, int] = {nid: 0 for nid in nodes}
    q = deque(sorted([n for n, deg in indeg.items() if deg == 0], key=lambda k: nodes[k]["order"]))
    visited: set[str] = set()
    rem = dict(indeg)
    while q:
        u = q.popleft()
        if u in visited:
            continue
        visited.add(u)
        for v in adj[u]:
            if layer_of[v] < layer_of[u] + 1:
                layer_of[v] = layer_of[u] + 1
            rem[v] -= 1
            if rem[v] <= 0 and v not in visited:
                q.append(v)

    for nid in sorted(nodes, key=lambda k: nodes[k]["order"]):
        if nid not in visited:
            preds = [layer_of[s] for s, d, _l, _da in edges if d == nid and s in visited]
            layer_of[nid] = (max(preds) + 1) if preds else 0

    if direction in ("RL", "BT") and layer_of:
        max_l = max(layer_of.values())
        layer_of = {nid: max_l - lv for nid, lv in layer_of.items()}

    # Size each node from wrapped text
    for nid, n in nodes.items():
        wlines = _wrap_text(str(n["label"]), max_chars=26, max_lines=3)
        n["lines"] = wlines
        max_ch = max(len(x) for x in wlines)
        w = max(136, min(260, max_ch * 7 + 34))
        h = max(52, len(wlines) * 17 + 24)
        if n["shape"] == "diamond":
            w = int(w * 1.22)
            h = int(h * 1.28)
        n["w"] = w
        n["h"] = h
        n["layer"] = layer_of[nid]

    layers: dict[int, list[dict[str, Any]]] = {}
    for n in sorted(nodes.values(), key=lambda x: x["order"]):
        layers.setdefault(int(n["layer"]), []).append(n)

    pad = 32
    layer_gap = 86
    sib_gap = 30
    layer_spans: dict[int, int] = {}
    for lv in sorted(layers):
        cur = pad
        for n in layers[lv]:
            if horizontal:
                n["y"] = cur
                cur += n["h"] + sib_gap
            else:
                n["x"] = cur
                cur += n["w"] + sib_gap
        layer_spans[lv] = cur - sib_gap + pad

    main_pos = pad
    for lv in sorted(layers):
        row = layers[lv]
        depth = max((n["w"] if horizontal else n["h"]) for n in row)
        for n in row:
            if horizontal:
                n["x"] = main_pos + (depth - n["w"]) // 2
            else:
                n["y"] = main_pos + (depth - n["h"]) // 2
        main_pos += depth + layer_gap

    main_extent = max(260, main_pos - layer_gap + pad)
    cross_extent = max(160, max(layer_spans.values()) if layer_spans else 180)
    for lv, row in layers.items():
        shift = max(0, (cross_extent - layer_spans[lv]) // 2)
        for n in row:
            if horizontal:
                n["y"] += shift
            else:
                n["x"] += shift

    total_w = main_extent if horizontal else cross_extent
    total_h = cross_extent if horizontal else main_extent
    marker_id = f"{marker_prefix}-flow-arrow"

    def _center(nd: dict[str, Any]) -> tuple[float, float]:
        return nd["x"] + nd["w"] / 2.0, nd["y"] + nd["h"] / 2.0

    def _border_pt(nd: dict[str, Any], toward: tuple[float, float]) -> tuple[float, float]:
        cx, cy = _center(nd)
        dx = toward[0] - cx
        dy = toward[1] - cy
        if dx == 0 and dy == 0:
            return cx, cy
        hw = nd["w"] / 2.0 + 3.0
        hh = nd["h"] / 2.0 + 3.0
        scale = 1e9
        if dx != 0:
            scale = min(scale, hw / abs(dx))
        if dy != 0:
            scale = min(scale, hh / abs(dy))
        return cx + dx * scale, cy + dy * scale

    out: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {int(total_w)} {int(total_h)}" '
        'width="100%" role="img" aria-label="Attack Topology Flowchart">',
        "<defs>",
        f'<marker id="{marker_id}" viewBox="0 0 10 10" refX="8" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">',
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{pal["edge"]}"/>',
        "</marker>",
        "</defs>",
        f'<rect x="1" y="1" width="{int(total_w) - 2}" height="{int(total_h) - 2}" rx="12" '
        f'fill="{pal["canvas_bg"]}" stroke="{pal["canvas_border"]}" stroke-width="1.5"/>',
    ]

    # Edges under nodes
    for s_id, d_id, elbl, is_dashed in edges:
        ns = nodes[s_id]
        nd = nodes[d_id]
        dash_attr = ' stroke-dasharray="6 4"' if is_dashed else ""
        if s_id == d_id:
            cx, cy = _center(ns)
            top = ns["y"]
            out.append(
                f'<path d="M {cx - 16:.1f} {top:.1f} C {cx - 28:.1f} {top - 28:.1f}, '
                f'{cx + 28:.1f} {top - 28:.1f}, {cx + 16:.1f} {top:.1f}" '
                f'fill="none" stroke="{pal["edge"]}" stroke-width="1.8"{dash_attr} '
                f'marker-end="url(#{marker_id})"/>'
            )
            continue
        p1 = _border_pt(ns, _center(nd))
        p2 = _border_pt(nd, _center(ns))
        out.append(
            f'<line x1="{p1[0]:.1f}" y1="{p1[1]:.1f}" x2="{p2[0]:.1f}" y2="{p2[1]:.1f}" '
            f'stroke="{pal["edge"]}" stroke-width="1.9"{dash_attr} marker-end="url(#{marker_id})"/>'
        )
        if elbl:
            short_l = elbl if len(elbl) <= 28 else (elbl[:25] + "…")
            mx = (p1[0] + p2[0]) / 2.0
            my = (p1[1] + p2[1]) / 2.0
            pw = max(44, len(short_l) * 6 + 14)
            out.extend([
                f'<rect x="{mx - pw / 2:.1f}" y="{my - 10:.1f}" width="{pw}" height="19" rx="5" '
                f'fill="{pal["edge_label_bg"]}" stroke="{pal["card_border"]}" stroke-width="0.9"/>',
                f'<text x="{mx:.1f}" y="{my + 3:.1f}" text-anchor="middle" '
                f'font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.5" '
                f'fill="{pal["text_secondary"]}">{_esc(short_l)}</text>',
            ])

    # Nodes
    for n in nodes.values():
        x, y, w, h = n["x"], n["y"], n["w"], n["h"]
        cx, cy = _center(n)
        shape = n["shape"]
        if shape == "diamond":
            pts = f"{cx:.1f},{y:.1f} {x + w:.1f},{cy:.1f} {cx:.1f},{y + h:.1f} {x:.1f},{cy:.1f}"
            out.append(
                f'<polygon points="{pts}" fill="{pal["pill_bg"]}" '
                f'stroke="{pal["pill_border"]}" stroke-width="1.6"/>'
            )
        elif shape == "circle":
            rx = w / 2.0
            ry = h / 2.0
            out.append(
                f'<ellipse cx="{cx:.1f}" cy="{cy:.1f}" rx="{rx:.1f}" ry="{ry:.1f}" '
                f'fill="{pal["card_bg"]}" stroke="{pal["pill_border"]}" stroke-width="1.6"/>'
            )
        elif shape in ("stadium", "round"):
            rad = h // 2 if shape == "stadium" else 12
            out.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rad}" '
                f'fill="{pal["card_bg"]}" stroke="{pal["pill_border"]}" stroke-width="1.6"/>'
            )
        else:
            out.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" '
                f'fill="{pal["card_bg"]}" stroke="{pal["card_border"]}" stroke-width="1.6"/>'
            )

        wlines = n["lines"]
        start_ty = cy - ((len(wlines) - 1) * 16) / 2.0 + 4.0
        for idx_l, ltxt in enumerate(wlines):
            out.append(
                f'<text x="{cx:.1f}" y="{start_ty + idx_l * 16:.1f}" text-anchor="middle" '
                f'font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.5" '
                f'font-weight="600" fill="{pal["text_primary"]}">{_esc(ltxt)}</text>'
            )

    out.append("</svg>")
    return "\n".join(out)


def render_mermaid_to_inline_svg(mermaid_code: str, theme: str = "dark") -> str:
    """Parse ``flowchart``/``graph`` or ``sequenceDiagram`` Mermaid source into inline ``<svg>``."""
    pal = _palette(theme)
    raw_lines = (mermaid_code or "").replace("\r\n", "\n").split("\n")
    non_empty = [ln.strip() for ln in raw_lines if ln.strip() and not ln.strip().startswith("%%")]
    marker_prefix = f"mmd-{abs(hash(mermaid_code or '')) % 999983}"

    if not non_empty:
        return _render_flowchart_svg(["flowchart LR", "Empty[Empty Diagram]"], "LR", pal, marker_prefix)

    header = non_empty[0]
    if re.match(r"^sequenceDiagram\b", header, re.IGNORECASE):
        return _render_sequence_svg(non_empty, pal, marker_prefix)

    m_flow = re.match(r"^(?:flowchart|graph)(?:\s+(LR|RL|TD|TB|BT))?\b", header, re.IGNORECASE)
    if m_flow:
        raw_dir = (m_flow.group(1) or "LR").upper()
        direction = "TB" if raw_dir == "TD" else raw_dir
        return _render_flowchart_svg(non_empty, direction, pal, marker_prefix)

    # Fallback: synthesize a clean linear/card SVG diagram so raw Mermaid fences NEVER remain
    synth = ["flowchart LR"]
    for idx, ln in enumerate(non_empty[:10]):
        safe_lbl = ln.replace('"', "'")[:48]
        synth.append(f'N{idx}["{safe_lbl}"]')
        if idx > 0:
            synth.append(f"N{idx - 1} --> N{idx}")
    return _render_flowchart_svg(synth, "LR", pal, marker_prefix)


# --------------------------------------------------------------------------- 3. Fence Replacement
_MERMAID_FENCE_RE = re.compile(
    r"(?:```|~~~)\s*mermaid\b[^\n]*\n(?P<body>.*?)(?:```|~~~)",
    re.IGNORECASE | re.DOTALL,
)
_MERMAID_HTML_PRE_RE = re.compile(
    r"<pre[^>]*>\s*<code[^>]*class=[\"'][^\"']*mermaid[^\"']*[\"'][^>]*>(?P<body>.*?)</code>\s*</pre>",
    re.IGNORECASE | re.DOTALL,
)


def replace_mermaid_fences_with_svg(markdown_or_html: str, theme: str = "dark") -> str:
    """Replace every fenced Mermaid block with its rendered inline ``<svg>`` figure."""
    if not markdown_or_html:
        return ""

    def _sub_fence(match: re.Match[str]) -> str:
        svg = render_mermaid_to_inline_svg(match.group("body"), theme=theme)
        return f'<figure class="saw-mermaid-figure">{svg}</figure>'

    def _sub_pre(match: re.Match[str]) -> str:
        import html as _py_html

        unescaped = _py_html.unescape(match.group("body"))
        svg = render_mermaid_to_inline_svg(unescaped, theme=theme)
        return f'<figure class="saw-mermaid-figure">{svg}</figure>'

    out = _MERMAID_FENCE_RE.sub(_sub_fence, markdown_or_html)
    return _MERMAID_HTML_PRE_RE.sub(_sub_pre, out)
