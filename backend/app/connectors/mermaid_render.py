"""Render Mermaid flowcharts to publication-grade anti-aliased PNG bytes with Pillow.

Server-side PDFs and headless Word exports cannot run browser ``mermaid.js``, and we avoid
external Node/network rendering services. This module parses ``graph``/``flowchart`` diagrams
(including ``<br/>`` multi-line labels, quoted/pipe edge labels, ``-.->`` dotted and ``==>``
thick links, chained edges, ``subgraph`` frames, and full Unicode glyphs like ``→``) and renders
them with:
  * System TrueType Unicode typography (Segoe UI / Calibri / Arial / DejaVuSans) with safe
    ASCII glyph fallback so ``□`` tofu boxes never appear,
  * 4-pass Sugiyama barycenter crossing minimization,
  * Dynamic edge-label-aware layer spacing,
  * 2x supersampled LANCZOS anti-aliased cubic Bezier curves, dashed strokes, and arrowheads,
  * Obstacle-detour arcs for multi-layer edges so lines never slice through intermediate boxes,
  * Opaque, collision-staggered edge-label pills drawn on top of all edges and nodes.
"""
from __future__ import annotations

from collections import deque
import io
import math
from pathlib import Path
import re
from typing import Optional

# Logical 2x print canvas coordinates, rendered internally at _SS=2 supersampling then LANCZOS-downsampled.
_SCALE = 2
_SS = 2
_PAD = 24 * _SCALE
_NODE_PAD_X = 15 * _SCALE
_NODE_PAD_Y = 10 * _SCALE
_BASE_LAYER_GAP = 64 * _SCALE
_SIBLING_GAP = 28 * _SCALE
_FONT_SIZE = 12 * _SCALE
_EDGE_FONT_SIZE = 10 * _SCALE
_SUBGRAPH_FONT_SIZE = 11 * _SCALE
_MAX_LABEL_CH = 28
_MAX_EDGE_LABEL_CH = 26

_INK = (15, 23, 42)
_MUTED_INK = (51, 65, 85)
_BRAND = (79, 70, 229)
_EDGE_SOLID = (71, 85, 105)
_EDGE_DOTTED = (100, 116, 139)
_NODE_BG = (241, 245, 255)
_NODE_BORDER = (129, 140, 248)
_DIAMOND_BG = (254, 249, 195)
_DIAMOND_BORDER = (234, 179, 8)
_PILL_BG = (255, 255, 255)
_PILL_BORDER = (203, 213, 225)
_SUBGRAPH_BG = (248, 250, 252)
_SUBGRAPH_BORDER = (203, 213, 225)
_WHITE = (255, 255, 255)

_DIR_ALIASES = {"TB": "TB", "TD": "TB", "BT": "BT", "LR": "LR", "RL": "RL"}

_SHAPES = [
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

_FONT_CANDIDATES = (
    # Windows
    r"C:\Windows\Fonts\segoeui.ttf",
    r"C:\Windows\Fonts\calibri.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    # Linux / container
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    # macOS
    "/System/Library/Fonts/Supplemental/Arial.ttf",
)

_BOLD_FONT_CANDIDATES = (
    r"C:\Windows\Fonts\segoeuib.ttf",
    r"C:\Windows\Fonts\calibrib.ttf",
    r"C:\Windows\Fonts\arialbd.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
)

_ASCII_GLYPH_FALLBACKS = str.maketrans({
    "\u2192": "->",
    "\u2190": "<-",
    "\u2194": "<->",
    "\u21d2": "=>",
    "\u2014": "-",
    "\u2013": "-",
    "\u00b7": "-",
    "\u2022": "*",
    "\u2026": "...",
})

# Matches pipe-labeled or unlabeled links: `A -->|label| B`, `A -.->|"lbl"| B`, `A ==> B`
_EDGE_PIPE_RE = re.compile(
    r"""^(?P<src>.+?)\s*
        (?P<link><?-+\.->|-\.->|-\.-|<?={2,3}>|={2,3}|<?-{2,3}>|-{2,3}|--x|--o)\s*
        (?:\|(?P<lbl>[^|]*)\|\s*)?
        (?P<dst>.+?)$""",
    re.VERBOSE,
)

# Matches embedded mid-link labels: `A -- text --> B`, `A -. "text" .-> B`, `A == text ==> B`
_EDGE_MIDLABEL_RE = re.compile(
    r"""^(?P<src>.+?)\s+
        (?P<open>-{2,3}|={2,3}|-\.)\s*
        (?P<lbl>.+?)\s*
        (?P<close>-{1,3}>|={1,3}>|\.->|\.-)\s+
        (?P<dst>.+?)$""",
    re.VERBOSE,
)


class _Node:
    __slots__ = ("id", "label", "shape", "layer", "w", "h", "x", "y", "order", "bary", "subgraph")

    def __init__(self, nid: str, label: str, shape: str, subgraph: str = "") -> None:
        self.id = nid
        self.label = label
        self.shape = shape
        self.layer = 0
        self.w = 0
        self.h = 0
        self.x = 0.0
        self.y = 0.0
        self.order = 0
        self.bary = 0.0
        self.subgraph = subgraph


class _Edge:
    __slots__ = ("src", "dst", "label", "style", "arrow")

    def __init__(self, src: str, dst: str, label: str, style: str, arrow: bool = True) -> None:
        self.src = src
        self.dst = dst
        self.label = label
        self.style = style  # "solid" | "dotted" | "thick"
        self.arrow = arrow


def _load_font(size_px: int, *, bold: bool = False):
    from PIL import ImageFont

    candidates = _BOLD_FONT_CANDIDATES if bold else _FONT_CANDIDATES
    for p in candidates:
        if Path(p).is_file():
            try:
                return ImageFont.truetype(p, size=size_px), True
            except Exception:  # noqa: BLE001
                continue
    try:
        return ImageFont.load_default(size=size_px), False
    except Exception:  # noqa: BLE001
        return ImageFont.load_default(), False


def _clean_label_text(raw: str, *, has_unicode_font: bool) -> str:
    s = (raw or "").strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].strip()
    s = (
        s.replace("&quot;", '"')
        .replace("&#39;", "'")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
    )
    if not has_unicode_font:
        s = s.translate(_ASCII_GLYPH_FALLBACKS)
    return s


def _split_node(token: str, *, has_unicode_font: bool) -> tuple[str, str, str]:
    """Parse ``id["Label"]`` (or other shapes) -> (id, label, shape)."""
    token = token.strip()
    for opener, closer, shape in _SHAPES:
        i = token.find(opener)
        if i > 0 and token.endswith(closer):
            nid = token[:i].strip()
            raw_lbl = token[i + len(opener) : len(token) - len(closer)].strip()
            lbl = _clean_label_text(raw_lbl, has_unicode_font=has_unicode_font)
            return nid, (lbl or nid), shape
    clean_tok = _clean_label_text(token, has_unicode_font=has_unicode_font)
    return token, clean_tok, "rect"


def _wrap(label: str, max_ch: int = _MAX_LABEL_CH) -> list[str]:
    label = re.sub(r"<br\s*/?>", "\n", label or "", flags=re.IGNORECASE)
    label = label.replace("\\n", "\n")
    out: list[str] = []
    for hard in label.split("\n"):
        words = hard.split()
        if not words:
            if hard == "":
                continue
            out.append("")
            continue
        line = words[0]
        for w in words[1:]:
            if len(line) + 1 + len(w) <= max_ch:
                line += " " + w
            else:
                out.append(line)
                line = w
        out.append(line)
    return out or [""]


def _classify_link(link_tok: str) -> tuple[str, bool]:
    s = link_tok.strip()
    arrow = s.endswith((">", "x", "o"))
    if "." in s:
        return "dotted", arrow
    if "=" in s:
        return "thick", arrow
    return "solid", arrow


def _parse_edge_line(line: str) -> tuple[str, str, str, str, bool] | None:
    mid = _EDGE_MIDLABEL_RE.match(line)
    if mid:
        style, arrow = _classify_link(mid.group("open") + mid.group("close"))
        return mid.group("src"), mid.group("dst"), mid.group("lbl") or "", style, arrow
    mm = _EDGE_PIPE_RE.match(line)
    if mm:
        style, arrow = _classify_link(mm.group("link"))
        return mm.group("src"), mm.group("dst"), mm.group("lbl") or "", style, arrow
    return None


def _cubic_bezier_points(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    steps: int = 36,
) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = (mt**3) * p0[0] + 3 * (mt**2) * t * p1[0] + 3 * mt * (t**2) * p2[0] + (t**3) * p3[0]
        y = (mt**3) * p0[1] + 3 * (mt**2) * t * p1[1] + 3 * mt * (t**2) * p2[1] + (t**3) * p3[1]
        pts.append((x, y))
    return pts


def _draw_polyline_styled(
    draw,
    pts: list[tuple[float, float]],
    *,
    color: tuple[int, int, int],
    width: int,
    dotted: bool,
    ss: int,
) -> None:
    if len(pts) < 2:
        return
    if not dotted:
        draw.line(pts, fill=color, width=width, joint="curve")
        return
    dash_len = 9.0 * _SCALE * ss
    gap_len = 6.5 * _SCALE * ss
    cycle = dash_len + gap_len
    dist = 0.0
    for i in range(len(pts) - 1):
        x0, y0 = pts[i]
        x1, y1 = pts[i + 1]
        seg = math.hypot(x1 - x0, y1 - y0)
        if seg <= 1e-6:
            continue
        ux, uy = (x1 - x0) / seg, (y1 - y0) / seg
        cur = 0.0
        while cur < seg:
            phase = (dist + cur) % cycle
            if phase < dash_len:
                step = min(seg - cur, dash_len - phase)
                sx, sy = x0 + ux * cur, y0 + uy * cur
                ex, ey = x0 + ux * (cur + step), y0 + uy * (cur + step)
                draw.line([(sx, sy), (ex, ey)], fill=color, width=width)
                cur += step
            else:
                cur += min(seg - cur, cycle - phase)
        dist += seg


def render_mermaid_png(source: str) -> Optional[bytes]:
    """Render a Mermaid flowchart to crisp anti-aliased PNG bytes, or ``None`` if unsupported."""
    try:
        from PIL import Image, ImageDraw
    except Exception:  # noqa: BLE001
        return None

    raw_lines = [ln.strip() for ln in (source or "").replace("\r\n", "\n").split("\n")]
    lines = [ln for ln in raw_lines if ln and not ln.startswith("%%")]
    if not lines:
        return None

    header = lines[0]
    m = re.match(r"^(?:graph|flowchart)\s*([A-Za-z]{2})?\b", header, flags=re.IGNORECASE)
    if not m:
        return None
    dir_tok = (m.group(1) or "TD").upper()
    direction = _DIR_ALIASES.get(dir_tok, "TB")
    horizontal = direction in ("LR", "RL")

    node_font, has_unicode = _load_font(_FONT_SIZE * _SS, bold=False)
    edge_font, _ = _load_font(_EDGE_FONT_SIZE * _SS, bold=False)
    sub_font, _ = _load_font(_SUBGRAPH_FONT_SIZE * _SS, bold=True)

    nodes: dict[str, _Node] = {}
    edges: list[_Edge] = []
    subgraphs: dict[str, str] = {}  # subgraph_id -> title
    active_subgraph_stack: list[str] = []
    order_counter = 0

    def _ensure(token: str) -> str:
        nonlocal order_counter
        nid, label, shape = _split_node(token, has_unicode_font=has_unicode)
        if not nid or re.match(r"^(subgraph|end|classDef|class|style|linkStyle|click|direction)\b", nid):
            return ""
        cur_sg = active_subgraph_stack[-1] if active_subgraph_stack else ""
        n = nodes.get(nid)
        if n is None:
            n = _Node(nid, label, shape, subgraph=cur_sg)
            n.order = order_counter
            order_counter += 1
            nodes[nid] = n
        else:
            if label and label != nid and n.label == n.id:
                n.label, n.shape = label, shape
            if cur_sg and not n.subgraph:
                n.subgraph = cur_sg
        return nid

    for raw in lines[1:]:
        body = raw.rstrip(";").strip()
        if not body:
            continue
        m_sg = re.match(r"^subgraph\s+(.+)$", body, flags=re.IGNORECASE)
        if m_sg:
            sg_rest = m_sg.group(1).strip()
            sg_id, sg_lbl, _ = _split_node(sg_rest, has_unicode_font=has_unicode)
            sg_key = f"sg_{len(subgraphs) + 1}_{sg_id}"
            subgraphs[sg_key] = _clean_label_text(sg_lbl or sg_rest, has_unicode_font=has_unicode)
            active_subgraph_stack.append(sg_key)
            continue
        if re.fullmatch(r"end", body, flags=re.IGNORECASE):
            if active_subgraph_stack:
                active_subgraph_stack.pop()
            continue
        if re.match(r"^(classDef|class|style|linkStyle|click|direction)\b", body, flags=re.IGNORECASE):
            continue

        # Strip trailing Mermaid `:::className` modifiers cleanly
        body = re.sub(r":::[A-Za-z0-9_-]+", "", body).strip()

        parsed = _parse_edge_line(body)
        if parsed:
            src_part, dst_part, raw_lbl, style, arrow = parsed
            clean_lbl = _clean_label_text(raw_lbl, has_unicode_font=has_unicode)
            # Support `A & B --> C & D` multi-endpoint shorthand
            src_tokens = [t.strip() for t in src_part.split("&") if t.strip()]
            dst_tokens = [t.strip() for t in dst_part.split("&") if t.strip()]
            for st_tok in src_tokens:
                for dt_tok in dst_tokens:
                    s_id = _ensure(st_tok)
                    d_id = _ensure(dt_tok)
                    if s_id and d_id:
                        edges.append(_Edge(s_id, d_id, clean_lbl, style, arrow))
        else:
            _ensure(body)

    if not nodes:
        return None

    # ---- 1. Layer assignment (longest path from sources; cycle-safe) --------------------------
    adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    preds_map: dict[str, list[str]] = {nid: [] for nid in nodes}
    indeg: dict[str, int] = {nid: 0 for nid in nodes}
    for e in edges:
        if e.src == e.dst:
            continue
        if e.dst not in adj[e.src]:
            adj[e.src].append(e.dst)
            preds_map[e.dst].append(e.src)
            indeg[e.dst] += 1

    layer_of: dict[str, int] = {nid: 0 for nid in nodes}
    q = deque(sorted([n for n, d in indeg.items() if d == 0], key=lambda n: nodes[n].order))
    seen: set[str] = set()
    rem = dict(indeg)
    while q:
        u = q.popleft()
        if u in seen:
            continue
        seen.add(u)
        for v in adj[u]:
            if layer_of[v] < layer_of[u] + 1:
                layer_of[v] = layer_of[u] + 1
            rem[v] -= 1
            if rem[v] <= 0 and v not in seen:
                q.append(v)
    for nid in sorted(nodes, key=lambda n: nodes[n].order):
        if nid not in seen:
            known_preds = [layer_of[p] for p in preds_map[nid] if p in seen]
            layer_of[nid] = (max(known_preds) + 1) if known_preds else 0

    if direction in ("RL", "BT") and layer_of:
        max_l = max(layer_of.values())
        for nid in layer_of:
            layer_of[nid] = max_l - layer_of[nid]

    for nid, n in nodes.items():
        n.layer = layer_of[nid]

    # ---- 2. 4-pass Sugiyama barycenter crossing reduction -------------------------------------
    layers: dict[int, list[_Node]] = {}
    for n in sorted(nodes.values(), key=lambda x: x.order):
        layers.setdefault(n.layer, []).append(n)
    sorted_lkeys = sorted(layers.keys())
    for lk in sorted_lkeys:
        for idx, nd in enumerate(layers[lk]):
            nd.bary = float(idx)

    for _pass in range(4):
        for lk in sorted_lkeys[1:]:
            for nd in layers[lk]:
                ps = [nodes[p].bary for p in preds_map[nd.id] if nodes[p].layer < lk]
                if ps:
                    nd.bary = sum(ps) / len(ps)
            layers[lk].sort(key=lambda x: (x.bary, x.order))
            for idx, nd in enumerate(layers[lk]):
                nd.bary = float(idx)
        for lk in reversed(sorted_lkeys[:-1]):
            for nd in layers[lk]:
                cs = [nodes[c].bary for c in adj[nd.id] if nodes[c].layer > lk]
                if cs:
                    nd.bary = sum(cs) / len(cs)
            layers[lk].sort(key=lambda x: (x.bary, x.order))
            for idx, nd in enumerate(layers[lk]):
                nd.bary = float(idx)

    # ---- 3. Measure nodes & wrapped edge labels (in logical 2x coordinates) -------------------
    scratch = ImageDraw.Draw(Image.new("RGB", (16, 16), _WHITE))

    def _measure_lines(text_lines: list[str], fnt, line_gap_logical: int = 4 * _SCALE) -> tuple[int, int]:
        max_w = 0
        total_h = 0
        for idx_l, ln in enumerate(text_lines):
            bb = scratch.textbbox((0, 0), ln or " ", font=fnt)
            max_w = max(max_w, int(math.ceil((bb[2] - bb[0]) / _SS)))
            lh = int(math.ceil((bb[3] - bb[1]) / _SS))
            total_h += lh + (line_gap_logical if idx_l < len(text_lines) - 1 else 0)
        return max_w, total_h

    wrapped_nodes: dict[str, list[str]] = {}
    for nid, n in nodes.items():
        wl = _wrap(n.label, _MAX_LABEL_CH)
        wrapped_nodes[nid] = wl
        tw, th = _measure_lines(wl, node_font, 4 * _SCALE)
        n.w = max(68 * _SCALE, tw + 2 * _NODE_PAD_X)
        n.h = max(34 * _SCALE, th + 2 * _NODE_PAD_Y)
        if n.shape == "circle":
            side = max(n.w, n.h)
            n.w = n.h = side
        elif n.shape == "diamond":
            n.w = int(n.w * 1.32)
            n.h = int(n.h * 1.32)

    edge_wrapped: list[list[str]] = []
    edge_pill_dims: list[tuple[int, int]] = []
    for e in edges:
        if not e.label:
            edge_wrapped.append([])
            edge_pill_dims.append((0, 0))
            continue
        ewl = _wrap(e.label, _MAX_EDGE_LABEL_CH)
        ew, eh = _measure_lines(ewl, edge_font, 2 * _SCALE)
        edge_wrapped.append(ewl)
        edge_pill_dims.append((ew + 14 * _SCALE, eh + 8 * _SCALE))

    # ---- 4. Dynamic edge-label-aware layer spacing & coordinates ------------------------------
    gap_after_layer: dict[int, int] = {lk: _BASE_LAYER_GAP for lk in sorted_lkeys}
    for idx_e, e in enumerate(edges):
        pw, ph = edge_pill_dims[idx_e]
        if pw <= 0:
            continue
        l_min = min(nodes[e.src].layer, nodes[e.dst].layer)
        l_max = max(nodes[e.src].layer, nodes[e.dst].layer)
        if l_max == l_min + 1:
            needed = (pw if horizontal else ph) + 38 * _SCALE
            gap_after_layer[l_min] = max(gap_after_layer.get(l_min, _BASE_LAYER_GAP), needed)
        elif l_max > l_min + 1:
            per_hop = int((pw if horizontal else ph) / (l_max - l_min)) + 28 * _SCALE
            for lk in range(l_min, l_max):
                gap_after_layer[lk] = max(gap_after_layer.get(lk, _BASE_LAYER_GAP), per_hop)

    extra_sg_pad = 18 * _SCALE if subgraphs else 0
    top_pad = _PAD + extra_sg_pad
    layer_extent: dict[int, int] = {}
    for lk in sorted_lkeys:
        row = layers[lk]
        pos = top_pad
        for n in row:
            if horizontal:
                n.y = float(pos)
                pos += n.h + _SIBLING_GAP
            else:
                n.x = float(pos)
                pos += n.w + _SIBLING_GAP
        layer_extent[lk] = int(pos - _SIBLING_GAP + top_pad)

    main = float(top_pad)
    for idx_lk, lk in enumerate(sorted_lkeys):
        row = layers[lk]
        depth = max((n.w if horizontal else n.h) for n in row)
        for n in row:
            if horizontal:
                n.x = main
            else:
                n.y = main
        if idx_lk < len(sorted_lkeys) - 1:
            main += depth + gap_after_layer[lk]
        else:
            main += depth
    main_extent = int(main + top_pad)

    # Reserve clean arc channel for any multi-layer detour curves
    long_span_count = sum(1 for e in edges if abs(nodes[e.dst].layer - nodes[e.src].layer) > 1)
    detour_margin = (46 + long_span_count * 24) * _SCALE if long_span_count else 0

    cross_extent = (max(layer_extent.values()) if layer_extent else top_pad * 2) + detour_margin
    for lk, row in layers.items():
        used = layer_extent[lk] - top_pad
        free = (cross_extent - detour_margin) - used
        shift = max(0.0, (free - top_pad) / 2.0)
        for n in row:
            if horizontal:
                n.y += shift
            else:
                n.x += shift

    width = int(max(160 * _SCALE, main_extent if horizontal else cross_extent))
    height = int(max(96 * _SCALE, cross_extent if horizontal else main_extent))

    # ---- 5. Supersampled Drawing (2x AA -> LANCZOS) -------------------------------------------
    hi_img = Image.new("RGB", (width * _SS, height * _SS), _WHITE)
    draw = ImageDraw.Draw(hi_img)

    def _S(v: float) -> float:
        return v * _SS

    # 5a. Subgraph frames (background)
    if subgraphs:
        for sg_key, sg_title in subgraphs.items():
            members = [n for n in nodes.values() if n.subgraph == sg_key]
            if not members:
                continue
            pad_sg = 12 * _SCALE
            hdr_sg = 18 * _SCALE
            sx0 = min(n.x for n in members) - pad_sg
            sy0 = min(n.y for n in members) - pad_sg - hdr_sg
            sx1 = max(n.x + n.w for n in members) + pad_sg
            sy1 = max(n.y + n.h for n in members) + pad_sg
            draw.rounded_rectangle(
                [_S(sx0), _S(sy0), _S(sx1), _S(sy1)],
                radius=int(_S(8 * _SCALE)),
                fill=_SUBGRAPH_BG,
                outline=_SUBGRAPH_BORDER,
                width=max(1, int(_S(1.2 * _SCALE))),
            )
            draw.text((_S(sx0 + 8 * _SCALE), _S(sy0 + 4 * _SCALE)), sg_title, fill=_MUTED_INK, font=sub_font)

    # Precompute port offsets so multiple edges leaving/entering a node spread cleanly along its face
    out_edges_by_src: dict[str, list[int]] = {nid: [] for nid in nodes}
    in_edges_by_dst: dict[str, list[int]] = {nid: [] for nid in nodes}
    for idx_e, e in enumerate(edges):
        out_edges_by_src[e.src].append(idx_e)
        in_edges_by_dst[e.dst].append(idx_e)
    for nid in nodes:
        out_edges_by_src[nid].sort(key=lambda idx: (nodes[edges[idx].dst].y if horizontal else nodes[edges[idx].dst].x))
        in_edges_by_dst[nid].sort(key=lambda idx: (nodes[edges[idx].src].y if horizontal else nodes[edges[idx].src].x))

    def _port_offset(edge_list: list[int], idx_e: int, span: float) -> float:
        k = len(edge_list)
        if k <= 1:
            return 0.0
        pos = edge_list.index(idx_e)
        usable = min(span * 0.56, k * 10.0 * _SCALE)
        return -usable / 2.0 + (usable * pos) / (k - 1)

    def _boxes_intersect_segment(p0: tuple[float, float], p3: tuple[float, float], src_id: str, dst_id: str) -> list[_Node]:
        min_x, max_x = min(p0[0], p3[0]), max(p0[0], p3[0])
        min_y, max_y = min(p0[1], p3[1]), max(p0[1], p3[1])
        blockers: list[_Node] = []
        for cand in nodes.values():
            if cand.id in (src_id, dst_id):
                continue
            if cand.x + cand.w < min_x + 4 or cand.x > max_x - 4:
                continue
            if cand.y + cand.h < min_y - 8 or cand.y > max_y + 8:
                continue
            # Check distance from cand center to line segment p0->p3
            cx, cy = cand.x + cand.w / 2.0, cand.y + cand.h / 2.0
            dx, dy = p3[0] - p0[0], p3[1] - p0[1]
            denom = math.hypot(dx, dy) or 1.0
            t = max(0.0, min(1.0, ((cx - p0[0]) * dx + (cy - p0[1]) * dy) / (denom * denom)))
            lx, ly = p0[0] + t * dx, p0[1] + t * dy
            if abs(cx - lx) < cand.w / 2.0 + 10 * _SCALE and abs(cy - ly) < cand.h / 2.0 + 10 * _SCALE:
                blockers.append(cand)
        return blockers

    # 5b. Compute & draw curved Bezier edges + arrowheads
    edge_midpoints: list[tuple[float, float]] = []
    detour_rank = 0
    for idx_e, e in enumerate(edges):
        ns, nd = nodes[e.src], nodes[e.dst]
        if horizontal:
            going_forward = nd.x >= ns.x
            sy = ns.y + ns.h / 2.0 + _port_offset(out_edges_by_src[e.src], idx_e, ns.h)
            dy_port = nd.y + nd.h / 2.0 + _port_offset(in_edges_by_dst[e.dst], idx_e, nd.h)
            sx = ns.x + ns.w if going_forward else ns.x
            dx_port = nd.x if going_forward else nd.x + nd.w
            p0 = (sx, sy)
            p3 = (dx_port, dy_port)

            l_lo, l_hi = min(ns.layer, nd.layer), max(ns.layer, nd.layer)
            blockers = _boxes_intersect_segment(p0, p3, e.src, e.dst) if (l_hi - l_lo) > 1 else []
            if blockers:
                detour_rank += 1
                inter_nodes = [
                    cand for cand in nodes.values()
                    if l_lo < cand.layer < l_hi and cand.id not in (e.src, e.dst)
                ] or blockers
                avg_y = (sy + dy_port) / 2.0
                target_clear_y = max(b.y + b.h for b in inter_nodes) + (24 + detour_rank * 22) * _SCALE
                # Since cubic Bezier midpoint B(0.5) = 0.25*avg_y + 0.75*bow_y, solve for bow_y so B(0.5) >= target_clear_y
                bow_y = (target_clear_y - 0.25 * avg_y) / 0.75
                c1 = (sx + (dx_port - sx) * 0.28, bow_y)
                c2 = (sx + (dx_port - sx) * 0.72, bow_y)
            else:
                ctrl_dx = max(24 * _SCALE, abs(dx_port - sx) * 0.45) * (1.0 if going_forward else -1.0)
                c1 = (sx + ctrl_dx, sy)
                c2 = (dx_port - ctrl_dx, dy_port)
        else:
            going_down = nd.y >= ns.y
            sx = ns.x + ns.w / 2.0 + _port_offset(out_edges_by_src[e.src], idx_e, ns.w)
            dx_port = nd.x + nd.w / 2.0 + _port_offset(in_edges_by_dst[e.dst], idx_e, nd.w)
            sy = ns.y + ns.h if going_down else ns.y
            dy_port = nd.y if going_down else nd.y + nd.h
            p0 = (sx, sy)
            p3 = (dx_port, dy_port)

            blockers = _boxes_intersect_segment(p0, p3, e.src, e.dst) if abs(nd.layer - ns.layer) > 1 else []
            if blockers:
                detour_rank += 1
                bow_x = min(width - 14 * _SCALE, max(b.x + b.w for b in blockers) + (24 + detour_rank * 12) * _SCALE)
                c1 = (bow_x, sy + (dy_port - sy) * 0.28)
                c2 = (bow_x, sy + (dy_port - sy) * 0.72)
            else:
                ctrl_dy = max(22 * _SCALE, abs(dy_port - sy) * 0.45) * (1.0 if going_down else -1.0)
                c1 = (sx, sy + ctrl_dy)
                c2 = (dx_port, dy_port - ctrl_dy)

        curve_logical = _cubic_bezier_points(p0, c1, c2, p3, steps=40)
        mid_pt = curve_logical[len(curve_logical) // 2]
        edge_midpoints.append(mid_pt)

        curve_hi = [(_S(px), _S(py)) for px, py in curve_logical]
        stroke_col = _EDGE_DOTTED if e.style == "dotted" else _EDGE_SOLID
        stroke_w = int(_S((2.2 if e.style == "thick" else 1.45) * _SCALE))
        _draw_polyline_styled(
            draw,
            curve_hi[:-1] if e.arrow else curve_hi,
            color=stroke_col,
            width=max(2, stroke_w),
            dotted=(e.style == "dotted"),
            ss=_SS,
        )

        if e.arrow and len(curve_hi) >= 3:
            tip_x, tip_y = curve_hi[-1]
            prev_x, prev_y = curve_hi[-3]
            ang = math.atan2(tip_y - prev_y, tip_x - prev_x)
            ah_len = _S(7.5 * _SCALE)
            ah_half_w = 0.44
            left_pt = (tip_x - ah_len * math.cos(ang - ah_half_w), tip_y - ah_len * math.sin(ang - ah_half_w))
            right_pt = (tip_x - ah_len * math.cos(ang + ah_half_w), tip_y - ah_len * math.sin(ang + ah_half_w))
            draw.polygon([(tip_x, tip_y), left_pt, right_pt], fill=stroke_col)

    # 5c. Draw nodes (crisp rounded cards + centered multi-line text)
    obstacle_boxes: list[tuple[float, float, float, float]] = []
    for n in nodes.values():
        x0, y0, x1, y1 = n.x, n.y, n.x + n.w, n.y + n.h
        obstacle_boxes.append((x0 - 3 * _SCALE, y0 - 3 * _SCALE, x1 + 3 * _SCALE, y1 + 3 * _SCALE))
        border_w = max(2, int(_S(1.4 * _SCALE)))

        if n.shape == "diamond":
            cx, cy = (x0 + x1) / 2.0, (y0 + y1) / 2.0
            draw.polygon(
                [(_S(cx), _S(y0)), (_S(x1), _S(cy)), (_S(cx), _S(y1)), (_S(x0), _S(cy))],
                fill=_DIAMOND_BG,
                outline=_DIAMOND_BORDER,
                width=border_w,
            )
        elif n.shape == "circle":
            draw.ellipse([_S(x0), _S(y0), _S(x1), _S(y1)], fill=_NODE_BG, outline=_NODE_BORDER, width=border_w)
        elif n.shape in ("stadium", "round"):
            r = min((y1 - y0) / 2.0, 14 * _SCALE)
            draw.rounded_rectangle(
                [_S(x0), _S(y0), _S(x1), _S(y1)],
                radius=int(_S(r)),
                fill=_NODE_BG,
                outline=_NODE_BORDER,
                width=border_w,
            )
        else:
            draw.rounded_rectangle(
                [_S(x0), _S(y0), _S(x1), _S(y1)],
                radius=int(_S(6.5 * _SCALE)),
                fill=_NODE_BG,
                outline=_NODE_BORDER,
                width=border_w,
            )

        wl = wrapped_nodes[n.id]
        _, th_logical = _measure_lines(wl, node_font, 4 * _SCALE)
        cur_y = _S(y0 + (n.h - th_logical) / 2.0)
        for ln in wl:
            bb = draw.textbbox((0, 0), ln or " ", font=node_font)
            tw_hi = bb[2] - bb[0]
            th_hi = bb[3] - bb[1]
            draw.text((_S(x0) + (_S(n.w) - tw_hi) / 2.0 - bb[0], cur_y - bb[1]), ln, fill=_INK, font=node_font)
            cur_y += th_hi + _S(4 * _SCALE)

    # 5d. Draw edge-label pills ON TOP of everything with 2D collision avoidance
    candidate_nudges = [(0, 0)]
    for step in range(1, 9):
        dy = step * 16 * _SCALE
        candidate_nudges.extend([(0, -dy), (0, dy), (-20 * _SCALE, -dy), (20 * _SCALE, dy)])

    for idx_e, e in enumerate(edges):
        ewl = edge_wrapped[idx_e]
        pw, ph = edge_pill_dims[idx_e]
        if not ewl or pw <= 0:
            continue
        base_mx, base_my = edge_midpoints[idx_e]
        best_mx, best_my = base_mx, base_my
        for dx, dy in candidate_nudges:
            cx = max(pw / 2.0 + 4 * _SCALE, min(width - pw / 2.0 - 4 * _SCALE, base_mx + dx))
            cy = max(ph / 2.0 + 4 * _SCALE, min(height - ph / 2.0 - 4 * _SCALE, base_my + dy))
            bx0, by0, bx1, by1 = cx - pw / 2.0, cy - ph / 2.0, cx + pw / 2.0, cy + ph / 2.0
            collides = any(
                not (bx1 < ox0 or bx0 > ox1 or by1 < oy0 or by0 > oy1)
                for ox0, oy0, ox1, oy1 in obstacle_boxes
            )
            if not collides:
                best_mx, best_my = cx, cy
                break

        px0, py0 = best_mx - pw / 2.0, best_my - ph / 2.0
        px1, py1 = best_mx + pw / 2.0, best_my + ph / 2.0
        obstacle_boxes.append((px0 - 2 * _SCALE, py0 - 2 * _SCALE, px1 + 2 * _SCALE, py1 + 2 * _SCALE))

        if math.hypot(best_mx - base_mx, best_my - base_my) >= 12 * _SCALE:
            draw.line(
                [(_S(base_mx), _S(base_my)), (_S(best_mx), _S(best_my))],
                fill=_PILL_BORDER,
                width=max(1, int(_S(1.0 * _SCALE))),
            )

        draw.rounded_rectangle(
            [_S(px0), _S(py0), _S(px1), _S(py1)],
            radius=int(_S(5 * _SCALE)),
            fill=_PILL_BG,
            outline=_PILL_BORDER,
            width=max(1, int(_S(1.0 * _SCALE))),
        )
        _, eth_logical = _measure_lines(ewl, edge_font, 2 * _SCALE)
        cur_ey = _S(py0 + (ph - eth_logical) / 2.0)
        for ln in ewl:
            bb = draw.textbbox((0, 0), ln or " ", font=edge_font)
            tw_hi = bb[2] - bb[0]
            th_hi = bb[3] - bb[1]
            draw.text((_S(px0) + (_S(pw) - tw_hi) / 2.0 - bb[0], cur_ey - bb[1]), ln, fill=_MUTED_INK, font=edge_font)
            cur_ey += th_hi + _S(2 * _SCALE)

    final_img = hi_img.resize((width, height), resample=Image.Resampling.LANCZOS)
    buf = io.BytesIO()
    final_img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()

