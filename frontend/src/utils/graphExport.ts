import type { AttackGraphEdge, AttackGraphNode } from "../api";
import { edgeDst, edgeSrc, nodeDisplayLabel, type SwimlaneBackdrop } from "./graphAnalyticsAndExport";

export type AttackGraphTheme = "dark" | "light";

/**
 * Generates clean, paste-ready Mermaid `flowchart LR` source for Case notes, PRs, or tickets.
 */
export function buildMermaidFromGraph(
  title: string,
  nodes: AttackGraphNode[],
  edges: AttackGraphEdge[],
  theme: AttackGraphTheme = "dark",
): string {
  const isLight = theme === "light";
  const safeId = (raw: string, idx: number) => `N${idx}_${raw.replace(/[^a-zA-Z0-9]/g, "_").slice(0, 18)}`;
  const idMap = new Map<string, string>();
  const lines: string[] = [
    `---`,
    `title: "${title.replace(/"/g, "'")}"`,
    `---`,
    `flowchart LR`,
    isLight
      ? `  classDef critical fill:#fff1f2,stroke:#e11d48,color:#881337,stroke-width:2px;`
      : `  classDef critical fill:#4c0519,stroke:#f43f5e,color:#ffe4e6,stroke-width:2px;`,
    isLight
      ? `  classDef identity fill:#fffbeb,stroke:#d97706,color:#78350f,stroke-width:1.5px;`
      : `  classDef identity fill:#451a03,stroke:#fbbf24,color:#fef3c7,stroke-width:1.5px;`,
    isLight
      ? `  classDef host fill:#ecfdf5,stroke:#059669,color:#064e3b,stroke-width:1.5px;`
      : `  classDef host fill:#064e3b,stroke:#10b981,color:#d1fae5,stroke-width:1.5px;`,
    isLight
      ? `  classDef normal fill:#f0f9ff,stroke:#0284c7,color:#0c4a6e,stroke-width:1.5px;`
      : `  classDef normal fill:#0f172a,stroke:#38bdf8,color:#e0f2fe,stroke-width:1.5px;`,
  ];

  nodes.forEach((n, idx) => {
    const mid = safeId(n.id, idx);
    idMap.set(n.id, mid);
    const lbl = nodeDisplayLabel(n).replace(/"/g, "'");
    const kind = (n.kind ?? "entity").toUpperCase();
    const risk = (n.risk_level ?? "low").toLowerCase();
    lines.push(`  ${mid}["${kind}: ${lbl}"]`);
    if (risk === "critical" || risk === "high") {
      lines.push(`  class ${mid} critical;`);
    } else if (kind.includes("IAM") || kind.includes("USER")) {
      lines.push(`  class ${mid} identity;`);
    } else if (kind.includes("HOST") || kind.includes("IP")) {
      lines.push(`  class ${mid} host;`);
    } else {
      lines.push(`  class ${mid} normal;`);
    }
  });

  for (const e of edges) {
    const s = idMap.get(edgeSrc(e));
    const t = idMap.get(edgeDst(e));
    if (!s || !t) continue;
    const verb = (e.verb || "related_to").replace(/"/g, "'");
    lines.push(`  ${s} -->|${verb}| ${t}`);
  }

  return lines.join("\n");
}

function escapeXml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Renders a self-contained dark- or light-mode vector SVG diagram of the current Attack Graph layout.
 */
export function buildSvgFromGraph(
  title: string,
  nodes: AttackGraphNode[],
  edges: AttackGraphEdge[],
  positions: Map<string, { x: number; y: number }>,
  swimlanes: SwimlaneBackdrop[] = [],
  theme: AttackGraphTheme = "dark",
): string {
  const isLight = theme === "light";
  const CARD_W = 240;
  const CARD_H = 92;
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;

  for (const sl of swimlanes) {
    minX = Math.min(minX, sl.x);
    minY = Math.min(minY, sl.y);
    maxX = Math.max(maxX, sl.x + sl.width);
    maxY = Math.max(maxY, sl.y + sl.height);
  }
  for (const n of nodes) {
    const p = positions.get(n.id) ?? { x: 80, y: 120 };
    minX = Math.min(minX, p.x);
    minY = Math.min(minY, p.y);
    maxX = Math.max(maxX, p.x + CARD_W);
    maxY = Math.max(maxY, p.y + CARD_H);
  }
  if (!Number.isFinite(minX)) {
    minX = 0;
    minY = 0;
    maxX = 800;
    maxY = 480;
  }

  const pad = 48;
  const headerBannerH = 64;
  const width = Math.max(760, Math.round(maxX - minX + pad * 2));
  const height = Math.max(420, Math.round(maxY - minY + pad * 2 + headerBannerH));
  const offX = pad - minX;
  const offY = pad + headerBannerH - minY;

  const laneRects = swimlanes
    .map(
      (sl) =>
        `<g>
          <rect x="${sl.x + offX}" y="${sl.y + offY}" width="${sl.width}" height="${sl.height}" rx="16" fill="${isLight ? "#ffffff" : "#0f172a"}" fill-opacity="${isLight ? "0.9" : "0.72"}" stroke="${sl.accentHex}" stroke-opacity="${isLight ? "0.45" : "0.3"}" stroke-width="1.5"/>
          <text x="${sl.x + offX + 16}" y="${sl.y + offY + 26}" fill="${isLight ? "#0f172a" : "#f8fafc"}" font-family="Inter, system-ui, sans-serif" font-size="12" font-weight="700">${escapeXml(sl.title)} (${sl.nodeCount})</text>
          <text x="${sl.x + offX + 16}" y="${sl.y + offY + 43}" fill="${isLight ? "#64748b" : "#94a3b8"}" font-family="Inter, system-ui, sans-serif" font-size="10">${escapeXml(sl.subtitle)}</text>
        </g>`,
    )
    .join("\n");

  const edgeStroke = isLight ? "#0284c7" : "#38bdf8";
  type SvgBox = { cx: number; cy: number; hw: number; hh: number };
  const placedSvgBoxes: SvgBox[] = nodes.map((n) => {
    const p = positions.get(n.id) ?? { x: 80, y: 120 };
    return { cx: p.x + offX + CARD_W / 2, cy: p.y + offY + CARD_H / 2, hw: CARD_W / 2 + 6, hh: CARD_H / 2 + 6 };
  });
  const svgOffsets: readonly [number, number][] = [
    [0, 0],
    [0, -26],
    [0, 26],
    [0, -52],
    [0, 52],
    [-92, -24],
    [92, -24],
    [-92, 24],
    [92, 24],
    [0, -78],
    [0, 78],
  ];
  const edgePaths: string[] = [];
  const edgePills: string[] = [];
  for (const e of edges) {
    const sp = positions.get(edgeSrc(e));
    const tp = positions.get(edgeDst(e));
    if (!sp || !tp) continue;
    const x1 = sp.x + offX + CARD_W;
    const y1 = sp.y + offY + CARD_H / 2;
    const x2 = tp.x + offX;
    const y2 = tp.y + offY + CARD_H / 2;
    const mx = (x1 + x2) / 2;
    const my = (y1 + y2) / 2;
    const rawVerb = e.verb || "related_to";
    const verb = escapeXml(rawVerb);
    const pillW = Math.min(180, Math.max(96, rawVerb.length * 6.5 + 28));
    const hw = pillW / 2 + 5;
    let bestDx = 0;
    let bestDy = 0;
    for (const [dx, dy] of svgOffsets) {
      const cx = mx + dx;
      const cy = my + dy;
      const collides = placedSvgBoxes.some(
        (b) => Math.abs(cx - b.cx) < hw + b.hw && Math.abs(cy - b.cy) < 13 + b.hh,
      );
      if (!collides) {
        bestDx = dx;
        bestDy = dy;
        break;
      }
    }
    const px = mx + bestDx;
    const py = my + bestDy;
    placedSvgBoxes.push({ cx: px, cy: py, hw, hh: 13 });
    edgePaths.push(
      `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="${edgeStroke}" stroke-width="2" marker-end="url(#saw-arrow)"/>`,
    );
    if (Math.hypot(bestDx, bestDy) >= 18) {
      edgePaths.push(
        `<line x1="${mx}" y1="${my}" x2="${px}" y2="${py}" stroke="${edgeStroke}" stroke-width="1" stroke-dasharray="2.5 2.5" opacity="0.6"/>`,
      );
    }
    edgePills.push(
      `<g>
        <rect x="${px - pillW / 2}" y="${py - 10}" width="${pillW}" height="20" rx="10" fill="${isLight ? "#ffffff" : "#0f172a"}" stroke="${edgeStroke}" stroke-width="1"/>
        <text x="${px}" y="${py + 3.5}" text-anchor="middle" fill="${isLight ? "#0369a1" : "#bae6fd"}" font-family="ui-monospace, monospace" font-size="9.5" font-weight="700">${verb}</text>
      </g>`,
    );
  }
  const edgeLines = [...edgePaths, ...edgePills].join("\n");

  const nodeCards = nodes
    .map((n) => {
      const p = positions.get(n.id) ?? { x: 80, y: 120 };
      const x = p.x + offX;
      const y = p.y + offY;
      const risk = (n.risk_level ?? "low").toLowerCase();
      const isCrit = risk === "critical" || risk === "high";
      const border = isCrit ? (isLight ? "#e11d48" : "#f43f5e") : edgeStroke;
      const bg = isLight ? (isCrit ? "#fff1f2" : "#ffffff") : (isCrit ? "#3b071e" : "#0f172a");
      const kind = escapeXml((n.kind ?? "entity").replace(/_/g, " ").toUpperCase());
      const lblRaw = nodeDisplayLabel(n);
      const lbl = escapeXml(lblRaw.length > 30 ? `${lblRaw.slice(0, 28)}…` : lblRaw);
      const sub = escapeXml(
        n.geo?.asn ? `${n.geo.country_iso2 || ""} · ${n.geo.asn}`.slice(0, 34) : (n.badges?.[0] || ""),
      );
      return `<g>
        <rect x="${x}" y="${y}" width="${CARD_W}" height="${CARD_H}" rx="14" fill="${bg}" stroke="${border}" stroke-width="2"/>
        <text x="${x + 14}" y="${y + 24}" fill="${isLight ? "#64748b" : "#94a3b8"}" font-family="Inter, system-ui, sans-serif" font-size="9.5" font-weight="700">${kind} · ${escapeXml(risk.toUpperCase())}</text>
        <text x="${x + 14}" y="${y + 48}" fill="${isLight ? "#0f172a" : "#ffffff"}" font-family="ui-monospace, monospace" font-size="12" font-weight="700">${lbl}</text>
        <text x="${x + 14}" y="${y + 70}" fill="${isLight ? "#475569" : "#cbd5e1"}" font-family="Inter, system-ui, sans-serif" font-size="10">${sub}</text>
      </g>`;
    })
    .join("\n");

  const stamp = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
  <defs>
    <marker id="saw-arrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto">
      <path d="M0,0 L0,6 L9,3 z" fill="${edgeStroke}"/>
    </marker>
  </defs>
  <rect width="100%" height="100%" fill="${isLight ? "#f8fafc" : "#020617"}"/>
  <rect x="0" y="0" width="${width}" height="56" fill="${isLight ? "#ffffff" : "#0f172a"}"/>
  <line x1="0" y1="56" x2="${width}" y2="56" stroke="${isLight ? "#e2e8f0" : "#1e293b"}" stroke-width="1"/>
  <text x="24" y="26" fill="${isLight ? "#0f172a" : "#ffffff"}" font-family="Inter, system-ui, sans-serif" font-size="15" font-weight="700">${escapeXml(title)}</text>
  <text x="24" y="44" fill="${isLight ? "#64748b" : "#94a3b8"}" font-family="ui-monospace, monospace" font-size="11">${nodes.length} entities · ${edges.length} causal edges · Exported ${stamp}</text>
  ${laneRects}
  ${edgeLines}
  ${nodeCards}
</svg>`;
}

/**
 * Renders the vector SVG onto a 2x HiDPI <canvas> and resolves a crisp PNG Blob.
 */
export async function renderGraphPngBlob(
  title: string,
  nodes: AttackGraphNode[],
  edges: AttackGraphEdge[],
  positions: Map<string, { x: number; y: number }>,
  swimlanes: SwimlaneBackdrop[] = [],
  theme: AttackGraphTheme = "dark",
): Promise<Blob> {
  const svgMarkup = buildSvgFromGraph(title, nodes, edges, positions, swimlanes, theme);
  const svgBlob = new Blob([svgMarkup], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(svgBlob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Failed to rasterize Attack Graph SVG"));
      el.src = url;
    });
    const scale = 2;
    const canvas = document.createElement("canvas");
    canvas.width = Math.min(8192, img.width * scale);
    canvas.height = Math.min(8192, img.height * scale);
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("2D Canvas unavailable");
    ctx.scale(canvas.width / img.width, canvas.height / img.height);
    ctx.drawImage(img, 0, 0);
    return await new Promise<Blob>((resolve, reject) => {
      canvas.toBlob(
        (b) => (b ? resolve(b) : reject(new Error("PNG encoding failed"))),
        "image/png",
      );
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}
