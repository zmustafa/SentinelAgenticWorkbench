import type { AttackGraphEdge, AttackGraphNode } from "../api";

export type GraphLayoutMode =
  | "swimlanes"
  | "hierarchical"
  | "hierarchical_tb"
  | "radial"
  | "clustered";

export interface SwimlaneBackdrop {
  laneIndex: number;
  title: string;
  subtitle: string;
  icon: string;
  accentHex: string;
  x: number;
  y: number;
  width: number;
  height: number;
  nodeCount: number;
}

export interface LayoutResult {
  positions: Map<string, { x: number; y: number }>;
  swimlanes: SwimlaneBackdrop[];
  radialRings: { cx: number; cy: number; radius: number; label: string }[];
}

export interface SuperClusterMeta {
  clusterId: string;
  clusterKind: "cidr24" | "aws_account" | "azure_resource_group";
  title: string;
  subtitle: string;
  memberIds: string[];
  memberNodes: AttackGraphNode[];
}

export interface ChokepointInfo {
  nodeId: string;
  downstreamCount: number;
  severedPathsPct: number;
  isTopChokepoint: boolean;
}

export interface SimulationState {
  severedNodeIds: Set<string>;
  containedNodeIds: Set<string>;
  stillExposedNodeIds: Set<string>;
  blockedEdgeIds: Set<string>;
  containmentPct: number;
}

const LANE_DEFS: readonly {
  index: number;
  title: string;
  subtitle: string;
  icon: string;
  accentHex: string;
}[] = [
  {
    index: 0,
    title: "1 · Perimeter & External",
    subtitle: "Adversary IPs, Scanners & Domains",
    icon: "🌐",
    accentHex: "#f43f5e",
  },
  {
    index: 1,
    title: "2 · Compute & Network",
    subtitle: "Internal Hosts, VMs & EC2 ENIs",
    icon: "🖥️",
    accentHex: "#10b981",
  },
  {
    index: 2,
    title: "3 · Execution & Artifacts",
    subtitle: "Processes, CLI & File Hashes",
    icon: "⚙️",
    accentHex: "#e879f9",
  },
  {
    index: 3,
    title: "4 · Identity & Cloud IAM",
    subtitle: "Entra Users, SPNs & AWS IAM Roles",
    icon: "🔐",
    accentHex: "#f59e0b",
  },
  {
    index: 4,
    title: "5 · Crown-Jewel & SaaS Targets",
    subtitle: "Key Vaults, S3, M365 & Clicked/C2 URLs",
    icon: "☁️",
    accentHex: "#38bdf8",
  },
  {
    index: 5,
    title: "6 · Detections & Alerts",
    subtitle: "Correlated Sentinel SecurityAlerts",
    icon: "🚨",
    accentHex: "#ef4444",
  },
];

export function edgeSrc(e: AttackGraphEdge): string {
  return e.source_node_id || e.source || "";
}

export function edgeDst(e: AttackGraphEdge): string {
  return e.target_node_id || e.target || "";
}

export function nodeDisplayLabel(n: AttackGraphNode): string {
  if (n.label && n.label.trim()) return n.label.trim();
  if (n.display_name && n.display_name.trim()) return n.display_name.trim();
  if (n.value && n.value.trim()) return n.value.trim();
  const idx = n.id.indexOf(":");
  return idx >= 0 ? n.id.slice(idx + 1) : n.id;
}

export function classifySwimlaneIndex(kindRaw: string | undefined): number {
  const k = (kindRaw ?? "").toLowerCase();
  if (k === "external_ip") return 0;
  if (k === "internal_ip" || k === "host_vm" || k === "ec2" || k === "vm" || k === "host") return 1;
  if (k === "process" || k === "file_hash") return 2;
  if (k === "aws_iam_role" || k === "iam_role" || k === "user" || k === "service_principal") return 3;
  if (k === "cloud_resource" || k === "key_vault" || k === "s3_bucket" || k === "url_domain") return 4;
  if (k === "alert") return 5;
  return 3;
}

const RISK_SCORE: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  benign_context: 0,
};

function extractIpv4Cidr24(val: string): string | null {
  const m = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/.exec(val.trim());
  return m ? `${m[1]}.0/24` : null;
}

function extractAwsAccountId(val: string): string | null {
  const m = /^arn:aws:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):/i.exec(val.trim());
  return m ? m[1] : null;
}

/**
 * Collapses dense `/24` external IP fleets (>= 3 IPs) and same-account AWS IAM principals (>= 3 ARNs)
 * into interactive Super-Nodes unless explicitly expanded by the analyst.
 */
export function buildClusteredTopology(
  rawNodes: AttackGraphNode[],
  rawEdges: AttackGraphEdge[],
  clusteringEnabled: boolean,
  expandedClusterIds: Set<string>,
): {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  clustersByNodeId: Map<string, SuperClusterMeta>;
  allClusters: SuperClusterMeta[];
} {
  const clustersByNodeId = new Map<string, SuperClusterMeta>();
  const allClusters: SuperClusterMeta[] = [];

  // Identify candidate /24 CIDR clusters among external_ip nodes
  const byCidr = new Map<string, AttackGraphNode[]>();
  const byAwsAcct = new Map<string, AttackGraphNode[]>();
  const byAzureRg = new Map<string, AttackGraphNode[]>();

  for (const n of rawNodes) {
    const kind = (n.kind ?? "").toLowerCase();
    const val = String(n.value || n.label || "");
    if (kind === "external_ip") {
      const cidr = extractIpv4Cidr24(val);
      if (cidr) {
        const list = byCidr.get(cidr) ?? [];
        list.push(n);
        byCidr.set(cidr, list);
      }
    } else if (kind === "aws_iam_role") {
      const acct = extractAwsAccountId(val);
      if (acct) {
        const list = byAwsAcct.get(acct) ?? [];
        list.push(n);
        byAwsAcct.set(acct, list);
      }
    } else if (kind === "cloud_resource" && val.toLowerCase().includes("/resourcegroups/")) {
      const mRg = /\/subscriptions\/([0-9a-f-]{8})[0-9a-f-]*\/resourcegroups\/([^/]+)/i.exec(val);
      if (mRg) {
        const rgKey = `${mRg[1]}:${mRg[2].toLowerCase()}`;
        const list = byAzureRg.get(rgKey) ?? [];
        list.push(n);
        byAzureRg.set(rgKey, list);
      }
    }
  }

  for (const [cidr, members] of byCidr.entries()) {
    if (members.length >= 3) {
      const asnSample = members.find((m) => m.geo?.asn)?.geo?.asn;
      allClusters.push({
        clusterId: `cluster:cidr:${cidr}`,
        clusterKind: "cidr24",
        title: `${cidr} (${members.length} IPs)`,
        subtitle: asnSample ? String(asnSample) : `${members.length} External IPs in /24`,
        memberIds: members.map((m) => m.id),
        memberNodes: members,
      });
    }
  }

  for (const [acct, members] of byAwsAcct.entries()) {
    if (members.length >= 4) {
      allClusters.push({
        clusterId: `cluster:aws:${acct}`,
        clusterKind: "aws_account",
        title: `AWS Account ${acct} (${members.length} IAM)`,
        subtitle: `${members.length} IAM Users / Roles`,
        memberIds: members.map((m) => m.id),
        memberNodes: members,
      });
    }
  }

  for (const [rgKey, members] of byAzureRg.entries()) {
    if (members.length >= 4) {
      const [subShort, rgName] = rgKey.split(":");
      allClusters.push({
        clusterId: `cluster:azrg:${rgKey}`,
        clusterKind: "azure_resource_group",
        title: `Azure RG ${rgName} (${members.length})`,
        subtitle: `Sub ${subShort}… · ${members.length} Azure Resources`,
        memberIds: members.map((m) => m.id),
        memberNodes: members,
      });
    }
  }

  if (!clusteringEnabled || allClusters.length === 0) {
    return { nodes: rawNodes, edges: rawEdges, clustersByNodeId, allClusters };
  }

  const memberToClusterId = new Map<string, string>();
  const activeSuperNodes: AttackGraphNode[] = [];

  for (const cl of allClusters) {
    if (expandedClusterIds.has(cl.clusterId)) continue;
    for (const mid of cl.memberIds) {
      memberToClusterId.set(mid, cl.clusterId);
    }
    let highestRisk = "low";
    let firstSeen: string | null = null;
    let lastSeen: string | null = null;
    for (const m of cl.memberNodes) {
      if ((RISK_SCORE[(m.risk_level ?? "low").toLowerCase()] ?? 1) > (RISK_SCORE[highestRisk] ?? 1)) {
        highestRisk = m.risk_level ?? "high";
      }
      if (m.first_seen_utc && (!firstSeen || m.first_seen_utc < firstSeen)) firstSeen = m.first_seen_utc;
      if (m.last_seen_utc && (!lastSeen || m.last_seen_utc > lastSeen)) lastSeen = m.last_seen_utc;
    }
    const sampleGeo = cl.memberNodes.find((m) => m.geo)?.geo;
    const superNode: AttackGraphNode = {
      id: cl.clusterId,
      kind:
        cl.clusterKind === "cidr24"
          ? "external_ip"
          : cl.clusterKind === "azure_resource_group"
            ? "cloud_resource"
            : "aws_iam_role",
      label: cl.title,
      value: cl.title,
      risk_level: highestRisk,
      badges: [
        `+${cl.memberNodes.length} clustered`,
        ...cl.memberNodes.slice(0, 2).map((m) => {
          const lbl = nodeDisplayLabel(m);
          return lbl.includes("/") ? lbl.split("/").pop()! : lbl;
        }),
      ],
      geo: sampleGeo,
      first_seen_utc: firstSeen,
      last_seen_utc: lastSeen,
    };
    activeSuperNodes.push(superNode);
    clustersByNodeId.set(cl.clusterId, cl);
  }

  if (memberToClusterId.size === 0) {
    return { nodes: rawNodes, edges: rawEdges, clustersByNodeId, allClusters };
  }

  const outNodes: AttackGraphNode[] = [
    ...activeSuperNodes,
    ...rawNodes.filter((n) => !memberToClusterId.has(n.id)),
  ];

  // Aggregate edges across collapsed cluster boundaries without self-loops
  const edgeMap = new Map<string, AttackGraphEdge & { _mergedCount: number }>();
  for (const e of rawEdges) {
    const sRaw = edgeSrc(e);
    const tRaw = edgeDst(e);
    const s = memberToClusterId.get(sRaw) ?? sRaw;
    const t = memberToClusterId.get(tRaw) ?? tRaw;
    if (!s || !t || s === t) continue;
    const verb = e.verb || "related_to";
    const key = `${s}|${verb}|${t}|${e.source_table || ""}`;
    const existing = edgeMap.get(key);
    if (!existing) {
      edgeMap.set(key, {
        ...e,
        id: memberToClusterId.has(sRaw) || memberToClusterId.has(tRaw) ? `agg:${key}` : e.id,
        source: s,
        target: t,
        source_node_id: s,
        target_node_id: t,
        _mergedCount: 1,
      });
    } else {
      existing._mergedCount += 1;
      existing.volume_label = `${existing._mergedCount} grouped causal edges (${verb})`;
      const existingRows = existing.sample_rows_json ?? [];
      const incomingRows = e.sample_rows_json ?? [];
      if (existingRows.length < 6 && incomingRows.length > 0) {
        existing.sample_rows_json = [...existingRows, ...incomingRows].slice(0, 6);
      }
    }
  }

  return {
    nodes: outNodes,
    edges: Array.from(edgeMap.values()),
    clustersByNodeId,
    allClusters,
  };
}

/**
 * Multi-mode Attack Graph layout engine:
 *  - "swimlanes": 6 MITRE kill-chain columns with automatic multi-column wrapping inside dense lanes
 *  - "hierarchical": Sugiyama topological layers + 4-pass barycenter crossing reduction
 *  - "radial": Concentric hop rings around perimeter / seed entities
 *  - "clustered": Compact 2D community cards grouped by entity family & subnet
 */
export function computeGraphLayout(
  nodes: AttackGraphNode[],
  edges: AttackGraphEdge[],
  mode: GraphLayoutMode,
): LayoutResult {
  const positions = new Map<string, { x: number; y: number }>();
  const swimlanes: SwimlaneBackdrop[] = [];
  const radialRings: { cx: number; cy: number; radius: number; label: string }[] = [];

  if (nodes.length === 0) {
    return { positions, swimlanes, radialRings };
  }

  const CARD_W = 244;
  const CARD_H = 132;
  const GAP_X = 48;
  const GAP_Y = 34;

  if (mode === "swimlanes") {
    const byLane = new Map<number, AttackGraphNode[]>();
    for (const n of nodes) {
      const lIdx = classifySwimlaneIndex(n.kind);
      const bucket = byLane.get(lIdx) ?? [];
      bucket.push(n);
      byLane.set(lIdx, bucket);
    }

    const activeLanes = LANE_DEFS.filter((d) => (byLane.get(d.index)?.length ?? 0) > 0);
    const MAX_ROWS_PER_SUBCOL = 5;

    // Determine max lane height so all swimlane backdrop columns align cleanly top-to-bottom
    let maxRowsAcrossAll = 1;
    for (const ld of activeLanes) {
      const cnt = byLane.get(ld.index)!.length;
      const rows = Math.min(MAX_ROWS_PER_SUBCOL, cnt);
      if (rows > maxRowsAcrossAll) maxRowsAcrossAll = rows;
    }
    const uniformLaneInnerH = maxRowsAcrossAll * (CARD_H + GAP_Y) + 32;
    const laneTopY = 20;
    const headerH = 58;

    let cursorX = 40;
    for (const ld of activeLanes) {
      const laneNodes = [...byLane.get(ld.index)!].sort((a, b) => {
        const ra = RISK_SCORE[(a.risk_level ?? "low").toLowerCase()] ?? 1;
        const rb = RISK_SCORE[(b.risk_level ?? "low").toLowerCase()] ?? 1;
        if (ra !== rb) return rb - ra;
        const ta = Date.parse(a.first_seen_utc || "");
        const tb = Date.parse(b.first_seen_utc || "");
        if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return ta - tb;
        return nodeDisplayLabel(a).localeCompare(nodeDisplayLabel(b));
      });

      const subCols = Math.max(1, Math.ceil(laneNodes.length / MAX_ROWS_PER_SUBCOL));
      const rowsInThisLane = Math.ceil(laneNodes.length / subCols);
      const lanePadX = 24;
      const laneWidth = subCols * CARD_W + (subCols - 1) * GAP_X + lanePadX * 2;
      const laneTotalH = headerH + Math.max(uniformLaneInnerH, rowsInThisLane * (CARD_H + GAP_Y) + 28);

      swimlanes.push({
        laneIndex: ld.index,
        title: ld.title,
        subtitle: ld.subtitle,
        icon: ld.icon,
        accentHex: ld.accentHex,
        x: cursorX,
        y: laneTopY,
        width: laneWidth,
        height: laneTotalH,
        nodeCount: laneNodes.length,
      });

      const contentHeight = rowsInThisLane * CARD_H + Math.max(0, rowsInThisLane - 1) * GAP_Y;
      const startY =
        laneTopY + headerH + Math.max(20, Math.round((laneTotalH - headerH - contentHeight) / 2));

      laneNodes.forEach((n, idx) => {
        const sc = Math.floor(idx / rowsInThisLane);
        const r = idx % rowsInThisLane;
        positions.set(n.id, {
          x: cursorX + lanePadX + sc * (CARD_W + GAP_X),
          y: startY + r * (CARD_H + GAP_Y),
        });
      });

      cursorX += laneWidth + 188;
    }

    return { positions, swimlanes, radialRings };
  }

  if (mode === "hierarchical" || mode === "hierarchical_tb") {
    // Topological BFS layers + 4-pass Sugiyama barycenter crossing minimization (LR or TB)
    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    const inDeg = new Map<string, number>();
    const outAdj = new Map<string, string[]>();
    const inAdj = new Map<string, string[]>();
    for (const n of nodes) {
      inDeg.set(n.id, 0);
      outAdj.set(n.id, []);
      inAdj.set(n.id, []);
    }
    for (const e of edges) {
      const s = edgeSrc(e);
      const t = edgeDst(e);
      if (nodeMap.has(s) && nodeMap.has(t) && s !== t) {
        outAdj.get(s)!.push(t);
        inAdj.get(t)!.push(s);
        inDeg.set(t, (inDeg.get(t) ?? 0) + 1);
      }
    }

    const layerOf = new Map<string, number>();
    const roots = nodes.filter((n) => (inDeg.get(n.id) ?? 0) === 0 || n.kind === "external_ip");
    const q = (roots.length > 0 ? roots : [nodes[0]]).map((n) => n.id);
    for (const rId of q) layerOf.set(rId, 0);

    let head = 0;
    while (head < q.length) {
      const cur = q[head++];
      const d = layerOf.get(cur) ?? 0;
      for (const nxt of outAdj.get(cur) ?? []) {
        if (!layerOf.has(nxt) || (layerOf.get(nxt)! < d + 1 && d < 7)) {
          layerOf.set(nxt, Math.min(7, d + 1));
          if (q.length < nodes.length * 4) q.push(nxt);
        }
      }
    }
    for (const n of nodes) {
      if (!layerOf.has(n.id)) layerOf.set(n.id, classifySwimlaneIndex(n.kind));
    }

    const layers = new Map<number, string[]>();
    for (const n of nodes) {
      const l = layerOf.get(n.id) ?? 0;
      const arr = layers.get(l) ?? [];
      arr.push(n.id);
      layers.set(l, arr);
    }
    const sortedLayerKeys = Array.from(layers.keys()).sort((a, b) => a - b);

    // Barycenter passes to untangle crossing edges
    const orderRank = new Map<string, number>();
    sortedLayerKeys.forEach((lk) => {
      layers.get(lk)!.forEach((id, i) => orderRank.set(id, i));
    });
    for (let pass = 0; pass < 4; pass++) {
      for (let li = 1; li < sortedLayerKeys.length; li++) {
        const arr = layers.get(sortedLayerKeys[li])!;
        arr.sort((a, b) => {
          const pa = inAdj.get(a) ?? [];
          const pb = inAdj.get(b) ?? [];
          const ba = pa.length ? pa.reduce((s, x) => s + (orderRank.get(x) ?? 0), 0) / pa.length : (orderRank.get(a) ?? 0);
          const bb = pb.length ? pb.reduce((s, x) => s + (orderRank.get(x) ?? 0), 0) / pb.length : (orderRank.get(b) ?? 0);
          return ba - bb;
        });
        arr.forEach((id, idx) => orderRank.set(id, idx));
      }
    }

    if (mode === "hierarchical_tb") {
      const MAX_PER_ROW = 5;
      let curY = 40;
      for (const lk of sortedLayerKeys) {
        const ids = layers.get(lk)!;
        const subRows = Math.max(1, Math.ceil(ids.length / MAX_PER_ROW));
        const cols = Math.ceil(ids.length / subRows);
        const totalW = (cols - 1) * (CARD_W + GAP_X);
        ids.forEach((id, idx) => {
          const sr = Math.floor(idx / cols);
          const c = idx % cols;
          positions.set(id, {
            x: Math.round(c * (CARD_W + GAP_X) - totalW / 2 + 560),
            y: curY + sr * (CARD_H + GAP_Y),
          });
        });
        curY += subRows * (CARD_H + GAP_Y) + 74;
      }
      return { positions, swimlanes, radialRings };
    }

    const MAX_PER_COL = 7;
    let curX = 60;
    for (const lk of sortedLayerKeys) {
      const ids = layers.get(lk)!;
      const subCols = Math.max(1, Math.ceil(ids.length / MAX_PER_COL));
      const rows = Math.ceil(ids.length / subCols);
      const totalH = (rows - 1) * (CARD_H + GAP_Y);
      ids.forEach((id, idx) => {
        const sc = Math.floor(idx / rows);
        const r = idx % rows;
        positions.set(id, {
          x: curX + sc * (CARD_W + GAP_X),
          y: Math.round(r * (CARD_H + GAP_Y) - totalH / 2 + 320),
        });
      });
      curX += subCols * (CARD_W + GAP_X) + 188;
    }

    return { positions, swimlanes, radialRings };
  }

  if (mode === "radial") {
    const cx = 640;
    const cy = 420;
    const nodeIds = new Set(nodes.map((n) => n.id));
    const adj = new Map<string, string[]>();
    for (const n of nodes) adj.set(n.id, []);
    for (const e of edges) {
      const s = edgeSrc(e);
      const t = edgeDst(e);
      if (nodeIds.has(s) && nodeIds.has(t) && s !== t) {
        adj.get(s)!.push(t);
        adj.get(t)!.push(s);
      }
    }

    // Seed ring 0 with highest-degree or perimeter root node
    const sortedSeeds = [...nodes].sort((a, b) => {
      const degDiff = (adj.get(b.id)?.length ?? 0) - (adj.get(a.id)?.length ?? 0);
      if (degDiff !== 0) return degDiff;
      return classifySwimlaneIndex(a.kind) - classifySwimlaneIndex(b.kind);
    });
    const hopMap = new Map<string, number>();
    const rootId = sortedSeeds[0].id;
    hopMap.set(rootId, 0);
    const bfs = [rootId];
    let idx = 0;
    while (idx < bfs.length) {
      const cur = bfs[idx++];
      const h = hopMap.get(cur)!;
      for (const nb of adj.get(cur) ?? []) {
        if (!hopMap.has(nb)) {
          hopMap.set(nb, h + 1);
          bfs.push(nb);
        }
      }
    }
    for (const n of nodes) {
      if (!hopMap.has(n.id)) hopMap.set(n.id, 2);
    }

    const byRing = new Map<number, AttackGraphNode[]>();
    for (const n of nodes) {
      const r = hopMap.get(n.id) ?? 1;
      const list = byRing.get(r) ?? [];
      list.push(n);
      byRing.set(r, list);
    }

    for (const [ring, rNodes] of Array.from(byRing.entries()).sort((a, b) => a[0] - b[0])) {
      if (ring === 0 && rNodes.length === 1) {
        positions.set(rNodes[0].id, { x: cx - CARD_W / 2, y: cy - CARD_H / 2 });
        continue;
      }
      const minCircumference = rNodes.length * 250;
      const radius = Math.max(ring * 310, Math.round(minCircumference / (2 * Math.PI)));
      radialRings.push({
        cx,
        cy,
        radius,
        label: `Hop ${ring} (${rNodes.length})`,
      });
      rNodes.forEach((n, i) => {
        const angle = (2 * Math.PI * i) / rNodes.length - Math.PI / 2;
        positions.set(n.id, {
          x: Math.round(cx + radius * Math.cos(angle) - CARD_W / 2),
          y: Math.round(cy + radius * Math.sin(angle) - CARD_H / 2),
        });
      });
    }

    return { positions, swimlanes, radialRings };
  }

  // "clustered": Group by entity kind into clean 2D card islands
  const groups = new Map<number, AttackGraphNode[]>();
  for (const n of nodes) {
    const gIdx = classifySwimlaneIndex(n.kind);
    const arr = groups.get(gIdx) ?? [];
    arr.push(n);
    groups.set(gIdx, arr);
  }
  const activeGroups = LANE_DEFS.filter((d) => (groups.get(d.index)?.length ?? 0) > 0);
  const ISLAND_COLS = 2;
  activeGroups.forEach((gd, gOrder) => {
    const gNodes = groups.get(gd.index)!;
    const innerCols = Math.min(3, Math.max(1, Math.ceil(Math.sqrt(gNodes.length))));
    const islandCol = gOrder % ISLAND_COLS;
    const islandRow = Math.floor(gOrder / ISLAND_COLS);
    const baseX = 60 + islandCol * 860;
    const baseY = 60 + islandRow * 540;
    const rows = Math.ceil(gNodes.length / innerCols);

    swimlanes.push({
      laneIndex: gd.index,
      title: gd.title,
      subtitle: gd.subtitle,
      icon: gd.icon,
      accentHex: gd.accentHex,
      x: baseX - 24,
      y: baseY - 62,
      width: innerCols * (CARD_W + GAP_X) + 24,
      height: rows * (CARD_H + GAP_Y) + 74,
      nodeCount: gNodes.length,
    });

    gNodes.forEach((n, i) => {
      const c = i % innerCols;
      const r = Math.floor(i / innerCols);
      positions.set(n.id, {
        x: baseX + c * (CARD_W + GAP_X),
        y: baseY + r * (CARD_H + GAP_Y),
      });
    });
  });

  return { positions, swimlanes, radialRings };
}

/**
 * Shortest / Critical Attack Path finder between two nodes (or auto-detected highest-risk kill chain).
 */
export function findCausalPath(
  nodes: AttackGraphNode[],
  edges: AttackGraphEdge[],
  fromId: string,
  toId: string,
  severedNodeIds: Set<string> = new Set(),
): { nodeIds: Set<string>; edgeIds: Set<string>; orderedNodeIds: string[] } {
  const empty = { nodeIds: new Set<string>(), edgeIds: new Set<string>(), orderedNodeIds: [] };
  if (!fromId || !toId || fromId === toId || severedNodeIds.has(fromId) || severedNodeIds.has(toId)) {
    return empty;
  }

  const validIds = new Set(nodes.map((n) => n.id));
  if (!validIds.has(fromId) || !validIds.has(toId)) return empty;

  // Directed first, then undirected fallback so analysts can trace between any two related entities
  for (const allowReverse of [false, true]) {
    const adj = new Map<string, { next: string; edgeId: string }[]>();
    for (const n of nodes) adj.set(n.id, []);
    for (const e of edges) {
      const s = edgeSrc(e);
      const t = edgeDst(e);
      if (severedNodeIds.has(s) || severedNodeIds.has(t)) continue;
      if (adj.has(s) && adj.has(t)) {
        adj.get(s)!.push({ next: t, edgeId: e.id });
        if (allowReverse) adj.get(t)!.push({ next: s, edgeId: e.id });
      }
    }

    const prev = new Map<string, { parent: string; edgeId: string }>();
    const visited = new Set<string>([fromId]);
    const queue = [fromId];
    let head = 0;
    while (head < queue.length) {
      const cur = queue[head++];
      if (cur === toId) break;
      for (const step of adj.get(cur) ?? []) {
        if (!visited.has(step.next)) {
          visited.add(step.next);
          prev.set(step.next, { parent: cur, edgeId: step.edgeId });
          queue.push(step.next);
        }
      }
    }

    if (visited.has(toId)) {
      const orderedNodeIds: string[] = [toId];
      const edgeIds = new Set<string>();
      let cur = toId;
      while (cur !== fromId) {
        const p = prev.get(cur);
        if (!p) break;
        edgeIds.add(p.edgeId);
        orderedNodeIds.push(p.parent);
        cur = p.parent;
      }
      orderedNodeIds.reverse();
      return {
        nodeIds: new Set(orderedNodeIds),
        edgeIds,
        orderedNodeIds,
      };
    }
  }

  return empty;
}

export function findHighestRiskAttackPath(
  nodes: AttackGraphNode[],
  edges: AttackGraphEdge[],
  severedNodeIds: Set<string> = new Set(),
): { nodeIds: Set<string>; edgeIds: Set<string>; orderedNodeIds: string[]; fromId: string; toId: string } {
  const activeNodes = nodes.filter((n) => !severedNodeIds.has(n.id));
  if (activeNodes.length < 2 || edges.length === 0) {
    return { nodeIds: new Set(), edgeIds: new Set(), orderedNodeIds: [], fromId: "", toId: "" };
  }

  const entryCandidates = activeNodes.filter((n) => classifySwimlaneIndex(n.kind) === 0);
  const entries = entryCandidates.length > 0 ? entryCandidates : [activeNodes[0]];
  const targets = [...activeNodes]
    .filter((n) => classifySwimlaneIndex(n.kind) >= 3)
    .sort((a, b) => {
      const ra = RISK_SCORE[(a.risk_level ?? "low").toLowerCase()] ?? 1;
      const rb = RISK_SCORE[(b.risk_level ?? "low").toLowerCase()] ?? 1;
      if (ra !== rb) return rb - ra;
      return classifySwimlaneIndex(b.kind) - classifySwimlaneIndex(a.kind);
    });
  const targetPool = targets.length > 0 ? targets : activeNodes.slice(-3);

  let best: { nodeIds: Set<string>; edgeIds: Set<string>; orderedNodeIds: string[]; fromId: string; toId: string; score: number } = {
    nodeIds: new Set(),
    edgeIds: new Set(),
    orderedNodeIds: [],
    fromId: "",
    toId: "",
    score: -1,
  };

  for (const en of entries.slice(0, 8)) {
    for (const tg of targetPool.slice(0, 8)) {
      if (en.id === tg.id) continue;
      const res = findCausalPath(nodes, edges, en.id, tg.id, severedNodeIds);
      if (res.orderedNodeIds.length >= 2) {
        const riskBonus = RISK_SCORE[(tg.risk_level ?? "low").toLowerCase()] ?? 1;
        const score = res.orderedNodeIds.length * 10 + riskBonus * 5 + classifySwimlaneIndex(tg.kind) * 3;
        if (score > best.score) {
          best = { ...res, fromId: en.id, toId: tg.id, score };
        }
      }
    }
  }

  return best;
}

/**
 * Computes betweenness/reach chokepoint scores and simulates "What-If Containment" when nodes are severed.
 */
export function evaluateChokepointsAndSimulation(
  nodes: AttackGraphNode[],
  edges: AttackGraphEdge[],
  severedNodeIds: Set<string>,
): {
  chokepoints: Map<string, ChokepointInfo>;
  simulation: SimulationState;
} {
  const chokepoints = new Map<string, ChokepointInfo>();
  if (edges.length === 0 || nodes.length <= 1) {
    return {
      chokepoints,
      simulation: {
        severedNodeIds,
        containedNodeIds: new Set(),
        stillExposedNodeIds: new Set(),
        blockedEdgeIds: new Set(),
        containmentPct: 0,
      },
    };
  }

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const adj = new Map<string, { next: string; edgeId: string }[]>();
  const inDegree = new Map<string, number>();
  for (const n of nodes) {
    adj.set(n.id, []);
    inDegree.set(n.id, 0);
  }
  for (const e of edges) {
    const s = edgeSrc(e);
    const t = edgeDst(e);
    if (nodeMap.has(s) && nodeMap.has(t) && s !== t) {
      adj.get(s)!.push({ next: t, edgeId: e.id });
      inDegree.set(t, (inDegree.get(t) ?? 0) + 1);
    }
  }

  const entries = nodes.filter((n) => classifySwimlaneIndex(n.kind) === 0);
  const rootFallbacks = nodes.filter(
    (n) => (n.kind || "").toLowerCase() !== "alert" && (inDegree.get(n.id) ?? 0) === 0,
  );
  const entryIds = (
    entries.length > 0 ? entries : rootFallbacks.length > 0 ? rootFallbacks : nodes.slice(0, 1)
  ).map((n) => n.id);

  function reachableDownstream(blocked: Set<string>): Set<string> {
    const visited = new Set<string>();
    const q: string[] = [];
    for (const eid of entryIds) {
      if (!blocked.has(eid)) {
        visited.add(eid);
        q.push(eid);
      }
    }
    let h = 0;
    while (h < q.length) {
      const cur = q[h++];
      for (const step of adj.get(cur) ?? []) {
        if (!blocked.has(step.next) && !visited.has(step.next)) {
          visited.add(step.next);
          q.push(step.next);
        }
      }
    }
    return visited;
  }

  const baselineReach = reachableDownstream(new Set());
  const baselineTargets = Array.from(baselineReach).filter((id) => {
    const n = nodeMap.get(id);
    if (!n || (n.kind || "").toLowerCase() === "alert") return false;
    return classifySwimlaneIndex(n.kind) >= 1 && !entryIds.includes(id);
  });
  const totalBaselineTargets = Math.max(1, baselineTargets.length);

  // Chokepoint impact if each individual node is isolated/revoked (excluding the node itself & alert detections)
  let maxPct = 0;
  let topId = "";
  for (const n of nodes) {
    if ((n.kind || "").toLowerCase() === "alert") {
      chokepoints.set(n.id, {
        nodeId: n.id,
        downstreamCount: 0,
        severedPathsPct: 0,
        isTopChokepoint: false,
      });
      continue;
    }
    const afterCut = reachableDownstream(new Set([n.id]));
    const peerTargets = baselineTargets.filter((tid) => tid !== n.id);
    const remainingTargets = peerTargets.filter((tid) => afterCut.has(tid));
    const cutCount = Math.max(0, peerTargets.length - remainingTargets.length);
    const pct = peerTargets.length > 0 ? Math.round((cutCount / Math.max(1, peerTargets.length)) * 100) : 0;
    if (pct > maxPct && cutCount > 0 && classifySwimlaneIndex(n.kind) >= 0 && classifySwimlaneIndex(n.kind) <= 4) {
      maxPct = pct;
      topId = n.id;
    }
    chokepoints.set(n.id, {
      nodeId: n.id,
      downstreamCount: cutCount,
      severedPathsPct: pct,
      isTopChokepoint: false,
    });
  }
  if (topId && maxPct >= 20) {
    const top = chokepoints.get(topId)!;
    top.isTopChokepoint = true;
  }

  // Active What-If Simulation state
  const currentReach = reachableDownstream(severedNodeIds);
  const containedNodeIds = new Set<string>();
  const stillExposedNodeIds = new Set<string>();
  for (const tid of baselineTargets) {
    if (severedNodeIds.has(tid)) continue;
    if (!currentReach.has(tid)) containedNodeIds.add(tid);
    else stillExposedNodeIds.add(tid);
  }
  const blockedEdgeIds = new Set<string>();
  for (const e of edges) {
    const s = edgeSrc(e);
    const t = edgeDst(e);
    if (severedNodeIds.has(s) || severedNodeIds.has(t) || containedNodeIds.has(s) || containedNodeIds.has(t)) {
      blockedEdgeIds.add(e.id);
    }
  }
  const severedCount = baselineTargets.filter((tid) => severedNodeIds.has(tid) || containedNodeIds.has(tid)).length;
  const containmentPct =
    severedNodeIds.size > 0 && baselineTargets.length > 0
      ? Math.round((severedCount / totalBaselineTargets) * 100)
      : 0;

  return {
    chokepoints,
    simulation: {
      severedNodeIds,
      containedNodeIds,
      stillExposedNodeIds,
      blockedEdgeIds,
      containmentPct,
    },
  };
}
