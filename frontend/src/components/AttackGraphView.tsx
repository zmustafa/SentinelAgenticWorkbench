import { memo, useCallback, useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  getSmoothStepPath,
  type Edge,
  type EdgeProps,
  type EdgeTypes,
  type Node,
  type NodeProps,
  type NodeTypes,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  api,
  type AttackGraphDetail,
  type AttackGraphEdge,
  type AttackGraphNode,
  type AttackGraphSummary,
  type HostBlastRadiusResponse,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { useRecentItem } from "./RecentItems";
import { formatError, formatTimestamp } from "../utils/format";

type NodeKindVisual = {
  categoryLabel: string;
  icon: string;
  accent: string;
  bgDark: string;
  borderDark: string;
  badgeCls: string;
  stageRank: number;
};

function getNodeVisual(kindRaw: string | undefined, riskRaw: string | undefined): NodeKindVisual {
  const k = (kindRaw ?? "").toLowerCase();
  const r = (riskRaw ?? "").toLowerCase();

  if (k === "external_ip") {
    const isCritical = r === "critical" || r === "high";
    const isBenign = r === "benign_context" || r === "low";
    return {
      categoryLabel: "External IP",
      icon: "🌐",
      accent: isBenign ? "#38bdf8" : isCritical ? "#f43f5e" : "#fb923c",
      bgDark: isBenign ? "rgba(12, 74, 110, 0.88)" : "rgba(76, 5, 25, 0.9)",
      borderDark: isBenign ? "#38bdf8" : "#f43f5e",
      badgeCls: isBenign
        ? "border-sky-400/40 bg-sky-500/20 text-sky-200"
        : "border-rose-400/50 bg-rose-500/25 text-rose-100",
      stageRank: 0,
    };
  }
  if (k === "internal_ip" || k === "host_vm" || k === "ec2" || k === "vm" || k === "host") {
    return {
      categoryLabel: k === "internal_ip" ? "Internal IP" : "Host / EC2 / VM",
      icon: "🖥️",
      accent: "#10b981",
      bgDark: "rgba(6, 78, 59, 0.88)",
      borderDark: "#10b981",
      badgeCls: "border-emerald-400/40 bg-emerald-500/20 text-emerald-100",
      stageRank: 1,
    };
  }
  if (k === "process") {
    return {
      categoryLabel: "Process",
      icon: "⚙️",
      accent: "#d946ef",
      bgDark: "rgba(74, 4, 78, 0.88)",
      borderDark: "#e879f9",
      badgeCls: "border-fuchsia-400/40 bg-fuchsia-500/20 text-fuchsia-100",
      stageRank: 2,
    };
  }
  if (k === "aws_iam_role" || k === "iam_role") {
    return {
      categoryLabel: "AWS IAM Role",
      icon: "🔑",
      accent: "#f59e0b",
      bgDark: "rgba(120, 53, 15, 0.88)",
      borderDark: "#fbbf24",
      badgeCls: "border-amber-400/40 bg-amber-500/20 text-amber-100",
      stageRank: 3,
    };
  }
  if (k === "user" || k === "service_principal") {
    return {
      categoryLabel: k === "service_principal" ? "Service Principal" : "Entra User / UPN",
      icon: k === "service_principal" ? "🤖" : "🔐",
      accent: "#8b5cf6",
      bgDark: "rgba(46, 16, 101, 0.88)",
      borderDark: "#a78bfa",
      badgeCls: "border-violet-400/40 bg-violet-500/20 text-violet-100",
      stageRank: 4,
    };
  }
  if (k === "cloud_resource" || k === "key_vault" || k === "s3_bucket") {
    return {
      categoryLabel: "Cloud Resource",
      icon: "☁️",
      accent: "#0ea5e9",
      bgDark: "rgba(12, 74, 110, 0.9)",
      borderDark: "#38bdf8",
      badgeCls: "border-sky-400/40 bg-sky-500/20 text-sky-100",
      stageRank: 5,
    };
  }
  if (k === "alert") {
    return {
      categoryLabel: "Security Alert",
      icon: "🚨",
      accent: "#ef4444",
      bgDark: "rgba(127, 29, 29, 0.9)",
      borderDark: "#f87171",
      badgeCls: "border-red-400/40 bg-red-500/25 text-red-100",
      stageRank: 6,
    };
  }
  return {
    categoryLabel: kindRaw ? kindRaw.replace(/_/g, " ") : "Entity",
    icon: "🧬",
    accent: "#14b8a6",
    bgDark: "rgba(15, 23, 42, 0.92)",
    borderDark: "#2dd4bf",
    badgeCls: "border-teal-400/40 bg-teal-500/20 text-teal-100",
    stageRank: 3,
  };
}

function getEdgeStyleByVerb(verbRaw: string | undefined): {
  stroke: string;
  pillBg: string;
  pillText: string;
  dashed: boolean;
  icon: string;
} {
  const v = (verbRaw ?? "").toLowerCase();
  if (v === "scanned" || v.includes("scan") || v.includes("probe")) {
    return {
      stroke: "#94a3b8",
      pillBg: "rgba(30, 41, 59, 0.95)",
      pillText: "#cbd5e1",
      dashed: true,
      icon: "📡",
    };
  }
  if (v === "accepted_flow" || v.includes("flow") || v.includes("connect")) {
    return {
      stroke: "#22d3ee",
      pillBg: "rgba(8, 51, 68, 0.95)",
      pillText: "#a5f3fc",
      dashed: false,
      icon: "⇄",
    };
  }
  if (v === "spawned" || v.includes("exec")) {
    return {
      stroke: "#e879f9",
      pillBg: "rgba(74, 4, 78, 0.95)",
      pillText: "#f5d0fe",
      dashed: false,
      icon: "⚡",
    };
  }
  if (v === "assumed_role" || v.includes("role") || v.includes("sts")) {
    return {
      stroke: "#fbbf24",
      pillBg: "rgba(120, 53, 15, 0.95)",
      pillText: "#fde68a",
      dashed: false,
      icon: "🔑",
    };
  }
  if (v === "signed_in_as" || v.includes("sign_in") || v.includes("auth")) {
    return {
      stroke: "#a78bfa",
      pillBg: "rgba(46, 16, 101, 0.95)",
      pillText: "#ddd6fe",
      dashed: false,
      icon: "🔐",
    };
  }
  if (v === "read_secret" || v.includes("secret") || v.includes("exfil") || v.includes("get_object")) {
    return {
      stroke: "#fb7185",
      pillBg: "rgba(136, 19, 55, 0.95)",
      pillText: "#fecdd3",
      dashed: false,
      icon: "🗝️",
    };
  }
  if (v === "triggered_alert" || v.includes("alert")) {
    return {
      stroke: "#f87171",
      pillBg: "rgba(127, 29, 29, 0.95)",
      pillText: "#fecaca",
      dashed: true,
      icon: "🚨",
    };
  }
  return {
    stroke: "#60a5fa",
    pillBg: "rgba(30, 58, 138, 0.95)",
    pillText: "#bfdbfe",
    dashed: false,
    icon: "→",
  };
}

function resolveNodeLabel(n: AttackGraphNode): string {
  if (n.label && n.label.trim()) return n.label.trim();
  if (n.display_name && n.display_name.trim()) return n.display_name.trim();
  if (n.value && n.value.trim()) return n.value.trim();
  const idx = n.id.indexOf(":");
  return idx >= 0 ? n.id.slice(idx + 1) : n.id;
}

function resolveEdgeSource(e: AttackGraphEdge): string {
  return e.source_node_id || e.source || "";
}

function resolveEdgeTarget(e: AttackGraphEdge): string {
  return e.target_node_id || e.target || "";
}

type SocNodeData = {
  [key: string]: unknown;
  rawNode: AttackGraphNode;
  displayLabel: string;
  visual: NodeKindVisual;
  dimmed: boolean;
  isCurrentStep: boolean;
  isSelected: boolean;
};

type SocFlowNode = Node<SocNodeData, "socEntity">;

type SocEdgeData = {
  [key: string]: unknown;
  rawEdge: AttackGraphEdge;
  dimmed: boolean;
  isCurrentStep: boolean;
  isSelected: boolean;
  onSelectEdge: (edgeId: string) => void;
};

type SocFlowEdge = Edge<SocEdgeData, "socCausal">;

const SocEntityNode = memo(function SocEntityNode({ data }: NodeProps<SocFlowNode>) {
  const { rawNode, displayLabel, visual, dimmed, isCurrentStep, isSelected } = data;
  const risk = (rawNode.risk_level ?? "medium").toLowerCase();
  const isHighRisk = risk === "critical" || risk === "high";
  const badges = Array.isArray(rawNode.badges) ? rawNode.badges : [];
  const geo = rawNode.geo;

  return (
    <div
      style={{
        background: visual.bgDark,
        borderColor: isSelected ? "#ffffff" : visual.borderDark,
        boxShadow: isSelected
          ? `0 0 0 3px ${visual.accent}, 0 14px 30px rgba(0,0,0,0.55)`
          : isCurrentStep
            ? `0 0 0 3px ${visual.accent}, 0 0 26px ${visual.accent}`
            : isHighRisk && rawNode.kind === "external_ip"
              ? `0 0 22px rgba(244, 63, 94, 0.45)`
              : "0 8px 20px rgba(0, 0, 0, 0.4)",
        opacity: dimmed ? 0.22 : 1,
      }}
      className="relative w-[238px] rounded-2xl border-2 px-3.5 py-2.5 text-left text-white transition-all duration-200"
    >
      {/* Pulsing perimeter halo on high-risk External IP or active replay step */}
      {!dimmed && (isCurrentStep || (rawNode.kind === "external_ip" && isHighRisk)) && (
        <span
          style={{ borderColor: visual.accent }}
          className="pointer-events-none absolute -inset-1.5 animate-pulse rounded-2xl border opacity-65"
        />
      )}

      <Handle
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border-2 !border-slate-900 !bg-slate-200"
      />

      <div className="flex items-center justify-between gap-1.5">
        <span
          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[9px] font-bold uppercase tracking-wider ${visual.badgeCls}`}
        >
          <span aria-hidden>{visual.icon}</span>
          <span>{visual.categoryLabel}</span>
        </span>

        {rawNode.risk_level && (
          <span
            className={`rounded-sm px-1.5 py-0.5 text-[9px] font-extrabold uppercase ${
              risk === "critical" || risk === "high"
                ? "bg-rose-500/30 text-rose-100"
                : risk === "medium"
                  ? "bg-amber-500/30 text-amber-100"
                  : "bg-slate-700/80 text-slate-200"
            }`}
          >
            {rawNode.risk_level.replace(/_/g, " ")}
          </span>
        )}
      </div>

      <div className="mt-1.5 truncate font-mono text-xs font-bold text-white" title={displayLabel}>
        {displayLabel}
      </div>

      {geo && (geo.country_iso2 || geo.country || geo.asn) && (
        <div className="mt-1 flex flex-wrap items-center gap-1 text-[10px] text-slate-200">
          {(geo.country_iso2 || geo.country) && (
            <span className="rounded-sm bg-black/35 px-1.5 py-0.5 font-semibold">
              🌍 {geo.country_iso2 || geo.country}
              {geo.city ? ` · ${geo.city}` : ""}
            </span>
          )}
          {geo.asn && (
            <span className="rounded-sm bg-black/35 px-1.5 py-0.5 font-mono text-[9px] text-slate-300">
              ASN {String(geo.asn).replace(/^AS/i, "")}
            </span>
          )}
        </div>
      )}

      {badges.length > 0 && (
        <div className="mt-1.5 flex flex-wrap gap-1">
          {badges.slice(0, 2).map((b, i) => (
            <span
              key={i}
              className="max-w-full truncate rounded-sm border border-white/15 bg-black/30 px-1.5 py-0.5 text-[9px] font-medium text-slate-100"
              title={b}
            >
              {b}
            </span>
          ))}
          {badges.length > 2 && (
            <span className="rounded-sm bg-black/30 px-1 py-0.5 text-[9px] text-slate-300">
              +{badges.length - 2}
            </span>
          )}
        </div>
      )}

      <Handle
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border-2 !border-slate-900 !bg-slate-200"
      />
    </div>
  );
});

const SocCausalEdge = memo(function SocCausalEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  data,
}: EdgeProps<SocFlowEdge>) {
  const [edgePath, labelX, labelY] = getSmoothStepPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
    borderRadius: 16,
  });

  const rawEdge = data?.rawEdge;
  const verb = rawEdge?.verb || rawEdge?.label || "related_to";
  const styleMeta = getEdgeStyleByVerb(verb);
  const dimmed = Boolean(data?.dimmed);
  const isCurrentStep = Boolean(data?.isCurrentStep);
  const isSelected = Boolean(data?.isSelected);

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke: isSelected ? "#ffffff" : styleMeta.stroke,
          strokeWidth: isSelected || isCurrentStep ? 3 : 2,
          strokeDasharray: styleMeta.dashed ? "6 4" : undefined,
          opacity: dimmed ? 0.16 : 1,
        }}
      />
      <EdgeLabelRenderer>
        <button
          type="button"
          onClick={(evt) => {
            evt.stopPropagation();
            data?.onSelectEdge(id);
          }}
          style={{
            position: "absolute",
            transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
            pointerEvents: "all",
            background: styleMeta.pillBg,
            color: styleMeta.pillText,
            borderColor: isSelected ? "#ffffff" : styleMeta.stroke,
            opacity: dimmed ? 0.2 : 1,
          }}
          className="nodrag nopan rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold shadow-md transition hover:scale-105"
        >
          <span>{styleMeta.icon} </span>
          <span>{verb}</span>
          {rawEdge?.volume_label && (
            <span className="ml-1 hidden font-sans text-[9px] font-normal opacity-85 sm:inline">
              · {rawEdge.volume_label}
            </span>
          )}
        </button>
      </EdgeLabelRenderer>
    </>
  );
});

const NODE_TYPES: NodeTypes = {
  socEntity: SocEntityNode,
};

const EDGE_TYPES: EdgeTypes = {
  socCausal: SocCausalEdge,
};

function computeAttackGraphPositions(
  nodes: AttackGraphNode[],
  edges: AttackGraphEdge[],
): Map<string, { x: number; y: number }> {
  const positions = new Map<string, { x: number; y: number }>();
  if (nodes.length === 0) return positions;

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const inDegree = new Map<string, number>();
  const adjacency = new Map<string, string[]>();

  for (const n of nodes) {
    inDegree.set(n.id, 0);
    adjacency.set(n.id, []);
  }
  for (const e of edges) {
    const s = resolveEdgeSource(e);
    const t = resolveEdgeTarget(e);
    if (nodeMap.has(s) && nodeMap.has(t) && s !== t) {
      adjacency.get(s)!.push(t);
      inDegree.set(t, (inDegree.get(t) ?? 0) + 1);
    }
  }

  // BFS topological depth from perimeter / root nodes
  const stageByNode = new Map<string, number>();
  const roots = nodes.filter(
    (n) => (inDegree.get(n.id) ?? 0) === 0 || n.kind === "external_ip",
  );
  const queue: string[] = (roots.length > 0 ? roots : [nodes[0]]).map((n) => n.id);
  for (const rId of queue) {
    stageByNode.set(rId, nKindBaseStage(nodeMap.get(rId)));
  }

  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++];
    const curStage = stageByNode.get(cur) ?? 0;
    for (const nxt of adjacency.get(cur) ?? []) {
      const candidate = Math.min(7, curStage + 1);
      if (!stageByNode.has(nxt) || (stageByNode.get(nxt)! < candidate && candidate <= 6)) {
        stageByNode.set(nxt, candidate);
        if (queue.length < nodes.length * 4) queue.push(nxt);
      }
    }
  }

  for (const n of nodes) {
    if (!stageByNode.has(n.id)) {
      stageByNode.set(n.id, getNodeVisual(n.kind, n.risk_level).stageRank);
    }
  }

  // Group by stage column and center vertically
  const columns = new Map<number, AttackGraphNode[]>();
  for (const n of nodes) {
    const col = stageByNode.get(n.id) ?? 0;
    const list = columns.get(col) ?? [];
    list.push(n);
    columns.set(col, list);
  }

  const sortedCols = Array.from(columns.keys()).sort((a, b) => a - b);
  sortedCols.forEach((colKey, colIndex) => {
    const colNodes = columns.get(colKey)!;
    colNodes.sort((a, b) => {
      const ta = Date.parse(a.first_seen_utc || "");
      const tb = Date.parse(b.first_seen_utc || "");
      if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return ta - tb;
      return a.id.localeCompare(b.id);
    });
    const totalHeight = (colNodes.length - 1) * 162;
    colNodes.forEach((n, rowIndex) => {
      positions.set(n.id, {
        x: 60 + colIndex * 315,
        y: 220 - totalHeight / 2 + rowIndex * 162,
      });
    });
  });

  return positions;
}

function nKindBaseStage(n: AttackGraphNode | undefined): number {
  if (!n) return 0;
  return n.kind === "external_ip" ? 0 : Math.min(2, getNodeVisual(n.kind, n.risk_level).stageRank);
}

export function AttackGraphPanel() {
  const { focusId } = useParams<{ focusId?: string }>();
  const location = useLocation();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();

  const canChat = isAdmin || has("chat.use");
  const canWarRoom = isAdmin || has("warroom.run");
  const canDemo = isAdmin || has("demo.manage") || has("connections.manage");

  const [selectedWorkspaceId, setSelectedWorkspaceId] = useState<string>("");
  const [buildIndicator, setBuildIndicator] = useState<string>("198.51.100.77");
  const [buildIncident, setBuildIncident] = useState<string>("");
  const [buildTitle, setBuildTitle] = useState<string>("");
  const [builderOpen, setBuilderOpen] = useState<boolean>(false);
  const [building, setBuilding] = useState<boolean>(false);
  const [loadingDemo, setLoadingDemo] = useState<boolean>(false);
  const [expandingNodeId, setExpandingNodeId] = useState<string>("");
  const [expandLookback, setExpandLookback] = useState<string>("7d");
  const [statusBanner, setStatusBanner] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string>("");

  // Selection state for right-side Evidence Inspector Drawer
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [tracingIamNodeId, setTracingIamNodeId] = useState<string>("");
  const [hostIamTrace, setHostIamTrace] = useState<HostBlastRadiusResponse | null>(null);
  const [hostIamError, setHostIamError] = useState<string>("");

  // Chronological Time-Scrubber Replay state
  const [replayStepIndex, setReplayStepIndex] = useState<number>(-1); // -1 = show full timeline
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [playbackMs, setPlaybackMs] = useState<number>(1100);
  const [hideFutureHops, setHideFutureHops] = useState<boolean>(false);

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });

  const graphsQ = useQuery({
    queryKey: ["attackGraphs"],
    queryFn: () => api.attackGraphs(),
    staleTime: 15_000,
    retry: false,
  });

  const workspaces = workspacesQ.data?.workspaces ?? [];
  const savedGraphs: AttackGraphSummary[] = graphsQ.data?.graphs ?? [];

  useEffect(() => {
    if (!selectedWorkspaceId && workspaces.length > 0) {
      const def = workspaces.find((w) => w.is_default) ?? workspaces.find((w) => w.is_demo) ?? workspaces[0];
      if (def) setSelectedWorkspaceId(def.id);
    }
  }, [selectedWorkspaceId, workspaces]);

  useEffect(() => {
    const sp = new URLSearchParams(location.search);
    const ind = sp.get("indicator");
    const inc = sp.get("incident");
    if (ind) {
      setBuildIndicator(ind);
      setBuilderOpen(true);
    }
    if (inc) {
      setBuildIncident(inc.replace(/^#/, ""));
      setBuilderOpen(true);
    }
  }, [location.search]);

  const effectiveGraphId = focusId || savedGraphs[0]?.id || "";

  const graphDetailQ = useQuery({
    queryKey: ["attackGraph", effectiveGraphId],
    queryFn: () => api.attackGraph(effectiveGraphId),
    enabled: Boolean(effectiveGraphId),
    staleTime: 15_000,
    retry: false,
  });

  const graph: AttackGraphDetail | undefined = graphDetailQ.data?.graph;

  useRecentItem(
    focusId && graph
      ? {
          kind: "graph",
          item_key: graph.id,
          title: graph.title || "Attack Graph",
          subtitle: `${graph.nodes_json?.length ?? 0} entities · ${graph.edges_json?.length ?? 0} causal edges`,
          route: `/graph/${graph.id}`,
          connection_id: graph.workspace_id,
          workload_id: null,
        }
      : null,
  );

  // Reset replay & selection when switching graphs, auto-selecting first external IP or first node
  useEffect(() => {
    setIsPlaying(false);
    setReplayStepIndex(-1);
    if (graph?.nodes_json?.length) {
      const perimeter =
        graph.nodes_json.find((n) => n.kind === "external_ip") ?? graph.nodes_json[0];
      setSelectedNodeId(perimeter.id);
      setSelectedEdgeId(null);
    } else {
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
    }
  }, [graph?.id, graph?.nodes_json]);

  const rawNodes: AttackGraphNode[] = useMemo(
    () => (Array.isArray(graph?.nodes_json) ? graph.nodes_json : []),
    [graph?.nodes_json],
  );
  const rawEdges: AttackGraphEdge[] = useMemo(
    () => (Array.isArray(graph?.edges_json) ? graph.edges_json : []),
    [graph?.edges_json],
  );

  // Ordered chronological replay checkpoints across [time_min_utc ... time_max_utc]
  const replayTimeline = useMemo(() => {
    const stamps = new Map<number, string>();
    const addIso = (iso: string | null | undefined, label: string) => {
      if (!iso) return;
      const ms = Date.parse(iso);
      if (!Number.isFinite(ms)) return;
      if (!stamps.has(ms)) stamps.set(ms, label);
    };

    addIso(graph?.time_min_utc, "Window start");
    for (const n of rawNodes) {
      addIso(n.first_seen_utc, `${resolveNodeLabel(n)} first seen`);
    }
    for (const e of rawEdges) {
      addIso(e.timestamp_utc, `${e.verb}${e.source_table ? ` (${e.source_table})` : ""}`);
    }
    addIso(graph?.time_max_utc, "Latest activity");

    return Array.from(stamps.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([ms, description]) => ({
        ms,
        iso: new Date(ms).toISOString(),
        description,
      }));
  }, [graph?.time_min_utc, graph?.time_max_utc, rawNodes, rawEdges]);

  const effectiveCursorIndex =
    replayTimeline.length === 0
      ? -1
      : replayStepIndex < 0 || replayStepIndex >= replayTimeline.length
        ? replayTimeline.length - 1
        : replayStepIndex;

  const cursorCheckpoint =
    effectiveCursorIndex >= 0 ? replayTimeline[effectiveCursorIndex] : null;
  const isScrubbing =
    replayStepIndex >= 0 && replayStepIndex < replayTimeline.length - 1;

  // Auto-advance timer while playing
  useEffect(() => {
    if (!isPlaying || replayTimeline.length <= 1) return;
    const timer = window.setInterval(() => {
      setReplayStepIndex((prev) => {
        const next = prev < 0 ? 0 : prev + 1;
        if (next >= replayTimeline.length - 1) {
          setIsPlaying(false);
          return replayTimeline.length - 1;
        }
        return next;
      });
    }, playbackMs);
    return () => window.clearInterval(timer);
  }, [isPlaying, playbackMs, replayTimeline.length]);

  const layoutMap = useMemo(
    () => computeAttackGraphPositions(rawNodes, rawEdges),
    [rawNodes, rawEdges],
  );

  const handleSelectEdge = useCallback((edgeId: string) => {
    setSelectedEdgeId(edgeId);
    setSelectedNodeId(null);
  }, []);

  const { flowNodes, flowEdges } = useMemo(() => {
    const cursorMs = cursorCheckpoint?.ms ?? Infinity;
    const prevMs =
      effectiveCursorIndex > 0 ? replayTimeline[effectiveCursorIndex - 1].ms : -Infinity;

    // Determine earliest timestamp per node (from first_seen_utc or incident edges)
    const nodeEarliestMs = new Map<string, number>();
    for (const n of rawNodes) {
      const t = Date.parse(n.first_seen_utc || "");
      if (Number.isFinite(t)) nodeEarliestMs.set(n.id, t);
    }
    for (const e of rawEdges) {
      const t = Date.parse(e.timestamp_utc || "");
      if (!Number.isFinite(t)) continue;
      for (const nid of [resolveEdgeSource(e), resolveEdgeTarget(e)]) {
        const existing = nodeEarliestMs.get(nid);
        if (existing === undefined || t < existing) nodeEarliestMs.set(nid, t);
      }
    }

    const builtNodes: SocFlowNode[] = [];
    const visibleNodeIds = new Set<string>();

    for (const n of rawNodes) {
      const t = nodeEarliestMs.get(n.id);
      const inFuture =
        (isScrubbing || isPlaying) && t !== undefined && Number.isFinite(cursorMs) && t > cursorMs;
      if (inFuture && hideFutureHops) continue;

      const isCurrentStep =
        (isScrubbing || isPlaying) &&
        t !== undefined &&
        t <= cursorMs &&
        t > prevMs;

      visibleNodeIds.add(n.id);
      builtNodes.push({
        id: n.id,
        type: "socEntity",
        position: layoutMap.get(n.id) ?? { x: 80, y: 120 },
        data: {
          rawNode: n,
          displayLabel: resolveNodeLabel(n),
          visual: getNodeVisual(n.kind, n.risk_level),
          dimmed: inFuture,
          isCurrentStep,
          isSelected: selectedNodeId === n.id,
        },
      });
    }

    const builtEdges: SocFlowEdge[] = [];
    for (const e of rawEdges) {
      const source = resolveEdgeSource(e);
      const target = resolveEdgeTarget(e);
      if (!visibleNodeIds.has(source) || !visibleNodeIds.has(target)) continue;

      const t = Date.parse(e.timestamp_utc || "");
      const inFuture =
        (isScrubbing || isPlaying) && Number.isFinite(t) && Number.isFinite(cursorMs) && t > cursorMs;
      if (inFuture && hideFutureHops) continue;

      const isCurrentStep =
        (isScrubbing || isPlaying) && Number.isFinite(t) && t <= cursorMs && t > prevMs;
      const styleMeta = getEdgeStyleByVerb(e.verb);

      builtEdges.push({
        id: e.id,
        source,
        target,
        type: "socCausal",
        animated: !inFuture && (!styleMeta.dashed || isCurrentStep),
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: selectedEdgeId === e.id ? "#ffffff" : styleMeta.stroke,
          width: 18,
          height: 18,
        },
        data: {
          rawEdge: e,
          dimmed: inFuture,
          isCurrentStep,
          isSelected: selectedEdgeId === e.id,
          onSelectEdge: handleSelectEdge,
        },
      });
    }

    return { flowNodes: builtNodes, flowEdges: builtEdges };
  }, [
    cursorCheckpoint?.ms,
    effectiveCursorIndex,
    handleSelectEdge,
    hideFutureHops,
    isPlaying,
    isScrubbing,
    layoutMap,
    rawEdges,
    rawNodes,
    replayTimeline,
    selectedEdgeId,
    selectedNodeId,
  ]);

  const inspectedNode = useMemo(
    () => (selectedNodeId ? rawNodes.find((n) => n.id === selectedNodeId) ?? null : null),
    [rawNodes, selectedNodeId],
  );

  const inspectedEdge = useMemo(
    () => (selectedEdgeId ? rawEdges.find((e) => e.id === selectedEdgeId) ?? null : null),
    [rawEdges, selectedEdgeId],
  );

  const connectedEdgesForInspectedNode = useMemo(() => {
    if (!inspectedNode) return [];
    return rawEdges.filter(
      (e) =>
        resolveEdgeSource(e) === inspectedNode.id ||
        resolveEdgeTarget(e) === inspectedNode.id,
    );
  }, [inspectedNode, rawEdges]);

  async function handleBuildGraph(e?: React.FormEvent) {
    e?.preventDefault();
    if (building) return;
    const ind = buildIndicator.trim();
    const incNum = buildIncident.trim()
      ? Number.parseInt(buildIncident.trim().replace(/^#/, ""), 10)
      : undefined;
    if (!ind && !incNum) {
      setErrorMsg("Provide an indicator (IP, UPN, Host, ARN) or a Sentinel Incident # to build an Attack Graph.");
      return;
    }
    setBuilding(true);
    setErrorMsg("");
    setStatusBanner("");
    try {
      const res = await api.buildAttackGraph({
        workspace_id: selectedWorkspaceId || undefined,
        ...(ind ? { indicator: ind } : {}),
        ...(incNum && Number.isFinite(incNum) ? { incident_number: incNum } : {}),
        ...(buildTitle.trim() ? { title: buildTitle.trim() } : {}),
      });
      qc.setQueryData(["attackGraph", res.graph.id], res);
      await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
      setBuilderOpen(false);
      setStatusBanner(
        `Built "${res.graph.title}" (${res.graph.nodes_json?.length ?? 0} nodes · ${res.graph.edges_json?.length ?? 0} causal edges)`,
      );
      navigate(`/graph/${encodeURIComponent(res.graph.id)}`);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setBuilding(false);
    }
  }

  useEffect(() => {
    setHostIamTrace(null);
    setHostIamError("");
  }, [selectedNodeId]);

  async function handleTraceHostIam(node: AttackGraphNode) {
    const target = resolveNodeLabel(node);
    if (!target || tracingIamNodeId) return;
    setTracingIamNodeId(node.id);
    setHostIamError("");
    try {
      const res = await api.traceHostBlastRadius({
        workspace_id: graph?.workspace_id || selectedWorkspaceId || undefined,
        host_or_id: target,
        lookback: expandLookback || "14d",
      });
      setHostIamTrace(res);
    } catch (err) {
      setHostIamError(formatError(err));
    } finally {
      setTracingIamNodeId("");
    }
  }

  async function handleExpandNode(node: AttackGraphNode) {
    if (!graph || expandingNodeId) return;
    setExpandingNodeId(node.id);
    setErrorMsg("");
    setStatusBanner("");
    try {
      const res = await api.expandAttackGraphNode(graph.id, {
        node_id: node.id,
        lookback: expandLookback,
      });
      qc.setQueryData(["attackGraph", graph.id], { graph: res.graph });
      await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
      setStatusBanner(
        `1-Hop Pivot on ${resolveNodeLabel(node)}: +${res.added_nodes} node(s), +${res.added_edges} edge(s) merged.`,
      );
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setExpandingNodeId("");
    }
  }

  function handlePivotInChat(prompt: string) {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          connectionId: graph?.workspace_id || selectedWorkspaceId || undefined,
          prompt,
          thinkingLevel: "normal",
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  async function handleLoadDemo() {
    if (loadingDemo) return;
    setLoadingDemo(true);
    setErrorMsg("");
    try {
      await api.loadDemoWorkspace();
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["demoStatus"] }),
        qc.invalidateQueries({ queryKey: ["workspaces"] }),
        qc.invalidateQueries({ queryKey: ["attackGraphs"] }),
        qc.invalidateQueries({ queryKey: ["warroomRuns"] }),
        qc.invalidateQueries({ queryKey: ["socOverview"] }),
      ]);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setLoadingDemo(false);
    }
  }

  function startReplay() {
    if (replayTimeline.length <= 1) return;
    if (replayStepIndex < 0 || replayStepIndex >= replayTimeline.length - 1) {
      setReplayStepIndex(0);
    }
    setIsPlaying(true);
  }

  const inspectorOpen = Boolean(inspectedNode || inspectedEdge);

  return (
    <div className="flex h-full flex-col overflow-hidden bg-slate-950 text-white">
      {/* Top Graph Selector & Build Toolbar */}
      <header className="shrink-0 border-b border-slate-800 bg-slate-900/95 px-4 py-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex min-w-0 flex-wrap items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-400/30 bg-cyan-500/15 text-base">
              🕸️
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="truncate text-sm font-bold text-white">
                  {graph?.title || "Interactive Attack & Blast-Radius Graph"}
                </h1>
                {graph && (
                  <span className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                    {rawNodes.length} entities · {rawEdges.length} edges
                  </span>
                )}
              </div>
            </div>

            {savedGraphs.length > 0 && (
              <select
                aria-label="Select saved Attack Graph"
                value={effectiveGraphId}
                onChange={(e) => {
                  const id = e.target.value;
                  if (id) navigate(`/graph/${encodeURIComponent(id)}`);
                }}
                className="max-w-[280px] rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-400 focus:outline-hidden"
              >
                {savedGraphs.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.title}
                    {g.node_count != null ? ` (${g.node_count}N / ${g.edge_count ?? 0}E)` : ""}
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {graph?.warroom_run_id && (
              <Link
                to={`/warroom/${encodeURIComponent(graph.warroom_run_id)}`}
                className="inline-flex items-center gap-1 rounded-lg border border-violet-400/40 bg-violet-500/15 px-2.5 py-1.5 text-xs font-semibold text-violet-200 hover:bg-violet-500/25"
              >
                <span>🕵️</span>
                <span>War Room Report</span>
              </Link>
            )}
            {graph?.case_id && (
              <Link
                to={`/cases/${encodeURIComponent(graph.case_id)}`}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                <span>🗂️</span>
                <span>Case File</span>
              </Link>
            )}

            <button
              type="button"
              onClick={() => setBuilderOpen((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-bold transition ${
                builderOpen
                  ? "border-cyan-400 bg-cyan-500 text-slate-950"
                  : "border-cyan-400/40 bg-cyan-500/15 text-cyan-200 hover:bg-cyan-500/25"
              }`}
            >
              <span>+ Build Attack Graph</span>
            </button>
          </div>
        </div>

        {/* Collapsible Build-from-Entity / Incident Bar */}
        {(builderOpen || (!graph && !graphDetailQ.isLoading)) && (
          <form
            onSubmit={(e) => void handleBuildGraph(e)}
            className="mt-2.5 flex flex-wrap items-end gap-2.5 rounded-xl border border-slate-700/80 bg-slate-950/90 p-3"
          >
            <div className="min-w-[180px] flex-1">
              <label className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Seed IP / UPN / Host / IAM Role
              </label>
              <input
                type="text"
                value={buildIndicator}
                onChange={(e) => setBuildIndicator(e.target.value)}
                placeholder="198.51.100.77 or alex@contoso.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-hidden"
              />
            </div>

            <div className="w-28">
              <label className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Incident #
              </label>
              <input
                type="text"
                value={buildIncident}
                onChange={(e) => setBuildIncident(e.target.value)}
                placeholder="4821"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-hidden"
              />
            </div>

            <div className="min-w-[170px]">
              <label className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Workspace
              </label>
              <select
                value={selectedWorkspaceId}
                onChange={(e) => setSelectedWorkspaceId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white focus:border-cyan-400 focus:outline-hidden"
              >
                {workspaces.length === 0 ? (
                  <option value="">Default Workspace</option>
                ) : (
                  workspaces.map((w) => (
                    <option key={w.id} value={w.id}>
                      {w.display_name || w.workspace_name}
                    </option>
                  ))
                )}
              </select>
            </div>

            <div className="min-w-[160px]">
              <label className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Graph Title <span className="font-normal text-slate-500">(optional)</span>
              </label>
              <input
                type="text"
                value={buildTitle}
                onChange={(e) => setBuildTitle(e.target.value)}
                placeholder="Operation CloudPivot"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-hidden"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {[
                { label: "198.51.100.77", ind: "198.51.100.77", inc: "4821" },
                { label: "alex@contoso.com", ind: "alex@contoso.com", inc: "" },
                { label: "192.0.2.250", ind: "192.0.2.250", inc: "" },
              ].map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => {
                    setBuildIndicator(p.ind);
                    setBuildIncident(p.inc);
                  }}
                  className="rounded-md border border-slate-700 bg-slate-800 px-2 py-1.5 font-mono text-[11px] text-slate-300 hover:border-cyan-400 hover:text-white"
                >
                  {p.label}
                </button>
              ))}

              <button
                type="submit"
                disabled={building}
                className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-bold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
              >
                {building ? "Building…" : "🕸️ Build Now"}
              </button>
            </div>
          </form>
        )}

        {(statusBanner || errorMsg) && (
          <div className="mt-2 flex items-center justify-between gap-2">
            {errorMsg ? (
              <div className="w-full rounded-lg border border-rose-500/40 bg-rose-950/70 px-3 py-1.5 text-xs text-rose-200">
                ⚠ {errorMsg}
              </div>
            ) : (
              <div className="flex w-full items-center justify-between rounded-lg border border-emerald-500/30 bg-emerald-950/60 px-3 py-1.5 text-xs text-emerald-200">
                <span>✓ {statusBanner}</span>
                <button
                  type="button"
                  onClick={() => setStatusBanner("")}
                  className="text-emerald-300 hover:text-white"
                >
                  ×
                </button>
              </div>
            )}
          </div>
        )}
      </header>

      {/* Main Split Canvas + Right-Side Evidence Inspector Drawer */}
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        {/* Left/Center XYFlow Canvas */}
        <div className="relative min-w-0 flex-1">
          {graphDetailQ.isLoading && !graph ? (
            <div className="flex h-full flex-col items-center justify-center gap-3 text-slate-400">
              <div className="h-8 w-8 animate-spin rounded-full border-2 border-slate-700 border-t-cyan-400" />
              <span className="text-xs">Rendering entity blast-radius topology…</span>
            </div>
          ) : rawNodes.length === 0 ? (
            <div className="flex h-full items-center justify-center p-6">
              <div className="max-w-lg rounded-2xl border border-slate-800 bg-slate-900/90 p-7 text-center shadow-xl">
                <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-cyan-400/30 bg-cyan-500/15 text-2xl">
                  🕸️
                </div>
                <h2 className="mt-3 text-base font-bold text-white">
                  Build an Interactive Attack &amp; Blast-Radius Graph
                </h2>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                  Enter any suspicious external IP (such as <code className="text-cyan-300">198.51.100.77</code>), Entra UPN, EC2 host, or Sentinel Incident # above to sweep cross-cloud relationships and replay the kill chain step-by-step.
                </p>
                <div className="mt-4 flex flex-wrap justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleBuildGraph()}
                    disabled={building}
                    className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                  >
                    {building ? "Building…" : "🕸️ Build CloudPivot Graph (198.51.100.77)"}
                  </button>
                  {workspaces.length === 0 && canDemo && (
                    <button
                      type="button"
                      onClick={() => void handleLoadDemo()}
                      disabled={loadingDemo}
                      className="rounded-xl border border-emerald-400/40 bg-emerald-500/20 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/30 disabled:opacity-50"
                    >
                      {loadingDemo ? "Loading Demo…" : "🎬 Load Operation CloudPivot Demo"}
                    </button>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <>
              <ReactFlow
                nodes={flowNodes}
                edges={flowEdges}
                nodeTypes={NODE_TYPES}
                edgeTypes={EDGE_TYPES}
                fitView
                fitViewOptions={{ padding: 0.22 }}
                minZoom={0.2}
                maxZoom={2}
                proOptions={{ hideAttribution: true }}
                onNodeClick={(_evt, node) => {
                  setSelectedNodeId(node.id);
                  setSelectedEdgeId(null);
                }}
                onEdgeClick={(_evt, edge) => {
                  setSelectedEdgeId(edge.id);
                  setSelectedNodeId(null);
                }}
                onPaneClick={() => {
                  setSelectedNodeId(null);
                  setSelectedEdgeId(null);
                }}
              >
                <Background
                  variant={BackgroundVariant.Dots}
                  gap={22}
                  size={1.2}
                  color="rgba(148, 163, 184, 0.22)"
                />
                <Controls className="!border-slate-700 !bg-slate-900 [&_button]:!border-slate-700 [&_button]:!bg-slate-900 [&_button]:!fill-slate-200 hover:[&_button]:!bg-slate-800" />
                <MiniMap
                  pannable
                  zoomable
                  style={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: 10 }}
                  nodeColor={(n) => {
                    const d = n.data as SocNodeData | undefined;
                    return d?.visual?.accent ?? "#38bdf8";
                  }}
                />
              </ReactFlow>

              {/* Entity Kind Legend Pill Bar */}
              <div className="pointer-events-none absolute left-3 top-3 flex flex-wrap gap-1.5">
                {[
                  { icon: "🌐", label: "External IP", color: "border-rose-400/40 bg-rose-950/80 text-rose-200" },
                  { icon: "🖥️", label: "Internal Host / EC2", color: "border-emerald-400/40 bg-emerald-950/80 text-emerald-200" },
                  { icon: "⚙️", label: "Process", color: "border-fuchsia-400/40 bg-fuchsia-950/80 text-fuchsia-200" },
                  { icon: "🔑", label: "AWS IAM Role", color: "border-amber-400/40 bg-amber-950/80 text-amber-200" },
                  { icon: "🔐", label: "User / SPN", color: "border-violet-400/40 bg-violet-950/80 text-violet-200" },
                  { icon: "☁️", label: "Key Vault / S3", color: "border-sky-400/40 bg-sky-950/80 text-sky-200" },
                  { icon: "🚨", label: "Alert", color: "border-red-400/40 bg-red-950/80 text-red-200" },
                ].map((item) => (
                  <span
                    key={item.label}
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold backdrop-blur-xs ${item.color}`}
                  >
                    {item.icon} {item.label}
                  </span>
                ))}
              </div>
            </>
          )}
        </div>

        {/* Right-Side Forensic Evidence Inspector Drawer */}
        {inspectorOpen && (
          <aside className="flex w-full max-w-md shrink-0 flex-col border-l border-slate-800 bg-slate-900/98 shadow-2xl sm:w-[410px]">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <div className="text-xs font-bold uppercase tracking-wider text-cyan-300">
                {inspectedNode ? "Entity Evidence Inspector" : "Causal Edge Evidence Inspector"}
              </div>
              <button
                type="button"
                onClick={() => {
                  setSelectedNodeId(null);
                  setSelectedEdgeId(null);
                }}
                className="rounded-lg px-2 py-0.5 text-sm text-slate-400 hover:bg-slate-800 hover:text-white"
                title="Close inspector"
              >
                ×
              </button>
            </div>

            <div className="flex-1 space-y-4 overflow-y-auto p-4">
              {inspectedNode && (() => {
                const vis = getNodeVisual(inspectedNode.kind, inspectedNode.risk_level);
                const label = resolveNodeLabel(inspectedNode);
                const badges = Array.isArray(inspectedNode.badges) ? inspectedNode.badges : [];
                const primaryEdgeWithKql = connectedEdgesForInspectedNode.find((e) => e.evidence_kql);
                const nodeKql = inspectedNode.evidence_kql || primaryEdgeWithKql?.evidence_kql || "";
                const sampleRows =
                  (inspectedNode.sample_rows_json?.length
                    ? inspectedNode.sample_rows_json
                    : primaryEdgeWithKql?.sample_rows_json) ?? [];

                return (
                  <>
                    <div className="rounded-xl border border-slate-800 bg-slate-950 p-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[10px] font-bold uppercase ${vis.badgeCls}`}
                        >
                          <span>{vis.icon}</span>
                          <span>{vis.categoryLabel}</span>
                        </span>
                        {inspectedNode.risk_level && (
                          <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-[10px] font-bold uppercase text-slate-200">
                            Risk: {inspectedNode.risk_level.replace(/_/g, " ")}
                          </span>
                        )}
                      </div>

                      <div className="mt-2 break-all font-mono text-sm font-bold text-white">
                        {label}
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                        ID: {inspectedNode.id}
                      </div>

                      {inspectedNode.geo && (
                        <div className="mt-2.5 flex flex-wrap gap-1.5 text-[11px] text-slate-300">
                          {(inspectedNode.geo.country_iso2 || inspectedNode.geo.country) && (
                            <span className="rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5">
                              🌍 {inspectedNode.geo.country_iso2 || inspectedNode.geo.country}
                              {inspectedNode.geo.city ? ` · ${inspectedNode.geo.city}` : ""}
                            </span>
                          )}
                          {inspectedNode.geo.asn && (
                            <span className="rounded-md border border-slate-800 bg-slate-900 px-2 py-0.5 font-mono">
                              ASN {inspectedNode.geo.asn}
                              {inspectedNode.geo.org ? ` (${inspectedNode.geo.org})` : ""}
                            </span>
                          )}
                        </div>
                      )}

                      <dl className="mt-3 grid grid-cols-2 gap-2 border-t border-slate-800/80 pt-2.5 text-[11px]">
                        <div>
                          <dt className="text-slate-500">First Seen (UTC)</dt>
                          <dd className="font-mono text-slate-200">
                            {inspectedNode.first_seen_utc
                              ? formatTimestamp(inspectedNode.first_seen_utc) || inspectedNode.first_seen_utc
                              : "—"}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-slate-500">Last Seen (UTC)</dt>
                          <dd className="font-mono text-slate-200">
                            {inspectedNode.last_seen_utc
                              ? formatTimestamp(inspectedNode.last_seen_utc) || inspectedNode.last_seen_utc
                              : "—"}
                          </dd>
                        </div>
                      </dl>
                    </div>

                    {/* Action Buttons: + Expand 1-Hop Pivot & Pivot in Hunt Chat */}
                    <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                      <div className="flex items-center gap-2">
                        <select
                          aria-label="1-hop lookback window"
                          value={expandLookback}
                          onChange={(e) => setExpandLookback(e.target.value)}
                          className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-2 text-xs text-slate-200"
                        >
                          <option value="24h">24h</option>
                          <option value="7d">7d</option>
                          <option value="14d">14d</option>
                          <option value="30d">30d</option>
                        </select>
                        <button
                          type="button"
                          onClick={() => void handleExpandNode(inspectedNode)}
                          disabled={Boolean(expandingNodeId)}
                          className="flex-1 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-bold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
                        >
                          {expandingNodeId === inspectedNode.id
                            ? "Expanding 1-Hop…"
                            : "+ Expand 1-Hop Pivot"}
                        </button>
                      </div>

                      <div className="grid grid-cols-2 gap-2">
                        {canChat && (
                          <button
                            type="button"
                            onClick={() =>
                              handlePivotInChat(
                                `Sweep and investigate ${vis.categoryLabel} "${label}" across all populated Sentinel tables, CloudTrail, VPC Flow, and SigninLogs.`,
                              )
                            }
                            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-white transition hover:bg-slate-700"
                          >
                            💬 Pivot in Hunt Chat
                          </button>
                        )}
                        {canWarRoom && (
                          <Link
                            to={`/warroom?seed=${encodeURIComponent(
                              `Investigate ${vis.categoryLabel} ${label} across Sentinel, AWS VPC Flow, CloudTrail & Entra ID`,
                            )}`}
                            className="inline-flex items-center justify-center rounded-lg border border-violet-400/40 bg-violet-500/15 px-3 py-2 text-xs font-semibold text-violet-200 transition hover:bg-violet-500/25"
                          >
                            🕵️ War Room
                          </Link>
                        )}
                      </div>

                      {(() => {
                        const nk = (inspectedNode.kind ?? "").toLowerCase();
                        const isHostOrCloudNode =
                          nk.includes("host") ||
                          nk.includes("vm") ||
                          nk.includes("ec2") ||
                          nk.includes("internal_ip") ||
                          nk.includes("cloud") ||
                          nk.includes("iam") ||
                          nk.includes("vault") ||
                          nk.includes("bucket") ||
                          nk.includes("instance");
                        if (!isHostOrCloudNode) return null;
                        return (
                          <div className="space-y-2 border-t border-slate-800/80 pt-2">
                            <button
                              type="button"
                              onClick={() => void handleTraceHostIam(inspectedNode)}
                              disabled={tracingIamNodeId === inspectedNode.id}
                              className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-amber-400/40 bg-amber-500/15 px-3 py-2 text-xs font-bold text-amber-200 transition hover:bg-amber-500/25 disabled:opacity-50"
                            >
                              <span>🔑</span>
                              <span>
                                {tracingIamNodeId === inspectedNode.id
                                  ? "Tracing IAM & Prod Reach…"
                                  : "Trace IAM & Prod Reach"}
                              </span>
                            </button>

                            {hostIamError && (
                              <div className="rounded-lg border border-rose-500/40 bg-rose-950/70 px-2.5 py-1.5 text-[11px] text-rose-200">
                                ⚠ {hostIamError}
                              </div>
                            )}

                            {hostIamTrace && (
                              <div className="space-y-2 rounded-xl border border-amber-500/30 bg-slate-900/95 p-3 text-[11px]">
                                <div className="flex flex-wrap items-center justify-between gap-1.5">
                                  <span
                                    className={`rounded-full px-2 py-0.5 text-[10px] font-extrabold uppercase ${
                                      hostIamTrace.environment_tier === "PROD"
                                        ? "bg-rose-500/25 text-rose-200 border border-rose-400/40"
                                        : hostIamTrace.environment_tier === "STAGE"
                                          ? "bg-amber-500/25 text-amber-200 border border-amber-400/40"
                                          : "bg-sky-500/25 text-sky-200 border border-sky-400/40"
                                    }`}
                                  >
                                    Tier: {hostIamTrace.environment_tier}
                                  </span>
                                  <span
                                    className={`rounded-full px-2 py-0.5 text-[10px] font-extrabold uppercase ${
                                      hostIamTrace.prod_reachability.can_reach_prod
                                        ? "bg-rose-600 text-white"
                                        : "bg-emerald-500/20 text-emerald-200"
                                    }`}
                                  >
                                    {hostIamTrace.prod_reachability.can_reach_prod
                                      ? hostIamTrace.prod_reachability.confirmed_prod_crossover
                                        ? "🚨 Prod Crossover Confirmed"
                                        : "⚠ Can Reach Prod"
                                      : "✅ Isolated from Prod"}
                                  </span>
                                </div>

                                <p className="leading-relaxed text-slate-300">
                                  {hostIamTrace.prod_reachability.summary}
                                </p>

                                {hostIamTrace.attached_identities.length > 0 && (
                                  <div className="flex flex-wrap gap-1">
                                    {hostIamTrace.attached_identities.map((idItem) => (
                                      <span
                                        key={idItem.identity}
                                        className="rounded border border-amber-400/30 bg-amber-950/60 px-1.5 py-0.5 font-mono text-[10px] text-amber-200"
                                        title={idItem.identity}
                                      >
                                        🔑 {idItem.name}
                                      </span>
                                    ))}
                                  </div>
                                )}

                                {hostIamTrace.credential_exposures.length > 0 && (
                                  <div className="space-y-1 border-t border-slate-800 pt-1.5">
                                    <div className="text-[10px] font-bold uppercase text-rose-300">
                                      Credential Exposures ({hostIamTrace.credential_exposures.length})
                                    </div>
                                    {hostIamTrace.credential_exposures.slice(0, 3).map((exp, idx) => (
                                      <div
                                        key={idx}
                                        className="rounded border border-slate-800 bg-slate-950 px-2 py-1 text-[10px] text-slate-200"
                                      >
                                        <span className="font-mono font-bold text-rose-300">
                                          [{exp.source_table}]
                                        </span>{" "}
                                        {exp.summary}
                                      </div>
                                    ))}
                                  </div>
                                )}

                                {hostIamTrace.prod_reachability.proof_kql && (
                                  <div className="flex justify-end pt-1">
                                    <CopyButton
                                      content={hostIamTrace.prod_reachability.proof_kql}
                                      label="Copy Proof KQL"
                                      className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-200 hover:bg-slate-700"
                                    />
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })()}
                    </div>

                    {/* Entity Badges */}
                    {badges.length > 0 && (
                      <div>
                        <div className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                          Context &amp; Enrichment Badges
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {badges.map((b, idx) => (
                            <span
                              key={idx}
                              className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-cyan-200"
                            >
                              {b}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Connected Causal Relationships */}
                    {connectedEdgesForInspectedNode.length > 0 && (
                      <div>
                        <div className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                          Causal Relationships ({connectedEdgesForInspectedNode.length})
                        </div>
                        <div className="space-y-1.5">
                          {connectedEdgesForInspectedNode.map((ce) => {
                            const outbound = resolveEdgeSource(ce) === inspectedNode.id;
                            const peerId = outbound ? resolveEdgeTarget(ce) : resolveEdgeSource(ce);
                            const peerNode = rawNodes.find((n) => n.id === peerId);
                            return (
                              <button
                                key={ce.id}
                                type="button"
                                onClick={() => handleSelectEdge(ce.id)}
                                className="flex w-full items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-2 text-left text-xs transition hover:border-cyan-500/50"
                              >
                                <div className="min-w-0">
                                  <div className="font-mono text-[11px] font-bold text-cyan-300">
                                    {outbound ? `→ ${ce.verb}` : `← ${ce.verb}`}
                                  </div>
                                  <div className="truncate font-mono text-[11px] text-slate-300">
                                    {peerNode ? resolveNodeLabel(peerNode) : peerId}
                                  </div>
                                </div>
                                {ce.source_table && (
                                  <span className="shrink-0 rounded-sm bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                                    {ce.source_table}
                                  </span>
                                )}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {/* Evidence KQL */}
                    {nodeKql && (
                      <div>
                        <div className="mb-1.5 flex items-center justify-between">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                            Evidence KQL
                          </span>
                          <CopyButton
                            content={nodeKql}
                            label="Copy KQL"
                            className="rounded-sm bg-slate-800 px-2 py-0.5 text-[10px] text-slate-200 hover:bg-slate-700"
                          />
                        </div>
                        <pre className="max-h-48 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
                          <code>{nodeKql}</code>
                        </pre>
                      </div>
                    )}

                    {/* Sample Raw Log Rows */}
                    {sampleRows.length > 0 && (
                      <SampleRowsInspector rows={sampleRows} />
                    )}
                  </>
                );
              })()}

              {inspectedEdge && (() => {
                const srcNode = rawNodes.find((n) => n.id === resolveEdgeSource(inspectedEdge));
                const dstNode = rawNodes.find((n) => n.id === resolveEdgeTarget(inspectedEdge));
                const srcLabel = srcNode ? resolveNodeLabel(srcNode) : resolveEdgeSource(inspectedEdge);
                const dstLabel = dstNode ? resolveNodeLabel(dstNode) : resolveEdgeTarget(inspectedEdge);
                const rows = Array.isArray(inspectedEdge.sample_rows_json)
                  ? inspectedEdge.sample_rows_json
                  : [];

                return (
                  <>
                    <div className="rounded-xl border border-slate-800 bg-slate-950 p-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="rounded-full border border-cyan-400/40 bg-cyan-500/20 px-2.5 py-0.5 font-mono text-xs font-bold text-cyan-200">
                          {inspectedEdge.verb}
                        </span>
                        {inspectedEdge.source_table && (
                          <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200">
                            📊 {inspectedEdge.source_table}
                          </span>
                        )}
                      </div>

                      <div className="mt-2.5 space-y-1 font-mono text-xs">
                        <div className="text-slate-400">
                          From: <span className="font-semibold text-white">{srcLabel}</span>
                        </div>
                        <div className="text-slate-400">
                          To: <span className="font-semibold text-white">{dstLabel}</span>
                        </div>
                      </div>

                      {inspectedEdge.volume_label && (
                        <div className="mt-2 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-amber-200">
                          {inspectedEdge.volume_label}
                        </div>
                      )}

                      {inspectedEdge.timestamp_utc && (
                        <div className="mt-2 text-[11px] text-slate-400">
                          Observed:{" "}
                          <span className="font-mono text-slate-200">
                            {formatTimestamp(inspectedEdge.timestamp_utc) || inspectedEdge.timestamp_utc}
                          </span>
                        </div>
                      )}
                    </div>

                    {canChat && (
                      <button
                        type="button"
                        onClick={() =>
                          handlePivotInChat(
                            `Inspect ${inspectedEdge.source_table || "Sentinel"} telemetry for causal edge "${srcLabel} ${inspectedEdge.verb} ${dstLabel}"${
                              inspectedEdge.evidence_kql ? `:\n${inspectedEdge.evidence_kql}` : ""
                            }`,
                          )
                        }
                        className="w-full rounded-xl bg-brand px-3.5 py-2 text-xs font-bold text-white hover:bg-brand/90"
                      >
                        💬 Pivot in Hunt Chat
                      </button>
                    )}

                    {inspectedEdge.evidence_kql && (
                      <div>
                        <div className="mb-1.5 flex items-center justify-between">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                            Exact Evidence KQL
                          </span>
                          <CopyButton
                            content={inspectedEdge.evidence_kql}
                            label="Copy KQL"
                            className="rounded-sm bg-slate-800 px-2 py-0.5 text-[10px] text-slate-200 hover:bg-slate-700"
                          />
                        </div>
                        <pre className="max-h-52 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
                          <code>{inspectedEdge.evidence_kql}</code>
                        </pre>
                      </div>
                    )}

                    <SampleRowsInspector rows={rows} />
                  </>
                );
              })()}
            </div>
          </aside>
        )}
      </div>

      {/* Bottom Chronological Time-Scrubber Replay Bar */}
      {rawNodes.length > 0 && replayTimeline.length > 0 && (
        <footer className="shrink-0 border-t border-slate-800 bg-slate-900/95 px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => (isPlaying ? setIsPlaying(false) : startReplay())}
                disabled={replayTimeline.length <= 1}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-bold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-40"
              >
                <span>{isPlaying ? "⏸ Pause" : "▶ Play Replay"}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setReplayStepIndex(0);
                }}
                disabled={replayTimeline.length <= 1}
                title="Rewind to T_min"
                className="rounded-lg border border-slate-700 bg-slate-800 px-2 py-1.5 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-40"
              >
                ⏮
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setReplayStepIndex(-1);
                }}
                title="Show full attack graph"
                className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
              >
                Full Graph
              </button>
            </div>

            <div className="flex min-w-[220px] flex-1 items-center gap-3">
              <span className="hidden font-mono text-[10px] text-slate-400 md:inline">
                {formatTimestamp(replayTimeline[0].iso) || replayTimeline[0].iso}
              </span>
              <input
                type="range"
                aria-label="Chronological Attack Replay Scrubber"
                min={0}
                max={Math.max(0, replayTimeline.length - 1)}
                value={effectiveCursorIndex >= 0 ? effectiveCursorIndex : 0}
                onChange={(e) => {
                  setIsPlaying(false);
                  setReplayStepIndex(Number(e.target.value));
                }}
                className="h-2 flex-1 cursor-pointer accent-cyan-400"
              />
              <span className="hidden font-mono text-[10px] text-slate-400 md:inline">
                {formatTimestamp(replayTimeline[replayTimeline.length - 1].iso) ||
                  replayTimeline[replayTimeline.length - 1].iso}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              {cursorCheckpoint && (
                <span className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-cyan-300">
                  Step {effectiveCursorIndex + 1}/{replayTimeline.length} ·{" "}
                  {cursorCheckpoint.description}
                </span>
              )}

              <select
                aria-label="Replay speed"
                value={String(playbackMs)}
                onChange={(e) => setPlaybackMs(Number(e.target.value))}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300"
              >
                <option value="1400">0.75×</option>
                <option value="1100">1×</option>
                <option value="550">2×</option>
              </select>

              <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-300">
                <input
                  type="checkbox"
                  checked={hideFutureHops}
                  onChange={(e) => setHideFutureHops(e.target.checked)}
                  className="rounded-sm accent-cyan-400"
                />
                <span>Hide future hops</span>
              </label>
            </div>
          </div>
        </footer>
      )}
    </div>
  );
}

function SampleRowsInspector({ rows }: { rows: Record<string, unknown>[] }) {
  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between">
        <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
          Raw Sample Log Rows ({rows.length})
        </span>
      </div>
      {rows.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-950/60 p-3 text-center text-xs text-slate-500">
          No sample rows attached to this element.
        </div>
      ) : (
        <div className="max-h-64 space-y-2 overflow-y-auto pr-0.5">
          {rows.slice(0, 10).map((row, idx) => (
            <div
              key={idx}
              className="rounded-xl border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px]"
            >
              <div className="mb-1 text-[9px] font-sans font-bold uppercase tracking-wider text-slate-500">
                Row #{idx + 1}
              </div>
              <dl className="space-y-1">
                {Object.entries(row).map(([k, v]) => (
                  <div key={k} className="flex gap-2">
                    <dt className="w-28 shrink-0 truncate text-slate-400" title={k}>
                      {k}
                    </dt>
                    <dd className="min-w-0 break-all text-slate-100">
                      {typeof v === "object" && v !== null ? JSON.stringify(v) : String(v ?? "—")}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default AttackGraphPanel;
