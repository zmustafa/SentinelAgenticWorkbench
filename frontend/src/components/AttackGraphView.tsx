import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  type ReactFlowInstance,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  api,
  type AttackGraphDetail,
  type AttackGraphEdge,
  type AttackGraphNode,
  type AttackGraphSummary,
  type HostBlastRadiusResponse,
  type HuntEnrichTiResponse,
  type HuntQueryResponse,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { useRecentItem } from "./RecentItems";
import { formatError, formatTimestamp } from "../utils/format";
import { PRIMARY_WORKSPACE_KEY, syncDemoClientState } from "../utils/persistedState";
import {
  buildClusteredTopology,
  computeGraphLayout,
  evaluateChokepointsAndSimulation,
  findCausalPath,
  findHighestRiskAttackPath,
  type ChokepointInfo,
  type GraphLayoutMode,
  type SuperClusterMeta,
  type SwimlaneBackdrop,
} from "../utils/graphAnalyticsAndExport";

type GraphTheme = "dark" | "light";
const GRAPH_THEME_STORAGE_KEY = "saw.attackGraph.theme";

type NodeKindVisual = {
  categoryLabel: string;
  familyKey: string;
  icon: string;
  accent: string;
  bgDark: string;
  borderDark: string;
  bgLight: string;
  borderLight: string;
  badgeCls: string;
  badgeClsLight: string;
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
      familyKey: "external_ip",
      icon: "🌐",
      accent: isBenign ? "#38bdf8" : isCritical ? "#f43f5e" : "#fb923c",
      bgDark: isBenign ? "rgba(12, 74, 110, 0.9)" : "rgba(76, 5, 25, 0.92)",
      borderDark: isBenign ? "#38bdf8" : "#f43f5e",
      bgLight: isBenign ? "#f0f9ff" : "#fff1f2",
      borderLight: isBenign ? "#0284c7" : "#e11d48",
      badgeCls: isBenign
        ? "border-sky-400/40 bg-sky-500/20 text-sky-200"
        : "border-rose-400/50 bg-rose-500/25 text-rose-100",
      badgeClsLight: isBenign
        ? "border-sky-300 bg-sky-100 text-sky-800"
        : "border-rose-300 bg-rose-100 text-rose-800",
      stageRank: 0,
    };
  }
  if (k === "internal_ip" || k === "host_vm" || k === "ec2" || k === "vm" || k === "host") {
    return {
      categoryLabel: k === "internal_ip" ? "Internal IP" : "Host / EC2 / VM",
      familyKey: "host_vm",
      icon: "🖥️",
      accent: "#10b981",
      bgDark: "rgba(6, 78, 59, 0.9)",
      borderDark: "#10b981",
      bgLight: "#ffffff",
      borderLight: "#059669",
      badgeCls: "border-emerald-400/40 bg-emerald-500/20 text-emerald-100",
      badgeClsLight: "border-emerald-300 bg-emerald-50 text-emerald-800",
      stageRank: 1,
    };
  }
  if (k === "process" || k === "file_hash") {
    return {
      categoryLabel: k === "file_hash" ? "File SHA-256" : "Process",
      familyKey: "process",
      icon: k === "file_hash" ? "🧬" : "⚙️",
      accent: "#d946ef",
      bgDark: "rgba(74, 4, 78, 0.9)",
      borderDark: "#e879f9",
      bgLight: "#ffffff",
      borderLight: "#c026d3",
      badgeCls: "border-fuchsia-400/40 bg-fuchsia-500/20 text-fuchsia-100",
      badgeClsLight: "border-fuchsia-300 bg-fuchsia-50 text-fuchsia-800",
      stageRank: 2,
    };
  }
  if (k === "aws_iam_role" || k === "iam_role") {
    return {
      categoryLabel: "Cloud IAM Role",
      familyKey: "aws_iam_role",
      icon: "🔑",
      accent: "#f59e0b",
      bgDark: "rgba(120, 53, 15, 0.9)",
      borderDark: "#fbbf24",
      bgLight: "#ffffff",
      borderLight: "#d97706",
      badgeCls: "border-amber-400/40 bg-amber-500/20 text-amber-100",
      badgeClsLight: "border-amber-300 bg-amber-50 text-amber-800",
      stageRank: 3,
    };
  }
  if (k === "user" || k === "service_principal") {
    return {
      categoryLabel: k === "service_principal" ? "Service Principal" : "Entra User / UPN",
      familyKey: "user",
      icon: k === "service_principal" ? "🤖" : "🔐",
      accent: "#8b5cf6",
      bgDark: "rgba(46, 16, 101, 0.9)",
      borderDark: "#a78bfa",
      bgLight: "#ffffff",
      borderLight: "#7c3aed",
      badgeCls: "border-violet-400/40 bg-violet-500/20 text-violet-100",
      badgeClsLight: "border-violet-300 bg-violet-50 text-violet-800",
      stageRank: 4,
    };
  }
  if (k === "cloud_resource" || k === "key_vault" || k === "s3_bucket") {
    return {
      categoryLabel: "Cloud Resource",
      familyKey: "cloud_resource",
      icon: "☁️",
      accent: "#0ea5e9",
      bgDark: "rgba(12, 74, 110, 0.92)",
      borderDark: "#38bdf8",
      bgLight: "#ffffff",
      borderLight: "#0284c7",
      badgeCls: "border-sky-400/40 bg-sky-500/20 text-sky-100",
      badgeClsLight: "border-sky-300 bg-sky-50 text-sky-800",
      stageRank: 5,
    };
  }
  if (k === "alert") {
    return {
      categoryLabel: "Security Alert",
      familyKey: "alert",
      icon: "🚨",
      accent: "#ef4444",
      bgDark: "rgba(127, 29, 29, 0.92)",
      borderDark: "#f87171",
      bgLight: "#fff1f2",
      borderLight: "#dc2626",
      badgeCls: "border-red-400/40 bg-red-500/25 text-red-100",
      badgeClsLight: "border-red-300 bg-red-100 text-red-800",
      stageRank: 6,
    };
  }
  return {
    categoryLabel: kindRaw ? kindRaw.replace(/_/g, " ") : "Entity",
    familyKey: k === "url_domain" ? "external_ip" : "cloud_resource",
    icon: k === "url_domain" ? "🔗" : "🧬",
    accent: "#14b8a6",
    bgDark: "rgba(15, 23, 42, 0.92)",
    borderDark: "#2dd4bf",
    bgLight: "#ffffff",
    borderLight: "#0d9488",
    badgeCls: "border-teal-400/40 bg-teal-500/20 text-teal-100",
    badgeClsLight: "border-teal-300 bg-teal-50 text-teal-800",
    stageRank: 3,
  };
}

function shortenLabelForCard(label: string): string {
  if (label.startsWith("arn:aws:iam::") || label.startsWith("arn:aws:sts::")) {
    const parts = label.split(":");
    const acct = parts[4] || "";
    const res = parts.slice(5).join(":");
    return acct ? `${res} (${acct.slice(0, 4)}…${acct.slice(-4)})` : res;
  }
  return label;
}

export function cleanEdgeVolumeText(raw: string | null | undefined, verb?: string): string {
  if (!raw) return "";
  let s = raw
    .trim()
    .replace(
      /\b(\d+)((?:\s+[a-zA-Z-]+){0,2})\s+([a-zA-Z-]+)\(s\)/g,
      (_m, numStr: string, mid: string, word: string) => {
        const n = Number(numStr);
        return n === 1 ? `${numStr}${mid} ${word}` : `${numStr}${mid} ${word}s`;
      },
    )
    .replace(/\b([a-zA-Z-]+)\(s\)/g, "$1s");

  // Strip redundant leading verb prefix like "MailItemsAccessed (12 events)" -> "12 events"
  const v = (verb ?? "").trim();
  if (v && s.toLowerCase().startsWith(v.toLowerCase())) {
    const rest = s.slice(v.length).trim();
    if (rest.startsWith("(") && rest.endsWith(")")) {
      s = rest.slice(1, -1).trim();
    } else if (/^[·:\-–]\s*/.test(rest)) {
      s = rest.replace(/^[·:\-–]\s*/, "").trim();
    } else if (!rest) {
      return "";
    }
  }
  // Strip corrupted trailing "· [" or dangling brackets from older persisted dynamic-column strings
  s = s.replace(/\s*[·:\-–]\s*[\[(]\s*$/, "").trim();
  return s;
}

export function formatEdgeVolumeLabel(
  raw: string | null | undefined,
  maxChars = 24,
  verb?: string,
): string {
  const cleaned = cleanEdgeVolumeText(raw, verb);
  if (!cleaned) return "";
  if (cleaned.length <= maxChars) return cleaned;

  const budget = Math.max(8, maxChars - 1);
  let cut = cleaned.slice(0, budget).trimEnd();

  // Never leave a dangling unclosed '(' or '[' fragment like "(1 click(" or "· ["
  for (const [openCh, closeCh] of [
    ["(", ")"],
    ["[", "]"],
  ] as const) {
    const lastOpen = cut.lastIndexOf(openCh);
    const lastClose = cut.lastIndexOf(closeCh);
    if (lastOpen > lastClose) {
      const before = cut.slice(0, lastOpen).replace(/[·,;:\-–\s]+$/, "");
      if (before.length >= 6) {
        return `${before}…`;
      }
      cut = cut.slice(0, lastOpen).trimEnd() || cut;
    }
  }

  const lastSpace = cut.lastIndexOf(" ");
  if (lastSpace >= Math.floor(budget * 0.6)) {
    cut = cut.slice(0, lastSpace).trimEnd();
  }
  cut = cut.replace(/[·,;:(\[\-–]+$/, "").trimEnd();
  return `${cut}…`;
}

function getEdgeStyleByVerb(verbRaw: string | undefined, isLight = false): {
  stroke: string;
  pillBg: string;
  pillText: string;
  dashed: boolean;
  icon: string;
} {
  const v = (verbRaw ?? "").toLowerCase();
  if (v === "scanned" || v.includes("scan") || v.includes("probe")) {
    return {
      stroke: isLight ? "#64748b" : "#94a3b8",
      pillBg: isLight ? "#ffffff" : "rgba(15, 23, 42, 0.98)",
      pillText: isLight ? "#334155" : "#cbd5e1",
      dashed: true,
      icon: "📡",
    };
  }
  if (v === "accepted_flow" || v.includes("flow") || v.includes("connect")) {
    return {
      stroke: isLight ? "#0891b2" : "#22d3ee",
      pillBg: isLight ? "#ecfeff" : "rgba(8, 51, 68, 0.98)",
      pillText: isLight ? "#0e7490" : "#a5f3fc",
      dashed: false,
      icon: "⇄",
    };
  }
  if (v === "spawned" || v.includes("exec")) {
    return {
      stroke: isLight ? "#c026d3" : "#e879f9",
      pillBg: isLight ? "#fdf4ff" : "rgba(74, 4, 78, 0.98)",
      pillText: isLight ? "#86198f" : "#f5d0fe",
      dashed: false,
      icon: "⚡",
    };
  }
  if (v === "assumed_role" || v.includes("role") || v.includes("sts")) {
    return {
      stroke: isLight ? "#d97706" : "#fbbf24",
      pillBg: isLight ? "#fffbeb" : "rgba(120, 53, 15, 0.98)",
      pillText: isLight ? "#92400e" : "#fde68a",
      dashed: false,
      icon: "🔑",
    };
  }
  if (v === "signed_in_as" || v.includes("sign_in") || v.includes("auth")) {
    return {
      stroke: isLight ? "#7c3aed" : "#a78bfa",
      pillBg: isLight ? "#f5f3ff" : "rgba(46, 16, 101, 0.98)",
      pillText: isLight ? "#5b21b6" : "#ddd6fe",
      dashed: false,
      icon: "🔐",
    };
  }
  if (v === "read_secret" || v.includes("secret") || v.includes("exfil") || v.includes("get_object")) {
    return {
      stroke: isLight ? "#e11d48" : "#fb7185",
      pillBg: isLight ? "#fff1f2" : "rgba(136, 19, 55, 0.98)",
      pillText: isLight ? "#9f1239" : "#fecdd3",
      dashed: false,
      icon: "🗝️",
    };
  }
  if (v === "triggered_alert" || v.includes("alert")) {
    return {
      stroke: isLight ? "#dc2626" : "#f87171",
      pillBg: isLight ? "#fef2f2" : "rgba(127, 29, 29, 0.98)",
      pillText: isLight ? "#991b1b" : "#fecaca",
      dashed: true,
      icon: "🚨",
    };
  }
  return {
    stroke: isLight ? "#2563eb" : "#60a5fa",
    pillBg: isLight ? "#eff6ff" : "rgba(30, 58, 138, 0.98)",
    pillText: isLight ? "#1d4ed8" : "#bfdbfe",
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
  shortLabel: string;
  visual: NodeKindVisual;
  isLight?: boolean;
  dimmed: boolean;
  isCurrentStep: boolean;
  isSelected: boolean;
  onPath: boolean;
  isSearchMatch: boolean;
  isSevered: boolean;
  isContainedDownstream: boolean;
  isPinned?: boolean;
  soarStatus?: string;
  chokepoint?: ChokepointInfo;
  clusterMeta?: SuperClusterMeta;
  onExpandCluster?: (clusterId: string) => void;
};

type SocFlowNode = Node<SocNodeData, "socEntity">;

type SwimlaneNodeData = {
  [key: string]: unknown;
  lane: SwimlaneBackdrop;
  isLight?: boolean;
};

type SwimlaneFlowNode = Node<SwimlaneNodeData, "socSwimlane">;

type RadialRingNodeData = {
  [key: string]: unknown;
  radius: number;
  label: string;
  isLight?: boolean;
};

type RadialRingFlowNode = Node<RadialRingNodeData, "socRadialRing">;

type AnyGraphNode = SocFlowNode | SwimlaneFlowNode | RadialRingFlowNode;

type SocEdgeData = {
  [key: string]: unknown;
  rawEdge: AttackGraphEdge;
  isLight?: boolean;
  dimmed: boolean;
  isCurrentStep: boolean;
  isSelected: boolean;
  onPath: boolean;
  isBlockedSim: boolean;
  compactLod: boolean;
  resolvedPillX?: number;
  resolvedPillY?: number;
  onSelectEdge: (edgeId: string) => void;
};

type SocFlowEdge = Edge<SocEdgeData, "socCausal">;

const SwimlaneBackdropNode = memo(function SwimlaneBackdropNode({
  data,
}: NodeProps<SwimlaneFlowNode>) {
  const { lane, isLight } = data;
  return (
    <div
      style={{
        width: lane.width,
        height: lane.height,
        borderColor: isLight ? `${lane.accentHex}55` : `${lane.accentHex}38`,
        background: isLight
          ? "linear-gradient(180deg, rgba(255,255,255,0.92) 0%, rgba(241,245,249,0.68) 100%)"
          : "linear-gradient(180deg, rgba(15,23,42,0.72) 0%, rgba(2,6,23,0.45) 100%)",
      }}
      className={`pointer-events-none select-none rounded-3xl border backdrop-blur-[1px] ${
        isLight ? "shadow-xs" : ""
      }`}
    >
      <div
        style={{ borderBottomColor: isLight ? `${lane.accentHex}40` : `${lane.accentHex}30` }}
        className="flex items-center justify-between border-b px-4 py-2.5"
      >
        <div className="min-w-0">
          <div
            className={`flex items-center gap-1.5 text-xs font-extrabold tracking-wide ${
              isLight ? "text-slate-800" : "text-slate-100"
            }`}
          >
            <span>{lane.icon}</span>
            <span className="truncate">{lane.title}</span>
          </div>
          <div className={`truncate text-[10px] ${isLight ? "text-slate-500" : "text-slate-400"}`}>
            {lane.subtitle}
          </div>
        </div>
        <span
          style={{ borderColor: `${lane.accentHex}66`, color: isLight ? "#0f172a" : lane.accentHex }}
          className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
            isLight ? "bg-white shadow-2xs" : "bg-slate-950/80"
          }`}
        >
          {lane.nodeCount}
        </span>
      </div>
    </div>
  );
});

const RadialRingBackdropNode = memo(function RadialRingBackdropNode({
  data,
}: NodeProps<RadialRingFlowNode>) {
  const d = data.radius * 2;
  const isLight = Boolean(data.isLight);
  return (
    <div
      style={{ width: d, height: d }}
      className={`pointer-events-none relative select-none rounded-full border border-dashed ${
        isLight ? "border-sky-600/35" : "border-cyan-500/25"
      }`}
    >
      <span
        className={`absolute -top-3 left-1/2 -translate-x-1/2 rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${
          isLight
            ? "border-sky-300 bg-white text-sky-800 shadow-xs"
            : "border-cyan-500/30 bg-slate-950/90 text-cyan-300"
        }`}
      >
        {data.label}
      </span>
    </div>
  );
});

const SocEntityNode = memo(function SocEntityNode({ data }: NodeProps<SocFlowNode>) {
  const {
    rawNode,
    displayLabel,
    shortLabel,
    visual,
    isLight,
    dimmed,
    isCurrentStep,
    isSelected,
    onPath,
    isSearchMatch,
    isSevered,
    isContainedDownstream,
    isPinned,
    soarStatus,
    chokepoint,
    clusterMeta,
    onExpandCluster,
  } = data;
  const risk = (rawNode.risk_level ?? "medium").toLowerCase();
  const isHighRisk = risk === "critical" || risk === "high";
  const badges = Array.isArray(rawNode.badges) ? rawNode.badges : [];
  const geo = rawNode.geo;

  const borderCol = isSevered
    ? "#10b981"
    : onPath
      ? "#f43f5e"
      : isSearchMatch
        ? "#eab308"
        : isSelected
          ? isLight
            ? "#0f172a"
            : "#ffffff"
          : isLight
            ? visual.borderLight
            : visual.borderDark;

  return (
    <div
      style={{
        background: isSevered
          ? isLight
            ? "#ecfdf5"
            : "rgba(6, 78, 59, 0.92)"
          : isLight
            ? visual.bgLight
            : visual.bgDark,
        borderColor: borderCol,
        boxShadow: onPath
          ? isLight
            ? "0 0 0 3px #f43f5e, 0 12px 28px rgba(244, 63, 94, 0.28)"
            : "0 0 0 3px #f43f5e, 0 0 28px rgba(244, 63, 94, 0.7)"
          : isSearchMatch
            ? "0 0 0 3px #eab308, 0 10px 24px rgba(234, 179, 8, 0.35)"
            : isSelected
              ? isLight
                ? `0 0 0 3px ${visual.borderLight}, 0 14px 28px rgba(15, 23, 42, 0.18)`
                : `0 0 0 3px ${visual.accent}, 0 14px 30px rgba(0,0,0,0.55)`
              : isCurrentStep
                ? `0 0 0 3px ${visual.accent}, 0 0 24px ${visual.accent}`
                : isLight
                  ? "0 8px 22px rgba(15, 23, 42, 0.09)"
                  : isHighRisk && rawNode.kind === "external_ip"
                    ? "0 0 20px rgba(244, 63, 94, 0.42)"
                    : "0 8px 20px rgba(0, 0, 0, 0.4)",
        opacity: dimmed ? 0.2 : isContainedDownstream ? 0.5 : 1,
      }}
      className={`relative w-[240px] rounded-2xl border-2 px-3.5 py-2.5 text-left transition-all duration-200 ${
        isLight ? "text-slate-900" : "text-white"
      } ${
        clusterMeta
          ? isLight
            ? "ring-2 ring-sky-500/40 ring-offset-2 ring-offset-slate-50"
            : "ring-2 ring-cyan-400/35 ring-offset-2 ring-offset-slate-950"
          : ""
      }`}
    >
      {(isPinned || isSevered || isContainedDownstream || soarStatus || chokepoint?.isTopChokepoint) && (
        <div className="absolute -top-2.5 right-2.5 flex items-center gap-1">
          {isPinned && (
            <span
              title="Node position pinned"
              className={`rounded-full border px-1.5 py-0.2 text-[9px] font-bold shadow-sm ${
                isLight
                  ? "border-slate-300 bg-white text-sky-700"
                  : "border-slate-500 bg-slate-900 text-cyan-300"
              }`}
            >
              📌
            </span>
          )}
          {isSevered && (
            <span className="rounded-full border border-emerald-300 bg-emerald-600 px-2 py-0.2 text-[9px] font-extrabold uppercase text-white shadow-sm">
              ✂ Severed
            </span>
          )}
          {!isSevered && isContainedDownstream && (
            <span
              className={`rounded-full border px-2 py-0.2 text-[9px] font-bold uppercase shadow-sm ${
                isLight
                  ? "border-emerald-300 bg-emerald-50 text-emerald-800"
                  : "border-emerald-400/50 bg-slate-900 text-emerald-300"
              }`}
            >
              🛡️ Contained
            </span>
          )}
          {soarStatus && (
            <span className="rounded-full border border-amber-300/60 bg-amber-500 px-2 py-0.2 text-[9px] font-extrabold uppercase text-slate-950 shadow-sm">
              🛡️ SOAR {soarStatus === "applied" ? "Applied" : "Staged"}
            </span>
          )}
          {!isSevered && !isContainedDownstream && chokepoint?.isTopChokepoint && (
            <span
              title={`Containing this chokepoint severs ${chokepoint.severedPathsPct}% of downstream paths`}
              className="rounded-full border border-rose-300/60 bg-rose-600 px-2 py-0.2 text-[9px] font-extrabold uppercase text-white shadow-sm"
            >
              ⚡ Chokepoint -{chokepoint.severedPathsPct}%
            </span>
          )}
        </div>
      )}

      {!dimmed && (onPath || isCurrentStep || (rawNode.kind === "external_ip" && isHighRisk)) && (
        <span
          style={{ borderColor: onPath ? "#fb7185" : visual.accent }}
          className="pointer-events-none absolute -inset-1.5 animate-pulse rounded-2xl border opacity-65"
        />
      )}

      <Handle
        type="target"
        position={Position.Left}
        className={
          isLight
            ? "!h-2.5 !w-2.5 !border-2 !border-white !bg-slate-600"
            : "!h-2.5 !w-2.5 !border-2 !border-slate-900 !bg-slate-200"
        }
      />

      <div className="flex items-center justify-between gap-1.5">
        <span
          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[9px] font-bold uppercase tracking-wider ${
            isLight ? visual.badgeClsLight : visual.badgeCls
          }`}
        >
          <span aria-hidden>{visual.icon}</span>
          <span>{clusterMeta ? "Super-Cluster" : visual.categoryLabel}</span>
        </span>

        {rawNode.risk_level && (
          <span
            className={`rounded-sm px-1.5 py-0.5 text-[9px] font-extrabold uppercase ${
              risk === "critical" || risk === "high"
                ? isLight
                  ? "bg-rose-100 text-rose-800"
                  : "bg-rose-500/30 text-rose-100"
                : risk === "medium"
                  ? isLight
                    ? "bg-amber-100 text-amber-800"
                    : "bg-amber-500/30 text-amber-100"
                  : isLight
                    ? "bg-slate-100 text-slate-700"
                    : "bg-slate-700/80 text-slate-200"
            }`}
          >
            {rawNode.risk_level.replace(/_/g, " ")}
          </span>
        )}
      </div>

      <div
        className={`mt-1.5 truncate font-mono text-xs font-bold ${
          isLight ? "text-slate-900" : "text-white"
        }`}
        title={displayLabel}
      >
        {shortLabel}
      </div>

      {geo && (geo.country_iso2 || geo.country || geo.asn) && (
        <div
          className={`mt-1 flex flex-wrap items-center gap-1 text-[10px] ${
            isLight ? "text-slate-700" : "text-slate-200"
          }`}
        >
          {(geo.country_iso2 || geo.country) && (
            <span
              className={`rounded-sm px-1.5 py-0.5 font-semibold ${
                isLight ? "border border-slate-200 bg-slate-100" : "bg-black/35"
              }`}
            >
              🌍 {geo.country_iso2 || geo.country}
              {geo.city ? ` · ${geo.city}` : ""}
            </span>
          )}
          {geo.asn && (
            <span
              className={`max-w-[145px] truncate rounded-sm px-1.5 py-0.5 font-mono text-[9px] ${
                isLight
                  ? "border border-slate-200 bg-slate-100 text-slate-600"
                  : "bg-black/35 text-slate-300"
              }`}
              title={String(geo.asn)}
            >
              ASN {String(geo.asn).replace(/^AS/i, "")}
            </span>
          )}
        </div>
      )}

      {clusterMeta ? (
        <div className="mt-1.5 flex items-center justify-between gap-1.5">
          <span className={`truncate text-[10px] ${isLight ? "text-sky-700" : "text-cyan-200"}`}>
            {clusterMeta.subtitle}
          </span>
          {onExpandCluster && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onExpandCluster(clusterMeta.clusterId);
              }}
              className={`nodrag nopan shrink-0 rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold ${
                isLight
                  ? "border-sky-300 bg-sky-50 text-sky-800 hover:bg-sky-100"
                  : "border-cyan-400/50 bg-cyan-500/25 text-cyan-100 hover:bg-cyan-500/40"
              }`}
            >
              ⊞ Fan Out ({clusterMeta.memberNodes.length})
            </button>
          )}
        </div>
      ) : (
        badges.length > 0 && (
          <div className="mt-1.5 flex flex-wrap gap-1">
            {badges.slice(0, 2).map((b, i) => (
              <span
                key={i}
                className={`max-w-full truncate rounded-sm border px-1.5 py-0.5 text-[9px] font-medium ${
                  isLight
                    ? "border-slate-200 bg-slate-100 text-slate-700"
                    : "border-white/15 bg-black/30 text-slate-100"
                }`}
                title={b}
              >
                {b}
              </span>
            ))}
            {badges.length > 2 && (
              <span
                className={`rounded-sm px-1 py-0.5 text-[9px] ${
                  isLight ? "bg-slate-100 text-slate-600" : "bg-black/30 text-slate-300"
                }`}
              >
                +{badges.length - 2}
              </span>
            )}
          </div>
        )
      )}

      <Handle
        type="source"
        position={Position.Right}
        className={
          isLight
            ? "!h-2.5 !w-2.5 !border-2 !border-white !bg-slate-600"
            : "!h-2.5 !w-2.5 !border-2 !border-slate-900 !bg-slate-200"
        }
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
  const isLight = Boolean(data?.isLight);
  const verb = rawEdge?.verb || rawEdge?.label || "related_to";
  const styleMeta = getEdgeStyleByVerb(verb, isLight);
  const dimmed = Boolean(data?.dimmed);
  const isCurrentStep = Boolean(data?.isCurrentStep);
  const isSelected = Boolean(data?.isSelected);
  const onPath = Boolean(data?.onPath);
  const isBlockedSim = Boolean(data?.isBlockedSim);
  const compactLod = Boolean(data?.compactLod);

  const strokeCol = isBlockedSim
    ? isLight
      ? "#94a3b8"
      : "#475569"
    : onPath
      ? isLight
        ? "#e11d48"
        : "#fb7185"
      : isSelected
        ? isLight
          ? "#0f172a"
          : "#ffffff"
        : styleMeta.stroke;

  const showPill = !compactLod || isSelected || onPath || isCurrentStep;

  const pillX = data?.resolvedPillX ?? labelX;
  const pillY = data?.resolvedPillY ?? labelY;
  const showLeader = showPill && Math.hypot(pillX - labelX, pillY - labelY) >= 22;
  const cleanedVol = cleanEdgeVolumeText(rawEdge?.volume_label, verb);
  const shortVol = formatEdgeVolumeLabel(rawEdge?.volume_label, 24, verb);
  const fullTooltip = `${verb}${cleanedVol ? ` · ${cleanedVol}` : ""}${rawEdge?.source_table ? ` [${rawEdge.source_table}]` : ""}`;

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke: strokeCol,
          strokeWidth: onPath ? 3.5 : isSelected || isCurrentStep ? 3 : 2,
          strokeDasharray: isBlockedSim ? "4 5" : styleMeta.dashed ? "6 4" : undefined,
          opacity: dimmed ? 0.14 : isBlockedSim ? 0.35 : 1,
        }}
      />
      {showLeader && (
        <g className="pointer-events-none">
          <line
            x1={labelX}
            y1={labelY}
            x2={pillX}
            y2={pillY}
            stroke={strokeCol}
            strokeWidth={1.1}
            strokeDasharray="2.5 2.5"
            opacity={dimmed ? 0.14 : isBlockedSim ? 0.3 : 0.6}
          />
          <circle
            cx={labelX}
            cy={labelY}
            r={2.2}
            fill={strokeCol}
            opacity={dimmed ? 0.14 : isBlockedSim ? 0.3 : 0.7}
          />
        </g>
      )}
      {showPill && (
        <EdgeLabelRenderer>
          <button
            type="button"
            title={fullTooltip}
            onClick={(evt) => {
              evt.stopPropagation();
              data?.onSelectEdge(id);
            }}
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${pillX}px,${pillY}px)`,
              pointerEvents: "all",
              zIndex: isSelected ? 40 : onPath ? 32 : 10,
              background: onPath
                ? isLight
                  ? "#fff1f2"
                  : "#881337"
                : styleMeta.pillBg,
              color: onPath ? (isLight ? "#9f1239" : "#ffe4e6") : styleMeta.pillText,
              borderColor: onPath
                ? isLight
                  ? "#e11d48"
                  : "#fb7185"
                : isSelected
                  ? isLight
                    ? "#0f172a"
                    : "#ffffff"
                  : styleMeta.stroke,
              opacity: dimmed ? 0.18 : isBlockedSim ? 0.42 : 1,
            }}
            className={`nodrag nopan max-w-[228px] truncate rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold transition hover:!z-50 hover:max-w-none hover:scale-105 ${
              isLight ? "shadow-sm" : "shadow-md"
            }`}
          >
            <span>{isBlockedSim ? "✂ " : `${styleMeta.icon} `}</span>
            <span>{verb}</span>
            {shortVol && !compactLod && (
              <span className="ml-1 hidden font-sans text-[9px] font-normal opacity-90 sm:inline">
                · {shortVol}
              </span>
            )}
          </button>
        </EdgeLabelRenderer>
      )}
    </>
  );
});

const NODE_TYPES: NodeTypes = {
  socEntity: SocEntityNode,
  socSwimlane: SwimlaneBackdropNode,
  socRadialRing: RadialRingBackdropNode,
};

const EDGE_TYPES: EdgeTypes = {
  socCausal: SocCausalEdge,
};

type ContextMenuState =
  | { kind: "node"; x: number; y: number; node: AttackGraphNode }
  | { kind: "edge"; x: number; y: number; edge: AttackGraphEdge }
  | null;

export function AttackGraphPanel() {
  const { focusId } = useParams<{ focusId?: string }>();
  const location = useLocation();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();

  const canChat = isAdmin || has("chat.use");
  const canWarRoom = isAdmin || has("warroom.run");
  const canDemo = isAdmin || has("demo.manage") || has("connections.manage");
  const canSoarPropose = isAdmin || has("soar.propose");
  const canEvidenceWrite = isAdmin || has("evidence.write");
  const canCasesWrite = isAdmin || has("cases.write");

  const rfRef = useRef<ReactFlowInstance<AnyGraphNode, SocFlowEdge> | null>(null);

  const [selectedWorkspaceId, setSelectedWorkspaceId] = useState<string>("");
  const [buildIndicator, setBuildIndicator] = useState<string>("");
  const [buildIncident, setBuildIncident] = useState<string>("");
  const [buildTitle, setBuildTitle] = useState<string>("");
  const [buildLookback, setBuildLookback] = useState<string>("14d");
  const [builderOpen, setBuilderOpen] = useState<boolean>(false);
  const [building, setBuilding] = useState<boolean>(false);
  const [loadingDemo, setLoadingDemo] = useState<boolean>(false);
  const [expandingNodeId, setExpandingNodeId] = useState<string>("");
  const [expandLookback, setExpandLookback] = useState<string>("7d");
  const [statusBanner, setStatusBanner] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string>("");

  // Persisted Dark / Light Graph Theme
  const [graphTheme, setGraphTheme] = useState<GraphTheme>(() => {
    try {
      const saved = window.localStorage.getItem(GRAPH_THEME_STORAGE_KEY);
      return saved === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });
  const isLight = graphTheme === "light";

  const toggleGraphTheme = useCallback((nextTheme?: GraphTheme) => {
    setGraphTheme((prev) => {
      const resolved = nextTheme ?? (prev === "dark" ? "light" : "dark");
      try {
        window.localStorage.setItem(GRAPH_THEME_STORAGE_KEY, resolved);
      } catch {
        // Ignore storage quota / private mode
      }
      return resolved;
    });
  }, []);

  // Layout, Clustering, LOD, Search & Filter Controls
  const [layoutMode, setLayoutMode] = useState<GraphLayoutMode>("swimlanes");
  const [clusteringPref, setClusteringPref] = useState<"auto" | "on" | "off">("auto");
  const [expandedClusterIds, setExpandedClusterIds] = useState<Set<string>>(() => new Set());
  const [zoomLevel, setZoomLevel] = useState<number>(0.85);
  const [canvasSearch, setCanvasSearch] = useState<string>("");
  const [soloFamily, setSoloFamily] = useState<string>("");
  const [sourceTableFilter, setSourceTableFilter] = useState<string>("");
  const [highRiskOnly, setHighRiskOnly] = useState<boolean>(false);
  const [hiddenNodeIds, setHiddenNodeIds] = useState<Set<string>>(() => new Set());
  const [focusNeighborhoodId, setFocusNeighborhoodId] = useState<string>("");
  const [pinnedPositions, setPinnedPositions] = useState<Map<string, { x: number; y: number }>>(
    () => new Map(),
  );

  // Pathfinding & Chokepoint "What-If" Containment Simulator
  const [criticalPathAuto, setCriticalPathAuto] = useState<boolean>(false);
  const [pathPickerOpen, setPathPickerOpen] = useState<boolean>(false);
  const [pathStartId, setPathStartId] = useState<string>("");
  const [pathEndId, setPathEndId] = useState<string>("");
  const [severedNodeIds, setSeveredNodeIds] = useState<Set<string>>(() => new Set());
  const [attachingCase, setAttachingCase] = useState<boolean>(false);

  // Right-Click Context Menu, Export Menu & Graph Library Manager Modal
  const [contextMenu, setContextMenu] = useState<ContextMenuState>(null);
  const [exportMenuOpen, setExportMenuOpen] = useState<boolean>(false);
  const [libraryModalOpen, setLibraryModalOpen] = useState<boolean>(false);
  const [renameDraft, setRenameDraft] = useState<string>("");
  const [mergeSelectedIds, setMergeSelectedIds] = useState<string[]>([]);
  const [mergingBusy, setMergingBusy] = useState<boolean>(false);

  // Selection & Inline Action States for Right-Side Inspector
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [tracingIamNodeId, setTracingIamNodeId] = useState<string>("");
  const [hostIamTrace, setHostIamTrace] = useState<HostBlastRadiusResponse | null>(null);
  const [hostIamError, setHostIamError] = useState<string>("");
  const [enrichingTi, setEnrichingTi] = useState<boolean>(false);
  const [tiResult, setTiResult] = useState<HuntEnrichTiResponse | null>(null);
  const [soarBusy, setSoarBusy] = useState<boolean>(false);
  const [liveKqlBusy, setLiveKqlBusy] = useState<boolean>(false);
  const [liveKqlResult, setLiveKqlResult] = useState<HuntQueryResponse | null>(null);
  const [pinEvidenceState, setPinEvidenceState] = useState<"" | "pinning" | "pinned">("");

  // Chronological Time-Scrubber Replay state
  const [replayStepIndex, setReplayStepIndex] = useState<number>(-1);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [playbackMs, setPlaybackMs] = useState<number>(1100);
  const [hideFutureHops, setHideFutureHops] = useState<boolean>(false);
  const [autoFollowCamera, setAutoFollowCamera] = useState<boolean>(true);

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
  const selectedWs = workspaces.find((w) => w.id === selectedWorkspaceId) ?? workspaces[0] ?? null;
  const isDemoWorkspace = Boolean(selectedWs?.is_demo);

  const socOverviewQ = useQuery({
    queryKey: ["socOverview", selectedWorkspaceId || "default"],
    queryFn: () => api.socOverview(selectedWorkspaceId || undefined),
    staleTime: 45_000,
    retry: false,
  });

  const soarActionsQ = useQuery({
    queryKey: ["soarActions", selectedWorkspaceId || "all"],
    queryFn: () =>
      api.responseActions(
        selectedWorkspaceId ? { workspace_id: selectedWorkspaceId } : undefined,
      ),
    staleTime: 20_000,
    retry: false,
  });

  useEffect(() => {
    if (!workspacesQ.isSuccess) return;
    if (workspaces.length === 0) {
      if (selectedWorkspaceId) setSelectedWorkspaceId("");
      return;
    }
    const sp = new URLSearchParams(location.search);
    const urlWs = sp.get("workspace") || sp.get("workspace_id") || "";
    if (urlWs && workspaces.some((w) => w.id === urlWs) && selectedWorkspaceId !== urlWs) {
      setSelectedWorkspaceId(urlWs);
      return;
    }
    if (!selectedWorkspaceId || !workspaces.some((w) => w.id === selectedWorkspaceId)) {
      let savedPrimary = "";
      try {
        savedPrimary = JSON.parse(localStorage.getItem(PRIMARY_WORKSPACE_KEY) || '""') || "";
      } catch {
        savedPrimary = "";
      }
      const def =
        workspaces.find((w) => w.id === savedPrimary) ??
        workspaces.find((w) => w.is_default) ??
        workspaces.find((w) => w.is_demo) ??
        workspaces[0];
      if (def) {
        setSelectedWorkspaceId(def.id);
        if (def.is_demo && !buildIndicator) setBuildIndicator("198.51.100.77");
      }
    }
  }, [buildIndicator, location.search, workspacesQ.isSuccess, selectedWorkspaceId, workspaces]);

  const deepLinkHandledRef = useRef<string>("");

  useEffect(() => {
    const sp = new URLSearchParams(location.search);
    const ws = sp.get("workspace") || sp.get("workspace_id") || "";
    const ind = (sp.get("indicator") || "").trim();
    const incRaw = (sp.get("incident") || "").trim().replace(/^#/, "");
    if (ws) setSelectedWorkspaceId(ws);
    if (ind) {
      setBuildIndicator(ind);
      setBuilderOpen(true);
    }
    if (incRaw) {
      setBuildIncident(incRaw);
      setBuilderOpen(true);
    }
    if ((!ind && !incRaw) || focusId || !graphsQ.isSuccess) return;
    const sig = `${ws}|${ind}|${incRaw}`;
    if (deepLinkHandledRef.current === sig) return;
    deepLinkHandledRef.current = sig;

    // Prefer an existing non-stub graph matching this Incident # or indicator, else auto-build once
    const incPattern = incRaw
      ? new RegExp(`(?:#|incident\\s+)${incRaw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?!\\d)`, "i")
      : null;
    const existingMatch = savedGraphs.find((g) => {
      if (ws && g.workspace_id && g.workspace_id !== ws) return false;
      const tLow = (g.title || "").toLowerCase();
      if (incPattern && incPattern.test(g.title || "")) {
        return (g.edge_count ?? 0) > 0;
      }
      if (ind && tLow.includes(ind.toLowerCase())) {
        return (g.edge_count ?? 0) > 0;
      }
      return false;
    });
    if (existingMatch) {
      setBuilderOpen(false);
      navigate(`/graph/${encodeURIComponent(existingMatch.id)}`, { replace: true });
      return;
    }

    const parsedInc = incRaw ? Number.parseInt(incRaw, 10) : NaN;
    setBuilding(true);
    setErrorMsg("");
    void api
      .buildAttackGraph({
        workspace_id: ws || selectedWorkspaceId || undefined,
        lookback: "14d",
        ...(ind ? { indicator: ind } : {}),
        ...(Number.isFinite(parsedInc) ? { incident_number: parsedInc } : {}),
      })
      .then(async (res) => {
        qc.setQueryData(["attackGraph", res.graph.id], res);
        await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
        setBuilderOpen(false);
        setStatusBanner(
          `Built "${res.graph.title}" (${res.graph.nodes_json?.length ?? 0} nodes · ${res.graph.edges_json?.length ?? 0} causal edges)`,
        );
        navigate(`/graph/${encodeURIComponent(res.graph.id)}`, { replace: true });
      })
      .catch((err) => {
        setErrorMsg(formatError(err));
      })
      .finally(() => {
        setBuilding(false);
      });
  }, [focusId, graphsQ.isSuccess, location.search, navigate, qc, savedGraphs, selectedWorkspaceId]);

  const defaultGraphCandidate = useMemo(() => {
    if (savedGraphs.length === 0) return "";
    const wsScoped = selectedWorkspaceId
      ? savedGraphs.filter((g) => !g.workspace_id || g.workspace_id === selectedWorkspaceId)
      : savedGraphs;
    const pool = wsScoped.length > 0 ? wsScoped : savedGraphs;
    const nonTrivial = pool.find((g) => (g.edge_count ?? 0) > 0 || (g.node_count ?? 0) > 1);
    return (nonTrivial ?? pool[0])?.id ?? "";
  }, [savedGraphs, selectedWorkspaceId]);

  const effectiveGraphId = focusId || defaultGraphCandidate;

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

  const rawNodes: AttackGraphNode[] = useMemo(
    () => (Array.isArray(graph?.nodes_json) ? graph.nodes_json : []),
    [graph?.nodes_json],
  );
  const rawEdges: AttackGraphEdge[] = useMemo(
    () => (Array.isArray(graph?.edges_json) ? graph.edges_json : []),
    [graph?.edges_json],
  );

  // Reset transient overlays when switching graphs
  useEffect(() => {
    setIsPlaying(false);
    setReplayStepIndex(-1);
    setExpandedClusterIds(new Set());
    setHiddenNodeIds(new Set());
    setFocusNeighborhoodId("");
    setSourceTableFilter("");
    setPinnedPositions(new Map());
    setSeveredNodeIds(new Set());
    setPathStartId("");
    setPathEndId("");
    setCriticalPathAuto(false);
    setContextMenu(null);
    setRenameDraft(graph?.title || "");
    if (graph?.nodes_json?.length) {
      const perimeter =
        graph.nodes_json.find((n) => n.kind === "external_ip") ?? graph.nodes_json[0];
      setSelectedNodeId(perimeter.id);
      setSelectedEdgeId(null);
    } else {
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
    }
  }, [graph?.id, graph?.nodes_json, graph?.title]);

  // Smart Super-Node Clustering (/24 CIDR & AWS Account IAM collapsing)
  const clusteringEnabled =
    clusteringPref === "on" || (clusteringPref === "auto" && rawNodes.length >= 16);

  const handleExpandCluster = useCallback((clusterId: string) => {
    setExpandedClusterIds((prev) => {
      const next = new Set(prev);
      next.add(clusterId);
      return next;
    });
  }, []);

  const clusteredTopology = useMemo(
    () => buildClusteredTopology(rawNodes, rawEdges, clusteringEnabled, expandedClusterIds),
    [clusteringEnabled, expandedClusterIds, rawEdges, rawNodes],
  );

  const availableSourceTables = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of rawEdges) {
      const tbl = (e.source_table || "").trim();
      if (tbl) counts.set(tbl, (counts.get(tbl) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [rawEdges]);

  // Apply Hidden Nodes, Source Table Filter, 1-Hop Neighborhood Focus, Risk Filter & Family Solo
  const { activeNodes, activeEdges } = useMemo(() => {
    let baseNodes = clusteredTopology.nodes.filter((n) => !hiddenNodeIds.has(n.id));
    let candidateEdges = clusteredTopology.edges;

    if (sourceTableFilter) {
      candidateEdges = candidateEdges.filter((e) => e.source_table === sourceTableFilter);
      const tableLinkedIds = new Set<string>();
      for (const e of candidateEdges) {
        tableLinkedIds.add(resolveEdgeSource(e));
        tableLinkedIds.add(resolveEdgeTarget(e));
      }
      baseNodes = baseNodes.filter((n) => tableLinkedIds.has(n.id));
    }

    if (highRiskOnly) {
      baseNodes = baseNodes.filter((n) => {
        const r = (n.risk_level ?? "low").toLowerCase();
        return r === "critical" || r === "high" || n.id === selectedNodeId;
      });
    }

    if (focusNeighborhoodId) {
      const neigh = new Set<string>([focusNeighborhoodId]);
      for (const e of candidateEdges) {
        const s = resolveEdgeSource(e);
        const t = resolveEdgeTarget(e);
        if (s === focusNeighborhoodId) neigh.add(t);
        if (t === focusNeighborhoodId) neigh.add(s);
      }
      baseNodes = baseNodes.filter((n) => neigh.has(n.id));
    }

    const allowedIds = new Set(baseNodes.map((n) => n.id));
    const baseEdges = candidateEdges.filter(
      (e) => allowedIds.has(resolveEdgeSource(e)) && allowedIds.has(resolveEdgeTarget(e)),
    );
    return { activeNodes: baseNodes, activeEdges: baseEdges };
  }, [clusteredTopology, focusNeighborhoodId, hiddenNodeIds, highRiskOnly, selectedNodeId, sourceTableFilter]);

  // Multi-Layout Engine (Swimlanes, Hierarchical Sugiyama, Radial Rings, Clustered Islands)
  const layoutResult = useMemo(
    () => computeGraphLayout(activeNodes, activeEdges, layoutMode),
    [activeEdges, activeNodes, layoutMode],
  );

  // Re-fit view smoothly when layout mode, clustering, or graph changes
  useEffect(() => {
    if (!rfRef.current || activeNodes.length === 0) return;
    const t = window.setTimeout(() => {
      rfRef.current?.fitView({
        padding: 0.2,
        maxZoom: activeNodes.length <= 2 ? 0.95 : 1.25,
        duration: 280,
      });
    }, 60);
    return () => window.clearTimeout(t);
  }, [activeNodes.length, clusteringEnabled, expandedClusterIds.size, graph?.id, layoutMode]);

  // Chokepoint Centrality & What-If Containment Simulator
  const { chokepoints, simulation } = useMemo(
    () => evaluateChokepointsAndSimulation(activeNodes, activeEdges, severedNodeIds),
    [activeEdges, activeNodes, severedNodeIds],
  );

  // Shortest / Critical Path Calculation
  const activePath = useMemo(() => {
    if (pathStartId && pathEndId) {
      return findCausalPath(activeNodes, activeEdges, pathStartId, pathEndId, severedNodeIds);
    }
    if (criticalPathAuto) {
      return findHighestRiskAttackPath(activeNodes, activeEdges, severedNodeIds);
    }
    return { nodeIds: new Set<string>(), edgeIds: new Set<string>(), orderedNodeIds: [] as string[] };
  }, [activeEdges, activeNodes, criticalPathAuto, pathEndId, pathStartId, severedNodeIds]);

  const hasActivePath = activePath.nodeIds.size >= 2;

  // Map SOAR actions to node values/labels for live shield badges
  const soarByTargetLow = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of soarActionsQ.data?.actions ?? []) {
      if (a.status === "rejected" || a.status === "rolled_back") continue;
      const t = (a.target_id || "").trim().toLowerCase();
      if (t) map.set(t, a.status);
    }
    return map;
  }, [soarActionsQ.data?.actions]);

  // Ordered chronological replay checkpoints + 24-bin event-density histogram
  const replayTimeline = useMemo(() => {
    const stamps = new Map<number, { description: string; nodeId?: string }>();
    const addIso = (iso: string | null | undefined, description: string, nodeId?: string) => {
      if (!iso) return;
      const ms = Date.parse(iso);
      if (!Number.isFinite(ms)) return;
      if (!stamps.has(ms)) stamps.set(ms, { description, nodeId });
    };

    addIso(graph?.time_min_utc, "Window start");
    for (const n of activeNodes) {
      addIso(n.first_seen_utc, `${resolveNodeLabel(n)} first seen`, n.id);
    }
    for (const e of activeEdges) {
      addIso(
        e.timestamp_utc,
        `${e.verb}${e.source_table ? ` (${e.source_table})` : ""}`,
        resolveEdgeTarget(e),
      );
    }
    addIso(graph?.time_max_utc, "Latest activity");

    return Array.from(stamps.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([ms, info]) => ({
        ms,
        iso: new Date(ms).toISOString(),
        description: info.description,
        nodeId: info.nodeId,
      }));
  }, [activeEdges, activeNodes, graph?.time_max_utc, graph?.time_min_utc]);

  const histogramBins = useMemo(() => {
    const BINS = 24;
    if (replayTimeline.length < 2) return [];
    const minMs = replayTimeline[0].ms;
    const maxMs = replayTimeline[replayTimeline.length - 1].ms;
    const span = Math.max(1, maxMs - minMs);
    const counts = new Array<number>(BINS).fill(0);
    for (const pt of replayTimeline) {
      const b = Math.min(BINS - 1, Math.floor(((pt.ms - minMs) / span) * BINS));
      counts[b] += 1;
    }
    const peak = Math.max(...counts, 1);
    return counts.map((c, idx) => ({
      idx,
      count: c,
      pct: Math.max(12, Math.round((c / peak) * 100)),
      targetStep: Math.min(
        replayTimeline.length - 1,
        Math.round(((idx + 0.5) / BINS) * (replayTimeline.length - 1)),
      ),
    }));
  }, [replayTimeline]);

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

  // Auto-advance timer + camera follow while playing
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

  useEffect(() => {
    if (!isPlaying || !autoFollowCamera || !cursorCheckpoint?.nodeId || !rfRef.current) return;
    const pos = layoutResult.positions.get(cursorCheckpoint.nodeId);
    if (pos) {
      void rfRef.current.setCenter(pos.x + 120, pos.y + 55, { zoom: Math.max(zoomLevel, 0.78), duration: 380 });
    }
  }, [autoFollowCamera, cursorCheckpoint?.nodeId, isPlaying, layoutResult.positions, zoomLevel]);

  // Keyboard shortcuts (`[` / `]` step replay, `Escape` clear overlays)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "Escape") {
        setContextMenu(null);
        setExportMenuOpen(false);
      } else if (e.key === " " && replayTimeline.length > 1) {
        e.preventDefault();
        setIsPlaying((prev) => {
          if (!prev && (replayStepIndex < 0 || replayStepIndex >= replayTimeline.length - 1)) {
            setReplayStepIndex(0);
          }
          return !prev;
        });
      } else if ((e.key === "f" || e.key === "F") && !e.ctrlKey && !e.metaKey && rfRef.current) {
        void rfRef.current.fitView({
          padding: 0.2,
          maxZoom: activeNodes.length <= 2 ? 0.95 : 1.25,
          duration: 260,
        });
      } else if ((e.key === "t" || e.key === "T") && !e.ctrlKey && !e.metaKey && !e.altKey) {
        toggleGraphTheme();
      } else if (e.key === "[" && replayTimeline.length > 1) {
        setIsPlaying(false);
        setReplayStepIndex((p) => Math.max(0, (p < 0 ? replayTimeline.length - 1 : p) - 1));
      } else if (e.key === "]" && replayTimeline.length > 1) {
        setIsPlaying(false);
        setReplayStepIndex((p) => Math.min(replayTimeline.length - 1, (p < 0 ? 0 : p) + 1));
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeNodes.length, replayStepIndex, replayTimeline.length, toggleGraphTheme]);

  const handleSelectEdge = useCallback((edgeId: string) => {
    setSelectedEdgeId(edgeId);
    setSelectedNodeId(null);
    setContextMenu(null);
  }, []);

  // Search spotlight pan-to-first-match
  const searchQueryLow = canvasSearch.trim().toLowerCase();
  const searchMatchedIds = useMemo(() => {
    if (!searchQueryLow) return new Set<string>();
    const out = new Set<string>();
    for (const n of activeNodes) {
      const lbl = resolveNodeLabel(n).toLowerCase();
      const asn = String(n.geo?.asn || "").toLowerCase();
      if (
        lbl.includes(searchQueryLow) ||
        n.id.toLowerCase().includes(searchQueryLow) ||
        asn.includes(searchQueryLow) ||
        (n.badges ?? []).some((b) => b.toLowerCase().includes(searchQueryLow))
      ) {
        out.add(n.id);
      }
    }
    return out;
  }, [activeNodes, searchQueryLow]);

  function handleSpotlightFirstMatch() {
    const firstId = Array.from(searchMatchedIds)[0];
    if (!firstId) return;
    setSelectedNodeId(firstId);
    setSelectedEdgeId(null);
    const pos = layoutResult.positions.get(firstId);
    if (pos && rfRef.current) {
      void rfRef.current.setCenter(pos.x + 120, pos.y + 55, { zoom: 1.0, duration: 350 });
    }
  }

  const compactLod = zoomLevel < 0.56 && activeEdges.length >= 12;

  const { flowNodes, flowEdges } = useMemo(() => {
    const cursorMs = cursorCheckpoint?.ms ?? Infinity;
    const prevMs =
      effectiveCursorIndex > 0 ? replayTimeline[effectiveCursorIndex - 1].ms : -Infinity;

    const nodeEarliestMs = new Map<string, number>();
    for (const n of activeNodes) {
      const t = Date.parse(n.first_seen_utc || "");
      if (Number.isFinite(t)) nodeEarliestMs.set(n.id, t);
    }
    for (const e of activeEdges) {
      const t = Date.parse(e.timestamp_utc || "");
      if (!Number.isFinite(t)) continue;
      for (const nid of [resolveEdgeSource(e), resolveEdgeTarget(e)]) {
        const existing = nodeEarliestMs.get(nid);
        if (existing === undefined || t < existing) nodeEarliestMs.set(nid, t);
      }
    }

    const backdropNodes: AnyGraphNode[] = [];
    if (layoutMode === "swimlanes" || layoutMode === "clustered") {
      for (const sl of layoutResult.swimlanes) {
        backdropNodes.push({
          id: `__lane_${sl.laneIndex}`,
          type: "socSwimlane",
          position: { x: sl.x, y: sl.y },
          selectable: false,
          draggable: false,
          focusable: false,
          zIndex: -10,
          data: { lane: sl, isLight },
        });
      }
    } else if (layoutMode === "radial") {
      for (const rr of layoutResult.radialRings) {
        backdropNodes.push({
          id: `__ring_${rr.radius}`,
          type: "socRadialRing",
          position: { x: rr.cx - rr.radius, y: rr.cy - rr.radius },
          selectable: false,
          draggable: false,
          focusable: false,
          zIndex: -10,
          data: { radius: rr.radius, label: rr.label, isLight },
        });
      }
    }

    const builtEntityNodes: SocFlowNode[] = [];
    const visibleNodeIds = new Set<string>();

    for (const n of activeNodes) {
      const t = nodeEarliestMs.get(n.id);
      const inFuture =
        (isScrubbing || isPlaying) && t !== undefined && Number.isFinite(cursorMs) && t > cursorMs;
      if (inFuture && hideFutureHops) continue;

      const isCurrentStep =
        (isScrubbing || isPlaying) &&
        t !== undefined &&
        t <= cursorMs &&
        t > prevMs;

      const vis = getNodeVisual(n.kind, n.risk_level);
      const dispLabel = resolveNodeLabel(n);
      const onPath = hasActivePath && activePath.nodeIds.has(n.id);
      const isSearchMatch = searchMatchedIds.has(n.id);
      const familyDimmed = Boolean(soloFamily && vis.familyKey !== soloFamily);
      const pathDimmed = hasActivePath && !onPath;
      const searchDimmed = Boolean(searchQueryLow && !isSearchMatch);
      const dimmed = inFuture || familyDimmed || pathDimmed || searchDimmed;

      const rawTargetKey = String(n.value || dispLabel).trim().toLowerCase();
      const soarStatus = soarByTargetLow.get(rawTargetKey);

      visibleNodeIds.add(n.id);
      builtEntityNodes.push({
        id: n.id,
        type: "socEntity",
        position: pinnedPositions.get(n.id) ?? layoutResult.positions.get(n.id) ?? { x: 80, y: 120 },
        zIndex: onPath || selectedNodeId === n.id ? 28 : 10,
        data: {
          rawNode: n,
          displayLabel: dispLabel,
          shortLabel: shortenLabelForCard(dispLabel),
          visual: vis,
          isLight,
          dimmed,
          isCurrentStep,
          isSelected: selectedNodeId === n.id,
          onPath,
          isSearchMatch,
          isSevered: simulation.severedNodeIds.has(n.id),
          isContainedDownstream: simulation.containedNodeIds.has(n.id),
          isPinned: pinnedPositions.has(n.id),
          soarStatus,
          chokepoint: chokepoints.get(n.id),
          clusterMeta: clusteredTopology.clustersByNodeId.get(n.id),
          onExpandCluster: handleExpandCluster,
        },
      });
    }

    // 2D AABB collision & entity-card avoidance for edge label pills using exact canvas coordinates
    type PillBox = { cx: number; cy: number; halfW: number; halfH: number };
    const obstacleBoxes: PillBox[] = builtEntityNodes.map((nd) => ({
      cx: nd.position.x + 120,
      cy: nd.position.y + 72,
      halfW: 128,
      halfH: 80,
    }));

    const candidateOffsets: [number, number][] = [[0, 0]];
    for (let step = 1; step <= 28; step++) {
      const dy = step * 35;
      candidateOffsets.push([0, -dy], [0, dy]);
      if (step <= 14) {
        candidateOffsets.push([-196, -dy + 17], [196, -dy + 17], [-196, dy - 17], [196, dy - 17]);
      }
    }
    candidateOffsets.push([-196, 0], [196, 0]);

    const boxOverlapArea = (cx: number, cy: number, hw: number, hh: number, b: PillBox) => {
      const ox = Math.min(cx + hw, b.cx + b.halfW) - Math.max(cx - hw, b.cx - b.halfW);
      if (ox <= 0) return 0;
      const oy = Math.min(cy + hh, b.cy + b.halfH) - Math.max(cy - hh, b.cy - b.halfH);
      return oy > 0 ? ox * oy : 0;
    };

    type PreEdge = {
      edge: AttackGraphEdge;
      source: string;
      target: string;
      inFuture: boolean;
      isCurrentStep: boolean;
      styleMeta: ReturnType<typeof getEdgeStyleByVerb>;
      onPath: boolean;
      isBlockedSim: boolean;
      dimmed: boolean;
      isSelected: boolean;
      anchorX: number;
      anchorY: number;
      pillHalfW: number;
      showPill: boolean;
    };

    const preEdges: PreEdge[] = [];
    for (const e of activeEdges) {
      const source = resolveEdgeSource(e);
      const target = resolveEdgeTarget(e);
      if (!visibleNodeIds.has(source) || !visibleNodeIds.has(target)) continue;

      const t = Date.parse(e.timestamp_utc || "");
      const inFuture =
        (isScrubbing || isPlaying) && Number.isFinite(t) && Number.isFinite(cursorMs) && t > cursorMs;
      if (inFuture && hideFutureHops) continue;

      const isCurrentStep =
        (isScrubbing || isPlaying) && Number.isFinite(t) && t <= cursorMs && t > prevMs;
      const styleMeta = getEdgeStyleByVerb(e.verb, isLight);
      const onPath = hasActivePath && activePath.edgeIds.has(e.id);
      const isBlockedSim = simulation.blockedEdgeIds.has(e.id);
      const dimmed = inFuture || (hasActivePath && !onPath);
      const isSelected = selectedEdgeId === e.id;
      const showPill = !compactLod || isSelected || onPath || isCurrentStep;

      const sp = pinnedPositions.get(source) ?? layoutResult.positions.get(source) ?? { x: 0, y: 0 };
      const tp = pinnedPositions.get(target) ?? layoutResult.positions.get(target) ?? { x: 0, y: 0 };
      const [, anchorX, anchorY] = getSmoothStepPath({
        sourceX: sp.x + 240,
        sourceY: sp.y + 62,
        sourcePosition: Position.Right,
        targetX: tp.x,
        targetY: tp.y + 62,
        targetPosition: Position.Left,
        borderRadius: 16,
      });

      const verb = e.verb || e.label || "related_to";
      const shortVol = compactLod ? "" : formatEdgeVolumeLabel(e.volume_label, 24, verb);
      const estWidth = Math.min(
        228,
        Math.max(88, (verb.length + 3) * 6.5 + (shortVol ? (shortVol.length + 3) * 5.5 : 0) + 28),
      );

      preEdges.push({
        edge: e,
        source,
        target,
        inFuture,
        isCurrentStep,
        styleMeta,
        onPath,
        isBlockedSim,
        dimmed,
        isSelected,
        anchorX,
        anchorY,
        pillHalfW: estWidth / 2 + 8,
        showPill,
      });
    }

    // Assign priority edges (selected / Critical Path) first, then top-to-bottom by anchorY
    const placementOrder = [...preEdges].sort((a, b) => {
      const pa = (a.isSelected ? 4 : 0) + (a.onPath ? 2 : 0) + (a.dimmed ? -1 : 0);
      const pb = (b.isSelected ? 4 : 0) + (b.onPath ? 2 : 0) + (b.dimmed ? -1 : 0);
      if (pb !== pa) return pb - pa;
      return a.anchorY - b.anchorY;
    });

    const assignedPositions = new Map<string, { x: number; y: number }>();
    for (const pe of placementOrder) {
      if (!pe.showPill) {
        assignedPositions.set(pe.edge.id, { x: pe.anchorX, y: pe.anchorY });
        continue;
      }
      let bestX = pe.anchorX;
      let bestY = pe.anchorY;
      let bestPenalty = Number.POSITIVE_INFINITY;
      for (const [dx, dy] of candidateOffsets) {
        const cx = pe.anchorX + dx;
        const cy = pe.anchorY + dy;
        let overlap = 0;
        for (const box of obstacleBoxes) {
          overlap += boxOverlapArea(cx, cy, pe.pillHalfW, 17, box);
        }
        if (overlap === 0) {
          bestX = cx;
          bestY = cy;
          bestPenalty = 0;
          break;
        }
        const distPenalty = Math.hypot(dx, dy) * 0.25;
        if (overlap + distPenalty < bestPenalty) {
          bestPenalty = overlap + distPenalty;
          bestX = cx;
          bestY = cy;
        }
      }
      assignedPositions.set(pe.edge.id, { x: bestX, y: bestY });
      obstacleBoxes.push({
        cx: bestX,
        cy: bestY,
        halfW: pe.pillHalfW,
        halfH: 17,
      });
    }

    const builtEdges: SocFlowEdge[] = preEdges.map((pe) => {
      const pos = assignedPositions.get(pe.edge.id) ?? { x: pe.anchorX, y: pe.anchorY };
      return {
        id: pe.edge.id,
        source: pe.source,
        target: pe.target,
        type: "socCausal",
        animated: !pe.inFuture && !pe.isBlockedSim && (pe.onPath || !pe.styleMeta.dashed || pe.isCurrentStep),
        zIndex: pe.onPath ? 15 : 2,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: pe.onPath
            ? isLight
              ? "#e11d48"
              : "#fb7185"
            : pe.isSelected
              ? isLight
                ? "#0f172a"
                : "#ffffff"
              : pe.styleMeta.stroke,
          width: 18,
          height: 18,
        },
        data: {
          rawEdge: pe.edge,
          isLight,
          dimmed: pe.dimmed,
          isCurrentStep: pe.isCurrentStep,
          isSelected: pe.isSelected,
          onPath: pe.onPath,
          isBlockedSim: pe.isBlockedSim,
          compactLod,
          resolvedPillX: pos.x,
          resolvedPillY: pos.y,
          onSelectEdge: handleSelectEdge,
        },
      };
    });

    return { flowNodes: [...backdropNodes, ...builtEntityNodes], flowEdges: builtEdges };
  }, [
    activeEdges,
    activeNodes,
    activePath,
    chokepoints,
    clusteredTopology.clustersByNodeId,
    compactLod,
    cursorCheckpoint?.ms,
    effectiveCursorIndex,
    handleExpandCluster,
    handleSelectEdge,
    hasActivePath,
    hideFutureHops,
    isLight,
    isPlaying,
    isScrubbing,
    layoutMode,
    layoutResult,
    pinnedPositions,
    replayTimeline,
    searchMatchedIds,
    searchQueryLow,
    selectedEdgeId,
    selectedNodeId,
    simulation,
    soarByTargetLow,
    soloFamily,
  ]);

  const inspectedNode = useMemo(() => {
    if (!selectedNodeId) return null;
    return (
      activeNodes.find((n) => n.id === selectedNodeId) ??
      rawNodes.find((n) => n.id === selectedNodeId) ??
      null
    );
  }, [activeNodes, rawNodes, selectedNodeId]);

  const inspectedClusterMeta = selectedNodeId
    ? clusteredTopology.clustersByNodeId.get(selectedNodeId)
    : undefined;

  const inspectedEdge = useMemo(() => {
    if (!selectedEdgeId) return null;
    return (
      activeEdges.find((e) => e.id === selectedEdgeId) ??
      rawEdges.find((e) => e.id === selectedEdgeId) ??
      null
    );
  }, [activeEdges, rawEdges, selectedEdgeId]);

  const connectedEdgesForInspectedNode = useMemo(() => {
    if (!inspectedNode) return [];
    return activeEdges.filter(
      (e) =>
        resolveEdgeSource(e) === inspectedNode.id ||
        resolveEdgeTarget(e) === inspectedNode.id,
    );
  }, [activeEdges, inspectedNode]);

  useEffect(() => {
    setHostIamTrace(null);
    setHostIamError("");
    setTiResult(null);
    setLiveKqlResult(null);
    setPinEvidenceState("");
  }, [selectedEdgeId, selectedNodeId]);

  function toggleSeverNode(nodeId: string) {
    setSeveredNodeIds((prev) => {
      const next = new Set(prev);
      if (next.has(nodeId)) next.delete(nodeId);
      else next.add(nodeId);
      return next;
    });
  }

  async function handleBuildGraph(e?: React.FormEvent, customLookback?: string) {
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
        lookback: customLookback || buildLookback || "14d",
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

  async function handleEnrichNodeTi(node: AttackGraphNode) {
    const target = String(node.value || resolveNodeLabel(node)).trim();
    if (!target || enrichingTi) return;
    setEnrichingTi(true);
    setErrorMsg("");
    try {
      const res = await api.huntEnrichTi({
        indicator: target,
        workspace_id: graph?.workspace_id || selectedWorkspaceId || undefined,
      });
      setTiResult(res);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setEnrichingTi(false);
    }
  }

  async function handleStageSoarForNode(node: AttackGraphNode) {
    if (!canSoarPropose || soarBusy) return;
    const kind = (node.kind ?? "").toLowerCase();
    const target = String(node.value || resolveNodeLabel(node)).trim();
    if (!target) return;

    let actionType = "watchlist_upsert";
    let rationale = `Containment staged from Attack Graph "${graph?.title || "Investigation"}" for ${target}.`;
    let params: Record<string, unknown> = {};

    if (kind === "external_ip") {
      actionType = "network_block_ip";
      rationale = `Block adversary external IP ${target} at perimeter NSG/Firewall (corroborated in Attack Graph "${graph?.title || ""}").`;
    } else if (kind === "user") {
      actionType = "entra_revoke_sessions";
      rationale = `Revoke active Entra ID refresh tokens and enforce re-authentication for ${target}.`;
    } else if (kind === "service_principal") {
      actionType = "entra_disable_service_principal";
      rationale = `Disable compromised Entra Service Principal / workload identity ${target}.`;
    } else if (kind === "aws_iam_role") {
      actionType = "playbook_trigger";
      params = { playbook_name: "Quarantine-Cloud-IAM-Principal", principal_arn: target };
      rationale = `Trigger cloud IAM session revocation & policy quarantine playbook for ${target}.`;
    } else if (kind.includes("host") || kind === "internal_ip") {
      actionType = "mde_isolate_device";
      params = { isolation_type: "Selective" };
      rationale = `Isolate Defender for Endpoint / hybrid host ${target} while preserving MDE telemetry.`;
    } else {
      actionType = "ti_create";
      rationale = `Publish indicator ${target} to Microsoft Sentinel Threat Intelligence.`;
    }

    setSoarBusy(true);
    setErrorMsg("");
    try {
      await api.proposeResponseAction({
        action_type: actionType,
        target_id: target,
        workspace_id: graph?.workspace_id || selectedWorkspaceId || undefined,
        case_id: graph?.case_id || undefined,
        rationale,
        params,
      });
      await qc.invalidateQueries({ queryKey: ["soarActions"] });
      setStatusBanner(`Staged approval-gated SOAR action (${actionType}) for ${target} → review in SOAR Approvals.`);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setSoarBusy(false);
    }
  }

  async function handleRunInlineKql(kqlText: string) {
    const wsId = graph?.workspace_id || selectedWorkspaceId;
    if (!wsId || !kqlText.trim() || liveKqlBusy) return;
    setLiveKqlBusy(true);
    setErrorMsg("");
    try {
      const res = await api.huntQuery({
        workspace_id: wsId,
        kql: kqlText,
        timespan: "P14D",
        max_rows: 25,
        purpose: "Attack Graph inline evidence verification",
      });
      setLiveKqlResult(res);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setLiveKqlBusy(false);
    }
  }

  async function handlePinToEvidenceLocker(titleSuffix: string, kqlText: string, rows: Record<string, unknown>[]) {
    const wsId = graph?.workspace_id || selectedWorkspaceId;
    if (!wsId || !canEvidenceWrite || pinEvidenceState === "pinning") return;
    setPinEvidenceState("pinning");
    setErrorMsg("");
    try {
      const cols =
        rows.length > 0
          ? Object.keys(rows[0]).map((c) => ({ name: c, type: "string" }))
          : [];
      await api.captureKqlEvidence({
        workspace_id: wsId,
        title: `Attack Graph — ${titleSuffix}`,
        kql_query: kqlText || `// Attack Graph snapshot ${graph?.id || ""}`,
        timespan: "14d",
        rows,
        columns: cols,
      });
      setPinEvidenceState("pinned");
      void qc.invalidateQueries({ queryKey: ["evidence-list"] });
      setStatusBanner(`Sealed "${titleSuffix}" to SHA-256 Evidence Locker.`);
    } catch (err) {
      setPinEvidenceState("");
      setErrorMsg(formatError(err));
    }
  }

  async function handleExpandNode(node: AttackGraphNode, customLb?: string) {
    if (!graph || expandingNodeId) return;
    if (node.id.startsWith("cluster:")) {
      handleExpandCluster(node.id);
      return;
    }
    setExpandingNodeId(node.id);
    setErrorMsg("");
    setStatusBanner("");
    try {
      const res = await api.expandAttackGraphNode(graph.id, {
        node_id: node.id,
        lookback: customLb || expandLookback,
      });
      qc.setQueryData(["attackGraph", graph.id], { graph: res.graph });
      await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
      setStatusBanner(
        `1-Hop Pivot on ${resolveNodeLabel(node)} (${customLb || expandLookback}): +${res.added_nodes} node(s), +${res.added_edges} edge(s) merged.`,
      );
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setExpandingNodeId("");
    }
  }

  async function handleRenameCurrentGraph(e: React.FormEvent) {
    e.preventDefault();
    if (!graph || !renameDraft.trim()) return;
    try {
      const res = await api.updateAttackGraph(graph.id, { title: renameDraft.trim() });
      qc.setQueryData(["attackGraph", graph.id], res);
      await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
      setStatusBanner(`Renamed graph to "${res.graph.title}".`);
    } catch (err) {
      setErrorMsg(formatError(err));
    }
  }

  async function handleDeleteGraph(idToDelete: string) {
    try {
      await api.deleteAttackGraph(idToDelete);
      await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
      setStatusBanner("Deleted Attack Graph snapshot.");
      if (idToDelete === graph?.id) {
        const next = savedGraphs.find((g) => g.id !== idToDelete);
        navigate(next ? `/graph/${encodeURIComponent(next.id)}` : "/graph");
      }
    } catch (err) {
      setErrorMsg(formatError(err));
    }
  }

  async function handlePruneStubs() {
    try {
      const res = await api.pruneStubAttackGraphs(selectedWorkspaceId || undefined);
      await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
      setStatusBanner(`Pruned ${res.deleted_count} empty single-node stub graph(s).`);
      if (graph && res.deleted_ids.includes(graph.id)) {
        navigate("/graph");
      }
    } catch (err) {
      setErrorMsg(formatError(err));
    }
  }

  async function handleMergeSelectedGraphs() {
    if (mergeSelectedIds.length < 2 || mergingBusy) return;
    setMergingBusy(true);
    setErrorMsg("");
    try {
      const res = await api.mergeAttackGraphs({ graph_ids: mergeSelectedIds });
      qc.setQueryData(["attackGraph", res.graph.id], { graph: res.graph });
      await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
      setLibraryModalOpen(false);
      setMergeSelectedIds([]);
      setStatusBanner(
        `Merged campaign graph created (${res.graph.nodes_json.length} entities · ${res.shared_node_ids.length} shared cross-incident pivot(s)).`,
      );
      navigate(`/graph/${encodeURIComponent(res.graph.id)}`);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setMergingBusy(false);
    }
  }

  async function handleExportAction(kind: "copy_png" | "dl_png" | "dl_svg" | "copy_mermaid" | "dl_stix") {
    if (!graph) return;
    setExportMenuOpen(false);
    setErrorMsg("");
    try {
      const slug = (graph.title || "attack-graph")
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "")
        .slice(0, 48) || "attack-graph";

      if (kind === "dl_stix") {
        const bundle = await api.exportAttackGraphStix(graph.id);
        const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/stix+json" });
        triggerDownload(blob, `${slug}.stix.json`);
        setStatusBanner("Exported STIX 2.1 Threat Intelligence Bundle (.stix.json).");
        return;
      }

      const mod = await import("../utils/graphExport");
      if (kind === "copy_mermaid") {
        const mmd = mod.buildMermaidFromGraph(graph.title, activeNodes, activeEdges, graphTheme);
        await navigator.clipboard.writeText(mmd);
        setStatusBanner("Copied Mermaid flowchart definition to clipboard.");
        return;
      }
      if (kind === "dl_svg") {
        const svgStr = mod.buildSvgFromGraph(
          graph.title,
          activeNodes,
          activeEdges,
          layoutResult.positions,
          layoutResult.swimlanes,
          graphTheme,
        );
        triggerDownload(new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" }), `${slug}.svg`);
        setStatusBanner("Downloaded vector Attack Graph (.svg).");
        return;
      }
      const pngBlob = await mod.renderGraphPngBlob(
        graph.title,
        activeNodes,
        activeEdges,
        layoutResult.positions,
        layoutResult.swimlanes,
        graphTheme,
      );
      if (kind === "copy_png" && typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
        await navigator.clipboard.write([new ClipboardItem({ "image/png": pngBlob })]);
        setStatusBanner("Copied 2x HiDPI Attack Graph PNG to clipboard.");
      } else {
        triggerDownload(pngBlob, `${slug}.png`);
        setStatusBanner("Downloaded 2x HiDPI Attack Graph (.png).");
      }
    } catch (err) {
      setErrorMsg(formatError(err));
    }
  }

  async function handleStageSoarForSeveredNodes() {
    if (!canSoarPropose || severedNodeIds.size === 0 || soarBusy) return;
    const targets = activeNodes.filter(
      (n) => severedNodeIds.has(n.id) && !n.id.startsWith("cluster:") && n.kind !== "alert",
    );
    if (targets.length === 0) {
      setErrorMsg("Expand super-clusters or select individual hosts/accounts/IPs to stage real SOAR actions.");
      return;
    }
    for (const n of targets) {
      await handleStageSoarForNode(n);
    }
    setSeveredNodeIds(new Set());
  }

  async function handleAttachGraphToCase() {
    if (!graph || attachingCase) return;
    if (graph.case_id) {
      navigate(`/cases/${encodeURIComponent(graph.case_id)}`);
      return;
    }
    if (!canCasesWrite) {
      navigate("/cases");
      return;
    }
    setAttachingCase(true);
    setErrorMsg("");
    try {
      const iocs = rawNodes
        .filter((n) => n.kind !== "alert" && (n.value || n.label))
        .slice(0, 40)
        .map((n) => ({
          value: String(n.value || resolveNodeLabel(n)),
          type: n.kind || "indicator",
          source: "attack_graph",
        }));
      const created = await api.createCase({
        title: `${graph.title} — Incident Workspace`,
        summary: `Attack Graph topology uniting ${rawNodes.length} entities and ${rawEdges.length} causal edges.`,
        severity: rawNodes.some((n) => ["critical", "high"].includes((n.risk_level ?? "").toLowerCase()))
          ? "high"
          : "medium",
        workspace_id: graph.workspace_id || selectedWorkspaceId || null,
        connection_id: graph.workspace_id || selectedWorkspaceId || null,
        ...(iocs.length > 0 ? { iocs_json: iocs } : {}),
      });
      const updated = await api.updateAttackGraph(graph.id, { case_id: created.id });
      qc.setQueryData(["attackGraph", graph.id], updated);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["cases"] }),
        qc.invalidateQueries({ queryKey: ["attackGraphs"] }),
      ]);
      navigate(`/cases/${encodeURIComponent(created.id)}`);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setAttachingCase(false);
    }
  }

  function triggerDownload(blob: Blob, filename: string) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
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
      const res = await api.loadDemoWorkspace();
      await syncDemoClientState(qc, "load", res.workspace_id);
      if (res.workspace_id) setSelectedWorkspaceId(res.workspace_id);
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

  const liveIncidentPresets = useMemo(() => {
    const incs = socOverviewQ.data?.recent_incidents ?? [];
    if (!isDemoWorkspace && incs.length > 0) {
      return incs.slice(0, 3).map((inc) => ({
        label: `Incident #${inc.incident_number}`,
        ind: "",
        inc: String(inc.incident_number),
      }));
    }
    if (isDemoWorkspace) {
      return [
        { label: "198.51.100.77", ind: "198.51.100.77", inc: "4821" },
        { label: "alex@contoso.com", ind: "alex@contoso.com", inc: "" },
        { label: "192.0.2.250", ind: "192.0.2.250", inc: "" },
      ];
    }
    return [];
  }, [isDemoWorkspace, socOverviewQ.data?.recent_incidents]);

  const stubGraphsCount = useMemo(
    () => savedGraphs.filter((g) => (g.edge_count ?? 0) === 0 && (g.node_count ?? 0) <= 1).length,
    [savedGraphs],
  );

  const inspectorOpen = Boolean(inspectedNode || inspectedEdge);

  return (
    <div
      data-graph-theme={graphTheme}
      className={`attack-graph-root flex h-full flex-col overflow-hidden transition-colors ${
        isLight ? "bg-slate-50 text-slate-900" : "bg-slate-950 text-white"
      }`}
      onClick={() => {
        if (contextMenu) setContextMenu(null);
      }}
    >
      {/* Top Graph Selector, Layout/Analytics Sub-Toolbar & Build Bar */}
      <header className="shrink-0 border-b border-slate-800 bg-slate-900/95 px-4 py-2">
        {/* Row 1: Title, Graph Picker, Library/Merge, Export & Build */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-400/30 bg-cyan-500/15 text-base">
              🕸️
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="max-w-[320px] truncate text-sm font-bold text-white" title={graph?.title}>
                  {graph?.title || "Interactive Attack & Blast-Radius Graph"}
                </h1>
                {graph && (
                  <span className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                    {activeNodes.length !== rawNodes.length
                      ? `${activeNodes.length}/${rawNodes.length} entities`
                      : `${rawNodes.length} entities`}{" "}
                    · {activeEdges.length} edges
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
                className="max-w-[270px] rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-400 focus:outline-hidden"
              >
                {savedGraphs.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.title}
                    {g.node_count != null ? ` (${g.node_count}N / ${g.edge_count ?? 0}E)` : ""}
                  </option>
                ))}
              </select>
            )}

            <button
              type="button"
              onClick={() => {
                setRenameDraft(graph?.title || "");
                setLibraryModalOpen(true);
              }}
              title="Rename, delete, prune 1N/0E stubs, or merge multiple Attack Graphs"
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/90 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-400/50 hover:bg-slate-800"
            >
              <span>🗂️</span>
              <span>Manage / Merge</span>
              {stubGraphsCount > 0 && (
                <span className="rounded-full bg-amber-500/25 px-1.5 py-0.2 font-mono text-[10px] text-amber-200">
                  {stubGraphsCount} stub
                </span>
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <div
              role="group"
              aria-label="Attack Graph Theme"
              className={`inline-flex rounded-lg border p-0.5 text-xs ${
                isLight ? "border-slate-300 bg-slate-100" : "border-slate-700 bg-slate-950"
              }`}
            >
              <button
                type="button"
                onClick={() => toggleGraphTheme("dark")}
                title="Switch Attack Graph to Dark Mode (T)"
                className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-semibold transition ${
                  !isLight
                    ? "bg-cyan-500 text-slate-950 shadow-xs"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                <span>🌙</span>
                <span>Dark</span>
              </button>
              <button
                type="button"
                onClick={() => toggleGraphTheme("light")}
                title="Switch Attack Graph to Light Mode (T)"
                className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] font-semibold transition ${
                  isLight
                    ? "bg-white text-slate-900 shadow-xs ring-1 ring-slate-200"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                <span>☀️</span>
                <span>Light</span>
              </button>
            </div>

            {graph?.warroom_run_id && (
              <Link
                to={`/warroom/${encodeURIComponent(graph.warroom_run_id)}`}
                className="inline-flex items-center gap-1 rounded-lg border border-violet-400/40 bg-violet-500/15 px-2.5 py-1.5 text-xs font-semibold text-violet-200 hover:bg-violet-500/25"
              >
                <span>🕵️</span>
                <span>War Room</span>
              </Link>
            )}
            {graph?.case_id ? (
              <Link
                to={`/cases/${encodeURIComponent(graph.case_id)}`}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                <span>🗂️</span>
                <span>Case File</span>
              </Link>
            ) : (
              graph &&
              rawNodes.length > 0 &&
              canCasesWrite && (
                <button
                  type="button"
                  disabled={attachingCase}
                  onClick={() => void handleAttachGraphToCase()}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-400/50 hover:bg-slate-700 disabled:opacity-50"
                >
                  <span>🗂️</span>
                  <span>{attachingCase ? "Linking…" : "+ Case"}</span>
                </button>
              )
            )}

            {graph && rawNodes.length > 0 && canEvidenceWrite && (
              <button
                type="button"
                disabled={pinEvidenceState === "pinning"}
                onClick={() =>
                  void handlePinToEvidenceLocker(
                    graph.title || "Attack Graph Topology",
                    rawEdges.find((e) => e.evidence_kql)?.evidence_kql ||
                      `// Attack Graph ${graph.id} (${rawNodes.length} entities, ${rawEdges.length} edges)`,
                    rawNodes.slice(0, 25).map((n) => ({
                      entity_id: n.id,
                      kind: n.kind,
                      value: n.value || resolveNodeLabel(n),
                      risk: n.risk_level || "low",
                    })),
                  )
                }
                title="Seal Attack Graph snapshot to SHA-256 Evidence Locker"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:border-cyan-400/50 hover:bg-slate-700 disabled:opacity-50"
              >
                <span>📌</span>
                <span>Seal SHA-256</span>
              </button>
            )}

            {graph && rawNodes.length > 0 && (
              <div className="relative">
                <button
                  type="button"
                  onClick={() => setExportMenuOpen((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-semibold text-slate-100 hover:border-cyan-400/50 hover:bg-slate-700"
                >
                  <span>📤</span>
                  <span>Export ▾</span>
                </button>
                {exportMenuOpen && (
                  <div className="absolute right-0 z-50 mt-1.5 w-56 rounded-xl border border-slate-700 bg-slate-900 p-1.5 text-xs shadow-2xl">
                    <button
                      type="button"
                      onClick={() => void handleExportAction("copy_png")}
                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-slate-100 hover:bg-slate-800"
                    >
                      <span>🖼️</span>
                      <span>Copy 2× PNG Image</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleExportAction("dl_png")}
                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-slate-100 hover:bg-slate-800"
                    >
                      <span>⬇️</span>
                      <span>Download HiDPI PNG (.png)</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleExportAction("dl_svg")}
                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-slate-100 hover:bg-slate-800"
                    >
                      <span>📐</span>
                      <span>Download Vector SVG (.svg)</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleExportAction("copy_mermaid")}
                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-slate-100 hover:bg-slate-800"
                    >
                      <span>🧬</span>
                      <span>Copy Mermaid Flowchart</span>
                    </button>
                    <div className="my-1 border-t border-slate-800" />
                    <button
                      type="button"
                      onClick={() => void handleExportAction("dl_stix")}
                      className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-cyan-200 hover:bg-slate-800"
                    >
                      <span>📦</span>
                      <span>Export STIX 2.1 Bundle (.json)</span>
                    </button>
                  </div>
                )}
              </div>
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

        {/* Row 2: Layout Switcher, Super-Clustering, Critical Path, High-Risk Filter & Search Spotlight */}
        {rawNodes.length > 0 && (
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-[11px]">
                {(
                  [
                    ["swimlanes", "🏛️ Swimlanes"],
                    ["hierarchical", "🔀 DAG LR"],
                    ["hierarchical_tb", "⬇ DAG TB"],
                    ["radial", "🎯 Radial"],
                    ["clustered", "🧩 Islands"],
                  ] as [GraphLayoutMode, string][]
                ).map(([mId, lbl]) => (
                  <button
                    key={mId}
                    type="button"
                    onClick={() => setLayoutMode(mId)}
                    className={`rounded-md px-2 py-1 font-semibold transition ${
                      layoutMode === mId
                        ? "bg-cyan-500 text-slate-950"
                        : "text-slate-300 hover:text-white"
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>

              {clusteredTopology.allClusters.length > 0 && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      if (clusteringEnabled) {
                        setClusteringPref("off");
                      } else {
                        setExpandedClusterIds(new Set());
                        setClusteringPref("on");
                      }
                    }}
                    className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                      clusteringEnabled
                        ? "border-cyan-400/50 bg-cyan-500/20 text-cyan-200"
                        : "border-slate-700 bg-slate-900 text-slate-300 hover:text-white"
                    }`}
                  >
                    <span>📦</span>
                    <span>
                      {clusteringEnabled
                        ? `Clustered (${clusteredTopology.allClusters.length})`
                        : `Group /24 & Accounts (${clusteredTopology.allClusters.length})`}
                    </span>
                  </button>
                  {clusteringEnabled && expandedClusterIds.size > 0 && (
                    <button
                      type="button"
                      onClick={() => setExpandedClusterIds(new Set())}
                      className="inline-flex items-center gap-1 rounded-lg border border-cyan-400/40 bg-slate-900 px-2 py-1 text-[11px] font-semibold text-cyan-200 hover:bg-slate-800"
                    >
                      <span>⊟ Re-Collapse ({expandedClusterIds.size})</span>
                    </button>
                  )}
                </>
              )}

              {rawEdges.length > 0 && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      if (criticalPathAuto) {
                        setCriticalPathAuto(false);
                      } else {
                        setPathStartId("");
                        setPathEndId("");
                        setCriticalPathAuto(true);
                      }
                    }}
                    className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                      criticalPathAuto && hasActivePath
                        ? "border-rose-400 bg-rose-500/25 text-rose-100"
                        : "border-slate-700 bg-slate-900 text-slate-300 hover:border-rose-400/40 hover:text-white"
                    }`}
                  >
                    <span>🔥</span>
                    <span>
                      {criticalPathAuto && hasActivePath
                        ? `Critical Path (${activePath.orderedNodeIds.length} hops)`
                        : "Critical Path"}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setPathPickerOpen((v) => !v)}
                    className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                      pathPickerOpen || (pathStartId && pathEndId)
                        ? "border-pink-400/60 bg-pink-500/20 text-pink-100"
                        : "border-slate-700 bg-slate-900 text-slate-300 hover:text-white"
                    }`}
                  >
                    <span>🛤️</span>
                    <span>Path A → B</span>
                  </button>
                </>
              )}

              {availableSourceTables.length >= 1 && (
                <select
                  aria-label="Filter by Sentinel Source Table"
                  value={sourceTableFilter}
                  onChange={(e) => setSourceTableFilter(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] font-medium text-slate-200 focus:border-cyan-400 focus:outline-hidden"
                >
                  <option value="">📊 All Tables ({rawEdges.length})</option>
                  {availableSourceTables.map(([tbl, cnt]) => (
                    <option key={tbl} value={tbl}>
                      📊 {tbl} ({cnt})
                    </option>
                  ))}
                </select>
              )}

              <button
                type="button"
                onClick={() => setHighRiskOnly((v) => !v)}
                className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                  highRiskOnly
                    ? "border-amber-400/60 bg-amber-500/20 text-amber-100"
                    : "border-slate-700 bg-slate-900 text-slate-300 hover:text-white"
                }`}
              >
                <span>⚠ High/Critical Only</span>
              </button>

              {(focusNeighborhoodId || hiddenNodeIds.size > 0 || soloFamily || sourceTableFilter || pinnedPositions.size > 0) && (
                <button
                  type="button"
                  onClick={() => {
                    setFocusNeighborhoodId("");
                    setHiddenNodeIds(new Set());
                    setSoloFamily("");
                    setSourceTableFilter("");
                    setPinnedPositions(new Map());
                  }}
                  className="rounded-lg border border-cyan-400/40 bg-cyan-950/60 px-2.5 py-1 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-900/60"
                >
                  ↺ Reset View
                </button>
              )}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSpotlightFirstMatch();
              }}
              className="flex items-center gap-1.5"
            >
              <div className="relative">
                <input
                  type="text"
                  value={canvasSearch}
                  onChange={(e) => setCanvasSearch(e.target.value)}
                  placeholder="Spotlight IP, UPN, ARN, host…"
                  className="w-52 rounded-lg border border-slate-700 bg-slate-950 py-1 pr-6 pl-2.5 font-mono text-[11px] text-white placeholder:font-sans placeholder:text-slate-500 focus:border-cyan-400 focus:outline-hidden"
                />
                {canvasSearch && (
                  <button
                    type="button"
                    aria-label="Clear spotlight search"
                    onClick={() => setCanvasSearch("")}
                    className="absolute top-1/2 right-1.5 -translate-y-1/2 text-xs text-slate-400 hover:text-white"
                  >
                    ×
                  </button>
                )}
              </div>
              {canvasSearch && (
                <button
                  type="submit"
                  className="rounded-lg border border-yellow-400/40 bg-yellow-500/20 px-2 py-1 font-mono text-[10px] font-bold text-yellow-200 hover:bg-yellow-500/30"
                >
                  {searchMatchedIds.size} match · Focus
                </button>
              )}
            </form>
          </div>
        )}

        {/* Optional From Node A -> To Node B Shortest Path Picker Bar */}
        {pathPickerOpen && activeNodes.length >= 2 && (
          <div className="mt-2 flex flex-wrap items-center gap-2 rounded-xl border border-pink-500/30 bg-slate-950/90 px-3 py-2 text-xs">
            <span className="font-bold text-pink-200">🛤️ Trace Causal Path:</span>
            <select
              aria-label="Path start entity"
              value={pathStartId}
              onChange={(e) => {
                setCriticalPathAuto(false);
                setPathStartId(e.target.value);
              }}
              className="max-w-[240px] rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-white"
            >
              <option value="">Select Entry / Source Entity…</option>
              {activeNodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {shortenLabelForCard(resolveNodeLabel(n))}
                </option>
              ))}
            </select>
            <span className="text-slate-400">→</span>
            <select
              aria-label="Path target entity"
              value={pathEndId}
              onChange={(e) => {
                setCriticalPathAuto(false);
                setPathEndId(e.target.value);
              }}
              className="max-w-[240px] rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-white"
            >
              <option value="">Select Target / Asset Entity…</option>
              {activeNodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {shortenLabelForCard(resolveNodeLabel(n))}
                </option>
              ))}
            </select>
            {pathStartId && pathEndId && (
              <span className="rounded-full bg-pink-500/20 px-2 py-0.5 font-mono text-[10px] font-bold text-pink-200">
                {activePath.orderedNodeIds.length >= 2
                  ? `${activePath.orderedNodeIds.length - 1} causal hop(s) found`
                  : "No connected path"}
              </span>
            )}
            {(pathStartId || pathEndId) && (
              <button
                type="button"
                onClick={() => {
                  setPathStartId("");
                  setPathEndId("");
                }}
                className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300 hover:text-white"
              >
                Clear
              </button>
            )}
          </div>
        )}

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
                placeholder={isDemoWorkspace ? "198.51.100.77 or alex@contoso.com" : "External IP, UPN, hostname, or AWS ARN"}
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
                placeholder={liveIncidentPresets[0]?.inc || "Optional"}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-hidden"
              />
            </div>

            <div className="w-24">
              <label className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Lookback
              </label>
              <select
                value={buildLookback}
                onChange={(e) => setBuildLookback(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white focus:border-cyan-400 focus:outline-hidden"
              >
                <option value="24h">24h</option>
                <option value="7d">7d</option>
                <option value="14d">14d</option>
                <option value="30d">30d</option>
              </select>
            </div>

            <div className="min-w-[160px]">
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

            <div className="min-w-[150px]">
              <label className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Graph Title <span className="font-normal text-slate-500">(opt)</span>
              </label>
              <input
                type="text"
                value={buildTitle}
                onChange={(e) => setBuildTitle(e.target.value)}
                placeholder="Incident Topology"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-hidden"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {liveIncidentPresets.map((p) => (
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
              <div className="flex w-full items-center justify-between rounded-lg border border-rose-500/40 bg-rose-950/70 px-3 py-1.5 text-xs text-rose-200">
                <span>⚠ {errorMsg}</span>
                <button type="button" onClick={() => setErrorMsg("")} className="text-rose-300 hover:text-white">
                  ×
                </button>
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

      {/* What-If Containment Simulation Active Banner */}
      {severedNodeIds.size > 0 && (
        <div
          className={`flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-4 py-2 text-xs ${
            isLight
              ? "border-emerald-200 bg-emerald-50 text-emerald-950"
              : "border-emerald-500/30 bg-emerald-950/75 text-emerald-100"
          }`}
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-full bg-emerald-600 px-2 py-0.5 text-[10px] font-extrabold uppercase text-white">
              ✂ What-If Containment Simulator
            </span>
            <span>
              Severing <strong>{severedNodeIds.size}</strong> chokepoint node(s) isolates{" "}
              <strong>{simulation.containedNodeIds.size}</strong> downstream entity(ies) (
              <strong>{simulation.containmentPct}%</strong> blast-radius reduction).
            </span>
          </div>
          <div className="flex items-center gap-2">
            {canSoarPropose && (
              <button
                type="button"
                disabled={soarBusy}
                onClick={() => void handleStageSoarForSeveredNodes()}
                className="rounded-lg border border-amber-400/60 bg-amber-500 px-2.5 py-1 text-[11px] font-extrabold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
              >
                {soarBusy ? "Staging SOAR…" : "🛡️ Stage Real SOAR Actions"}
              </button>
            )}
            <button
              type="button"
              onClick={() => setSeveredNodeIds(new Set())}
              className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold ${
                isLight
                  ? "border-emerald-300 bg-white text-emerald-800 hover:bg-emerald-100"
                  : "border-emerald-400/40 bg-slate-900/80 text-emerald-200 hover:bg-slate-900"
              }`}
            >
              Reset Simulation
            </button>
          </div>
        </div>
      )}

      {/* Main Split Canvas + Right-Side Evidence Inspector Drawer */}
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        {/* Left/Center XYFlow Canvas */}
        <div
          className={`relative min-w-0 flex-1 ${
            isLight ? "graph-canvas" : "bg-slate-950"
          }`}
        >
          {graphDetailQ.isLoading && !graph ? (
            <div className={`flex h-full flex-col items-center justify-center gap-3 ${isLight ? "text-slate-600" : "text-slate-400"}`}>
              <div className="h-8 w-8 animate-spin rounded-full border-2 border-slate-400 border-t-cyan-500" />
              <span className="text-xs">Rendering entity blast-radius topology…</span>
            </div>
          ) : rawNodes.length === 0 ? (
            <div className="flex h-full items-center justify-center p-6">
              <div
                className={`max-w-lg rounded-2xl border p-7 text-center shadow-xl ${
                  isLight
                    ? "border-slate-200 bg-white text-slate-900"
                    : "border-slate-800 bg-slate-900/90 text-white"
                }`}
              >
                <div
                  className={`mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border text-2xl ${
                    isLight
                      ? "border-sky-200 bg-sky-50"
                      : "border-cyan-400/30 bg-cyan-500/15"
                  }`}
                >
                  🕸️
                </div>
                <h2 className={`mt-3 text-base font-bold ${isLight ? "text-slate-900" : "text-white"}`}>
                  {building
                    ? "Building Interactive Attack & Blast-Radius Graph…"
                    : "Build an Interactive Attack & Blast-Radius Graph"}
                </h2>
                <p className={`mt-1.5 text-xs leading-relaxed ${isLight ? "text-slate-600" : "text-slate-400"}`}>
                  Enter any suspicious external IP, Entra UPN, cloud host, AWS IAM ARN, or Sentinel Incident # above to sweep cross-cloud relationships and replay the kill chain step-by-step.
                </p>
                <div className="mt-4 flex flex-wrap justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => setBuilderOpen(true)}
                    className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-400"
                  >
                    + Open Graph Builder
                  </button>
                  {workspaces.length === 0 && canDemo && (
                    <button
                      type="button"
                      onClick={() => void handleLoadDemo()}
                      disabled={loadingDemo}
                      className={`rounded-xl border px-4 py-2 text-xs font-semibold disabled:opacity-50 ${
                        isLight
                          ? "border-emerald-300 bg-emerald-50 text-emerald-800 hover:bg-emerald-100"
                          : "border-emerald-400/40 bg-emerald-500/20 text-emerald-200 hover:bg-emerald-500/30"
                      }`}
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
                onInit={(inst) => {
                  rfRef.current = inst;
                  setZoomLevel(inst.getZoom());
                }}
                onMove={(_evt, vp) => {
                  setZoomLevel((prev) => (Math.abs(prev - vp.zoom) >= 0.06 ? vp.zoom : prev));
                }}
                fitView
                fitViewOptions={{
                  padding: 0.22,
                  maxZoom: activeNodes.length <= 2 ? 0.95 : 1.3,
                }}
                minZoom={0.18}
                maxZoom={1.85}
                proOptions={{ hideAttribution: true }}
                onNodeClick={(_evt, node) => {
                  if (node.type !== "socEntity") return;
                  setSelectedNodeId(node.id);
                  setSelectedEdgeId(null);
                  setContextMenu(null);
                }}
                onNodeDragStop={(_evt, node) => {
                  if (node.type !== "socEntity") return;
                  setPinnedPositions((prev) => {
                    const next = new Map(prev);
                    next.set(node.id, { x: Math.round(node.position.x), y: Math.round(node.position.y) });
                    return next;
                  });
                }}
                onNodeContextMenu={(evt, node) => {
                  if (node.type !== "socEntity") return;
                  evt.preventDefault();
                  const d = node.data as SocNodeData;
                  setSelectedNodeId(node.id);
                  setSelectedEdgeId(null);
                  setContextMenu({
                    kind: "node",
                    x: evt.clientX,
                    y: evt.clientY,
                    node: d.rawNode,
                  });
                }}
                onEdgeClick={(_evt, edge) => {
                  setSelectedEdgeId(edge.id);
                  setSelectedNodeId(null);
                  setContextMenu(null);
                }}
                onEdgeContextMenu={(evt, edge) => {
                  evt.preventDefault();
                  const d = edge.data as SocEdgeData | undefined;
                  if (!d?.rawEdge) return;
                  setSelectedEdgeId(edge.id);
                  setSelectedNodeId(null);
                  setContextMenu({
                    kind: "edge",
                    x: evt.clientX,
                    y: evt.clientY,
                    edge: d.rawEdge,
                  });
                }}
                onPaneClick={() => {
                  setSelectedNodeId(null);
                  setSelectedEdgeId(null);
                  setContextMenu(null);
                }}
              >
                <Background
                  variant={BackgroundVariant.Dots}
                  gap={22}
                  size={1.2}
                  color={isLight ? "rgba(100, 116, 139, 0.28)" : "rgba(148, 163, 184, 0.22)"}
                />
                <Controls
                  className={
                    isLight
                      ? "!border-slate-300 !bg-white !shadow-sm [&_button]:!border-slate-200 [&_button]:!bg-white [&_button]:!fill-slate-700 hover:[&_button]:!bg-slate-100"
                      : "!border-slate-700 !bg-slate-900 [&_button]:!border-slate-700 [&_button]:!bg-slate-900 [&_button]:!fill-slate-200 hover:[&_button]:!bg-slate-800"
                  }
                />
                <MiniMap
                  pannable
                  zoomable
                  maskColor={isLight ? "rgba(226, 232, 240, 0.65)" : "rgba(2, 6, 23, 0.7)"}
                  style={
                    isLight
                      ? { backgroundColor: "#ffffff", border: "1px solid #cbd5e1", borderRadius: 10 }
                      : { backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: 10 }
                  }
                  nodeColor={(n) => {
                    if (n.type !== "socEntity") return "transparent";
                    const d = n.data as SocNodeData | undefined;
                    return d?.visual?.accent ?? "#38bdf8";
                  }}
                />
              </ReactFlow>

              {/* Interactive Clickable Entity Kind Filter Legend */}
              <div className="absolute left-3 top-3 z-10 flex flex-wrap gap-1.5">
                {[
                  {
                    key: "external_ip",
                    icon: "🌐",
                    label: "External IP",
                    color: isLight
                      ? "border-rose-300 bg-white/95 text-rose-800 shadow-xs"
                      : "border-rose-400/40 bg-rose-950/85 text-rose-200",
                  },
                  {
                    key: "host_vm",
                    icon: "🖥️",
                    label: "Host / VM",
                    color: isLight
                      ? "border-emerald-300 bg-white/95 text-emerald-800 shadow-xs"
                      : "border-emerald-400/40 bg-emerald-950/85 text-emerald-200",
                  },
                  {
                    key: "process",
                    icon: "⚙️",
                    label: "Process",
                    color: isLight
                      ? "border-fuchsia-300 bg-white/95 text-fuchsia-800 shadow-xs"
                      : "border-fuchsia-400/40 bg-fuchsia-950/85 text-fuchsia-200",
                  },
                  {
                    key: "aws_iam_role",
                    icon: "🔑",
                    label: "Cloud IAM",
                    color: isLight
                      ? "border-amber-300 bg-white/95 text-amber-800 shadow-xs"
                      : "border-amber-400/40 bg-amber-950/85 text-amber-200",
                  },
                  {
                    key: "user",
                    icon: "🔐",
                    label: "User / SPN",
                    color: isLight
                      ? "border-violet-300 bg-white/95 text-violet-800 shadow-xs"
                      : "border-violet-400/40 bg-violet-950/85 text-violet-200",
                  },
                  {
                    key: "cloud_resource",
                    icon: "☁️",
                    label: "Cloud Asset",
                    color: isLight
                      ? "border-sky-300 bg-white/95 text-sky-800 shadow-xs"
                      : "border-sky-400/40 bg-sky-950/85 text-sky-200",
                  },
                  {
                    key: "alert",
                    icon: "🚨",
                    label: "Alert",
                    color: isLight
                      ? "border-red-300 bg-white/95 text-red-800 shadow-xs"
                      : "border-red-400/40 bg-red-950/85 text-red-200",
                  },
                ].map((item) => {
                  const active = soloFamily === item.key;
                  return (
                    <button
                      key={item.key}
                      type="button"
                      onClick={() => setSoloFamily((p) => (p === item.key ? "" : item.key))}
                      title={`Click to solo ${item.label} entities`}
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold backdrop-blur-xs transition ${
                        active
                          ? `${isLight ? "ring-2 ring-slate-900 " : "ring-2 ring-white "}scale-105 ${item.color}`
                          : soloFamily
                            ? `opacity-45 ${item.color}`
                            : item.color
                      }`}
                    >
                      {item.icon} {item.label}
                    </button>
                  );
                })}
              </div>

              {/* Zero-Edge (1N / 0E) Telemetry Sweep Coverage & Next-Best Pivot Card */}
              {rawEdges.length === 0 && rawNodes.length > 0 && (() => {
                const kindPriority = [
                  "external_ip",
                  "user",
                  "service_principal",
                  "host_vm",
                  "aws_iam_role",
                  "file_hash",
                  "url_domain",
                  "internal_ip",
                  "cloud_resource",
                ];
                const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
                const pivotSeedNode =
                  rawNodes
                    .filter((n) => (n.kind || "").toLowerCase() !== "alert")
                    .sort((a, b) => {
                      const ua = uuidRe.test(resolveNodeLabel(a)) ? 1 : 0;
                      const ub = uuidRe.test(resolveNodeLabel(b)) ? 1 : 0;
                      if (ua !== ub) return ua - ub;
                      const ia = kindPriority.indexOf((a.kind || "").toLowerCase());
                      const ib = kindPriority.indexOf((b.kind || "").toLowerCase());
                      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
                    })[0] ?? rawNodes[0];
                const pivotKind = (pivotSeedNode.kind || "").toLowerCase();
                const canEnrichSeedTi = ["external_ip", "url_domain", "file_hash"].includes(pivotKind);
                const sweptTables = graph?.sweep_diagnostics?.analytics_tables_swept ?? [];
                const skippedPaid = graph?.sweep_diagnostics?.skipped_paid_tables ?? [];
                const hasDiagContent = sweptTables.length > 0 || skippedPaid.length > 0;

                return (
                  <div
                    className={`absolute bottom-4 left-14 z-10 max-w-md rounded-2xl border p-4 text-xs backdrop-blur-sm ${
                      isLight
                        ? "border-slate-200 bg-white/97 text-slate-800 shadow-xl"
                        : "border-slate-700/90 bg-slate-900/95 text-slate-200 shadow-2xl"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div
                        className={`flex items-center gap-2 font-bold ${
                          isLight ? "text-amber-800" : "text-amber-300"
                        }`}
                      >
                        <span>🛰️</span>
                        <span>0 Causal Edges Found in Default Lookback</span>
                      </div>
                      {stubGraphsCount > 0 && graph && !graph.warroom_run_id && !graph.case_id && (
                        <button
                          type="button"
                          onClick={() => void handleDeleteGraph(graph.id)}
                          className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold ${
                            isLight
                              ? "border-rose-200 bg-rose-50 text-rose-700 hover:bg-rose-100"
                              : "border-rose-500/40 bg-rose-950/60 text-rose-200 hover:bg-rose-900/70"
                          }`}
                        >
                          🗑 Delete Stub
                        </button>
                      )}
                    </div>

                    <p
                      className={`mt-1.5 text-[11px] leading-relaxed ${
                        isLight ? "text-slate-600" : "text-slate-300"
                      }`}
                    >
                      Seed entity{" "}
                      <code
                        className={`rounded-sm px-1 py-0.5 font-mono font-semibold ${
                          isLight ? "bg-sky-50 text-sky-800" : "bg-slate-800 text-cyan-300"
                        }`}
                      >
                        {resolveNodeLabel(pivotSeedNode)}
                      </code>{" "}
                      returned zero cross-table relationships in{" "}
                      <strong className={isLight ? "text-slate-900" : "text-white"}>
                        {selectedWs?.display_name || graph?.workspace_id || "this workspace"}
                      </strong>
                      .
                    </p>

                    {hasDiagContent && (
                      <div
                        className={`mt-2.5 space-y-1.5 rounded-xl border p-2.5 text-[10px] ${
                          isLight
                            ? "border-slate-200 bg-slate-50 text-slate-700"
                            : "border-slate-800 bg-slate-950/90 text-slate-300"
                        }`}
                      >
                        {sweptTables.length > 0 && (
                          <div>
                            <span
                              className={`font-semibold ${
                                isLight ? "text-emerald-700" : "text-emerald-300"
                              }`}
                            >
                              ✓ Analytics Swept (0 hits):{" "}
                            </span>
                            <span className="font-mono">{sweptTables.join(", ")}</span>
                          </div>
                        )}
                        {skippedPaid.length > 0 && (
                          <div>
                            <span
                              className={`font-semibold ${
                                isLight ? "text-amber-700" : "text-amber-300"
                              }`}
                            >
                              💰 Cost-Protected Basic Tier Skipped:{" "}
                            </span>
                            <span className="font-mono">
                              {skippedPaid
                                .map((t) => `${t.table_name} (${t.plan} · ${t.daily_gb} GB/d)`)
                                .join(", ")}
                            </span>
                          </div>
                        )}
                      </div>
                    )}

                    <div className="mt-3 flex flex-wrap gap-1.5">
                      <button
                        type="button"
                        disabled={Boolean(expandingNodeId)}
                        onClick={() => void handleExpandNode(pivotSeedNode, "30d")}
                        className="rounded-lg bg-cyan-500 px-2.5 py-1.5 text-[11px] font-bold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                      >
                        {expandingNodeId ? "Sweeping 30d…" : "↻ Re-Sweep Over 30 Days"}
                      </button>
                      {canEnrichSeedTi && (
                        <button
                          type="button"
                          disabled={enrichingTi}
                          onClick={() => {
                            setSelectedNodeId(pivotSeedNode.id);
                            void handleEnrichNodeTi(pivotSeedNode);
                          }}
                          className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold ${
                            isLight
                              ? "border-slate-300 bg-slate-100 text-slate-800 hover:bg-slate-200"
                              : "border-slate-700 bg-slate-800 text-slate-100 hover:bg-slate-700"
                          }`}
                        >
                          {enrichingTi ? "Enriching…" : "🕵️ Enrich Threat Intel"}
                        </button>
                      )}
                      {canChat && (
                        <button
                          type="button"
                          onClick={() =>
                            handlePivotInChat(
                              `Sweep and correlate all activity around "${resolveNodeLabel(pivotSeedNode)}" across all populated tables in ${selectedWs?.display_name || graph?.workspace_id || "Sentinel"} over the last 30 days.`,
                            )
                          }
                          className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold ${
                            isLight
                              ? "border-indigo-200 bg-indigo-50 text-indigo-800 hover:bg-indigo-100"
                              : "border-indigo-400/40 bg-indigo-500/15 text-indigo-200 hover:bg-indigo-500/25"
                          }`}
                        >
                          💬 Hunt in Chat
                        </button>
                      )}
                      {skippedPaid.length > 0 && (
                        <button
                          type="button"
                          onClick={() =>
                            handlePivotInChat(
                              `Plan a surgical 30-minute Basic-tier KQL check on ${skippedPaid[0].table_name} for indicator ${resolveNodeLabel(pivotSeedNode)} with cost estimate before scanning.`,
                            )
                          }
                          className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold ${
                            isLight
                              ? "border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100"
                              : "border-amber-400/40 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25"
                          }`}
                        >
                          🔎 Surgical Basic-Tier Check
                        </button>
                      )}
                    </div>
                  </div>
                );
              })()}
            </>
          )}
        </div>

        {/* Right-Side Forensic Evidence Inspector Drawer */}
        {inspectorOpen && (
          <aside className="flex w-full max-w-md shrink-0 flex-col border-l border-slate-800 bg-slate-900/98 shadow-2xl sm:w-[420px]">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <div className="text-xs font-bold uppercase tracking-wider text-cyan-300">
                {inspectedClusterMeta
                  ? "Super-Cluster Inspector"
                  : inspectedNode
                    ? "Entity Evidence Inspector"
                    : "Causal Edge Evidence Inspector"}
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
                  (liveKqlResult?.rows?.length
                    ? liveKqlResult.rows
                    : inspectedNode.sample_rows_json?.length
                      ? inspectedNode.sample_rows_json
                      : primaryEdgeWithKql?.sample_rows_json) ?? [];
                const cpInfo = chokepoints.get(inspectedNode.id);
                const isSevered = severedNodeIds.has(inspectedNode.id);
                const rawTargetKey = String(inspectedNode.value || label).trim().toLowerCase();
                const soarStatus = soarByTargetLow.get(rawTargetKey);

                return (
                  <>
                    <div className="rounded-xl border border-slate-800 bg-slate-950 p-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[10px] font-bold uppercase ${
                            isLight ? vis.badgeClsLight : vis.badgeCls
                          }`}
                        >
                          <span>{vis.icon}</span>
                          <span>{inspectedClusterMeta ? "Super-Cluster" : vis.categoryLabel}</span>
                        </span>
                        <div className="flex items-center gap-1.5">
                          {soarStatus && (
                            <Link
                              to="/approvals"
                              className="rounded-full bg-amber-500 px-2 py-0.5 text-[10px] font-extrabold uppercase text-slate-950 hover:bg-amber-400"
                            >
                              🛡️ SOAR {soarStatus}
                            </Link>
                          )}
                          {inspectedNode.risk_level && (
                            <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-[10px] font-bold uppercase text-slate-200">
                              Risk: {inspectedNode.risk_level.replace(/_/g, " ")}
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="mt-2 flex items-start justify-between gap-2">
                        <div className="min-w-0 break-all font-mono text-sm font-bold text-white">
                          {label}
                        </div>
                        <CopyButton
                          content={String(inspectedNode.value || label)}
                          label="Copy"
                          className="shrink-0 rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-200 hover:bg-slate-700"
                        />
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                        ID: {inspectedNode.id}
                      </div>

                      {cpInfo && cpInfo.severedPathsPct > 0 && !inspectedClusterMeta && (
                        <div className="mt-2 rounded-lg border border-rose-500/30 bg-rose-950/40 px-2.5 py-1.5 text-[11px] text-rose-200">
                          ⚡ <strong>Chokepoint Impact:</strong> Isolating this entity severs{" "}
                          <strong>{cpInfo.severedPathsPct}%</strong> ({cpInfo.downstreamCount} downstream entity/ies).
                        </div>
                      )}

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

                    {/* Super-Cluster Member Roster (when inspecting a collapsed /24 or AWS Account cluster) */}
                    {inspectedClusterMeta && (
                      <div className="rounded-xl border border-cyan-500/35 bg-slate-950 p-3 space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-[11px] font-bold uppercase tracking-wider text-cyan-300">
                            Clustered Entities ({inspectedClusterMeta.memberNodes.length})
                          </span>
                          <button
                            type="button"
                            onClick={() => handleExpandCluster(inspectedClusterMeta.clusterId)}
                            className="rounded-lg bg-cyan-500 px-2.5 py-1 text-[11px] font-bold text-slate-950 hover:bg-cyan-400"
                          >
                            ⊞ Fan Out All on Canvas
                          </button>
                        </div>
                        <div className="max-h-44 space-y-1 overflow-y-auto pr-1">
                          {inspectedClusterMeta.memberNodes.map((mn) => (
                            <button
                              key={mn.id}
                              type="button"
                              onClick={() => {
                                handleExpandCluster(inspectedClusterMeta.clusterId);
                                setSelectedNodeId(mn.id);
                              }}
                              className="flex w-full items-center justify-between rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-left font-mono text-[11px] text-slate-200 hover:border-cyan-400/50"
                            >
                              <span className="truncate">{shortenLabelForCard(resolveNodeLabel(mn))}</span>
                              <span className="shrink-0 text-[10px] uppercase text-slate-400">
                                {mn.risk_level || "low"}
                              </span>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Action Suite: 1-Hop Pivot, Containment Simulator, SOAR Gate, TI Enrichment & Hunt Chat */}
                    {!inspectedClusterMeta && (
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

                        {/* What-If Simulator & 1-Click Approval-Gated SOAR Containment */}
                        {inspectedNode.kind !== "alert" && (rawEdges.length > 0 || canSoarPropose) && (
                          <div className={rawEdges.length > 0 && canSoarPropose ? "grid grid-cols-2 gap-2" : "grid grid-cols-1 gap-2"}>
                            {rawEdges.length > 0 && (
                              <button
                                type="button"
                                onClick={() => toggleSeverNode(inspectedNode.id)}
                                className={`rounded-lg border px-2.5 py-2 text-xs font-bold transition ${
                                  isSevered
                                    ? "border-emerald-400 bg-emerald-600 text-white"
                                    : "border-emerald-500/40 bg-emerald-950/50 text-emerald-200 hover:bg-emerald-900/60"
                                }`}
                              >
                                {isSevered ? "✓ Simulated Cut" : "✂ Simulate Cut"}
                              </button>
                            )}

                            {canSoarPropose && (
                              <button
                                type="button"
                                disabled={soarBusy}
                                onClick={() => void handleStageSoarForNode(inspectedNode)}
                                className="rounded-lg border border-amber-400/50 bg-amber-500/20 px-2.5 py-2 text-xs font-bold text-amber-100 transition hover:bg-amber-500/30 disabled:opacity-50"
                              >
                                {soarBusy ? "Staging…" : "🛡️ Stage SOAR Gate"}
                              </button>
                            )}
                          </div>
                        )}

                        <div className="grid grid-cols-2 gap-2">
                          {canChat && (
                            <button
                              type="button"
                              onClick={() =>
                                handlePivotInChat(
                                  `Sweep and investigate ${vis.categoryLabel} "${label}" across all populated Sentinel tables (Entra ID, Defender XDR, M365, Azure, Firewall, and Cloud).`,
                                )
                              }
                              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-white transition hover:bg-slate-700"
                            >
                              💬 Hunt Chat
                            </button>
                          )}
                          {canWarRoom && (
                            <Link
                              to={`/warroom?seed=${encodeURIComponent(
                                `Investigate ${vis.categoryLabel} ${label} across Sentinel, Entra ID, Defender XDR, M365 & Multi-Cloud`,
                              )}`}
                              className="inline-flex items-center justify-center rounded-lg border border-violet-400/40 bg-violet-500/15 px-3 py-2 text-xs font-semibold text-violet-200 transition hover:bg-violet-500/25"
                            >
                              🕵️ War Room
                            </Link>
                          )}
                        </div>

                        {/* Threat Intel Enrichment for External IPs, Domains, and File Hashes */}
                        {["external_ip", "url_domain", "file_hash"].includes(
                          (inspectedNode.kind ?? "").toLowerCase(),
                        ) && (
                          <div className="space-y-2 border-t border-slate-800/80 pt-2">
                            <button
                              type="button"
                              disabled={enrichingTi}
                              onClick={() => void handleEnrichNodeTi(inspectedNode)}
                              className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-sky-400/40 bg-sky-500/15 px-3 py-1.5 text-xs font-bold text-sky-200 hover:bg-sky-500/25 disabled:opacity-50"
                            >
                              <span>🛰️</span>
                              <span>
                                {enrichingTi ? "Querying Threat Intel…" : "Enrich Threat Intel (VT / AbuseIPDB / GreyNoise)"}
                              </span>
                            </button>
                            {tiResult && (
                              <div className="rounded-xl border border-sky-500/30 bg-slate-900 p-2.5 text-[11px]">
                                <div className="flex items-center justify-between">
                                  <span className="font-bold uppercase text-sky-300">TI Verdict</span>
                                  <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono font-bold uppercase text-white">
                                    {tiResult.overall_verdict}
                                  </span>
                                </div>
                                <pre className="mt-1.5 max-h-28 overflow-auto font-mono text-[10px] text-slate-300">
                                  {JSON.stringify(tiResult.results, null, 2)}
                                </pre>
                              </div>
                            )}
                          </div>
                        )}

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
                    )}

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
                            const peerNode = activeNodes.find((n) => n.id === peerId) ?? rawNodes.find((n) => n.id === peerId);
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
                                    {peerNode ? shortenLabelForCard(resolveNodeLabel(peerNode)) : peerId}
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

                    {/* Evidence KQL + Live Execution + SHA-256 Evidence Locker Pinning */}
                    {nodeKql && (
                      <div>
                        <div className="mb-1.5 flex flex-wrap items-center justify-between gap-1.5">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                            Evidence KQL
                          </span>
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              disabled={liveKqlBusy}
                              onClick={() => void handleRunInlineKql(nodeKql)}
                              className="rounded bg-emerald-600 px-2 py-0.5 text-[10px] font-bold text-white hover:bg-emerald-500 disabled:opacity-50"
                            >
                              {liveKqlBusy ? "Running…" : "▶ Run Live"}
                            </button>
                            {canEvidenceWrite && (
                              <button
                                type="button"
                                disabled={pinEvidenceState !== ""}
                                onClick={() => void handlePinToEvidenceLocker(label, nodeKql, sampleRows)}
                                className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-semibold text-cyan-200 hover:bg-slate-700 disabled:opacity-50"
                              >
                                {pinEvidenceState === "pinned" ? "✓ Sealed" : "📌 Seal SHA-256"}
                              </button>
                            )}
                            <CopyButton
                              content={nodeKql}
                              label="Copy"
                              className="rounded-sm bg-slate-800 px-2 py-0.5 text-[10px] text-slate-200 hover:bg-slate-700"
                            />
                          </div>
                        </div>
                        <pre className="max-h-48 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
                          <code>{nodeKql}</code>
                        </pre>
                        {liveKqlResult && (
                          <div className="mt-1.5 rounded-lg border border-emerald-500/30 bg-emerald-950/40 px-2.5 py-1.5 font-mono text-[10px] text-emerald-200">
                            {liveKqlResult.error
                              ? `⚠ ${liveKqlResult.error}`
                              : `✓ Live query returned ${liveKqlResult.row_count} row(s) in ${liveKqlResult.execution_ms} ms`}
                          </div>
                        )}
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
                const srcNode = activeNodes.find((n) => n.id === resolveEdgeSource(inspectedEdge)) ?? rawNodes.find((n) => n.id === resolveEdgeSource(inspectedEdge));
                const dstNode = activeNodes.find((n) => n.id === resolveEdgeTarget(inspectedEdge)) ?? rawNodes.find((n) => n.id === resolveEdgeTarget(inspectedEdge));
                const srcLabel = srcNode ? resolveNodeLabel(srcNode) : resolveEdgeSource(inspectedEdge);
                const dstLabel = dstNode ? resolveNodeLabel(dstNode) : resolveEdgeTarget(inspectedEdge);
                const rows =
                  liveKqlResult?.rows?.length
                    ? liveKqlResult.rows
                    : Array.isArray(inspectedEdge.sample_rows_json)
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
                          From: <span className="font-semibold text-white">{shortenLabelForCard(srcLabel)}</span>
                        </div>
                        <div className="text-slate-400">
                          To: <span className="font-semibold text-white">{shortenLabelForCard(dstLabel)}</span>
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
                        <div className="mb-1.5 flex flex-wrap items-center justify-between gap-1.5">
                          <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                            Exact Evidence KQL
                          </span>
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              disabled={liveKqlBusy}
                              onClick={() => void handleRunInlineKql(inspectedEdge.evidence_kql!)}
                              className="rounded bg-emerald-600 px-2 py-0.5 text-[10px] font-bold text-white hover:bg-emerald-500 disabled:opacity-50"
                            >
                              {liveKqlBusy ? "Running…" : "▶ Run Live"}
                            </button>
                            {canEvidenceWrite && (
                              <button
                                type="button"
                                disabled={pinEvidenceState !== ""}
                                onClick={() =>
                                  void handlePinToEvidenceLocker(
                                    `${srcLabel} → ${inspectedEdge.verb} → ${dstLabel}`,
                                    inspectedEdge.evidence_kql!,
                                    rows,
                                  )
                                }
                                className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-semibold text-cyan-200 hover:bg-slate-700 disabled:opacity-50"
                              >
                                {pinEvidenceState === "pinned" ? "✓ Sealed" : "📌 Seal SHA-256"}
                              </button>
                            )}
                            <CopyButton
                              content={inspectedEdge.evidence_kql}
                              label="Copy"
                              className="rounded-sm bg-slate-800 px-2 py-0.5 text-[10px] text-slate-200 hover:bg-slate-700"
                            />
                          </div>
                        </div>
                        <pre className="max-h-52 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
                          <code>{inspectedEdge.evidence_kql}</code>
                        </pre>
                        {liveKqlResult && (
                          <div className="mt-1.5 rounded-lg border border-emerald-500/30 bg-emerald-950/40 px-2.5 py-1.5 font-mono text-[10px] text-emerald-200">
                            {liveKqlResult.error
                              ? `⚠ ${liveKqlResult.error}`
                              : `✓ Live query returned ${liveKqlResult.row_count} row(s) in ${liveKqlResult.execution_ms} ms`}
                          </div>
                        )}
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

      {/* Right-Click Canvas Context Menu */}
      {contextMenu && (
        <div
          style={{
            left: Math.min(contextMenu.x, window.innerWidth - 235),
            top: Math.min(contextMenu.y, window.innerHeight - 280),
          }}
          onClick={(e) => e.stopPropagation()}
          className={`ag-surface fixed z-50 w-56 rounded-xl border p-1.5 text-xs shadow-2xl backdrop-blur-md ${
            isLight
              ? "border-slate-200 bg-white/98 text-slate-800 [&_button:hover]:bg-slate-100"
              : "border-slate-700 bg-slate-900/98 text-slate-100"
          }`}
        >
          {contextMenu.kind === "node" ? (
            <>
              <div className="truncate border-b border-slate-800 px-2.5 py-1.5 font-mono text-[10px] font-bold text-cyan-300">
                {shortenLabelForCard(resolveNodeLabel(contextMenu.node))}
              </div>
              <button
                type="button"
                onClick={() => {
                  const n = contextMenu.node;
                  setContextMenu(null);
                  void handleExpandNode(n);
                }}
                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left hover:bg-slate-800"
              >
                <span>🕸️</span>
                <span>+ Expand 1-Hop Pivot</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  const nid = contextMenu.node.id;
                  setContextMenu(null);
                  setFocusNeighborhoodId((p) => (p === nid ? "" : nid));
                }}
                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left hover:bg-slate-800"
              >
                <span>🎯</span>
                <span>
                  {focusNeighborhoodId === contextMenu.node.id
                    ? "Exit 1-Hop Focus"
                    : "Focus 1-Hop Neighborhood"}
                </span>
              </button>
              <button
                type="button"
                onClick={() => {
                  const nid = contextMenu.node.id;
                  const curPos =
                    pinnedPositions.get(nid) ??
                    layoutResult.positions.get(nid) ?? { x: 80, y: 120 };
                  setContextMenu(null);
                  setPinnedPositions((prev) => {
                    const next = new Map(prev);
                    if (next.has(nid)) next.delete(nid);
                    else next.set(nid, curPos);
                    return next;
                  });
                }}
                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left hover:bg-slate-800"
              >
                <span>📌</span>
                <span>
                  {pinnedPositions.has(contextMenu.node.id)
                    ? "Unpin Node Position"
                    : "Pin Node Position"}
                </span>
              </button>
              <button
                type="button"
                onClick={() => {
                  const nid = contextMenu.node.id;
                  setContextMenu(null);
                  setCriticalPathAuto(false);
                  setPathStartId(nid);
                }}
                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left hover:bg-slate-800"
              >
                <span>🚩</span>
                <span>Set as Path Start</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  const nid = contextMenu.node.id;
                  setContextMenu(null);
                  setCriticalPathAuto(false);
                  setPathEndId(nid);
                }}
                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left hover:bg-slate-800"
              >
                <span>🏁</span>
                <span>Set as Path Target</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  const nid = contextMenu.node.id;
                  setContextMenu(null);
                  toggleSeverNode(nid);
                }}
                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-emerald-300 hover:bg-slate-800"
              >
                <span>✂</span>
                <span>
                  {severedNodeIds.has(contextMenu.node.id)
                    ? "Restore Simulated Node"
                    : "Simulate Containment Cut"}
                </span>
              </button>
              {canSoarPropose && contextMenu.node.kind !== "alert" && (
                <button
                  type="button"
                  onClick={() => {
                    const n = contextMenu.node;
                    setContextMenu(null);
                    void handleStageSoarForNode(n);
                  }}
                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-amber-200 hover:bg-slate-800"
                >
                  <span>🛡️</span>
                  <span>Stage SOAR Containment</span>
                </button>
              )}
              <div className="my-1 border-t border-slate-800" />
              <button
                type="button"
                onClick={() => {
                  const nid = contextMenu.node.id;
                  setContextMenu(null);
                  setHiddenNodeIds((prev) => new Set(prev).add(nid));
                }}
                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <span>🙈</span>
                <span>Hide Entity from View</span>
              </button>
            </>
          ) : (
            <>
              <div className="truncate border-b border-slate-800 px-2.5 py-1.5 font-mono text-[10px] font-bold text-cyan-300">
                {contextMenu.edge.verb} · {contextMenu.edge.source_table || "Edge"}
              </div>
              {contextMenu.edge.evidence_kql && (
                <button
                  type="button"
                  onClick={() => {
                    const kql = contextMenu.edge.evidence_kql!;
                    setContextMenu(null);
                    void handleRunInlineKql(kql);
                  }}
                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left hover:bg-slate-800"
                >
                  <span>▶</span>
                  <span>Run Evidence KQL Live</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  const e = contextMenu.edge;
                  setContextMenu(null);
                  handlePivotInChat(`Investigate causal relationship ${e.verb} in ${e.source_table || "Sentinel"}`);
                }}
                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left hover:bg-slate-800"
              >
                <span>💬</span>
                <span>Pivot in Hunt Chat</span>
              </button>
            </>
          )}
        </div>
      )}

      {/* Graph Library & Multi-Graph Campaign Merge Modal */}
      {libraryModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Attack Graph Library and Campaign Merger"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
          onClick={() => setLibraryModalOpen(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className={`ag-surface w-full max-w-xl rounded-2xl border p-5 text-xs shadow-2xl space-y-4 ${
              isLight
                ? "border-slate-200 bg-white text-slate-900"
                : "border-slate-700 bg-slate-900 text-slate-100"
            }`}
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h2 className="text-sm font-bold text-white">🗂️ Attack Graph Library &amp; Campaign Merger</h2>
                <p className="text-[11px] text-slate-400">
                  Rename, prune empty 1N/0E stubs, or merge 2+ graphs to uncover shared attacker infrastructure across incidents.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setLibraryModalOpen(false)}
                className="rounded-lg px-2 py-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                ×
              </button>
            </div>

            {graph && (
              <form onSubmit={(e) => void handleRenameCurrentGraph(e)} className="flex items-center gap-2">
                <input
                  type="text"
                  value={renameDraft}
                  onChange={(e) => setRenameDraft(e.target.value)}
                  placeholder="Rename current graph…"
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white focus:border-cyan-400 focus:outline-hidden"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-slate-800 px-3 py-1.5 font-semibold text-cyan-200 hover:bg-slate-700"
                >
                  Save Title
                </button>
              </form>
            )}

            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Select 2+ Graphs to Merge ({mergeSelectedIds.length} selected)
              </span>
              {stubGraphsCount > 0 && (
                <button
                  type="button"
                  onClick={() => void handlePruneStubs()}
                  className="rounded-lg border border-amber-400/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-semibold text-amber-200 hover:bg-amber-500/25"
                >
                  🧹 Prune {stubGraphsCount} Empty Stub(s)
                </button>
              )}
            </div>

            <div className="max-h-60 space-y-1.5 overflow-y-auto pr-1">
              {savedGraphs.map((g) => {
                const checked = mergeSelectedIds.includes(g.id);
                return (
                  <div
                    key={g.id}
                    className="flex items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950 px-3 py-2"
                  >
                    <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setMergeSelectedIds((prev) =>
                            prev.includes(g.id) ? prev.filter((x) => x !== g.id) : [...prev, g.id],
                          )
                        }
                        className="accent-cyan-400"
                      />
                      <span className="truncate font-semibold text-slate-100">{g.title}</span>
                      <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                        {g.node_count ?? 0}N / {g.edge_count ?? 0}E
                      </span>
                    </label>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          setLibraryModalOpen(false);
                          navigate(`/graph/${encodeURIComponent(g.id)}`);
                        }}
                        className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] text-slate-300 hover:text-white"
                      >
                        Open
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteGraph(g.id)}
                        className="rounded border border-rose-500/30 bg-rose-950/50 px-2 py-0.5 text-[10px] text-rose-300 hover:bg-rose-900/60"
                      >
                        🗑
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-slate-800 pt-3">
              <button
                type="button"
                onClick={() => setLibraryModalOpen(false)}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 font-medium text-slate-300 hover:text-white"
              >
                Close
              </button>
              <button
                type="button"
                disabled={mergeSelectedIds.length < 2 || mergingBusy}
                onClick={() => void handleMergeSelectedGraphs()}
                className="rounded-lg bg-cyan-500 px-4 py-1.5 font-bold text-slate-950 hover:bg-cyan-400 disabled:opacity-40"
              >
                {mergingBusy ? "Merging Campaign…" : `🔀 Merge Selected (${mergeSelectedIds.length})`}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Bottom Event-Density Histogram & Chronological Time-Scrubber Replay Bar */}
      {rawNodes.length > 0 && replayTimeline.length > 1 && (
        <footer className="shrink-0 border-t border-slate-800 bg-slate-900/95 px-4 py-2">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => (isPlaying ? setIsPlaying(false) : startReplay())}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-bold text-slate-950 transition hover:bg-cyan-400"
              >
                <span>{isPlaying ? "⏸ Pause" : "▶ Play"}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setReplayStepIndex((p) => Math.max(0, (p < 0 ? replayTimeline.length - 1 : p) - 1));
                }}
                title="Previous hop ([)"
                className="rounded-lg border border-slate-700 bg-slate-800 px-2 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                ◀
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setReplayStepIndex((p) => Math.min(replayTimeline.length - 1, (p < 0 ? 0 : p) + 1));
                }}
                title="Next hop (])"
                className="rounded-lg border border-slate-700 bg-slate-800 px-2 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                ▶
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setReplayStepIndex(-1);
                }}
                title="Show full attack graph"
                className="rounded-lg border border-slate-700 bg-slate-800 px-2 py-1.5 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
              >
                Full
              </button>
            </div>

            {/* Event-Density Histogram + Range Track */}
            <div className="flex min-w-[220px] flex-1 items-center gap-2.5">
              <span className="hidden font-mono text-[10px] text-slate-400 lg:inline">
                {formatTimestamp(replayTimeline[0].iso) || replayTimeline[0].iso}
              </span>
              <div className="flex-1">
                {histogramBins.length > 0 && (
                  <div className="mb-0.5 flex h-4 items-end gap-0.5 px-0.5">
                    {histogramBins.map((b) => {
                      const activeBin =
                        effectiveCursorIndex >= 0 &&
                        Math.abs(b.targetStep - effectiveCursorIndex) <=
                          Math.ceil(replayTimeline.length / 24);
                      return (
                        <button
                          key={b.idx}
                          type="button"
                          title={`${b.count} event checkpoint(s)`}
                          onClick={() => {
                            setIsPlaying(false);
                            setReplayStepIndex(b.targetStep);
                          }}
                          style={{ height: `${b.pct}%` }}
                          className={`flex-1 rounded-t-xs transition ${
                            activeBin
                              ? "bg-cyan-500"
                              : b.count > 0
                                ? isLight
                                  ? "bg-slate-300 hover:bg-cyan-500/70"
                                  : "bg-slate-600 hover:bg-cyan-500/70"
                                : isLight
                                  ? "bg-slate-200/80"
                                  : "bg-slate-800/60"
                          }`}
                        />
                      );
                    })}
                  </div>
                )}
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
                  className="block h-1.5 w-full cursor-pointer accent-cyan-400"
                />
              </div>
              <span className="hidden font-mono text-[10px] text-slate-400 lg:inline">
                {formatTimestamp(replayTimeline[replayTimeline.length - 1].iso) ||
                  replayTimeline[replayTimeline.length - 1].iso}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              {cursorCheckpoint && (
                <span className="max-w-[260px] truncate rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-cyan-300">
                  {effectiveCursorIndex + 1}/{replayTimeline.length} · {cursorCheckpoint.description}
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

              <label className="flex cursor-pointer items-center gap-1 text-[11px] text-slate-300">
                <input
                  type="checkbox"
                  checked={autoFollowCamera}
                  onChange={(e) => setAutoFollowCamera(e.target.checked)}
                  className="rounded-sm accent-cyan-400"
                />
                <span>🎥 Follow</span>
              </label>

              <label className="flex cursor-pointer items-center gap-1 text-[11px] text-slate-300">
                <input
                  type="checkbox"
                  checked={hideFutureHops}
                  onChange={(e) => setHideFutureHops(e.target.checked)}
                  className="rounded-sm accent-cyan-400"
                />
                <span>Hide future</span>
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
