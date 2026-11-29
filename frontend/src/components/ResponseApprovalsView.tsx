import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type SoarActionItem, type SoarActionType } from "../api";
import { formatError, formatTimestamp } from "../utils/format";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { PageIntro } from "./PageIntro";

type ApprovalTab = "proposed" | "applied" | "rolled_back" | "rejected";

const STATUS_TABS: { id: ApprovalTab; label: string; badgeClass: string }[] = [
  { id: "proposed", label: "Proposed / Pending", badgeClass: "bg-amber-100 text-amber-900" },
  { id: "applied", label: "Applied", badgeClass: "bg-emerald-100 text-emerald-900" },
  { id: "rolled_back", label: "Rolled Back", badgeClass: "bg-sky-100 text-sky-900" },
  { id: "rejected", label: "Rejected", badgeClass: "bg-rose-100 text-rose-900" },
];

type ActionTypeMeta = {
  id: SoarActionType;
  icon: string;
  label: string;
  category: string;
  targetLabel: string;
  targetPlaceholder: string;
  defaultReversible: boolean;
  reversibilityText: string;
  rollbackInverseHint: string;
};

const ACTION_TYPES: ActionTypeMeta[] = [
  {
    id: "incident_update",
    icon: "🚨",
    label: "Update Sentinel Incident",
    category: "Sentinel ARM",
    targetLabel: "Incident ARM ID or Incident #",
    targetPlaceholder: "e.g. 4821 or /subscriptions/.../incidents/...",
    defaultReversible: true,
    reversibilityText: "1-Click Reversible",
    rollbackInverseHint: "Captures full prior Incident ARM JSON + ETag; rollback restores prior status, severity, owner & classification.",
  },
  {
    id: "incident_comment",
    icon: "💬",
    label: "Post Incident Triage Comment",
    category: "Sentinel ARM",
    targetLabel: "Incident ARM ID or Incident #",
    targetPlaceholder: "e.g. 4821 or /subscriptions/.../incidents/...",
    defaultReversible: true,
    reversibilityText: "1-Click Reversible",
    rollbackInverseHint: "Records created comment resource UUID; rollback executes DELETE on the Sentinel Incident comment.",
  },
  {
    id: "watchlist_upsert",
    icon: "📋",
    label: "Upsert Sentinel Watchlist Item",
    category: "Sentinel Watchlist",
    targetLabel: "Entity Value / Watchlist Item Key",
    targetPlaceholder: "e.g. 198.51.100.77 or alex@contoso.com",
    defaultReversible: true,
    reversibilityText: "1-Click Reversible",
    rollbackInverseHint: "Snapshots prior Watchlist item (or existed=false); rollback deletes new item or restores prior fields.",
  },
  {
    id: "ti_create",
    icon: "🎯",
    label: "Publish Threat Intel Indicator",
    category: "Sentinel TI",
    targetLabel: "IOC Indicator Value (IP, Domain, URL, SHA-256)",
    targetPlaceholder: "e.g. 198.51.100.77",
    defaultReversible: true,
    reversibilityText: "1-Click Reversible",
    rollbackInverseHint: "Records created ThreatIntelligence indicator ID; rollback deletes the indicator via SecurityInsights ARM.",
  },
  {
    id: "entra_revoke_sessions",
    icon: "🔑",
    label: "Revoke Entra ID Sign-In Sessions",
    category: "Microsoft Graph",
    targetLabel: "User Principal Name (UPN) or Object ID",
    targetPlaceholder: "e.g. alex@contoso.com",
    defaultReversible: false,
    reversibilityText: "One-Way Token Revocation",
    rollbackInverseHint: "Calls Graph revokeSignInSessions (one-way refresh token invalidation; user re-authenticates with MFA).",
  },
  {
    id: "entra_disable_user",
    icon: "🚫",
    label: "Disable Entra ID User Account",
    category: "Microsoft Graph",
    targetLabel: "User Principal Name (UPN) or Object ID",
    targetPlaceholder: "e.g. alex@contoso.com",
    defaultReversible: true,
    reversibilityText: "1-Click Reversible",
    rollbackInverseHint: "Captures prior accountEnabled & directory role snapshot; rollback PATCHes accountEnabled: true.",
  },
  {
    id: "network_block_ip",
    icon: "🧱",
    label: "Block Malicious IP in Azure NSG",
    category: "Azure Network",
    targetLabel: "External IPv4 / CIDR Prefix",
    targetPlaceholder: "e.g. 198.51.100.77",
    defaultReversible: true,
    reversibilityText: "1-Click Reversible",
    rollbackInverseHint: "Creates inbound Deny rule SAW-Deny-{hash} at free priority 100–400; rollback deletes that exact NSG rule.",
  },
  {
    id: "playbook_trigger",
    icon: "⚡",
    label: "Trigger Sentinel Logic App Playbook",
    category: "Logic Apps SOAR",
    targetLabel: "Logic App Playbook Resource ID or Name",
    targetPlaceholder: "e.g. Isolate-CloudWorkload-Playbook",
    defaultReversible: false,
    reversibilityText: "One-Way Playbook Trigger",
    rollbackInverseHint: "Records Logic App run correlation ID & trigger timestamp for audit traceability.",
  },
];

const GUARDRAILS = [
  {
    icon: "🛑",
    title: "Break-Glass & Global Admin Hard Block",
    detail: "Account disable and session revocation are unconditionally blocked on confirmed break-glass accounts, Global Administrators, and your own operator identity.",
  },
  {
    icon: "🌐",
    title: "RFC1918 & Azure Fabric IP Protection",
    detail: "NSG/WAF containment blocks reject loopback, link-local IMDS (169.254.169.254), Azure WireServer (168.63.129.16), > /24 CIDRs, and RFC1918 space unless internal isolation is explicitly authorized.",
  },
  {
    icon: "📸",
    title: "Encrypted Pre-State Snapshot & 1-Click Rollback",
    detail: "Every approved action captures encrypted before/after ARM or Graph state + ETag hashes so commanders can restore prior state in one click.",
  },
];

function getActionMeta(actionType: string, targetType?: string): ActionTypeMeta {
  const found = ACTION_TYPES.find((a) => a.id === actionType);
  if (found) return found;
  const isTool = targetType === "tool";
  return {
    id: actionType as SoarActionType,
    icon: isTool ? "🧰" : "🛡️",
    label: isTool
      ? `MCP Tool Approval · ${actionType}`
      : actionType.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()),
    category: isTool ? "Agent MCP Tool" : "SOAR Action",
    targetLabel: "Target Identifier",
    targetPlaceholder: "Target resource or entity ID",
    defaultReversible: !isTool && actionType !== "entra_revoke_sessions",
    reversibilityText:
      actionType === "entra_revoke_sessions"
        ? "One-Way Token Revocation"
        : isTool
          ? "One-Way Tool Execution"
          : "1-Click Reversible",
    rollbackInverseHint: isTool
      ? "Review requested MCP tool parameters below before authorizing execution."
      : "Encrypted pre-state snapshot recorded prior to execution.",
  };
}

function isActionReversible(action: SoarActionItem): boolean {
  if (typeof action.reversible === "boolean") return action.reversible;
  if (action.action_type === "entra_revoke_sessions" || action.action_type === "playbook_trigger") {
    return false;
  }
  return true;
}

function classifyTab(status: string): ApprovalTab {
  const s = (status || "").toLowerCase();
  if (s === "proposed" || s === "pending" || s === "awaiting_approval") return "proposed";
  if (s === "applied" || s === "executed" || s === "approved") return "applied";
  if (s === "rolled_back") return "rolled_back";
  return "rejected";
}

function formatPolicyLabel(policy: string | undefined | null, dualRequired = false): string {
  if (dualRequired) return "Dual Approver";
  const norm = (policy || "").toLowerCase().trim();
  if (!norm || norm === "single" || norm === "single_approver") return "Single Approver";
  if (norm.includes("dual") || norm.includes("two")) return "Dual Approver";
  return policy!
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function riskBadgeCls(risk: string): string {
  const r = (risk || "").toLowerCase();
  if (r === "critical") return "border-rose-300 bg-rose-100 text-rose-900";
  if (r === "high") return "border-red-200 bg-red-50 text-red-800";
  if (r === "medium") return "border-amber-200 bg-amber-50 text-amber-900";
  return "border-sky-200 bg-sky-50 text-sky-800";
}

function statusPillCls(status: string): string {
  const s = (status || "").toLowerCase();
  if (s === "proposed" || s === "pending") return "border-amber-300 bg-amber-50 text-amber-900";
  if (s === "applied" || s === "executed" || s === "approved") return "border-emerald-300 bg-emerald-50 text-emerald-900";
  if (s === "rolled_back") return "border-sky-300 bg-sky-50 text-sky-900";
  return "border-rose-300 bg-rose-50 text-rose-900";
}

type BlastCheckItem = {
  label: string;
  passed: boolean | null;
  detail?: string;
};

function extractBlastChecks(action: SoarActionItem): {
  blocked: boolean;
  blockReason: string;
  checks: BlastCheckItem[];
  warnings: string[];
  kvPairs: { key: string; value: string }[];
} {
  const br = action.blast_radius_json ?? {};
  const sum = action.summary_json ?? {};
  const blocked = Boolean(br.blocked || br.hard_block || (action.status || "").toLowerCase() === "blocked");
  const blockReason = String(br.block_reason || br.reason || action.error_message || "");

  const checks: BlastCheckItem[] = [];
  if (Array.isArray(br.checks)) {
    for (const raw of br.checks) {
      if (raw && typeof raw === "object") {
        const obj = raw as Record<string, unknown>;
        const label = String(obj.label || obj.name || obj.check || obj.rule || "Safety invariant");
        const passed =
          typeof obj.passed === "boolean"
            ? obj.passed
            : typeof obj.ok === "boolean"
              ? obj.ok
              : obj.status === "pass" || obj.status === "ok"
                ? true
                : obj.status === "fail" || obj.status === "blocked"
                  ? false
                  : null;
        const detail = obj.detail || obj.message ? String(obj.detail ?? obj.message) : undefined;
        checks.push({ label, passed, detail });
      } else if (typeof raw === "string") {
        checks.push({ label: raw, passed: true });
      }
    }
  }

  // Synthesize explicit checks from boolean flags if present on blast_radius_json
  const boolFlags: [string, string, boolean][] = [
    ["is_global_admin", "Global Administrator identity protection", true],
    ["is_break_glass", "Conditional Access break-glass exclusion check", true],
    ["is_operator_self", "Self-lockout operator identity check", true],
    ["is_protected_ip", "Protected loopback / IMDS / WireServer IP check", true],
    ["is_private_ip", "RFC1918 internal subnet check", true],
  ];
  for (const [field, label, badWhenTrue] of boolFlags) {
    if (typeof br[field] === "boolean") {
      const val = Boolean(br[field]);
      checks.push({
        label,
        passed: badWhenTrue ? !val : val,
        detail: val ? "Triggered" : "Clear",
      });
    }
  }

  if (checks.length === 0) {
    // Provide baseline deterministic safety check indicators based on action_type
    if (action.action_type === "network_block_ip") {
      checks.push(
        { label: "Protected IP space (IMDS / WireServer / Loopback)", passed: !blocked },
        { label: "CIDR prefix breadth bound (≤ /24 IPv4)", passed: !blocked },
      );
    } else if (action.action_type === "entra_disable_user" || action.action_type === "entra_revoke_sessions") {
      checks.push(
        { label: "Global Administrator role exclusion", passed: !blocked },
        { label: "Break-glass & active operator lockout guard", passed: !blocked },
      );
    } else {
      checks.push(
        { label: "Workspace RBAC & ETag pre-state readiness", passed: !blocked },
      );
    }
  }

  const warnings: string[] = [];
  if (Array.isArray(br.warnings)) {
    for (const w of br.warnings) {
      if (w) warnings.push(String(w));
    }
  }
  if (br.warning && typeof br.warning === "string") warnings.push(br.warning);

  const ignoredKeys = new Set([
    "checks",
    "warnings",
    "warning",
    "blocked",
    "hard_block",
    "block_reason",
    "is_global_admin",
    "is_break_glass",
    "is_operator_self",
    "is_protected_ip",
    "is_private_ip",
  ]);
  const kvPairs: { key: string; value: string }[] = [];
  for (const [k, v] of [...Object.entries(sum), ...Object.entries(br)]) {
    if (ignoredKeys.has(k) || v === null || v === undefined || v === "") continue;
    if (typeof v === "object") {
      const str = JSON.stringify(v);
      if (str !== "{}" && str !== "[]") {
        kvPairs.push({ key: k, value: str.length > 96 ? `${str.slice(0, 93)}…` : str });
      }
    } else {
      kvPairs.push({ key: k, value: String(v) });
    }
  }

  return { blocked, blockReason, checks, warnings, kvPairs: kvPairs.slice(0, 8) };
}

// ----------------------------------------------------------------- Stage Action Drawer
function StageContainmentDrawer({
  initialWorkspaceId,
  initialCaseId,
  initialIncidentArmId,
  initialActionType,
  initialTarget,
  onClose,
  onStaged,
}: {
  initialWorkspaceId?: string;
  initialCaseId?: string;
  initialIncidentArmId?: string;
  initialActionType?: string;
  initialTarget?: string;
  onClose: () => void;
  onStaged: (action: SoarActionItem) => void;
}) {
  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const casesQ = useQuery({
    queryKey: ["cases", { openOnly: false }],
    queryFn: () => api.cases({ openOnly: false }),
    staleTime: 30_000,
    retry: false,
  });

  const workspaces = workspacesQ.data?.workspaces ?? [];
  const cases = casesQ.data?.cases ?? [];

  const [actionType, setActionType] = useState<SoarActionType>(() => {
    const valid = ACTION_TYPES.find((a) => a.id === initialActionType);
    return valid ? valid.id : "network_block_ip";
  });
  const [workspaceId, setWorkspaceId] = useState(initialWorkspaceId || "");
  const [caseId, setCaseId] = useState(initialCaseId || "");
  const [incidentArmId, setIncidentArmId] = useState(initialIncidentArmId || "");
  const [targetId, setTargetId] = useState(initialTarget || "");
  const [allowInternalIsolation, setAllowInternalIsolation] = useState(false);

  // Action-specific parameter fields
  const [incStatus, setIncStatus] = useState("Active");
  const [incSeverity, setIncSeverity] = useState("High");
  const [incClassification, setIncClassification] = useState("TruePositive");
  const [commentMessage, setCommentMessage] = useState(
    "### SAW Forensic Summary\nConfirmed multi-cloud indicator activity; containment staged via Sentinel Agentic Workbench.",
  );
  const [watchlistAlias, setWatchlistAlias] = useState("HighRiskIPs");
  const [tiPatternType, setTiPatternType] = useState("ipv4-addr");
  const [tiConfidence, setTiConfidence] = useState("90");
  const [nsgResourceId, setNsgResourceId] = useState("");
  const [justification, setJustification] = useState("");
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!workspaceId && workspaces.length > 0) {
      const preferred = workspaces.find((w) => w.is_default) ?? workspaces.find((w) => w.is_demo) ?? workspaces[0];
      if (preferred) setWorkspaceId(preferred.id);
    }
  }, [workspaceId, workspaces]);

  const meta = getActionMeta(actionType);

  const proposeMut = useMutation({
    mutationFn: () => {
      const params: Record<string, unknown> = {};
      if (justification.trim()) params.reason = justification.trim();

      if (actionType === "incident_update") {
        params.status = incStatus;
        params.severity = incSeverity;
        params.classification = incClassification;
      } else if (actionType === "incident_comment") {
        params.message = commentMessage.trim();
      } else if (actionType === "watchlist_upsert") {
        params.watchlist_alias = watchlistAlias.trim() || "HighRiskIPs";
      } else if (actionType === "ti_create") {
        params.pattern_type = tiPatternType;
        params.confidence = Number.parseInt(tiConfidence, 10) || 85;
      } else if (actionType === "network_block_ip" && nsgResourceId.trim()) {
        params.nsg_resource_id = nsgResourceId.trim();
      } else if (actionType === "playbook_trigger") {
        params.playbook_id = targetId.trim();
      }

      return api.proposeResponseAction({
        ...(workspaceId ? { workspace_id: workspaceId } : {}),
        ...(caseId ? { case_id: caseId } : {}),
        ...(incidentArmId.trim() ? { incident_arm_id: incidentArmId.trim() } : {}),
        action_type: actionType,
        target_id: targetId.trim(),
        params,
        ...(actionType === "network_block_ip" ? { allow_internal_isolation: allowInternalIsolation } : {}),
      });
    },
    onSuccess: (res) => {
      onStaged(res.action);
    },
    onError: (e) => {
      setErr(formatError(e));
    },
  });

  return (
    <div className="rounded-2xl border border-brand/30 bg-white p-5 shadow-md">
      <div className="flex items-start justify-between gap-3 border-b pb-3">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-gray-900">
            <span>🛡️</span>
            <span>Stage Containment / Response Action</span>
          </h2>
          <p className="mt-0.5 text-xs text-gray-500">
            Runs deterministic blast-radius safety prechecks and queues the action for human commander approval before touching ARM or Microsoft Graph.
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-lg p-1 text-gray-400 hover:bg-gray-100 hover:text-gray-700"
        >
          ✕
        </button>
      </div>

      {/* Action Type Grid */}
      <div className="mt-3.5">
        <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wide text-gray-500">
          1. Select Response Action Type
        </label>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {ACTION_TYPES.map((item) => {
            const active = actionType === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActionType(item.id);
                  setErr("");
                }}
                className={`flex flex-col items-start rounded-xl border p-2.5 text-left transition ${
                  active
                    ? "border-brand bg-brand/5 ring-2 ring-brand/20"
                    : "border-gray-200 bg-white hover:bg-gray-50"
                }`}
              >
                <div className="flex w-full items-center justify-between gap-1">
                  <span className="text-base">{item.icon}</span>
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[9px] font-semibold ${
                      item.defaultReversible
                        ? "bg-emerald-50 text-emerald-800"
                        : "bg-amber-100 text-amber-900"
                    }`}
                  >
                    {item.defaultReversible ? "Reversible" : "One-Way"}
                  </span>
                </div>
                <div className="mt-1 text-xs font-semibold text-gray-900">{item.label}</div>
                <div className="font-mono text-[10px] text-gray-400">{item.id}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Target & Context Fields */}
      <div className="mt-4 grid gap-3 text-xs sm:grid-cols-3">
        <label className="block sm:col-span-2">
          <span className="mb-1 block font-medium text-gray-700">{meta.targetLabel} *</span>
          <input
            value={targetId}
            onChange={(e) => setTargetId(e.target.value)}
            placeholder={meta.targetPlaceholder}
            className="w-full rounded-lg border px-3 py-1.5 font-mono text-xs focus:border-brand focus:outline-hidden"
          />
        </label>

        <label className="block">
          <span className="mb-1 block font-medium text-gray-700">Sentinel Workspace</span>
          <select
            value={workspaceId}
            onChange={(e) => setWorkspaceId(e.target.value)}
            className="w-full rounded-lg border bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="">— Global / Tenant Scope —</option>
            {workspaces.map((w) => (
              <option key={w.id} value={w.id}>
                {w.display_name || w.workspace_name}
              </option>
            ))}
          </select>
        </label>

        <label className="block">
          <span className="mb-1 block font-medium text-gray-700">Link to Forensic Case (Optional)</span>
          <select
            value={caseId}
            onChange={(e) => setCaseId(e.target.value)}
            className="w-full rounded-lg border bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="">— None —</option>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>
                {c.sentinel_incident_number != null ? `#${c.sentinel_incident_number} · ` : ""}
                {c.title}
              </option>
            ))}
          </select>
        </label>

        <label className="block sm:col-span-2">
          <span className="mb-1 block font-medium text-gray-700">Sentinel Incident ARM ID (Optional)</span>
          <input
            value={incidentArmId}
            onChange={(e) => setIncidentArmId(e.target.value)}
            placeholder="/subscriptions/.../providers/Microsoft.SecurityInsights/incidents/..."
            className="w-full rounded-lg border px-3 py-1.5 font-mono text-xs"
          />
        </label>
      </div>

      {/* Action-Specific Parameters */}
      <div className="mt-3 rounded-xl border border-gray-200 bg-gray-50 p-3.5 text-xs">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-gray-700">Action Parameters ({meta.id})</span>
          <span className="text-[11px] text-gray-500">{meta.rollbackInverseHint}</span>
        </div>

        {actionType === "incident_update" && (
          <div className="grid gap-2.5 sm:grid-cols-3">
            <label className="block">
              <span className="mb-0.5 block text-[11px] text-gray-600">New Status</span>
              <select value={incStatus} onChange={(e) => setIncStatus(e.target.value)} className="w-full rounded-lg border bg-white px-2.5 py-1.5">
                <option value="Active">Active</option>
                <option value="Closed">Closed</option>
                <option value="New">New</option>
              </select>
            </label>
            <label className="block">
              <span className="mb-0.5 block text-[11px] text-gray-600">Severity</span>
              <select value={incSeverity} onChange={(e) => setIncSeverity(e.target.value)} className="w-full rounded-lg border bg-white px-2.5 py-1.5">
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Informational">Informational</option>
              </select>
            </label>
            <label className="block">
              <span className="mb-0.5 block text-[11px] text-gray-600">Classification</span>
              <select value={incClassification} onChange={(e) => setIncClassification(e.target.value)} className="w-full rounded-lg border bg-white px-2.5 py-1.5">
                <option value="TruePositive">TruePositive</option>
                <option value="BenignPositive">BenignPositive</option>
                <option value="FalsePositive">FalsePositive</option>
                <option value="Undetermined">Undetermined</option>
              </select>
            </label>
          </div>
        )}

        {actionType === "incident_comment" && (
          <label className="block">
            <span className="mb-0.5 block text-[11px] text-gray-600">Markdown Comment Body</span>
            <textarea
              value={commentMessage}
              onChange={(e) => setCommentMessage(e.target.value)}
              rows={3}
              className="w-full rounded-lg border bg-white p-2.5 font-mono text-xs"
            />
          </label>
        )}

        {actionType === "watchlist_upsert" && (
          <label className="block max-w-sm">
            <span className="mb-0.5 block text-[11px] text-gray-600">Watchlist Alias</span>
            <input
              value={watchlistAlias}
              onChange={(e) => setWatchlistAlias(e.target.value)}
              placeholder="e.g. HighRiskIPs, VIPUsers, CrownJewels"
              className="w-full rounded-lg border bg-white px-2.5 py-1.5 font-mono"
            />
          </label>
        )}

        {actionType === "ti_create" && (
          <div className="grid gap-2.5 sm:grid-cols-2">
            <label className="block">
              <span className="mb-0.5 block text-[11px] text-gray-600">STIX Pattern Type</span>
              <select value={tiPatternType} onChange={(e) => setTiPatternType(e.target.value)} className="w-full rounded-lg border bg-white px-2.5 py-1.5">
                <option value="ipv4-addr">ipv4-addr</option>
                <option value="domain-name">domain-name</option>
                <option value="url">url</option>
                <option value="file:hashes.'SHA-256'">file:hashes.&apos;SHA-256&apos;</option>
              </select>
            </label>
            <label className="block">
              <span className="mb-0.5 block text-[11px] text-gray-600">Confidence (0–100)</span>
              <input
                type="number"
                min={0}
                max={100}
                value={tiConfidence}
                onChange={(e) => setTiConfidence(e.target.value)}
                className="w-full rounded-lg border bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
          </div>
        )}

        {actionType === "network_block_ip" && (
          <div className="space-y-2">
            <label className="block">
              <span className="mb-0.5 block text-[11px] text-gray-600">Target NSG Resource ID (Optional — defaults to resolved perimeter NSG)</span>
              <input
                value={nsgResourceId}
                onChange={(e) => setNsgResourceId(e.target.value)}
                placeholder="/subscriptions/.../providers/Microsoft.Network/networkSecurityGroups/nsg-perimeter-prod"
                className="w-full rounded-lg border bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
            <label className="inline-flex items-center gap-2 text-xs text-gray-700">
              <input
                type="checkbox"
                checked={allowInternalIsolation}
                onChange={(e) => setAllowInternalIsolation(e.target.checked)}
                className="rounded-sm border-gray-300"
              />
              <span>
                Allow internal RFC1918 east-west isolation override (<code className="rounded-sm bg-white px-1 text-[10px]">allow_internal_isolation</code>)
              </span>
            </label>
          </div>
        )}

        <label className="mt-2.5 block">
          <span className="mb-0.5 block text-[11px] text-gray-600">Analyst Justification / Audit Note</span>
          <input
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            placeholder="e.g. Confirmed C2 & STS credential exfiltration from 198.51.100.77 in Incident #4821"
            className="w-full rounded-lg border bg-white px-2.5 py-1.5"
          />
        </label>
      </div>

      {err && (
        <div className="mt-3 rounded-xl border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900">
          <div className="font-semibold">🛑 Safety Gate / Proposal Rejected</div>
          <div className="mt-0.5">{err}</div>
        </div>
      )}

      <div className="mt-4 flex items-center justify-end gap-2">
        <button
          type="button"
          onClick={onClose}
          className="rounded-lg border bg-white px-3.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={() => {
            setErr("");
            proposeMut.mutate();
          }}
          disabled={!targetId.trim() || proposeMut.isPending}
          className="rounded-lg bg-brand px-4 py-1.5 text-xs font-semibold text-white shadow-2xs hover:bg-brand/90 disabled:opacity-50"
        >
          {proposeMut.isPending ? "Running Blast-Radius Check…" : "🛡️ Stage Action for Approval"}
        </button>
      </div>
    </div>
  );
}

// ----------------------------------------------------------------- Blast-Radius Safety Card
function BlastRadiusActionCard({
  action,
  approvalPolicy,
  canApprove,
  canRollback,
  onApprove,
  onReject,
  onRollback,
  busyActionId,
}: {
  action: SoarActionItem;
  approvalPolicy: string;
  canApprove: boolean;
  canRollback: boolean;
  onApprove: (id: string, reason: string) => void;
  onReject: (id: string, reason: string) => void;
  onRollback: (id: string, reason: string) => void;
  busyActionId: string | null;
}) {
  const [reason, setReason] = useState("");
  const meta = getActionMeta(action.action_type, action.target_type);
  const reversible = isActionReversible(action);
  const reversibilityLabel = reversible
    ? "1-Click Reversible"
    : meta.id === "entra_revoke_sessions"
      ? "One-Way Token Revocation"
      : meta.id === "playbook_trigger"
        ? "One-Way Playbook Trigger"
        : action.target_type === "tool"
          ? "One-Way Tool Execution"
          : meta.reversibilityText || "One-Way Execution";
  const desiredEntries = useMemo(() => {
    const raw = action.desired;
    if (!raw || typeof raw !== "object") return [];
    return Object.entries(raw as Record<string, unknown>).filter(
      ([, v]) => v !== undefined && v !== null && v !== "",
    );
  }, [action.desired]);
  const summaryObj = action.summary ?? action.summary_json;
  const summaryTitle =
    typeof summaryObj?.title === "string" && summaryObj.title.trim()
      ? summaryObj.title.trim()
      : "";
  const tabGroup = classifyTab(action.status);
  const policyLabel = formatPolicyLabel(approvalPolicy, action.requires_dual_approval);
  const blast = useMemo(() => extractBlastChecks(action), [action]);
  const isBusy = busyActionId === action.id;

  return (
    <div className="rounded-2xl border border-gray-200 bg-white p-5 shadow-2xs transition hover:border-gray-300">
      {/* Top Row: Action Identity + Safety & Policy Pills */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-gray-200 bg-gray-50 text-lg">
            {meta.icon}
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold text-gray-900">{meta.label}</h3>
              <code className="rounded-sm bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-700">
                {action.action_type}
              </code>
              <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${statusPillCls(action.status)}`}>
                {action.status}
              </span>
              <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${riskBadgeCls(action.risk)}`}>
                Risk: {action.risk || "medium"}
              </span>
            </div>

            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-gray-600">
              <span className="text-[11px] font-medium text-gray-500">
                Target ({action.target_type || "resource"}):
              </span>
              <code className="max-w-md truncate rounded-md border border-gray-200 bg-gray-50 px-2 py-0.5 font-mono text-xs font-semibold text-gray-900" title={action.target_id}>
                {action.target_id}
              </code>
              <CopyButton
                content={action.target_id}
                title="Copy target ID"
                className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-transparent text-gray-400 transition hover:border-gray-200 hover:bg-gray-100 hover:text-gray-700"
              />
              {action.workspace_id && (
                <span className="rounded-md border border-gray-200 bg-gray-50 px-2 py-0.5 text-[11px] text-gray-600">
                  🏢 {action.workspace_id}
                </span>
              )}
              {action.case_id && (
                <Link
                  to={`/cases/${encodeURIComponent(action.case_id)}`}
                  className="rounded-md border border-blue-200 bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-700 hover:bg-blue-100"
                >
                  🗂️ Case {action.case_id.slice(0, 8)}
                </Link>
              )}
            </div>
          </div>
        </div>

        {/* Reversibility Badge & Active Policy Pill */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-semibold ${
              reversible
                ? "border-emerald-300 bg-emerald-50 text-emerald-800"
                : "border-amber-300 bg-amber-50 text-amber-900"
            }`}
          >
            <span>{reversible ? "⏪" : "⚠️"}</span>
            <span>{reversibilityLabel}</span>
          </span>

          <span className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-semibold text-indigo-800">
            <span>🛡️</span>
            <span>{policyLabel}</span>
          </span>
        </div>
      </div>

      {/* Requested Payload / Tool Arguments Preview */}
      {(desiredEntries.length > 0 || summaryTitle) && (
        <div className="mt-3 rounded-xl border border-gray-200 bg-gray-50/70 px-3.5 py-2.5 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-gray-600">
              Requested Parameters &amp; Scope
            </span>
            {summaryTitle && (
              <span className="truncate font-mono text-[11px] text-gray-500" title={summaryTitle}>
                {summaryTitle}
              </span>
            )}
          </div>
          {desiredEntries.length > 0 ? (
            <div className="mt-1.5 grid gap-1.5 sm:grid-cols-2">
              {desiredEntries.map(([k, v]) => {
                const formatted =
                  typeof v === "string" ? v : JSON.stringify(v);
                return (
                  <div
                    key={k}
                    className="flex items-baseline gap-1.5 rounded-md border border-gray-200/80 bg-white px-2.5 py-1 font-mono text-[11px]"
                  >
                    <span className="shrink-0 font-semibold text-slate-500">{k}:</span>
                    <span className="break-all text-slate-800">{formatted}</span>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="mt-1 text-[11px] text-gray-500">
              No extra parameters passed with this request.
            </p>
          )}
        </div>
      )}

      {/* Blast-Radius Safety Card Body */}
      <div className="mt-3.5 rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-600">
            Blast-Radius Safety Prechecks &amp; State Envelope
          </div>
          <span className="text-[11px] text-slate-500">{meta.rollbackInverseHint}</span>
        </div>

        {blast.blocked && (
          <div className="mt-2 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-900">
            🛑 Hard Safety Block Triggered: {blast.blockReason || "Target matches protected identity or IP invariant."}
          </div>
        )}

        <div className="mt-2.5 grid gap-2 sm:grid-cols-2">
          {blast.checks.map((chk, idx) => (
            <div
              key={`${chk.label}-${idx}`}
              className="flex items-start gap-2 rounded-lg border border-slate-200/90 bg-white px-2.5 py-1.5"
            >
              <span className="mt-0.5 text-xs">
                {chk.passed === false ? "🛑" : chk.passed === true ? "✅" : "ℹ️"}
              </span>
              <div className="min-w-0 flex-1">
                <div className="font-medium text-gray-800">{chk.label}</div>
                {chk.detail && <div className="text-[11px] text-gray-500">{chk.detail}</div>}
              </div>
            </div>
          ))}
        </div>

        {blast.warnings.length > 0 && (
          <div className="mt-2 space-y-1">
            {blast.warnings.map((w, idx) => (
              <div key={idx} className="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] text-amber-900">
                ⚠️ {w}
              </div>
            ))}
          </div>
        )}

        {blast.kvPairs.length > 0 && (
          <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-slate-200/80 pt-2">
            {blast.kvPairs.map((kv) => (
              <span
                key={`${kv.key}-${kv.value}`}
                className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-mono text-[10px] text-slate-700"
              >
                <span className="text-slate-400">{kv.key}:</span> {kv.value}
              </span>
            ))}
          </div>
        )}
      </div>

      {action.error_message && !blast.blocked && (
        <div className="mt-2.5 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
          Execution error: {action.error_message}
        </div>
      )}

      {/* Audit Provenance Strip */}
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-gray-500">
        <span>
          Requested by <b className="text-gray-700">{action.requested_by || "analyst"}</b>
          {action.requested_at ? ` · ${formatTimestamp(action.requested_at)}` : ""}
        </span>
        {action.decided_by && (
          <span>
            Decided by <b className="text-gray-700">{action.decided_by}</b>
            {action.decided_at ? ` · ${formatTimestamp(action.decided_at)}` : ""}
          </span>
        )}
        {action.applied_by && (
          <span>
            Applied by <b className="text-emerald-700">{action.applied_by}</b>
            {action.applied_at ? ` · ${formatTimestamp(action.applied_at)}` : ""}
          </span>
        )}
        {action.rolled_back_by && (
          <span>
            Rolled back by <b className="text-sky-700">{action.rolled_back_by}</b>
            {action.rolled_back_at ? ` · ${formatTimestamp(action.rolled_back_at)}` : ""}
          </span>
        )}
        {action.decision_reason && (
          <span className="italic text-gray-600">“{action.decision_reason}”</span>
        )}
      </div>

      {/* Decision & Rollback Controls */}
      {tabGroup === "proposed" && (
        <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2 border-t pt-3">
          <input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Approval or rejection reason (recorded in immutable Audit Log)…"
            className="min-w-[240px] flex-1 rounded-lg border px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
          />
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onReject(action.id, reason)}
              disabled={!canApprove || isBusy}
              title={!canApprove ? "Requires soar.approve permission" : "Decline proposed action"}
              className="inline-flex items-center gap-1 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-semibold text-gray-700 transition hover:bg-rose-50 hover:border-rose-300 hover:text-rose-700 disabled:opacity-50"
            >
              <span>✕</span>
              <span>Reject</span>
            </button>
            <button
              type="button"
              onClick={() => onApprove(action.id, reason)}
              disabled={!canApprove || isBusy || blast.blocked}
              title={!canApprove ? "Requires soar.approve permission" : "Capture encrypted pre-state snapshot & execute"}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-2xs transition hover:bg-emerald-700 disabled:opacity-50"
            >
              <span>✅</span>
              <span>{isBusy ? "Executing…" : "Approve & Execute"}</span>
            </button>
          </div>
        </div>
      )}

      {tabGroup === "applied" && reversible && (
        <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2 border-t pt-3">
          <input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Optional rollback reason (restores encrypted pre-state snapshot)…"
            className="min-w-[240px] flex-1 rounded-lg border px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
          />
          <button
            type="button"
            onClick={() => onRollback(action.id, reason)}
            disabled={(!canRollback && !canApprove) || isBusy}
            title={!canRollback && !canApprove ? "Requires soar.rollback permission" : "Restore encrypted pre-execution ARM / Graph state"}
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-300 bg-sky-50 px-3.5 py-1.5 text-xs font-semibold text-sky-900 shadow-2xs transition hover:bg-sky-100 disabled:opacity-50"
          >
            <span>⏪</span>
            <span>{isBusy ? "Rolling Back…" : "1-Click Rollback State"}</span>
          </button>
        </div>
      )}
    </div>
  );
}

// ----------------------------------------------------------------- Main SOAR Approvals View
export function ResponseApprovalsPanel() {
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const { has } = useAuth();

  const canPropose = has("soar.propose");
  const canApprove = has("soar.approve");
  const canRollback = has("soar.rollback");

  const [tab, setTab] = useState<ApprovalTab>("proposed");
  const [workspaceFilter, setWorkspaceFilter] = useState<string>("");
  const [drawerOpen, setDrawerOpen] = useState<boolean>(() => searchParams.get("stage") === "1");
  const [busyActionId, setBusyActionId] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ text: string; ok: boolean } | null>(null);

  const initialStageProps = useMemo(
    () => ({
      workspaceId: searchParams.get("workspace_id") || "",
      caseId: searchParams.get("case_id") || "",
      incidentArmId: searchParams.get("incident_arm_id") || "",
      actionType: searchParams.get("action_type") || "",
      target: searchParams.get("target") || "",
    }),
    [searchParams],
  );

  useEffect(() => {
    if (searchParams.get("stage") === "1") {
      setDrawerOpen(true);
    }
  }, [searchParams]);

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const workspaces = workspacesQ.data?.workspaces ?? [];

  const actionsQ = useQuery({
    queryKey: ["soarActions", "list", workspaceFilter || "all"],
    queryFn: () =>
      api.responseActions(workspaceFilter ? { workspace_id: workspaceFilter } : {}),
    staleTime: 10_000,
  });

  const allActions = actionsQ.data?.actions ?? [];
  const approvalPolicy = actionsQ.data?.approval_policy || "single_approver";
  const formattedPolicy = formatPolicyLabel(approvalPolicy, false);

  const countsByTab = useMemo(() => {
    const counts: Record<ApprovalTab, number> = {
      proposed: 0,
      applied: 0,
      rolled_back: 0,
      rejected: 0,
    };
    for (const a of allActions) {
      counts[classifyTab(a.status)] += 1;
    }
    return counts;
  }, [allActions]);

  const filteredActions = useMemo(
    () => allActions.filter((a) => classifyTab(a.status) === tab),
    [allActions, tab],
  );

  const staleProposedActions = useMemo(() => {
    const cutoff = Date.now() - 24 * 3600_000;
    return allActions.filter((a) => {
      if (classifyTab(a.status) !== "proposed") return false;
      const ts = a.requested_at ? Date.parse(a.requested_at) : NaN;
      return !Number.isNaN(ts) && ts < cutoff;
    });
  }, [allActions]);

  function refreshActions() {
    void qc.invalidateQueries({ queryKey: ["soarActions"] });
    void qc.invalidateQueries({ queryKey: ["responseActions"] });
    void qc.invalidateQueries({ queryKey: ["socOverview"] });
  }

  async function handleRejectStale() {
    if (staleProposedActions.length === 0) return;
    if (
      !window.confirm(
        `Reject all ${staleProposedActions.length} proposed action(s) older than 24 hours?`,
      )
    ) {
      return;
    }
    setBusyActionId("__batch_stale__");
    setBanner(null);
    let rejectedCount = 0;
    try {
      for (const act of staleProposedActions) {
        await api.rejectResponseAction(act.id, {
          reason: "Bulk rejected stale proposal (>24h old).",
        });
        rejectedCount += 1;
      }
      setBanner({
        text: `Rejected ${rejectedCount} stale proposal(s) (>24h old).`,
        ok: true,
      });
      refreshActions();
    } catch (e) {
      setBanner({
        text: `Rejected ${rejectedCount}/${staleProposedActions.length} before error: ${formatError(e)}`,
        ok: false,
      });
      refreshActions();
    } finally {
      setBusyActionId(null);
    }
  }

  function closeStageDrawer() {
    setDrawerOpen(false);
    if (searchParams.has("stage")) {
      setSearchParams({}, { replace: true });
    }
  }

  async function handleApprove(id: string, reason: string) {
    setBusyActionId(id);
    setBanner(null);
    try {
      const res = await api.approveResponseAction(id, reason.trim() ? { reason: reason.trim() } : {});
      setBanner({
        text: `Approved & executed ${res.action.action_type} on ${res.action.target_id}. Pre-state snapshot sealed for rollback.`,
        ok: true,
      });
      refreshActions();
      setTab(classifyTab(res.action.status));
    } catch (e) {
      setBanner({ text: `Approve failed: ${formatError(e)}`, ok: false });
    } finally {
      setBusyActionId(null);
    }
  }

  async function handleReject(id: string, reason: string) {
    setBusyActionId(id);
    setBanner(null);
    try {
      const res = await api.rejectResponseAction(id, reason.trim() ? { reason: reason.trim() } : {});
      setBanner({
        text: `Rejected action ${res.action.action_type} (${res.action.target_id}).`,
        ok: true,
      });
      refreshActions();
    } catch (e) {
      setBanner({ text: `Reject failed: ${formatError(e)}`, ok: false });
    } finally {
      setBusyActionId(null);
    }
  }

  async function handleRollback(id: string, reason: string) {
    setBusyActionId(id);
    setBanner(null);
    try {
      const res = await api.rollbackResponseAction(id, reason.trim() ? { reason: reason.trim() } : {});
      setBanner({
        text: `Rolled back ${res.action.action_type} on ${res.action.target_id} — prior ARM / Graph state restored.`,
        ok: true,
      });
      refreshActions();
      setTab("rolled_back");
    } catch (e) {
      setBanner({ text: `Rollback failed: ${formatError(e)}`, ok: false });
    } finally {
      setBusyActionId(null);
    }
  }

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="✅"
          title="Safe SOAR Approvals & 1-Click Rollback Center"
          blurb="Human-gated containment across Microsoft Sentinel, Entra ID, Azure NSGs, Watchlists, and Logic Apps — backed by deterministic blast-radius blocks and encrypted pre-state rollback."
          storageKey="approvals"
        />

        {/* Top Toolbar: Status Tabs + Policy Pill + Stage Containment Button */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white px-4 py-3 shadow-2xs">
          <div className="flex flex-wrap items-center gap-1.5">
            {STATUS_TABS.map((t) => {
              const count = countsByTab[t.id];
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    active
                      ? "bg-gray-900 text-white"
                      : "text-gray-600 hover:bg-gray-100"
                  }`}
                >
                  <span>{t.label}</span>
                  <span
                    className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                      active ? "bg-white/20 text-white" : t.badgeClass
                    }`}
                  >
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={workspaceFilter}
              onChange={(e) => setWorkspaceFilter(e.target.value)}
              aria-label="Filter SOAR actions by workspace"
              className="rounded-lg border border-gray-200 bg-white px-2.5 py-1.5 text-xs text-gray-700"
            >
              <option value="">🏢 All Workspaces</option>
              {workspaces.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.display_name || w.workspace_name}
                </option>
              ))}
            </select>

            <span className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-xs font-semibold text-indigo-800">
              <span>🛡️ Active Policy:</span>
              <span>{formattedPolicy}</span>
            </span>

            <span
              className={`rounded-full px-2.5 py-1 text-xs font-medium ${
                canApprove ? "bg-emerald-50 text-emerald-700" : "bg-gray-100 text-gray-500"
              }`}
            >
              {canApprove ? "✓ Commander Approver" : canPropose ? "✓ Can Propose" : "Read-Only"}
            </span>

            <button
              type="button"
              onClick={() => void actionsQ.refetch()}
              disabled={actionsQ.isFetching}
              className="rounded-lg border bg-white px-2.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50"
            >
              {actionsQ.isFetching ? "Refreshing…" : "↻ Refresh"}
            </button>

            {canApprove && tab === "proposed" && staleProposedActions.length > 0 && (
              <button
                type="button"
                onClick={() => void handleRejectStale()}
                disabled={busyActionId !== null}
                title="Reject pending proposals older than 24 hours"
                className="rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-xs font-semibold text-amber-900 hover:bg-amber-100 disabled:opacity-50"
              >
                {busyActionId === "__batch_stale__"
                  ? "Rejecting…"
                  : `🧹 Reject Stale (${staleProposedActions.length})`}
              </button>
            )}

            {canPropose && (
              <button
                type="button"
                onClick={() => setDrawerOpen((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white shadow-2xs transition hover:bg-brand/90"
              >
                <span>{drawerOpen ? "✕ Close Drawer" : "+ Stage Containment / Response Action"}</span>
              </button>
            )}
          </div>
        </div>

        {banner && (
          <div
            className={`flex items-center justify-between gap-2 rounded-xl border px-4 py-2.5 text-xs ${
              banner.ok
                ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                : "border-rose-200 bg-rose-50 text-rose-800"
            }`}
          >
            <span>{banner.text}</span>
            <button type="button" onClick={() => setBanner(null)} className="opacity-60 hover:opacity-100">
              ✕
            </button>
          </div>
        )}

        {/* Stage Containment / Response Action Drawer */}
        {drawerOpen && canPropose && (
          <StageContainmentDrawer
            initialWorkspaceId={initialStageProps.workspaceId}
            initialCaseId={initialStageProps.caseId}
            initialIncidentArmId={initialStageProps.incidentArmId}
            initialActionType={initialStageProps.actionType}
            initialTarget={initialStageProps.target}
            onClose={closeStageDrawer}
            onStaged={(created) => {
              closeStageDrawer();
              refreshActions();
              const targetTab = classifyTab(created.status);
              setTab(targetTab);
              setBanner({
                text: `Staged ${created.action_type} for ${created.target_id} (${created.status}).`,
                ok: targetTab !== "rejected",
              });
            }}
          />
        )}

        {/* Action Cards Queue */}
        {actionsQ.isLoading ? (
          <div className="space-y-3">
            {[0, 1].map((idx) => (
              <div key={idx} className="h-36 animate-pulse rounded-2xl border bg-white" />
            ))}
          </div>
        ) : actionsQ.isError ? (
          <div className="rounded-xl border border-red-200 bg-red-50 p-4 text-xs text-red-700">
            <div className="font-semibold">Unable to load SOAR response actions</div>
            <div className="mt-0.5">{formatError(actionsQ.error)}</div>
            <button
              type="button"
              onClick={() => void actionsQ.refetch()}
              className="mt-2 rounded-lg border border-red-300 bg-white px-3 py-1 font-medium text-red-700 hover:bg-red-100"
            >
              Retry
            </button>
          </div>
        ) : filteredActions.length === 0 ? (
          <div className="rounded-2xl border bg-white p-8 text-center shadow-2xs">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-50 text-2xl">
              🔒
            </div>
            <h2 className="mt-3 text-base font-semibold text-gray-900">
              No {STATUS_TABS.find((t) => t.id === tab)?.label.toLowerCase()} SOAR actions
            </h2>
            <p className="mx-auto mt-1 max-w-xl text-xs leading-relaxed text-gray-500">
              Sentinel Agentic Workbench operates read-only during investigation. Stage a containment or Sentinel writeback action above—or from the Incidents Cockpit, War Room, or Case Files—to run blast-radius safety checks before execution.
            </p>
            <div className="mt-4 flex flex-wrap justify-center gap-2">
              {canPropose && !drawerOpen && (
                <button
                  type="button"
                  onClick={() => setDrawerOpen(true)}
                  className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand/90"
                >
                  + Stage Containment / Response Action
                </button>
              )}
              <Link
                to="/incidents"
                className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                🚨 View Incidents Cockpit
              </Link>
              <Link
                to="/cases"
                className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                🗂️ Forensic Case Files
              </Link>
            </div>
          </div>
        ) : (
          <div className="space-y-3.5">
            {filteredActions.map((action) => (
              <BlastRadiusActionCard
                key={action.id}
                action={action}
                approvalPolicy={approvalPolicy}
                canApprove={canApprove}
                canRollback={canRollback}
                onApprove={(id, rsn) => void handleApprove(id, rsn)}
                onReject={(id, rsn) => void handleReject(id, rsn)}
                onRollback={(id, rsn) => void handleRollback(id, rsn)}
                busyActionId={busyActionId}
              />
            ))}
          </div>
        )}

        {/* Safety Guardrails Reference Footer */}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {GUARDRAILS.map((g) => (
            <div key={g.title} className="rounded-xl border bg-white p-4 shadow-2xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-gray-800">
                <span>{g.icon}</span>
                <span>{g.title}</span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-gray-500">{g.detail}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default ResponseApprovalsPanel;
