import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type MitreCell,
  type MitreCellStatus,
  type MitreCoverageResult,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { PageIntro } from "./PageIntro";
import { usePersistedState, useWorkspaceDeepLink } from "../utils/persistedState";
import { formatError, formatTimestamp } from "../utils/format";

const CANONICAL_MITRE_TACTICS = [
  "Reconnaissance",
  "Resource Development",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
] as const;

const TACTIC_CODES: Record<string, string> = {
  reconnaissance: "TA0043",
  "resource development": "TA0042",
  "initial access": "TA0001",
  execution: "TA0002",
  persistence: "TA0003",
  "privilege escalation": "TA0004",
  "defense evasion": "TA0005",
  "credential access": "TA0006",
  discovery: "TA0007",
  "lateral movement": "TA0008",
  collection: "TA0009",
  "command and control": "TA0011",
  exfiltration: "TA0010",
  impact: "TA0040",
};

function extractTacticLabel(raw: unknown): string {
  if (typeof raw === "string") return raw;
  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    const cand = obj.tactic ?? obj.label ?? obj.name;
    if (typeof cand === "string") return cand;
  }
  return "";
}

function normalizeTacticKey(raw: unknown): string {
  return extractTacticLabel(raw)
    .toLowerCase()
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

type StatusFilter = "all" | MitreCellStatus;

const STATUS_META: Record<
  MitreCellStatus,
  {
    label: string;
    shortLabel: string;
    cardCls: string;
    badgeCls: string;
    dotCls: string;
    bannerCls: string;
    explanation: string;
  }
> = {
  covered: {
    label: "Covered & Healthy",
    shortLabel: "Covered",
    cardCls: "border-l-4 border-l-emerald-500 border-gray-200 bg-emerald-50/35 hover:border-emerald-400",
    badgeCls: "border-emerald-200 bg-emerald-100 text-emerald-800",
    dotCls: "bg-emerald-500",
    bannerCls: "border-emerald-200 bg-emerald-50 text-emerald-900",
    explanation:
      "At least one Microsoft Sentinel Analytics Rule is enabled AND every referenced Log Analytics table is actively ingesting rows.",
  },
  broken_rule: {
    label: "Broken / Blind Rules",
    shortLabel: "Blind Rule",
    cardCls: "border-l-4 border-l-rose-500 border-rose-200 bg-rose-50/55 hover:border-rose-400",
    badgeCls: "border-rose-200 bg-rose-100 text-rose-800",
    dotCls: "bg-rose-500",
    bannerCls: "border-rose-200 bg-rose-50 text-rose-900",
    explanation:
      "False sense of security: an enabled Sentinel Analytics Rule maps to this technique, but one or more referenced KQL tables are empty or missing!",
  },
  untapped_telemetry: {
    label: "Untapped Telemetry",
    shortLabel: "Untapped",
    cardCls: "border-l-4 border-l-amber-500 border-amber-200 bg-amber-50/45 hover:border-amber-400",
    badgeCls: "border-amber-200 bg-amber-100 text-amber-900",
    dotCls: "bg-amber-500",
    bannerCls: "border-amber-200 bg-amber-50 text-amber-900",
    explanation:
      "High-value telemetry tables are already ingested and paid for in this workspace, yet zero enabled Analytics Rules cover this technique.",
  },
  telemetry_gap: {
    label: "Telemetry Gaps",
    shortLabel: "Gap",
    cardCls: "border-l-4 border-l-slate-300 border-gray-200 bg-slate-50/75 hover:border-slate-300",
    badgeCls: "border-slate-200 bg-slate-100 text-slate-600",
    dotCls: "bg-slate-400",
    bannerCls: "border-slate-200 bg-slate-100 text-slate-800",
    explanation:
      "Neither populated Log Analytics telemetry tables nor enabled Sentinel Analytics Rules currently cover this technique.",
  },
};

function mergeCellRules(cell: MitreCell): MitreCell["active_rules"] {
  const seen = new Set<string>();
  const out: MitreCell["active_rules"] = [];
  for (const r of [...(cell.active_rules ?? []), ...(cell.broken_rules ?? [])]) {
    const key = r.id || r.name || r.display_name || "";
    if (key && seen.has(key)) continue;
    if (key) seen.add(key);
    out.push(r);
  }
  return out;
}

export function MitreCoveragePanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();
  const canAuthorRules = isAdmin || has("rules.author") || has("coverage.read");
  const canChat = isAdmin || has("chat.use");

  const [workspaceId, setWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  useWorkspaceDeepLink(setWorkspaceId);

  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedCellKey, setSelectedCellKey] = useState<string | null>(null);
  const [chosenTable, setChosenTable] = useState<string>("");

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });

  const workspaces = workspacesQ.data?.workspaces ?? [];
  const effectiveWorkspaceId = useMemo(() => {
    if (workspaceId && workspaces.some((w) => w.id === workspaceId)) return workspaceId;
    const def = workspaces.find((w) => w.is_default) ?? workspaces[0];
    return def?.id ?? (workspacesQ.isSuccess ? "" : workspaceId);
  }, [workspaceId, workspaces, workspacesQ.isSuccess]);

  const wsParam = effectiveWorkspaceId || undefined;

  const latestQ = useQuery({
    queryKey: ["coverageLatest", wsParam ?? "default"],
    queryFn: () => api.coverageLatest(wsParam),
    staleTime: 30_000,
    retry: false,
  });

  const scanMut = useMutation({
    mutationFn: () => api.coverageScan(wsParam ? { workspace_id: wsParam } : {}),
    onSuccess: (data) => {
      qc.setQueryData(["coverageLatest", wsParam ?? "default"], data);
      void qc.invalidateQueries({ queryKey: ["coverageLatest"] });
    },
  });

  const run: MitreCoverageResult | null = scanMut.data?.run ?? latestQ.data?.run ?? null;

  const orderedTactics = useMemo(() => {
    const seen = new Map<string, string>();
    for (const t of CANONICAL_MITRE_TACTICS) {
      seen.set(normalizeTacticKey(t), t);
    }
    for (const t of run?.tactics ?? []) {
      const lbl = extractTacticLabel(t);
      const k = normalizeTacticKey(lbl);
      if (k && lbl && !seen.has(k)) seen.set(k, lbl);
    }
    for (const c of run?.matrix ?? []) {
      const k = normalizeTacticKey(c.tactic || "Uncategorized");
      if (k && !seen.has(k)) seen.set(k, c.tactic || "Uncategorized");
    }
    return Array.from(seen.entries()).map(([normKey, label]) => ({ normKey, label }));
  }, [run]);

  const filteredCellsByTactic = useMemo(() => {
    const map = new Map<string, MitreCell[]>();
    for (const t of orderedTactics) {
      map.set(t.normKey, []);
    }
    const q = searchTerm.trim().toLowerCase();
    for (const cell of run?.matrix ?? []) {
      if (statusFilter !== "all" && cell.status !== statusFilter) continue;
      if (q) {
        const hay = [
          cell.technique_id,
          cell.technique_name,
          cell.tactic,
          ...(cell.available_tables ?? []),
          ...(cell.active_rules ?? []).flatMap((r) => [
            r.name,
            ...(r.referenced_tables ?? []),
            ...(r.missing_tables ?? []),
          ]),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) continue;
      }
      const key = normalizeTacticKey(cell.tactic || "Reconnaissance");
      const bucket = map.get(key);
      if (bucket) {
        bucket.push(cell);
      } else {
        map.set(key, [cell]);
      }
    }
    return map;
  }, [orderedTactics, run, searchTerm, statusFilter]);

  const selectedCell = useMemo(() => {
    if (!selectedCellKey || !run?.matrix) return null;
    return (
      run.matrix.find(
        (c) => `${c.tactic}::${c.technique_id}` === selectedCellKey || c.technique_id === selectedCellKey,
      ) ?? null
    );
  }, [run, selectedCellKey]);

  useEffect(() => {
    if (!selectedCell) {
      setChosenTable("");
      return;
    }
    const firstAvailable =
      selectedCell.available_tables?.[0] ??
      selectedCell.active_rules?.flatMap((r) => r.referenced_tables ?? [])[0] ??
      "";
    setChosenTable(firstAvailable);
  }, [selectedCell]);

  useEffect(() => {
    if (!selectedCellKey) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSelectedCellKey(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedCellKey]);

  function openRuleStudioForCell(cell: MitreCell) {
    const targetTable =
      chosenTable ||
      cell.available_tables?.[0] ||
      cell.active_rules?.flatMap((r) => r.referenced_tables ?? [])[0] ||
      "";
    try {
      sessionStorage.setItem(
        "saw.ruleStudioHandoff",
        JSON.stringify({
          technique_id: cell.technique_id,
          technique_name: cell.technique_name,
          tactic: cell.tactic,
          target_table: targetTable,
          recommended_kql_hint: cell.recommended_kql_hint,
          workspace_id: effectiveWorkspaceId,
        }),
      );
    } catch {
      /* ignore quota */
    }
    const params = new URLSearchParams();
    params.set("technique", cell.technique_id);
    if (targetTable) params.set("table", targetTable);
    navigate(`/rule-studio?${params.toString()}`);
  }

  function huntTechniqueInChat(cell: MitreCell) {
    const tablesText =
      cell.available_tables?.length > 0
        ? ` across ${cell.available_tables.join(", ")}`
        : "";
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          prompt: `Run a guarded KQL threat hunt for MITRE ATT&CK ${cell.technique_id} (${cell.technique_name} · ${cell.tactic})${tablesText}. Surface any suspicious entities or gaps.`,
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  const totalVisibleCells = useMemo(() => {
    let n = 0;
    for (const arr of filteredCellsByTactic.values()) n += arr.length;
    return n;
  }, [filteredCellsByTactic]);

  const scanTimestamp = run?.scanned_at ?? run?.created_at;

  const contentHubQ = useQuery({
    queryKey: ["coverageContentHub", wsParam ?? "default"],
    queryFn: () => api.coverageContentHub(wsParam),
    staleTime: 60_000,
    retry: false,
  });

  return (
    <div className="relative flex h-full overflow-hidden bg-gray-50">
      <div className="min-w-0 flex-1 overflow-y-auto">
        <div className="w-full max-w-none space-y-5 p-6">
          <PageIntro
            icon="🧬"
            title="Telemetry-Grounded MITRE ATT&CK Coverage"
            blurb="Cross-references populated Log Analytics tables against active Microsoft Sentinel Analytics Rules to expose untapped telemetry blind spots and broken rules referencing empty tables."
            storageKey="mitre-coverage"
          />

          {/* Primary Action & Workspace Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white p-4 shadow-xs">
            <div className="flex flex-wrap items-center gap-2.5">
              {workspaces.length > 0 && (
                <select
                  aria-label="Sentinel Workspace"
                  value={effectiveWorkspaceId}
                  onChange={(e) => {
                    setWorkspaceId(e.target.value);
                    setSelectedCellKey(null);
                  }}
                  className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 focus:border-brand focus:outline-hidden"
                >
                  {workspaces.map((ws) => {
                    const wsLabel = ws.display_name || ws.workspace_name;
                    return (
                      <option key={ws.id} value={ws.id}>
                        {wsLabel}
                        {ws.is_demo && !/\(demo\)/i.test(wsLabel) ? " (Demo)" : ""}
                      </option>
                    );
                  })}
                </select>
              )}

              <button
                type="button"
                onClick={() => scanMut.mutate()}
                disabled={scanMut.isPending}
                className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-medium text-white shadow-xs transition hover:bg-brand/90 disabled:opacity-60"
              >
                <span className={scanMut.isPending ? "animate-spin" : ""}>↻</span>
                <span>
                  {scanMut.isPending
                    ? "Running Telemetry-Grounded Scan…"
                    : "Run Telemetry-Grounded Scan"}
                </span>
              </button>

              {run && (
                <span className="text-xs text-gray-500">
                  <strong className="font-semibold text-gray-700">
                    {run.active_rules_count}
                  </strong>{" "}
                  enabled rules ·{" "}
                  <strong className="font-semibold text-gray-700">
                    {run.populated_tables_count}
                  </strong>{" "}
                  populated tables
                  {scanTimestamp ? ` · Scanned ${formatTimestamp(scanTimestamp)}` : ""}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {canAuthorRules && (
                <Link
                  to="/rule-studio"
                  className="rounded-lg border border-brand/30 bg-brand/5 px-3 py-1.5 text-xs font-medium text-brand hover:bg-brand/10"
                >
                  📐 AI KQL Rule Studio →
                </Link>
              )}
              <Link
                to="/finops/zombie-tables"
                className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                🧟 Zombie Tables →
              </Link>
            </div>
          </div>

          {scanMut.isError && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
              Coverage scan failed: {formatError(scanMut.error)}
            </div>
          )}

          {/* 4-Card Summary KPI Strip */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <button
              type="button"
              onClick={() => setStatusFilter((prev) => (prev === "covered" ? "all" : "covered"))}
              className={`rounded-xl border p-4 text-left shadow-xs transition ${
                statusFilter === "covered"
                  ? "border-emerald-500 bg-emerald-50 ring-2 ring-emerald-500/20"
                  : "border-emerald-200/80 bg-white hover:border-emerald-400"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-emerald-800">Covered &amp; Healthy</span>
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />
              </div>
              <div className="mt-2 text-2xl font-bold text-emerald-700">
                {run ? run.covered_count : "—"}
              </div>
              <div className="mt-1 text-[11px] text-gray-500">
                Enabled rule + populated telemetry tables
              </div>
            </button>

            <button
              type="button"
              onClick={() =>
                setStatusFilter((prev) => (prev === "broken_rule" ? "all" : "broken_rule"))
              }
              className={`rounded-xl border p-4 text-left shadow-xs transition ${
                statusFilter === "broken_rule"
                  ? "border-rose-500 bg-rose-50 ring-2 ring-rose-500/20"
                  : "border-rose-200/80 bg-white hover:border-rose-400"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-rose-800">Broken / Blind Rules</span>
                <span className="h-2.5 w-2.5 rounded-full bg-rose-500" />
              </div>
              <div className="mt-2 text-2xl font-bold text-rose-700">
                {run ? run.broken_rules_count : "—"}
              </div>
              <div className="mt-1 text-[11px] text-gray-500">
                Rule enabled, but referenced table has 0 rows
              </div>
            </button>

            <button
              type="button"
              onClick={() =>
                setStatusFilter((prev) =>
                  prev === "untapped_telemetry" ? "all" : "untapped_telemetry",
                )
              }
              className={`rounded-xl border p-4 text-left shadow-xs transition ${
                statusFilter === "untapped_telemetry"
                  ? "border-amber-500 bg-amber-50 ring-2 ring-amber-500/20"
                  : "border-amber-200/80 bg-white hover:border-amber-400"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-amber-900">Untapped Telemetry</span>
                <span className="h-2.5 w-2.5 rounded-full bg-amber-500" />
              </div>
              <div className="mt-2 text-2xl font-bold text-amber-700">
                {run ? run.untapped_count : "—"}
              </div>
              <div className="mt-1 text-[11px] text-gray-500">
                Logs paid &amp; ingested, 0 active detections
              </div>
            </button>

            <button
              type="button"
              onClick={() =>
                setStatusFilter((prev) => (prev === "telemetry_gap" ? "all" : "telemetry_gap"))
              }
              className={`rounded-xl border p-4 text-left shadow-xs transition ${
                statusFilter === "telemetry_gap"
                  ? "border-slate-500 bg-slate-100 ring-2 ring-slate-400/20"
                  : "border-slate-200 bg-white hover:border-slate-400"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">Telemetry Gaps</span>
                <span className="h-2.5 w-2.5 rounded-full bg-slate-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-700">
                {run ? run.telemetry_gap_count : "—"}
              </div>
              <div className="mt-1 text-[11px] text-gray-500">
                Neither workspace logs nor detections present
              </div>
            </button>
          </div>

          {/* Filter Pills & Search */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white px-4 py-3 shadow-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  ["all", "All Techniques", run ? run.matrix.length : null],
                  ["broken_rule", "Broken / Blind", run ? run.broken_rules_count : null],
                  ["untapped_telemetry", "Untapped Telemetry", run ? run.untapped_count : null],
                  ["covered", "Covered & Healthy", run ? run.covered_count : null],
                  ["telemetry_gap", "Telemetry Gaps", run ? run.telemetry_gap_count : null],
                ] as [StatusFilter, string, number | null][]
              ).map(([id, label, count]) => {
                const active = statusFilter === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setStatusFilter(id)}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
                      active
                        ? "border-gray-900 bg-gray-900 text-white"
                        : "border-gray-200 bg-gray-50 text-gray-700 hover:bg-gray-100"
                    }`}
                  >
                    <span>{label}</span>
                    {count !== null && (
                      <span
                        className={`rounded-full px-1.5 py-0.2 text-[10px] ${
                          active ? "bg-white/20 text-white" : "bg-white text-gray-600"
                        }`}
                      >
                        {count}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-2">
              <input
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter T1552.005, AWSCloudTrail, rule…"
                className="w-64 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
              />
              {(statusFilter !== "all" || searchTerm) && (
                <button
                  type="button"
                  onClick={() => {
                    setStatusFilter("all");
                    setSearchTerm("");
                  }}
                  className="text-xs font-medium text-gray-500 hover:text-gray-800"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          {/* Matrix Board or Empty/Loading State */}
          {latestQ.isLoading && !run ? (
            <div className="rounded-xl border bg-white p-12 text-center text-sm text-gray-500 shadow-xs">
              Loading latest MITRE ATT&amp;CK coverage matrix…
            </div>
          ) : !run ? (
            <div className="rounded-2xl border bg-white p-8 text-center shadow-xs">
              <div className="mx-auto max-w-xl space-y-3">
                <div className="text-3xl">🧬</div>
                <h2 className="text-base font-semibold text-gray-900">
                  No Telemetry-Grounded ATT&amp;CK Scan Recorded Yet
                </h2>
                <p className="text-xs leading-relaxed text-gray-600">
                  Run a Telemetry-Grounded Coverage Scan to cross-reference your workspace&apos;s
                  populated Log Analytics tables (<code className="font-mono">AWSCloudTrail</code>,{" "}
                  <code className="font-mono">AWSVPCFlow</code>,{" "}
                  <code className="font-mono">SigninLogs</code>,{" "}
                  <code className="font-mono">DeviceProcessEvents</code>,{" "}
                  <code className="font-mono">CommonSecurityLog</code>) against enabled Sentinel
                  Analytics Rules.
                </p>
                <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => scanMut.mutate()}
                    disabled={scanMut.isPending}
                    className="rounded-lg bg-brand px-4 py-2 text-xs font-medium text-white shadow-xs hover:bg-brand/90 disabled:opacity-60"
                  >
                    {scanMut.isPending
                      ? "Scanning Workspace…"
                      : "↻ Run Telemetry-Grounded Scan"}
                  </button>
                  {workspaces.length === 0 && (
                    <Link
                      to="/admin/demodata"
                      className="rounded-lg border px-4 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
                    >
                      🎬 Load Demo Workspace
                    </Link>
                  )}
                </div>
              </div>
            </div>
          ) : totalVisibleCells === 0 ? (
            <div className="rounded-xl border border-dashed bg-white p-10 text-center text-xs text-gray-500">
              No MITRE ATT&amp;CK techniques match the active filter.
            </div>
          ) : (
            <div className="overflow-x-auto rounded-xl border bg-white p-4 shadow-xs">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-gray-800">
                  Enterprise ATT&amp;CK Tactic Board ({totalVisibleCells} techniques shown — click any technique to inspect &amp; author KQL)
                </h2>
                <span className="text-[11px] text-gray-400">
                  Scroll horizontally across tactics →
                </span>
              </div>

              <div className="flex gap-3 pb-2" style={{ minWidth: "max-content" }}>
                {orderedTactics.map((tactic, idx) => {
                  const cells = filteredCellsByTactic.get(tactic.normKey) ?? [];
                  const tacticCode =
                    TACTIC_CODES[tactic.normKey] ??
                    `TA${(idx + 1).toString().padStart(2, "0")}`;
                  const coveredInCol = cells.filter((c) => c.status === "covered").length;
                  const brokenInCol = cells.filter((c) => c.status === "broken_rule").length;
                  const untappedInCol = cells.filter(
                    (c) => c.status === "untapped_telemetry",
                  ).length;

                  return (
                    <div
                      key={tactic.normKey}
                      className="flex w-60 shrink-0 flex-col rounded-xl border border-gray-200 bg-gray-50/70"
                    >
                      <div className="border-b border-gray-200 bg-white px-3 py-2.5 rounded-t-xl">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-gray-400">
                            {tacticCode}
                          </span>
                          <span className="rounded-full bg-gray-100 px-1.5 py-0.5 text-[10px] font-medium text-gray-600">
                            {cells.length}
                          </span>
                        </div>
                        <div className="mt-0.5 truncate text-xs font-semibold text-gray-900" title={tactic.label}>
                          {tactic.label}
                        </div>
                        {cells.length > 0 && (
                          <div className="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
                            {coveredInCol > 0 && (
                              <div
                                className="bg-emerald-500"
                                style={{ width: `${(coveredInCol / cells.length) * 100}%` }}
                              />
                            )}
                            {brokenInCol > 0 && (
                              <div
                                className="bg-rose-500"
                                style={{ width: `${(brokenInCol / cells.length) * 100}%` }}
                              />
                            )}
                            {untappedInCol > 0 && (
                              <div
                                className="bg-amber-500"
                                style={{ width: `${(untappedInCol / cells.length) * 100}%` }}
                              />
                            )}
                          </div>
                        )}
                      </div>

                      <div className="flex-1 space-y-2 p-2.5">
                        {cells.length === 0 ? (
                          <div className="rounded-lg border border-dashed border-gray-200 px-2.5 py-4 text-center text-[11px] text-gray-400">
                            No matching techniques
                          </div>
                        ) : (
                          cells.map((cell) => {
                            const meta =
                              STATUS_META[cell.status] ?? STATUS_META.telemetry_gap;
                            const cellKey = `${cell.tactic}::${cell.technique_id}`;
                            const isSelected = selectedCellKey === cellKey;
                            const allCellRules = mergeCellRules(cell);
                            const missingCount = allCellRules.reduce(
                              (acc, r) => acc + (r.missing_tables?.length ?? 0),
                              0,
                            );

                            return (
                              <button
                                key={cellKey}
                                type="button"
                                onClick={() => setSelectedCellKey(cellKey)}
                                className={`w-full rounded-lg border p-2.5 text-left shadow-2xs transition ${meta.cardCls} ${
                                  isSelected ? "ring-2 ring-brand" : ""
                                }`}
                              >
                                <div className="flex items-center justify-between gap-1.5">
                                  <span className="font-mono text-[11px] font-bold text-gray-900">
                                    {cell.technique_id}
                                  </span>
                                  <span
                                    className={`rounded-full border px-1.5 py-0.2 text-[10px] font-semibold ${meta.badgeCls}`}
                                  >
                                    {meta.shortLabel}
                                  </span>
                                </div>
                                <div className="mt-1 line-clamp-2 text-xs font-medium text-gray-800">
                                  {cell.technique_name}
                                </div>

                                <div className="mt-2 flex flex-wrap items-center gap-1">
                                  {allCellRules.length > 0 && (
                                    <span className="rounded-sm bg-white/80 px-1.5 py-0.5 text-[10px] font-medium text-gray-700 border border-gray-200">
                                      {allCellRules.length} rule{allCellRules.length === 1 ? "" : "s"}
                                    </span>
                                  )}
                                  {missingCount > 0 && (
                                    <span className="rounded-sm border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800">
                                      {missingCount} empty tbl
                                    </span>
                                  )}
                                  {(cell.available_tables ?? []).slice(0, 2).map((tbl) => (
                                    <span
                                      key={tbl}
                                      className="truncate max-w-[115px] rounded-sm border border-gray-200 bg-white/90 px-1.5 py-0.5 font-mono text-[10px] text-gray-600"
                                    >
                                      {tbl}
                                    </span>
                                  ))}
                                  {(cell.available_tables?.length ?? 0) > 2 && (
                                    <span className="text-[10px] text-gray-500">
                                      +{cell.available_tables.length - 2}
                                    </span>
                                  )}
                                </div>
                              </button>
                            );
                          })
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Content Hub Solution Drift & Ready-to-Enable Zero-Cost Rule Templates */}
          {contentHubQ.data && (
            <div className="space-y-4 rounded-2xl border bg-white p-5 shadow-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-bold text-gray-900">
                    📦 Content Hub Solution Drift &amp; Zero-Cost Ready Rule Templates
                  </h2>
                  <p className="text-xs text-gray-500">
                    Read-only audit of installed Content Hub packages ({contentHubQ.data.installed_solutions_count}) and unconfigured Rule Templates whose required tables are already populated in your workspace.
                  </p>
                </div>
                <div className="flex items-center gap-2 text-xs">
                  <span className="rounded-full bg-amber-100 px-2.5 py-0.5 font-semibold text-amber-900">
                    {contentHubQ.data.updates_available_count} Solution Updates Available
                  </span>
                  <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 font-semibold text-emerald-800">
                    {contentHubQ.data.ready_to_enable_templates_count} Ready Templates
                  </span>
                </div>
              </div>

              {contentHubQ.data.ready_templates.length > 0 && (
                <div className="grid gap-3 md:grid-cols-2">
                  {contentHubQ.data.ready_templates.slice(0, 8).map((tpl) => (
                    <div key={tpl.template_id} className="rounded-xl border border-gray-200 p-3.5">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="text-xs font-bold text-gray-900">{tpl.display_name}</div>
                          <div className="mt-0.5 text-[11px] text-gray-500">
                            {tpl.solution} · {tpl.severity} · Tables: {tpl.required_tables.join(", ")}
                          </div>
                        </div>
                        <Link
                          to={`/rule-studio?table=${encodeURIComponent(tpl.required_tables[0] || "")}&technique=${encodeURIComponent(tpl.techniques[0] || "")}`}
                          className="shrink-0 rounded-lg bg-indigo-50 px-2.5 py-1 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-100"
                        >
                          Open in Studio
                        </Link>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {contentHubQ.data.packages.some((p) => p.update_available) && (
                <div className="flex flex-wrap gap-2 pt-1 text-xs">
                  {contentHubQ.data.packages
                    .filter((p) => p.update_available)
                    .slice(0, 12)
                    .map((p) => (
                      <span
                        key={p.display_name}
                        className="rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] text-amber-900"
                      >
                        <strong>{p.display_name}</strong>: v{p.installed_version} → v{p.latest_version}
                      </span>
                    ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Technique Inspector & Gap Action Drawer */}
      {selectedCell && (
        <aside className="flex w-full max-w-md shrink-0 flex-col border-l bg-white shadow-xl sm:w-[420px]">
          <div className="flex items-start justify-between gap-3 border-b px-5 py-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="rounded-md bg-gray-900 px-2 py-0.5 font-mono text-xs font-bold text-white">
                  {selectedCell.technique_id}
                </span>
                <span className="text-xs font-medium text-gray-500">
                  {selectedCell.tactic}
                </span>
              </div>
              <h3 className="mt-1.5 text-base font-semibold text-gray-900">
                {selectedCell.technique_name}
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setSelectedCellKey(null)}
              title="Close drawer (Esc)"
              className="rounded-lg p-1.5 text-gray-400 hover:bg-gray-100 hover:text-gray-700"
            >
              ✕
            </button>
          </div>

          <div className="flex-1 space-y-5 overflow-y-auto p-5">
            {/* Status Banner */}
            {(() => {
              const meta =
                STATUS_META[selectedCell.status] ?? STATUS_META.telemetry_gap;
              return (
                <div className={`rounded-xl border p-3.5 text-xs ${meta.bannerCls}`}>
                  <div className="flex items-center gap-2 font-semibold">
                    <span className={`h-2 w-2 rounded-full ${meta.dotCls}`} />
                    <span>{meta.label}</span>
                  </div>
                  <p className="mt-1 leading-relaxed opacity-90">{meta.explanation}</p>
                </div>
              );
            })()}

            {/* Active Sentinel Analytics Rules */}
            {(() => {
              const drawerRules = mergeCellRules(selectedCell);
              return (
                <div>
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                      Active Sentinel Analytics Rules ({drawerRules.length})
                    </h4>
                    {selectedCell.status === "broken_rule" && (
                      <Link
                        to="/connector-health"
                        className="text-[11px] font-medium text-rose-700 hover:underline"
                      >
                        📡 Check Silent Sources →
                      </Link>
                    )}
                  </div>

                  {drawerRules.length === 0 ? (
                    <div className="mt-2 rounded-xl border border-dashed border-gray-200 bg-gray-50 p-3.5 text-xs text-gray-500">
                      Zero enabled Sentinel Analytics Rules currently map to{" "}
                      <code className="font-mono font-semibold">{selectedCell.technique_id}</code>.
                    </div>
                  ) : (
                    <div className="mt-2 space-y-2.5">
                      {drawerRules.map((rule) => {
                        const missingSet = new Set(rule.missing_tables ?? []);
                        const hasMissing = missingSet.size > 0;
                        return (
                          <div
                            key={rule.id || rule.name}
                            className={`rounded-xl border p-3 ${
                              hasMissing
                                ? "border-rose-300 bg-rose-50/60"
                                : "border-gray-200 bg-gray-50/60"
                            }`}
                          >
                            <div className="flex items-start justify-between gap-2">
                              <div className="text-xs font-semibold text-gray-900">
                                {rule.display_name || rule.name}
                              </div>
                              {hasMissing ? (
                                <span className="shrink-0 rounded-full border border-rose-300 bg-rose-100 px-2 py-0.5 text-[10px] font-bold text-rose-800">
                                  ⚠ BLIND RULE
                                </span>
                              ) : (
                                <span className="shrink-0 rounded-full border border-emerald-200 bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
                                  ✓ Healthy
                                </span>
                              )}
                            </div>

                            <div className="mt-2 space-y-1.5">
                              <div className="text-[11px] text-gray-500">Referenced Tables:</div>
                              <div className="flex flex-wrap gap-1.5">
                                {(rule.referenced_tables ?? []).map((tbl) => {
                                  const isMissing = missingSet.has(tbl);
                                  return (
                                    <span
                                      key={tbl}
                                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${
                                        isMissing
                                          ? "border-rose-400 bg-rose-100 text-rose-900"
                                          : "border-emerald-200 bg-emerald-50 text-emerald-800"
                                      }`}
                                    >
                                      <span>{isMissing ? "✕" : "✓"}</span>
                                      <span>{tbl}</span>
                                      {isMissing && (
                                        <span className="font-sans text-[10px] font-semibold uppercase">
                                          (Missing / 0 rows)
                                        </span>
                                      )}
                                    </span>
                                  );
                                })}
                                {(rule.missing_tables ?? [])
                                  .filter((m) => !(rule.referenced_tables ?? []).includes(m))
                                  .map((tbl) => (
                                    <span
                                      key={`missing-${tbl}`}
                                      className="inline-flex items-center gap-1 rounded-md border border-rose-400 bg-rose-100 text-rose-900"
                                    >
                                      <span>✕</span>
                                      <span>{tbl}</span>
                                      <span className="font-sans text-[10px] font-semibold uppercase">
                                        (Missing / 0 rows)
                                      </span>
                                    </span>
                                  ))}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })()}

            {/* Populated Workspace Tables Available */}
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Populated Telemetry Tables Available ({selectedCell.available_tables?.length ?? 0})
              </h4>
              {!selectedCell.available_tables || selectedCell.available_tables.length === 0 ? (
                <div className="mt-2 rounded-xl border border-dashed border-gray-200 bg-gray-50 p-3.5 text-xs text-gray-500">
                  No populated tables mapped for this technique yet. Onboard the relevant data
                  connector or select a custom table in Rule Studio.
                </div>
              ) : (
                <div className="mt-2 space-y-1.5">
                  <p className="text-[11px] text-gray-500">
                    Select a target table for 1-click AI KQL Rule Studio handoff:
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedCell.available_tables.map((tbl) => {
                      const active = chosenTable === tbl;
                      return (
                        <button
                          key={tbl}
                          type="button"
                          onClick={() => setChosenTable(tbl)}
                          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs font-medium transition ${
                            active
                              ? "border-brand bg-brand text-white shadow-2xs"
                              : "border-gray-200 bg-white text-gray-700 hover:border-brand/40"
                          }`}
                        >
                          <span>📊</span>
                          <span>{tbl}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            {/* Recommended KQL Hint */}
            {selectedCell.recommended_kql_hint && (
              <div>
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                    Recommended KQL Detection Hint
                  </h4>
                  <CopyButton
                    content={selectedCell.recommended_kql_hint}
                    label="Copy KQL"
                    className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] text-gray-600 hover:bg-gray-50"
                  />
                </div>
                <pre className="mt-1.5 overflow-x-auto rounded-xl border border-gray-800 bg-gray-900 p-3 font-mono text-xs leading-relaxed text-emerald-300">
                  {selectedCell.recommended_kql_hint}
                </pre>
              </div>
            )}
          </div>

          {/* Drawer Action Footer */}
          <div className="space-y-2 border-t bg-gray-50 p-4">
            {canAuthorRules && (
              <button
                type="button"
                onClick={() => openRuleStudioForCell(selectedCell)}
                className="flex w-full items-center justify-center gap-2 rounded-xl bg-brand px-4 py-2.5 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90"
              >
                <span>✨ Author Detection in AI Rule Studio</span>
                <span className="font-mono text-[11px] opacity-85">
                  ({selectedCell.technique_id}
                  {chosenTable ? ` · ${chosenTable}` : ""})
                </span>
              </button>
            )}
            {canChat && (
              <button
                type="button"
                onClick={() => huntTechniqueInChat(selectedCell)}
                className="flex w-full items-center justify-center gap-1.5 rounded-xl border bg-white px-4 py-2 text-xs font-medium text-gray-700 transition hover:bg-gray-100"
              >
                <span>💬 Pivot &amp; Hunt {selectedCell.technique_id} in Chat</span>
              </button>
            )}
          </div>
        </aside>
      )}
    </div>
  );
}

export default MitreCoveragePanel;

