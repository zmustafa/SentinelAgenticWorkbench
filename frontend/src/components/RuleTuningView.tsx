import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type RuleTuningProposalItem, type SoarActionItem } from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { PageIntro } from "./PageIntro";
import { usePersistedState, useWorkspaceDeepLink } from "../utils/persistedState";
import { formatError, formatTimestamp } from "../utils/format";

type DiffViewMode = "unified" | "split";
type DiffLineKind = "same" | "removed" | "added";

type DiffLine = {
  kind: DiffLineKind;
  text: string;
  oldLineNo?: number;
  newLineNo?: number;
};

/**
 * Deterministic LCS line diff so analysts can inspect exact KQL exclusion clauses
 * in either Unified or Side-by-Side mode with zero external diff dependency.
 */
function computeLineDiff(originalText: string, proposedText: string): DiffLine[] {
  const a = (originalText ?? "").replace(/\r\n/g, "\n").split("\n");
  const b = (proposedText ?? "").replace(/\r\n/g, "\n").split("\n");
  const m = a.length;
  const n = b.length;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ kind: "same", text: a[i], oldLineNo: i + 1, newLineNo: j + 1 });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ kind: "removed", text: a[i], oldLineNo: i + 1 });
      i++;
    } else {
      out.push({ kind: "added", text: b[j], newLineNo: j + 1 });
      j++;
    }
  }
  while (i < m) {
    out.push({ kind: "removed", text: a[i], oldLineNo: i + 1 });
    i++;
  }
  while (j < n) {
    out.push({ kind: "added", text: b[j], newLineNo: j + 1 });
    j++;
  }
  return out;
}

export function RuleTuningPanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();
  const canPropose = isAdmin || has("tuning.propose") || has("rules.author");
  const canChat = isAdmin || has("chat.use");

  const [workspaceId, setWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  useWorkspaceDeepLink(setWorkspaceId);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [diffMode, setDiffMode] = useState<DiffViewMode>("split");
  const [sortBy, setSortBy] = useState<"fp_rate" | "fp_count" | "reduction">("fp_rate");
  const [stagedMap, setStagedMap] = useState<Record<string, SoarActionItem>>({});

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

  const proposalsQ = useQuery({
    queryKey: ["ruleTuningProposals", wsParam ?? "default"],
    queryFn: () => api.ruleTuningProposals(wsParam),
    staleTime: 30_000,
    retry: false,
  });

  const analyzeMut = useMutation({
    mutationFn: () => api.ruleTuningAnalyze(wsParam ? { workspace_id: wsParam } : {}),
    onSuccess: (data) => {
      qc.setQueryData(["ruleTuningProposals", wsParam ?? "default"], data);
      void qc.invalidateQueries({ queryKey: ["ruleTuningProposals"] });
      if (data.proposals?.length > 0) {
        setSelectedId(data.proposals[0].id);
      }
    },
  });

  const stageMut = useMutation({
    mutationFn: (proposalId: string) =>
      api.ruleTuningStageProposal(
        proposalId,
        wsParam ? { workspace_id: wsParam } : {},
      ),
    onSuccess: (res, proposalId) => {
      setStagedMap((prev) => ({ ...prev, [proposalId]: res.soar_action }));
      void qc.invalidateQueries({ queryKey: ["ruleTuningProposals"] });
      void qc.invalidateQueries({ queryKey: ["responseActions"] });
    },
  });

  const proposals: RuleTuningProposalItem[] = useMemo(() => {
    const raw = analyzeMut.data?.proposals ?? proposalsQ.data?.proposals ?? [];
    return [...raw].sort((a, b) => {
      if (sortBy === "fp_count") return b.fp_count - a.fp_count;
      if (sortBy === "reduction") return b.backtest_reduction_pct - a.backtest_reduction_pct;
      return b.fp_rate_pct - a.fp_rate_pct;
    });
  }, [analyzeMut.data, proposalsQ.data, sortBy]);

  useEffect(() => {
    if (proposals.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!selectedId || !proposals.some((p) => p.id === selectedId)) {
      setSelectedId(proposals[0].id);
    }
  }, [proposals, selectedId]);

  const selectedProposal = useMemo(() => {
    if (!selectedId) return proposals[0] ?? null;
    return proposals.find((p) => p.id === selectedId) ?? proposals[0] ?? null;
  }, [proposals, selectedId]);

  const diffLines = useMemo(() => {
    if (!selectedProposal) return [];
    return computeLineDiff(selectedProposal.original_kql, selectedProposal.proposed_kql);
  }, [selectedProposal]);

  const summaryMetrics = useMemo(() => {
    if (proposals.length === 0) {
      return { totalFp: 0, totalTp: 0, avgReduction: 0, minTpRetention: 100 };
    }
    const totalFp = proposals.reduce((acc, p) => acc + (p.fp_count || 0), 0);
    const totalTp = proposals.reduce((acc, p) => acc + (p.tp_count || 0), 0);
    const avgReduction =
      proposals.reduce((acc, p) => acc + (p.backtest_reduction_pct || 0), 0) / proposals.length;
    const minTpRetention = proposals.reduce(
      (min, p) => Math.min(min, p.tp_retention_pct ?? 100),
      100,
    );
    return { totalFp, totalTp, avgReduction, minTpRetention };
  }, [proposals]);

  function analyzeNoisyRulesInChat(proposal?: RuleTuningProposalItem | null) {
    const text = proposal
      ? `Review false-positive tuning proposal for Sentinel Analytics Rule "${proposal.rule_name}" (${proposal.fp_rate_pct.toFixed(1)}% FP rate, ${proposal.fp_count} FP vs ${proposal.tp_count} TP). Validate the proposed KQL exclusions against historical TruePositive incidents.`
      : "Identify the highest-false-positive Microsoft Sentinel Analytics Rules over the last 30 days, cluster recurring benign entities, and propose backtested KQL exclusion clauses.";
    try {
      sessionStorage.setItem("saw.chatHandoff", JSON.stringify({ prompt: text }));
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  const activeStagedAction = selectedProposal ? stagedMap[selectedProposal.id] : undefined;
  const effectiveSoarId = activeStagedAction?.id ?? selectedProposal?.soar_action_id ?? null;

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="🎛️"
          title="False-Positive Analytics Rule Tuner"
          blurb="Correlates closed FalsePositive and BenignPositive Sentinel incidents by Analytics Rule, clusters noisy scanners or service principals, verifies 100% TruePositive retention across 30 days of telemetry, and stages safe KQL exclusion patches to the SOAR Gate."
          storageKey="rule-tuning"
        />

        {!canPropose && (
          <div className="rounded-xl border border-sky-200 bg-sky-50 px-4 py-2.5 text-xs text-sky-800">
            Read-only mode — proposing KQL exclusion patches requires{" "}
            <code className="font-mono">tuning.propose</code>; deploying approved rule changes
            requires <code className="font-mono">rules.deploy</code> or SOAR approval.
          </div>
        )}

        {/* Top Control Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white p-4 shadow-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            {workspaces.length > 0 && (
              <select
                aria-label="Sentinel Workspace"
                value={effectiveWorkspaceId}
                onChange={(e) => setWorkspaceId(e.target.value)}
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
              onClick={() => analyzeMut.mutate()}
              disabled={analyzeMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90 disabled:opacity-60"
            >
              <span className={analyzeMut.isPending ? "animate-spin" : ""}>🎛️</span>
              <span>
                {analyzeMut.isPending
                  ? "Clustering Closed FP Incidents & Backtesting…"
                  : "Analyze Closed Incidents & Generate Proposals"}
              </span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {canChat && (
              <button
                type="button"
                onClick={() => analyzeNoisyRulesInChat(selectedProposal)}
                className="rounded-lg border border-brand/30 bg-brand/5 px-3 py-1.5 text-xs font-medium text-brand hover:bg-brand/10"
              >
                💬 Analyze Noisy Rules in Chat
              </button>
            )}
            <Link
              to="/approvals"
              className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              ✅ SOAR Approvals →
            </Link>
          </div>
        </div>

        {(analyzeMut.isError || stageMut.isError) && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
            {formatError(analyzeMut.error ?? stageMut.error)}
          </div>
        )}

        {/* KPI Strip */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Noisy Analytics Rules</div>
            <div className="mt-1.5 text-2xl font-bold text-gray-900">
              {proposals.length > 0 || proposalsQ.isSuccess ? proposals.length : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-400">Flagged ≥ 60% FP/BP closure rate</div>
          </div>

          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Closed False Positives</div>
            <div className="mt-1.5 text-2xl font-bold text-amber-700">
              {proposals.length > 0 ? summaryMetrics.totalFp.toLocaleString() : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-400">
              vs {summaryMetrics.totalTp} confirmed True Positives
            </div>
          </div>

          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Avg Backtest Noise Drop</div>
            <div className="mt-1.5 text-2xl font-bold text-indigo-700">
              {proposals.length > 0 ? `−${summaryMetrics.avgReduction.toFixed(1)}%` : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-400">30-day alert volume reduction</div>
          </div>

          <div className="rounded-xl border border-emerald-200 bg-emerald-50/50 p-4 shadow-xs">
            <div className="text-xs font-semibold text-emerald-800">TruePositive Retention</div>
            <div className="mt-1.5 text-2xl font-bold text-emerald-700">
              {proposals.length > 0 ? `${summaryMetrics.minTpRetention.toFixed(0)}%` : "100%"}
            </div>
            <div className="mt-0.5 text-[11px] text-emerald-700/80">
              Zero historical breaches blinded
            </div>
          </div>
        </div>

        {/* Empty / Loading State */}
        {proposals.length === 0 ? (
          <div className="rounded-2xl border bg-white p-8 text-center shadow-xs">
            <div className="mx-auto max-w-xl space-y-3">
              <div className="text-3xl">🎛️</div>
              <h2 className="text-base font-semibold text-gray-900">
                {proposalsQ.isLoading
                  ? "Loading Rule Tuning Proposals…"
                  : "No Rule Tuning Proposals Generated Yet"}
              </h2>
              <p className="text-xs leading-relaxed text-gray-600">
                Click <strong>Analyze Closed Incidents &amp; Generate Proposals</strong> to rank
                noisy Sentinel Analytics Rules by{" "}
                <code className="font-mono">FalsePositive + BenignPositive</code> closure rate,
                cluster recurring benign entities, and verify KQL exclusion diffs with{" "}
                <strong>100% TruePositive Retention</strong>.
              </p>
              {!proposalsQ.isLoading && (
                <div className="pt-2">
                  <button
                    type="button"
                    onClick={() => analyzeMut.mutate()}
                    disabled={analyzeMut.isPending}
                    className="rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-brand/90 disabled:opacity-60"
                  >
                    {analyzeMut.isPending
                      ? "Analyzing Closed Incidents…"
                      : "🎛️ Analyze Closed Incidents & Generate Proposals"}
                  </button>
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            {/* Left: Noisy Analytics Rule Leaderboard */}
            <div className="space-y-3 xl:col-span-5">
              <div className="flex items-center justify-between rounded-xl border bg-white px-4 py-2.5 shadow-xs">
                <span className="text-xs font-semibold text-gray-800">
                  Noisy Rule Leaderboard ({proposals.length})
                </span>
                <div className="flex items-center gap-1 text-[11px]">
                  <span className="text-gray-400">Sort:</span>
                  {(
                    [
                      ["fp_rate", "FP %"],
                      ["fp_count", "FP Vol"],
                      ["reduction", "Noise Drop"],
                    ] as const
                  ).map(([k, lbl]) => (
                    <button
                      key={k}
                      type="button"
                      onClick={() => setSortBy(k)}
                      className={`rounded-md px-2 py-0.5 font-medium ${
                        sortBy === k
                          ? "bg-gray-900 text-white"
                          : "text-gray-600 hover:bg-gray-100"
                      }`}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-2.5">
                {proposals.map((p) => {
                  const isSelected = selectedProposal?.id === p.id;
                  const stagedId = stagedMap[p.id]?.id ?? p.soar_action_id;
                  const totalClosed = p.total_closed ?? p.analyzed_incidents_count ?? 0;
                  const fpCount = p.fp_count ?? 0;
                  const tpCount = p.tp_count ?? 0;
                  const fpShare =
                    totalClosed > 0
                      ? Math.min(100, Math.round((fpCount / totalClosed) * 100))
                      : 0;
                  const tpShare =
                    totalClosed > 0
                      ? Math.min(100 - fpShare, Math.round((tpCount / totalClosed) * 100))
                      : 0;

                  return (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => setSelectedId(p.id)}
                      className={`w-full rounded-2xl border bg-white p-4 text-left shadow-xs transition ${
                        isSelected
                          ? "border-brand ring-2 ring-brand/20"
                          : "border-gray-200 hover:border-brand/40"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-semibold text-sm text-gray-900">{p.rule_name}</div>
                          <div
                            className="mt-0.5 truncate font-mono text-[10px] text-gray-400"
                            title={p.rule_arm_id}
                          >
                            {p.rule_arm_id}
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-full border px-2.5 py-0.5 text-xs font-bold ${
                            p.fp_rate_pct >= 80
                              ? "border-rose-300 bg-rose-100 text-rose-800"
                              : "border-amber-300 bg-amber-100 text-amber-900"
                          }`}
                        >
                          {(p.fp_rate_pct ?? 0).toFixed(1)}% FP
                        </span>
                      </div>

                      {/* FP vs TP Ratio Bar */}
                      <div className="mt-3 space-y-1">
                        <div className="flex justify-between text-[11px] font-medium">
                          <span className="text-amber-800">
                            {fpCount} False/Benign Positives
                          </span>
                          <span className="text-emerald-800">{tpCount} True Positives</span>
                        </div>
                        <div className="flex h-2 w-full overflow-hidden rounded-full bg-gray-100">
                          <div className="bg-amber-500" style={{ width: `${fpShare}%` }} />
                          <div className="bg-emerald-500" style={{ width: `${tpShare}%` }} />
                        </div>
                        <div className="text-[10px] text-gray-400">
                          {totalClosed} closed incidents analyzed
                        </div>
                      </div>

                      {/* Verification & Reduction Pills */}
                      <div className="mt-3 flex flex-wrap items-center gap-1.5">
                        <span className="rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[10px] font-bold text-emerald-800">
                          ✓{" "}
                          {p.tp_retention_pct >= 100
                            ? "100% TruePositive Retention"
                            : `${p.tp_retention_pct}% TruePositive Retention`}
                        </span>
                        <span className="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-bold text-indigo-800">
                          −{p.backtest_reduction_pct}% Alert Volume
                        </span>
                        {stagedId && (
                          <span className="rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 text-[10px] font-semibold text-sky-800">
                            🛡️ Staged
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Right: Root Cause, Verification Badges & KQL Diff Inspector */}
            {selectedProposal && (
              <div className="space-y-4 rounded-2xl border bg-white p-5 shadow-xs xl:col-span-7">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b pb-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-base font-semibold text-gray-900">
                        {selectedProposal.rule_name}
                      </h2>
                      <span className="rounded-full border border-rose-200 bg-rose-50 px-2.5 py-0.5 text-xs font-bold text-rose-800">
                        {selectedProposal.fp_rate_pct.toFixed(1)}% False-Positive Rate
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-gray-400">
                      {selectedProposal.rule_arm_id}
                      {selectedProposal.created_at
                        ? ` · Generated ${formatTimestamp(selectedProposal.created_at)}`
                        : ""}
                    </div>
                  </div>

                  {/* Verification Badges */}
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-emerald-100 px-3 py-1 text-xs font-bold text-emerald-900">
                      <span>🛡️</span>
                      <span>
                        {selectedProposal.tp_retention_pct >= 100
                          ? "100% TruePositive Retention"
                          : `${selectedProposal.tp_retention_pct}% TruePositive Retention`}
                      </span>
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-3 py-1 text-xs font-bold text-indigo-800">
                      <span>📉</span>
                      <span>−{selectedProposal.backtest_reduction_pct}% Noise Reduction</span>
                    </span>
                  </div>
                </div>

                {/* AI Root-Cause Clustering Explanation */}
                <div className="rounded-xl border border-amber-200 bg-amber-50/60 p-4 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold uppercase tracking-wide text-amber-900">
                      🧠 AI Benign-Entity Clustering &amp; Root-Cause Summary
                    </span>
                    <span className="font-mono text-[11px] text-amber-800">
                      {selectedProposal.fp_count} FP vs {selectedProposal.tp_count} TP (
                      {selectedProposal.total_closed} closed)
                    </span>
                  </div>
                  <p className="mt-1.5 leading-relaxed text-gray-800">
                    {selectedProposal.root_cause_summary}
                  </p>
                </div>

                {/* KQL Exclusion Diff Controls */}
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                        KQL Exclusion Patch Diff
                      </span>
                      <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5">
                        <button
                          type="button"
                          onClick={() => setDiffMode("split")}
                          className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                            diffMode === "split"
                              ? "bg-white text-brand shadow-2xs"
                              : "text-gray-600 hover:text-gray-900"
                          }`}
                        >
                          Side-by-Side
                        </button>
                        <button
                          type="button"
                          onClick={() => setDiffMode("unified")}
                          className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                            diffMode === "unified"
                              ? "bg-white text-brand shadow-2xs"
                              : "text-gray-600 hover:text-gray-900"
                          }`}
                        >
                          Unified Diff
                        </button>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <CopyButton
                        content={selectedProposal.proposed_kql}
                        label="Copy Proposed KQL"
                        className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50"
                      />
                    </div>
                  </div>

                  {diffMode === "split" ? (
                    <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                      <div className="overflow-hidden rounded-xl border border-gray-800 bg-gray-950">
                        <div className="flex items-center justify-between border-b border-gray-800 bg-gray-900 px-3 py-1.5 text-[11px] font-semibold text-rose-300">
                          <span>Original Rule KQL</span>
                          <CopyButton
                            content={selectedProposal.original_kql}
                            label="Copy"
                            className="inline-flex items-center gap-1 text-[10px] text-gray-400 hover:text-white"
                          />
                        </div>
                        <div className="max-h-80 overflow-auto p-3 font-mono text-xs leading-relaxed">
                          {diffLines
                            .filter((l) => l.kind !== "added")
                            .map((line, idx) => (
                              <div
                                key={`orig-${idx}`}
                                className={`flex gap-2 px-1.5 py-0.5 rounded-xs ${
                                  line.kind === "removed"
                                    ? "bg-rose-500/20 text-rose-200"
                                    : "text-gray-300"
                                }`}
                              >
                                <span className="w-5 shrink-0 select-none text-right text-[10px] text-gray-600">
                                  {line.oldLineNo ?? ""}
                                </span>
                                <span className="w-3 shrink-0 select-none text-rose-400">
                                  {line.kind === "removed" ? "−" : " "}
                                </span>
                                <span className="whitespace-pre-wrap break-all">{line.text}</span>
                              </div>
                            ))}
                        </div>
                      </div>

                      <div className="overflow-hidden rounded-xl border border-gray-800 bg-gray-950">
                        <div className="flex items-center justify-between border-b border-gray-800 bg-gray-900 px-3 py-1.5 text-[11px] font-semibold text-emerald-300">
                          <span>Proposed Tuned KQL (+ Exclusions)</span>
                          <CopyButton
                            content={selectedProposal.proposed_kql}
                            label="Copy"
                            className="inline-flex items-center gap-1 text-[10px] text-gray-400 hover:text-white"
                          />
                        </div>
                        <div className="max-h-80 overflow-auto p-3 font-mono text-xs leading-relaxed">
                          {diffLines
                            .filter((l) => l.kind !== "removed")
                            .map((line, idx) => (
                              <div
                                key={`prop-${idx}`}
                                className={`flex gap-2 px-1.5 py-0.5 rounded-xs ${
                                  line.kind === "added"
                                    ? "bg-emerald-500/20 text-emerald-200 font-medium"
                                    : "text-gray-300"
                                }`}
                              >
                                <span className="w-5 shrink-0 select-none text-right text-[10px] text-gray-600">
                                  {line.newLineNo ?? ""}
                                </span>
                                <span className="w-3 shrink-0 select-none text-emerald-400">
                                  {line.kind === "added" ? "+" : " "}
                                </span>
                                <span className="whitespace-pre-wrap break-all">{line.text}</span>
                              </div>
                            ))}
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="max-h-96 overflow-auto rounded-xl border border-gray-800 bg-gray-950 p-3 font-mono text-xs leading-relaxed">
                      {diffLines.map((line, idx) => {
                        const rowCls =
                          line.kind === "added"
                            ? "bg-emerald-500/20 text-emerald-200 font-medium"
                            : line.kind === "removed"
                              ? "bg-rose-500/20 text-rose-200"
                              : "text-gray-300";
                        const prefix =
                          line.kind === "added" ? "+" : line.kind === "removed" ? "−" : " ";
                        return (
                          <div key={idx} className={`flex gap-2 rounded-xs px-2 py-0.5 ${rowCls}`}>
                            <span className="w-6 shrink-0 select-none text-right text-[10px] text-gray-600">
                              {line.oldLineNo ?? ""}
                            </span>
                            <span className="w-6 shrink-0 select-none text-right text-[10px] text-gray-600">
                              {line.newLineNo ?? ""}
                            </span>
                            <span className="w-3 shrink-0 select-none">{prefix}</span>
                            <span className="whitespace-pre-wrap break-all">{line.text}</span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Action Footer: Stage Rule Update (SOAR Gate) */}
                <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-4">
                  <div className="text-xs text-gray-500">
                    Snapshots existing Analytics Rule ARM JSON + ETag prior to patching for 1-click
                    SOAR rollback.
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => stageMut.mutate(selectedProposal.id)}
                      disabled={!canPropose || stageMut.isPending}
                      className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-xs font-semibold text-white shadow-xs transition hover:bg-emerald-700 disabled:opacity-60"
                    >
                      <span>🛡️</span>
                      <span>
                        {stageMut.isPending
                          ? "Staging Rule Update…"
                          : "Stage Rule Update (SOAR Gate)"}
                      </span>
                    </button>
                  </div>
                </div>

                {effectiveSoarId && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-xs text-emerald-900">
                    <div>
                      <span className="font-semibold">
                        ✓ Rule Update Staged in SOAR Gate ({effectiveSoarId})
                      </span>
                      {activeStagedAction?.status && (
                        <span className="ml-2 text-emerald-700">
                          Status: <code className="font-mono">{activeStagedAction.status}</code>
                        </span>
                      )}
                    </div>
                    <Link
                      to="/approvals"
                      className="rounded-lg bg-emerald-700 px-3 py-1.5 font-semibold text-white hover:bg-emerald-800"
                    >
                      Approve in SOAR Inbox →
                    </Link>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export default RuleTuningPanel;

