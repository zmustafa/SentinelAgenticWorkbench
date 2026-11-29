import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type CaseFile,
  type IncidentQueryLanguage,
  type IncidentQueryOutcome,
} from "../../api";
import { formatError } from "../../utils/format";

export type IncidentHubModalState =
  | {
      mode: "attach_chat";
      chatId: string;
      chatTitle: string;
      currentCaseId?: string | null;
      workspaceId?: string | null;
    }
  | {
      mode: "save_query";
      queryText: string;
      language?: string;
      suggestedTitle?: string;
      workspaceId?: string | null;
      chatId?: string | null;
      messageId?: string | null;
      defaultCaseId?: string | null;
      rowCount?: number | null;
      bytesScanned?: number | null;
      durationMs?: number | null;
      sampleRows?: Record<string, unknown>[];
    }
  | {
      mode: "pin_finding";
      content: string;
      chatId: string;
      messageId: string;
      defaultCaseId?: string | null;
    };

const LANGUAGES: { id: IncidentQueryLanguage; label: string }[] = [
  { id: "kql", label: "KQL (Sentinel / Log Analytics)" },
  { id: "cloudwatch", label: "AWS CloudWatch / Athena" },
  { id: "sql", label: "SQL" },
  { id: "splunk", label: "Splunk SPL" },
  { id: "sigma", label: "Sigma Rule" },
  { id: "powershell", label: "PowerShell" },
  { id: "bash", label: "Bash / CLI" },
  { id: "python", label: "Python" },
  { id: "osquery", label: "osquery" },
  { id: "yara", label: "YARA" },
  { id: "other", label: "Other" },
];

const OUTCOMES: { id: IncidentQueryOutcome; label: string }[] = [
  { id: "hit", label: "🎯 Hit — Confirmed Activity / IOC" },
  { id: "negative_proof", label: "🛡️ Negative Proof — Ruled Out" },
  { id: "context", label: "🧭 Context / Baseline Telemetry" },
  { id: "unverified", label: "⏳ Unverified / Draft Query" },
];

function normalizeLanguage(raw?: string): IncidentQueryLanguage {
  const v = (raw || "kql").toLowerCase().trim();
  if (v === "kusto" || v === "kql") return "kql";
  if (v === "sh" || v === "shell" || v === "zsh" || v === "bash") return "bash";
  if (v === "ps1" || v === "pwsh" || v === "powershell") return "powershell";
  if (v === "py" || v === "python") return "python";
  if (LANGUAGES.some((l) => l.id === v)) return v as IncidentQueryLanguage;
  return "kql";
}

export default function SaveQueryToIncidentModal({
  state,
  onClose,
  onCaseLinked,
}: {
  state: IncidentHubModalState;
  onClose: () => void;
  onCaseLinked?: (caseItem: CaseFile | null) => void;
}) {
  const qc = useQueryClient();
  const casesQ = useQuery({
    queryKey: ["cases", "all-picker"],
    queryFn: () => api.cases({ openOnly: false }),
    staleTime: 15_000,
  });
  const cases = useMemo(() => casesQ.data?.cases ?? [], [casesQ.data]);

  const initialCaseId =
    state.mode === "attach_chat"
      ? state.currentCaseId || ""
      : state.defaultCaseId || "";

  const [selectedCaseId, setSelectedCaseId] = useState<string>(initialCaseId);
  const [createNew, setCreateNew] = useState<boolean>(false);
  const [newCaseTitle, setNewCaseTitle] = useState<string>(
    state.mode === "attach_chat" && state.chatTitle && state.chatTitle !== "New Chat"
      ? state.chatTitle
      : "",
  );
  const [newCaseSeverity, setNewCaseSeverity] = useState<string>("warning");
  const [caseSearch, setCaseSearch] = useState<string>("");

  // Save-query fields
  const [qTitle, setQTitle] = useState<string>(
    state.mode === "save_query" ? state.suggestedTitle || "" : "",
  );
  const [qLanguage, setQLanguage] = useState<IncidentQueryLanguage>(
    state.mode === "save_query" ? normalizeLanguage(state.language) : "kql",
  );
  const [qOutcome, setQOutcome] = useState<IncidentQueryOutcome>(
    state.mode === "save_query" && typeof state.rowCount === "number"
      ? state.rowCount > 0
        ? "hit"
        : "negative_proof"
      : "hit",
  );
  const [qPinned, setQPinned] = useState<boolean>(true);
  const [qDesc, setQDesc] = useState<string>("");
  const [qTags, setQTags] = useState<string>("");
  const [qText, setQText] = useState<string>(
    state.mode === "save_query" ? state.queryText : "",
  );

  // Pin-finding fields
  const [findingNote, setFindingNote] = useState<string>(
    state.mode === "pin_finding" ? state.content.slice(0, 2400) : "",
  );
  const [alsoSetSummary, setAlsoSetSummary] = useState<boolean>(false);

  const [busy, setBusy] = useState<boolean>(false);
  const [err, setErr] = useState<string>("");
  const [doneCase, setDoneCase] = useState<{ id: string; title: string; detail: string } | null>(
    null,
  );

  useEffect(() => {
    if (!selectedCaseId && cases.length > 0 && !createNew) {
      setSelectedCaseId(initialCaseId || cases[0].id);
    } else if (cases.length === 0 && !casesQ.isLoading) {
      setCreateNew(true);
    }
  }, [cases, casesQ.isLoading, initialCaseId, selectedCaseId, createNew]);

  const filteredCases = useMemo(() => {
    const q = caseSearch.trim().toLowerCase();
    if (!q) return cases;
    return cases.filter(
      (c) =>
        c.title.toLowerCase().includes(q) ||
        String(c.sentinel_incident_number ?? "").includes(q) ||
        (c.workspace_id || "").toLowerCase().includes(q),
    );
  }, [cases, caseSearch]);

  async function resolveTargetCase(): Promise<CaseFile> {
    if (createNew) {
      if (state.mode === "attach_chat") {
        const res = await api.createCaseFromChat(state.chatId, {
          title: newCaseTitle.trim() || undefined,
          severity: newCaseSeverity,
          auto_harvest_queries: true,
        });
        return res.case;
      }
      const fallbackTitle =
        newCaseTitle.trim() ||
        (state.mode === "save_query" && qTitle.trim()
          ? `Incident — ${qTitle.trim()}`
          : "Incident Investigation");
      return await api.createCase({
        title: fallbackTitle,
        severity: newCaseSeverity,
        workspace_id: state.mode === "save_query" ? state.workspaceId || undefined : undefined,
        investigation_chat_id: state.chatId || undefined,
      });
    }
    const found = cases.find((c) => c.id === selectedCaseId);
    if (!found) {
      throw new Error("Select an Incident Workspace or choose Create New Incident.");
    }
    return found;
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      const target = await resolveTargetCase();
      if (state.mode === "attach_chat") {
        if (!createNew) {
          const res = await api.linkChatToCase(target.id, state.chatId, true);
          setDoneCase({
            id: target.id,
            title: target.title,
            detail:
              res.harvested_queries > 0
                ? `Linked chat and auto-harvested ${res.harvested_queries} executed query(ies) into the Incident Playbook.`
                : "Linked hunt chat to Incident Workspace.",
          });
        } else {
          setDoneCase({
            id: target.id,
            title: target.title,
            detail: "Created new Incident Workspace from this chat and harvested its KQL queries.",
          });
        }
        onCaseLinked?.(target);
      } else if (state.mode === "save_query") {
        const tags = qTags
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean);
        await api.createCaseQuery(target.id, {
          title: qTitle.trim() || undefined,
          description: qDesc.trim() || undefined,
          language: qLanguage,
          query_text: qText,
          outcome: qOutcome,
          pinned: qPinned,
          tags,
          workspace_id: state.workspaceId || undefined,
          origin_chat_id: state.chatId || undefined,
          origin_message_id: state.messageId || undefined,
          last_row_count: state.rowCount ?? undefined,
          last_bytes_scanned: state.bytesScanned ?? undefined,
          last_duration_ms: state.durationMs ?? undefined,
          sample_rows: state.sampleRows,
        });
        setDoneCase({
          id: target.id,
          title: target.title,
          detail: `Saved ${qLanguage.toUpperCase()} query to Incident Playbook.`,
        });
      } else if (state.mode === "pin_finding") {
        await api.addCaseNote(target.id, findingNote.trim(), "investigation");
        if (alsoSetSummary && findingNote.trim()) {
          await api.updateCase(target.id, { summary: findingNote.trim().slice(0, 2000) });
        }
        setDoneCase({
          id: target.id,
          title: target.title,
          detail: "Pinned analyst finding to the Incident Timeline.",
        });
      }

      await Promise.all([
        qc.invalidateQueries({ queryKey: ["chats"] }),
        qc.invalidateQueries({ queryKey: ["cases"] }),
        qc.invalidateQueries({ queryKey: ["case-hub", target.id] }),
        qc.invalidateQueries({ queryKey: ["case", target.id] }),
      ]);
    } catch (ex) {
      setErr(formatError(ex));
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlink() {
    if (state.mode !== "attach_chat" || !state.currentCaseId) return;
    setBusy(true);
    setErr("");
    try {
      await api.setChatCase(state.chatId, "");
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["chats"] }),
        qc.invalidateQueries({ queryKey: ["cases"] }),
      ]);
      onCaseLinked?.(null);
      onClose();
    } catch (ex) {
      setErr(formatError(ex));
    } finally {
      setBusy(false);
    }
  }

  const headerTitle =
    state.mode === "attach_chat"
      ? "Attach Hunt Chat to Incident Workspace"
      : state.mode === "save_query"
        ? "Save Query to Incident Playbook"
        : "Pin Finding to Incident Timeline";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-gray-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-gray-200 bg-slate-50 px-5 py-3.5">
          <div>
            <h2 className="text-sm font-bold text-gray-900">{headerTitle}</h2>
            <p className="text-[11px] text-gray-500">
              Centralize chats, KQL/multi-cloud queries, and findings so no query gets lost across Slack or DMs.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-gray-400 hover:bg-gray-200/70 hover:text-gray-700"
            aria-label="Close modal"
          >
            ✕
          </button>
        </div>

        {doneCase ? (
          <div className="space-y-4 p-6">
            <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-xs text-emerald-900">
              <div className="font-bold">✓ {doneCase.detail}</div>
              <div className="mt-1 text-emerald-800">
                Incident Workspace: <strong>{doneCase.title}</strong>
              </div>
            </div>
            <div className="flex items-center justify-end gap-2">
              <Link
                to={`/cases/${doneCase.id}`}
                onClick={onClose}
                className="rounded-lg bg-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand/90"
              >
                Open Incident Workspace →
              </Link>
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-gray-300 bg-white px-3.5 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                Done
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="flex min-h-0 flex-1 flex-col overflow-y-auto p-5 space-y-4">
            {/* Target Incident Picker vs Create New */}
            <div className="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-gray-800">Target Incident Workspace</span>
                <div className="inline-flex rounded-lg border border-gray-200 bg-white p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setCreateNew(false)}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      !createNew ? "bg-slate-900 text-white" : "text-gray-600 hover:text-gray-900"
                    }`}
                  >
                    Existing Incident ({cases.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setCreateNew(true)}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      createNew ? "bg-brand text-white" : "text-gray-600 hover:text-gray-900"
                    }`}
                  >
                    + New Incident
                  </button>
                </div>
              </div>

              {createNew ? (
                <div className="grid gap-2.5 sm:grid-cols-4">
                  <div className="sm:col-span-3">
                    <label className="mb-1 block text-[11px] font-medium text-gray-600">
                      New Incident Title
                    </label>
                    <input
                      type="text"
                      value={newCaseTitle}
                      onChange={(e) => setNewCaseTitle(e.target.value)}
                      placeholder="e.g. Suspected AWS IAM AssumeRole & VPC Exfiltration"
                      className="w-full rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-gray-600">
                      Severity
                    </label>
                    <select
                      value={newCaseSeverity}
                      onChange={(e) => setNewCaseSeverity(e.target.value)}
                      className="w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                    >
                      <option value="critical">Critical</option>
                      <option value="error">High</option>
                      <option value="warning">Medium</option>
                      <option value="info">Low / Info</option>
                    </select>
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  {cases.length > 5 && (
                    <input
                      type="text"
                      value={caseSearch}
                      onChange={(e) => setCaseSearch(e.target.value)}
                      placeholder="Filter incidents by title, Sentinel # or workspace…"
                      className="w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                    />
                  )}
                  <select
                    value={selectedCaseId}
                    onChange={(e) => setSelectedCaseId(e.target.value)}
                    className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-xs font-medium text-gray-800 focus:border-brand focus:outline-hidden"
                  >
                    <option value="">— Select an Incident Workspace —</option>
                    {filteredCases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.sentinel_incident_number ? `#${c.sentinel_incident_number} · ` : ""}
                        {c.title} [{c.status.toUpperCase()} · {c.severity}]
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>

            {state.mode === "save_query" && (
              <div className="space-y-3">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-[11px] font-semibold text-gray-700">
                      Query Title (auto-generated if blank)
                    </label>
                    <input
                      type="text"
                      value={qTitle}
                      onChange={(e) => setQTitle(e.target.value)}
                      placeholder="e.g. Outbound VPC Flows > 100 MB from prod-api"
                      className="w-full rounded-lg border border-gray-300 px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label className="mb-1 block text-[11px] font-semibold text-gray-700">
                        Language
                      </label>
                      <select
                        value={qLanguage}
                        onChange={(e) => setQLanguage(e.target.value as IncidentQueryLanguage)}
                        className="w-full rounded-lg border border-gray-300 px-2.5 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                      >
                        {LANGUAGES.map((l) => (
                          <option key={l.id} value={l.id}>
                            {l.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] font-semibold text-gray-700">
                        Outcome
                      </label>
                      <select
                        value={qOutcome}
                        onChange={(e) => setQOutcome(e.target.value as IncidentQueryOutcome)}
                        className="w-full rounded-lg border border-gray-300 px-2.5 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                      >
                        {OUTCOMES.map((o) => (
                          <option key={o.id} value={o.id}>
                            {o.label}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-gray-700">
                    Analyst Notes / What This Query Proved
                  </label>
                  <input
                    type="text"
                    value={qDesc}
                    onChange={(e) => setQDesc(e.target.value)}
                    placeholder="e.g. Confirmed 42 AssumeRole calls from 198.51.100.77 within 14 minutes"
                    className="w-full rounded-lg border border-gray-300 px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                  />
                </div>

                <div className="grid gap-3 sm:grid-cols-3">
                  <div className="sm:col-span-2">
                    <label className="mb-1 block text-[11px] font-semibold text-gray-700">
                      Tags (comma-separated)
                    </label>
                    <input
                      type="text"
                      value={qTags}
                      onChange={(e) => setQTags(e.target.value)}
                      placeholder="exfil, aws, lateral-movement"
                      className="w-full rounded-lg border border-gray-300 px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                    />
                  </div>
                  <label className="flex cursor-pointer items-center gap-2 pt-5 text-xs font-medium text-gray-700">
                    <input
                      type="checkbox"
                      checked={qPinned}
                      onChange={(e) => setQPinned(e.target.checked)}
                      className="rounded border-gray-300 text-brand focus:ring-brand"
                    />
                    <span>📌 Pin to Playbook top</span>
                  </label>
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-gray-700">
                    Query Text
                  </label>
                  <textarea
                    value={qText}
                    onChange={(e) => setQText(e.target.value)}
                    rows={6}
                    spellCheck={false}
                    className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-400 focus:outline-hidden"
                  />
                </div>
              </div>
            )}

            {state.mode === "pin_finding" && (
              <div className="space-y-2.5">
                <label className="block text-[11px] font-semibold text-gray-700">
                  Finding / Conclusion to Record on Incident Timeline
                </label>
                <textarea
                  value={findingNote}
                  onChange={(e) => setFindingNote(e.target.value)}
                  rows={6}
                  className="w-full rounded-xl border border-gray-300 px-3 py-2 text-xs leading-relaxed text-gray-800 focus:border-brand focus:outline-hidden"
                />
                <label className="flex cursor-pointer items-center gap-2 text-xs text-gray-700">
                  <input
                    type="checkbox"
                    checked={alsoSetSummary}
                    onChange={(e) => setAlsoSetSummary(e.target.checked)}
                    className="rounded border-gray-300 text-brand focus:ring-brand"
                  />
                  <span>Also update the Incident Workspace Executive Summary with this text</span>
                </label>
              </div>
            )}

            {state.mode === "attach_chat" && !createNew && (
              <p className="rounded-xl border border-sky-200 bg-sky-50/70 px-3.5 py-2.5 text-xs text-sky-900">
                Linking this Hunt Chat makes its transcript visible to SOC teammates on the Incident, injects shared Incident IOCs &amp; saved queries into future AI turns, and automatically harvests any KQL queries executed in this chat into the Incident Playbook.
              </p>
            )}

            {err && (
              <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
                {err}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-3">
              <div>
                {state.mode === "attach_chat" && state.currentCaseId && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleUnlink()}
                    className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                  >
                    Detach from Incident
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="rounded-lg border border-gray-300 bg-white px-3.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy || (!createNew && !selectedCaseId)}
                  className="rounded-lg bg-brand px-4 py-1.5 text-xs font-semibold text-white shadow-2xs hover:bg-brand/90 disabled:opacity-50"
                >
                  {busy
                    ? "Saving…"
                    : createNew
                      ? "Create Incident & Save"
                      : state.mode === "attach_chat"
                        ? "Attach Chat & Harvest Queries"
                        : state.mode === "save_query"
                          ? "💾 Save to Playbook"
                          : "📌 Pin to Incident"}
                </button>
              </div>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
