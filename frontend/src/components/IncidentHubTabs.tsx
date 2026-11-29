import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  downloadBlob,
  type CaseChatTranscript,
  type CaseFile,
  type CaseLinkedChat,
  type IncidentFileCategory,
  type IncidentFileItem,
  type IncidentQueryItem,
  type IncidentQueryLanguage,
  type IncidentQueryOutcome,
} from "../api";
import { CopyButton } from "./CopyButton";
import { Markdown } from "./LazyMarkdown";
import { formatError } from "../utils/format";

function fmtBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function relTime(ts: string | null | undefined): string {
  if (!ts) return "";
  const ms = new Date(ts).getTime();
  if (Number.isNaN(ms)) return "";
  const sec = Math.round((Date.now() - ms) / 1000);
  if (sec < 60) return "just now";
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

const OUTCOME_BADGE: Record<string, { label: string; cls: string }> = {
  hit: { label: "🎯 Hit", cls: "border-rose-200 bg-rose-50 text-rose-800" },
  negative_proof: { label: "🛡️ Negative Proof", cls: "border-emerald-200 bg-emerald-50 text-emerald-800" },
  context: { label: "🧭 Context", cls: "border-sky-200 bg-sky-50 text-sky-800" },
  unverified: { label: "⏳ Unverified", cls: "border-gray-200 bg-gray-100 text-gray-600" },
};

const FILE_CATEGORY_META: Record<string, { icon: string; label: string; cls: string }> = {
  screenshot: { icon: "🖼️", label: "Screenshot", cls: "border-indigo-200 bg-indigo-50 text-indigo-800" },
  ioc_list: { icon: "🧬", label: "IOC Cohort", cls: "border-rose-200 bg-rose-50 text-rose-800" },
  log_export: { icon: "📜", label: "Log Export", cls: "border-sky-200 bg-sky-50 text-sky-800" },
  pcap: { icon: "🦈", label: "PCAP", cls: "border-cyan-200 bg-cyan-50 text-cyan-800" },
  malware_sample: { icon: "☣️", label: "Quarantined Sample", cls: "border-amber-300 bg-amber-100 text-amber-950" },
  report: { icon: "📄", label: "Report", cls: "border-violet-200 bg-violet-50 text-violet-800" },
  artifact: { icon: "📎", label: "Forensic Artifact", cls: "border-gray-200 bg-gray-100 text-gray-700" },
};

// ============================================================================
// TAB 2: MULTI-ANALYST HUNT CHATS
// ============================================================================

export function IncidentHuntChatsTab({
  caseItem,
  chats,
  canWrite,
  canChat,
  onChanged,
}: {
  caseItem: CaseFile;
  chats: CaseLinkedChat[];
  canWrite: boolean;
  canChat: boolean;
  onChanged: () => void;
}) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [attachChatId, setAttachChatId] = useState("");
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ text: string; ok: boolean } | null>(null);
  const [expandedChatId, setExpandedChatId] = useState<string | null>(null);

  const myChatsQ = useQuery({
    queryKey: ["chats"],
    queryFn: api.listChats,
    enabled: canChat && canWrite,
    staleTime: 15_000,
  });

  const linkedIds = useMemo(() => new Set(chats.map((c) => c.id)), [chats]);
  const attachableChats = useMemo(
    () => (myChatsQ.data ?? []).filter((c) => !c.archived && !linkedIds.has(c.id)),
    [myChatsQ.data, linkedIds],
  );

  const transcriptQ = useQuery<CaseChatTranscript>({
    queryKey: ["case-chat-transcript", caseItem.id, expandedChatId],
    queryFn: () => api.getCaseChatMessages(caseItem.id, expandedChatId!),
    enabled: Boolean(expandedChatId),
    staleTime: 10_000,
  });

  async function handleStartNewIncidentChat() {
    setBusy(true);
    setBanner(null);
    try {
      const incTag = caseItem.sentinel_incident_number
        ? `#${caseItem.sentinel_incident_number}`
        : caseItem.id.slice(0, 6);
      const created = await api.createChat(caseItem.connection_id || undefined, {
        title: `Hunt ${incTag} — ${caseItem.title}`.slice(0, 120),
        workspace_id: caseItem.workspace_id || undefined,
        case_id: caseItem.id,
      });
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["chats"] }),
        qc.invalidateQueries({ queryKey: ["case-hub", caseItem.id] }),
      ]);
      nav(`/c/${created.id}`);
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    } finally {
      setBusy(false);
    }
  }

  async function handleAttachExisting() {
    if (!attachChatId) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await api.linkChatToCase(caseItem.id, attachChatId, true);
      setAttachChatId("");
      setBanner({
        text:
          res.harvested_queries > 0
            ? `Attached '${res.chat_title}' and auto-harvested ${res.harvested_queries} executed query(ies) into the Playbook.`
            : `Attached '${res.chat_title}' to Incident Workspace.`,
        ok: true,
      });
      await qc.invalidateQueries({ queryKey: ["chats"] });
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    } finally {
      setBusy(false);
    }
  }

  async function handleHarvestQueries(chatId: string) {
    setBusy(true);
    setBanner(null);
    try {
      const res = await api.linkChatToCase(caseItem.id, chatId, true);
      setBanner({
        text:
          res.harvested_queries > 0
            ? `Harvested ${res.harvested_queries} new KQL query(ies) into the Query Playbook.`
            : "All executed KQL queries from this chat are already in the Playbook.",
        ok: true,
      });
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    } finally {
      setBusy(false);
    }
  }

  async function handleDetach(chatId: string) {
    setBusy(true);
    setBanner(null);
    try {
      await api.unlinkChatFromCase(caseItem.id, chatId);
      if (expandedChatId === chatId) setExpandedChatId(null);
      await qc.invalidateQueries({ queryKey: ["chats"] });
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white p-4 shadow-2xs">
        <div>
          <h2 className="text-sm font-bold text-gray-900">
            Collaborative Analyst Hunt Chats ({chats.length})
          </h2>
          <p className="text-xs text-gray-500">
            Every linked Hunt Chat automatically receives this Incident&apos;s shared IOCs &amp; saved Playbook context, and teammates can read full transcripts here.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {canWrite && attachableChats.length > 0 && (
            <div className="flex items-center gap-1.5">
              <select
                value={attachChatId}
                onChange={(e) => setAttachChatId(e.target.value)}
                className="max-w-[240px] rounded-lg border border-gray-300 bg-gray-50 px-2.5 py-1.5 text-xs text-gray-800"
              >
                <option value="">— Attach existing chat ({attachableChats.length}) —</option>
                {attachableChats.map((ch) => (
                  <option key={ch.id} value={ch.id}>
                    {ch.title}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={!attachChatId || busy}
                onClick={() => void handleAttachExisting()}
                className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-800 hover:bg-indigo-100 disabled:opacity-50"
              >
                Attach &amp; Harvest KQL
              </button>
            </div>
          )}

          {canChat && canWrite && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleStartNewIncidentChat()}
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white shadow-2xs hover:bg-brand/90 disabled:opacity-50"
            >
              💬 + New Incident Hunt Chat
            </button>
          )}
        </div>
      </div>

      {banner && (
        <div
          className={`rounded-xl border px-3.5 py-2 text-xs ${
            banner.ok
              ? "border-emerald-200 bg-emerald-50 text-emerald-900"
              : "border-red-200 bg-red-50 text-red-700"
          }`}
        >
          {banner.text}
        </div>
      )}

      {chats.length === 0 ? (
        <div className="rounded-xl border bg-white p-8 text-center text-sm text-gray-500">
          No Hunt Chats linked yet. Start a new Incident Hunt Chat above, or click{" "}
          <span className="rounded-full border border-dashed px-2 py-0.5 text-xs font-medium">
            🗂️ + Incident
          </span>{" "}
          inside any existing Hunt Chat header.
        </div>
      ) : (
        <div className="space-y-3">
          {chats.map((ch) => {
            const isExpanded = expandedChatId === ch.id;
            return (
              <div key={ch.id} className="overflow-hidden rounded-xl border bg-white shadow-2xs">
                <div className="flex flex-wrap items-start justify-between gap-3 p-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-bold text-gray-900">{ch.title}</span>
                      {ch.is_primary && (
                        <span className="rounded-full border border-violet-200 bg-violet-50 px-2 py-0.5 text-[10px] font-semibold text-violet-800">
                          Lead Thread
                        </span>
                      )}
                      {ch.thinking_level === "deep" && (
                        <span className="rounded-full border border-brand/30 bg-brand/5 px-2 py-0.5 text-[10px] font-semibold text-brand">
                          🕵️ Deep Mode
                        </span>
                      )}
                      <span className="rounded-full bg-gray-100 px-2 py-0.5 font-mono text-[10px] text-gray-600">
                        {ch.message_count} msg · {ch.kql_query_count} KQL
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-gray-500">
                      <span>👤 Analyst: <strong>{ch.analyst || "SOC"}</strong></span>
                      {ch.model && <span>· Model: <code className="font-mono">{ch.model}</code></span>}
                      <span>· Active {relTime(ch.last_activity_at || ch.created_at)}</span>
                    </div>
                    {ch.latest_finding_preview && (
                      <p className="mt-2 line-clamp-2 rounded-lg border border-gray-100 bg-gray-50 px-3 py-2 text-xs text-gray-700">
                        {ch.latest_finding_preview}
                      </p>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setExpandedChatId(isExpanded ? null : ch.id)}
                      className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-100"
                    >
                      {isExpanded ? "Hide Transcript" : "👁️ Shared Transcript"}
                    </button>
                    {canChat && (
                      <Link
                        to={`/c/${ch.id}`}
                        className="rounded-lg bg-slate-900 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                      >
                        💬 Open Chat →
                      </Link>
                    )}
                    {canWrite && (
                      <>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleHarvestQueries(ch.id)}
                          title="Sync any newly executed KQL queries from this chat into the Query Playbook"
                          className="rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1.5 text-xs font-semibold text-indigo-800 hover:bg-indigo-100 disabled:opacity-50"
                        >
                          ⚡ Sync KQL
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleDetach(ch.id)}
                          className="rounded-lg border border-gray-200 bg-white px-2 py-1.5 text-xs text-gray-500 hover:border-red-200 hover:bg-red-50 hover:text-red-600"
                          title="Detach chat from incident"
                        >
                          Detach
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {isExpanded && (
                  <div className="border-t border-gray-200 bg-slate-50/70 p-4">
                    {transcriptQ.isLoading ? (
                      <div className="text-xs text-gray-500">Loading shared transcript…</div>
                    ) : transcriptQ.isError ? (
                      <div className="text-xs text-red-600">{formatError(transcriptQ.error)}</div>
                    ) : (transcriptQ.data?.messages.length ?? 0) === 0 ? (
                      <div className="text-xs text-gray-500">No messages in this thread yet.</div>
                    ) : (
                      <div className="max-h-[480px] space-y-3 overflow-y-auto pr-1">
                        {transcriptQ.data!.messages.map((m) => (
                          <div
                            key={m.id}
                            className={`rounded-xl border p-3 text-xs ${
                              m.role === "user"
                                ? "border-sky-200 bg-sky-50/60"
                                : "border-gray-200 bg-white"
                            }`}
                          >
                            <div className="mb-1.5 flex items-center justify-between text-[11px] text-gray-500">
                              <span className="font-bold uppercase tracking-wider text-gray-700">
                                {m.role === "user" ? "👤 Analyst Prompt" : `🤖 SAW Agent${m.model ? ` (${m.model})` : ""}`}
                              </span>
                              <span>{relTime(m.created_at)}</span>
                            </div>
                            <div className="prose prose-xs max-w-none text-gray-800">
                              <Markdown>{m.content}</Markdown>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ============================================================================
// TAB 3: SAVED QUERY PLAYBOOK + CROSS-INCIDENT QUERY VAULT
// ============================================================================

export function IncidentQueryPlaybookTab({
  caseItem,
  queries,
  canWrite,
  onChanged,
}: {
  caseItem: CaseFile;
  queries: IncidentQueryItem[];
  canWrite: boolean;
  onChanged: () => void;
}) {
  const nav = useNavigate();
  const [subMode, setSubMode] = useState<"incident" | "vault">("incident");
  const [search, setSearch] = useState("");
  const [langFilter, setLangFilter] = useState<string>("all");
  const [outcomeFilter, setOutcomeFilter] = useState<string>("all");
  const [showAdd, setShowAdd] = useState(false);

  // Manual add form
  const [title, setTitle] = useState("");
  const [language, setLanguage] = useState<IncidentQueryLanguage>("kql");
  const [outcome, setOutcome] = useState<IncidentQueryOutcome>("hit");
  const [description, setDescription] = useState("");
  const [tags, setTags] = useState("");
  const [queryText, setQueryText] = useState("");
  const [pinned, setPinned] = useState(true);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ text: string; ok: boolean } | null>(null);

  const vaultQ = useQuery({
    queryKey: ["global-incident-queries", search, langFilter, outcomeFilter],
    queryFn: () =>
      api.searchGlobalIncidentQueries({
        q: search.trim() || undefined,
        language: langFilter !== "all" ? langFilter : undefined,
        outcome: outcomeFilter !== "all" ? outcomeFilter : undefined,
        limit: 120,
      }),
    enabled: subMode === "vault",
    staleTime: 10_000,
  });

  const filteredLocal = useMemo(() => {
    const q = search.trim().toLowerCase();
    return queries.filter((item) => {
      if (langFilter !== "all" && item.language !== langFilter) return false;
      if (outcomeFilter !== "all" && item.outcome !== outcomeFilter) return false;
      if (!q) return true;
      const hay = [
        item.title,
        item.description,
        item.query_text,
        ...item.tags,
        ...item.tables_touched,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [queries, search, langFilter, outcomeFilter]);

  async function handleAddManual(e: React.FormEvent) {
    e.preventDefault();
    if (!queryText.trim()) return;
    setBusy(true);
    setBanner(null);
    try {
      await api.createCaseQuery(caseItem.id, {
        title: title.trim() || undefined,
        description: description.trim() || undefined,
        language,
        query_text: queryText.trim(),
        outcome,
        pinned,
        tags: tags.split(",").map((t) => t.trim()).filter(Boolean),
        workspace_id: caseItem.workspace_id || undefined,
      });
      setTitle("");
      setDescription("");
      setTags("");
      setQueryText("");
      setShowAdd(false);
      setBanner({ text: "Saved query to Incident Playbook.", ok: true });
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    } finally {
      setBusy(false);
    }
  }

  async function handleTogglePin(qItem: IncidentQueryItem) {
    try {
      await api.updateCaseQuery(caseItem.id, qItem.id, { pinned: !qItem.pinned });
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function handleChangeOutcome(qItem: IncidentQueryItem, nextOutcome: string) {
    try {
      await api.updateCaseQuery(caseItem.id, qItem.id, { outcome: nextOutcome });
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function handleDelete(qItem: IncidentQueryItem) {
    try {
      await api.deleteCaseQuery(caseItem.id, qItem.id);
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function handleCloneFromVault(qItem: IncidentQueryItem) {
    setBusy(true);
    setBanner(null);
    try {
      await api.createCaseQuery(caseItem.id, {
        title: qItem.title,
        description: qItem.description || `Cloned from '${qItem.case_title || qItem.case_id.slice(0, 8)}'.`,
        language: qItem.language,
        query_text: qItem.query_text,
        outcome: "unverified",
        pinned: false,
        tags: [...new Set([...qItem.tags, "cloned"])],
        tables_touched: qItem.tables_touched,
        workspace_id: caseItem.workspace_id || qItem.workspace_id || undefined,
      });
      setBanner({ text: `Cloned '${qItem.title}' into this Incident's Playbook.`, ok: true });
      setSubMode("incident");
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    } finally {
      setBusy(false);
    }
  }

  async function handleExportPack(fmt: "kql" | "md" | "json") {
    try {
      const blob = await api.exportCaseQueries(caseItem.id, fmt);
      const ext = fmt === "md" ? "playbook.md" : fmt === "json" ? "queries.json" : "queries.kql";
      downloadBlob(blob, `incident-${caseItem.id.slice(0, 8)}-${ext}`);
    } catch (err) {
      setBanner({ text: `Export failed: ${formatError(err)}`, ok: false });
    }
  }

  function openInKqlWorkbench(qItem: IncidentQueryItem) {
    const ws = qItem.workspace_id || caseItem.workspace_id || "";
    const p = new URLSearchParams();
    p.set("drawer", "kql");
    p.set("case_id", caseItem.id);
    if (ws) p.set("ws", ws);
    p.set("kql", qItem.query_text);
    nav(`/chat?${p.toString()}`);
  }

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="rounded-xl border bg-white p-4 shadow-2xs space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg border border-gray-200 bg-gray-100 p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setSubMode("incident")}
                className={`rounded-md px-3 py-1.5 font-semibold transition ${
                  subMode === "incident" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-600 hover:text-gray-900"
                }`}
              >
                📜 Incident Playbook ({queries.length})
              </button>
              <button
                type="button"
                onClick={() => setSubMode("vault")}
                className={`rounded-md px-3 py-1.5 font-semibold transition ${
                  subMode === "vault" ? "bg-white text-indigo-800 shadow-2xs" : "text-gray-600 hover:text-gray-900"
                }`}
              >
                🔎 Cross-Incident SOC Query Vault
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {queries.length > 0 && (
              <>
                <button
                  type="button"
                  onClick={() => void handleExportPack("kql")}
                  className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1.5 text-xs font-semibold text-gray-700 hover:bg-gray-100"
                >
                  ⬇ .kql Pack
                </button>
                <button
                  type="button"
                  onClick={() => void handleExportPack("md")}
                  className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1.5 text-xs font-semibold text-gray-700 hover:bg-gray-100"
                >
                  ⬇ .md Playbook
                </button>
                <button
                  type="button"
                  onClick={() => void handleExportPack("json")}
                  className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1.5 text-xs font-semibold text-gray-700 hover:bg-gray-100"
                >
                  ⬇ .json
                </button>
              </>
            )}
            {canWrite && (
              <button
                type="button"
                onClick={() => setShowAdd((v) => !v)}
                className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white shadow-2xs hover:bg-brand/90"
              >
                {showAdd ? "Cancel" : "+ Add KQL / Multi-Cloud Query"}
              </button>
            )}
          </div>
        </div>

        {/* Search + Filters */}
        <div className="grid gap-2 sm:grid-cols-12">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={
              subMode === "vault"
                ? "Search across ALL incidents by KQL text, table (AWSCloudTrail, SigninLogs), tag, or title…"
                : "Filter saved queries by text, table, or tag…"
            }
            className="rounded-lg border border-gray-300 px-3 py-1.5 text-xs sm:col-span-7"
          />
          <select
            value={langFilter}
            onChange={(e) => setLangFilter(e.target.value)}
            className="rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs sm:col-span-2"
          >
            <option value="all">All Languages</option>
            <option value="kql">KQL</option>
            <option value="cloudwatch">CloudWatch / Athena</option>
            <option value="sql">SQL</option>
            <option value="splunk">Splunk SPL</option>
            <option value="sigma">Sigma</option>
            <option value="powershell">PowerShell</option>
            <option value="bash">Bash / CLI</option>
          </select>
          <select
            value={outcomeFilter}
            onChange={(e) => setOutcomeFilter(e.target.value)}
            className="rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs sm:col-span-3"
          >
            <option value="all">All Outcomes</option>
            <option value="hit">🎯 Confirmed Hits</option>
            <option value="negative_proof">🛡️ Negative Proofs</option>
            <option value="context">🧭 Context / Baseline</option>
            <option value="unverified">⏳ Unverified</option>
          </select>
        </div>

        {/* Add Manual Query Drawer */}
        {showAdd && canWrite && (
          <form onSubmit={(e) => void handleAddManual(e)} className="space-y-3 rounded-xl border border-indigo-200 bg-indigo-50/40 p-3.5">
            <div className="grid gap-2.5 sm:grid-cols-12">
              <div className="sm:col-span-6">
                <label className="mb-0.5 block text-[11px] font-semibold text-gray-700">Query Title</label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. AWSVPCFlow egress spike from compromised instance"
                  className="w-full rounded-lg border bg-white px-3 py-1.5 text-xs"
                />
              </div>
              <div className="sm:col-span-3">
                <label className="mb-0.5 block text-[11px] font-semibold text-gray-700">Language</label>
                <select
                  value={language}
                  onChange={(e) => setLanguage(e.target.value as IncidentQueryLanguage)}
                  className="w-full rounded-lg border bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="kql">KQL (Sentinel)</option>
                  <option value="cloudwatch">CloudWatch / Athena</option>
                  <option value="sql">SQL</option>
                  <option value="splunk">Splunk SPL</option>
                  <option value="sigma">Sigma</option>
                  <option value="powershell">PowerShell</option>
                  <option value="bash">Bash</option>
                  <option value="python">Python</option>
                  <option value="osquery">osquery</option>
                  <option value="yara">YARA</option>
                  <option value="other">Other</option>
                </select>
              </div>
              <div className="sm:col-span-3">
                <label className="mb-0.5 block text-[11px] font-semibold text-gray-700">Outcome</label>
                <select
                  value={outcome}
                  onChange={(e) => setOutcome(e.target.value as IncidentQueryOutcome)}
                  className="w-full rounded-lg border bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="hit">🎯 Hit</option>
                  <option value="negative_proof">🛡️ Negative Proof</option>
                  <option value="context">🧭 Context</option>
                  <option value="unverified">⏳ Unverified</option>
                </select>
              </div>
            </div>
            <div className="grid gap-2.5 sm:grid-cols-12">
              <input
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Analyst notes — what did this query prove or rule out?"
                className="rounded-lg border bg-white px-3 py-1.5 text-xs sm:col-span-7"
              />
              <input
                value={tags}
                onChange={(e) => setTags(e.target.value)}
                placeholder="Tags (comma-separated: exfil, vpc, iam)"
                className="rounded-lg border bg-white px-3 py-1.5 text-xs sm:col-span-3"
              />
              <label className="flex items-center gap-1.5 text-xs font-medium text-gray-700 sm:col-span-2">
                <input
                  type="checkbox"
                  checked={pinned}
                  onChange={(e) => setPinned(e.target.checked)}
                  className="rounded border-gray-300"
                />
                <span>📌 Pin</span>
              </label>
            </div>
            <textarea
              value={queryText}
              onChange={(e) => setQueryText(e.target.value)}
              rows={5}
              spellCheck={false}
              placeholder="Paste KQL, CloudWatch Insights, SQL, Splunk SPL, Sigma, or PowerShell query here…"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
            />
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={busy || !queryText.trim()}
                className="rounded-lg bg-brand px-4 py-1.5 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
              >
                {busy ? "Saving…" : "💾 Save Query to Incident"}
              </button>
            </div>
          </form>
        )}
      </div>

      {banner && (
        <div
          className={`rounded-xl border px-3.5 py-2 text-xs ${
            banner.ok
              ? "border-emerald-200 bg-emerald-50 text-emerald-900"
              : "border-red-200 bg-red-50 text-red-700"
          }`}
        >
          {banner.text}
        </div>
      )}

      {/* Incident Playbook List vs Global Vault List */}
      {subMode === "incident" ? (
        filteredLocal.length === 0 ? (
          <div className="rounded-xl border bg-white p-8 text-center text-sm text-gray-500">
            No saved queries match yet. Save queries directly from any Hunt Chat tool card, KQL Workbench, code block, or paste externally shared queries above.
          </div>
        ) : (
          <div className="space-y-3">
            {filteredLocal.map((qItem) => {
              const om = OUTCOME_BADGE[qItem.outcome] ?? OUTCOME_BADGE.unverified;
              return (
                <div
                  key={qItem.id}
                  className={`rounded-xl border bg-white p-4 shadow-2xs ${
                    qItem.pinned ? "border-indigo-200 ring-1 ring-indigo-100" : "border-gray-200"
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {qItem.pinned && <span title="Pinned">📌</span>}
                        <span className="rounded-md bg-slate-900 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-white">
                          {qItem.language}
                        </span>
                        <span className="text-sm font-bold text-gray-900">{qItem.title}</span>
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${om.cls}`}>
                          {om.label}
                        </span>
                        {qItem.last_row_count != null && (
                          <span className="rounded-full bg-sky-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-900">
                            {qItem.last_row_count.toLocaleString()} rows
                          </span>
                        )}
                        {qItem.tables_touched.map((tb) => (
                          <span
                            key={tb}
                            className="rounded-sm border border-gray-200 bg-gray-50 px-1.5 py-0.5 font-mono text-[10px] text-gray-700"
                          >
                            {tb}
                          </span>
                        ))}
                      </div>
                      {qItem.description && (
                        <p className="mt-1 text-xs text-gray-600">{qItem.description}</p>
                      )}
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-gray-400">
                        <span>Saved by <strong className="text-gray-600">{qItem.saved_by || "SOC"}</strong> · {relTime(qItem.created_at)}</span>
                        {qItem.origin_chat_id && (
                          <Link
                            to={`/c/${qItem.origin_chat_id}`}
                            className="font-medium text-indigo-700 hover:underline"
                          >
                            ↗ Origin Hunt Chat
                          </Link>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {canWrite && (
                        <select
                          value={qItem.outcome}
                          onChange={(e) => void handleChangeOutcome(qItem, e.target.value)}
                          className="rounded-lg border border-gray-200 bg-gray-50 px-2 py-1 text-[11px] font-medium text-gray-700"
                          title="Update query outcome"
                        >
                          <option value="hit">🎯 Hit</option>
                          <option value="negative_proof">🛡️ Negative Proof</option>
                          <option value="context">🧭 Context</option>
                          <option value="unverified">⏳ Unverified</option>
                        </select>
                      )}
                      {qItem.language === "kql" && (
                        <button
                          type="button"
                          onClick={() => openInKqlWorkbench(qItem)}
                          className="rounded-lg border border-brand/30 bg-brand/5 px-2.5 py-1 text-[11px] font-semibold text-brand hover:bg-brand/10"
                        >
                          ▶ Run in KQL Workbench
                        </button>
                      )}
                      <CopyButton
                        content={qItem.query_text}
                        label="Copy"
                        title="Copy query text"
                        className="inline-flex items-center gap-1 rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                      />
                      {canWrite && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleTogglePin(qItem)}
                            className="rounded-lg border border-gray-200 bg-white px-2 py-1 text-[11px] text-gray-600 hover:bg-gray-50"
                            title={qItem.pinned ? "Unpin" : "Pin to top"}
                          >
                            {qItem.pinned ? "Unpin" : "📌 Pin"}
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDelete(qItem)}
                            className="rounded-lg border border-gray-200 bg-white px-2 py-1 text-[11px] text-gray-400 hover:border-red-200 hover:text-red-600"
                            title="Delete saved query"
                          >
                            ×
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  <pre className="mt-2.5 max-h-60 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-100">
                    <code>{qItem.query_text}</code>
                  </pre>
                </div>
              );
            })}
          </div>
        )
      ) : vaultQ.isLoading ? (
        <div className="rounded-xl border bg-white p-6 text-xs text-gray-500">
          Searching Cross-Incident SOC Query Vault…
        </div>
      ) : (vaultQ.data?.queries.length ?? 0) === 0 ? (
        <div className="rounded-xl border bg-white p-8 text-center text-sm text-gray-500">
          No saved queries found across Incident Workspaces for this filter.
        </div>
      ) : (
        <div className="space-y-3">
          {vaultQ.data!.queries.map((vq) => {
            const om = OUTCOME_BADGE[vq.outcome] ?? OUTCOME_BADGE.unverified;
            const isSameCase = vq.case_id === caseItem.id;
            return (
              <div key={vq.id} className="rounded-xl border bg-white p-4 shadow-2xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded-md bg-slate-900 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-white">
                        {vq.language}
                      </span>
                      <span className="text-sm font-bold text-gray-900">{vq.title}</span>
                      <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${om.cls}`}>
                        {om.label}
                      </span>
                      <Link
                        to={`/cases/${vq.case_id}`}
                        className="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-semibold text-indigo-800 hover:underline"
                      >
                        🗂️ {vq.sentinel_incident_number ? `#${vq.sentinel_incident_number} · ` : ""}
                        {vq.case_title || vq.case_id.slice(0, 8)}
                      </Link>
                    </div>
                    {vq.description && <p className="mt-1 text-xs text-gray-600">{vq.description}</p>}
                  </div>
                  <div className="flex items-center gap-1.5">
                    {vq.language === "kql" && (
                      <button
                        type="button"
                        onClick={() => openInKqlWorkbench(vq)}
                        className="rounded-lg border border-brand/30 bg-brand/5 px-2.5 py-1 text-[11px] font-semibold text-brand hover:bg-brand/10"
                      >
                        ▶ Run
                      </button>
                    )}
                    <CopyButton
                      content={vq.query_text}
                      label="Copy"
                      className="inline-flex items-center gap-1 rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                    />
                    {canWrite && !isSameCase && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleCloneFromVault(vq)}
                        className="rounded-lg bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
                      >
                        + Clone to This Incident
                      </button>
                    )}
                  </div>
                </div>
                <pre className="mt-2 max-h-44 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-xs text-slate-100">
                  <code>{vq.query_text}</code>
                </pre>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ============================================================================
// TAB 4: FORENSIC FILES & SCREENSHOTS VAULT
// ============================================================================

export function IncidentFilesVaultTab({
  caseItem,
  files,
  canWrite,
  onChanged,
}: {
  caseItem: CaseFile;
  files: IncidentFileItem[];
  canWrite: boolean;
  onChanged: () => void;
}) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [category, setCategory] = useState<string>("");
  const [description, setDescription] = useState<string>("");
  const [autoExtractIocs, setAutoExtractIocs] = useState<boolean>(true);
  const [uploading, setUploading] = useState<boolean>(false);
  const [banner, setBanner] = useState<{ text: string; ok: boolean } | null>(null);
  const [previewTextFile, setPreviewTextFile] = useState<{
    filename: string;
    sha256: string;
    truncated: boolean;
    text: string;
  } | null>(null);
  const [lightboxFile, setLightboxFile] = useState<IncidentFileItem | null>(null);

  const uploadFiles = useCallback(
    async (fileList: File[]) => {
      if (!canWrite || fileList.length === 0) return;
      setUploading(true);
      setBanner(null);
      let totalExtracted = 0;
      try {
        for (const f of fileList) {
          const res = await api.uploadCaseFile(caseItem.id, f, {
            category: category || undefined,
            description: description.trim() || undefined,
            auto_extract_iocs: autoExtractIocs,
          });
          totalExtracted += res.extracted_iocs_count || 0;
        }
        setDescription("");
        setBanner({
          text:
            `Uploaded ${fileList.length} file(s) with SHA-256 chain-of-custody` +
            (totalExtracted > 0 ? ` and extracted ${totalExtracted} new IOC(s) into Incident.` : "."),
          ok: true,
        });
        onChanged();
      } catch (err) {
        setBanner({ text: `Upload failed: ${formatError(err)}`, ok: false });
      } finally {
        setUploading(false);
      }
    },
    [canWrite, caseItem.id, category, description, autoExtractIocs, onChanged],
  );

  // Support Ctrl+V / Cmd+V clipboard image screenshot paste while viewing Files tab
  useEffect(() => {
    if (!canWrite) return;
    function onPaste(ev: ClipboardEvent) {
      const target = ev.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA")) return;
      const items = ev.clipboardData?.items;
      if (!items) return;
      const pastedImages: File[] = [];
      for (const item of items) {
        if (item.type.startsWith("image/")) {
          const blob = item.getAsFile();
          if (blob) {
            const ext = item.type.split("/")[1] || "png";
            const ts = new Date().toISOString().replace(/[:.]/g, "-");
            pastedImages.push(new File([blob], `pasted-screenshot-${ts}.${ext}`, { type: item.type }));
          }
        }
      }
      if (pastedImages.length > 0) {
        ev.preventDefault();
        void uploadFiles(pastedImages);
      }
    }
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [canWrite, uploadFiles]);

  async function handlePreviewText(f: IncidentFileItem) {
    try {
      const res = await api.previewCaseFileText(caseItem.id, f.id);
      setPreviewTextFile(res);
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function handleExtractIocs(f: IncidentFileItem) {
    setBanner(null);
    try {
      const res = await api.extractCaseFileIocs(caseItem.id, f.id);
      setBanner({
        text:
          res.added_count > 0
            ? `Extracted ${res.added_count} new IOC(s) from '${f.filename}' (${res.total_case_iocs} total on Incident).`
            : `No new IOCs found in '${f.filename}' beyond existing Incident IOCs.`,
        ok: true,
      });
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function handleDownload(f: IncidentFileItem) {
    try {
      const blob = await api.downloadCaseFile(caseItem.id, f.id);
      downloadBlob(blob, f.filename);
    } catch (err) {
      setBanner({ text: `Download failed: ${formatError(err)}`, ok: false });
    }
  }

  async function handleDelete(f: IncidentFileItem) {
    try {
      await api.deleteCaseFile(caseItem.id, f.id);
      onChanged();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  return (
    <div className="space-y-4">
      {canWrite && (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            const dropped = Array.from(e.dataTransfer.files || []);
            if (dropped.length > 0) void uploadFiles(dropped);
          }}
          className={`rounded-2xl border-2 border-dashed p-5 transition ${
            dragging
              ? "border-brand bg-brand/5"
              : "border-gray-300 bg-white hover:border-indigo-300"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="text-sm font-bold text-gray-900">
                📎 Drop forensic files, CSV/XLSX IOC lists, logs, PCAPs, or press <kbd className="rounded border bg-gray-100 px-1.5 py-0.5 font-mono text-[11px]">Ctrl/⌘+V</kbd> to paste screenshots
              </div>
              <div className="mt-0.5 text-xs text-gray-500">
                Up to 100 MB per file · Automatic SHA-256 chain-of-custody seal · Executables are automatically quarantined.
              </div>
            </div>
            <button
              type="button"
              disabled={uploading}
              onClick={() => fileInputRef.current?.click()}
              className="rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white shadow-2xs hover:bg-brand/90 disabled:opacity-50"
            >
              {uploading ? "Uploading & Hashing…" : "Choose Files…"}
            </button>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                const chosen = Array.from(e.target.files || []);
                if (chosen.length > 0) void uploadFiles(chosen);
                e.currentTarget.value = "";
              }}
            />
          </div>

          <div className="mt-3 grid gap-2.5 border-t border-gray-100 pt-3 sm:grid-cols-12">
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value as IncidentFileCategory | "")}
              className="rounded-lg border border-gray-300 bg-gray-50 px-2.5 py-1.5 text-xs sm:col-span-3"
            >
              <option value="">Category: Auto-detect</option>
              <option value="screenshot">🖼️ Screenshot</option>
              <option value="ioc_list">🧬 IOC Cohort (.csv/.xlsx/.txt)</option>
              <option value="log_export">📜 Log Export</option>
              <option value="pcap">🦈 Packet Capture (PCAP)</option>
              <option value="report">📄 External Report</option>
              <option value="malware_sample">☣️ Malware Sample (Quarantine)</option>
              <option value="artifact">📎 Forensic Artifact</option>
            </select>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Optional caption / chain-of-custody note applied to next upload…"
              className="rounded-lg border border-gray-300 px-3 py-1.5 text-xs sm:col-span-6"
            />
            <label className="flex cursor-pointer items-center gap-1.5 text-xs font-medium text-gray-700 sm:col-span-3">
              <input
                type="checkbox"
                checked={autoExtractIocs}
                onChange={(e) => setAutoExtractIocs(e.target.checked)}
                className="rounded border-gray-300 text-brand"
              />
              <span>Auto-extract IOCs on upload</span>
            </label>
          </div>
        </div>
      )}

      {banner && (
        <div
          className={`rounded-xl border px-3.5 py-2 text-xs ${
            banner.ok
              ? "border-emerald-200 bg-emerald-50 text-emerald-900"
              : "border-red-200 bg-red-50 text-red-700"
          }`}
        >
          {banner.text}
        </div>
      )}

      {files.length === 0 ? (
        <div className="rounded-xl border bg-white p-8 text-center text-sm text-gray-500">
          No forensic files or screenshots uploaded to this Incident Workspace yet.
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {files.map((f) => {
            const cm = FILE_CATEGORY_META[f.category] ?? FILE_CATEGORY_META.artifact;
            return (
              <div key={f.id} className="flex flex-col justify-between rounded-xl border bg-white p-4 shadow-2xs">
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${cm.cls}`}>
                          {cm.icon} {cm.label}
                        </span>
                        {f.is_quarantined && (
                          <span className="rounded-full border border-amber-400 bg-amber-100 px-2 py-0.5 text-[10px] font-bold text-amber-950">
                            ⚠️ Quarantined
                          </span>
                        )}
                        {f.extracted_iocs_count > 0 && (
                          <span className="rounded-full bg-rose-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-800">
                            {f.extracted_iocs_count} IOCs
                          </span>
                        )}
                      </div>
                      <div className="mt-1.5 truncate font-mono text-xs font-bold text-gray-900" title={f.filename}>
                        {f.filename}
                      </div>
                      {f.description && <p className="mt-1 text-xs text-gray-600">{f.description}</p>}
                    </div>
                    <span className="shrink-0 font-mono text-[11px] text-gray-500">
                      {fmtBytes(f.size_bytes)}
                    </span>
                  </div>

                  {f.can_inline_image && (
                    <button
                      type="button"
                      onClick={() => setLightboxFile(f)}
                      className="mt-3 block w-full overflow-hidden rounded-lg border border-gray-200 bg-slate-950/5"
                    >
                      <img
                        src={api.caseFileDownloadUrl(caseItem.id, f.id, true)}
                        alt={f.filename}
                        className="max-h-48 w-full object-contain"
                        loading="lazy"
                      />
                    </button>
                  )}

                  <div className="mt-2.5 flex items-center gap-1.5 rounded-lg bg-gray-50 px-2.5 py-1.5 font-mono text-[10px] text-gray-600">
                    <span className="truncate">SHA-256: {f.sha256}</span>
                    <CopyButton content={f.sha256} title="Copy SHA-256 digest" className="shrink-0 text-gray-400 hover:text-gray-800" />
                  </div>
                </div>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-2.5 text-[11px]">
                  <span className="text-gray-400">
                    {f.uploaded_by || "SOC"} · {relTime(f.created_at)}
                  </span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {f.can_text_preview && (
                      <button
                        type="button"
                        onClick={() => void handlePreviewText(f)}
                        className="rounded-lg border border-gray-200 bg-white px-2 py-1 font-medium text-gray-700 hover:bg-gray-50"
                      >
                        👁️ Preview
                      </button>
                    )}
                    {canWrite && f.can_extract_iocs && (
                      <button
                        type="button"
                        onClick={() => void handleExtractIocs(f)}
                        className="rounded-lg border border-rose-200 bg-rose-50 px-2 py-1 font-semibold text-rose-800 hover:bg-rose-100"
                      >
                        🧬 Extract IOCs
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleDownload(f)}
                      className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1 font-semibold text-gray-800 hover:bg-gray-100"
                    >
                      ⬇ Download
                    </button>
                    {canWrite && (
                      <button
                        type="button"
                        onClick={() => void handleDelete(f)}
                        className="rounded-lg border border-gray-200 bg-white px-2 py-1 text-gray-400 hover:border-red-200 hover:text-red-600"
                        title="Delete file"
                      >
                        ×
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Inline Text Preview Modal */}
      {previewTextFile && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
          onClick={() => setPreviewTextFile(null)}
        >
          <div
            className="flex max-h-[85vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border bg-white shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b bg-slate-50 px-4 py-3 text-xs">
              <div>
                <span className="font-mono font-bold text-gray-900">{previewTextFile.filename}</span>
                {previewTextFile.truncated && (
                  <span className="ml-2 rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-900">
                    Showing first 64 KB
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => setPreviewTextFile(null)}
                className="rounded p-1 text-gray-400 hover:bg-gray-200 hover:text-gray-700"
              >
                ✕
              </button>
            </div>
            <pre className="flex-1 overflow-auto bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100">
              {previewTextFile.text}
            </pre>
          </div>
        </div>
      )}

      {/* Screenshot Lightbox Modal */}
      {lightboxFile && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-6"
          onClick={() => setLightboxFile(null)}
        >
          <div className="max-h-[90vh] max-w-6xl overflow-hidden rounded-2xl bg-white p-3 shadow-2xl" onClick={(e) => e.stopPropagation()}>
            <div className="mb-2 flex items-center justify-between px-1 text-xs">
              <span className="font-mono font-bold text-gray-900">{lightboxFile.filename}</span>
              <button
                type="button"
                onClick={() => setLightboxFile(null)}
                className="rounded px-2 py-0.5 text-gray-500 hover:bg-gray-100"
              >
                ✕ Close
              </button>
            </div>
            <img
              src={api.caseFileDownloadUrl(caseItem.id, lightboxFile.id, true)}
              alt={lightboxFile.filename}
              className="max-h-[80vh] max-w-full rounded-lg object-contain"
            />
          </div>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// GLOBAL CROSS-INCIDENT QUERY VAULT (for `/cases` top-level list view)
// ============================================================================

export function GlobalQueryVaultPanel() {
  const nav = useNavigate();
  const [search, setSearch] = useState("");
  const [language, setLanguage] = useState("all");
  const [outcome, setOutcome] = useState("all");

  const vaultQ = useQuery({
    queryKey: ["global-incident-queries", search, language, outcome],
    queryFn: () =>
      api.searchGlobalIncidentQueries({
        q: search.trim() || undefined,
        language: language !== "all" ? language : undefined,
        outcome: outcome !== "all" ? outcome : undefined,
        limit: 150,
      }),
    staleTime: 10_000,
  });

  const items = vaultQ.data?.queries ?? [];

  return (
    <div className="space-y-4">
      <div className="rounded-xl border bg-white p-4 shadow-2xs space-y-3">
        <div>
          <h2 className="text-sm font-bold text-gray-900">
            🔎 Cross-Incident SOC Query Vault ({items.length})
          </h2>
          <p className="text-xs text-gray-500">
            Every KQL, CloudWatch, SQL, Splunk, Sigma, or PowerShell query saved across all Incident Workspaces — searchable in one place instead of scattered across DMs.
          </p>
        </div>
        <div className="grid gap-2 sm:grid-cols-12">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search KQL text, Sentinel table (AWSCloudTrail, SigninLogs, AWSVPCFlow), analyst, or incident title…"
            className="rounded-lg border border-gray-300 px-3 py-1.5 text-xs sm:col-span-7"
          />
          <select
            value={language}
            onChange={(e) => setLanguage(e.target.value)}
            className="rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs sm:col-span-2"
          >
            <option value="all">All Languages</option>
            <option value="kql">KQL</option>
            <option value="cloudwatch">CloudWatch</option>
            <option value="sql">SQL</option>
            <option value="splunk">Splunk SPL</option>
            <option value="sigma">Sigma</option>
            <option value="powershell">PowerShell</option>
          </select>
          <select
            value={outcome}
            onChange={(e) => setOutcome(e.target.value)}
            className="rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs sm:col-span-3"
          >
            <option value="all">All Outcomes</option>
            <option value="hit">🎯 Confirmed Hits</option>
            <option value="negative_proof">🛡️ Negative Proofs</option>
            <option value="context">🧭 Context</option>
          </select>
        </div>
      </div>

      {vaultQ.isLoading ? (
        <div className="rounded-xl border bg-white p-6 text-xs text-gray-500">Loading saved queries…</div>
      ) : items.length === 0 ? (
        <div className="rounded-xl border bg-white p-8 text-center text-sm text-gray-500">
          No saved queries match yet. Save a query from Hunt Chat, KQL Workbench, or inside any Incident Workspace.
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((q) => {
            const om = OUTCOME_BADGE[q.outcome] ?? OUTCOME_BADGE.unverified;
            return (
              <div key={q.id} className="rounded-xl border bg-white p-4 shadow-2xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded-md bg-slate-900 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-white">
                        {q.language}
                      </span>
                      <span className="text-sm font-bold text-gray-900">{q.title}</span>
                      <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${om.cls}`}>
                        {om.label}
                      </span>
                      <Link
                        to={`/cases/${q.case_id}`}
                        className="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-semibold text-indigo-800 hover:underline"
                      >
                        🗂️ {q.sentinel_incident_number ? `#${q.sentinel_incident_number} · ` : ""}
                        {q.case_title || q.case_id.slice(0, 8)}
                      </Link>
                    </div>
                    {q.description && <p className="mt-1 text-xs text-gray-600">{q.description}</p>}
                  </div>
                  <div className="flex items-center gap-1.5">
                    {q.language === "kql" && (
                      <button
                        type="button"
                        onClick={() => {
                          const p = new URLSearchParams();
                          p.set("drawer", "kql");
                          p.set("case_id", q.case_id);
                          if (q.workspace_id) p.set("ws", q.workspace_id);
                          p.set("kql", q.query_text);
                          nav(`/chat?${p.toString()}`);
                        }}
                        className="rounded-lg border border-brand/30 bg-brand/5 px-2.5 py-1 text-[11px] font-semibold text-brand hover:bg-brand/10"
                      >
                        ▶ Run in KQL Workbench
                      </button>
                    )}
                    <CopyButton
                      content={q.query_text}
                      label="Copy"
                      className="inline-flex items-center gap-1 rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                    />
                  </div>
                </div>
                <pre className="mt-2 max-h-44 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-xs text-slate-100">
                  <code>{q.query_text}</code>
                </pre>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
