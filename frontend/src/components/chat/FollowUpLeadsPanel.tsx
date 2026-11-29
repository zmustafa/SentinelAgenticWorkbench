import { useMemo, useState } from "react";
import type { Message, SuggestionLeadItem } from "../../api";

export interface FollowUpLeadsStripProps {
  messageId: string;
  items: SuggestionLeadItem[];
  streaming: boolean;
  liveUserPrompt: string | null;
  queuedPrompts: string[];
  askedMap: Map<string, string>; // lowercased prompt -> user message id
  streamingChatIds?: ReadonlySet<string>;
  loadingMore: boolean;
  branchingIds: ReadonlySet<string>;
  onRunOrQueue: (messageId: string, item: SuggestionLeadItem) => void;
  onRunTogether: (messageId: string, items: SuggestionLeadItem[]) => void;
  onQueueMultiple: (messageId: string, items: SuggestionLeadItem[]) => void;
  onEditInComposer: (text: string) => void;
  onBranchLead: (messageId: string, item: SuggestionLeadItem) => void;
  onDismissLead: (messageId: string, item: SuggestionLeadItem) => void;
  onOpenChat: (chatId: string) => void;
  onScrollToMessage: (userMessageId: string) => void;
  onLoadMore: (messageId: string) => void;
}

function normalizePromptKey(s: string): string {
  return s.trim().toLowerCase();
}

export function FollowUpLeadsStrip({
  messageId,
  items,
  streaming,
  liveUserPrompt,
  queuedPrompts,
  askedMap,
  streamingChatIds,
  loadingMore,
  branchingIds,
  onRunOrQueue,
  onRunTogether,
  onQueueMultiple,
  onEditInComposer,
  onBranchLead,
  onDismissLead,
  onOpenChat,
  onScrollToMessage,
  onLoadMore,
}: FollowUpLeadsStripProps) {
  const [selectMode, setSelectMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());

  const visibleItems = useMemo(
    () => items.filter((it) => it.status !== "dismissed"),
    [items],
  );

  const liveKey = liveUserPrompt ? normalizePromptKey(liveUserPrompt) : "";
  const queuedIndexByKey = useMemo(() => {
    const m = new Map<string, number>();
    queuedPrompts.forEach((q, idx) => {
      const k = normalizePromptKey(q);
      if (k && !m.has(k)) m.set(k, idx + 1);
    });
    return m;
  }, [queuedPrompts]);

  const classifyItem = (it: SuggestionLeadItem) => {
    const k = normalizePromptKey(it.text);
    if (it.child_chat_id) return { state: "branched" as const, queuePos: 0, userMsgId: null };
    if (streaming && liveKey && k === liveKey) {
      return { state: "running" as const, queuePos: 0, userMsgId: null };
    }
    const qPos = queuedIndexByKey.get(k) ?? 0;
    if (qPos > 0) return { state: "queued" as const, queuePos: qPos, userMsgId: null };
    const uId = it.asked_message_id || askedMap.get(k) || null;
    if (it.status === "asked" || uId) {
      return { state: "asked" as const, queuePos: 0, userMsgId: uId };
    }
    return { state: "open" as const, queuePos: 0, userMsgId: null };
  };

  const openLeads = visibleItems.filter((it) => classifyItem(it).state === "open");
  const selectedOpenLeads = openLeads.filter((it) => selectedIds.has(it.id));

  if (visibleItems.length === 0) return null;

  function toggleSelect(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function clearMultiSelect() {
    setSelectedIds(new Set());
    setSelectMode(false);
  }

  return (
    <div
      className="mt-2 rounded-xl border border-slate-200/85 bg-slate-50/60 px-3 py-2.5"
      data-testid="followup-leads-strip"
    >
      {/* Compact Header Bar */}
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-2 text-slate-600">
          <span className="font-semibold text-slate-700">✨ Follow-up Leads</span>
          <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-medium text-slate-500 ring-1 ring-slate-200">
            {openLeads.length} open · {visibleItems.length - openLeads.length} explored
          </span>
          {streaming && openLeads.length > 0 && (
            <span className="text-[10px] text-sky-700">
              Click any lead to queue it next, or ↗ to branch in parallel
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {selectedOpenLeads.length >= 2 && (
            <>
              <button
                type="button"
                onClick={() => {
                  onRunTogether(messageId, selectedOpenLeads);
                  clearMultiSelect();
                }}
                className="inline-flex items-center gap-1 rounded-full bg-brand px-2.5 py-0.5 text-[11px] font-semibold text-white shadow-2xs transition hover:bg-brand/90"
                title="Combine selected leads into one structured multi-angle investigation turn"
              >
                <span>⚡</span>
                <span>
                  {streaming
                    ? `Queue ${selectedOpenLeads.length} Combined`
                    : `Investigate ${selectedOpenLeads.length} Together`}
                </span>
              </button>
              <button
                type="button"
                onClick={() => {
                  onQueueMultiple(messageId, selectedOpenLeads);
                  clearMultiSelect();
                }}
                className="inline-flex items-center gap-1 rounded-full border border-sky-300 bg-sky-50 px-2.5 py-0.5 text-[11px] font-semibold text-sky-800 transition hover:bg-sky-100"
                title="Run each selected lead one-by-one as sequential turns"
              >
                <span>📋</span>
                <span>Queue {selectedOpenLeads.length} Sequentially</span>
              </button>
            </>
          )}

          {openLeads.length >= 2 && (
            <button
              type="button"
              onClick={() => {
                if (selectMode) clearMultiSelect();
                else setSelectMode(true);
              }}
              className={`rounded-full border px-2 py-0.5 text-[11px] font-medium transition ${
                selectMode
                  ? "border-slate-400 bg-slate-200/80 text-slate-800"
                  : "border-slate-200 bg-white text-slate-600 hover:bg-slate-100"
              }`}
            >
              {selectMode ? "Done selecting" : "☑ Multi-select"}
            </button>
          )}

          <button
            type="button"
            disabled={loadingMore}
            onClick={() => onLoadMore(messageId)}
            className="inline-flex items-center gap-1 rounded-full border border-brand/25 bg-white px-2 py-0.5 text-[11px] font-medium text-brand transition hover:bg-brand/5 disabled:opacity-50"
            title="Generate 4 additional follow-up leads without hiding existing ones"
          >
            <span className={loadingMore ? "inline-block animate-spin" : ""}>↻</span>
            <span>{loadingMore ? "Adding…" : "+ More angles"}</span>
          </button>
        </div>
      </div>

      {/* Persistent Lead Pills */}
      <div className="flex flex-wrap gap-1.5">
        {visibleItems.map((it) => {
          const meta = classifyItem(it);
          const isChecked = selectedIds.has(it.id);
          const isBranching = branchingIds.has(it.id);
          const branchRunning = Boolean(
            it.child_chat_id && streamingChatIds?.has(it.child_chat_id),
          );

          if (meta.state === "branched" && it.child_chat_id) {
            return (
              <button
                key={it.id}
                type="button"
                onClick={() => onOpenChat(it.child_chat_id!)}
                title="Open parallel branched Hunt Chat"
                className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-violet-200 bg-violet-50/85 px-3 py-1 text-left text-xs text-violet-800 transition hover:bg-violet-100"
              >
                <span className="shrink-0 font-semibold">
                  {branchRunning ? "⏳ Branching…" : "↗ Branched"}
                </span>
                <span className="truncate opacity-85">{it.text}</span>
                <span className="shrink-0 text-[10px] font-semibold underline">Open →</span>
              </button>
            );
          }

          if (meta.state === "running") {
            return (
              <span
                key={it.id}
                className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-sky-300 bg-sky-50 px-3 py-1 text-xs font-medium text-sky-900"
              >
                <span className="inline-block h-2 w-2 shrink-0 animate-pulse rounded-full bg-sky-500" />
                <span className="shrink-0 text-[10px] font-bold uppercase tracking-wide text-sky-700">
                  Running
                </span>
                <span className="truncate">{it.text}</span>
              </span>
            );
          }

          if (meta.state === "queued") {
            return (
              <span
                key={it.id}
                className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-blue-200 bg-blue-50/80 px-3 py-1 text-xs text-blue-900"
                title={`Queued #${meta.queuePos} — will run automatically after the active turn completes`}
              >
                <span className="shrink-0 rounded-full bg-blue-100 px-1.5 py-0.2 text-[10px] font-semibold text-blue-800">
                  Queued #{meta.queuePos}
                </span>
                <span className="truncate">{it.text}</span>
              </span>
            );
          }

          if (meta.state === "asked") {
            return (
              <div
                key={it.id}
                className="group/pill inline-flex max-w-full items-center gap-1 rounded-full border border-emerald-200/90 bg-emerald-50/60 py-1 pl-2.5 pr-1.5 text-xs text-emerald-900 transition hover:bg-emerald-50"
              >
                <button
                  type="button"
                  onClick={(e) => {
                    if (e.altKey) {
                      onEditInComposer(it.text);
                      return;
                    }
                    if (meta.userMsgId) onScrollToMessage(meta.userMsgId);
                    else onEditInComposer(it.text);
                  }}
                  title={
                    meta.userMsgId
                      ? "Explored — click to jump to this turn (Alt+Click to copy into composer)"
                      : "Explored — click to copy into composer"
                  }
                  className="inline-flex min-w-0 items-center gap-1.5 text-left"
                >
                  <span className="shrink-0 font-bold text-emerald-600">✓</span>
                  <span className="truncate opacity-80">{it.text}</span>
                </button>
                <button
                  type="button"
                  onClick={() => onBranchLead(messageId, it)}
                  disabled={isBranching}
                  title="Re-run in a separate parallel Hunt Chat branch"
                  className="ml-0.5 hidden rounded-full px-1 text-[10px] text-emerald-700 hover:bg-emerald-100 group-hover/pill:inline-block"
                >
                  ↗
                </button>
              </div>
            );
          }

          // Open (unexplored) lead pill
          return (
            <div
              key={it.id}
              className={`group/pill inline-flex max-w-full items-center gap-1 rounded-full border py-1 pl-3 pr-1.5 text-xs transition ${
                isChecked
                  ? "border-brand bg-brand/15 text-brand ring-1 ring-brand/30"
                  : "border-brand/30 bg-white text-brand shadow-2xs hover:border-brand/50 hover:bg-brand/5"
              }`}
            >
              {selectMode && (
                <input
                  type="checkbox"
                  checked={isChecked}
                  onChange={() => toggleSelect(it.id)}
                  aria-label={`Select lead: ${it.text}`}
                  className="mr-0.5 h-3.5 w-3.5 shrink-0 rounded-xs border-brand/40 text-brand focus:ring-brand"
                />
              )}

              <button
                type="button"
                onClick={(e) => {
                  if (e.altKey) {
                    onEditInComposer(it.text);
                    return;
                  }
                  if (selectMode) {
                    toggleSelect(it.id);
                    return;
                  }
                  onRunOrQueue(messageId, it);
                }}
                title={
                  streaming
                    ? "Click to queue next (Alt+Click to edit in composer first)"
                    : "Click to investigate now (Alt+Click to edit in composer first)"
                }
                className="min-w-0 flex-1 truncate text-left font-medium"
              >
                {streaming && !selectMode ? `+ ${it.text}` : it.text}
              </button>

              {/* Micro-actions: Edit in composer (✎) · Branch to parallel chat (↗) · Dismiss (✕) */}
              <span className="ml-0.5 inline-flex shrink-0 items-center gap-0.5 opacity-60 transition group-hover/pill:opacity-100">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onEditInComposer(it.text);
                  }}
                  title="Edit in message box before sending"
                  aria-label={`Edit lead in composer: ${it.text}`}
                  className="rounded-full px-1 py-0.5 text-[11px] text-slate-500 hover:bg-brand/15 hover:text-brand"
                >
                  ✎
                </button>
                <button
                  type="button"
                  disabled={isBranching}
                  onClick={(e) => {
                    e.stopPropagation();
                    onBranchLead(messageId, it);
                  }}
                  title="Branch & run in a new parallel Hunt Chat (keeps current thread clean)"
                  aria-label={`Branch lead to new chat: ${it.text}`}
                  className="rounded-full px-1 py-0.5 text-[11px] text-slate-500 hover:bg-violet-100 hover:text-violet-700 disabled:opacity-40"
                >
                  {isBranching ? "…" : "↗"}
                </button>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onDismissLead(messageId, it);
                  }}
                  title="Dismiss this suggestion"
                  aria-label={`Dismiss lead: ${it.text}`}
                  className="rounded-full px-1 py-0.5 text-[11px] text-slate-400 hover:bg-rose-50 hover:text-rose-600"
                >
                  ✕
                </button>
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export interface UnexploredLeadsTrayProps {
  messages: Message[];
  streaming: boolean;
  liveUserPrompt: string | null;
  queuedPrompts: string[];
  askedMap: Map<string, string>;
  branchingIds: ReadonlySet<string>;
  onRunOrQueue: (messageId: string, item: SuggestionLeadItem) => void;
  onRunMultipleTogether: (entries: Array<{ messageId: string; item: SuggestionLeadItem }>) => void;
  onEditInComposer: (text: string) => void;
  onBranchLead: (messageId: string, item: SuggestionLeadItem) => void;
  onDismissLead: (messageId: string, item: SuggestionLeadItem) => void;
}

export function UnexploredLeadsTray({
  messages,
  streaming,
  liveUserPrompt,
  queuedPrompts,
  askedMap,
  branchingIds,
  onRunOrQueue,
  onRunMultipleTogether,
  onEditInComposer,
  onBranchLead,
  onDismissLead,
}: UnexploredLeadsTrayProps) {
  const [expanded, setExpanded] = useState(false);
  const [checkedKeys, setCheckedKeys] = useState<Set<string>>(() => new Set());

  const liveKey = liveUserPrompt ? normalizePromptKey(liveUserPrompt) : "";
  const queuedKeys = useMemo(
    () => new Set(queuedPrompts.map(normalizePromptKey).filter(Boolean)),
    [queuedPrompts],
  );

  // Collect open leads across all assistant turns
  const openEntries = useMemo(() => {
    const entries: Array<{
      turnNumber: number;
      messageId: string;
      item: SuggestionLeadItem;
    }> = [];
    let turnNum = 0;
    for (const m of messages) {
      if (m.role !== "assistant") continue;
      turnNum += 1;
      const list = Array.isArray(m.suggestions) ? m.suggestions : [];
      for (const it of list) {
        if (!it || it.status !== "open" || it.child_chat_id) continue;
        const k = normalizePromptKey(it.text);
        if (!k || k === liveKey || queuedKeys.has(k) || askedMap.has(k)) continue;
        entries.push({ turnNumber: turnNum, messageId: m.id, item: it });
      }
    }
    return entries;
  }, [messages, liveKey, queuedKeys, askedMap]);

  if (openEntries.length === 0) {
    return null;
  }

  const selectedEntries = openEntries.filter((e) =>
    checkedKeys.has(`${e.messageId}:${e.item.id}`),
  );

  function toggleKey(key: string) {
    setCheckedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  return (
    <div
      className="mb-2.5 rounded-xl border border-indigo-200/80 bg-indigo-50/45 px-3 py-2"
      data-testid="unexplored-leads-tray"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="inline-flex items-center gap-1.5 font-semibold text-indigo-900 hover:text-indigo-700"
        >
          <span>🧭</span>
          <span>Unexplored Investigation Leads</span>
          <span className="rounded-full bg-indigo-600 px-1.5 py-0.2 text-[10px] font-bold text-white">
            {openEntries.length}
          </span>
          <span className="text-[11px] font-normal text-indigo-700/80">
            {expanded ? "▴ Hide" : "▾ View & run remaining leads"}
          </span>
        </button>

        {expanded && selectedEntries.length >= 2 && (
          <button
            type="button"
            onClick={() => {
              onRunMultipleTogether(selectedEntries);
              setCheckedKeys(new Set());
            }}
            className="inline-flex items-center gap-1 rounded-full bg-indigo-600 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-indigo-700"
          >
            <span>⚡</span>
            <span>
              {streaming
                ? `Queue ${selectedEntries.length} Combined`
                : `Investigate ${selectedEntries.length} Together`}
            </span>
          </button>
        )}
      </div>

      {expanded && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {openEntries.map(({ turnNumber, messageId, item }) => {
            const compositeKey = `${messageId}:${item.id}`;
            const checked = checkedKeys.has(compositeKey);
            const isBranching = branchingIds.has(item.id);
            return (
              <div
                key={compositeKey}
                className={`group/tray inline-flex max-w-full items-center gap-1 rounded-full border bg-white py-1 pl-2.5 pr-1.5 text-xs transition ${
                  checked
                    ? "border-indigo-500 ring-1 ring-indigo-300"
                    : "border-indigo-200 hover:border-indigo-400"
                }`}
              >
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => toggleKey(compositeKey)}
                  aria-label={`Select backlog lead: ${item.text}`}
                  className="h-3.5 w-3.5 shrink-0 rounded-xs border-indigo-300 text-indigo-600"
                />
                <span className="shrink-0 rounded-sm bg-indigo-50 px-1 text-[10px] font-semibold text-indigo-700">
                  T{turnNumber}
                </span>
                <button
                  type="button"
                  onClick={() => onRunOrQueue(messageId, item)}
                  className="min-w-0 flex-1 truncate text-left font-medium text-slate-800 hover:text-indigo-700"
                  title={streaming ? "Click to queue next" : "Click to investigate now"}
                >
                  {streaming ? `+ ${item.text}` : item.text}
                </button>
                <span className="inline-flex shrink-0 items-center gap-0.5 opacity-65 group-hover/tray:opacity-100">
                  <button
                    type="button"
                    onClick={() => onEditInComposer(item.text)}
                    title="Edit in composer"
                    className="rounded-full px-1 text-[11px] text-slate-500 hover:bg-indigo-50 hover:text-indigo-700"
                  >
                    ✎
                  </button>
                  <button
                    type="button"
                    disabled={isBranching}
                    onClick={() => onBranchLead(messageId, item)}
                    title="Branch & run in new parallel Hunt Chat"
                    className="rounded-full px-1 text-[11px] text-slate-500 hover:bg-violet-100 hover:text-violet-700"
                  >
                    {isBranching ? "…" : "↗"}
                  </button>
                  <button
                    type="button"
                    onClick={() => onDismissLead(messageId, item)}
                    title="Dismiss lead"
                    className="rounded-full px-1 text-[11px] text-slate-400 hover:bg-rose-50 hover:text-rose-600"
                  >
                    ✕
                  </button>
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default FollowUpLeadsStrip;
