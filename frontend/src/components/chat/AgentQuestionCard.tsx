import { useEffect, useMemo, useState } from "react";
import {
  api,
  type AgentQuestionField,
  type AgentQuestionPrompt,
} from "../../api";
import { formatError } from "../../utils/format";

function buildInitialAnswers(prompt: AgentQuestionPrompt): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const defaults = prompt.default_answers ?? {};
  for (const f of prompt.fields || []) {
    if (defaults[f.id] !== undefined) {
      out[f.id] = defaults[f.id];
    } else if (f.default_value !== undefined) {
      out[f.id] = f.default_value;
    } else if (f.type === "multi_select") {
      const rec = (f.options || []).filter((o) => o.recommended).map((o) => o.value);
      out[f.id] = rec.length > 0 ? rec : f.options?.[0] ? [f.options[0].value] : [];
    } else if (f.type === "single_select") {
      const rec = (f.options || []).find((o) => o.recommended);
      out[f.id] = rec?.value ?? f.options?.[0]?.value ?? "";
    } else if (f.type === "confirm") {
      out[f.id] = true;
    } else {
      out[f.id] = "";
    }
  }
  return out;
}

function formatCountdown(sec: number): string {
  const clamped = Math.max(0, Math.floor(sec));
  const m = Math.floor(clamped / 60);
  const s = clamped % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

export function AgentQuestionCard({
  prompt,
  onResolved,
  onOfflineContinuation,
}: {
  prompt: AgentQuestionPrompt;
  onResolved?: (resolved: AgentQuestionPrompt) => void;
  onOfflineContinuation?: (continuationPrompt: string) => void;
}) {
  const [answers, setAnswers] = useState<Record<string, unknown>>(() =>
    buildInitialAnswers(prompt),
  );
  const [customModeByField, setCustomModeByField] = useState<Record<string, boolean>>({});
  const [customTextByField, setCustomTextByField] = useState<Record<string, string>>({});
  const [showNote, setShowNote] = useState(false);
  const [note, setNote] = useState("");
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState("");
  const [remainingSec, setRemainingSec] = useState<number>(() => {
    const total = prompt.timeout_seconds ?? 300;
    if (!prompt.created_at) return total;
    const rawIso = prompt.created_at.trim();
    const utcIso =
      rawIso.endsWith("Z") || /[+-]\d{2}:\d{2}$/.test(rawIso) ? rawIso : `${rawIso}Z`;
    const elapsed = (Date.now() - new Date(utcIso).getTime()) / 1000;
    if (!Number.isFinite(elapsed)) return total;
    return Math.min(total, Math.max(0, Math.round(total - Math.max(0, elapsed))));
  });

  useEffect(() => {
    setAnswers(buildInitialAnswers(prompt));
    setCustomModeByField({});
    setCustomTextByField({});
    setErrMsg("");
    setBusyAction(null);
  }, [prompt.question_id]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setRemainingSec((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [prompt.question_id]);

  // 1-9 hotkeys when there is a single `single_select` field and focus isn't inside a text input
  const singleField =
    prompt.fields.length === 1 && prompt.fields[0].type === "single_select"
      ? prompt.fields[0]
      : null;

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (busyAction) return;
      const tag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
      const inInput = tag === "input" || tag === "textarea" || tag === "select";
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        e.preventDefault();
        void submit("answer");
        return;
      }
      if (!inInput && singleField && singleField.options && /^[1-9]$/.test(e.key)) {
        const idx = Number(e.key) - 1;
        const opt = singleField.options[idx];
        if (opt) {
          e.preventDefault();
          setCustomModeByField((m) => ({ ...m, [singleField.id]: false }));
          setAnswers((a) => ({ ...a, [singleField.id]: opt.value }));
        }
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const effectiveAnswers = useMemo(() => {
    const merged: Record<string, unknown> = { ...answers };
    for (const f of prompt.fields) {
      if (customModeByField[f.id]) {
        const txt = (customTextByField[f.id] || "").trim();
        if (f.type === "multi_select") {
          const base = Array.isArray(merged[f.id]) ? (merged[f.id] as string[]) : [];
          merged[f.id] = txt ? Array.from(new Set([...base, txt])) : base;
        } else if (txt) {
          merged[f.id] = txt;
        }
      }
    }
    return merged;
  }, [answers, customModeByField, customTextByField, prompt.fields]);

  async function submit(action: "answer" | "skip_use_default" | "cancel") {
    if (busyAction) return;
    setBusyAction(action);
    setErrMsg("");
    try {
      const res = await api.respondChatQuestion(prompt.chat_id, prompt.question_id, {
        action,
        answers: action === "answer" ? effectiveAnswers : undefined,
        note: note.trim() || undefined,
      });
      if (res.question) {
        onResolved?.(res.question);
      } else {
        onResolved?.({
          ...prompt,
          status:
            action === "cancel"
              ? "cancelled"
              : action === "skip_use_default"
                ? "skipped"
                : "answered",
          answers: action === "answer" ? effectiveAnswers : prompt.default_answers,
          analyst_note: note.trim(),
        });
      }
      if (
        res.resumed === "offline_recorded" &&
        action !== "cancel" &&
        res.continuation_prompt &&
        onOfflineContinuation
      ) {
        onOfflineContinuation(res.continuation_prompt);
      }
    } catch (err) {
      setErrMsg(formatError(err));
      setBusyAction(null);
    }
  }

  return (
    <div
      data-testid="agent-question-card"
      className="rounded-2xl border-2 border-indigo-400/70 bg-white p-4 shadow-md"
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-100 pb-2.5">
        <div className="flex items-center gap-2">
          <span className="relative flex h-2.5 w-2.5">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-amber-400 opacity-75" />
            <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-amber-500" />
          </span>
          <span className="text-[11px] font-bold uppercase tracking-wider text-indigo-700">
            ❓ Clarification Needed · Investigation Paused
          </span>
        </div>
        <span
          title="If unanswered before the timer expires, the agent automatically proceeds with the recommended default."
          className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 font-mono text-[10px] font-medium text-amber-800"
        >
          ⏱ {formatCountdown(remainingSec)} · auto-default
        </span>
      </div>

      {/* Title & Evidence Context */}
      <div className="mt-3">
        <h3 className="text-sm font-semibold text-gray-900">{prompt.title}</h3>
        {prompt.context_summary && (
          <p className="mt-1 rounded-lg border border-gray-200 bg-gray-50 px-3 py-2 text-xs leading-relaxed text-gray-600">
            {prompt.context_summary}
          </p>
        )}
      </div>

      {/* Fields */}
      <div className="mt-3.5 space-y-4">
        {prompt.fields.map((field: AgentQuestionField) => {
          const curVal = answers[field.id];
          return (
            <div key={field.id} className="space-y-1.5">
              {(prompt.fields.length > 1 || field.label !== prompt.title) && (
                <div>
                  <div className="text-xs font-semibold text-gray-800">{field.label}</div>
                  {field.description && (
                    <div className="text-[11px] text-gray-500">{field.description}</div>
                  )}
                </div>
              )}

              {field.type === "single_select" && (
                <div className="space-y-1.5">
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {(field.options || []).map((opt, idx) => {
                      const selected = !customModeByField[field.id] && curVal === opt.value;
                      return (
                        <button
                          key={opt.value}
                          type="button"
                          data-testid={`aq-opt-${field.id}-${idx}`}
                          onClick={() => {
                            setCustomModeByField((m) => ({ ...m, [field.id]: false }));
                            setAnswers((a) => ({ ...a, [field.id]: opt.value }));
                          }}
                          className={`flex items-start gap-2.5 rounded-xl border p-2.5 text-left transition ${
                            selected
                              ? "border-indigo-600 bg-indigo-50/70 ring-1 ring-indigo-600"
                              : "border-gray-200 bg-white hover:border-indigo-300 hover:bg-gray-50"
                          }`}
                        >
                          <span
                            className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border text-[10px] font-bold ${
                              selected
                                ? "border-indigo-600 bg-indigo-600 text-white"
                                : "border-gray-300 text-gray-400"
                            }`}
                          >
                            {selected ? "✓" : singleField && idx < 9 ? idx + 1 : ""}
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="flex flex-wrap items-center gap-1.5">
                              <span className="text-xs font-semibold text-gray-900">
                                {opt.label}
                              </span>
                              {opt.recommended && (
                                <span className="rounded-full bg-emerald-100 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wide text-emerald-800">
                                  Recommended
                                </span>
                              )}
                              {opt.badge && (
                                <span className="rounded-full bg-gray-100 px-1.5 py-0.5 text-[9px] font-medium text-gray-700">
                                  {opt.badge}
                                </span>
                              )}
                            </span>
                            {opt.description && (
                              <span className="mt-0.5 block text-[11px] leading-snug text-gray-500">
                                {opt.description}
                              </span>
                            )}
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  {field.allow_custom && (
                    <div className="pt-0.5">
                      {!customModeByField[field.id] ? (
                        <button
                          type="button"
                          onClick={() =>
                            setCustomModeByField((m) => ({ ...m, [field.id]: true }))
                          }
                          className="text-[11px] font-medium text-indigo-600 hover:underline"
                        >
                          + Other / enter custom value…
                        </button>
                      ) : (
                        <div className="flex items-center gap-1.5">
                          <input
                            type="text"
                            autoFocus
                            value={customTextByField[field.id] || ""}
                            onChange={(e) =>
                              setCustomTextByField((m) => ({
                                ...m,
                                [field.id]: e.target.value,
                              }))
                            }
                            placeholder="Enter custom choice or instruction…"
                            className="min-w-0 flex-1 rounded-lg border border-indigo-300 bg-white px-2.5 py-1.5 text-xs text-gray-900 focus:border-indigo-600 focus:outline-hidden"
                          />
                          <button
                            type="button"
                            onClick={() =>
                              setCustomModeByField((m) => ({ ...m, [field.id]: false }))
                            }
                            className="rounded-md px-2 py-1 text-[11px] text-gray-500 hover:bg-gray-100"
                          >
                            Cancel
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {field.type === "multi_select" && (
                <div className="space-y-1.5">
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {(field.options || []).map((opt, idx) => {
                      const arr = Array.isArray(curVal) ? (curVal as string[]) : [];
                      const checked = arr.includes(opt.value);
                      return (
                        <button
                          key={opt.value}
                          type="button"
                          data-testid={`aq-opt-${field.id}-${idx}`}
                          onClick={() => {
                            const next = checked
                              ? arr.filter((v) => v !== opt.value)
                              : [...arr, opt.value];
                            setAnswers((a) => ({ ...a, [field.id]: next }));
                          }}
                          className={`flex items-start gap-2.5 rounded-xl border p-2.5 text-left transition ${
                            checked
                              ? "border-indigo-600 bg-indigo-50/70 ring-1 ring-indigo-600"
                              : "border-gray-200 bg-white hover:border-indigo-300 hover:bg-gray-50"
                          }`}
                        >
                          <span
                            className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-sm border text-[10px] font-bold ${
                              checked
                                ? "border-indigo-600 bg-indigo-600 text-white"
                                : "border-gray-300 text-transparent"
                            }`}
                          >
                            ✓
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="flex flex-wrap items-center gap-1.5">
                              <span className="text-xs font-semibold text-gray-900">
                                {opt.label}
                              </span>
                              {opt.recommended && (
                                <span className="rounded-full bg-emerald-100 px-1.5 py-0.5 text-[9px] font-bold uppercase text-emerald-800">
                                  Recommended
                                </span>
                              )}
                              {opt.badge && (
                                <span className="rounded-full bg-gray-100 px-1.5 py-0.5 text-[9px] font-medium text-gray-700">
                                  {opt.badge}
                                </span>
                              )}
                            </span>
                            {opt.description && (
                              <span className="mt-0.5 block text-[11px] text-gray-500">
                                {opt.description}
                              </span>
                            )}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {field.type === "confirm" && (
                <div className="inline-flex rounded-xl border border-gray-200 bg-gray-50 p-1">
                  {[
                    [true, field.confirm_label || "Yes, proceed"],
                    [false, field.deny_label || "No, skip"],
                  ].map(([val, lbl]) => {
                    const active = Boolean(curVal) === val;
                    return (
                      <button
                        key={String(val)}
                        type="button"
                        onClick={() => setAnswers((a) => ({ ...a, [field.id]: val }))}
                        className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                          active
                            ? "bg-indigo-600 text-white shadow-2xs"
                            : "text-gray-600 hover:text-gray-900"
                        }`}
                      >
                        {String(lbl)}
                      </button>
                    );
                  })}
                </div>
              )}

              {field.type === "text" && (
                <input
                  type="text"
                  value={String(curVal ?? "")}
                  onChange={(e) =>
                    setAnswers((a) => ({ ...a, [field.id]: e.target.value }))
                  }
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void submit("answer");
                    }
                  }}
                  placeholder={field.placeholder || "Type your answer…"}
                  className="w-full rounded-xl border border-gray-300 bg-white px-3 py-2 text-xs text-gray-900 focus:border-indigo-600 focus:outline-hidden"
                />
              )}
            </div>
          );
        })}
      </div>

      {/* Optional analyst note */}
      <div className="mt-3">
        {!showNote ? (
          <button
            type="button"
            onClick={() => setShowNote(true)}
            className="text-[11px] font-medium text-gray-500 hover:text-gray-800"
          >
            + Add optional context note (e.g. Change Ticket ID)…
          </button>
        ) : (
          <input
            type="text"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Optional context note passed back to the agent (e.g. Authorized under CHG-10492)…"
            className="w-full rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1.5 text-xs text-gray-800 focus:border-indigo-500 focus:outline-hidden"
          />
        )}
      </div>

      {errMsg && (
        <div className="mt-2 rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-xs text-rose-700">
          {errMsg}
        </div>
      )}

      {/* Action Footer */}
      <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="aq-submit-btn"
            disabled={Boolean(busyAction)}
            onClick={() => void submit("answer")}
            className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white shadow-2xs transition hover:bg-indigo-700 disabled:opacity-50"
          >
            <span>{busyAction === "answer" ? "Resuming…" : "Continue Investigation →"}</span>
          </button>
          <button
            type="button"
            data-testid="aq-skip-btn"
            disabled={Boolean(busyAction)}
            onClick={() => void submit("skip_use_default")}
            className="rounded-xl border border-gray-200 bg-gray-50 px-3 py-1.5 text-xs font-medium text-gray-700 transition hover:bg-gray-100 disabled:opacity-50"
          >
            {busyAction === "skip_use_default" ? "Skipping…" : "Use Recommended Default"}
          </button>
        </div>
        <button
          type="button"
          data-testid="aq-cancel-btn"
          disabled={Boolean(busyAction)}
          onClick={() => void submit("cancel")}
          className="rounded-xl px-2.5 py-1.5 text-xs font-medium text-rose-600 transition hover:bg-rose-50 disabled:opacity-50"
        >
          Stop Turn
        </button>
      </div>
    </div>
  );
}

export function AgentDecisionReceiptsStrip({
  questions,
}: {
  questions: AgentQuestionPrompt[];
}) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const resolved = questions.filter((q) => q && q.status && q.status !== "pending");
  if (resolved.length === 0) return null;

  return (
    <div className="mt-1.5 flex flex-col gap-1.5">
      {resolved.map((q) => {
        const isOpen = expandedId === q.question_id;
        const badgeCls =
          q.status === "answered"
            ? "border-emerald-200 bg-emerald-50/80 text-emerald-900"
            : q.status === "cancelled"
              ? "border-rose-200 bg-rose-50/80 text-rose-800"
              : "border-amber-200 bg-amber-50/80 text-amber-900";
        const icon =
          q.status === "answered" ? "✓" : q.status === "cancelled" ? "✕" : "⏭";
        return (
          <div
            key={q.question_id}
            data-testid="agent-decision-receipt"
            className={`rounded-xl border px-3 py-1.5 text-xs ${badgeCls}`}
          >
            <button
              type="button"
              onClick={() => setExpandedId(isOpen ? null : q.question_id)}
              className="flex w-full items-center justify-between gap-2 text-left"
            >
              <span className="min-w-0 truncate font-medium">
                <span className="mr-1.5 font-bold">{icon}</span>
                {q.summary_receipt || `${q.title} (${q.status})`}
              </span>
              <span className="shrink-0 text-[10px] opacity-70">
                {isOpen ? "▲" : "▼"}
              </span>
            </button>
            {isOpen && (
              <div className="mt-1.5 space-y-1 border-t border-black/10 pt-1.5 text-[11px] opacity-90">
                <div className="font-semibold">{q.title}</div>
                {q.context_summary && <div>{q.context_summary}</div>}
                {q.analyst_note && (
                  <div>
                    <span className="font-semibold">Analyst note:</span> {q.analyst_note}
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
