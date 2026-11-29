import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type SentinelWorkspace } from "../api";
import { useAuth } from "./AuthContext";
import { formatError } from "../utils/format";

const ARM_TOKEN_CMD = "az account get-access-token --query accessToken -o tsv";
const LA_TOKEN_CMD = "az account get-access-token --resource https://api.loganalytics.io --query accessToken -o tsv";

async function copyTextSafe(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "true");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  document.body.removeChild(ta);
}

function TinyCopyCommandButton({
  command,
  showCommandText = false,
  title,
}: {
  command: string;
  showCommandText?: boolean;
  title?: string;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  async function onCopy() {
    try {
      await copyTextSafe(command);
      setCopied(true);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => {
        setCopied(false);
        timerRef.current = null;
      }, 1600);
    } catch {
      // Ignore clipboard rejection
    }
  }

  if (showCommandText) {
    return (
      <div className="inline-flex max-w-full min-w-0 items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-1.5 py-0.5">
        <code title={command} className="min-w-0 truncate font-mono text-[10px] text-slate-600">{command}</code>
        <button
          type="button"
          onClick={() => void onCopy()}
          title={title ?? `Copy "${command}"`}
          aria-label={title ?? `Copy command ${command}`}
          className="inline-flex h-4.5 w-4.5 shrink-0 items-center justify-center rounded-xs text-slate-400 transition hover:bg-slate-200/70 hover:text-slate-700"
        >
          {copied ? (
            <svg className="h-3 w-3 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.2">
              <path d="M4.5 10.5l3.5 3.5L15.5 6.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          ) : (
            <svg className="h-3 w-3" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.7">
              <rect x="7" y="7" width="9" height="9" rx="1.5" />
              <path d="M4 13V4.5A1.5 1.5 0 015.5 3H13" strokeLinecap="round" />
            </svg>
          )}
        </button>
      </div>
    );
  }

  return (
    <button
      type="button"
      onClick={() => void onCopy()}
      title={title ?? `Copy "${command}"`}
      aria-label={title ?? `Copy command ${command}`}
      className="inline-flex h-4.5 w-4.5 items-center justify-center rounded-xs border border-slate-200 bg-slate-50 align-middle text-slate-500 transition hover:border-slate-300 hover:bg-slate-100 hover:text-slate-800"
    >
      {copied ? (
        <svg className="h-2.5 w-2.5 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.3">
          <path d="M4.5 10.5l3.5 3.5L15.5 6.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ) : (
        <svg className="h-2.5 w-2.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
          <rect x="7" y="7" width="9" height="9" rx="1.5" />
          <path d="M4 13V4.5A1.5 1.5 0 015.5 3H13" strokeLinecap="round" />
        </svg>
      )}
    </button>
  );
}

function computeLiveMinutesRemaining(ws: SentinelWorkspace, nowMs: number): number | null {
  if (ws.token_expires_at) {
    const expMs = Date.parse(ws.token_expires_at);
    if (Number.isFinite(expMs)) {
      const diffSec = Math.floor((expMs - nowMs) / 1000);
      if (diffSec <= 0) return 0;
      return Math.max(1, Math.floor(diffSec / 60));
    }
  }
  if (typeof ws.token_minutes_remaining === "number") {
    return ws.token_minutes_remaining;
  }
  return null;
}

export function TokenStatusPill() {
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();
  const canManage = isAdmin || has("connections.manage");

  const [open, setOpen] = useState(false);
  const [bearerInput, setBearerInput] = useState("");
  const [laTokenInput, setLaTokenInput] = useState("");
  const [showLaInput, setShowLaInput] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState("");
  const [okMsg, setOkMsg] = useState("");
  const [nowMs, setNowMs] = useState(() => Date.now());
  const rootRef = useRef<HTMLDivElement>(null);

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
    retry: false,
  });

  useEffect(() => {
    const t = window.setInterval(() => setNowMs(Date.now()), 30_000);
    return () => window.clearInterval(t);
  }, []);

  useEffect(() => {
    if (!open) return;
    function onDocClick(e: MouseEvent) {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    document.addEventListener("mousedown", onDocClick);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const targetWorkspace = useMemo<SentinelWorkspace | null>(() => {
    const list = (workspacesQ.data?.workspaces ?? []).filter((w) => !w.disabled);
    if (list.length === 0) return null;
    const isTokenMode = (w: SentinelWorkspace) =>
      w.auth_mode === "bearer_token" || w.auth_mode === "az_cli_token";
    const defWs = list.find((w) => w.is_default);
    if (defWs && isTokenMode(defWs)) return defWs;
    return list.find(isTokenMode) ?? null;
  }, [workspacesQ.data?.workspaces]);

  if (!targetWorkspace) return null;

  const mins = computeLiveMinutesRemaining(targetWorkspace, nowMs);
  const isExpired =
    Boolean(targetWorkspace.token_expired) ||
    mins === 0 ||
    (mins === null && !targetWorkspace.has_bearer_token);
  const isWarning = !isExpired && mins !== null && mins < 15;

  const rawDisplayName =
    targetWorkspace.display_name || targetWorkspace.workspace_name || targetWorkspace.id;
  const shortName =
    rawDisplayName.length > 26
      ? `${rawDisplayName.slice(0, 25).trimEnd()}…`
      : rawDisplayName;
  const veryShortName =
    rawDisplayName.length > 16
      ? `${rawDisplayName.slice(0, 15).trimEnd()}…`
      : rawDisplayName;

  const pillLabel = isExpired
    ? `🔴 ${veryShortName} · Token Expired`
    : isWarning
      ? `⚠️ Token · ${mins}m left`
      : `🔑 ${shortName}${mins !== null ? ` · ${mins}m left` : ""}`;

  const pillClasses = isExpired
    ? "border-rose-400/60 bg-rose-500/25 text-rose-100 hover:bg-rose-500/35"
    : isWarning
      ? "border-amber-400/60 bg-amber-500/25 text-amber-100 hover:bg-amber-500/35"
      : "border-emerald-400/40 bg-emerald-500/20 text-emerald-100 hover:bg-emerald-500/30";

  async function handleRefresh(e: React.FormEvent) {
    e.preventDefault();
    if (!targetWorkspace || !bearerInput.trim()) return;
    setBusy(true);
    setErrMsg("");
    setOkMsg("");
    try {
      const res = await api.refreshWorkspaceToken(targetWorkspace.id, {
        bearer_token: bearerInput.trim(),
        ...(laTokenInput.trim() ? { log_analytics_token: laTokenInput.trim() } : {}),
      });
      qc.setQueryData<{ workspaces: SentinelWorkspace[] }>(["workspaces"], (prev) => {
        if (!prev?.workspaces) return { workspaces: [res.workspace] };
        return {
          ...prev,
          workspaces: prev.workspaces.map((w) => (w.id === res.workspace.id ? res.workspace : w)),
        };
      });
      void qc.invalidateQueries({ queryKey: ["workspaces"] });
      setNowMs(Date.now());
      setBearerInput("");
      setLaTokenInput("");
      setOkMsg(
        `Token refreshed${res.token_minutes_remaining != null ? ` (${res.token_minutes_remaining}m remaining)` : ""}.`,
      );
      setTimeout(() => {
        setOpen(false);
        setOkMsg("");
      }, 900);
    } catch (err) {
      setErrMsg(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        onClick={() => {
          setOpen((v) => !v);
          setErrMsg("");
          setOkMsg("");
        }}
        title={`Sentinel token status for ${targetWorkspace.display_name || targetWorkspace.workspace_name} — click to refresh`}
        className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold transition ${pillClasses}`}
      >
        <span className="truncate max-w-[220px]">{pillLabel}</span>
      </button>

      {open && (
        <div className="absolute right-0 top-full z-50 mt-2 w-96 rounded-2xl border border-slate-200 bg-white p-4 text-slate-900 shadow-2xl">
          <div className="flex items-start justify-between gap-2 border-b border-slate-100 pb-2.5">
            <div className="min-w-0">
              <div className="truncate text-xs font-bold text-slate-900">
                {targetWorkspace.display_name || targetWorkspace.workspace_name}
              </div>
              <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                mode: {targetWorkspace.auth_mode}
                {targetWorkspace.token_upn ? ` · ${targetWorkspace.token_upn}` : ""}
              </div>
              {targetWorkspace.token_expires_at && (
                <div className="font-mono text-[10px] text-slate-400">
                  expires: {targetWorkspace.token_expires_at}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="rounded-md p-1 text-xs text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            >
              ✕
            </button>
          </div>

          {!canManage ? (
            <div className="mt-3 rounded-xl border border-amber-200 bg-amber-50 p-2.5 text-xs text-amber-900">
              Your active role requires <code className="font-mono">connections.manage</code> to rotate workspace tokens.
            </div>
          ) : (
            <form onSubmit={(e) => void handleRefresh(e)} className="mt-3 space-y-2.5 text-xs">
              <div>
                <label className="mb-1 flex items-center gap-1 text-[11px] font-semibold text-slate-700">
                  <span>
                    Paste Fresh Bearer JWT or <code className="font-mono">az account get-access-token</code> JSON
                  </span>
                  <TinyCopyCommandButton
                    command={ARM_TOKEN_CMD}
                    title={`Copy "${ARM_TOKEN_CMD}"`}
                  />
                </label>
                <textarea
                  rows={3}
                  value={bearerInput}
                  onChange={(e) => setBearerInput(e.target.value)}
                  spellCheck={false}
                  placeholder={'eyJ0eXAiOiJKV1QiLCJhbGciOi... or {"accessToken": "eyJ..."}'}
                  className="w-full rounded-xl border border-slate-300 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-brand focus:outline-hidden"
                />
              </div>

              <div>
                <button
                  type="button"
                  onClick={() => setShowLaInput((v) => !v)}
                  className="text-[11px] font-medium text-brand hover:underline"
                >
                  {showLaInput ? "− Hide" : "+ Optional"} separate Log Analytics token (`https://api.loganalytics.io`)
                </button>
                {showLaInput && (
                  <div className="mt-1.5 space-y-1.5">
                    <TinyCopyCommandButton
                      command={LA_TOKEN_CMD}
                      showCommandText
                      title="Copy Log Analytics token CLI command"
                    />
                    <textarea
                      rows={2}
                      value={laTokenInput}
                      onChange={(e) => setLaTokenInput(e.target.value)}
                      spellCheck={false}
                      placeholder="Optional Log Analytics scope JWT (eyJ...)"
                      className="w-full rounded-xl border border-slate-300 bg-slate-950 p-2 font-mono text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-brand focus:outline-hidden"
                    />
                  </div>
                )}
              </div>

              {errMsg && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-700">
                  ⚠ {errMsg}
                </div>
              )}
              {okMsg && (
                <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] font-semibold text-emerald-800">
                  ✓ {okMsg}
                </div>
              )}

              <div className="flex min-w-0 items-center justify-between gap-2 pt-1">
                <TinyCopyCommandButton
                  command={ARM_TOKEN_CMD}
                  showCommandText
                  title={`Copy "${ARM_TOKEN_CMD}"`}
                />
                <button
                  type="submit"
                  disabled={busy || !bearerInput.trim()}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-brand px-3.5 py-1.5 text-xs font-bold text-white shadow-2xs hover:bg-brand/90 disabled:opacity-50"
                >
                  <span>{busy ? "Refreshing…" : "↻ Refresh Token"}</span>
                </button>
              </div>
            </form>
          )}
        </div>
      )}
    </div>
  );
}
