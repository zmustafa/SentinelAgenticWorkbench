import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type SentinelWorkspace } from "../api";
import { useAuth } from "./AuthContext";
import { formatError } from "../utils/format";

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
    staleTime: 30_000,
    refetchInterval: 60_000,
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
    const list = workspacesQ.data?.workspaces ?? [];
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

  const shortName =
    (targetWorkspace.display_name || targetWorkspace.workspace_name || targetWorkspace.id).slice(
      0,
      20,
    );

  const pillLabel = isExpired
    ? "🔴 Token Expired · Refresh"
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
                <label className="mb-1 block text-[11px] font-semibold text-slate-700">
                  Paste Fresh Bearer JWT or <code className="font-mono">az account get-access-token</code> JSON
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
                  <textarea
                    rows={2}
                    value={laTokenInput}
                    onChange={(e) => setLaTokenInput(e.target.value)}
                    spellCheck={false}
                    placeholder="Optional Log Analytics scope JWT (eyJ...)"
                    className="mt-1.5 w-full rounded-xl border border-slate-300 bg-slate-950 p-2 font-mono text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-brand focus:outline-hidden"
                  />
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

              <div className="flex items-center justify-between gap-2 pt-1">
                <span className="font-mono text-[10px] text-slate-400">
                  az account get-access-token
                </span>
                <button
                  type="submit"
                  disabled={busy || !bearerInput.trim()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-brand px-3.5 py-1.5 text-xs font-bold text-white shadow-2xs hover:bg-brand/90 disabled:opacity-50"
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
