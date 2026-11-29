import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type EvidenceDiff,
  type EvidenceSnapshot,
  type EvidenceVerifySha256Response,
  type HuntQueryResponse,
} from "../api";
import { formatError, formatTimestamp } from "../utils/format";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";

const INCLUDE_OPTIONS: { key: string; label: string }[] = [
  { key: "kql", label: "Guarded KQL results" },
  { key: "incidents", label: "Sentinel alerts & entities" },
  { key: "identity", label: "Entra sign-in & MFA context" },
  { key: "findings", label: "Security & UEBA findings" },
  { key: "inventory", label: "Cloud asset / NSG inventory" },
  { key: "changes", label: "Control-plane change log" },
];

const CONTENT_TABS = ["kql", "kql_results", "incidents", "incident_alerts", "identity", "signin_logs", "ueba", "watchlist_hits", "asset_context", "inventory", "findings", "changes"];

function shortSha(s: string | undefined | null): string {
  if (!s) return "—";
  if (s.length <= 20) return s;
  return `${s.slice(0, 12)}…${s.slice(-6)}`;
}

function snapshotDigest(s: Partial<EvidenceSnapshot> | undefined | null): string {
  if (!s) return "";
  return s.sha256_digest || s.sha256 || "";
}

function snapshotTitle(s: Partial<EvidenceSnapshot> | undefined | null): string {
  if (!s) return "Snapshot";
  return s.title || s.name || "Forensic Evidence Snapshot";
}

function snapshotKql(s: Partial<EvidenceSnapshot> | undefined | null): string {
  if (!s) return "";
  return s.kql_query || s.scope?.kql_query || "";
}

function snapshotRowCount(s: Partial<EvidenceSnapshot> | undefined | null): number | null {
  if (!s) return null;
  if (typeof s.row_count === "number") return s.row_count;
  const counts = s.section_counts || {};
  if (typeof counts.kql === "number") return counts.kql;
  if (typeof counts.kql_results === "number") return counts.kql_results;
  if (typeof counts.rows === "number") return counts.rows;
  return null;
}

// ----------------------------------------------------------------- Cryptographic Verification Banner
function VerificationBanner({
  result,
  onDismiss,
}: {
  result: EvidenceVerifySha256Response;
  onDismiss?: () => void;
}) {
  return (
    <div
      className={`rounded-xl border p-3.5 text-xs shadow-2xs ${
        result.verified
          ? "border-emerald-300 bg-emerald-50/90 text-emerald-950"
          : "border-rose-300 bg-rose-50 text-rose-950"
      }`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2 font-semibold">
            <span className="text-sm">{result.verified ? "🔐✅" : "⚠️"}</span>
            <span>
              {result.verified
                ? "Cryptographic Chain-of-Custody Verified — Constant-Time SHA-256 Digest Match"
                : "Integrity Verification Failed — Stored Payload Digest Mismatch"}
            </span>
            <span
              className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${
                result.verified ? "bg-emerald-200/80 text-emerald-950" : "bg-rose-200 text-rose-950"
              }`}
            >
              {result.verified ? "VERIFIED" : "TAMPER ALERT"}
            </span>
          </div>

          <div className="mt-2 grid gap-1.5 sm:grid-cols-2">
            <div className="flex items-center gap-1.5 rounded-lg border border-black/10 bg-white/80 px-2.5 py-1.5">
              <span className="shrink-0 text-[10px] font-semibold uppercase text-gray-500">Expected:</span>
              <code className="min-w-0 flex-1 truncate font-mono text-[11px]" title={result.expected_sha256}>
                {result.expected_sha256}
              </code>
              {result.expected_sha256 && (
                <CopyButton
                  content={result.expected_sha256}
                  title="Copy expected SHA-256"
                  className="text-gray-500 hover:text-gray-900"
                />
              )}
            </div>
            <div className="flex items-center gap-1.5 rounded-lg border border-black/10 bg-white/80 px-2.5 py-1.5">
              <span className="shrink-0 text-[10px] font-semibold uppercase text-gray-500">Computed:</span>
              <code className="min-w-0 flex-1 truncate font-mono text-[11px]" title={result.computed_sha256}>
                {result.computed_sha256}
              </code>
              {result.computed_sha256 && (
                <CopyButton
                  content={result.computed_sha256}
                  title="Copy computed SHA-256"
                  className="text-gray-500 hover:text-gray-900"
                />
              )}
            </div>
          </div>

          <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[11px] opacity-85">
            <span>Sealed Rows: <b>{result.row_count ?? 0}</b></span>
            {result.captured_at && <span>· Captured UTC: <b>{formatTimestamp(result.captured_at)}</b></span>}
            <span>· Canonical UTF-8 JSON Envelope (schema v1)</span>
          </div>
        </div>

        {onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            className="rounded-sm p-1 opacity-60 hover:opacity-100"
            aria-label="Dismiss verification banner"
          >
            ✕
          </button>
        )}
      </div>
    </div>
  );
}

// ----------------------------------------------------------------- Capture KQL Evidence Snapshot Modal (M3)
function CaptureKqlModal({
  onClose,
  onCaptured,
}: {
  onClose: () => void;
  onCaptured: (digest: string, title: string) => void;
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

  const [workspaceId, setWorkspaceId] = useState("");
  const [title, setTitle] = useState("");
  const [timespan, setTimespan] = useState("24h");
  const [caseId, setCaseId] = useState("");
  const [kqlQuery, setKqlQuery] = useState(
    `AWSVPCFlow\n| where TimeGenerated > ago(24h) and SrcIpAddr == "198.51.100.77"\n| summarize Flows=count(), Bytes=sum(Bytes) by SrcIpAddr, DstIpAddr, DstPortNumber, Action`,
  );
  const [previewResult, setPreviewResult] = useState<HuntQueryResponse | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [capturing, setCapturing] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!workspaceId && workspaces.length > 0) {
      const preferred = workspaces.find((w) => w.is_default) ?? workspaces.find((w) => w.is_demo) ?? workspaces[0];
      if (preferred) setWorkspaceId(preferred.id);
    }
  }, [workspaceId, workspaces]);

  async function runPreview() {
    if (!workspaceId) {
      setErr("Select a Microsoft Sentinel workspace first.");
      return;
    }
    if (!kqlQuery.trim()) {
      setErr("Enter a KQL query to execute.");
      return;
    }
    setPreviewBusy(true);
    setErr("");
    try {
      const res = await api.huntQuery({
        workspace_id: workspaceId,
        kql: kqlQuery.trim(),
        timespan,
        max_rows: 250,
      });
      if (res.error) {
        setErr(res.error);
      } else {
        setPreviewResult(res);
      }
    } catch (e) {
      setErr(formatError(e));
    } finally {
      setPreviewBusy(false);
    }
  }

  async function captureKqlSnapshot() {
    if (!workspaceId.trim()) {
      setErr("A Sentinel workspace ID is required.");
      return;
    }
    if (!kqlQuery.trim()) {
      setErr("A KQL query is required to seal canonical chain-of-custody evidence.");
      return;
    }
    const effectiveTitle =
      title.trim() ||
      `KQL Evidence — ${kqlQuery.split("\n")[0]?.trim().slice(0, 48) || "Snapshot"}`;

    setCapturing(true);
    setErr("");
    try {
      const res = await api.captureKqlEvidence({
        workspace_id: workspaceId.trim(),
        title: effectiveTitle,
        kql_query: kqlQuery.trim(),
        timespan,
        ...(caseId ? { case_id: caseId } : {}),
        ...(previewResult
          ? {
              rows: previewResult.rows,
              columns: previewResult.columns,
            }
          : {}),
      });
      onCaptured(res.sha256_digest || res.item?.sha256_digest || res.item?.sha256 || "", effectiveTitle);
      onClose();
    } catch (e) {
      setErr(formatError(e));
    } finally {
      setCapturing(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4 backdrop-blur-[1px]" onClick={onClose}>
      <div
        className="flex max-h-[90vh] w-full max-w-2xl flex-col rounded-2xl bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b px-5 py-3.5">
          <div>
            <div className="text-sm font-semibold text-gray-900">
              📸 Capture KQL Evidence Snapshot (SHA-256 Chain of Custody)
            </div>
            <div className="text-[11px] text-gray-500">
              Executes or seals canonical UTF-8 JSON query results with an immutable SHA-256 digest encrypted at rest.
            </div>
          </div>
          <button type="button" onClick={onClose} className="rounded-lg p-1 text-gray-400 hover:bg-gray-100">
            ✕
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-5 text-xs">
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="mb-1 block font-medium text-gray-700">Sentinel Workspace *</span>
              {workspaces.length > 0 ? (
                <select
                  value={workspaceId}
                  onChange={(e) => {
                    setWorkspaceId(e.target.value);
                    setPreviewResult(null);
                  }}
                  className="w-full rounded-lg border px-2.5 py-1.5"
                >
                  <option value="">— Select Sentinel Workspace —</option>
                  {workspaces.map((w) => (
                    <option key={w.id} value={w.id}>
                      {w.display_name || w.workspace_name}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  value={workspaceId}
                  onChange={(e) => setWorkspaceId(e.target.value)}
                  placeholder="e.g. contoso-global-sec-ws"
                  className="w-full rounded-lg border px-2.5 py-1.5 font-mono"
                />
              )}
            </label>

            <label className="block">
              <span className="mb-1 block font-medium text-gray-700">Timespan Bound</span>
              <select
                value={timespan}
                onChange={(e) => {
                  setTimespan(e.target.value);
                  setPreviewResult(null);
                }}
                className="w-full rounded-lg border px-2.5 py-1.5"
              >
                <option value="1h">Last 1 hour (1h)</option>
                <option value="6h">Last 6 hours (6h)</option>
                <option value="24h">Last 24 hours (24h)</option>
                <option value="7d">Last 7 days (7d)</option>
                <option value="14d">Last 14 days (14d)</option>
                <option value="30d">Last 30 days (30d)</option>
              </select>
            </label>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="mb-1 block font-medium text-gray-700">Evidence Title *</span>
              <input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Incident #4821 — AWSVPCFlow Exfiltration Proof"
                className="w-full rounded-lg border px-2.5 py-1.5"
              />
            </label>

            <label className="block">
              <span className="mb-1 block font-medium text-gray-700">Attach to Forensic Case (Optional)</span>
              <select
                value={caseId}
                onChange={(e) => setCaseId(e.target.value)}
                className="w-full rounded-lg border px-2.5 py-1.5"
              >
                <option value="">— Standalone locker item —</option>
                {cases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.sentinel_incident_number != null ? `#${c.sentinel_incident_number} · ` : ""}
                    {c.title}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div>
            <div className="mb-1 flex items-center justify-between">
              <span className="font-medium text-gray-700">Guarded KQL Query *</span>
              <button
                type="button"
                onClick={() => void runPreview()}
                disabled={previewBusy || !workspaceId}
                className="rounded-md border border-brand/30 bg-brand/5 px-2 py-0.5 text-[11px] font-semibold text-brand hover:bg-brand/10 disabled:opacity-50"
              >
                {previewBusy ? "Running KQL…" : "▶ Preview Rows Before Sealing"}
              </button>
            </div>
            <textarea
              value={kqlQuery}
              onChange={(e) => {
                setKqlQuery(e.target.value);
                setPreviewResult(null);
              }}
              rows={5}
              placeholder="SigninLogs | where TimeGenerated > ago(24h) | take 50"
              className="w-full rounded-lg border bg-slate-950 p-3 font-mono text-xs leading-relaxed text-emerald-100 focus:border-brand focus:outline-hidden"
            />
          </div>

          {previewResult && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-[11px] text-emerald-900">
              ✓ Preview executed in <b>{previewResult.execution_ms} ms</b> ({Number(previewResult.scanned_mb ?? 0).toFixed(2)} MB scanned) —{" "}
              <b>{previewResult.row_count}</b> row(s) across <b>{previewResult.columns.length}</b> column(s) ready to seal into canonical SHA-256 envelope.
            </div>
          )}

          {err && (
            <div className="rounded-lg border border-red-200 bg-red-50 p-2.5 text-red-700">{err}</div>
          )}
        </div>

        <div className="flex items-center justify-between border-t bg-gray-50 px-5 py-3">
          <span className="text-[11px] text-gray-500">
            🔐 Encrypted at rest · Constant-time verifiable via Audit Log
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void captureKqlSnapshot()}
              disabled={capturing}
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
            >
              {capturing ? "Sealing SHA-256…" : "📸 Seal KQL Evidence Snapshot"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ----------------------------------------------------------------- Multi-Section Creator Modal
function CreatorModal({ onClose, onCreated, presetScope }: {
  onClose: () => void;
  onCreated: () => void;
  presetScope?: { kind: string; id: string };
}) {
  const [name, setName] = useState("");
  const [scopeKind, setScopeKind] = useState(presetScope?.kind || "workspace");
  const [scopeId, setScopeId] = useState(presetScope?.id || "");
  const [resourceIds, setResourceIds] = useState("");
  const [included, setIncluded] = useState<Set<string>>(new Set(["kql", "incidents", "identity"]));
  const [retention, setRetention] = useState("standard");
  const [tags, setTags] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const wsQ = useQuery({ queryKey: ["workspaces"], queryFn: api.workspaces, retry: false });
  const workspaces = wsQ.data?.workspaces ?? [];

  function toggle(k: string) {
    setIncluded((p) => { const n = new Set(p); n.has(k) ? n.delete(k) : n.add(k); return n; });
  }

  async function create() {
    setBusy(true); setErr("");
    try {
      await api.createEvidence({
        name: name || "Multi-Section Forensic Bundle",
        scope: {
          kind: scopeKind,
          id: scopeKind === "resources" ? "" : scopeId,
          resource_ids: scopeKind === "resources" ? resourceIds.split(/[\s,]+/).filter(Boolean) : [],
        },
        included: [...included],
        retention_class: retention,
        tags: tags.split(/[\s,]+/).filter(Boolean),
      });
      onCreated();
      onClose();
    } catch (e) {
      setErr(formatError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-6" onClick={onClose}>
      <div className="flex max-h-[88vh] w-full max-w-lg flex-col rounded-xl bg-white shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="text-sm font-semibold text-gray-900">🗂️ New Multi-Section Bundle</div>
          <button type="button" onClick={onClose} className="rounded-sm p-1 text-gray-400 hover:bg-gray-100">✕</button>
        </div>
        <div className="min-h-0 flex-1 space-y-3 overflow-auto p-4 text-xs">
          <label className="block"><span className="mb-1 block font-medium text-gray-700">Name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. CloudPivot Multi-Section Bundle — Incident #4821" className="w-full rounded-sm border px-2 py-1.5" /></label>
          <div className="grid grid-cols-2 gap-2">
            <label className="block"><span className="mb-1 block font-medium text-gray-700">Scope</span>
              <select value={scopeKind} onChange={(e) => setScopeKind(e.target.value)} className="w-full rounded-sm border px-2 py-1.5">
                <option value="workspace">Sentinel Workspace</option>
                <option value="case">Forensic Case ID</option>
                <option value="resources">Selected ARM / Entity IDs</option>
              </select></label>
            <label className="block"><span className="mb-1 block font-medium text-gray-700">Retention</span>
              <select value={retention} onChange={(e) => setRetention(e.target.value)} className="w-full rounded-sm border px-2 py-1.5">
                <option value="standard">Standard (90 days)</option>
                <option value="audit">Audit-class (7 years)</option>
              </select></label>
          </div>
          {scopeKind === "workspace" ? (
            <select value={scopeId} onChange={(e) => setScopeId(e.target.value)} className="w-full rounded-sm border px-2 py-1.5">
              <option value="">— pick a Sentinel workspace —</option>
              {workspaces.map((w) => <option key={w.id} value={w.id}>{w.display_name || w.workspace_name}</option>)}
            </select>
          ) : scopeKind === "case" ? (
            <input value={scopeId} onChange={(e) => setScopeId(e.target.value)} placeholder="Case ID" className="w-full rounded-sm border px-2 py-1.5" />
          ) : (
            <textarea value={resourceIds} onChange={(e) => setResourceIds(e.target.value)} placeholder="One entity or ARM id per line" className="h-20 w-full rounded-sm border px-2 py-1.5" />
          )}
          <div>
            <span className="mb-1 block font-medium text-gray-700">Include</span>
            <div className="grid grid-cols-2 gap-1">
              {INCLUDE_OPTIONS.map((o) => (
                <label key={o.key} className="flex items-center gap-1.5 text-gray-600">
                  <input type="checkbox" checked={included.has(o.key)} onChange={() => toggle(o.key)} />{o.label}
                </label>
              ))}
            </div>
          </div>
          <label className="block"><span className="mb-1 block font-medium text-gray-700">Tags</span>
            <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="comma or space separated" className="w-full rounded-sm border px-2 py-1.5" /></label>
          {err && <div className="rounded-lg border border-red-200 bg-red-50 p-2 text-red-700">{err}</div>}
        </div>
        <div className="flex items-center gap-2 border-t px-4 py-2">
          <button type="button" onClick={() => void create()} disabled={busy} className="rounded-lg bg-brand px-3 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-50">{busy ? "Capturing…" : "Capture bundle"}</button>
          <button type="button" onClick={onClose} className="rounded-lg border px-3 py-1.5 text-xs font-medium hover:bg-gray-50">Cancel</button>
        </div>
      </div>
    </div>
  );
}

// ----------------------------------------------------------------- Detail modal
function DetailModal({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const detailQ = useQuery({ queryKey: ["evidence", id], queryFn: () => api.evidenceDetail(id) });
  const [tab, setTab] = useState("");
  const [search, setSearch] = useState("");
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null);
  const [verifyRes, setVerifyRes] = useState<EvidenceVerifySha256Response | null>(null);
  const [verifying, setVerifying] = useState(false);

  const connectorsQ = useQuery({ queryKey: ["connectors"], queryFn: api.connectors });
  const ticketConnectors = (connectorsQ.data?.connectors ?? []).filter((c) => !c.disabled && ["jira", "servicenow"].includes(c.type));
  const [ticketOpen, setTicketOpen] = useState(false);

  const snap = detailQ.data?.snapshot;
  const verified = detailQ.data?.sha_verified;
  const tabsPresent = useMemo(() => {
    const inc = snap?.included ?? [];
    const matched = CONTENT_TABS.filter((t) => inc.includes(t));
    return matched.length > 0 ? matched : inc;
  }, [snap]);

  const activeTab = tab || tabsPresent[0] || "";

  const contentQ = useQuery({
    queryKey: ["evidence-content", id, activeTab],
    queryFn: () => api.evidenceContent(id, activeTab || undefined),
    enabled: !!snap,
  });

  function download(text: string, name: string) {
    const blob = new Blob([text], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = name; a.click();
    URL.revokeObjectURL(url);
  }

  async function verifyChainOfCustody() {
    setVerifying(true);
    setMsg(null);
    try {
      const r = await api.verifyEvidenceSha256(id);
      setVerifyRes(r);
    } catch (e) {
      setMsg({ text: `SHA-256 verification error: ${formatError(e)}`, ok: false });
    } finally {
      setVerifying(false);
    }
  }

  async function exportBundle() {
    try { const r = await api.exportEvidence(id); download(JSON.stringify(r.bundle, null, 2), `evidence-${id}.json`); }
    catch (e) { setMsg({ text: formatError(e), ok: false }); }
  }
  async function share() {
    try { const r = await api.shareEvidence(id); setMsg({ text: `Share link token: ${r.share.token} (expires ${formatTimestamp(r.share.expires_at)})`, ok: true }); }
    catch (e) { setMsg({ text: formatError(e), ok: false }); }
  }
  async function attachTicket(connectorId: string) {
    try {
      const r = await api.attachEvidence(id, { target: "ticket", connector_id: connectorId });
      setMsg({ text: r.ok ? `Attached to ticket${r.ticket_id ? ` ${r.ticket_id}` : ""} (SHA in body).` : r.detail || "Attach failed.", ok: !!r.ok });
      setTicketOpen(false);
      await qc.invalidateQueries({ queryKey: ["evidence", id] });
    } catch (e) { setMsg({ text: formatError(e), ok: false }); }
  }
  async function attachRca() {
    try { await api.attachEvidence(id, { target: "rca" }); setMsg({ text: "Linked to Case / RCA draft (SHA carried in the body).", ok: true }); await qc.invalidateQueries({ queryKey: ["evidence", id] }); }
    catch (e) { setMsg({ text: formatError(e), ok: false }); }
  }

  const rawContent = contentQ.data?.content;
  const contentStr = useMemo(() => {
    if (!rawContent) return "";
    const s = JSON.stringify(rawContent, null, 2);
    if (!search.trim()) return s;
    return s.split("\n").filter((l) => l.toLowerCase().includes(search.toLowerCase())).join("\n");
  }, [rawContent, search]);

  const digest = snapshotDigest(snap);
  const kql = snapshotKql(snap);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-6" onClick={onClose}>
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col rounded-xl bg-white shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between border-b px-4 py-3">
          <div className="min-w-0 flex-1">
            <div className="truncate text-sm font-semibold text-gray-900">{snapshotTitle(snap)}</div>
            {snap && (
              <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-gray-500">
                <span>{snap.scope?.kind || "workspace"}:{snap.workspace_id || snap.scope?.workspace_id || snap.scope?.id || "—"}</span>
                <span>· {formatTimestamp(snap.captured_at || snap.created_at)} by {snap.created_by || "analyst"}</span>
                <span className={`rounded-sm px-1.5 py-0.5 ${snap.retention_class === "audit" ? "bg-violet-100 text-violet-700" : "bg-gray-100 text-gray-600"}`}>
                  {snap.retention_class || "standard"}
                </span>
                {digest && (
                  <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-900" title={digest}>
                    🔐 SHA-256: {shortSha(digest)}
                    <CopyButton
                      content={digest}
                      title="Copy full SHA-256 digest"
                      className="inline-flex h-6 w-6 items-center justify-center rounded text-emerald-700 hover:bg-emerald-100 hover:text-emerald-950"
                    />
                  </span>
                )}
                {verified !== undefined && (
                  <span className={verified ? "font-semibold text-green-600" : "font-semibold text-red-600"}>
                    {verified ? "✓ verified" : "✗ tampered"}
                  </span>
                )}
              </div>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void verifyChainOfCustody()}
              disabled={verifying}
              className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800 hover:bg-emerald-100 disabled:opacity-50"
            >
              {verifying ? "Verifying…" : "🔐 Verify SHA-256 Chain of Custody"}
            </button>
            <button type="button" onClick={onClose} className="rounded-sm p-1 text-gray-400 hover:bg-gray-100">✕</button>
          </div>
        </div>

        {verifyRes && (
          <div className="border-b px-4 py-3">
            <VerificationBanner result={verifyRes} onDismiss={() => setVerifyRes(null)} />
          </div>
        )}

        {kql && (
          <div className="border-b bg-slate-950 px-4 py-2.5 font-mono text-[11px] text-emerald-200">
            <div className="mb-1 flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-400">
              <span>Sealed KQL Query</span>
              <CopyButton content={kql} title="Copy KQL" label="Copy KQL" className="inline-flex items-center gap-1 text-slate-300 hover:text-white" />
            </div>
            <pre className="whitespace-pre-wrap">{kql}</pre>
          </div>
        )}

        <div className="flex items-center gap-1 border-b px-3 text-xs">
          {tabsPresent.map((t) => (
            <button key={t} type="button" onClick={() => setTab(t)} className={`-mb-px border-b-2 px-2 py-1.5 capitalize ${activeTab === t ? "border-brand font-medium text-gray-900" : "border-transparent text-gray-500"}`}>{t}</button>
          ))}
          <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="search payload…" className="ml-auto my-1 w-44 rounded-sm border px-2 py-1" />
        </div>

        <div className="min-h-0 flex-1 overflow-auto p-3">
          {contentQ.isLoading ? <div className="py-10 text-center text-xs text-gray-400">Loading…</div> : (
            <pre className="overflow-auto rounded-sm bg-gray-900 p-3 text-[10px] leading-relaxed text-gray-100">{contentStr || "(empty section)"}</pre>
          )}
          {msg && <div className={`mt-2 rounded-lg border p-2 text-xs ${msg.ok ? "border-green-200 bg-green-50 text-green-700" : "border-red-200 bg-red-50 text-red-700"}`}>{msg.text}</div>}
        </div>

        <div className="flex flex-wrap items-center gap-2 border-t px-4 py-2">
          <button type="button" onClick={() => void attachRca()} className="rounded-lg border px-2.5 py-1 text-xs hover:bg-gray-50">📎 Attach to Case / RCA</button>
          {ticketOpen ? (
            ticketConnectors.length > 0 ? (
              <select autoFocus defaultValue="" onChange={(e) => e.target.value && void attachTicket(e.target.value)} className="rounded-sm border px-1.5 py-1 text-xs">
                <option value="" disabled>Pick connector…</option>
                {ticketConnectors.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.type})</option>)}
              </select>
            ) : <span className="text-xs text-gray-400">No Jira/ServiceNow connector</span>
          ) : (
            <button type="button" onClick={() => setTicketOpen(true)} className="rounded-lg border px-2.5 py-1 text-xs hover:bg-gray-50">🎫 Attach to ticket</button>
          )}
          <button type="button" onClick={() => void share()} className="rounded-lg border px-2.5 py-1 text-xs hover:bg-gray-50">🔗 Share read-only link</button>
          <button type="button" onClick={() => void exportBundle()} className="rounded-lg border px-2.5 py-1 text-xs hover:bg-gray-50">⬇ Export JSON</button>
        </div>
      </div>
    </div>
  );
}

// ----------------------------------------------------------------- Diff modal
function DiffModal({ a, b, onClose }: { a: string; b: string; onClose: () => void }) {
  const [typeFilter, setTypeFilter] = useState("");
  const [findingFilter, setFindingFilter] = useState("");
  const diffQ = useQuery({
    queryKey: ["evidence-diff", a, b, typeFilter, findingFilter],
    queryFn: () => api.evidenceDiff({ a, b, type_filter: typeFilter, finding_filter: findingFilter }),
  });
  const d: EvidenceDiff | undefined = diffQ.data?.diff;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-6" onClick={onClose}>
      <div className="flex max-h-[88vh] w-full max-w-3xl flex-col rounded-xl bg-white shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="text-sm font-semibold text-gray-900">⇄ Snapshot diff</div>
          <button type="button" onClick={onClose} className="rounded-sm p-1 text-gray-400 hover:bg-gray-100">✕</button>
        </div>
        <div className="border-b px-4 py-2 text-[11px] text-gray-500">
          {diffQ.data && <span>{diffQ.data.a.name} ({formatTimestamp(diffQ.data.a.created_at)}) → {diffQ.data.b.name} ({formatTimestamp(diffQ.data.b.created_at)})</span>}
          <div className="mt-1 flex gap-2">
            <input value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} placeholder="filter by resource type" className="rounded-sm border px-2 py-1" />
            <input value={findingFilter} onChange={(e) => setFindingFilter(e.target.value)} placeholder="filter by finding" className="rounded-sm border px-2 py-1" />
          </div>
        </div>
        <div className="min-h-0 flex-1 space-y-3 overflow-auto p-4 text-xs">
          {!d ? <div className="py-8 text-center text-gray-400">Computing…</div> : (
            <>
              <section>
                <div className="mb-1 font-medium text-gray-700">Inventory — +{d.inventory.counts.added} −{d.inventory.counts.removed} ~{d.inventory.counts.changed}</div>
                {d.inventory.added.map((r) => <div key={r.id} className="text-green-700">+ {r.name} <span className="text-gray-400">{r.type}</span></div>)}
                {d.inventory.removed.map((r) => <div key={r.id} className="text-red-600">− {r.name} <span className="text-gray-400">{r.type}</span></div>)}
                {d.inventory.changed.map((r) => (
                  <div key={r.id} className="text-amber-700">~ {r.name} <span className="text-gray-400">({Object.keys(r.fields).join(", ")})</span></div>
                ))}
              </section>
              <section>
                <div className="mb-1 font-medium text-gray-700">Findings — +{d.findings.counts.added} −{d.findings.counts.removed} ~{d.findings.counts.changed}</div>
                {d.findings.changed.map((f) => (
                  <div key={f.check_id} className="text-amber-700">~ {f.title}: <b>{f.from.status}</b> → <b>{f.to.status}</b></div>
                ))}
                {d.findings.added.map((f, i) => <div key={i} className="text-green-700">+ {String((f as { title?: string }).title || (f as { check_id?: string }).check_id)}</div>)}
                {d.findings.removed.map((f, i) => <div key={i} className="text-red-600">− {String((f as { title?: string }).title || (f as { check_id?: string }).check_id)}</div>)}
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ----------------------------------------------------------------- Locker page
export function EvidenceLockerPanel() {
  const qc = useQueryClient();
  const { has } = useAuth();
  const canWrite = has("evidence.write");

  const [captureKqlOpen, setCaptureKqlOpen] = useState(false);
  const [creator, setCreator] = useState(false);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [diffOpen, setDiffOpen] = useState(false);
  const [retentionFilter, setRetentionFilter] = useState("");
  const [showTrash, setShowTrash] = useState(false);
  const [busy, setBusy] = useState("");
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verificationBanner, setVerificationBanner] = useState<{
    itemId: string;
    title: string;
    result: EvidenceVerifySha256Response;
  } | null>(null);
  const [msg, setMsg] = useState<{ text: string; ok: boolean; digest?: string } | null>(null);

  const listQ = useQuery({
    queryKey: ["evidence-list", retentionFilter],
    queryFn: () => api.evidenceList(retentionFilter ? { retention_class: retentionFilter } : {}),
  });
  const trashQ = useQuery({
    queryKey: ["evidence-trash"],
    queryFn: () => api.evidenceTrash(),
    enabled: showTrash,
  });

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const demoActive = (workspacesQ.data?.workspaces ?? []).some((w) => w.is_demo);
  const snaps: EvidenceSnapshot[] = listQ.data?.snapshots ?? listQ.data?.items ?? [];
  const trashed: EvidenceSnapshot[] = trashQ.data?.snapshots ?? [];

  function toggleSel(id: string) {
    setSelected((p) => { if (p.includes(id)) return p.filter((x) => x !== id); return [...p, id].slice(-2); });
  }
  async function seedDemo() {
    try {
      await api.seedEvidenceDemo();
      await qc.invalidateQueries({ queryKey: ["evidence-list"] });
    } catch (e) {
      setMsg({ text: formatError(e), ok: false });
    }
  }
  async function refreshAll() {
    await qc.invalidateQueries({ queryKey: ["evidence-list"] });
    await qc.invalidateQueries({ queryKey: ["evidence-trash"] });
    await qc.invalidateQueries({ queryKey: ["evidence"] });
  }
  async function verifyItem(s: EvidenceSnapshot) {
    setVerifyingId(s.id);
    setMsg(null);
    try {
      const res = await api.verifyEvidenceSha256(s.id);
      setVerificationBanner({
        itemId: s.id,
        title: snapshotTitle(s),
        result: res,
      });
    } catch (e) {
      setMsg({ text: `SHA-256 verification failed: ${formatError(e)}`, ok: false });
    } finally {
      setVerifyingId(null);
    }
  }
  async function deleteSnap(id: string) {
    setBusy(id); setMsg(null);
    try {
      await api.deleteEvidence(id);
      setSelected((p) => p.filter((x) => x !== id));
      await refreshAll();
      setMsg({ text: "Moved to Trash.", ok: true });
    } catch { setMsg({ text: "Delete failed.", ok: false }); } finally { setBusy(""); }
  }
  async function restoreSnap(id: string) {
    setBusy(id); setMsg(null);
    try { await api.restoreEvidence(id); await refreshAll(); setMsg({ text: "Restored.", ok: true }); }
    catch { setMsg({ text: "Restore failed.", ok: false }); } finally { setBusy(""); }
  }
  async function purgeSnap(id: string) {
    if (!window.confirm("Permanently delete this snapshot? This cannot be undone.")) return;
    setBusy(id); setMsg(null);
    try { await api.purgeEvidence(id); await refreshAll(); setMsg({ text: "Permanently deleted.", ok: true }); }
    catch { setMsg({ text: "Delete failed.", ok: false }); } finally { setBusy(""); }
  }
  async function emptyTrash() {
    if (!window.confirm(`Permanently delete all ${trashed.length} snapshot(s) in Trash? This cannot be undone.`)) return;
    setBusy("empty"); setMsg(null);
    try { const r = await api.emptyEvidenceTrash(); await refreshAll(); setMsg({ text: `Emptied Trash (${r.purged}).`, ok: true }); }
    catch { setMsg({ text: "Empty trash failed.", ok: false }); } finally { setBusy(""); }
  }

  return (
    <div className="flex h-full flex-col overflow-hidden bg-gray-50">
      <div className="border-b bg-white px-6 py-3.5">
        <div className="flex flex-wrap items-center gap-3">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold text-gray-900">
              <span>🗄️</span>
              <span>SHA-256 Evidence Locker{showTrash ? " — Trash" : ""}</span>
            </h1>
            <p className="text-xs text-gray-500">
              Tamper-evident KQL query &amp; investigation snapshots — canonical JSON envelopes sealed with verifiable SHA-256 digests.
            </p>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {!showTrash && (
              <>
                <select value={retentionFilter} onChange={(e) => setRetentionFilter(e.target.value)} className="rounded-lg border px-2 py-1.5 text-xs">
                  <option value="">All retention</option>
                  <option value="standard">Standard</option>
                  <option value="audit">Audit-class</option>
                </select>
                {selected.length === 2 && (
                  <button type="button" onClick={() => setDiffOpen(true)} className="rounded-lg border bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50">
                    ⇄ Diff selected
                  </button>
                )}
                {canWrite && (
                  <>
                    {demoActive && (
                      <button
                        type="button"
                        onClick={() => void seedDemo()}
                        className="rounded-lg border bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
                      >
                        Seed demo
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setCreator(true)}
                      className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
                    >
                      + Multi-Section Bundle
                    </button>
                    <button
                      type="button"
                      onClick={() => setCaptureKqlOpen(true)}
                      className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white shadow-2xs hover:bg-brand/90"
                    >
                      📸 Capture KQL Evidence Snapshot
                    </button>
                  </>
                )}
              </>
            )}
            <button type="button" onClick={() => setShowTrash((v) => !v)} className={`rounded-lg border px-3 py-1.5 text-xs font-medium ${showTrash ? "bg-gray-900 text-white" : "bg-white text-gray-700 hover:bg-gray-50"}`}>
              🗑 {showTrash ? "Back to locker" : "Trash"}
            </button>
          </div>
        </div>

        {msg && (
          <div className={`mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${msg.ok ? "border-emerald-200 bg-emerald-50 text-emerald-900" : "border-red-200 bg-red-50 text-red-700"}`}>
            <div className="flex flex-wrap items-center gap-2">
              <span>{msg.text}</span>
              {msg.digest && (
                <>
                  <code className="rounded-sm bg-emerald-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-950" title={msg.digest}>
                    SHA-256: {shortSha(msg.digest)}
                  </code>
                  <CopyButton content={msg.digest} title="Copy SHA-256" label="Copy" className="inline-flex items-center gap-1 rounded-sm border border-emerald-300 bg-white px-1.5 py-0.5 text-[10px] font-medium text-emerald-800" />
                </>
              )}
            </div>
            <button type="button" onClick={() => setMsg(null)} className="opacity-60 hover:opacity-100">✕</button>
          </div>
        )}

        {verificationBanner && !showTrash && (
          <div className="mt-3">
            <div className="mb-1 text-[11px] font-medium text-gray-600">
              Verification report for <b>{verificationBanner.title}</b>:
            </div>
            <VerificationBanner
              result={verificationBanner.result}
              onDismiss={() => setVerificationBanner(null)}
            />
          </div>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-auto px-6 py-4">
        {showTrash ? (
          trashQ.isLoading ? <div className="py-16 text-center text-sm text-gray-400">Loading…</div> :
          trashed.length === 0 ? <div className="py-16 text-center text-sm text-gray-400">Trash is empty.</div> : (
            <div className="mx-auto max-w-6xl space-y-2">
              <div className="flex items-center justify-between">
                <div className="text-xs text-gray-500">{trashed.length} snapshot(s) in Trash. Restore brings them back; deleting forever removes the hash-stamped blob.</div>
                <button type="button" onClick={() => void emptyTrash()} disabled={busy === "empty"} className="rounded-lg border border-red-300 px-3 py-1.5 text-xs font-medium text-red-600 hover:bg-red-50 disabled:opacity-50">Empty Trash</button>
              </div>
              {trashed.map((s: EvidenceSnapshot) => {
                const digest = snapshotDigest(s);
                return (
                  <div key={s.id} className="flex items-center gap-3 rounded-xl border bg-white px-4 py-3">
                    <span className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-medium text-gray-900">{snapshotTitle(s)}</span>
                        {s.demo && <span className="rounded-sm bg-indigo-50 px-1.5 py-0.5 text-[10px] text-indigo-700">demo</span>}
                        <span className={`rounded-sm px-1.5 py-0.5 text-[10px] ${s.retention_class === "audit" ? "bg-violet-100 text-violet-700" : "bg-gray-100 text-gray-600"}`}>{s.retention_class || "standard"}</span>
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-gray-500">
                        <span>{s.scope?.kind || "workspace"}:{s.workspace_id || s.scope?.id || "—"}</span>
                        <span className="font-mono" title={digest}>SHA {shortSha(digest)}</span>
                        {s.deleted_at && <span>· trashed {formatTimestamp(s.deleted_at)}{s.deleted_by ? ` by ${s.deleted_by}` : ""}</span>}
                      </div>
                    </span>
                    <button type="button" onClick={() => void restoreSnap(s.id)} disabled={busy === s.id} className="rounded-lg border px-2.5 py-1 text-xs hover:bg-gray-50 disabled:opacity-50">↩ Restore</button>
                    <button type="button" onClick={() => void purgeSnap(s.id)} disabled={busy === s.id} className="rounded-lg border border-red-200 px-2.5 py-1 text-xs text-red-600 hover:bg-red-50 disabled:opacity-50">Delete forever</button>
                  </div>
                );
              })}
            </div>
          )
        ) : listQ.isLoading ? (
          <div className="py-16 text-center text-sm text-gray-400">Loading…</div>
        ) : snaps.length === 0 ? (
          <div className="mx-auto max-w-xl rounded-2xl border bg-white p-8 text-center shadow-2xs">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-brand/10 text-2xl">
              🔐
            </div>
            <h2 className="mt-3 text-base font-semibold text-gray-900">No Forensic Evidence Snapshots Yet</h2>
            <p className="mt-1 text-xs leading-relaxed text-gray-500">
              Capture a guarded KQL query snapshot here (or click <b>📌 Pin to Evidence Locker</b> inside Hunt Chat or the KQL Workbench) to seal results with a verifiable SHA-256 chain-of-custody digest.
            </p>
            {canWrite && (
              <div className="mt-4 flex flex-wrap justify-center gap-2">
                <button
                  type="button"
                  onClick={() => setCaptureKqlOpen(true)}
                  className="rounded-lg bg-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand/90"
                >
                  📸 Capture KQL Evidence Snapshot
                </button>
                <button
                  type="button"
                  onClick={() => void seedDemo()}
                  className="rounded-lg border px-3.5 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
                >
                  Seed Demo Snapshots
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="mx-auto max-w-6xl space-y-2.5">
            {selected.length > 0 && (
              <div className="text-xs text-gray-500">
                {selected.length} selected {selected.length === 2 ? "(ready to diff)" : "(pick 2 to diff)"}
              </div>
            )}
            {snaps.map((s: EvidenceSnapshot) => {
              const digest = snapshotDigest(s);
              const kql = snapshotKql(s);
              const rowCnt = snapshotRowCount(s);
              const wsLabel = s.workspace_id || s.scope?.workspace_id || s.scope?.id || "—";
              const linkedCaseId = s.case_id || s.scope?.case_id || (s.scope?.kind === "case" ? s.scope.id : "");

              return (
                <div
                  key={s.id}
                  className={`flex flex-wrap items-center gap-3 rounded-xl border bg-white px-4 py-3 shadow-2xs transition hover:border-gray-300 ${
                    selected.includes(s.id) ? "ring-2 ring-brand" : ""
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={selected.includes(s.id)}
                    onChange={() => toggleSel(s.id)}
                    aria-label={`Select ${snapshotTitle(s)}`}
                  />

                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setDetailId(s.id)}
                        className="truncate text-left text-sm font-semibold text-gray-900 hover:text-brand"
                      >
                        {snapshotTitle(s)}
                      </button>

                      {(kql || (s.included ?? []).some((i) => i.startsWith("kql"))) && (
                        <span className="rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 text-[10px] font-semibold text-sky-800">
                          ⚡ KQL Snapshot
                        </span>
                      )}

                      {digest && (
                        <span
                          className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-900"
                          title={`SHA-256: ${digest}`}
                        >
                          <span>sha256:{shortSha(digest)}</span>
                          <CopyButton
                            content={digest}
                            title="Copy full SHA-256 digest"
                            className="inline-flex h-6 w-6 items-center justify-center rounded text-emerald-700 hover:bg-emerald-100 hover:text-emerald-950"
                          />
                        </span>
                      )}

                      {rowCnt !== null && (
                        <span className="rounded-full bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-medium text-slate-700">
                          {rowCnt.toLocaleString()} rows
                        </span>
                      )}

                      {s.demo && (
                        <span className="rounded-sm bg-indigo-50 px-1.5 py-0.5 text-[10px] text-indigo-700">demo</span>
                      )}
                      <span
                        className={`rounded-sm px-1.5 py-0.5 text-[10px] ${
                          s.retention_class === "audit" ? "bg-violet-100 text-violet-700" : "bg-gray-100 text-gray-600"
                        }`}
                      >
                        {s.retention_class || "standard"}
                      </span>
                    </div>

                    {kql && (
                      <div className="mt-1 truncate rounded-md bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-emerald-200">
                        {kql.replace(/\s+/g, " ")}
                      </div>
                    )}

                    <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-gray-500">
                      <span>{s.scope?.kind || "workspace"}:{wsLabel}</span>
                      <span>· {formatTimestamp(s.captured_at || s.created_at)} by {s.created_by || "analyst"}</span>
                      {linkedCaseId && (
                        <Link
                          to={`/cases/${encodeURIComponent(linkedCaseId)}`}
                          className="font-medium text-brand hover:underline"
                        >
                          · 🗂️ Case {linkedCaseId.slice(0, 8)}
                        </Link>
                      )}
                      {(s.included ?? []).map((i) => (
                        <span key={i} className="rounded-sm bg-gray-100 px-1 py-0.5 text-[10px]">{i}</span>
                      ))}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void verifyItem(s)}
                      disabled={verifyingId === s.id}
                      className="rounded-lg border border-emerald-300 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-800 transition hover:bg-emerald-100 disabled:opacity-50"
                    >
                      {verifyingId === s.id ? "Verifying…" : "🔐 Verify SHA-256 Chain of Custody"}
                    </button>

                    <button
                      type="button"
                      onClick={() => setDetailId(s.id)}
                      className="rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                    >
                      Inspect
                    </button>

                    {(s.attachments?.length ?? 0) > 0 && (
                      <span className="text-[11px] text-gray-400">{s.attachments.length} attach</span>
                    )}

                    {canWrite && (
                      <button
                        type="button"
                        onClick={() => void deleteSnap(s.id)}
                        disabled={busy === s.id}
                        title="Move to Trash"
                        className="rounded-lg border border-red-200 px-2 py-1 text-xs text-red-600 hover:bg-red-50 disabled:opacity-50"
                      >
                        🗑
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {captureKqlOpen && (
        <CaptureKqlModal
          onClose={() => setCaptureKqlOpen(false)}
          onCaptured={(digest, capturedTitle) => {
            setMsg({
              text: `Sealed "${capturedTitle}" into the SHA-256 Evidence Locker.`,
              ok: true,
              digest,
            });
            void refreshAll();
          }}
        />
      )}
      {creator && (
        <CreatorModal
          onClose={() => setCreator(false)}
          onCreated={() => void refreshAll()}
        />
      )}
      {detailId && <DetailModal id={detailId} onClose={() => setDetailId(null)} />}
      {diffOpen && selected.length === 2 && <DiffModal a={selected[0]} b={selected[1]} onClose={() => setDiffOpen(false)} />}
    </div>
  );
}

export default EvidenceLockerPanel;
