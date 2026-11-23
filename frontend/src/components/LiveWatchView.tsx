import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type LiveWatchCampaign,
  type LiveWatchFinding,
  type LiveWatchPollResponse,
  type SentinelWorkspace,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { formatError, formatTimestamp } from "../utils/format";

type AutoPollOption = 0 | 60 | 120 | 300;
type LookbackOption = "delta" | 15 | 60 | 360 | 1440;

const AUTO_POLL_OPTIONS: { label: string; seconds: AutoPollOption }[] = [
  { label: "Off", seconds: 0 },
  { label: "1m", seconds: 60 },
  { label: "2m", seconds: 120 },
  { label: "5m", seconds: 300 },
];

const LOOKBACK_OPTIONS: { label: string; value: LookbackOption; minutes?: number }[] = [
  { label: "Since Last Poll", value: "delta" },
  { label: "15m", value: 15, minutes: 15 },
  { label: "1h", value: 60, minutes: 60 },
  { label: "6h", value: 360, minutes: 360 },
  { label: "24h", value: 1440, minutes: 1440 },
];

function splitEntityInput(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
}

function severityMeta(sevRaw: string | undefined): {
  label: string;
  badgeCls: string;
  borderCls: string;
} {
  const s = (sevRaw ?? "info").toLowerCase();
  if (s === "critical") {
    return {
      label: "CRITICAL",
      badgeCls: "border-rose-300 bg-rose-100 text-rose-900",
      borderCls: "border-rose-300 bg-white",
    };
  }
  if (s === "high") {
    return {
      label: "HIGH",
      badgeCls: "border-amber-300 bg-amber-100 text-amber-900",
      borderCls: "border-amber-300 bg-white",
    };
  }
  if (s === "medium") {
    return {
      label: "MEDIUM",
      badgeCls: "border-sky-300 bg-sky-100 text-sky-900",
      borderCls: "border-sky-200 bg-white",
    };
  }
  return {
    label: s.toUpperCase(),
    badgeCls: "border-slate-300 bg-slate-100 text-slate-800",
    borderCls: "border-slate-200 bg-white",
  };
}

function categoryMeta(catRaw: string | undefined): { label: string; icon: string } {
  const c = (catRaw ?? "").toLowerCase();
  if (c.includes("process")) return { label: "Process & Shell Execution", icon: "💻" };
  if (c.includes("alert")) return { label: "Security Alerts", icon: "🚨" };
  if (c.includes("identity") || c.includes("token")) return { label: "Identity & Token Replay", icon: "🔐" };
  if (c.includes("cloud")) return { label: "Cloud Control Plane", icon: "☁️" };
  if (c.includes("perimeter") || c.includes("network")) return { label: "Perimeter / Firewall / WAF", icon: "🌐" };
  return { label: catRaw ? catRaw.replace(/_/g, " ") : "Telemetry Wave", icon: "📡" };
}

function waveBannerMeta(statusRaw: string | undefined): {
  headline: string;
  subtitle: string;
  containerCls: string;
  pillCls: string;
} {
  const s = (statusRaw ?? "never_polled").toLowerCase();
  if (s === "critical_wave") {
    return {
      headline: "🔴 Critical Active Wave Detected",
      subtitle:
        "High-confidence adversary activity observed across watched hosts, accounts, or C2 infrastructure in the active poll window.",
      containerCls: "border-rose-500/60 bg-linear-to-r from-rose-950 via-slate-950 to-rose-950/90 text-white",
      pillCls: "border-rose-400/50 bg-rose-500/25 text-rose-100",
    };
  }
  if (s === "activity_detected") {
    return {
      headline: "🟠 Activity Detected",
      subtitle:
        "New telemetry events matched watched campaign entities — inspect delta findings and verify whether containment holds.",
      containerCls: "border-amber-500/60 bg-linear-to-r from-amber-950 via-slate-950 to-slate-900 text-white",
      pillCls: "border-amber-400/50 bg-amber-500/25 text-amber-100",
    };
  }
  if (s === "quiet") {
    return {
      headline: "🟢 Quiet Since Last Poll",
      subtitle:
        "Zero new suspicious process, identity, cloud control-plane, or perimeter events matched watched entities in this window.",
      containerCls: "border-emerald-500/50 bg-linear-to-r from-emerald-950 via-slate-950 to-slate-900 text-white",
      pillCls: "border-emerald-400/40 bg-emerald-500/20 text-emerald-100",
    };
  }
  return {
    headline: "📡 Campaign Armed · Ready for First Wave Poll",
    subtitle:
      "Click Check Delta Since Last Poll or enable the Auto-Poll Timer to sweep all 5 Sentinel telemetry planes.",
    containerCls: "border-slate-700 bg-linear-to-r from-slate-950 via-slate-900 to-slate-950 text-white",
    pillCls: "border-cyan-400/40 bg-cyan-500/20 text-cyan-100",
  };
}

export function LiveWatchPanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();
  const canWrite = isAdmin || has("cases.write");
  const canDemo = isAdmin || has("demo.manage") || has("connections.manage");

  const [selectedCampaignId, setSelectedCampaignId] = useState<string>("");
  const [lookback, setLookback] = useState<LookbackOption>("delta");
  const [autoPollSec, setAutoPollSec] = useState<AutoPollOption>(0);
  const [secondsRemaining, setSecondsRemaining] = useState<number>(0);

  const [polling, setPolling] = useState<boolean>(false);
  const [pollError, setPollError] = useState<string>("");
  const [pollResultsByCampaign, setPollResultsByCampaign] = useState<
    Record<string, LiveWatchPollResponse>
  >({});

  // Create / Edit modal state
  const [modalOpen, setModalOpen] = useState<boolean>(false);
  const [editingCampaignId, setEditingCampaignId] = useState<string | null>(null);
  const [formName, setFormName] = useState<string>("");
  const [formDescription, setFormDescription] = useState<string>("");
  const [formWorkspaceId, setFormWorkspaceId] = useState<string>("");
  const [formHosts, setFormHosts] = useState<string>("");
  const [formAccounts, setFormAccounts] = useState<string>("");
  const [formIps, setFormIps] = useState<string>("");
  const [savingCampaign, setSavingCampaign] = useState<boolean>(false);
  const [modalError, setModalError] = useState<string>("");
  const [deletingBusy, setDeletingBusy] = useState<boolean>(false);
  const [loadingDemo, setLoadingDemo] = useState<boolean>(false);

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const workspaces: SentinelWorkspace[] = workspacesQ.data?.workspaces ?? [];

  const campaignsQ = useQuery({
    queryKey: ["liveWatchCampaigns"],
    queryFn: () => api.liveWatchCampaigns(),
    staleTime: 15_000,
    retry: false,
  });
  const campaigns: LiveWatchCampaign[] = campaignsQ.data?.campaigns ?? [];

  useEffect(() => {
    if (campaigns.length > 0 && (!selectedCampaignId || !campaigns.some((c) => c.id === selectedCampaignId))) {
      setSelectedCampaignId(campaigns[0].id);
    }
  }, [campaigns, selectedCampaignId]);

  const activeCampaign = useMemo(
    () => campaigns.find((c) => c.id === selectedCampaignId) ?? campaigns[0] ?? null,
    [campaigns, selectedCampaignId],
  );

  const runPoll = useCallback(
    async (campaign: LiveWatchCampaign, overrideWindowMinutes?: number) => {
      if (polling) return;
      setPolling(true);
      setPollError("");
      try {
        const req =
          overrideWindowMinutes !== undefined
            ? { window_minutes: overrideWindowMinutes }
            : lookback === "delta"
              ? campaign.last_polled_at_utc
                ? { since_utc: campaign.last_polled_at_utc }
                : {}
              : { window_minutes: lookback };

        const res = await api.pollLiveWatchCampaign(campaign.id, req);
        setPollResultsByCampaign((prev) => ({ ...prev, [campaign.id]: res }));
        if (autoPollSec > 0) {
          setSecondsRemaining(autoPollSec);
        }
        await qc.invalidateQueries({ queryKey: ["liveWatchCampaigns"] });
      } catch (err) {
        setPollError(formatError(err));
      } finally {
        setPolling(false);
      }
    },
    [autoPollSec, lookback, polling, qc],
  );

  // Reset countdown when autoPollSec changes
  useEffect(() => {
    setSecondsRemaining(autoPollSec);
  }, [autoPollSec]);

  // 1-second live ticking countdown for Auto-Poll Timer
  useEffect(() => {
    if (autoPollSec <= 0 || !activeCampaign) return;
    const timer = window.setInterval(() => {
      setSecondsRemaining((prev) => {
        if (prev <= 1) {
          if (!polling) {
            void runPoll(activeCampaign);
          }
          return autoPollSec;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [activeCampaign, autoPollSec, polling, runPoll]);

  function openCreateModal() {
    const defWs =
      activeCampaign?.workspace_id ||
      workspaces.find((w) => w.is_default)?.id ||
      workspaces[0]?.id ||
      "contoso-global-sec-ws";
    setEditingCampaignId(null);
    setFormName("");
    setFormDescription("");
    setFormWorkspaceId(defWs);
    setFormHosts("prod-api-worker-02, vm-jump-01");
    setFormAccounts("alex@contoso.com, arn:aws:iam::123456789012:role/ProdWorkerRole");
    setFormIps("198.51.100.77");
    setModalError("");
    setModalOpen(true);
  }

  function openEditModal(campaign: LiveWatchCampaign) {
    setEditingCampaignId(campaign.id);
    setFormName(campaign.name);
    setFormDescription(campaign.description ?? "");
    setFormWorkspaceId(campaign.workspace_id);
    setFormHosts((campaign.watched_hosts ?? []).join(", "));
    setFormAccounts((campaign.watched_accounts ?? []).join(", "));
    setFormIps((campaign.watched_ips ?? []).join(", "));
    setModalError("");
    setModalOpen(true);
  }

  async function handleSaveCampaign(e: React.FormEvent) {
    e.preventDefault();
    if (!formName.trim()) {
      setModalError("Campaign name is required.");
      return;
    }
    setSavingCampaign(true);
    setModalError("");
    try {
      const payload = {
        name: formName.trim(),
        description: formDescription.trim(),
        workspace_id: formWorkspaceId.trim() || "contoso-global-sec-ws",
        watched_hosts: splitEntityInput(formHosts),
        watched_accounts: splitEntityInput(formAccounts),
        watched_ips: splitEntityInput(formIps),
        poll_interval_sec: autoPollSec > 0 ? autoPollSec : 60,
      };
      if (editingCampaignId) {
        const updated = await api.updateLiveWatchCampaign(editingCampaignId, payload);
        setSelectedCampaignId(updated.campaign.id);
      } else {
        const created = await api.createLiveWatchCampaign(payload);
        setSelectedCampaignId(created.campaign.id);
      }
      await qc.invalidateQueries({ queryKey: ["liveWatchCampaigns"] });
      setModalOpen(false);
    } catch (err) {
      setModalError(formatError(err));
    } finally {
      setSavingCampaign(false);
    }
  }

  async function handleDeleteCampaign(campaign: LiveWatchCampaign) {
    if (!window.confirm(`Delete campaign watch "${campaign.name}"?`)) return;
    setDeletingBusy(true);
    setPollError("");
    try {
      await api.deleteLiveWatchCampaign(campaign.id);
      await qc.invalidateQueries({ queryKey: ["liveWatchCampaigns"] });
    } catch (err) {
      setPollError(formatError(err));
    } finally {
      setDeletingBusy(false);
    }
  }

  async function handleLoadDemo() {
    setLoadingDemo(true);
    setPollError("");
    try {
      await api.loadDemoWorkspace();
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["workspaces"] }),
        qc.invalidateQueries({ queryKey: ["demoStatus"] }),
        qc.invalidateQueries({ queryKey: ["liveWatchCampaigns"] }),
      ]);
    } catch (err) {
      setPollError(formatError(err));
    } finally {
      setLoadingDemo(false);
    }
  }

  function openInKqlWorkbench(kqlQuery: string, wsId?: string) {
    try {
      sessionStorage.setItem(
        "saw.kqlWorkbenchHandoff",
        JSON.stringify({
          tab: "runner",
          workspaceId: wsId || activeCampaign?.workspace_id || undefined,
          kql: kqlQuery,
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat?drawer=kql");
  }

  const activePollResult = activeCampaign ? pollResultsByCampaign[activeCampaign.id] ?? null : null;
  const latestHistory = activeCampaign?.history?.[0] ?? null;
  const effectiveStatus =
    activePollResult?.status ?? activeCampaign?.last_status ?? "never_polled";
  const banner = waveBannerMeta(effectiveStatus);

  const displayWindowStart =
    activePollResult?.window_start_utc ?? latestHistory?.window_start_utc ?? null;
  const displayWindowEnd =
    activePollResult?.window_end_utc ?? latestHistory?.window_end_utc ?? activeCampaign?.last_polled_at_utc ?? null;
  const displayCheckedTables =
    activePollResult?.checked_tables ?? latestHistory?.checked_tables ?? [];
  const displayTotalEvents =
    activePollResult?.total_events ?? latestHistory?.total_events ?? 0;

  const chronologicalFindings = useMemo<LiveWatchFinding[]>(() => {
    const list = [...(activePollResult?.findings ?? [])];
    return list.sort((a, b) => {
      const ta = Date.parse(a.timestamp_utc || "");
      const tb = Date.parse(b.timestamp_utc || "");
      if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return tb - ta;
      return b.row_count - a.row_count;
    });
  }, [activePollResult?.findings]);

  return (
    <div className="h-full overflow-y-auto bg-slate-100/80">
      <div className="mx-auto w-full max-w-[1550px] space-y-5 p-5 lg:p-6">
        {/* Top Command Bar */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-rose-200 bg-rose-50 text-xl">
                📡
              </span>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-lg font-bold text-slate-900">
                    &ldquo;Attack in Progress?&rdquo; Live Campaign &amp; Wave Monitor
                  </h1>
                  <span className="rounded-full border border-rose-200 bg-rose-50 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-rose-700">
                    5-Plane Delta Wave Probe
                  </span>
                </div>
                <p className="mt-0.5 text-xs text-slate-500">
                  Continuously sweeps Endpoint Processes, Security Alerts, Entra Sign-Ins/Tokens, AWS/Azure Control Planes, and Perimeter Firewalls for new adversary waves across watched entities.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {workspaces.length === 0 && canDemo && (
                <button
                  type="button"
                  onClick={() => void handleLoadDemo()}
                  disabled={loadingDemo}
                  className="rounded-xl border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800 hover:bg-emerald-100 disabled:opacity-50"
                >
                  {loadingDemo ? "Loading Demo…" : "🎬 Load CloudPivot Demo"}
                </button>
              )}
              {canWrite && (
                <button
                  type="button"
                  onClick={openCreateModal}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white shadow-2xs transition hover:bg-slate-800"
                >
                  <span>+ New Campaign Watch</span>
                </button>
              )}
            </div>
          </div>

          {/* Campaign Selector + Controls Bar */}
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4">
            <div className="flex min-w-[260px] flex-1 flex-wrap items-center gap-2">
              <label htmlFor="live-watch-campaign-select" className="text-xs font-semibold text-slate-600">
                Campaign:
              </label>
              {campaigns.length > 0 ? (
                <select
                  id="live-watch-campaign-select"
                  value={activeCampaign?.id ?? ""}
                  onChange={(e) => setSelectedCampaignId(e.target.value)}
                  className="min-w-[240px] flex-1 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-900 focus:border-brand focus:outline-hidden"
                >
                  {campaigns.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.is_demo ? "🎬 " : "🛡️ "}
                      {c.name} ({c.workspace_id})
                    </option>
                  ))}
                </select>
              ) : (
                <span className="text-xs text-slate-400">
                  {campaignsQ.isLoading ? "Loading campaign watches…" : "No campaign watches configured yet."}
                </span>
              )}

              {activeCampaign && canWrite && (
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => openEditModal(activeCampaign)}
                    className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100"
                    title="Edit watched entities"
                  >
                    Edit Scope
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDeleteCampaign(activeCampaign)}
                    disabled={deletingBusy}
                    className="rounded-lg border border-rose-200 bg-white px-2.5 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-50 disabled:opacity-50"
                    title="Delete campaign watch"
                  >
                    Delete
                  </button>
                </div>
              )}
            </div>

            {/* Lookback Picker + Auto-Poll Timer + Check Delta Button */}
            <div className="flex flex-wrap items-center gap-2.5">
              {/* Custom Lookback Window Picker */}
              <div className="flex items-center gap-1 rounded-xl border border-slate-200 bg-slate-50 p-1">
                <span className="px-1.5 text-[11px] font-medium text-slate-500">Window:</span>
                {LOOKBACK_OPTIONS.map((opt) => (
                  <button
                    key={String(opt.value)}
                    type="button"
                    onClick={() => {
                      setLookback(opt.value);
                      if (activeCampaign && opt.minutes) {
                        void runPoll(activeCampaign, opt.minutes);
                      }
                    }}
                    className={`rounded-lg px-2 py-1 text-[11px] font-semibold transition ${
                      lookback === opt.value
                        ? "bg-slate-900 text-white shadow-2xs"
                        : "text-slate-600 hover:bg-white hover:text-slate-900"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              {/* Auto-Poll Timer with Live Ticking Seconds Countdown */}
              <div className="flex items-center gap-1 rounded-xl border border-slate-200 bg-slate-50 p-1">
                <span className="px-1.5 text-[11px] font-medium text-slate-500">Auto-Poll:</span>
                {AUTO_POLL_OPTIONS.map((opt) => (
                  <button
                    key={opt.label}
                    type="button"
                    onClick={() => setAutoPollSec(opt.seconds)}
                    className={`rounded-lg px-2 py-1 text-[11px] font-semibold transition ${
                      autoPollSec === opt.seconds
                        ? opt.seconds > 0
                          ? "bg-emerald-600 text-white shadow-2xs"
                          : "bg-slate-800 text-white"
                        : "text-slate-600 hover:bg-white hover:text-slate-900"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
                {autoPollSec > 0 && (
                  <span className="ml-1 rounded-md bg-emerald-100 px-2 py-0.5 font-mono text-[11px] font-bold text-emerald-900">
                    ⏱ {secondsRemaining}s
                  </span>
                )}
              </div>

              {/* Primary Delta Check CTA */}
              <button
                type="button"
                disabled={!activeCampaign || polling}
                onClick={() => {
                  if (activeCampaign) void runPoll(activeCampaign);
                }}
                className="inline-flex items-center gap-1.5 rounded-xl bg-linear-to-r from-brand to-indigo-600 px-4 py-2 text-xs font-bold text-white shadow-sm transition hover:opacity-95 disabled:opacity-50"
              >
                {polling ? (
                  <>
                    <span className="inline-block h-3.5 w-3.5 animate-spin rounded-full border-2 border-white/30 border-t-white" />
                    <span>Polling 5 Planes…</span>
                  </>
                ) : (
                  <>
                    <span aria-hidden>⚡</span>
                    <span>Check Delta Since Last Poll</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Watched Scope Summary Pills */}
          {activeCampaign && (
            <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-slate-100 pt-3 text-[11px]">
              <span className="font-semibold text-slate-500">Watched Scope:</span>
              {activeCampaign.watched_hosts.map((h) => (
                <span
                  key={`host-${h}`}
                  className="rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-emerald-800"
                >
                  🖥️ {h}
                </span>
              ))}
              {activeCampaign.watched_accounts.map((a) => (
                <span
                  key={`acct-${a}`}
                  className="rounded-md border border-violet-200 bg-violet-50 px-2 py-0.5 font-mono text-violet-800"
                >
                  🔐 {a}
                </span>
              ))}
              {activeCampaign.watched_ips.map((ip) => (
                <span
                  key={`ip-${ip}`}
                  className="rounded-md border border-rose-200 bg-rose-50 px-2 py-0.5 font-mono text-rose-800"
                >
                  🌐 {ip}
                </span>
              ))}
            </div>
          )}

          {pollError && (
            <div className="mt-3 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700">
              ⚠ {pollError}
            </div>
          )}
        </section>

        {/* Prominent Wave Status Banner */}
        {activeCampaign && (
          <section className={`overflow-hidden rounded-2xl border-2 p-5 shadow-md ${banner.containerCls}`}>
            <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-xl font-extrabold tracking-tight">{banner.headline}</h2>
                  {activePollResult && (
                    <span className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-bold ${banner.pillCls}`}>
                      {activePollResult.duration_ms} ms
                    </span>
                  )}
                </div>
                <p className="max-w-3xl text-xs text-slate-200/90">{banner.subtitle}</p>
                {displayWindowStart && displayWindowEnd && (
                  <div className="pt-1 font-mono text-xs text-cyan-200">
                    Window: <span className="font-semibold text-white">{displayWindowStart}</span>
                    {" → "}
                    <span className="font-semibold text-white">{displayWindowEnd}</span>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <div className="rounded-xl border border-white/15 bg-white/10 px-4 py-2.5 text-center">
                  <div className="font-mono text-2xl font-extrabold text-white">
                    {displayCheckedTables.length}
                  </div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-300">
                    Checked Tables
                  </div>
                </div>
                <div className="rounded-xl border border-white/15 bg-white/10 px-4 py-2.5 text-center">
                  <div className="font-mono text-2xl font-extrabold text-white">
                    {displayTotalEvents.toLocaleString()}
                  </div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-300">
                    Total Events
                  </div>
                </div>
                <div className="rounded-xl border border-white/15 bg-white/10 px-4 py-2.5 text-center">
                  <div className="font-mono text-2xl font-extrabold text-white">
                    {activePollResult ? chronologicalFindings.length : latestHistory?.findings_count ?? 0}
                  </div>
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-300">
                    Delta Findings
                  </div>
                </div>
              </div>
            </div>

            {displayCheckedTables.length > 0 && (
              <div className="mt-3.5 flex flex-wrap items-center gap-1.5 border-t border-white/10 pt-3 text-[11px]">
                <span className="text-slate-300">Probed Sentinel Tables:</span>
                {displayCheckedTables.map((tbl) => (
                  <span
                    key={tbl}
                    className="rounded-md border border-white/15 bg-black/25 px-2 py-0.5 font-mono text-[11px] text-slate-100"
                  >
                    {tbl}
                  </span>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Chronological Delta Findings Cards */}
        {activePollResult && chronologicalFindings.length > 0 ? (
          <section className="space-y-3.5">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold uppercase tracking-wider text-slate-700">
                Chronological Delta Findings ({chronologicalFindings.length})
              </h3>
              <span className="text-xs text-slate-500">
                Ordered newest-first · Click Open in KQL Workbench to pivot
              </span>
            </div>

            <div className="space-y-4">
              {chronologicalFindings.map((finding) => {
                const sev = severityMeta(finding.severity);
                const cat = categoryMeta(finding.category);
                const sampleCols =
                  finding.sample_rows.length > 0
                    ? Object.keys(finding.sample_rows[0]).slice(0, 7)
                    : [];

                return (
                  <article
                    key={finding.id}
                    className={`overflow-hidden rounded-2xl border-2 p-5 shadow-2xs ${sev.borderCls}`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-extrabold tracking-wider ${sev.badgeCls}`}>
                            {sev.label}
                          </span>
                          <span className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold text-slate-800">
                            <span aria-hidden>{cat.icon}</span>
                            <span>{cat.label}</span>
                          </span>
                          <span className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-indigo-800">
                            {finding.source_table} · {finding.row_count} event{finding.row_count === 1 ? "" : "s"}
                          </span>
                          {finding.timestamp_utc && (
                            <span className="font-mono text-[11px] text-slate-500">
                              🕒 {formatTimestamp(finding.timestamp_utc) || finding.timestamp_utc}
                            </span>
                          )}
                        </div>

                        <h4 className="text-base font-bold text-slate-900">{finding.title}</h4>
                        <p className="text-xs leading-relaxed text-slate-600">{finding.summary}</p>
                      </div>

                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        <CopyButton
                          content={finding.proof_kql}
                          label="📋 Copy Proof KQL"
                          className="inline-flex items-center gap-1 rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                        />
                        <button
                          type="button"
                          onClick={() => openInKqlWorkbench(finding.proof_kql, activePollResult.workspace_id)}
                          className="inline-flex items-center gap-1.5 rounded-xl bg-brand px-3.5 py-1.5 text-xs font-bold text-white shadow-2xs transition hover:bg-brand/90"
                        >
                          <span aria-hidden>⚡</span>
                          <span>Open in KQL Workbench</span>
                        </button>
                      </div>
                    </div>

                    {/* Touched Entities Chips */}
                    {finding.entities_hit.length > 0 && (
                      <div className="mt-3 flex flex-wrap items-center gap-1.5">
                        <span className="text-[11px] font-semibold text-slate-500">Touched Entities:</span>
                        {finding.entities_hit.map((ent) => (
                          <span
                            key={ent}
                            className="rounded-md border border-rose-200 bg-rose-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-900"
                          >
                            🎯 {ent}
                          </span>
                        ))}
                      </div>
                    )}

                    {/* Sample Rows Preview */}
                    {finding.sample_rows.length > 0 && sampleCols.length > 0 && (
                      <div className="mt-3.5 overflow-x-auto rounded-xl border border-slate-200">
                        <table className="w-full border-collapse text-left font-mono text-[11px]">
                          <thead className="bg-slate-50 text-slate-600">
                            <tr>
                              {sampleCols.map((col) => (
                                <th key={col} className="whitespace-nowrap border-b px-2.5 py-1.5 font-semibold">
                                  {col}
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {finding.sample_rows.slice(0, 5).map((row, idx) => (
                              <tr key={idx} className="border-b border-slate-100 last:border-b-0 hover:bg-slate-50/80">
                                {sampleCols.map((col) => {
                                  const raw = row[col];
                                  const txt =
                                    raw === null || raw === undefined
                                      ? "—"
                                      : typeof raw === "object"
                                        ? JSON.stringify(raw)
                                        : String(raw);
                                  return (
                                    <td
                                      key={col}
                                      className="max-w-[260px] truncate px-2.5 py-1.5 text-slate-800"
                                      title={txt}
                                    >
                                      {txt}
                                    </td>
                                  );
                                })}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          </section>
        ) : activePollResult && chronologicalFindings.length === 0 ? (
          <section className="rounded-2xl border border-emerald-200 bg-emerald-50/60 p-8 text-center">
            <div className="text-3xl" aria-hidden>🟢</div>
            <h3 className="mt-2 text-sm font-bold text-emerald-950">
              No New Adversary Activity in Checked Window
            </h3>
            <p className="mx-auto mt-1 max-w-xl text-xs text-emerald-800">
              Probed {activePollResult.checked_tables.length} populated Sentinel tables between{" "}
              <code className="font-mono">{activePollResult.window_start_utc}</code> and{" "}
              <code className="font-mono">{activePollResult.window_end_utc}</code> with zero matching suspicious events.
            </p>
          </section>
        ) : activeCampaign ? (
          <section className="rounded-2xl border border-dashed border-slate-300 bg-white p-8 text-center">
            <div className="text-3xl" aria-hidden>⚡</div>
            <h3 className="mt-2 text-sm font-bold text-slate-900">
              Ready to Check Live Campaign Delta
            </h3>
            <p className="mx-auto mt-1 max-w-lg text-xs text-slate-500">
              Click <strong>⚡ Check Delta Since Last Poll</strong> above (or select a{" "}
              <code>15m / 1h / 6h / 24h</code> lookback window) to run guarded wave-detection KQL probes across watched hosts, accounts, and IPs.
            </p>
            <button
              type="button"
              disabled={polling}
              onClick={() => void runPoll(activeCampaign)}
              className="mt-4 inline-flex items-center gap-1.5 rounded-xl bg-brand px-4 py-2 text-xs font-bold text-white hover:bg-brand/90 disabled:opacity-50"
            >
              <span>⚡ Run First Wave Poll Now</span>
            </button>
          </section>
        ) : null}

        {/* Recent Poll History Strip */}
        {activeCampaign && activeCampaign.history.length > 0 && (
          <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-2xs">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
              Recent Poll History ({activeCampaign.history.length})
            </h3>
            <div className="mt-2.5 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
              {activeCampaign.history.slice(0, 5).map((h) => {
                const st = h.status.toLowerCase();
                const dot =
                  st === "critical_wave"
                    ? "🔴"
                    : st === "activity_detected"
                      ? "🟠"
                      : "🟢";
                return (
                  <div
                    key={h.poll_id}
                    className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between font-semibold text-slate-800">
                      <span>
                        {dot} {h.findings_count} finding{h.findings_count === 1 ? "" : "s"}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">{h.duration_ms}ms</span>
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                      {h.total_events} events · {h.checked_tables.length} tables
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-slate-400" title={h.polled_at_utc}>
                      {formatTimestamp(h.polled_at_utc) || h.polled_at_utc}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        )}
      </div>

      {/* [+ New Campaign Watch] / Edit Campaign Modal */}
      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-[1px]"
          onClick={() => setModalOpen(false)}
        >
          <div
            className="w-full max-w-xl rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h2 className="text-base font-bold text-slate-900">
                {editingCampaignId ? "Edit Campaign Watch Scope" : "+ New Campaign Watch"}
              </h2>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                ✕
              </button>
            </div>

            <form onSubmit={(e) => void handleSaveCampaign(e)} className="mt-4 space-y-3.5 text-xs">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block font-semibold text-slate-700">Campaign Name *</label>
                  <input
                    type="text"
                    required
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                    placeholder="Operation CloudPivot — Active Wave Watch"
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 text-xs focus:border-brand focus:outline-hidden"
                  />
                </div>

                <div>
                  <label className="mb-1 block font-semibold text-slate-700">Sentinel Workspace</label>
                  {workspaces.length > 0 ? (
                    <select
                      value={formWorkspaceId}
                      onChange={(e) => setFormWorkspaceId(e.target.value)}
                      className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs focus:border-brand focus:outline-hidden"
                    >
                      {workspaces.map((ws) => (
                        <option key={ws.id} value={ws.id}>
                          {ws.display_name || ws.workspace_name} ({ws.id})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      type="text"
                      value={formWorkspaceId}
                      onChange={(e) => setFormWorkspaceId(e.target.value)}
                      placeholder="contoso-global-sec-ws"
                      className="w-full rounded-xl border border-slate-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                    />
                  )}
                </div>
              </div>

              <div>
                <label className="mb-1 block font-semibold text-slate-700">
                  Description <span className="font-normal text-slate-400">(optional)</span>
                </label>
                <input
                  type="text"
                  value={formDescription}
                  onChange={(e) => setFormDescription(e.target.value)}
                  placeholder="Track compromised worker hosts, IAM roles, and staging IPs post-containment"
                  className="w-full rounded-xl border border-slate-300 px-3 py-2 text-xs focus:border-brand focus:outline-hidden"
                />
              </div>

              <div>
                <label className="mb-1 block font-semibold text-slate-700">
                  Watched Hosts / VMs / EC2 Instance IDs
                </label>
                <textarea
                  rows={2}
                  value={formHosts}
                  onChange={(e) => setFormHosts(e.target.value)}
                  placeholder="prod-api-worker-02, vm-jump-01, i-0987fedc"
                  className="w-full rounded-xl border border-slate-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                />
              </div>

              <div>
                <label className="mb-1 block font-semibold text-slate-700">
                  Watched Accounts / UPNs / AWS IAM Role ARNs
                </label>
                <textarea
                  rows={2}
                  value={formAccounts}
                  onChange={(e) => setFormAccounts(e.target.value)}
                  placeholder="alex@contoso.com, arn:aws:iam::123456789012:role/ProdWorkerRole"
                  className="w-full rounded-xl border border-slate-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                />
              </div>

              <div>
                <label className="mb-1 block font-semibold text-slate-700">
                  Watched Attacker / C2 IPv4 &amp; IPv6 Addresses
                </label>
                <textarea
                  rows={2}
                  value={formIps}
                  onChange={(e) => setFormIps(e.target.value)}
                  placeholder="198.51.100.77, 192.0.2.250"
                  className="w-full rounded-xl border border-slate-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                />
              </div>

              {modalError && (
                <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                  {modalError}
                </div>
              )}

              <div className="flex items-center justify-end gap-2 border-t border-slate-100 pt-3">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-600 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingCampaign}
                  className="rounded-xl bg-brand px-4 py-2 text-xs font-bold text-white hover:bg-brand/90 disabled:opacity-50"
                >
                  {savingCampaign
                    ? "Saving…"
                    : editingCampaignId
                      ? "Save Changes"
                      : "Create Campaign Watch"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
