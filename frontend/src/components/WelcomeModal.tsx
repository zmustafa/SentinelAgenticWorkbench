import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api";
import { useAuth } from "./AuthContext";
import { DOCS_LINKS } from "../help/content";

const SEEN_PREFIX = "saw.welcome.seen.";

/**
 * SOC-first 4-step Welcome Onboarding:
 * 1. Load Demo Breach Workspace or Connect Live Sentinel
 * 2. Configure BYO AI Model
 * 3. Optional Threat Intel Keys
 * 4. Start Hunting
 */
export function WelcomeModal() {
  const { user, isAdmin, has } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const seenKey = SEEN_PREFIX + (user?.subject ?? user?.email ?? "anon");
  const [open, setOpen] = useState(() => localStorage.getItem(seenKey) !== "1");
  const [seeding, setSeeding] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canManageDemo = isAdmin || has("demo.manage") || has("connections.manage");
  const canManageWorkspaces = isAdmin || has("connections.manage");
  const canManageProviders = isAdmin || has("settings.read");

  const demoQ = useQuery({
    queryKey: ["demoStatus"],
    queryFn: api.demoStatus,
    enabled: open && canManageDemo,
    retry: false,
  });
  const wsQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    enabled: open,
    retry: false,
  });
  const llmQ = useQuery({
    queryKey: ["activeLlm"],
    queryFn: api.activeLlm,
    enabled: open,
    retry: false,
  });
  const tiQ = useQuery({
    queryKey: ["tiProviders"],
    queryFn: api.tiProviders,
    enabled: open && canManageWorkspaces,
    retry: false,
  });

  const workspaces = wsQ.data?.workspaces ?? [];
  const demoLoaded = (demoQ.data?.loaded ?? false) || workspaces.some((w) => w.is_demo);
  const hasWorkspace = demoLoaded || workspaces.length > 0;
  const activeLlm = llmQ.data?.provider ? `${llmQ.data.provider}${llmQ.data.model ? ` · ${llmQ.data.model}` : ""}` : "";
  const activeTiCount = (tiQ.data?.providers ?? []).filter((p) => p.enabled && p.has_api_key).length;

  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const previouslyFocused = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    return () => previouslyFocused?.focus?.();
  }, [open]);

  function dismiss() {
    localStorage.setItem(seenKey, "1");
    setOpen(false);
  }

  async function loadDemoWorkspace() {
    if (seeding) return;
    setError(null);
    if (demoLoaded) {
      dismiss();
      navigate("/chat");
      return;
    }
    setSeeding(true);
    try {
      await api.loadDemoWorkspace();
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["demoStatus"] }),
        qc.invalidateQueries({ queryKey: ["workspaces"] }),
        qc.invalidateQueries({ queryKey: ["azureConnections"] }),
      ]);
    } catch (e) {
      setError((e as Error)?.message || "Could not load Operation CloudPivot demo workspace.");
    } finally {
      setSeeding(false);
    }
  }

  function goTo(path: string) {
    dismiss();
    navigate(path);
  }

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-65 flex items-center justify-center bg-black/50 px-4 py-6 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="welcome-modal-title"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          dismiss();
        }
      }}
    >
      <div
        ref={dialogRef}
        className="w-full max-w-xl overflow-hidden rounded-2xl border border-gray-200 bg-white shadow-2xl"
      >
        <div className="bg-linear-to-br from-brand/10 to-violet-50 px-6 py-5">
          <div className="flex items-center gap-3">
            <span className="text-3xl" aria-hidden>🛡️</span>
            <div>
              <h2 id="welcome-modal-title" className="text-lg font-bold text-gray-900">
                Welcome to Sentinel Agentic Workbench
              </h2>
              <p className="text-xs text-gray-600">
                Guarded multi-table KQL threat hunting, SOC War Room, and SIEM FinOps for Microsoft Sentinel.
              </p>
            </div>
          </div>
        </div>

        <div className="space-y-3 px-6 py-5">
          <p className="text-xs font-medium uppercase tracking-wide text-gray-400">
            SOC Quick-Start Checklist
          </p>

          {/* Step 1 */}
          <div
            className={`rounded-xl border p-3.5 transition ${
              hasWorkspace ? "border-emerald-200 bg-emerald-50/40" : "border-brand/30 bg-brand/5"
            }`}
          >
            <div className="flex items-start gap-3">
              <span
                className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-bold ${
                  hasWorkspace ? "bg-emerald-600 text-white" : "bg-brand text-white"
                }`}
              >
                {hasWorkspace ? "✓" : "1"}
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-gray-900">
                    1. Load Demo Breach Workspace or Connect Live Sentinel
                  </span>
                  {demoLoaded && (
                    <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
                      🎬 Demo Active
                    </span>
                  )}
                </div>
                <p className="mt-0.5 text-xs text-gray-600">
                  Launch the synthetic <i>Operation CloudPivot</i> multi-cloud dataset (<span className="font-mono">contoso-global-sec-ws</span>) in 1 click, or connect live Log Analytics / Sentinel workspaces.
                </p>
                <div className="mt-2.5 flex flex-wrap gap-2">
                  {canManageDemo && (
                    <button
                      type="button"
                      onClick={() => void loadDemoWorkspace()}
                      disabled={seeding}
                      className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-brand/90 disabled:opacity-60"
                    >
                      {seeding
                        ? "Loading CloudPivot…"
                        : demoLoaded
                          ? "Explore Demo Workspace →"
                          : "🎬 Load Operation CloudPivot Demo"}
                    </button>
                  )}
                  {canManageWorkspaces && (
                    <button
                      type="button"
                      onClick={() => goTo("/admin/tenants")}
                      className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 transition hover:bg-gray-50"
                    >
                      🏢 Connect Live Sentinel
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Step 2 */}
          <div
            className={`rounded-xl border p-3.5 transition ${
              activeLlm ? "border-emerald-200 bg-emerald-50/30" : "border-gray-200 bg-white"
            }`}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <span
                  className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-bold ${
                    activeLlm ? "bg-emerald-600 text-white" : "bg-gray-200 text-gray-700"
                  }`}
                >
                  {activeLlm ? "✓" : "2"}
                </span>
                <div>
                  <div className="text-sm font-semibold text-gray-900">2. Configure BYO AI Model</div>
                  <p className="mt-0.5 text-xs text-gray-600">
                    {activeLlm
                      ? `Active model: ${activeLlm}`
                      : "Connect Azure OpenAI, Claude, OpenAI, GitHub Copilot, Gemini, or local Ollama."}
                  </p>
                </div>
              </div>
              {canManageProviders && (
                <button
                  type="button"
                  onClick={() => goTo("/admin/providers")}
                  className="shrink-0 rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
                >
                  AI Providers →
                </button>
              )}
            </div>
          </div>

          {/* Step 3 */}
          <div className="rounded-xl border border-gray-200 bg-white p-3.5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <span
                  className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-bold ${
                    activeTiCount > 0 ? "bg-emerald-600 text-white" : "bg-gray-200 text-gray-700"
                  }`}
                >
                  {activeTiCount > 0 ? "✓" : "3"}
                </span>
                <div>
                  <div className="text-sm font-semibold text-gray-900">3. Optional Threat Intel Keys</div>
                  <p className="mt-0.5 text-xs text-gray-600">
                    {activeTiCount > 0
                      ? `${activeTiCount} BYO Threat Intel adapter(s) enabled.`
                      : "Bring keys for VirusTotal, AbuseIPDB, GreyNoise, Shodan, OTX, or Defender TI (disabled until configured)."}
                  </p>
                </div>
              </div>
              {canManageWorkspaces && (
                <button
                  type="button"
                  onClick={() => goTo("/admin/tenants")}
                  className="shrink-0 rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
                >
                  TI Keys →
                </button>
              )}
            </div>
          </div>

          {/* Step 4 */}
          <div className="rounded-xl border border-gray-200 bg-white p-3.5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-gray-900 text-[11px] font-bold text-white">
                  4
                </span>
                <div>
                  <div className="text-sm font-semibold text-gray-900">4. Start Hunting</div>
                  <p className="mt-0.5 text-xs text-gray-600">
                    Sweep IOCs across tables, inspect guarded KQL queries in the split workbench, or launch SOC War Room.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => goTo("/chat")}
                className="shrink-0 rounded-lg bg-gray-900 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-black"
              >
                Start Hunting →
              </button>
            </div>
          </div>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 p-2.5 text-xs text-red-700">
              {error}
            </div>
          )}

          <div className="flex items-center justify-between pt-1">
            <a
              href={DOCS_LINKS.userGuide}
              target="_blank"
              rel="noreferrer"
              className="text-xs text-brand hover:underline"
            >
              Read the Documentation →
            </a>
            <button
              ref={closeRef}
              type="button"
              onClick={dismiss}
              className="rounded-md px-2.5 py-1 text-xs font-medium text-gray-500 hover:bg-gray-100 hover:text-gray-700 focus:outline-hidden focus:ring-2 focus:ring-brand/40"
            >
              Skip for now
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

