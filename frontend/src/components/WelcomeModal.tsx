import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { useAuth } from "./AuthContext";
import { DOCS_LINKS } from "../help/content";

const SEEN_PREFIX = "saw.welcome.seen.";

/**
 * First-run Welcome — two immediate paths: load the synthetic multi-cloud breach dataset
 * (`contoso-global-sec-ws`) or connect a live Microsoft Sentinel workspace.
 */
export function WelcomeModal() {
  const { user, isAdmin } = useAuth();
  const navigate = useNavigate();
  const seenKey = SEEN_PREFIX + (user?.subject ?? user?.email ?? "anon");
  const [open, setOpen] = useState(() => localStorage.getItem(seenKey) !== "1");
  const [seeding, setSeeding] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const demoQ = useQuery({ queryKey: ["demoStatus"], queryFn: api.demoStatus, enabled: open && isAdmin, retry: false });
  const demoLoaded = demoQ.data?.loaded ?? false;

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

  async function exploreDemo() {
    if (seeding) return;
    setError(null);
    if (demoLoaded) {
      dismiss();
      navigate("/dashboard");
      return;
    }
    setSeeding(true);
    try {
      await api.seedDemoData();
      dismiss();
      navigate("/dashboard");
      window.location.reload();
    } catch (e) {
      setError((e as Error)?.message || "Could not load synthetic demo workspace.");
    } finally {
      setSeeding(false);
    }
  }

  function connectWorkspace() {
    dismiss();
    navigate(isAdmin ? "/admin/tenants" : "/dashboard");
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
      <div ref={dialogRef} className="w-full max-w-lg overflow-hidden rounded-2xl border border-gray-200 bg-white shadow-2xl">
        <div className="bg-linear-to-br from-brand/10 to-violet-50 px-6 py-5">
          <div className="flex items-center gap-3">
            <span className="text-3xl" aria-hidden>🛡️</span>
            <div>
              <h2 id="welcome-modal-title" className="text-lg font-bold text-gray-900">Welcome to Sentinel Agent Workbench</h2>
              <p className="text-sm text-gray-600">Self-hosted AI threat hunting, SOC War Room, and SIEM FinOps for Microsoft Sentinel.</p>
            </div>
          </div>
        </div>

        <div className="space-y-3 px-6 py-5">
          <p className="text-sm text-gray-600">Pick how you'd like to start:</p>

          {isAdmin ? (
            <button
              onClick={() => void exploreDemo()}
              disabled={seeding}
              className="flex w-full items-start gap-3 rounded-xl border border-brand/30 bg-brand/5 p-4 text-left transition hover:border-brand/50 hover:bg-brand/10 disabled:opacity-60"
            >
              <span className="text-2xl" aria-hidden>🎬</span>
              <span className="min-w-0 flex-1">
                <span className="block text-sm font-semibold text-gray-900">
                  {seeding
                    ? "Loading synthetic breach dataset…"
                    : demoLoaded
                      ? "Explore Demo Workspace (contoso-global-sec-ws)"
                      : "Load Synthetic Multi-Cloud Breach Demo (contoso-global-sec-ws)"}
                </span>
                <span className="mt-0.5 block text-xs text-gray-600">
                  Test Threat Hunting, SOC War Room, Attack Graph, Rule Studio, and Sentinel FinOps immediately — zero Azure credentials required. Unload anytime in Settings → Demo Data.
                </span>
              </span>
            </button>
          ) : (
            <div className="flex items-start gap-3 rounded-xl border bg-gray-50 p-4">
              <span className="text-2xl" aria-hidden>🎬</span>
              <span className="text-xs text-gray-600">Ask a Platform Admin to load the synthetic breach demo or connect a Microsoft Sentinel workspace.</span>
            </div>
          )}

          <button
            onClick={connectWorkspace}
            className="flex w-full items-start gap-3 rounded-xl border p-4 text-left transition hover:border-gray-300 hover:bg-gray-50"
          >
            <span className="text-2xl" aria-hidden>🏢</span>
            <span className="min-w-0 flex-1">
              <span className="block text-sm font-semibold text-gray-900">Connect Live Microsoft Sentinel Workspace</span>
              <span className="mt-0.5 block text-xs text-gray-600">
                Configure your BYO LLM provider and connect Sentinel / Log Analytics workspaces. Access is read-only by default.
              </span>
            </span>
          </button>

          {error && <div className="rounded-lg border border-red-200 bg-red-50 p-2 text-xs text-red-700">{error}</div>}

          <div className="flex items-center justify-between pt-1">
            <a href={DOCS_LINKS.userGuide} target="_blank" rel="noreferrer" className="text-xs text-brand hover:underline">Read the Documentation →</a>
            <button ref={closeRef} onClick={dismiss} className="rounded-md px-2 py-1 text-xs font-medium text-gray-500 hover:bg-gray-100 hover:text-gray-700 focus:outline-hidden focus:ring-2 focus:ring-brand/40">Skip for now</button>
          </div>
        </div>
      </div>
    </div>
  );
}
