import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { useAuth } from "./AuthContext";
import { PageIntro } from "./PageIntro";

type SeverityFilter = "all" | "High" | "Medium" | "Low" | "Informational";
type StatusFilter = "Active" | "New" | "Closed" | "all";

export function IncidentsPanel() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const canChat = has("chat.use");
  const canWarRoom = has("warroom.run");
  const canManageConnections = has("connections.manage");

  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [status, setStatus] = useState<StatusFilter>("Active");
  const [search, setSearch] = useState("");

  const connQ = useQuery({
    queryKey: ["azureConnections"],
    queryFn: api.azureConnections,
    staleTime: 60_000,
    retry: false,
  });
  const connections = connQ.data?.connections ?? [];

  function launchHunt(prompt: string, deep = false) {
    try {
      sessionStorage.setItem(
        deep ? "saw.warRoomHandoff" : "saw.chatHandoff",
        JSON.stringify({ prompt, thinkingLevel: deep ? "deep" : "normal" }),
      );
    } catch {
      /* ignore storage errors */
    }
    navigate("/chat");
  }

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="🚨"
          title="Microsoft Sentinel Incidents Queue"
          blurb="Unified multi-workspace Sentinel incident cockpit with deterministic + AI priority triage, correlated entity chips, and 1-click SOC War Room escalation."
          storageKey="incidents"
        />

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white p-4 shadow-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-gray-500">Severity:</span>
            {(["all", "High", "Medium", "Low", "Informational"] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverity(sev)}
                className={`rounded-full border px-2.5 py-1 text-xs font-medium transition ${
                  severity === sev
                    ? "border-brand bg-brand/10 text-brand"
                    : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                }`}
              >
                {sev === "all" ? "All severities" : sev}
              </button>
            ))}
            <span className="ml-2 text-xs font-medium text-gray-500">Status:</span>
            {(["Active", "New", "Closed", "all"] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatus(st)}
                className={`rounded-full border px-2.5 py-1 text-xs font-medium transition ${
                  status === st
                    ? "border-gray-900 bg-gray-900 text-white"
                    : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                }`}
              >
                {st === "all" ? "All statuses" : st}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter incident #, title, IP, UPN…"
              className="w-60 rounded-lg border border-gray-300 px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
            />
            {canChat && (
              <button
                type="button"
                onClick={() =>
                  launchHunt(
                    "List active High and Medium Microsoft Sentinel incidents from the last 24 hours and prioritize which incident should be triaged first.",
                  )
                }
                className="rounded-lg bg-brand px-3 py-1.5 text-xs font-medium text-white hover:bg-brand/90"
              >
                💬 Triage in Hunt Chat
              </button>
            )}
            {canWarRoom && (
              <button
                type="button"
                onClick={() =>
                  navigate(
                    `/warroom?seed=${encodeURIComponent(
                      "Run a full 6-specialist SOC War Room investigation across active high-severity Sentinel incidents, correlating AWSVPCFlow, AWSCloudTrail, SigninLogs, and UEBA.",
                    )}`,
                  )
                }
                className="rounded-lg border border-violet-300 bg-violet-50 px-3 py-1.5 text-xs font-medium text-violet-700 hover:bg-violet-100"
              >
                🕵️ Launch War Room
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Connected Workspaces</div>
            <div className="mt-1 text-2xl font-semibold text-gray-900">{connections.length}</div>
            <div className="mt-1 text-xs text-gray-500">
              {connections.length > 0
                ? connections.map((c) => c.display_name).join(", ")
                : "No Sentinel workspaces connected yet"}
            </div>
          </div>
          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Active Filter</div>
            <div className="mt-1 text-base font-semibold text-gray-900">
              {severity === "all" ? "All Severities" : severity} · {status === "all" ? "All Statuses" : status}
              {search ? ` · “${search}”` : ""}
            </div>
            <div className="mt-1 text-xs text-gray-500">
              Deduplicates SecurityIncident rows via arg_max(TimeGenerated, *) per IncidentNumber.
            </div>
          </div>
          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Forensic Spine</div>
            <div className="mt-2 flex flex-wrap gap-2">
              <Link to="/cases" className="rounded-lg border px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50">
                🗂️ Case Files →
              </Link>
              <Link to="/evidence" className="rounded-lg border px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50">
                🗄️ Evidence Locker →
              </Link>
              <Link to="/approvals" className="rounded-lg border px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50">
                ✅ SOAR Approvals →
              </Link>
            </div>
          </div>
        </div>

        <div className="rounded-2xl border bg-white p-8 text-center shadow-xs">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-brand/10 text-2xl">
            🛡️
          </div>
          <h2 className="mt-3 text-base font-semibold text-gray-900">
            {connections.length === 0 ? "Connect a Sentinel Workspace or Load Demo Data" : "Incident Queue Sync Ready"}
          </h2>
          <p className="mx-auto mt-1 max-w-xl text-xs leading-relaxed text-gray-500">
            {connections.length === 0
              ? "Onboard a live Microsoft Sentinel / Log Analytics workspace or load the synthetic Operation CloudPivot dataset (contoso-global-sec-ws) to populate multi-workspace incidents, entity chips, and AI triage scores."
              : "Workspace connection detected. Live SecurityInsights incident synchronization and deterministic 0–100 priority scoring populate this queue automatically."}
          </p>
          <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
            {canManageConnections && (
              <Link
                to="/admin/tenants"
                className="rounded-lg bg-brand px-3.5 py-2 text-xs font-medium text-white hover:bg-brand/90"
              >
                🏢 Configure Sentinel Workspaces
              </Link>
            )}
            <Link
              to="/admin/demodata"
              className="rounded-lg border border-gray-300 px-3.5 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              🎬 Demo Workspace Settings
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}

export default IncidentsPanel;
