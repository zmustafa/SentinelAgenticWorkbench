import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "./AuthContext";
import { PageIntro } from "./PageIntro";

type ApprovalFilter = "proposed" | "applied" | "rolled_back" | "rejected";

const FILTER_TABS: { id: ApprovalFilter; label: string; badgeClass: string }[] = [
  { id: "proposed", label: "Pending Approval", badgeClass: "bg-amber-100 text-amber-800" },
  { id: "applied", label: "Approved & Applied", badgeClass: "bg-green-100 text-green-800" },
  { id: "rolled_back", label: "Rolled Back", badgeClass: "bg-sky-100 text-sky-800" },
  { id: "rejected", label: "Rejected", badgeClass: "bg-gray-100 text-gray-700" },
];

const GUARDRAILS = [
  {
    icon: "🛑",
    title: "Break-Glass & Global Admin Hard Block",
    detail: "Account disable and session revocation are unconditionally blocked on confirmed break-glass accounts and Global Administrators.",
  },
  {
    icon: "🌐",
    title: "RFC1918 & Azure Fabric IP Protection",
    detail: "NSG/WAF containment blocks reject RFC1918 private ranges, loopback, and Azure WireServer (168.63.129.16) addresses.",
  },
  {
    icon: "📸",
    title: "Encrypted Pre-State Snapshot & 1-Click Rollback",
    detail: "Every approved action captures encrypted before/after state and expected ETag hashes so operators can revert changes in one click.",
  },
];

export function ResponseApprovalsPanel() {
  const { has } = useAuth();
  const canPropose = has("soar.propose");
  const canApprove = has("soar.approve");
  const canRollback = has("soar.rollback");
  const [tab, setTab] = useState<ApprovalFilter>("proposed");

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="✅"
          title="SOAR Approvals & Reversible Containment"
          blurb="Every write-classified Sentinel, Entra ID, NSG, or Watchlist action is staged here for explicit human review, blast-radius verification, and audited 1-click rollback."
          storageKey="approvals"
        />

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white px-4 py-3 shadow-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            {FILTER_TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  tab === t.id
                    ? "bg-gray-900 text-white"
                    : "text-gray-600 hover:bg-gray-100"
                }`}
              >
                <span>{t.label}</span>
                <span className={`rounded-full px-1.5 py-0.5 text-[10px] ${tab === t.id ? "bg-white/20 text-white" : t.badgeClass}`}>
                  0
                </span>
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs text-gray-500">
            <span className={`rounded-full px-2.5 py-0.5 font-medium ${canPropose ? "bg-blue-50 text-blue-700" : "bg-gray-100 text-gray-500"}`}>
              {canPropose ? "✓ Can propose" : "Read-only"}
            </span>
            <span className={`rounded-full px-2.5 py-0.5 font-medium ${canApprove ? "bg-emerald-50 text-emerald-700" : "bg-gray-100 text-gray-500"}`}>
              {canApprove ? "✓ Approver" : "Approval requires SOC Commander"}
            </span>
            {canRollback && (
              <span className="rounded-full bg-violet-50 px-2.5 py-0.5 font-medium text-violet-700">
                ✓ Rollback enabled
              </span>
            )}
          </div>
        </div>

        <div className="rounded-2xl border bg-white p-8 text-center shadow-xs">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-50 text-2xl">
            🔒
          </div>
          <h2 className="mt-3 text-base font-semibold text-gray-900">
            No {FILTER_TABS.find((t) => t.id === tab)?.label.toLowerCase()} actions
          </h2>
          <p className="mx-auto mt-1 max-w-xl text-xs leading-relaxed text-gray-500">
            Sentinel Agent Workbench operates read-only by default. When an analyst or SOC War Room proposes a containment action (such as revoking Entra sessions, adding a Watchlist entry, publishing a Threat Intel indicator, or updating a Sentinel Incident), it queues here for blast-radius inspection before execution.
          </p>
          <div className="mt-4 flex flex-wrap justify-center gap-2">
            <Link to="/incidents" className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50">
              🚨 View Incidents Queue
            </Link>
            <Link to="/chat" className="rounded-lg bg-brand px-3 py-1.5 text-xs font-medium text-white hover:bg-brand/90">
              💬 Open Hunt Chat
            </Link>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {GUARDRAILS.map((g) => (
            <div key={g.title} className="rounded-xl border bg-white p-4 shadow-xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-gray-800">
                <span>{g.icon}</span>
                <span>{g.title}</span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-gray-500">{g.detail}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default ResponseApprovalsPanel;
