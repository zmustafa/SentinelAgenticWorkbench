import { Link } from "react-router-dom";
import { useAuth } from "./AuthContext";
import { PageIntro } from "./PageIntro";

const MITRE_TACTICS = [
  "Reconnaissance",
  "Resource Development",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
] as const;

const CELL_LEGEND = [
  { label: "Covered", badge: "bg-emerald-100 text-emerald-800 border-emerald-200", desc: "Populated workspace table + enabled Sentinel Analytics Rule" },
  { label: "Untapped Telemetry", badge: "bg-amber-100 text-amber-800 border-amber-200", desc: "Logs are ingested and paid for, but zero active detections cover this technique" },
  { label: "Broken Rule", badge: "bg-red-100 text-red-800 border-red-200", desc: "Enabled Analytics Rule references an empty or missing table" },
  { label: "No Telemetry", badge: "bg-gray-100 text-gray-600 border-gray-200", desc: "Neither table telemetry nor Analytics Rules present" },
];

export function MitreCoveragePanel() {
  const { has } = useAuth();
  const canAuthorRules = has("rules.author");

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="🧬"
          title="Telemetry-Grounded MITRE ATT&CK Coverage"
          blurb="Cross-references populated Log Analytics tables against active Microsoft Sentinel Analytics Rules to expose untapped telemetry blind spots and broken rules referencing empty tables."
          storageKey="mitre-coverage"
        />

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white p-4 shadow-xs">
          <div className="flex flex-wrap items-center gap-2">
            {CELL_LEGEND.map((item) => (
              <span
                key={item.label}
                title={item.desc}
                className={`rounded-full border px-2.5 py-1 text-xs font-medium ${item.badge}`}
              >
                {item.label}
              </span>
            ))}
          </div>
          <div className="flex items-center gap-2">
            {canAuthorRules && (
              <Link
                to="/rule-studio"
                className="rounded-lg bg-brand px-3 py-1.5 text-xs font-medium text-white hover:bg-brand/90"
              >
                📐 Open AI KQL Rule Studio →
              </Link>
            )}
            <Link
              to="/finops/zombie-tables"
              className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              🧟 Compare Zombie Tables →
            </Link>
          </div>
        </div>

        <div className="overflow-x-auto rounded-xl border bg-white p-4 shadow-xs">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-gray-800">Enterprise ATT&amp;CK Tactic Matrix (14 Tactics)</h2>
            <span className="text-xs text-gray-400">Connect a Sentinel workspace or load Demo Data to compute live cell states</span>
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
            {MITRE_TACTICS.map((tactic, idx) => (
              <div key={tactic} className="rounded-lg border border-gray-200 bg-gray-50/70 p-3">
                <div className="text-[10px] font-semibold uppercase tracking-wide text-gray-400">
                  TA{(idx + 1).toString().padStart(2, "0")}
                </div>
                <div className="mt-0.5 text-xs font-semibold text-gray-800">{tactic}</div>
                <div className="mt-2 text-[11px] text-gray-500">Awaiting workspace scan</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export default MitreCoveragePanel;
