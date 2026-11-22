import { Link, useNavigate } from "react-router-dom";
import { FINOPS_NAV, FINOPS_TAB_IDS, type FinOpsTab } from "./navConfig";
import { useAuth } from "./AuthContext";
import { PageIntro } from "./PageIntro";

const TAB_DESCRIPTIONS: Record<FinOpsTab, { title: string; summary: string; kqlHint: string }> = {
  overview: {
    title: "Billable Ingestion Overview & Table Treemap",
    summary: "Profiles the Usage table across 30 days to rank billable GB per DataType, separating Analytics, Basic, and Auxiliary tier volumes.",
    kqlHint: "Usage | where TimeGenerated > ago(30d) | where IsBillable == true | summarize BillableGB = sum(Quantity) / 1000.0 by DataType",
  },
  "zombie-tables": {
    title: "Zombie Tables (Paid Ingestion, Zero Detections or Hunts)",
    summary: "Computes the set difference between high-cost billable tables and tables referenced by enabled Analytics Rules, Hunting Queries, or Workbooks.",
    kqlHint: "Usage | where IsBillable == true | summarize GB30d = sum(Quantity) / 1000.0 by DataType | order by GB30d desc",
  },
  spikes: {
    title: "Ingestion Spike Forensics",
    summary: "Detects sudden daily GB anomalies per table and drills into noisy device/source hosts, EventIDs, or verbose firewall actions.",
    kqlHint: "Usage | where IsBillable == true | make-series DailyGB = sum(Quantity) / 1000.0 on TimeGenerated step 1d by DataType",
  },
  "dcr-wizard": {
    title: "Data Collection Rule (DCR) KQL Filter Wizard",
    summary: "Generates safe ingestion-time transformKql filters (dropping benign noise before billing) with projected monthly USD savings and Bicep patches.",
    kqlHint: "source | where not (DeviceAction == 'Drop' and DestinationPort in (137, 138, 5353))",
  },
  "commitment-tiers": {
    title: "Sentinel & Log Analytics Commitment Tier Optimizer",
    summary: "Compares Pay-As-You-Go spend against 100 GB/day through 5,000 GB/day commitment tiers to identify immediate unit-cost break-even thresholds.",
    kqlHint: "Usage | where TimeGenerated > ago(30d) and IsBillable == true | summarize AvgDailyGB = sum(Quantity) / 1000.0 / 30.0",
  },
};

export function SentinelFinOpsPanel({ tab = "overview" }: { tab?: FinOpsTab }) {
  const navigate = useNavigate();
  const { has } = useAuth();
  const canChat = has("chat.use");
  const activeTab: FinOpsTab = FINOPS_TAB_IDS.has(tab) ? tab : "overview";
  const detail = TAB_DESCRIPTIONS[activeTab];

  function askFinOpsAgent() {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          prompt: `Analyze Microsoft Sentinel billable ingestion (${detail.title}): identify top cost drivers, Zombie Tables, and safe DCR KQL transformations.`,
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="💰"
          title="Microsoft Sentinel Ingestion FinOps"
          blurb="Eliminate wasted SIEM spend: uncover Zombie Tables with zero detection coverage, diagnose sudden ingestion spikes, right-size Commitment Tiers, and author DCR KQL filters."
          storageKey="sentinel-finops"
        />

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-white px-3 py-2 shadow-xs">
          <div className="flex flex-wrap items-center gap-1">
            {FINOPS_NAV.map((item) => {
              const to = item.id === "overview" ? "/finops" : `/finops/${item.id}`;
              const isActive = activeTab === item.id;
              return (
                <Link
                  key={item.id}
                  to={to}
                  className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    isActive
                      ? "bg-gray-900 text-white"
                      : "text-gray-600 hover:bg-gray-100"
                  }`}
                >
                  <span>{item.icon}</span>
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </div>
          {canChat && (
            <button
              type="button"
              onClick={askFinOpsAgent}
              className="rounded-lg bg-brand px-3 py-1.5 text-xs font-medium text-white hover:bg-brand/90"
            >
              💬 Analyze in Hunt Chat
            </button>
          )}
        </div>

        <div className="rounded-2xl border bg-white p-6 shadow-xs">
          <h2 className="text-base font-semibold text-gray-900">{detail.title}</h2>
          <p className="mt-1 text-xs leading-relaxed text-gray-600">{detail.summary}</p>
          <div className="mt-4 rounded-xl border border-gray-800 bg-gray-900 p-3.5 font-mono text-xs text-sky-300">
            {detail.kqlHint}
          </div>
          <div className="mt-4 flex flex-wrap items-center gap-2 text-xs text-gray-500">
            <span>Connect a Sentinel workspace or load Demo Data (<code className="font-mono">contoso-global-sec-ws</code>) to run live 30-day FinOps profiling.</span>
            <Link to="/admin/tenants" className="font-medium text-brand hover:underline">
              Configure Workspaces →
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}

export default SentinelFinOpsPanel;
