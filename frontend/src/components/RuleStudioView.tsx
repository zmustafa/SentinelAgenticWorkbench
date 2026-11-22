import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "./AuthContext";
import { PageIntro } from "./PageIntro";

const SAMPLE_KQL = `SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0
| summarize IpCount = dcount(IPAddress), IPs = make_set(IPAddress, 10) by UserPrincipalName, AppDisplayName
| where IpCount >= 3`;

export function RuleStudioPanel() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const canAuthor = has("rules.author");
  const canChat = has("chat.use");

  const [intent, setIntent] = useState(
    "Detect Entra ID interactive sign-ins where a single user authenticates from 3+ distinct autonomous systems within 1 hour, excluding corporate VPN watchlists.",
  );
  const [lookbackDays, setLookbackDays] = useState<7 | 14 | 30>(14);
  const [exportFormat, setExportFormat] = useState<"bicep" | "arm" | "yaml">("bicep");
  const [kqlDraft, setKqlDraft] = useState(SAMPLE_KQL);

  function handoffToChat() {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          prompt: `Draft and validate a schema-grounded Microsoft Sentinel scheduled KQL Analytics Rule (${lookbackDays}d lookback, export as ${exportFormat.toUpperCase()}) for: ${intent}`,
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
          icon="📐"
          title="AI KQL Rule Studio & Historical Backtester"
          blurb="Generate schema-validated Sentinel KQL detections against your indexed workspace columns, simulate daily alert volume over 7/14/30 days of historical logs, and export ARM, Bicep, or Sentinel YAML."
          storageKey="rule-studio"
        />

        {!canAuthor && (
          <div className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-800">
            Read-only mode — viewing Rule Studio templates requires <code className="font-mono">coverage.read</code>; authoring and backtesting requires <code className="font-mono">rules.author</code>.
          </div>
        )}

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="space-y-4 rounded-xl border bg-white p-5 shadow-xs">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-gray-500">
                Detection Threat Scenario
              </label>
              <textarea
                rows={4}
                value={intent}
                onChange={(e) => setIntent(e.target.value)}
                disabled={!canAuthor}
                className="mt-1.5 w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:border-brand focus:outline-hidden disabled:bg-gray-50"
              />
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <div>
                <span className="block text-xs font-medium text-gray-600">Backtest Window</span>
                <div className="mt-1 flex gap-1.5">
                  {([7, 14, 30] as const).map((d) => (
                    <button
                      key={d}
                      type="button"
                      onClick={() => setLookbackDays(d)}
                      className={`rounded-lg border px-2.5 py-1 text-xs font-medium ${
                        lookbackDays === d
                          ? "border-brand bg-brand/10 text-brand"
                          : "border-gray-200 text-gray-600 hover:bg-gray-50"
                      }`}
                    >
                      {d} days
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <span className="block text-xs font-medium text-gray-600">Export Artifact</span>
                <div className="mt-1 flex gap-1.5">
                  {(["bicep", "arm", "yaml"] as const).map((fmt) => (
                    <button
                      key={fmt}
                      type="button"
                      onClick={() => setExportFormat(fmt)}
                      className={`rounded-lg border px-2.5 py-1 text-xs font-medium uppercase ${
                        exportFormat === fmt
                          ? "border-gray-900 bg-gray-900 text-white"
                          : "border-gray-200 text-gray-600 hover:bg-gray-50"
                      }`}
                    >
                      {fmt}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {canChat && (
              <div className="pt-1">
                <button
                  type="button"
                  onClick={handoffToChat}
                  className="rounded-lg bg-brand px-3.5 py-2 text-xs font-medium text-white hover:bg-brand/90"
                >
                  ✨ Draft &amp; Backtest with Agent →
                </button>
              </div>
            )}
          </div>

          <div className="space-y-3 rounded-xl border bg-white p-5 shadow-xs">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Guarded KQL Detection Draft
              </span>
              <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-700">
                TimeGenerated bounded
              </span>
            </div>
            <textarea
              rows={9}
              value={kqlDraft}
              onChange={(e) => setKqlDraft(e.target.value)}
              disabled={!canAuthor}
              spellCheck={false}
              className="w-full rounded-lg border border-gray-800 bg-gray-900 p-3 font-mono text-xs leading-relaxed text-emerald-300 focus:outline-hidden"
            />
            <p className="text-[11px] text-gray-500">
              Every simulated backtest wraps your detection query in non-destructive daily <code className="font-mono">bin(TimeGenerated, 1d)</code> buckets and enforces scan-volume limits via <code className="font-mono">kql_guard</code>.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

export default RuleStudioPanel;
