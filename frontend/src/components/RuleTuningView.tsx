import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "./AuthContext";
import { PageIntro } from "./PageIntro";

export function RuleTuningPanel() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const canPropose = has("tuning.propose");
  const canChat = has("chat.use");

  function analyzeNoisyRules() {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          prompt: "Identify the highest-false-positive Microsoft Sentinel Analytics Rules over the last 30 days, cluster recurring benign entities, and propose backtested KQL exclusion clauses.",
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
          icon="🎛️"
          title="False-Positive Analytics Rule Tuner"
          blurb="Correlates closed BenignPositive / FalsePositive Sentinel incidents by Analytics Rule, clusters noisy scanners or service principals, and validates KQL exclusion diffs against 30 days of historical telemetry."
          storageKey="rule-tuning"
        />

        {!canPropose && (
          <div className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-800">
            Read-only mode — proposing KQL exclusion patches requires <code className="font-mono">tuning.propose</code>; deploying approved rule changes requires <code className="font-mono">rules.deploy</code>.
          </div>
        )}

        <div className="rounded-2xl border bg-white p-6 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-gray-900">Closed False-Positive Rule Leaderboard</h2>
              <p className="mt-1 text-xs text-gray-500">
                Ranks rules by <code className="font-mono">Closed (FalsePositive + BenignPositive) / Total Incidents</code> and links proposed exclusion patches directly to SOAR Approvals for human review and 1-click rollback.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              {canChat && (
                <button
                  type="button"
                  onClick={analyzeNoisyRules}
                  className="rounded-lg bg-brand px-3.5 py-2 text-xs font-medium text-white hover:bg-brand/90"
                >
                  💬 Analyze Noisy Rules in Chat
                </button>
              )}
              <Link
                to="/approvals"
                className="rounded-lg border px-3.5 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                ✅ Pending Rule Approvals →
              </Link>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default RuleTuningPanel;
