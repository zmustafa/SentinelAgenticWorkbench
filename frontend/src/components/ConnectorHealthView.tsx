import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "./AuthContext";
import { PageIntro } from "./PageIntro";

const CONNECTOR_FAMILIES = [
  { name: "Microsoft Entra ID (SigninLogs / AuditLogs)", cadence: "Real-time", method: "series_decompose_anomalies(1h)" },
  { name: "Microsoft Defender XDR (Device* / Email*)", cadence: "Near real-time", method: "series_decompose_anomalies(1h)" },
  { name: "AWS S3 / CloudTrail & VPC Flow", cadence: "5–15m batch", method: "Ingestion latency + EPS drop check" },
  { name: "Syslog / CommonSecurityLog Forwarders", cadence: "Continuous", method: "Per-collector Heartbeat + EPS flatline" },
];

export function ConnectorHealthPanel() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const canChat = has("chat.use");

  function runHealthHunt() {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          prompt: "Check Microsoft Sentinel data connector health across all populated tables and Heartbeat agents; flag any silent log sources or ingestion latency spikes.",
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
          icon="📡"
          title="Connector Health & Silent Log Source Radar"
          blurb="Continuously monitors hourly events-per-second (EPS) and Heartbeat telemetry with Kusto time-series anomaly decomposition so silent forwarders never masquerade as a quiet night."
          storageKey="connector-health"
        />

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white p-4 shadow-xs">
          <div className="text-xs text-gray-600">
            Detects sudden drop-to-zero flatlines and abnormal ingestion lag (<code className="font-mono">_TimeReceived - TimeGenerated</code>) per table and forwarder host.
          </div>
          <div className="flex items-center gap-2">
            {canChat && (
              <button
                type="button"
                onClick={runHealthHunt}
                className="rounded-lg bg-brand px-3 py-1.5 text-xs font-medium text-white hover:bg-brand/90"
              >
                💬 Audit Silent Sources in Chat
              </button>
            )}
            <Link to="/admin/tenants" className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50">
              🏢 Workspaces
            </Link>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {CONNECTOR_FAMILIES.map((family) => (
            <div key={family.name} className="rounded-xl border bg-white p-4 shadow-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-gray-800">{family.name}</span>
                <span className="rounded-full bg-gray-100 px-2 py-0.5 text-[11px] text-gray-600">
                  {family.cadence}
                </span>
              </div>
              <div className="mt-2 text-xs text-gray-500">
                Detector: <code className="rounded-sm bg-gray-100 px-1.5 py-0.5 font-mono text-[11px]">{family.method}</code>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default ConnectorHealthPanel;
