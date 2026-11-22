import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "./AuthContext";
import { PROACTIVE_NAV } from "./navConfig";
import { filterPermissionedGroups } from "../utils/accessControl";

export function ProactiveSocOverviewPanel() {
  const { user } = useAuth();
  const [q, setQ] = useState("");
  const term = q.trim().toLowerCase();

  const visibleItems = filterPermissionedGroups(PROACTIVE_NAV, user);
  const groups: { name: string; items: typeof visibleItems }[] = [];
  for (const item of visibleItems) {
    if (item.group || groups.length === 0) {
      groups.push({ name: item.group ?? "Proactive SOC", items: [] });
    }
    groups[groups.length - 1].items.push(item);
  }

  const matches = (item: (typeof visibleItems)[number]) =>
    !term ||
    item.label.toLowerCase().includes(term) ||
    (item.desc ?? "").toLowerCase().includes(term);

  const filteredGroups = groups
    .map((g) => ({ ...g, items: g.items.filter(matches) }))
    .filter((g) => g.items.length > 0);

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-6 p-8">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold text-gray-900">Proactive SOC Engineering Hub</h1>
            <p className="mt-1 text-sm text-gray-500">
              Shift briefings, telemetry-grounded MITRE ATT&amp;CK coverage, AI KQL detection authoring,
              Sentinel ingestion FinOps, silent log-source radar, and Entra ID identity posture.
            </p>
          </div>
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter SOC capabilities…"
            className="w-60 rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm focus:border-brand-dark focus:outline-hidden"
          />
        </div>

        {filteredGroups.length === 0 ? (
          <p className="rounded-xl border border-dashed bg-white p-10 text-center text-sm text-gray-400">
            No Proactive SOC views match “{q}”.
          </p>
        ) : (
          filteredGroups.map((g) => (
            <div key={g.name}>
              <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-gray-500">
                {g.name}
              </div>
              <div className="grid grid-cols-[repeat(auto-fit,minmax(260px,1fr))] gap-3">
                {g.items.map((item) => (
                  <Link
                    key={item.id}
                    to={item.to}
                    className="group flex items-start gap-3 rounded-xl border bg-white p-4 transition hover:border-brand-dark/40 hover:shadow-xs"
                  >
                    <span className="text-2xl leading-none">{item.icon}</span>
                    <span className="min-w-0">
                      <span className="block font-medium text-gray-800 group-hover:text-brand-dark">
                        {item.label}
                      </span>
                      {item.desc && (
                        <span className="mt-1 block text-xs leading-relaxed text-gray-500">
                          {item.desc}
                        </span>
                      )}
                    </span>
                  </Link>
                ))}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export default ProactiveSocOverviewPanel;
