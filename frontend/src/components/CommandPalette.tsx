import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { useAuth } from "./AuthContext";
import { DESTINATIONS, type Destination } from "../help/content";
import { canAccess } from "../utils/accessControl";
import { routeRequirement } from "./routeAccess";
import { recentItemIcon, useRecentItems } from "./RecentItems";

/**
 * Global Command Palette — press Ctrl/⌘+K anywhere to jump to any SAW screen,
 * active Microsoft Sentinel incident, forensic case file, or custom SOC sub-agent.
 */
export function CommandPalette() {
  const navigate = useNavigate();
  const { user, has } = useAuth();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const recentQ = useRecentItems(8);

  const canIncidents = has("incidents.read");
  const canCases = has("cases.read");
  const canAgents = has("agents.read") && has("chat.use");

  const incidentsQ = useQuery({
    queryKey: ["paletteIncidents"],
    queryFn: () => api.incidents(),
    enabled: open && canIncidents,
    staleTime: 60_000,
    retry: false,
  });
  const casesQ = useQuery({
    queryKey: ["paletteCases"],
    queryFn: () => api.cases({ openOnly: true }),
    enabled: open && canCases,
    staleTime: 60_000,
    retry: false,
  });
  const agentsQ = useQuery({
    queryKey: ["paletteAgents"],
    queryFn: api.customAgents,
    enabled: open && canAgents,
    staleTime: 60_000,
    retry: false,
  });

  // Global hotkey: Ctrl/⌘+K toggles the palette anywhere.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const mod = e.ctrlKey || e.metaKey;
      if (mod && (e.key === "k" || e.key === "K")) {
        e.preventDefault();
        setOpen((v) => !v);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
      // Focus after the modal paints.
      const t = setTimeout(() => inputRef.current?.focus(), 20);
      return () => clearTimeout(t);
    }
  }, [open]);

  const items = useMemo(() => {
    const seenRecentPaths = new Set<string>();
    const recent: Destination[] = [];
    for (const item of recentQ.data?.items ?? []) {
      if (seenRecentPaths.has(item.route)) continue;
      seenRecentPaths.add(item.route);
      recent.push({
        label: item.title,
        path: item.route,
        group: "Recently visited",
        icon: recentItemIcon(item.kind),
        subtitle: item.subtitle || undefined,
        keywords: `${item.subtitle} ${item.kind.replace(/_/g, " ")}`,
      });
    }
    const recentPaths = seenRecentPaths;

    const destinations = DESTINATIONS.filter(
      (destination) =>
        !recentPaths.has(destination.path) &&
        canAccess(user, routeRequirement(destination.path)),
    );

    const liveIncidents: Destination[] = (incidentsQ.data?.incidents ?? [])
      .slice(0, 25)
      .map((inc) => ({
        label: `Incident #${inc.incident_number} · ${inc.title}`,
        path: `/incidents?workspace=${encodeURIComponent(inc.workspace_id)}&incident=${inc.incident_number}`,
        group: "Sentinel Incidents",
        icon: "🚨",
        subtitle: `${inc.severity} · ${inc.status} · ${inc.workspace_name}`,
        keywords: `incident ${inc.incident_number} ${inc.severity} ${inc.status} ${inc.workspace_name} ${(inc.mitre_tactics_json ?? []).join(" ")}`,
      }));

    const liveCases: Destination[] = (casesQ.data?.cases ?? [])
      .slice(0, 20)
      .map((c) => ({
        label: c.title,
        path: `/cases/${encodeURIComponent(c.id)}`,
        group: "Forensic Cases",
        icon: "🗂️",
        subtitle: `${c.severity} · ${c.status}`,
        keywords: `case ${c.id} ${c.severity} ${c.status}`,
      }));

    const liveAgents: Destination[] = (agentsQ.data?.agents ?? [])
      .filter((a) => a.enabled !== false)
      .slice(0, 25)
      .map((a) => ({
        label: `${a.name}`,
        path: `/chat?agent=${encodeURIComponent(a.id)}`,
        group: "Custom SOC Agents",
        icon: "🤖",
        subtitle: `Start Hunt Chat · ${a.category ?? "general"}`,
        keywords: `agent custom ${a.name} ${a.category ?? ""} ${a.instructions.slice(0, 120)}`,
      }));

    const q = query.trim().toLowerCase();
    if (!q) {
      return [...recent, ...destinations];
    }

    const seenAllPaths = new Set<string>();
    const all: Destination[] = [];
    for (const d of [...recent, ...destinations, ...liveIncidents, ...liveCases, ...liveAgents]) {
      if (seenAllPaths.has(d.path)) continue;
      seenAllPaths.add(d.path);
      all.push(d);
    }
    const tokens = q.split(/\s+/);
    return all.filter((d) => {
      const hay = `${d.label} ${d.subtitle ?? ""} ${d.group} ${d.path} ${d.keywords ?? ""}`.toLowerCase();
      return tokens.every((t) => hay.includes(t));
    });
  }, [
    query,
    recentQ.data?.items,
    user,
    incidentsQ.data?.incidents,
    casesQ.data?.cases,
    agentsQ.data?.agents,
  ]);

  // Group while preserving order.
  const grouped = useMemo(() => {
    const out: { group: string; items: { d: Destination; index: number }[] }[] = [];
    items.forEach((d, index) => {
      let bucket = out.find((g) => g.group === d.group);
      if (!bucket) {
        bucket = { group: d.group, items: [] };
        out.push(bucket);
      }
      bucket.items.push({ d, index });
    });
    return out;
  }, [items]);

  function choose(d: Destination) {
    setOpen(false);
    navigate(d.path);
  }

  function onKeyDown(e: React.KeyboardEvent) {
    if (e.key === "Escape") {
      e.preventDefault();
      setOpen(false);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, Math.max(items.length - 1, 0)));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      const d = items[active];
      if (d) choose(d);
    }
  }

  // Keep the active row in view.
  useEffect(() => {
    if (!open) return;
    const el = listRef.current?.querySelector<HTMLElement>(`[data-idx="${active}"]`);
    el?.scrollIntoView({ block: "nearest" });
  }, [active, open]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      className="fixed inset-0 z-60 flex items-start justify-center bg-black/40 px-4 pt-[11vh] backdrop-blur-[1px]"
      onClick={() => setOpen(false)}
    >
      <div
        className="w-full max-w-2xl overflow-hidden rounded-2xl border border-gray-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b px-4 py-3">
          <span className="text-gray-400">⌕</span>
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => { setQuery(e.target.value); setActive(0); }}
            onKeyDown={onKeyDown}
            placeholder="Jump to Live Watch, Cohort Blast-Radius, Portal Workbooks, Zombie Tables, incidents, cases, or agents…"
            className="w-full bg-transparent text-sm outline-hidden placeholder:text-gray-400"
            aria-label="Command palette search"
          />
          <kbd className="rounded-sm border bg-gray-50 px-1.5 py-0.5 text-[10px] text-gray-400">Esc</kbd>
        </div>
        <div ref={listRef} className="max-h-[54vh] overflow-y-auto py-1">
          {items.length === 0 ? (
            <div className="px-4 py-8 text-center text-sm text-gray-400">No matching screens, incidents, cases, or agents.</div>
          ) : (
            grouped.map((g) => (
              <div key={g.group}>
                <div className="px-4 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-wide text-gray-400">{g.group}</div>
                {g.items.map(({ d, index }) => (
                  <button
                    key={`${g.group}:${d.path}:${index}`}
                    data-idx={index}
                    onMouseEnter={() => setActive(index)}
                    onClick={() => choose(d)}
                    className={`flex w-full items-center gap-3 px-4 py-2 text-left text-sm ${
                      index === active ? "bg-brand/10 text-brand" : "text-gray-700 hover:bg-gray-50"
                    }`}
                  >
                    <span className="shrink-0 text-base" aria-hidden>{d.icon}</span>
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium">{d.label}</div>
                      {d.subtitle && (
                        <div className="truncate text-[11px] text-gray-400">{d.subtitle}</div>
                      )}
                    </div>
                    {d.adminOnly && (
                      <span className="shrink-0 rounded-sm bg-gray-100 px-1.5 py-0.5 text-[9px] uppercase text-gray-400">
                        admin
                      </span>
                    )}
                    <span className="hidden shrink-0 font-mono text-[10px] text-gray-400 sm:inline">
                      {d.path.split("?")[0]}
                    </span>
                  </button>
                ))}
              </div>
            ))
          )}
        </div>
        <div className="flex items-center justify-between border-t bg-gray-50 px-4 py-2 text-[11px] text-gray-400">
          <span>
            <kbd className="rounded-sm border bg-white px-1">↑</kbd>{" "}
            <kbd className="rounded-sm border bg-white px-1">↓</kbd> navigate ·{" "}
            <kbd className="rounded-sm border bg-white px-1">↵</kbd> open ·{" "}
            <kbd className="rounded-sm border bg-white px-1">Esc</kbd> close
          </span>
          <span>Sentinel Agentic Workbench · ⌘K</span>
        </div>
      </div>
    </div>
  );
}
