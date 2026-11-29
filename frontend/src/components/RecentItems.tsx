import { useEffect, useMemo } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation } from "react-router-dom";
import { api, type RecentItemTouch } from "../api";
import { queryKeys } from "../queryKeys";
import { CONNECTION_KEY } from "../utils/persistedState";
import { useAuth } from "./AuthContext";

const CHANNEL = "saw-recent-items";
const CHANGE_KEY = "saw.recentItems.changed";
const TOUCH_INTERVAL_MS = 10 * 60_000;
const touchedAt = new Map<string, number>();
const TAB_ORIGIN = globalThis.crypto?.randomUUID?.()
  ?? `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;

const GENERIC: Array<[prefix: string, kind: string, title: string]> = [
  ["/live-watch", "live_watch", "Live Campaign Watch"],
  ["/cohort-audit", "cohort_audit", "Cohort Blast-Radius"],
  ["/portal-workbooks", "portal_workbooks", "Sentinel Portal Workbooks"],
  ["/connector-health", "connector_health", "Connector Health"],
  ["/rule-studio", "rule_studio", "AI KQL Rule Studio"],
  ["/rule-tuning", "rule_tuning", "Rule Tuner"],
  ["/ueba", "ueba", "UEBA, Anomalies & TI Hub"],
  ["/sentinel-ops", "sentinel_ops", "Watchlists, Hunts & Ops"],
  ["/incidents", "incident", "Incidents Queue"],
  ["/approvals", "approvals", "SOAR Approvals"],
  ["/insights", "insight", "SOC Insight Packs"],
  ["/evidence", "evidence", "Evidence Locker"],
  ["/coverage", "coverage", "MITRE Coverage"],
  ["/finops", "finops", "Sentinel FinOps"],
  ["/entra", "entra", "Entra ID"],
  ["/graph", "graph", "Attack Graph"],
];

const ICONS: Record<string, string> = {
  chat: "💬",
  warroom: "🕵️",
  live_watch: "📡",
  cohort_audit: "🧮",
  portal_workbooks: "📊",
  incident: "🚨",
  case: "🗂️",
  insight: "🧠",
  evidence: "🗄️",
  approvals: "✅",
  graph: "🕸️",
  entra: "🆔",
  coverage: "🧬",
  rule_studio: "📐",
  rule_tuning: "🎛️",
  ueba: "🎯",
  sentinel_ops: "📋",
  finops: "💰",
  connector_health: "📡",
};

export function recentItemIcon(kind: string): string {
  return ICONS[kind] ?? "↗";
}

function storedConnectionId(): string | undefined {
  try {
    const value = JSON.parse(localStorage.getItem(CONNECTION_KEY) || "null");
    return typeof value === "string" && value ? value : undefined;
  } catch {
    return undefined;
  }
}

function matchRoute(pathname: string, search: string): RecentItemTouch | null {
  if (pathname === "/" || pathname === "/dashboard" || pathname === "/chat"
      || pathname === "/proactive" || pathname.startsWith("/admin")
      || pathname === "/automations" || pathname === "/notifications") return null;
  const segments = pathname.split("/").filter(Boolean);
  if (segments[0] === "c" || segments[0] === "warroom") return null;
  let kind = "";
  let key = "";
  let title = "";

  if (segments[0] === "cases" && segments[1]) {
    [kind, key, title] = ["case", segments[1], "Case"];
  } else if (segments[0] === "graph" && segments[1]) {
    [kind, key, title] = ["graph", segments[1], "Attack Graph"];
  } else {
    const generic = GENERIC.find(([prefix]) => pathname === prefix || pathname.startsWith(`${prefix}/`));
    if (!generic) return null;
    [, kind, title] = generic;
    key = kind;
  }

  const params = new URLSearchParams(search);
  const connectionId = params.get("workspace_id") || params.get("connection_id") || storedConnectionId() || null;
  return {
    kind,
    item_key: key === kind ? [kind, connectionId || "default"].join(":") : key,
    title,
    subtitle: "",
    route: `${pathname}${search}`,
    connection_id: connectionId,
    workload_id: null,
  };
}

function headingTitle(fallback: string): string {
  const heading = document.querySelector<HTMLElement>("main h1");
  const text = heading?.textContent?.replace(/\s+/g, " ").trim() || "";
  if (!text || text.startsWith("Welcome back")) return fallback;
  return text.slice(0, 256);
}

function notifyRecentChanged(): void {
  try {
    const channel = new BroadcastChannel(CHANNEL);
    // The caller already invalidates its own query. Tag the broadcast so this tab does not
    // process the cross-tab echo, and avoid also writing localStorage when BroadcastChannel
    // succeeds (writing both caused every other tab to fire TWO invalidations per click).
    channel.postMessage({ type: "changed", origin: TAB_ORIGIN });
    channel.close();
    return;
  } catch {
    // BroadcastChannel may be unavailable in an embedded/private browser; fall back below.
  }
  try {
    localStorage.setItem(CHANGE_KEY, String(Date.now()));
  } catch {
    // Server persistence still succeeds when browser storage is unavailable.
  }
}

export function useRecentItems(limit = 8) {
  const queryClient = useQueryClient();
  useEffect(() => {
    const invalidateActiveOnly = () => {
      void queryClient.invalidateQueries({
        queryKey: queryKeys.dashboard.recentItems,
        refetchType: "active",
      });
    };
    let channel: BroadcastChannel | undefined;
    try {
      channel = new BroadcastChannel(CHANNEL);
      channel.onmessage = (event) => {
        if (event.data?.origin !== TAB_ORIGIN) {
          invalidateActiveOnly();
        }
      };
    } catch {
      // The local query cache still updates in this tab.
    }
    const onStorage = (event: StorageEvent) => {
      if (event.key === CHANGE_KEY) {
        invalidateActiveOnly();
      }
    };
    window.addEventListener("storage", onStorage);
    return () => {
      channel?.close();
      window.removeEventListener("storage", onStorage);
    };
  }, [queryClient]);
  return useQuery({
    queryKey: queryKeys.dashboard.recentItems,
    queryFn: () => api.recentItems(limit),
    staleTime: 30_000,
    retry: false,
  });
}

export function useRecentItem(item: RecentItemTouch | null): void {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const stable = useMemo(() => item && JSON.stringify(item), [item]);
  useEffect(() => {
    if (!user || !stable) return;
    const value = JSON.parse(stable) as RecentItemTouch;
    const touchKey = `${user.tenant_id}:${user.subject}:${value.kind}:${value.item_key}:${value.route}`;
    const now = Date.now();
    if (touchedAt.size > 200) {
      for (const [key, touched] of touchedAt) {
        if (now - touched >= TOUCH_INTERVAL_MS) touchedAt.delete(key);
      }
    }
    if (now - (touchedAt.get(touchKey) ?? 0) < TOUCH_INTERVAL_MS) return;
    const timer = window.setTimeout(() => {
      const enriched = { ...value, title: headingTitle(value.title) };
      void api.touchRecentItem(enriched).then(() => {
        touchedAt.set(touchKey, Date.now());
        void queryClient.invalidateQueries({ queryKey: queryKeys.dashboard.recentItems });
        notifyRecentChanged();
      }).catch(() => {
        // Navigation history is best-effort and must never break the destination page.
      });
    }, 2_000);
    return () => window.clearTimeout(timer);
  }, [queryClient, stable, user]);
}

/** Track approved entity/scoped routes after they remain open long enough to count as a visit. */
export function RecentItemTracker() {
  const location = useLocation();
  const item = useMemo(
    () => matchRoute(location.pathname, location.search),
    [location.pathname, location.search],
  );
  useRecentItem(item);
  return null;
}

export function announceRecentChanged(): void {
  notifyRecentChanged();
}
