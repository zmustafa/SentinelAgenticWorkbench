import { useEffect, useState } from "react";
import type { QueryClient } from "@tanstack/react-query";

const PERSISTED_STATE_EVENT = "saw:persisted-state";

export const DEMO_WORKSPACE_ID = "contoso-global-sec-ws";
export const PRIMARY_WORKSPACE_KEY = "saw.dashboard.primaryWorkspace";

export function writePersistedValue<T>(key: string, value: T): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
    if (typeof window !== "undefined") {
      window.dispatchEvent(
        new CustomEvent(PERSISTED_STATE_EVENT, { detail: { key, value } }),
      );
    }
  } catch {
    /* ignore quota / unavailable storage */
  }
}

/**
 * Like useState, but persists the value to localStorage under `key` so it survives
 * navigation and reloads. Used by the coverage / radar / telemetry-intel / performance
 * screens to remember the last selected workload (scope) the user was looking at.
 */
export function usePersistedState<T>(key: string, initial: T): [T, (v: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const raw = localStorage.getItem(key);
      if (raw != null) return JSON.parse(raw) as T;
    } catch {
      /* ignore malformed / unavailable storage */
    }
    return initial;
  });

  useEffect(() => {
    try {
      localStorage.setItem(key, JSON.stringify(value));
    } catch {
      /* ignore quota / unavailable storage */
    }
  }, [key, value]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    function onSync(e: Event) {
      const detail = (e as CustomEvent<{ key?: string; value?: T }>).detail;
      if (detail && detail.key === key) {
        setValue(detail.value as T);
      }
    }
    window.addEventListener(PERSISTED_STATE_EVENT, onSync);
    return () => window.removeEventListener(PERSISTED_STATE_EVENT, onSync);
  }, [key]);

  return [value, setValue];
}

/**
 * One-shot rename of a persisted key. Call at module scope before the hook runs.
 *
 * Without this a renamed screen silently drops the user's stored selection. For a scope or
 * connection picker that is worse than an error: the screen quietly falls back to the default
 * connection, so the reader can end up looking at another tenant's data without noticing.
 * No-op when the new key already exists, so a user who has since made a choice keeps it.
 */
export function migratePersistedKey(oldKey: string, newKey: string): void {
  try {
    if (localStorage.getItem(newKey) != null) {
      localStorage.removeItem(oldKey);
      return;
    }
    const raw = localStorage.getItem(oldKey);
    if (raw == null) return;
    localStorage.setItem(newKey, raw);
    localStorage.removeItem(oldKey);
  } catch {
    /* ignore quota / unavailable storage */
  }
}

/**
 * Active Sentinel workspace / tenant connection shared across views.
 */
export const CONNECTION_KEY = "saw.workspaceId";

const LEGACY_CONNECTION_KEYS = [
  "saw.connectionId",
  "saw.entra.connectionId",
  "saw.graph.connection",
];

export function migrateConnectionKeys(): void {
  try {
    const existing = localStorage.getItem(CONNECTION_KEY);
    if (existing != null && JSON.parse(existing)) return;
    for (const key of LEGACY_CONNECTION_KEYS) {
      const raw = localStorage.getItem(key);
      if (raw != null && JSON.parse(raw)) {
        localStorage.setItem(CONNECTION_KEY, raw);
        return;
      }
    }
  } catch {
    /* ignore malformed / unavailable storage */
  }
}

export function useWorkspaceDeepLink(
  setWorkspaceId: (id: string) => void,
): void {
  useEffect(() => {
    const wid = new URLSearchParams(window.location.search).get("workspace_id");
    if (wid) {
      setWorkspaceId(wid);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}

const DEMO_QUERY_PREFIXES: readonly string[] = [
  "demoStatus",
  "workspaces",
  "azureConnections",
  "socOverview",
  "incidents",
  "incidentDetail",
  "warroomRuns",
  "warroomRun",
  "attackGraphs",
  "attackGraph",
  "coverageLatest",
  "finopsLatest",
  "connectorHealthLatest",
  "ruleTuningProposals",
  "huntTables",
  "liveWatchCampaigns",
  "livePortalWorkbooks",
  "evidence-list",
  "evidence-trash",
  "evidence",
  "connectors",
  "cases",
  "soarActions",
  "responseActions",
  "chats",
  "dashboard",
  "insightPacks",
  "insightRuns",
  "entra-status",
  "entra-posture",
  "entra-findings",
  "entra-setup",
  "entra-diagnostics",
  "entra-ca-coverage",
  "entra-ca-policies",
  "entra-ca-conflicts",
  "entra-ca-breakglass",
  "entra-priv-overview",
  "entra-priv-assignments",
  "entra-priv-pim",
  "entra-priv-activity",
  "entra-priv-crossplane",
  "entra-apps",
  "entra-apps-consent",
  "entra-app360",
  "entra-simulations",
  "entra-signals-overview",
  "entra-auth-methods",
  "entra-legacy-auth",
  "entra-failures",
  "entra-risky-users",
  "entra-patterns",
  "entra-gov-overview",
  "entra-gov-coverage",
  "entra-gov-reviews",
  "entra-gov-entitlement",
  "entra-gov-lifecycle",
  "entra-graph",
  "entra-graph-targets",
  "entra-graph-escalations",
  "entra-scanners",
  "entra-inbox",
];

export async function syncDemoClientState(
  qc: QueryClient,
  mode: "load" | "unload",
  workspaceId: string = DEMO_WORKSPACE_ID,
): Promise<void> {
  if (mode === "load") {
    const targetWs = workspaceId || DEMO_WORKSPACE_ID;
    writePersistedValue(PRIMARY_WORKSPACE_KEY, targetWs);
    writePersistedValue(CONNECTION_KEY, targetWs);
  } else {
    try {
      const curPrimary = JSON.parse(localStorage.getItem(PRIMARY_WORKSPACE_KEY) || '""');
      if (curPrimary === DEMO_WORKSPACE_ID || curPrimary === workspaceId) {
        writePersistedValue(PRIMARY_WORKSPACE_KEY, "");
      }
      const curConn = JSON.parse(localStorage.getItem(CONNECTION_KEY) || '""');
      if (curConn === DEMO_WORKSPACE_ID || curConn === "demo" || curConn === "demo-entra-tenant") {
        writePersistedValue(CONNECTION_KEY, "");
      }
    } catch {
      writePersistedValue(PRIMARY_WORKSPACE_KEY, "");
    }
    for (const demoScopedKey of [
      ["socOverview", DEMO_WORKSPACE_ID],
      ["coverageLatest", DEMO_WORKSPACE_ID],
      ["finopsLatest", DEMO_WORKSPACE_ID],
      ["connectorHealthLatest", DEMO_WORKSPACE_ID],
      ["ruleTuningProposals", DEMO_WORKSPACE_ID],
      ["huntTables", DEMO_WORKSPACE_ID],
      ["livePortalWorkbooks", DEMO_WORKSPACE_ID],
    ]) {
      qc.removeQueries({ queryKey: demoScopedKey });
    }
  }

  await Promise.all(
    DEMO_QUERY_PREFIXES.map((key) => qc.invalidateQueries({ queryKey: [key] })),
  );
}

