import { useEffect, useState } from "react";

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
