import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { API_BASE, HttpError, downloadBlob, http } from "../../api/http";
import { formatError } from "../../utils/format";

export type ExportFormat = "docx" | "pdf" | "md";
export type ExportScope = "message" | "chat";

interface ExportPrefs {
  scope: ExportScope;
  includePrompts: boolean;
  includeKql: boolean;
  includeToolTrace: boolean;
  includeMetadata: boolean;
  defangIocs: boolean;
}

const STORAGE_KEY = "saw.chatExport.prefs";

const DEFAULT_PREFS: ExportPrefs = {
  scope: "message",
  includePrompts: true,
  includeKql: true,
  includeToolTrace: false,
  includeMetadata: true,
  defangIocs: false,
};

function loadPrefs(): ExportPrefs {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_PREFS;
    const parsed = JSON.parse(raw) as Partial<ExportPrefs>;
    return {
      scope: parsed.scope === "chat" ? "chat" : "message",
      includePrompts: typeof parsed.includePrompts === "boolean" ? parsed.includePrompts : true,
      includeKql: typeof parsed.includeKql === "boolean" ? parsed.includeKql : true,
      includeToolTrace: typeof parsed.includeToolTrace === "boolean" ? parsed.includeToolTrace : false,
      includeMetadata: typeof parsed.includeMetadata === "boolean" ? parsed.includeMetadata : true,
      defangIocs: typeof parsed.defangIocs === "boolean" ? parsed.defangIocs : false,
    };
  } catch {
    return DEFAULT_PREFS;
  }
}

function savePrefs(prefs: ExportPrefs): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    /* ignore storage quota / privacy mode */
  }
}

function fallbackFilename(chatTitle: string | undefined, format: ExportFormat): string {
  const slug = (chatTitle || "investigation-report")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^[-._]+|[-._]+$/g, "")
    .slice(0, 56)
    .toLowerCase();
  const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, "");
  return `saw-${slug || "investigation-report"}-${stamp}.${format}`;
}

export default function ExportMessagePopover({
  chatId,
  messageId,
  messageContent,
  getAllAssistantContents,
  chatTitle,
  onClose,
}: {
  chatId: string;
  messageId: string;
  messageContent?: string;
  getAllAssistantContents?: () => string[];
  chatTitle?: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [prefs, setPrefs] = useState<ExportPrefs>(loadPrefs);
  const [busyFormat, setBusyFormat] = useState<ExportFormat | "copy" | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (panelRef.current && !panelRef.current.contains(target)) {
        // Let parent button handle toggle if clicked directly on trigger
        if ((target as HTMLElement)?.closest?.("[data-export-trigger]")) return;
        onClose();
      }
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDown);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDown);
    };
  }, [onClose]);

  function updatePref<K extends keyof ExportPrefs>(key: K, value: ExportPrefs[K]) {
    setPrefs((prev) => {
      const next = { ...prev, [key]: value };
      savePrefs(next);
      return next;
    });
    setFeedback(null);
  }

  function applyPreset(preset: "executive" | "analyst" | "forensic") {
    const next: ExportPrefs =
      preset === "executive"
        ? {
            ...prefs,
            includePrompts: false,
            includeKql: false,
            includeToolTrace: false,
            includeMetadata: true,
          }
        : preset === "analyst"
          ? {
              ...prefs,
              includePrompts: true,
              includeKql: true,
              includeToolTrace: false,
              includeMetadata: true,
            }
          : {
              ...prefs,
              includePrompts: true,
              includeKql: true,
              includeToolTrace: true,
              includeMetadata: true,
            };
    setPrefs(next);
    savePrefs(next);
    setFeedback(null);
  }

  const activePreset =
    !prefs.includePrompts && !prefs.includeKql && !prefs.includeToolTrace
      ? "executive"
      : prefs.includePrompts && prefs.includeKql && prefs.includeToolTrace
        ? "forensic"
        : prefs.includePrompts && prefs.includeKql && !prefs.includeToolTrace
          ? "analyst"
          : null;

  async function requestExport(format: ExportFormat): Promise<{ blob: Blob; filename: string }> {
    let tz = "America/Chicago";
    try {
      tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "America/Chicago";
    } catch {
      /* fallback */
    }

    let mermaidImages: Record<string, { png_base64: string; width: number; height: number }> | undefined;
    if (format === "docx" || format === "pdf") {
      try {
        let relevantMd: string[] = [];
        if (prefs.scope === "message" && messageContent) {
          relevantMd = [messageContent];
        } else if (prefs.scope === "chat" && getAllAssistantContents) {
          relevantMd = getAllAssistantContents();
        } else {
          type MinMsg = { id: string; role: string; content: string };
          let msgs = qc.getQueryData<MinMsg[]>(["messages", chatId]);
          if (!msgs || msgs.length === 0) {
            msgs = await http<MinMsg[]>(`/chats/${encodeURIComponent(chatId)}/messages`);
          }
          relevantMd = (msgs ?? [])
            .filter((m) => m.role === "assistant" && (prefs.scope === "chat" || m.id === messageId))
            .map((m) => m.content || "");
        }
        if (relevantMd.some((md) => /```mermaid|~~~mermaid/i.test(md))) {
          const { renderMermaidBlocksForExport } = await import("../../utils/mermaidCopy");
          const rendered = await renderMermaidBlocksForExport(relevantMd);
          if (Object.keys(rendered).length > 0) {
            mermaidImages = rendered;
          }
        }
      } catch {
        /* graceful server fallback */
      }
    }

    const res = await fetch(`${API_BASE}/chats/${encodeURIComponent(chatId)}/export`, {
      method: "POST",
      credentials: "include",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        format,
        scope: prefs.scope,
        message_id: prefs.scope === "message" ? messageId : null,
        include_prompts: prefs.includePrompts,
        include_kql: prefs.includeKql,
        include_tool_trace: prefs.includeToolTrace,
        include_metadata: prefs.includeMetadata,
        defang_iocs: prefs.defangIocs,
        timezone_name: tz,
        ...(mermaidImages ? { mermaid_images: mermaidImages } : {}),
      }),
    });
    if (!res.ok) {
      let detail = `${res.status} ${res.statusText}`;
      try {
        const body = await res.json();
        if (body && typeof body.detail === "string") detail = body.detail;
      } catch {
        /* non-JSON */
      }
      throw new HttpError(res.status, detail);
    }
    const filename =
      res.headers.get("X-Export-Filename") ||
      fallbackFilename(chatTitle, format);
    const blob = await res.blob();
    return { blob, filename };
  }

  async function handleDownload(format: ExportFormat) {
    setBusyFormat(format);
    setFeedback(null);
    try {
      const { blob, filename } = await requestExport(format);
      downloadBlob(blob, filename);
      const label = format === "docx" ? "Word (.docx)" : format === "pdf" ? "PDF (.pdf)" : "Markdown (.md)";
      setFeedback({ kind: "ok", text: `Downloaded ${label}` });
    } catch (e) {
      setFeedback({ kind: "err", text: formatError(e) });
    } finally {
      setBusyFormat(null);
    }
  }

  async function handleCopyMarkdown() {
    setBusyFormat("copy");
    setFeedback(null);
    try {
      const { blob } = await requestExport("md");
      const text = await blob.text();
      await navigator.clipboard.writeText(text);
      setFeedback({ kind: "ok", text: "Copied formatted Markdown to clipboard" });
    } catch (e) {
      setFeedback({ kind: "err", text: formatError(e) });
    } finally {
      setBusyFormat(null);
    }
  }

  return (
    <div
      ref={panelRef}
      role="dialog"
      aria-label="Export investigation output"
      className="absolute bottom-full left-0 z-50 mb-1.5 w-80 overflow-hidden rounded-xl border border-gray-200 bg-white text-xs shadow-xl"
    >
      <div className="flex items-center justify-between border-b border-gray-100 bg-gray-50/80 px-3 py-2">
        <span className="text-[11px] font-semibold uppercase tracking-wide text-gray-600">
          Export Report
        </span>
        <div
          role="group"
          aria-label="Export scope"
          className="inline-flex rounded-md border border-gray-200 bg-white p-0.5 text-[10px]"
        >
          <button
            type="button"
            onClick={() => updatePref("scope", "message")}
            className={`rounded-xs px-1.5 py-0.5 font-medium transition ${
              prefs.scope === "message"
                ? "bg-indigo-600 text-white"
                : "text-gray-600 hover:bg-gray-100"
            }`}
          >
            This answer
          </button>
          <button
            type="button"
            onClick={() => updatePref("scope", "chat")}
            className={`rounded-xs px-1.5 py-0.5 font-medium transition ${
              prefs.scope === "chat"
                ? "bg-indigo-600 text-white"
                : "text-gray-600 hover:bg-gray-100"
            }`}
          >
            Full chat
          </button>
        </div>
      </div>

      {/* Quick Presets */}
      <div className="border-b border-gray-100 px-3 py-2">
        <div className="mb-1 text-[10px] font-medium text-gray-400">Presets</div>
        <div className="grid grid-cols-3 gap-1">
          {(
            [
              ["executive", "Executive", "No prompts or KQL"],
              ["analyst", "Analyst", "Prompt + KQL"],
              ["forensic", "Full Forensic", "+ Tool & War Room trace"],
            ] as const
          ).map(([id, label, hint]) => (
            <button
              key={id}
              type="button"
              title={hint}
              onClick={() => applyPreset(id)}
              className={`rounded-md border px-1.5 py-1 text-[10px] font-medium transition ${
                activePreset === id
                  ? "border-indigo-300 bg-indigo-50 text-indigo-700"
                  : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Granular Include/Exclude Toggles */}
      <div className="space-y-1.5 px-3 py-2.5 text-[11px] text-gray-700">
        <label className="flex cursor-pointer items-center gap-2 select-none">
          <input
            type="checkbox"
            checked={prefs.includePrompts}
            onChange={(e) => updatePref("includePrompts", e.target.checked)}
            className="h-3.5 w-3.5 rounded-xs border-gray-300 text-indigo-600 focus:ring-indigo-500"
          />
          <span>Include user prompt(s)</span>
        </label>
        <label className="flex cursor-pointer items-center gap-2 select-none">
          <input
            type="checkbox"
            checked={prefs.includeKql}
            onChange={(e) => updatePref("includeKql", e.target.checked)}
            className="h-3.5 w-3.5 rounded-xs border-gray-300 text-indigo-600 focus:ring-indigo-500"
          />
          <span>Include KQL queries &amp; appendix</span>
        </label>
        <label className="flex cursor-pointer items-center gap-2 select-none">
          <input
            type="checkbox"
            checked={prefs.includeToolTrace}
            onChange={(e) => updatePref("includeToolTrace", e.target.checked)}
            className="h-3.5 w-3.5 rounded-xs border-gray-300 text-indigo-600 focus:ring-indigo-500"
          />
          <span>Include tool calls &amp; War Room trace</span>
        </label>
        <label className="flex cursor-pointer items-center gap-2 select-none">
          <input
            type="checkbox"
            checked={prefs.includeMetadata}
            onChange={(e) => updatePref("includeMetadata", e.target.checked)}
            className="h-3.5 w-3.5 rounded-xs border-gray-300 text-indigo-600 focus:ring-indigo-500"
          />
          <span>Include metadata &amp; SHA-256 header</span>
        </label>
        <label className="flex cursor-pointer items-center gap-2 select-none">
          <input
            type="checkbox"
            checked={prefs.defangIocs}
            onChange={(e) => updatePref("defangIocs", e.target.checked)}
            className="h-3.5 w-3.5 rounded-xs border-gray-300 text-indigo-600 focus:ring-indigo-500"
          />
          <span>Defang all IOCs (IPs, URLs, emails)</span>
        </label>
      </div>

      {/* Format Action Buttons */}
      <div className="border-t border-gray-100 bg-gray-50/70 px-3 py-2.5">
        <div className="grid grid-cols-3 gap-1.5">
          <button
            type="button"
            disabled={busyFormat !== null}
            onClick={() => void handleDownload("docx")}
            className="flex items-center justify-center gap-1 rounded-lg border border-blue-200 bg-blue-50 px-2 py-1.5 text-[11px] font-semibold text-blue-800 transition hover:bg-blue-100 disabled:opacity-50"
            title="Download as Microsoft Word (.docx)"
          >
            <span>📄</span>
            <span>{busyFormat === "docx" ? "Word…" : "Word"}</span>
          </button>
          <button
            type="button"
            disabled={busyFormat !== null}
            onClick={() => void handleDownload("pdf")}
            className="flex items-center justify-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2 py-1.5 text-[11px] font-semibold text-rose-800 transition hover:bg-rose-100 disabled:opacity-50"
            title="Download as PDF (.pdf)"
          >
            <span>📕</span>
            <span>{busyFormat === "pdf" ? "PDF…" : "PDF"}</span>
          </button>
          <div className="flex items-stretch overflow-hidden rounded-lg border border-slate-200 bg-white">
            <button
              type="button"
              disabled={busyFormat !== null}
              onClick={() => void handleDownload("md")}
              className="flex flex-1 items-center justify-center gap-1 px-1.5 py-1.5 text-[11px] font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50"
              title="Download as Markdown (.md)"
            >
              <span>📝</span>
              <span>{busyFormat === "md" ? "MD…" : "MD"}</span>
            </button>
            <button
              type="button"
              disabled={busyFormat !== null}
              onClick={() => void handleCopyMarkdown()}
              className="border-l border-slate-200 px-1.5 text-[10px] text-slate-500 transition hover:bg-slate-100 hover:text-slate-800 disabled:opacity-50"
              title="Copy filtered Markdown to clipboard"
              aria-label="Copy filtered Markdown to clipboard"
            >
              {busyFormat === "copy" ? "…" : "❐"}
            </button>
          </div>
        </div>
        {feedback && (
          <div
            className={`mt-2 rounded-md px-2 py-1 text-[10px] font-medium ${
              feedback.kind === "ok"
                ? "bg-emerald-50 text-emerald-700"
                : "bg-red-50 text-red-700"
            }`}
          >
            {feedback.kind === "ok" ? `✓ ${feedback.text}` : `⚠ ${feedback.text}`}
          </div>
        )}
      </div>
    </div>
  );
}
