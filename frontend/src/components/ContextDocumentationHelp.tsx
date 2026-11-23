import { useEffect, useState } from "react";
import { SHORTCUTS } from "../help/content";
import { documentationForPath, type DocumentationTarget } from "../help/docsRegistry";

export function ContextualHelpModal({
  docs,
  onClose,
}: {
  docs: DocumentationTarget;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  function copyKql(kql: string) {
    void navigator.clipboard?.writeText(kql);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  }

  return (
    <div
      className="fixed inset-0 z-70 flex items-center justify-center bg-black/45 px-4 py-6 text-gray-800 backdrop-blur-[1px]"
      onClick={onClose}
    >
      <div
        className="flex max-h-[84vh] w-full max-w-xl flex-col overflow-hidden rounded-2xl border border-gray-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b px-5 py-3.5">
          <div className="flex items-center gap-2">
            <span className="text-base" aria-hidden>🛡️</span>
            <div>
              <h2 className="text-sm font-semibold text-gray-900">{docs.label}</h2>
              <div className="text-[11px] text-gray-400">Sentinel Agentic Workbench · Contextual Guide</div>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-sm p-1 text-gray-400 hover:bg-gray-100 hover:text-gray-600"
            aria-label="Close contextual help"
          >
            ✕
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4 text-sm text-gray-700">
          <p className="leading-relaxed text-gray-700">{docs.summary}</p>

          {docs.tips.length > 0 && (
            <div>
              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-gray-400">
                SOC Workflows &amp; Guidance
              </div>
              <ul className="space-y-1.5 text-xs text-gray-600">
                {docs.tips.map((tip, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-brand" />
                    <span>{tip}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {docs.kqlTip && (
            <div className="rounded-xl border border-slate-200 bg-slate-950 p-3 text-slate-100">
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-sky-300">
                  ⚡ KQL Tip · {docs.kqlTip.label}
                </span>
                <button
                  type="button"
                  onClick={() => copyKql(docs.kqlTip!.kql)}
                  className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] font-medium text-slate-300 hover:bg-slate-800 hover:text-white"
                >
                  {copied ? "✓ Copied" : "⧉ Copy KQL"}
                </button>
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-slate-100">
                {docs.kqlTip.kql}
              </pre>
              <div className="mt-1.5 text-[10px] text-slate-400">
                Guarded read-only KQL (<code className="text-slate-300">kql_guard</code>) · Press{" "}
                <kbd className="rounded-sm border border-slate-700 bg-slate-900 px-1 py-0.5 text-slate-200">
                  Ctrl/⌘+Enter
                </kbd>{" "}
                in the KQL Workbench to execute.
              </div>
            </div>
          )}

          <div>
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-gray-400">
              Keyboard Shortcuts
            </div>
            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
              {SHORTCUTS.map((s) => (
                <div
                  key={s.keys}
                  className="flex items-center justify-between gap-2 rounded-lg border border-gray-100 bg-gray-50/70 px-2.5 py-1.5 text-xs"
                >
                  <kbd className="shrink-0 rounded-sm border bg-white px-1.5 py-0.5 font-mono text-[10px] text-gray-700">
                    {s.keys}
                  </kbd>
                  <span className="truncate text-right text-[11px] text-gray-600" title={s.action}>
                    {s.action}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t bg-gray-50 px-5 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <a
              href={docs.guide}
              target="_blank"
              rel="noopener noreferrer"
              className="font-medium text-brand hover:underline"
            >
              Feature Guide ↗
            </a>
            {docs.howTo && (
              <a
                href={docs.howTo}
                target="_blank"
                rel="noopener noreferrer"
                className="text-gray-600 hover:text-brand hover:underline"
              >
                How-To Guide ↗
              </a>
            )}
            {(docs.additional ?? []).map((link) => (
              <a
                key={link.href}
                href={link.href}
                target="_blank"
                rel="noopener noreferrer"
                className="text-gray-600 hover:text-brand hover:underline"
              >
                {link.label} ↗
              </a>
            ))}
          </div>
          <button
            onClick={onClose}
            className="rounded-lg border border-gray-200 bg-white px-3 py-1 font-medium text-gray-600 hover:bg-gray-100"
          >
            Close (Esc)
          </button>
        </div>
      </div>
    </div>
  );
}

/**
 * Declarative contextual help & documentation trigger for the current route.
 *
 * Renders in the stable application header instead of portaling into a feature-owned heading,
 * preventing React subtree collisions while giving 1-click in-app contextual guidance, KQL tips,
 * and keyboard shortcuts for every SAW screen.
 */
export function ContextDocumentationHelp({ pathname }: { pathname: string }) {
  const docs = documentationForPath(pathname);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    setOpen(false);
  }, [pathname]);

  if (!docs) return null;
  return (
    <>
      <span className="hidden shrink-0 items-center gap-1 text-[11px] font-medium lg:inline-flex">
        <button
          type="button"
          onClick={() => setOpen(true)}
          aria-label={`Open ${docs.label} contextual guide`}
          title={`Contextual help, KQL tips & shortcuts for ${docs.label}`}
          className="inline-flex items-center gap-1 rounded-md border border-white/20 bg-white/10 px-2 py-0.5 text-white/85 hover:bg-white/20 hover:text-white focus:outline-hidden focus:ring-2 focus:ring-white/40"
        >
          <span aria-hidden>🧭</span>
          <span>{docs.label}</span>
        </button>
        <a
          href={docs.howTo ?? docs.guide}
          target="_blank"
          rel="noopener noreferrer"
          aria-label={`Open ${docs.label} documentation`}
          title={`Reference documentation for ${docs.label}`}
          className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-white/60 no-underline hover:bg-white/10 hover:text-white focus:outline-hidden focus:ring-2 focus:ring-white/40"
        >
          <span>Docs</span>
          <span aria-hidden className="text-[9px]">↗</span>
        </a>
      </span>
      {open && <ContextualHelpModal docs={docs} onClose={() => setOpen(false)} />}
    </>
  );
}
