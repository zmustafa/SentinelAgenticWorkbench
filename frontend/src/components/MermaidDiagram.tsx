// Shared Mermaid diagram renderer — extracted so the chat, the Know-Me document and any
// other markdown surface render diagrams identically (lazy mermaid import, strict security,
// DOMPurify SVG sanitize, source/preview/fullscreen toolbar, flicker-free re-render).
import { memo, useEffect, useRef, useState } from "react";
import { Spinner } from "./chat/icons";

export type MermaidCopyMode = "image" | "svg" | "code" | "download";

export const MermaidDiagram = memo(function MermaidDiagram({
  code,
  onEdit,
}: {
  code: string;
  onEdit?: () => void;
}) {
  const { svg, error } = useMermaidRender(code);
  const [showSource, setShowSource] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  const [copyFeedback, setCopyFeedback] = useState<{
    mode: MermaidCopyMode;
    status: "copying" | "copied" | "downloaded" | "error";
  } | null>(null);
  const diagramWrapRef = useRef<HTMLDivElement | null>(null);
  const feedbackTimerRef = useRef<number | null>(null);

  // A single layout for every state (diagram / source / error / loading) so the
  // toolbar is ALWAYS present — the user can never get stranded in a button-less
  // source/error view.
  const failed = !!error && !svg;
  const sourceShown = failed || showSource;

  useEffect(() => {
    return () => {
      if (feedbackTimerRef.current !== null) {
        window.clearTimeout(feedbackTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!fullscreen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setFullscreen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [fullscreen]);

  function flashFeedback(mode: MermaidCopyMode, status: "copied" | "downloaded" | "error") {
    if (feedbackTimerRef.current !== null) {
      window.clearTimeout(feedbackTimerRef.current);
    }
    setCopyFeedback({ mode, status });
    feedbackTimerRef.current = window.setTimeout(() => {
      setCopyFeedback(null);
      feedbackTimerRef.current = null;
    }, 2000);
  }

  async function handleCopy(mode: MermaidCopyMode) {
    const liveSvgEl = diagramWrapRef.current?.querySelector("svg") ?? null;
    setCopyFeedback({ mode, status: "copying" });
    try {
      if (mode === "code") {
        const m = await import("../utils/mermaidCopy");
        await m.copyMermaidCode(code);
        flashFeedback("code", "copied");
        return;
      }
      if (!svg) {
        flashFeedback(mode, "error");
        return;
      }
      if (mode === "svg") {
        const m = await import("../utils/mermaidCopy");
        await m.copyMermaidSvg(svg, liveSvgEl);
        flashFeedback("svg", "copied");
        return;
      }
      if (mode === "download") {
        const m = await import("../utils/mermaidCopy");
        const blob = await m.renderMermaidSvgToPngBlob(svg, liveSvgEl);
        m.downloadMermaidBlob(blob, "png");
        flashFeedback("download", "downloaded");
        return;
      }

      // Image mode: preserve synchronous user gesture via Promise<Blob> in ClipboardItem
      const pngPromise = import("../utils/mermaidCopy").then((m) =>
        m.renderMermaidSvgToPngBlob(svg, liveSvgEl),
      );
      if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
        try {
          await navigator.clipboard.write([
            new ClipboardItem({ "image/png": pngPromise }),
          ]);
          flashFeedback("image", "copied");
          return;
        } catch {
          const blob = await pngPromise;
          try {
            await navigator.clipboard.write([
              new ClipboardItem({ "image/png": blob }),
            ]);
            flashFeedback("image", "copied");
            return;
          } catch {
            const m = await import("../utils/mermaidCopy");
            m.downloadMermaidBlob(blob, "png");
            flashFeedback("image", "downloaded");
            return;
          }
        }
      }
      const [blob, m] = await Promise.all([pngPromise, import("../utils/mermaidCopy")]);
      m.downloadMermaidBlob(blob, "png");
      flashFeedback("image", "downloaded");
    } catch {
      flashFeedback(mode, "error");
    }
  }

  const tabBtn = (active: boolean) =>
    `inline-flex h-7 w-7 items-center justify-center rounded-md border text-gray-600 transition ${
      active
        ? "border-gray-300 bg-white text-gray-900 shadow-xs"
        : "border-transparent hover:border-gray-200 hover:bg-white/70"
    }`;

  const actionBtnClass =
    "inline-flex h-7 items-center gap-1 rounded-md border border-gray-200 bg-white px-2 text-[11px] font-medium text-gray-700 shadow-2xs transition hover:border-gray-300 hover:bg-gray-50 hover:text-gray-900 disabled:cursor-not-allowed disabled:opacity-50";

  const darkActionBtnClass =
    "inline-flex h-7 items-center gap-1 rounded-md border border-white/20 bg-white/10 px-2.5 text-xs font-medium text-white/90 transition hover:bg-white/20 hover:text-white disabled:opacity-50";

  const statusLabel = (mode: MermaidCopyMode, fallback: string) => {
    if (copyFeedback?.mode !== mode) return fallback;
    if (copyFeedback.status === "copying") return "Copying…";
    if (copyFeedback.status === "downloaded") return "Saved PNG";
    if (copyFeedback.status === "error") return "Failed";
    return "Copied";
  };

  const isOk = (mode: MermaidCopyMode) =>
    copyFeedback?.mode === mode &&
    (copyFeedback.status === "copied" || copyFeedback.status === "downloaded");

  return (
    <div
      className={`my-2 overflow-hidden rounded-lg border bg-white ${
        failed ? "border-amber-300" : "border-gray-200"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-200 bg-gray-50 px-3 py-1.5">
        <div className="flex items-center gap-1.5 text-xs font-medium text-gray-600">
          <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
            <rect x="3" y="3" width="6" height="5" rx="1" />
            <rect x="11" y="12" width="6" height="5" rx="1" />
            <path d="M6 8v3a1 1 0 001 1h7" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          Mermaid
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-1">
          <button
            type="button"
            onClick={() => void handleCopy("image")}
            disabled={!svg || copyFeedback?.status === "copying"}
            title="Copy diagram as a high-resolution PNG image"
            className={actionBtnClass}
          >
            {isOk("image") ? (
              <svg className="h-3.5 w-3.5 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M5 10l3.5 3.5L15 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : (
              <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
                <rect x="3" y="4" width="14" height="12" rx="1.5" />
                <circle cx="7.5" cy="8" r="1.2" />
                <path d="M4.5 14.5l4-4 3 3 2-2 2.5 3" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            )}
            <span>{statusLabel("image", "Image")}</span>
          </button>

          <button
            type="button"
            onClick={() => void handleCopy("svg")}
            disabled={!svg || copyFeedback?.status === "copying"}
            title="Copy standalone SVG vector markup"
            className={actionBtnClass}
          >
            {isOk("svg") ? (
              <svg className="h-3.5 w-3.5 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M5 10l3.5 3.5L15 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : (
              <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
                <path d="M4 15L15 4M7 4h8v8" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            )}
            <span>{statusLabel("svg", "SVG")}</span>
          </button>

          <button
            type="button"
            onClick={() => void handleCopy("code")}
            disabled={!code.trim() || copyFeedback?.status === "copying"}
            title="Copy Mermaid source syntax"
            className={actionBtnClass}
          >
            {isOk("code") ? (
              <svg className="h-3.5 w-3.5 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M5 10l3.5 3.5L15 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : (
              <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
                <rect x="7" y="7" width="9" height="9" rx="1.5" />
                <path d="M4 13V4.5A1.5 1.5 0 015.5 3H13" strokeLinecap="round" />
              </svg>
            )}
            <span>{statusLabel("code", "Mermaid")}</span>
          </button>

          <button
            type="button"
            onClick={() => void handleCopy("download")}
            disabled={!svg || copyFeedback?.status === "copying"}
            title="Download diagram as PNG"
            aria-label="Download diagram as PNG"
            className={actionBtnClass}
          >
            {isOk("download") ? (
              <svg className="h-3.5 w-3.5 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M5 10l3.5 3.5L15 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : (
              <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
                <path d="M10 3v9.5m0 0l-3.5-3.5M10 12.5l3.5-3.5M4 16h12" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            )}
            {copyFeedback?.mode === "download" && (
              <span>{statusLabel("download", "PNG")}</span>
            )}
          </button>

          <span className="mx-0.5 h-4 w-px bg-gray-200" aria-hidden="true" />

          {onEdit && (
            <button
              type="button"
              onClick={onEdit}
              title="Open in live Mermaid editor"
              className={tabBtn(false)}
            >
              <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
                <path d="M13.5 3.5l3 3L7 16H4v-3l9.5-9.5z" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
          )}
          <button type="button" onClick={() => setShowSource(true)} disabled={failed} title="View Mermaid code" className={tabBtn(sourceShown)}>
            <svg className="h-4 w-4" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
              <path d="M8 6l-4 4 4 4M12 6l4 4-4 4" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
          <button type="button" onClick={() => setShowSource(false)} disabled={failed} title="Preview diagram" className={tabBtn(!sourceShown)}>
            <svg className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
              <path d="M6 4.5l9 5.5-9 5.5z" />
            </svg>
          </button>
          <button type="button" onClick={() => setFullscreen(true)} disabled={failed || !svg} title="Full screen" className={tabBtn(false)}>
            <svg className="h-4 w-4" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
              <path d="M8 3H3v5M12 3h5v5M8 17H3v-5M12 17h5v-5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </div>
      </div>
      {failed ? (
        <>
          <div className="border-b border-amber-200 px-3 py-1.5 text-[11px] text-amber-700">
            Couldn&rsquo;t render Mermaid diagram — showing source
          </div>
          <pre className="max-h-72 overflow-auto px-3 py-2 font-mono text-[12px] leading-snug text-amber-900">{code}</pre>
        </>
      ) : sourceShown ? (
        <pre className="max-h-72 overflow-auto px-3 py-2 font-mono text-[12px] leading-snug text-gray-700">{code}</pre>
      ) : svg ? (
        <div
          ref={diagramWrapRef}
          data-mermaid-source={code.trim()}
          className="mermaid-diagram flex justify-center overflow-x-auto px-3 py-4 [&_svg]:h-auto [&_svg]:max-w-full"
          // svg comes from useMermaidRender which renders via Mermaid's securityLevel:"strict"
          // parser and runs the result through DOMPurify's SVG profile (defense-in-depth).
          dangerouslySetInnerHTML={{ __html: svg }}
        />
      ) : (
        <div className="flex items-center gap-2 px-3 py-6 text-xs text-gray-400">
          <Spinner className="h-3.5 w-3.5 text-gray-400" />
          Rendering diagram…
        </div>
      )}

      {fullscreen && svg && (
        <div className="fixed inset-0 z-50 flex flex-col bg-black/60 backdrop-blur-xs" onClick={() => setFullscreen(false)}>
          <div
            className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-white"
            onClick={(e) => e.stopPropagation()}
          >
            <span className="text-sm font-medium">Mermaid Diagram</span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void handleCopy("image")}
                disabled={copyFeedback?.status === "copying"}
                className={darkActionBtnClass}
              >
                <span>{statusLabel("image", "Copy Image")}</span>
              </button>
              <button
                type="button"
                onClick={() => void handleCopy("svg")}
                disabled={copyFeedback?.status === "copying"}
                className={darkActionBtnClass}
              >
                <span>{statusLabel("svg", "Copy SVG")}</span>
              </button>
              <button
                type="button"
                onClick={() => void handleCopy("code")}
                disabled={copyFeedback?.status === "copying"}
                className={darkActionBtnClass}
              >
                <span>{statusLabel("code", "Copy Mermaid")}</span>
              </button>
              <button
                type="button"
                onClick={() => void handleCopy("download")}
                disabled={copyFeedback?.status === "copying"}
                className={darkActionBtnClass}
              >
                <span>{statusLabel("download", "Download PNG")}</span>
              </button>
              <button
                type="button"
                onClick={() => setFullscreen(false)}
                title="Close (Esc)"
                className="ml-1 inline-flex h-8 w-8 items-center justify-center rounded-md text-white/80 transition hover:bg-white/20 hover:text-white"
              >
                <svg className="h-5 w-5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
                  <path d="M5 5l10 10M15 5L5 15" strokeLinecap="round" />
                </svg>
              </button>
            </div>
          </div>
          <div
            className="mermaid-diagram m-4 mt-0 flex flex-1 items-center justify-center overflow-auto rounded-lg bg-white p-6 [&_svg]:h-auto [&_svg]:max-h-full [&_svg]:max-w-full"
            onClick={(e) => e.stopPropagation()}
            dangerouslySetInnerHTML={{ __html: svg }}
          />
        </div>
      )}
    </div>
  );
});

/** Renders Mermaid `code` to an SVG string, returning `{ svg, error }`. Mermaid is
 * imported lazily on first use. Shared by the chat, the Mermaid editor preview and the
 * Know-Me document so they stay visually identical. */
export function useMermaidRender(code: string): { svg: string; error: string } {
  const [svg, setSvg] = useState("");
  const [error, setError] = useState("");
  // Keep the latest successfully-rendered source so we can suppress redundant
  // re-renders (e.g. identical code after a parent re-render) without flicker.
  const lastRenderedRef = useRef<string>("");

  useEffect(() => {
    const trimmed = code.trim();
    if (!trimmed) {
      setSvg("");
      setError("");
      lastRenderedRef.current = "";
      return;
    }
    if (trimmed === lastRenderedRef.current && svg) return;

    let cancelled = false;
    // Debounce so streaming/typing coalesces into one render once the source settles.
    const timer = window.setTimeout(() => {
      const renderId = `mmd-${Math.random().toString(36).slice(2)}`;
      (async () => {
        try {
          const mermaid = (await import("mermaid")).default;
          mermaid.initialize({
            startOnLoad: false,
            securityLevel: "strict", // sanitize labels/links — never inject raw HTML
            theme: "neutral",
            fontFamily: "inherit",
            // Native SVG <text> labels (not HTML <foreignObject>) survive the SVG-profile
            // DOMPurify sanitize below intact.
            htmlLabels: false,
            flowchart: { htmlLabels: false },
          });
          const { svg: out } = await mermaid.render(renderId, trimmed);
          const DOMPurify = (await import("dompurify")).default;
          const safeSvg = DOMPurify.sanitize(out, { USE_PROFILES: { svg: true, svgFilters: true } });
          if (!cancelled) {
            setSvg(safeSvg);
            setError("");
            lastRenderedRef.current = trimmed;
          }
        } catch (e) {
          if (!cancelled) setError((e as Error)?.message ?? "Failed to render diagram.");
        } finally {
          // mermaid can leave an orphan measurement node in <body> on interrupted renders.
          document.getElementById(renderId)?.remove();
          document.getElementById(`d${renderId}`)?.remove();
        }
      })();
    }, 120);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [code]);

  return { svg, error };
}
