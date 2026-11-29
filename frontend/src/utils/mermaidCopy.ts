/**
 * Lazy-loaded Mermaid diagram copy & download utilities (PNG, SVG, and Mermaid code).
 * Kept in its own async chunk so initial entry bundle size stays untouched.
 */

const SYSTEM_FONT_STACK =
  'Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif';

const MAX_CANVAS_PIXELS = 16_000_000; // ~4000x4000 ceiling for huge sequence/architecture diagrams
const MAX_CANVAS_SIDE = 8192;

async function writeTextClipboard(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "true");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  document.body.removeChild(ta);
}

/** Normalize Mermaid's rendered `<svg>` into a self-contained standalone SVG document with concrete dimensions. */
export function prepareStandaloneMermaidSvg(
  svgMarkup: string,
  liveSvgEl?: SVGSVGElement | null,
): { svgText: string; width: number; height: number } {
  const parser = new DOMParser();
  const doc = parser.parseFromString(svgMarkup, "image/svg+xml");
  const root = doc.querySelector("svg");
  if (!root) {
    throw new Error("Invalid Mermaid SVG markup.");
  }

  let width = 0;
  let height = 0;

  // 1. Prefer viewBox="minX minY width height" (Mermaid always populates viewBox)
  const vbRaw = root.getAttribute("viewBox");
  if (vbRaw) {
    const parts = vbRaw
      .trim()
      .split(/[\s,]+/)
      .map(Number);
    if (parts.length === 4 && parts[2] > 0 && parts[3] > 0 && parts.every(Number.isFinite)) {
      width = parts[2];
      height = parts[3];
    }
  }

  // 2. Fallback to numeric width/height attributes if not percentage-based
  if (width <= 0 || height <= 0) {
    const wAttr = root.getAttribute("width") ?? "";
    const hAttr = root.getAttribute("height") ?? "";
    if (!wAttr.includes("%") && !hAttr.includes("%")) {
      const pw = parseFloat(wAttr);
      const ph = parseFloat(hAttr);
      if (Number.isFinite(pw) && pw > 0 && Number.isFinite(ph) && ph > 0) {
        width = pw;
        height = ph;
      }
    }
  }

  // 3. Fallback to live DOM bounding box if available
  if ((width <= 0 || height <= 0) && liveSvgEl) {
    try {
      const bbox = liveSvgEl.getBBox();
      if (bbox.width > 0 && bbox.height > 0) {
        width = bbox.width + 16;
        height = bbox.height + 16;
        if (!vbRaw) {
          root.setAttribute(
            "viewBox",
            `${bbox.x - 8} ${bbox.y - 8} ${width} ${height}`,
          );
        }
      }
    } catch {
      // Ignore getBBox errors on detached/hidden nodes
    }
    if (width <= 0 || height <= 0) {
      const rect = liveSvgEl.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        width = rect.width;
        height = rect.height;
      }
    }
  }

  if (width <= 0) width = 640;
  if (height <= 0) height = 360;

  const roundedW = Math.ceil(width);
  const roundedH = Math.ceil(height);

  root.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  root.setAttribute("xmlns:xlink", "http://www.w3.org/1999/xlink");
  root.setAttribute("width", String(roundedW));
  root.setAttribute("height", String(roundedH));
  if (!root.getAttribute("viewBox")) {
    root.setAttribute("viewBox", `0 0 ${roundedW} ${roundedH}`);
  }

  // Replace `width="100%"` / `max-width: ...` and `font-family: inherit` so standalone rasterization
  // renders at full intrinsic resolution with crisp system typography.
  const existingStyle = root.getAttribute("style") ?? "";
  const cleanedStyle = existingStyle
    .replace(/max-width\s*:[^;]+;?/gi, "")
    .trim();
  root.setAttribute(
    "style",
    `${cleanedStyle ? `${cleanedStyle}; ` : ""}font-family: ${SYSTEM_FONT_STACK}; background-color: #ffffff;`,
  );

  for (const styleEl of Array.from(root.querySelectorAll("style"))) {
    if (styleEl.textContent) {
      styleEl.textContent = styleEl.textContent.replace(
        /font-family\s*:\s*inherit/gi,
        `font-family: ${SYSTEM_FONT_STACK}`,
      );
    }
  }

  const serialized = new XMLSerializer().serializeToString(root);
  return { svgText: serialized, width: roundedW, height: roundedH };
}

export async function copyMermaidCode(code: string): Promise<void> {
  await writeTextClipboard(code.trim());
}

export async function copyMermaidSvg(
  svgMarkup: string,
  liveSvgEl?: SVGSVGElement | null,
): Promise<void> {
  const { svgText } = prepareStandaloneMermaidSvg(svgMarkup, liveSvgEl);
  await writeTextClipboard(svgText);
}

export async function renderMermaidSvgToPngBlob(
  svgMarkup: string,
  liveSvgEl?: SVGSVGElement | null,
): Promise<Blob> {
  const { svgText, width, height } = prepareStandaloneMermaidSvg(svgMarkup, liveSvgEl);
  const pad = 24;
  const logicalW = width + pad * 2;
  const logicalH = height + pad * 2;

  const desiredScale = Math.min(3, Math.max(2, window.devicePixelRatio || 2));
  const areaCapScale = Math.sqrt(MAX_CANVAS_PIXELS / Math.max(1, logicalW * logicalH));
  const sideCapScale = Math.min(MAX_CANVAS_SIDE / Math.max(1, logicalW), MAX_CANVAS_SIDE / Math.max(1, logicalH));
  const scale = Math.max(1, Math.min(desiredScale, areaCapScale, sideCapScale));

  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(logicalW * scale));
  canvas.height = Math.max(1, Math.round(logicalH * scale));
  const ctx = canvas.getContext("2d");
  if (!ctx) {
    throw new Error("2D canvas context unavailable.");
  }

  const dataUrl = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svgText)}`;
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const image = new Image();
    image.decoding = "async";
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("Failed to decode Mermaid SVG into image."));
    image.src = dataUrl;
  });

  ctx.save();
  ctx.scale(scale, scale);
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, logicalW, logicalH);
  ctx.drawImage(img, pad, pad, width, height);
  ctx.restore();

  return new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error("Failed to encode Mermaid PNG blob."));
    }, "image/png");
  });
}

export function downloadMermaidBlob(blob: Blob, ext: "png" | "svg" = "png"): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `mermaid-diagram-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.${ext}`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export interface ExportedMermaidPng {
  png_base64: string;
  width: number;
  height: number;
}

const MERMAID_FENCE_RE = /(?:```|~~~)\s*mermaid\b[^\n]*\n([\s\S]*?)(?:```|~~~)/gi;

async function blobToBase64(blob: Blob): Promise<string> {
  const buf = await blob.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

/**
 * Extract and rasterize all unique ```mermaid blocks from Markdown strings via the live rendered
 * SVG (when mounted on screen) or real `mermaid.js` at 3x print HiDPI so Word (.docx) and PDF (.pdf)
 * exports match the live UI pixel-for-pixel.
 */
export async function renderMermaidBlocksForExport(
  markdownBodies: string[],
): Promise<Record<string, ExportedMermaidPng>> {
  const uniqueBlocks = new Set<string>();
  for (const md of markdownBodies) {
    if (!md) continue;
    MERMAID_FENCE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = MERMAID_FENCE_RE.exec(md)) !== null) {
      const normalized = (m[1] || "").replace(/\r\n/g, "\n").trim();
      if (normalized) uniqueBlocks.add(normalized);
    }
  }
  if (uniqueBlocks.size === 0) return {};

  const outMap = new Map<string, ExportedMermaidPng>();

  // 1. Fast path: reuse already-rendered live <svg> elements mounted on the page
  const mountedBySource = new Map<string, SVGSVGElement>();
  for (const wrap of Array.from(document.querySelectorAll<HTMLElement>(".mermaid-diagram[data-mermaid-source]"))) {
    const src = (wrap.getAttribute("data-mermaid-source") || "").replace(/\r\n/g, "\n").trim();
    const svgEl = wrap.querySelector("svg");
    if (src && svgEl && !mountedBySource.has(src)) {
      mountedBySource.set(src, svgEl);
    }
  }

  const remaining: string[] = [];
  for (const code of uniqueBlocks) {
    const liveSvg = mountedBySource.get(code);
    if (liveSvg) {
      try {
        const { width, height } = prepareStandaloneMermaidSvg(liveSvg.outerHTML, liveSvg);
        const blob = await renderMermaidSvgToPngBlob(liveSvg.outerHTML, liveSvg);
        const b64 = await blobToBase64(blob);
        outMap.set(code, { png_base64: b64, width: width + 48, height: height + 48 });
        continue;
      } catch {
        /* fall through to offscreen mermaid.render */
      }
    }
    remaining.push(code);
  }

  if (remaining.length === 0) return Object.fromEntries(outMap);

  // 2. Offscreen path for unmounted turns in multi-turn full-chat exports
  const mermaid = (await import("mermaid")).default;
  const DOMPurify = (await import("dompurify")).default;

  mermaid.initialize({
    startOnLoad: false,
    securityLevel: "strict",
    theme: "neutral",
    fontFamily: "inherit",
    htmlLabels: false,
    flowchart: { htmlLabels: false },
  });

  for (const code of remaining) {
    const renderId = `mmd-exp-${Math.random().toString(36).slice(2)}`;
    try {
      const { svg: rawSvg } = await mermaid.render(renderId, code);
      const safeSvg = DOMPurify.sanitize(rawSvg, {
        USE_PROFILES: { svg: true, svgFilters: true },
      });
      const { width, height } = prepareStandaloneMermaidSvg(safeSvg, null);
      const blob = await renderMermaidSvgToPngBlob(safeSvg, null);
      const b64 = await blobToBase64(blob);
      if (b64) {
        outMap.set(code, { png_base64: b64, width: width + 48, height: height + 48 });
      }
    } catch {
      // Server-side Pillow Bezier renderer handles fallback automatically
    } finally {
      document.getElementById(renderId)?.remove();
      document.getElementById(`d${renderId}`)?.remove();
    }
  }
  return Object.fromEntries(outMap);
}

