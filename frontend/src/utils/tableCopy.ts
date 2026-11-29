import { Children, isValidElement, type ReactElement, type ReactNode } from "react";

export type TableColumnAlign = "left" | "center" | "right";

export type InlineSegment =
  | {
      kind: "text";
      text: string;
      bold?: boolean;
      italic?: boolean;
      strike?: boolean;
      code?: boolean;
      href?: string;
    }
  | { kind: "br" };

interface InheritedMarks {
  bold?: boolean;
  italic?: boolean;
  strike?: boolean;
  code?: boolean;
  href?: string;
}

function sanitizeHref(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (
    trimmed.startsWith("http://") ||
    trimmed.startsWith("https://") ||
    trimmed.startsWith("mailto:") ||
    trimmed.startsWith("/") ||
    trimmed.startsWith("#")
  ) {
    return trimmed;
  }
  return undefined;
}

export function extractInlineSegments(
  node: ReactNode,
  marks: InheritedMarks = {},
): InlineSegment[] {
  if (node == null || typeof node === "boolean") return [];
  if (typeof node === "string" || typeof node === "number") {
    const str = String(node);
    if (!str) return [];
    return [{ kind: "text", text: str, ...marks }];
  }
  if (Array.isArray(node)) {
    return node.flatMap((child) => extractInlineSegments(child, marks));
  }
  if (isValidElement(node)) {
    const el = node as ReactElement<{
      children?: ReactNode;
      href?: string;
    }>;
    const tag = typeof el.type === "string" ? el.type.toLowerCase() : "";
    if (tag === "br") {
      return [{ kind: "br" }];
    }
    const nextMarks: InheritedMarks = { ...marks };
    if (tag === "strong" || tag === "b") nextMarks.bold = true;
    else if (tag === "em" || tag === "i") nextMarks.italic = true;
    else if (tag === "del" || tag === "s") nextMarks.strike = true;
    else if (tag === "code") nextMarks.code = true;
    else if (tag === "a") {
      const safe = sanitizeHref(el.props?.href);
      if (safe) nextMarks.href = safe;
    }
    return Children.toArray(el.props?.children).flatMap((child) =>
      extractInlineSegments(child, nextMarks),
    );
  }
  return [];
}

function escapeMdPipes(text: string): string {
  return text.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function wrapInlineCodeMd(raw: string): string {
  const cleaned = raw.replace(/\\/g, "\\\\").replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
  if (!cleaned.includes("`")) return `\`${cleaned}\``;
  return `\`\` ${cleaned} \`\``;
}

export function segmentsToMarkdown(segments: InlineSegment[]): string {
  const out: string[] = [];
  for (const seg of segments) {
    if (seg.kind === "br") {
      out.push("<br>");
      continue;
    }
    if (!seg.text) continue;
    let chunk = seg.code ? wrapInlineCodeMd(seg.text) : escapeMdPipes(seg.text);
    if (!seg.code) {
      if (seg.bold) chunk = `**${chunk}**`;
      if (seg.italic) chunk = `*${chunk}*`;
      if (seg.strike) chunk = `~~${chunk}~~`;
    }
    if (seg.href) {
      const safeUrl = seg.href.replace(/\)/g, "%29");
      chunk = `[${chunk}](${safeUrl})`;
    }
    out.push(chunk);
  }
  return out.join("").trim();
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function segmentsToHtml(segments: InlineSegment[]): string {
  const out: string[] = [];
  for (const seg of segments) {
    if (seg.kind === "br") {
      out.push("<br />");
      continue;
    }
    if (!seg.text) continue;
    let html = escapeHtml(seg.text);
    if (seg.code) {
      html = `<code style="background:#eef1f5;padding:1px 5px;border-radius:4px;font-family:Consolas,Menlo,monospace;font-size:12px;color:#0f172a;">${html}</code>`;
    } else {
      if (seg.bold) html = `<strong>${html}</strong>`;
      if (seg.italic) html = `<em>${html}</em>`;
      if (seg.strike) html = `<del>${html}</del>`;
    }
    if (seg.href) {
      html = `<a href="${escapeHtml(seg.href)}" style="color:#1f6feb;text-decoration:underline;">${html}</a>`;
    }
    out.push(html);
  }
  return out.join("").trim();
}

export function segmentsToPlainText(segments: InlineSegment[]): string {
  return segments
    .map((seg) => (seg.kind === "br" ? " " : seg.text.replace(/[\t\r\n]+/g, " ")))
    .join("")
    .replace(/\s+/g, " ")
    .trim();
}

export function buildTableMarkdown(
  headers: ReactNode[],
  rows: ReactNode[][],
  alignments: TableColumnAlign[] = [],
): string {
  const colCount = headers.length;
  if (colCount === 0) return "";

  const headerMd = headers.map((h) => segmentsToMarkdown(extractInlineSegments(h)) || " ");
  const alignRow = headers.map((_, idx) => {
    const align = alignments[idx] ?? "left";
    if (align === "center") return ":---:";
    if (align === "right") return "---:";
    return "---";
  });

  const bodyLines = rows.map((row) => {
    const cells: string[] = [];
    for (let c = 0; c < colCount; c++) {
      const md = segmentsToMarkdown(extractInlineSegments(row[c]));
      cells.push(md || " ");
    }
    return `| ${cells.join(" | ")} |`;
  });

  return [
    `| ${headerMd.join(" | ")} |`,
    `| ${alignRow.join(" | ")} |`,
    ...bodyLines,
  ].join("\n");
}

export function buildTableHtmlAndTsv(
  headers: ReactNode[],
  rows: ReactNode[][],
  alignments: TableColumnAlign[] = [],
): { html: string; tsv: string } {
  const colCount = headers.length;
  const headerSegs = headers.map((h) => extractInlineSegments(h));
  const rowSegs = rows.map((r) =>
    Array.from({ length: colCount }, (_, c) => extractInlineSegments(r[c])),
  );

  const tsvLines = [
    headerSegs.map(segmentsToPlainText).join("\t"),
    ...rowSegs.map((r) => r.map(segmentsToPlainText).join("\t")),
  ];

  const thHtml = headerSegs
    .map((segs, idx) => {
      const align = alignments[idx] ?? "left";
      return `<th style="border:1px solid #e2e8f0;background:#f1f5f9;color:#0d1b2a;font-weight:600;padding:8px 12px;text-align:${align};vertical-align:top;">${segmentsToHtml(segs)}</th>`;
    })
    .join("");

  const trHtml = rowSegs
    .map((cells, rIdx) => {
      const bg = rIdx % 2 === 1 ? "#fafbfc" : "#ffffff";
      const tds = cells
        .map((segs, cIdx) => {
          const align = alignments[cIdx] ?? "left";
          return `<td style="border:1px solid #e2e8f0;background:${bg};color:#1f2933;padding:8px 12px;text-align:${align};vertical-align:top;">${segmentsToHtml(segs)}</td>`;
        })
        .join("");
      return `<tr>${tds}</tr>`;
    })
    .join("");

  const html = `<table style="border-collapse:collapse;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;font-size:13px;line-height:1.5;color:#1f2933;"><thead><tr>${thHtml}</tr></thead><tbody>${trHtml}</tbody></table>`;

  return { html, tsv: tsvLines.join("\n") };
}

export async function copyTableAsMarkdown(
  headers: ReactNode[],
  rows: ReactNode[][],
  alignments: TableColumnAlign[] = [],
): Promise<void> {
  const md = buildTableMarkdown(headers, rows, alignments);
  await navigator.clipboard.writeText(md);
}

export async function copyTableAsRichTable(
  headers: ReactNode[],
  rows: ReactNode[][],
  alignments: TableColumnAlign[] = [],
): Promise<void> {
  const { html, tsv } = buildTableHtmlAndTsv(headers, rows, alignments);
  if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
    try {
      await navigator.clipboard.write([
        new ClipboardItem({
          "text/html": new Blob([html], { type: "text/html" }),
          "text/plain": new Blob([tsv], { type: "text/plain" }),
        }),
      ]);
      return;
    } catch {
      /* fall through to plain TSV clipboard write */
    }
  }
  await navigator.clipboard.writeText(tsv);
}

// ---------------------------------------------------------------------------
// Zero-dependency HiDPI 2D Canvas Table Renderer (immune to foreignObject taint)
// ---------------------------------------------------------------------------

type DrawAtom =
  | { kind: "newline" }
  | {
      kind: "run";
      text: string;
      font: string;
      color: string;
      code?: boolean;
      width: number;
      pillPadX: number;
    };

type MeasuredLine = {
  atoms: Exclude<DrawAtom, { kind: "newline" }>[];
  width: number;
};

const SANS_STACK = `ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`;
const MONO_STACK = `ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace`;

function buildAtoms(
  ctx: CanvasRenderingContext2D,
  segments: InlineSegment[],
  isHeader: boolean,
): DrawAtom[] {
  const atoms: DrawAtom[] = [];
  for (const seg of segments) {
    if (seg.kind === "br") {
      atoms.push({ kind: "newline" });
      continue;
    }
    if (!seg.text) continue;
    if (seg.code) {
      const font = `${isHeader ? 600 : 500} 12px ${MONO_STACK}`;
      ctx.font = font;
      const pillPadX = 5;
      const w = Math.ceil(ctx.measureText(seg.text).width) + pillPadX * 2;
      atoms.push({
        kind: "run",
        text: seg.text,
        font,
        color: "#0f172a",
        code: true,
        width: w,
        pillPadX,
      });
      continue;
    }

    const weight = isHeader || seg.bold ? 600 : 400;
    const style = seg.italic ? "italic " : "";
    const font = `${style}${weight} 13px ${SANS_STACK}`;
    const color = seg.href ? "#1f6feb" : isHeader ? "#0d1b2a" : "#1f2933";
    ctx.font = font;

    // Split text preserving whitespace runs so word wrapping is natural
    const parts = seg.text.split(/(\s+)/);
    for (const part of parts) {
      if (!part) continue;
      if (part.includes("\n")) {
        const subLines = part.split(/\r?\n/);
        subLines.forEach((sub, idx) => {
          if (idx > 0) atoms.push({ kind: "newline" });
          if (sub) {
            atoms.push({
              kind: "run",
              text: sub,
              font,
              color,
              width: ctx.measureText(sub).width,
              pillPadX: 0,
            });
          }
        });
      } else {
        atoms.push({
          kind: "run",
          text: part,
          font,
          color,
          width: ctx.measureText(part).width,
          pillPadX: 0,
        });
      }
    }
  }
  return atoms;
}

function naturalAtomsWidth(atoms: DrawAtom[]): number {
  let maxW = 0;
  let curW = 0;
  for (const a of atoms) {
    if (a.kind === "newline") {
      maxW = Math.max(maxW, curW);
      curW = 0;
    } else {
      curW += a.width;
    }
  }
  return Math.ceil(Math.max(maxW, curW));
}

function wrapAtoms(
  ctx: CanvasRenderingContext2D,
  atoms: DrawAtom[],
  maxWidth: number,
): MeasuredLine[] {
  const lines: MeasuredLine[] = [];
  let current: Exclude<DrawAtom, { kind: "newline" }>[] = [];
  let curWidth = 0;

  const pushLine = () => {
    // Trim trailing pure-whitespace run
    while (current.length > 0 && !current[current.length - 1].code && /^\s+$/.test(current[current.length - 1].text)) {
      curWidth -= current[current.length - 1].width;
      current.pop();
    }
    lines.push({ atoms: current, width: Math.max(0, curWidth) });
    current = [];
    curWidth = 0;
  };

  for (const atom of atoms) {
    if (atom.kind === "newline") {
      pushLine();
      continue;
    }
    const isSpace = !atom.code && /^\s+$/.test(atom.text);
    if (isSpace && current.length === 0) {
      continue;
    }
    if (current.length > 0 && curWidth + atom.width > maxWidth && !isSpace) {
      pushLine();
    }
    // Break overly long unbroken tokens that exceed maxWidth on their own
    if (atom.width > maxWidth && atom.text.length > 4) {
      ctx.font = atom.font;
      let chunk = "";
      for (const ch of atom.text) {
        const test = chunk + ch;
        const testW = ctx.measureText(test).width + atom.pillPadX * 2;
        if (chunk && testW > maxWidth) {
          current.push({ ...atom, text: chunk, width: ctx.measureText(chunk).width + atom.pillPadX * 2 });
          curWidth += ctx.measureText(chunk).width + atom.pillPadX * 2;
          pushLine();
          chunk = ch;
        } else {
          chunk = test;
        }
      }
      if (chunk) {
        const w = ctx.measureText(chunk).width + atom.pillPadX * 2;
        current.push({ ...atom, text: chunk, width: w });
        curWidth += w;
      }
    } else {
      current.push(atom);
      curWidth += atom.width;
    }
  }
  if (current.length > 0 || lines.length === 0) {
    pushLine();
  }
  return lines;
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
): void {
  const radius = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + radius, y);
  ctx.lineTo(x + w - radius, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + radius);
  ctx.lineTo(x + w, y + h - radius);
  ctx.quadraticCurveTo(x + w, y + h, x + w - radius, y + h);
  ctx.lineTo(x + radius, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - radius);
  ctx.lineTo(x, y + radius);
  ctx.quadraticCurveTo(x, y, x + radius, y);
  ctx.closePath();
}

export async function renderTableToPngBlob(
  headers: ReactNode[],
  rows: ReactNode[][],
  alignments: TableColumnAlign[] = [],
): Promise<Blob> {
  const colCount = headers.length;
  const measureCanvas = document.createElement("canvas");
  const mCtx = measureCanvas.getContext("2d");
  if (!mCtx || colCount === 0) {
    throw new Error("Canvas 2D context is unavailable.");
  }

  const CELL_PAD_X = 12;
  const CELL_PAD_Y = 9;
  const LINE_HEIGHT = 20;
  const OUTER_MARGIN = 12;
  const CARD_RADIUS = 8;
  const MIN_COL_INNER_W = 56;
  const MAX_COL_INNER_W = colCount <= 2 ? 560 : colCount === 3 ? 460 : 380;

  const headerAtoms = headers.map((h) => buildAtoms(mCtx, extractInlineSegments(h), true));
  const bodyAtoms = rows.map((r) =>
    Array.from({ length: colCount }, (_, c) => buildAtoms(mCtx, extractInlineSegments(r[c]), false)),
  );

  const colInnerWidths = headerAtoms.map((hAtom, c) => {
    const headerNat = naturalAtomsWidth(hAtom) + 6;
    let maxBodyNat = 0;
    for (const r of bodyAtoms) {
      maxBodyNat = Math.max(maxBodyNat, naturalAtomsWidth(r[c]));
    }
    const desired = Math.max(MIN_COL_INNER_W, headerNat, maxBodyNat);
    return Math.min(MAX_COL_INNER_W, Math.max(Math.min(headerNat, MAX_COL_INNER_W), desired));
  });

  const colWidths = colInnerWidths.map((w) => w + CELL_PAD_X * 2);

  const wrappedHeaders = headerAtoms.map((atoms, c) =>
    wrapAtoms(mCtx, atoms, colInnerWidths[c]),
  );
  const wrappedBody = bodyAtoms.map((row) =>
    row.map((atoms, c) => wrapAtoms(mCtx, atoms, colInnerWidths[c])),
  );

  const headerHeight =
    Math.max(1, ...wrappedHeaders.map((lines) => lines.length)) * LINE_HEIGHT + CELL_PAD_Y * 2;
  const rowHeights = wrappedBody.map(
    (cells) => Math.max(1, ...cells.map((lines) => lines.length)) * LINE_HEIGHT + CELL_PAD_Y * 2,
  );

  const tableWidth = colWidths.reduce((acc, w) => acc + w, 0);
  const tableHeight = headerHeight + rowHeights.reduce((acc, h) => acc + h, 0);
  const totalWidth = tableWidth + OUTER_MARGIN * 2;
  const totalHeight = tableHeight + OUTER_MARGIN * 2;

  const scale = 2;
  const canvas = document.createElement("canvas");
  canvas.width = Math.ceil(totalWidth * scale);
  canvas.height = Math.ceil(totalHeight * scale);

  const ctx = canvas.getContext("2d");
  if (!ctx) {
    throw new Error("Canvas 2D context is unavailable.");
  }
  ctx.scale(scale, scale);

  // Clean white backdrop so pasted PNGs look crisp on both light and dark chat/ticket backgrounds
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, totalWidth, totalHeight);

  const tableX = OUTER_MARGIN;
  const tableY = OUTER_MARGIN;

  ctx.save();
  drawRoundedRect(ctx, tableX, tableY, tableWidth, tableHeight, CARD_RADIUS);
  ctx.clip();

  // Header background
  ctx.fillStyle = "#f1f5f9";
  ctx.fillRect(tableX, tableY, tableWidth, headerHeight);

  // Body row backgrounds
  let curY = tableY + headerHeight;
  rowHeights.forEach((rh, rIdx) => {
    ctx.fillStyle = rIdx % 2 === 1 ? "#fafbfc" : "#ffffff";
    ctx.fillRect(tableX, curY, tableWidth, rh);
    curY += rh;
  });

  // Helper to paint cell lines
  const paintCell = (
    lines: MeasuredLine[],
    cellX: number,
    cellY: number,
    innerW: number,
    align: TableColumnAlign,
  ) => {
    ctx.textBaseline = "middle";
    lines.forEach((line, lIdx) => {
      const centerY = cellY + CELL_PAD_Y + lIdx * LINE_HEIGHT + LINE_HEIGHT / 2;
      let cursorX = cellX + CELL_PAD_X;
      if (align === "center") {
        cursorX += Math.max(0, (innerW - line.width) / 2);
      } else if (align === "right") {
        cursorX += Math.max(0, innerW - line.width);
      }
      for (const run of line.atoms) {
        if (run.code) {
          const pillH = 17;
          ctx.fillStyle = "#eef1f5";
          drawRoundedRect(ctx, cursorX, centerY - pillH / 2, run.width, pillH, 4);
          ctx.fill();
          ctx.font = run.font;
          ctx.fillStyle = run.color;
          ctx.fillText(run.text, cursorX + run.pillPadX, centerY + 0.5);
        } else {
          ctx.font = run.font;
          ctx.fillStyle = run.color;
          ctx.fillText(run.text, cursorX, centerY + 0.5);
        }
        cursorX += run.width;
      }
    });
  };

  // Paint headers
  let colX = tableX;
  wrappedHeaders.forEach((lines, c) => {
    paintCell(lines, colX, tableY, colInnerWidths[c], alignments[c] ?? "left");
    colX += colWidths[c];
  });

  // Paint body rows
  let bodyY = tableY + headerHeight;
  wrappedBody.forEach((cells, rIdx) => {
    let cx = tableX;
    cells.forEach((lines, c) => {
      paintCell(lines, cx, bodyY, colInnerWidths[c], alignments[c] ?? "left");
      cx += colWidths[c];
    });
    bodyY += rowHeights[rIdx];
  });

  // Grid lines (horizontal + vertical)
  ctx.strokeStyle = "#e2e8f0";
  ctx.lineWidth = 1;

  let lineY = tableY + headerHeight;
  ctx.beginPath();
  ctx.moveTo(tableX, lineY + 0.5);
  ctx.lineTo(tableX + tableWidth, lineY + 0.5);
  ctx.stroke();

  rowHeights.slice(0, -1).forEach((rh) => {
    lineY += rh;
    ctx.beginPath();
    ctx.moveTo(tableX, lineY + 0.5);
    ctx.lineTo(tableX + tableWidth, lineY + 0.5);
    ctx.stroke();
  });

  let vx = tableX;
  colWidths.slice(0, -1).forEach((cw) => {
    vx += cw;
    ctx.beginPath();
    ctx.moveTo(vx + 0.5, tableY);
    ctx.lineTo(vx + 0.5, tableY + tableHeight);
    ctx.stroke();
  });

  ctx.restore();

  // Crisp outer rounded border
  ctx.strokeStyle = "#e2e8f0";
  ctx.lineWidth = 1;
  drawRoundedRect(ctx, tableX + 0.5, tableY + 0.5, tableWidth - 1, tableHeight - 1, CARD_RADIUS);
  ctx.stroke();

  return await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob(
      (blob) => {
        if (blob) resolve(blob);
        else reject(new Error("Failed to encode table PNG."));
      },
      "image/png",
    );
  });
}

export function downloadPngBlob(blob: Blob, filename = "chat-table.png"): void {
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }
}
