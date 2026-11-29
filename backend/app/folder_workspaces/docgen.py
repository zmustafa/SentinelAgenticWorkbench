"""Native binary Office & Executive Document generator (`.xlsx`, `.docx`, `.pdf`) for Folder Workspaces.

Guarantees that both dedicated agent tools (`ws_create_excel`, `ws_create_document`,
`ws_export_incidents`, `ws_save_kql_results`) AND fallback `ws_write_file` calls targeting
`.xlsx`, `.docx`, or `.pdf` paths always produce standards-compliant native binary files
rather than raw text or legacy SpreadsheetML XML.
"""
from __future__ import annotations

import csv
import io
import json
import posixpath
import re
from datetime import datetime, timezone
from typing import Any

from defusedxml import ElementTree as ET
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from app.cases.chat_report_export import (
    ChatExportBundle,
    ExportedTurn,
    _is_md_table_sep,
    _split_md_table_row,
    render_chat_export_docx,
    render_chat_export_pdf,
)
from app.core.xlsx import cell_safe

XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
PDF_MIME = "application/pdf"

_INVALID_SHEET_CHARS_RE = re.compile(r"[\[\]:*?/\\]+")
_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_INT_RE = re.compile(r"^-?\d{1,15}$")
_FLOAT_RE = re.compile(r"^-?\d+\.\d+$")


def _clean_sheet_title(raw: str, idx: int, used: set[str]) -> str:
    cleaned = _INVALID_SHEET_CHARS_RE.sub(" ", (raw or "").strip()).strip(" '")
    cleaned = re.sub(r"\s+", " ", cleaned)[:31].strip() or f"Sheet{idx + 1}"
    cand = cleaned
    suffix = 2
    while cand.lower() in used:
        base = cleaned[: max(1, 31 - len(f" ({suffix})"))]
        cand = f"{base} ({suffix})"
        suffix += 1
    used.add(cand.lower())
    return cand


def _clean_excel_str(val: Any) -> str:
    s = _XML_CTRL_RE.sub("", "" if val is None else str(val))
    return s[:32000]


def _coerce_excel_value(val: Any) -> tuple[Any, bool]:
    """Return `(excel_value, force_string_type)` with formula-injection protection."""
    if val is None:
        return "", False
    if isinstance(val, bool):
        return ("TRUE" if val else "FALSE"), True
    if isinstance(val, (int, float)):
        return val, False
    if isinstance(val, (dict, list)):
        return _clean_excel_str(json.dumps(val, ensure_ascii=False, default=str)), True

    s = _clean_excel_str(val)
    stripped = s.strip()
    if not stripped:
        return "", False

    # Preserve genuine numbers while keeping leading-zero IDs (e.g. '00123') as strings
    if _INT_RE.fullmatch(stripped) and not (stripped.lstrip("-").startswith("0") and len(stripped.lstrip("-")) > 1):
        try:
            return int(stripped), False
        except ValueError:
            pass
    if _FLOAT_RE.fullmatch(stripped) and len(stripped) <= 18:
        try:
            return float(stripped), False
        except ValueError:
            pass

    # Defend against CSV/Excel DDE & formula injection (`=`, `+`, `-`, `@`, including leading whitespace)
    safe_s = cell_safe(s)
    if safe_s != s:
        return safe_s, True
    return s, False


def build_xlsx_bytes(
    sheets: list[dict[str, Any]],
    *,
    workbook_title: str = "",
) -> bytes:
    """Build a styled, multi-sheet native `.xlsx` workbook with AutoFilter, frozen headers, hyperlinks, and SOC badges."""
    wb = Workbook()
    # Remove default sheet once we create real sheets
    default_ws = wb.active
    if workbook_title:
        wb.properties.title = _clean_excel_str(workbook_title)[:200]
    wb.properties.creator = "Sentinel Agentic Workbench"

    header_fill = PatternFill(fill_type="solid", fgColor="1E293B")
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    zebra_fill = PatternFill(fill_type="solid", fgColor="F8FAFC")
    base_font = Font(name="Calibri", size=10, color="0F172A")
    link_font = Font(name="Calibri", size=10, color="2563EB", underline="single")

    sev_styles: dict[str, tuple[PatternFill, Font]] = {
        "critical": (
            PatternFill(fill_type="solid", fgColor="FEE2E2"),
            Font(name="Calibri", size=10, bold=True, color="991B1B"),
        ),
        "high": (
            PatternFill(fill_type="solid", fgColor="FFEDD5"),
            Font(name="Calibri", size=10, bold=True, color="9A3412"),
        ),
        "medium": (
            PatternFill(fill_type="solid", fgColor="FEF9C3"),
            Font(name="Calibri", size=10, bold=True, color="854D0E"),
        ),
        "low": (
            PatternFill(fill_type="solid", fgColor="F1F5F9"),
            Font(name="Calibri", size=10, color="334155"),
        ),
        "informational": (
            PatternFill(fill_type="solid", fgColor="F1F5F9"),
            Font(name="Calibri", size=10, color="475569"),
        ),
    }
    status_styles: dict[str, tuple[PatternFill, Font]] = {
        "new": (
            PatternFill(fill_type="solid", fgColor="DBEAFE"),
            Font(name="Calibri", size=10, bold=True, color="1E40AF"),
        ),
        "active": (
            PatternFill(fill_type="solid", fgColor="E0E7FF"),
            Font(name="Calibri", size=10, bold=True, color="3730A3"),
        ),
        "closed": (
            PatternFill(fill_type="solid", fgColor="DCFCE7"),
            Font(name="Calibri", size=10, color="166534"),
        ),
    }

    thin_side = Side(border_style="thin", color="E2E8F0")
    cell_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)

    used_names: set[str] = set()
    normalized_sheets = sheets if sheets else [{"name": "Data", "columns": ["Info"], "rows": [["No rows"]]}]

    for s_idx, spec in enumerate(normalized_sheets[:20]):
        sname = _clean_sheet_title(str(spec.get("name") or f"Sheet{s_idx + 1}"), s_idx, used_names)
        ws = wb.create_sheet(title=sname)

        raw_cols = spec.get("columns")
        raw_rows = spec.get("rows") or []

        columns: list[str] = []
        matrix: list[list[Any]] = []

        if isinstance(raw_cols, list) and raw_cols:
            columns = [_clean_excel_str(c).strip() or f"Column {i + 1}" for i, c in enumerate(raw_cols)]

        if raw_rows and isinstance(raw_rows[0], dict):
            if not columns:
                for r in raw_rows[:200]:
                    if isinstance(r, dict):
                        for k in r.keys():
                            ks = _clean_excel_str(k).strip()
                            if ks and ks not in columns:
                                columns.append(ks)
            if not columns:
                columns = ["Value"]
            for r in raw_rows:
                if isinstance(r, dict):
                    matrix.append([r.get(c) for c in columns])
        elif raw_rows and isinstance(raw_rows[0], (list, tuple)):
            if not columns:
                columns = [
                    _clean_excel_str(c).strip() or f"Column {i + 1}"
                    for i, c in enumerate(raw_rows[0])
                ]
                data_iter = raw_rows[1:]
            else:
                data_iter = raw_rows
            for r in data_iter:
                if isinstance(r, (list, tuple)):
                    matrix.append(list(r))
        else:
            if not columns:
                columns = ["Notes"]
            for r in raw_rows:
                matrix.append([r])

        # Write Row 1 Header (always Row 1 so SQLite tabular SQL & openpyxl readers see clean headers immediately)
        col_max_len: list[int] = [max(10, len(c) + 2) for c in columns]
        ws.row_dimensions[1].height = 24
        for c_idx, col_title in enumerate(columns, start=1):
            cell = ws.cell(row=1, column=c_idx)
            cell.value = str(cell_safe(col_title))
            cell.data_type = "s"
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=False)
            cell.border = cell_border

        col_lower = [c.lower() for c in columns]

        # Write Data Rows
        for r_offset, row_vals in enumerate(matrix, start=2):
            is_even = r_offset % 2 == 1
            for c_idx in range(1, len(columns) + 1):
                raw_v = row_vals[c_idx - 1] if (c_idx - 1) < len(row_vals) else ""
                coerced_v, force_str = _coerce_excel_value(raw_v)
                cell = ws.cell(row=r_offset, column=c_idx)
                if force_str:
                    # Explicit string assignment prevents openpyxl from treating `=...` as an executable formula
                    cell.value = str(coerced_v)
                    cell.data_type = "s"
                else:
                    cell.value = coerced_v

                cell.font = base_font
                if is_even:
                    cell.fill = zebra_fill
                cell.border = cell_border

                s_repr = "" if coerced_v is None else str(coerced_v)
                col_max_len[c_idx - 1] = max(col_max_len[c_idx - 1], min(60, len(s_repr)))

                cname_l = col_lower[c_idx - 1]
                low_v = s_repr.strip().lower()

                # Clickable HTTP/HTTPS links
                if isinstance(coerced_v, str) and (coerced_v.startswith("https://") or coerced_v.startswith("http://")) and len(coerced_v) < 1000:
                    cell.hyperlink = coerced_v
                    cell.font = link_font
                elif "severity" in cname_l and low_v in sev_styles:
                    fill_s, font_s = sev_styles[low_v]
                    cell.fill = fill_s
                    cell.font = font_s
                elif cname_l in ("status", "incident status", "state") and low_v in status_styles:
                    fill_s, font_s = status_styles[low_v]
                    cell.fill = fill_s
                    cell.font = font_s

                wrap = len(s_repr) > 54 or "\n" in s_repr
                cell.alignment = Alignment(
                    horizontal="right" if isinstance(coerced_v, (int, float)) and not force_str else "left",
                    vertical="top" if wrap else "center",
                    wrap_text=wrap,
                )

        # Freeze top row + enable AutoFilter + auto-fit column widths
        ws.freeze_panes = "A2"
        if columns:
            last_col_letter = get_column_letter(len(columns))
            last_row_num = max(1, len(matrix) + 1)
            ws.auto_filter.ref = f"A1:{last_col_letter}{last_row_num}"
            for c_idx, width_chars in enumerate(col_max_len, start=1):
                ws.column_dimensions[get_column_letter(c_idx)].width = min(56, max(12, width_chars + 3))

    if default_ws is not None and len(wb.worksheets) > 1:
        wb.remove(default_ws)

    out = io.BytesIO()
    wb.save(out)
    wb.close()
    return out.getvalue()


def _parse_spreadsheetml_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse legacy Excel 2003 SpreadsheetML `<Workbook><Worksheet>` XML into native sheet specs."""
    root = ET.fromstring(xml_text.encode("utf-8"))
    sheets: list[dict[str, Any]] = []
    for ws_idx, ws_elem in enumerate(root.iter()):
        if not ws_elem.tag.endswith("Worksheet"):
            continue
        ws_name = ""
        for k, v in ws_elem.attrib.items():
            if k.endswith("Name"):
                ws_name = v
                break
        rows_out: list[list[str]] = []
        for r_elem in ws_elem.iter():
            if not r_elem.tag.endswith("Row"):
                continue
            cells: list[str] = []
            for c_elem in r_elem:
                if not c_elem.tag.endswith("Cell"):
                    continue
                texts = [
                    "".join(d_elem.itertext())
                    for d_elem in c_elem
                    if d_elem.tag.endswith("Data")
                ]
                cells.append(texts[0] if texts else "".join(c_elem.itertext()).strip())
            if any(c != "" for c in cells):
                rows_out.append(cells)
        if rows_out:
            sheets.append({
                "name": ws_name or f"Sheet{ws_idx + 1}",
                "columns": rows_out[0],
                "rows": rows_out[1:],
            })
    return sheets


def _extract_markdown_tables_as_sheets(md_text: str) -> list[dict[str, Any]]:
    """Extract all GFM Markdown pipe tables from `md_text`, naming each sheet after its nearest heading."""
    lines = (md_text or "").replace("\r\n", "\n").split("\n")
    sheets: list[dict[str, Any]] = []
    current_heading = ""
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].strip()
        if stripped.startswith("#"):
            hashes = len(stripped) - len(stripped.lstrip("#"))
            rest = stripped[hashes:]
            if 1 <= hashes <= 6 and rest[:1].isspace():
                current_heading = re.sub(r"[`*_]", "", rest.strip()).strip()
                i += 1
                continue
        if "|" in stripped and i + 1 < n and _is_md_table_sep(lines[i + 1]):
            headers = _split_md_table_row(stripped)
            ncol = max(1, len(headers))
            rows: list[list[str]] = []
            i += 2
            while i < n and "|" in lines[i] and lines[i].strip():
                r_cells = _split_md_table_row(lines[i])
                rows.append((r_cells + [""] * ncol)[:ncol])
                i += 1
            sheets.append({
                "name": current_heading or f"Table {len(sheets) + 1}",
                "columns": headers,
                "rows": rows,
            })
            current_heading = ""
            continue
        i += 1
    return sheets


def parse_text_to_sheets(raw_text: str, *, default_sheet_name: str = "Data") -> list[dict[str, Any]]:
    """Convert SpreadsheetML XML, JSON, JSONL, Markdown pipe tables, or CSV/TSV text into `build_xlsx_bytes` sheets."""
    txt = (raw_text or "").strip()
    if not txt:
        return [{"name": default_sheet_name, "columns": ["Notes"], "rows": []}]

    # 1. Legacy SpreadsheetML XML (`<?mso-application progid="Excel.Sheet"?>` / `<Workbook>`)
    if txt.startswith("<?xml") or "<Workbook" in txt[:500] or "<ss:Workbook" in txt[:500]:
        try:
            xml_sheets = _parse_spreadsheetml_xml(txt)
            if xml_sheets:
                return xml_sheets
        except Exception:  # noqa: BLE001
            pass

    # 2. JSON array of objects OR `{"sheets": [...]}` OR `{"rows": [...]}`
    if txt[0] in ("[", "{"):
        try:
            parsed = json.loads(txt)
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                return [{"name": default_sheet_name, "rows": parsed}]
            if isinstance(parsed, dict):
                if isinstance(parsed.get("sheets"), list) and parsed["sheets"]:
                    return list(parsed["sheets"])
                for key in ("rows", "incidents", "items", "data", "results"):
                    if isinstance(parsed.get(key), list):
                        return [{"name": key.capitalize(), "rows": parsed[key]}]
        except ValueError:
            pass

        # 2b. JSONL / NDJSON
        jlines = [ln for ln in txt.splitlines() if ln.strip()]
        if jlines and all(ln.lstrip().startswith("{") for ln in jlines[:10]):
            objs: list[dict[str, Any]] = []
            for ln in jlines:
                try:
                    o = json.loads(ln)
                    if isinstance(o, dict):
                        objs.append(o)
                except ValueError:
                    break
            if objs:
                return [{"name": default_sheet_name, "rows": objs}]

    # 3. Markdown pipe tables
    md_sheets = _extract_markdown_tables_as_sheets(txt)
    if md_sheets:
        return md_sheets

    # 4. CSV / TSV
    delim = "\t" if ("\t" in txt[:2048] and txt[:2048].count("\t") > txt[:2048].count(",")) else ","
    reader = csv.reader(io.StringIO(txt), delimiter=delim)
    csv_rows = [r for r in reader if any(str(c).strip() for c in r)]
    if csv_rows:
        return [{
            "name": default_sheet_name,
            "columns": [str(c).strip() or f"col_{i + 1}" for i, c in enumerate(csv_rows[0])],
            "rows": csv_rows[1:],
        }]

    return [{"name": default_sheet_name, "columns": ["Content"], "rows": [[ln] for ln in txt.splitlines()]}]


def _append_structured_tables_to_markdown(
    markdown_text: str,
    tables: list[dict[str, Any]] | None,
) -> str:
    parts: list[str] = []
    if (markdown_text or "").strip():
        parts.append(markdown_text.strip())
    for tbl in (tables or [])[:15]:
        if not isinstance(tbl, dict):
            continue
        t_title = str(tbl.get("title") or tbl.get("name") or "").strip()
        if t_title:
            parts.append(f"## {t_title}")
        raw_cols = tbl.get("columns")
        raw_rows = tbl.get("rows") or []
        cols: list[str] = [str(c) for c in raw_cols] if isinstance(raw_cols, list) and raw_cols else []
        if not cols and raw_rows and isinstance(raw_rows[0], dict):
            for r in raw_rows[:50]:
                if isinstance(r, dict):
                    for k in r.keys():
                        if str(k) not in cols:
                            cols.append(str(k))
        if not cols:
            continue
        md_lines = [
            "| " + " | ".join(c.replace("|", "\\|") for c in cols) + " |",
            "| " + " | ".join("---" for _ in cols) + " |",
        ]
        for r in raw_rows[:500]:
            if isinstance(r, dict):
                vals = [r.get(c, "") for c in cols]
            elif isinstance(r, (list, tuple)):
                vals = list(r)[: len(cols)] + [""] * max(0, len(cols) - len(r))
            else:
                vals = [str(r)] + [""] * (len(cols) - 1)
            esc_cells = [
                (json.dumps(v, default=str) if isinstance(v, (dict, list)) else ("" if v is None else str(v)))
                .replace("|", "\\|")
                .replace("\r", " ")
                .replace("\n", " ")[:300]
                for v in vals
            ]
            md_lines.append("| " + " | ".join(esc_cells) + " |")
        parts.append("\n".join(md_lines))
    return "\n\n".join(parts).strip()


def _build_export_bundle_for_doc(
    markdown_text: str,
    *,
    title: str = "",
    subtitle: str = "",
    tlp: str = "",
    workspace_name: str = "Folder Workspace",
    tables: list[dict[str, Any]] | None = None,
) -> ChatExportBundle:
    combined_md = _append_structured_tables_to_markdown(markdown_text, tables)
    if subtitle or tlp:
        banner_bits = [b for b in (f"**Classification:** `{tlp}`" if tlp else "", subtitle) if b]
        combined_md = "> " + " · ".join(banner_bits) + "\n\n" + combined_md

    eff_title = (title or "").strip()
    if not eff_title:
        for raw_ln in combined_md.splitlines():
            s_ln = raw_ln.lstrip()
            if s_ln.startswith("#") and not s_ln.startswith("##"):
                rest_h1 = s_ln[1:]
                if rest_h1[:1].isspace() and rest_h1.strip():
                    eff_title = rest_h1.strip()[:180]
                    break
        if not eff_title:
            eff_title = "SOC Investigation Document"

    now_utc = datetime.now(timezone.utc)
    turn = ExportedTurn(
        turn_index=1,
        assistant_id="ws-doc",
        prompt_text="",
        assistant_markdown=combined_md or "_Empty document._",
        assistant_created_at=now_utc,
        provider="Sentinel Agentic Workbench",
        model="Folder Workspace Document Engine",
    )
    import hashlib

    digest = hashlib.sha256((combined_md or "").encode("utf-8")).hexdigest()
    return ChatExportBundle(
        title=eff_title,
        scope="message",
        chat_id="folder-workspace",
        workspace_id=workspace_name or "Folder Workspace",
        incident_ref=tlp or "",
        thinking_level="normal",
        generated_at=now_utc,
        timezone_name="America/Chicago",
        include_prompts=False,
        include_kql=True,
        include_tool_trace=False,
        include_metadata=bool(title or subtitle or tlp),
        defang_iocs=False,
        sha256_digest=digest,
        turns=[turn],
    )


def build_docx_bytes(
    markdown_text: str,
    *,
    title: str = "",
    subtitle: str = "",
    tlp: str = "",
    workspace_name: str = "Folder Workspace",
    tables: list[dict[str, Any]] | None = None,
) -> bytes:
    """Compile Markdown + optional structured tables into a genuine OOXML Microsoft Word `.docx` binary."""
    bundle = _build_export_bundle_for_doc(
        markdown_text,
        title=title,
        subtitle=subtitle,
        tlp=tlp,
        workspace_name=workspace_name,
        tables=tables,
    )
    return render_chat_export_docx(bundle)


def build_pdf_bytes(
    markdown_text: str,
    *,
    title: str = "",
    subtitle: str = "",
    tlp: str = "",
    workspace_name: str = "Folder Workspace",
    tables: list[dict[str, Any]] | None = None,
) -> bytes:
    """Compile Markdown + optional structured tables into a genuine executive `.pdf` binary."""
    bundle = _build_export_bundle_for_doc(
        markdown_text,
        title=title,
        subtitle=subtitle,
        tlp=tlp,
        workspace_name=workspace_name,
        tables=tables,
    )
    return render_chat_export_pdf(bundle)


def ensure_native_office_bytes(
    virtual_path: str,
    data: bytes,
    *,
    title_hint: str = "",
    workspace_name: str = "Folder Workspace",
) -> tuple[bytes, str | None, bool]:
    """If `virtual_path` ends in `.xlsx`, `.docx`, or `.pdf` and `data` is plain text/XML/CSV/Markdown
    rather than a genuine binary container, automatically compile it into a real native binary!

    Returns `(final_bytes, mime_override, was_compiled)`.
    """
    _, ext = posixpath.splitext((virtual_path or "").lower())
    base_stem = posixpath.splitext(posixpath.basename(virtual_path or "Document"))[0]
    eff_title = title_hint or base_stem.replace("_", " ").replace("-", " ").strip().title()

    if ext == ".xlsx":
        if data[:4] == b"PK\x03\x04":
            return data, XLSX_MIME, False
        decoded = data.decode("utf-8-sig", errors="replace")
        sheets = parse_text_to_sheets(decoded, default_sheet_name=base_stem[:28] or "Data")
        return build_xlsx_bytes(sheets, workbook_title=eff_title), XLSX_MIME, True

    if ext == ".docx":
        if data[:4] == b"PK\x03\x04":
            return data, DOCX_MIME, False
        decoded = data.decode("utf-8-sig", errors="replace")
        return (
            build_docx_bytes(decoded, title=eff_title, workspace_name=workspace_name),
            DOCX_MIME,
            True,
        )

    if ext == ".pdf":
        if data.startswith(b"%PDF-"):
            return data, PDF_MIME, False
        decoded = data.decode("utf-8-sig", errors="replace")
        return (
            build_pdf_bytes(decoded, title=eff_title, workspace_name=workspace_name),
            PDF_MIME,
            True,
        )

    return data, None, False
