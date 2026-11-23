"""Guarded KQL execution pipeline, cost/scan safety controls, and SEM0100 self-repair.

Enforces deterministic guardrails BEFORE any query reaches Azure Log Analytics or the
Demo KQL Emulator:
  1. Denylists mutating/control dot-commands (``.drop``, ``.delete``, ``.purge``,
     ``.ingest``, ``.set``, ``.append``, ``.create``, ``.alter``, ``.execute``, ...).
  2. Denylists outbound exfiltration plugins (``evaluate http_request*``, ``sql_request``,
     ``cosmosdb_sql_request``, ``externaldata``).
  3. Blocks unscoped ``search *`` across the workspace.
  4. Clamps ``timespan`` (default ``P1D``; raw queries ``<= P30D``; ``summarize`` /
     ``make-series`` queries ``<= P90D``).
  5. Enforces the Basic / Auxiliary paid-scan gate unless ``allow_paid_scan=True``.
  6. Appends ``| take {min(max_rows, 500)}`` when the final pipe stage is not bounded,
     truncates cells ``> 4096`` chars, and constructs a safe Azure Portal KQL deep link.
  7. Appends fuzzy + semantic-role column hints on ``SEM0100`` unresolved column errors.
"""
from __future__ import annotations

import base64
import difflib
import gzip
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.azure_portal import portal_host, valid_resource_id
from app.demo_catalog import DEMO_TABLE_METADATA, DEMO_WORKSPACE_ID
from app.sentinel_mcp.demo_kql_emulator import (
    KqlSemanticError,
    execute_demo_kql,
    parse_timespan,
    split_top_level,
    strip_kql_comments,
)
from app.sentinel_mcp.schema_index import (
    classify_column_role,
    get_workspace_schemas,
    role_columns_map,
)
from app.workspaces.credentials import build_async_credential, build_azure_async_transport
from app.workspaces.registry import (
    get_workspace,
    resolve_workspace,
    workspace_arm_id,
)

MAX_ROW_CEILING = 500
MAX_CELL_CHARS = 4096
MAX_SERIALIZED_BYTES = 65536
RAW_MAX_DAYS = 30
AGG_MAX_DAYS = 90
PAID_SCAN_USD_PER_GB = 0.006  # Azure Monitor Basic/Auxiliary interactive query approximate rate

_DOT_COMMAND_RE = re.compile(
    r"^\s*\.(drop|delete|purge|ingest|set|append|set-or-append|set-or-replace|"
    r"create|alter|rename|move|execute|show\s+cluster|clear)\b",
    re.IGNORECASE | re.MULTILINE,
)
_ANY_LEADING_DOT_RE = re.compile(r"^\s*\.[A-Za-z_]", re.MULTILINE)

_OUTBOUND_PLUGIN_RE = re.compile(
    r"(?:\bevaluate\s+(?:bag_unpack\s*\()?\s*(http_request|http_request_post|sql_request|"
    r"cosmosdb_sql_request|azure_digital_twins_query_request)\b"
    r"|\b(http_request|http_request_post|sql_request|cosmosdb_sql_request|"
    r"azure_digital_twins_query_request)\s*\("
    r"|\bexternaldata\s*\()",
    re.IGNORECASE,
)

_UNSCOPED_SEARCH_RE = re.compile(
    r"(?:^\s*|\|\s*)search\s+(?:kind\s*=\s*[A-Za-z0-9_-]+\s+)?\*",
    re.IGNORECASE,
)
_TOP_SEARCH_WITHOUT_IN_RE = re.compile(
    r"^\s*search\b(?![^|]*\bin\s*\()",
    re.IGNORECASE,
)

_FINAL_BOUNDED_STAGE_RE = re.compile(
    r"^(summarize|make-series|count|top|take|limit|getschema)\b",
    re.IGNORECASE,
)

_SEM0100_COL_RE = re.compile(
    r"(?:SEM0100[^'\n]*?'(?P<col1>[A-Za-z0-9_$-]+)'"
    r"|Failed to resolve (?:column or )?scalar expression named '(?P<col2>[A-Za-z0-9_$-]+)')",
    re.IGNORECASE,
)


class KqlGuardError(ValueError):
    """Deterministic policy violation raised before KQL execution."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "guard_rejected",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.metadata = metadata or {}


@dataclass
class GuardedKqlPlan:
    rewritten_kql: str
    effective_timespan: str
    timespan_delta: timedelta
    clamped_timespan: bool
    auto_take_appended: bool
    is_aggregation: bool
    referenced_tables: list[str] = field(default_factory=list)


def _strip_string_literals(kql: str) -> str:
    """Replace string literal interiors with spaces so regex checks never match inside quotes."""
    out: list[str] = []
    i = 0
    n = len(kql)
    while i < n:
        ch = kql[i]
        if ch == "@" and i + 1 < n and kql[i + 1] in ('"', "'"):
            q = kql[i + 1]
            out.append("''")
            i += 2
            while i < n:
                if kql[i] == q:
                    if i + 1 < n and kql[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            out.append("''")
            i += 1
            while i < n:
                if kql[i] == "\\":
                    i += 2
                    continue
                if kql[i] == q:
                    if i + 1 < n and kql[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _format_iso_timespan(td: timedelta) -> str:
    total_sec = max(60, int(td.total_seconds()))
    if total_sec % 86400 == 0:
        return f"P{total_sec // 86400}D"
    if total_sec % 3600 == 0:
        return f"PT{total_sec // 3600}H"
    return f"PT{max(1, total_sec // 60)}M"


def extract_referenced_tables(kql: str, known_tables: set[str] | None = None) -> list[str]:
    """Extract candidate source table names referenced in ``kql``."""
    no_comments = strip_kql_comments(kql or "")
    statements = [s.strip() for s in split_top_level(no_comments, ";") if s.strip()]
    let_names: set[str] = set()
    found: list[str] = []

    def _inspect_pipeline(pipe_str: str) -> None:
        stages = split_top_level(pipe_str, "|")
        if not stages:
            return
        src = stages[0].strip()
        if re.match(r"^union\b", src, re.IGNORECASE):
            body = re.sub(r"^union\b", "", src, count=1, flags=re.IGNORECASE).strip()
            while True:
                m_opt = re.match(r"^(isfuzzy|withsource|kind)\s*=\s*[A-Za-z0-9_]+\s*", body, re.IGNORECASE)
                if not m_opt:
                    break
                body = body[len(m_opt.group(0)) :].strip()
            for leg in split_top_level(body, ","):
                inner = leg.strip()
                if inner.startswith("(") and inner.endswith(")"):
                    inner = inner[1:-1].strip()
                if inner:
                    _inspect_pipeline(inner)
        else:
            m_tbl = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", src)
            if m_tbl:
                tname = m_tbl.group(1)
                if tname.lower() not in ("print", "range", "datatable", "search", "find") and tname not in let_names:
                    if tname not in found:
                        found.append(tname)

        # Also inspect join stages e.g. | join kind=inner (SigninLogs | ...) on ... or | join SigninLogs on ...
        for st in stages[1:]:
            m_join = re.match(
                r"^(?:join|lookup)\b(?:\s+kind\s*=\s*[A-Za-z0-9_-]+)?\s*(\(.+\)|[A-Za-z_][A-Za-z0-9_]*)",
                st.strip(),
                re.IGNORECASE | re.DOTALL,
            )
            if m_join:
                j_target = m_join.group(1).strip()
                if j_target.startswith("("):
                    # Extract balanced (...)
                    depth = 0
                    for idx_c, ch in enumerate(j_target):
                        if ch == "(":
                            depth += 1
                        elif ch == ")":
                            depth -= 1
                            if depth == 0:
                                _inspect_pipeline(j_target[1:idx_c].strip())
                                break
                elif j_target not in let_names and j_target not in found:
                    found.append(j_target)

    for stmt in statements:
        m_let = re.match(r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", stmt, re.IGNORECASE | re.DOTALL)
        if m_let:
            let_names.add(m_let.group(1))
            rhs = m_let.group(2).strip()
            if rhs.startswith("(") and rhs.endswith(")"):
                rhs = rhs[1:-1].strip()
            if "|" in rhs or re.match(r"^union\b", rhs, re.IGNORECASE) or (known_tables and rhs in known_tables):
                _inspect_pipeline(rhs)
        else:
            _inspect_pipeline(stmt)

    return found


def validate_and_rewrite_kql(
    kql: str,
    *,
    timespan: str | None = "P1D",
    max_rows: int = 200,
    allow_paid_scan: bool = False,
    table_schemas: dict[str, dict[str, Any]] | None = None,
) -> GuardedKqlPlan:
    """Validate KQL against security/cost guardrails and return the rewritten plan."""
    raw = (kql or "").strip()
    if not raw:
        raise KqlGuardError("KQL query must not be empty.", code="empty_query")

    no_comments = strip_kql_comments(raw).strip()
    if not no_comments:
        raise KqlGuardError("KQL query contains only comments.", code="empty_query")

    skeleton = _strip_string_literals(no_comments)

    # 1. Block Kusto control / mutating dot-commands
    for stmt in split_top_level(skeleton, ";"):
        s_trim = stmt.strip()
        if not s_trim:
            continue
        if _DOT_COMMAND_RE.match(s_trim) or _ANY_LEADING_DOT_RE.match(s_trim):
            raise KqlGuardError(
                "Management dot-commands (.drop, .delete, .purge, .ingest, .set, .create, .alter, .execute) "
                "are forbidden in read-only KQL guardrails.",
                code="forbidden_command",
            )

    # 2. Block outbound exfiltration & external data plugins
    m_plugin = _OUTBOUND_PLUGIN_RE.search(skeleton)
    if m_plugin:
        matched = m_plugin.group(0).strip()
        raise KqlGuardError(
            f"Outbound/external KQL plugin '{matched}' is blocked to prevent SSRF and data exfiltration.",
            code="forbidden_plugin",
        )

    # 3. Block unbounded `search *` across all workspace tables
    for stmt in split_top_level(skeleton, ";"):
        s_trim = stmt.strip()
        if _UNSCOPED_SEARCH_RE.search(s_trim) or _TOP_SEARCH_WITHOUT_IN_RE.match(s_trim):
            raise KqlGuardError(
                "Error: Unbounded 'search *' is disabled to prevent full-workspace scan charges. "
                "Call 'sentinel_sweep_indicator' first or scope 'search in (TableA, TableB)' with a TimeGenerated filter.",
                code="unbounded_search",
            )

    # 4. Determine aggregation vs raw & clamp timespan
    statements = [s.strip() for s in split_top_level(no_comments, ";") if s.strip()]
    final_stmt = statements[-1]
    final_skeleton_stages = [st.strip() for st in split_top_level(_strip_string_literals(final_stmt), "|") if st.strip()]
    is_aggregation = any(
        re.match(r"^(summarize|make-series|count)\b", st, re.IGNORECASE)
        for st in final_skeleton_stages[1:]
    )

    parsed_ts = parse_timespan(timespan or "P1D") or timedelta(days=1)
    if parsed_ts <= timedelta(0):
        parsed_ts = timedelta(days=1)
    max_days = AGG_MAX_DAYS if is_aggregation else RAW_MAX_DAYS
    max_td = timedelta(days=max_days)
    clamped = False
    if parsed_ts > max_td:
        parsed_ts = max_td
        clamped = True
    effective_ts = _format_iso_timespan(parsed_ts)

    # 5. Paid-scan gate for Basic / Auxiliary Log Analytics tables
    schema_lookup: dict[str, dict[str, Any]] = {}
    if table_schemas:
        for k, v in table_schemas.items():
            schema_lookup[k.lower()] = v
    else:
        for k, meta in DEMO_TABLE_METADATA.items():
            schema_lookup[k.lower()] = {
                "table_name": k,
                "plan": meta["plan"],
                "daily_gb_estimate": meta["daily_gb"],
                "total_gb_14d": round(float(meta["daily_gb"]) * 14.0, 3),
            }

    ref_tables = extract_referenced_tables(no_comments, set(schema_lookup.keys()))
    if not allow_paid_scan:
        for tbl_name in ref_tables:
            meta_entry = schema_lookup.get(tbl_name.lower())
            if meta_entry and str(meta_entry.get("plan") or "Analytics") in ("Basic", "Auxiliary"):
                plan_tier = str(meta_entry["plan"])
                daily_gb = float(meta_entry.get("daily_gb_estimate") or 0.0)
                span_days = max(1.0, parsed_ts.total_seconds() / 86400.0)
                est_scan_gb = round(daily_gb * span_days, 2)
                est_usd = round(est_scan_gb * PAID_SCAN_USD_PER_GB, 2)
                raise KqlGuardError(
                    f"Table '{meta_entry.get('table_name') or tbl_name}' uses the '{plan_tier}' log plan "
                    f"(~{daily_gb:.1f} GB/day; ~{est_scan_gb:.1f} GB / ~${est_usd:.2f} estimated scan for {effective_ts}) "
                    "and incurs per-GB interactive query charges. Re-run with allow_paid_scan=True "
                    "(requires 'kql.paid_scan' permission) only if scanning this table is strictly necessary.",
                    code="paid_scan_blocked",
                    metadata={
                        "table_name": meta_entry.get("table_name") or tbl_name,
                        "plan": plan_tier,
                        "daily_gb_estimate": daily_gb,
                        "estimated_scan_gb": est_scan_gb,
                        "estimated_cost_usd": est_usd,
                    },
                )

    # 6. Auto-append | take {min(max_rows, 500)} if final pipe stage is unbounded
    row_cap = max(1, min(int(max_rows or 200), MAX_ROW_CEILING))
    last_stage = final_skeleton_stages[-1] if len(final_skeleton_stages) > 1 else ""
    auto_take = False
    rewritten = raw.rstrip().rstrip(";")
    if not last_stage or not _FINAL_BOUNDED_STAGE_RE.match(last_stage):
        rewritten = f"{rewritten}\n| take {row_cap}"
        auto_take = True

    return GuardedKqlPlan(
        rewritten_kql=rewritten,
        effective_timespan=effective_ts,
        timespan_delta=parsed_ts,
        clamped_timespan=clamped,
        auto_take_appended=auto_take,
        is_aggregation=is_aggregation,
        referenced_tables=ref_tables,
    )


def build_kql_portal_deeplink(ws: dict[str, Any] | None, kql: str) -> str:
    """Construct a safe Azure Portal LogsBlade deep link for ``ws`` and ``kql``."""
    if not ws:
        return ""
    host = portal_host(ws)
    arm_id = valid_resource_id(workspace_arm_id(ws))
    if not host or not arm_id:
        return ""
    compressed = gzip.compress((kql or "").encode("utf-8"))
    encoded_q = quote(base64.b64encode(compressed).decode("ascii"), safe="")
    encoded_rid = quote(arm_id, safe="")
    return (
        f"https://{host}/#blade/Microsoft_OperationsManagementSuite_Workspace"
        f"/LogsBlade/resourceId/{encoded_rid}/source/LogsBlade.AnalyticsShareLinkToQuery/q/{encoded_q}"
    )


def _infer_requested_role(bad_col: str) -> str | None:
    low = bad_col.lower()
    if any(k in low for k in ("ip", "addr", "src", "dst", "remote", "callerip", "clientip")):
        return "ip_columns"
    if any(k in low for k in ("user", "upn", "account", "principal", "caller", "actor", "identity")):
        return "user_columns"
    if any(k in low for k in ("host", "device", "computer", "machine", "dvc")):
        return "host_columns"
    if any(k in low for k in ("sha", "md5", "hash")):
        return "hash_columns"
    if any(k in low for k in ("url", "uri", "domain", "dns", "fqdn")):
        return "domain_url_columns"
    return None


def build_sem0100_repair_hint(
    error_text: str,
    referenced_tables: list[str],
    table_schemas: dict[str, dict[str, Any]],
) -> str:
    """Generate a deterministic column fuzzy-match + semantic-role self-repair hint."""
    m = _SEM0100_COL_RE.search(error_text or "")
    if not m:
        return ""
    bad_col = m.group("col1") or m.group("col2") or ""
    if not bad_col:
        return ""

    schema_by_low = {k.lower(): v for k, v in (table_schemas or {}).items()}
    if not schema_by_low:
        for tname, meta in DEMO_TABLE_METADATA.items():
            cols = [
                {"name": cn, "type": ct, "role": classify_column_role(cn, ct)}
                for cn, ct in meta["columns"]
            ]
            schema_by_low[tname.lower()] = {
                "table_name": tname,
                "columns": cols,
                **role_columns_map(cols),
            }

    hints: list[str] = []
    wanted_role_key = _infer_requested_role(bad_col)

    target_tables = referenced_tables or list(schema_by_low.keys())[:1]
    for tbl in target_tables[:3]:
        sch = schema_by_low.get(tbl.lower())
        if not sch:
            continue
        canonical_tbl = str(sch.get("table_name") or tbl)
        col_names = [str(c.get("name") or "") for c in (sch.get("columns") or []) if c.get("name")]
        if not col_names or bad_col in col_names:
            continue

        # Case-folded difflib matching mapped back to exact Kusto column names
        lower_to_exact: dict[str, str] = {c.lower(): c for c in col_names}
        fuzzy_low = difflib.get_close_matches(bad_col.lower(), list(lower_to_exact.keys()), n=4, cutoff=0.45)
        suggestions: list[str] = [lower_to_exact[fl] for fl in fuzzy_low]

        # Add semantic role matches (e.g. SrcIP -> SrcIpAddr, DstIpAddr on AWSVPCFlow)
        if wanted_role_key:
            for rcol in sch.get(wanted_role_key) or []:
                if rcol not in suggestions:
                    suggestions.append(rcol)

        if not suggestions:
            suggestions = col_names[:6]

        did_you_mean = ", ".join(suggestions[:5])
        role_suffix = ""
        if wanted_role_key and sch.get(wanted_role_key):
            label = wanted_role_key.replace("_", " ")
            role_suffix = f" ({label} on {canonical_tbl}: {', '.join(sch[wanted_role_key])})"
        hints.append(
            f"Hint: Table '{canonical_tbl}' has no column '{bad_col}'. "
            f"Did you mean {did_you_mean}?{role_suffix}"
        )

    return "\n".join(hints)


def _error_kql_response(
    workspace_id: str,
    error_code: str,
    error: str,
    *,
    hint: str = "",
    executed_kql: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "ok": False,
        "workspace_id": workspace_id,
        "row_count": 0,
        "truncated": False,
        "execution_ms": 0,
        "scanned_bytes": 0,
        "scanned_mb": 0.0,
        "portal_deeplink": "",
        "columns": [],
        "rows": [],
        "error_code": error_code,
        "error": error,
        "hint": hint,
        "error_hint": hint,
        **({"executed_kql": executed_kql} if executed_kql else {}),
        **(extra or {}),
    }


def _truncate_rows_and_cells(
    rows: list[dict[str, Any]],
    max_rows: int,
) -> tuple[list[dict[str, Any]], bool]:
    cap = max(1, min(int(max_rows or 200), MAX_ROW_CEILING))
    truncated = len(rows) > cap
    sliced = rows[:cap]
    out_rows: list[dict[str, Any]] = []
    running_bytes = 0

    for row in sliced:
        clean_row: dict[str, Any] = {}
        for k, v in row.items():
            if isinstance(v, datetime):
                v = v.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            elif isinstance(v, str) and len(v) > MAX_CELL_CHARS:
                v = v[:MAX_CELL_CHARS] + "…[truncated]"
                truncated = True
            elif isinstance(v, (dict, list)):
                dumped = json.dumps(v, ensure_ascii=False, default=str)
                if len(dumped) > MAX_CELL_CHARS:
                    v = dumped[:MAX_CELL_CHARS] + "…[truncated]"
                    truncated = True
            clean_row[k] = v
        encoded = json.dumps(clean_row, ensure_ascii=False, default=str).encode("utf-8")
        if out_rows and (running_bytes + len(encoded)) > MAX_SERIALIZED_BYTES:
            truncated = True
            break
        running_bytes += len(encoded)
        out_rows.append(clean_row)

    return out_rows, truncated


async def execute_guarded_kql(
    kql: str,
    *,
    workspace_id: str | None = None,
    timespan: str | None = "P1D",
    max_rows: int = 200,
    allow_paid_scan: bool = False,
    purpose: str = "",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Validate, guard, execute, and Bound a KQL query on Demo or Live Sentinel."""
    ws = resolve_workspace(workspace_id)
    if ws is None and (workspace_id == DEMO_WORKSPACE_ID or workspace_id is None):
        ws = get_workspace(DEMO_WORKSPACE_ID) or {
            "id": DEMO_WORKSPACE_ID,
            "workspace_name": DEMO_WORKSPACE_ID,
            "customer_id": "00000000-0000-4000-8000-00000000c10d",
            "subscription_id": "00000000-0000-4000-8000-00000000a1b2",
            "resource_group": "rg-contoso-secops-demo",
            "azure_cloud": "AzureCloud",
            "auth_mode": "demo",
            "is_demo": True,
        }
    if ws is None:
        return _error_kql_response(
            workspace_id or "",
            "workspace_not_found",
            f"Sentinel workspace '{workspace_id}' is not configured.",
        )

    wid = ws["id"]
    schemas_list = await get_workspace_schemas(wid, db=db)
    schema_map = {s["table_name"]: s for s in schemas_list}

    try:
        plan = validate_and_rewrite_kql(
            kql,
            timespan=timespan,
            max_rows=max_rows,
            allow_paid_scan=allow_paid_scan,
            table_schemas=schema_map,
        )
    except KqlGuardError as gerr:
        return _error_kql_response(wid, gerr.code, str(gerr), extra=gerr.metadata)

    deeplink = build_kql_portal_deeplink(ws, plan.rewritten_kql)

    # --- Demo Workspace Execution ---
    if ws.get("is_demo") or ws.get("auth_mode") == "demo" or wid == DEMO_WORKSPACE_ID:
        try:
            demo_res = execute_demo_kql(
                plan.rewritten_kql,
                timespan=plan.effective_timespan,
            )
        except KqlSemanticError as sem_err:
            err_msg = str(sem_err)
            hint = build_sem0100_repair_hint(err_msg, plan.referenced_tables, schema_map)
            full_err = f"{err_msg}\n{hint}" if hint else err_msg
            return _error_kql_response(
                wid,
                "SEM0100",
                full_err,
                hint=hint,
                executed_kql=plan.rewritten_kql,
            )
        except Exception as exc:  # noqa: BLE001
            err_msg = str(exc)
            hint = build_sem0100_repair_hint(err_msg, plan.referenced_tables, schema_map)
            full_err = f"{err_msg}\n{hint}" if hint else err_msg
            return _error_kql_response(
                wid,
                "query_error",
                full_err,
                hint=hint,
                executed_kql=plan.rewritten_kql,
            )

        bounded_rows, trunc = _truncate_rows_and_cells(demo_res["rows"], max_rows=max_rows)
        return {
            "ok": True,
            "workspace_id": wid,
            "purpose": purpose,
            "executed_kql": plan.rewritten_kql,
            "effective_timespan": plan.effective_timespan,
            "clamped_timespan": plan.clamped_timespan,
            "auto_take_appended": plan.auto_take_appended,
            "row_count": len(bounded_rows),
            "truncated": trunc or bool(demo_res.get("truncated")),
            "execution_ms": int(demo_res["execution_ms"]),
            "scanned_bytes": int(demo_res["scanned_bytes"]),
            "scanned_mb": float(demo_res["scanned_mb"]),
            "portal_deeplink": deeplink,
            "columns": demo_res["columns"],
            "rows": bounded_rows,
        }

    # --- Live Log Analytics Execution (ARM Proxy for ARM Bearer Tokens, or LogsQueryClient) ---
    from app.workspaces.credentials import execute_arm_workspace_kql, uses_arm_kql_proxy

    if uses_arm_kql_proxy(ws):
        arm_res = await execute_arm_workspace_kql(
            ws,
            plan.rewritten_kql,
            timespan=plan.effective_timespan,
            timeout_s=60.0,
        )
        if not arm_res.get("ok"):
            err_text = str(arm_res.get("error") or "ARM Log Analytics query failed.")
            hint = build_sem0100_repair_hint(err_text, plan.referenced_tables, schema_map)
            full_err = f"{err_text}\n{hint}" if hint else err_text
            return _error_kql_response(
                wid,
                "SEM0100" if ("SEM0100" in err_text or hint) else "query_error",
                full_err,
                hint=hint,
                executed_kql=plan.rewritten_kql,
            )
        bounded_rows, trunc = _truncate_rows_and_cells(arm_res["rows"], max_rows=max_rows)
        scanned_b = int(arm_res.get("scanned_bytes") or 0)
        return {
            "ok": True,
            "workspace_id": wid,
            "purpose": purpose,
            "executed_kql": plan.rewritten_kql,
            "effective_timespan": plan.effective_timespan,
            "clamped_timespan": plan.clamped_timespan,
            "auto_take_appended": plan.auto_take_appended,
            "row_count": len(bounded_rows),
            "truncated": trunc,
            "execution_ms": int(arm_res.get("execution_ms") or 1),
            "scanned_bytes": scanned_b,
            "scanned_mb": round(scanned_b / (1024.0 * 1024.0), 4),
            "portal_deeplink": deeplink,
            "columns": arm_res.get("columns") or [],
            "rows": bounded_rows,
        }

    customer_id = str(ws.get("customer_id") or "").strip()
    if not customer_id:
        return {
            "ok": False,
            "workspace_id": wid,
            "error_code": "missing_customer_id",
            "error": f"Workspace '{wid}' has no Log Analytics customer_id configured.",
        }

    cred, cred_err = build_async_credential(ws)
    if cred_err or cred is None:
        return {
            "ok": False,
            "workspace_id": wid,
            "error_code": "auth_error",
            "error": cred_err or "Failed to initialize Azure credential.",
        }

    from azure.monitor.query import LogsQueryStatus
    from azure.monitor.query.aio import LogsQueryClient

    started = time.perf_counter()
    try:
        client = LogsQueryClient(cred, transport=build_azure_async_transport())
        try:
            response = await client.query_workspace(
                workspace_id=customer_id,
                query=plan.rewritten_kql,
                timespan=plan.timespan_delta,
                include_statistics=True,
                server_timeout=60,
            )
        finally:
            await client.close()
    except Exception as exc:  # noqa: BLE001
        err_text = str(exc)
        hint = build_sem0100_repair_hint(err_text, plan.referenced_tables, schema_map)
        full_err = f"{err_text}\n{hint}" if hint else err_text
        return {
            "ok": False,
            "workspace_id": wid,
            "error_code": "SEM0100" if ("SEM0100" in err_text or hint) else "query_error",
            "error": full_err,
            "hint": hint,
            "executed_kql": plan.rewritten_kql,
        }
    finally:
        try:
            await cred.close()
        except Exception:  # noqa: BLE001
            pass

    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    if response.status == LogsQueryStatus.FAILURE:
        err_text = str(getattr(response, "partial_error", "") or "Log Analytics query failed.")
        hint = build_sem0100_repair_hint(err_text, plan.referenced_tables, schema_map)
        return {
            "ok": False,
            "workspace_id": wid,
            "error_code": "SEM0100" if ("SEM0100" in err_text or hint) else "query_error",
            "error": f"{err_text}\n{hint}" if hint else err_text,
            "hint": hint,
            "executed_kql": plan.rewritten_kql,
        }

    tables = response.tables if response.status == LogsQueryStatus.SUCCESS else (response.partial_data or [])
    cols_out: list[dict[str, str]] = []
    raw_rows: list[dict[str, Any]] = []
    if tables:
        primary = tables[0]
        col_names: list[str] = []
        for col in primary.columns:
            if isinstance(col, str):
                col_names.append(col)
                cols_out.append({"name": col, "type": "string"})
            else:
                cname = getattr(col, "name", str(col))
                ctype = getattr(col, "type", "string") or "string"
                col_names.append(cname)
                cols_out.append({"name": cname, "type": str(ctype)})
        for r in primary.rows:
            raw_rows.append(dict(zip(col_names, r, strict=False)))

    stats = getattr(response, "statistics", None) or {}
    scanned_bytes = 0
    if isinstance(stats, dict):
        q_stats = stats.get("query") or {}
        ds_stats = stats.get("dataset") or {}
        scanned_bytes = int(
            q_stats.get("inputDatasetStatistics", {}).get("table", {}).get("bytesScanned")
            or ds_stats.get("bytesScanned")
            or 0
        )
        exec_time_s = q_stats.get("executionTime")
        if isinstance(exec_time_s, (int, float)) and exec_time_s > 0:
            elapsed_ms = max(1, int(exec_time_s * 1000))

    bounded_rows, trunc = _truncate_rows_and_cells(raw_rows, max_rows=max_rows)
    if response.status != LogsQueryStatus.SUCCESS:
        trunc = True

    return {
        "ok": True,
        "workspace_id": wid,
        "purpose": purpose,
        "executed_kql": plan.rewritten_kql,
        "effective_timespan": plan.effective_timespan,
        "clamped_timespan": plan.clamped_timespan,
        "auto_take_appended": plan.auto_take_appended,
        "row_count": len(bounded_rows),
        "truncated": trunc,
        "execution_ms": elapsed_ms,
        "scanned_bytes": scanned_bytes,
        "scanned_mb": round(scanned_bytes / (1024.0 * 1024.0), 4),
        "portal_deeplink": deeplink,
        "columns": cols_out,
        "rows": bounded_rows,
    }
