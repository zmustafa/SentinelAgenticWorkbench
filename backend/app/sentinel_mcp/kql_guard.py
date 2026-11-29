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
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
import difflib
import gzip
import json
import math
import re
import time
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
    r"(?:\bevaluate\s+(?:bag_unpack\s*\(\s*)?(http_request|http_request_post|sql_request|"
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
    start_dt: datetime | None = None
    end_dt: datetime | None = None
    start_iso: str = ""
    end_iso: str = ""
    surgical_window: bool = False
    estimated_scan_gb: float = 0.0
    estimated_cost_usd: float = 0.0
    auto_aligned_timespan: bool = False


MAX_SURGICAL_WINDOW_HOURS = 6
_KQL_AGO_RE = re.compile(
    r"\bago\s*\(\s*(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>d|day|days|h|hr|hrs|hour|hours|m|min|mins|minute|minutes|w|wk|wks|week|weeks)\s*\)",
    re.IGNORECASE,
)
_KQL_DATETIME_LITERAL_RE = re.compile(
    r"\bdatetime\s*\(\s*['\"]?(?P<dt>[0-9]{4}-[0-9]{2}-[0-9]{2}[^)'\"]*?)['\"]?\s*\)",
    re.IGNORECASE,
)
_DEFAULT_TIMESPAN_TOKENS = frozenset({"", "P1D", "PT24H", "1D", "24H"})


def _infer_kql_lookback_delta(
    no_comments_kql: str,
    *,
    now_utc: datetime | None = None,
) -> timedelta | None:
    """Infer required outer timespan when KQL explicitly specifies ``ago(...)`` or ``datetime(...)``.

    Prevents silent 24h clipping when callers omit ``timespan`` (or leave default ``P1D``)
    while writing ``| where TimeGenerated > ago(8d)`` or ``between (datetime(...) .. datetime(...))``.
    """
    best_td: timedelta | None = None
    skeleton = _strip_string_literals(no_comments_kql)

    for m in _KQL_AGO_RE.finditer(skeleton):
        try:
            val = float(m.group("num"))
        except ValueError:
            continue
        if val <= 0:
            continue
        unit = m.group("unit").lower()
        if unit.startswith("w"):
            td = timedelta(days=math.ceil(val * 7.0))
        elif unit.startswith("d"):
            td = timedelta(days=math.ceil(val))
        elif unit.startswith("h"):
            td = timedelta(hours=math.ceil(val))
        else:
            td = timedelta(minutes=math.ceil(val))
        if best_td is None or td > best_td:
            best_td = td

    ref_now = now_utc or datetime.now(timezone.utc)
    for m_dt in _KQL_DATETIME_LITERAL_RE.finditer(no_comments_kql):
        parsed_dt = parse_utc_iso(m_dt.group("dt").strip())
        if parsed_dt is None:
            continue
        age = ref_now - parsed_dt
        # Only widen for plausible historical lookbacks (>24h ago and <= 366d ago)
        if timedelta(hours=24) < age <= timedelta(days=366):
            needed_days = max(2, math.ceil(age.total_seconds() / 86400.0) + 1)
            td_dt = timedelta(days=needed_days)
            if best_td is None or td_dt > best_td:
                best_td = td_dt

    return best_td
_KQL_BETWEEN_DT_RE = re.compile(
    r"\b(?P<col>[A-Za-z_][A-Za-z0-9_]*)\s+between\s*\(\s*"
    r"datetime\(\s*['\"]?(?P<start>[^)'\"]+?)['\"]?\s*\)\s*\.\.\s*"
    r"datetime\(\s*['\"]?(?P<end>[^)'\"]+?)['\"]?\s*\)\s*\)",
    re.IGNORECASE,
)


def round_paid_scan_usd(raw_usd: float) -> float:
    """Round USD scan cost cleanly (half-up cents for >=0.5c; 4 decimals for sub-cent)."""
    if raw_usd <= 0:
        return 0.0
    if raw_usd >= 0.005:
        return float(Decimal(str(raw_usd)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
    return round(raw_usd, 4)


def parse_utc_iso(value: str | None) -> datetime | None:
    if not value or not str(value).strip():
        return None
    s = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _inject_surgical_between_filter(raw_kql: str, start_iso: str, end_iso: str) -> str:
    """Inject ``| where TimeGenerated between (datetime(<start>) .. datetime(<end>))`` on primary table."""
    no_comments = strip_kql_comments(raw_kql)
    if re.search(r"\bTimeGenerated\s+between\s*\(", no_comments, re.IGNORECASE):
        return raw_kql.rstrip().rstrip(";")

    statements = [s.strip() for s in split_top_level(raw_kql.rstrip().rstrip(";"), ";") if s.strip()]
    if not statements:
        return raw_kql

    final_stmt = statements[-1]
    stages = split_top_level(final_stmt, "|")
    if not stages:
        return raw_kql

    src_head = stages[0].strip()
    if re.match(r"^(print|range|datatable)\b", src_head, re.IGNORECASE):
        return raw_kql.rstrip().rstrip(";")
    if len(stages) > 1 and re.fullmatch(r"getschema", stages[1].strip(), re.IGNORECASE):
        return raw_kql.rstrip().rstrip(";")

    between_stage = f"where TimeGenerated between (datetime({start_iso}) .. datetime({end_iso}))"
    rebuilt_stages = [stages[0].rstrip(), between_stage, *[st.strip() for st in stages[1:] if st.strip()]]
    rebuilt_final = "\n| ".join(rebuilt_stages)
    if len(statements) == 1:
        return rebuilt_final
    return ";\n".join([*statements[:-1], rebuilt_final])


def _rewrite_between_for_demo_emulator(kql: str) -> str:
    """Translate ``col between (datetime(A) .. datetime(B))`` into ``>=`` / ``<=`` for Demo KQL."""
    return _KQL_BETWEEN_DT_RE.sub(
        lambda m: (
            f'({m.group("col")} >= datetime("{m.group("start").strip()}") '
            f'and {m.group("col")} <= datetime("{m.group("end").strip()}"))'
        ),
        kql,
    )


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


_KQL_NON_TABLE_IDENTIFIERS: frozenset[str] = frozenset(
    {
        "print",
        "range",
        "datatable",
        "externaldata",
        "search",
        "find",
        "toscalar",
        "materialize",
        "workspace",
        "cluster",
        "database",
        "app",
        "table",
        "view",
        "let",
    }
)


def _extract_balanced_parens(text: str) -> tuple[str, str] | None:
    """If ``text`` starts with ``(``, return ``(inner_content, remainder_after_close)``."""
    stripped = text.lstrip()
    if not stripped.startswith("("):
        return None
    depth = 0
    in_str: str | None = None
    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return stripped[1:i].strip(), stripped[i + 1 :].strip()
        i += 1
    return None


def extract_referenced_tables(kql: str, known_tables: set[str] | None = None) -> list[str]:
    """Extract candidate source table names referenced in ``kql``."""
    no_comments = strip_kql_comments(kql or "")
    statements = [s.strip() for s in split_top_level(no_comments, ";") if s.strip()]
    let_names: set[str] = set()
    found: list[str] = []

    def _add_table(tname: str) -> None:
        if not tname or tname in let_names:
            return
        low = tname.lower()
        if low in ("_getwatchlist", "_getwatchlistalias", "getwatchlist"):
            if "Watchlist" not in found:
                found.append("Watchlist")
            return
        if low in _KQL_NON_TABLE_IDENTIFIERS:
            return
        if tname not in found:
            found.append(tname)

    def _inspect_pipeline(pipe_str: str) -> None:
        expr = pipe_str.strip()
        if not expr:
            return

        # Unwrap scalar/tabular wrappers such as toscalar(SigninLogs | ...) or materialize(...)
        m_wrap = re.match(r"^(toscalar|materialize)\b\s*(.*)$", expr, re.IGNORECASE | re.DOTALL)
        if m_wrap:
            unwrapped = _extract_balanced_parens(m_wrap.group(2))
            if unwrapped:
                _inspect_pipeline(unwrapped[0])
                if unwrapped[1].startswith("|"):
                    _inspect_pipeline(unwrapped[1][1:].strip())
            return

        stages = split_top_level(expr, "|")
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
            m_search_in = re.match(
                r"^(?:search|find)\b.*?\bin\s*\(([^)]+)\)",
                src,
                re.IGNORECASE | re.DOTALL,
            )
            if m_search_in:
                for raw_tok in split_top_level(m_search_in.group(1), ","):
                    cand_tok = raw_tok.strip()
                    # Strip optional kind=... or wildcard suffixes e.g. Security*
                    cand_tok = re.sub(r"^[A-Za-z_]+\s*=\s*", "", cand_tok).strip()
                    m_ident = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)$", cand_tok)
                    if m_ident:
                        _add_table(m_ident.group(1))
            else:
                # Handle scope qualifiers like workspace("other").SigninLogs or table("SigninLogs")
                m_scope = re.match(r"^(workspace|app|database|cluster|table)\b\s*(.*)$", src, re.IGNORECASE | re.DOTALL)
                if m_scope:
                    fn_low = m_scope.group(1).lower()
                    unwrapped = _extract_balanced_parens(m_scope.group(2))
                    if unwrapped:
                        inner_arg, rem = unwrapped
                        if fn_low == "table":
                            m_lit = re.match(r"""^['"]([A-Za-z_][A-Za-z0-9_]*)['"]$""", inner_arg.strip())
                            if m_lit:
                                _add_table(m_lit.group(1))
                        elif rem.startswith("."):
                            _inspect_pipeline(rem[1:].strip())
                else:
                    m_tbl = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", src)
                    if m_tbl:
                        _add_table(m_tbl.group(1))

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
                    unwrapped_j = _extract_balanced_parens(j_target)
                    if unwrapped_j:
                        _inspect_pipeline(unwrapped_j[0])
                else:
                    _add_table(j_target)

    for stmt in statements:
        stmt_l = stmt.lstrip()
        handled_let = False
        if len(stmt_l) > 4 and stmt_l[:3].lower() == "let" and stmt_l[3].isspace() and "=" in stmt_l:
            lhs_raw, _, rhs_raw = stmt_l[4:].partition("=")
            lhs_ident = lhs_raw.strip()
            rhs = rhs_raw.strip()
            if lhs_ident and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lhs_ident) and rhs:
                handled_let = True
                let_names.add(lhs_ident)
                # Strip KQL view () { ... } tabular function declarations
                if rhs[:4].lower() == "view" and rhs.endswith("}"):
                    after_view = rhs[4:].lstrip()
                    if after_view.startswith("(") and ")" in after_view:
                        after_paren = after_view.split(")", 1)[1].lstrip()
                        if after_paren.startswith("{") and after_paren.endswith("}"):
                            rhs = after_paren[1:-1].strip()
                if rhs.startswith("(") and rhs.endswith(")"):
                    unwrapped_rhs = _extract_balanced_parens(rhs)
                    if unwrapped_rhs and not unwrapped_rhs[1]:
                        rhs = unwrapped_rhs[0]
                if (
                    "|" in rhs
                    or re.match(
                        r"^(?:union|toscalar|materialize|_getwatchlist|getwatchlist|workspace|table)\b",
                        rhs,
                        re.IGNORECASE,
                    )
                    or (known_tables and rhs.lower() in {t.lower() for t in known_tables})
                ):
                    _inspect_pipeline(rhs)
        if not handled_let:
            _inspect_pipeline(stmt)

    return found


def validate_and_rewrite_kql(
    kql: str,
    *,
    timespan: str | None = "P1D",
    max_rows: int = 200,
    allow_paid_scan: bool = False,
    table_schemas: dict[str, dict[str, Any]] | None = None,
    start_utc: str | None = None,
    end_utc: str | None = None,
) -> GuardedKqlPlan:
    """Validate KQL against security/cost guardrails and return the rewritten plan."""
    raw = (kql or "").strip()
    if not raw:
        raise KqlGuardError("KQL query must not be empty.", code="empty_query")

    no_comments = strip_kql_comments(raw).strip()
    if not no_comments:
        raise KqlGuardError("KQL query contains only comments.", code="empty_query")

    # Optional surgical sub-6h UTC window validation
    start_dt: datetime | None = None
    end_dt: datetime | None = None
    start_iso = ""
    end_iso = ""
    surgical_window = False
    if start_utc is not None or end_utc is not None:
        start_dt = parse_utc_iso(start_utc)
        end_dt = parse_utc_iso(end_utc)
        if start_dt is None or end_dt is None:
            raise KqlGuardError(
                "Both start_utc and end_utc must be valid ISO-8601 UTC timestamps when slicing a window.",
                code="invalid_time_window",
            )
        win_delta = end_dt - start_dt
        if win_delta <= timedelta(0) or win_delta > timedelta(hours=MAX_SURGICAL_WINDOW_HOURS):
            raise KqlGuardError(
                f"Surgical window (end_utc - start_utc) must be > 0 and <= {MAX_SURGICAL_WINDOW_HOURS} hours.",
                code="invalid_time_window",
            )
        surgical_window = True
        start_iso = format_utc_iso(start_dt)
        end_iso = format_utc_iso(end_dt)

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

    # 4. Determine aggregation vs raw & clamp timespan (or apply surgical window)
    statements = [s.strip() for s in split_top_level(no_comments, ";") if s.strip()]
    final_stmt = statements[-1]
    final_skeleton_stages = [st.strip() for st in split_top_level(_strip_string_literals(final_stmt), "|") if st.strip()]
    is_aggregation = any(
        re.match(r"^(summarize|make-series|count)\b", st, re.IGNORECASE)
        for st in final_skeleton_stages[1:]
    )

    clamped = False
    auto_aligned = False
    if surgical_window and start_dt is not None and end_dt is not None:
        parsed_ts = end_dt - start_dt
        effective_ts = f"{start_iso}/{end_iso}"
    else:
        raw_ts_str = str(timespan or "").strip()
        max_days = AGG_MAX_DAYS if is_aggregation else RAW_MAX_DAYS
        max_td = timedelta(days=max_days)
        iso_pair: tuple[datetime, datetime] | None = None
        if "/" in raw_ts_str:
            left_part, right_part = raw_ts_str.split("/", 1)
            l_dt = parse_utc_iso(left_part)
            r_dt = parse_utc_iso(right_part)
            if l_dt is not None and r_dt is not None and r_dt > l_dt:
                if (r_dt - l_dt) > max_td:
                    l_dt = r_dt - max_td
                    clamped = True
                iso_pair = (l_dt, r_dt)

        if iso_pair is not None:
            start_dt, end_dt = iso_pair
            start_iso = format_utc_iso(start_dt)
            end_iso = format_utc_iso(end_dt)
            parsed_ts = end_dt - start_dt
            effective_ts = f"{start_iso}/{end_iso}"
        else:
            raw_ts_token = raw_ts_str.upper()
            parsed_ts = parse_timespan(timespan or "P1D") or timedelta(days=1)
            if parsed_ts <= timedelta(0):
                parsed_ts = timedelta(days=1)
            if raw_ts_token in _DEFAULT_TIMESPAN_TOKENS:
                inferred_td = _infer_kql_lookback_delta(no_comments)
                if inferred_td is not None and inferred_td > parsed_ts:
                    parsed_ts = inferred_td
                    auto_aligned = True
            if parsed_ts > max_td:
                parsed_ts = max_td
                clamped = True
            effective_ts = _format_iso_timespan(parsed_ts)

    # 5. Paid-scan gate & fractional-day scan cost estimate for Basic / Auxiliary tables
    schema_lookup: dict[str, dict[str, Any]] = {}
    if table_schemas:
        for k, v in table_schemas.items():
            daily_est = v.get("daily_gb_estimate")
            if daily_est is None and v.get("total_gb_14d") is not None:
                daily_est = round(float(v["total_gb_14d"]) / 14.0, 4)
            schema_lookup[k.lower()] = {**v, "daily_gb_estimate": float(daily_est or 0.0)}
    else:
        for k, meta in DEMO_TABLE_METADATA.items():
            schema_lookup[k.lower()] = {
                "table_name": k,
                "plan": meta["plan"],
                "daily_gb_estimate": float(meta["daily_gb"]),
                "total_gb_14d": round(float(meta["daily_gb"]) * 14.0, 3),
            }

    ref_tables = extract_referenced_tables(no_comments, set(schema_lookup.keys()))
    plan_est_gb = 0.0
    plan_est_usd = 0.0

    for tbl_name in ref_tables:
        meta_entry = schema_lookup.get(tbl_name.lower())
        if not meta_entry:
            continue
        plan_tier = str(meta_entry.get("plan") or "Analytics")
        daily_gb = float(meta_entry.get("daily_gb_estimate") or 0.0)
        if surgical_window:
            span_days = parsed_ts.total_seconds() / 86400.0
        else:
            span_days = max(1.0, parsed_ts.total_seconds() / 86400.0)
        est_scan_gb = round(daily_gb * span_days, 2)
        est_usd = round_paid_scan_usd(daily_gb * span_days * PAID_SCAN_USD_PER_GB)
        s30_gb = round(daily_gb * (1800.0 / 86400.0), 2)
        s30_usd = round_paid_scan_usd(daily_gb * (1800.0 / 86400.0) * PAID_SCAN_USD_PER_GB)

        if plan_tier in ("Basic", "Auxiliary"):
            plan_est_gb = round(plan_est_gb + est_scan_gb, 2)
            plan_est_usd = round_paid_scan_usd(plan_est_usd + (daily_gb * span_days * PAID_SCAN_USD_PER_GB))
            if not allow_paid_scan:
                raise KqlGuardError(
                    f"Table '{meta_entry.get('table_name') or tbl_name}' uses the '{plan_tier}' log plan "
                    f"(~{daily_gb:.1f} GB/day; ~{est_scan_gb:.2f} GB / ~${est_usd:.2f} estimated scan for {effective_ts}; "
                    f"surgical 30m slice ~{s30_gb:.2f} GB / ~${s30_usd:.2f}) "
                    "and incurs per-GB interactive query charges. Re-run with allow_paid_scan=True "
                    "(requires 'kql.paid_scan' permission) or slice a 30m surgical window.",
                    code="paid_scan_blocked",
                    metadata={
                        "table_name": meta_entry.get("table_name") or tbl_name,
                        "plan": plan_tier,
                        "daily_gb_estimate": daily_gb,
                        "estimated_scan_gb": est_scan_gb,
                        "estimated_cost_usd": est_usd,
                        "surgical_30m_est_gb": s30_gb,
                        "surgical_30m_est_usd": s30_usd,
                    },
                )

    # Inject surgical between filter when start_utc/end_utc provided
    rewritten_base = (
        _inject_surgical_between_filter(raw, start_iso, end_iso)
        if surgical_window
        else raw.rstrip().rstrip(";")
    )

    # 6. Auto-append | take {min(max_rows, 500)} if final pipe stage is unbounded
    row_cap = max(1, min(int(max_rows or 200), MAX_ROW_CEILING))
    rebuilt_stmts = [s.strip() for s in split_top_level(strip_kql_comments(rewritten_base), ";") if s.strip()]
    rebuilt_stages = [
        st.strip()
        for st in split_top_level(_strip_string_literals(rebuilt_stmts[-1]), "|")
        if st.strip()
    ]
    last_stage = rebuilt_stages[-1] if len(rebuilt_stages) > 1 else ""
    auto_take = False
    rewritten = rewritten_base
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
        start_dt=start_dt,
        end_dt=end_dt,
        start_iso=start_iso,
        end_iso=end_iso,
        surgical_window=surgical_window,
        estimated_scan_gb=plan_est_gb,
        estimated_cost_usd=plan_est_usd,
        auto_aligned_timespan=auto_aligned,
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


_KQL_COMMON_KEYWORDS: frozenset[str] = frozenset(
    {
        "and",
        "as",
        "asc",
        "between",
        "bin",
        "by",
        "case",
        "coalesce",
        "column_ifexists",
        "contains",
        "contains_cs",
        "count",
        "countif",
        "datatable",
        "datetime",
        "dcount",
        "dcountif",
        "desc",
        "distinct",
        "dynamic",
        "endswith",
        "evaluate",
        "extend",
        "false",
        "filter",
        "find",
        "format_datetime",
        "from",
        "getschema",
        "has",
        "has_all",
        "has_any",
        "has_cs",
        "iff",
        "iif",
        "in",
        "inner",
        "innerunique",
        "isempty",
        "isfuzzy",
        "isnotempty",
        "isnotnull",
        "isnull",
        "join",
        "kind",
        "leftanti",
        "leftouter",
        "leftsemi",
        "let",
        "limit",
        "lookup",
        "make_list",
        "make_series",
        "make-series",
        "make_set",
        "make_set_if",
        "materialize",
        "max",
        "min",
        "mv_apply",
        "mv-apply",
        "mv_expand",
        "mv-expand",
        "not",
        "notcontains",
        "nothas",
        "notin",
        "now",
        "null",
        "on",
        "or",
        "order",
        "pack",
        "pack_all",
        "parse",
        "parse-where",
        "parse_json",
        "print",
        "project",
        "project_away",
        "project-away",
        "project_keep",
        "project-keep",
        "project_rename",
        "project-rename",
        "project_reorder",
        "project-reorder",
        "range",
        "regex",
        "render",
        "replace_string",
        "rightanti",
        "rightouter",
        "rightsemi",
        "round",
        "sample",
        "search",
        "serialize",
        "sort",
        "split",
        "startswith",
        "strcat",
        "strlen",
        "substring",
        "sum",
        "sumif",
        "summarize",
        "table",
        "take",
        "top-nested",
        "trim_end",
        "trim_start",
        "tobool",
        "todatetime",
        "todynamic",
        "toint",
        "tolong",
        "tolower",
        "top",
        "toreal",
        "toscalar",
        "tostring",
        "totimespan",
        "toupper",
        "trim",
        "true",
        "type",
        "union",
        "where",
        "withsource",
    }
)


def _detect_union_type_conflict_hints(
    skeleton_kql: str,
    referenced_tables: list[str],
    schema_by_low: dict[str, dict[str, Any]],
) -> list[str]:
    """Detect KQL ``union`` column-type splits (e.g. ``DeviceDetail`` dynamic vs string) across tables."""
    if len(referenced_tables) < 2 or not re.search(r"\bunion\b", skeleton_kql, re.IGNORECASE):
        return []

    col_types_by_name: dict[str, list[tuple[str, str]]] = {}
    canonical_col_name: dict[str, str] = {}
    for tbl in referenced_tables:
        sch = schema_by_low.get(tbl.lower())
        if not sch:
            continue
        ctbl = str(sch.get("table_name") or tbl)
        for c in sch.get("columns") or []:
            cname = str(c.get("name") or "").strip()
            ctype = str(c.get("type") or "").strip().lower()
            if not cname or not ctype:
                continue
            low = cname.lower()
            canonical_col_name.setdefault(low, cname)
            col_types_by_name.setdefault(low, []).append((ctbl, ctype))

    conflict_hints: list[str] = []
    for low_col, pairs in col_types_by_name.items():
        distinct_types = sorted({t for _, t in pairs})
        if len(distinct_types) < 2:
            continue
        cname = canonical_col_name[low_col]
        if not re.search(rf"(?<![A-Za-z0-9_.]){re.escape(cname)}(?![A-Za-z0-9_])", skeleton_kql, re.IGNORECASE):
            continue
        # Ignore if query only references the already-suffixed Col_type names or assigns Col = ... inside each leg
        breakdown = ", ".join(f"{tbl}: {tp}" for tbl, tp in pairs[:4])
        suffixed = [f"{cname}_{tp}" for tp in distinct_types]
        coalesce_args = ", ".join(
            f"tostring({cname}_{tp})" if tp == "dynamic" else f"{cname}_{tp}"
            for tp in distinct_types
        )
        conflict_hints.append(
            f"Hint: KQL union column-type conflict on '{cname}' ({breakdown}) — "
            f"Kusto renames mismatched union columns to {', '.join(suffixed)}. "
            f"Either cast inside each union leg before union (| extend {cname} = tostring({cname})) "
            f"or reference coalesce({coalesce_args})."
        )
    return conflict_hints


def _infer_unresolved_column_from_kql(
    skeleton_kql: str,
    referenced_tables: list[str],
    schema_by_low: dict[str, dict[str, Any]],
) -> str:
    """When ARM /api/query masks SEM0100 behind generic 'SyntaxError', infer an unknown column token from schema."""
    if not referenced_tables:
        return ""
    valid_cols_low: set[str] = set()
    have_all_schemas = True
    for tbl in referenced_tables:
        sch = schema_by_low.get(tbl.lower())
        if not sch or not sch.get("columns"):
            have_all_schemas = False
            continue
        valid_cols_low.add(tbl.lower())
        for c in sch.get("columns") or []:
            cname = str(c.get("name") or "").strip()
            ctype = str(c.get("type") or "").strip().lower()
            if cname:
                valid_cols_low.add(cname.lower())
                if ctype:
                    valid_cols_low.add(f"{cname}_{ctype}".lower())
    if not have_all_schemas or not valid_cols_low:
        return ""

    # Collect aliases defined inside the query (Alias = ..., let Alias = ..., withsource = Alias)
    alias_low: set[str] = set()
    for m_alias in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=(?![=~])", skeleton_kql):
        alias_low.add(m_alias.group(1).lower())
    for m_let in re.finditer(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\b", skeleton_kql, re.IGNORECASE):
        alias_low.add(m_let.group(1).lower())

    # Scan pipe stages after the initial source stage for bare column-like identifiers
    stages = split_top_level(skeleton_kql, "|")
    scan_text = " | ".join(stages[1:]) if len(stages) > 1 else skeleton_kql
    for m_tok in re.finditer(
        r"(?<![A-Za-z0-9_.$-])([A-Za-z_][A-Za-z0-9_-]*)(?![A-Za-z0-9_-]|\s*\()",
        scan_text,
    ):
        tok = m_tok.group(1)
        low = tok.lower()
        if low in _KQL_COMMON_KEYWORDS or low in _KQL_NON_TABLE_IDENTIFIERS:
            continue
        if low in valid_cols_low or low in alias_low:
            continue
        # Ignore timespan/numeric literals like 7d, 24h, v1
        if re.fullmatch(r"\d+[A-Za-z]+", tok) or len(tok) <= 2:
            continue
        return tok
    return ""


def build_sem0100_repair_hint(
    error_text: str,
    referenced_tables: list[str],
    table_schemas: dict[str, dict[str, Any]],
    *,
    executed_kql: str = "",
) -> str:
    """Generate a deterministic column fuzzy-match, union-conflict, and semantic-role self-repair hint."""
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
    skeleton_kql = _strip_string_literals(strip_kql_comments(executed_kql)) if executed_kql else ""
    is_generic_syntax_or_sem = any(
        k in (error_text or "").lower()
        for k in ("sem0100", "syntaxerror", "syntax error", "badargumenterror", "failed to resolve")
    )

    if skeleton_kql and is_generic_syntax_or_sem:
        hints.extend(_detect_union_type_conflict_hints(skeleton_kql, referenced_tables, schema_by_low))
        # Detect mv-expand directly on a JSON-serialized `string` column (e.g. SigninLogs.AuthenticationDetails)
        for m_exp in re.finditer(
            r"\bmv-expand\b(?:\s+kind\s*=\s*[A-Za-z]+)?\s+(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?([A-Za-z_][A-Za-z0-9_]*)(?!\s*\()",
            skeleton_kql,
            re.IGNORECASE,
        ):
            exp_col = m_exp.group(1)
            for tbl in referenced_tables:
                sch = schema_by_low.get(tbl.lower()) or {}
                col_entry = next(
                    (c for c in (sch.get("columns") or []) if str(c.get("name") or "").lower() == exp_col.lower()),
                    None,
                )
                if col_entry and str(col_entry.get("type") or "").lower() == "string":
                    exact_c = col_entry["name"]
                    hints.append(
                        f"Hint: Column '{exact_c}' on '{sch.get('table_name') or tbl}' has Kusto type 'string' "
                        f"(JSON-serialized string, not dynamic). Wrap it with parse_json({exact_c}) before mv-expand "
                        f"(e.g. `| mv-expand Step = parse_json({exact_c})`)."
                    )
                    break

    m = _SEM0100_COL_RE.search(error_text or "")
    bad_col = (m.group("col1") or m.group("col2") or "") if m else ""
    if not bad_col and skeleton_kql and is_generic_syntax_or_sem and not hints:
        bad_col = _infer_unresolved_column_from_kql(skeleton_kql, referenced_tables, schema_by_low)

    if not bad_col:
        return "\n".join(hints)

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
    *,
    max_serialized_bytes: int = MAX_SERIALIZED_BYTES,
    max_cell_chars: int = MAX_CELL_CHARS,
) -> tuple[list[dict[str, Any]], bool]:
    cap = max(1, min(int(max_rows or 200), MAX_ROW_CEILING))
    byte_cap = max(MAX_SERIALIZED_BYTES, int(max_serialized_bytes or MAX_SERIALIZED_BYTES))
    cell_cap = max(256, int(max_cell_chars or MAX_CELL_CHARS))
    truncated = len(rows) > cap
    sliced = rows[:cap]
    out_rows: list[dict[str, Any]] = []
    running_bytes = 0

    for row in sliced:
        clean_row: dict[str, Any] = {}
        for k, v in row.items():
            if isinstance(v, datetime):
                v = v.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            elif isinstance(v, str) and len(v) > cell_cap:
                v = v[:cell_cap] + "…[truncated]"
                truncated = True
            elif isinstance(v, (dict, list)):
                dumped = json.dumps(v, ensure_ascii=False, default=str)
                if len(dumped) > cell_cap:
                    v = dumped[:cell_cap] + "…[truncated]"
                    truncated = True
            clean_row[k] = v
        encoded = json.dumps(clean_row, ensure_ascii=False, default=str).encode("utf-8")
        if out_rows and (running_bytes + len(encoded)) > byte_cap:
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
    start_utc: str | None = None,
    end_utc: str | None = None,
    max_serialized_bytes: int = MAX_SERIALIZED_BYTES,
    max_cell_chars: int = MAX_CELL_CHARS,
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
            start_utc=start_utc,
            end_utc=end_utc,
        )
    except KqlGuardError as gerr:
        return _error_kql_response(wid, gerr.code, str(gerr), extra=gerr.metadata)

    deeplink = build_kql_portal_deeplink(ws, plan.rewritten_kql)
    surgical_meta: dict[str, Any] = {}
    if plan.auto_aligned_timespan:
        surgical_meta["auto_aligned_timespan"] = True
    if plan.surgical_window:
        surgical_meta.update({
            "surgical_window": True,
            "start_utc": plan.start_iso,
            "end_utc": plan.end_iso,
            "estimated_scan_gb": plan.estimated_scan_gb,
            "estimated_cost_usd": plan.estimated_cost_usd,
        })

    # --- Demo Workspace Execution ---
    if ws.get("is_demo") or ws.get("auth_mode") == "demo" or wid == DEMO_WORKSPACE_ID:
        try:
            demo_base = (
                _inject_surgical_between_filter(plan.rewritten_kql, plan.start_iso, plan.end_iso)
                if (plan.start_dt is not None and plan.end_dt is not None and not plan.surgical_window)
                else plan.rewritten_kql
            )
            demo_kql = _rewrite_between_for_demo_emulator(demo_base)
            demo_res = execute_demo_kql(
                demo_kql,
                timespan=None if (plan.start_dt is not None and plan.end_dt is not None) else plan.effective_timespan,
            )
        except KqlSemanticError as sem_err:
            err_msg = str(sem_err)
            hint = build_sem0100_repair_hint(
                err_msg, plan.referenced_tables, schema_map, executed_kql=plan.rewritten_kql
            )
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
            hint = build_sem0100_repair_hint(
                err_msg, plan.referenced_tables, schema_map, executed_kql=plan.rewritten_kql
            )
            full_err = f"{err_msg}\n{hint}" if hint else err_msg
            return _error_kql_response(
                wid,
                "query_error",
                full_err,
                hint=hint,
                executed_kql=plan.rewritten_kql,
            )

        bounded_rows, trunc = _truncate_rows_and_cells(
            demo_res["rows"],
            max_rows=max_rows,
            max_serialized_bytes=max_serialized_bytes,
            max_cell_chars=max_cell_chars,
        )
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
            **surgical_meta,
        }

    # --- Live Log Analytics Execution (ARM Proxy for ARM Bearer Tokens, or LogsQueryClient) ---
    from app.workspaces.credentials import execute_arm_workspace_kql, uses_arm_kql_proxy

    if uses_arm_kql_proxy(ws):
        arm_timespan = (
            f"{plan.start_iso}/{plan.end_iso}" if plan.surgical_window else plan.effective_timespan
        )
        schema_by_low_exec = {k.lower(): v for k, v in schema_map.items()}
        has_basic_table = any(
            str((schema_by_low_exec.get(rt.lower()) or {}).get("plan") or "Analytics") in ("Basic", "Auxiliary")
            for rt in plan.referenced_tables
        )
        arm_res = await execute_arm_workspace_kql(
            ws,
            plan.rewritten_kql,
            timespan=arm_timespan,
            timeout_s=60.0,
            use_search_api=has_basic_table,
        )
        if not arm_res.get("ok"):
            err_text = str(arm_res.get("error") or "ARM Log Analytics query failed.")
            is_timeout = any(
                k in err_text.lower()
                for k in ("timed out", "timeout", "readtimeout", "gateway timeout", "504")
            )
            hint = build_sem0100_repair_hint(
                err_text, plan.referenced_tables, schema_map, executed_kql=plan.rewritten_kql
            )
            if is_timeout and not hint:
                hint = (
                    "Hint: Query timed out after 60s. Narrow TimeGenerated (e.g. ago(24h) or ago(3d)), "
                    "place the TimeGenerated filter immediately after the table name, and filter specific "
                    "indexed columns (e.g. SrcIpAddr == '...' or DestinationIP == '...') instead of "
                    "pack_all() or multi-table search."
                )
            full_err = f"{err_text}\n{hint}" if hint else err_text
            err_code = (
                "query_timeout"
                if is_timeout
                else ("SEM0100" if ("SEM0100" in err_text or hint) else "query_error")
            )
            return _error_kql_response(
                wid,
                err_code,
                full_err,
                hint=hint,
                executed_kql=plan.rewritten_kql,
            )
        bounded_rows, trunc = _truncate_rows_and_cells(
            arm_res["rows"],
            max_rows=max_rows,
            max_serialized_bytes=max_serialized_bytes,
            max_cell_chars=max_cell_chars,
        )
        scanned_b = int(arm_res.get("scanned_bytes") or 0)
        scanned_r = int(arm_res.get("scanned_rows") or 0)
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
            "scanned_rows": scanned_r,
            "scanned_mb": round(scanned_b / (1024.0 * 1024.0), 4),
            "portal_deeplink": deeplink,
            "columns": arm_res.get("columns") or [],
            "rows": bounded_rows,
            **surgical_meta,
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

    sdk_timespan: timedelta | tuple[datetime, datetime] = (
        (plan.start_dt, plan.end_dt)
        if (plan.start_dt is not None and plan.end_dt is not None)
        else plan.timespan_delta
    )

    started = time.perf_counter()
    try:
        client = LogsQueryClient(cred, transport=build_azure_async_transport())
        try:
            response = await client.query_workspace(
                workspace_id=customer_id,
                query=plan.rewritten_kql,
                timespan=sdk_timespan,
                include_statistics=True,
                server_timeout=60,
            )
        finally:
            await client.close()
    except Exception as exc:  # noqa: BLE001
        err_text = str(exc)
        hint = build_sem0100_repair_hint(
            err_text, plan.referenced_tables, schema_map, executed_kql=plan.rewritten_kql
        )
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
        hint = build_sem0100_repair_hint(
            err_text, plan.referenced_tables, schema_map, executed_kql=plan.rewritten_kql
        )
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

    bounded_rows, trunc = _truncate_rows_and_cells(
        raw_rows,
        max_rows=max_rows,
        max_serialized_bytes=max_serialized_bytes,
        max_cell_chars=max_cell_chars,
    )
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
        **surgical_meta,
    }
