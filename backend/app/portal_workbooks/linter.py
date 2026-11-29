"""Notebook/1.0 compiler, ARM template builder, and Deterministic Workbook Filter Linter.

Implements ``lint_notebook`` inspecting ``Notebook/1.0`` ``serializedData`` items:
  1. ``undefined_parameter``: KQL references ``{Foo}`` (or ``{Foo:label}`` / ``{Foo:value}``)
     where ``Foo`` is not defined in any ``type == 9`` parameter item.
  2. ``unused_filter_parameter``: A non-time filter parameter (e.g. ``HostFilter``,
     ``AccountFilter``, ``IpFilter``) is defined in workbook header dropdowns, **but** a
     KQL panel forgets to filter on it. When ``auto_fix=True``, injects an optional-all-safe
     filter clause (e.g. ``| where "*" in ({HostFilter}) or DeviceName has_any ({HostFilter})``)
     using the panel table's actual host/user/IP column.
  3. ``missing_time_binding``: Query item (``type == 3``) lacks
     ``timeContextFromParameter: "TimeRange"`` when ``TimeRange`` parameter exists
     (auto-fixed when ``auto_fix=True``).
"""
from __future__ import annotations

import copy
import json
import re
import uuid
from typing import Any

from app.demo_catalog import DEMO_TABLE_METADATA
from app.sentinel_mcp.demo_kql_emulator import split_top_level, strip_kql_comments
from app.sentinel_mcp.kql_guard import extract_referenced_tables
from app.sentinel_mcp.schema_index import classify_column_role, role_columns_map

_PARAM_TOKEN_RE = re.compile(r"\{(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?::[A-Za-z0-9_.-]+)?\}")

_POST_RAW_STAGE_RE = re.compile(
    r"^(summarize|make-series|project|project-away|distinct|count|order|sort|top|take|limit)\b",
    re.IGNORECASE,
)

_VIZ_MAP: dict[str, str] = {
    "table": "table",
    "grid": "table",
    "timechart": "timechart",
    "linechart": "linechart",
    "barchart": "barchart",
    "piechart": "piechart",
    "stat": "tiles",
    "tiles": "tiles",
    "singlevalue": "stat",
}

_FALLBACK_TABLE_ROLES: dict[str, dict[str, list[str]]] = {
    "syslog": {
        "host_columns": ["Computer"],
        "user_columns": [],
        "ip_columns": ["HostIP"],
    },
    "securityevent": {
        "host_columns": ["Computer"],
        "user_columns": ["Account", "TargetUserName"],
        "ip_columns": ["IpAddress"],
    },
    "devicelogonevents": {
        "host_columns": ["DeviceName"],
        "user_columns": ["AccountUpn", "AccountName"],
        "ip_columns": ["RemoteIP"],
    },
    "azfwnetworkrule": {
        "host_columns": [],
        "user_columns": [],
        "ip_columns": ["SourceIp", "DestinationIp"],
    },
    "awswaf": {
        "host_columns": [],
        "user_columns": [],
        "ip_columns": ["ClientIp"],
    },
}


def _default_schema_lookup(schemas: list[dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    by_low: dict[str, dict[str, Any]] = {}
    for tname, meta in DEMO_TABLE_METADATA.items():
        cols = [
            {"name": cn, "type": ct, "role": classify_column_role(cn, ct)}
            for cn, ct in meta["columns"]
        ]
        by_low[tname.lower()] = {
            "table_name": tname,
            "columns": cols,
            **role_columns_map(cols),
        }
    for k_low, roles in _FALLBACK_TABLE_ROLES.items():
        by_low.setdefault(
            k_low,
            {
                "table_name": k_low,
                "columns": [],
                **roles,
            },
        )
    for sch in schemas or []:
        tname = str(sch.get("table_name") or "").strip()
        if tname:
            by_low[tname.lower()] = sch
    return by_low


def standard_sentinel_parameters(
    *,
    hosts: list[str] | None = None,
    accounts: list[str] | None = None,
    ips: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Build standard Azure Portal Sentinel Workbook header parameters (`TimeRange`, `HostFilter`, `AccountFilter`, `IpFilter`)."""
    host_opts = ["*", *(hosts or [])]
    acct_opts = ["*", *(accounts or [])]
    ip_opts = ["*", *(ips or [])]
    return [
        {
            "id": "param-timerange",
            "version": "KqlParameterItem/1.0",
            "name": "TimeRange",
            "label": "Time Range",
            "type": 4,
            "isRequired": True,
            "value": {"durationMs": 86400000},
            "typeSettings": {
                "selectableValues": [
                    {"durationMs": 3600000},
                    {"durationMs": 14400000},
                    {"durationMs": 43200000},
                    {"durationMs": 86400000},
                    {"durationMs": 604800000},
                    {"durationMs": 1209600000},
                ],
                "allowCustom": True,
            },
        },
        {
            "id": "param-hostfilter",
            "version": "KqlParameterItem/1.0",
            "name": "HostFilter",
            "label": "Host Filter",
            "type": 2,
            "isRequired": False,
            "multiSelect": True,
            "quote": '"',
            "delimiter": ", ",
            "jsonData": json.dumps(list(dict.fromkeys(host_opts))),
            "allowed_values": list(dict.fromkeys(host_opts)),
            "value": ["*"],
        },
        {
            "id": "param-accountfilter",
            "version": "KqlParameterItem/1.0",
            "name": "AccountFilter",
            "label": "Account Filter",
            "type": 2,
            "isRequired": False,
            "multiSelect": True,
            "quote": '"',
            "delimiter": ", ",
            "jsonData": json.dumps(list(dict.fromkeys(acct_opts))),
            "allowed_values": list(dict.fromkeys(acct_opts)),
            "value": ["*"],
        },
        {
            "id": "param-ipfilter",
            "version": "KqlParameterItem/1.0",
            "name": "IpFilter",
            "label": "IP Filter",
            "type": 2,
            "isRequired": False,
            "multiSelect": True,
            "quote": '"',
            "delimiter": ", ",
            "jsonData": json.dumps(list(dict.fromkeys(ip_opts))),
            "allowed_values": list(dict.fromkeys(ip_opts)),
            "value": ["*"],
        },
    ]


def _normalize_parameter_item(raw: dict[str, Any], idx: int) -> dict[str, Any]:
    if "version" in raw and raw.get("version") == "KqlParameterItem/1.0":
        return copy.deepcopy(raw)
    name = str(raw.get("name") or f"Param{idx + 1}").strip()
    raw_type = raw.get("type")
    if raw_type == 4 or str(raw_type or "").lower() in ("time", "timerange") or name.lower() == "timerange":
        return {
            "id": str(raw.get("id") or f"param-{name.lower()}"),
            "version": "KqlParameterItem/1.0",
            "name": name,
            "label": str(raw.get("label") or name),
            "type": 4,
            "isRequired": True,
            "value": raw.get("value") or {"durationMs": 86400000},
        }
    opts = list(raw.get("allowed_values") or raw.get("options") or raw.get("values") or ["*"])
    if "*" not in opts:
        opts = ["*", *opts]
    default_val = raw.get("value") if raw.get("value") is not None else ["*"]
    if isinstance(default_val, str):
        default_val = [default_val]
    return {
        "id": str(raw.get("id") or f"param-{name.lower()}"),
        "version": "KqlParameterItem/1.0",
        "name": name,
        "label": str(raw.get("label") or name),
        "type": int(raw_type) if isinstance(raw_type, int) else 2,
        "isRequired": bool(raw.get("isRequired", False)),
        "multiSelect": bool(raw.get("multiSelect", True)),
        "quote": str(raw.get("quote") or '"'),
        "delimiter": str(raw.get("delimiter") or ", "),
        "jsonData": raw.get("jsonData") or json.dumps(opts),
        "allowed_values": opts,
        "value": default_val,
    }


def compile_notebook(
    *,
    title: str,
    description: str = "",
    parameters: list[dict[str, Any]] | None = None,
    panels: list[dict[str, Any]] | None = None,
    workspace_arm_id: str = "",
) -> dict[str, Any]:
    """Compile header markdown, parameter bar (type 9), and KQL query panels (type 3) into ``Notebook/1.0`` JSON."""
    param_defs = (
        [_normalize_parameter_item(p, idx) for idx, p in enumerate(parameters)]
        if parameters is not None
        else standard_sentinel_parameters()
    )
    has_timerange = any(str(p.get("name") or "") == "TimeRange" for p in param_defs)

    md_header = f"## {title}\n{description}".strip()
    items: list[dict[str, Any]] = [
        {
            "type": 1,
            "content": {"json": md_header},
            "name": "header-markdown",
        },
    ]
    if param_defs:
        items.append(
            {
                "type": 9,
                "content": {
                    "version": "KqlParameterItem/1.0",
                    "parameters": param_defs,
                    "style": "pills",
                    "queryType": 0,
                    "resourceType": "microsoft.operationalinsights/workspaces",
                },
                "name": "workbook-parameters",
            }
        )

    for idx, panel in enumerate(panels or []):
        p_title = str(panel.get("title") or f"Panel {idx + 1}")
        p_kql = str(panel.get("kql_query") or panel.get("query") or "")
        raw_viz = str(panel.get("visualization") or "table").lower()
        viz = _VIZ_MAP.get(raw_viz, raw_viz or "table")
        size = int(panel.get("size") if panel.get("size") is not None else 0)

        content: dict[str, Any] = {
            "version": "KqlItem/1.0",
            "query": p_kql,
            "size": size,
            "title": p_title,
            "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces",
            "visualization": viz,
        }
        if workspace_arm_id:
            content["crossComponentResources"] = [workspace_arm_id]
        if "timeContextFromParameter" in panel:
            if panel["timeContextFromParameter"]:
                content["timeContextFromParameter"] = str(panel["timeContextFromParameter"])
        elif has_timerange:
            content["timeContextFromParameter"] = "TimeRange"

        items.append(
            {
                "type": 3,
                "content": content,
                "name": f"query-panel-{idx + 1}",
            }
        )

    return {
        "version": "Notebook/1.0",
        "items": items,
        "isLocked": False,
        "fallbackResourceIds": [workspace_arm_id] if workspace_arm_id else [],
    }


def build_arm_template(
    *,
    title: str,
    notebook_json: dict[str, Any],
    workspace_arm_id: str = "",
    workbook_id_guid: str | None = None,
) -> dict[str, Any]:
    """Build a deployable ``Microsoft.Insights/workbooks@2023-06-01`` ARM template."""
    wb_guid = (workbook_id_guid or str(uuid.uuid4())).strip()
    source_id = workspace_arm_id or "[resourceGroup().id]"
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {
            "workbookDisplayName": {
                "type": "string",
                "defaultValue": title,
            },
            "workbookType": {
                "type": "string",
                "defaultValue": "sentinel",
            },
            "workbookSourceId": {
                "type": "string",
                "defaultValue": source_id,
            },
            "workbookId": {
                "type": "string",
                "defaultValue": wb_guid,
            },
        },
        "resources": [
            {
                "type": "Microsoft.Insights/workbooks",
                "apiVersion": "2023-06-01",
                "name": "[parameters('workbookId')]",
                "location": "[resourceGroup().location]",
                "kind": "shared",
                "properties": {
                    "displayName": "[parameters('workbookDisplayName')]",
                    "serializedData": json.dumps(notebook_json, ensure_ascii=False),
                    "version": "Notebook/1.0",
                    "sourceId": "[parameters('workbookSourceId')]",
                    "category": "sentinel",
                },
            }
        ],
    }


def _iter_notebook_items(items: list[Any]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        flat.append(it)
        content = it.get("content")
        if isinstance(content, dict) and isinstance(content.get("items"), list):
            flat.extend(_iter_notebook_items(content["items"]))
    return flat


def _is_time_parameter(param: dict[str, Any]) -> bool:
    pname = str(param.get("name") or "").strip().lower()
    ptype = param.get("type")
    if ptype == 4 or str(ptype or "").lower() in ("time", "timerange"):
        return True
    return pname in ("timerange", "time_range", "timespan")


def _extract_referenced_params(kql: str) -> list[str]:
    found: list[str] = []
    for m in _PARAM_TOKEN_RE.finditer(kql or ""):
        base = m.group("name")
        if base not in found:
            found.append(base)
    return found


def _infer_param_role(param_name: str) -> str:
    low = param_name.lower()
    if any(k in low for k in ("host", "computer", "device", "machine", "vm", "server", "node")):
        return "host"
    if any(k in low for k in ("account", "user", "upn", "principal", "caller", "actor", "identity")):
        return "user"
    if any(k in low for k in ("ip", "addr", "src", "dst", "network", "client")):
        return "ip"
    return "generic"


def _resolve_filter_column_for_panel(
    param_name: str,
    query: str,
    schema_by_low: dict[str, dict[str, Any]],
) -> str | None:
    """Resolve the exact column in ``query``'s source table(s) for ``param_name``."""
    role = _infer_param_role(param_name)
    # Strip {Param} tokens temporarily so KQL table extractor can parse cleanly
    sanitized_q = _PARAM_TOKEN_RE.sub('"*"', query or "")
    ref_tables = extract_referenced_tables(sanitized_q, set(schema_by_low.keys()))

    if not ref_tables:
        defaults = {"host": "Computer", "user": "UserPrincipalName", "ip": "IPAddress"}
        return defaults.get(role)

    # Check if query is a multi-table union projecting unified alias columns
    cleaned = strip_kql_comments(sanitized_q).strip()
    stmts = [s.strip() for s in split_top_level(cleaned, ";") if s.strip()]
    final_stmt = stmts[-1] if stmts else ""
    stages = [st.strip() for st in split_top_level(final_stmt, "|") if st.strip()]
    is_union = bool(stages and stages[0].lower().startswith("union"))

    if is_union and len(ref_tables) > 1:
        # Look for common projected column aliases in union legs before summarize
        pre_agg_text = final_stmt
        for idx_s, st in enumerate(stages[1:], start=1):
            if _POST_RAW_STAGE_RE.match(st):
                pre_agg_text = " | ".join(stages[:idx_s])
                break
        alias_candidates = {
            "host": ("HostOrResource", "Host", "DeviceName", "Computer", "Asset"),
            "user": ("Actor", "UserPrincipalName", "AccountUpn", "Caller"),
            "ip": ("SourceIP", "SourceEntity", "IPAddress", "SourceIpAddress"),
        }
        for cand in alias_candidates.get(role, ()):
            if re.search(rf"\b{re.escape(cand)}\s*=", pre_agg_text) or cand in pre_agg_text:
                return cand

    # Inspect primary table schema(s)
    for tbl in ref_tables:
        t_low = tbl.lower()
        sch = schema_by_low.get(t_low)
        if sch is None:
            # Unknown custom table -> fall back to standard Sentinel column conventions
            defaults = {"host": "Computer", "user": "UserPrincipalName", "ip": "IPAddress"}
            return defaults.get(role, "Computer")

        col_names = [str(c.get("name") or "") for c in (sch.get("columns") or [])]
        col_set = set(col_names)

        if t_low == "securityalert":
            if role == "host" and "CompromisedEntity" in col_set:
                return "CompromisedEntity"
            if "Entities" in col_set:
                return "Entities"

        if role == "host":
            h_cols = list(sch.get("host_columns") or [])
            for pref in ("Computer", "DeviceName", "DvcHostname", "HostName", "InstanceId"):
                if pref in h_cols or pref in col_set:
                    return pref
            if h_cols:
                return h_cols[0]
            for res_col in ("Resource", "ResourceId"):
                if res_col in col_set:
                    return res_col

        elif role == "user":
            u_cols = list(sch.get("user_columns") or [])
            for pref in ("UserPrincipalName", "AccountUpn", "AccountName", "Caller", "UserIdentityArn", "identity_claim_upn_s"):
                if pref in u_cols or pref in col_set:
                    return pref
            if u_cols:
                return u_cols[0]

        elif role == "ip":
            ip_cols = list(sch.get("ip_columns") or [])
            for pref in ("IPAddress", "SourceIP", "SourceIpAddress", "SrcIpAddr", "RemoteIP", "CallerIpAddress", "CallerIPAddress", "ClientIP_s"):
                if pref in ip_cols or pref in col_set:
                    return pref
            if ip_cols:
                return ip_cols[0]

        else:
            # Generic filter parameter: fuzzy stem match against table columns
            stem = re.sub(r"(?i)filter$", "", param_name).strip("_").lower()
            if stem:
                for cname in col_names:
                    if stem in cname.lower():
                        return cname
            if col_names:
                non_ts = [c for c in col_names if c != "TimeGenerated"]
                if non_ts:
                    return non_ts[0]

    return None


def _inject_filter_clause_into_kql(query: str, param_name: str, column_name: str) -> str:
    """Insert ``| where "*" in ({param_name}) or {column_name} has_any ({param_name})`` before aggregation/projection."""
    clause = f'where "*" in ({{{param_name}}}) or {column_name} has_any ({{{param_name}}})'
    raw = (query or "").strip().rstrip(";")
    if not raw:
        return query

    # Split top-level ';' preserving let statements
    stmts = [s.strip() for s in split_top_level(raw, ";") if s.strip()]
    if not stmts:
        return query

    prefix_lets = stmts[:-1]
    final_stmt = stmts[-1]
    stages = [st.strip() for st in split_top_level(final_stmt, "|") if st.strip()]
    if not stages:
        return query

    insert_at = len(stages)
    for idx in range(1, len(stages)):
        st_no_comments = strip_kql_comments(stages[idx]).strip()
        if _POST_RAW_STAGE_RE.match(st_no_comments):
            insert_at = idx
            break

    new_stages = [*stages[:insert_at], clause, *stages[insert_at:]]
    rebuilt_final = new_stages[0] + "".join(f"\n| {s}" for s in new_stages[1:])
    if prefix_lets:
        let_block = ";\n".join(prefix_lets) + ";\n"
        return let_block + rebuilt_final
    return rebuilt_final


def lint_notebook(
    notebook_json: dict[str, Any] | str,
    *,
    schemas: list[dict[str, Any]] | None = None,
    auto_fix: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Deterministically lint (and optionally auto-fix) an Azure Portal ``Notebook/1.0`` workbook.

    Returns ``(updated_notebook_dict, issues_list)``.
    """
    if isinstance(notebook_json, str):
        parsed = json.loads(notebook_json)
    else:
        parsed = copy.deepcopy(notebook_json or {})
    if not isinstance(parsed, dict):
        raise ValueError("notebook_json must be a JSON object or serialized JSON object string.")

    parsed.setdefault("version", "Notebook/1.0")
    parsed.setdefault("items", [])

    schema_by_low = _default_schema_lookup(schemas)
    all_items = _iter_notebook_items(parsed.get("items") or [])

    defined_params: dict[str, dict[str, Any]] = {}
    for item in all_items:
        if item.get("type") == 9:
            content = item.get("content") or {}
            for p in content.get("parameters") or []:
                if isinstance(p, dict) and p.get("name"):
                    pname = str(p["name"]).strip()
                    defined_params[pname] = p

    has_timerange = "TimeRange" in defined_params
    filter_params = [
        pname
        for pname, pdef in defined_params.items()
        if not _is_time_parameter(pdef)
    ]

    issues: list[dict[str, Any]] = []

    for item in all_items:
        if item.get("type") != 3:
            continue
        content = item.setdefault("content", {})
        panel_title = str(content.get("title") or item.get("name") or "Untitled Query Panel")
        query = str(content.get("query") or "")
        ref_params = _extract_referenced_params(query)

        # 1. undefined_parameter
        for ref_p in ref_params:
            if ref_p not in defined_params:
                issues.append({
                    "severity": "error",
                    "code": "undefined_parameter",
                    "panel_title": panel_title,
                    "message": (
                        f"Panel '{panel_title}' references '{{{ref_p}}}', which is not defined in "
                        "any workbook parameter item (type 9)."
                    ),
                    "auto_fixed": False,
                })

        # 3. missing_time_binding
        time_bound_prop = str(content.get("timeContextFromParameter") or "").strip()
        if has_timerange and time_bound_prop != "TimeRange" and "TimeRange" not in ref_params:
            fixed_time = False
            if auto_fix:
                content["timeContextFromParameter"] = "TimeRange"
                fixed_time = True
            issues.append({
                "severity": "warning",
                "code": "missing_time_binding",
                "panel_title": panel_title,
                "message": (
                    f"Panel '{panel_title}' lacks timeContextFromParameter='TimeRange' while "
                    "parameter 'TimeRange' exists in workbook header."
                ),
                "auto_fixed": fixed_time,
            })

        # 2. unused_filter_parameter
        current_query = query
        for fp_name in filter_params:
            if fp_name in ref_params:
                continue
            target_col = _resolve_filter_column_for_panel(fp_name, current_query, schema_by_low)
            if target_col is None:
                continue
            fixed_fp = False
            if auto_fix:
                current_query = _inject_filter_clause_into_kql(current_query, fp_name, target_col)
                content["query"] = current_query
                fixed_fp = True
            issues.append({
                "severity": "warning",
                "code": "unused_filter_parameter",
                "panel_title": panel_title,
                "message": (
                    f"Filter parameter '{{{fp_name}}}' is defined in workbook header dropdowns "
                    f"but unused in panel '{panel_title}' (expected filter on '{target_col}')."
                ),
                "auto_fixed": fixed_fp,
            })

    return parsed, issues
