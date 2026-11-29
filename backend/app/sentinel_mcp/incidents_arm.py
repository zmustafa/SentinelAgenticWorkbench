"""Microsoft Sentinel Incident, Alert, Watchlist, and UEBA context adapters."""
from __future__ import annotations

import asyncio
import html
import json
import re
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.http_pool import shared_async_client
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.demo_kql_emulator import parse_timespan
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, workspace_arm_id


def _ensure_obj(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str):
        s = val.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except ValueError:
                return val
    return val


def _kql_str(val: str) -> str:
    escaped = (val or "").replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _lookback_iso(lookback: str) -> tuple[str, str]:
    td = parse_timespan(lookback or "14d")
    if td is None or td.total_seconds() <= 0:
        return "14d", "P14D"
    days = max(1, min(90, int(td.total_seconds() // 86400) or 1))
    return f"{days}d", f"P{days}D"


def _clean_comment_message(raw: Any) -> str:
    txt = str(raw or "").strip()
    if not txt:
        return ""
    # Convert common Sentinel/LogicApps HTML comment tags into clean readable Markdown
    if "<" in txt and ">" in txt:
        txt = re.sub(
            r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
            r"[\2](\1)",
            txt,
            flags=re.IGNORECASE | re.DOTALL,
        )
        txt = re.sub(r"<code[^>]*>(.*?)</code>", r"`\1`", txt, flags=re.IGNORECASE | re.DOTALL)
        txt = re.sub(r"<(?:strong|b)[^>]*>(.*?)</(?:strong|b)>", r"**\1**", txt, flags=re.IGNORECASE | re.DOTALL)
        txt = re.sub(r"<br\s*/?>", "\n", txt, flags=re.IGNORECASE)
        txt = re.sub(r"</(?:p|div|tr|li|h[1-6])>", "\n", txt, flags=re.IGNORECASE)
        txt = re.sub(r"<li[^>]*>", "• ", txt, flags=re.IGNORECASE)
        txt = re.sub(r"<[^>]+>", "", txt)
    txt = html.unescape(txt).replace("\xa0", " ")
    txt = re.sub(r"\n{3,}", "\n\n", txt)
    return txt.strip()


def _normalize_comments_list(raw_comments: Any) -> list[dict[str, Any]]:
    parsed = _ensure_obj(raw_comments)
    if not isinstance(parsed, list):
        return []
    out: list[dict[str, Any]] = []
    seen_sigs: set[tuple[str, str]] = set()
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            continue
        props = item.get("properties") if isinstance(item.get("properties"), dict) else item
        msg = _clean_comment_message(props.get("message") or props.get("text") or "")
        if not msg:
            continue
        author = _ensure_obj(props.get("author"))
        if not isinstance(author, dict):
            author = {}
        created_utc = str(props.get("createdTimeUtc") or props.get("created_at") or "").strip()
        modified_utc = str(props.get("lastModifiedTimeUtc") or created_utc).strip()
        author_upn = str(author.get("userPrincipalName") or "").strip()
        author_email = str(author.get("email") or "").strip()
        author_name = str(
            author.get("name") or props.get("author_name") or props.get("author") or author_upn or author_email or "Sentinel Automation"
        ).strip()
        sig = (created_utc[:19], msg[:96].lower())
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        out.append({
            "id": str(item.get("name") or item.get("id") or f"comment-{idx + 1}"),
            "message": msg,
            "created_time_utc": created_utc or None,
            "last_modified_utc": modified_utc or None,
            "author_name": author_name,
            "author_upn": author_upn or author_email,
            "author_email": author_email,
        })
    out.sort(key=lambda c: str(c.get("created_time_utc") or ""), reverse=True)
    return out


def _normalize_tasks_list(raw_tasks: Any) -> list[dict[str, Any]]:
    parsed = _ensure_obj(raw_tasks)
    if not isinstance(parsed, list):
        return []
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            continue
        props = item.get("properties") if isinstance(item.get("properties"), dict) else item
        title = str(props.get("title") or props.get("Title") or "").strip()
        if not title:
            continue
        out.append({
            "id": str(item.get("name") or props.get("taskId") or f"task-{idx + 1}"),
            "title": title,
            "description": _clean_comment_message(props.get("description") or ""),
            "status": str(props.get("status") or props.get("Status") or "New"),
        })
    return out


def _odata_iso_utc(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _odata_quote(val: str) -> str:
    return "'" + (val or "").replace("'", "''") + "'"


async def _list_incidents_via_arm(
    ws: dict[str, Any],
    top: int = 50,
    *,
    start_dt: datetime | None = None,
    end_dt: datetime | None = None,
    severity: str | None = None,
    status: str | None = None,
    incident_number: int | None = None,
) -> list[dict[str, Any]]:
    arm_id = workspace_arm_id(ws)
    if not arm_id:
        return []
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return []
    url = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/incidents"

    filter_clauses: list[str] = []
    if incident_number is not None and incident_number > 0:
        filter_clauses.append(f"properties/incidentNumber eq {int(incident_number)}")
    if start_dt is not None:
        filter_clauses.append(f"properties/createdTimeUtc ge {_odata_iso_utc(start_dt)}")
    if end_dt is not None:
        filter_clauses.append(f"properties/createdTimeUtc le {_odata_iso_utc(end_dt)}")
    if severity:
        sev_map = {
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "informational": "Informational",
        }
        sevs = [sev_map[s.strip().lower()] for s in severity.split(",") if s.strip().lower() in sev_map]
        if len(sevs) == 1:
            filter_clauses.append(f"properties/severity eq {_odata_quote(sevs[0])}")
        elif len(sevs) > 1:
            or_expr = " or ".join(f"properties/severity eq {_odata_quote(sv)}" for sv in sevs)
            filter_clauses.append(f"({or_expr})")
    if status:
        st_map = {"new": "New", "active": "Active", "closed": "Closed"}
        sts = [st_map[s.strip().lower()] for s in status.split(",") if s.strip().lower() in st_map]
        if len(sts) == 1:
            filter_clauses.append(f"properties/status eq {_odata_quote(sts[0])}")
        elif len(sts) > 1:
            or_expr = " or ".join(f"properties/status eq {_odata_quote(sv)}" for sv in sts)
            filter_clauses.append(f"({or_expr})")

    params: dict[str, str] = {
        "api-version": "2024-03-01",
        "$top": str(min(max(1, top), 100)),
        "$orderby": (
            "properties/createdTimeUtc desc"
            if (start_dt is not None or end_dt is not None)
            else "properties/lastModifiedTimeUtc desc"
        ),
    }
    if filter_clauses:
        params["$filter"] = " and ".join(filter_clauses)

    wid = str(ws.get("id") or "")
    try:
        async with shared_async_client(timeout=25.0, caller_httpx=httpx) as client:
            resp = await client.get(
                url,
                params=params,
                headers={"Authorization": f"Bearer {token}"},
            )
        if resp.status_code != 200:
            return []
        out: list[dict[str, Any]] = []
        for item in (resp.json() or {}).get("value") or []:
            props = item.get("properties") or {}
            owner = props.get("owner") or {}
            add = props.get("additionalData") or {}
            out.append({
                "workspace_id": wid,
                "incident_number": int(props.get("incidentNumber") or 0),
                "incident_id": item.get("name", ""),
                "incident_arm_id": item.get("id", ""),
                "title": props.get("title", ""),
                "description": props.get("description", ""),
                "severity": props.get("severity", "Medium"),
                "status": props.get("status", "New"),
                "classification": props.get("classification") or "",
                "classification_reason": props.get("classificationReason") or "",
                "classification_comment": props.get("classificationComment") or "",
                "owner_upn": owner.get("userPrincipalName") or owner.get("email") or "",
                "owner_email": owner.get("email") or "",
                "assigned_to": owner.get("assignedTo") or "",
                "provider_name": props.get("providerName") or "",
                "provider_incident_id": str(props.get("providerIncidentId") or ""),
                "incident_url": props.get("incidentUrl") or "",
                "provider_incident_url": add.get("providerIncidentUrl") or "",
                "alert_product_names": list(add.get("alertProductNames") or []),
                "comments_count": int(add.get("commentsCount") or 0),
                "bookmarks_count": int(add.get("bookmarksCount") or 0),
                "comments": [],
                "tasks": [],
                "alert_ids": [],
                "alert_count": int(add.get("alertsCount") or 0),
                "tactics": list(add.get("tactics") or []),
                "techniques": list(add.get("techniques") or []),
                "labels": [lb.get("labelName", "") for lb in (props.get("labels") or []) if isinstance(lb, dict)],
                "related_analytic_rule_ids": list(props.get("relatedAnalyticRuleIds") or []),
                "first_activity_utc": props.get("firstActivityTimeUtc"),
                "last_activity_utc": props.get("lastActivityTimeUtc"),
                "created_time_utc": props.get("createdTimeUtc"),
                "closed_time_utc": props.get("closedTimeUtc"),
                "last_modified_utc": props.get("lastModifiedTimeUtc"),
                "modified_by": "",
            })
        return out
    except Exception:  # noqa: BLE001
        return []


async def _fetch_arm_incident_alerts_and_entities(
    ws: dict[str, Any],
    incident_id: str,
    *,
    include_comments: bool = False,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[str],
    list[str],
    list[str],
    list[str],
    list[dict[str, Any]],
]:
    """Fetch incident alerts, entities & comments via Sentinel ARM endpoints."""
    arm_id = workspace_arm_id(ws)
    inc_slug = (incident_id or "").strip().rstrip("/").split("/")[-1]
    if not arm_id or not inc_slug:
        return [], [], [], [], [], [], []
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return [], [], [], [], [], [], []
    base = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/incidents/{inc_slug}"
    headers = {"Authorization": f"Bearer {token}"}
    q_params = {"api-version": "2024-03-01"}
    try:
        async with shared_async_client(timeout=20.0, caller_httpx=httpx) as client:
            coros: list[Any] = [
                client.post(f"{base}/alerts", params=q_params, headers=headers, json={}),
                client.post(f"{base}/entities", params=q_params, headers=headers, json={}),
            ]
            if include_comments:
                coros.append(client.get(f"{base}/comments", params=q_params, headers=headers))
            res_tuple = await asyncio.gather(*coros, return_exceptions=True)
            r_alerts = res_tuple[0]
            r_ents = res_tuple[1]
            r_comments = res_tuple[2] if len(res_tuple) > 2 else None
    except Exception:  # noqa: BLE001
        return [], [], [], [], [], [], []

    comments_out: list[dict[str, Any]] = []
    if r_comments is not None and not isinstance(r_comments, BaseException) and r_comments.status_code == 200:
        comments_out = _normalize_comments_list((r_comments.json() or {}).get("value") or [])

    alerts_out: list[dict[str, Any]] = []
    if not isinstance(r_alerts, BaseException) and r_alerts.status_code == 200:
        for item in (r_alerts.json() or {}).get("value") or []:
            p = item.get("properties") or {}
            add_data = _ensure_obj(p.get("additionalData"))
            if not isinstance(add_data, dict):
                add_data = {}
            sub_techs = _ensure_obj(add_data.get("MitreTechniques"))
            tech_list = list(p.get("techniques") or [])
            if isinstance(sub_techs, list):
                for st in sub_techs:
                    if st and str(st) not in tech_list:
                        tech_list.append(str(st))
            alerts_out.append({
                "SystemAlertId": p.get("systemAlertId") or item.get("name") or "",
                "AlertName": p.get("alertDisplayName") or p.get("friendlyName") or p.get("alertType") or "Correlated Alert",
                "AlertSeverity": p.get("severity") or "Medium",
                "AlertType": p.get("alertType") or "",
                "ProductName": p.get("productName") or p.get("vendorName") or "Microsoft Sentinel",
                "VendorName": p.get("vendorName") or "",
                "ProviderName": p.get("providerAlertId") or p.get("vendorName") or "",
                "CompromisedEntity": p.get("compromisedEntity") or "",
                "ConfidenceLevel": p.get("confidenceLevel") or "",
                "AlertLink": p.get("alertLink") or "",
                "StartTime": p.get("startTimeUtc") or "",
                "EndTime": p.get("endTimeUtc") or "",
                "TimeGenerated": p.get("timeGenerated") or p.get("startTimeUtc") or "",
                "Description": p.get("description") or "",
                "RemediationSteps": p.get("remediationSteps") or [],
                "ExtendedProperties": add_data,
                "Tactics": p.get("tactics") or [],
                "Techniques": tech_list,
                "Status": p.get("status") or "",
            })

    entities_out: list[dict[str, Any]] = []
    ips: list[str] = []
    users: list[str] = []
    hosts: list[str] = []
    cloud_resources: list[str] = []
    seen_labels: set[tuple[str, str]] = set()

    if not isinstance(r_ents, BaseException) and r_ents.status_code == 200:
        for item in (r_ents.json() or {}).get("entities") or []:
            kind = str(item.get("kind") or "").strip().lower()
            p = item.get("properties") or {}
            add_p = _ensure_obj(p.get("additionalData"))
            if not isinstance(add_p, dict):
                add_p = {}
            friendly = str(p.get("friendlyName") or "").strip()
            if kind in ("ip", "ipaddress"):
                addr = str(p.get("address") or friendly).strip()
                if not addr or addr in ("127.0.0.1", "::1", "0.0.0.0"):  # nosec B104
                    continue
                if ("ip", addr.lower()) not in seen_labels:
                    seen_labels.add(("ip", addr.lower()))
                    ips.append(addr)
                    loc = _ensure_obj(p.get("location"))
                    entities_out.append({
                        "Type": "ip",
                        "Address": addr,
                        **({"Location": loc} if isinstance(loc, dict) and loc else {}),
                    })
            elif kind in ("account", "user"):
                acct = str(
                    (p.get("upnSuffix") and p.get("accountName") and f"{p['accountName']}@{p['upnSuffix']}")
                    or p.get("userPrincipalName")
                    or p.get("accountName")
                    or friendly
                ).strip()
                if acct and ("user", acct.lower()) not in seen_labels:
                    seen_labels.add(("user", acct.lower()))
                    users.append(acct)
                    nt_dom = str(p.get("ntDomain") or add_p.get("DomainName") or "").strip()
                    entities_out.append({
                        "Type": "account",
                        "UserPrincipalName": acct,
                        "Name": acct,
                        **({"NTDomain": nt_dom} if nt_dom else {}),
                        **({"AadUserId": str(p["aadUserId"])} if p.get("aadUserId") else {}),
                    })
            elif kind == "mailbox":
                mbx = str(p.get("mailboxPrimaryAddress") or p.get("upn") or friendly).strip()
                if mbx and ("mailbox", mbx.lower()) not in seen_labels:
                    seen_labels.add(("mailbox", mbx.lower()))
                    if mbx not in users:
                        users.append(mbx)
                    entities_out.append({
                        "Type": "mailbox",
                        "MailboxPrimaryAddress": mbx,
                        "DisplayName": str(p.get("displayName") or ""),
                    })
            elif kind in ("mailmessage", "mail-message"):
                subj = str(p.get("subject") or friendly or "Email Message").strip()
                sender = str(p.get("sender") or p.get("p1Sender") or "").strip()
                rcpt = str(p.get("recipient") or "").strip()
                sig = f"{subj}|{sender}|{rcpt}".lower()
                if ("mailmessage", sig) not in seen_labels:
                    seen_labels.add(("mailmessage", sig))
                    if rcpt and rcpt not in users:
                        users.append(rcpt)
                    s_ip = str(p.get("senderIP") or "").strip()
                    if s_ip and s_ip not in ips:
                        ips.append(s_ip)
                    entities_out.append({
                        "Type": "mailMessage",
                        "Subject": subj,
                        "Sender": sender,
                        "SenderIP": s_ip,
                        "Recipient": rcpt,
                        "DeliveryAction": str(p.get("deliveryAction") or ""),
                    })
            elif kind in ("host", "machine"):
                h = str(
                    (p.get("dnsDomain") and p.get("hostName") and f"{p['hostName']}.{p['dnsDomain']}")
                    or p.get("hostName")
                    or friendly
                ).strip()
                if h and ("host", h.lower()) not in seen_labels:
                    seen_labels.add(("host", h.lower()))
                    hosts.append(h)
                    az_id = str(p.get("azureID") or "").strip()
                    if az_id and az_id not in cloud_resources:
                        cloud_resources.append(az_id)
                    last_ip = str(add_p.get("LastIpAddress") or "").strip()
                    ext_ip = str(add_p.get("LastExternalIpAddress") or "").strip()
                    if ext_ip and ext_ip not in ("127.0.0.1", "::1") and ext_ip not in ips:
                        ips.append(ext_ip)
                    entities_out.append({
                        "Type": "host",
                        "HostName": h,
                        "OSFamily": str(p.get("osFamily") or ""),
                        "OSVersion": str(p.get("osVersion") or ""),
                        "LastIpAddress": last_ip,
                        "LastExternalIpAddress": ext_ip,
                        "AzureID": az_id,
                    })
            elif kind == "process":
                cmd = str(p.get("commandLine") or "").strip()
                pid = str(p.get("processId") or "").strip()
                if (cmd or pid) and not (pid == "1" and not cmd):
                    sig = f"{pid}:{cmd[:120]}".lower()
                    if ("process", sig) not in seen_labels:
                        seen_labels.add(("process", sig))
                        entities_out.append({
                            "Type": "process",
                            "ProcessId": pid,
                            "CommandLine": cmd,
                            "CreationTimeUtc": str(p.get("creationTimeUtc") or ""),
                            "Name": cmd[:96] if cmd else f"PID {pid}",
                        })
            elif kind == "file":
                fname = str(p.get("fileName") or friendly).strip()
                fdir = str(p.get("directory") or "").strip()
                full = f"{fdir.rstrip('/')}/{fname}" if fdir and fname else fname
                if full and ("file", full.lower()) not in seen_labels:
                    seen_labels.add(("file", full.lower()))
                    entities_out.append({
                        "Type": "file",
                        "Name": fname or full,
                        "Directory": fdir,
                        "FullPath": full,
                    })
            elif kind in ("filehash", "file-hash"):
                hval = str(p.get("hashValue") or "").strip()
                alg = str(p.get("algorithm") or "").strip().upper()
                if hval and ("filehash", hval.lower()) not in seen_labels:
                    seen_labels.add(("filehash", hval.lower()))
                    entities_out.append({
                        "Type": "filehash",
                        "Algorithm": alg or "HASH",
                        "Value": hval,
                        "Name": f"{alg}: {hval}" if alg else hval,
                    })
            elif kind == "url":
                u_val = str(p.get("url") or friendly).strip()
                if u_val and ("url", u_val.lower()) not in seen_labels:
                    seen_labels.add(("url", u_val.lower()))
                    entities_out.append({"Type": "url", "Url": u_val, "Name": u_val})
            elif kind in ("azureresource", "cloudapplication"):
                res = str(p.get("resourceId") or p.get("appName") or friendly).strip()
                if res and ("cloud", res.lower()) not in seen_labels:
                    seen_labels.add(("cloud", res.lower()))
                    cloud_resources.append(res)
                    entities_out.append({"Type": kind, "ResourceId": res, "Name": res})
            elif friendly and len(entities_out) < 40 and (kind, friendly.lower()) not in seen_labels:
                seen_labels.add((kind, friendly.lower()))
                entities_out.append({"Type": kind or "entity", "Name": friendly})

    return alerts_out, entities_out, ips, users, hosts, cloud_resources, comments_out


def _normalize_incident_row(row: dict[str, Any], ws_id: str) -> dict[str, Any]:
    owner = _ensure_dynamic_dict(row.get("Owner"))
    add = _ensure_dynamic_dict(row.get("AdditionalData"))
    labels_raw = _ensure_obj(row.get("Labels"))
    labels: list[str] = []
    if isinstance(labels_raw, list):
        for lb in labels_raw:
            if isinstance(lb, dict) and lb.get("labelName"):
                labels.append(str(lb["labelName"]))
            elif isinstance(lb, str):
                labels.append(lb)
    alert_ids = _ensure_obj(row.get("AlertIds"))
    rule_ids = _ensure_obj(row.get("RelatedAnalyticRuleIds"))
    comments = _normalize_comments_list(row.get("Comments"))
    tasks = _normalize_tasks_list(row.get("Tasks"))
    prod_names = _ensure_obj(add.get("alertProductNames"))
    return {
        "workspace_id": ws_id,
        "incident_number": int(row.get("IncidentNumber") or 0),
        "incident_id": str(row.get("IncidentName") or ""),
        "title": str(row.get("Title") or ""),
        "description": str(row.get("Description") or ""),
        "severity": str(row.get("Severity") or "Medium"),
        "status": str(row.get("Status") or "New"),
        "classification": str(row.get("Classification") or ""),
        "classification_reason": str(row.get("ClassificationReason") or ""),
        "classification_comment": str(row.get("ClassificationComment") or ""),
        "owner_upn": str(owner.get("userPrincipalName") or owner.get("email") or ""),
        "owner_email": str(owner.get("email") or ""),
        "assigned_to": str(owner.get("assignedTo") or ""),
        "provider_name": str(row.get("ProviderName") or ""),
        "provider_incident_id": str(row.get("ProviderIncidentId") or ""),
        "incident_url": str(row.get("IncidentUrl") or ""),
        "provider_incident_url": str(add.get("providerIncidentUrl") or ""),
        "alert_product_names": [str(x) for x in prod_names] if isinstance(prod_names, list) else [],
        "comments_count": int(add.get("commentsCount") or len(comments)),
        "bookmarks_count": int(add.get("bookmarksCount") or 0),
        "comments": comments,
        "tasks": tasks,
        "related_analytic_rule_ids": [str(x) for x in rule_ids] if isinstance(rule_ids, list) else [],
        "alert_ids": list(alert_ids) if isinstance(alert_ids, list) else [],
        "alert_count": int(add.get("alertsCount") or (len(alert_ids) if isinstance(alert_ids, list) else 0)),
        "tactics": list(add.get("tactics") or []),
        "techniques": list(add.get("techniques") or []),
        "labels": labels,
        "first_activity_utc": row.get("FirstActivityTime"),
        "last_activity_utc": row.get("LastActivityTime"),
        "created_time_utc": row.get("CreatedTime"),
        "closed_time_utc": row.get("ClosedTime"),
        "last_modified_utc": row.get("LastModifiedTime") or row.get("TimeGenerated"),
        "modified_by": str(row.get("ModifiedBy") or ""),
    }


def extract_sentinel_alert_entities(
    alerts: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], list[str], list[str], list[str]]:
    """Extract normalized entities, resolving JSON.NET $id/$ref graphs and nested child objects."""
    entities: list[dict[str, Any]] = []
    ips: list[str] = []
    users: list[str] = []
    hosts: list[str] = []
    cloud_resources: list[str] = []
    seen_sigs: set[tuple[str, str]] = set()

    def _add_ip(val: Any) -> None:
        s = str(val or "").strip()
        if s and s not in ("127.0.0.1", "::1", "0.0.0.0") and s not in ips:  # nosec B104
            ips.append(s)

    def _add_user(val: Any) -> None:
        s = str(val or "").strip()
        if s and s not in users:
            users.append(s)

    for al in alerts:
        ent_list = _ensure_obj(al.get("Entities"))
        if not isinstance(ent_list, list):
            continue

        # Pass 1: index all JSON.NET "$id" nodes anywhere in this alert's entity graph
        id_map: dict[str, dict[str, Any]] = {}

        def _index_ids(node: Any) -> None:
            if isinstance(node, dict):
                nid = node.get("$id")
                if nid is not None and "Type" in node:
                    id_map[str(nid)] = node
                for v in node.values():
                    if isinstance(v, (dict, list)):
                        _index_ids(v)
            elif isinstance(node, list):
                for item in node:
                    _index_ids(item)

        _index_ids(ent_list)

        def _deref(obj: Any) -> dict[str, Any] | None:
            if not isinstance(obj, dict):
                return None
            if "$ref" in obj and "Type" not in obj:
                return id_map.get(str(obj["$ref"]))
            return obj

        # Pass 2: collect all concrete typed entity dicts (top-level + nested ImageFile/ParentProcess/FileHashes/Account/Host)
        collected: list[dict[str, Any]] = []
        visited_obj_ids: set[int] = set()

        def _collect(node: Any) -> None:
            if isinstance(node, list):
                for item in node:
                    _collect(item)
                return
            resolved = _deref(node)
            if not isinstance(resolved, dict):
                return
            oid = id(resolved)
            if oid in visited_obj_ids:
                return
            visited_obj_ids.add(oid)
            if resolved.get("Type"):
                collected.append(resolved)
            for k, v in resolved.items():
                if k in ("ImageFile", "ParentProcess", "FileHashes", "Account", "Host", "IpAddress", "SourceAddress", "DestinationAddress", "SenderIP"):
                    _collect(v)

        _collect(ent_list)

        for ent in collected:
            etype = str(ent.get("Type") or "").lower().strip()
            if not etype:
                continue

            if etype in ("ip", "ipaddress"):
                addr = str(ent.get("Address") or "").strip()
                if not addr or addr in ("127.0.0.1", "::1", "0.0.0.0"):  # nosec B104
                    continue
                _add_ip(addr)
                if ("ip", addr.lower()) not in seen_sigs:
                    seen_sigs.add(("ip", addr.lower()))
                    loc = _ensure_obj(ent.get("Location"))
                    entities.append({
                        "Type": "ip",
                        "Address": addr,
                        **({"Location": loc} if isinstance(loc, dict) and loc else {}),
                    })
            elif etype == "network-connection":
                src = _deref(ent.get("SourceAddress"))
                dst = _deref(ent.get("DestinationAddress"))
                for ep in (src, dst):
                    if isinstance(ep, dict) and ep.get("Address"):
                        addr = str(ep["Address"]).strip()
                        _add_ip(addr)
                        if addr and addr not in ("127.0.0.1", "::1", "0.0.0.0") and ("ip", addr.lower()) not in seen_sigs:  # nosec B104
                            seen_sigs.add(("ip", addr.lower()))
                            entities.append({"Type": "ip", "Address": addr})
                if ent.get("FriendlyName") and re.fullmatch(r"[0-9a-fA-F:.]+", str(ent["FriendlyName"])):
                    _add_ip(ent["FriendlyName"])
            elif etype in ("account", "user"):
                upn = str(ent.get("UserPrincipalName") or "").strip()
                if not upn and ent.get("Name") and ent.get("UPNSuffix"):
                    upn = f"{ent['Name']}@{ent['UPNSuffix']}"
                if not upn:
                    upn = str(ent.get("AccountName") or ent.get("Name") or "").strip()
                if upn:
                    _add_user(upn)
                    if ("account", upn.lower()) not in seen_sigs:
                        seen_sigs.add(("account", upn.lower()))
                        entities.append({
                            "Type": "account",
                            "UserPrincipalName": upn,
                            "Name": upn,
                            **({"NTDomain": str(ent["NTDomain"])} if ent.get("NTDomain") else {}),
                            **({"AadUserId": str(ent["AadUserId"])} if ent.get("AadUserId") else {}),
                            **({"Sid": str(ent["Sid"])} if ent.get("Sid") else {}),
                        })
            elif etype == "mailbox":
                mbx = str(ent.get("MailboxPrimaryAddress") or ent.get("Upn") or ent.get("Name") or "").strip()
                if mbx:
                    _add_user(mbx)
                    if ("mailbox", mbx.lower()) not in seen_sigs:
                        seen_sigs.add(("mailbox", mbx.lower()))
                        entities.append({
                            "Type": "mailbox",
                            "MailboxPrimaryAddress": mbx,
                            "RiskLevel": str(ent.get("RiskLevel") or ""),
                            "SourceThreatType": str(ent.get("SourceThreatType") or ""),
                        })
            elif etype in ("mailmessage", "mail-message"):
                subj = str(ent.get("Subject") or "Email Message").strip()
                sender = str(ent.get("Sender") or ent.get("P1Sender") or "").strip()
                rcpt = str(ent.get("Recipient") or "").strip()
                s_ip = str(ent.get("SenderIP") or "").strip()
                if rcpt:
                    _add_user(rcpt)
                if s_ip:
                    _add_ip(s_ip)
                    if s_ip not in ("127.0.0.1", "::1", "0.0.0.0") and ("ip", s_ip.lower()) not in seen_sigs:  # nosec B104
                        seen_sigs.add(("ip", s_ip.lower()))
                        entities.append({"Type": "ip", "Address": s_ip})
                sig = f"{subj}|{sender}|{rcpt}".lower()
                if ("mailmessage", sig) not in seen_sigs:
                    seen_sigs.add(("mailmessage", sig))
                    entities.append({
                        "Type": "mailMessage",
                        "Subject": subj,
                        "Sender": sender,
                        "SenderIP": s_ip,
                        "Recipient": rcpt,
                        "DeliveryAction": str(ent.get("DeliveryAction") or ""),
                        "DeliveryLocation": str(ent.get("DeliveryLocation") or ""),
                        "ReceivedDate": str(ent.get("ReceivedDate") or ""),
                        "NetworkMessageId": str(ent.get("NetworkMessageId") or ""),
                    })
            elif etype in ("host", "machine"):
                hname = str(ent.get("FQDN") or ent.get("HostName") or ent.get("DnsDomain") or "").strip()
                if ent.get("HostName") and ent.get("DnsDomain") and "." not in str(ent["HostName"]):
                    hname = f"{ent['HostName']}.{ent['DnsDomain']}"
                az_id = str(ent.get("AzureID") or "").strip()
                if not hname and az_id:
                    hname = az_id.rstrip("/").split("/")[-1]
                if hname and hname not in hosts:
                    hosts.append(hname)
                if az_id and az_id not in cloud_resources:
                    cloud_resources.append(az_id)
                ext_ip = str(ent.get("LastExternalIpAddress") or "").strip()
                last_ip = str(ent.get("LastIpAddress") or "").strip()
                if ext_ip:
                    _add_ip(ext_ip)
                for iface in (ent.get("IpInterfaces") or []):
                    if isinstance(iface, dict):
                        _add_ip(iface.get("Address"))
                if hname and ("host", hname.lower()) not in seen_sigs:
                    seen_sigs.add(("host", hname.lower()))
                    entities.append({
                        "Type": "host",
                        "HostName": hname,
                        "OSFamily": str(ent.get("OSFamily") or ""),
                        "OSVersion": str(ent.get("OSVersion") or ""),
                        "LastIpAddress": last_ip,
                        "LastExternalIpAddress": ext_ip,
                        "AzureID": az_id,
                        "RiskScore": str(ent.get("RiskScore") or ""),
                        "HealthStatus": str(ent.get("HealthStatus") or ""),
                    })
            elif etype == "process":
                cmd = str(ent.get("CommandLine") or "").strip()
                pid = str(ent.get("ProcessId") or "").strip()
                img = _deref(ent.get("ImageFile"))
                parent = _deref(ent.get("ParentProcess"))
                img_name = ""
                if isinstance(img, dict):
                    d_part = str(img.get("Directory") or "").rstrip("/")
                    n_part = str(img.get("Name") or "")
                    img_name = f"{d_part}/{n_part}" if d_part and n_part else (n_part or d_part)
                parent_name = ""
                if isinstance(parent, dict):
                    p_img = _deref(parent.get("ImageFile"))
                    if isinstance(p_img, dict) and p_img.get("Name"):
                        parent_name = str(p_img["Name"])
                    elif parent.get("ProcessId"):
                        parent_name = f"PID {parent['ProcessId']}"
                if (cmd or img_name) and not (pid == "1" and not cmd):
                    sig = f"{pid}:{cmd[:120]}:{img_name}".lower()
                    if ("process", sig) not in seen_sigs:
                        seen_sigs.add(("process", sig))
                        entities.append({
                            "Type": "process",
                            "ProcessId": pid,
                            "CommandLine": cmd,
                            "ImageFileName": img_name,
                            "ParentProcessName": parent_name,
                            "CreationTimeUtc": str(ent.get("CreationTimeUtc") or ent.get("CreatedTimeUtc") or ""),
                            "Name": img_name.split("/")[-1] if img_name else (cmd[:64] or f"PID {pid}"),
                        })
            elif etype == "file":
                fname = str(ent.get("Name") or "").strip()
                fdir = str(ent.get("Directory") or "").strip()
                full = f"{fdir.rstrip('/')}/{fname}" if fdir and fname else fname
                if full and ("file", full.lower()) not in seen_sigs:
                    seen_sigs.add(("file", full.lower()))
                    entities.append({
                        "Type": "file",
                        "Name": fname or full,
                        "Directory": fdir,
                        "FullPath": full,
                    })
            elif etype in ("filehash", "file-hash"):
                hval = str(ent.get("Value") or ent.get("HashValue") or "").strip()
                alg = str(ent.get("Algorithm") or "").strip().upper()
                if hval and ("filehash", hval.lower()) not in seen_sigs:
                    seen_sigs.add(("filehash", hval.lower()))
                    entities.append({
                        "Type": "filehash",
                        "Algorithm": alg or "HASH",
                        "Value": hval,
                        "Name": f"{alg}: {hval}" if alg else hval,
                    })
            elif etype == "url":
                u_val = str(ent.get("Url") or ent.get("Name") or "").strip()
                if u_val and ("url", u_val.lower()) not in seen_sigs:
                    seen_sigs.add(("url", u_val.lower()))
                    entities.append({"Type": "url", "Url": u_val, "Name": u_val})
            elif etype in ("registry-key", "registrykey", "registry-value", "registryvalue"):
                rkey = str(ent.get("Key") or ent.get("ValueName") or ent.get("Name") or "").strip()
                rval = str(ent.get("ValueData") or ent.get("Value") or "").strip()
                if rkey and ("registry", rkey.lower()) not in seen_sigs:
                    seen_sigs.add(("registry", rkey.lower()))
                    entities.append({
                        "Type": "registry",
                        "Key": rkey,
                        "ValueName": str(ent.get("ValueName") or ""),
                        "ValueData": rval,
                        "Name": rkey,
                    })
            elif etype == "cloud-logon-session":
                acct_ref = _deref(ent.get("Account"))
                if isinstance(acct_ref, dict):
                    _collect(acct_ref)
                sid_val = str(ent.get("SessionId") or "").strip()
                ua_val = str(ent.get("UserAgent") or "").strip()
                if sid_val and ("session", sid_val.lower()) not in seen_sigs:
                    seen_sigs.add(("session", sid_val.lower()))
                    entities.append({
                        "Type": "cloud-logon-session",
                        "SessionId": sid_val,
                        "UserAgent": ua_val,
                        "StartTimeUtc": str(ent.get("StartTimeUtc") or ""),
                        "Name": f"Session {sid_val[:12]}",
                    })
            elif etype in ("cloudresource", "azure-resource", "amazon-resource", "cloud-application"):
                rid = str(ent.get("ResourceId") or ent.get("ResourceName") or ent.get("Name") or "").strip()
                if rid:
                    if etype != "cloud-application" and rid not in cloud_resources:
                        cloud_resources.append(rid)
                    if ("cloud", rid.lower()) not in seen_sigs:
                        seen_sigs.add(("cloud", rid.lower()))
                        entities.append({"Type": etype, "ResourceId": rid, "Name": rid})

    return entities, ips, users, hosts, cloud_resources


def _ensure_dynamic_dict(val: Any) -> dict[str, Any]:
    parsed = _ensure_obj(val)
    return parsed if isinstance(parsed, dict) else {}


_VALID_INCIDENT_STATUS_MAP: dict[str, list[str]] = {
    "new": ["New"],
    "active": ["Active"],
    "closed": ["Closed"],
    "open": ["New", "Active"],
}
_VALID_INCIDENT_SEVERITY_MAP: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
}


def _parse_status_filter(status: str | None) -> set[str]:
    if not status:
        return set()
    tokens = [s.strip().lower() for s in status.split(",") if s.strip()]
    if not tokens or "all" in tokens or "*" in tokens:
        return set()
    out: set[str] = set()
    for t in tokens:
        if t in _VALID_INCIDENT_STATUS_MAP:
            out.update(x.lower() for x in _VALID_INCIDENT_STATUS_MAP[t])
        else:
            out.add(t)
    return out


def _parse_severity_filter(severity: str | None) -> set[str]:
    if not severity:
        return set()
    tokens = [s.strip().lower() for s in severity.split(",") if s.strip()]
    if not tokens or "all" in tokens or "*" in tokens:
        return set()
    return set(tokens)


async def list_incidents(
    workspace_id: str | None = None,
    *,
    status: str | None = None,
    severity: str | None = None,
    lookback: str = "14d",
    assigned_to: str | None = None,
    limit: int = 50,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """List deduplicated Microsoft Sentinel incidents via KQL ``arg_max`` (with server-side pushdown) or ARM/SQLite fallback."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    kql_lb, iso_ts = _lookback_iso(lookback)
    wanted_st = _parse_status_filter(status)
    wanted_sev = _parse_severity_filter(severity)

    kql_filters: list[str] = []
    if wanted_st and all(s in ("new", "active", "closed") for s in wanted_st):
        st_lits = ", ".join(f'"{s.capitalize()}"' for s in sorted(wanted_st))
        kql_filters.append(f"| where Status in~ ({st_lits})")
    if wanted_sev and all(s in _VALID_INCIDENT_SEVERITY_MAP for s in wanted_sev):
        sev_lits = ", ".join(f'"{_VALID_INCIDENT_SEVERITY_MAP[s]}"' for s in sorted(wanted_sev))
        kql_filters.append(f"| where Severity in~ ({sev_lits})")
    if assigned_to and re.fullmatch(r"[A-Za-z0-9_.@ -]{1,120}", assigned_to.strip()):
        safe_owner = assigned_to.strip().replace('"', "")
        kql_filters.append(f'| where tostring(Owner) contains "{safe_owner}"')

    filter_block = ("\n" + "\n".join(kql_filters)) if kql_filters else ""
    kql = (
        "SecurityIncident\n"
        f"| where TimeGenerated > ago({kql_lb})\n"
        "| summarize arg_max(TimeGenerated, *) by IncidentNumber"
        f"{filter_block}\n"
        "| extend _IsOpen = iff(Status in (\"New\", \"Active\"), 1, 0)\n"
        "| order by _IsOpen desc, IncidentNumber desc\n"
        "| project TimeGenerated, IncidentNumber, IncidentName, Title, Description, Severity, Status, "
        "Classification, ClassificationReason, ClassificationComment, Owner, AlertIds, AdditionalData, "
        "Labels, FirstActivityTime, LastActivityTime, CreatedTime, LastModifiedTime"
    )
    eff_cap = max(1, min(int(limit or 50), 500))
    res = await execute_guarded_kql(
        kql,
        workspace_id=wid,
        timespan=iso_ts,
        max_rows=min(max(50, eff_cap * 2), 500),
        purpose="List Sentinel incidents",
        db=db,
    )
    incidents: list[dict[str, Any]] = []
    source_used = "sentinel_kql"
    if res.get("ok") and res.get("rows") is not None:
        incidents = [_normalize_incident_row(r, wid) for r in (res.get("rows") or [])]
    elif ws and not ws.get("is_demo"):
        arm_rows = await _list_incidents_via_arm(ws, top=max(eff_cap, 100))
        if arm_rows:
            incidents = arm_rows
            source_used = "sentinel_arm"

    # Offline / expired-token resilience: fall back to local SQLite SentinelIncidentCache if live KQL + ARM both failed
    if not incidents and not res.get("ok") and not (ws and ws.get("is_demo")):
        try:
            from datetime import timedelta
            from sqlalchemy import select as sa_select
            from app.core.db import SessionLocal
            from app.incidents.service import _parse_lookback_delta, serialize_cached_incident
            from app.models import SentinelIncidentCache

            cutoff = datetime.now(timezone.utc) - _parse_lookback_delta(lookback)
            async def _load_from_cache(sess: AsyncSession) -> list[dict[str, Any]]:
                rows = (
                    await sess.execute(
                        sa_select(SentinelIncidentCache)
                        .where(
                            SentinelIncidentCache.workspace_id == wid,
                            SentinelIncidentCache.created_time_utc >= cutoff - timedelta(hours=1),
                        )
                        .order_by(SentinelIncidentCache.incident_number.desc())
                        .limit(500)
                    )
                ).scalars().all()
                return [serialize_cached_incident(r) for r in rows]

            if db is not None:
                incidents = await _load_from_cache(db)
            else:
                async with SessionLocal() as tmp_db:
                    incidents = await _load_from_cache(tmp_db)
            if incidents:
                source_used = "local_sqlite_cache"
        except Exception:  # noqa: BLE001
            pass

    if wanted_st:
        incidents = [i for i in incidents if str(i.get("status") or "").lower() in wanted_st]
    if wanted_sev:
        incidents = [i for i in incidents if str(i.get("severity") or "").lower() in wanted_sev]
    if assigned_to:
        needle = assigned_to.strip().lower()
        incidents = [
            i
            for i in incidents
            if needle in str(i.get("owner_upn") or "").lower()
            or needle in str(i.get("assigned_to") or "").lower()
        ]

    sliced = incidents[:eff_cap]
    return {
        "ok": True,
        "workspace_id": wid,
        "source": source_used,
        "count": len(sliced),
        "incidents": sliced,
    }


async def check_watchlists(
    entity_value: str,
    workspace_id: str | None = None,
    *,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Check all active Sentinel Watchlists for ``entity_value``."""
    needle = (entity_value or "").strip()
    if not needle:
        return {"ok": False, "error": "entity_value is required."}
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    if not is_demo:
        from app.sentinel_mcp.schema_index import get_workspace_schemas

        schemas = await get_workspace_schemas(wid, db=db)
        if schemas and not any(s["table_name"].lower() == "watchlist" for s in schemas):
            return {
                "ok": True,
                "workspace_id": wid,
                "entity_value": needle,
                "matched": False,
                "match_count": 0,
                "matches": [],
            }

    wl_active_filter = (
        "| where IsDeleted == false\n"
        if is_demo
        else '| summarize arg_max(TimeGenerated, *) by _DTItemId\n| where _DTItemStatus != "Delete"\n'
    )
    kql = (
        "Watchlist\n"
        f"{wl_active_filter}"
        f"| where SearchKey =~ {_kql_str(needle)} or WatchlistItem has {_kql_str(needle)}"
    )
    res = await execute_guarded_kql(
        kql,
        workspace_id=wid,
        timespan="P90D",
        max_rows=50,
        purpose=f"Watchlist check for {needle}",
        db=db,
    )
    matches: list[dict[str, Any]] = []
    for row in res.get("rows") or []:
        matches.append({
            "watchlist_alias": row.get("WatchlistAlias", ""),
            "watchlist_name": row.get("WatchlistName", ""),
            "search_key": row.get("SearchKey", ""),
            "item": _ensure_obj(row.get("WatchlistItem")),
        })

    # Include any custom Watchlist items added via Demo Mode SOAR
    if (ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID:
        try:
            from app.response.service import list_demo_custom_watchlist_items

            needle_low = needle.lower()
            seen_pairs = {(m["watchlist_alias"], str(m["search_key"]).lower()) for m in matches}
            for item in list_demo_custom_watchlist_items(wid):
                sk = str(item.get("search_key") or "")
                alias = str(item.get("watchlist_alias") or "")
                blob_str = json.dumps(item.get("item") or {}, default=str).lower()
                if (sk.lower() == needle_low or needle_low in blob_str) and (alias, sk.lower()) not in seen_pairs:
                    seen_pairs.add((alias, sk.lower()))
                    matches.append({
                        "watchlist_alias": alias,
                        "watchlist_name": item.get("watchlist_name") or alias,
                        "search_key": sk,
                        "item": item.get("item") or {},
                    })
        except Exception:  # noqa: BLE001
            pass

    return {
        "ok": True,
        "workspace_id": wid,
        "entity_value": needle,
        "matched": bool(matches),
        "match_count": len(matches),
        "matches": matches,
    }


async def check_watchlists_batch(
    entity_values: list[str],
    workspace_id: str | None = None,
    *,
    db: AsyncSession | None = None,
) -> list[dict[str, Any]]:
    """Check all active Sentinel Watchlists for multiple entities in a single KQL query."""
    cleaned = list(dict.fromkeys(v.strip() for v in (entity_values or []) if v and v.strip()))[:60]
    if not cleaned:
        return []
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    if not is_demo:
        from app.sentinel_mcp.schema_index import get_workspace_schemas

        schemas = await get_workspace_schemas(wid, db=db)
        if schemas and not any(s["table_name"].lower() == "watchlist" for s in schemas):
            return []

    quoted_list = ", ".join(_kql_str(v) for v in cleaned)
    has_any_clause = f" or WatchlistItem has_any ({quoted_list})"
    wl_active_filter = (
        "| where IsDeleted == false\n"
        if is_demo
        else '| summarize arg_max(TimeGenerated, *) by _DTItemId\n| where _DTItemStatus != "Delete"\n'
    )
    kql = (
        "Watchlist\n"
        f"{wl_active_filter}"
        f"| where SearchKey in~ ({quoted_list}){has_any_clause}"
    )
    res = await execute_guarded_kql(
        kql,
        workspace_id=wid,
        timespan="P90D",
        max_rows=100,
        purpose=f"Batched Watchlist check ({len(cleaned)} entities)",
        db=db,
    )
    matches: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for row in res.get("rows") or []:
        alias = str(row.get("WatchlistAlias") or "")
        sk = str(row.get("SearchKey") or "")
        sig = (alias, sk.lower())
        if sig in seen_pairs:
            continue
        seen_pairs.add(sig)
        matches.append({
            "watchlist_alias": alias,
            "watchlist_name": row.get("WatchlistName", ""),
            "search_key": sk,
            "item": _ensure_obj(row.get("WatchlistItem")),
        })

    if is_demo:
        try:
            from app.response.service import list_demo_custom_watchlist_items

            needles_low = [c.lower() for c in cleaned]
            for item in list_demo_custom_watchlist_items(wid):
                sk = str(item.get("search_key") or "")
                alias = str(item.get("watchlist_alias") or "")
                blob_str = json.dumps(item.get("item") or {}, default=str).lower()
                if any(nl == sk.lower() or nl in blob_str for nl in needles_low) and (alias, sk.lower()) not in seen_pairs:
                    seen_pairs.add((alias, sk.lower()))
                    matches.append({
                        "watchlist_alias": alias,
                        "watchlist_name": item.get("watchlist_name") or alias,
                        "search_key": sk,
                        "item": item.get("item") or {},
                    })
        except Exception:  # noqa: BLE001
            pass

    return matches


async def get_incident_context(
    incident_number_or_id: str | int,
    workspace_id: str | None = None,
    *,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Assemble full forensic incident context: metadata, alerts, entities, Watchlists, UEBA."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    raw_ref = str(incident_number_or_id or "").strip().lstrip("#")
    if not raw_ref:
        return {"ok": False, "error": "incident_number_or_id is required."}

    if re.fullmatch(r"\d+", raw_ref):
        inc_filter = f"IncidentNumber == {int(raw_ref)}"
    else:
        tail_id = raw_ref.rstrip("/").split("/")[-1]
        inc_filter = f"IncidentName =~ {_kql_str(tail_id)} or Title has {_kql_str(raw_ref)}"

    inc_kql = (
        "SecurityIncident\n"
        "| where TimeGenerated > ago(90d)\n"
        f"| where {inc_filter}\n"
        "| summarize arg_max(TimeGenerated, *) by IncidentNumber"
    )
    inc_res = await execute_guarded_kql(
        inc_kql,
        workspace_id=wid,
        timespan="P90D",
        max_rows=5,
        purpose=f"Fetch incident {raw_ref}",
        db=db,
    )
    rows = inc_res.get("rows") or []
    incident: dict[str, Any] | None = _normalize_incident_row(rows[0], wid) if rows else None

    # Fallback to ARM /incidents on live workspaces when SecurityIncident table lags, errors, or incident is >90d old
    if incident is None and ws and not is_demo:
        target_inc_num = int(raw_ref) if re.fullmatch(r"\d+", raw_ref) else None
        arm_incs = await _list_incidents_via_arm(
            ws,
            top=20 if target_inc_num else 100,
            incident_number=target_inc_num,
        )
        for cand in arm_incs:
            if target_inc_num is not None and int(cand.get("incident_number") or -1) == target_inc_num:
                incident = {"workspace_id": wid, "alert_ids": [], **cand}
                break
            if str(cand.get("incident_id") or "").lower() == raw_ref.lower():
                incident = {"workspace_id": wid, "alert_ids": [], **cand}
                break

    if incident is None:
        if not inc_res.get("ok") and inc_res.get("error"):
            return {
                "ok": False,
                "workspace_id": wid,
                "error": str(inc_res["error"]),
            }
        return {
            "ok": False,
            "workspace_id": wid,
            "error": f"Incident '{incident_number_or_id}' not found in workspace '{wid}'.",
        }

    inc_num = incident["incident_number"]
    alert_ids = incident.get("alert_ids") or []

    # Fetch linked SecurityAlert records (deduplicated by SystemAlertId; only use ExtendedProperties fallback on synthetic demo workspace)
    alert_kql = ""
    if alert_ids:
        quoted_ids = ", ".join(_kql_str(str(a)) for a in alert_ids[:50])
        alert_kql = (
            "SecurityAlert\n"
            "| where TimeGenerated > ago(90d)\n"
            f"| where SystemAlertId in ({quoted_ids})\n"
            "| summarize arg_max(TimeGenerated, *) by SystemAlertId\n"
            "| order by TimeGenerated asc"
        )
    elif is_demo:
        alert_kql = (
            "SecurityAlert\n"
            "| where TimeGenerated > ago(90d)\n"
            f"| where ExtendedProperties has {_kql_str(str(inc_num))}\n"
            "| summarize arg_max(TimeGenerated, *) by SystemAlertId\n"
            "| order by TimeGenerated asc"
        )
    if alert_kql:
        alert_res = await execute_guarded_kql(
            alert_kql,
            workspace_id=wid,
            timespan="P90D",
            max_rows=100,
            max_serialized_bytes=524_288,
            max_cell_chars=32_768,
            purpose=f"Fetch alerts for incident #{inc_num}",
            db=db,
        )
        alerts = alert_res.get("rows") or []
    else:
        alerts = []
    raw_entities, ips, users, hosts, cloud_resources = extract_sentinel_alert_entities(alerts)

    # Enrich live workspace incidents via Sentinel ARM (/alerts for AlertLink & CompromisedEntity,
    # /entities for untruncated host/account/hash graph, and /comments when KQL Comments was empty)
    if ws and not is_demo and incident.get("incident_id"):
        need_arm_comments = not incident.get("comments") and int(incident.get("comments_count") or 0) > 0
        arm_alerts, arm_ents, arm_ips, arm_users, arm_hosts, arm_cloud, arm_comments = (
            await _fetch_arm_incident_alerts_and_entities(
                ws,
                str(incident["incident_id"]),
                include_comments=need_arm_comments or not alerts,
            )
        )
        if arm_comments and not incident.get("comments"):
            incident["comments"] = arm_comments
            incident["comments_count"] = max(int(incident.get("comments_count") or 0), len(arm_comments))
        if not alerts and arm_alerts:
            alerts = arm_alerts
        elif alerts and arm_alerts:
            arm_by_id = {str(a.get("SystemAlertId") or ""): a for a in arm_alerts if a.get("SystemAlertId")}
            for al in alerts:
                aid = str(al.get("SystemAlertId") or "")
                arm_match = arm_by_id.get(aid)
                if arm_match:
                    if arm_match.get("AlertLink") and not al.get("AlertLink"):
                        al["AlertLink"] = arm_match["AlertLink"]
                    if arm_match.get("CompromisedEntity") and not al.get("CompromisedEntity"):
                        al["CompromisedEntity"] = arm_match["CompromisedEntity"]
        if arm_ents:
            # Merge any ARM entities missed by KQL cell truncation (e.g. hosts, accounts, hashes)
            existing_sigs = {
                (str(e.get("Type") or "").lower(), str(e.get("Address") or e.get("UserPrincipalName") or e.get("HostName") or e.get("Value") or e.get("Name") or "").lower())
                for e in raw_entities
            }
            for ae in arm_ents:
                sig = (
                    str(ae.get("Type") or "").lower(),
                    str(ae.get("Address") or ae.get("UserPrincipalName") or ae.get("HostName") or ae.get("Value") or ae.get("Name") or "").lower(),
                )
                if sig[1] and sig not in existing_sigs:
                    existing_sigs.add(sig)
                    raw_entities.append(ae)
                elif sig[0] == "host":
                    # Backfill rich ARM host fields (OS, LastIpAddress, AzureID) onto KQL host stub
                    for existing_e in raw_entities:
                        if str(existing_e.get("Type") or "").lower() == "host" and str(existing_e.get("HostName") or "").lower() == sig[1]:
                            for hk in ("OSFamily", "OSVersion", "LastIpAddress", "LastExternalIpAddress", "AzureID"):
                                if ae.get(hk) and not existing_e.get(hk):
                                    existing_e[hk] = ae[hk]
            for v in arm_ips:
                if v not in ips:
                    ips.append(v)
            for v in arm_users:
                if v not in users:
                    users.append(v)
            for v in arm_hosts:
                if v not in hosts:
                    hosts.append(v)
            for v in arm_cloud:
                if v not in cloud_resources:
                    cloud_resources.append(v)

    # Merge sub-techniques from SecurityAlert ExtendedProperties.MitreTechniques into incident.techniques
    inc_techs = list(incident.get("techniques") or [])
    for al in alerts:
        ext_p = _ensure_obj(al.get("ExtendedProperties"))
        if isinstance(ext_p, dict) and ext_p.get("MitreTechniques"):
            raw_mt = str(ext_p["MitreTechniques"])
            for tok in re.split(r"[;,\s]+", raw_mt):
                clean_tok = tok.strip().strip('[]"')
                if clean_tok.startswith("T") and clean_tok not in inc_techs:
                    inc_techs.append(clean_tok)
    incident["techniques"] = inc_techs

    # Single batched Watchlist probe across all extracted entities (replaces N+1 loop)
    all_probes: list[str] = []
    for candidate in [*ips, *users, *hosts, *cloud_resources]:
        all_probes.append(candidate)
        if "/" in candidate and candidate.startswith("/subscriptions/"):
            leaf = candidate.rstrip("/").split("/")[-1]
            if leaf:
                all_probes.append(leaf)
    watchlist_matches = await check_watchlists_batch(all_probes, workspace_id=wid, db=db)

    # Fetch recent BehaviorAnalytics UEBA anomalies for extracted users & IPs
    ueba_clauses: list[str] = []
    if users:
        q_users = ", ".join(_kql_str(u) for u in users[:20])
        ueba_clauses.append(f"UserPrincipalName in~ ({q_users})")
    if ips:
        q_ips = ", ".join(_kql_str(ip) for ip in ips[:20])
        ueba_clauses.append(f"SourceIPAddress in ({q_ips})")

    ueba_anomalies: list[dict[str, Any]] = []
    if ueba_clauses:
        has_ueba_table = True
        if not is_demo:
            from app.sentinel_mcp.schema_index import get_workspace_schemas

            schemas = await get_workspace_schemas(wid, db=db)
            if schemas:
                has_ueba_table = any(
                    s["table_name"].lower() == "behavioranalytics" and float(s.get("total_gb_14d") or 0) > 0
                    for s in schemas
                )
        if has_ueba_table:
            ueba_kql = (
                "BehaviorAnalytics\n"
                "| where TimeGenerated > ago(14d)\n"
                f"| where ({' or '.join(ueba_clauses)}) and InvestigationPriority >= 3\n"
                "| order by InvestigationPriority desc, TimeGenerated desc"
            )
            ueba_res = await execute_guarded_kql(
                ueba_kql,
                workspace_id=wid,
                timespan="P14D",
                max_rows=25,
                purpose=f"Fetch UEBA anomalies for incident #{inc_num}",
                db=db,
            )
            ueba_anomalies = ueba_res.get("rows") or []

    return {
        "ok": True,
        "workspace_id": wid,
        "incident": incident,
        "alerts": alerts,
        "entities": raw_entities,
        "entity_summary": {
            "ips": ips,
            "users": users,
            "hosts": hosts,
            "cloud_resources": cloud_resources,
        },
        "watchlist_matches": watchlist_matches,
        "ueba_anomalies": ueba_anomalies,
    }
