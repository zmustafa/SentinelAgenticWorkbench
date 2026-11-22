---
id: sentinel-kql-hunting
name: Sentinel KQL threat hunting
description: Author efficient, time-bounded KQL threat hunts across Microsoft Sentinel Analytics tables without full-table scans.
bundles: soc.utilities, entra.audit
---
# Sentinel KQL threat hunting

1. Always anchor every query on an explicit `TimeGenerated` filter (`| where TimeGenerated >= ago(...)`) before applying string, regex, or `parse_json()` operators.
2. Prefer case-insensitive equality (`=~`, `in~`) and token operators (`has`, `has_any`) over substring `contains` or `matches regex` wherever possible.
3. Project only needed forensic columns (`TimeGenerated`, `UserPrincipalName`, `IPAddress`, `AppDisplayName`, `OperationName`, `ResultType`, `CorrelationId`) before joining across large tables.
4. Separate interactive sign-ins (`SigninLogs`) from non-interactive token refreshes (`AADNonInteractiveUserSignInLogs`) and workload sign-ins (`AADServicePrincipalSignInLogs`).
5. Defang external malicious indicators with `soc_defang_ioc` and map observed TTPs with `soc_mitre_lookup`.
