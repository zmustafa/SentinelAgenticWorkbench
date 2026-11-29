---
id: sentinel-kql-hunting
name: Sentinel KQL threat hunting
description: Author schema-verified, time-bounded KQL threat hunts and multi-table IOC sweeps across Microsoft Sentinel Analytics tables without full-table scans.
bundles: sentinel.hunting, sentinel.endpoint, sentinel.aws, soc.utilities, entra.audit
---
# Sentinel KQL threat hunting

1. Start open-ended indicator hunts with `sentinel_sweep_indicator` (supports batch `indicators=[...]`) instead of `search *` so every populated `Analytics`-tier table is swept using exact schema column roles (`SrcIpAddr`, `IPAddress`, `RemoteIP`, `SourceIpAddress`, `CallerIpAddress`) without scanning `Basic` logs.
2. Prefer 1-call compound forensic tools before writing manual multi-table KQL loops: `sentinel_reconstruct_host_timeline` for single-host timelines + nested Base64/gzip payload decoding, `sentinel_hunt_fleet_command` for fleet-wide VM process/CLI hunts with AMA/Qualys noise filtering, `sentinel_profile_aws_principal` for AWS IAM Role / Access Key behavioral profiling, and `sentinel_plan_basic_log_query` before slicing `Basic`/`Auxiliary` tables.
3. Call `sentinel_search_tables` (and `sentinel_inspect_table_sample` for unfamiliar `dynamic` JSON columns or custom `_CL` tables) before authoring bespoke KQL in `sentinel_query_kql`.
3. Anchor every query on an explicit `TimeGenerated` filter (`| where TimeGenerated > ago(...)`) before applying string, regex, or `parse_json()` operators.
4. Prefer case-insensitive equality (`=~`, `in~`) and token operators (`has`, `has_any`) over substring `contains` or `matches regex` wherever possible.
5. Separate interactive sign-ins (`SigninLogs`) from non-interactive token refreshes (`AADNonInteractiveUserSignInLogs`) and correlate with `BehaviorAnalytics` UEBA priority and `sentinel_check_watchlists` / `sentinel_enrich_ti`.
6. Defang external malicious indicators with `soc_defang_ioc` and map observed TTPs with `soc_mitre_lookup`.
