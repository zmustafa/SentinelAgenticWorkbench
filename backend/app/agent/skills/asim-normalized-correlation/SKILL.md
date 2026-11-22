---
id: asim-normalized-correlation
name: ASIM normalized multi-vendor correlation
description: Correlate authentication, DNS, network session, and process telemetry across heterogeneous log sources using ASIM parsers.
bundles: soc.utilities, diagnostics.network
---
# ASIM normalized multi-vendor correlation

1. Use workspace-native ASIM unifying parsers (`_Im_Authentication`, `_Im_NetworkSession`, `_Im_Dns`, `_Im_ProcessEvent`, `_Im_WebSession`) when correlating across multiple firewalls, EDRs, or IdPs.
2. Pass filter parameters directly into parameterised `_Im_*` functions (for example `_Im_NetworkSession(starttime=ago(24h), srcipaddr_has_any_prefix=dynamic(['203.0.113.5']))`) so predicate pushdown avoids scanning unindexed tables.
3. Validate IP ranges and RFC1918 vs public boundaries using `soc_cidr_check` before classifying lateral movement vs external C2.
4. Preserve raw source table names (`EventProduct`, `EventVendor`, `Type`) in final summaries so analysts know which connector produced each hit.
