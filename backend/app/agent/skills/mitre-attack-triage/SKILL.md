---
id: mitre-attack-triage
name: MITRE ATT&CK kill-chain incident triage
description: Triage Sentinel incidents end-to-end by correlating alerts, Watchlists, UEBA, Threat Intelligence, benign scanner baselines, and MITRE ATT&CK stages.
bundles: sentinel.hunting, sentinel.incidents, sentinel.ti, sentinel.aws, sentinel.endpoint, soc.utilities
---
# MITRE ATT&CK kill-chain incident triage

1. Load the full incident bundle with `sentinel_get_incident_context` AND inspect detection logic + historical TP/BP/FP precision with `sentinel_get_analytics_rule` in parallel.
2. Batch-enrich all external IPs, domains, URLs, and hashes via `sentinel_enrich_ti(indicators=[...])` and `sentinel_check_watchlists(indicators=[...])`, and use `sentinel_profile_aws_principal` (for AWS IAM alerts) or `sentinel_reconstruct_host_timeline` (for VM/endpoint alerts). Always rule out benign causes first (GreyNoise `riot == true`, `AWS_Lambda` managed runtimes, `AuthorizedScanners` watchlists, or scheduled service roles).
3. Sweep confirmed suspicious indicators across all workspace tables with `sentinel_sweep_indicator` to discover unalerted lateral movement, persistence, or exfiltration stages.
4. Map confirmed attacker actions chronologically to MITRE ATT&CK tactics and techniques using `soc_mitre_lookup` (Reconnaissance -> Initial Access -> Execution -> Credential Access -> Lateral Movement -> Collection / Exfiltration).
5. Conclude with an evidence-backed verdict (`TruePositive`, `BenignPositive`, or `FalsePositive`), blast-radius summary, defanged IOCs (`soc_defang_ioc`), and concrete containment recommendations.
