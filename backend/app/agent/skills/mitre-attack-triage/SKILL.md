---
id: mitre-attack-triage
name: MITRE ATT&CK kill-chain incident triage
description: Triage Sentinel incidents end-to-end by correlating alerts, Watchlists, UEBA, Threat Intelligence, benign scanner baselines, and MITRE ATT&CK stages.
bundles: sentinel.hunting, sentinel.incidents, sentinel.ti, soc.utilities
---
# MITRE ATT&CK kill-chain incident triage

1. Load the full incident bundle with `sentinel_get_incident_context` to gather linked `SecurityAlert` rows, extracted entities (IPs, accounts, hosts, cloud resources), `Watchlist` hits (`VIPUsers`, `CrownJewelAssets`, `AuthorizedScanners`), and `BehaviorAnalytics` UEBA anomalies in one step.
2. Enrich every external IP, domain, URL, or file hash via `sentinel_enrich_ti` and verify subnet boundaries via `soc_cidr_check`. Always rule out benign causes first (for example GreyNoise `riot == true`, `AuthorizedScanners` watchlist membership, or scheduled service roles such as `BackupRole`).
3. Sweep confirmed suspicious indicators across all workspace tables with `sentinel_sweep_indicator` to discover unalerted lateral movement, persistence, or exfiltration stages.
4. Map confirmed attacker actions chronologically to MITRE ATT&CK tactics and techniques using `soc_mitre_lookup` (Reconnaissance -> Initial Access -> Execution -> Credential Access -> Lateral Movement -> Collection / Exfiltration).
5. Conclude with an evidence-backed verdict (`TruePositive`, `BenignPositive`, or `FalsePositive`), blast-radius summary, defanged IOCs (`soc_defang_ioc`), and concrete containment recommendations.
