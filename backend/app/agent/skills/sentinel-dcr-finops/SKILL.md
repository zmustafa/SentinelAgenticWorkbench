---
id: sentinel-dcr-finops
name: Sentinel ingestion FinOps and DCR optimization
description: Diagnose Log Analytics billable volume spikes, identify low-value Zombie Tables, and design safe DCR KQL transformations.
bundles: azure.monitoring, soc.utilities
---
# Sentinel ingestion FinOps and DCR optimization

1. Attribute billable ingestion using the `Usage` table (`where IsBillable == true | summarize BillableGB = sum(Quantity) / 1000.0 by DataType`).
2. Cross-reference high-volume tables against active Sentinel Analytics Rules and hunting queries before recommending tier changes (Analytics vs Basic vs Auxiliary) or DCR filtering.
3. Never drop security-critical audit events (authentication failures, privilege changes, audit-log tampering); target noisy benign heartbeat, debug, or duplicate firewall chatter first.
4. Provide exact KQL transformation snippets (`source | where ...`) and estimated monthly GB savings alongside detection-impact caveats.
