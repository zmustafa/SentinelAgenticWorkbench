---
id: aws-cloud-forensics
name: AWS VPC, GuardDuty, and CloudTrail forensics in Sentinel
description: Reconstruct EC2 network intrusion, IMDSv1 credential theft, STS role replay, Secrets Manager harvesting, and S3 exfiltration across Sentinel multi-cloud tables.
bundles: sentinel.hunting, sentinel.ti, soc.utilities
---
# AWS VPC, GuardDuty, and CloudTrail forensics in Sentinel

1. Resolve target AWS IPs, ENIs (`eni-*`), EC2 instances (`i-*`), or IAM role ARNs (`arn:aws:iam::*:role/*`) using `sentinel_resolve_asset` and `sentinel_check_watchlists` to identify workload owners and Crown Jewel status.
2. Inspect `AWSVPCFlow` bounded by `TimeGenerated` to distinguish port-scan probes (`Action == "REJECT"`) from established sessions (`Action == "ACCEPT"`), summarizing `Packets`, `sum(Bytes)`, and `DstPortNumber` per `SrcIpAddr` and `InterfaceId`.
3. Pivot onto endpoint telemetry (`DeviceProcessEvents`, `DeviceNetworkEvents`) on the target host for SSRF or RCE indicators such as `curl` / `wget` requests to the cloud metadata service (`169.254.169.254/latest/meta-data/iam/security-credentials/`).
4. Query `AWSCloudTrail` for temporary STS credentials (`ASIA...`) and `AssumedRole` calls originating from external IPs (`SourceIpAddress`), focusing on `GetCallerIdentity`, `ListBuckets`, `GetSecretValue`, `GetObject`, and denied IAM escalation (`ErrorCode == "AccessDenied"`).
5. Check whether secrets retrieved from AWS Secrets Manager bridge into Microsoft Entra ID (`SigninLogs`, `AADNonInteractiveUserSignInLogs`) or Azure Key Vault (`AzureDiagnostics` `SecretGet`) to uncover cross-cloud lateral movement.
