---
id: aws-cloudtrail-sentinel
name: AWS CloudTrail and VPC investigation in Sentinel
description: Investigate IAM credential abuse, STS AssumeRole chains, S3 data access, and VPC Flow anomalies ingested into Microsoft Sentinel.
bundles: soc.utilities, entra.roles
---
# AWS CloudTrail and VPC investigation in Sentinel

1. Query `AWSCloudTrail` bounded by `TimeGenerated` and pivot on `UserIdentityArn`, `UserIdentityAccessKeyId`, `SourceIpAddress`, and `SessionMfaAuthenticated`.
2. Trace `AssumeRole` chains via `RecipientAccountId`, `RequestParameters`, and `ResponseElements` temporary access keys (`ASIA...`) to follow cross-account lateral movement.
3. Highlight high-risk control-plane mutations: `CreateAccessKey`, `AttachUserPolicy`, `PutRolePolicy`, `StopLogging`, `DeleteTrail`, `ModifySnapshotAttribute`, and `PutBucketPolicy`.
4. Correlate `SourceIpAddress` against Entra `SigninLogs` when federated SSO roles (`AssumeRoleWithSAML` / `AssumeRoleWithWebIdentity`) were used.
