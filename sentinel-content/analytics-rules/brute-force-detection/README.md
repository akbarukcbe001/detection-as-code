# Brute Force Sign-in Detection

## 1. Overview

| Attribute | Value |
|---|---|
| Rule Name | WIPRO - Multiple Failed Sign-ins from Same IP |
| Rule ID | 6a5c7f20-8d31-4b92-a6e1-93f7c8b2d401 |
| Rule Type | Scheduled Analytics Rule |
| Severity | Medium |
| Status | Available |
| Version | 1.0.0 |
| MITRE Tactic | Credential Access |
| MITRE Technique | T1110 - Brute Force |
| Data Source | Microsoft Entra ID Sign-in Logs |
| Table | SigninLogs |
| Query Frequency | 5 minutes |
| Query Period | 1 hour |

## 2. Detection Objective

Identify potential brute-force password attacks by detecting repeated failed sign-in attempts against the same user account from a single source IP address.

The detection helps security analysts identify suspicious authentication activity that may indicate password guessing or automated login attempts.

## 3. Detection Logic

The analytics rule:

1. Reads Microsoft Entra ID sign-in events from SigninLogs.
2. Filters failed authentication attempts.
3. Excludes events without a user principal name or source IP address.
4. Groups events by user account, source IP and application.
5. Counts failed sign-in attempts within the one-hour lookback period.
6. Generates a detection result when the count reaches 10 or more.

## 4. Detection Threshold

| Parameter | Configuration |
|---|---|
| Failed sign-in threshold | 10 |
| Query execution frequency | 5 minutes |
| Query lookback period | 1 hour |
| Grouping | User account + Source IP + Application |
| Trigger condition | Greater than 0 matching results |

## 5. Required Data Sources

Microsoft Entra ID sign-in logs must be connected to the Log Analytics workspace.

Required table:

- SigninLogs

Required fields include:

- TimeGenerated
- UserPrincipalName
- IPAddress
- ResultType
- ResultDescription
- AppDisplayName

## 6. Entity Mapping

| Sentinel Entity | Identifier | Query Column |
|---|---|---|
| Account | Name | Account |
| IP | Address | IPAddress |

## 7. MITRE ATT&CK Mapping

- Tactic: Credential Access
- Technique: T1110 - Brute Force

## 8. Repository Files

| File | Purpose |
|---|---|
| analytic-rule.yaml | Analytics rule metadata and deployment configuration |
| query.kql | KQL detection logic |
| README.md | Detection documentation |

## 9. Validation Requirements

Before deployment, the content must pass:

- YAML syntax validation.
- Analytics rule metadata schema validation.
- KQL syntax validation.
- Required metadata validation.
- Unique rule ID validation.
- Data source dependency validation.
- Deployment template validation.

## 10. Functional Testing

Test scenarios:

| Scenario | Expected Result |
|---|---|
| 5 failed sign-ins from one IP/account | No detection |
| 10 failed sign-ins from one IP/account | Detection |
| 15 failed sign-ins from one IP/account | Detection |
| 10 failed sign-ins from different IPs | No detection for any individual IP group |
| 10 successful sign-ins | No detection |

## 11. Limitations

- Detects repeated failures from the same IP and account combination.
- Distributed brute-force attempts across multiple IPs may not be detected by this rule.
- Password spraying across multiple accounts requires a separate detection.
- Detection depends on Microsoft Entra ID sign-in log availability and ingestion.
- Query execution frequency and lookback period can result in overlapping detections.

## 12. Deployment

Deployment is managed through the Detection-as-Code GitHub Actions workflow.

The workflow must validate the content, resolve the referenced KQL file, package the rule into the supported Microsoft Sentinel deployment format and deploy it to the approved workspace.

## 13. Ownership

Maintained by: Wipro MDR Cyberdefence Practice

Repository: detection-as-code

Content Category: Analytics Rules
