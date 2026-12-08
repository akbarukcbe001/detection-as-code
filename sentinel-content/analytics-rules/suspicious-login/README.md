# WIPRO - Suspicious Login Activity

## Overview
Detects successful sign-ins from an IP address associated with repeated failed sign-in attempts against the same user account.

## Detection Objective
Identify potentially compromised accounts where repeated authentication failures are followed by a successful sign-in from the same source IP address.

## Data Source
- Table: `SigninLogs`
- Required connector: Microsoft Entra ID

## Detection Logic
The query:
1. Identifies failed sign-in attempts within the previous hour.
2. Groups failures by user account and source IP address.
3. Selects combinations with at least five failures.
4. Matches successful sign-ins from the same account and IP address.
5. Returns the account, IP address, application and failure count.

## MITRE ATT&CK Mapping
- Tactics: Initial Access, Credential Access
- Technique: T1078 - Valid Accounts

## Severity
High

## Limitations
Live detection requires Entra ID sign-in telemetry in the `SigninLogs` table. The current POC workspace does not have this telemetry available, so deployment can be demonstrated independently of live alert generation.

## Files
- `analytic-rule.yaml` - Rule metadata
- `query.kql` - Detection query
