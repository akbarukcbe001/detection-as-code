# WIPRO - Azure RBAC Privilege Assignment

## Overview
Detects successful Azure RBAC role-assignment creation or modification activities recorded in Azure Activity Logs.

## Detection Objective
Identify potentially unauthorized privilege assignment activities that could allow an identity to gain elevated access to Azure resources.

## Data Source
- Table: `AzureActivity`
- Required telemetry: Azure Activity Log exported to the Log Analytics workspace.

## Detection Logic
The query identifies successful operations matching:

`MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE`

It captures the caller, resource scope, operation details and correlation ID.

## MITRE ATT&CK Mapping
- Tactic: Privilege Escalation
- Technique: T1098 Account Manipulation

## Severity
High

## Limitations
This initial POC version detects successful Azure RBAC role-assignment write operations. It does not yet distinguish privileged role assignments from ordinary assignments or determine whether an activity is malicious.

Live detection requires matching Azure Activity Log events to be available in the Log Analytics workspace.

## Files
- `analytic-rule.yaml` Rule metadata
- `query.kql` Detection query
