# Incident: <title>

| | |
|---|---|
| **Incident number** | |
| **Analytics rule** | |
| **Entities** | Account / IP / Host |
| **ATT&CK** | |
| **Classification** | True Positive / Benign Positive / False Positive |

## Timeline

| Time (UTC) | Source | Event |
|---|---|---|
| | SigninLogs | |
| | Defender XDR | |

## Investigation steps and queries

1. **Sign-in review**: locations, devices, Conditional Access result.
   ```kql
   SigninLogs | where UserPrincipalName == "<upn>" | where TimeGenerated > ago(7d)
   | project TimeGenerated, IPAddress, LocationDetails, AppDisplayName, ResultType, ConditionalAccessStatus
   ```
2. **UEBA**: `BehaviorAnalytics` anomalies for the user.
3. **Threat intelligence**: IP reputation (VirusTotal, ThreatIntelligenceIndicator).
4. **Post-compromise activity**: inbox rules, OAuth consents, file downloads, device alerts.

## Findings

## Response actions

## Lessons learned / detection changes
