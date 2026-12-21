# Automation

## Automation rules

| Name | Trigger | Condition | Actions |
|---|---|---|---|
| Tag and assign identity incidents | Incident created | Analytics rule name contains "sign-in", "MFA", "spray" | Add tag `identity`; assign to the L1 queue; set severity from the rule |
| Close known simulation activity | Incident created | Entity IP in `LabSimulationIPs` watchlist | Close as *Benign Positive - Suspicious but expected*; add comment |
| Run IP enrichment | Incident created | Incident contains an IP entity | Run playbook `Enrich-IP-VirusTotal` |

## Playbook: Enrich-IP-VirusTotal (Logic App)

**Trigger:** Microsoft Sentinel incident

**Steps:**
1. *Entities - Get IPs* from the incident.
2. *For each* IP: call the VirusTotal connector **Get an IP report**.
3. Build a comment: malicious / suspicious engine counts, country, AS owner, last analysis date.
4. *Add comment to incident* with the summary table.
5. *Condition*: if malicious count ≥ 5, *Update incident* severity to High and add tag `vt-malicious`.

**Permissions:** the Logic App's managed identity needs the **Microsoft Sentinel Responder** role on the workspace resource group.

## Playbook: Revoke-Sessions-Compromised-User

**Trigger:** manual, from an incident (analyst decides)

**Steps:**
1. Get the Account entity.
2. Microsoft Graph: `POST /users/{id}/revokeSignInSessions`.
3. Microsoft Graph: set `accountEnabled = false` (optional branch, requires approval).
4. Add comment to the incident with the actions taken and timestamp.

Kept manual on purpose: disabling an account has business impact, so a person makes the call.
