# Microsoft Sentinel & KQL Security Operations Lab

KQL I've written for Microsoft Sentinel and Defender XDR: analytics rules, hunting queries, watchlists, a couple of playbooks and a workbook. Mostly identity, email and endpoint stuff since that's what most of the alerts are.

Started this while studying for SC-200 and kept adding to it. The workspace has Entra ID, Office 365, Defender XDR and a TI feed connected.

## Analytics rules

| # | Rule | MITRE ATT&CK | Tables |
|---|---|---|---|
| 01 | Password spray against Entra ID | T1110.003 | SigninLogs |
| 02 | Brute force followed by successful sign-in | T1110, T1078 | SigninLogs |
| 03 | MFA fatigue (push bombing) | T1621 | SigninLogs |
| 04 | Suspicious inbox rule (forward, delete, hide) | T1114.003, T1564.008 | OfficeActivity |
| 05 | Encoded PowerShell, with the payload decoded for the analyst | T1059.001, T1027 | DeviceProcessEvents |
| 06 | VIP sign-in from a new country | T1078.004 | SigninLogs + watchlist |

Each `.kql` file starts with a header giving the description, ATT&CK mapping, severity, schedule and entity mappings to use when creating the scheduled rule.

## Threat hunting

`hunting/hunting_queries.kql` holds hypothesis-driven hunts:

| Hunt | Hypothesis |
|---|---|
| H1 | Rare binaries in user-writable paths connecting out |
| H2 | LOLBins with public network activity |
| H3 | Impossible travel, excluding corporate egress IPs |
| H4 | Clicks on emails later flagged as phishing |
| H5 | OAuth consent grants with high-risk permissions |
| H6 | Sign-ins from IPs in the threat intelligence table (MISP / OpenCTI feeds) |

## Watchlists

| Watchlist | Used by |
|---|---|
| `VIPUsers` | Rule 06 |
| `CorporateEgressIPs` | Hunt H3 |
| `ApprovedLLMModels` | LLM-06 in the `llm-threat-detection-lab` repository |

Sample files use test accounts and documentation IP ranges.

## Automation and workbooks

- `automation/README.md`: automation rules and two playbooks (VirusTotal IP enrichment; session revocation for a compromised user, kept manual).
- `workbooks/soc_overview.kql`: SOC overview tiles, including incidents by severity, mean time to close, and false-positive rate per analytics rule.

## Dashboard

A browser dashboard for incident quality: incidents per day by severity, how closed incidents were classified, and a per-rule table of false-positive rate and median time to close that flags rules to tune. Load a CSV export of `SecurityIncident` or try it with synthetic demo data.

- Live demo: https://mourafik07.github.io/sentinel-dashboard/?demo
- Source: [mourafik07.github.io/sentinel-dashboard](https://github.com/mourafik07/mourafik07.github.io/tree/main/sentinel-dashboard)

## Incident investigations

`investigations/TEMPLATE.md` is the structure I use for writing up incidents across Sentinel, Defender XDR and Entra ID (Advanced Hunting, UEBA, threat intel). Write-ups go in the same folder.

## How to deploy a rule

1. Sentinel → **Analytics** → **Create** → **Scheduled query rule**.
2. Paste the query; set frequency, lookback and severity from the file header.
3. Map entities (Account, IP, Host) as listed in the header.
4. Enable grouping of alerts into incidents by entity, 5-hour window.
5. Test against historical data with the **Test with current data** view before enabling.

## License

MIT
