# ALERT-2001 - Credential-phishing campaign against Retail Banking

**Category:** phishing | **Severity:** medium | **Asset:** MAIL-GW-01 | **User:** m.ross | **Case confidence:** 0.99 (almost certainly)

## Known (direct evidence)
- [internal-EmailGW] 15 recipients in Retail Banking received the message between 09:05 and 09:11. URL detonation: credential-harvest page imitating a Microsoft 365 sign-in.
- [internal-SIEM] Proxy logs: no successful HTTP requests to secure-mailbox-verify.example from any Northbridge host in the last 24h.

## Assessed (analytic judgement, ICD 203 language)
- [almost certainly, p=0.99] Targeted credential-phishing campaign against 15 Retail Banking recipients; infrastructure attributed by GovCERT-CA and FinISAC peers.
- [likely, p=0.75] No user reached the phishing site through the corporate proxy; credential compromise is unlikely but cannot be excluded for off-network devices.

## Unknown (intelligence gaps)
- Whether any recipient entered credentials from a device not covered by the proxy (e.g., a personal phone).
- Whether the same infrastructure targeted staff through other channels (SMS, personal email).

## MITRE ATT&CK / ATLAS
- T1566.002

## Source evaluation (Admiralty)
| ID | Source | Indicator | Rating |
|---|---|---|---|
| C1 | GovCERT-CA | secure-mailbox-verify.example | A2 (Probably true) |
| C2 | FinISAC-share | secure-mailbox-verify.example | B2 (Probably true) |

## Decisions
| Action | Targets | Level | Outcome | Conf. | Risk | Why |
|---|---|---|---|---|---|---|
| quarantine_email | campaign:it-support@secure-mailbox-verify.example | 4 | AI EXECUTES (L4) | 0.99 | 0.14 | policy ceiling for quarantine_email: Level 4 (containment, tier low, reversible) |
| block_domain | secure-mailbox-verify.example | 4 | AI EXECUTES (L4) | 0.99 | 0.32 | policy ceiling for block_domain: Level 4 (containment, tier medium, reversible) |
| block_url | https://secure-mailbox-verify.example/m365/login | 4 | AI EXECUTES (L4) | 0.99 | 0.32 | policy ceiling for block_url: Level 4 (containment, tier medium, reversible) |
| create_ticket | case:ALERT-2001 | 4 | AI EXECUTES (L4) | 1.00 | 0.14 | policy ceiling for create_ticket: Level 4 (workflow, tier low, reversible) |

## Hunts (Microsoft Sentinel KQL)
**T1566.002** - If Phishing: Spearphishing Link occurred elsewhere, then: who received the lure and who clicked it.
```kql
EmailEvents
| where TimeGenerated > ago(7d) and SenderFromDomain =~ "secure-mailbox-verify.example"
| join kind=leftouter (UrlClickEvents | where Url has "secure-mailbox-verify.example") on NetworkMessageId
| project TimeGenerated, RecipientEmailAddress, Subject, Url
```

## Briefs
- **Technical:** ALERT-2001 | ATT&CK: T1566.002 | indicators: secure-mailbox-verify.example (0.99), https://secure-mailbox-verify.example/m365/login (0.99) | hunts: 1 KQL queries | rejected indicators: 0
- **Operational:** Credential-phishing campaign against Retail Banking. Case confidence 0.99 (almost certainly). Executed automatically (Level 4): block_domain, block_url, create_ticket, quarantine_email. Executed after human approval (Level 3): none. Awaiting human approval: none. Recommended to humans: none.
- **Strategic:** Business risk: credential theft attempt against customer-facing staff. Response stayed within the approved AI autonomy policy (max Level 4); high-impact decisions remained with accountable humans.

## Agent reasoning trace
1. **triage-agent** - thought: Who and what is affected? | action: read_asset_inventory | observation: MAIL-GW-01 (Secure email gateway, IT, criticality 3/5); user m.ross (Retail Banking)
2. **enrichment-agent** - thought: How much do I trust secure-mailbox-verify.example? | action: enrich_indicator | observation: sources=['FinISAC-share', 'GovCERT-CA'] -> confidence 0.99
3. **attack-agent** - thought: Which techniques explain the evidence? | action: kb.search per telemetry item | observation: ['T1566.002']
4. **phishing-agent** - thought: Did anyone click? | action: read_email + proxy evidence | observation: no proxy hits
5. **hunt-agent** - thought: Where else could this be happening? | action: build hunts | observation: 1 hunt(s)
6. **response-agent** - thought: What is the proportionate response? | action: propose_action | observation: 4 proposal(s): ['quarantine_email', 'block_domain', 'block_url', 'create_ticket']
7. **reporting-agent** - thought: What does each audience need? | action: write briefs | observation: technical / operational / strategic produced
