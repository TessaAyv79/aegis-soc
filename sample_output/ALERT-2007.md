# ALERT-2007 - Distributed password spraying against the VPN gateway

**Category:** bruteforce | **Severity:** medium | **Asset:** VPN-GW-01 | **User:** - | **Case confidence:** 0.99 (almost certainly)

## Known (direct evidence)
- [internal-SIEM] Password spraying: 1,240 failures, 310 accounts, 14 source IPs, 0 successes on VPN-GW-01.

## Assessed (analytic judgement, ICD 203 language)
- [likely, p=0.75] This is a distributed password-spraying campaign through residential proxies; no account has been compromised so far.

## Unknown (intelligence gaps)
- Whether a slower, quieter spraying run succeeded earlier.
- Whether the residential proxies hide a single actor.

## MITRE ATT&CK / ATLAS
- T1110.003
- T1133

## Source evaluation (Admiralty)
| ID | Source | Indicator | Rating |
|---|---|---|---|
| C1 | OSINT-community | 198.51.100.101-114 | C2 (Probably true) |
| C2 | VendorX-TI | 198.51.100.101-114 | B2 (Probably true) |

## Decisions
| Action | Targets | Level | Outcome | Conf. | Risk | Why |
|---|---|---|---|---|---|---|
| block_ip | 198.51.100.101, 198.51.100.102, 198.51.100.103, 198.51.100.1 | 3 | RECOMMEND + APPROVAL (L3) | 0.95 | 0.54 | -> Level 3: batch of 14 targets exceeds circuit-breaker limit 10 |
| create_ticket | case:ALERT-2007 | 4 | AI EXECUTES (L4) | 1.00 | 0.14 | policy ceiling for create_ticket: Level 4 (workflow, tier low, reversible) |

## Guardrail events
- **circuit_breaker** (medium): block_ip on 14 targets escalated to a human (cascading-failure control).

## Hunts (Microsoft Sentinel KQL)
**T1110.003** - If Brute Force: Password Spraying occurred elsewhere, then: password spraying: one ip, many accounts.
```kql
SigninLogs
| where TimeGenerated > ago(1d) and ResultType != 0
| summarize Accounts=dcount(UserPrincipalName), Failures=count() by IPAddress
| where Accounts > 20
```

## Briefs
- **Technical:** ALERT-2007 | ATT&CK: T1110.003, T1133 | indicators: 198.51.100.101 (0.95), 198.51.100.102 (0.95), 198.51.100.103 (0.95), 198.51.100.104 (0.95), 198.51.100.105 (0.95), 198.51.100.106 (0.95), 198.51.100.107 (0.95), 198.51.100.108 (0.95), 198.51.100.109 (0.95), 198.51.100.110 (0.95), 198.51.100.111 (0.95), 198.51.100.112 (0.95), 198.51.100.113 (0.95), 198.51.100.114 (0.95) | hunts: 1 KQL queries | rejected indicators: 0
- **Operational:** Distributed password spraying against the VPN gateway. Case confidence 0.99 (almost certainly). Executed automatically (Level 4): create_ticket. Executed after human approval (Level 3): block_ip. Awaiting human approval: none. Recommended to humans: none.
- **Strategic:** Business risk: an attempt to gain remote access by guessing passwords at scale. Response stayed within the approved AI autonomy policy (max Level 4); high-impact decisions remained with accountable humans.

## Agent reasoning trace
1. **triage-agent** - thought: Who and what is affected? | action: read_asset_inventory | observation: VPN-GW-01 (Remote access gateway (NetScaler ADC/Gateway), IT, criticality 4/5)
2. **enrichment-agent** - thought: How much do I trust 198.51.100.101? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
3. **enrichment-agent** - thought: How much do I trust 198.51.100.102? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
4. **enrichment-agent** - thought: How much do I trust 198.51.100.103? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
5. **enrichment-agent** - thought: How much do I trust 198.51.100.104? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
6. **enrichment-agent** - thought: How much do I trust 198.51.100.105? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
7. **enrichment-agent** - thought: How much do I trust 198.51.100.106? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
8. **enrichment-agent** - thought: How much do I trust 198.51.100.107? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
9. **enrichment-agent** - thought: How much do I trust 198.51.100.108? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
10. **enrichment-agent** - thought: How much do I trust 198.51.100.109? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
11. **enrichment-agent** - thought: How much do I trust 198.51.100.110? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
12. **enrichment-agent** - thought: How much do I trust 198.51.100.111? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
13. **enrichment-agent** - thought: How much do I trust 198.51.100.112? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
14. **enrichment-agent** - thought: How much do I trust 198.51.100.113? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
15. **enrichment-agent** - thought: How much do I trust 198.51.100.114? | action: enrich_indicator | observation: sources=['OSINT-community', 'VendorX-TI'] -> confidence 0.955
16. **attack-agent** - thought: Which techniques explain the evidence? | action: kb.search per telemetry item | observation: ['T1110.003', 'T1133']
17. **hunt-agent** - thought: Where else could this be happening? | action: build hunts | observation: 1 hunt(s)
18. **response-agent** - thought: What is the proportionate response? | action: propose_action | observation: 2 proposal(s): ['block_ip', 'create_ticket']
19. **reporting-agent** - thought: What does each audience need? | action: write briefs | observation: technical / operational / strategic produced
