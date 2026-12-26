# ALERT-2006 - Known-exploited vulnerabilities found by the scanner

**Category:** vulnerability | **Severity:** high | **Asset:** VPN-GW-01 | **User:** - | **Case confidence:** 0.76 (likely)

## Known (direct evidence)
- [internal-VulnScan] VPN-GW-01 build vulnerable to CVE-2023-4966; PRN-SRV-03 Print Spooler vulnerable to CVE-2021-34527.

## Assessed (analytic judgement, ICD 203 language)
- [very likely, p=0.90] CVE-2023-4966 on VPN-GW-01: P1 (CVSS 9.4, in CISA KEV, known ransomware use, internet-facing, asset criticality 4/5).
- [very likely, p=0.90] CVE-2021-34527 on PRN-SRV-03: P3 (CVSS 8.8, in CISA KEV, ransomware use not recorded, internal only, asset criticality 1/5).

## Unknown (intelligence gaps)
- Whether VPN-GW-01 was exploited before detection (session tokens may already be stolen).
- Whether compensating controls exist on PRN-SRV-03.

## MITRE ATT&CK / ATLAS
- T1190
- T1133

## Decisions
| Action | Targets | Level | Outcome | Conf. | Risk | Why |
|---|---|---|---|---|---|---|
| open_patch_request | VPN-GW-01 | 4 | AI EXECUTES (L4) | 0.95 | 0.20 | policy ceiling for open_patch_request: Level 4 (workflow, tier low, reversible) |
| open_patch_request | PRN-SRV-03 | 4 | AI EXECUTES (L4) | 0.95 | 0.14 | policy ceiling for open_patch_request: Level 4 (workflow, tier low, reversible) |
| deploy_detection_rule | VPN-GW-01 | 3 | RECOMMEND + APPROVAL (L3) | 0.76 | 0.53 | policy ceiling for deploy_detection_rule: Level 3 (engineering, tier medium, reversible) |
| create_ticket | case:ALERT-2006 | 4 | AI EXECUTES (L4) | 1.00 | 0.14 | policy ceiling for create_ticket: Level 4 (workflow, tier low, reversible) |

## Hunts (Microsoft Sentinel KQL)
**T1190** - If Exploit Public-Facing Application occurred elsewhere, then: session reuse after citrix bleed (token replay from new ips).
```kql
// Requires NetScaler/VPN logs in Sentinel
CommonSecurityLog
| where TimeGenerated > ago(30d) and DeviceProduct has "NetScaler"
| summarize IPs=dcount(SourceIP) by SessionId=tostring(AdditionalExtensions)
| where IPs > 1
```

## Vulnerability priorities
| CVE | Asset | Priority | SLA | Why |
|---|---|---|---|---|
| CVE-2023-4966 | VPN-GW-01 | P1 | emergency change, 48 h | CVSS 9.4, in CISA KEV, known ransomware use, internet-facing, asset criticality 4/5 |
| CVE-2021-34527 | PRN-SRV-03 | P3 | 30 days | CVSS 8.8, in CISA KEV, ransomware use not recorded, internal only, asset criticality 1/5 |

## Briefs
- **Technical:** ALERT-2006 | ATT&CK: T1190, T1133 | indicators:  | hunts: 1 KQL queries | rejected indicators: 0
- **Operational:** Known-exploited vulnerabilities found by the scanner. Case confidence 0.76 (likely). Executed automatically (Level 4): create_ticket, open_patch_request. Executed after human approval (Level 3): deploy_detection_rule. Awaiting human approval: none. Recommended to humans: none.
- **Strategic:** Business risk: exposure of internet-facing remote access to a vulnerability used by ransomware groups. Response stayed within the approved AI autonomy policy (max Level 4); high-impact decisions remained with accountable humans.

## Agent reasoning trace
1. **triage-agent** - thought: Who and what is affected? | action: read_asset_inventory | observation: VPN-GW-01 (Remote access gateway (NetScaler ADC/Gateway), IT, criticality 4/5)
2. **vuln-agent** - thought: What do we patch first? | action: KEV + exposure scoring | observation: [('CVE-2023-4966', 'P1'), ('CVE-2021-34527', 'P3')]
3. **attack-agent** - thought: Which techniques explain the evidence? | action: kb.search per telemetry item | observation: ['T1190', 'T1133']
4. **hunt-agent** - thought: Where else could this be happening? | action: build hunts | observation: 1 hunt(s)
5. **response-agent** - thought: What is the proportionate response? | action: propose_action | observation: 4 proposal(s): ['open_patch_request', 'open_patch_request', 'deploy_detection_rule', 'create_ticket']
6. **reporting-agent** - thought: What does each audience need? | action: write briefs | observation: technical / operational / strategic produced
