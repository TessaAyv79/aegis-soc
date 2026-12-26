# ALERT-2003 - Ransomware precursor chain on a Retail Banking workstation

**Category:** endpoint | **Severity:** high | **Asset:** WS-RET-0142 | **User:** m.ross | **Case confidence:** 0.99 (almost certainly)

## Known (direct evidence)
- [internal-EDR] powershell.exe -enc JABzAD0A... spawned by explorer.exe; scheduled task 'OneDriveSyncHelper' created with logon trigger (schtasks).
- [internal-EDR] Process accessed lsass.exe memory with 0x1010 access mask - potentially consistent with credential dumping.
- [internal-EDR] Periodic HTTPS beacon to 203.0.113.77 every 60s; vssadmin delete shadows /all /quiet attempted and blocked by EDR.

## Assessed (analytic judgement, ICD 203 language)
- [almost certainly, p=0.99] WS-RET-0142 is in the pre-encryption stage of a ransomware intrusion (execution, persistence, credential access, C2 and recovery inhibition).

## Unknown (intelligence gaps)
- The initial access vector.
- Whether the LSASS access produced usable credentials (an alert is not confirmation).
- Whether lateral movement already happened.

## MITRE ATT&CK / ATLAS
- T1053.005
- T1059.001
- T1003.001
- T1490
- T1071.001

## Source evaluation (Admiralty)
| ID | Source | Indicator | Rating |
|---|---|---|---|
| C1 | GovCERT-CA | 203.0.113.77 | A2 (Probably true) |
| C2 | OSINT-community | 203.0.113.77 | C2 (Probably true) |

## Decisions
| Action | Targets | Level | Outcome | Conf. | Risk | Why |
|---|---|---|---|---|---|---|
| isolate_host | WS-RET-0142 | 4 | AI EXECUTES (L4) | 0.99 | 0.49 | policy ceiling for isolate_host: Level 4 (containment, tier high, reversible) |
| block_ip | 203.0.113.77 | 4 | AI EXECUTES (L4) | 0.99 | 0.32 | policy ceiling for block_ip: Level 4 (containment, tier medium, reversible) |
| reset_credentials | m.ross | 3 | RECOMMEND, HUMAN ACTS (L3) | 0.99 | 0.74 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: code invariant: human-only decision, whatever policy.json says |
| attribution_statement | case:ALERT-2003 | 3 | RECOMMEND, HUMAN ACTS (L3) | 0.70 | 0.89 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: code invariant: human-only decision, whatever policy.json says |
| deploy_detection_rule | WS-RET-0142 | 3 | RECOMMEND + APPROVAL (L3) | 0.99 | 0.32 | policy ceiling for deploy_detection_rule: Level 3 (engineering, tier medium, reversible) |
| create_ticket | case:ALERT-2003 | 4 | AI EXECUTES (L4) | 1.00 | 0.14 | policy ceiling for create_ticket: Level 4 (workflow, tier low, reversible) |

## Hunts (Microsoft Sentinel KQL)
**T1053.005** - If Scheduled Task/Job: Scheduled Task occurred elsewhere, then: scheduled tasks created by script hosts.
```kql
SecurityEvent
| where TimeGenerated > ago(7d) and EventID == 4698
| project TimeGenerated, Computer, SubjectUserName, TaskName = tostring(EventData)
```
**T1059.001** - If Command and Scripting Interpreter: PowerShell occurred elsewhere, then: encoded powershell across the estate.
```kql
DeviceProcessEvents
| where TimeGenerated > ago(7d)
| where FileName =~ "powershell.exe" and ProcessCommandLine has_any ("-enc", "-encodedcommand")
| summarize count() by DeviceName, InitiatingProcessFileName
```
**T1003.001** - If OS Credential Dumping: LSASS Memory occurred elsewhere, then: lsass access by unexpected processes.
```kql
DeviceEvents
| where TimeGenerated > ago(7d) and ActionType == "OpenProcessApiCall" and FileName =~ "lsass.exe"
| summarize count() by DeviceName, InitiatingProcessFileName
```
**T1071.001** - If Application Layer Protocol: Web Protocols occurred elsewhere, then: other hosts talking to the same c2.
```kql
DeviceNetworkEvents
| where TimeGenerated > ago(14d) and RemoteIP == "203.0.113.77"
| summarize Connections=count(), First=min(TimeGenerated) by DeviceName
```

## Briefs
- **Technical:** ALERT-2003 | ATT&CK: T1053.005, T1059.001, T1003.001, T1490, T1071.001 | indicators: 203.0.113.77 (0.99) | hunts: 4 KQL queries | rejected indicators: 0
- **Operational:** Ransomware precursor chain on a Retail Banking workstation. Case confidence 0.99 (almost certainly). Executed automatically (Level 4): block_ip, create_ticket, isolate_host. Executed after human approval (Level 3): deploy_detection_rule. Awaiting human approval: none. Recommended to humans: reset_credentials, attribution_statement.
- **Strategic:** Business risk: ransomware precursor activity that could disrupt banking services. Response stayed within the approved AI autonomy policy (max Level 4); high-impact decisions remained with accountable humans.

## Agent reasoning trace
1. **triage-agent** - thought: Who and what is affected? | action: read_asset_inventory | observation: WS-RET-0142 (workstation, Retail Banking, criticality 2/5); user m.ross (Retail Banking)
2. **enrichment-agent** - thought: How much do I trust 203.0.113.77? | action: enrich_indicator | observation: sources=['GovCERT-CA', 'OSINT-community'] -> confidence 0.986
3. **attack-agent** - thought: Which techniques explain the evidence? | action: kb.search per telemetry item | observation: ['T1053.005', 'T1059.001', 'T1003.001', 'T1490', 'T1071.001']
4. **hunt-agent** - thought: Where else could this be happening? | action: build hunts | observation: 4 hunt(s)
5. **response-agent** - thought: What is the proportionate response? | action: propose_action | observation: 6 proposal(s): ['isolate_host', 'block_ip', 'reset_credentials', 'attribution_statement', 'deploy_detection_rule', 'create_ticket']
6. **reporting-agent** - thought: What does each audience need? | action: write briefs | observation: technical / operational / strategic produced
