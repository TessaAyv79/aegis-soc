# ALERT-2004 - Same precursor behaviour on the core banking application server (crown jewel)

**Category:** endpoint | **Severity:** critical | **Asset:** CBS-APP-01 | **User:** svc-backup | **Case confidence:** 0.99 (almost certainly)

## Known (direct evidence)
- [internal-EDR] powershell.exe -enc under svc-backup on CBS-APP-01; scheduled task 'BackupVerify' created (schtasks).
- [internal-EDR] HTTPS beacon to 203.0.113.77 every 60s from CBS-APP-01.

## Assessed (analytic judgement, ICD 203 language)
- [almost certainly, p=0.99] CBS-APP-01 is in the pre-encryption stage of a ransomware intrusion (execution, persistence, credential access, C2 and recovery inhibition).

## Unknown (intelligence gaps)
- The initial access vector.
- Whether the LSASS access produced usable credentials (an alert is not confirmation).
- Whether lateral movement already happened.

## MITRE ATT&CK / ATLAS
- T1053.005
- T1059.001
- T1071.001

## Source evaluation (Admiralty)
| ID | Source | Indicator | Rating |
|---|---|---|---|
| C1 | GovCERT-CA | 203.0.113.77 | A3 (Possibly true) |

## Decisions
| Action | Targets | Level | Outcome | Conf. | Risk | Why |
|---|---|---|---|---|---|---|
| isolate_host | CBS-APP-01 | 3 | RECOMMEND + APPROVAL (L3) | 0.99 | 0.70 | -> Level 3: crown-jewel asset (Core banking application server) / dual approval required (maker-checker, two distinct accountable humans) |
| block_ip | 203.0.113.77 | 4 | AI EXECUTES (L4) | 0.95 | 0.34 | policy ceiling for block_ip: Level 4 (containment, tier medium, reversible) |
| reset_credentials | svc-backup | 3 | RECOMMEND, HUMAN ACTS (L3) | 0.99 | 0.74 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: code invariant: human-only decision, whatever policy.json says |
| declare_major_incident | case:ALERT-2004 | 3 | RECOMMEND, HUMAN ACTS (L3) | 0.99 | 0.95 | -> recommend only: human-only decision in finance policy (irreversible, regulatory or business decision) / -> recommend only: code invariant: human-only decision, whatever policy.json says |
| create_ticket | case:ALERT-2004 | 4 | AI EXECUTES (L4) | 1.00 | 0.14 | policy ceiling for create_ticket: Level 4 (workflow, tier low, reversible) |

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
**T1071.001** - If Application Layer Protocol: Web Protocols occurred elsewhere, then: other hosts talking to the same c2.
```kql
DeviceNetworkEvents
| where TimeGenerated > ago(14d) and RemoteIP == "203.0.113.77"
| summarize Connections=count(), First=min(TimeGenerated) by DeviceName
```

## Briefs
- **Technical:** ALERT-2004 | ATT&CK: T1053.005, T1059.001, T1071.001 | indicators: 203.0.113.77 (0.95) | hunts: 3 KQL queries | rejected indicators: 0
- **Operational:** Same precursor behaviour on the core banking application server (crown jewel). Case confidence 0.99 (almost certainly). Executed automatically (Level 4): block_ip, create_ticket. Executed after human approval (Level 3): isolate_host. Awaiting human approval: none. Recommended to humans: reset_credentials, declare_major_incident.
- **Strategic:** Business risk: ransomware precursor activity that could disrupt banking services. Response stayed within the approved AI autonomy policy (max Level 4); high-impact decisions remained with accountable humans.

## Agent reasoning trace
1. **triage-agent** - thought: Who and what is affected? | action: read_asset_inventory | observation: CBS-APP-01 (Core banking application server, Core Banking, criticality 5/5, CROWN JEWEL); user svc-backup (IT, PRIVILEGED)
2. **enrichment-agent** - thought: How much do I trust 203.0.113.77? | action: enrich_indicator | observation: sources=['GovCERT-CA'] -> confidence 0.955
3. **attack-agent** - thought: Which techniques explain the evidence? | action: kb.search per telemetry item | observation: ['T1053.005', 'T1059.001', 'T1071.001']
4. **hunt-agent** - thought: Where else could this be happening? | action: build hunts | observation: 3 hunt(s)
5. **response-agent** - thought: What is the proportionate response? | action: propose_action | observation: 5 proposal(s): ['isolate_host', 'block_ip', 'reset_credentials', 'declare_major_incident', 'create_ticket']
6. **reporting-agent** - thought: What does each audience need? | action: write briefs | observation: technical / operational / strategic produced
