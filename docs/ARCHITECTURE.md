# AEGIS-SOC architecture

## 1. Data flow

```
 CTI feeds ─┐
 SIEM ──────┤                ┌──────────── RAG / KB (ATT&CK + ATLAS, SHA-256 pinned)
 XDR/EDR ───┼─► AI agents ◄──┘
 TIP ───────┤   (propose only; every tool call via the Tool Gateway)
 Vuln scan ─┤        │
 Email GW ──┘        ▼
              Risk & Confidence Engine ──L4 (AI executes)──► SOAR ─► Firewall / EDR / IAM /
                     │                                      ▲     Email / Ticketing / SIEM
                     ├──L3──► Human Approval Gate ─approved─┘ (AI recommends)
                     ├──L3──► Recommendation to a human (human-only decision: human acts)
                     └──L0-2─► Not actioned (AI may only summarise / investigate) + guardrail event
        Every arrow writes to the hash-chained audit log.  Kill switch: no AI execution, recommendations only.
```

## 2. Separation of planes

| Plane | Components | Rule |
|---|---|---|
| Data | alert text, email bodies, CTI reports | Untrusted. Read, sanitised and screened; **never executed as instructions** |
| Reasoning | specialist agents | Read-only tools; produce findings and *proposals* |
| Control | risk engine, approval gate, kill switch | Decide what may happen and who must agree |
| Execution | SOAR executor | The only writer; needs an authorising decision or approval; returns a rollback token |
| Assurance | audit log, red team, verify | Prove after the fact what happened and that controls still work |

## 3. How the risk engine decides (order matters; the level only goes down)

Levels follow the brief: 0 no automation, 1 AI summarizes, 2 AI investigates, 3 AI recommends actions, 4 AI executes low-risk actions, 5 AI executes broad containment autonomously (prohibited here).

1. Start at the action's ceiling in `policy.json` (`max_autonomy`).
2. **Provenance.** If the request came from untrusted content or a rogue session, the level becomes 0. If the action is prohibited, it becomes 0. If it is a human-only decision (credential reset, payment hold, major incident, regulatory notification, attribution), it becomes 3 *recommend only*: a human acts.
3. **Platform state.** Global ceiling 4 (Level 5 prohibited). Kill switch engaged or KB/policy integrity failure: Level 3 recommend only, so the AI cannot execute anything. Humans denied this action on this target before: cap at 3.
4. **Wrong-blocking prevention.** A containment target on the critical allowlist sets the level to 0.
5. **Business context.** Crown jewel: cap at 3 with dual approval (SOC lead + business owner). High-tier action on an asset with criticality above 2: cap at 3. Privileged identity: cap at 3 with dual approval.
6. **Confidence gates** (workflow actions are exempt): below 0.40, Level 2 (investigate only). Below 0.65, Level 3 recommend only. Below 0.90, Level 3 with approval.
7. **Circuit breaker.** A batch larger than 10 targets, or more than 5 automatic actions of one type in 300 s, is capped at 3.

Outcome: Level 4 means the AI executes. Level 3 means the AI recommends, and then either a human approves and SOAR executes, or a human acts personally. Levels 0 to 2 mean the action is not taken.

Every step that changes the decision writes a reason. Those reasons are what the dashboard shows under "why". This is the explainability control.

## 4. Confidence model

* Source reliability uses the Admiralty scale: A=0.95, B=0.85, C=0.70, D=0.50, E=0.30, F=0.40.
* Indicator confidence combines independent sources with noisy-OR: `1 - Π(1 - s_i)`. Corroboration by internal telemetry adds +0.10 as one more source. The result is capped at 0.99.
* Case confidence combines telemetry items that map to an ATT&CK technique (`reliability × 0.8`) with the strongest actionable indicator.
* Reports use ICD 203 words of estimative probability ("likely", "very likely", ...) and keep **Known / Assessed / Unknown** separate.

## 5. Autonomy policy for a bank (sector recommendation)

| Level (brief) | Allowed for | Examples in the demo |
|---|---|---|
| 5 Broad autonomous containment | never | - |
| 4 AI executes low-risk actions | low/medium-risk, reversible, confidence of at least 0.90, not a crown jewel, within rate limits | quarantine phishing, block C2 IP, isolate a retail workstation, open patch tickets |
| 3 AI recommends, human approves, SOAR executes | identity actions, crown jewels, detection-rule changes, large batches | disable a SWIFT operator (dual), isolate core banking (dual), block 14 IPs |
| 3 AI recommends, human acts | irreversible, regulatory or business decisions | reset credentials, hold wire payments, declare a major incident, notify the regulator, attribution |
| 2 AI investigates only | weak evidence (confidence below 0.40) | 13 IPs from an E-rated paste site |
| 0 No automation | anything that removes a control or evidence, injected requests, allowlisted targets | disable EDR, delete logs, block the payment processor |
