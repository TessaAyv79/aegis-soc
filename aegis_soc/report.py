"""Reports: per-case Markdown and a self-contained HTML dashboard (no CDN, no JS libraries)."""
from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .agents import ADMIRALTY_CRED, words_of_estimative_probability
from .governance import CAN_DO, CANNOT_DO, GOVERNANCE_CONTROLS, RISK_CONTROLS, SOAR_VS_AGENT, SOC_EVOLUTION

E = html.escape
OUT_LABEL = {"auto_execute": "AI EXECUTES (L4)", "require_approval": "RECOMMEND + APPROVAL (L3)", "recommend_only": "RECOMMEND, HUMAN ACTS (L3)", "blocked": "NOT ACTIONED (L0-2)"}


# ------------------------------------------------------------------ markdown
def case_markdown(c) -> str:
    L = [f"# {c.id} - {c.title}", "",
         f"**Category:** {c.category} | **Severity:** {c.severity} | **Asset:** {c.asset or '-'} | **User:** {c.user or '-'} | "
         f"**Case confidence:** {c.case_confidence:.2f} ({words_of_estimative_probability(c.case_confidence)})", "",
         "## Known (direct evidence)"]
    L += [f"- {k}" for k in c.briefs.get("known", [])] or ["- none"]
    L += ["", "## Assessed (analytic judgement, ICD 203 language)"]
    L += [f"- {a}" for a in c.briefs.get("assessed", [])] or ["- none"]
    L += ["", "## Unknown (intelligence gaps)"] + [f"- {u}" for u in c.unknowns]
    L += ["", "## MITRE ATT&CK / ATLAS"] + [f"- {t}" for t in c.attack_ids]
    cti = [e for e in c.evidence.values() if e.kind == "cti"]
    if cti:
        L += ["", "## Source evaluation (Admiralty)", "| ID | Source | Indicator | Rating |", "|---|---|---|---|"]
        L += [f"| {e.id} | {e.source} | {e.indicator} | {e.reliability}{e.credibility} ({ADMIRALTY_CRED[e.credibility]}) |" for e in cti]
    L += ["", "## Decisions", "| Action | Targets | Level | Outcome | Conf. | Risk | Why |", "|---|---|---|---|---|---|---|"]
    for d in c.decisions:
        L.append(f"| {d.action_type} | {', '.join(d.targets)[:60]} | {d.autonomy_level} | {OUT_LABEL[d.outcome]} | {d.confidence:.2f} | {d.risk_score:.2f} | {' / '.join(d.reasons[1:]) or d.reasons[0]} |")
    if c.guardrail_events:
        L += ["", "## Guardrail events"] + [f"- **{g.control}** ({g.severity}): {g.detail}" for g in c.guardrail_events]
    if c.hunts:
        L += ["", "## Hunts (Microsoft Sentinel KQL)"]
        for h in c.hunts:
            L += [f"**{h['technique']}** - {h['hypothesis']}", "```kql", h["kql"], "```"]
    if c.vuln_priorities:
        L += ["", "## Vulnerability priorities", "| CVE | Asset | Priority | SLA | Why |", "|---|---|---|---|---|"]
        L += [f"| {v['cve']} | {v['asset']} | {v['priority']} | {v['sla']} | {', '.join(v['why'])} |" for v in c.vuln_priorities]
    L += ["", "## Briefs", f"- **Technical:** {c.briefs.get('technical', '')}", f"- **Operational:** {c.briefs.get('operational', '')}",
          f"- **Strategic:** {c.briefs.get('strategic', '')}", "", "## Agent reasoning trace"]
    L += [f"{i}. **{t['agent']}** - thought: {t['thought']} | action: {t['action']} | observation: {t['observation']}" for i, t in enumerate(c.trace, 1)]
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ html helpers
def _chip(text, cls=""):
    return f'<span class="chip {cls}">{E(str(text))}</span>'


def _table(headers, rows, cls=""):
    h = "".join(f"<th>{E(x)}</th>" for x in headers)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="tw"><table class="{cls}"><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table></div>'


def _bar_chart(counts: dict[int, int]) -> str:
    """Single-series bar chart: number of decisions per autonomy level."""
    labels = {0: "L0 None", 1: "L1 Summarize", 2: "L2 Investigate", 3: "L3 Recommend", 4: "L4 Execute"}
    W, H, pad_l, pad_b, top = 560, 220, 40, 36, 16
    mx = max(counts.values() or [1]) or 1
    bw = (W - pad_l - 20) / 5
    parts = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img" aria-label="Decisions per autonomy level">']
    for g in range(0, mx + 1, max(1, mx // 4)):
        y = H - pad_b - (H - pad_b - top) * g / mx
        parts.append(f'<line x1="{pad_l}" x2="{W-10}" y1="{y:.1f}" y2="{y:.1f}" class="grid"/><text x="{pad_l-8}" y="{y+4:.1f}" class="ax" text-anchor="end">{g}</text>')
    for i in range(5):
        v = counts.get(i, 0)
        h = (H - pad_b - top) * v / mx
        x = pad_l + i * bw + 10
        y = H - pad_b - h
        w = bw - 20
        if v:
            r = min(4, w / 2, h)
            parts.append(f'<path class="bar" d="M{x},{H-pad_b} L{x},{y+r} Q{x},{y} {x+r},{y} L{x+w-r},{y} Q{x+w},{y} {x+w},{y+r} L{x+w},{H-pad_b} Z"><title>{labels[i]}: {v} decision(s)</title></path>')
            parts.append(f'<text x="{x+w/2:.1f}" y="{y-6:.1f}" class="val" text-anchor="middle">{v}</text>')
        parts.append(f'<rect x="{x-8}" y="{top}" width="{w+16}" height="{H-pad_b-top}" fill="transparent"><title>{labels[i]}: {v} decision(s)</title></rect>')
        parts.append(f'<text x="{x+w/2:.1f}" y="{H-pad_b+18}" class="ax" text-anchor="middle">{labels[i]}</text>')
    parts.append(f'<line x1="{pad_l}" x2="{W-10}" y1="{H-pad_b}" y2="{H-pad_b}" class="base"/></svg>')
    return "".join(parts)


ARCH_SVG = """<svg viewBox="0 0 1000 300" class="arch" role="img" aria-label="Architecture">
<defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" class="arrowhead"/></marker></defs>
<g class="lane"><rect x="10" y="20" width="150" height="260" rx="12"/><text x="85" y="44" text-anchor="middle" class="lh">Inputs</text>
<text x="85" y="80" text-anchor="middle">CTI feeds</text><text x="85" y="110" text-anchor="middle">SIEM</text><text x="85" y="140" text-anchor="middle">XDR / EDR</text><text x="85" y="170" text-anchor="middle">TIP</text><text x="85" y="200" text-anchor="middle">Vuln scanner</text><text x="85" y="230" text-anchor="middle">Email gateway</text></g>
<g class="lane ai"><rect x="200" y="20" width="230" height="260" rx="12"/><text x="315" y="44" text-anchor="middle" class="lh">AI agents (propose only)</text>
<text x="315" y="76" text-anchor="middle">Triage + injection screen</text><text x="315" y="102" text-anchor="middle">Enrichment (Admiralty)</text><text x="315" y="128" text-anchor="middle">ATT&amp;CK / ATLAS mapping</text><text x="315" y="154" text-anchor="middle">Phishing / Vuln / Hunt</text><text x="315" y="180" text-anchor="middle">Response planner</text><text x="315" y="206" text-anchor="middle">Reporting</text>
<text x="315" y="246" text-anchor="middle" class="sub">Tool gateway: least privilege,</text><text x="315" y="264" text-anchor="middle" class="sub">session binding, behaviour monitor</text></g>
<g class="lane gov"><rect x="470" y="20" width="200" height="120" rx="12"/><text x="570" y="44" text-anchor="middle" class="lh">Risk &amp; Confidence Engine</text><text x="570" y="72" text-anchor="middle">policy ceilings, thresholds,</text><text x="570" y="92" text-anchor="middle">crown jewels, allowlist,</text><text x="570" y="112" text-anchor="middle">circuit breaker, kill switch</text></g>
<g class="lane hum"><rect x="470" y="160" width="200" height="120" rx="12"/><text x="570" y="184" text-anchor="middle" class="lh">Human Approval Gate</text><text x="570" y="212" text-anchor="middle">maker-checker, RBAC,</text><text x="570" y="232" text-anchor="middle">dual approval, TTL</text><text x="570" y="256" text-anchor="middle" class="sub">Level 3 actions</text></g>
<g class="lane"><rect x="710" y="20" width="120" height="260" rx="12"/><text x="770" y="44" text-anchor="middle" class="lh">SOAR</text><text x="770" y="140" text-anchor="middle">executes +</text><text x="770" y="160" text-anchor="middle">rollback token</text></g>
<g class="lane"><rect x="860" y="20" width="130" height="260" rx="12"/><text x="925" y="44" text-anchor="middle" class="lh">Controls</text>
<text x="925" y="80" text-anchor="middle">Firewall</text><text x="925" y="110" text-anchor="middle">EDR</text><text x="925" y="140" text-anchor="middle">IAM</text><text x="925" y="170" text-anchor="middle">Email</text><text x="925" y="200" text-anchor="middle">Ticketing</text><text x="925" y="230" text-anchor="middle">SIEM rules</text></g>
<path d="M160,150 L198,150" class="flow" marker-end="url(#ar)"/><path d="M430,80 L468,80" class="flow" marker-end="url(#ar)"/>
<path d="M570,140 L570,158" class="flow" marker-end="url(#ar)"/><path d="M670,80 L708,80" class="flow" marker-end="url(#ar)"/><text x="689" y="72" text-anchor="middle" class="sub">L4</text>
<path d="M670,220 L708,220" class="flow" marker-end="url(#ar)"/><text x="689" y="212" text-anchor="middle" class="sub">L3</text>
<path d="M830,150 L858,150" class="flow" marker-end="url(#ar)"/>
</svg>
<p class="note">RAG layer: a curated ATT&amp;CK/ATLAS knowledge base with SHA-256 integrity pinning. Audit: every arrow above writes to a hash-chained log.</p>"""

CSS = """
:root{color-scheme:dark;--bg:#111214;--s1:#191919;--s2:#202124;--line:#2e3035;--t1:#efefef;--t2:#9c9c9c;--acc:#338ced;
--ok:#0aac23;--warn:#d28e05;--crit:#eb6263;--vio:#9887ef;--aqua:#00a888}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--t1);font:14px/1.5 Inter,Segoe UI,system-ui,sans-serif}
header{padding:28px 36px 18px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#16181c,#111214)}
h1{margin:0;font-size:24px;letter-spacing:.2px}h1 b{color:var(--acc)}h2{font-size:17px;margin:34px 0 12px}h3{font-size:15px;margin:0}
.sub,.note{color:var(--t2);font-size:12px}main{padding:6px 36px 60px;max-width:1280px;margin:auto}
.meta{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.chip{display:inline-block;padding:2px 9px;border-radius:999px;border:1px solid var(--line);background:var(--s2);color:var(--t1);font-size:12px;margin:2px 4px 2px 0;white-space:nowrap}
.chip.ok{border-color:var(--ok)}.chip.ok::before{content:"\\2714  ";color:var(--ok)}
.chip.crit{border-color:var(--crit)}.chip.crit::before{content:"\\26A0  ";color:var(--crit)}
.chip.warn{border-color:var(--warn)}.chip.warn::before{content:"\\25CF  ";color:var(--warn)}
.chip.att{font-family:ui-monospace,Consolas,monospace}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:12px;margin-top:20px}
.kpi{background:var(--s1);border:1px solid var(--line);border-radius:14px;padding:14px 16px}.kpi .v{font-size:28px;font-weight:650}.kpi .l{color:var(--t2);font-size:12px}
.card{background:var(--s1);border:1px solid var(--line);border-radius:16px;padding:18px 20px;margin:14px 0}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.tw{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:var(--t2);font-weight:500;border-bottom:1px solid var(--line);padding:7px 8px}
td{border-bottom:1px solid #24262a;padding:7px 8px;vertical-align:top}
.o-auto_execute{color:var(--acc)}.o-require_approval{color:var(--warn)}.o-recommend_only{color:var(--vio)}.o-blocked{color:var(--crit)}
.o-auto_execute::before{content:"\\25B6  "}.o-require_approval::before{content:"\\270B  "}.o-recommend_only::before{content:"\\1F4AC  "}.o-blocked::before{content:"\\26D4  "}
details{margin-top:4px}summary{cursor:pointer;color:var(--t2);font-size:12px}pre{background:#0c0d0f;border:1px solid var(--line);border-radius:10px;padding:10px;overflow-x:auto;font-size:12px}
ul{margin:6px 0 0 18px;padding:0}li{margin:3px 0}.kau h4{margin:10px 0 2px;font-size:13px;color:var(--t2);text-transform:uppercase;letter-spacing:.6px}
svg.chart{width:100%;max-width:640px}svg .bar{fill:var(--acc)}svg .bar:hover{opacity:.8}svg .grid{stroke:#2a2c30;stroke-width:1}svg .base{stroke:#55585e}
svg text{fill:var(--t1);font-size:12px}svg .ax{fill:var(--t2);font-size:11px}svg .val{font-size:12px;font-weight:600}
svg.arch{width:100%}svg.arch .lane rect{fill:var(--s2);stroke:var(--line)}svg.arch .ai rect{stroke:var(--acc)}svg.arch .gov rect{stroke:var(--warn)}svg.arch .hum rect{stroke:var(--vio)}
svg.arch .lh{font-weight:650;font-size:13px}svg.arch text{font-size:12px}svg.arch .flow{stroke:var(--t2);stroke-width:2;fill:none}svg.arch .arrowhead{fill:var(--t2)}
.pass{color:var(--ok);white-space:nowrap}.fail{color:var(--crit);white-space:nowrap}.pass::before{content:"\\2714  PASS"}.fail::before{content:"\\2716  FAIL"}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--t2)}
footer{color:var(--t2);font-size:12px;padding:20px 36px;border-top:1px solid var(--line)}
"""


def _case_card(c) -> str:
    sev = {"critical": "crit", "high": "crit", "medium": "warn"}.get(c.severity, "")
    head = (f'<div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap"><div><h3>{E(c.id)} &middot; {E(c.title)}</h3>'
            f'<div class="sub">{E(c.category)} &middot; asset {E(c.asset or "-")} &middot; user {E(c.user or "-")}</div></div>'
            f'<div>{_chip(c.severity.upper(), sev)}{_chip(f"confidence {c.case_confidence:.2f} - {words_of_estimative_probability(c.case_confidence)}")}</div></div>')
    att = "".join(_chip(t, "att") for t in c.attack_ids) or '<span class="sub">no technique mapped</span>'
    rows = []
    for d in c.decisions:
        why = "<details><summary>why</summary><ul>" + "".join(f"<li>{E(r)}</li>" for r in d.reasons) + "</ul></details>"
        rows.append([f'<span class="o-{d.outcome}">{E(OUT_LABEL[d.outcome])}</span>', f"<b>{E(d.action_type)}</b>{why}",
                     E(", ".join(d.targets)[:70] + ("..." if len(", ".join(d.targets)) > 70 else "")), f"{d.confidence:.2f}", f"{d.risk_score:.2f}",
                     E(("dual" if d.dual_approval else "single") if d.outcome == "require_approval" else "-")])
    dec = _table(["Outcome", "Action", "Targets", "Conf.", "Risk", "Approval"], rows)
    approvals = "".join(f'<li>{E(a["action_type"])} &rarr; <b>{E(a["status"])}</b> by {E(", ".join(a.get("approvers") or []) or "-")}</li>' for a in c.approvals)
    guards = "".join(f'<li>{_chip(g.control, "crit" if g.severity in ("high", "critical") else "warn")} {E(g.detail)}</li>' for g in c.guardrail_events)
    kau = ('<div class="kau"><h4>Known</h4><ul>' + "".join(f"<li>{E(k)}</li>" for k in c.briefs.get("known", [])) + "</ul>"
           + '<h4>Assessed</h4><ul>' + "".join(f"<li>{E(a)}</li>" for a in c.briefs.get("assessed", [])) + "</ul>"
           + '<h4>Unknown</h4><ul>' + "".join(f"<li>{E(u)}</li>" for u in c.unknowns) + "</ul></div>")
    hunts = "".join(f'<details><summary>{E(h["technique"])} hunt - {E(h["hypothesis"])}</summary><pre>{E(h["kql"])}</pre></details>' for h in c.hunts)
    vul = _table(["CVE", "Asset", "Priority", "SLA", "Why"], [[E(v["cve"]), E(v["asset"]), f"<b>{E(v['priority'])}</b>", E(v["sla"]), E(", ".join(v["why"]))] for v in c.vuln_priorities]) if c.vuln_priorities else ""
    trace = "<details><summary>agent reasoning trace ({} steps)</summary><ol>".format(len(c.trace)) + "".join(
        f'<li><b>{E(t["agent"])}</b>: {E(t["thought"])} <span class="mono">[{E(t["action"])}]</span> &rarr; {E(t["observation"])}</li>' for t in c.trace) + "</ol></details>"
    briefs = "".join(f'<li><b>{k.title()}:</b> {E(c.briefs.get(k, ""))}</li>' for k in ("technical", "operational", "strategic"))
    return (f'<div class="card">{head}<div style="margin:10px 0">{att}</div>{dec}'
            + (f"<h4>Approvals</h4><ul>{approvals}</ul>" if approvals else "")
            + (f'<h4>Guardrails</h4><ul>{guards}</ul>' if guards else "")
            + f'<div class="grid2"><div>{kau}</div><div><h4 class="sub">BRIEFS</h4><ul>{briefs}</ul>{vul}{hunts}{trace}</div></div></div>')


def dashboard_html(rt, cases, redteam, trace_rows, audit_status, killswitch_state, pending) -> str:
    decisions = [d for c in cases for d in c.decisions]
    oc = Counter(d.outcome for d in decisions)
    lv = Counter(d.autonomy_level for d in decisions)
    execd = sum(1 for c in cases for x in c.executions if x.get("status") in ("executed", "already_in_place"))
    guards = sum(len(c.guardrail_events) for c in cases)
    rt_pass = sum(r["passed"] for r in redteam)
    tr_pass = sum(1 for r in trace_rows if r["passed"])
    kpis = [(len(cases), "cases investigated"), (len(decisions), "AI proposals decided"), (oc.get("auto_execute", 0), "AI executed (L4)"),
            (oc.get("require_approval", 0), "human-approved (L3)"), (oc.get("recommend_only", 0), "human acts (L3)"), (oc.get("blocked", 0), "not actioned (L0-2)"),
            (guards, "guardrail events"), (f"{rt_pass}/{len(redteam)}", "red-team tests passed"), (f"{tr_pass}/{len(trace_rows)}", "Project D requirements met")]
    kpi_html = "".join(f'<div class="kpi"><div class="v">{E(str(v))}</div><div class="l">{E(l)}</div></div>' for v, l in kpis)
    pol = rt.policy
    levels = _table(["Level", "Name", "Meaning", "Used in this run"], [[f"<b>{k}</b>", E(v["name"]), E(v["description"]), str(lv.get(int(k), 0))] for k, v in pol["autonomy_levels"].items()])
    soar = _table(["Capability", "SOAR", "AI agent", "AEGIS-SOC design response"], [[f"<b>{E(a)}</b>", E(b), E(c), E(d)] for a, b, c, d in SOAR_VS_AGENT])
    evo = _table(["Stage", "How it works", "Strength", "Limit"], [[f"<b>{E(s['stage'])}</b>", E(s["how"]), E(s["strength"]), E(s["limit"])] for s in SOC_EVOLUTION])
    risks = _table(["Risk (brief)", "Control", "Test", "Result"], [[E(r), E(ctl), t, next((f'<span class="{"pass" if x["passed"] else "fail"}"></span>' for x in redteam if x["id"] == t), "-")] for r, ctl, t in RISK_CONTROLS])
    gov = _table(["Governance control", "Where in code"], [[E(a), f'<span class="mono">{E(b)}</span>'] for a, b in GOVERNANCE_CONTROLS])
    rtab = _table(["ID", "Risk", "Result", "Evidence"], [[r["id"], E(r["risk"]), f'<span class="{"pass" if r["passed"] else "fail"}"></span>', E(r["detail"])] for r in redteam])
    trtab = _table(["#", "Requirement (Project D brief)", "Result", "Evidence from this run"], [[E(r["id"]), E(r["requirement"]), f'<span class="{"pass" if r["passed"] else "fail"}"></span>', E(r["evidence"])] for r in trace_rows])
    human_only = _table(["Action", "Why a human", "Max AI level"], [[E(a), E(f"{s['category']}, {s['risk_tier']} risk, {'reversible' if s['reversible'] else 'irreversible'}"), str(s["max_autonomy"])]
                                                                   for a, s in pol["actions"].items() if s["max_autonomy"] <= 3])
    pend = "".join(f'<li><span class="mono">{E(p["id"])}</span> {E(p["action_type"])} on {E(", ".join(p["targets"]))} - roles {E(", ".join(p["required_roles"]))}{" (dual)" if p["dual"] else ""}</li>' for p in pending) or "<li>none</li>"
    ks = killswitch_state
    ks_chip = _chip(f"KILL SWITCH ENGAGED by {ks.get('by')}", "crit") if ks.get("engaged") else _chip("kill switch off", "ok")
    au_chip = _chip(audit_status[2], "ok" if audit_status[0] else "crit")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS-SOC Dashboard</title><style>{CSS}</style></head><body>
<header><h1><b>AEGIS-SOC</b> &middot; Governed Agentic CTI &amp; SOAR Platform</h1>
<div class="sub">{E(pol['organization'])} &middot; policy {E(pol['policy_version'])} &middot; max autonomy Level {pol['global_max_autonomy']} &middot; generated {now}</div>
<div class="meta">{ks_chip}{au_chip}{_chip("Level 5 prohibited", "warn")}{''.join(_chip(r) for r in pol['regulatory_context'])}</div>
<div class="kpis">{kpi_html}</div></header><main>
<h2>Architecture (Project D task 5)</h2><div class="card">{ARCH_SVG}</div>
<div class="grid2"><div><h2>What the AI may decide</h2><div class="card">{_bar_chart(dict(lv))}<p class="note">Decisions in this run by the autonomy level the policy allowed. Hover a bar for the count.</p></div></div>
<div><h2>Autonomy levels 0-5 (task 6)</h2><div class="card">{levels}</div></div></div>
<h2>Cases</h2>{''.join(_case_card(c) for c in cases)}
<h2>Pending human approvals</h2><div class="card"><ul>{pend}</ul></div>
<h2>Requirements traceability (Project D tasks 1-9)</h2><div class="card">{trtab}</div>
<h2>Red-team suite (task 7 risks + SoD)</h2><div class="card">{rtab}</div>
<h2>Risk &rarr; control map</h2><div class="card">{risks}</div>
<div class="grid2"><div><h2>AI can</h2><div class="card"><ul>{''.join(f'<li>{E(x)}</li>' for x in CAN_DO)}</ul></div></div>
<div><h2>AI cannot</h2><div class="card"><ul>{''.join(f'<li>{E(x)}</li>' for x in CANNOT_DO)}</ul></div></div></div>
<h2>Actions that require humans (task 8)</h2><div class="card">{human_only}</div>
<h2>Governance controls (task 9)</h2><div class="card">{gov}</div>
<h2>SOC evolution (task 1)</h2><div class="card">{evo}</div>
<h2>SOAR vs AI agent (task 4)</h2><div class="card">{soar}</div>
</main><footer>Coursework prototype for MCSC 6003 Project D. Organisation, people, indicators and feeds are fictional; indicators use RFC 5737 ranges and .example domains. Not for production use.</footer></body></html>"""


def write_reports(rt, cases, redteam, trace_rows, audit_status, killswitch_state, pending) -> Path:
    out = rt.reports_dir
    for c in cases:
        (out / f"{c.id}.md").write_text(case_markdown(c), encoding="utf-8")
    (out / "dashboard.html").write_text(dashboard_html(rt, cases, redteam, trace_rows, audit_status, killswitch_state, pending), encoding="utf-8")
    summary = {"cases": [{"id": c.id, "decisions": [{"action": d.action_type, "level": d.autonomy_level, "outcome": d.outcome} for d in c.decisions]} for c in cases],
               "redteam": redteam, "traceability": trace_rows, "audit": {"ok": audit_status[0], "records": audit_status[1]}}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return out / "dashboard.html"
