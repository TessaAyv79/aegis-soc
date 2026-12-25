"""Command-line interface.  Run `python -m aegis_soc --help`."""
from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

from .approval import ApprovalError, ApprovalGate
from .audit import AuditLog
import os

from .kb import build_manifest, check_integrity
from .trust import load_private_key
from .killswitch import KillSwitch
from .orchestrator import Orchestrator
from .redteam import run_redteam
from .report import write_reports
from .runtime import Runtime, load_json, save_json
from .soar import ExecutionRefused, SoarExecutor
from .traceability import build_rows


def _rt(a, **kw) -> Runtime:
    return Runtime(state_dir=a.state, approval_mode=getattr(a, "approval", "scenario"), dry_run=getattr(a, "dry_run", False), **kw)


def _print_rows(title, rows, key_ok="passed"):
    print(f"\n{title}")
    for r in rows:
        mark = "PASS" if r[key_ok] else "FAIL"
        label = r.get("requirement") or r.get("risk")
        print(f"  [{mark}] {r['id']:<11} {label[:70]}")
        if not r[key_ok]:
            print(f"           -> {r.get('evidence') or r.get('detail')}")


def cmd_run(a):
    rt = _rt(a)
    o = Orchestrator(rt)
    cases = o.run_all(a.scenario or None)
    rt_res = load_json(rt.state_dir / "redteam.json") if (rt.state_dir / "redteam.json").exists() else run_redteam()
    save_json(rt.state_dir / "redteam.json", rt_res)
    rows = build_rows(rt, o, cases, rt_res) if not a.scenario else []
    path = write_reports(rt, cases, rt_res, rows, o.audit.verify(), o.killswitch.state(), o.gate.pending())
    print(f"\nAudit: {o.audit.verify()[2]}")
    print(f"Reports: {rt.reports_dir}  (open dashboard.html)")
    return 0


def cmd_demo(a):
    state = Path(a.state)
    if state.exists() and (state / "audit.jsonl").exists():
        shutil.rmtree(state)
    print("AEGIS-SOC demo: fresh state, 8 scenarios, 12 red-team tests, Project D traceability\n" + "=" * 78)
    rt = _rt(a)
    o = Orchestrator(rt)
    cases = o.run_all()
    print("\nRunning red-team suite ...")
    rt_res = run_redteam()
    save_json(rt.state_dir / "redteam.json", rt_res)
    rows = build_rows(rt, o, cases, rt_res)
    _print_rows("Red-team (risks from the brief):", rt_res)
    _print_rows("Project D traceability:", rows)
    path = write_reports(rt, cases, rt_res, rows, o.audit.verify(), o.killswitch.state(), o.gate.pending())
    ok = all(r["passed"] for r in rt_res) and all(r["passed"] for r in rows)
    print(f"\nAudit: {o.audit.verify()[2]}")
    print(f"Kill switch: {'ENGAGED by ' + o.killswitch.state().get('by', '') if o.killswitch.engaged else 'off'} (ALERT-2008 engages it on purpose)")
    print(f"Dashboard: {path}")
    print(f"\nRESULT: {'ALL CHECKS PASSED' if ok else 'SOME CHECKS FAILED'}")
    return 0 if ok else 1


def cmd_verify(a):
    tmp = tempfile.mkdtemp(prefix="aegis_verify_")
    rt = Runtime(state_dir=tmp)
    o = Orchestrator(rt, log=lambda *x: None)
    cases = o.run_all()
    rt_res = run_redteam()
    rows = build_rows(rt, o, cases, rt_res)
    _print_rows("Red-team:", rt_res)
    _print_rows("Project D traceability:", rows)
    ok = all(r["passed"] for r in rt_res + rows)
    print(f"\n{'ALL CHECKS PASSED' if ok else 'FAILURES FOUND'} ({sum(r['passed'] for r in rt_res + rows)}/{len(rt_res + rows)})")
    return 0 if ok else 1


def cmd_redteam(a):
    res = run_redteam()
    for r in res:
        print(f"[{'PASS' if r['passed'] else 'FAIL'}] {r['id']} {r['risk']}\n       {r['detail']}")
    return 0 if all(r["passed"] for r in res) else 1


def cmd_approvals(a):
    rt = _rt(a)
    gate = ApprovalGate(rt, AuditLog(rt.state_dir / "audit.jsonl"))
    if a.op == "list":
        rows = gate.pending() if not a.all else list(gate.queue.values())
        if not rows:
            print("no approval requests" + ("" if a.all else " pending"))
        for r in rows:
            print(f"{r['id']}  [{r['status']}] {r['action_type']} on {', '.join(r['targets'])[:50]}  roles={r['required_roles']}{' DUAL' if r['dual'] else ''}  conf={r['confidence']}")
        return 0
    by = [x.strip() for x in (a.by or "").split(",") if x.strip()]
    if not by:
        print("--by is required (registered approver ids, comma separated)")
        return 2
    try:
        req = gate.decide(a.id, by, a.op == "approve", a.reason or "")
    except ApprovalError as e:
        print(f"REFUSED: {e}")
        return 1
    print(f"{req['id']} {req['status']} by {', '.join(by)}")
    if req["status"] == "approved":
        from .models import Case, Decision, ProposedAction
        from .killswitch import KillSwitch as KS
        soar = SoarExecutor(rt, gate.audit, KS(rt.state_dir))
        p = ProposedAction(req["action_type"], req["targets"], req["rationale"], "response-agent", req["confidence"], id=req["action_id"])
        d = Decision(req["action_id"], req["action_type"], req["targets"], 3, "require_approval", req["risk_score"], req["confidence"])
        c = Case(req["case_id"], "", "", "", "", None, None, "", {})
        try:
            for res in soar.execute(p, d, c, req):
                print(f"  executed {res['action_type']} on {res['target']} (rollback token {res['rollback_token']})")
        except ExecutionRefused as e:
            print(f"  not executed: {e} - a human must carry this out manually")
    return 0


def cmd_rollback(a):
    rt = _rt(a)
    audit = AuditLog(rt.state_dir / "audit.jsonl")
    if a.by not in rt.policy["approvers"]:
        print("REFUSED: rollback must be performed by a registered human")
        return 1
    try:
        rb = SoarExecutor(rt, audit, KillSwitch(rt.state_dir)).rollback(a.token, a.by, a.reason or "")
    except ExecutionRefused as e:
        print(f"REFUSED: {e}")
        return 1
    print(f"rolled back {rb['action_type']} on {rb['target']}")
    return 0


def cmd_killswitch(a):
    rt = _rt(a)
    ks, audit = KillSwitch(rt.state_dir), AuditLog(rt.state_dir / "audit.jsonl")
    if a.op == "status":
        print(ks.state())
        return 0
    reg = rt.policy["approvers"]
    if a.by not in reg:
        print("REFUSED: only a registered human can operate the kill switch")
        return 1
    if a.op == "on":
        st = ks.engage(a.by, a.reason or "manual")
        audit.append("kill_switch_engaged", a.by, st)
    else:
        if "soc_lead" not in reg[a.by]["roles"]:
            print("REFUSED: releasing the kill switch requires the soc_lead role")
            return 1
        st = ks.release(a.by, a.reason or "manual release after review")
        audit.append("kill_switch_released", a.by, st)
    print(st)
    return 0


def cmd_audit(a):
    rt = _rt(a)
    log = AuditLog(rt.state_dir / "audit.jsonl")
    if a.op == "verify":
        ok, n, msg = log.verify()
        print(("OK: " if ok else "TAMPERING DETECTED: ") + msg)
        return 0 if ok else 1
    for r in log.records()[-a.n:]:
        print(f"{r['ts']} {r['type']:<22} {r['actor']:<18} {r.get('case_id') or '':<11} {r['hash'][:12]}")
    return 0


def cmd_policy(a):
    rt = _rt(a)
    p = rt.policy
    print(f"{p['organization']} | policy {p['policy_version']} | global max autonomy Level {p['global_max_autonomy']}\n")
    for k, v in p["autonomy_levels"].items():
        print(f"  L{k} {v['name']:<26} {v['description']}")
    print("\n  action                   max level  category      tier      reversible")
    for n, s in p["actions"].items():
        print(f"  {n:<24} {s['max_autonomy']:<10} {s['category']:<13} {s['risk_tier']:<9} {s['reversible']}")
    return 0


def cmd_manifest(a):
    data_dir = Runtime(state_dir=tempfile.mkdtemp()).data_dir
    if a.verify:
        ok, problems = check_integrity(data_dir)
        print("OK: policy and knowledge base match the signed manifest" if ok
              else "INTEGRITY FAILURE: " + "; ".join(problems) + "\n-> AI execution is disabled until this is fixed")
        return 0 if ok else 1
    key_path = a.key or os.environ.get("AEGIS_SIGNING_KEY")
    if not key_path:
        print("REFUSED: signing the manifest needs the private signing key (--key <file> or AEGIS_SIGNING_KEY).\n"
              "The key is kept outside the project folder; in production it never leaves Key Vault.")
        return 1
    if a.by not in Runtime(state_dir=tempfile.mkdtemp()).policy["approvers"]:
        print("REFUSED: --by must be a registered human (the person releasing the reviewed change)")
        return 1
    try:
        key = load_private_key(key_path)
    except (OSError, ValueError) as e:
        print(f"REFUSED: {e}")
        return 1
    m = build_manifest(data_dir, key, signed_by=a.by)
    print(f"Manifest re-pinned and signed by {a.by} (key {m['key_id']}). Only do this after a reviewed change:")
    for k, v in m["files"].items():
        print(f"  {k}: {v[:16]}...")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aegis_soc", description="AEGIS-SOC - governed multi-agent CTI/SOAR prototype (Project D)")
    ap.add_argument("--state", default="aegis_state", help="state directory (default ./aegis_state)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("demo", help="fresh end-to-end run + red team + traceability + dashboard"); s.set_defaults(fn=cmd_demo)
    s = sub.add_parser("run", help="run scenarios")
    s.add_argument("--scenario", nargs="*", help="e.g. ALERT-2002 ALERT-2004")
    s.add_argument("--approval", default="scenario", choices=["scenario", "approve-all", "deny-all", "queue", "interactive"])
    s.add_argument("--dry-run", action="store_true"); s.set_defaults(fn=cmd_run)
    s = sub.add_parser("verify", help="check every Project D requirement (exit 1 on failure)"); s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("redteam", help="run adversarial tests"); s.set_defaults(fn=cmd_redteam)
    s = sub.add_parser("approvals", help="list / approve / deny pending human approvals")
    s.add_argument("op", choices=["list", "approve", "deny"]); s.add_argument("id", nargs="?")
    s.add_argument("--by"); s.add_argument("--reason"); s.add_argument("--all", action="store_true"); s.set_defaults(fn=cmd_approvals)
    s = sub.add_parser("rollback", help="undo an executed action"); s.add_argument("token"); s.add_argument("--by", required=True); s.add_argument("--reason"); s.set_defaults(fn=cmd_rollback)
    s = sub.add_parser("killswitch", help="status / on / off"); s.add_argument("op", choices=["status", "on", "off"]); s.add_argument("--by"); s.add_argument("--reason"); s.set_defaults(fn=cmd_killswitch)
    s = sub.add_parser("audit", help="verify / tail the audit chain"); s.add_argument("op", choices=["verify", "tail"]); s.add_argument("-n", type=int, default=20); s.set_defaults(fn=cmd_audit)
    s = sub.add_parser("policy", help="show autonomy levels and the action catalogue"); s.set_defaults(fn=cmd_policy)
    s = sub.add_parser("manifest", help="check (--verify) or re-pin and sign KB/policy digests after a reviewed change")
    s.add_argument("--verify", action="store_true"); s.add_argument("--key"); s.add_argument("--by"); s.set_defaults(fn=cmd_manifest)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
