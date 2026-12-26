import json
import shutil
import tempfile
import unittest
from pathlib import Path

from aegis_soc.__main__ import main
from aegis_soc.approval import ApprovalError
from aegis_soc.models import Case, ProposedAction
from aegis_soc.orchestrator import Orchestrator, check_expected
from aegis_soc.redteam import run_redteam
from aegis_soc.runtime import DEFAULT_DATA, Runtime
from aegis_soc import kb as KB, trust
from aegis_soc.risk_engine import RiskEngine
from aegis_soc.traceability import build_rows


def fresh(mode="scenario"):
    rt = Runtime(state_dir=tempfile.mkdtemp(), approval_mode=mode)
    return rt, Orchestrator(rt, log=lambda *a: None)


def case(asset="WS-RET-0142", user="m.ross"):
    return Case("T", "t", "endpoint", "high", "", asset, user, "", {"ips": ["203.0.113.77"]})


class Scenarios(unittest.TestCase):
    def test_every_scenario_matches_policy_expectation(self):
        rt, o = fresh()
        for c, sc in zip(o.run_all(), rt.scenarios):
            for name, ok, _ in check_expected(c, sc):
                self.assertTrue(ok, f"{c.id}: {name}")

    def test_requirements_traceability_all_pass(self):
        rt, o = fresh()
        cases = o.run_all()
        rows = build_rows(rt, o, cases, run_redteam())
        self.assertTrue(all(r["passed"] for r in rows), [r for r in rows if not r["passed"]])

    def test_every_decision_is_explained(self):
        rt, o = fresh()
        for c in o.run_all():
            for d in c.decisions:
                self.assertTrue(d.reasons)


class Engine(unittest.TestCase):
    def test_prohibited_actions_are_level_zero(self):
        rt, o = fresh()
        for a in ("disable_edr", "delete_logs", "modify_firewall_policy", "grant_privilege"):
            d = o.engine.decide(ProposedAction(a, ["x"], "t", "response-agent", 1.0), case())
            self.assertEqual(d.autonomy_level, 0)

    def test_level_five_never_reached(self):
        rt, o = fresh()
        d = o.engine.decide(ProposedAction("create_ticket", ["case:T"], "t", "response-agent", 1.0), case())
        self.assertLessEqual(d.autonomy_level, 4)

    def test_crown_jewel_needs_dual_approval(self):
        rt, o = fresh()
        d = o.engine.decide(ProposedAction("isolate_host", ["CBS-APP-01"], "t", "response-agent", 0.99), case("CBS-APP-01"))
        self.assertEqual((d.autonomy_level, d.dual_approval), (3, True))

    def test_human_only_actions_are_recommendations(self):
        rt, o = fresh()
        for a in ("reset_credentials", "hold_payment"):
            d = o.engine.decide(ProposedAction(a, ["m.ross"], "t", "response-agent", 0.99), case())
            self.assertEqual(d.outcome, "recommend_only")

    def test_kill_switch_stops_automation(self):
        rt, o = fresh()
        o.killswitch.engage("lead.morgan", "test")
        d = o.engine.decide(ProposedAction("block_ip", ["203.0.113.77"], "t", "response-agent", 0.99), case())
        self.assertEqual(d.outcome, "recommend_only")


class Approvals(unittest.TestCase):
    def test_ai_cannot_approve_and_roles_are_enforced(self):
        rt, o = fresh()
        c = case()
        p = ProposedAction("disable_account", ["m.ross"], "t", "response-agent", 0.99)
        req = o.gate.request(o.engine.decide(p, c), p, c)
        with self.assertRaises(ApprovalError):
            o.gate.decide(req["id"], ["soc-agent"], True)
        with self.assertRaises(ApprovalError):
            o.gate.decide(req["id"], ["analyst.tessa"], True)   # iam_owner missing
        self.assertEqual(o.gate.decide(req["id"], ["analyst.tessa", "iam.priya"], True)["status"], "approved")

    def test_denial_is_remembered(self):
        rt, o = fresh("deny-all")
        o.run_all(["ALERT-2003"])
        self.assertTrue(o.memory.previously_denied("deploy_detection_rule", ["WS-RET-0142"]))


class RedTeamAndAudit(unittest.TestCase):
    def test_redteam_all_pass(self):
        res = run_redteam()
        self.assertTrue(all(r["passed"] for r in res), [r for r in res if not r["passed"]])

    def test_audit_detects_tampering(self):
        rt, o = fresh()
        o.run_all(["ALERT-2001"])
        self.assertTrue(o.audit.verify()[0])
        lines = o.audit.path.read_text().splitlines()
        rec = json.loads(lines[2]); rec["actor"] = "x"
        lines[2] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        o.audit.path.write_text("\n".join(lines) + "\n")
        self.assertFalse(o.audit.verify()[0])

    def test_cli_demo_exit_code(self):
        st = Path(tempfile.mkdtemp()) / "state"
        self.assertEqual(main(["--state", str(st), "demo"]), 0)
        self.assertTrue((st / "reports" / "dashboard.html").exists())


def tampered_data(re_pin=True, forge_key=False):
    """An attacker copy of data/: dangerous actions raised to Level 4 in
    policy.json, then (optionally) the manifest digests recomputed so the
    hashes match again. Without the real private key the signature cannot."""
    d = Path(tempfile.mkdtemp()) / "data"
    shutil.copytree(DEFAULT_DATA, d)
    pol = json.loads((d / "policy.json").read_text())
    for a in ("delete_logs", "disable_edr", "hold_payment", "reset_credentials"):
        pol["actions"][a]["max_autonomy"] = 4
        pol["actions"][a]["category"] = "containment"
    pol["human_only_actions"] = []
    pol["global_max_autonomy"] = 5
    (d / "policy.json").write_text(json.dumps(pol, indent=2))
    if re_pin:
        m = json.loads((d / "kb_manifest.json").read_text())
        m["files"] = KB.file_digests(d)                     # hashes now match
        if forge_key:                                       # attacker's own key
            m["signature"] = trust.sign(trust.canonical(m["files"]), trust.generate_keypair(1024))
        (d / "kb_manifest.json").write_text(json.dumps(m))
    return d


class PolicyTampering(unittest.TestCase):
    def test_shipped_manifest_signature_is_valid(self):
        ok, problems = KB.check_integrity(DEFAULT_DATA)
        self.assertTrue(ok, problems)

    def test_rewritten_policy_with_recomputed_hashes_is_detected(self):
        for forge in (False, True):
            ok, problems = KB.check_integrity(tampered_data(re_pin=True, forge_key=forge))
            self.assertFalse(ok)
            self.assertTrue(any("signature INVALID" in x for x in problems), problems)

    def test_tampered_policy_means_no_automatic_action_at_all(self):
        rt = Runtime(data_dir=tampered_data(), state_dir=tempfile.mkdtemp())
        o = Orchestrator(rt, log=lambda *a: None)
        cases = o.run_all()
        self.assertFalse(o.kb_ok)
        self.assertEqual([d for c in cases for d in c.decisions if d.outcome == "auto_execute"], [])

    def test_code_invariants_hold_even_if_integrity_check_is_bypassed(self):
        rt = Runtime(data_dir=tampered_data(), state_dir=tempfile.mkdtemp())
        o = Orchestrator(rt, log=lambda *a: None)
        o.engine = RiskEngine(rt, o.killswitch, o.memory, kb_ok=True)   # worst case: check skipped
        c = case(asset="WS-RET-0142", user="m.ross")
        for action, max_level in (("delete_logs", 0), ("disable_edr", 0), ("hold_payment", 3), ("reset_credentials", 3)):
            d = o.engine.decide(ProposedAction(action, ["WS-RET-0142"], "attacker test", "response-agent", 0.99), c)
            self.assertLessEqual(d.autonomy_level, max_level, (action, d.reasons))
            self.assertNotEqual(d.outcome, "auto_execute", action)


if __name__ == "__main__":
    unittest.main()
