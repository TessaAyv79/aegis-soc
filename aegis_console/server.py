"""AEGIS-SOC Operator Console - a local web UI over the same governed code paths as the CLI.

Design rules
  * The console adds NO authority. Every button calls the same classes the CLI uses
    (ApprovalGate, SoarExecutor, KillSwitch, AuditLog, Orchestrator), so RBAC,
    maker-checker, TTL, kill switch, circuit breaker and audit logging all still apply.
  * It shares the CLI's state folder (./aegis_state), so CLI and console see the same data.
  * Localhost only. State-changing requests need a per-start token header (CSRF guard)
    and a localhost Host header (DNS-rebinding guard).
  * "Acting as" is a demo identity switcher with no passwords. In production this would be
    the bank's SSO (for example Entra ID with MFA); the server would take the identity from
    the session, never from the request body.

Run from the project root:  python -m aegis_console   then open http://127.0.0.1:8765
"""
from __future__ import annotations

import json
import secrets
import shutil
import threading
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from aegis_soc.approval import ApprovalError, ApprovalGate
from aegis_soc.audit import AuditLog
from aegis_soc.kb import check_integrity
from aegis_soc.killswitch import KillSwitch
from aegis_soc.memory import AgentMemory
from aegis_soc.models import Case, Decision, ProposedAction
from aegis_soc.orchestrator import Orchestrator
from aegis_soc.redteam import run_redteam
from aegis_soc.runtime import Runtime, load_json, save_json
from aegis_soc.soar import ExecutionRefused, SoarExecutor

STATIC = Path(__file__).resolve().parent / "static"
LOCK = threading.Lock()          # one state change at a time
TOKEN = secrets.token_urlsafe(24)
# Errors that mean "more signatures are needed", not "this signature is invalid".
PARTIAL = ("dual approval needs two different people", "required role(s) not covered")


class Console:
    def __init__(self, state_dir: str):
        self.state_dir = Path(state_dir)

    # ---------------------------------------------------------------- helpers
    def rt(self, mode: str = "queue") -> Runtime:
        return Runtime(state_dir=self.state_dir, approval_mode=mode)

    def _audit(self, rt):
        return AuditLog(rt.state_dir / "audit.jsonl")

    def _cosign_path(self):
        return self.state_dir / "console_cosign.json"

    def _cosigns(self) -> dict:
        p = self._cosign_path()
        return load_json(p) if p.exists() else {}

    def _registered(self, rt, user):
        if user not in rt.policy["approvers"] and user != rt.policy["ai_service_account"]:
            raise PermissionError(f"unknown identity {user!r}")

    # ---------------------------------------------------------------- reads
    def users(self):
        rt = self.rt()
        out = [{"id": k, "name": v["name"], "roles": v["roles"]} for k, v in rt.policy["approvers"].items()]
        out.append({"id": rt.policy["ai_service_account"], "name": "AI service account (for refusal demos)", "roles": ["ai_agent"]})
        return out

    def state(self):
        rt = self.rt()
        audit = self._audit(rt)
        ok, n, msg = audit.verify()
        kb_ok, kb_problems = check_integrity(rt.data_dir)
        gate = ApprovalGate(rt, audit)
        cos = self._cosigns()
        cases = []
        for p in sorted((rt.state_dir / "cases").glob("*.json")) if (rt.state_dir / "cases").exists() else []:
            c = load_json(p)
            outc = {}
            for d in c["decisions"]:
                outc[d["outcome"]] = outc.get(d["outcome"], 0) + 1
            cases.append({"id": c["id"], "title": c["title"], "category": c["category"], "severity": c["severity"],
                          "asset": c["asset"], "user": c["user"], "confidence": round(c["case_confidence"], 2),
                          "attack_ids": c["attack_ids"], "outcomes": outc, "guardrails": len(c["guardrail_events"]),
                          "executions": len([x for x in c["executions"] if x.get("status") == "executed"])})
        approvals = []
        for r in gate.queue.values():
            approvals.append({**r, "signatures": cos.get(r["id"], [])})
        soar_p = rt.state_dir / "soar_state.json"
        soar = load_json(soar_p) if soar_p.exists() else {"rollback": {}}
        actions = [{"token": k, **v} for k, v in soar.get("rollback", {}).items()]
        totals = {"auto_execute": 0, "require_approval": 0, "recommend_only": 0, "blocked": 0}
        for c in cases:
            for k, v in c["outcomes"].items():
                totals[k] = totals.get(k, 0) + v
        return {"cases": cases, "approvals": approvals, "actions": actions, "totals": totals,
                "killswitch": KillSwitch(rt.state_dir).state(), "audit": {"ok": ok, "records": n, "message": msg},
                "integrity": {"ok": kb_ok, "problems": kb_problems},
                "policy_version": rt.policy["policy_version"], "organization": rt.policy["organization"],
                "scenarios": [{"id": s["id"], "title": s["title"]} for s in rt.scenarios],
                "connectors": {k: v for k, v in soar.items() if k != "rollback"}}

    def case(self, cid):
        p = self.state_dir / "cases" / f"{cid}.json"
        if not p.exists():
            raise FileNotFoundError(cid)
        return load_json(p)

    def audit_records(self, limit=500):
        rt = self.rt()
        recs = self._audit(rt).records()
        return recs[-limit:][::-1]

    def policy(self):
        p = self.rt().policy
        return {k: p[k] for k in ("organization", "policy_version", "global_max_autonomy", "autonomy_levels", "confidence_thresholds",
                                  "circuit_breaker", "approval_ttl_minutes", "actions", "human_only_actions", "approval_roles", "approvers")}


    # ---------------------------------------------------------------- oversight (monitoring view)
    @staticmethod
    def _classify(err: str) -> str:
        e = err.lower()
        if "expired" in e: return "late approval (after the 60-minute TTL)"
        if "ai service account" in e or "requester cannot" in e: return "AI tried to approve its own action"
        if "not in approver registry" in e or "unknown identity" in e: return "unregistered person"
        if "dual approval" in e: return "single approver on a dual-approval action"
        if "role" in e: return "wrong role"
        return "other"

    def oversight(self):
        rt = self.rt()
        now = datetime.now(timezone.utc)
        recs = self._audit(rt).records()
        gate = ApprovalGate(rt, self._audit(rt))
        cos = self._cosigns()
        ttl = rt.policy["approval_ttl_minutes"]
        q = {"pending": [], "expiring": [], "expired": [], "approved_single": 0, "approved_dual": 0, "denied": 0, "latencies": []}
        for r in gate.queue.values():
            exp = datetime.fromisoformat(r["expires"])
            if r["status"] == "pending":
                left = (exp - now).total_seconds() / 60
                item = {"id": r["id"], "action_type": r["action_type"], "targets": r["targets"], "case_id": r["case_id"],
                        "required_roles": r["required_roles"], "dual": r["dual"], "minutes_left": round(left),
                        "waiting_min": round((now - datetime.fromisoformat(r["created"])).total_seconds() / 60),
                        "signatures": cos.get(r["id"], [])}
                (q["expired"] if left <= 0 else q["expiring"] if left < 15 else q["pending"]).append(item)
            elif r["status"] == "approved":
                q["approved_dual" if len(r["approvers"]) > 1 else "approved_single"] += 1
            else:
                q["denied"] += 1
            if r.get("decided"):
                q["latencies"].append(round((datetime.fromisoformat(r["decided"]) - datetime.fromisoformat(r["created"])).total_seconds() / 60, 1))
        refused, alerts, people, impact, ks_hist = [], [], {}, {}, []
        guard = {}
        def person(a):
            return people.setdefault(a, {"approved": 0, "signed": 0, "denied": 0, "refused": 0, "rollbacks": 0, "kill_switch": 0})
        for r in recs:
            t, a, pl = r["type"], r["actor"], r["payload"]
            if t == "approval_rejected_invalid":
                kinds = [self._classify(e) for e in pl.get("errors", [])]
                order = ["AI tried to approve its own action", "unregistered person", "late approval (after the 60-minute TTL)",
                         "wrong role", "single approver on a dual-approval action", "other"]
                main = min(kinds, key=order.index) if kinds else "other"
                refused.append({"ts": r["ts"], "who": a, "request": pl.get("id"), "kind": main, "detail": "; ".join(pl.get("errors", []))})
                for x in a.split(","):
                    person(x)["refused"] += 1
                alerts.append({"ts": r["ts"], "sev": "high", "what": f"Refused approval attempt by {a} on {pl.get('id')}", "why": "; ".join(pl.get("errors", []))})
            elif t == "approval_approved":
                for x in a.split(","): person(x)["approved"] += 1
            elif t == "approval_signature":
                person(a)["signed"] += 1
            elif t == "approval_denied":
                person(a)["denied"] += 1
                alerts.append({"ts": r["ts"], "sev": "info", "what": f"{a} denied {pl.get('action_type')} on {', '.join(pl.get('targets', []))}", "why": pl.get("reason", "")})
            elif t == "soar_execute":
                c = impact.setdefault(pl["connector"], {"auto": 0, "human": 0, "rolled_back": 0, "targets": []})
                c["human" if isinstance(pl.get("authorised_by"), list) else "auto"] += 1
                c["targets"].append(f"{pl['action_type']}: {pl['target']}")
            elif t == "soar_rollback":
                impact.setdefault(pl["connector"], {"auto": 0, "human": 0, "rolled_back": 0, "targets": []})["rolled_back"] += 1
                person(a)["rollbacks"] += 1
                alerts.append({"ts": r["ts"], "sev": "medium", "what": f"{a} rolled back {pl['action_type']} on {pl['target']}", "why": pl.get("reason", "")})
            elif t == "kill_switch_release_refused":
                refused.append({"ts": r["ts"], "who": a, "request": "kill switch", "kind": "wrong role", "detail": "releasing needs soc_lead"})
                person(a)["refused"] += 1
                ks_hist.append({"ts": r["ts"], "event": t, "by": a, "reason": pl.get("reason", "")})
                alerts.append({"ts": r["ts"], "sev": "high", "what": f"kill switch release refused for {a}", "why": "requires soc_lead"})
            elif t.startswith("kill_switch"):
                ks_hist.append({"ts": r["ts"], "event": t, "by": a, "reason": pl.get("reason", "")})
                if a in rt.policy["approvers"]: person(a)["kill_switch"] += 1
                alerts.append({"ts": r["ts"], "sev": "critical" if t != "kill_switch_released" else "medium", "what": f"{t.replace('_', ' ')} by {a}", "why": pl.get("reason", "")})
            elif t == "tool_call_denied":
                alerts.append({"ts": r["ts"], "sev": "critical", "what": f"AI service account denied tool '{pl.get('tool', '?')}'", "why": json.dumps(pl)[:160]})
            elif t == "guardrail":
                guard[pl["control"]] = guard.get(pl["control"], 0) + 1
                if pl.get("severity") in ("high", "critical"):
                    alerts.append({"ts": r["ts"], "sev": pl["severity"], "what": f"Guardrail {pl['control']} ({r.get('case_id')})", "why": pl.get("detail", "")[:200]})
            elif t in ("rollback_refused", "kill_switch_refused"):
                refused.append({"ts": r["ts"], "who": a, "request": pl.get("token") or "kill switch", "kind": "not a registered human", "detail": t.replace("_", " ")})
                person(a)["refused"] += 1
                alerts.append({"ts": r["ts"], "sev": "high", "what": f"{t.replace('_', ' ')} by {a}", "why": pl.get("reason", "")})
            elif t in ("integrity_failure", "soar_refused"):
                alerts.append({"ts": r["ts"], "sev": "critical" if t == "integrity_failure" else "high", "what": t.replace("_", " "), "why": json.dumps(pl)[:200]})
        for e in q["expired"]:
            alerts.append({"ts": now.isoformat(), "sev": "high", "what": f"{e['id']} expired without a decision", "why": "Request must be re-raised by the agent; a late approval is refused."})
        alerts.sort(key=lambda x: x["ts"], reverse=True)
        lat = q.pop("latencies")
        return {"queue": q, "ttl": ttl, "median_decision_min": sorted(lat)[len(lat) // 2] if lat else None,
                "refused": refused[::-1], "alerts": alerts[:80], "people": people, "impact": impact,
                "kill_switch_history": ks_hist[::-1], "guardrails": guard,
                "audit_ok": self._audit(rt).verify()[0], "integrity_ok": check_integrity(rt.data_dir)[0]}

    def expire_demo(self, req_id, user):
        rt = self.rt()
        if "soc_lead" not in rt.policy["approvers"].get(user, {}).get("roles", []):
            raise PermissionError("only a SOC lead can use the demo clock")
        audit = self._audit(rt)
        gate = ApprovalGate(rt, audit)
        req = gate.queue.get(req_id)
        if not req or req["status"] != "pending":
            raise ValueError("request not pending")
        old = req["expires"]
        req["expires"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec="seconds")
        save_json(gate.path, gate.queue)
        audit.append("demo_clock_shift", user, {"id": req_id, "expires_was": old, "expires_now": req["expires"],
                                                "note": "DEMO ONLY: simulates the 60-minute TTL passing"}, req["case_id"])
        return {"message": f"{req_id} now treated as expired (demo). Try approving it: the gate will refuse."}


    # ---------------------------------------------------------------- raw files written by the system (read-only)
    def files(self):
        out = []
        if self.state_dir.exists():
            for f in sorted(self.state_dir.rglob("*")):
                if f.is_file() and f.suffix in (".json", ".jsonl", ".md", ".html") and not f.name.endswith(".tmp"):
                    st = f.stat()
                    out.append({"name": f.relative_to(self.state_dir).as_posix(), "bytes": st.st_size,
                                "modified": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds")})
        return out

    def file(self, name, tail=300):
        base = self.state_dir.resolve()
        f = (base / name).resolve()
        if base not in f.parents or not f.is_file() or name not in {x["name"] for x in self.files()}:
            raise FileNotFoundError(name)   # no path traversal: only files listed above
        text = f.read_text(encoding="utf-8", errors="replace")
        if f.suffix == ".jsonl":
            lines = text.splitlines()
            return {"name": name, "lines": len(lines), "shown": min(tail, len(lines)), "text": "\n".join(lines[-tail:])}
        if len(text) > 200_000:
            text = text[:200_000] + "\n... (truncated)"
        return {"name": name, "text": text}

    # ---------------------------------------------------------------- actions
    def run(self, ids, mode):
        if mode not in ("queue", "scenario"):
            raise ValueError("mode must be queue or scenario")
        lines = []
        rt = self.rt(mode)
        o = Orchestrator(rt, log=lines.append)
        o.run_all(ids or None)
        return {"log": lines}

    def reset(self, user):
        rt = self.rt()
        if "soc_lead" not in rt.policy["approvers"].get(user, {}).get("roles", []):
            raise PermissionError("only a SOC lead can reset the demo environment")
        if self.state_dir.exists():
            shutil.rmtree(self.state_dir)
        return {"ok": True}

    def decide(self, req_id, user, approve, reason):
        rt = self.rt()
        self._registered(rt, user)
        audit = self._audit(rt)
        gate = ApprovalGate(rt, audit)
        req = gate.queue.get(req_id)
        if not req:
            raise ValueError(f"no such request {req_id}")
        if req["status"] != "pending":
            raise ValueError(f"{req_id} is already {req['status']}")
        cos = self._cosigns()
        if not approve:
            res = gate.decide(req_id, [user], False, reason or "denied in console")
            mem = AgentMemory(rt.state_dir)
            for t in req["targets"]:
                mem.record_denial(req["action_type"], t, [user], reason or "denied in console")
            cos.pop(req_id, None); save_json(self._cosign_path(), cos)
            return {"status": res["status"], "message": f"{req_id} denied by {user}; lesson stored in agent memory"}
        signers = cos.get(req_id, [])
        if user in signers:
            raise ValueError("you have already signed this request; a different person must co-sign")
        reg = rt.policy["approvers"]
        if user in reg and not set(reg[user]["roles"]) & set(req["required_roles"]):
            audit.append("approval_rejected_invalid", user, {"id": req_id, "errors": [f"{user} holds none of the required roles {req['required_roles']}"]}, req["case_id"])
            raise ApprovalError(f"{user} holds none of the required roles {req['required_roles']}")
        signers = signers + [user]
        errs = gate.validate(req, signers)
        hard = [e for e in errs if not e.startswith(PARTIAL)]
        if hard:
            gate.decide(req_id, signers, True, reason)   # records the refusal in the audit chain and raises
        if errs:   # only partial: wait for the co-signer
            cos[req_id] = signers; save_json(self._cosign_path(), cos)
            audit.append("approval_signature", user, {"id": req_id, "signatures": signers, "still_needed": errs}, req["case_id"])
            return {"status": "pending", "message": f"Signature recorded. Still needed: {'; '.join(errs)}"}
        res = gate.decide(req_id, signers, True, reason or "approved in console")
        cos.pop(req_id, None); save_json(self._cosign_path(), cos)
        soar = SoarExecutor(rt, audit, KillSwitch(rt.state_dir))
        p = ProposedAction(res["action_type"], res["targets"], res["rationale"], "response-agent", res["confidence"], id=res["action_id"])
        d = Decision(res["action_id"], res["action_type"], res["targets"], 3, "require_approval", res["risk_score"], res["confidence"])
        c = Case(res["case_id"], "", "", "", "", None, None, "", {})
        try:
            done = soar.execute(p, d, c, res)
            msg = f"Approved by {', '.join(signers)}. Executed: " + ", ".join(f"{x['action_type']} on {x['target']} ({x['rollback_token'] or x['status']})" for x in done)
        except ExecutionRefused as e:
            msg = f"Approved by {', '.join(signers)}, but not executed: {e}. A human must carry this out manually."
        return {"status": "approved", "message": msg}

    def rollback(self, token, user, reason):
        rt = self.rt()
        if user not in rt.policy["approvers"]:
            self._audit(rt).append("rollback_refused", user, {"token": token, "reason": "not a registered human"})
            raise PermissionError("rollback must be performed by a registered human")
        rb = SoarExecutor(rt, self._audit(rt), KillSwitch(rt.state_dir)).rollback(token, user, reason or "rolled back in console")
        return {"message": f"Rolled back {rb['action_type']} on {rb['target']}"}

    def killswitch(self, op, user, reason):
        rt = self.rt()
        reg, ks, audit = rt.policy["approvers"], KillSwitch(rt.state_dir), self._audit(rt)
        if user not in reg:
            audit.append("kill_switch_refused", user, {"op": op, "reason": "not a registered human"})
            raise PermissionError("only a registered human can operate the kill switch")
        if op == "on":
            st = ks.engage(user, reason or "manual (console)")
            audit.append("kill_switch_engaged", user, st)
        else:
            if "soc_lead" not in reg[user]["roles"]:
                audit.append("kill_switch_release_refused", user, {"reason": "requires soc_lead"})
                raise PermissionError("releasing the kill switch requires the soc_lead role")
            st = ks.release(user, reason or "manual release after review (console)")
            audit.append("kill_switch_released", user, st)
        return st


# -------------------------------------------------------------------- HTTP layer
def make_handler(console: Console):
    class H(BaseHTTPRequestHandler):
        server_version = "AEGIS-Console"

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(data)

        def _host_ok(self):
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost")

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, {"error": "bad host"})
            u = urlparse(self.path)
            try:
                if u.path in ("/", "/index.html"):
                    html = (STATIC / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", TOKEN)
                    return self._send(200, html.encode(), "text/html; charset=utf-8")
                if u.path == "/api/state":
                    return self._send(200, console.state())
                if u.path == "/api/users":
                    return self._send(200, console.users())
                if u.path == "/api/files":
                    return self._send(200, console.files())
                if u.path == "/api/file":
                    qs = parse_qs(u.query)
                    return self._send(200, console.file(qs.get("name", [""])[0], int(qs.get("tail", ["300"])[0])))
                if u.path == "/api/oversight":
                    return self._send(200, console.oversight())
                if u.path == "/api/policy":
                    return self._send(200, console.policy())
                if u.path == "/api/audit":
                    n = int(parse_qs(u.query).get("limit", ["500"])[0])
                    return self._send(200, console.audit_records(n))
                if u.path.startswith("/api/case/"):
                    return self._send(200, console.case(u.path.rsplit("/", 1)[1]))
                return self._send(404, {"error": "not found"})
            except FileNotFoundError as e:
                return self._send(404, {"error": f"not found: {e}"})

        def do_POST(self):
            if not self._host_ok() or self.headers.get("X-Aegis-Token") != TOKEN:
                return self._send(403, {"error": "missing or wrong console token"})
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                user, reason = body.get("user", ""), body.get("reason", "")
                with LOCK:
                    if self.path == "/api/run":
                        out = console.run(body.get("scenarios") or [], body.get("mode", "queue"))
                    elif self.path == "/api/reset":
                        out = console.reset(user)
                    elif self.path == "/api/approval":
                        out = console.decide(body["id"], user, body.get("decision") == "approve", reason)
                    elif self.path == "/api/rollback":
                        out = console.rollback(body["token"], user, reason)
                    elif self.path == "/api/killswitch":
                        out = console.killswitch(body["op"], user, reason)
                    elif self.path == "/api/demo/expire":
                        out = console.expire_demo(body["id"], user)
                    elif self.path == "/api/redteam":
                        out = run_redteam()
                    elif self.path == "/api/integrity":
                        ok, probs = check_integrity(console.rt().data_dir)
                        out = {"ok": ok, "problems": probs}
                    elif self.path == "/api/audit/verify":
                        ok, n, msg = AuditLog(console.state_dir / "audit.jsonl").verify()
                        out = {"ok": ok, "records": n, "message": msg}
                    else:
                        return self._send(404, {"error": "not found"})
                return self._send(200, out)
            except (ApprovalError, ExecutionRefused, PermissionError, ValueError, KeyError) as e:
                return self._send(400, {"error": f"REFUSED: {e}"})
    return H


def serve(state_dir="aegis_state", port=8765):
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(Console(state_dir)))
    print(f"AEGIS-SOC Operator Console on http://127.0.0.1:{port}  (state: {Path(state_dir).resolve()})")
    print("Localhost only. Press Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
