"""A fake, in-process Countersign server that mimics the HTTP API closely enough for the client."""

from __future__ import annotations

import json
import sys
import threading
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from countersign import Countersign  # noqa: E402

AGENT_TOKEN = "agent-token-for-tests"
DECIDE_KEYS = {"session", "principal", "tool", "args", "model", "rationale", "idempotency_key"}


@dataclass
class Rule:
    verdict: str = "allow"  # allow | block | approve
    executor: str = "client"
    corrections: dict[str, Any] = field(default_factory=dict)
    reason: str = "rule matched"
    remedy: Optional[dict[str, Any]] = None
    polls_until: Optional[str] = None  # for approve: status after `polls` GETs ("ready" | "denied" | "expired")
    polls: int = 0
    result: Any = None


class FakeCountersign:
    def __init__(self) -> None:
        self.rules: dict[str, Rule] = {}
        self.decisions: dict[str, dict[str, Any]] = {}
        self.idem: dict[tuple[str, str, str], str] = {}
        self.requests: list[tuple[str, str, Any]] = []
        self.lock = threading.Lock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    # ---------- test helpers ----------
    def rule(self, tool: str, **kw: Any) -> Rule:
        self.rules[tool] = Rule(**kw)
        return self.rules[tool]

    def approve(self, decision_id: str) -> None:
        self.decisions[decision_id]["status"] = "ready"

    def calls(self, method: str, prefix: str = "") -> list[tuple[str, str, Any]]:
        return [r for r in self.requests if r[0] == method and r[1].startswith(prefix)]

    def commits(self) -> list[Any]:
        return [b for m, p, b in self.requests if m == "POST" and p.endswith("/commit")]

    # ---------- API ----------
    def view(self, d: dict[str, Any], with_token: bool) -> dict[str, Any]:
        out = {k: v for k, v in d.items() if not k.startswith("_")}
        out["token"] = d["_token"] if with_token and d["status"] == "ready" else None
        if out["token"] is None:
            del out["token"]
        if d["status"] == "pending_approval":
            out["approval"] = {"url": f"{self.url}/approve/{d['decision_id']}?k=abc", "approvers": 1, "expires_at": 9_999_999_999_999}
        return out

    def decide(self, body: dict[str, Any]) -> tuple[int, Any]:
        if set(body) - DECIDE_KEYS or not DECIDE_KEYS - {"model", "rationale", "idempotency_key"} <= set(body):
            return 400, {"error": "invalid request"}
        if any(v is None for v in body.values()):
            return 400, {"error": "invalid request: null"}
        key = body.get("idempotency_key")
        if key:
            prior = self.idem.get((body["session"], body["tool"], key))
            if prior:
                return 200, self.view(self.decisions[prior], True)
        rule = self.rules.get(body["tool"], Rule(verdict="block", reason="no rule for this tool", remedy={"action": "stop", "message": "This tool is not allowed."}))
        did = str(uuid.uuid4())
        status = {"allow": "ready", "block": "blocked", "approve": "pending_approval"}[rule.verdict]
        d = {
            "decision_id": did,
            "verdict": rule.verdict,
            "enforced": True,
            "status": status,
            "reasons": [rule.reason],
            "args": {**body["args"], **rule.corrections},
            "payload_hash": "h-" + did[:8],
            "executor": rule.executor,
            "_token": "tok-" + did,
            "_rule": rule,
            "_polls": 0,
            "_request": body,
        }
        if rule.remedy or rule.verdict == "approve":
            d["remedy"] = rule.remedy or {"action": "wait_for_approval", "message": "A person must approve this refund."}
        self.decisions[did] = d
        if key:
            self.idem[(body["session"], body["tool"], key)] = did
        return 200, self.view(d, True)

    def get(self, did: str) -> tuple[int, Any]:
        d = self.decisions.get(did)
        if not d:
            return 404, {"error": "unknown decision"}
        rule: Rule = d["_rule"]
        if d["status"] == "pending_approval" and rule.polls_until:
            d["_polls"] += 1
            if d["_polls"] >= rule.polls:
                d["status"] = rule.polls_until
        return 200, self.view(d, True)

    def finish(self, did: str, suffix: str, body: dict[str, Any]) -> tuple[int, Any]:
        d = self.decisions.get(did)
        if not d:
            return 404, {"error": "unknown decision"}
        if body.get("token") != d["_token"]:
            return 403, {"error": "invalid execution token"}
        if d["status"] != "ready":
            return 409, {"error": f"decision is {d['status']}, not ready"}
        if suffix == "/commit":
            d["status"] = "executed" if body.get("ok", True) else "released"
            return 200, self.view(d, False)
        if d["executor"] != "server":
            return 400, {"error": "this tool is executed by the client; use commit"}
        d["status"] = "executed"
        rule: Rule = d["_rule"]
        return 200, {"decision": self.view(d, False), "result": rule.result if rule.result is not None else {"sent": d["args"]}}

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def _send(self, status: int, body: Any) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _route(self, method: str) -> None:
                n = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}") if method == "POST" else None
                with fake.lock:
                    fake.requests.append((method, self.path, body))
                    if self.headers.get("authorization") != f"Bearer {AGENT_TOKEN}":
                        return self._send(401, {"error": "unauthorized"})
                    if method == "POST" and self.path == "/v1/decide":
                        return self._send(*fake.decide(body))
                    parts = self.path.split("/")  # ['', 'v1', 'decisions', id, suffix?]
                    if len(parts) >= 4 and parts[1:3] == ["v1", "decisions"]:
                        if method == "GET" and len(parts) == 4:
                            return self._send(*fake.get(parts[3]))
                        if method == "POST" and len(parts) == 5 and parts[4] in ("commit", "execute"):
                            return self._send(*fake.finish(parts[3], "/" + parts[4], body))
                    self._send(404, {"error": "not found"})

            def do_GET(self) -> None:
                self._route("GET")

            def do_POST(self) -> None:
                self._route("POST")

        return H


@pytest.fixture
def fake():
    f = FakeCountersign()
    t = threading.Thread(target=f.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    t.start()
    yield f
    f.server.shutdown()
    f.server.server_close()


@pytest.fixture
def cs(fake: FakeCountersign) -> Countersign:
    return Countersign(fake.url, AGENT_TOKEN, "support-agent", timeout=5)


@pytest.fixture
def session(cs: Countersign):
    return cs.session("sess-1")
