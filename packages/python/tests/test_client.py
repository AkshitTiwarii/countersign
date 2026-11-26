from __future__ import annotations

import asyncio
import json
import socket

import pytest

from countersign import Countersign, CountersignError, Guarded


def test_allowed_call_runs_with_canonical_args_and_commits(fake, session):
    fake.rule("billing::invoice.create", corrections={"total": 300})
    seen = []

    def create_invoice(args):
        seen.append(args)
        return {"invoice": "inv_1", "total": args["total"]}

    guarded = session.guard("billing::invoice.create", create_invoice)
    r = guarded({"customer": "cus_1", "qty": 3, "unit": 100, "total": 999})

    assert isinstance(r, Guarded)
    assert r.status == "ok" and r["status"] == "ok"
    assert seen == [{"customer": "cus_1", "qty": 3, "unit": 100, "total": 300}]  # corrected, not raw
    assert r.result == {"invoice": "inv_1", "total": 300}
    assert r.corrected == ["total"]
    assert dict(r) == {"status": "ok", "result": r.result, "decision_id": r.decision_id, "corrected": ["total"]}
    assert len(fake.commits()) == 1 and fake.commits()[0]["ok"] is True
    assert fake.commits()[0]["token"] == "tok-" + r.decision_id
    assert fake.decisions[r.decision_id]["status"] == "executed"


def test_keyword_call_and_unpack(fake, session):
    fake.rule("crm::customers.get")
    guarded = session.guard("crm::customers.get", lambda id: {"id": id}, unpack=True)
    r = guarded(id="cus_9")
    assert r.ok and r.result == {"id": "cus_9"} and r.corrected is None


def test_failed_tool_commits_not_ok_and_reraises(fake, session):
    fake.rule("crm::customers.get")

    def boom(_args):
        raise RuntimeError("crm down")

    with pytest.raises(RuntimeError, match="crm down"):
        session.guard("crm::customers.get", boom)({"id": "x"})
    assert [c["ok"] for c in fake.commits()] == [False]
    assert next(iter(fake.decisions.values()))["status"] == "released"


def test_blocked_returns_structured_result_and_never_calls_fn(fake, session):
    fake.rule("payments::refund.create", verdict="block", reason="refund exceeds order total", remedy={"action": "reduce", "message": "Refund at most 12000."})
    called = []
    r = session.guard("payments::refund.create", lambda a: called.append(a))({"order_id": "A-1", "amount": 48000})

    assert called == []
    assert r.status == "blocked"
    assert r.reason == "refund exceeds order total"
    assert r.remedy == {"action": "reduce", "message": "Refund at most 12000."}
    assert r.decision_id and "result" not in r
    assert fake.commits() == []
    assert json.loads(r.to_json())["remedy"]["action"] == "reduce"


def test_pending_return_gives_approval_url(fake, session):
    fake.rule("payments::refund.create", verdict="approve")
    r = session.guard("payments::refund.create", lambda a: pytest.fail("must not run"))({"amount": 12000})
    assert r.status == "pending_approval"
    assert r.approval_url.startswith(fake.url + "/approve/")
    assert r.message == "A person must approve this refund."
    assert fake.calls("GET") == []


def test_pending_wait_polls_until_ready_then_runs(fake, session):
    fake.rule("payments::refund.create", verdict="approve", polls_until="ready", polls=3)
    ran = []
    g = session.guard("payments::refund.create", lambda a: ran.append(a) or "refunded", on_approval="wait", poll_interval=0.01)
    r = g({"order_id": "A-1", "amount": 12000})
    assert r.status == "ok" and r.result == "refunded"
    assert ran == [{"order_id": "A-1", "amount": 12000}]
    assert len(fake.calls("GET", "/v1/decisions/")) == 3
    assert fake.commits()[0]["ok"] is True


@pytest.mark.parametrize("final", ["denied", "expired"])
def test_pending_wait_ends_denied_or_expired(fake, session, final):
    fake.rule("payments::refund.create", verdict="approve", polls_until=final, polls=1)
    r = session.guard("payments::refund.create", lambda a: pytest.fail("must not run"), on_approval="wait", poll_interval=0.01)({"amount": 1})
    assert r.status == final and r.message and r.decision_id


def test_pending_wait_times_out_as_pending(fake, session):
    fake.rule("payments::refund.create", verdict="approve")
    r = session.guard("payments::refund.create", lambda a: pytest.fail("must not run"), on_approval="wait", poll_interval=0.01, wait_timeout=0.05)({"amount": 1})
    assert r.status == "pending_approval"


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_unreachable_server_fails_closed():
    cs = Countersign(f"http://127.0.0.1:{_closed_port()}", "t", "p", timeout=2)
    r = cs.session().guard("x::y", lambda a: pytest.fail("must not run"))({"a": 1})
    assert r.status == "blocked"
    assert r.remedy["action"] == "retry_later"
    assert r.reason.startswith("Countersign unavailable:")
    assert r.decision_id is None


def test_bad_token_fails_closed(fake):
    r = Countersign(fake.url, "wrong", "p").session().guard("x::y", lambda a: pytest.fail("must not run"))({})
    assert r.status == "blocked" and "unauthorized" in r.reason and r.remedy["action"] == "retry_later"


def test_raw_api_raises_countersign_error(fake, session):
    with pytest.raises(CountersignError) as e:
        session.get("00000000-0000-0000-0000-000000000000")
    assert e.value.status == 404


def test_remote_tool_calls_execute(fake, session):
    fake.rule("payments::refund.create", executor="server", result={"refund": "re_1"})
    r = session.remote("payments::refund.create")({"order_id": "A-1", "amount": 12000})
    assert r.status == "ok" and r.result == {"refund": "re_1"}
    ex = fake.calls("POST", "/v1/decisions/")
    assert len(ex) == 1 and ex[0][1].endswith("/execute") and ex[0][2] == {"token": "tok-" + r.decision_id}
    assert fake.commits() == []


def test_guard_on_server_executed_tool_never_runs_fn(fake, session):
    fake.rule("payments::refund.create", executor="server")
    r = session.guard("payments::refund.create", lambda a: pytest.fail("must not run locally"))({"amount": 5})
    assert r.ok and r.result == {"sent": {"amount": 5}}


def test_remote_on_client_tool_raises_and_releases(fake, session):
    fake.rule("crm::customers.get")
    with pytest.raises(CountersignError, match='must be configured under "execute:"'):
        session.remote("crm::customers.get")({"id": "x"})
    assert [c["ok"] for c in fake.commits()] == [False]


def test_decide_body_omits_none_and_sends_rationale_and_key(fake, cs):
    fake.rule("crm::customers.get")
    s = cs.session("s-2")
    s.guard("crm::customers.get", lambda a: 1)({"id": "a"})
    s.guard("crm::customers.get", lambda a: 1, rationale=lambda a: f"look up {a['id']}", idempotency_key="k1")({"id": "b"})
    bodies = [b for _, _, b in fake.calls("POST", "/v1/decide")]
    assert bodies[0] == {"session": "s-2", "principal": "support-agent", "tool": "crm::customers.get", "args": {"id": "a"}}
    assert bodies[1]["rationale"] == "look up b" and bodies[1]["idempotency_key"] == "k1"
    m = Countersign(fake.url, "x", "p", model="gpt-x").session()._decide_body("t", {}, None, None)
    assert m["model"] == "gpt-x" and "rationale" not in m


def test_idempotent_retry_does_not_execute_twice(fake, session):
    fake.rule("payments::refund.create", executor="server")
    refund = session.remote("payments::refund.create", idempotency_key=lambda a: f"refund-{a['order_id']}")
    first = refund({"order_id": "A-1", "amount": 1})
    second = refund({"order_id": "A-1", "amount": 1})
    assert first.ok
    assert second.status == "blocked" and second.decision_id == first.decision_id
    assert len([c for c in fake.calls("POST", "/v1/decisions/") if c[1].endswith("/execute")]) == 1


def test_session_ids_are_unique(cs):
    assert cs.session().id != cs.session().id
    assert "agent-token" not in repr(cs)


# ---------------- async ----------------

def test_async_guard_allowed_blocked_and_wait(fake, session):
    fake.rule("crm::customers.get", corrections={"id": "cus_1"})
    fake.rule("payments::refund.create", verdict="approve", polls_until="ready", polls=2)
    fake.rule("mail::send", verdict="block", reason="untrusted data in session")

    async def lookup(args):
        await asyncio.sleep(0)
        return args["id"]

    async def main():
        a = await session.guard("crm::customers.get", lookup)({"id": "CUS_1 "})
        b = await session.guard("payments::refund.create", lookup, on_approval="wait", poll_interval=0.01)({"id": "r"})
        c = await session.guard("mail::send", lookup)({"id": "m"})
        d = await session.remote("mail::send", is_async=True)({"to": "x"})
        return a, b, c, d

    a, b, c, d = asyncio.run(main())
    assert a.ok and a.result == "cus_1" and a.corrected == ["id"]
    assert b.ok and b.result == "r"
    assert c.status == "blocked" and c.reason == "untrusted data in session"
    assert d.status == "blocked"
    assert [x["ok"] for x in fake.commits()] == [True, True]


def test_async_unreachable_fails_closed():
    cs = Countersign(f"http://127.0.0.1:{_closed_port()}", "t", "p", timeout=2)

    async def fn(args):
        pytest.fail("must not run")

    r = asyncio.run(cs.session().guard("x::y", fn)({}))
    assert r.status == "blocked" and r.remedy["action"] == "retry_later"


def test_async_without_httpx_uses_stdlib_in_thread(fake, session, monkeypatch):
    import countersign.client as client

    monkeypatch.setattr(client, "_httpx", None)
    fake.rule("crm::customers.get")

    async def fn(args):
        return args["id"]

    r = asyncio.run(session.guard("crm::customers.get", fn)({"id": "a"}))
    assert r.ok and r.result == "a" and fake.commits()[0]["ok"] is True
