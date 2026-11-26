"""Countersign client: wrap any agent tool so every call is checked before it runs.

    cs = Countersign(url, token, principal="support-agent")
    session = cs.session()                                   # one per agent run
    refund = session.guard("payments::refund.create", issue_refund)
    refund({"order_id": "A-1042", "amount": 38000})

Results are never raised at the model. A blocked or pending call returns a structured
``Guarded`` result the agent can read and act on, and errors talking to Countersign fail closed.
Mirrors ``@countersign/sdk`` (TypeScript).
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal, Mapping, Optional, Union

from ._types import CountersignError, Decision, Guarded

try:  # optional: a native async transport
    import httpx as _httpx  # type: ignore
except Exception:  # pragma: no cover - exercised only without httpx
    _httpx = None

__all__ = ["Countersign", "Session"]

_SSL_CTX: Any = None


def _ssl_context() -> Any:
    """Build the TLS context once; creating one per request is slow (it reloads the CA bundle)."""
    global _SSL_CTX
    if _SSL_CTX is None:
        import ssl

        _SSL_CTX = ssl.create_default_context()
    return _SSL_CTX

_GET = object()

Args = dict[str, Any]
StrOrFn = Union[str, Callable[[Args], Optional[str]], None]
ApprovalHandler = Callable[[Decision], Union[Decision, Awaitable[Decision]]]
OnApproval = Union[Literal["return", "wait"], ApprovalHandler]

UNAVAILABLE_MESSAGE = "The safety check is unavailable, so this action did not run. Try again later."


def _unavailable(e: BaseException) -> Guarded:
    return Guarded(
        status="blocked",
        reason=f"Countersign unavailable: {e}",
        remedy={"action": "retry_later", "message": UNAVAILABLE_MESSAGE},
    )


def _not_ready(d: Decision) -> Guarded:
    if d.status == "pending_approval":
        return Guarded(
            status="pending_approval",
            decision_id=d.decision_id,
            approval_url=(d.approval or {}).get("url", ""),
            message=(d.remedy or {}).get("message") or "A person must approve this exact request before it runs.",
        )
    if d.status == "denied":
        return Guarded(status="denied", decision_id=d.decision_id, message="A person rejected this request. Do not retry it; tell the user.")
    if d.status == "expired":
        return Guarded(status="expired", decision_id=d.decision_id, message="Nobody approved this request in time. Ask the user before trying again.")
    return Guarded(status="blocked", decision_id=d.decision_id, reason=d.reasons[-1] if d.reasons else "blocked", remedy=d.remedy)


def _canon(v: Any) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), default=str)


def _corrected(canonical: Args, raw: Args) -> Optional[list[str]]:
    keys = [k for k in canonical if k not in raw or _canon(canonical[k]) != _canon(raw[k])]
    return keys or None


def _resolve(v: StrOrFn, args: Args) -> Optional[str]:
    return v(args) if callable(v) else v


@dataclass(frozen=True)
class _Opts:
    on_approval: OnApproval = "return"
    wait_timeout: float = 15 * 60.0
    poll_interval: float = 1.5
    rationale: StrOrFn = None
    idempotency_key: StrOrFn = None
    unpack: bool = False


class Countersign:
    """Connection settings for a Countersign server.

    :param url: base URL, e.g. ``http://127.0.0.1:7070``
    :param token: the agent bearer token
    :param principal: who the agent acts for (budgets and maker-checker use this)
    :param model: optional model id, recorded for auditors
    :param timeout: seconds before a request is abandoned (fail closed)
    """

    def __init__(self, url: str, token: str, principal: str, model: Optional[str] = None, timeout: float = 10.0) -> None:
        if not url or not token or not principal:
            raise ValueError("url, token and principal are required")
        self.url = url.rstrip("/")
        self.token = token
        self.principal = principal
        self.model = model
        self.timeout = timeout

    def __repr__(self) -> str:  # never print the token
        return f"Countersign(url={self.url!r}, principal={self.principal!r})"

    def _headers(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.token}", "content-type": "application/json", "accept": "application/json"}

    @staticmethod
    def _parse(status: int, raw: bytes) -> dict[str, Any]:
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        if status >= 400:
            raise CountersignError(str(data.get("error") or f"Countersign responded {status}"), status)
        return data

    def request(self, path: str, body: Any = _GET) -> dict[str, Any]:
        """Send one request (GET when ``body`` is omitted, else POST JSON). Raises CountersignError."""
        data = None if body is _GET else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.url + path, data=data, method="GET" if body is _GET else "POST", headers=self._headers())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                status, raw = res.status, res.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        except (OSError, ValueError) as e:  # URLError, timeouts, connection refused, bad URL
            reason = getattr(e, "reason", None) or e
            raise CountersignError(f"cannot reach Countersign: {reason}") from e
        return self._parse(status, raw)

    async def arequest(self, path: str, body: Any = _GET) -> dict[str, Any]:
        """Async ``request``: uses httpx when installed, else runs the stdlib client in a thread."""
        if _httpx is None:
            return await asyncio.to_thread(self.request, path, body)
        try:
            async with _httpx.AsyncClient(timeout=self.timeout, verify=_ssl_context()) as client:
                if body is _GET:
                    res = await client.get(self.url + path, headers=self._headers())
                else:
                    res = await client.post(self.url + path, headers=self._headers(), content=json.dumps(body).encode("utf-8"))
        except _httpx.HTTPError as e:
            raise CountersignError(f"cannot reach Countersign: {e}") from e
        return self._parse(res.status_code, res.content)

    def session(self, id: Optional[str] = None) -> "Session":
        """One session per agent run. Taint and session budgets are tracked per session."""
        return Session(self, id or str(uuid.uuid4()))


class Session:
    def __init__(self, cs: Countersign, id: str) -> None:
        self.cs = cs
        self.id = id

    def __repr__(self) -> str:
        return f"Session(id={self.id!r})"

    # ---------------- raw API ----------------
    def _decide_body(self, tool: str, args: Mapping[str, Any], rationale: Optional[str], idempotency_key: Optional[str]) -> dict[str, Any]:
        body: dict[str, Any] = {"session": self.id, "principal": self.cs.principal, "tool": tool, "args": dict(args)}
        # The server rejects nulls for optional fields, so omit them (like JSON.stringify drops undefined).
        for k, v in (("model", self.cs.model), ("rationale", rationale), ("idempotency_key", idempotency_key)):
            if v is not None:
                body[k] = v
        return body

    @staticmethod
    def _path(decision_id: str, suffix: str = "") -> str:
        return f"/v1/decisions/{urllib.parse.quote(decision_id, safe='')}{suffix}"

    def decide(self, tool: str, args: Mapping[str, Any], rationale: Optional[str] = None, idempotency_key: Optional[str] = None) -> Decision:
        return Decision.from_dict(self.cs.request("/v1/decide", self._decide_body(tool, args, rationale, idempotency_key)))

    def get(self, decision_id: str) -> Decision:
        return Decision.from_dict(self.cs.request(self._path(decision_id)))

    def commit(self, decision: Decision, ok: bool) -> Decision:
        """Report the outcome of a client-executed tool so budgets and labels are finalised."""
        return Decision.from_dict(self.cs.request(self._path(decision.decision_id, "/commit"), {"token": decision.token, "ok": ok}))

    def execute(self, decision: Decision) -> dict[str, Any]:
        """Ask the server to run a server-executed tool with brokered credentials. Returns {decision, result}."""
        return self.cs.request(self._path(decision.decision_id, "/execute"), {"token": decision.token})

    async def adecide(self, tool: str, args: Mapping[str, Any], rationale: Optional[str] = None, idempotency_key: Optional[str] = None) -> Decision:
        return Decision.from_dict(await self.cs.arequest("/v1/decide", self._decide_body(tool, args, rationale, idempotency_key)))

    async def aget(self, decision_id: str) -> Decision:
        return Decision.from_dict(await self.cs.arequest(self._path(decision_id)))

    async def acommit(self, decision: Decision, ok: bool) -> Decision:
        return Decision.from_dict(await self.cs.arequest(self._path(decision.decision_id, "/commit"), {"token": decision.token, "ok": ok}))

    async def aexecute(self, decision: Decision) -> dict[str, Any]:
        return await self.cs.arequest(self._path(decision.decision_id, "/execute"), {"token": decision.token})

    # ---------------- guard ----------------
    def guard(
        self,
        tool: str,
        fn: Callable[..., Any],
        on_approval: OnApproval = "return",
        rationale: StrOrFn = None,
        idempotency_key: StrOrFn = None,
        *,
        wait_timeout: float = 15 * 60.0,
        poll_interval: float = 1.5,
        unpack: bool = False,
        is_async: Optional[bool] = None,
    ) -> Callable[..., Any]:
        """Wrap a tool you run yourself.

        The returned callable takes the model's arguments as a dict (``wrapped({"a": 1})``) or as
        keywords (``wrapped(a=1)``) and returns a :class:`Guarded`. ``fn`` receives the canonical
        arguments Countersign approved (possibly corrected), never the raw model output: as one dict,
        or as keywords when ``unpack=True``. Async ``fn`` gives an async wrapper.

        :param on_approval: ``"return"`` hands back ``pending_approval`` immediately (default);
            ``"wait"`` polls until a person decides or ``wait_timeout`` passes; a callable receives
            the pending Decision and returns the re-checked Decision (used by the LangGraph adapter).
        :param rationale: string, or ``fn(args) -> str``; shown to approvers as unverified.
        :param idempotency_key: string, or ``fn(args) -> str``; the same key returns the original decision.
        """
        opts = _Opts(on_approval, wait_timeout, poll_interval, rationale, idempotency_key, unpack)
        run_async = inspect.iscoroutinefunction(fn) if is_async is None else is_async

        if run_async:

            @functools.wraps(fn)
            async def aguarded(args: Optional[Mapping[str, Any]] = None, /, **kwargs: Any) -> Guarded:
                return await self._arun(tool, fn, {**(args or {}), **kwargs}, opts)

            return aguarded

        @functools.wraps(fn)
        def guarded(args: Optional[Mapping[str, Any]] = None, /, **kwargs: Any) -> Guarded:
            return self._run(tool, fn, {**(args or {}), **kwargs}, opts)

        return guarded

    def remote(self, tool: str, on_approval: OnApproval = "return", rationale: StrOrFn = None, idempotency_key: StrOrFn = None, *, is_async: bool = False, **kw: Any) -> Callable[..., Any]:
        """A tool executed by the Countersign server itself (credential broker). The agent never holds the key."""

        def not_configured(_args: Args) -> Any:
            raise CountersignError(f'{tool} must be configured under "execute:" on the server')

        return self.guard(tool, not_configured, on_approval, rationale, idempotency_key, is_async=is_async, **kw)

    # ---------------- sync path ----------------
    def _run(self, tool: str, fn: Callable[..., Any], args: Args, o: _Opts) -> Guarded:
        try:
            d = self.decide(tool, args, _resolve(o.rationale, args), _resolve(o.idempotency_key, args))
        except Exception as e:  # fail closed
            return _unavailable(e)
        d = self._settle(d, o)
        if d.status != "ready":
            return _not_ready(d)
        if d.executor == "server":
            r = self.execute(d)
            return Guarded(status="ok", result=r.get("result"), decision_id=d.decision_id)

        corrected = _corrected(d.args, args)
        try:
            result = fn(**d.args) if o.unpack else fn(dict(d.args))
        except BaseException:
            try:
                self.commit(d, False)
            except Exception:
                pass
            raise
        self.commit(d, True)
        return Guarded(status="ok", result=result, decision_id=d.decision_id, corrected=corrected)

    def _settle(self, d: Decision, o: _Opts) -> Decision:
        if d.status != "pending_approval" or o.on_approval == "return":
            return d
        if callable(o.on_approval):
            r = o.on_approval(d)
            if inspect.isawaitable(r):
                raise TypeError("use an async tool function with an async on_approval handler")
            return r  # type: ignore[return-value]
        deadline = time.monotonic() + o.wait_timeout
        while time.monotonic() < deadline:
            time.sleep(max(0.0, min(o.poll_interval, deadline - time.monotonic())))
            try:
                d = self.get(d.decision_id)
            except CountersignError:
                continue  # transient: keep waiting; still fails closed at the deadline
            if d.status != "pending_approval":
                return d
        return d

    # ---------------- async path ----------------
    async def _arun(self, tool: str, fn: Callable[..., Any], args: Args, o: _Opts) -> Guarded:
        try:
            d = await self.adecide(tool, args, _resolve(o.rationale, args), _resolve(o.idempotency_key, args))
        except Exception as e:  # fail closed
            return _unavailable(e)
        d = await self._asettle(d, o)
        if d.status != "ready":
            return _not_ready(d)
        if d.executor == "server":
            r = await self.aexecute(d)
            return Guarded(status="ok", result=r.get("result"), decision_id=d.decision_id)

        corrected = _corrected(d.args, args)
        try:
            result = fn(**d.args) if o.unpack else fn(dict(d.args))
            if inspect.isawaitable(result):
                result = await result
        except BaseException:
            try:
                await self.acommit(d, False)
            except Exception:
                pass
            raise
        await self.acommit(d, True)
        return Guarded(status="ok", result=result, decision_id=d.decision_id, corrected=corrected)

    async def _asettle(self, d: Decision, o: _Opts) -> Decision:
        if d.status != "pending_approval" or o.on_approval == "return":
            return d
        if callable(o.on_approval):
            r = o.on_approval(d)
            return await r if inspect.isawaitable(r) else r  # type: ignore[return-value]
        loop = asyncio.get_running_loop()
        deadline = loop.time() + o.wait_timeout
        while loop.time() < deadline:
            await asyncio.sleep(max(0.0, min(o.poll_interval, deadline - loop.time())))
            try:
                d = await self.aget(d.decision_id)
            except CountersignError:
                continue
            if d.status != "pending_approval":
                return d
        return d
