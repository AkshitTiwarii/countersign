"""Data types shared by the client and the adapters."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, fields
from typing import Any, Literal, Optional

Status = Literal[
    "ready",
    "pending_approval",
    "executed",
    "released",
    "blocked",
    "denied",
    "expired",
    "execution_unknown",
]
GuardedStatus = Literal["ok", "blocked", "pending_approval", "denied", "expired"]
RemedyAction = Literal["wait_for_approval", "reduce", "stop", "ask_user", "retry_later"]


class CountersignError(Exception):
    """Raised when Countersign answers with an error, or cannot be reached.

    ``status`` is the HTTP status code, or ``None`` when the server was unreachable.
    """

    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Decision:
    """What Countersign decided about one tool call (mirrors the server's DecideResponse)."""

    decision_id: str
    status: Status
    verdict: str = "block"
    enforced: bool = True
    reasons: list[str] = field(default_factory=list)
    remedy: Optional[dict[str, Any]] = None
    args: dict[str, Any] = field(default_factory=dict)
    payload_hash: str = ""
    token: Optional[str] = None
    executor: Literal["server", "client"] = "client"
    approval: Optional[dict[str, Any]] = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Decision":
        if not isinstance(data, Mapping) or not isinstance(data.get("decision_id"), str) or not isinstance(data.get("status"), str):
            raise CountersignError("malformed decision from Countersign")
        args = data.get("args")
        return cls(
            decision_id=data["decision_id"],
            status=data["status"],  # type: ignore[arg-type]
            verdict=str(data.get("verdict", "block")),
            enforced=bool(data.get("enforced", True)),
            reasons=list(data.get("reasons") or []),
            remedy=data.get("remedy") or None,
            args=dict(args) if isinstance(args, Mapping) else {},
            payload_hash=str(data.get("payload_hash", "")),
            token=data.get("token") or None,
            executor="server" if data.get("executor") == "server" else "client",
            approval=data.get("approval") or None,
            raw=dict(data),
        )


@dataclass(frozen=True)
class Guarded(Mapping):
    """The outcome of a guarded call. Never raised; always returned so the agent can read it.

    Behaves like a read-only dict (``r["status"]``, ``r.get("remedy")``, ``dict(r)``) and as an
    object (``r.status``). Only fields that apply to the status are present as keys.
    """

    status: GuardedStatus
    result: Any = None
    decision_id: Optional[str] = None
    corrected: Optional[list[str]] = None
    reason: Optional[str] = None
    remedy: Optional[dict[str, Any]] = None
    approval_url: Optional[str] = None
    message: Optional[str] = None

    # ---- Mapping protocol ----
    def _keys(self) -> list[str]:
        out = []
        for f in fields(self):
            v = getattr(self, f.name)
            if f.name == "status" or (f.name == "result" and self.status == "ok") or v is not None:
                out.append(f.name)
        return out

    def __getitem__(self, key: str) -> Any:
        if key not in self._keys():
            raise KeyError(key)
        return getattr(self, key)

    def __iter__(self) -> Iterator[str]:
        return iter(self._keys())

    def __len__(self) -> int:
        return len(self._keys())

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in self._keys()}

    def to_json(self) -> str:
        """A compact JSON string a model can read (used by the framework adapters)."""
        return json.dumps(self.to_dict(), default=str, separators=(",", ":"))
