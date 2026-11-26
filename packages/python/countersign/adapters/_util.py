from __future__ import annotations

from typing import Any

from .._types import Guarded


def tool_output(g: Guarded) -> Any:
    """What the model sees: the tool's own result when it ran, else a compact JSON explanation
    (status, reason or message, remedy, approval_url, decision_id) it can read and act on."""
    return g.result if g.status == "ok" else g.to_json()


def invalid_args(message: str) -> str:
    return Guarded(status="blocked", reason=message, remedy={"action": "stop", "message": "Call the tool again with a JSON object of arguments."}).to_json()
