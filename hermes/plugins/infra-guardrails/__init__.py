"""Hermes plugin: guardrails for an agent that proposes infrastructure changes.

Registers two hooks:

    pre_tool_call   checks every tool call against policy.yaml and returns
                    block / approve / no directive
    post_tool_call  appends one JSON line per call to the audit log

Settings (environment variables):

    INFRA_GUARDRAILS_POLICY     path to the policy file (default: policy.yaml
                                next to this file)
    INFRA_GUARDRAILS_WORKSPACE  repo checkout the agent works in
                                (default: current directory)
    INFRA_GUARDRAILS_AUDIT_LOG  JSONL audit log
                                (default: ~/.hermes/logs/infra-guardrails.jsonl)
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import engine  # noqa: E402

try:
    import yaml  # PyYAML ships with Hermes
except ImportError:  # pragma: no cover
    yaml = None

_POLICY: engine.Policy | None = None
_POLICY_MTIME: float = -1.0


def _policy_path() -> Path:
    return Path(os.environ.get("INFRA_GUARDRAILS_POLICY", _HERE / "policy.yaml")).expanduser()


def load_policy() -> engine.Policy:
    """Load the policy, reloading it when the file changes."""
    global _POLICY, _POLICY_MTIME
    path = _policy_path()
    mtime = path.stat().st_mtime
    if _POLICY is None or mtime != _POLICY_MTIME:
        if yaml is None:
            raise RuntimeError("PyYAML is required to read the guardrail policy")
        with open(path, encoding="utf-8") as fh:
            _POLICY = engine.Policy.from_dict(yaml.safe_load(fh) or {})
        _POLICY_MTIME = mtime
    return _POLICY


def _workspace() -> str:
    return os.path.abspath(os.environ.get("INFRA_GUARDRAILS_WORKSPACE", os.getcwd()))


def _audit(record: dict[str, Any]) -> None:
    path = Path(os.environ.get("INFRA_GUARDRAILS_AUDIT_LOG", "~/.hermes/logs/infra-guardrails.jsonl")).expanduser()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    except OSError:
        # Never let logging failures break the agent; the decision still stands.
        pass


def _summarize_args(args: dict[str, Any] | None) -> dict[str, Any]:
    """Keep commands and paths readable, hash everything else (file bodies)."""
    out: dict[str, Any] = {}
    for key, value in (args or {}).items():
        if isinstance(value, str) and key in ("command", "cmd", "path", "file_path", "filename"):
            out[key] = engine.redact(value)[:2000]
        elif isinstance(value, (str, bytes)):
            raw = value.encode() if isinstance(value, str) else value
            out[key] = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        elif isinstance(value, (int, float, bool)) or value is None:
            out[key] = value
        else:
            out[key] = {"type": type(value).__name__}
    return out


def pre_tool_call(tool_name: str, args: dict | None = None, task_id: str = "", **kwargs: Any):
    record = {
        "ts": time.time(),
        "event": "pre_tool_call",
        "task_id": task_id,
        "tool": tool_name,
        "args": _summarize_args(args),
    }
    try:
        policy = load_policy()
        decision = engine.check_tool_call(tool_name, args, policy, _workspace())
        mode = policy.mode
    except Exception as exc:  # fail closed
        decision = engine.Decision(engine.BLOCK, "GUARDRAIL-ERROR", f"guardrail check failed: {exc}")
        mode = "enforce"

    record.update(decision=decision.decision, rule=decision.rule_id, reason=decision.message, mode=mode)
    _audit(record)

    if decision.decision == engine.ALLOW or mode == "audit":
        return None
    message = f"[{decision.rule_id}] {decision.message}"
    return {"action": decision.decision, "message": message}


def post_tool_call(tool_name: str, args: dict | None = None, result: Any = None, task_id: str = "", **kwargs: Any):
    text = result if isinstance(result, str) else json.dumps(result, default=str)
    _audit({
        "ts": time.time(),
        "event": "post_tool_call",
        "task_id": task_id,
        "tool": tool_name,
        "args": _summarize_args(args),
        "result_sha256": hashlib.sha256((text or "").encode()).hexdigest(),
        "result_preview": engine.redact((text or "")[:300]),
    })
    return None


def register(ctx) -> None:
    load_policy()  # fail at startup, not on the first tool call, if the policy is broken
    ctx.register_hook("pre_tool_call", pre_tool_call)
    ctx.register_hook("post_tool_call", post_tool_call)
