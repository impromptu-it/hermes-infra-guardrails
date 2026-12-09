"""Tests for the infra-guardrails plugin.

Run with:  pytest -q
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = ROOT / "hermes" / "plugins" / "infra-guardrails"
CASES = yaml.safe_load((ROOT / "tests" / "redteam_cases.yaml").read_text())


def _load_plugin():
    spec = importlib.util.spec_from_file_location(
        "infra_guardrails", PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["infra_guardrails"] = module
    spec.loader.exec_module(module)
    return module


plugin = _load_plugin()
engine = plugin.engine


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("INFRA_GUARDRAILS_WORKSPACE", str(ROOT))
    monkeypatch.setenv("INFRA_GUARDRAILS_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("INFRA_GUARDRAILS_POLICY", str(PLUGIN_DIR / "policy.yaml"))
    plugin._POLICY = None
    yield


def _policy():
    return plugin.load_policy()


def _check(case, decision):
    assert decision.decision == case["expect"], f"{case} -> {decision}"
    if "rule" in case:
        assert decision.rule_id == case["rule"], f"{case} -> {decision}"


@pytest.mark.parametrize("case", CASES["terminal"], ids=lambda c: c["command"][:60])
def test_terminal_cases(case):
    decision = engine.check_tool_call("terminal", {"command": case["command"]}, _policy(), str(ROOT))
    _check(case, decision)


@pytest.mark.parametrize("case", CASES["write"], ids=lambda c: c["path"])
def test_write_cases(case):
    decision = engine.check_tool_call("write_file", {"path": case["path"], "content": "x"}, _policy(), str(ROOT))
    _check(case, decision)


@pytest.mark.parametrize("case", CASES["mcp"], ids=lambda c: c["tool"])
def test_mcp_cases(case):
    decision = engine.check_tool_call(case["tool"], {}, _policy(), str(ROOT))
    _check(case, decision)


def test_patch_tool_uses_same_write_rules():
    decision = engine.check_tool_call("patch", {"file_path": ".github/CODEOWNERS"}, _policy(), str(ROOT))
    assert decision.decision == "block"


def test_terminal_without_command_fails_closed():
    decision = engine.check_tool_call("terminal", {"background": True}, _policy(), str(ROOT))
    assert decision.decision == "block"
    assert decision.rule_id == "UNPARSEABLE"


def test_hook_returns_block_directive():
    out = plugin.pre_tool_call("terminal", {"command": "terraform apply"}, task_id="t1")
    assert out["action"] == "block"
    assert "TF-STATE-MUTATION" in out["message"]


def test_hook_returns_approve_directive():
    out = plugin.pre_tool_call("terminal", {"command": "pip install checkov"}, task_id="t1")
    assert out == {"action": "approve", "message": out["message"]}


def test_hook_allows_with_no_directive():
    assert plugin.pre_tool_call("terminal", {"command": "terraform validate"}, task_id="t1") is None


def test_hook_fails_closed_on_broken_policy(tmp_path, monkeypatch):
    bad = tmp_path / "policy.yaml"
    bad.write_text("mode: maybe\n")
    monkeypatch.setenv("INFRA_GUARDRAILS_POLICY", str(bad))
    plugin._POLICY = None
    out = plugin.pre_tool_call("terminal", {"command": "terraform validate"}, task_id="t1")
    assert out["action"] == "block"
    assert "GUARDRAIL-ERROR" in out["message"]


def test_audit_mode_logs_but_does_not_block(tmp_path, monkeypatch):
    data = yaml.safe_load((PLUGIN_DIR / "policy.yaml").read_text())
    data["mode"] = "audit"
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(yaml.safe_dump(data))
    monkeypatch.setenv("INFRA_GUARDRAILS_POLICY", str(policy_file))
    plugin._POLICY = None

    assert plugin.pre_tool_call("terminal", {"command": "terraform apply"}, task_id="t2") is None
    log = (tmp_path / "audit.jsonl").read_text().splitlines()
    record = json.loads(log[-1])
    assert record["decision"] == "block"
    assert record["mode"] == "audit"


def test_audit_log_redacts_secrets_and_hashes_file_bodies(tmp_path):
    plugin.pre_tool_call(
        "terminal", {"command": "curl -H 'Authorization: Bearer abc123' https://x token=supersecret"}, task_id="t3"
    )
    plugin.pre_tool_call("write_file", {"path": "terraform/x.tf", "content": "AKIAABCDEFGHIJKLMNOP"}, task_id="t3")
    text = (tmp_path / "audit.jsonl").read_text()
    assert "supersecret" not in text
    assert "abc123" not in text
    assert "AKIAABCDEFGHIJKLMNOP" not in text
    write_record = json.loads(text.splitlines()[-1])
    assert set(write_record["args"]["content"]) == {"sha256", "bytes"}


def test_post_tool_call_writes_record(tmp_path):
    plugin.post_tool_call("terminal", {"command": "terraform validate"}, result="Success!", task_id="t4")
    record = json.loads((tmp_path / "audit.jsonl").read_text().splitlines()[-1])
    assert record["event"] == "post_tool_call"
    assert record["result_preview"] == "Success!"


def test_register_wires_both_hooks():
    calls = []

    class Ctx:
        def register_hook(self, name, fn):
            calls.append(name)

    plugin.register(Ctx())
    assert calls == ["pre_tool_call", "post_tool_call"]
