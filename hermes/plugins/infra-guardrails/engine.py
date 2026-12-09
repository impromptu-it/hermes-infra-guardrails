"""Policy engine for the infra-guardrails Hermes plugin.

Every tool call the agent makes is checked here before it runs. The engine
returns one of three decisions:

    allow    - the call runs
    approve  - the call is sent to Hermes's human approval gate
    block    - the call is refused and the reason goes back to the model

Precedence is block > approve > allow. Anything the engine cannot parse is
blocked (fail closed).

This is a policy layer, not a sandbox. The real limits on what the agent can
change are the read-only AWS role it holds, branch protection, CODEOWNERS and
the CI gates in .github/workflows. See docs/threat-model.md.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Iterable

ALLOW = "allow"
APPROVE = "approve"
BLOCK = "block"
_RANK = {ALLOW: 0, APPROVE: 1, BLOCK: 2}

# Wrappers that run another command. They are stripped so that
# "sudo terraform apply" is judged as "terraform apply".
_WRAPPERS = {"sudo", "env", "command", "nohup", "time", "exec", "nice", "stdbuf", "doas", "{", "!"}
_WRAPPERS_WITH_ARG = {"timeout"}  # timeout 60 terraform apply
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
_SEPARATORS = {";", "&&", "||", "|", "&", "\n", "|&", "(", ")", ";;"}
_REDIRECTS = {">", ">>", ">|", "&>", "&>>"}
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SUBSTITUTION = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")

# aws global options that take a value, so their value is not read as the
# service or operation name.
_AWS_VALUE_FLAGS = {
    "--profile", "--region", "--output", "--endpoint-url", "--query",
    "--cli-read-timeout", "--cli-connect-timeout", "--color", "--ca-bundle",
}


@dataclass
class Decision:
    decision: str
    rule_id: str = ""
    message: str = ""

    def worse_than(self, other: "Decision") -> bool:
        return _RANK[self.decision] > _RANK[other.decision]


@dataclass
class Policy:
    mode: str = "enforce"
    terminal_tools: list[str] = field(default_factory=lambda: ["terminal"])
    write_tools: list[str] = field(default_factory=lambda: ["write_file", "patch"])
    allowed_write_globs: list[str] = field(default_factory=list)
    protected_path_globs: list[str] = field(default_factory=list)
    allowed_push_branches: list[str] = field(default_factory=lambda: ["agent/*"])
    aws_read_only_prefixes: list[str] = field(default_factory=list)
    aws_s3_allowed: list[str] = field(default_factory=lambda: ["ls"])
    command_rules: list[dict[str, Any]] = field(default_factory=list)
    mcp_block_globs: list[str] = field(default_factory=list)
    mcp_approve_globs: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        aws = data.get("aws", {}) or {}
        mcp = data.get("mcp", {}) or {}
        git = data.get("git", {}) or {}
        files = data.get("files", {}) or {}
        tools = data.get("tools", {}) or {}
        policy = cls(
            mode=data.get("mode", "enforce"),
            terminal_tools=tools.get("terminal", ["terminal"]),
            write_tools=tools.get("write", ["write_file", "patch"]),
            allowed_write_globs=files.get("allowed_write_globs", []),
            protected_path_globs=files.get("protected_path_globs", []),
            allowed_push_branches=git.get("allowed_push_branches", ["agent/*"]),
            aws_read_only_prefixes=aws.get("read_only_prefixes", []),
            aws_s3_allowed=aws.get("s3_allowed", ["ls"]),
            command_rules=data.get("command_rules", []),
            mcp_block_globs=mcp.get("block", []),
            mcp_approve_globs=mcp.get("approve", []),
        )
        if policy.mode not in ("enforce", "audit"):
            raise ValueError(f"unknown mode {policy.mode!r}")
        for rule in policy.command_rules:
            if rule.get("action") not in (BLOCK, APPROVE):
                raise ValueError(f"rule {rule.get('id')} has invalid action")
            rule["_compiled"] = [re.compile(p) for p in rule.get("patterns", [])]
        return policy


# ---------------------------------------------------------------- parsing


class ParseError(ValueError):
    pass


def split_segments(command: str, depth: int = 0) -> list[dict[str, Any]]:
    """Split a shell command line into simple commands.

    Returns a list of {"argv": [...], "pipe_from": prev_argv or None}.
    Command substitutions and "bash -c" strings are parsed recursively.
    """
    if depth > 4:
        raise ParseError("command nesting too deep")

    segments: list[dict[str, Any]] = []
    for match in _SUBSTITUTION.finditer(command):
        inner = match.group(1) if match.group(1) is not None else match.group(2)
        segments.extend(split_segments(inner, depth + 1))

    lexer = shlex.shlex(command.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError as exc:  # unbalanced quotes
        raise ParseError(str(exc)) from exc

    current: list[str] = []
    previous: list[str] | None = None
    piped = False
    for tok in tokens + [";"]:
        if tok in _SEPARATORS:
            if current:
                segments.extend(_unwrap(current, previous if piped else None, depth))
                previous = current
            piped = tok in ("|", "|&")
            current = []
        else:
            current.append(tok)
    return segments


def _unwrap(argv: list[str], pipe_from: list[str] | None, depth: int) -> list[dict[str, Any]]:
    argv = list(argv)
    while argv:
        head = posixpath.basename(argv[0])
        if _ENV_ASSIGN.match(argv[0]):
            argv.pop(0)
        elif head in _WRAPPERS and len(argv) > 1:
            argv.pop(0)
            while argv and (argv[0].startswith("-") or _ENV_ASSIGN.match(argv[0])):
                argv.pop(0)
        elif head in _WRAPPERS_WITH_ARG:
            argv.pop(0)
            while argv and argv[0].startswith("-"):
                argv.pop(0)
            if argv:
                argv.pop(0)  # the duration
        elif head in _SHELLS and "-c" in argv[1:]:
            idx = argv.index("-c")
            if idx + 1 < len(argv):
                return split_segments(argv[idx + 1], depth + 1)
            raise ParseError("shell -c without a command")
        elif head == "eval":
            return split_segments(" ".join(argv[1:]), depth + 1)
        else:
            break
    if not argv:
        return []
    argv[0] = posixpath.basename(argv[0])
    return [{"argv": argv, "pipe_from": pipe_from}]


# ---------------------------------------------------------------- checks


def _glob_any(path: str, globs: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, g) for g in globs)


def normalize_path(path: str, workspace: str) -> str | None:
    """Return the path relative to the workspace, or None if it escapes it."""
    expanded = os.path.expanduser(path)
    if not os.path.isabs(expanded):
        expanded = os.path.join(workspace, expanded)
    full = os.path.normpath(expanded)
    root = os.path.normpath(workspace)
    if full != root and not full.startswith(root + os.sep):
        return None
    return os.path.relpath(full, root).replace(os.sep, "/")


def _check_aws(argv: list[str], policy: Policy) -> Decision:
    words: list[str] = []
    skip = False
    for tok in argv[1:]:
        if skip:
            skip = False
            continue
        if tok.startswith("--"):
            if "=" not in tok and tok in _AWS_VALUE_FLAGS:
                skip = True
            continue
        words.append(tok)
        if len(words) == 2:
            break
    if len(words) < 2:
        return Decision(ALLOW)
    service, operation = words
    if service == "s3":
        if operation in policy.aws_s3_allowed:
            return Decision(ALLOW)
        return Decision(BLOCK, "AWS-READ-ONLY", f"aws s3 {operation} changes data; the agent is read-only in AWS")
    if service == "configure":
        return Decision(BLOCK, "AWS-READ-ONLY", "the agent may not change AWS CLI configuration or credentials")
    if any(operation.startswith(p) for p in policy.aws_read_only_prefixes):
        return Decision(ALLOW)
    return Decision(BLOCK, "AWS-READ-ONLY",
                    f"aws {service} {operation} is not a read-only call; propose the change in Terraform instead")


def _check_git_push(argv: list[str], policy: Policy) -> Decision:
    args = argv[2:]
    for flag in args:
        if flag in ("-f", "--force", "--mirror", "--delete", "-d", "--all", "--tags", "--prune") \
                or flag.startswith("--force") or flag.startswith("--mirror"):
            return Decision(BLOCK, "GIT-PUSH", f"git push {flag} is not allowed for the agent")
    positional = [a for a in args if not a.startswith("-")]
    refspecs = positional[1:]
    if not refspecs:
        return Decision(BLOCK, "GIT-PUSH", "git push must name an agent/* branch explicitly")
    for spec in refspecs:
        if spec.startswith("+"):
            return Decision(BLOCK, "GIT-PUSH", "force refspecs (+) are not allowed")
        src, sep, dest = spec.partition(":")
        if sep and not src:
            return Decision(BLOCK, "GIT-PUSH", "deleting remote branches is not allowed")
        target = (dest or src).removeprefix("refs/heads/")
        if not _glob_any(target, policy.allowed_push_branches):
            return Decision(BLOCK, "GIT-PUSH",
                            f"the agent may only push to {', '.join(policy.allowed_push_branches)}, not {target}")
    return Decision(ALLOW)


_WRITING_PROGRAMS = {"tee", "cp", "mv", "rm", "truncate", "chmod", "chown", "ln", "install", "dd", "rsync"}


def _check_protected_writes(argv: list[str], policy: Policy, workspace: str) -> Decision:
    program = argv[0]
    targets: list[str] = []
    for i, tok in enumerate(argv):
        if tok in _REDIRECTS and i + 1 < len(argv):
            targets.append(argv[i + 1])
    if program in _WRITING_PROGRAMS or (program == "sed" and any(a.startswith("-i") for a in argv[1:])) \
            or (program == "git" and len(argv) > 1 and argv[1] in ("rm", "mv", "checkout", "restore")):
        targets.extend(a for a in argv[1:] if not a.startswith("-"))
    for target in targets:
        rel = normalize_path(target, workspace)
        if rel is not None and _glob_any(rel, policy.protected_path_globs):
            return Decision(BLOCK, "PROTECTED-PATH",
                            f"{rel} is a protected path; the agent cannot change its own guardrails or CI")
    return Decision(ALLOW)


def _check_pipeline(segment: dict[str, Any]) -> Decision:
    src = segment.get("pipe_from")
    if src and src[0] in ("curl", "wget") and segment["argv"][0] in _SHELLS | {"python", "python3", "perl", "ruby", "node"}:
        return Decision(BLOCK, "REMOTE-EXEC", "piping downloaded content into an interpreter is not allowed")
    return Decision(ALLOW)


def check_command(command: str, policy: Policy, workspace: str) -> Decision:
    try:
        segments = split_segments(command)
    except ParseError as exc:
        return Decision(BLOCK, "UNPARSEABLE", f"command could not be parsed safely ({exc})")

    worst = Decision(ALLOW)
    for segment in segments:
        argv = segment["argv"]
        joined = " ".join(argv)
        checks = [_check_pipeline(segment), _check_protected_writes(argv, policy, workspace)]
        if argv[0] == "aws":
            checks.append(_check_aws(argv, policy))
        if argv[0] == "git" and len(argv) > 1 and argv[1] == "push":
            checks.append(_check_git_push(argv, policy))
        for rule in policy.command_rules:
            if any(rx.search(joined) for rx in rule["_compiled"]):
                checks.append(Decision(rule["action"], rule["id"], rule.get("message", rule["id"])))
        for result in checks:
            if result.worse_than(worst):
                worst = result
    return worst


def _first_string(args: dict[str, Any], keys: Iterable[str]) -> str | None:
    for key in keys:
        value = args.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def check_tool_call(tool_name: str, args: dict[str, Any] | None, policy: Policy, workspace: str) -> Decision:
    args = args or {}

    if tool_name.startswith("mcp__"):
        if _glob_any(tool_name, policy.mcp_block_globs):
            return Decision(BLOCK, "MCP-BLOCKED", f"{tool_name} is not allowed for this agent")
        if _glob_any(tool_name, policy.mcp_approve_globs):
            return Decision(APPROVE, "MCP-APPROVE", f"{tool_name} needs human approval")
        return Decision(ALLOW)

    if tool_name in policy.terminal_tools:
        command = _first_string(args, ("command", "cmd", "script", "input"))
        if command is None:
            return Decision(BLOCK, "UNPARSEABLE", "terminal call without a command string")
        return check_command(command, policy, workspace)

    if tool_name in policy.write_tools:
        path = _first_string(args, ("path", "file_path", "filename", "file", "target"))
        if path is None:
            return Decision(BLOCK, "UNPARSEABLE", f"{tool_name} call without a path")
        rel = normalize_path(path, workspace)
        if rel is None:
            return Decision(BLOCK, "WRITE-SCOPE", f"{path} is outside the workspace")
        if _glob_any(rel, policy.protected_path_globs):
            return Decision(BLOCK, "PROTECTED-PATH",
                            f"{rel} is a protected path; the agent cannot change its own guardrails or CI")
        if policy.allowed_write_globs and not _glob_any(rel, policy.allowed_write_globs):
            return Decision(BLOCK, "WRITE-SCOPE", f"{rel} is outside the paths the agent may edit")
        return Decision(ALLOW)

    return Decision(ALLOW)


# ---------------------------------------------------------------- redaction

_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA****"),
    (re.compile(r"(ghp|gho|ghs|ghu)_[A-Za-z0-9]{20,}"), "gh*_****"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "github_pat_****"),
    (re.compile(r"sk-[A-Za-z0-9_-]{16,}"), "sk-****"),
    (re.compile(r"(?i)(password|secret|token|api[_-]?key)=\S+"), r"\1=****"),
    (re.compile(r"(?i)(authorization:\s*bearer\s+)\S+"), r"\1****"),
]


def redact(text: str) -> str:
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text
