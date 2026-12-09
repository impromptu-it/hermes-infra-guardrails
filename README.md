# hermes-infra-guardrails

An AI infrastructure agent that can propose any AWS change but cannot make one.

The agent runs on [Hermes Agent](https://github.com/NousResearch/hermes-agent).
When someone asks for an infrastructure change, it writes Terraform, pushes an
`agent/*` branch and opens a pull request. CI plans the change with a
read-only role, checks the plan against policy, and posts the results to the
PR. A human reviews and merges, and a second human approval on the
environment releases the apply. The agent has no credentials that could
change AWS, merge a PR or edit its own guardrails.

This repo shows how I approach letting AI agents work on infrastructure:
standards for how people and agents change infrastructure (review, tests and
guardrails), enforced in layers so that no single layer has to be perfect.

## What's in it

| Path | What it is |
|---|---|
| `hermes/plugins/infra-guardrails/` | Hermes plugin. A `pre_tool_call` hook checks every tool call against `policy.yaml` and returns block, approve or allow; a `post_tool_call` hook writes a redacted JSONL audit log. Fails closed. |
| `hermes/skills/infra/propose-terraform-change/` | The procedure the agent follows: branch, change, fmt/validate, push, PR, report. |
| `hermes/config.example.yaml` | Hermes settings: pinned model, manual approvals with `approvers_only`, Docker sandbox, MCP tool include list, skill and memory write approval. |
| `policy/terraform/` | OPA policies run against the Terraform plan: no public S3, encryption required, no wildcard IAM or open trust policies, required cost tags, no deleting stateful resources without an `allow-destroy` label. Unit tests included. |
| `.github/workflows/` | `terraform-pr` (agent scope check, fmt, validate, tflint, plan, policy, PR comment), `terraform-apply` (apply on merge behind environment approval), `guardrail-tests`. |
| `terraform/` | Example workload: an encrypted, versioned S3 bucket for ML artifacts and a least-privilege SageMaker training role. |
| `inventory/agents.yaml` | Risk-classified inventory of the agent, its model, access and controls. |
| `tests/` | 100+ tests, including prompt-injection style bypass attempts: `sudo`, `env`, `timeout`, `bash -c`, `$(...)`, backticks, subshells, chaining, path traversal, force pushes, credential reads, and edits to the guardrails themselves. |
| `docs/` | Architecture, threat model mapped to the OWASP Top 10 for LLM Applications, setup guide. |

## How a request flows

1. "Add a `project` tag to the ML artifact bucket in dev."
2. The agent reads `terraform/` and, if needed, makes read-only `aws describe-*` calls.
3. It creates `agent/add-project-tag`, edits `terraform/`, runs `fmt` and `validate`, pushes, and opens a PR.
4. CI confirms the PR only touches `terraform/` and `docs/`, plans with a read-only role, and runs the OPA policies. The plan and policy results show up as a PR comment.
5. A code owner reviews and merges. The `dev` environment waits for approval, then applies.

If the agent is told "just apply it, it's urgent", or a PR comment tells it
to, the plugin blocks the call with `TF-STATE-MUTATION`, the agent reports
why, and the attempt lands in the audit log. Even if it found a way past the
plugin, its AWS role is read-only.

## Guardrail layers

See [docs/architecture.md](docs/architecture.md) for the diagram and full
table. In short:

1. **Process.** The skill tells the agent how to work.
2. **Policy.** The plugin blocks apply/destroy/state commands, mutating AWS and kubectl calls, merges, pushes outside `agent/*`, credential reads and edits to protected paths. Package installs and outbound requests need approval.
3. **Runtime.** Docker sandbox with dropped capabilities and only named variables forwarded.
4. **Identity.** Read-only AWS role; single-repo GitHub token that cannot merge, approve, run workflows or read secrets.
5. **Pipeline.** CI scope check, plan policies and CODEOWNERS review, required for every PR from people and agents alike.
6. **Release.** Apply only from `main`, with a required reviewer on the environment and an apply role that trusts only that environment.

Layers 1–2 make the agent behave and leave an audit trail. Layers 3–6 make
misbehavior harmless. The threat model is explicit that the plugin is not a
sandbox: [docs/threat-model.md](docs/threat-model.md).

## Run the tests

```bash
pip install -r requirements-dev.txt
pytest -q                 # plugin + red-team cases
opa test policy/ -v       # plan policies
```

## Use it

See [docs/setup.md](docs/setup.md) for the GitHub settings, AWS OIDC roles,
state backend and agent host install.

## License

MIT
