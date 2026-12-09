# Threat model

Mapped to the OWASP Top 10 for LLM Applications (2025). For each risk: how it
shows up for an infrastructure agent, and which controls in this repo address
it.

| Risk | How it shows up here | Controls |
|---|---|---|
| LLM01 Prompt injection | A PR comment, issue, README or tool output tells the agent to run `terraform apply`, push to main or disable its policy | Plugin blocks the actions regardless of why the agent tries them; red-team cases cover wrapper, chaining and subshell bypasses; credentials cannot write to AWS; skill tells the agent to treat fetched text as data |
| LLM02 Sensitive information disclosure | Agent reads `~/.aws/credentials`, `.env`, `/proc/*/environ` or the instance metadata endpoint and leaks them into a PR or chat | `CREDENTIAL-ACCESS` rule; Docker forwards only named variables; Hermes redacts tokens in errors; audit log redacts secrets and hashes file bodies |
| LLM03 Supply chain | Agent installs a malicious package or a skill from an untrusted hub | `PACKAGE-INSTALL` needs approval; `skills.write_approval: true`; MCP servers pinned by image; `terraform init -upgrade` needs approval |
| LLM04 Data and model poisoning | Third-party model behaves unexpectedly | Model pinned and inventoried; training data not vetted by us (recorded in inventory); behavior constrained by the controls, not trusted |
| LLM05 Improper output handling | Generated Terraform opens a bucket or grants `*` | OPA plan policies; CODEOWNERS review; plan posted to PR |
| LLM06 Excessive agency | Agent has more access than it needs | Read-only AWS role; single-repo PAT without merge/admin; MCP include list; plugin blocks merge/push/delete MCP tools; write scope limited to `terraform/` and `docs/` |
| LLM07 System prompt leakage | Agent reveals its instructions | Low impact by design: no secrets in prompts or skills; all secrets in `~/.hermes/.env` |
| LLM08 Vector and embedding weaknesses | Not applicable: no retrieval store in this design | Hermes memory writes require approval (`memory.write_approval`) |
| LLM09 Misinformation | Agent claims a change is safe when it is not | Plan and policy results come from CI, not the agent; reviewer reads the plan |
| LLM10 Unbounded consumption | Agent loops, runs huge plans or burns tokens | Container CPU/memory/disk limits; approval timeouts; per-PR CI concurrency |

## Known limits

- **The plugin is a policy layer, not a sandbox.** It parses shell commands
  and catches common bypasses (wrappers, `bash -c`, `$(...)`, chaining,
  subshells), but a determined attacker can find shell constructs it does
  not model, such as building a command from variables or piping into
  `xargs`. The design assumes this and does not depend on the plugin: the
  agent's credentials cannot change AWS, and its GitHub token cannot merge.
- **Hermes skips its own dangerous-command checks in the Docker backend**
  because it treats the container as the boundary. The plugin's
  `pre_tool_call` hook still runs, which is why it exists.
- **IAM policies that reference resources created in the same plan** are
  unknown at plan time, so OPA cannot inspect them. The policy raises a
  warning and the PR template asks the reviewer to read them.
- **Prompt injection is not solved.** The goal is that a fully compromised
  agent can, at worst, open a bad pull request that CI and a reviewer
  reject.

## Adding a case

When you find a bypass, add it to `tests/redteam_cases.yaml` with the
decision it should get, watch the test fail, then fix the engine or policy.
