# Architecture

The agent can propose any infrastructure change but cannot make one. Every
change becomes a pull request, and the only path to AWS write access runs
through CI after a human approves.

```mermaid
flowchart LR
    U[Requester<br/>CLI / Slack] --> H

    subgraph Agent host
        H[Hermes Agent<br/>pinned model] --> P{infra-guardrails<br/>pre_tool_call}
        P -- block --> H
        P -- approve --> A[Human approval<br/>approvers_only]
        A --> D
        P -- allow --> D[Docker sandbox<br/>cap-drop ALL]
        P -.-> L[(JSONL audit log)]
    end

    D -- read-only role --> AWS[(AWS account)]
    D -- git push agent/* --> GH[GitHub repo]
    H -- MCP include list --> GH

    subgraph CI
        GH --> S[agent-scope<br/>fmt / validate / tflint]
        S --> PL[plan with<br/>read-only role]
        PL --> OPA[OPA plan policies<br/>s3 / iam / tags / destroy]
        OPA --> R[CODEOWNERS review]
        R --> M[merge to main]
        M --> E[environment approval]
        E --> AP[apply with<br/>apply role]
    end

    AP --> AWS
```

## Layers

| Layer | Where | What it stops | Bypassable by the agent? |
|---|---|---|---|
| Pinned model, inventory entry | `hermes/config.example.yaml`, `inventory/agents.yaml` | Silent model swaps | No, config changes need owner review |
| Skill instructions | `hermes/skills/.../SKILL.md` | Wrong process (applying, guessing scope) | Yes. Instructions are guidance, not a control |
| Plugin policy | `hermes/plugins/infra-guardrails` | Apply/destroy, mutating AWS calls, pushes outside `agent/*`, edits to guardrails, credential reads | Possibly, through shell tricks the parser misses. That is why the layers below exist |
| Hermes approvals | `approvals:` in config | Commands that need a human | Not from inside a session (`approvers_only`) |
| Docker sandbox | `terminal.backend: docker` | Host access, privilege escalation | No |
| Scoped credentials | GitHub fine-grained PAT, read-only IAM role | Any write to AWS, merge, admin, secrets | No. This is the hard boundary |
| CI agent-scope check | `terraform-pr.yml` | Agent PRs touching CI, policy or agent config | No |
| OPA plan policies | `policy/terraform` | Public buckets, wildcard IAM, missing tags, deleting stateful resources | No (`policy/` is protected and owner-reviewed) |
| CODEOWNERS + environment reviewers | `.github/CODEOWNERS`, repo settings | Unreviewed merges and applies | No |

The plugin and skill make the agent behave well and leave a clear audit
trail. The credentials, CI and review rules are what make misbehavior
harmless.

## Self-service for people, too

The same pipeline serves human engineers and scientists: open a PR under
`terraform/`, get a plan and policy results as a PR comment, merge after
review, and CI applies. The agent is one more contributor that goes through
the same gates, with tighter scope.
