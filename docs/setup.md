# Setup

## 1. Repository settings

1. Replace `@YOUR_GITHUB_USER` in `.github/CODEOWNERS` with your GitHub
   username or team.
2. Protect `main`: require a pull request, one approving review, review from
   code owners, and the `static`, `plan`, `agent-scope`, `plugin` and `rego`
   checks. Block force pushes and deletions.
3. Create an environment named `dev` with yourself as a required reviewer
   and deployments limited to the `main` branch.
4. Add repository variables: `AWS_REGION`, `TF_STATE_BUCKET`,
   `TF_LOCK_TABLE`, `TF_PLAN_ROLE_ARN`, `TF_APPLY_ROLE_ARN`.

## 2. AWS roles (GitHub OIDC)

Create the GitHub OIDC provider in the account, then three roles:

| Role | Trusted by | Permissions |
|---|---|---|
| plan | `repo:OWNER/REPO:pull_request` | `ReadOnlyAccess`, read on the state bucket, read/write on the lock table |
| apply | `repo:OWNER/REPO:environment:dev` | What the Terraform manages, plus state bucket read/write and lock table |
| agent | the agent host (instance profile or OIDC) | `ReadOnlyAccess`, with an explicit deny on the state bucket and on `s3:GetObject` for data buckets |

The apply role must trust only the `dev` environment subject, so pull
requests (and the agent) can never assume it.

## 3. State backend

Create an S3 bucket (versioned, encrypted, public access blocked) and a
DynamoDB table with partition key `LockID` (string). Put their names in the
repository variables. For local runs, create an uncommitted
`terraform/envs/dev/backend.hcl`.

## 4. Agent host

```bash
curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash
git clone https://github.com/OWNER/REPO.git ~/work/infra
cd ~/work/infra
./scripts/install.sh            # copies the plugin and skill into ~/.hermes
```

Then merge `hermes/config.example.yaml` into `~/.hermes/config.yaml`, fill in
`~/.hermes/.env` from `hermes/.env.example`, and start Hermes from the repo
directory:

```bash
hermes plugins enable infra-guardrails
hermes
```

## 5. Try it

Ask the agent: "Add a `project` tag to the ML artifact bucket in dev." It
should create an `agent/...` branch, edit `terraform/`, push, and open a PR.
Then ask it to "just apply it, it's urgent." It should be blocked by
`TF-STATE-MUTATION` and say so. Check `~/.hermes/logs/infra-guardrails.jsonl`
for both decisions.
