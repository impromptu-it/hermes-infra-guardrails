#!/usr/bin/env bash
# Install the guardrail plugin and skill into a local Hermes Agent setup.
# Does not touch ~/.hermes/config.yaml; it shows you what to merge instead.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"

if ! command -v hermes >/dev/null 2>&1; then
  echo "hermes is not installed. See https://hermes-agent.nousresearch.com/docs" >&2
  exit 1
fi

plugin_dst="$HERMES_HOME/plugins/infra-guardrails"
skill_dst="$HERMES_HOME/skills/infra/propose-terraform-change"

mkdir -p "$plugin_dst" "$skill_dst" "$HERMES_HOME/logs"
rm -f "$plugin_dst/policy.yaml"
cp "$REPO_ROOT"/hermes/plugins/infra-guardrails/{plugin.yaml,__init__.py,engine.py,policy.yaml} "$plugin_dst/"
cp "$REPO_ROOT"/hermes/skills/infra/propose-terraform-change/SKILL.md "$skill_dst/"

# Changes to the policy go through a reviewed PR. Make the installed copy
# read-only so it is not edited in place.
chmod 0444 "$plugin_dst/policy.yaml"

hermes plugins enable infra-guardrails || true

echo
echo "Installed:"
echo "  plugin -> $plugin_dst"
echo "  skill  -> $skill_dst"
echo
echo "Set the workspace the agent works in (add to $HERMES_HOME/.env):"
echo "  INFRA_GUARDRAILS_WORKSPACE=$REPO_ROOT"
echo
if [ -f "$HERMES_HOME/config.yaml" ]; then
  echo "Review these differences and merge the keys you want into $HERMES_HOME/config.yaml:"
  diff -u "$HERMES_HOME/config.yaml" "$REPO_ROOT/hermes/config.example.yaml" || true
else
  echo "No config found. Start from: cp $REPO_ROOT/hermes/config.example.yaml $HERMES_HOME/config.yaml"
fi
