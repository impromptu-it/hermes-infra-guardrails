# Shared helpers for Terraform plan policies.
# Input is the JSON from: terraform show -json tfplan > plan.json
package main

import rego.v1

# Resources the plan creates or updates (replacements are included).
changes contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
}

created(resource_type) := [rc |
	some rc in input.resource_changes
	rc.type == resource_type
	"create" in rc.change.actions
]

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)
