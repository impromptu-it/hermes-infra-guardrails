# IAM policies must not grant wildcard actions, and roles must not trust everyone.
package main

import rego.v1

iam_policy_fields := {
	"aws_iam_policy": "policy",
	"aws_iam_role_policy": "policy",
	"aws_iam_user_policy": "policy",
	"aws_iam_group_policy": "policy",
}

wildcard_action(a) if a == "*"

wildcard_action(a) if endswith(a, ":*")

policy_statements(rc) := stmts if {
	field := iam_policy_fields[rc.type]
	doc := json.unmarshal(rc.change.after[field])
	stmts := as_array(doc.Statement)
}

deny contains msg if {
	some rc in changes
	some stmt in policy_statements(rc)
	stmt.Effect == "Allow"
	some action in as_array(stmt.Action)
	wildcard_action(action)
	msg := sprintf("%s: Allow statement grants wildcard action %q", [rc.address, action])
}

deny contains msg if {
	some rc in changes
	some stmt in policy_statements(rc)
	stmt.Effect == "Allow"
	stmt.NotAction
	msg := sprintf("%s: Allow with NotAction is not allowed", [rc.address])
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_iam_role"
	doc := json.unmarshal(rc.change.after.assume_role_policy)
	some stmt in as_array(doc.Statement)
	stmt.Effect == "Allow"
	trusts_everyone(stmt.Principal)
	msg := sprintf("%s: trust policy allows any principal", [rc.address])
}

trusts_everyone(p) if p == "*"

trusts_everyone(p) if {
	is_object(p)
	some v in as_array(p.AWS)
	v == "*"
}

# Policy documents that reference resources created in the same plan are
# unknown until apply. Flag them so a reviewer reads the policy by hand.
warn contains msg if {
	some rc in changes
	field := iam_policy_fields[rc.type]
	rc.change.after_unknown[field] == true
	msg := sprintf("%s: policy document is unknown until apply; review it in the diff", [rc.address])
}
