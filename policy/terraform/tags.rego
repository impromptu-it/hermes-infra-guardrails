# Taggable AWS resources must carry ownership and cost tags, so ML spend can be
# traced to a team and cost center.
package main

import rego.v1

required_tags := {"owner", "cost-center", "data-classification"}

deny contains msg if {
	some rc in changes
	startswith(rc.type, "aws_")
	tags := object.get(rc.change.after, "tags_all", null)
	is_object(tags)
	some tag in required_tags
	not tags[tag]
	msg := sprintf("%s: missing required tag %q", [rc.address, tag])
}
