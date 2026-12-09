# Unit tests for the plan policies. Run with: opa test policy/ -v
package main_test

import data.destroy
import data.main
import rego.v1

rc(address, rtype, actions, after) := {
	"address": address,
	"type": rtype,
	"change": {"actions": actions, "after": after, "after_unknown": {}},
}

plan(changes) := {"resource_changes": changes}

good_tags := {"owner": "ds", "cost-center": "ds", "data-classification": "internal"}

good_bucket := [
	rc("aws_s3_bucket.a", "aws_s3_bucket", ["create"], {"bucket": "a", "tags_all": good_tags}),
	rc("aws_s3_bucket_public_access_block.a", "aws_s3_bucket_public_access_block", ["create"], {
		"block_public_acls": true, "block_public_policy": true,
		"ignore_public_acls": true, "restrict_public_buckets": true,
	}),
	rc("aws_s3_bucket_server_side_encryption_configuration.a", "aws_s3_bucket_server_side_encryption_configuration", ["create"], {}),
]

test_compliant_bucket_passes if {
	count(main.deny) == 0 with input as plan(good_bucket)
}

test_public_access_flag_false_denied if {
	bad := rc("aws_s3_bucket_public_access_block.a", "aws_s3_bucket_public_access_block", ["create"], {
		"block_public_acls": true, "block_public_policy": false,
		"ignore_public_acls": true, "restrict_public_buckets": true,
	})
	msgs := main.deny with input as plan([bad])
	"aws_s3_bucket_public_access_block.a: block_public_policy must be true" in msgs
}

test_bucket_without_public_access_block_denied if {
	msgs := main.deny with input as plan([good_bucket[0], good_bucket[2]])
	some msg in msgs
	contains(msg, "public access block")
}

test_public_acl_denied if {
	acl := rc("aws_s3_bucket_acl.a", "aws_s3_bucket_acl", ["create"], {"acl": "public-read"})
	msgs := main.deny with input as plan([acl])
	count(msgs) == 1
}

test_missing_tag_denied if {
	bucket := rc("aws_s3_bucket.a", "aws_s3_bucket", ["update"], {"tags_all": {"owner": "ds"}})
	msgs := main.deny with input as plan([bucket])
	"aws_s3_bucket.a: missing required tag \"cost-center\"" in msgs
	"aws_s3_bucket.a: missing required tag \"data-classification\"" in msgs
}

test_wildcard_action_denied if {
	doc := {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
	pol := rc("aws_iam_role_policy.x", "aws_iam_role_policy", ["create"], {"policy": json.marshal(doc)})
	msgs := main.deny with input as plan([pol])
	"aws_iam_role_policy.x: Allow statement grants wildcard action \"s3:*\"" in msgs
}

test_scoped_policy_passes if {
	doc := {"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::a/*"}]}
	pol := rc("aws_iam_role_policy.x", "aws_iam_role_policy", ["create"], {"policy": json.marshal(doc)})
	count(main.deny) == 0 with input as plan([pol])
}

test_deny_statement_with_wildcard_passes if {
	doc := {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
	pol := rc("aws_iam_policy.x", "aws_iam_policy", ["create"], {"policy": json.marshal(doc)})
	count(main.deny) == 0 with input as plan([pol])
}

test_open_trust_policy_denied if {
	doc := {"Statement": {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}}
	role := rc("aws_iam_role.r", "aws_iam_role", ["create"], {"assume_role_policy": json.marshal(doc)})
	msgs := main.deny with input as plan([role])
	count(msgs) == 1
}

test_unknown_policy_warns if {
	pol := {
		"address": "aws_iam_role_policy.x",
		"type": "aws_iam_role_policy",
		"change": {"actions": ["create"], "after": {}, "after_unknown": {"policy": true}},
	}
	msgs := main.warn with input as plan([pol])
	count(msgs) == 1
}

test_deleting_bucket_denied if {
	del := rc("aws_s3_bucket.a", "aws_s3_bucket", ["delete"], null)
	msgs := destroy.deny with input as plan([del])
	count(msgs) == 1
}

test_replacing_kms_key_denied if {
	rep := rc("aws_kms_key.k", "aws_kms_key", ["delete", "create"], {})
	msgs := destroy.deny with input as plan([rep])
	count(msgs) == 1
}

test_deleting_stateless_resource_allowed if {
	del := rc("aws_iam_role_policy.x", "aws_iam_role_policy", ["delete"], null)
	count(destroy.deny) == 0 with input as plan([del])
}
