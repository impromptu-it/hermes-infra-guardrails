# S3 buckets must not be public and must be encrypted.
package main

import rego.v1

public_access_flags := [
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
]

deny contains msg if {
	some rc in changes
	rc.type == "aws_s3_bucket_public_access_block"
	some flag in public_access_flags
	rc.change.after[flag] != true
	msg := sprintf("%s: %s must be true", [rc.address, flag])
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_s3_bucket_acl"
	rc.change.after.acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("%s: public ACL %q is not allowed", [rc.address, rc.change.after.acl])
}

# Every new bucket needs its own public access block and encryption config.
# The bucket IDs are unknown at plan time, so this compares counts.
deny contains msg if {
	buckets := count(created("aws_s3_bucket"))
	blocks := count(created("aws_s3_bucket_public_access_block"))
	buckets > blocks
	msg := sprintf("plan creates %d S3 bucket(s) but only %d public access block(s)", [buckets, blocks])
}

deny contains msg if {
	buckets := count(created("aws_s3_bucket"))
	sse := count(created("aws_s3_bucket_server_side_encryption_configuration"))
	buckets > sse
	msg := sprintf("plan creates %d S3 bucket(s) but only %d encryption configuration(s)", [buckets, sse])
}
