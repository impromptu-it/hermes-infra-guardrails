# Deleting or replacing stateful resources is blocked unless a human adds the
# allow-destroy label to the pull request. The PR workflow skips this
# namespace only when that label is present.
package destroy

import rego.v1

stateful_types := {
	"aws_s3_bucket",
	"aws_kms_key",
	"aws_dynamodb_table",
	"aws_db_instance",
	"aws_rds_cluster",
	"aws_efs_file_system",
	"aws_ecr_repository",
	"aws_sagemaker_model_package_group",
	"aws_sagemaker_feature_group",
}

deny contains msg if {
	some rc in input.resource_changes
	"delete" in rc.change.actions
	rc.type in stateful_types
	msg := sprintf("%s: plan deletes or replaces a stateful resource (%v); add the allow-destroy label if intended", [rc.address, rc.change.actions])
}
