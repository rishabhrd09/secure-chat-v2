# One customer-managed key for the stack's data at rest: the S3 bucket (config,
# backups, flow logs), the SSM secrets and the ECR images. Unlike AWS-managed keys,
# its key policy and every use are under this account's control and visible in
# CloudTrail, and disabling it cuts off access to the data in one step.

resource "aws_kms_key" "relay" {
  description             = "${var.name}: S3, SSM and ECR encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "relay" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.relay.key_id
}

data "aws_iam_policy_document" "kms" {
  # Lets IAM policies in this account grant use of the key (the instance role's does).
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  # VPC flow log delivery writes encrypted objects into the bucket.
  statement {
    sid       = "FlowLogDelivery"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}
