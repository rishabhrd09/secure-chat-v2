# The instance role: what the relay host may do in AWS, and nothing else.
# The containers cannot use it: instance metadata allows one network hop
# (http_put_response_hop_limit = 1), so only processes on the host reach it.

data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "assume_ec2" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "relay" {
  name               = "${var.name}-relay"
  assume_role_policy = data.aws_iam_policy_document.assume_ec2.json
}

# Session Manager and Run Command (no SSH). This AWS-managed policy also allows reading
# every SSM parameter in the account; NoOtherParameters below takes that away again.
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.relay.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "relay" {
  statement {
    sid       = "ReadStackConfig"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.relay.arn}/config/*"]
  }

  statement {
    sid       = "ListConfigAndBackups"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.relay.arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["config/*", "backups/*", "config/", "backups/"]
    }
  }

  # Add backups, never replace or delete them: writes must carry If-None-Match: *,
  # which S3 refuses when the key exists, and there is no DeleteObject. A compromised
  # host can add a backup (so incident restores name one from before the compromise)
  # but cannot rewrite the history.
  statement {
    sid       = "AddBackups"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.relay.arn}/backups/*"]

    # AWS's documented form: the If-None-Match header must be present (S3 accepts only
    # "*" for it on PutObject). docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html
    condition {
      test     = "Null"
      variable = "s3:if-none-match"
      values   = ["false"]
    }
  }

  statement {
    sid       = "ReadBackups"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.relay.arn}/backups/*"]
  }

  # S3 objects and SSM secrets are encrypted with the stack's key; the role may use
  # it only through those two services.
  statement {
    sid       = "UseStackKey"
    actions   = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.relay.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.region}.amazonaws.com", "ssm.${var.region}.amazonaws.com"]
    }
  }

  statement {
    sid     = "StackSecrets"
    actions = ["ssm:GetParameter", "ssm:PutParameter"]
    resources = [
      "arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:parameter${local.ssm_prefix}/*",
    ]
  }

  # A deny wins over every allow, also over the one in the AWS-managed policy above.
  statement {
    sid     = "NoOtherParameters"
    effect  = "Deny"
    actions = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory"]
    not_resources = [
      "arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:parameter${local.ssm_prefix}/*",
    ]
  }

  statement {
    sid       = "SendAlerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  dynamic "statement" {
    for_each = var.create_ecr_repository ? [1] : []

    content {
      sid       = "PullRelayImage"
      actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
      resources = [aws_ecr_repository.relay[0].arn]
    }
  }

  dynamic "statement" {
    for_each = var.create_ecr_repository ? [1] : []

    content {
      sid       = "EcrLogin"
      actions   = ["ecr:GetAuthorizationToken"]
      resources = ["*"]
    }
  }
}

resource "aws_iam_role_policy" "relay" {
  name   = "${var.name}-relay"
  role   = aws_iam_role.relay.id
  policy = data.aws_iam_policy_document.relay.json
}

resource "aws_iam_instance_profile" "relay" {
  name = "${var.name}-relay"
  role = aws_iam_role.relay.name
}
