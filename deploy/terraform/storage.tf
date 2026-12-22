# One private bucket: config/ holds the stack files the instance syncs on each
# deploy; backups/ holds the nightly database dumps.

# Access logging would need a second bucket; CloudTrail records configuration changes,
# and the only writer besides Terraform is the instance role.
#trivy:ignore:AWS-0089
resource "aws_s3_bucket" "relay" {
  bucket_prefix = "${var.name}-"
  # Backups survive `terraform destroy` unless allow_destroy_with_data is set first.
  force_destroy = var.allow_destroy_with_data
}

resource "aws_s3_bucket_public_access_block" "relay" {
  bucket                  = aws_s3_bucket.relay.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "relay" {
  bucket = aws_s3_bucket.relay.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "relay" {
  bucket = aws_s3_bucket.relay.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.relay.arn
    }
    # One data key per bucket instead of a KMS call per object.
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "relay" {
  bucket = aws_s3_bucket.relay.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "relay" {
  bucket = aws_s3_bucket.relay.id

  rule {
    id     = "expire-backups"
    status = "Enabled"

    filter {
      prefix = "backups/"
    }

    expiration {
      days = var.backup_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }
  }

  rule {
    id     = "expire-flow-logs"
    status = "Enabled"

    filter {
      prefix = "flow-logs/"
    }

    expiration {
      days = 30
    }

    noncurrent_version_expiration {
      noncurrent_days = 1
    }
  }

  rule {
    id     = "expire-old-config-versions"
    status = "Enabled"

    filter {
      prefix = "config/"
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }

  # An upload that breaks off leaves parts that are billed but not listed.
  rule {
    id     = "abort-unfinished-uploads"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.relay]
}

data "aws_iam_policy_document" "bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.relay.arn, "${aws_s3_bucket.relay.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  # VPC flow logs (network.tf) are delivered by the log service into flow-logs/.
  statement {
    sid       = "FlowLogDeliveryWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.relay.arn}/flow-logs/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]

    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }

  statement {
    sid       = "FlowLogDeliveryCheck"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [aws_s3_bucket.relay.arn]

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

resource "aws_s3_bucket_policy" "relay" {
  bucket     = aws_s3_bucket.relay.id
  policy     = data.aws_iam_policy_document.bucket.json
  depends_on = [aws_s3_bucket_public_access_block.relay]
}

# The stack files, uploaded from the repository. Changing any of them and running
# `terraform apply` publishes them; the deploy command then applies them.
locals {
  stack_root = "${path.module}/.."
  stack_files = toset([
    "compose.yaml",
    "Caddyfile",
    "postgres/initdb/10-roles.sh",
    "bin/secure-chat-admin",
    "bin/secure-chat-deploy",
    "bin/secure-chat-secrets",
    "bin/secure-chat-backup",
    "bin/secure-chat-restore",
    "systemd/secure-chat.service",
    "systemd/secure-chat-backup.service",
    "systemd/secure-chat-backup.timer",
  ])
  ssm_prefix = "/${var.name}"
}

resource "aws_s3_object" "stack" {
  for_each = local.stack_files

  bucket      = aws_s3_bucket.relay.id
  key         = "config/${each.value}"
  source      = "${local.stack_root}/${each.value}"
  source_hash = filemd5("${local.stack_root}/${each.value}")
  # Explicit, so objects from the very first apply cannot race the bucket's default.
  server_side_encryption = "aws:kms"
  kms_key_id             = aws_kms_key.relay.arn
  bucket_key_enabled     = true
}

resource "aws_s3_object" "release" {
  bucket = aws_s3_bucket.relay.id
  key    = "config/release.env"
  content = templatefile("${path.module}/templates/release.env.tftpl", {
    relay_image      = var.relay_image
    domain           = var.domain
    bucket           = aws_s3_bucket.relay.id
    ssm_prefix       = local.ssm_prefix
    region           = var.region
    kms_key_alias    = aws_kms_alias.relay.name
    caddyfile_sha256 = filesha256("${local.stack_root}/Caddyfile")
  })
  content_type           = "text/plain"
  server_side_encryption = "aws:kms"
  kms_key_id             = aws_kms_key.relay.arn
  bucket_key_enabled     = true
}
