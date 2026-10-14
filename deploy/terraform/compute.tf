# The relay host: Amazon Linux 2023, Docker, the Compose stack. Created only
# once relay_image is set (see variables.tf), so the first apply can hand out
# the Elastic IP for DNS before the instance asks Let's Encrypt for a certificate.

data "aws_ec2_instance_type" "relay" {
  instance_type = var.instance_type
}

locals {
  architecture = contains(data.aws_ec2_instance_type.relay.supported_architectures, "arm64") ? "arm64" : "x86_64"
  launch       = var.relay_image != ""
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-${local.architecture}"
}

# Allocated on the first apply, so DNS can point at it before the instance exists.
resource "aws_eip" "relay" {
  domain = "vpc"

  tags = { Name = var.name }
}

resource "aws_instance" "relay" {
  count = local.launch ? 1 : 0

  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.relay.id]
  iam_instance_profile   = aws_iam_instance_profile.relay.name

  user_data = templatefile("${path.module}/templates/cloud-init.sh.tftpl", {
    bucket          = aws_s3_bucket.relay.id
    region          = var.region
    compose_version = var.compose_version
    compose_sha256  = var.compose_sha256
  })
  # The host updates itself from S3 on every deploy; user-data only bootstraps it.
  user_data_replace_on_change = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1          # containers cannot reach the instance role
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_size_gb
    encrypted             = true
    delete_on_termination = true
  }

  # Burstable instances can run in "unlimited" mode and bill for extra CPU; "standard"
  # caps the cost (a flood throttles the relay instead of the budget).
  dynamic "credit_specification" {
    for_each = can(regex("^t[0-9]", var.instance_type)) ? [1] : []

    content {
      cpu_credits = "standard"
    }
  }

  tags = { Name = var.name }

  lifecycle {
    # A newer AMI must not replace a running relay; patch in place, or replace on purpose.
    ignore_changes = [ami]
  }

  depends_on = [aws_s3_object.stack, aws_s3_object.release, aws_iam_role_policy.relay]
}

resource "aws_eip_association" "relay" {
  count = local.launch ? 1 : 0

  allocation_id = aws_eip.relay.id
  instance_id   = aws_instance.relay[0].id
}
