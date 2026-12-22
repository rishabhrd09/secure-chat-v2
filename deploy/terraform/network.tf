# A small dedicated VPC: one public subnet, no NAT gateway (the instance has
# an Elastic IP), and a security group that admits HTTP and HTTPS only.
# There is no SSH: operators use SSM Session Manager.

data "aws_ec2_instance_type_offerings" "available" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [var.instance_type]
  }
}

locals {
  availability_zone = sort(data.aws_ec2_instance_type_offerings.available.locations)[0]
}

resource "aws_vpc" "relay" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = var.name }
}

resource "aws_internet_gateway" "relay" {
  vpc_id = aws_vpc.relay.id

  tags = { Name = var.name }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.relay.id
  cidr_block              = "10.42.1.0/24"
  availability_zone       = local.availability_zone
  map_public_ip_on_launch = false

  tags = { Name = "${var.name}-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.relay.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.relay.id
  }

  tags = { Name = "${var.name}-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# The default security group of a new VPC allows all traffic between its members;
# taking it over with no rules leaves it empty.
resource "aws_default_security_group" "locked" {
  vpc_id = aws_vpc.relay.id
}

resource "aws_security_group" "relay" {
  name        = "${var.name}-relay"
  description = "Relay host: HTTP and HTTPS in; HTTP and HTTPS out"
  vpc_id      = aws_vpc.relay.id
}

resource "aws_vpc_security_group_ingress_rule" "web" {
  for_each = { http = 80, https = 443 }

  security_group_id = aws_security_group.relay.id
  description       = "${upper(each.key)} from anywhere (HTTP only redirects to HTTPS and serves ACME)"
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
  cidr_ipv4         = "0.0.0.0/0"
}

# Outbound is limited to web ports: package and image downloads, ACME, S3, SSM
# and ECR all use HTTPS (some mirrors use HTTP). DNS, NTP and instance metadata
# use AWS link-local services, which security groups do not filter.
# Destinations stay open: Let's Encrypt, Docker Hub, GitHub and AWS endpoints have
# changing addresses. Pinning them needs an egress proxy or interface endpoints
# (about US$7 a month each), out of proportion for one host. Accepted risk.
#trivy:ignore:AWS-0104
resource "aws_vpc_security_group_egress_rule" "web" {
  for_each = { http = 80, https = 443 }

  security_group_id = aws_security_group.relay.id
  description       = "${upper(each.key)} to anywhere"
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
  cidr_ipv4         = "0.0.0.0/0"
}

# S3 traffic (config sync, backups) stays on the AWS network. Gateway endpoints are free.
# It has no policy of its own: outbound HTTPS is open anyway (above), and a policy would have
# to list AWS's own buckets for packages and image layers, so a mistake in it would stop
# security updates. What the server may do in S3 is set by its role and the bucket policy.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.relay.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.public.id]

  tags = { Name = "${var.name}-s3" }
}

# Network telemetry for detection and incident response: every accepted and
# rejected flow, delivered to the bucket (flow-logs/, kept 30 days).
resource "aws_flow_log" "relay" {
  vpc_id                   = aws_vpc.relay.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${aws_s3_bucket.relay.arn}/flow-logs/"
  max_aggregation_interval = 600

  depends_on = [aws_s3_bucket_policy.relay]
}
