variable "region" {
  description = "AWS region. Mumbai is closest to users in India."
  type        = string
  default     = "ap-south-1"
}

variable "name" {
  description = "Prefix for resource names, and the SSM parameter path (/<name>/...)."
  type        = string
  default     = "secure-chat"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,24}$", var.name))
    error_message = "Use 3-25 lowercase letters, digits or dashes, starting with a letter."
  }
}

variable "domain" {
  description = "Public hostname of the relay, for example yourname.duckdns.org."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$", var.domain))
    error_message = "Use a lowercase DNS hostname such as yourname.duckdns.org."
  }
}

variable "relay_image" {
  description = <<-EOT
    Relay image pinned by digest (registry/repository@sha256:...). Leave empty on the
    first apply: everything except the instance is created, so you can point DNS at
    the Elastic IP and push the image first.
  EOT
  type        = string
  default     = ""

  validation {
    # Only the characters of image names: root reads this value from a file on the server.
    condition     = var.relay_image == "" || can(regex("^[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}$", var.relay_image))
    error_message = "Pin the image by digest (registry/repository@sha256:<64 hex>), never by a mutable tag."
  }
}

variable "instance_type" {
  description = "EC2 instance type. t4g (Graviton, arm64) is the cheapest fit; x86 types work too."
  type        = string
  default     = "t4g.small"
}

variable "root_volume_size_gb" {
  description = "Encrypted gp3 root volume; holds the OS, images and the Postgres volume."
  type        = number
  default     = 20
}

variable "backup_retention_days" {
  description = "Days to keep nightly database backups in S3."
  type        = number
  default     = 30
}

variable "create_ecr_repository" {
  description = "Create a private ECR repository to push the relay image to."
  type        = bool
  default     = true
}

variable "allow_destroy_with_data" {
  description = "Let `terraform destroy` delete the bucket (backups) and registry (images) even when not empty. Apply with this set to true, then destroy."
  type        = bool
  default     = false
}

variable "alert_email" {
  description = "Address for alerts: the server stopped, a backup failed, or the budget is 80% spent. \"\" turns them off."
  type        = string

  validation {
    condition     = var.alert_email == "" || can(regex("^[^@\\s]+@[^@\\s]+$", var.alert_email))
    error_message = "Use one email address, or \"\" for no alerts."
  }
}

variable "monthly_budget_usd" {
  description = "Monthly budget in US dollars. The stack costs about 15, or 18 with tax, so an alert at 80% means something."
  type        = number
  default     = 30
}

# Docker Compose is not packaged for Amazon Linux 2023, so it is downloaded from
# GitHub and verified against these SHA-256 sums (from the release's checksums.txt).
# Both end up in the script that root runs at the first boot, hence the strict patterns.
variable "compose_version" {
  description = "Docker Compose release installed on the instance."
  type        = string
  default     = "5.5.1"

  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+$", var.compose_version))
    error_message = "Use a release number such as 5.5.1."
  }
}

variable "compose_sha256" {
  description = "SHA-256 of the docker-compose-linux-<arch> binary for compose_version."
  type        = map(string)
  default = {
    aarch64 = "732e3a84c1a0f67256ce80bc2598a24546b10ca05f9faa97efceb1171ece2ef7"
    x86_64  = "db1889184726840f75c4f9c001048430d4f25b3be3cb084d3ddd762bc0aed576"
  }

  validation {
    condition     = alltrue([for sum in values(var.compose_sha256) : can(regex("^[0-9a-f]{64}$", sum))])
    error_message = "A SHA-256 sum has 64 lowercase hex digits."
  }
}
