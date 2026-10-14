terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # State stays on the operator's machine by default. It holds no secrets (they
  # are generated on the instance), but it does map the whole deployment, so keep
  # it private. For a team, use an S3 backend with encryption and locking.
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = var.name
      ManagedBy = "terraform"
    }
  }
}
