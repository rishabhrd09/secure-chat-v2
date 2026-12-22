# Optional private registry for the relay image. Tags are immutable, so a tag
# cannot be moved to a different image after it was reviewed and deployed.

resource "aws_ecr_repository" "relay" {
  count = var.create_ecr_repository ? 1 : 0

  name                 = "${var.name}-relay"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = var.allow_destroy_with_data

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.relay.arn
  }
}

resource "aws_ecr_lifecycle_policy" "relay" {
  count = var.create_ecr_repository ? 1 : 0

  repository = aws_ecr_repository.relay[0].name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the 10 most recent images"
      selection = {
        tagStatus   = "any"
        countType   = "imageCountMoreThan"
        countNumber = 10
      }
      action = { type = "expire" }
    }]
  })
}
