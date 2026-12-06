# Private image registry. Tags are immutable, so a tag always means the exact
# image that passed the pipeline. AWS also scans each image on push.
resource "aws_ecr_repository" "app" {
  name                 = "parcelpoint"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true # lets "terraform destroy" remove it even with images inside

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS" # AWS-managed KMS key, no extra cost
  }
}

# Lambda pulls the image from ECR, so the repository must allow it,
# and only for this one function.
resource "aws_ecr_repository_policy" "lambda_pull" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "LambdaPull"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
      Condition = {
        StringLike = {
          "aws:sourceArn" = "arn:aws:lambda:${var.region}:${data.aws_caller_identity.current.account_id}:function:parcelpoint"
        }
      }
    }]
  })
}

# Keep storage costs down: only the 10 newest images are kept.
resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the last 10 images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 10 }
      action       = { type = "expire" }
    }]
  })
}
