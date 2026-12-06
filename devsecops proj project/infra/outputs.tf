output "github_role_arn" {
  description = "Paste this into the GitHub environment variable AWS_ROLE_ARN"
  value       = aws_iam_role.github_deploy.arn
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "function_url" {
  description = "Public HTTPS address of the API"
  value       = aws_lambda_function_url.app.function_url
}

output "region" {
  value = var.region
}

output "api_key_command" {
  description = "Run this to see the API key for staff requests"
  value       = "aws ssm get-parameter --name ${aws_ssm_parameter.api_key.name} --with-decryption --query Parameter.Value --output text --region ${var.region}"
}
