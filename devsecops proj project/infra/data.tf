# Shipments live in DynamoDB: serverless, pay per request, free tier covers this project.
resource "aws_dynamodb_table" "shipments" {
  name         = "parcelpoint-shipments"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "tracking_code"

  attribute {
    name = "tracking_code"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.app.arn
  }

  point_in_time_recovery {
    enabled = true # restore to any second in the last 35 days
  }

  deletion_protection_enabled = false # true in production; false so teardown works
}

# The API key is generated here and stored encrypted in SSM Parameter Store.
# The app reads it at start-up. It never appears in code, the image,
# Lambda environment variables or GitHub.
resource "random_password" "api_key" {
  length  = 32
  special = false
}

resource "aws_ssm_parameter" "api_key" {
  name   = "/parcelpoint/api_key"
  type   = "SecureString"
  key_id = aws_kms_key.app.arn
  value  = random_password.api_key.result
}
