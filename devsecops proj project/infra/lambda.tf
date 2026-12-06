data "aws_caller_identity" "current" {}

resource "aws_cloudwatch_log_group" "app" {
  # checkov:skip=CKV_AWS_338: 14 days is enough for a capstone and keeps cost near zero; production would keep 1 year
  name              = "/aws/lambda/parcelpoint"
  retention_in_days = 14
  kms_key_id        = aws_kms_key.app.arn
}

# ---------- the function's own role: least privilege ----------
data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name               = "parcelpoint-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

data "aws_iam_policy_document" "app" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.app.arn}:*"]
  }
  statement {
    sid       = "ShipmentsTableOnly"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.shipments.arn]
  }
  statement {
    sid       = "ReadApiKey"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.api_key.arn]
  }
  statement {
    sid       = "UseOurKmsKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.app.arn]
  }
  statement {
    sid       = "Tracing"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"] # X-Ray does not support resource-level permissions
  }
}

resource "aws_iam_role_policy" "app" {
  name   = "parcelpoint-runtime"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app.json
}

# ---------- the function ----------
resource "aws_lambda_function" "app" {
  # checkov:skip=CKV_AWS_116: a DLQ only applies to async invokes; this function is only called synchronously over HTTPS
  # checkov:skip=CKV_AWS_117: the function reaches only AWS APIs (DynamoDB, SSM); a VPC would need NAT or endpoints (about $7 each per month)
  # checkov:skip=CKV_AWS_272: Lambda code signing does not support container images; integrity comes from immutable, scanned ECR tags
  function_name = "parcelpoint"
  role          = aws_iam_role.app.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}:initial" # CI replaces this
  architectures = ["x86_64"]
  memory_size   = 512
  timeout       = 15

  reserved_concurrent_executions = var.reserved_concurrency
  kms_key_arn                    = aws_kms_key.app.arn # encrypts the environment variables

  environment {
    variables = {
      TABLE_NAME    = aws_dynamodb_table.shipments.name
      API_KEY_PARAM = aws_ssm_parameter.api_key.name # the NAME, not the secret
    }
  }

  tracing_config {
    mode = "Active"
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.app.name
  }

  # The pipeline deploys new images, so Terraform must not roll them back.
  lifecycle {
    ignore_changes = [image_uri]
  }

  depends_on = [aws_iam_role_policy.app, aws_ecr_repository_policy.lambda_pull]
}

# ---------- public HTTPS URL ----------
# Anyone may call the URL (customers track parcels without logging in).
# Writes are protected inside the app by the API key.
resource "aws_lambda_function_url" "app" {
  # checkov:skip=CKV_AWS_258: public by design (customers track parcels); staff routes need the API key, checked in the app
  function_name      = aws_lambda_function.app.function_name
  authorization_type = "NONE"
}

# Since October 2025 a public URL needs both permissions below.
resource "aws_lambda_permission" "url" {
  # checkov:skip=CKV_AWS_301: public by design, see the function URL above
  statement_id           = "FunctionURLAllowPublicAccess"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.app.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "url_invoke" {
  # checkov:skip=CKV_AWS_301: only callable through the function URL (invoked_via_function_url)
  statement_id             = "FunctionURLInvokeAllowPublicAccess"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.app.function_name
  principal                = "*"
  invoked_via_function_url = true
}
