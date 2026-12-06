# One customer-managed KMS key encrypts everything that holds data or secrets:
# the DynamoDB table, the API key in SSM, the Lambda environment and the logs.
# Cost: $1 per month (prorated), and you control who may use it.
resource "aws_kms_key" "app" {
  description             = "ParcelPoint data and secrets"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "app" {
  name          = "alias/parcelpoint"
  target_key_id = aws_kms_key.app.key_id
}

data "aws_iam_policy_document" "kms" {
  # Accepted: in a KMS KEY policy, resources = "*" means "this key only", and the
  # kms:* statement for the account root is the AWS default that lets IAM manage the key.
  # checkov:skip=CKV_AWS_111: key policy, "*" is this key only
  # checkov:skip=CKV_AWS_356: key policy, "*" is this key only
  # checkov:skip=CKV_AWS_109: AWS default account-admin statement for key policies
  # Standard first statement: lets IAM policies in this account control the key.
  # Without it nobody (not even you) could manage the key later.
  statement {
    sid       = "AccountAdmin"
    actions   = ["kms:*"]
    resources = ["*"] # in a key policy, "*" means "this key"
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
  # CloudWatch Logs may use the key, but only for our function's log group.
  statement {
    sid       = "CloudWatchLogsForOurLogGroup"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:aws:logs:${var.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/parcelpoint"]
    }
  }
}
