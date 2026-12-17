# Flytrap AWS canary: IAM users whose keys can do nothing (explicit deny-all), a multi-region
# CloudTrail trail that records every call those keys make (including failed and read-only calls such
# as sts:GetCallerIdentity), and a small Lambda that forwards those records to the trap server.
#
# Path: CloudTrail -> CloudWatch Logs -> subscription filter -> Lambda -> trap server.
# CloudTrail delivery takes a few minutes, so AWS trips arrive in minutes, not seconds.

data "aws_caller_identity" "current" {}

locals {
  names  = length(var.user_names) > 0 ? var.user_names : [for i in range(var.key_count) : "svc-legacy-${i + 1}"]
  prefix = "flytrap-canary"
}

resource "aws_iam_user" "canary" {
  count         = length(local.names)
  name          = local.names[count.index]
  force_destroy = true
}

resource "aws_iam_access_key" "canary" {
  count = length(local.names)
  user  = aws_iam_user.canary[count.index].name
}

# The keys grant nothing: an explicit deny on everything beats any allow.
resource "aws_iam_user_policy" "deny_all" {
  count = length(local.names)
  name  = "deny-all"
  user  = aws_iam_user.canary[count.index].name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
}

resource "aws_s3_bucket" "trail" {
  bucket_prefix = "${local.prefix}-trail-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration {
      days = var.log_retention_days
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
      },
      {
        Sid       = "Write"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/${local.prefix}/cloudtrail"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "trail_to_logs" {
  name_prefix = "${local.prefix}-trail-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "trail_to_logs" {
  role = aws_iam_role.trail_to_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.trail.arn}:*"
    }]
  })
}

resource "aws_cloudtrail" "canary" {
  name                          = "${local.prefix}-trail"
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_multi_region_trail         = true
  include_global_service_events = true
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail_to_logs.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  depends_on = [aws_s3_bucket_policy.trail, aws_iam_role_policy.trail_to_logs]
}

data "archive_file" "forwarder" {
  type        = "zip"
  source_file = "${path.module}/lambda/forwarder.py"
  output_path = "${path.module}/.build/forwarder.zip"
}

resource "aws_iam_role" "forwarder" {
  name_prefix = "${local.prefix}-fwd-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "forwarder_logs" {
  role       = aws_iam_role.forwarder.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "forwarder" {
  function_name    = "${local.prefix}-forwarder"
  role             = aws_iam_role.forwarder.arn
  runtime          = "python3.12"
  handler          = "forwarder.handler"
  filename         = data.archive_file.forwarder.output_path
  source_code_hash = data.archive_file.forwarder.output_base64sha256
  timeout          = 15
  environment {
    variables = {
      INGEST_URL    = var.ingest_url
      INGEST_SECRET = var.ingest_secret
      CANARY_KEYS   = join(",", aws_iam_access_key.canary[*].id)
    }
  }
}

resource "aws_lambda_permission" "logs" {
  statement_id  = "cloudwatch-logs"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.forwarder.function_name
  principal     = "logs.amazonaws.com"
  source_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
}

# Only records made with an IAM user's key reach the Lambda; it keeps only the canary keys.
resource "aws_cloudwatch_log_subscription_filter" "canary" {
  name            = "${local.prefix}-keys"
  log_group_name  = aws_cloudwatch_log_group.trail.name
  filter_pattern  = "{ $.userIdentity.type = \"IAMUser\" }"
  destination_arn = aws_lambda_function.forwarder.arn
  depends_on      = [aws_lambda_permission.logs]
}
