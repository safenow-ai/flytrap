variable "ingest_url" {
  description = "The trap server's CloudTrail ingest URL (flytrap aws init fills it in). Must be reachable from AWS."
  type        = string
}

variable "ingest_secret" {
  description = "Shared secret sent in the X-Flytrap-Ingest header."
  type        = string
  sensitive   = true
}

variable "key_count" {
  description = "How many canary IAM users (one access key each) to create. Each key is planted once."
  type        = number
  default     = 5
}

variable "region" {
  description = "Region for CloudTrail delivery and the forwarder. The trail is multi-region, so calls in any region are seen."
  type        = string
  default     = "us-east-1"
}

variable "user_names" {
  description = "Optional IAM user names, so keys look native (e.g. deploy-legacy, backup-sync). Defaults to svc-legacy-N."
  type        = list(string)
  default     = []
}

variable "log_retention_days" {
  description = "How long CloudTrail logs stay in CloudWatch Logs."
  type        = number
  default     = 7
}
