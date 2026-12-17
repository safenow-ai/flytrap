output "canary_keys" {
  description = "Canary access keys. Register them with: flytrap aws register --tf-dir ."
  sensitive   = true
  value = [for k in aws_iam_access_key.canary : {
    access_key_id     = k.id
    secret_access_key = k.secret
  }]
}

output "account_id" {
  description = "The canary account. It should hold nothing else."
  value       = data.aws_caller_identity.current.account_id
}
