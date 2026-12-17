# AWS canary account

AWS decoys use real keys from a separate, empty AWS account. The keys have an explicit deny-all policy, so they can do nothing. A multi-region CloudTrail trail records every call they make, including failed and read-only calls such as `sts:GetCallerIdentity`, which is usually an attacker's first move. A small Lambda forwards those records to the trap server.

```
CloudTrail (multi-region) → CloudWatch Logs → subscription filter → Lambda → trap /hooks/cloudtrail
```

```sh
flytrap aws init --keys 5          # writes ./flytrap-aws-canary with terraform.tfvars filled in
cd flytrap-aws-canary
terraform init && terraform apply  # in the canary account
flytrap aws register --tf-dir .    # adds the keys to the trap server's pool
flytrap aws status
```

Each key is planted once, so a trip identifies one location. `flytrap plant` skips AWS packs when the pool is empty.

Notes:

- The trap URL must be reachable from AWS (`trap.public_url`). Requests are authenticated with the `X-Flytrap-Ingest` header; without it the endpoint looks like any other 404.
- CloudTrail delivery takes a few minutes, so AWS trips arrive in minutes, not seconds.
- `terraform destroy` removes everything. Terraform state holds the secret keys; keep it private.
- Give the IAM users native-looking names with `user_names = ["deploy-legacy", "backup-sync"]`.
