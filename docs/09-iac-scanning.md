# 09 — IaC Scanning (Finding IaC Findings)

An **IaC scanner** reads infrastructure code (Terraform, CloudFormation, Kubernetes YAML, Helm, Dockerfiles, ARM/Bicep) **before deployment** and flags misconfigurations.

## Example

```hcl
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = false     # ❌
  restrict_public_buckets = false     # ❌
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]       # ❌ SSH open to the internet
  }
}
```

```
Check: CKV_AWS_24: "Ensure no security groups allow ingress from 0.0.0.0/0 to port 22"
  FAILED for resource: aws_security_group.web
  File: /main.tf:9-15
```

## Tools

| Tool | Supports | Notes |
|---|---|---|
| **Checkov** | Terraform, CFN, K8s, Helm, Dockerfile, ARM, Bicep, GH Actions | Most popular, 1000+ checks |
| **Trivy** (`trivy config`) | Terraform, K8s, Dockerfile, CFN, Helm | Absorbed tfsec |
| **KICS** | Most formats | 2000+ queries |
| Terrascan | Terraform, K8s, Helm | OPA/Rego, less active |
| Semgrep | Terraform, Dockerfile, YAML | Custom rules |
| kube-linter / kubesec | Kubernetes | |
| hadolint | Dockerfile | |

Commercial: Wiz Code, Prisma Cloud, Snyk IaC, Semgrep platform.

## Commands

```bash
pip install checkov
checkov -d .
checkov -f main.tf
checkov -d . --framework terraform
checkov -d . --compact --quiet
checkov -d . -o sarif

trivy config .
trivy config --severity HIGH,CRITICAL .

docker run -t -v "$(pwd)":/path checkmarx/kics scan -p /path -o /path/results

semgrep --config p/terraform .
semgrep --config p/dockerfile .
semgrep --config p/kubernetes .
```

Scan the Terraform **plan** (resolved variables/modules) for accuracy:

```bash
terraform init
terraform plan -out tf.plan
terraform show -json tf.plan > tf.json
checkov -f tf.json
```

## Common findings

| Category | Example |
|---|---|
| Public exposure | Public S3, `0.0.0.0/0` on 22/3389/DB ports |
| Encryption | Unencrypted EBS/RDS/S3, no KMS |
| IAM | `"Action": "*"`, `"Resource": "*"` |
| Logging | CloudTrail / flow logs / access logs off |
| Secrets | Hardcoded passwords in `.tf`/YAML |
| Kubernetes | `privileged: true`, root, no limits, `hostNetwork: true` |
| Docker | `FROM ubuntu:latest`, `USER root`, secrets in `ENV` |
| Network | `publicly_accessible = true` on databases |

## Fix

```hcl
resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]     # ✅ internal only (or use SSM)
  }
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

Suppress accepted risk with a reason:

```hcl
resource "aws_s3_bucket" "website" {
  # checkov:skip=CKV_AWS_20:Public static website bucket - intended
  bucket = "my-public-site"
}
```

## CI/CD (GitHub Actions)

```yaml
name: IaC Scan
on: [pull_request]
jobs:
  checkov:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: bridgecrewio/checkov-action@master
        with:
          directory: .
          soft_fail: false
          output_format: sarif
          output_file_path: results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

## IaC vs CSPM

IaC scanning catches misconfigurations **before** deployment; CSPM (Wiz, Prowler) catches them **after**. Wiz Code links a live misconfigured resource back to its Terraform line.
