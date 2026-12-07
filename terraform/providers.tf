# =============================================================================
# Shift-Left Cloud Security Sandbox - floci-stack/terraform/providers.tf
# =============================================================================
# PURPOSE
#   Provider configuration for the expanded 7-module terraform layout.
#   Applied against floci-core (localhost:4566) ONLY — no real AWS contact.
#
# WHY THIS EXISTS
#   Each module carries security-intent comments. Most resources are
#   intentionally tight-by-default. ONE resource in modules/security/ carries
#   a deliberate bad config (the fixture) so the tfsec gate has something
#   real to catch. That bad config is TEST FIXTURE, not advice.
#
# STATE + SECRETS
#   Backend: local (terraform.tfstate in this dir, gitignored).
#   Credentials: floci accepts anything; scripts use `test`/`test`.
#   Real AWS keys are never read.
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }

  # SEC_INTENT: local-only backend. State never leaves the sandbox.
  backend "local" {
    path = "terraform.tfstate"
  }
}

# SEC_INTENT: every service endpoint is pinned to floci — there is no switch
# that points this provider at real AWS. Two independent guards:
#   1. endpoints{} is static (not a dynamic/conditional block), and
#      var.localstack_endpoint is validated to be a loopback URL.
#   2. allowed_account_ids only admits floci's fake account (000000000000),
#      so even a mis-set endpoint plus real credentials in the environment
#      would make the provider refuse to plan/apply against a real account.
# skip_credentials_validation + skip_metadata_api_check are required because
# floci does not implement IAM auth. Path-style addressing is required for S3.
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  allowed_account_ids         = ["000000000000"]
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  s3_use_path_style           = true

  endpoints {
    s3             = var.localstack_endpoint
    ec2            = var.localstack_endpoint
    iam            = var.localstack_endpoint
    sts            = var.localstack_endpoint
    dynamodb       = var.localstack_endpoint
    lambda         = var.localstack_endpoint
    ecs            = var.localstack_endpoint
    eks            = var.localstack_endpoint
    sqs            = var.localstack_endpoint
    sns            = var.localstack_endpoint
    sfn            = var.localstack_endpoint # Step Functions
    rds            = var.localstack_endpoint
    elasticache    = var.localstack_endpoint
    kafka          = var.localstack_endpoint # MSK
    opensearch     = var.localstack_endpoint
    es             = var.localstack_endpoint # OpenSearch legacy alias
    kms            = var.localstack_endpoint
    secretsmanager = var.localstack_endpoint
    acm            = var.localstack_endpoint
    apigateway     = var.localstack_endpoint
    cloudwatch     = var.localstack_endpoint
    cloudwatchlogs = var.localstack_endpoint
    eventbridge    = var.localstack_endpoint
  }
}
