# iac-security-gate-lab

[![Pipeline](https://github.com/arifbazli/iac-security-gate-lab/actions/workflows/pipeline.yml/badge.svg)](https://github.com/arifbazli/iac-security-gate-lab/actions/workflows/pipeline.yml)
[![Dashboard](https://img.shields.io/badge/dashboard-live-00d4aa)](https://shift-left-cloud-sandbox.pages.dev)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Terraform for AWS and Azure that must pass a **tfsec security gate** before it
is applied to local [floci](https://floci.io) emulators. No real cloud, no cost.

<p align="center">
  <img src="docs/diagrams/pipeline-overview.svg" alt="Push/PR → tfsec gate → blocked on HIGH/CRITICAL, or terraform apply to AWS and Azure floci emulators → live dashboard" width="100%">
</p>

## Quick start

```bash
./scripts/start-floci-az.sh       # start emulators
./scripts/scan.sh                 # run the gate (fails: fixture is on)
./scripts/toggle-fixture.sh off   # remove the misconfig
./scripts/deploy.sh               # apply (only if the gate passed)
```

Requires podman 5, terraform 1.9.8, tfsec 1.28.5, jq, python 3.10+.

## Built-in fixtures

| Cloud | Misconfiguration | Rule |
|---|---|---|
| AWS | IAM policy `Action:"*"` on `Resource:"*"` | AVD-AWS-0057 · HIGH |
| Azure | Key Vault without `network_acls` | AVD-AZU-0013 · CRITICAL |

`./scripts/test-gate.sh` proves the gate still blocks both.

## Docs

[CONTEXT.md](CONTEXT.md) architecture · [SKILL.md](SKILL.md) operator guide · [CHANGELOG.md](CHANGELOG.md)
