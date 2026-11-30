# iac-security-gate-lab — Shift-Left IaC Security Sandbox

[![Shift-Left Security Pipeline](https://github.com/arifbazli/iac-security-gate-lab/actions/workflows/pipeline.yml/badge.svg)](https://github.com/arifbazli/iac-security-gate-lab/actions/workflows/pipeline.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A local, zero-cost sandbox for practising **shift-left IaC security** on AWS
and Azure. Terraform is scanned by a pinned **tfsec** gate before anything is
applied. It is applied only to local [floci.io](https://floci.io) emulators
(**floci-core** for AWS, **floci-az** for Azure). Each cloud carries one
deliberate misconfiguration so you can watch the gate block it.

**Nothing here can touch a real cloud account.** Provider endpoints are
hard-wired to loopback, the endpoint variables reject non-loopback values,
and the AWS provider only accepts floci's fake account `000000000000`.

**Live dashboard:** https://shift-left-cloud-sandbox.pages.dev
(the Cloudflare Pages project keeps its original name so this URL stays stable)

## How it works

```
terraform/ ──► tfsec gate ──► PASS ──► terraform apply ──► floci emulator
                  │                         │
                  └─ FAIL: blocked          └─► verify · drift-check · bounded agent loop
                                                        │
                                   dashboard JSON ◄─────┘──► Cloudflare Pages
```

| Fixture | Cloud | Rule | Toggle |
|---|---|---|---|
| `Action:"*"`/`Resource:"*"` IAM policy | AWS | AVD-AWS-0057 (HIGH) | `scripts/toggle-fixture.sh on\|off` |
| Key Vault without `network_acls` | Azure | AVD-AZU-0013 (CRITICAL) | `scripts/toggle-fixture.sh --cloud azure on\|off` |

## Quick start

```bash
git clone https://github.com/arifbazli/iac-security-gate-lab.git
cd iac-security-gate-lab
./scripts/start-floci-az.sh                  # floci-core (:4566) + floci-az (:4577)
./scripts/scan.sh                            # tfsec gate (AWS + Azure)
./scripts/toggle-fixture.sh status           # is the AWS demo misconfig on?
./scripts/deploy.sh                          # AWS apply — refuses unless the gate passed
./scripts/test-gate.sh                       # prove: fixture ON ⇒ FAIL, OFF ⇒ PASS
```

**Prerequisites:** `podman` 5.x · `podman-compose` · `terraform` 1.9.8 ·
`tfsec` **1.28.5** (pinned — [why](SKILL.md#tool-pins)) · `jq` · `python3` 3.10+ ·
WSL2/Linux. CI installs its own toolchain.

## What each cloud can do

| Cloud | scan | deploy | verify | drift | agent-loop | growth-loop |
|---|---|---|---|---|---|---|
| AWS | ✓ | ✓ (local) | ✓ | ✓ | ✓ | ✓ (CI, hourly) |
| Azure | ✓ | N/A | partial | partial | partial | partial (local) |

Azure's gaps are confirmed, permanent floci-az limitations. See
[CONTEXT.md § Known floci-az limitations](CONTEXT.md#known-floci-az-limitations).

## CI pipeline

| Job | What it does |
|---|---|
| `lint` | `terraform fmt`, shellcheck, actionlint, ruff, pytest |
| `scan` | tfsec gate. Any AWS HIGH/CRITICAL fails it, and so does any Azure HIGH/CRITICAL other than the fixture |
| `gate-regression` | Turns both fixtures on and asserts the gate fails, then off and asserts it passes |
| `trivy` | Advisory `trivy config` scan → GitHub code scanning (migration path off tfsec) |
| `validate-and-grow` | `terraform validate`; hourly, it also applies one more resource from `growth-queue.yaml` to an ephemeral floci-core |
| `publish-dashboard` | Static JSON + HTML to Cloudflare Pages |
| `pr-comment` | Gate summary for both clouds on same-repo PRs |

All actions are pinned to commit SHAs, and the tfsec/Trivy binaries are
checksum-verified. Provider versions are locked by the committed
`.terraform.lock.hcl`, and Dependabot keeps all of these up to date.

**Secrets:** `CLOUDFLARE_API_TOKEN` (Pages-scoped) and `CLOUDFLARE_ACCOUNT_ID`.
`auto-fix.yml` needs the self-hosted runner `floci-self-hosted`. It runs
only when a maintainer labels a same-repo PR `auto-fix`. See
[`.github/branch-protection.md`](.github/branch-protection.md).

## Local live mode

```bash
python3 scripts/data-server.py               # http://127.0.0.1:7788
wrangler pages dev dashboard/public          # http://localhost:8788
```

The dashboard switches to 1-second live updates over SSE. The run buttons call
`POST /run/<script>`, which needs an allowed `Origin` and a per-process token.
Other websites cannot trigger scripts on your machine.

## Repo layout

| Path | Purpose |
|---|---|
| `terraform/` | AWS root, 7 modules (network/storage/security/compute/messaging/data/api) |
| `terraform/azure/` | Azure root, 4 modules, separate state and provider |
| `scripts/` | Automation. See [SKILL.md](SKILL.md) for the task → script map |
| `scripts/autofix/` | Rule-based MEDIUM/LOW remediation used by `auto-fix.yml` |
| `tests/` | pytest suite (data-server access control, remediation) |
| `dashboard/public/` | Static Cloudflare Pages dashboard (`/aws`, `/azure`) |

## Docs

- [CONTEXT.md](CONTEXT.md): architecture, design decisions and every confirmed emulator gap
- [SKILL.md](SKILL.md): operating guide for AI agents
- [CHANGELOG.md](CHANGELOG.md): history

## License

[MIT](LICENSE)
