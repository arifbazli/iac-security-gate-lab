# iac-security-gate-lab

[![Pipeline](https://github.com/arifbazli/iac-security-gate-lab/actions/workflows/pipeline.yml/badge.svg)](https://github.com/arifbazli/iac-security-gate-lab/actions/workflows/pipeline.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Dashboard](https://img.shields.io/badge/dashboard-live-00d4aa)](https://shift-left-cloud-sandbox.pages.dev)

A **shift-left IaC security lab** for AWS and Azure. Terraform must pass a
**tfsec gate** before it is applied. It is only ever applied to local
[floci](https://floci.io) emulators, so it costs nothing and never touches a
real cloud.

## How it works

```mermaid
flowchart LR
    dev(["👩‍💻 push / PR"])

    subgraph ci["⚙️ GitHub Actions"]
        direction LR
        checks["🧹 lint + tests<br/>🧪 regression<br/>🔎 Trivy"]
        gate{{"🛡️ tfsec gate"}}
        checks --> gate
    end

    blocked(["⛔ blocked"])

    subgraph local["💻 Local sandbox · loopback only"]
        direction LR
        tf["🏗️ terraform<br/>apply"]
        aws[("☁️ floci-core<br/>AWS")]
        az[("☁️ floci-az<br/>Azure")]
        loop["🔁 verify<br/>drift · agent"]
        tf --> aws & az --> loop
    end

    dash[("📊 Dashboard")]

    dev --> checks
    gate -- "HIGH / CRITICAL" --> blocked
    gate -- "PASS" --> tf
    loop -. "JSON" .-> dash

    classDef neutral fill:#334155,stroke:#64748b,color:#f8fafc
    classDef gateS   fill:#7c3aed,stroke:#a78bfa,color:#fff
    classDef bad     fill:#dc2626,stroke:#fca5a5,color:#fff
    classDef good    fill:#0d9488,stroke:#5eead4,color:#fff
    classDef cloud   fill:#2563eb,stroke:#93c5fd,color:#fff
    class dev,checks neutral
    class gate gateS
    class blocked bad
    class tf,loop good
    class aws,az,dash cloud
    style ci    fill:transparent,stroke:#a78bfa,stroke-width:2px,stroke-dasharray:6 4,color:#8b5cf6
    style local fill:transparent,stroke:#5eead4,stroke-width:2px,stroke-dasharray:6 4,color:#14b8a6
    linkStyle default stroke:#94a3b8,stroke-width:2px
```

Each cloud has **one deliberate misconfiguration** so the gate has something real to block:

| Cloud | Fixture | Rule |
|---|---|---|
| AWS | IAM policy `Action:"*"` / `Resource:"*"` | `AVD-AWS-0057` · HIGH |
| Azure | Key Vault without `network_acls` | `AVD-AZU-0013` · CRITICAL |

## Quick start

```bash
git clone https://github.com/arifbazli/iac-security-gate-lab.git && cd iac-security-gate-lab
./scripts/start-floci-az.sh          # start both emulators
./scripts/scan.sh                    # run the gate
./scripts/toggle-fixture.sh off      # remove the AWS misconfig → gate passes
./scripts/deploy.sh                  # apply to floci (refuses unless the gate passed)
./scripts/test-gate.sh               # prove the gate still blocks both fixtures
```

**Requires:** podman 5 · terraform 1.9.8 · tfsec **1.28.5** ([why pinned](SKILL.md#tool-pins)) · jq · python 3.10+

## Safety by design

- **No real cloud:** provider endpoints are fixed to loopback, and the AWS provider only accepts account `000000000000`.
- **Supply chain:** actions are SHA-pinned, binaries are checksum-verified, images are digest-pinned, providers are locked, and Dependabot keeps all of these current.
- **Bounded automation:** auto-fix only edits MEDIUM/LOW findings, never touches fixtures, and only runs when a maintainer applies the label.

## Learn more

[CONTEXT.md](CONTEXT.md): architecture and emulator gaps · [SKILL.md](SKILL.md): agent and operator guide · [CHANGELOG.md](CHANGELOG.md)

MIT © Arif Bazli
