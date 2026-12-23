---
title: Vaultwarden to Kubernetes Secrets
description: "Move selected Vaultwarden vault fields into Kubernetes Secrets with a direct Rust webhook for External Secrets Operator. Start with the pinned prerelease quickstart."
---

<!-- markdownlint-configure-file {"MD025": {"front_matter_title": ""}} -->

# Vaultwarden to Kubernetes Secrets

**Vaultwarden ESO Provider** connects your Vaultwarden vault to
[External Secrets Operator](https://external-secrets.io/) (ESO). A direct Rust
webhook authenticates, decrypts and returns the fields you allow. ESO creates
and refreshes the Kubernetes Secrets your workloads use. No `bw` CLI is
required at runtime.

**[Start the quickstart: your first Kubernetes Secret](quickstart.md)**

The guide takes a dedicated Vaultwarden account and one reviewed item through
provider installation, a `SecretStore`, an `ExternalSecret`, and a check of the
result. Already installed? Open the [configuration guide](install/eso-webhook.md)
or [failure and recovery runbook](operations/failure-and-recovery.md).

## Choose the release and scope

| Question | Current answer |
| --- | --- |
| Which release does the quickstart use? | Stable **[v0.5.0](https://github.com/Ponchia/vaultwarden-eso-provider/releases/tag/v0.5.0)**, with **Vaultwarden-only qualification**. |
| Does it work with Vaultwarden 1.38? | **Yes, from `v0.5.0`.** Upgrade the provider before Vaultwarden; see the [upgrade notes](release-notes.md). Accounts **created on** 1.38 are [not supported yet](https://github.com/Ponchia/vaultwarden-eso-provider/issues/131). |
| Does the release include the December dependency patches? | **Yes:** `serde_json` 1.0.157 and `url` 2.5.9. The [11 December 2026 advisory inventory][candidate-advisories] records the affected earlier rc.3 versions and the evidence limits. |
| Is the previous stable release suitable for Argon2 accounts? | **`v0.4.0` has a known Argon2 salt-preprocessing defect.** Do not weaken the account's KDF or roll an Argon2 account back to it. Read the [upgrade notes](release-notes.md). |
| Is Bitwarden Cloud qualified? | **No.** Endpoint configuration is implemented, but Cloud remains unverified and deferred in [#75](https://github.com/Ponchia/vaultwarden-eso-provider/issues/75). |
| Are shared organization items or attachments supported? | **No.** Review the [compatibility matrix](compatibility.md) before choosing this integration. |

Documentation follows `main`; later source changes are not automatically in
published artifacts. See [release status and exact evidence](stable-readiness.md#published-artifacts-and-current-source).
Automated release qualification is not an independent security audit or a
production-soak result.

[candidate-advisories]: stable-readiness.md#published-candidate-dependency-advisories

## Check the trust boundary

Use a dedicated vault account with only the items your infrastructure needs.
A compromised provider can decrypt everything accessible to that account.
Selector policy is item-level and limits callers; it does not limit a compromised
provider. The default Service uses in-cluster **HTTP**, carrying bearer tokens
and plaintext values: use a trusted pod network with reviewed NetworkPolicy
rules, or TLS/mTLS. Read the [threat model](threat-model.md) before deployment.

If you use Bitwarden Secrets Manager rather than Password Manager vault items,
start with the [integration FAQ](faq.md). They are separate products.

## Start Here

| Goal | Document |
| --- | --- |
| Sync your first Vaultwarden item | [End-to-end quickstart](quickstart.md) |
| Understand what the project is | [README](../README.md) |
| Choose the right integration | [FAQ](faq.md) |
| Distinguish published artifacts from unreleased source | [Release status and exact evidence](stable-readiness.md#published-artifacts-and-current-source) |
| Install the provider with ESO | [ESO webhook install](install/eso-webhook.md) |
| Choose Vaultwarden or Bitwarden endpoints | [Compatibility](compatibility.md) |
| Select vault items and fields safely | [Selectors and policy](selectors-and-policy.md) |
| Review security boundaries | [Threat model](threat-model.md) |
| Verify release artifacts | [Release verification](release-verification.md) |
| Reproduce bounded synthetic KDF measurements | [Performance evidence](performance-evidence.md) |

## Operators

| Goal | Document |
| --- | --- |
| Observe health, metrics, and alerts | [Observability](operations/observability.md) |
| Diagnose failures, revocation and rollback | [Failure and recovery](operations/failure-and-recovery.md) |
| Plan Secret migrations | [Migration runbook](operations/migration-runbook.md) |
| Understand restarts and rollouts | [Restart behavior](operations/restarts.md) |
| Use ESO manifests | [ESO examples](../deploy/eso/README.md) |
| Configure the Helm chart | [Helm chart](../deploy/helm/README.md) |

## Maintainers

| Goal | Document |
| --- | --- |
| Run local checks and open PRs | [Contributing](../CONTRIBUTING.md) |
| Verify candidate artifacts privately and in CI | [Candidate qualification](release-qualification.md) |
| Prepare a public release | [Public release checklist](public-release-checklist.md) |
| Track user-facing changes | [Changelog](../CHANGELOG.md) |
| Govern repository settings | [Repository governance](repository-governance.md) |
| Track planned work | [Roadmap](roadmap.md) |
| Review architecture decisions | [Architecture decisions](https://github.com/Ponchia/vaultwarden-eso-provider/tree/main/docs/decisions) |
| Update and preview this site | [Documentation maintenance](documentation.md) |

## Reference

- [Architecture](architecture.md)
- [Capability-scoped auth policy schema](auth-policy.schema.json)
- [Crypto notes](crypto-notes.md)
- [Live testing](live-testing.md)
- [Upstream research map](reference-map.md)
- [Support policy](../SUPPORT.md)
- [Security policy](../SECURITY.md)
