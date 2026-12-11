---
title: Frequently asked questions
description: "Choose the right Bitwarden integration, understand Vaultwarden support, and review the release and security boundaries of the ESO provider."
---

<!-- markdownlint-configure-file {"MD025": {"front_matter_title": ""}} -->

# Frequently asked questions

## Is this for Bitwarden Password Manager or Secrets Manager?

This provider reads **Password Manager vault items** through the Bitwarden
protocol used by Vaultwarden. It decrypts selected supported item properties
and returns them to External Secrets Operator (ESO), which manages Kubernetes
Secrets.

**Bitwarden Secrets Manager** is a separate product with a different API and
machine-account model. Vaultwarden does not implement that product. For that
service, use the [ESO Bitwarden Secrets Manager provider][bws].

The ESO documentation also describes a [Password Manager integration using the
Bitwarden CLI and a webhook][cli]. This project implements the webhook in Rust
without running the `bw` CLI. That makes this project responsible for its own
protocol and cryptography compatibility; it is not an official Bitwarden,
Vaultwarden, or ESO component.

[bws]: https://external-secrets.io/latest/provider/bitwarden-secrets-manager/
[cli]: https://external-secrets.io/latest/examples/bitwarden/

## Which release should I evaluate?

The published candidate is **[v0.5.0-rc.4][rc4]**, a prerelease with
**Vaultwarden-only qualification**. Stable `v0.5.0` has not been published.
Current documentation follows `main`, which can include changes absent from
that candidate. Start with the [release status and exact artifact evidence](stable-readiness.md#published-artifacts-and-current-source),
then follow the [quickstart](quickstart.md) for the explicitly pinned candidate.

The release includes `serde_json` 1.0.157 and `url` 2.5.9 for the
[11 December 2026 RustSec advisory inventory][candidate-advisories]. The affected
versions remain in the earlier `v0.5.0-rc.3` artifacts. Each release needs its
own published-byte qualification; a source audit cannot replace that evidence.
The linked record preserves the earlier advisory history and evidence limits.

[candidate-advisories]: stable-readiness.md#published-candidate-dependency-advisories

The previous stable `v0.4.0` has a known **Argon2 salt-preprocessing defect**.
Do not weaken the account's KDF to work around it or roll an Argon2 account
back to that release. Review the [upgrade notes](release-notes.md) before
changing a working installation.

[rc4]: https://github.com/Ponchia/vaultwarden-eso-provider/releases/tag/v0.5.0-rc.4

## Does it support Bitwarden Cloud?

Separate US and EU identity/API endpoint configuration is implemented, but
**Bitwarden Cloud is unverified and outside the current release's qualified
scope**. Its acceptance is deferred in [issue #75][cloud]. Endpoint support
is not evidence that a Cloud deployment has passed qualification. See the
[compatibility matrix](compatibility.md).

[cloud]: https://github.com/Ponchia/vaultwarden-eso-provider/issues/75

## Can I use organization items or attachments?

**Shared organization items and attachments are unsupported.** Use a dedicated
vault account with only the items the deployment needs. The supported selectors
and properties are listed in [selectors and policy](selectors-and-policy.md).

## Does a selector policy limit a compromised provider?

No. The provider holds the account's API credentials, master password and
unlocked key. A compromised provider can decrypt all items accessible to that
account. Selector policy limits callers, and scoped tokens can further limit
each caller; neither changes the upstream account's privileges.

Policy is **item-level**, so access to an item permits any supported property
on that item. Separate accounts and provider deployments are the boundary when
workloads should not share access. Read the [threat model](threat-model.md)
before granting a provider access to a vault.

## Is the webhook encrypted inside the cluster?

The default chart Service uses **cluster-internal HTTP**. Requests carry bearer
tokens and responses carry plaintext resolved values. Use a trusted pod network
with reviewed NetworkPolicy rules, or add TLS/mTLS through a gateway or service
mesh. Do not expose the default Service to the internet. TLS verification for
the upstream Vaultwarden connection is a separate boundary; configure private
CA trust when needed instead of disabling verification.

See the [installation guide](install/eso-webhook.md) for transport and network
configuration.

## Will updated Secrets restart my application?

The provider resolves values, and ESO refreshes the Kubernetes Secret. The
provider does not restart workloads. Your application's use of environment
variables, mounted files, and reload behavior determines whether a rollout is
needed. See [restart behavior](operations/restarts.md).

## How can I report that it works, or that it does not?

Use the repository's [support guidance](../SUPPORT.md) and include the provider
version, Vaultwarden version, ESO version, architecture, and a redacted description
of the behavior. Never include API credentials, bearer tokens, master passwords,
private item identifiers, or decrypted values. Report suspected security
vulnerabilities using the [security policy](../SECURITY.md).
