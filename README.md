# Vaultwarden ESO Provider

[![CI](https://github.com/Ponchia/vaultwarden-eso-provider/actions/workflows/ci.yml/badge.svg)](https://github.com/Ponchia/vaultwarden-eso-provider/actions/workflows/ci.yml)
[![Interoperability](https://github.com/Ponchia/vaultwarden-eso-provider/actions/workflows/integration.yml/badge.svg)](https://github.com/Ponchia/vaultwarden-eso-provider/actions/workflows/integration.yml)
[![Release](https://img.shields.io/github/v/release/Ponchia/vaultwarden-eso-provider?include_prereleases&sort=semver)](https://github.com/Ponchia/vaultwarden-eso-provider/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A Rust [External Secrets Operator](https://external-secrets.io/) webhook provider
for **Vaultwarden and Bitwarden Password Manager vault items**. It reads and
decrypts selected item fields; ESO creates and refreshes Kubernetes Secrets.

**[Documentation](https://docs.zeno.observer/vaultwarden-eso-provider/)** ·
**[Quickstart: your first Kubernetes Secret](docs/quickstart.md)** ·
[Compatibility](docs/compatibility.md) · [FAQ](docs/faq.md)

```text
Vaultwarden / Bitwarden Password Manager
    -> provider: authenticate, unlock, decrypt, enforce selector policy
    -> ESO: refresh, template, own Kubernetes Secret lifecycle
    -> Kubernetes Secret
```

This is not Bitwarden Secrets Manager (`bws`), a separate product that
Vaultwarden does not implement. The project is unofficial and is not affiliated
with Bitwarden, Vaultwarden, or External Secrets Operator.

## Release status

**Stable release: [v0.5.0](https://github.com/Ponchia/vaultwarden-eso-provider/releases/tag/v0.5.0)**,
with **Vaultwarden-only release qualification**. Bitwarden Cloud remains unverified
and deferred in [#75](https://github.com/Ponchia/vaultwarden-eso-provider/issues/75).

**Vaultwarden 1.38 needs provider `v0.5.0` or later.** Upgrade the provider
first. Earlier versions cannot read a vault that has an item without custom
fields, so every secret stops refreshing.

**Accounts created on Vaultwarden 1.38 do not work with `v0.5.0`.** Its web vault
gives new accounts Bitwarden's V2 encryption. `main` can read them, but no
release includes that yet. With `v0.5.0`, use an account created before 1.38 and
do not rotate its encryption key: that can move it to V2, which cannot be
undone. See [compatibility](docs/compatibility.md#account-encryption-v2).

`v0.5.0` also includes the Argon2, deletion-safety, TLS and dependency advisory
fixes from its release candidates. See [published artifacts versus current
source](docs/stable-readiness.md#published-artifacts-and-current-source) for the
publication date, exact source commit, release workflow and qualification of
the signed published bytes. Later changes on `main` are not automatically
included in those immutable artifacts.

**Older versions:** `v0.4.0` and `v0.5.0-rc.3` contain dependency versions with
published advisories. Review the
[affected versions and evidence limits][candidate-advisories] before selecting
an older artifact or rolling back.

[candidate-advisories]: docs/stable-readiness.md#published-candidate-dependency-advisories

**The previous stable `v0.4.0` has a known Argon2 salt-preprocessing defect.**
Do not weaken an account's KDF to work around it or use it to roll back an
Argon2 account. Review the upgrade and rollback instructions
before changing a working deployment.

Each candidate must pass disposable Vaultwarden checks on native AMD64 and
ARM64 and verification of its signed published artifacts. **Bitwarden Cloud is
unverified and outside the current release's
qualified scope**; acceptance is deferred in #75, not marked passed.
Split-endpoint support remains implemented, but is not a current Cloud certification.
Shared organization items and attachments remain unsupported.

The `0.5.0` release adds capability-scoped bearer tokens, opt-in bounded
stale-cache fallback, safer deletion/error semantics and an operator KDF memory
budget.
Read the [changelog](CHANGELOG.md) and [upgrade notes](docs/release-notes.md).
A source update does not update an installed image automatically.

This is a pre-1.0, single-maintainer integration. Automated qualification is not
an independent security audit or a production-soak result. Pin chart/image
versions and review upgrades deliberately. See [qualification](docs/release-qualification.md)
for the difference between candidate checks and tests of signed published bytes.

## Where it fits

Use this when you already operate Vaultwarden or Password Manager, use ESO,
and can dedicate a vault account to each infrastructure trust boundary. The
provider needs no Kubernetes API permissions and does not require the `bw` CLI
at runtime. Compared with a CLI-backed webhook, that reduces runtime machinery
but makes this project responsible for protocol compatibility.

Use a different backend for dynamic credentials, leases, native cloud identity,
or Bitwarden Secrets Manager. Shared organization items and attachments are
not supported; a team that depends on those should not assume they will work.
See the [compatibility matrix](docs/compatibility.md).

## Install the chart

For a first deployment, follow the [end-to-end quickstart](docs/quickstart.md).
Read the [configuration guide](docs/install/eso-webhook.md) and
[threat model](docs/threat-model.md) before adapting this shorter example.
This example pins
`0.5.0`; confirm its published artifacts and verification evidence on
GitHub Releases before installing. The Cloud qualification limitation above applies.

Prerequisites: Kubernetes, ESO, Helm with OCI support, a dedicated user API key,
and that user's master password. Prepare `client-id`, `client-secret`,
`master-password`, and a long random `webhook-token` in an operator-controlled
private directory. Do not commit these files or put their values in shell
history or Helm values.

```bash
kubectl create namespace bweso-system
kubectl -n bweso-system create secret generic bweso-credentials \
  --from-file=client-id=/secure/bweso/client-id \
  --from-file=client-secret=/secure/bweso/client-secret \
  --from-file=master-password=/secure/bweso/master-password \
  --from-file=webhook-token=/secure/bweso/webhook-token

kubectl -n bweso-system create configmap bweso-selector-policy \
  --from-literal=allowed-keys='id:00000000-0000-0000-0000-000000000000'

helm upgrade --install bweso \
  oci://ghcr.io/ponchia/charts/vaultwarden-eso-provider \
  --namespace bweso-system --version 0.5.0 \
  --set-string config.singleOriginUrl='https://vaultwarden.example.com' \
  --set-string credentials.existingSecret.name='bweso-credentials' \
  --set-string selectorPolicy.configMap.name='bweso-selector-policy'
```

Replace the example item ID with a reviewed source item. Create a namespace-local
`SecretStore` and `ExternalSecret` using the [ESO examples](deploy/eso).
Bitwarden Cloud uses separate identity/API endpoints; the install guide covers
US and EU endpoint configuration.

## Security boundaries

The provider holds an API key, master password and unlocked user key. A
compromised provider can decrypt everything accessible to that account.
Selector policy restricts callers; it cannot contain a compromised process.
Use separate accounts and deployments where that distinction matters.

Allow only reviewed `id:` selectors. Policy is **item-level**, not field-level:
access to an item allows any supported property on that item. Scoped tokens in
the `0.5.0` release add caller-specific limits, but do not change the
upstream account's privileges. Restrict access to the provider namespace and
workload token Secrets.

The default Service is cluster-internal **HTTP**. It carries bearer tokens and
plaintext resolved values. Use a trusted pod network with reviewed NetworkPolicy
rules, or a TLS/mTLS gateway or service mesh. NetworkPolicy is opt-in because
backend and DNS routes are cluster-specific; enabling it with empty rules denies
all ingress and egress. Never expose the default Service to the internet.

Public errors and metrics omit secret values and selectors. Use the
[operations runbook](docs/operations/failure-and-recovery.md) for failed refreshes,
revocations, credential changes and the limits of last-known-good policy reloads.
The provider does not restart consumer workloads or create dynamic secrets.

## Development and validation

`rust-toolchain.toml` pins Rust; `mise.toml` and `justfile` pin and route the
other tools. Start with:

```bash
mise install
mise run check
mise run ci
```

CI enforces formatting, Clippy, tests with an 80% line-coverage floor, Helm
contracts, documentation checks, dependency/security scans and Docker builds.
The separate interoperability workflow creates disposable Vaultwarden accounts
using independent Python cryptography, tests PBKDF2 and Argon2id, and exercises
actual ESO `Delete`/`Retain` behavior in kind. It needs no production credentials.
See [testing](docs/live-testing.md) for coverage boundaries and release smoke tests.

For contribution and security handling, read [CONTRIBUTING.md](CONTRIBUTING.md)
and [SECURITY.md](SECURITY.md). Report suspected vulnerabilities privately rather
than including credentials or decrypted values in public issues.

## Support

Vaultwarden ESO Provider is free and open source. If it is useful to you, you
can [support its maintenance on Ko-fi](https://ko-fi.com/ponchia). Support is
optional; releases and security fixes are not gated by payment. Contributions
and issue reports are also welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

[Documentation index](docs/index.md) · [Roadmap](docs/roadmap.md) ·
[Apache-2.0 license](LICENSE)
