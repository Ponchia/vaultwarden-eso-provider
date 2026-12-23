# Vaultwarden ESO Provider Helm chart

<!-- markdownlint-configure-file {"MD013": {"tables": false}} -->

Sync selected personal Vaultwarden or Bitwarden Password Manager item fields
into Kubernetes Secrets with [External Secrets Operator (ESO)](https://external-secrets.io/).
The provider authenticates, unlocks and decrypts vault items, then serves ESO
through its webhook API. ESO creates and refreshes the Kubernetes Secrets.
The provider does not require the `bw` CLI at runtime.

**[Start with the first-secret quickstart](https://docs.zeno.observer/vaultwarden-eso-provider/quickstart/)**
for a complete installation, a namespace-local `SecretStore`, an
`ExternalSecret` and checks that confirm synchronization without printing
the secret value.

## Compatibility and release status

This README targets the **`0.5.0-rc.4` source candidate**, with a
**Vaultwarden-only release scope**. A source version does not prove that its
registry artifacts exist or passed qualification. Before using the registry
install below, confirm that the matching [GitHub Release][releases] is published
and its signed artifacts passed [verification][verification] and both native
[artifact-qualification checks][qualification]. Bitwarden Cloud remains
[unverified](https://github.com/Ponchia/vaultwarden-eso-provider/issues/75).
Shared organization items and attachments are unsupported. This is a Password
Manager integration; Bitwarden Secrets Manager is a separate product.

Stable `0.5.0` is unpublished. The previous stable `0.4.0` has a known Argon2
salt-preprocessing defect; keep account KDF settings intact and review the
[upgrade notes](https://docs.zeno.observer/vaultwarden-eso-provider/release-notes/).
Source changes on `main` do not alter published chart or image artifacts.
See [release evidence](https://docs.zeno.observer/vaultwarden-eso-provider/stable-readiness/)
before choosing a version.

**Earlier candidate advisory status (11 December 2026):** the published
`v0.5.0-rc.3` contains dependency versions covered by `serde_json` and `url`
advisories. The rc.4 source selects `serde_json` 1.0.157 and `url` 2.5.9; these
fixes remain absent from immutable rc.3 artifacts. A clean source audit does
not qualify new published bytes. Review the [affected versions and evidence
limits][candidate-advisories] before selecting a candidate.

[releases]: https://github.com/Ponchia/vaultwarden-eso-provider/releases
[verification]: https://docs.zeno.observer/vaultwarden-eso-provider/release-verification/
[qualification]: https://docs.zeno.observer/vaultwarden-eso-provider/release-qualification/
[candidate-advisories]: https://docs.zeno.observer/vaultwarden-eso-provider/stable-readiness/#published-candidate-dependency-advisories

## Install

This chart installs the provider. Install ESO and its CRDs separately, and
create the ESO resources described in the quickstart to complete the sync.

The command below assumes you have followed the quickstart to prepare:

- An existing `bweso-system` namespace in your intended Kubernetes context.
- A dedicated Vaultwarden user's personal API credentials and master password
  in a `bweso-credentials` Secret, with keys `client-id`, `client-secret`,
  `master-password` and `webhook-token`.
- A `bweso-selector-policy` ConfigMap in the same namespace, whose
  `allowed-keys` entry contains a reviewed exact item selector such as
  `id:00000000-0000-0000-0000-000000000000`.
- An HTTPS Vaultwarden origin the provider can reach and whose certificate it
  trusts. Configure a CA bundle first if your server uses a private CA.

Replace the example context and origin. This example explicitly selects
`0.5.0-rc.4`; run it only after that release passes the publication and
signed-artifact checks above. The quickstart's credential and ESO-resource
steps still apply; do not combine this chart with a different provider version.

```bash
BWESO_CONTEXT='your-test-cluster'

helm --kube-context "$BWESO_CONTEXT" upgrade --install bweso \
  oci://ghcr.io/ponchia/charts/vaultwarden-eso-provider \
  --namespace bweso-system --version 0.5.0-rc.4 \
  --set-string config.singleOriginUrl='https://vaultwarden.example.com' \
  --set-string credentials.existingSecret.name=bweso-credentials \
  --set-string selectorPolicy.configMap.name=bweso-selector-policy \
  --wait --timeout 180s
```

Keep credential values out of Helm values, Git and shell history. Use your
private secret-management workflow to create the existing Secret. The
quickstart shows how to reuse the webhook token for ESO without sharing
the vault credentials with the workload namespace.

## Common configuration

See [values.yaml](values.yaml) for all settings and the
[installation reference](https://docs.zeno.observer/vaultwarden-eso-provider/install/eso-webhook/)
for examples.

| Value | Purpose and default |
| --- | --- |
| `config.singleOriginUrl` | Required HTTPS origin for Vaultwarden when identity and API routes share a host; unset by default. |
| `credentials.existingSecret.name` | Existing Secret in the provider namespace; preferred over `credentials.create`, which defaults to `false`. |
| `selectorPolicy.configMap.name` | Existing ConfigMap with an `allowed-keys` entry. Mounted policy reloads every 30 seconds by default. Inline `selectorPolicy.allowedKeys` is also available. |
| `auth.scopedPolicy.existingSecret.name` | Optional Secret containing `auth-policy.json` for separate caller capabilities. Replaces the single webhook-token mode. |
| `caBundle.existingSecret.name` | Optional Secret containing the additional PEM CA bundle; its default key is `ca.pem`. |
| `config.argon2MemoryLimitMiB` | Accepted account Argon2 memory cost limit; defaults to `64`. Higher-cost accounts also need a larger pod memory limit with operational headroom. |
| `image.digest` | Optional immutable image digest. Without a digest or tag override, the chart uses its `appVersion` as the image tag. |
| `networkPolicy.enabled` | Defaults to `false`. When enabled, empty ingress and egress lists deny all traffic until you configure the required routes. |
| `metrics.serviceMonitor.enabled` | Defaults to `false`. Requires Prometheus Operator CRDs when enabled. |

## Security boundaries

Use a dedicated account for each infrastructure trust boundary. The provider
holds the API credentials, master password and unlocked user key; a compromised
provider can decrypt everything accessible to that account. Selector policy
limits callers, not the upstream account. An allowed item grants access to any
supported property on that item, not just one field.

The chart uses a private ClusterIP Service with **HTTP** by default. That hop
carries bearer tokens and resolved values. Use a trusted pod network with
reviewed network restrictions, or a TLS/mTLS gateway or service mesh. Keep the
provider Service private. The provider needs no Kubernetes API RBAC and does
not restart consumer workloads.

Read the [threat model](https://docs.zeno.observer/vaultwarden-eso-provider/threat-model/)
and [operations runbook](https://docs.zeno.observer/vaultwarden-eso-provider/operations/failure-and-recovery/)
for the trust model, failed refreshes and credential rotation.

## Project links

- [Documentation](https://docs.zeno.observer/vaultwarden-eso-provider/)
- [Source and contributions](https://github.com/Ponchia/vaultwarden-eso-provider)
- [Issues and support](https://github.com/Ponchia/vaultwarden-eso-provider/issues)
- [Security reporting](https://github.com/Ponchia/vaultwarden-eso-provider/blob/main/SECURITY.md)
- [Apache-2.0 license](LICENSE)

This is an unofficial integration, unaffiliated with Bitwarden, Vaultwarden
or External Secrets Operator.
