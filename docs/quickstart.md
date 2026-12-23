---
title: Your first Vaultwarden Secret in Kubernetes
description: "Install the pinned Vaultwarden ESO Provider release, connect an ESO SecretStore, and sync one reviewed vault item into a Kubernetes Secret."
---

<!-- markdownlint-configure-file {"MD025": {"front_matter_title": ""}} -->

# Your first Vaultwarden Secret in Kubernetes

Sync one personal Vaultwarden login password into `app/app-login` with External
Secrets Operator (ESO). This walkthrough uses one dedicated account, one exact
item allowlist and a namespace-local `SecretStore`.

**Release choice:** the commands pin the stable `0.5.0` release.
Review its [release and artifact evidence][release] before installation. Its
qualification covers Vaultwarden; Bitwarden Cloud remains unverified. The
previous stable `0.4.0` has a known Argon2 defect, and Vaultwarden 1.38
needs `0.5.0` or later.
See [release status](stable-readiness.md#published-artifacts-and-current-source).

Older versions contain dependencies listed in the
[11 December 2026 advisory inventory][candidate-advisories]. This walkthrough
is scoped to a dedicated account and a test cluster; review the signed-artifact
evidence before use.

[candidate-advisories]: stable-readiness.md#published-candidate-dependency-advisories

[release]: https://github.com/Ponchia/vaultwarden-eso-provider/releases/tag/v0.5.0

## 1. Prepare a dedicated account and cluster

You need:

- A test Kubernetes cluster you administer, `kubectl`, and Helm with OCI support.
- [ESO installed][eso-install], including the `external-secrets.io/v1` CRDs and
  a healthy controller. Installing this provider does not install ESO.
- A dedicated Vaultwarden account with one **personal login item** containing a
  test password. Shared organization items and attachments are unsupported.
  The account must have been **created before Vaultwarden 1.38**: new accounts
  there use V2 encryption, which the provider [cannot read yet][v2].
- That account's [personal user API key][api-key] (`client_id` starting with
  `user.` and its `client_secret`) and master password. Organization API keys
  and Bitwarden Secrets Manager machine tokens are different credentials.

[v2]: https://github.com/Ponchia/vaultwarden-eso-provider/issues/131
[eso-install]: https://external-secrets.io/latest/introduction/getting-started/
[api-key]: https://bitwarden.com/help/personal-api-key/

Use your existing private secret-management workflow to prepare these files
outside any repository. `/secure/bweso` is an example path: substitute your own
private directory, mode `0700`, containing mode `0600` files:

| File | Content |
| --- | --- |
| `client-id` | The dedicated user's API client ID. |
| `client-secret` | The corresponding API client secret. |
| `master-password` | The account's master password, for unlocking items. |
| `webhook-token` | A separate, randomly generated bearer token. |

Use at least 32 printable ASCII characters for the bearer token, with no
whitespace or trailing newline.

Keep these values out of commands, shell history, Helm values and Git. The
**same `webhook-token` file** is used in both namespaces below; only the
provider namespace receives the vault API credentials and master password.

Choose the intended cluster and replace the placeholders before continuing:

```bash
kubectl config get-contexts
BWESO_CONTEXT='your-test-cluster'
BWESO_URL='https://vaultwarden.example.com'
BWESO_ITEM_ID='00000000-0000-0000-0000-000000000000'
```

Copy the login item's ID from its Vaultwarden web-vault URL or an existing
trusted client. Use the item UUID, without `id:`; the commands add that prefix.
Do not use the account ID, folder ID or item name.

The provider must reach your Vaultwarden HTTPS origin and trust its certificate.
For a private CA, configure the [CA bundle](install/eso-webhook.md) before
installation. Keep TLS verification enabled. Accounts whose Argon2 memory cost
exceeds 64 MiB need an increased `config.argon2MemoryLimitMiB` and pod memory
limit with headroom; see [resource sizing](install/eso-webhook.md#resource-sizing).
Keep the account's KDF settings intact.

The examples use a cluster-internal **HTTP** webhook and the default
`cluster.local` DNS domain. The HTTP hop carries bearer tokens and resolved
values: use a trusted pod network with reviewed network restrictions, or put a
TLS/mTLS gateway in front and use its HTTPS URL below. Keep the provider Service
private. Review the [network examples][network-examples]; simply enabling the
chart's NetworkPolicy with empty rules denies all traffic.

[network-examples]: https://github.com/Ponchia/vaultwarden-eso-provider/tree/main/deploy/eso

## 2. Install the provider and allow one item

Use namespaces and resource names you own. These `create` commands assume a
fresh installation; inspect any existing objects before reusing them.

```bash
kubectl --context "$BWESO_CONTEXT" create namespace bweso-system
kubectl --context "$BWESO_CONTEXT" -n bweso-system \
  create secret generic bweso-credentials \
  --from-file=client-id=/secure/bweso/client-id \
  --from-file=client-secret=/secure/bweso/client-secret \
  --from-file=master-password=/secure/bweso/master-password \
  --from-file=webhook-token=/secure/bweso/webhook-token

kubectl --context "$BWESO_CONTEXT" -n bweso-system \
  create configmap bweso-selector-policy \
  --from-literal=allowed-keys="id:${BWESO_ITEM_ID}"

helm --kube-context "$BWESO_CONTEXT" upgrade --install bweso \
  oci://ghcr.io/ponchia/charts/vaultwarden-eso-provider \
  --namespace bweso-system --version 0.5.0 \
  --set-string config.singleOriginUrl="$BWESO_URL" \
  --set-string credentials.existingSecret.name=bweso-credentials \
  --set-string selectorPolicy.configMap.name=bweso-selector-policy \
  --wait --timeout 180s
```

The packaged chart selects the matching image version. Avoid overriding it with
`latest` or combining the published chart with an unreleased image. For digest
pinning and signature checks, use [release verification](release-verification.md).

Selector policy allows an **item**, including its other supported fields. It
limits webhook callers; it cannot protect the account's vault contents from a
compromised provider. The dedicated account defines that wider boundary.

## 3. Give the workload namespace its webhook token

```bash
kubectl --context "$BWESO_CONTEXT" create namespace app
kubectl --context "$BWESO_CONTEXT" -n app \
  create secret generic bweso-webhook-auth \
  --from-file=webhook-token=/secure/bweso/webhook-token
kubectl --context "$BWESO_CONTEXT" -n app label secret bweso-webhook-auth \
  external-secrets.io/type=webhook
```

Restrict who can read this token or edit ESO resources in `app`. It grants access
to the allowed item. For several trust boundaries, use separate accounts and
providers, or review [capability-scoped authentication](selectors-and-policy.md#capability-scoped-authentication).

## 4. Create the store and password mapping

Run this in the same shell so `BWESO_CONTEXT` and `BWESO_ITEM_ID` retain the
values you selected. The unquoted heredoc expands the item ID; the Go templates
inside the JSON request are evaluated later by ESO.

```bash
kubectl --context "$BWESO_CONTEXT" apply -f - <<EOF
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: bitwarden
  namespace: app
spec:
  provider:
    webhook:
      url: "http://bweso-vaultwarden-eso-provider.bweso-system.svc.cluster.local:8080/v1/resolve"
      method: POST
      headers:
        Content-Type: application/json
        Authorization: 'Bearer {{ index .auth "webhook-token" }}'
      secrets:
        - name: auth
          secretRef:
            name: bweso-webhook-auth
            key: webhook-token
      body: |
        {
          "remoteRef": {
            "key": {{ .remoteRef.key | toJson }},
            "property": {{ .remoteRef.property | toJson }}
          }
        }
      result:
        jsonPath: "$.data.value"
      timeout: 90s
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: app-login
  namespace: app
spec:
  refreshPolicy: Periodic
  refreshInterval: 1h
  secretStoreRef:
    name: bitwarden
    kind: SecretStore
  target:
    name: app-login
    creationPolicy: Orphan
    deletionPolicy: Retain
  data:
    - secretKey: password
      remoteRef:
        key: "id:${BWESO_ITEM_ID}"
        property: password
EOF
```

Here `password` selects the login password. A custom field named `password`
would use `field.password`; see [selectors and properties](selectors-and-policy.md).

`Orphan` and `Retain` deliberately keep the target Secret when the
`ExternalSecret` or upstream item is removed. ESO can recreate a missing target
at the next refresh while the source is available; this example refreshes
hourly. If retiring this test, review and remove the retained Secret separately
after its consumers are gone.

## 5. Confirm the first successful sync

```bash
kubectl --context "$BWESO_CONTEXT" -n bweso-system rollout status \
  deployment/bweso-vaultwarden-eso-provider --timeout=180s
kubectl --context "$BWESO_CONTEXT" -n app wait externalsecret/app-login \
  --for=condition=Ready --timeout=180s
kubectl --context "$BWESO_CONTEXT" -n app get secret app-login \
  -o go-template='{{range $key, $_ := .data}}{{$key}}{{"\n"}}{{end}}'
```

The final command prints only the key name `password`, never its value.
A Ready provider Deployment alone does not establish a vault sync; the
`ExternalSecret` Ready condition and target key confirm the first reconciliation.
ESO refreshes this mapping hourly. Applications using environment variables
need a deliberate restart to consume a changed Secret; see
[restart behavior](operations/restarts.md).

If reconciliation fails, keep values and item IDs out of public reports. Check
that both webhook token Secrets came from the same newline-free file, the
allowed item ID matches the mapping, and the provider can reach Vaultwarden.
The [failure and recovery runbook](operations/failure-and-recovery.md) explains
redacted error classes, KDF limits, TLS trust and rollback.

Continue with [the configuration guide](install/eso-webhook.md),
[secret types and whole-item examples][network-examples], and
[the threat model](threat-model.md) before expanding the installation.
