# Live Testing

## Disposable interoperability CI

`.github/workflows/integration.yml` runs the current Rust binary against a
digest-pinned Vaultwarden 1.38.0 service. Independent Python cryptography creates
fresh PBKDF2 and Argon2id accounts, API keys and encrypted per-item-key fixtures.
The check covers single/whole-item reads, Unicode and multiline fields, token
and selector denials, rotation, missing properties, source trash and log
redaction. No production account or GitHub secret is required.

A pinned kind cluster runs ESO 2.12.0. Both `Delete` and `Retain` targets must
survive a missing-property error, receive rotation and follow their distinct
policies when the actual source item is trashed. The fixture accepts only its
named disposable CI context. Namespace and cluster cleanup run on failure too.
The runner-local provider is not a release artifact or a Helm deployment, so
release chart/image testing below remains necessary.

Both checks run for V1 accounts and for V2 accounts, whose items are sealed as a
whole. The packaged-artifact check covers V1 accounts only, because its rollback
step returns to a version that cannot read V2.

Python dependencies in `scripts/requirements-integration.txt` are fixture-only;
they are not part of the Rust image. The script can also target an explicitly
disposable loopback Vaultwarden without kind:

```bash
python3 -m venv /tmp/bweso-interop-venv
/tmp/bweso-interop-venv/bin/pip install -r scripts/requirements-integration.txt
cargo build --locked -p vaultwarden-eso-provider
/tmp/bweso-interop-venv/bin/python scripts/vaultwarden-smoke.py \
  --url http://127.0.0.1:8081 --binary target/debug/vaultwarden-eso-provider
```

It creates accounts and items: never aim it at a real vault, even through a
loopback tunnel. Normal unit/fake-server tests still cover failure cases and
split endpoint layouts. Tests below that use caller-provided accounts remain
opt-in and are not silently substituted for disposable CI.

## Direct Provider Test

For Vaultwarden or a self-hosted single-origin Bitwarden server:

```bash
BWESO_TEST_SINGLE_ORIGIN_URL="https://vaultwarden.example.com" \
BWESO_TEST_LIVE=true \
BWESO_TEST_CLIENT_ID="user.<uuid>" \
BWESO_TEST_CLIENT_SECRET="..." \
BWESO_TEST_MASTER_PASSWORD="..." \
BWESO_TEST_ITEM_KEY="id:00000000-0000-0000-0000-000000000000" \
BWESO_TEST_PROPERTY="DATABASE_URL" \
cargo test -p bweso-bitwarden --test live_bitwarden -- --nocapture
```

For Bitwarden Cloud US:

```bash
BWESO_TEST_IDENTITY_URL="https://identity.bitwarden.com" \
BWESO_TEST_API_URL="https://api.bitwarden.com" \
BWESO_TEST_LIVE=true \
BWESO_TEST_CLIENT_ID="user.<uuid>" \
BWESO_TEST_CLIENT_SECRET="..." \
BWESO_TEST_MASTER_PASSWORD="..." \
BWESO_TEST_ITEM_KEY="id:00000000-0000-0000-0000-000000000000" \
BWESO_TEST_PROPERTY="DATABASE_URL" \
cargo test -p bweso-bitwarden --test live_bitwarden -- --nocapture
```

For Bitwarden Cloud EU, use `https://identity.bitwarden.eu` and
`https://api.bitwarden.eu`.

`BWESO_TEST_PROPERTY` is optional. When omitted, the test resolves the whole
item and asserts that at least one secret field is returned.

For a secret-safe smoke test against an existing dedicated test vault, omit the
item key and let the test choose the first decryptable item with extractable
secret fields:

```bash
BWESO_TEST_SINGLE_ORIGIN_URL="https://vaultwarden.example.com" \
BWESO_TEST_LIVE=true \
BWESO_TEST_CLIENT_ID="user.<uuid>" \
BWESO_TEST_CLIENT_SECRET="..." \
BWESO_TEST_MASTER_PASSWORD="..." \
BWESO_TEST_ALLOW_ANY_ITEM=true \
cargo test -p bweso-bitwarden --test live_bitwarden -- --nocapture
```

This mode does not print decrypted values or selected item names. If
`BWESO_TEST_PROPERTY` is also set, the test searches for the first decryptable
item containing that property.

Set `BWESO_TEST_SELECTOR_OUTPUT=/tmp/bweso-selector.json` to write the selected
item ID and property name for follow-up Kubernetes tests. The file does not
contain decrypted values.

Use a dedicated Vaultwarden or Bitwarden user with only the fixture items needed
by this project. Do not run live tests against a primary day-to-day account.

## Live ESO Smoke Test

`scripts/live-eso-smoke.sh` deploys the Helm chart into a temporary namespace,
creates namespace-local `SecretStore` resources for single-field and whole-item
sync, verifies `ExternalSecret` sync through `data` and `dataFrom.extract`,
checks target Secret recreation with identical data, restarts the webhook
Deployment, forces another sync, checks expected error cases for missing
items/properties and selector-policy denial, verifies ConfigMap-backed
selector-policy hot reload by changing a denied selector into an allowed
missing item without restarting the provider, and verifies `/livez`, `/readyz`,
`/metrics`, successful/error/cache/policy-reload metrics, and metric
redaction. It does not print decrypted values.

Required:

- `kubectl`, `helm`, `jq`, `curl`, `openssl`, and `cargo`.
- External Secrets Operator already installed in the target cluster.
- A pushed image tag for the webhook.
- `BWESO_TEST_LIVE=true`, explicit `BWESO_E2E_KUBE_CONTEXT`, and dedicated
  credentials through `BWESO_TEST_*`. Runtime `BWESO_*` credentials are not
  silently reused. The script refuses to adopt an existing namespace and only
  cleans a namespace it successfully created.

The smoke test installs the chart with a ConfigMap-backed selector policy by
default (`BWESO_E2E_POLICY_MODE=configmap`). The ConfigMap initially contains
only the selected item and one deliberate missing item. That proves allowed
selectors still sync and disallowed selectors fail with redacted `403`
responses. The script then updates the ConfigMap to include the previously
denied item and waits until the provider returns `404 item_not_found` instead of
`403 policy_denied`, proving the no-restart hot-reload path. Set
`BWESO_E2E_POLICY_MODE=inline` only when testing old chart behavior where policy
changes intentionally require a provider restart.

The smoke test uses `creationPolicy: Orphan`, `deletionPolicy: Retain`, and
template `mergePolicy: Merge`, matching the recommended migration policy for
long-lived Kubernetes Secrets.

The chart leaves NetworkPolicy disabled by default because egress to
Vaultwarden, Bitwarden Cloud, DNS, ESO, and Prometheus is cluster-specific. Set
`BWESO_E2E_NETWORK_POLICY_ENABLED=true` only when the chart values or cluster
defaults already allow the selected backend path. For private ingress or
split-horizon DNS, set `BWESO_E2E_HOST_ALIAS_IP` and optionally
`BWESO_E2E_HOST_ALIAS_HOSTNAME`; when omitted, the hostname is inferred from the
single-origin URL.

The normal path is to push to `main` and let CI pass. Run the Release workflow
only when a maintainer explicitly asks for a release or for a commit-tagged
image for live smoke testing. The release workflow builds amd64 and arm64 on
native runners and assembles the multi-arch manifest without QEMU emulation.
Regular CI checks and builds the Dockerfile but does not publish an image for
every commit.

If the GHCR package is private and was created manually before the workflow was
in place, grant the repository `Write` access under the package settings'
`Manage Actions access` section. Otherwise GitHub Actions can authenticate with
`GITHUB_TOKEN` but GHCR will still reject the push with `403 Forbidden`.

Example with a private GHCR image:

```bash
export BWESO_TEST_LIVE=true
export BWESO_E2E_KUBE_CONTEXT="<your-test-cluster-context>"
export BWESO_E2E_IMAGE_TAG="$(git rev-parse --short=12 HEAD)"
export BWESO_E2E_GHCR_TOKEN="$(gh auth token)"
export BWESO_TEST_SINGLE_ORIGIN_URL="https://vaultwarden.example.com"
export BWESO_TEST_CLIENT_ID="user.<uuid>"
export BWESO_TEST_CLIENT_SECRET="..."
export BWESO_TEST_MASTER_PASSWORD="..."
export BWESO_TEST_ALLOW_ANY_ITEM=true
# Optional for private ingress/DNS paths:
# export BWESO_E2E_HOST_ALIAS_IP="10.43.186.117"
# Optional, inferred from BWESO_TEST_SINGLE_ORIGIN_URL when omitted:
# export BWESO_E2E_HOST_ALIAS_HOSTNAME="vaultwarden.example.com"

scripts/live-eso-smoke.sh
```

For a tagged public release, set the OCI chart explicitly so the smoke test
does not use the local checkout:

```bash
# v0.4.0's known legacy behavior; do not use this override for a new release.
export BWESO_E2E_EXPECT_MISSING_PROPERTY_STATUS=404
export BWESO_E2E_IMAGE_TAG="0.4.0"
export BWESO_E2E_CHART_REF="oci://ghcr.io/ponchia/charts/vaultwarden-eso-provider"
export BWESO_E2E_CHART_VERSION="0.4.0"
```

To smoke-test the `.tgz` attached to a GitHub Release instead, set
`BWESO_E2E_CHART_REF` to the release asset URL and omit
`BWESO_E2E_CHART_VERSION`.

For public GHCR images, omit `BWESO_E2E_GHCR_TOKEN`. For private GHCR images,
set `BWESO_E2E_GHCR_TOKEN` and optionally `BWESO_E2E_GHCR_USER`; the script
creates a temporary namespace-local image-pull Secret without printing the
token.
