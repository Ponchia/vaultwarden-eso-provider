# Compatibility

This project targets the Bitwarden Password Manager vault protocol. The
primary target is **Vaultwarden** (and self-hosted Bitwarden Password Manager
exposed through a single origin); **Bitwarden Cloud Password Manager** has an
implemented split-endpoint mode, but live Cloud acceptance is deferred and
unverified. The published stable `v0.6.0` has a
**Vaultwarden-only release scope**. Its own [artifact qualification](stable-readiness.md#published-artifacts-and-current-source)
is recorded separately from the release candidates. Neither a stable version
label nor shared protocol code certifies other backends.
Bitwarden Secrets
Manager (`bws`) is not in scope and is not available in Vaultwarden in any case.

## Release qualification

`v0.6.0` is qualified against Vaultwarden 1.38.0 and ESO 2.12.0 on native AMD64
and ARM64. **Vaultwarden 1.38 needs provider `v0.5.0` or later:** it returns
`fields: null` for items without custom fields, which earlier providers reject.

Vaultwarden 1.38 also introduces [account encryption V2](#account-encryption-v2),
which needs provider `v0.6.0` or later.

`v0.5.0-rc.1` contains the corrected Argon2 salt preprocessing and independent
regression vectors. Both native AMD64 and ARM64 candidate packages were exercised
against Vaultwarden 1.37.4 and ESO 2.12.0 for that candidate, including mounted
credentials, private-CA TLS, source rotation, deletion, restart and rollback.

Published artifacts are tested separately: the workflow downloads their exact
signed chart and digest-pinned image, verifies provenance against the tag's
source commit, and exercises those bytes without rebuilding them. The run and
its artifact record, rather than a source-tree pass, establish that evidence.

**Bitwarden Cloud US/EU is not currently requalified.** The older Cloud smoke
below is historical and is not proof of current unlock compatibility. #75 stays
open as deferred follow-up until a dedicated private-account check succeeds;
it does not block a Vaultwarden-only release. A Vaultwarden-scoped release may
not be represented as Cloud-qualified.
Independent review and defined soak testing remain separate work (#76).

The previous stable `v0.4.0` has a known Argon2 salt-preprocessing defect and
returns 404 for missing fields. Prefer a deliberately qualified fixed build;
do not reduce an account's KDF or infer source deletion from a field typo.
See [testing](live-testing.md), [qualification](release-qualification.md) and
[crypto notes](crypto-notes.md).

## Account encryption V2

The web vault in Vaultwarden 1.38 creates new accounts with Bitwarden's V2
encryption. Existing accounts keep the old format when the server is upgraded.

- **`v0.5.0` and earlier cannot read V2 accounts.** With these versions, do not
  rotate the encryption key of the provider's account: a client can use that to
  move it to V2, which cannot be undone.
- **`v0.6.0` and later read V2 accounts** on Vaultwarden 1.38, including items
  sealed as a whole.
- Once an account uses V2, do not roll the provider back below `v0.6.0`. Every
  refresh would fail. ESO keeps existing Kubernetes Secrets but cannot update
  them.

The supported algorithms are listed in the [crypto notes](crypto-notes.md#account-encryption-v2).

## Endpoint Modes

Two endpoint layouts are supported.

Single-origin servers use one URL and derive the API roots from it. This is
the Vaultwarden layout and also matches self-hosted Bitwarden when exposed
through one origin:

```bash
BWESO_SINGLE_ORIGIN_URL="https://vaultwarden.example.com"
```

Requests are built as:

- Identity: `https://vaultwarden.example.com/identity/...`
- API: `https://vaultwarden.example.com/api/...`

Split endpoint servers use explicit identity and API URLs. This is the
Bitwarden Cloud layout:

```bash
BWESO_IDENTITY_URL="https://identity.bitwarden.com"
BWESO_API_URL="https://api.bitwarden.com"
```

For Bitwarden EU, use:

```bash
BWESO_IDENTITY_URL="https://identity.bitwarden.eu"
BWESO_API_URL="https://api.bitwarden.eu"
```

The provider appends only the endpoint-specific paths in split mode:

- Prelogin: `{identity_url}/accounts/prelogin/password`
- Token: `{identity_url}/connect/token`
- Sync: `{api_url}/sync?excludeDomains=true`

## Verified Contract

The automated suite has fake-server coverage for both endpoint layouts:

- Vaultwarden/self-hosted single-origin routes under `/identity` and `/api`.
- Bitwarden-style split identity and API servers with root-relative
  `/connect/token`, `/accounts/prelogin/password`, and `/sync` routes.
- Token form fields use Bitwarden client casing for device metadata:
  `deviceIdentifier`, `deviceName`, and `deviceType`.

The live smoke test can be aimed at either layout:

- `BWESO_TEST_SINGLE_ORIGIN_URL` for single-origin servers.
- `BWESO_TEST_IDENTITY_URL` plus `BWESO_TEST_API_URL` for Bitwarden Cloud or
  explicit split deployments.

Live verification status. These are smoke tests run by the maintainer on a
personal k3s cluster on the dates listed; treat them as "the release path
worked end-to-end on this date," not as production soak time:

- Vaultwarden single-origin: smoke-tested against the exact `v0.1.3` OCI
  release chart and image on a real k3s cluster on 2026-05-11, including
  selector policy, single-field and whole-item sync, target Secret recreation,
  webhook restart, negative cases, and redacted metrics. This is historical
  backend evidence reused by `v0.2.x` only for the unchanged login/sync protocol
  path.
- Bitwarden Cloud US split endpoints: smoke-tested against a dedicated live
  account and the exact `v0.1.1` release chart and image on a real k3s
  cluster on 2026-05-11, including selector policy, single-field and
  whole-item sync, target Secret recreation, webhook restart, negative cases,
  and redacted metrics. The current `v0.4.0` release keeps the same
  split-endpoint provider protocol implementation covered by fake-server tests.
- Vaultwarden single-origin: the exact `v0.4.0` OCI chart and image were
  deployed to the maintainer's production k3s cluster on 2026-07-22. All 63
  ExternalSecrets reconciled successfully, including a forced cold-cache
  refresh after enabling the provider's default-deny NetworkPolicy. Provider
  cache-refresh failures remained at zero.

The latest Vaultwarden live verification environment used:

- k3s server `v1.34.5+k3s1`.
- External Secrets Operator `v2.4.1`.
- Helm `v4.1.4`.
- Vaultwarden `1.36.0`.

## Current Scope

Implemented:

- User API-key login with master-password unlock data.
- PBKDF2-SHA256; corrected Argon2id support in `0.5.0-rc.1`.
- Authenticated Bitwarden encrypted strings, and account encryption V2 since `0.6.0`.
- Login, secure-note notes, custom fields, TOTP fields, and SSH key fields.
- Individual vault item sync against single-origin and split endpoint layouts.
- Single-field ESO sync through `remoteRef` and whole-item ESO sync through
  `dataFrom.extract`.
- `id:<item-id>` and `name:<item-name>` selectors. Explicit prefix required;
  unprefixed bare keys are rejected with `400 validation`.
- Provider-side selector policy based on exact raw keys and raw key prefixes.
  This policy gates item keys, not individual item properties.
- Optional ConfigMap-backed selector policy hot reload.
- Custom CA bundle support for private Vaultwarden CAs. Extra roots supplement
  the bundled WebPKI trust roots.
- Global `/v1/resolve` concurrency cap with `503 overloaded` load shedding.

Unsupported surfaces:

- Bitwarden Secrets Manager (`bws`) machine-account/project secret APIs.
  Out of scope by design; not available in Vaultwarden in any case.
- Shared organization item decryption that requires organization key handling.
  Selected shared items fail explicitly instead of silently returning partial
  results. For many teams this is the largest gap — pure-personal vaults or
  dedicated per-user-key deployments are the realistic current use cases.
- Attachment metadata lookup, download, decryption, and mapping. Properties
  beginning with `attachment.` or `attachments.` fail explicitly.
- Interactive two-factor or new-device challenge handling for API-key login.
- Per-source rate limiting. The current concurrency cap is global, not per
  namespace, token, or selector.
