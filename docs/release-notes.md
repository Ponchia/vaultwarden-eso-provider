# 0.5.0 upgrade notes

These notes describe stable `v0.5.0`, the first stable release since `v0.4.0`.
Confirm the matching [GitHub Release][releases], its signed artifacts and the
[recorded native artifact qualification][evidence] before installing it.

[releases]: https://github.com/Ponchia/vaultwarden-eso-provider/releases/tag/v0.5.0
[evidence]: https://docs.zeno.observer/vaultwarden-eso-provider/stable-readiness/#published-artifacts-and-current-source

## Upgrade the provider before Vaultwarden 1.38

Vaultwarden 1.38 returns `fields: null` for items without custom fields. Every
earlier provider release, including `v0.4.0` and `v0.5.0-rc.4`, rejects that
response. One such item in the account makes every refresh fail with HTTP 502.
Existing Kubernetes Secrets are kept but stop updating.

Install `v0.5.0` first, then upgrade Vaultwarden. If Vaultwarden 1.38 is already
running, upgrading the provider restores refreshes.

**Release qualification scope: Vaultwarden only.** Bitwarden Cloud acceptance
is deferred in #75 and remains unverified. See
[stable readiness](https://docs.zeno.observer/vaultwarden-eso-provider/stable-readiness/).

## Changes since 0.5.0-rc.4

- Vaults from Vaultwarden 1.38 are read correctly, and the live checks now run
  against Vaultwarden 1.38.0.
- Request metrics group non-standard HTTP methods as `other`. Previously an
  unauthenticated caller could add an unlimited number of metric series.
- Locked dependencies and their notices are refreshed.

## Changes when upgrading from 0.4.0

**Error codes.** A missing property returns HTTP 422, not 404. Only an absent or
trashed item signals deletion. Malformed vault responses and ambiguous fields
fail without becoming a deletion. Review ESO deletion policies before upgrading.

**Argon2 accounts.** Salt preprocessing is corrected, so these accounts now
unlock. Do not lower the account KDF as a workaround for `v0.4.0`.

**Memory.** The default accepted Argon2 memory cost is 64 MiB and the default
pod limit is 256 MiB. An existing Helm override of 128 MiB does not increase
automatically. Match resource overrides to the account's cost.

**Refresh failures.** Failed upstream refreshes share a 15-second cooldown, even
with a cold cache. Stale values are not served unless you configure the bounded
stale fallback.

**Tokens.** Existing single-token authentication keeps working. Tokens scoped to
selected items are available as a separate, deliberate policy change.

**Dependencies.** `v0.4.0` locks dependency versions with published RustSec
advisories, including TLS and JSON parsing libraries. The `v0.5.0` lockfile is
audited in CI. An advisory match does not show that an issue is exploitable
through the provider. See the [advisory inventory][advisories].

[advisories]: https://docs.zeno.observer/vaultwarden-eso-provider/stable-readiness/#published-candidate-dependency-advisories

**Downloads.** Releases include native AMD64 and ARM64 archives with the same
executable as the container, dependency inventories and notices, and signed
checksums for the complete set.

## Installation and rollback

Pin both the chart version and image digest from release evidence. Preserve
existing credentials, reviewed selector policy, trusted network controls and
consumer target names. Test in a disposable namespace before replacing a
working provider; do not delete consumer Secrets as part of an upgrade.

For rollback, restore the previous pinned chart, image and values through your
GitOps source. Do not roll back to an earlier provider while running Vaultwarden
1.38, and do not roll back an Argon2 account to `v0.4.0`. A rollback also restores
the older dependency versions. Rolling back a binary cannot reverse a source
credential rotation or restore a deleted consumer Secret.

## Limits

This is a pre-1.0, single-maintainer project. Independent external review and
load and soak testing remain separate in #76. Shared organization items and
attachments are unsupported.
