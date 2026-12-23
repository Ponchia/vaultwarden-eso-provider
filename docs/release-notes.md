# 0.6.0 upgrade notes

These notes describe stable `v0.6.0`. Confirm the matching
[GitHub Release][releases], its signed artifacts and the
[recorded native artifact qualification][evidence] before installing it.

[releases]: https://github.com/Ponchia/vaultwarden-eso-provider/releases/tag/v0.6.0
[evidence]: https://docs.zeno.observer/vaultwarden-eso-provider/stable-readiness/#published-artifacts-and-current-source

## Accounts created on Vaultwarden 1.38 now work

The web vault in Vaultwarden 1.38 gives new accounts Bitwarden's V2 encryption.
`v0.5.0` and earlier cannot read those accounts, and every refresh fails.
`v0.6.0` reads both the old and the new format. No configuration changes.

**Upgrade the provider before you rotate the account's encryption key** or accept
an encryption upgrade in a Bitwarden client. Either can move an existing account
to V2, which cannot be undone. From then on the provider **cannot be rolled back
below `v0.6.0`**: refreshes would fail, and existing Kubernetes Secrets would be
kept but stop updating.

**Release qualification scope: Vaultwarden only.** Bitwarden Cloud acceptance
is deferred in #75 and remains unverified. See
[stable readiness](https://docs.zeno.observer/vaultwarden-eso-provider/stable-readiness/).

## Changes since 0.5.0

- V2 user and item keys, individually encrypted values and items sealed as a
  whole are read. The supported algorithms are in the
  [crypto notes](https://docs.zeno.observer/vaultwarden-eso-provider/crypto-notes/#account-encryption-v2).
- The provider reports client version `2026.10.2` to the server, because
  Vaultwarden 1.38 refuses V2 accounts to older clients.
- The new code adds AES-GCM, ChaCha20-Poly1305 and CBOR libraries to the locked
  dependencies and notices.

## Upgrade before Vaultwarden 1.38

Skip this if you run `v0.5.0`. Earlier releases reject the `fields: null` that
Vaultwarden 1.38 returns for items without custom fields. One such item makes
every refresh fail with HTTP 502. Upgrade the provider first, then Vaultwarden.
If Vaultwarden 1.38 is already running, upgrading the provider restores
refreshes.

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
advisories, including TLS and JSON parsing libraries. Later lockfiles are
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
GitOps source. Check the account and server first:

- With a V2 account, do not go below `v0.6.0`.
- With Vaultwarden 1.38, do not go below `v0.5.0`.
- With an Argon2 account, do not go back to `v0.4.0`.

A rollback also restores the older dependency versions. Rolling back a binary
cannot reverse a source credential rotation or restore a deleted consumer
Secret.

## Limits

This is a pre-1.0, single-maintainer project. Independent external review and
load and soak testing remain separate in #76. Shared organization items and
attachments are unsupported.
