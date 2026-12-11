# 0.5.0-rc.4 upgrade notes

These notes describe the published `v0.5.0-rc.4` security maintenance prerelease.
Confirm the matching [GitHub Release][releases], signed artifacts and
[recorded native artifact qualification][evidence] before installing it.
Source notes and version metadata do not replace that evidence.

[releases]: https://github.com/Ponchia/vaultwarden-eso-provider/releases/tag/v0.5.0-rc.4
[evidence]: https://ponchia.github.io/vaultwarden-eso-provider/stable-readiness/#published-artifacts-and-current-source

**Release qualification scope: Vaultwarden only.** Bitwarden Cloud acceptance
is deferred in #75 and is not a blocker for this release. Cloud support remains
unverified, not passed; split-endpoint implementation is not certification.
The exact-head Vaultwarden, security, native-package and signed-artifact gates
still apply; see [stable readiness](https://github.com/Ponchia/vaultwarden-eso-provider/blob/main/docs/stable-readiness.md).

## Changes since the published 0.5.0-rc.3

The release includes `serde_json` **1.0.157** and `url` **2.5.9**, replacing
`1.0.154` and `2.5.8` in the published `v0.5.0-rc.3` dependency inventory.
These updates address RUSTSEC-2026-0649, RUSTSEC-2026-0650,
RUSTSEC-2026-0659 and RUSTSEC-2026-0592; runtime notices are regenerated.
See the [advisory inventory and evidence limits][advisories]. This is a dependency
advisory match, not a demonstration that every issue is exploitable through
the provider. The immutable `v0.5.0-rc.3` artifacts do not contain these fixes.
A clean source audit does not replace qualification of the new published bytes.

The release also carries the reviewed AES 0.9.4 patch update and additional
malformed ciphertext, authentication, padding and UTF-8 regression tests.
A new bounded synthetic KDF example and reproducibility guide measure KDF cost;
they do not establish end-to-end latency, load capacity or soak qualification.

The packaged chart includes its README, Apache-2.0 license and Artifact Hub
metadata. The documentation site provides a complete first-secret quickstart,
searchable guides and a Password Manager versus Secrets Manager FAQ. These
packaging and documentation additions do not broaden backend compatibility.

[advisories]: https://ponchia.github.io/vaultwarden-eso-provider/stable-readiness/#published-candidate-dependency-advisories

## Inherited fixes and distribution format

The earlier `v0.5.0-rc.3` release superseded the `v0.5.0-rc.2` tag. The rc.2
workflow stopped before release publication, so its image and chart are not a
release or a supported rollback target.

Earlier maintenance patched rustls to 0.23.46 for four published advisories.
The October maintenance also updated the certificate verifier,
trusted roots and constant-time utility dependencies for RUSTSEC-2026-0381,
RUSTSEC-2026-0382 and RUSTSEC-2026-0385. Dependency notices and exact-head
qualification follow the patched lockfile.

The `0.5.0-rc.3` distribution introduced native AMD64/ARM64 archives, executable
and Cargo dependency SPDX inventories, dependency notices and a signed complete
release checksum inventory. Native archives contain the same executable as the
container image. The lockfile fixes five optional QUIC advisories; the provider
does not enable HTTP/3. Whole-lock auditing prevents inactive dependencies from
being overlooked by configured-graph security checks.

Independent external review and a defined load/soak qualification remain
separate in #76. Pre-1.0 stable does not imply an independent security audit,
long-term support or support for organization/shared items and attachments.

## Existing 0.5.0 operating boundaries

These earlier changes remain relevant when upgrading from `v0.4.0`.
Missing properties return HTTP 422, not 404. Only actual absent/trashed
items signal deletion; malformed vault responses and ambiguous fields fail
without becoming deletion. Review ESO deletion policies before an upgrade.

Argon2 salt preprocessing is corrected. Do not lower the account KDF as a
workaround for the previous stable `v0.4.0`. The default accepted Argon2 memory
cost is 64 MiB; the default pod limit is 256 MiB. An existing Helm values override
of 128 MiB does not automatically increase: review resource overrides with the
account cost and allow operational headroom.

Failed upstream refreshes share a 15-second cooldown, even with a cold
cache. That does not enable stale values. Bounded stale fallback remains off
unless explicitly configured. Existing single-token authentication continues
to work; adopting scoped tokens requires a separate deliberate policy change.

## Installation and rollback

Pin both the chart version and image digest from release evidence. Preserve
existing credentials, reviewed selector policy, trusted network controls and
consumer target names. Test in a disposable namespace before replacing a
working provider; do not delete consumer Secrets as part of an upgrade.

For rollback, restore the previous pinned chart, image and values through your
GitOps source. The `v0.4.0` PBKDF2 path is covered by package recovery tests,
but its known Argon2 bug is not a valid fallback for an Argon2 account.
A rollback to `v0.5.0-rc.3` also restores the dependency versions covered by the
December advisory inventory; review that risk before selecting an older build.
Rolling back a binary cannot reverse a source credential rotation or restore
a deleted consumer Secret.
