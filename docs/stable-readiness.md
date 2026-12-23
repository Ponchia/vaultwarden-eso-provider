# Stable release evidence

Stable [`v0.6.0`](https://github.com/Ponchia/vaultwarden-eso-provider/releases/tag/v0.6.0)
was published on 23 December 2026 with a **Vaultwarden-only release scope**. The
records of earlier releases are historical and do not qualify a newer one.

## Published artifacts and current source

### Current v0.6.0 evidence

| Evidence | Verified record |
| --- | --- |
| Publication date | 23 December 2026 |
| Exact release source commit | [`b0eaddb0ed06f000dfe79c04a12f8785ee8141cd`](https://github.com/Ponchia/vaultwarden-eso-provider/commit/b0eaddb0ed06f000dfe79c04a12f8785ee8141cd) |
| Release publication workflow | [Release run 51388033312](https://github.com/Ponchia/vaultwarden-eso-provider/actions/runs/51388033312) |
| Signed published-byte qualification | [Qualification run 51389915060](https://github.com/Ponchia/vaultwarden-eso-provider/actions/runs/51389915060) |
| Backend | Vaultwarden 1.38.0 and ESO 2.12.0 |
| AMD64 and ARM64 result | **Passed on both native architectures** |

### Historical v0.5.0 evidence

| Evidence | Verified record |
| --- | --- |
| Publication date | 23 December 2026 |
| Exact release source commit | [`1ead4210f26b06cbcb9796b9024c52b0279ef9d5`](https://github.com/Ponchia/vaultwarden-eso-provider/commit/1ead4210f26b06cbcb9796b9024c52b0279ef9d5) |
| Release publication workflow | [Release run 51332013232](https://github.com/Ponchia/vaultwarden-eso-provider/actions/runs/51332013232) |
| Signed published-byte qualification | [Qualification run 51333505482](https://github.com/Ponchia/vaultwarden-eso-provider/actions/runs/51333505482) |
| Backend | Vaultwarden 1.38.0 and ESO 2.12.0 |
| AMD64 and ARM64 result | **Passed on both native architectures** |

### Historical v0.5.0-rc.4 evidence

| Evidence | Verified record |
| --- | --- |
| Publication date | 11 December 2026 |
| Exact release source commit | [`90b09d932b57c1580cb326cd894fb86873827207`](https://github.com/Ponchia/vaultwarden-eso-provider/commit/90b09d932b57c1580cb326cd894fb86873827207) |
| Release publication workflow | [Release run 48875967166](https://github.com/Ponchia/vaultwarden-eso-provider/actions/runs/48875967166) |
| Signed published-byte qualification | [Qualification run 48877706181](https://github.com/Ponchia/vaultwarden-eso-provider/actions/runs/48877706181) |
| AMD64 and ARM64 result | **Passed on both native architectures** |

Use the release's checksum-covered manifest and verification instructions to
pin its image and chart. Published-byte qualification must identify the exact
release tag and signed artifacts, use the downloaded bytes without rebuilding,
and pass on both native architectures. Source-only checks do not establish
that evidence. Generated digests remain with the signed release inventory.

Later changes on `main` are **not automatically included** in the published
release ([changes after v0.6.0](https://github.com/Ponchia/vaultwarden-eso-provider/compare/v0.6.0...main)).
A green `main` build does not update an installed image or qualify different
source as the published artifact. Never move an existing release tag or replace
its downloads to incorporate later changes.

### Historical v0.5.0-rc.3 evidence

The earlier `v0.5.0-rc.3` release was published on **5 November 2026**, from
[`11245a8371915cb11da2b690791753c65dddd5d0`](https://github.com/Ponchia/vaultwarden-eso-provider/commit/11245a8371915cb11da2b690791753c65dddd5d0).
Its [post-publication qualification](https://github.com/Ponchia/vaultwarden-eso-provider/actions/runs/42044400691)
passed on native AMD64 and ARM64 against the downloaded signed artifacts, rather
than a rebuild of `main`. This is dated release evidence, not a fresh dependency
scan or an independent security audit.

The December patches are distributed in rc.4; they are not added retroactively
to the immutable rc.3 artifacts. Review the dated advisory inventory below
before selecting or restoring an rc.3 artifact.

Each stable release has its own metadata and acceptance evidence, recorded above.
Prerelease qualification does not carry over to it.

On 16 October 2026 the maintainer deferred Bitwarden Cloud acceptance. The
`0.5.0` release line has **Vaultwarden-only qualification**: issue #75
is follow-up work, not a release blocker. Cloud support remains unverified;
no Cloud test was run or recorded as passed by changing this policy. External
review and measured load/soak work remain separate in #76; no audit is claimed.

## Published candidate dependency advisories

A review on **11 December 2026** found these affected runtime dependency
versions in the `v0.5.0-rc.3` release lockfile:

| Dependency | Published rc.3 | Published rc.4 | RustSec advisories |
| --- | --- | --- | --- |
| `serde_json` | `1.0.154` | `1.0.157` | [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html), [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html) |
| `url` | `2.5.8` | `2.5.9` | [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html) |

This is a dependency inventory/advisory match, not demonstrated exploitability
through the provider's service. It does not establish that every issue is
reachable in the provider's configured features and request paths.

The `v0.5.0-rc.4` release includes the patched versions above, with its own
published-byte qualification recorded in the current release evidence. These
fixes remain **absent from the immutable `v0.5.0-rc.3` images and binaries**.
A clean source audit cannot replace qualification of published bytes. Future
runtime changes need a new authorized release and matching qualification;
existing tags and downloads remain immutable.

## Backend release scope

`release-readiness.json` schema 2 declares `releaseScope: vaultwarden-only`
and `cloud: {status: deferred, issue: 75}`. Its `targetVersion` follows the exact
distribution version, currently `0.6.0`. Both the admission script and the
signed distribution validator enforce that exact boundary. Missing/unknown
scopes, a changed target version, private fields or a fabricated Cloud pass are
refused. The deferral is shipped in the checksum-covered readiness attachment.

A passing backend-scope gate is not a completed release. The existing exact-head
Rust, security, interoperability and **both native Vaultwarden/ESO packaged
checks** remain mandatory through `release_gates.py`. Public artifact signatures,
checksums, provenance and post-publication verification remain unchanged.
The scope decision itself changes no endpoints, credentials or deployment.
The release retains the earlier maintenance fixes described below. Runtime
changes require fresh exact-head qualification and an authorized new release.

## What the distribution includes

Release automation now assembles Linux AMD64 and ARM64 archives from the
**same binaries extracted from the published containers**, not another build.
Each archive includes `LICENSE` and `THIRD-PARTY-LICENSES.txt`. Dependency
notices are generated with checksum-pinned cargo-about 0.9.2 from the locked
runtime Cargo graph, and CI rejects stale notices. Container images include
those notices as well.

The complete release attachment set is the Helm archive and its Sigstore
bundle, both native archives, both runtime SPDX SBOMs, dependency notices,
`release-manifest.json`, the redacted `release-readiness.json`, `SHA256SUMS`,
and `SHA256SUMS.sigstore.json`.
The checksum signature covers the exact payload allowlist, including the
machine-readable inventory. GitHub provenance attests the distribution files.
The signature bundle cannot include its own checksum. Source archives are
provided separately by GitHub.

These attachments are produced by the updated release workflow. They are not
retroactively claimed as attachments of the earlier `0.5.0-rc.1` release.
Candidate Actions artifacts exercise the same native packaging and verify each
archive's binary against the actual image binary before retention.

An SPDX inventory includes the exact executable checksum and the locked,
target-filtered normal Cargo dependency graph with registry crate checksums.
Membership and relationships come from `cargo tree`; Cargo metadata alone can
include disabled optional dependencies and is used only for package details.
This avoids relying on image scanners that cannot enumerate static Rust
dependencies. Build-only and dev-only edges are excluded. The graph is declared
source-dependency evidence, not a byte-level linker inventory or a guarantee
that every embedded component has been identified. The notices and inventory
are not a legal opinion or a security certification. CI validates every
distributed inventory against the
checksum-pinned upstream SPDX 2.3 schema.

## Locked dependencies and static analysis

Earlier release-scope maintenance addressed four rustls advisories, retained
in this release. `Cargo.lock` selects **rustls 0.23.46** for
[RUSTSEC-2026-0346](https://rustsec.org/advisories/RUSTSEC-2026-0346),
[RUSTSEC-2026-0347](https://rustsec.org/advisories/RUSTSEC-2026-0347.html),
[RUSTSEC-2026-0348](https://rustsec.org/advisories/RUSTSEC-2026-0348.html) and
[RUSTSEC-2026-0349](https://rustsec.org/advisories/RUSTSEC-2026-0349.html).
Dependency notices follow the locked runtime graph. A change to the
runtime-input fingerprint requires fresh source/native qualification on its
exact commit; old binary evidence does not qualify a different artifact.
Advisory checks remain enabled; this is not a claim that every advisory was
reachable in the provider's configured feature set.

CI audits the complete lockfile as well as the configured dependency graph.
This catches vulnerable optional dependencies even when they are disabled in
the provider build. The `quinn-proto` lock entry is updated to 0.11.18 for
RUSTSEC-2026-0338 through RUSTSEC-2026-0342; the provider does not enable HTTP/3.
The active SPDX inventory excludes disabled optional entries.

Fixed cryptographic known-answer vectors belong to test-only modules.
Reviewed static-analysis false positives retain per-alert rationale; no
cryptography rule is disabled. Redaction tests keep their assertions while
avoiding value-bearing panic messages, even for synthetic fixtures.

## Deferred Bitwarden Cloud acceptance

Issue #75 retains the dedicated-account work for later. Do not start Cloud
account setup or run its acceptance as part of the Vaultwarden release. When
the maintainer resumes it, use only synthetic items and a dedicated test account;
authentication setup belongs in the private browser and secret manager.
Never paste credentials into public reports or GitHub Actions inputs.

The original Cloud-qualified record validator remains available and tested.
Before broadening the release's qualified backend scope, supply actual evidence:
version, Cloud region, time with timezone, architecture, source revision, exact
binary SHA-256 and runtime-input SHA-256; both PBKDF2 and Argon2 must pass
API-key unlock, field/map reads, missing property, selector denial, rotation,
restart and item deletion. A deferred or pending record cannot satisfy the
Cloud-qualified schema, and a Vaultwarden fixture cannot count as Cloud evidence.

That evidence's runtime fingerprint covers Cargo manifests/lock, Rust sources,
Dockerfile/build-context policy and the shipped Helm chart. Runtime changes or
Cloud evidence older than 30 days require requalification. Recording evidence
is not a security audit. See [live testing](live-testing.md) and
[release qualification](release-qualification.md) before resuming the work.

Inspect the checked-out source metadata without publishing. These commands
validate metadata; they do not verify the published bytes or imply a new release:

```bash
bash scripts/verify-release-version.sh v0.6.0
python3 scripts/stable_readiness.py --tag v0.6.0
```

This admission does not claim completed stable qualification. The signed
distribution validator still requires the exact target version and
Vaultwarden-only scope with Cloud deferred. Promoting to stable requires matching
stable version metadata and fresh exact-commit evidence; a prerelease record
does not qualify a stable version.

## Qualify a new Vaultwarden-scoped release

Keep every published tag and its artifacts unchanged.
For a later candidate, update its version deliberately and pass the exact-head
source, interoperability and both native packaged checks before its new tag.
Cloud acceptance stays deferred for the Vaultwarden-only scope.

After publication, verify every download and run `qualification.yml` with the
published tag as both `ref` and `release_tag`. Repeating that read-only
qualification verifies the selected existing artifacts; it does not republish
or deploy them. Only a separately reviewed deployment upgrades a real cluster,
preserving credentials and selectors. Do not describe Vaultwarden qualification
as Bitwarden Cloud acceptance or independent human review.
