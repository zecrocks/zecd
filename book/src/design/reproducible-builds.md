# Reproducible builds

zecd's release binaries, Docker images, and packages are built so that an independent party
can rebuild them bit-for-bit from the source tree. This page explains why, how each artifact
is made deterministic, and how to verify a release yourself.

## Why

zecd holds spend authority: the daemon has (or can decrypt) the seed that signs transactions.
An operator who runs a prebuilt binary is trusting whoever built it. Reproducible builds
replace that trust with a check: rebuild the same source, compare hashes, and any discrepancy
(a compromised build machine, a tampered artifact, a supply-chain injection between source
and binary) is detectable by anyone. For a wallet daemon this is not a nicety; it is the only
way a third party can confirm that the published binary is the audited source.

Two properties are involved, and zecd's two Docker builds sit at different points:

- **Determinism**: the same inputs always produce the same bytes. Both builds have this.
- **Toolchain trust**: how much you must trust the compiler and base images that produced
  those bytes. Only the amd64 StageX build has the full-source-bootstrap story.

## amd64: the StageX build (`Dockerfile`)

The primary image is a multi-stage build on [StageX](https://stagex.tools) base images:

- Every base image (`stagex/pallet-rust`, `stagex/user-protobuf`, `stagex/user-abseil-cpp`)
  is **full-source-bootstrapped** and **pinned by digest** in the Dockerfile. There is no
  upstream binary toolchain to trust; the toolchain itself is rebuilt from source.
- The binary is **statically linked against musl** (`x86_64-unknown-linux-musl`,
  `-C target-feature=+crt-static`), so the runtime image carries no libc.
- Determinism flags: `SOURCE_DATE_EPOCH=1`, `CARGO_INCREMENTAL=0`,
  `-C codegen-units=1`, and `-C link-arg=-Wl,--build-id=none`. Dependencies are pinned by
  the committed `Cargo.lock` (`cargo fetch --locked`, `cargo install --frozen`).
- The runtime stage is a bare `scratch` image: the static `zecd` binary, empty
  `/var/lib/zecd` and `/tmp` skeleton dirs, user `10001:10001`, a CA bundle at
  `/etc/ssl/certs/ca-certificates.crt` with `SSL_CERT_FILE` pointed at it, and the license
  texts (`LICENSE-MIT`, `LICENSE-APACHE`, `THIRD-PARTY-LICENSES.txt`) under
  `/usr/share/doc/zecd/`, since the binary statically links its dependencies. Nothing else.
  The bundle is there for [light mode](zebra-backend.md), which dials lightwalletd over TLS and
  trusts the OS store by default (`tls_roots = "native"`); a full-node deployment never reads
  it, since that connection is plaintext HTTP to a local node. It comes from a digest-pinned
  source on both targets (a StageX `core-ca-certificates` stage on amd64, the pinned Alpine
  builder base on arm64), so it is a pinned input like every other and does not weaken the
  bit-for-bit guarantee.
- The allocator is hardened mimalloc (MI_SECURE: guard pages, canary free-lists). musl's own
  allocator (`malloc-ng`) contends under Orchard proving's multi-threaded (rayon) allocation
  churn: roughly 80x more futex syscalls than mimalloc, costing about 10% per shielded send on
  bare metal and several times that in syscall-expensive sandboxes (gVisor, nested
  virtualization, some CI). mimalloc restores glibc-level performance, and the hardened
  variant keeps the heap-exploitation mitigations that replacing `malloc-ng` would otherwise
  drop, for under 4% on the proving path. Since 0.9.0 the amd64 build takes it from StageX's
  musl, which ships it as `malloc`, and does **not** enable `--features mimalloc-secure`:
  linking the crate as well put a second, different mimalloc beside it, and the binary crashed
  at startup. The arm64 build, on a stock musl, enables the feature. Native glibc dev builds
  leave it off.

`.dockerignore` is an allowlist (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `src`,
`zecd.example.toml`, and the three license files), so the build context, and therefore the
build inputs, are exactly the files the build needs.

### The export stage

Every stage before `runtime` is shared with an `export` stage that contains only the binary
at the image root. Extract it without running a container:

```sh
docker build --target export -o ./out .     # ./out/zecd
```

This is exactly how the release workflow obtains the binaries it publishes (below), so a
local export is directly comparable to a released one.

## arm64: the pinned Alpine build (`Dockerfile.arm64`)

StageX publishes amd64 images only, so the full-source-bootstrapped build is amd64-only for
now. For ARM, `Dockerfile.arm64` produces the same output shape (a static
`aarch64-unknown-linux-musl` binary in a bare `scratch` runtime, same user, datadir, ports,
and entrypoint) from the musl-native `rust:alpine` official image, with everything pinned:

- the base image by digest (`rust:1.97.1-alpine3.24@sha256:...`);
- the C/C++/protoc toolchain to **exact apk versions** (`gcc`, `g++`, `musl-dev`,
  `binutils`, `make`, `protoc`, `protobuf-dev`), so apk cannot silently resolve a newer
  compiler that changes the emitted machine code;
- the Rust toolchain via `RUSTUP_TOOLCHAIN=1.97.1`, overriding `rust-toolchain.toml`'s
  floating `channel = "stable"`;
- the same determinism knobs as amd64 (`SOURCE_DATE_EPOCH=1`, `CARGO_INCREMENTAL=0`,
  `codegen-units=1`, `+crt-static`, `--build-id=none`, fixed build path) and
  `--features mimalloc-secure`.

The result is deterministic and independently rebuildable bit-for-bit. What it is **not** is
StageX-grade trust: the compiler and base image are upstream binary artifacts (a Docker
official image plus Alpine packages), not bootstrapped from source. Released images are one
multi-arch manifest on GHCR, so the same tag pulls the amd64 or the arm64 build.

Maintenance caveat: Alpine garbage-collects superseded package versions from its CDN, so the
apk pins go stale. When the arm64 build starts failing with "package not found", the base
image digest and the apk pins must be refreshed together (keeping `RUSTUP_TOOLCHAIN` in
lockstep with the image tag). See the MAINTENANCE note in `Dockerfile.arm64`.

## Release artifacts (`release.yml`)

Pushing a `v*` tag runs the `Release` workflow. For each Linux target
(`x86_64-unknown-linux-musl` via `Dockerfile` on an amd64 runner,
`aarch64-unknown-linux-musl` via `Dockerfile.arm64` natively on an arm64 runner) it:

1. Builds the Dockerfile's `export` stage and extracts the binary. The published binaries
   therefore inherit the reproducible image pipeline; there is no separate `cargo build`
   that could diverge from the images.
2. Packages a reproducible `.tar.gz`: `tar --sort=name --owner=0 --group=0
   --numeric-owner --mtime="@1"`, then `gzip -9n` (no embedded name or timestamp).
3. Builds a reproducible `.deb` via `scripts/build-deb.sh`, which wraps the pre-built binary
   without reintroducing nondeterminism: every file's mtime is clamped to
   `SOURCE_DATE_EPOCH` (1), `dpkg-deb --root-owner-group` pins ownership to root:root, the
   changelog is compressed with `gzip -n`, and dpkg-deb (1.18.11 or later) honors
   `SOURCE_DATE_EPOCH` for the ar member timestamps. The output has been verified
   bit-for-bit across independent builds. The package carries the systemd unit and
   maintainer scripts inline; see the [deployment guide](../guide/deployment.md) for what it
   installs.
4. Gathers every architecture's artifacts, writes one `SHA256SUMS` over them (bare
   filenames, sorted, so the file is itself byte-stable and verifies against downloads
   sitting in a single directory), and attaches everything to a **draft** GitHub release
   (a human reviews and publishes).

Artifacts are named with the Debian/Go architecture token - `zecd-<version>-linux-amd64.tar.gz`
beside `zecd_<version>_amd64.deb` - rather than the Rust target triple, so one release
listing spells each architecture exactly one way. Through 0.5.2 the tarballs used triples
and each artifact carried its own `.sha256` sidecar.

Separate `docker` and `docker-arm64` jobs in the same workflow push each architecture's image
by digest (the amd64 push uses `rewrite-timestamp=true` and forced compression so the pushed
layers are deterministic too, and attaches SBOM and provenance attestations), and a `manifest`
job combines the two digests into one multi-arch manifest tagged `<version>` and
`<major>.<minor>`, with no per-architecture suffix. A `crates-io` job checks that
`Cargo.toml` names the tagged version and publishes the crate. The workflow also has a
`workflow_dispatch` trigger with a `version` input for dry-running the packaging without a
tag; manual runs skip the GHCR push unless `push_images` is set and always produce a draft
release.

## No patched dependencies

Reproducibility was validated empirically with clean double-builds, which once surfaced a
nondeterministic dependency: the `fl!` localization proc-macro in `i18n-embed-fl` 0.9 (pulled
in by `age`, which encrypts the wallet mnemonic; see [key custody](../security/key-custody.md))
emitted fluent message arguments in randomly seeded `HashMap` order, so one call site flipped
its argument order on a per-build coin flip. Through 0.7.x the repo vendored a fixed 0.9.4 as
its one `[patch.crates-io]` entry. Since 0.8.0 `age` 0.12 depends on `i18n-embed-fl` 0.10,
which carries the fix, and `Cargo.toml` has no patch entries and no git dependencies.

Every dependency comes from crates.io, but not all are stable releases: the Zakura Common
wallet layer (`zakura-client-backend`, `zakura-client-sqlite`, `zakura-pczt`) is published at
release-candidate versions. `Cargo.lock` pins them exactly like any other dependency.

## Verifying a release

To check a published binary against the source it claims to be built from:

```sh
git clone https://github.com/zecrocks/zecd && cd zecd
git checkout v<version>

# amd64
docker build --target export -o ./out .
sha256sum out/zecd

# arm64 (on an arm64 host)
docker build -f Dockerfile.arm64 --target export -o ./out .
sha256sum out/zecd
```

Compare the hash against the binary inside the released `.tar.gz`. Note what each check
covers: `SHA256SUMS` covers the *archive*, which proves you downloaded what was published,
while the rebuild above proves the *binary inside it* is the one this source produces. Both
are worth doing, and only the second is a reproducibility claim. To verify a `.deb`, rebuild
it from your extracted binary and compare the whole file:

```sh
./scripts/build-deb.sh out/zecd <version> amd64 .
sha256sum zecd_<version>_amd64.deb          # must match the released .deb
```

To verify an image rather than a binary, rebuild the runtime stage and compare the `zecd`
binary it contains (extracted via the export stage as above) against the one in the GHCR
image. The build fetches pinned dependencies from crates.io (`Cargo.lock`), so it needs
network access; everything else (base images, toolchain, flags) is pinned in the Dockerfiles.
Treat any mismatch as a red flag and report it.
