# Deployment

How to run zecd in production: the Docker Compose stack, the container images and how to
extract bare binaries from them, the prebuilt `.tar.gz`/`.deb` release artifacts, and the
health-probe wiring for Kubernetes and load balancers. Day-2 concerns (backups, monitoring,
upgrades, failure modes) are in the [operations runbook](operations.md).

## The Docker Compose stack

`deploy/docker-compose.yml` runs the two-service stack: a Zebra full node and zecd talking
straight to Zebra's JSON-RPC over the private compose network. Testnet by default. The
config files it mounts (`deploy/zebrad.toml`, `deploy/zecd.toml`) are part of the stack;
the mainnet variants (`*.mainnet.toml`) are swapped in by the
`docker-compose.mainnet.yml` overlay.

First run is init-then-up: Zebra must be synced far enough before zecd can create a wallet
(a new wallet's birthday defaults to just below the current chain tip, 100 blocks back).

```sh
cd deploy
docker compose up -d zebra                        # let it sync
docker compose run --rm zecd init --wallet default
docker compose up -d                              # start zecd

curl localhost:9233/healthz
curl localhost:9233/readyz
curl --user zec:CHANGE-ME --data-binary \
    '{"method":"getblockchaininfo","id":1}' localhost:18232/
```

`zecd init` prints the wallet mnemonic to stdout once. Record it offline; it is the only
way to restore the wallet. See [operations](operations.md) for what else to back up.

For mainnet, add `-f docker-compose.mainnet.yml` to every command. The overlay only swaps
each service's mounted config file; ports and wiring are unchanged (the mainnet configs
deliberately keep zecd on 18232 and Zebra on 18234 so the compose port mapping is identical
across networks):

```sh
docker compose -f docker-compose.yml -f docker-compose.mainnet.yml up -d zebra
docker compose -f docker-compose.yml -f docker-compose.mainnet.yml run --rm zecd init --wallet default
docker compose -f docker-compose.yml -f docker-compose.mainnet.yml up -d
```

Three things to change before trusting the stack with real funds:

- **Pin Zebra, at 8.0.0 or later.** NU8 activated at mainnet block 3,685,000 (testnet:
  4,726,000), and zebra 8.0.0 is the first release that schedules it on both; zebra 7.x fell off
  the chain at activation and zecd refuses it (see [NU8](../quickstart.md#nu8)). The compose
  file pins `zfnd/zebra:8.0.1`, the version the regtest tier runs against. The first start on
  8.x moves zebra's state database to a version 7.x cannot read. The tag is an example: pin to a
  release you have verified, since Zebra's flags can vary between versions, and keep it current,
  because a Zebra release stops running at its end-of-support height. (Zebra tags have no `v`
  prefix.)
- **Set a real RPC password.** The shipped configs use `password = "CHANGE-ME"`. On
  mainnet zecd refuses to start while the `[rpc]` password is still that placeholder
  (case-insensitive): the RPC credential is spend authority. On testnet it starts, but
  change it anyway before exposing the port.
- **Keep the RPC port private.** The compose file publishes 18232 and 9233 on loopback
  only. RPC credentials travel as plaintext HTTP Basic auth; to serve other hosts, front
  zecd with TLS or a reverse proxy, or accept the exposure knowingly.

The compose configs bind `[rpc]` and `[health]` to `0.0.0.0` inside the container (so the
published ports are reachable) and point `[backend] server` at `zebra://zebra:18234`. That
connection carries no credentials (`enable_cookie_auth = false` on the Zebra side), which
is what the [cleartext-credential gate](../design/zebra-backend.md) expects for a non-local
hostname.

zecd takes an exclusive lock on its data directory: never run two zecd instances (or
replicas) against the same volume. The second one refuses to start rather than corrupt the
wallet DB.

## Container images

Two Dockerfiles produce interchangeable images:

- **`Dockerfile` (amd64):** a reproducible [StageX](https://stagex.tools) build.
  Full-source-bootstrapped base images pinned by digest, a statically linked musl `zecd`,
  deterministic flags (`SOURCE_DATE_EPOCH=1`, `codegen-units=1`, `--build-id=none`), and a
  bare `scratch` runtime. Independent builders can reproduce the binary bit-for-bit.
- **`Dockerfile.arm64` (arm64):** StageX publishes amd64 images only, so ARM uses a
  static-musl Alpine build (`rust:alpine`, base image pinned by digest, toolchain pinned
  to exact apk versions, Rust pinned via `RUSTUP_TOOLCHAIN`). Same output shape and the
  same runtime contract, and still bit-for-bit reproducible, but the toolchain is upstream
  binaries rather than StageX's full-source bootstrap. Both are published as one multi-arch
  image, so the same tag pulls the right architecture.

How the reproducibility works (and what to verify) is covered in
[reproducible builds](../design/reproducible-builds.md).

### Runtime contract

Both images honor the same contract, so they are drop-in interchangeable:

| Property | Value |
|---|---|
| Binary | `/usr/local/bin/zecd` (static musl, no shell or libc in the image) |
| Entrypoint | `zecd`, default args `--datadir /var/lib/zecd` |
| User | `10001:10001` (unprivileged, non-root) |
| Workdir / datadir | `/var/lib/zecd` (writable by the runtime user) |
| Exposed ports | `8232`, `18232` (JSON-RPC mainnet/testnet), `9233` (health) |
| Base | `scratch`, plus a CA bundle at `/etc/ssl/certs/ca-certificates.crt` (`SSL_CERT_FILE`) for a TLS lightwalletd upstream, and the license texts under `/usr/share/doc/zecd/` |

The image also ships a world-writable `/tmp` for SQLite's temporary files. Because the
runtime is `scratch`, there is no shell: debugging happens through the RPC and health
endpoints, or by mounting the datadir elsewhere.

### Extracting bare binaries

Each Dockerfile has an `export` stage that copies the static binary to the image root, so
you can build and extract without running a container:

```sh
docker build --target export -o ./out .                       # amd64: ./out/zecd
docker build -f Dockerfile.arm64 --target export -o ./out .   # arm64
```

This is exactly how the release workflow produces the published binaries, so a local
export should reproduce the binary inside the released `.tar.gz`/`.deb` bit-for-bit for
the same source.

## Prebuilt release artifacts

Pushing a `v*` tag runs the Release workflow. It extracts the binary from each
Dockerfile's `export` stage (so published binaries inherit the reproducible image
pipeline) and attaches, per architecture (`amd64` and `arm64`, both static musl builds):

- `zecd-<version>-linux-<amd64|arm64>.tar.gz`: the binary plus `README.md`,
  `CHANGELOG.md`, both license files, `THIRD-PARTY-LICENSES.txt`, and `zecd.example.toml`. The tar is reproducible
  (sorted entries, fixed mtime, root-owned, `gzip -n`).
- `zecd_<version>_<amd64|arm64>.deb`: a reproducible Debian package
  (`scripts/build-deb.sh`: fixed mtimes, `--root-owner-group`, `SOURCE_DATE_EPOCH`
  anchored; verified bit-for-bit).
- `SHA256SUMS`: one file covering every artifact in the release, in the standard
  `sha256sum -c` format.

> **Changed in 0.6.0.** Artifacts now use the Debian/Go architecture names
> (`amd64`/`arm64`) rather than Rust target triples, so the tarball and the `.deb` agree
> on how they spell an architecture and the redundant `unknown-linux-musl` segment is
> gone. The per-file `.sha256` sidecars were replaced by the single `SHA256SUMS`. Through
> 0.5.2 the tarball was named `zecd-<version>-x86_64-unknown-linux-musl.tar.gz` with a
> `.sha256` beside it; a script that fetches release assets by filename needs updating.

Verify the checksums, then install:

```sh
sha256sum -c SHA256SUMS --ignore-missing    # `shasum -a 256 -c` on macOS/BSD
sudo apt install ./zecd_<version>_amd64.deb     # or _arm64.deb on ARM
```

`--ignore-missing` checks only the files you actually downloaded; drop it to require
every artifact in the release to be present.

The `.deb` installs:

- `/usr/bin/zecd`
- `/lib/systemd/system/zecd.service`: installed but **not enabled**; it runs
  `zecd --datadir /var/lib/zecd` as the `zecd` user with systemd hardening
  (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, writable only in
  `/var/lib/zecd`)
- `/usr/share/doc/zecd/`: `zecd.example.toml`, `README.md`, `THIRD-PARTY-LICENSES.txt`,
  copyright, changelog

The postinst script creates the `zecd` system user/group and `/var/lib/zecd` (mode 0750).
No config file is installed under `/etc`; put your config at `/var/lib/zecd/zecd.toml` (the
datadir default) or point the unit at one with `--conf`. Then:

```sh
sudo -u zecd zecd init --datadir /var/lib/zecd    # one-time wallet creation
sudo systemctl enable --now zecd
```

The same workflow pushes the GHCR image as one multi-arch manifest (amd64 and arm64) under
bare semver tags (`<major>.<minor>.<patch>` and `<major>.<minor>`), with no
per-architecture suffix. A manual `workflow_dispatch` run can dry-run the packaging without a tag;
image pushes are opt-in for those runs.

## Ports

| Port | Service | Protocol | Notes |
|---|---|---|---|
| 8232 | zecd JSON-RPC (mainnet) | HTTP, Basic/cookie auth | Bitcoin-convention port; spend authority, keep private |
| 18232 | zecd JSON-RPC (testnet/regtest) | HTTP, Basic/cookie auth | Also used for mainnet in the compose stack (config choice) |
| 9233 | zecd health | HTTP, unauthenticated | `/healthz`, `/readyz`, `/status` |
| 8234 | Zebra JSON-RPC (mainnet) | HTTP | What `server = "zebra"` expects; set `rpc.listen_addr` here |
| 18234 | Zebra JSON-RPC (testnet/regtest) | HTTP | Testnet counterpart; keep off public interfaces |

Zebra ships with RPC disabled and has no default RPC port; 8234/18234 are the ports zecd's
default `server = "zebra"` preset dials, chosen next to Zebra's P2P ports (8233/18233).
Any explicit `zebra://host:port` works.

## Health and readiness probes

zecd serves unauthenticated probes on a separate port (default 9233), designed for
Kubernetes probes and load-balancer health checks:

- `GET /healthz`: liveness. Always 200 while the process runs.
- `GET /readyz`: readiness. 200/503 plus a JSON body with `ready`, `locked`, a per-wallet
  map, and (when not ready) a `reason` of `actor_down`, `upstream_down`, `enhancing`, or
  `syncing`.
- `GET /status`: a JSON snapshot of per-wallet sync state, for humans and dashboards (see
  [operations](operations.md)).

Defaults are `[health] enabled = true`, `bind = "127.0.0.1"`, `port = 9233`. In a
container or behind a probe, set `bind = "0.0.0.0"` (the deploy configs do).

What `/readyz` means is a deployment choice, `[health] readiness`:

- `"synced"` (default): ready only once every wallet is connected, within `max_scan_lag`
  blocks of the tip (default 4), and its transaction-enhancement backlog has drained.
  Strict: a from-birthday restore stays not-ready until the memo backfill finishes (`reason` distinguishes
  `syncing` from `enhancing`). Use it when clients must not see stale balances or
  incomplete history.
- `"scanned"` (new in 0.6.4): connected and within `max_scan_lag` of the tip, without the
  drained-backlog term. Balances and note spendability are current in this state, since
  both come from the block scan; only history completeness lags. Before 0.10.0 it was the
  workaround for a large wallet whose memo backfill held readiness back for hours, and before
  0.9.0 for a wallet with many transparent UTXOs whose backlog made `/readyz` flap after
  routine sends. See the [operations runbook](operations.md#monitoring-and-alerting).
- `"connected"`: ready as soon as the backend is connected and its chain tip is past the
  wallet's birthday (a sanity check that zecd is talking to the right, live network). Does
  not wait for the wallet scan at all, so RPC clients can reach zecd while it catches up.
  Reads may lag the tip arbitrarily.

A locked encrypted wallet is still *ready* (reads work); `/readyz` reports it via the
`locked` flag so a controller can drive a `walletpassphrase` without misreading it as a
sync stall. A dead wallet writer actor fails readiness (`reason: "actor_down"`) even
though reads still answer; that needs a process restart.

```toml
[health]
bind = "0.0.0.0"
port = 9233
readiness = "synced"   # the default; or "scanned", or "connected"
max_scan_lag = 4       # applies in "synced" and "scanned" modes
```

Kubernetes example:

```yaml
startupProbe:
  httpGet: { path: /healthz, port: 9233 }
  periodSeconds: 2
  failureThreshold: 30
livenessProbe:
  httpGet: { path: /healthz, port: 9233 }
readinessProbe:
  httpGet: { path: /readyz, port: 9233 }
  periodSeconds: 10
```

> **Changed in 0.6.0: the proving key no longer delays startup.** It is built on a background
> task, so the daemon spawns its wallet actors and binds the health and RPC listeners
> immediately; `/healthz` answers within the first moments of process life. Through 0.5.2 the
> keygen ran *before* the listeners bound - seconds of CPU on a fast machine and considerably
> more on a small VPS at the time - during which the process was unreachable and not syncing, and startup
> probes had to be sized around it. If you widened `failureThreshold` or
> `initialDelaySeconds` for that reason, you can tighten it back.
>
> Only the **first send** can now observe the build, and only if it arrives before the build
> finishes, which on any real deployment it does not.

Startup-probe headroom is still worth keeping for the *scan*, which is unrelated to keygen:
after a restore or an upgrade with a long offline gap, prefer `readiness = "connected"` or a
generous readiness budget, since in the default `"synced"` mode a catching-up wallet answers
503 until it reaches the tip and finishes backfilling memos.

## Allocator: why the images use hardened mimalloc

Both images run on hardened mimalloc (MI_SECURE). The arm64 image builds with
`--features mimalloc-secure`. Since 0.9.0 the amd64 image does not: StageX's musl ships
hardened mimalloc as its `malloc`, so the binary gets it from libc, and linking the crate as
well put a second copy beside it. The static-musl binaries would otherwise use musl's default
allocator, which serializes on a lock under Orchard proving's
multi-threaded allocation churn: roughly 80x more futex syscalls per proof than mimalloc,
measured as about a 10% cost per shielded send on bare metal and several times worse in
syscall-expensive sandboxes (gVisor, nested virtualization, some CI). The `-secure`
variant adds heap hardening (guard pages, canary free-lists) for under 4% on the proving
path, recovering mitigations that replacing musl's hardened allocator would otherwise
drop. Native
glibc builds (from source, outside the images) do not need the feature; glibc's allocator
already scales.
