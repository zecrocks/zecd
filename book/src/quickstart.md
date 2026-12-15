# Quickstart

From zero to a first RPC call: point a local Zebra node's JSON-RPC at zecd, build the binary,
initialize a wallet, run the daemon, and talk to it with any Bitcoin RPC client. The Docker
compose route at the end does the same with one stack file.

## Prerequisites: a local zebrad

zecd is a wallet server: it holds keys and scans compact blocks, but its entire view of
the chain comes from a **self-hosted [Zebra](https://github.com/ZcashFoundation/zebra) full
node's JSON-RPC**. Run one on the same host (or private network) and let it sync before
starting zecd.

Zebra ships with its RPC endpoint disabled. Enable it in `zebrad.toml` on the port zecd's
default backend expects:

```toml
[rpc]
# The port zecd's default `server = "zebra"` dials:
#   mainnet  ->  zebra://127.0.0.1:8234
#   testnet  ->  zebra://127.0.0.1:18234
listen_addr = "127.0.0.1:8234"      # testnet: "127.0.0.1:18234"
```

Any explicit `[backend] server = "zebra://host:port"` works too if you prefer a different port
or a co-located container host; see [Configuration](configuration.md). If zebrad's cookie
authentication is enabled, point zecd at the cookie (or set user/password) in the `[zebra]`
config section; with `enable_cookie_auth = false` on a loopback-only listener, no credentials
are needed. The connection is plaintext HTTP and deliberately local-only: never expose a
Zebra RPC port publicly (see [the Zebra backend](design/zebra-backend.md) for the
cleartext-credential gate).

Two port families are in play: 8234/18234 are **Zebra's** RPC (what zecd dials), while 8232/18232
are **zecd's own** RPC defaults (what your clients dial), mirroring bitcoind's 8332/18332
convention.

## Install

Four ways to get a binary, in rough order of convenience:

```sh
cargo install zecd                  # from crates.io
```

The [release tarballs and `.deb` packages](guide/deployment.md) are prebuilt, reproducible
static binaries for amd64 and arm64, and the [Docker stack](#docker-compose-quickstart) below
brings up zecd and Zebra together. Building from source (including `cargo install`) needs
Rust 1.97 or later since 0.9.0:

```sh
git clone https://github.com/zecrocks/zecd && cd zecd
cargo build --release --bin zecd
```

Always use `--release`: a debug build takes more than 20 seconds to prove a single shielded
send. The same applies to `cargo install`, which builds in release mode by default.

**Release candidates are opt-in.** `cargo install zecd` resolves to the newest *stable* release,
so a pre-release has to be asked for by name (`cargo install zecd --version 0.11.0-rc1`). The
same holds for a dependency: a `zecd = "0.11"` requirement will not pick up a `-rc`.

## Check the node is reachable

Before creating anything, confirm zecd can reach the node and agrees with it about which chain
this is:

```sh
./target/release/zecd --testnet chain-info
```

It prints the upstream's tip, the chain name, and the birthday a wallet created now would get,
and **exits non-zero exactly when a wallet created here would not sync**: wrong chain, or a
consensus upgrade already active that this build does not know. It opens no wallet and writes
nothing, so it is also the right probe against a live deployment later. See
[Probing the chain without a wallet](configuration.md#probing-the-chain-without-a-wallet).

## Initialize a wallet

`zecd init` creates the wallet and exits. It needs the zebrad from the previous step reachable
(a new wallet's birthday defaults to just below the current chain tip, which init fetches from
the node).

```sh
# Testnet (drop --testnet for mainnet):
./target/release/zecd --datadir ./data --testnet init --wallet default
```

This generates three things:

- **An age identity** at `<datadir>/identity.txt` (mode 0600), the key that encrypts the
  wallet seed at rest so the daemon can send unattended.
- **A 24-word mnemonic seed phrase**, printed to stdout exactly once. **Back it up now.** It
  is the only way to recover the wallet: shielded funds are unconditionally recoverable from
  it on any librustzcash wallet; the on-disk data directory is a rebuildable cache
  (see [Stateless & recoverable](design/statelessness.md)).
- **The wallet account** in `<datadir>/default/zec/lrz/data.sqlite`, plus `keys.toml` at
  `<datadir>/default/` holding the age-encrypted mnemonic. (Wallets created before 0.7.0 kept
  the database flat beside `keys.toml` and are moved into place automatically on first start;
  see [wallet data layout](guide/operations.md#wallet-data-layout).)

Variants (see [Key custody](security/key-custody.md) for the trade-offs):

```sh
zecd --datadir ./data --testnet init --restore                  # restore from an existing mnemonic
zecd --datadir ./data --testnet init --restore --birthday 2500000  # much faster: scan from a known height
zecd --datadir ./data --testnet init --encrypt                  # passphrase-encrypted (Bitcoin Core style,
                                                                #   starts locked; unlock via walletpassphrase)
zecd --datadir ./data --testnet init --ufvk "uview1..."         # watch-only wallet from a viewing key
```

A restore without `--birthday` scans from the earliest enabled pool's activation height,
which is safe but slow; pass any height at or before the wallet's first transaction. For
watch-only setups see [Watch-only wallets](guide/watch-only.md).

## Run the daemon

```sh
./target/release/zecd --datadir ./data --testnet \
    --rpcuser zec --rpcpassword secret --rpcbind 127.0.0.1 --rpcport 18232
```

The daemon syncs compact blocks in the background and serves JSON-RPC immediately; balances
and history fill in as the scan catches up. Default RPC ports are **8232** (mainnet) and
**18232** (testnet). CLI flags override the TOML config (default `<datadir>/zecd.toml`);
`--rpcpassword` can also come from the `ZECD_RPC_PASSWORD` environment variable, and
bitcoind-style salted credentials from `--rpcauth` (generate one with `zecd rpcauth <user>`).
The full flag and config reference is in [Configuration](configuration.md).

The steps above pass everything on the command line, so no config file is needed to get
started. For a persistent setup, have zecd write you a commented one to edit:

```sh
zecd example-config -o ./data/zecd.toml
```

It refuses to overwrite an existing file unless you pass `--force`, so it is safe to run
against a live deployment's datadir.

On mainnet, zecd refuses to start while `[rpc] password` is still the example placeholder
`CHANGE-ME`.

## Talk to it

Exactly like bitcoind (HTTP Basic auth, JSON-RPC 1.0 envelope):

```sh
curl -s --user zec:secret --data-binary \
  '{"jsonrpc":"1.0","id":"1","method":"getblockchaininfo","params":[]}' \
  -H 'content-type: text/plain;' http://127.0.0.1:18232/
```

Or with `python-bitcoinrpc`, unchanged:

```python
from bitcoinrpc.authproxy import AuthServiceProxy

rpc = AuthServiceProxy("http://zec:secret@127.0.0.1:18232")
print(rpc.getblockchaininfo())
addr = rpc.getnewaddress()          # a u1.../utest1... Orchard Unified Address
print(rpc.getbalance())
print(rpc.listtransactions("*", 20))
```

Two things to know: `getnewaddress` returns a shielded Unified Address, and a
`label` argument is rejected with `-8` because zecd keeps no labels
(see [Addresses & shielded pools](guide/addresses.md) and
[Stateless & recoverable](design/statelessness.md)). Wire-format details (envelope, batching,
error codes, multiwallet routing) are in the [RPC conventions](rpc/index.md).

### Cookie auth

If you set neither `--rpcuser`/`--rpcpassword` nor `[rpc] user`/`password`, zecd writes a
bitcoind-style cookie file to `<datadir>/.cookie` (mode 0600, regenerated with a fresh random
password on each start) and authenticates against it:

```sh
curl -s --user "$(cat ./data/.cookie)" --data-binary \
  '{"jsonrpc":"1.0","id":"1","method":"getblockcount","params":[]}' \
  -H 'content-type: text/plain;' http://127.0.0.1:18232/
```

The cookie's user is the fixed `__cookie__`, as in bitcoind.

## Docker compose quickstart

`deploy/docker-compose.yml` runs the full self-hosted stack (Zebra and zecd on one private
compose network), on **testnet by default**:

```sh
cd deploy
docker compose up -d zebra                        # start the node; let it sync first
docker compose run --rm zecd init --wallet default   # back up the printed mnemonic!
docker compose up -d                              # start zecd
curl localhost:9233/readyz                        # health probe (see guide/operations.md)
curl --user zec:CHANGE-ME --data-binary \
  '{"method":"getblockchaininfo","id":1}' localhost:18232/
```

For **mainnet**, add `-f docker-compose.mainnet.yml` to every command; the overlay swaps each
service onto its mainnet config file (`zebrad.mainnet.toml`, `zecd.mainnet.toml`) while keeping
the ports and volumes identical:

```sh
docker compose -f docker-compose.yml -f docker-compose.mainnet.yml up -d zebra
docker compose -f docker-compose.yml -f docker-compose.mainnet.yml run --rm zecd init --wallet default
docker compose -f docker-compose.yml -f docker-compose.mainnet.yml up -d
```

Before a mainnet deployment, set a real `[rpc] password` in `deploy/zecd.mainnet.toml` (zecd
refuses to start on mainnet with the shipped `CHANGE-ME`), and pin the Zebra image tag to a
release you have verified. The compose file publishes zecd's RPC (18232 on both networks, to
keep the mapping identical) and health (9233) ports on loopback only: RPC credentials are
spend authority over plaintext HTTP, so front them with TLS or a network policy before serving
other hosts. The image build, ARM variant, and `.deb`/systemd routes are covered in
[Deployment](guide/deployment.md).

## Ironwood (NU6.3)

Ironwood is compiled in unconditionally: there is no build flag and no `[pools]` entry. zecd
activates it from consensus height alone, and NU6.3 is now **active on both networks**, at
mainnet height 3428143 and testnet height 4134000. A wallet whose shielded funds were received
after that point holds ironwood notes. Regtest opts in via the `ZECD_REGTEST_NU63_HEIGHT`
environment variable.

Running it needs an ironwood-capable node; Zebra activates Ironwood at the network's activation
height. For NU8 the node has to be zebra 8.0.0 or zakura 1.10.0 or later; see [NU8](#nu8).

Ironwood notes are received at **ordinary Orchard addresses**. Upstream models them as Orchard
"V3" notes that reuse Orchard's keys, addresses, and note cryptography, so there is no ironwood
receiver to request and nothing to enable in `[pools]`. What differs is the note's transaction
bundle. Received notes report `pool == "ironwood"` in `getbalance`, `listtransactions`, and
`gettransaction`. Sends ride the cached proving key like any other shielded send, so there is no
per-send proving penalty.

Because ironwood is a distinct value pool rather than a flavour of Orchard, an ironwood-to-Sapling
or ironwood-to-Orchard send is a turnstile crossing that reveals its amount on chain, and
`FullPrivacy` rejects it. See the [privacy policy ladder](design/privacy.md).


## NU8

NU8 activates on **mainnet at block 3,685,000**, expected around **2026-12-17 03:20 to 03:35
UTC** (the height is fixed; the time drifts with block production), and on **testnet at block
4,726,000**. Its consensus branch id is `0x42e13092`. Support for it is in **0.11.0-rc1**
(`cargo install zecd --version 0.11.0-rc1`, or the `v0.11.0-rc1` release assets and images).

From the activation block, transactions commit to the NU8 branch id. 0.10.0 and older keep
committing to NU7's, which NU8 nodes reject, so every deployment needs 0.11.0-rc1 or later
before that height, and a node that schedules NU8 at the same height: **zebra 8.0.0 or zakura
1.10.0** or later. An older node (zebra 7.x, zebra 8.0.0-rc.1, which scheduled NU8 on testnet
only, or zakura 1.9 and earlier) is flagged ahead of the height and refused from it, the same
way as for NU7 below, and it falls off the chain at activation. NU8 keeps NU7's 25-second
blocks and 120-block expiry.

What changes for a wallet once NU8 is active:

- **A transaction with Sapling outputs spends only Sapling funds.** A send to a Sapling
  address funded from Orchard or transparent notes fails with `-4` ("From NU8 activation, a
  transaction with Sapling outputs can spend only Sapling funds") instead of crossing pools.
  Pay a unified address with an Orchard receiver, or fund the send from Sapling notes.
- **Funds received before activation stay spendable**: shielded notes and transparent UTXOs
  from before the height spend normally after it.

`getnetworkinfo.protocolversion` reports 170210 on mainnet and 170200 on testnet (ZIP 280), and
`getblockchaininfo.upgrades` lists NU8. Viewing keys and addresses encode exactly as before.

The 0.11.0-rc1 wallet database cannot be reopened by 0.10.x, so copy the wallet directory
before upgrading if you might go back. See [Upgrades](guide/operations.md#upgrades).

Regtest opts in with `ZECD_REGTEST_NU8_HEIGHT`, which must be above `ZECD_REGTEST_NU7_HEIGHT`.

## NU7

NU7 activated on **mainnet at block 3,543,405** (ZIP 259) and on **testnet at block
4,465,026**. Support for it arrived in **0.9.0**.

From the activation block, transactions commit to the NU7 consensus branch id and keep the V6
format NU6.3 introduced. 0.8.x and older build transactions that upgraded nodes reject, so every
deployment needed 0.9.0 before that height, and a node that follows NU7: zebra 7.0.0 or zakura
1.7.0. zebra 6.x stays on the old rules and forks off at the activation block. Like NU6.3, NU7
is compiled in and activated by height; there is no flag.

What changes for a wallet once NU7 is active:

- **Blocks arrive every 25 seconds instead of 75** (ZIP 218). Confirmation counts are unchanged,
  so a given depth is reached three times as fast.
- **A transaction expires 120 blocks after its target height**, not 40: the same 50 minutes at
  the new block rate.
- **A transaction may carry at most 330 shielded actions, spends and outputs** (300 Sapling).
  A send over that budget fails with `-8` before proving, and `z_mergetoaddress` trims its
  selection to fit. At the default [`orchard_action_limit`](configuration.md#spend) and
  `max_tx_bytes` it never binds.
- **A send the chain moved under fails with `-4`.** If an upgrade activates or the expiry passes
  between proposing and building, nothing is stored or broadcast; sending again builds against
  the new tip.

**A node that did not upgrade is refused.** Before the activation height zecd logs a warning at
connect, and `zecd chain-info` prints one. From the height on, the node's chain is a fork the
network left, so the wallet stops scanning it: `/readyz` answers 503 with reason
`upstream_not_upgraded`, and `/status` (`upstream_refusal`) and `getblockchaininfo.warnings`
carry the explanation. zecd retries until the node is upgraded. In light mode there is no
advance warning; the fork is caught at the first block past the height.

The 0.9.0 wallet database cannot be reopened by 0.8.x, so copy the data directory before
upgrading if you might go back. See [Upgrades](guide/operations.md#upgrades).

Regtest opts in with `ZECD_REGTEST_NU7_HEIGHT`, which must be above
`ZECD_REGTEST_NU63_HEIGHT` (zecd refuses to start otherwise: network upgrades activate in
order).

## Where to go next

- [Configuration](configuration.md): every TOML section and key, CLI flags, environment
  variables (pools, privacy policy, confirmations, health probes).
- [Deployment](guide/deployment.md): reproducible images, release binaries, systemd,
  Kubernetes probes.
- [Operations runbook](guide/operations.md): backup/restore, monitoring, `/healthz`
  `/readyz` `/status`, upgrades, failure modes.
- [RPC reference](rpc/index.md): the wire format and the full method reference.
