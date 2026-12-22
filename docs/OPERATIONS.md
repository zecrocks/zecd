# zecd operations runbook

How to run `zecd` in production (mainnet) without losing funds or sleep. Read the
README first for the architecture (`zebra → zecd`) and configuration reference; this
document covers backup/restore, monitoring, upgrades, and the mainnet checklist.

## Assumed deployment posture (trust boundary)

`zecd` is built for one shape of deployment, and its safe-by-default behavior assumes it.
Know the assumptions so you can see when you are widening the trust boundary.

**The assumed posture:**

- **RPC is reachable only by trusted callers** - bound to loopback (`127.0.0.1`), or behind
  authentication / a reverse proxy if it must cross a machine. The RPC credentials are spend
  authority: anyone who can reach an unlocked wallet's RPC can move funds.
- **zebra is co-located** - the upstream is a local full node reached over plaintext loopback
  HTTP (`server = "zebra"`). No secrets and no chain-affecting authority cross the wire, so
  the hop is unencrypted by design.
- **The operator owns the datadir** - `keys.toml`, `identity.txt`, the wallet DB, and the
  single-instance lock live on storage only the operator controls. zecd binds the DB to the
  key material (`keys.toml` UFVK pin) and refuses to start on a mismatch, but it cannot defend
  a datadir an attacker can rewrite at will.
- **Auto-unlock keeps spend authority resident** - an identity-file (unencrypted) wallet with
  `auto_unlock` decrypts its seed into memory at startup and holds it there, so unattended
  sends work without a passphrase. That convenience *is* resident spend authority; it logs a
  warning at startup to make the trade-off visible.

**What widens the boundary (deliberate opt-ins, each a bigger blast radius):**

- **Binding RPC off loopback** - exposes spend authority to whatever can reach the bind
  address. zecd warns when a non-loopback bind is paired with a bare password; put TLS / a
  reverse proxy / network policy in front.
- **A remote zebra over plaintext** (`[backend] allow_remote_cleartext = true`) - sends the
  `[zebra]` RPC credentials in cleartext to a non-local host. Only do this when the hop is
  secured out of band (VPN / private link); zecd refuses it otherwise (#111 loopback gate).
- **Auto-unlocking an unencrypted wallet** - the resident-seed model above. Prefer
  `zecd init --encrypt` (Bitcoin-Core-style passphrase, unlocked per session with an enforced
  timeout) whenever unattended spend authority is not actually required.

See the README **Security** section for the underlying rationale (RPC credentials as spend
authority, custody models, the cleartext gate).

## What to back up

Funds are recoverable from **the mnemonic alone**. Everything else is convenience.

| Artifact | Where | What it protects |
|---|---|---|
| **24-word mnemonic** | shown once by `zecd init` | The funds. Record it offline (paper/HSM). Without it, loss of the server is loss of funds. |
| `keys.toml` | `<wallet dir>/keys.toml`, or wherever `keys_file` points | The age-*encrypted* mnemonic plus network and birthday height. Useless without the identity, but pair it with the identity for a full server restore - and it's the file you ship as a Secret. |
| `identity.txt` (age identity) | `[keys] age_identity`, default `<datadir>/identity.txt` | Decrypts `keys.toml`. **This is spend authority** - store the backup separately from `keys.toml` backups. |
| Birthday height | inside `keys.toml`; also worth recording with the mnemonic | Makes a from-seed restore fast. Any height at/before the wallet's first transaction works. |

The SQLite database (`data.sqlite`) is a cache derived from the chain; it does not
need backup. zecd is **stateless** - it keeps no off-chain data the seed can't rebuild (there is
no label store), so the whole data directory is disposable: with the mnemonic (and birthday) you
can recreate everything via `zecd init --restore`.

> **One exception, and only with the experimental fleet enabled.** `[fleet] enabled = true` adds
> a manifest directory (`<datadir>/fleet/zec/wallets.d/` by default) holding one file per
> watched wallet, each
> carrying a **viewing key that exists nowhere else in zecd**. It is operator-supplied key
> material in the same class as `keys.toml`, not a cache - nothing on the chain can rebuild it -
> and unlike `keys.toml` it is *written at runtime*, every time `createwallet` onboards a wallet.
> So with a fleet, "the whole data directory is disposable" is no longer true: back up
> that directory on the same footing as `keys.toml`, and back it up continuously rather than
> once.
> Losing it means those wallets silently stop being watched, with nothing in the daemon to say
> which ones went missing. The shard databases under `fleet/zec/shards/` *are* ordinary caches,
> rebuilt from
> the manifests plus the chain. If the viewing keys also live in a system upstream of zecd (the
> usual arrangement for a service that watches keys on someone's behalf), that system is your
> real backup and the manifest directory can be regenerated from it - but nothing in zecd
> reconciles the two, so drift is yours to detect.

### Minimal runtime file set (what's a secret, what's a cache)

A running wallet's data directory holds the daemon-level files (`zecd.toml`, `.lock`,
`.cookie`, `identity.txt`) plus one directory per wallet. `<dir>` below is
`<datadir>/<wallet>` unless a `[wallets.<name>] dir` override says otherwise; inside it,
`keys.toml` sits at the root and the databases one coin and one engine deeper:

```
<datadir>/
  zecd.toml  .lock  .cookie  identity.txt
  default/
    keys.toml
    zec/lrz/    data.sqlite
  fleet/                                  # experimental fleet only
    zec/
      wallets.d/  <name>.toml
      shards/     shard-0000/lrz/  ...
```

The fleet is one subtree, and inside it everything is coin-scoped: a manifest holds a UFVK,
which - unlike the mnemonic in `keys.toml` - serves exactly one currency, and which shard a
wallet lands in is decided by its birthday, a height on one chain. The fleet is the outer unit
and the coin sits inside it, the same shape as `<datadir>/<wallet>/<coin>/`.

Because a wallet's directory is `<datadir>/<name>`, the name `fleet` is effectively reserved: a
`[wallets.fleet]` entry would resolve to the fleet's own tree, and zecd refuses to start rather
than let two owners share it (a warning from `zecd config check` while `[fleet] enabled` is
false, an error once it is true).

| Path | Role | Ship it? |
|---|---|---|
| `<dir>/keys.toml` | **Secret** - encrypted seed + birthday/network. Shared by every coin the wallet serves, which is why it sits above the per-coin directories. | Yes - mount as a Secret (relocate with `keys_file` / `ZECD_KEYS_FILE`). |
| `identity.txt` | **Secret** - decrypts the seed (spend authority). | Yes, if auto-unlocking - mount as a Secret (`ZECD_AGE_IDENTITY`). |
| `<dir>/zec/lrz/data.sqlite` (+ `-wal`/`-shm`) | Wallet state: the account plus scan progress, balances, and tx history. A **cache** - rebuilt from `keys.toml` + a rescan when absent (see bootstrap below). | No (disposable). |
| `<dir>/zec/lrz/blocks/`, `blockmeta.sqlite` | **Legacy cache** - the on-disk compact-block cache of a zecd before the batch being scanned lived in memory. Dead weight if present; `zecd rescan` removes it. | No. |
| `<datadir>/.cookie` | Ephemeral RPC cookie, minted at startup and removed on clean shutdown. | No. |
| `<datadir>/fleet/zec/wallets.d/` | **Secret**, and only with the experimental `[fleet] enabled = true` - one manifest per watched wallet, each holding a viewing key held nowhere else. Written at runtime by `createwallet`. See the note above. | Yes - back up continuously. |
| `<datadir>/fleet/zec/shards/` | **Cache** - the shard databases (each under a `shard-NNNN/lrz/`), rebuilt from the sibling `wallets.d/` plus the chain. Experimental fleet only. | No (disposable). |

For a cloud deployment: put `keys.toml` (and `identity.txt`, if used) in a read-only Secret
and point `ZECD_KEYS_FILE` / `ZECD_AGE_IDENTITY` at the mount. The batch of compact blocks
being scanned lives in memory, so nothing under the engine directory but `data.sqlite` is ever
worth a snapshot.

> **Upgrading from a data directory without `zec/lrz/`.** Older zecd kept the databases at the
> wallet root (`<datadir>/default/data.sqlite`). The first `zecd run` (or `zecd init` / `zecd
> rescan`) of a version that ships this layout moves them into `<wallet>/zec/lrz/`, under the
> datadir lock; `keys.toml` is already where it belongs and is not touched. Each file is renamed,
> not copied: no extra disk space, nothing deleted, and an interrupted move finishes on the next
> start. `zecd config check` reports a wallet still waiting for the move (and `--strict` fails on
> it), so an upgrade pipeline can see it coming. The one case refused rather than guessed at is
> the same file present in *both* places, and there both copies are left alone. A
> `[wallets.<name>] dir` override is migrated like any other wallet: the move happens inside
> whatever directory you named.

> **The data directory must be host-local.** zecd's single-instance lock on `<datadir>/.lock` is
> an OS advisory lock enforced by the *local* kernel, so it only prevents a second zecd on the
> *same host*. It does **not** span hosts: a datadir on a network filesystem shared read-write by
> two machines (NFS, SMB, a Kubernetes `ReadWriteMany` volume) can be locked independently by each
> host's kernel, so two zecd on different hosts could both write the wallet DB and corrupt it. Keep
> the datadir on a local disk or a single-writer volume (Kubernetes `ReadWriteOnce`), and never
> share it read-write across hosts - the `keys.toml`/`identity.txt` Secret can be mounted read-only
> by many pods, but each pod needs its **own** writable datadir. The lockfile records the holder's
> `hostname:pid` for diagnostics. No cross-host lease is implemented.

### Bootstrapping a disposable data directory

With `[keys] bootstrap_from_keys` (default on), an empty data directory next to a present
`keys.toml` is **rebuilt automatically on boot**: zecd recreates the wallet account from the
seed and rescans from the birthday. So "mount one Secret (`keys.toml`, plus `identity.txt` if
auto-unlocking) and start with an empty PVC" just works. When the seed becomes available depends
on the custody model:

- **Identity / `auto_unlock`** - the seed is decrypted at startup, so the rebuild runs as soon
  as zebra is reachable; no human action.
- **Encrypted (`init --encrypt`)** - the wallet starts locked with no account yet. The
  `locked` signal on `/status` is `true`; address/spend RPCs return "account is not ready". The
  rebuild runs at the **first `walletpassphrase`**, after which the wallet syncs (and stays
  synced while locked). The `data.sqlite` write happens then, so the data directory must be
  writable - zecd probes this at launch and refuses to start on a read-only datadir, rather than
  failing at unlock time.
- **Watch-only (`--ufvk`)** - has no seed and is **not** covered by bootstrap; recreate it with
  `zecd init --ufvk` against an empty datadir.

To opt out (fail fast on an empty datadir instead of rebuilding), set `bootstrap_from_keys =
false`.

### Secret inputs without baking them into the config

The RPC password is spend-equivalent for clients, and the seed/identity are spend authority,
so none of them should land in a ConfigMap. Each can come from the environment or a mounted
Secret file instead of the TOML:

- **RPC password** - `ZECD_RPC_PASSWORD`, `--rpcpassword`, or `[rpc] password_file`
  (precedence: flag/env > `password_file` > inline `[rpc] password`). Prefer
  `ZECD_RPC_PASSWORD` or `password_file` over `--rpcpassword`: a password on the command line
  is exposed to any local user via `ps` and `/proc/<pid>/cmdline`, so zecd warns at startup when
  the password is passed that way.
- **keys.toml location** - `ZECD_KEYS_FILE` / `--keys-file` / `[keys] keys_file` (default wallet)
  or per-wallet `[wallets.<name>] keys_file`.
- **age identity** - `ZECD_AGE_IDENTITY` / `--age-identity` / `[keys] age_identity`.
- **Non-interactive `init --restore`** - `ZECD_MNEMONIC` or `--mnemonic-file` (else stdin);
  `ZECD_WALLET_PASSPHRASE` for `init --encrypt` (else prompted).

## Restore procedures

**Server restore (have `keys.toml` + `identity.txt`):** place both files back in their
configured paths and start the daemon. With `bootstrap_from_keys` on (the default), the wallet
account is recreated from `keys.toml` and the DB rebuilds by rescanning from the stored birthday
 - no `init` needed. (For an encrypted wallet, the account is created at the first
`walletpassphrase`; see *Bootstrapping a disposable data directory* below.)

**From-seed restore (have only the mnemonic):**

```sh
zecd init --datadir /var/lib/zecd --restore --birthday <height>
# paste the mnemonic when prompted
```

Pass `--birthday` (any height at/before the wallet's first transaction). Without it,
the restore scans from Sapling activation - safe (never misses notes) but slow on
mainnet. The wallet's receive/send history reappears as the scan progresses; balances
are not final until `/readyz` reports ready.

**Watch-only instance (have a spending wallet somewhere else):** export the viewing key
with `zecd export-ufvk` on the spending wallet's host, then on the watch-only host:

```sh
zecd init --datadir /var/lib/zecd-watch --ufvk "uview1..." --birthday <height>
```

A watch-only wallet has no mnemonic and nothing spendable to back up - it is fully
reconstructable from the UFVK + birthday (record both). Treat the UFVK as confidential:
it reveals the wallet's entire transaction graph, though it cannot spend.

## Monitoring

- `GET /healthz` (health port, default 9233) - liveness.
- `GET /readyz` - readiness, gated by `[health] readiness`. In `"synced"` mode
  (**default**) it's 200 only once connected, within `[health] max_scan_lag` blocks of the
  tip, AND with the transaction-enhancement backlog drained (see below) - so a client
  routed by readiness never sees an empty or stale balance/history as authoritative while
  the wallet is still scanning. **Keep this default for any balance-sensitive deployment**
  (an exchange, an accounting integration): a from-birthday restore or fresh sync stays 503
  until it has actually caught up to its own funds. In `"connected"` mode it's 200 as soon as
  zebra is connected and its tip is past the wallet's birthday - it does NOT wait for the scan
  to finish, so it stays ready (no flapping) while the wallet catches up, but reads may lag the
  tip; choose it only when reachability matters more than balance freshness, and watch the
  per-wallet `scan_lag` to see how far behind reads may be. When 503, the body's `reason`
  distinguishes `upstream_down` (zebra unreachable - page someone) from `syncing` (normal block
  catch-up), `enhancing` (scanned to tip, still backfilling memos), and `actor_down` (a dead
  writer - restart the process).
- `GET /status` - per-wallet sync state, active upstream endpoint, `conn_state`
  (`down` | `syncing` | `ready`), `scan_lag` (the `chain_tip - fully_scanned` block gap - how
  far behind reads may be, reported in both readiness modes), and `pending_enhancements` (the
  enhancement backlog). Alert if `conn_state` stays `down`.
- **Enhancement backlog (`pending_enhancements`).** The compact-block scan reaching the
  tip (`scan_progress: 1.0`, `scanning: false` for the block scan) is NOT "ready to serve
  full history". Compact blocks carry no memos, so a per-transaction enhancement pass then
  fetches each tx's full data from zebra and decrypts it to backfill memos. On a
  from-birthday restore of a busy wallet this is one `getrawtransaction` + decrypt per
  transaction - tens of thousands of them, potentially hours of work *after* the scan
  reports done. While it drains, `conn_state` stays `syncing`, `getwalletinfo.scanning` and
  `getblockchaininfo.initialblockdownload` stay truthy, and `synced` readiness stays 503
  (`reason=enhancing`). Watch `pending_enhancements` trend to zero; if zebra's
  `getrawtransaction` is slow, confirm its transaction index is enabled. A deployment that
  never reads memos (crediting deposits by address) can skip most of this drain with
  `[sync] fetch_memos = false` and reach ready at scan-tip. Memos are all it costs - the
  transactions the wallet spent in are still fetched, so its own sends keep their recipients
  and fees, and every other RPC is unchanged - but memos are then withheld everywhere
  (`memo`/`memoStr` omitted, `enhanced_through` null, `getwalletinfo.fetch_memos: false`), so
  a memo-based deposit flow must keep it on. Reversible: setting it back to `true` backfills
  the memos with no rescan.
- `locked` (top-level on both `/readyz` and `/status`, plus per-wallet `locked`/`encrypted`)
 - `true` when a passphrase-encrypted wallet is synced and serving reads but still needs a
  `walletpassphrase` before it can spend. It is reported independently of readiness (a locked
  wallet can be `ready: true`), so a controller can drive an unlock without mistaking it for a
  sync stall.
- `getrpcinfo.active_commands` - what's executing right now.
- Logs: set `[log] format = "json"` for aggregation. Every RPC call logs method,
  wallet, elapsed_ms (errors add code/message); connection failover logs at warn.

Suggested alerts: `/readyz` 503 with `reason=upstream_down` for >5 min; `/status`
sync lag (`chain_tip` − scanned height) not shrinking for >30 min; sustained
work-queue 503s; daemon restarts.

## Send semantics worth knowing

- A send whose initial broadcast fails in transport still **returns the txid**: the
  transaction is committed and re-broadcast automatically (every ~60s while unmined and
  unexpired). Never retry a send that returned a txid.
- A send rejected by the upstream node errors with `-26`; its notes stay locked until
  the tx's expiry height, then become spendable again.
- An expired unmined tx reports `confirmations: -1` (`abandoned: true`) - treat it as
  failed and safe to re-send.
- Rapid back-to-back sends can exhaust spendable notes (`-6`) until change confirms.

## Reading history: transactions someone else helped fund

A transaction can spend the wallet's funds alongside inputs that belong to someone else: a
payment another wallet assembled that swept up one of this wallet's notes, a coinjoin, a
payjoin. zecd reports these the way Bitcoin Core does, and Bitcoin Core's model assumes the
wallet funded the whole transaction. Know what each field means before totalling anything.

- **`listtransactions` / `listsinceblock`**: once the wallet spent anything in a transaction,
  *every* output except its own change is listed as a `send` for that output's full value,
  including the outputs the other inputs paid for. Summing `send` entries therefore overstates
  what the wallet spent, by everything the other parties contributed.
- **`fee`** is present only when the wallet knows every input's value. With foreign inputs it
  cannot, so the field is omitted. Absent means *unknown*, not zero.
- **`gettransaction.amount`** is the wallet's net balance change, excluding the fee when the fee
  is known (Bitcoin Core's convention). With no `fee` it is the whole change. That is the number
  to account by.

An example from mainnet: a wallet holding one 0.0097 ZEC note sees a transaction that pays
97.8815 and 152.128 ZEC to two outside addresses. Most of that ~250 ZEC came from inputs the
wallet does not own.

| | zecd | Bitcoin Core, same transaction |
|---|---|---|
| `listtransactions` entries | two `send`s, −97.8815 and −152.128 | the same |
| `listtransactions` `fee` | omitted | +249.9998 (all outputs minus the wallet's inputs) |
| `gettransaction` `amount` | **−0.0097** | −250.0095 |
| `gettransaction` `fee` | omitted | +249.9998 |

The entries match Bitcoin Core's; the fee and amount do not, and zecd's are the meaningful
ones. Core computes the fee from the wallet's inputs alone against every output, which for a
jointly funded transaction is meaningless and has the wrong sign, and then subtracts that "fee"
from the amount.

**To account correctly**, take each transaction's `gettransaction.amount` (plus its `fee`,
when present) or the wallet balance from `getbalance` / `getwalletinfo`, not a sum of
`listtransactions` amounts. To spot a partly funded transaction: it has no `fee`, and its
`listtransactions` entries (sends negative, receives positive) sum to well below its
`gettransaction.amount`. For an ordinary send the two agree.

## Full wallet activity: `z_listactivity`

`listtransactions`, `listsinceblock`, `gettransaction.details` and `z_listtransactions` are
**per-output** views: they skip outputs that are internal/change and therefore omit a
wallet-involved transaction entirely when all its recorded outputs are internal, or when the
wallet only recorded a spend. A common example is a legitimate transparent-to-shielded
self-shielding transaction that spends wallet funds and creates shielded outputs controlled by
the same wallet: the wallet inventory has the transaction and it may pay a nonzero fee, while
`gettransaction.amount` can be zero and legacy history can produce no entries. That is not a
claim that every omitted transaction is self-shielding; it is a property of the per-output
renderers.

`z_listactivity` is an additive, read-only zecd extension that starts from the same
transaction inventory (`v_transactions`, also counted by `getwalletinfo.txcount`) and returns
**one record per wallet-involved transaction**, with every recorded output nested under it. It
never modifies the legacy RPCs and requires no database migration.

### Call and options

```
z_listactivity ( count=10 from=0 includeWatchonly=false start_height=null end_height=null minconf=null )
```

- `count` / `from` (transaction-level offset): transaction-level paging, matching the history
  RPCs' argument strictness (negative `-8`, non-integer `-3`). `from` skips that many
  transactions from the newest end; the returned page is ordered oldest-to-newest. `count`
  counts transactions, not outputs, so a multi-output transaction cannot inflate or skip a
  page. `count=0` returns `[]`.
- `includeWatchonly`: accepted and type-checked for compatibility, then ignored. zecd's
  watch-only wallets are wallet-level (UFVK) wallets, not per-address watch-only entries; every
  transaction recorded by the selected wallet is included either way.
- `start_height` / `end_height`: inclusive lower and exclusive upper mined-height bounds.
  Unmined transactions are included only when `end_height` is omitted or null. An inverted range
  is `-8`; a non-integer height is `-3`; a negative/out-of-range height is `-8`.
- `minconf`: optional non-negative confirmation floor applied to the confirmation count this
  method reports (mined heights anchored to the wallet's fully-scanned height; pending is `0`;
  expired is `-1`). Omitted/null includes every status including expired; `minconf=0` includes
  pending and mined transactions but excludes expired; `minconf=1` and above require mined
  confirmations. Negative values are `-8`; non-integers are `-3`.

There is no account argument: the selected `/wallet/<name>` route (or default wallet) chooses
the account, and outputs are attributed to that account only. A database where an unscoped read
would span multiple accounts is refused with a wallet error (`-4`) rather than merging accounts
or attributing activity ambiguously.

If `[rpc] allowed_methods` is non-empty, add `"z_listactivity"` to that safelist or the method
is not reachable (the default empty safelist exposes it like the other RPCs). `zecd config
check` validates the method name against the registered surface.

Ordering is a total order: mined height (or a non-zero expiry height for unmined
transactions), then txid, with each transaction's outputs ordered by `(pool, output index)`.
Reorged-away transactions revert to unconfirmed (`status: "waiting"`, `confirmations: 0`, no
block fields) until re-mined, matching the other history RPCs.

### Response schema

All new monetary fields are exact base-10 integers in zatoshis. No floating-point amount is
used, and memos are never returned by this method.

| Field | Meaning |
|---|---|
| `txid` | Transaction id (display hex). One record per transaction. |
| `status` | `"mined"`, `"waiting"`, or `"expired"`. |
| `confirmations` | Confirmations anchored to the fully-scanned height; `0` pending; `-1` expired. |
| `blockhash`, `blockheight`, `blockindex`, `blocktime` | Present for mined transactions when known. |
| `expiryheight` | Present when the recorded expiry is non-zero. |
| `trusted` | Present for unmined transactions; the wallet-authored/trust heuristic used by legacy history. |
| `walletconflicts`, `time`, `timereceived` | Same conventions as legacy history (zecd tracks no conflict set). |
| `accountBalanceDeltaZat` | Signed exact net effect on the selected account, including the fee (negative for a spend, positive for a receipt, `-fee` for a pure self-transfer). |
| `totalSpentZat` | Recorded value of the account's outputs spent in the transaction (non-negative; may be partial if discovery is incomplete). |
| `totalReceivedZat` | Recorded value of the account's outputs received, including internal/change (non-negative; may be partial). |
| `feePaidZat` | Positive whole-transaction fee recorded by the wallet; omitted when unknown. It is not allocated between accounts and is not by itself proof this account funded it; the wallet view can record the public fee on a receive too. |
| `hasChange` | Wallet view flag: at least one received output was marked change. |
| `isShielding` | Wallet-view metadata from `v_transactions`: true when recorded spends are transparent, recorded receipts are shielded, at least one spend and receipt exist, and no non-change sent note is counted. False is not proof that the transaction did not enter a shielded pool. |
| `visibleOutputCount` | Number of nested outputs where `visibleInHistory` is true. `0` means legacy per-output history omits the transaction entirely. Counts outputs, not legacy send/receive entry pairs. |
| `outputs` | Every recorded output, including internal/change outputs; always an array (possibly empty). |
| `outputs[].pool` | `"transparent"`, `"sapling"`, `"orchard"`, `"ironwood"`, or `"unknown"`. |
| `outputs[].outindex` | Output index within that pool's bundle. |
| `outputs[].valueZat` | Exact positive output value in zatoshis. |
| `outputs[].address` | Recorded/single-receiver address when the wallet has one; omitted otherwise. |
| `outputs[].fromWallet` / `outputs[].toWallet` | Whether this scoped account sent and/or received this output (both are true for a self-send). |
| `outputs[].isChange` | Raw wallet change flag (`v_tx_outputs.is_change`). |
| `outputs[].recipientKeyScope` | Raw recipient key-scope code: `0` external, `1` internal, `2` ephemeral, `-1` foreign; absent/null when no linked receive address. |
| `outputs[].isInternal` | Same change/internal visibility rule legacy history filters on (key scope internal/imported/ephemeral, or the `is_change` fallback when no scope is recorded). |
| `outputs[].visibleInHistory` | Whether legacy per-output history would emit an entry for this output. |

`accountBalanceDeltaZat` already includes the whole-transaction fee: never subtract `feePaidZat`
from it a second time. Treat `feePaidZat` as the wallet-recorded whole-transaction fee, not as an
allocation between accounts. Do not use `totalSpentZat` or `totalReceivedZat` in a balance
identity without first establishing their semantics for the records being reconciled; discovery
can leave them partial.

`isShielding` is a wallet-view metadata flag copied from `v_transactions`; it is not a generic
label for every transaction entering a shielded pool and is not an intent inference. In the
wallet view it is true only when the recorded wallet-spent notes are transparent, all recorded
wallet-received notes are shielded, there is at least one recorded spend and received note, and
the view counts no non-change sent note (a sent note not linked to a change-marked received
output). It can therefore be true for internal-only activity with `visibleOutputCount: 0`, and
it can be false for explicit payment shapes such as the tested `z_sendmany`, `z_shieldcoinbase`,
and `z_mergetoaddress` flows that record a non-change sent payment into a shielded pool. Thus
`isShielding: false` is not proof that a transaction was not shielded, and `isShielding: true`
is the view's recorded classification, not a separate protocol label. Amounts, fees, empty
outputs, internal change, output counts, and omission from legacy history are not classification
evidence by themselves. Likewise, `visibleOutputCount: 0` and an empty `outputs` array are
legitimate activity and must not cause a transaction to be dropped from the inventory.

Completeness is **relative to the selected wallet database's recorded activity**. The method
does not prove recovery of all external wallet history, that the birth height is early enough,
that transparent address/gap coverage is complete, or that the viewing key covers every activity
the wallet ever had on chain. Do not add an exporter-side `complete_for_wallet` claim from this
response alone.

### Examples

An ordinary external receipt:

```json
[
  {
    "txid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "status": "mined",
    "confirmations": 41,
    "blockhash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "blockheight": 60,
    "blockindex": 1,
    "blocktime": 1700000000,
    "walletconflicts": [],
    "time": 1700000000,
    "timereceived": 1700000000,
    "accountBalanceDeltaZat": 150000000,
    "totalSpentZat": 0,
    "totalReceivedZat": 150000000,
    "hasChange": false,
    "isShielding": false,
    "visibleOutputCount": 1,
    "outputs": [
      {
        "pool": "transparent",
        "outindex": 0,
        "valueZat": 150000000,
        "address": "tmExampleReceiver",
        "fromWallet": false,
        "toWallet": true,
        "isChange": false,
        "recipientKeyScope": 0,
        "isInternal": false,
        "visibleInHistory": true
      }
    ]
  }
]
```

A transparent-to-shielded self-shielding transaction with no legacy visible entries. The
wallet spent 100010000 zatoshis of transparent value, received 100000000 zatoshis as internal
change, and paid a 10000-zatoshi fee; `accountBalanceDeltaZat` is `-10000` (legacy
`gettransaction.amount` adds the fee back and reports zero), `visibleOutputCount` is `0`, and
the transaction is nevertheless present. Here the wallet view's `isShielding` metadata is true;
that flag is not inferred from this shape:

```json
[
  {
    "txid": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "status": "mined",
    "confirmations": 12,
    "blockhash": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "blockheight": 100,
    "blockindex": 0,
    "blocktime": 1700000000,
    "expiryheight": 150,
    "walletconflicts": [],
    "time": 1700000000,
    "timereceived": 1700000000,
    "accountBalanceDeltaZat": -10000,
    "totalSpentZat": 100010000,
    "totalReceivedZat": 100000000,
    "feePaidZat": 10000,
    "hasChange": true,
    "isShielding": true,
    "visibleOutputCount": 0,
    "outputs": [
      {
        "pool": "orchard",
        "outindex": 0,
        "valueZat": 100000000,
        "address": "u1ExampleInternal",
        "fromWallet": true,
        "toWallet": true,
        "isChange": true,
        "recipientKeyScope": 1,
        "isInternal": true,
        "visibleInHistory": false
      }
    ]
  }
]
```

An explicit transparent-to-shielded payment, such as the tested `z_sendmany`,
`z_shieldcoinbase`, or `z_mergetoaddress` shapes, can enter a shielded pool and still report
`isShielding: false`; `visibleOutputCount` is `1` for its visible payment output. This is wallet
view metadata, not a statement that the transaction avoided shielded pools:

```json
[
  {
    "txid": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    "status": "mined",
    "confirmations": 8,
    "blockhash": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "blockheight": 110,
    "blockindex": 1,
    "blocktime": 1700000100,
    "expiryheight": 150,
    "walletconflicts": [],
    "time": 1700000100,
    "timereceived": 1700000100,
    "accountBalanceDeltaZat": -10000,
    "totalSpentZat": 150010000,
    "totalReceivedZat": 150000000,
    "feePaidZat": 10000,
    "hasChange": false,
    "isShielding": false,
    "visibleOutputCount": 1,
    "outputs": [
      {
        "pool": "orchard",
        "outindex": 0,
        "valueZat": 150000000,
        "fromWallet": true,
        "toWallet": true,
        "isChange": false,
        "recipientKeyScope": 0,
        "isInternal": false,
        "visibleInHistory": true
      }
    ]
  }
]
```

Pending and expired activity: both stay in the default response. A pending transaction has
`status: "waiting"`, `confirmations: 0`, `trusted` (true/false per the legacy heuristic), and no
block fields. An expired unmined transaction has `status: "expired"`, `confirmations: -1`,
`trusted: false`, and no block fields.

Pagination and filtering (newest-first cursor, oldest-first page):

```
z_listactivity 50 0 false 1000 2000 1
z_listactivity 50 50 false 1000 2000 1
```

The first call skips the newest 0 transactions and returns the newest 50 transactions mined in
`[1000, 2000)` with at least 1 confirmation, oldest-to-newest; the second returns the next
older 50. An empty wallet, an empty page, or a range with no matching transactions returns
`[]`. Future-only height ranges and `count=0` also return `[]`. Malformed parameters return
`-8` / `-3`, like the other history RPCs.

### Conformance validation

`scripts/conformance.py` has a full wire-format suite and an isolated target acceptance
mode. The full suite is for synthetic funded test wallets only: it may create addresses,
start send operations, and exercise encrypted-wallet/passphrase state flows. Do not point
it at a production or real wallet. Passing `--target-file` alone still runs that full suite
and is not a read-only acceptance path.

The isolated read-only wallet-specific path is:

```sh
python3 scripts/conformance.py --target-only --target-file /path/to/target.json
```

`--target-only` requires `--target-file` and rejects `--passphrase`. It runs only
`z_listactivity` / `z_listtransactions` target reconciliation plus read-only chain, wallet,
and balance snapshot checks, then returns. Its RPC allowlist is exactly `getwalletinfo`,
`getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getbalances`, `z_listactivity`,
and `z_listtransactions`; it never creates addresses, sends, changes wallet state, or runs
address, encryption, or other conformance sections. It validates the selected wallet and
stable chain/txcount/balance snapshot and does not retry if any of those change. Exit status
is 0 when all target-only checks pass, 1 for a failed/review-required target check (with no
unrelated sections run), and 2 for usage or fixture errors. Logs contain only counts,
field names, and scalar metadata, never addresses, memos, credentials, or whole activity
records.

## Reorgs

zecd follows chain reorgs automatically: the scanner detects the fork via a block-hash
continuity error, rewinds the wallet below it, and rescans the replacement chain. The first
rewind goes 10 blocks below the break. That is all an ordinary reorg needs, but the wallet
only learns of a fork one block at a time, at its own tip - it is never told how deep the
disagreement goes - so if the replacement chain still disagrees, the next rewind goes twice as
far, and so on until the scan comes back clean, at which point the distance resets to 10. A
deep rollback therefore costs a handful of round trips rather than one per ten blocks: an
1,835-block rollback takes about eight, where a fixed step took 62 and roughly ten minutes.

Transactions in reorged-away blocks revert to unconfirmed (`confirmations: 0`) until re-mined -
confirmation thresholds keep doing their job. Operator-visible consequences:

- **A `listsinceblock` cursor pointing at a reorged-away block returns `-5 Block not
  found`** (zecd keeps no stale-header history to walk back through, unlike bitcoind).
  Treat `-5` as "cursor invalid": re-baseline with a parameterless `listsinceblock`,
  process the result idempotently (dedupe by txid), and store the fresh `lastblock`.
  Poller logic should assume any tx below your confirmation threshold can be re-reported.
- Balances and `getblockcount` can dip while the rewound range rescans; `/status` shows
  `scanning` during the catch-up.

## Stuck sync: a repeating `sync error`

A healthy wallet's sync errors are transient (an upstream restart, a reorg racing a batch). The
pathological case is the **same** error repeating on every paced retry while the tip pulls away
(`/status` `scan_lag` growing, `/readyz` 503) - e.g.:

```
sync error: Wallet(PutBlocksCommitmentTree { pool: Sapling, block_range: ..., error: Insert(Conflict(...)) })
```

zecd diagnoses the two known causes and says so in the log:

- **Unsupported network upgrade (outdated zecd).** At every connect zecd compares the upgrades
  zebra reports (`getblockchaininfo.upgrades`/`consensus`) against the consensus branch IDs this
  build understands. A *pending* unknown upgrade logs a warning ahead of activation - update
  zecd before that height; an *active* one logs an error naming the upgrade, its branch ID and
  activation height, and each sync failure under it is attributed to it. The fix is updating to
  the latest zecd release; if you are already on the latest, report it at
  <https://forum.zcashcommunity.com>.
- **Corrupt wallet database.** If the upstream serves blocks fine but the wallet database keeps
  failing to apply them - the same apply-side error on 3+ consecutive passes, with no upgrade in
  play - the database itself is the suspect (restarts and version upgrades will re-hit it). The
  log points at the rebuild:

  ```sh
  zecd stop                                  # rescan refuses while the daemon holds the datadir
  zecd --datadir /var/lib/zecd rescan --wallet default   # --yes to skip the prompt
  # start the daemon again
  ```

  `rescan` deletes only the wallet database (and a legacy on-disk block cache, if one is
  present); `keys.toml` (seed, network,
  birthday, UFVK pin) is kept, so the next start rebuilds the account from the seed and rescans
  from the wallet birthday - all funds and history are re-derived from the chain (zecd persists
  nothing a from-seed restore couldn't rebuild). Budget the same sync time as a server restore;
  `/readyz` stays 503 until it catches up. For an encrypted wallet the rebuild starts at the
  first `walletpassphrase`; a watch-only wallet has no seed to rebuild from - recreate it with
  `zecd init --ufvk` instead.

## Shutdown and the send drain

`z_sendmany` returns an opid immediately and does the proving on a background task. A stop
signal arriving in that window used to discard the send: nothing had been broadcast, so no funds
were at risk, but the record of whether it happened was lost - on exactly the restart boundary
where the in-memory operation registry makes that hardest to reconstruct.

On shutdown the wallet now finishes what it has already accepted, bounded by `[spend]
shutdown_drain_secs` (default 60). Set it **below your supervisor's own stop timeout**, because
that is what actually bounds it:

| supervisor | default grace period | setting to raise |
|---|---|---|
| `docker stop` | 10s | `--time`, or compose's `stop_grace_period` |
| Kubernetes | 30s | `terminationGracePeriodSeconds` |
| systemd | 90s | `TimeoutStopSec` |

Killed mid-drain nothing is corrupted - a send that had not been stored is simply lost, as it
was before the drain existed - but the guarantee is silently gone, so raise the supervisor's
timeout to match or lower `shutdown_drain_secs`. `zecd config check` warns when the value
exceeds every common default. `0` disables the drain.

Operation status objects are in-memory and do not survive the restart either way; reconcile by
txid (`gettransaction`), not by opid.

## Upgrades

1. Check the config against the **new** binary before anything else, while the old one is
   still serving (the check is read-only and takes no datadir lock):

   ```sh
   ./zecd-new config check --conf /etc/zecd/zecd.toml
   ```

   zecd rejects unknown config keys, so a key the new build has not learned - or, on a
   rollback, one it has dropped - fails startup. This catches that offline, exits non-zero if
   the build would refuse the file, and prints the **effective** settings so you can diff the
   old and new binaries' output and see which defaults moved. Add `--strict` to fail on the
   warnings too.

   To see the defaults that moved, diff the effective configurations (stdout is the settings,
   stderr the verdict, so redirecting stderr leaves a clean comparison):

   ```sh
   diff <(./zecd-old config show --conf /etc/zecd/zecd.toml 2>/dev/null) \
        <(./zecd-new config show --conf /etc/zecd/zecd.toml 2>/dev/null)
   ```

   Anything that changed is a default this upgrade moves under you. To keep the old behaviour,
   pin it: `./zecd-old config show --conf /etc/zecd/zecd.toml > effective.toml` renders the
   current settings as TOML you can adopt as the config file, with the values now explicit
   rather than inherited. Re-add the credential lines by hand - they are redacted, deliberately.
2. `zecd stop` (or SIGINT) - graceful: in-flight requests finish, new ones get 503, and the
   wallet finishes any send it had already accepted (see **Shutdown and the send drain**).
3. Replace the binary / pull the new image.
4. Start. Wallet DB migrations run automatically at open; the first start after a big
   librustzcash bump can take longer.

Downgrades across DB migrations are not supported - snapshot the datadir first if you
need a rollback path (stop the daemon before copying). Run the same `config check` with the
older binary before rolling back to it.

## Mainnet checklist

- [ ] `zecd config check --conf <file>` clean against the binary being deployed (it
      resolves the file the way the daemon would and reports what it would refuse).
- [ ] `network = "main"` and `[rpc] password` set to a real secret (the daemon refuses
      to start with the `CHANGE-ME` placeholder).
- [ ] RPC bound to `127.0.0.1` or a private network; TLS/reverse proxy in front if it
      must cross a network boundary. **RPC credentials are spend authority** (see
      README → Security).
- [ ] Key custody chosen deliberately: for unattended sending, the age identity stored
      outside the datadir (secrets manager / separate mount / `ZECD_AGE_IDENTITY`); for
      human-operated wallets, `zecd init --encrypt` so spending requires a verified
      `walletpassphrase` with an enforced timeout.
- [ ] Mnemonic + birthday recorded offline; restore procedure tested on testnet.
- [ ] Local zebra full node configured (`server = "zebra"` or `zebra://host:port`);
      Docker images pinned to verified releases.
- [ ] `/readyz` wired into your orchestrator with a `startupProbe` covering initial
      sync; alerts on `upstream_down`.
