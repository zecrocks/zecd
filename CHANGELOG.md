# Changelog

All notable changes to zecd are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com), and this
project adheres to [Semantic Versioning](https://semver.org).

## [0.11.0] - 2026-12-23

The 0.11.0 line, first released as `0.11.0-rc1`. Everything below is relative to 0.10.0; the
release-candidate section that follows is kept for history.

NU8 support, on the Zakura Common 7.0 crates. NU8 activated on mainnet at block 3,685,000 on
2026-12-17. From that block 0.10.0 and earlier build transactions that upgraded nodes reject, so
every mainnet wallet needs this release to send. No configuration key, RPC or response shape
changed.

**Read before deploying.**
- Upgrade the node too: zebra 8.0.0 or zakura 1.10.0 or later. An older node (zebra 7.x,
  zebra 8.0.0-rc.1, zakura 1.9 and earlier) fell off the chain at activation, and zecd refuses it.
- The wallet database takes the 0.2 wallet crates' migrations on first start and does not open
  under 0.10.0 again. 0.11.0-rc1 wallets take further migrations and do not open under rc1 again.
  The migration of a large existing wallet has not been timed. Copy the wallet directory first if
  you might need to go back.
- A wallet that 0.11.0-rc1 ran against a zebra or zakura node is repaired on its first start: see
  the coinbase entry under Fixed. No rescan is needed.

### Added
- **NU8.** From mainnet block 3,685,000 and testnet block 4,726,000, transactions commit to the
  NU8 consensus branch id (`0x42e13092`). `getnetworkinfo.protocolversion` reports 170210 on
  mainnet and 170200 on testnet (ZIP 280), and `getblockchaininfo.upgrades` lists NU8. On
  regtest it is opt-in through `ZECD_REGTEST_NU8_HEIGHT`, which must be above
  `ZECD_REGTEST_NU7_HEIGHT`.

### Changed
- **Zakura Common 7.0.1-rc.3.** The crypto and protocol crates move from 5.4 to 7.0.1-rc.3, the
  wallet layer to `zakura-client-backend` 0.2.0-rc.9, `zakura-client-sqlite` 0.2.0-rc.10 and
  `zakura-pczt` 0.2.0-rc.8, and `zakura-zcash-script` to 0.0.4. 7.0 is the first family that
  schedules NU8. Viewing keys and addresses encode exactly as before, so `keys.toml` pins keep
  matching.
- **From NU8 a transaction with Sapling outputs spends only Sapling funds.** An Orchard-funded
  send to a Sapling address fails with `-4` rather than crossing pools. A newly issued default
  address leaves out its Sapling receiver where an Orchard one is available.
- **From NU8 `z_mergetoaddress` merges Sapling and Orchard-side notes in separate rounds**,
  because one transaction can no longer spend both. Sapling goes first, and the other side is
  counted in `remainingNotes` and `remainingShieldedValue`, so repeated calls still finish with
  one note.
- **The example compose stack runs zebra 8.0.1.** Its previous pin, 7.0.0, cannot follow NU8. The
  first start moves zebra's state database to a version 7.x cannot read.
- **The regtest tier runs against zebra 8.0.1 and zakura 1.10.2**, and a new test spends
  shielded and transparent funds received before NU8 after it activates.

### Fixed
- **A wallet with an older birthday syncs on mainnet again.** The scan takes the newest blocks
  first and then goes back to the birthday. zecd did not load the Ironwood tree's completed
  subtree roots, so once that tree had grown past its first few subtrees, going back failed with
  `SubtreeDiscontinuity { attempted_insertion_range: 0..1, .. }` on every pass, and a rescan
  stopped at the same block. Restores and watch-only imports from before about NU6.3 were
  affected, on every backend. A wallet stuck this way continues on its first start, with no
  rescan.
- **Transparent coinbase mined from NU8 on is recognised as coinbase.** Such a transaction no
  longer carries the input that marked it, so against a zebra or zakura node 0.11.0-rc1 counted it
  as spendable before it matured, and `z_shieldcoinbase` could not find it. Wallets on lightwalletd
  were not affected. On its first start 0.11.0 looks up the transparent receives mined since NU8 on
  the node, once, and corrects those that rc1 recorded wrongly.

### Security
- `RUSTSEC-2026-0620` (`curve25519-dalek` 4.1.3, reached through `age` 0.12) is accepted with a
  documented exception: the affected AVX-512 backend is compiled only by nightly toolchains,
  and every zecd build uses stable. `serde_json` moves to 1.0.157 for RUSTSEC-2026-0649, -0650
  and -0659.

## [0.11.0-rc1] - 2026-12-15

NU8 support, on the Zakura Common 7.0 crates. No configuration key, RPC or response shape
changed.

Take it before NU8 activates on mainnet at block 3,685,000, expected around 2026-12-17 03:20 to
03:35 UTC (the height is fixed; the time drifts with block production). From that block 0.10.0
builds transactions that upgraded nodes reject.

**Read before deploying.**
- Upgrade the node too: zebra 8.0.0 or zakura 1.10.0 or later. An older node (zebra 7.x,
  zebra 8.0.0-rc.1, zakura 1.9 and earlier) is flagged ahead of the mainnet height and refused
  from it, and it falls off the chain at activation.
- The wallet database takes the 0.2 wallet crates' migrations on first start and does not open
  under 0.10.0 again. The migration of a large existing wallet has not been timed. Copy the
  wallet directory first if you might need to go back.

### Added
- **NU8.** From mainnet block 3,685,000 and testnet block 4,726,000, transactions commit to the
  NU8 consensus branch id (`0x42e13092`). `getnetworkinfo.protocolversion` reports 170210 on
  mainnet and 170200 on testnet (ZIP 280), and `getblockchaininfo.upgrades` lists NU8. On
  regtest it is opt-in through `ZECD_REGTEST_NU8_HEIGHT`, which must be above
  `ZECD_REGTEST_NU7_HEIGHT`.

### Changed
- **Zakura Common 7.0.0-rc.1.** The crypto and protocol crates move from 5.4 to 7.0.0-rc.1, the
  wallet layer to `zakura-client-backend`/`zakura-client-sqlite`/`zakura-pczt` 0.2.0-rc.1, and
  `zakura-zcash-script` to 0.0.4-rc.1. 7.0 is the first family that schedules NU8. Viewing keys
  and addresses encode exactly as before, so `keys.toml` pins keep matching.
- **From NU8 a transaction with Sapling outputs spends only Sapling funds.** An Orchard-funded
  send to a Sapling address fails with `-4` rather than crossing pools. A newly issued default
  address leaves out its Sapling receiver where an Orchard one is available.
- **The regtest tier runs against zebra 8.0.0 and zakura 1.10.1**, and a new test spends
  shielded and transparent funds received before NU8 after it activates.

### Security
- `RUSTSEC-2026-0620` (`curve25519-dalek` 4.1.3, reached through `age` 0.12) is accepted with a
  documented exception: the affected AVX-512 backend is compiled only by nightly toolchains,
  and every zecd build uses stable. `serde_json` moves to 1.0.157 for RUSTSEC-2026-0649, -0650
  and -0659.

## [0.10.0] - 2026-11-24

The 0.10.0 line, released as `0.10.0-rc1`. Everything below is relative to 0.9.0; the
release-candidate section that follows is kept for history.

Faster cold sync and memo backfill for large wallets, on the Zakura Common 5.4 crates.

**Read before deploying.**
- The wallet database gains five migrations on first start, which 0.9.0 does not know: a data
  directory opened once by this release does not open under 0.9.0 again. Copy the wallet
  directory first if you might need to go back.
- No consensus rule, address or key encoding changes, and an existing wallet opens as before.

### Added
- **`[sync] enhance_pass_budget_secs`** (default 5), the longest one memo-backfill pass may run,
  and so the longest a send, `getnewaddress`, `sendrawtransaction` or `walletpassphrase` waits
  behind one. Each pass is sized from the measured cost of the one before it, between
  `enhance_concurrency` and 1,024 requests. Fetches still run `enhance_concurrency` at a time,
  so a public lightwalletd sees no more streams.
- **`enhance_totals` on `/status` splits a pass further**: `parse_ms`, `decrypt_ms`,
  `requests_db_ms`, `pass_tail_ms`, `sync_step_ms`, `loop_other_ms` and the current `pass_size`.
  `parse_ms` is carved out of `upstream_ms`, and `per_request_ms` now includes it.
- **`docs/OPERATIONS.md` explains history for a transaction the wallet only partly funded**: why
  `listtransactions` lists every output as a `send`, why `fee` is omitted, and how to account by
  `gettransaction.amount`.

### Changed
- **Zakura Common 5.4.** The crypto and protocol crates move from 4.0 to 5.4, the wallet layer to
  `zakura-client-backend`/`zakura-client-sqlite` 0.1.0-rc9.8 and `zakura-pczt` 0.1.0-rc9.1.
  `zcash_script` is now a `zakura-*` fork as well, and `zcash_encoding` moves to 0.5.
- **Pre-exposing a transparent window takes one wallet call per chunk.** With
  `[pools] transparent_initial_scan = 100000` on a fresh testnet wallet it fell
  from 144 s to 25 s. Chunking, progress logging and the resume cursor are unchanged.
- **A reorg near a young wallet's birthday recovers on the first attempt.** A rewind to the
  birthday anchor is now accepted, so a reorg right above the first scanned block rescans from
  the birthday instead of ending in `unrecoverable reorg`.
- **A scan skips accounts born after its range**, so a fleet shard with a late birthday no longer
  trial-decrypts the blocks before it.
- **A memo-backfill pass parses and trial-decrypts on the thread pool**, and only the stores run
  on the wallet's writer. The scan step between passes is skipped while the tip is unchanged,
  and the transparent address searches are read only once the backfill queue is empty.
- **The regtest tier runs against Zakura 1.8.8 and lightwalletd v0.6.1.** The operator minimum
  stays zakura 1.7.0.

### Fixed
- **Cold sync and memo backfill no longer slow down with a wallet's history**, the two known
  issues of 0.9.0. The wallet crates add indexes for the lookups that storing a block, a
  transparent output and a received note make, and the fee search for a stored transaction no
  longer re-reads every earlier one. On a testnet wallet of 116,000 transactions the memo
  backfill serviced about 117 transactions per second, 8 ms each, against 2 to 2.4 per second
  on 0.9.0, while the wallet caught up 108,000 blocks in the same run. `fetch_memos = false`
  and `readiness = "scanned"` stay available but are no longer needed as workarounds.
- **A restarted wallet reports its scanned height from the first RPC.** `getblockcount` answered
  0, and `getbestblockhash` had nothing, until the wallet reconnected to its node. The status is
  now seeded from the wallet database; the wallet still reads as scanning until it has the tip.

### Security
- `RUSTSEC-2026-0459` (bundled SQLite, `libsqlite3-sys` 0.35) is accepted with a documented
  exception: it needs a crafted database and `-wal` pair, and zecd opens only database files it
  creates under its own datadir. The fix needs rusqlite 0.41, which the wallet crates do not
  allow yet.

## [0.10.0-rc1] - 2026-11-23

Faster cold sync and memo backfill for large wallets, on the Zakura Common 5.4 crates.

**Read before deploying.**
- The wallet database gains five migrations on first start, which 0.9.0 does not know: a data
  directory opened once by this release does not open under 0.9.0 again. Copy the wallet
  directory first if you might need to go back.
- No consensus rule, address or key encoding changes, and an existing wallet opens as before.

### Added
- **`[sync] enhance_pass_budget_secs`** (default 5), the longest one memo-backfill pass may run,
  and so the longest a send, `getnewaddress`, `sendrawtransaction` or `walletpassphrase` waits
  behind one. Each pass is sized from the measured cost of the one before it, between
  `enhance_concurrency` and 1,024 requests. Fetches still run `enhance_concurrency` at a time,
  so a public lightwalletd sees no more streams.
- **`enhance_totals` on `/status` splits a pass further**: `parse_ms`, `decrypt_ms`,
  `requests_db_ms`, `pass_tail_ms`, `sync_step_ms`, `loop_other_ms` and the current `pass_size`.
  `parse_ms` is carved out of `upstream_ms`, and `per_request_ms` now includes it.
- **`docs/OPERATIONS.md` explains history for a transaction the wallet only partly funded**: why
  `listtransactions` lists every output as a `send`, why `fee` is omitted, and how to account by
  `gettransaction.amount`.

### Changed
- **Zakura Common 5.4.** The crypto and protocol crates move from 4.0 to 5.4, the wallet layer to
  `zakura-client-backend`/`zakura-client-sqlite` 0.1.0-rc9.8 and `zakura-pczt` 0.1.0-rc9.1.
  `zcash_script` is now a `zakura-*` fork as well, and `zcash_encoding` moves to 0.5.
- **Pre-exposing a transparent window takes one wallet call per chunk.** With
  `[pools] transparent_initial_scan = 100000` on a fresh testnet wallet it fell
  from 144 s to 25 s. Chunking, progress logging and the resume cursor are unchanged.
- **A reorg near a young wallet's birthday recovers on the first attempt.** A rewind to the
  birthday anchor is now accepted, so a reorg right above the first scanned block rescans from
  the birthday instead of ending in `unrecoverable reorg`.
- **A scan skips accounts born after its range**, so a fleet shard with a late birthday no longer
  trial-decrypts the blocks before it.
- **A memo-backfill pass parses and trial-decrypts on the thread pool**, and only the stores run
  on the wallet's writer. The scan step between passes is skipped while the tip is unchanged,
  and the transparent address searches are read only once the backfill queue is empty.
- **The regtest tier runs against Zakura 1.8.8 and lightwalletd v0.6.1.** The operator minimum
  stays zakura 1.7.0.

### Fixed
- **Cold sync and memo backfill no longer slow down with a wallet's history**, the two known
  issues of 0.9.0. The wallet crates add indexes for the lookups that storing a block, a
  transparent output and a received note make, and the fee search for a stored transaction no
  longer re-reads every earlier one. On a testnet wallet of 116,000 transactions the memo
  backfill serviced about 117 transactions per second, 8 ms each, against 2 to 2.4 per second
  on 0.9.0, while the wallet caught up 108,000 blocks in the same run. `fetch_memos = false`
  and `readiness = "scanned"` stay available but are no longer needed as workarounds.
- **A restarted wallet reports its scanned height from the first RPC.** `getblockcount` answered
  0, and `getbestblockhash` had nothing, until the wallet reconnected to its node. The status is
  now seeded from the wallet database; the wallet still reads as scanning until it has the tip.

### Security
- `RUSTSEC-2026-0459` (bundled SQLite, `libsqlite3-sys` 0.35) is accepted with a documented
  exception: it needs a crafted database and `-wal` pair, and zecd opens only database files it
  creates under its own datadir. The fix needs rusqlite 0.41, which the wallet crates do not
  allow yet.

## [0.9.0] - 2026-10-27

The 0.9.0 line, released as `0.9.0-rc1` through `0.9.0-rc5`. Everything below is relative to
0.8.2; the release-candidate sections that follow are kept for history.

NU7 support on mainnet and testnet, on the Zakura Common 4.0 crates.

**Read before deploying.**
- NU7 activates on mainnet at block 3,543,405 (ZIP 259, expected around 2026-11-05) and has been
  active on testnet since block 4,465,026. From activation, 0.8.x builds transactions that
  upgraded nodes reject. Every deployment needs this release, and a node that follows NU7
  (zebra 7.0.0 or zakura 1.7.0), before then.
- The wallet database migrates on first start, and 0.8.x cannot open the result. Going back means
  `zecd rescan` with the older binary. Copy the data directory first if you might need to.
- A send made while the wallet is more than 100 blocks behind the tip now fails at once with
  `-10` instead of waiting for the scan.
- The wallet's own change becomes spendable at its 4th confirmation by default, not its 3rd.
- A node that never adopted an upgrade this build follows is refused once the upgrade is in
  force. A mainnet node still on zebra 6.x is warned about now.
- Building from source requires Rust 1.97; binary and package users are unaffected.

### Added
- **NU7.** Transactions from the activation block on commit to the NU7 consensus branch id
  (`0x77190AD9`) and stay on the V6 format NU6.3 introduced. On regtest the height comes from
  `ZECD_REGTEST_NU7_HEIGHT`, which must be above `ZECD_REGTEST_NU63_HEIGHT`.
- **`[spend] max_send_catchup_blocks`** (default 100, `0` = unbounded). Every send first scans the
  wallet up to the chain tip, which on a wallet still restoring was the whole remaining scan, run
  while the caller waited. Past this lag a send, `z_shieldcoinbase` or `z_mergetoaddress` fails
  at once with `-10`, naming the scanned height and the tip. Balance and history reads are not
  gated. A wallet whose sync has halted refuses sends.
- **A warning when the upstream schedules an upgrade at a different height.** The outdated-build
  check compared only consensus branch ids, so it missed an upgrade this build knows but
  schedules elsewhere. zecd now logs it at connect (an error once it activates), and
  `zecd chain-info` shows both heights. Scanning is unaffected.
- **A node that did not upgrade is refused rather than followed.** Such a node stays on the old
  rules at the activation height, and from there its chain is a fork. Before the height zecd
  warns at connect, read from the node's upgrade map. From the height on the wallet does not
  scan past the fork: `/readyz` answers 503 with reason `upstream_not_upgraded`, `/status`
  (`upstream_refusal`) and `getblockchaininfo.warnings` carry the explanation, and the
  connection is retried until the node is upgraded. In light mode there is no advance warning;
  the fork is caught at the first block past the height. `zecd chain-info` reports
  `upstream_not_upgraded`, with `usable: false` and a nonzero exit once it is active.
- **`getblockchaininfo` reports zcashd's `upgrades` and `consensus` objects** from this build's
  schedule, identically on both backends. `warnings`, previously always empty, carries the reason
  when the wallet refuses its upstream.
- **ZIP 218's shielded budget is enforced before proving.** From NU7 a transaction may carry at
  most 330 shielded actions, spends and outputs (300 Sapling). A send over it fails with `-8`, and
  `z_mergetoaddress` truncates its selection to fit. At the default `orchard_action_limit` and
  `max_tx_bytes` it never binds.

### Changed
- **Zakura Common 4.0.** The crypto and protocol crates move from 1.0.0 to 4.0, the wallet layer
  to `zakura-client-backend`/`zakura-client-sqlite` 0.1.0-rc9.3 and `zakura-pczt` 0.1.0-rc9.
  `zcash_protocol`, `zcash_address`, `zcash_transparent`, `zip321` and `zcash_note_encryption` are
  now `zakura-*` forks as well.
- **Transactions built past NU7 expire 120 blocks after their target height** (about 50 minutes
  at NU7's 25-second blocks, as 40 blocks was before). Pre-NU7 transactions are unchanged.
- **The wallet's own outputs become spendable one block later.** The spend anchor now sits
  `trusted_confirmations` blocks behind the tip itself, so change moves from `untrusted_pending`
  to `trusted` at its 4th confirmation by default. Balance totals are unchanged.
- **A send the chain moved under fails with `-4`.** If an upgrade activates or the expiry passes
  between proposing and building, nothing is stored or broadcast, and sending again builds
  against the new tip.
- **Pre-NU6.3 shielded sends are no longer possible.** The wallet stack removed proving under the
  older Orchard circuits, so one cached proving key replaces two. Both public networks are past
  NU6.3; a regtest chain needs `ZECD_REGTEST_NU63_HEIGHT` to send.
- **zebra 7's address-index limit is handled.** zebra 7 refuses a `getaddresstxids` query that
  matches more than 100,000 transactions. zecd halves the height range until each piece fits, and
  batches addresses at 10,000 per request.
- **lightwalletd 0.5.4 and later need no capability assertion.** They advertise transparent data
  in compact blocks, so `[backend] assume_transparent_in_compact_blocks` is needed only for
  0.5.0-0.5.3.
- **The deploy example runs zebra 7.0.0 on both networks.** zebra 7 migrates its state database on
  first start; going back to 6.x needs a full resync.
- **The amd64 image takes its allocator from StageX's libc** instead of the `mimalloc-secure`
  feature, which StageX's musl now provides itself. The arm64 image keeps the feature.

### Fixed
- **`listunspent` could label a Sapling note as Ironwood**, and give it the other note's address,
  when a transaction had a Sapling output and an Ironwood action at the same index.
- **`getnetworkinfo.protocolversion` was fixed at 170100** (NU5). It now reports the version of
  the newest upgrade this build schedules: 170190 on mainnet, 170180 on testnet.
- **History RPCs failed after a reorg dropped a received transaction for good.** When a reorg
  un-mines a received transaction and the new chain never includes it, its expiry stays unknown,
  and zecd read the resulting NULL `expired_unmined` as a boolean. One such transaction made
  `listtransactions`, `listsinceblock`, `gettransaction` on it, and
  `listreceivedbyaddress`/`getreceivedbyaddress` fail with `-1`. Balances were never affected.
  Such a transaction now reads as unconfirmed until 120 blocks after the height it was first
  seen at, then as expired (`confirmations: -1`, and `abandoned: true` on any send entry).
- **Transparent spend searches re-ran on every block.** Under `[sync] fetch_memos = true` the
  wallet queued an address-index lookup for every unspent transparent output each time the tip
  moved, and counted them in `pending_enhancements`, so its backlog never settled at zero. The
  block scan already finds those spends on both backends, so the searches are no longer serviced
  or counted. Ephemeral-address checks still are.
- The `-8` message for a send over `[spend] max_tx_bytes` no longer contains runs of spaces.
- **`zecd example-config` omitted several keys.** `[backend] rfc1918_is_local` and
  `allow_remote_cleartext`, `[rpc] work_queue` and the `[log]` section are now documented in it.

### Security
- **TLS to a lightwalletd no longer trusts the distrusted emSign intermediates.**
  `rustls-webpki` 0.103.16 (RUSTSEC-2026-0382) and `webpki-roots` 1.0.10 or later
  (RUSTSEC-2026-0381). `rustls` 0.23.46 fixes RUSTSEC-2026-0346 to -0349. Full mode, plaintext to
  a local node, is unaffected.
- `tokio` 1.53.3 (RUSTSEC-2026-0386).
- `RUSTSEC-2026-0387` (`crypto-bigint` 0.5.5) is accepted with a documented exception: it is
  reached only through `age`'s P-256 tag recipients, which zecd never uses, and no `age` release
  avoids it yet.

### Known issues
- **Cold-sync time for a large wallet grows with the chain.** The per-block cost of a
  from-birthday sync keeps rising over a long history, because a query in the wallet crates lacks
  an index. 0.8.x behaves the same.
- **A large wallet's memo backfill can take many hours**, holding `readiness = "synced"` back.
  Under `fetch_memos = true` every received transaction is fetched once to read its memo, and
  storing it costs time that grows with the wallet's history: about 379 ms per transaction on a
  testnet wallet with 111,000 to backfill. 0.8.x behaves the same. A deployment that does not read
  memos can set `fetch_memos = false`; one that does can use `readiness = "scanned"` and read
  history up to `getwalletinfo.enhanced_through`.

## [0.9.0-rc5] - 2026-10-27

Fixes history RPCs failing after a reorg drops a received transaction.

### Fixed
- **History RPCs failed after a reorg dropped a received transaction for good.** When a reorg
  un-mines a received transaction and the new chain never includes it, its expiry stays unknown,
  and zecd read the resulting NULL `expired_unmined` as a boolean. One such transaction made
  `listtransactions`, `listsinceblock`, `gettransaction` on it, and
  `listreceivedbyaddress`/`getreceivedbyaddress` fail with `-1`. 0.8.x behaves the same.
  Balances were never affected. Such a transaction now reads as unconfirmed until 120 blocks
  after the height it was first seen at, then as expired (`confirmations: -1`, and
  `abandoned: true` on any send entry).

## [0.9.0-rc4] - 2026-10-26

Refuses a node that missed NU7, and stops a per-block lookup loop on transparent-heavy wallets.

**Read before deploying.** A node that never adopted an upgrade this build follows is refused once
the upgrade is in force. A mainnet node still on zebra 6.x is warned about now.

### Added
- **A node that did not upgrade is refused rather than followed.** The outdated-build check only
  looked at upgrades the node knows and this build does not. It now also catches an upgrade this
  build activates that the node never adopted: such a node stays on the old rules at the
  activation height, and from there its chain is a fork. Before the height zecd warns at connect,
  read from the node's upgrade map. From the height on the wallet does not scan past the fork:
  `/readyz` answers 503 with reason `upstream_not_upgraded`, `/status` (`upstream_refusal`) and
  `getblockchaininfo.warnings` carry the explanation, and the connection is retried until the
  node is upgraded. In light mode there is no advance warning; the fork is caught at the first
  block past the height. `zecd chain-info` reports `upstream_not_upgraded`, with `usable: false`
  and a nonzero exit once it is active.
- **`getblockchaininfo` reports zcashd's `upgrades` and `consensus` objects** from this build's
  schedule, identically on both backends. `warnings`, previously always empty, carries the reason
  when the wallet refuses its upstream.

### Fixed
- **Transparent spend searches re-ran on every block.** Under `[sync] fetch_memos = true` the
  wallet queued an address-index lookup for every unspent transparent output each time the tip
  moved, and counted them in `pending_enhancements`, so its backlog never settled at zero. The
  block scan already finds those spends on both backends, so the searches are no longer serviced
  or counted. Ephemeral-address checks still are. 0.8.x behaves the same.

### Known issues
- **Cold-sync time for a large wallet grows with the chain.** The per-block cost of a
  from-birthday sync keeps rising over a long history, because a query in the wallet crates lacks
  an index. 0.8.x behaves the same.
- **A large wallet's memo backfill can take many hours**, holding `readiness = "synced"` back.
  Under `fetch_memos = true` every received transaction is fetched once to read its memo, and
  storing it costs time that grows with the wallet's history: about 379 ms per transaction on a
  testnet wallet with 111,000 to backfill. 0.8.x behaves the same. A deployment that does not read
  memos can set `fetch_memos = false`; one that does can use `readiness = "scanned"` and read
  history up to `getwalletinfo.enhanced_through`.

### Security
- `RUSTSEC-2026-0387` (`crypto-bigint` 0.5.5) is accepted with a documented exception: it is
  reached only through `age`'s P-256 tag recipients, which zecd never uses, and no `age` release
  avoids it yet.

## [0.9.0-rc3] - 2026-10-23

Mainnet NU7 support, on the Zakura Common 4.0 crates.

**Read before deploying.**
- NU7 activates on mainnet at block 3,543,405 (ZIP 259, expected around 2026-11-05). From that
  block, earlier releases build transactions that upgraded nodes reject. Every mainnet deployment
  needs a release with this height, and a node that follows NU7 (zebra 7.0.0 or zakura 1.7.0),
  before then.
- The wallet database gains 18 migrations on first start, which rc2 does not know. Going back
  means `zecd rescan` with the older binary. Copy the data directory first if you might need to.
- The minimum Rust version is now 1.97.

### Added
- **Mainnet NU7 at block 3,543,405.** The crypto and protocol crates move from Zakura Common 2.2
  to 4.0, the wallet layer to `zakura-client-backend`/`zakura-client-sqlite` 0.1.0-rc9.3 and
  `zakura-pczt` 0.1.0-rc9. `zcash_note_encryption` is now a `zakura-*` fork too.
- **A warning when the upstream schedules an upgrade at a different height.** The outdated-build
  check compared only consensus branch ids, so it missed an upgrade this build knows but
  schedules elsewhere: mainnet NU7 on an older build. zecd now logs it at connect (an error once
  it activates), and `zecd chain-info` shows both heights. Scanning is unaffected.
- **ZIP 218's shielded budget is enforced before proving.** From NU7 a transaction may carry at
  most 330 shielded actions, spends and outputs (300 Sapling). A send over it fails with `-8`, and
  `z_mergetoaddress` truncates its selection to fit. At the default `orchard_action_limit` and
  `max_tx_bytes` it never binds.

### Changed
- **Transactions built past NU7 expire 120 blocks after their target height** (about 50 minutes
  at NU7's 25-second blocks, as 40 blocks was before). Pre-NU7 transactions are unchanged, and
  `listunspent minconf=0` and the rebroadcast set apply the same rule to a transaction whose
  expiry they do not know.
- **The wallet's own outputs become spendable one block later.** The spend anchor now sits
  `trusted_confirmations` blocks behind the tip itself, so change moves from `untrusted_pending`
  to `trusted` at its 4th confirmation by default, not its 3rd. Balance totals are unchanged.
- **A send the chain moved under fails with `-4`.** If an upgrade activates or the expiry passes
  between proposing and building, nothing is stored or broadcast, and sending again builds
  against the new tip.
- **Pre-NU6.3 shielded sends are no longer possible.** The wallet stack removed proving under the
  older Orchard circuits, so one cached proving key replaces two. Both public networks are past
  NU6.3; a regtest chain now needs `ZECD_REGTEST_NU63_HEIGHT` to send.
- **zebra 7's address-index limit is handled.** zebra 7 refuses a `getaddresstxids` query that
  matches more than 100,000 transactions. zecd halves the height range until each piece fits, and
  batches addresses at 10,000 per request.
- **lightwalletd 0.5.4 and later need no capability assertion.** They advertise transparent data
  in compact blocks, so `[backend] assume_transparent_in_compact_blocks` is needed only for
  0.5.0-0.5.3.
- **The deploy example runs zebra 7.0.0 on both networks.** zebra 6.x cannot follow testnet past
  block 4,465,026, nor mainnet past 3,543,405. zebra 7 migrates its state database on first start;
  going back to 6.x needs a full resync.
- **The amd64 image takes its allocator from StageX's libc.** StageX's musl now ships hardened
  mimalloc as `malloc`, so building the `mimalloc-secure` feature in as well linked two copies
  and crashed the binary at startup. The arm64 image keeps the feature. Images build with Rust
  1.97.1.

### Fixed
- **`listunspent` could label a Sapling note as Ironwood**, and give it the other note's address,
  when a transaction had a Sapling output and an Ironwood action at the same index.
- **`getnetworkinfo.protocolversion` was fixed at 170100** (NU5). It now reports the version of
  the newest upgrade this build schedules: 170190 on mainnet, 170180 on testnet.
- The `-8` message for a send over `[spend] max_tx_bytes` no longer contains runs of spaces.

### Security
- **TLS to a lightwalletd no longer trusts the distrusted emSign intermediates.**
  `rustls-webpki` 0.103.16 (RUSTSEC-2026-0382) and `webpki-roots` 1.0.10 or later
  (RUSTSEC-2026-0381). `rustls` 0.23.46 fixes RUSTSEC-2026-0346 to -0349. Full mode, plaintext to
  a local node, is unaffected.
- `tokio` 1.53.3 (RUSTSEC-2026-0386).

## [0.9.0-rc2] - 2026-10-12

Six fixes over rc1, and one new configuration key. Five of the fixes also shipped in 0.8.2.

**Read before deploying.** A node whose RPC password is empty, or that has an `[rpc] auth` line
minted for the empty password, now refuses to start; set a password first. And a send made while
the wallet is more than 100 blocks behind the tip now fails at once with `-10` instead of waiting
for the scan.

### Added
- **`[spend] max_send_catchup_blocks`** (default 100, `0` = unbounded). Every send first scans
  the wallet up to the chain tip, and on a wallet still restoring that was the whole remaining
  scan, run while the caller waited and every other send queued behind it. Past this lag a send,
  `z_shieldcoinbase` or `z_mergetoaddress` fails at once with `-10`, naming the scanned height and
  the tip; retry once `waitforsync` reports the wallet caught up. Balance and history reads are
  not gated. A wallet whose sync has halted now refuses sends.

### Security
- **An empty RPC password was a working login.** An empty `[rpc]` password, typically a
  `password_file` that exists but was never filled in, made `user:` a valid login with spend
  authority, and because a password counted as set, no cookie was written either. An
  `[rpc] auth` line minted for the empty password admitted the same login. The daemon and
  `zecd config check` now refuse both, and `zecd rpcauth <user> ""` refuses to mint such a line.
- **An explicit shielded `fromaddress` could spend from pools it cannot hold.** `z_sendmany`
  treated any wallet-owned shielded or unified `fromaddress` as the whole account, so a send
  from a Sapling address could spend Orchard and Ironwood notes. An explicit source now funds
  only the pools its receivers can hold: a Sapling address or Sapling-only UA spends Sapling, an
  Orchard-only UA spends Orchard and Ironwood, and a UA with both keeps every shielded pool. A
  shortfall returns `-6` rather than drawing on another pool. `z_mergetoaddress` follows the
  same rule.

### Fixed
- **Retrying a send to a TEX address paid twice.** A TEX recipient produces a two-step
  proposal. Some sends built and stored both transactions before failing with
  "multi-transaction proposals are not supported", and the rebroadcast loop then broadcast
  them anyway. Every send RPC now rejects a TEX recipient with `-8` before building, and any
  proposal of more than one step is refused before anything is stored.
- **Verbose `getrawtransaction` showed no shielded outputs for post-NU6.3 sends.** Only the
  `orchard` section was rendered, while payment and change ride the Ironwood bundle. v6
  transactions now carry an `ironwood` section in the same shape as `orchard`.
- **Light mode recorded coinbase outputs as ordinary receives.** With transparent enabled, a
  light-mode wallet that mined to itself could spend immature coinbase, and
  `z_shieldcoinbase` could not see it. The lightwalletd backend now marks coinbase outputs
  and stores the coinbase transaction, as the zebra backend does.
- **`zecd example-config` omitted several keys.** `[backend] rfc1918_is_local` and
  `allow_remote_cleartext`, `[rpc] work_queue` and the `[log]` section are now documented in it.

## [0.9.0-rc1] - 2026-10-02

NU7 support, which needed the Zakura Common 2.x crates. No configuration key, RPC or response
shape changed.

Take it if you run zecd on testnet: NU7 activates there at block 4,465,026, and from that block
0.8.1 builds transactions that upgraded nodes reject. Mainnet has no NU7 height yet.

**Read before deploying.** The wallet database gains two migrations on first start, which 0.8.1
does not know. Copy the data directory first if you might need to go back.

### Added
- **NU7.** From testnet block 4,465,026, transactions commit to the NU7 consensus branch id
  (`0x77190AD9`) and stay on the V6 format NU6.3 introduced. NU7 is compiled in and activated by
  height, as NU6.3 was. On regtest it is opt-in through `ZECD_REGTEST_NU7_HEIGHT`, which must be
  above `ZECD_REGTEST_NU63_HEIGHT`.

### Changed
- **Zakura Common 2.2.** The cryptography and protocol crates move from 1.0.0 to 2.2, and
  `zcash_protocol`, `zcash_address`, `zcash_transparent` and `zip321` are now `zakura-*` forks
  as well. The wallet layer moves to `zakura-client-backend`/`zakura-client-sqlite` 0.1.0-rc7
  and `zakura-pczt` 0.1.0-rc4. The minimum Rust version stays 1.91.
- **The enhancement drain reads the wallet layer's split work queues.** rc7 hands out status
  lookups, payload fetches and transparent-history searches separately. zecd merges them and
  services them as before, so the backlog count, `/readyz` and `[sync] fetch_memos` behave as
  they did.

## [0.8.1] - 2026-09-27

One fix, no new features, no configuration key or response shape moved. A drop-in upgrade from
0.8.0.

Take it if any wallet you run holds Orchard-pool notes: on 0.8.0 it cannot spend them. That
covers notes received before NU6.3 activated (mainnet block 3,428,143) and change that older
software still creates in the Orchard pool after it.

### Fixed
- **Spending an Orchard-pool note after NU6.3 failed.** Any send that spent a legacy Orchard
  note, however recently the note was received, failed with `Orchard proof generation failed:
  Prover(ProofFailed(InvalidInstances))` and broadcast nothing. From NU6.3 the Orchard pool is on
  protocol V3, whose bundles must disable cross-address transfers, and only the post-NU6.3
  circuit constrains that flag; the PCZT send path proved the Orchard bundle with the NU6.2 key
  regardless. It now proves, and verifies, under the circuit the transaction's consensus branch
  names, as the fused builder already did, so sends that go through it (Sapling spends,
  transparent sources, `z_shieldcoinbase`, `z_mergetoaddress`) were never affected. A new regtest
  funds a wallet before activation and spends after it; nothing in the tier held an Orchard-pool
  note across activation before.

## [0.8.0] - 2026-09-21

The 0.8.0 line, released as `0.8.0-rc1` through `0.8.0-rc3`. Everything below is relative to
0.7.0; the release-candidate sections that follow are kept for history. Nothing lands here that
was in no candidate.

A feature release with three independent headlines. One daemon can now monitor a large number
of watch-only wallets without paying for a full wallet stack per key. The Zcash cryptography
crates are the Zakura Common forks, which prove an Orchard send about four times faster. And a
full node is no longer the slowest way to sync: on a 238,000-block testnet restore against a
node on loopback, a from-seed scan went from 803 s to 152 s, where a lightwalletd across the
internet had served the same wallet in 214 s.

**Read before deploying.** Building from source now requires **Rust 1.91**, where 0.7.0 needed
1.88; binary and package users are unaffected. The block cache moved into memory, so an existing
data directory migrates on first start and `zecd rescan` removes the old `blocks/` and
`blockmeta.sqlite`. And a send that draws pre-NU6.3 Orchard notes into Ironwood outputs is now
counted against `[spend] orchard_action_limit` as the prover actually counts it, so a send 0.7.0
accepted can be refused; raise the cap on SIGHUP or consolidate first.

The fleet is experimental, off unless `[fleet] enabled = true`, and its manifest format, its
`[fleet]` keys and its wallet-management RPCs may change in a patch release. Upgrading from an
0.8.0 candidate rather than from 0.7.0, read the rc2 section: its fleet directories moved with
no migration performed.

Every other configuration key and response shape from 0.7.0 still resolves as it did, and every
new option defaults to the previous behaviour. If you run 0.7.1 through 0.7.3, all of their
fixes are here.

### Added
- **A fleet of watch-only wallets in one daemon**, sharing a shard - one database, one actor,
  one scan pass, one tree set - so a block is fetched once and trial-decrypted once against
  every key in it, with `createwallet`, `loadwallet`, `unloadwallet` and `listwalletdir` to grow
  one without a restart. Off by default. See the rc1 and rc2 sections.
- **`[backend] proxy`**, routing every connection zecd makes through a SOCKS5 proxy, most
  usefully Tor. The proxy resolves the destination, so no DNS leaves the machine and a `.onion`
  upstream works.
- **Sync tuning and observability:** `[sync] writer_cache_mib`, `[sync] enhance_concurrency`,
  `[sync] fetch_memos`, and a per-phase split of where sync time goes on `/status`.
- **Send bounds:** `[spend] max_tx_bytes`, refusing at plan time a transaction too large for
  nodes to relay, and `[spend] shutdown_drain_secs`. Both `max_tx_bytes` and
  `orchard_action_limit` reload on SIGHUP.
- **`z_listunifiedreceivers`** and **`z_validateaddress`**, `ANY_SAPLING` / `ANY_ORCHARD` as
  `z_sendmany` funding sources, **`diversifier_index` on received history entries and on
  `getaddressinfo`**, `[spend] trust_own_transactions`, and `import_error` / `imported` on the
  fleet's readiness surfaces. Each is described in the candidate section that introduced it.

### Changed
- **The Zcash stack is the Zakura Common forks of librustzcash**, published on crates.io. They
  keep librustzcash's API, so this is a dependency rename and no code in zecd moved to meet it.
  Proving falls from about 840 ms per Orchard action to about 200, a one-input `sendtoaddress`
  from about 3.5 s to about 0.66 s, and startup key generation from 3.45 s to 0.38 s. The wallet
  layer is on release-candidate version numbers, which is the cost to weigh.
  `docs/ZAKURA_COMMON_BENCHMARK.md` carries the measurements and the method.
- **Sync is between three and five times faster against a full node.** A node's block stream
  keeps 32 blocks in flight where it issued them one at a time, the next range downloads while
  the current one scans, the block cache is in memory rather than one file per block, and the
  memo drain fetches concurrently and commits once per pass. Calls to a full node are capped at
  64 in flight, since concurrency helps a light backend and hurts a node.
- **One upstream connection serves every wallet**, collapsing the dial, the mempool
  subscription, the subtree roots and the chain tip to one each where each wallet actor used to
  own its own.
- **Incoming history names the receiver an output actually paid**, so a payer and a payee print
  the same string for one output. Byte-identical under the default Orchard-only configuration.
- **A watch-only wallet builds no Sapling prover**, and the Orchard proving keys are not warmed
  when no wallet can spend.
- **`unloadwallet` refuses what it cannot honor and reports what it did not do**, and
  **configured passwords are redacted in debug output** and kept out of the upstream connection
  key. Nothing shipped printed either, so nothing leaked.
- Every read that reports a wallet's own money, history or addresses now names the account it
  means. At one account per database, which is every wallet outside a fleet, this is a
  behavioural no-op.

### Security
- **rustls updated past RUSTSEC-2026-0285.** A patch release under the same license terms. Also
  released as 0.7.3.

### Fixed
- **Per-address reads returned zero after a from-seed restore or `zecd rescan`.**
  `getreceivedbyaddress` answered `0.00000000` for the wallet's own `getnewaddress` address, and
  `listreceivedbyaddress` and `z_listtransactions` reported those funds under an address zecd
  will not derive. Balances stayed correct throughout, so only per-address reconciliation could
  see it. Matching is now by diversifier index rather than by the recorded string. Also released
  as 0.7.3.
- **A newly created fleet wallet could report its shard-mates' money, history and addresses as
  its own** during the window before its import ran. A member without an account now matches no
  row.
- **`[spend] orchard_action_limit` under-counted a two-bundle send by up to half**, so a send
  the cap exists to bound could prove twice the memory and time it allowed. The cap now counts
  per bundle and sums, as the builder does.
- **A wallet's payment to its own address was reported unconfirmed for ten blocks rather than
  three.**
- **`gettransaction` and `listtransactions` cost O(history)**, and **a busy read RPC could make
  `/status` and `/readyz` time out for minutes** while `/healthz` kept answering. Both also
  released as 0.7.2.
- **Two HTTP/2 failures on long block downloads**: a client-shed connection that stalled a
  restore where retrying would have finished it, and a server-sent `ENHANCE_YOUR_CALM` read as
  the client library's own load shed. Also fixed: the reorg rewind margin now doubles while
  reorgs keep coming, one unreadable fleet manifest no longer aborts startup, and
  `Node::wallet_location` reports a fleet member's engine directory, account and scope.

### Removed
- Nothing a deployment can see. Regtest guards whose premise or twin was gone are retired, which
  leaves the `[spend] cache_proving_key` knob without dedicated coverage.

## [0.8.0-rc3] - 2026-09-17

Mostly a performance candidate, plus one correctness fix worth reading if you reconcile
payments per address. No configuration key or default from rc2 moved, and the new `[sync]`
keys all default to the behaviour you already have; the response shapes gain fields and one
method, all additive.

The headline is that **a full node is no longer the slowest way to sync zecd**. On a
238,000-block testnet restore against a node on loopback, a from-seed scan went from 803 s
to 152 s, where a lightwalletd across the internet had served the same wallet in 214 s. The
memo drain that follows the scan improved on the same order: a 7,546-request backlog went
from 1303 s to 194 s at the shipped default, and a case that previously did not converge at
all now does.

Every number below is the same wallet on the same host, and each change was measured on its
own. A deployment that syncs from a light backend gains less, though not nothing.

### Added
- **`[sync] writer_cache_mib`** (default 256), the SQLite page cache for the wallet's writer
  connection. It was on SQLite's 2 MiB default while the read connections were already at 32,
  and the writer is the one doing the work: 178 s to 152 s. It is a ceiling rather than an
  allocation and durability does not depend on it, but SQLite keeps a cache once it has grown
  for the life of the connection, and there is one writer per configured wallet and per fleet
  shard. `config check` warns when the value times the writer connections passes 2 GiB.
- **`[sync] enhance_concurrency`** (default 16), how many memo fetches the drain has in flight
  at once. Also the number of stores between two points where the wallet actor services queued
  commands, since the stores still run one at a time on the single writer.
- **`z_listunifiedreceivers`**, taking a unified address apart into per-receiver strings in
  zcashd's shape and vocabulary. By construction these are the strings history reports for
  outputs paid to that address. Pure and key-free, so it works on an address you are about to
  pay as well as one you own.
- **`diversifier_index` on received history entries and on `getaddressinfo`** for any of the
  wallet's own addresses. It is the stateless identity every encoding of an address shares, and
  it survives a restore because the scanner recovers it from the note. Read from the row the
  note already links to, so it costs no cryptography per entry. Sends never carry it; the
  recipient's index is theirs. Together with the method above, this is the read-back half of
  `z_getaddressforaccount`: issue with it, store the integer, and every later receipt resolves
  to it regardless of which encoding of the address is in play.
- **`/status` reports where sync time goes.** Each batch logs a `batch complete` line with its
  phase split, accumulated as `sync_totals`; the memo drain publishes its own totals, split
  between reading the request table, waiting on the upstream, and applying transactions.

### Changed
- **A full node's block stream keeps 32 blocks in flight.** A node serves a compact block in
  two dependent round trips and has no range request to batch them into, and the stream issued
  them one block at a time: 476,000 sequential round trips for that restore. The pairs for
  different blocks are independent, so they now overlap, with delivery still in height order
  for the scanner and an error still ending the range at the block that hit it. 803 s to 249 s.
- **The block cache is in memory.** A batch lived entirely inside one scan call, so writing one
  file per block plus a metadata index bought nothing and cost about 30,000 syscalls per
  10,000-block batch; cleanup alone was 10 s of a 220 s scan. It also carried a class of
  file-versus-metadata inconsistency on the reorg path that no longer has anywhere to occur.
  An existing data directory migrates and `zecd rescan` removes the old `blocks/` and
  `blockmeta.sqlite`.
- **The next range downloads while the current one scans**, where the loop used to alternate
  between the network and this host's CPU with each idle for the other's turn. 249 s to 184 s
  on a full node, about 8% on lightwalletd. Shielded-only wallets only: the transparent matcher
  checks blocks against address and outpoint sets that a receive in the current batch can
  extend.
- **The memo drain fetches concurrently, reads its request table once per pass, and commits
  once per pass.** Fetching one transaction at a time capped throughput at 1/latency, about
  five requests a second against a remote server. Choosing what to service and publishing
  status each read and de-duplicated every queued request, charged once per pass however few it
  serviced, which is what made a large backlog quadratic: 394 s deciding what to fetch against
  189 s fetching. And each stored transaction was its own commit. A pass now either records
  everything it fetched or records none of it and is retried whole.
- **Calls to a full node are capped at 64 in flight.** Concurrency helps a light backend and
  hurts a node, where every fetch is its own HTTP/1.1 call, the client opens a connection per
  concurrent request, and the server refuses a burst rather than queueing it. `config check`
  warns above 64 either way.
- **Incoming history names the receiver an output actually paid**, in both directions, so a
  payer and a payee print the same string for one output and history no longer depends on
  `[pools] default_receivers`. Byte-identical under the default Orchard-only configuration;
  visible only on a wallet configured with several default receivers, which now also warns once
  at startup and from `config check` that the address it hands out is not the string history
  will report.
- **`[sync] batch_size` still defaults to 10,000.** 2k/10k/25k/50k measured 294/226/198/207 s,
  but two batches are now resident at once and mainnet's densest ranges make that hundreds of
  megabytes at 25k. `config check` warns above 50,000.

### Security
- **rustls updated past RUSTSEC-2026-0285.** A patch release under the same license terms.

### Fixed
- **Per-address reads returned zero after a from-seed restore or `zecd rescan`.**
  `getreceivedbyaddress` answered `0.00000000` for the wallet's own `getnewaddress` address,
  and `listreceivedbyaddress` and `z_listtransactions` reported those funds under an address
  zecd will not derive - one carrying a transparent receiver a shielded-only wallet does not
  watch. Balances stayed correct throughout, so only per-address reconciliation could see it.
  The cause is that which encoding of a diversifier index a payer used never reaches the chain,
  so the wallet picks one, and the pick depended on whether `getnewaddress` or the block scanner
  wrote the row first; a restore rebuilds that table from the scan alone and so switched every
  index to the scanner's spelling. Matching is now by diversifier index rather than by the
  recorded string, so any encoding of an index the wallet owns answers with that index's
  receipts. A spliced address is still rejected, and a bare transparent address is still its own
  key.
- Regtest only, with no effect on a running daemon: a harness helper returned as soon as it saw
  a transaction confirmed, which could be one block before the wallet had caught up, so a
  following phase read `confirmations` twice a second apart and saw them differ. It now waits
  for the wallet to reach the node's tip.

## [0.8.0-rc2] - 2026-09-10

The second 0.8.0 candidate. Its headline is a dependency change with no surface of its own: the
Zcash cryptography and wallet crates are now the Zakura Common forks, which prove an Orchard
send about four times faster and build their proving keys about eleven times faster. Nothing
about the wallet, its database, addresses, keys or the RPC surface changes with them.

**This candidate requires Rust 1.91** to build, where rc1 needed 1.88. Binary and package
users are unaffected.

**Three changes an rc1 deployment must read before upgrading.** The fleet is now off unless
`[fleet] enabled = true`, and its two directories moved under `<datadir>/fleet/<coin>/`, with no
migration performed. And a send that spends pre-NU6.3 Orchard notes into Ironwood outputs is
now counted against `[spend] orchard_action_limit` as the prover actually counts it, so a send
that rc1 accepted can be refused. All three are described below. Upgrading from 0.7.x rather
than rc1, none of this applies: the fleet was never on, its directories were never written, and
the action cap is the one correction to make.

The serious fix is that a newly created fleet wallet could report its shard-mates' balances and
history as its own during the window before its import ran.

### Added
- **`[spend] max_tx_bytes`** (default 250000, `0` disables), refusing at plan time a send whose
  transaction would be too large for nodes to relay. Consensus only asks that a transaction fit
  in a 2 MB block, but relay policy binds at a fifth of that, and a transaction past what nodes
  forward is not so much rejected as never mined, after the wallet has paid to prove it. It
  bounds bytes where `orchard_action_limit` bounds actions, neither implies the other, and
  `config check` warns when the two disagree about which will bind first. Reloadable on SIGHUP.
  `z_mergetoaddress` treats it as a limit to select under rather than a refusal, since a merge
  exists to be repeated and already reports what it left behind.
- **`[sync] fetch_memos`**, to opt out of memo recovery. Compact blocks carry no memos, so
  recovering them costs one upstream full-transaction fetch and trial decrypt per received
  transaction, which on a from-seed restore is the drain that holds `/readyz` at 503 long after
  the block scan reaches the tip. Skipped rather than dismissed: the requests stay queued, so
  turning it back on backfills the memos with no rescan. Status tracking, transparent spend
  checks and the mempool path are unaffected, so 0-conf visibility is unchanged.
  `enhanced_through` reports `null` while it is off, since it promises memos at or below it are
  readable.
- **`[spend] shutdown_drain_secs`**, bounding how long the wallet actor spends finishing sends
  it has already accepted before it stops.
- **`z_validateaddress`**, and `ANY_SAPLING` / `ANY_ORCHARD` as `z_sendmany` funding sources,
  honoured on the cached-PCZT path as well as the fused one.
- **`[spend] orchard_action_limit` reloads on SIGHUP**, beside `max_tx_bytes`. A wallet whose
  notes have fragmented can fail every payout until the cap moves, and restarting a live payment
  wallet to change a number is a poor answer.
- **`import_error` on `waitforsync` and `getwalletinfo`**, and `imported` on `waitforsync`, so
  the window between a fleet wallet being served and its account existing is observable rather
  than inferred.

### Changed
- **The Zcash stack is the Zakura Common forks of librustzcash**, published on crates.io. They
  keep librustzcash's API, so this is a dependency rename and no code in zecd moved to meet it.
  Measured on one regtest chain: proving falls from about 840 ms per Orchard action to about
  200, a one-input `sendtoaddress` from about 3.5 s to about 0.66 s, a 16-output fan-out from
  about 15 s to about 3.2 s, and startup key generation from 3.45 s to 0.38 s. The forks build
  keys from embedded parameters rather than regenerating the halo2 commitment parameters, which
  also removes the per-send verifying-key rebuild that made the store phase cost about 1.5 s.
  The wallet layer is on release-candidate version numbers, which is the cost to weigh.
  `docs/ZAKURA_COMMON_BENCHMARK.md` carries the measurements and the method.
- **The fleet is experimental and off by default.** `[fleet] enabled` defaults false, and with
  it off the manifest directory is never read, no shard is opened, and the wallet-management RPCs
  refuse. The manifest format, the `[fleet]` keys and those RPCs may change in a patch release.
- **The fleet's manifest and shard directories are scoped to the coin**, defaulting to
  `<datadir>/fleet/<coin>/`: manifests at `fleet/zec/wallets.d` where they were `wallets.d`, and
  shards at `fleet/zec/shards` where they were `fleet`. A manifest holds a viewing key, which
  serves one currency where the mnemonic in `keys.toml` serves every one, and which shard a
  wallet lands in is decided by a birthday, a height on one chain. **No migration is performed**:
  an rc1 fleet moves its two directories or names them explicitly, and either setting still
  replaces the default outright. `fleet` is now a reserved wallet name, since a
  `[wallets.fleet]` entry would resolve to `<datadir>/fleet`; zecd refuses to start on the
  overlap, and `config check` warns about it whether or not the fleet is running.
- **The Orchard proving keys are not warmed when no wallet can spend.** A daemon whose every
  wallet is watch-only built and armed keys nothing in the process could reach. A send that
  arrives anyway still proves, paying the warm-up inline.
- **`unloadwallet` refuses what it cannot honor and reports what it did not do.**
  `load_on_startup = false` asks zecd to stop loading a wallet at startup, but zecd's startup
  list is the fleet manifest, which unloading deliberately keeps so `loadwallet` can restore the
  wallet; the flag was accepted and dropped, and the wallet reappeared at the next restart. It is
  now `-8`, naming the manifest to delete. A positional wallet name contradicting the
  `/wallet/<name>` endpoint is `-8` rather than silently resolved in favour of the argument, and
  a wrong-typed argument is `-3` rather than coerced. The response's `warning` now says the
  account stays in its shard and is still scanned.
- **Configured passwords are redacted in debug output and kept out of the upstream connection
  key.** The `[rpc]` and `[zebra]` passwords were plain strings on types that derive `Debug`, and
  the key that collapses wallets onto one connection formatted the whole auth struct. Nothing
  shipped printed either, so nothing leaked; they now ride in a type whose `Debug` redacts, with
  no `Display` and the buffer zeroized on drop, and the connection key carries a hash of the
  credential instead. Which wallets share an upstream is unchanged.
- **`[pools] enabled = ["ironwood"]` is still refused, but no longer calls Ironwood unknown.**
  Ironwood is a pool zecd supports; what it lacks is a receiver, and a receiver is what the key
  selects. The two RPC arguments taking a receiver render that explanation instead of "Unknown
  address type". No config key, accepted value, default or error code changes.
- **Sends log `tx_bytes` beside `est_tx_bytes`**, and warn when the estimate came in under what
  was built. A slow successful RPC is logged at INFO rather than DEBUG, and a
  method-not-found at DEBUG rather than INFO, so a client probing an absent method stops writing
  one INFO line per poll.

### Fixed
- **A newly created fleet wallet could report its shard-mates' money, history and addresses as
  its own.** A shard member is servable the moment it is placed, before its import runs, because
  importing needs tree state below its birthday and waits for a connected pass. In that window
  the wallet has no account of its own, and a wallet with no account scoped its reads to every
  account in its database. For a conventional wallet that is harmless, since the database holds
  none, but for a shard member those are its neighbours': `getbalance`, `listtransactions`,
  `listunspent` and `getwalletinfo` answered with their balances and history under the new
  wallet's name, and `is_mine`, which is what a send's `fromaddress` is checked against, claimed
  their addresses. A member without an account now matches no row. A member the database refuses
  outright is no longer indistinguishable from one still waiting its turn, and two paths that
  left such a member unrecoverable without a restart are fixed with it.
- **`[spend] orchard_action_limit` under-counted a two-bundle send by up to half.** The cap was
  enforced against one family-wide `max(orchard spends, orchard outputs)`, but post-NU6.3 the
  Orchard pool no longer lets a spend and an output share an action, so a send drawing legacy
  Orchard V2 notes into Ironwood outputs builds two bundles and proves their sum. A 50-spend,
  49-output send of that shape read as 50 actions, passed a cap of 50, and proved 99 - twice the
  memory and proving time the cap exists to bound, on the path a wallet holding pre-NU6.3 funds
  takes for every send. The cap now counts per bundle and sums, as the builder does, and the `-8`
  explains the count where two bundles make it otherwise inexplicable. A send that was accepted
  before can now be refused; raise the cap on SIGHUP or consolidate first.
- **`gettransaction` and `listtransactions` cost O(history).** A single transaction was read
  through the wallet's aggregate views, which SQLite cannot filter without aggregating the whole
  history. They now read the base tables.
- **A busy read RPC could make `/status` and `/readyz` time out for minutes while `/healthz`
  kept answering.** Read methods are synchronous functions that query SQLite, and they were
  called inline from the async dispatcher, so a monitoring poll with any concurrency could
  occupy every runtime worker and starve the health server, whose handlers do no I/O. They now
  release their worker for the duration; request admission is unchanged. Also released as 0.7.2.
- **One unreadable fleet manifest aborted startup and hid every other wallet.** It is skipped
  with a warning and reported in `listwalletdir`. Manifests are written atomically, so an
  interrupted `createwallet` cannot leave a torn viewing key.
- **A server-sent `ENHANCE_YOUR_CALM` was read as the HTTP/2 client library's own load shed**,
  so a failed compact-block range was resumed into an upstream that was deliberately shedding
  load or rate-limiting, for as long as the retry bound allowed. The GOAWAY must now also name
  the client library as the initiator, which is the only case where resuming is the right answer;
  a server's refusal surfaces to the caller instead.
- **The reorg rewind margin doubles while reorgs keep coming** (10 blocks up to 1280) rather
  than retrying the same shallow depth, so a deep rollback is walked back in eight rounds instead
  of dozens. It snaps back on the first clean batch, so a wallet that is keeping up never carries
  a widened margin.
- **`Node::wallet_location`** reports a loaded wallet's engine directory, account and scope,
  which were unreachable for a fleet member whose account lives in a shard database. The scope is
  reported rather than derived, since a `None` account scopes two different ways.

### Removed
- Nothing a deployment can see. Four regtest guards whose premise or twin was gone are retired,
  which leaves the `[spend] cache_proving_key` knob without dedicated coverage.

## [0.8.0-rc1] - 2026-09-02

A release candidate built around one capability: monitoring a large number of watch-only
wallets from a single daemon. Everything else here is smaller, and everything defaults to
0.7.0's behaviour, so a deployment that does not want a fleet can upgrade for the fixes alone.

Two of those fixes matter outside the fleet. A wallet that paid itself reported the payment as
unconfirmed for ten blocks instead of three, and a long block download over a light backend
could fail part-way through for a reason that a retry resolves. Both are described below.

Every configuration key and response shape from 0.7.0 still resolves as it did.

### Added
- **A fleet of watch-only wallets in one daemon.** A view wallet used to cost a full stack of its own: a database, an actor, a scan, note-commitment trees and an enhancement backlog, all of it multiplied by the wallet count against a single upstream. Several view wallets now share a shard - one database, one actor, one scan pass, one tree set - so a block is fetched once and trial-decrypted once against every key in the shard, which is what librustzcash's scanner already does when a database holds more than one account. Each fleet wallet is a small manifest file naming a viewing key and a birthday, so onboarding is not a configuration edit, and placement is read back from the shard databases themselves rather than a side file that could disagree with them. Shards are bounded because importing an account rewinds its database to that account's birthday: a deep-birthday arrival gets a shard of its own instead of dragging a caught-up group through a rescan. Fleet members are watch-only and shielded-only, and a transparent one is refused rather than half-supported. Spending is untouched - one conventional wallet, its own database, its own actor, every existing invariant - and with no manifests present none of this does anything.
- **`createwallet`, `loadwallet`, `unloadwallet` and `listwalletdir`**, so a fleet can grow without a restart that would cost every other wallet in the daemon a re-sync. `createwallet` places a view wallet into a shard, opening a new one when none has room, writes its manifest, and serves the wallet immediately, before its account exists; its scan begins on the shard's next pass, exactly as a wallet loaded at boot behaves before it catches up. The methods follow Bitcoin Core's dialect where a Zcash wallet allows it and diverge where it does not: a monitored wallet is defined by the viewing key it is given, so a key and a birthday are required and every flag asking for a wallet that generates its own spending keys is refused rather than ignored. `unloadwallet` deletes nothing - the manifest and the account stay, and the shard keeps scanning - so a reload or a restart serves the wallet again with its history intact; a wallet from the configuration file is refused rather than unloaded, since nothing but a restart could bring it back.
- **`[backend] proxy`**, routing every connection zecd makes through a SOCKS5 proxy, most usefully Tor. It covers both upstream kinds, so nothing zecd dials bypasses it. The proxy resolves the destination rather than this host, so no DNS leaves the machine and a `.onion` upstream works; TLS is layered over the proxied connection unchanged, with certificate verification still pinned to the destination hostname, so the proxy carries ciphertext it cannot read. Proxy authentication is not supported - restrict access by source address instead, which for a local Tor daemon is the usual arrangement. Off by default, and `config check` warns when a loopback upstream is combined with a proxy, since the address then names the proxy's loopback rather than this machine's.
- **`[spend] trust_own_transactions`**, on by default, governing the fix below. Setting it false keeps zecd from persisting the trust marker at all, so classification derives only from data a from-seed restore re-derives and an authoring instance and a restore of the same seed report identical balances at every confirmation depth, at the cost of the wallet's own payments to itself waiting the untrusted depth.

### Changed
- **One upstream connection serves every wallet.** Each wallet actor used to dial the node itself, poll its own chain tip and run its own mempool poller, so a daemon holding N wallets opened N connections and issued N mempool polls every two seconds against one zebrad or lightwalletd. A shared chain layer now owns the connection and collapses the dial, the mempool subscription, the subtree roots, the chain tip and transaction fetches to one each, with a late subscriber still seeing the current mempool. Compact block ranges deliberately still pass through uncached, because caching them by height is not safe across a reorg. A failure invalidates only the connection generation that saw it, so one outage produces one re-dial rather than a thundering herd. For a single-wallet deployment this is invisible.
- **A watch-only wallet no longer builds a Sapling prover.** The bundled proving parameters are tens of megabytes that only a wallet which can spend ever touches, and they were built per actor.
- Every read that reports a wallet's own money, history or addresses now names the account it means, since one database can hold several. At one account per database, which is every wallet outside a fleet, this is a behavioural no-op.
- Regtest coverage only, with no effect on a running daemon: a new end-to-end binary runs a fleet against a live chain and asserts that each wallet sees its own balance, history and addresses and none of its neighbours', including one funder transaction paying many fleet wallets and a restart that adopts every account from its shard database rather than re-importing it. The test funder is pinned to 0.7.0.

### Fixed
- **A wallet's payment to its own address was reported unconfirmed for ten blocks rather than three.** Change is recognized as the wallet's own by its key scope, but the payment half of a self-send is an ordinary external output, and nothing marked the transaction as one this wallet authored, so the confirmations policy applied the untrusted depth to funds the wallet had paid itself. A transaction is now marked trusted immediately after it is stored and before it is broadcast, so its outputs wait `trusted_confirmations`, which is Bitcoin Core's own-transaction trust model. Marking is best-effort: a failure warns and leaves the output on the conservative depth rather than failing the send. The marker is a cache of derivable data, so a from-seed restore does not re-derive it and is briefly more conservative than the wallet that authored the transaction, never less safe.
- **A long compact-block download could fail part-way through when the HTTP/2 client shed its own connection.** A range of blocks carried as many small frames could momentarily leave more of them unpolled than the client library tolerates, at which point it tore down a healthy connection. Nothing written was lost, but the error surfaced as a failed sync, so a restore over a light backend could stall where retrying would have finished it. The download now recognizes that specific shutdown, drains the stream eagerly enough to make it rare, and resumes one block past the last one written, carrying its scan state across the reconnect so a receive and its spend in the same batch are still matched. Only a range that makes no progress at all across several reconnects gives up, and every other failure surfaces to the caller unchanged.

## [0.7.0] - 2026-08-23

The 0.7.0 line, released as `0.7.0-rc1` through `0.7.0-rc5`. Everything below is relative to
0.6.3; the release-candidate sections that follow are kept for history. Two changes land here
that were in no candidate, marked *New since rc5* below.

A feature release. Three things a 0.6.3 wallet could not do arrive together: sweep its own
fragmented balance back into one note, be driven from Rust without a socket in between, and
emit logs a machine can query. Alongside them are per-wallet backends, an offline chain probe,
new configuration for how change is split, and fixes for history ordering, memo reporting and a
spend-search path that could stall sends on a busy transparent address.

Two things to read before deploying. **Wallet data moves** into a per-coin subdirectory and
migrates itself on first start, under the datadir lock; a failure there is fatal by design
rather than a silent rebuild, so take the usual backup first. And if you run 0.6.4, its five
fixes and its readiness mode are all here, so this is an upgrade rather than a change of line.

Every configuration key and response shape from 0.6.3 still resolves as it did, and every new
option defaults to the previous behaviour.

### Added
- **`zecd licenses`.** zecd links every dependency statically, so those crates' license texts travel inside the shipped binary, and most of the licenses in the tree require the text and copyright notice to be reproduced when they do. A generated `THIRD-PARTY-LICENSES.txt` covering 372 crates now ships in the release tarball, in the Debian package, and in both container images under `/usr/share/doc/zecd/`. The images are built `FROM scratch` and have no shell, so the same text is embedded in the binary and printed by this subcommand, which is the one place the notices are readable wherever zecd runs. *New since rc5.*
- **`z_mergetoaddress`**, **the library surface** (`node::NodeBuilder` and `Node`, the CLI cores, and the `server`/`cli` default features), **structured logging** with `rpc` and `wallet` spans and a stable `zecd::audit` target, **per-wallet `[backend]` overrides**, **`zecd chain-info`**, **`[spend] min_split_output_value` and `[spend] target_note_count`**, **`[keys] allow_multiple_spending_wallets`** for embedders, **`[rpc] allow_duplicate_shielded_recipients`**, **`[health] readiness = "scanned"`**, `getwalletinfo.pending_enhancements` and `enhanced_through`, `gettransaction.details[].pool`, and a chain tip on `waitforsync`. Each is described in the candidate section that introduced it.

### Changed
- **Wallet data is nested as `<wallet>/<coin>/<engine>`.** `data.sqlite`, `blockmeta.sqlite` and `blocks/` move to `<dir>/zec/lrz/`, while `keys.toml` stays at the wallet root. Existing wallets migrate on first start with no configuration change; see the `0.7.0-rc2` section for what the migration guarantees.
- Regtest coverage only, with no effect on a running daemon: both node legs now run the full end-to-end list, including every binary that needs a funded chain and the coinbase suite, which were previously scoped to one of them for reasons that stopped applying when the test funder changed. Measured head to head, the two legs finish within thirteen seconds of each other and run in parallel, so the wider coverage costs no wall-clock. *New since rc5.*

### Fixed
- **A wallet holding many UTXOs on a reused transparent address re-downloaded its entire history on every spend-search pass**, starving sends queued behind it. Also fixed: history paging that could repeat or skip a transaction across a same-height tie, a non-UTF-8 memo disappearing from `gettransaction` entirely, an enhancement backlog that counted duplicates and could hold `/readyz` at 503 after an ordinary send, and a Windows build failure on an ungated Unix call. All five are also in 0.6.4.

## [0.7.0-rc5] - 2026-08-22

One fix and one opt-in readiness mode, both for the same failure: a healthy node
being pulled out of rotation after an ordinary send. Everything in `0.7.0-rc4`
still applies, and every default is unchanged, so upgrading from it is a
drop-in.

### Added
- **`[health] readiness = "scanned"`**, a third readiness mode between `"synced"` and `"connected"`: ready once connected and within `max_scan_lag` of the tip, without the strict mode's requirement that the transaction-enhancement backlog also be empty. Balances and note spendability come from the block scan and are current in this state; only history completeness lags, and `getwalletinfo.enhanced_through` bounds that precisely for a history consumer. It exists because the backlog is not restore-only, which is what the strict mode's design assumed: a wallet holding many transparent UTXOs re-emits its recurring spend-search requests on every send and every tip advance, so `/readyz` returned 503 for about a minute after one ordinary `sendtoaddress` and an orchestrator took a healthy node out of its service while every balance RPC was answering correctly. `"synced"` remains the default, so nothing changes for an existing deployment; `max_scan_lag` now applies to both strict modes.

### Fixed
- **The enhancement backlog counted duplicates, inflating `pending_enhancements` by orders of magnitude.** The upstream query that generates transparent spend-search requests joins the per-UTXO queue to received outputs on transaction id alone and never on output index, so a transaction with k unspent wallet outputs emits k identical requests per queue row, k^2 in total. A wallet holding 842 UTXOs across 50 transactions reported 23,968 requests pending after a single send. The count now reports distinct outstanding requests, and the drain no longer services the same request several times within one batch, where each repeat cost a redundant upstream query. This is what made the strict readiness gate above fire on a node that was working correctly, and it is pinned by a test that stores a k-output transaction and asserts both the upstream duplication and its collapse, so a future dependency bump that fixes the join upstream reports itself here.

### Changed
- Regtest coverage only, with no effect on a running daemon: the transparent end-to-end runs under the new readiness mode, fans out one transaction paying twelve wallet t-addresses to arm the quadratic request set, and holds `/readyz` to 200 on every sample while the tip advances.

## [0.7.0-rc4] - 2026-08-22

Test-tier changes only. No first-party code change, no configuration or response
shape moves, so upgrading from `0.7.0-rc3` is a drop-in and everything that
release says still applies.

### Changed
- The regtest end-to-end tier builds its funded chain once and restores copies, instead of every binary that needs one mining past the 100-block coinbase maturity and shielding the coinbase for a byte-identical result. Restoring verifies the chain tip and the funder's balance rather than trusting them, and falls back to a live bring-up on any mismatch, so a stale archive costs the time it was meant to save rather than quietly changing what the tier runs on. The tier also moves to a larger runner with its concurrency scaled to match. Nothing here reaches a running daemon; a local `cargo test` is unchanged.

## [0.7.0-rc3] - 2026-08-22

One fix that matters to any wallet with a busy transparent address, plus new
configuration for how change is split and a wider surface for callers driving
zecd as a library or from scripts. Everything in `0.7.0-rc2` still applies,
including the wallet data move, which migrates on first start.

### Added
- **`zecd chain-info`.** The chain tip was unreachable without a wallet: `config check` is deliberately offline and the daemon needs a wallet to start, so both "what height is the chain at?" and "can this deployment reach its backend?" meant creating one first. The new subcommand dials the configured upstream and reports its tip, chain name, branch id and any network upgrades this build does not recognize, with `--json` for callers and `--server` to try a candidate endpoint before committing it to a config file. It reports the same birthday `init` would record for a fresh wallet, computed by one shared function so the two cannot drift, and exits non-zero exactly when a wallet there would not sync. Read-only like `config check`: no datadir lock, no wallet database, no cookie file, so it is safe against a live deployment.
- **`[keys] allow_multiple_spending_wallets`**, off by default and refused by the daemon. The single-spending-wallet rule exists because an RPC credential is spend authority for whichever wallet a request routes to, so two loaded spenders leave no single answer to which key a credential can spend. An embedded node has no RPC credentials, so the host application is the authorization boundary and names the wallet on every call. This option lets such an application manage several writable stores in one process; `zecd config check` reports it as an error for the binary, naming what it is for. When it is on, the loaded spenders are logged to the `zecd::audit` target.
- **`[spend] min_split_output_value` and `[spend] target_note_count`**, both defaulting to the values that were previously hard-coded. The change-split floor applies to a wallet's balance rather than to a network, so a deployment built on small balances received one change note where it wanted several, and its sends then serialized on the confirmation depth instead of spending several notes in turn. Both are validated when the configuration loads; a `target_note_count` of zero was previously a panic waiting for the first send.
- `waitforsync` reports the chain tip beside the scanned height, since the scanned height alone cannot express progress when what it is measured against is exactly the tip.
- For embedders: chain queries that run before a wallet exists, so a birthday can be pinned without standing up a second chain client, over a caller-supplied transport such as a proxy; `init` now derives its own birthday through that same function so the two cannot diverge. The datadir-locked error is also downcastable rather than only recognizable by its message text, with the lock path exposed.
- Insufficient-funds errors carry the available and required amounts as structured data for in-process callers, instead of only stating the shortfall in prose. The wire response is unchanged and a test pins that: Bitcoin Core's error object has exactly a code and a message, so the amounts never appear there. They are optional, because the change-strategy paths genuinely do not know them and reporting zero would be indistinguishable from a real zero.

### Fixed
- **A wallet holding many UTXOs on a reused transparent address re-downloaded its entire history on every spend-search pass.** The wallet asks the chain for transactions involving an address once per UTXO it still holds, which is how a spend authored elsewhere gets noticed, but the index answers each request with every transaction in the range rather than only unseen ones, and all of them were fetched and re-stored. Because that work runs on the wallet's single writer, it starved whatever was queued behind it: measured against an address paid in every block, a `sendtoaddress` waited 109 seconds to be told it had no spendable funds. Transactions already recorded as mined are now skipped. Anything known only from the mempool is still processed, so a confirmation still lands, and the check reads the wallet database, which a rewind truncates, so it stays correct across a reorg. This affects deposit and payout addresses in normal use, not only tests.

### Changed
- Regtest coverage only, with no effect on a running daemon: the merge end-to-end fixture is sized to the limit it exercises rather than several times past it, which cuts the standard tier's longest binary to roughly a fifth of its Orchard actions; the embedded end-to-end now completes a funded send through the library send seam rather than only exercising its failure path; and the reorg end-to-end forces its chain divergence explicitly instead of relying on a race in how the node restores blocks across a restart, which had made it fail intermittently.

## [0.7.0-rc2] - 2026-08-21

Two operator-visible changes on top of `0.7.0-rc1`: wallet data moves into a
per-coin subdirectory, migrating itself on first start, and each wallet can now
point at its own chain upstream. The rest is the embedding surface, which is
what this line is a candidate for.

### Added
- **Per-wallet backends.** `[backend]` was daemon-global, so every wallet in a process dialled the same upstream. Each `[wallets.<name>]` section can now override the endpoint keys (`server`, the TLS settings, `assume_transparent_in_compact_blocks`), falling back field by field to the global section, so a wallet overriding only `server` keeps every global TLS setting. One daemon can serve a zebra-backed spending wallet beside a lightwalletd-backed watch-only replica of the same seed. Deployment-wide settings stay global: timeouts, reconnect backoff, the cleartext-locality rules and the `[zebra]` credentials. Existing configurations resolve exactly as before.
- `getwalletinfo` reports `pending_enhancements` and a top-level `enhanced_through` height. Together they separate "scanned to the tip" from "serving complete history": a scanned but un-enhanced output still has a null memo, and the backlog count was previously only on the health server, which a library consumer does not run. `gettransaction.details` entries now carry `pool`, so `(txid, pool, vout)` identifies an output there as it already did on history entries.
- `[rpc] allow_duplicate_shielded_recipients`, off by default. zcashd refuses any repeated recipient in one `z_sendmany`; this permits a repeated *shielded* address, for callers deliberately paying one address from several outputs in a single transaction. Repeated transparent recipients stay refused.
- For embedders: a memo-native `Node::send`, `zip321` and `TxId` re-exported so requests are built against the versions zecd links, and the query and status types marked `#[non_exhaustive]`, which the crate root already assumed.

### Changed
- **Wallet data is nested as `<wallet>/<coin>/<engine>`.** `data.sqlite`, `blockmeta.sqlite` and `blocks/` move two levels down, to `<dir>/zec/lrz/`; `keys.toml` stays at the wallet root, because the seed is the one thing no chain can rebuild. Existing wallets migrate automatically on first start, under the datadir lock, before anything opens a wallet, and also at `init` and `rescan`. Artifacts are renamed rather than copied, so no free space is needed and nothing is deleted, the `-wal` sidecars travel with their databases, and an interrupted run resumes. A failure is fatal by design rather than a silent rebuild of an empty database. No configuration changes, including for a wallet with an explicit `dir`. `zecd config check` reports a pending move as a warning and the both-places refusal as an error.
- Releases are published to crates.io by the release workflow rather than by hand. 0.6.2 and 0.6.3 were absent from the registry until this cycle; both are now published, along with 0.7.0-rc1.

### Fixed
- **A memo whose bytes are not valid UTF-8 no longer disappears.** A memo declared as text with a non-UTF-8 body came back with no `memo`, no `memoStr` and no error, which is silent loss indistinguishable from an output carrying no memo. The hex is now always emitted from the stored bytes and only `memoStr` depends on parsing. An absent `memo` field again means "no memo" rather than "unparseable".
- **Paging through history could repeat or skip a transaction.** Results were ordered by height alone, which is not injective, so a `LIMIT`/`OFFSET` boundary landing inside a same-height tie was resolved arbitrarily. The order is now height, txid, pool and output index, which is stable across calls.
- The crate compiles for Windows again. `lock::hostname` called a Unix-only libc function ungated, so a library consumer building for Windows failed on code it never runs. CI now cross-compiles for that target on every run.

## [0.7.0-rc1] - 2026-08-20

Three things a 0.6.3 wallet could not do: sweep its own fragmented balance back
together, be driven from Rust without a socket in between, and emit logs a
machine can query. This candidate adds all three. A running daemon behaves as it
did otherwise, with no configuration keys, response shapes or error codes moved,
and the binary and release images are built exactly as before.

It is a candidate because the library surface is new and has been exercised only
by this repository's own tests. The RPC surface is not affected by that caveat.

### Added
- **`z_mergetoaddress`, the amountless consolidation sweep.** A wallet that has received many small payments accumulates a long tail of UTXOs and notes, and nothing here could gather them up. This is zcashd's answer, with its signature and response shape: merge many transparent UTXOs or shielded notes into one output at any address, paying inputs minus fee. There is no amount argument and no change in any pool. The selection counts return synchronously and the proving and broadcast run under an opid, as `z_shieldcoinbase` does.
- Sources are one class per call: `ANY_TADDR` or explicit wallet t-addresses (non-coinbase), `ANY_SAPLING`, `ANY_ORCHARD` (the Orchard and Ironwood family here), or an own shielded address, meaning the account's notes. Mixing transparent and shielded sources is refused, the one documented divergence from zcashd. The per-call limits are real (50 transparent, 200 shielded, `0` for as many as fit), so a large wallet consolidates by calling repeatedly. Privacy is the existing `[spend] privacy_policy` ladder unchanged: a transparent source still needs `AllowRevealedSenders`, a fully transparent merge still needs `AllowFullyTransparent`, and transparent coinbase remains `z_shieldcoinbase`'s alone.
- **zecd is usable as a library.** `node::NodeBuilder` brings up wallet actors, sync and async operations in a host process without the HTTP servers, and `node::Node::call` dispatches any RPC in-process with wire-identical semantics: the same method table, the same `[rpc] allowed_methods` safelist, the same arity checks and Bitcoin Core error codes an HTTP client gets. Each CLI subcommand is now a data-returning function behind its printing shell, so an embedder creates or rescans a wallet, checks a configuration or derives an address by calling the same code the command line runs.
- **A typed Rust client**, one method per RPC across all 51 of them, borrowed from a node as a wallet-bound `Client`. Every wrapper sends the same positional parameters a JSON caller would and decodes what dispatch returned, so it cannot drift away from the wire contract, and a lockstep test fails the build if a method ever lacks a wrapper. Amounts are exact zatoshis rather than floats.
- Two Cargo features, `server` and `cli`, gate the HTTP servers and the clap surface. Both are on by default, so the binary, the Docker images and the release artifacts are unchanged; a library consumer builds with `default-features = false` and gets neither axum nor clap in its dependency tree.

### Changed
- **Logs carry their context on spans instead of in prose.** Everything emitted while an RPC is handled, including the sanitized error detail lines, is now attributed to that call's method and wallet, and every event from a wallet's actor carries the wallet name as a real field rather than a `[name]` prefix pasted onto the message text. Text output looks much as it did; JSON output is queryable without parsing message strings. Numbers that were baked into sentences (durations, counts, rates on the send profile, the scan batches and the periodic heartbeats) are now fields.
- **A stable `zecd::audit` target** on the security-relevant events: the RPC auth mode and per-request outcomes, the account-to-keys binding pin, seed unlock and relock, transparent issuance past the recovery horizon, and every process-hardening no-op or opt-out. An operator routes those to a separate sink with a one-line filter instead of matching on message text.
- Two log levels move. Per-request authentication *success* drops from INFO to DEBUG, which removes one line per authenticated request; failures stay at WARN. Reconnect attempts during an upstream outage no longer stream WARNs: the first failure warns and names the demotion, and the paced retries after it log at DEBUG with their attempt number and delay. There are also new TRACE events, one per downloaded block and one per serviced transaction-data request, off unless asked for.
- `[log] format` is validated when the configuration resolves. Anything other than `json` was silently treated as text, so a typo like `jsonl` produced text logs with no complaint; it is now refused, and `zecd config check` reports the same refusal. One identifying line is logged at startup (version, network, datadir and upstream), which nothing did before, and shutdown warns when async operations are still unfinished.

## [0.6.4] - 2026-08-22

The 0.6.4 line, released as `0.6.4-rc1`. Nothing changed between the candidate and
this release; the candidate's section below is kept for history and everything in
it applies here.

Five fixes, four of which a running 0.6.3 daemon can hit, plus one opt-in
readiness mode. No configuration key, response shape or error code moves and
every default is unchanged, so upgrading from 0.6.3 is a drop-in.

The two that matter most to a busy deployment are both about reused transparent
addresses: a spend-search that re-downloaded an address's whole history on every
pass, and an enhancement backlog that counted the same request thousands of times
over. Together they made an ordinary send take a wallet out of rotation while it
was answering correctly.

## [0.6.4-rc1] - 2026-08-22

Five fixes, four of which a running 0.6.3 daemon can hit, and one new opt-in
readiness mode. Nothing here moves a configuration key, a response shape or an
error code, and every default is unchanged, so upgrading from 0.6.3 is a
drop-in.

### Added
- **`[health] readiness = "scanned"`**, a third readiness mode between `"synced"` and `"connected"`: ready once connected and within `max_scan_lag` of the tip, without the strict mode's requirement that the transaction-enhancement backlog be empty. Balances and note spendability come from the block scan and are current in this state; only history completeness lags, and `/status` reports how much is still landing. It exists because the backlog is not restore-only, as the strict mode's wording assumed: a wallet holding many transparent UTXOs re-emits its recurring spend-search requests on every send and every tip advance, so `/readyz` returned 503 for about a minute after one ordinary send and an orchestrator pulled a healthy node out of rotation while every balance RPC was answering correctly. `"synced"` remains the default, so nothing changes for an existing deployment. `max_scan_lag` now applies to both strict modes.

### Fixed
- **A wallet holding many UTXOs on a reused transparent address re-downloaded its entire history on every spend-search pass.** The wallet asks the chain for transactions involving an address once per UTXO it still holds, which is how a spend authored elsewhere gets noticed, but the index answers each request with every transaction in the range rather than only unseen ones, and all of them were fetched and re-stored. Because that work runs on the wallet's single writer, it starved whatever was queued behind it: measured against an address paid in every block, a `sendtoaddress` waited 109 seconds to be told it had no spendable funds. Transactions already recorded as mined are now skipped. Anything known only from the mempool is still processed, so a confirmation still lands, and the check reads the wallet database, which a rewind truncates, so it stays correct across a reorg. This affects deposit and payout addresses in normal use, not only tests.
- **The enhancement backlog counted duplicates, inflating `pending_enhancements` by orders of magnitude.** The upstream query that generates spend-search requests joins the per-UTXO queue to received outputs on transaction id alone, never on output index, so a transaction with k unspent wallet outputs emits k identical requests per queue row and k^2 in total. A wallet holding 842 UTXOs across 50 transactions reported 23,968 pending after a single send. The count now reports distinct outstanding requests, and the drain no longer services the same request several times within one batch, each repeat costing a redundant upstream query. This is what made the strict readiness gate above fire on a healthy node.
- **A memo whose bytes are not valid UTF-8 no longer disappears.** A memo declared as text with a non-UTF-8 body came back with no `memo`, no `memoStr` and no error, which is silent loss indistinguishable from an output carrying no memo. The hex is now always emitted from the stored bytes and only `memoStr` depends on parsing. An absent `memo` field again means "no memo" rather than "unparseable".
- **Paging through history could repeat or skip a transaction.** Results were ordered by height alone, which is not injective, so a `LIMIT`/`OFFSET` boundary landing inside a same-height tie was resolved arbitrarily. The order is now height, txid, pool and output index, which is stable across calls.
- The crate compiles for Windows again. `lock::hostname` called a Unix-only libc function ungated, so a library consumer building for Windows failed on code it never runs. CI now cross-compiles for that target on every run.

### Changed
- Releases are published to crates.io by the release workflow rather than by hand. 0.6.2 and 0.6.3 were absent from the registry until they were published out of band; the job removes the step that has to be remembered.
- Regtest coverage only, with no effect on a running daemon: the reorg end-to-end forces its chain divergence explicitly instead of relying on a race in how the node restores blocks across a restart, which had made it fail intermittently, and it now asserts that the divergence happened rather than only its downstream effect. The transparent end-to-end runs under the new readiness mode and holds `/readyz` to 200 across a fan-out send, pinning the no-flap contract.

## [0.6.3] - 2026-08-20

Every librustzcash crate zecd depends on is now a published stable release. The wallet crates
were the last prerelease versions zecd asked for, carried since 0.5.0-rc3 because the NU6.3 line
had no finals; upstream published them, so they are gone. There is no first-party code change
here.

### Changed
- **The librustzcash wallet crates move from release candidates to their finals**: `zcash_client_backend` 0.24.0, `zcash_client_sqlite` 0.22.0 and `zip321` 0.9.0, bringing `zcash_primitives` 0.30.1, `zcash_protocol` 0.10.5 and `zcash_pool_migration` 0.1.0 with them. Every release note since 0.5.0-rc3 has carried a caveat about depending on release candidates. That caveat no longer applies.
- A send whose transaction would not fit in a block is refused when the send is proposed, naming that reason, instead of failing later inside the builder. It affects the calls that deliberately select as many inputs as they can: `z_shieldcoinbase` and an `ANY_TADDR` shield.
- Opening a wallet created by 0.6.2 or earlier runs one new schema migration, which rebuilds the `addresses` table to relax a constraint for an upstream address-import path zecd does not enable. No operator action is needed. Checked against a database written by the previous pin: 70 migrations to 71, with the address rows and their transparent receivers unchanged across the rebuild.

## [0.6.2] - 2026-08-19

A dependency security fix. No first-party code changes, no configuration or response shape
moves, so upgrading from 0.6.1 is a drop-in.

### Security
- **h2 is upgraded to 0.4.16**, for RUSTSEC-2026-0258. Versions through 0.4.15 accept and queue empty DATA frames without limit, so a stream that is not actively drained can grow memory without bound. zecd reaches h2 only transitively, but by two paths that both carry real traffic: hyper under axum, which serves the JSON-RPC port, and hyper under tonic, which is light mode's upstream connection. Low severity upstream, and the fix is the upgrade.

### Changed
- The funded regtest tier pays from the 0.6.1 release image rather than 0.5.2, and a funder binary that cannot answer `zecd config check` now fails the run instead of quietly skipping that assertion. Test-only; nothing about a running daemon changes.

## [0.6.1] - 2026-08-11

Received transparent funds can now be moved into the shielded pool. Until this release a wallet
holding t-address UTXOs could pay out of its notes but never out of the coins it had actually
received, because `z_sendmany` accepted a `fromaddress` and then honoured it only as an account
selector.

Nothing changes for a wallet that does not pass a transparent `fromaddress`, and spending
transparent inputs is off unless the operator opts in. Read the Changed section before upgrading
if `[spend] privacy_policy` is set to `AllowRevealedSenders` or `AllowFullyTransparent`: both
mean something different now.

### Added
- **Coin control on `z_sendmany`.** `fromaddress` is a real input-side selector, as it is in zcashd. A wallet-owned t-address funds the send from that address's non-coinbase UTXOs, `ANY_TADDR` (previously refused) funds it from any of them, and a shielded or unified address keeps meaning the account's shielded notes. With a shielded recipient a transparent source is the shielding send: the payment and the change both land in the shielded change pool, which is how received transparent funds reach Orchard. Paying a t-address from shielded notes already worked and is unchanged. One source funds one send, so a shortfall is an error rather than a silent top-up from the other pool, and transparent coinbase remains `z_shieldcoinbase`'s alone.
- An `AllowRevealedSenders` rung on `[spend] privacy_policy`, between `AllowRevealedRecipients` and `AllowFullyTransparent`. Spending transparent inputs publishes the sender's addresses and input amounts, which is a disclosure a caller opts into separately from revealing a recipient. A transparent `fromaddress` under anything weaker, the default included, is refused before the send is queued, with the policy name that would allow it named in the error.
- A regtest end-to-end for the whole ladder: the refusal matrix, a per-address shield that leaves an un-named UTXO untouched, an `ANY_TADDR` shield down to zero transparent UTXOs, and a deshielding round trip under the default policy. It runs on both the full-node and light-mode legs.

### Changed
- `AllowRevealedSenders` in `[spend] privacy_policy` was previously accepted as an alias and collapsed onto `AllowRevealedRecipients`, on the reasoning that a wallet with no transparent source had no sender to reveal. That is no longer true, so the name now selects the distinct, strictly more permissive rung described above. A configuration carrying it gains the ability to fund sends from transparent UTXOs; set `AllowRevealedRecipients` to keep the previous meaning.
- Under `AllowFullyTransparent` with all-transparent recipients, an explicitly shielded `fromaddress` now pays from shielded notes, as zcashd does, instead of silently taking the fully transparent branch; a t-address `fromaddress` on that branch narrows selection to that address. Sends made without a source, including `sendtoaddress` and `sendmany`, are unaffected.

### Fixed
- The stress regtest tier built no notes. Each fan-out round paid the same freshly issued address once per output, which `z_sendmany` refuses as a duplicated recipient, so the call never left the RPC layer. Rounds now pay a set of distinct addresses. Test-only; no effect on a running daemon.

## [0.6.0] - 2026-08-08

The 0.6.0 line, released as `0.6.0-rc1` through `0.6.0-rc3`. Everything below is relative to
0.5.2; the release-candidate sections that follow are kept for history. Two changes land here
that were not in any candidate, both listed under Changed and neither behavioural.

A feature release: an optional lightwalletd backend, four additions to the RPC surface, two new
offline subcommands, and a faster start. No existing response shape or default changes, so
upgrading from 0.5.2 is a drop-in for a full-node deployment.

Two things to read before deploying. Release artifacts are **named differently** from 0.5.x,
which matters to anything that downloads them by filename. And the librustzcash wallet crates
this release depends on are still **published as release candidates** upstream: the NU6.3 line
has no finals yet, and the newest stable versions predate ironwood entirely, so there is nothing
to move to. That is a deliberate choice, not an oversight, and it is unchanged from every release
since 0.5.0-rc3.

### Added
- An optional **lightwalletd backend**. `[backend] server` accepts a lightwalletd gRPC endpoint as well as a local zebrad, so zecd can run without a fully synced full node; the full node remains the default and the recommendation. The token selects the mode: `zebra` and `zebra://host:port` are full mode, while `https://host[:port]`, `http://host:port`, a bare `host:port` and the `zecrocks` preset are light mode. Every feature works on both, including transparent addresses.
- TLS controls for a light upstream: `tls`, `tls_roots`, `tls_ca_file`, `tls_pinned_sha256` and `tls_insecure_skip_verify`. Plaintext to a globally routable host is refused unless `allow_remote_cleartext` is set, because what it leaks is which addresses the wallet is asking about. `assume_transparent_in_compact_blocks` lets an operator assert a server serves transparent and Ironwood data in compact blocks, which a transparent-enabled wallet requires.
- `z_waitforoperation "opid" ( timeout )` blocks until an async operation finishes and returns its status object, so a caller writes two calls instead of a poll-sleep loop. Timing out is not an error, and a `finished` flag distinguishes the two outcomes.
- `waitfornewblock`, `waitforblock` and `waitforblockheight`, matching Bitcoin Core. All three block on the wallet's fully-scanned height rather than the chain tip, which is the answer to "has the wallet caught up to N?". Polling a balance instead is wrong: the mempool credits a payment at zero confirmations, so a balance is satisfied before the confirming block is scanned.
- `z_getaddressforaccount` derives a transparent address at an explicit BIP 44 child index, and `getaddressinfo` on an own transparent address reports `hdkeypath`, `ischange` and an `address_index` extension. Together these close the loop for reconciling an issued transparent range against the chain.
- `zecd derive-address` derives addresses with no network, no wallet database, no daemon and no datadir lock, so it runs beside a live one. Key material comes from an initialized wallet's account UFVK, a mnemonic, or a bare UFVK.
- `zecd config check` resolves a config with the exact binary about to be deployed and exits non-zero if that build would refuse it, without starting the daemon or writing anything. `zecd config show` prints the effective configuration as round-trippable TOML, with secrets emitted as commented-out key names.

### Changed
- The Orchard proving key builds in the background instead of before the daemon binds its listeners. Startup previously spent seconds of CPU, much more on a small machine, unreachable and not syncing, to produce a key only sends need. Startup probes sized around the old behaviour can be tightened.
- Release artifacts use one architecture token per target, so a listing reads `zecd-<version>-linux-amd64.tar.gz` next to `zecd_<version>_amd64.deb` rather than mixing Debian names with Rust target triples, and the per-file `.sha256` sidecars are replaced by a single `SHA256SUMS`. **The 0.5.x line deliberately keeps the old names**, so this is the release where filename-based tooling needs updating.
- Every top-level CLI flag is global, so it is accepted on either side of the subcommand.
- The librustzcash line moves to `zcash_client_backend 0.24.0-rc.7`, `zcash_client_sqlite 0.22.0-rc.8`, `pczt 0.9.3` and `orchard 0.15.5`. Opening a wallet created on an older pin migrates it forward on first start.
- *New since rc3:* the example config no longer promises a future `ironwood` pool under `[pools]`. It was never going to arrive, and a unit test already rejects `enabled = ["ironwood"]`. The replacement keeps the two senses of the word apart: ironwood is a value pool, with its own bundle and its own `valueBalance`, but it has no receiver, and that key selects receivers. This file is embedded in the binary and printed by `zecd example-config`, so the wrong version shipped to operators in every 0.6.0 candidate.
- *New since rc3:* the internal `Pool` type is renamed `Receiver`, which is what it models. No config key, RPC field or behaviour changes: `[pools]` is still `[pools]`, and the `pool` field in `listunspent` and `z_listtransactions` still reports `ironwood`.

### Fixed
- `getwalletinfo.transparent.restorable` no longer reports `false` for a from-seed restore that has issued no addresses. The reported recovery horizon assumed a floor of 0, so any seed whose default-address index exceeded the gap limit was described as beyond its own recovery window. Only the reported horizon was wrong: the exposure is re-derived identically by every restore of a seed, so two restores always agreed and no funds were at risk.
- A wallet that meets an unrecoverable reorg halts instead of retrying forever. Where no note-commitment-tree checkpoint below the conflict has a scanned block, every truncation target is refused and no retry can succeed; the wallet kept trying, re-establishing the upstream connection each time, which reads in the log like a flaky node. It now halts, says so once, and keeps serving reads until an operator rebuilds with `zecd rescan`.

## [0.6.0-rc3] - 2026-08-07

Three fixes and a dependency bump on top of `0.6.0-rc2`. The lightwalletd backend itself is
unchanged.

### Fixed
- `getwalletinfo.transparent.restorable` no longer reports `false` for a from-seed restore that has issued no addresses. Creating an account always derives and exposes the account's default Unified Address, whose diversifier index is the seed's first index valid for every receiver; with a Sapling receiver in play that index is 0 for only about half of seeds and 3 or more for roughly one in eight. The reported recovery horizon assumed the floor was always 0, so any seed whose default index exceeded the gap limit was described as beyond its own recovery window. The horizon is now anchored at the restore floor, the larger of `transparent_initial_scan` and the default-address frontier, through a single helper shared by the wallet reads, the beyond-gap issuance classification, and the low-headroom warnings. Only the reported horizon was ever wrong: the exposure itself is re-derived identically by every restore of a seed, so two restores of the same seed always agreed and no funds were at risk.
- A wallet that meets an unrecoverable reorg halts instead of retrying forever. When a reorg conflicts at a height with no note-commitment-tree checkpoint below it that has a scanned block, every truncation target is refused and no retry can ever apply the range; the wallet nonetheless kept trying, dropping and re-establishing the upstream connection each time, which reads in the log like a flaky node rather than a wallet that needs rebuilding. That failure is now a distinct error carrying the conflict height and the rewind bounds, the sync loop treats it as terminal and says so once, and the wallet keeps serving commands and reads while it waits for an operator to rebuild the database with `zecd rescan`. No other failure class is treated as terminal.
- The light-mode regtest suite exercises a light upstream again. Six of its seven binaries were not swapping the backend, so under the light-mode setting they still ran against zebra and repeated the standard suite's coverage rather than testing light mode. Test-only; it did not affect a running daemon.

### Changed
- The librustzcash line moves to `zcash_client_sqlite 0.22.0-rc.8`, `pczt 0.9.3` and `orchard 0.15.5`, plus the pool-migration and proof-system crates those pull in. `zcash_client_backend` stays at `0.24.0-rc.7`, which is what the sqlite crate requires and the newest published. rc.8 is almost entirely pool-migration work over tables zecd never writes; the two changes that touch paths zecd uses are both more forgiving than before, and the orchard change shares setup across a batch of trial decryptions, which is throughput only on the block-scan path. Opening a wallet created on the previous pin migrates it forward on first start.
- The config-validation tests and the container smoke test now run against the configs that ship, rather than a config written for the test. The container additionally runs `config check` on the config the compose stack mounts, so the runtime image is proved to read a production-shaped config rather than only to report its version.

## [0.6.0-rc2] - 2026-08-06

Adds an optional lightwalletd backend. Everything in 0.6.0-rc1 is unchanged, and full mode
against a local zebra remains the default and the recommendation, so an existing deployment
that does not set a new `[backend] server` token is unaffected.

This is a 0.6.x-only addition: the 0.5.x line does not carry it.

### Added
- `[backend] server` accepts a lightwalletd gRPC endpoint as well as a local zebrad, so zecd can run without a fully synced local full node. The token selects the mode: `zebra` and `zebra://host:port` are full mode; `https://host[:port]`, `http://host:port`, a bare `host:port`, and the `zecrocks` preset are light mode. Every feature, including transparent addresses, works in both.
- TLS controls for a light upstream: `tls` forces or disables it (the default decides by locality, so loopback and private networks stay plaintext and public hosts get TLS), `tls_roots` picks the OS store or the embedded bundle, `tls_ca_file` adds a private CA, and `tls_pinned_sha256` pins the leaf certificate. Plaintext to a globally routable host is refused unless `allow_remote_cleartext` is set, because what it leaks is which addresses the wallet is asking about.
- `assume_transparent_in_compact_blocks` lets an operator assert that their lightwalletd serves transparent and Ironwood data inside compact blocks. The connect-time probe reads the advertised protocol version, and a transparent-enabled wallet refuses to run against a server that does not advertise it rather than silently never discovering those receives. No released lightwalletd populates that advertisement yet, so the assertion is currently required in practice.
- `zecd config check` gained the light-mode gates: it warns about a transparent wallet on a light upstream without the capability assertion, about `tls_insecure_skip_verify`, about a capability assertion that will be ignored on a zebra upstream, and about a large transparent address set on a light backend.

### Changed
- Transparent spend detection costs one upstream query per funded address, which is a local index lookup on zebra and a remote round trip on a light backend. A wallet tracking many funded transparent addresses is therefore still better served by its own zebra; both the daemon and `config check` say so once, at startup and on demand.

## [0.6.0-rc1] - 2026-08-05

A feature release: four additions to the RPC surface, two new offline subcommands, and a faster
start. Nothing here changes an existing response shape or default, so upgrading from 0.5.2 is a
drop-in. The one operational change is that release artifacts are named differently, which matters
only to a script that downloads them by filename.

### Added
- `z_waitforoperation "opid" ( timeout )` blocks until an async operation finishes and returns its status object, so a caller writes two calls instead of a poll-sleep loop. Timing out is not an error: the current queued or executing status comes back, and a `finished` flag distinguishes the two outcomes. The timeout defaults to 120 seconds and clamps at 3600, since a blocking call holds an RPC work-queue permit for its whole duration. The wait is non-destructive; `z_getoperationresult` remains the only reader that reaps.
- `waitfornewblock`, `waitforblock` and `waitforblockheight`, matching Bitcoin Core. All three block on the wallet's fully-scanned height rather than the chain tip, which is the answer to "has the wallet caught up to N?" that previously required reading the source. Polling a balance instead is wrong, because the mempool credits an incoming payment at zero confirmations, so a balance is satisfied before the confirming block is scanned and any height-dependent field read next may not be written yet.
- `z_getaddressforaccount` derives a transparent address at an explicit BIP 44 child index, and `getaddressinfo` on an own transparent address now reports `hdkeypath`, `ischange` and an `address_index` extension. Together these close the loop for an operator reconciling an issued transparent range against the chain: previously there was no way to ask for index N, and no way to learn which index `getnewaddress` had just handed out.
- `zecd derive-address` derives addresses with no network, no wallet database, no daemon and no datadir lock, so it runs beside a live one. Key material comes from an initialized wallet's account UFVK, so no seed is decrypted and a locked or watch-only wallet works, or from a mnemonic or a bare UFVK. It answers the chicken-and-egg for pre-provisioning deposit addresses, air-gapped setup, and pointing a miner at a wallet that does not exist yet.
- `zecd config check` resolves a config file with the exact binary about to be deployed and exits non-zero if that build would refuse it, without starting the daemon, taking the datadir lock, or writing anything. Every check is either the resolver itself or a helper the daemon calls at startup, so the check cannot reach a different verdict than the daemon would.
- `zecd config show` prints the effective configuration as round-trippable TOML: the file, flags and environment resolved together, with every unset key filled in by the build's default. Diffing two versions' output shows exactly which defaults an upgrade moves. Secrets are emitted as commented-out key names, never values.

### Changed
- The Orchard proving key builds in the background instead of before the daemon binds its listeners. Startup previously spent seconds of CPU, and considerably more on a small machine, unreachable and not syncing, to produce a key that only sends need. The first send awaits the build, which on any real deployment has long since finished.
- Release artifacts use one architecture token per target, so a listing reads `zecd-<version>-linux-amd64.tar.gz` next to `zecd_<version>_amd64.deb` rather than mixing Debian names with Rust target triples. The per-file `.sha256` sidecars are replaced by a single `SHA256SUMS` in the standard `sha256sum -c` format.
- The librustzcash wallet crates move to `zcash_client_backend 0.24.0-rc.7` and `zcash_client_sqlite 0.22.0-rc.7`. rc.7 records a transaction's Ironwood outputs when extracting a PCZT, so the workaround that re-decrypted a just-stored send to recover its memos is gone. Opening an existing wallet runs an additive schema migration.

## [0.5.2] - 2026-08-03

Three fixes for wallets holding Ironwood notes, which since NU6.3 activated on mainnet at height
3,428,143 means any wallet whose shielded funds were received after that point. All three are live
behaviour rather than latent, so this release is worth taking.

### Fixed
- Transactions that spend Ironwood notes are rebroadcast. The unmined-transaction set qualified a transaction by checking that it spends something the wallet owns, and that test covered sapling, orchard and transparent spends only. An ironwood spend is recorded separately, so after NU6.3 no send qualified at all: a send whose broadcast failed, which is the case rebroadcast exists for, was never retransmitted and sat unmined until it expired. Nothing reported an error, since the send returns a txid and the transaction is stored.
- A FullPrivacy send no longer crosses the Ironwood turnstile. The policy check asked whether a send involved Transparent, Sapling and Orchard and never asked about Ironwood, so a send spending ironwood notes to a Sapling or Orchard recipient passed unexamined, even though moving value between two pools reveals the amount on chain. The rule is now any transparent component, or more than one shielded pool.
- Outgoing history reduces an Ironwood output to the Orchard receiver it actually pays. Ironwood notes are received at ordinary Orchard addresses, but the reduction handled only transparent, Sapling and Orchard, so an ironwood row fell back to the full multi-receiver address the caller typed, which a restore from seed cannot reproduce.

### Added
- `getwalletinfo.transparent` reports the wallet's live lookahead window as `lookahead_from` and `lookahead_through`, both inclusive, alongside the existing `recovery_horizon`, plus a derived `restorable`. The two windows are anchored differently, and the difference decides whether funds survive a restore: the live window follows addresses handed out, while restore recovery follows funding, so a running wallet can credit a receive that a restore of the same seed would not rediscover. `restorable` is false exactly when the wallet is in that state, which happens only when an address is issued at or past the recovery horizon.

## [0.5.1] - 2026-08-01

The 0.5.1 line, released as `0.5.1-rc1` through `0.5.1-rc4` and unchanged since `0.5.1-rc4`.
Everything below is relative to 0.5.0; the release-candidate sections that follow are kept for
history.

Two of these fixes affect wallets running 0.5.0 with `[pools] transparent = true`, which is off
by default. If that is you, this release is worth taking.

### Added
- Coinbase spending. Transparent coinbase is swept with `z_shieldcoinbase` into a single shielded output once it reaches the 100-block maturity, which is the only shape consensus permits, since a transaction spending transparent coinbase may carry no transparent output at all. Shielded coinbase (ZIP-213) needs no special handling. `listunspent` tags transparent entries with zcashd's `generated` flag and excludes immature coinbase, which is reported as `getwalletinfo.immature_balance` until it matures.
- `zecd rescan` rebuilds a wallet whose database has become unusable, keeping `keys.toml` and the seed so the next start recreates the account and rescans from the birthday. It takes the datadir lock, so it refuses to run against a live daemon.
- A stuck sync says why it is stuck, distinguishing a network upgrade this build does not understand from a wallet database that cannot apply otherwise-valid blocks.
- `getbalances.mine.coinbase` and `getwalletinfo.transparent.coinbase_balance` report the unspent mature transparent coinbase value, which counts toward the balance but which no ordinary send can select; the insufficient-funds error now names that amount and points at `z_shieldcoinbase`.

### Changed
- The transparent gap limit is anchored at the issuance frontier, the highest of the last funded index, the last index handed out, and the `transparent_initial_scan` floor, so it composes with `transparent_initial_scan` and a stateless restore recovers up to the sum of the two. Anyone who inflated `transparent_gap_limit` to match a large initial scan should now reduce it: the daemon warns above 1000 and logs an error above 10000, neither blocking startup.
- `getreceivedbyaddress` and `listreceivedbyaddress` honor `include_immature_coinbase`, as Bitcoin Core does.
- Ironwood sends take the cached proving key rather than rebuilding one per send.
- The librustzcash wallet crates move to `zcash_client_backend 0.24.0-rc.6` and `zcash_client_sqlite 0.22.0-rc.6`.

### Fixed
- Transparent spends the wallet did not author itself are discovered. The spent output used to stay in the unspent set, so the wallet reported a balance it no longer held and could select that output for a send that then failed at broadcast. Watch-only wallets were the sharpest case, since every transparent spend they see is external.
- A received coinbase output is recorded as coinbase, so the maturity rule applies to it rather than letting it count as spendable immediately, and transparent-to-transparent sends exclude coinbase inputs, which would have been consensus-invalid.
- A restore no longer crawls or appears to stall. Transparent spend-detection requests are serviced to the chain tip instead of in roughly 40-block windows that each queued a successor, and a large `transparent_gap_limit` no longer re-derives the whole window on every recorded receive.
- `getwalletinfo.scanning.progress` reflects the whole scan instead of reading 1.0 from the start, and `scanning` no longer flips to false partway through a restore.

## [0.5.1-rc4] - 2026-07-31

### Fixed
- Transparent spends the wallet did not author itself are now discovered. The block scan matched only transparent outputs, and the address check that would have found such a spend is never requested for an output the scan itself recorded, which is every transparent receive. The spent output therefore stayed in the unspent set, so the wallet reported a balance it no longer held and could select that output for a send that then failed at broadcast. A restore of a wallet that had received and spent on a transparent address while down reported 0.7999 against an actual 0.2999. Each block's transparent inputs are now matched against the wallet's unspent outputs during the scan it already performs, at no extra request. This affects every release from 0.5.0 onward for wallets with `[pools] transparent = true`, which is off by default; shielded-only wallets find spends through note nullifiers and were never affected. Watch-only wallets are the sharpest case, since every transparent spend they see is external by definition.

## [0.5.1-rc3] - 2026-07-31

### Added
- `getbalances.mine.coinbase` and `getwalletinfo.transparent.coinbase_balance` report the unspent mature transparent coinbase value. Both are additive extensions, so the Bitcoin Core balance triple still totals the wallet. Mature coinbase counts toward the balance yet no ordinary send can select it, since consensus requires a transaction spending transparent coinbase to carry no transparent output at all; the insufficient-funds error now names that amount and points at `z_shieldcoinbase`.

### Changed
- The transparent gap limit is anchored at the issuance frontier, the highest of the last funded index, the last index handed out, and the `transparent_initial_scan` floor, rather than at the last funded index alone. It therefore composes with `transparent_initial_scan`: a stateless restore recovers up to the sum of the two. Anyone who inflated `transparent_gap_limit` to match a large `transparent_initial_scan` no longer needs to, and should reduce it, since the daemon now warns above 1000 and logs an error above 10000. Neither blocks startup.
- Ironwood sends take the cached proving key instead of the fused build path, which rebuilt its key on every send. The gate that forced this existed because the previously pinned dependency rejected Ironwood bundles; the published release candidate builds them.

### Fixed
- A large `transparent_gap_limit` no longer makes a restore appear to stall. Recording a transparent receive re-derives the whole gap window, once per already-recorded output of the same transaction, so a very wide window cost about a minute of address derivation per received output on the single-writer path. Reported against 0.5.1-rc2 as a restore frozen for hours with one core pegged.

## [0.5.1-rc2] - 2026-07-30

### Added
- `zecd rescan` rebuilds a wallet whose database has become unusable: it deletes the database only, keeping `keys.toml` and the seed, so the next start recreates the account from the seed and rescans from the birthday. It takes the datadir lock the way `init` does and so refuses to run against a live daemon.
- A stuck sync now says why it is stuck. zecd compares the network upgrades the node reports against the consensus rules it knows, warning ahead of an unknown pending upgrade and erroring on an active one, and it distinguishes a failure where the upstream served the blocks from one where the wallet database could not apply them.

### Changed
- `getreceivedbyaddress` and `listreceivedbyaddress` honor `include_immature_coinbase`, excluding immature transparent coinbase from their totals unless it is set, as Bitcoin Core does. Shielded coinbase has no maturity rule and always counts.
- The librustzcash wallet crates move to `zcash_client_backend 0.24.0-rc.6` and `zcash_client_sqlite 0.22.0-rc.6`.

### Fixed
- A wallet restoring from its birthday no longer crawls through transparent spend detection. The requests that find those spends arrive in roughly 40-block windows, each queueing its successor, so one reused address could take thousands of sequential queries across a long restore; they are now serviced through to the chain tip in one query. Anyone restoring a transparent wallet on 0.5.0 or 0.5.1-rc1 would have seen this as a `pending_enhancements` count sitting flat for far longer than the block scan itself.
- `getwalletinfo.scanning.progress` reflects the whole scan rather than reading 1.0 from the start, and `scanning` no longer flips to false partway through a restore.
- An enhancement request whose start height is beyond the chain tip is skipped rather than reported as checked, which had aborted the whole enhancement pass on every retry until the funding transaction was mined.

## [0.5.1-rc1] - 2026-07-28

### Added
- Coinbase spending: zecd can spend block rewards mined to its own addresses. Transparent coinbase is swept with `z_shieldcoinbase` into a single shielded output once it reaches the 100-block maturity, which is the only shape consensus permits - a transaction spending transparent coinbase may carry no transparent output at all, not even change. It takes zcashd's signature and returns zcashd's `{remainingUTXOs, remainingValue, shieldingUTXOs, shieldingValue, opid}` shape, and runs as an async operation. Shielded coinbase (ZIP-213) needs no special handling and spends as an ordinary note.
- `listunspent` tags transparent entries with zcashd's `generated` flag and, like Bitcoin Core's `AvailableCoins`, excludes immature coinbase; that value is reported as `getwalletinfo.immature_balance` until it matures.

### Fixed
- A received coinbase output is now recorded as coinbase, so the maturity rule actually applies to it. It had been stored without the marker that identifies a coinbase transaction, letting such a UTXO count as spendable straight away.
- Transparent-to-transparent sends exclude coinbase inputs from selection. That path always creates transparent outputs, so spending coinbase through it would have been rejected by consensus.

## [0.5.0] - 2026-07-28

The 0.5.0 line, released as `0.5.0-rc1` through `0.5.0-rc4` and unchanged since `0.5.0-rc4`.
Everything below is relative to 0.4.3; the release-candidate sections that follow are kept for
history.

### Added
- Ironwood (NU6.3 / V6) support: receive discovery, balance rollup, `pool == "ironwood"` labelling, and the Ironwood send and proof path, with an NU6.3 regtest end-to-end covering receive, send, and memo decryption. Compiled unconditionally and activated by consensus height - on for testnet, off for mainnet, opt-in on regtest - so no build flag is needed.
- `zecd example-config` prints the annotated example configuration, to stdout or to a file with `-o` (which refuses to overwrite an existing one without `--force`), so a starting config no longer has to be found in a source tree.

### Changed
- The librustzcash crates are consumed from crates.io rather than a pinned git revision, so a build pulls no git dependency: the wallet crates as ironwood release candidates (`zcash_client_backend 0.24.0-rc.4`, `zcash_client_sqlite 0.22.0-rc.4`) and the rest as finals, with `pczt` at 0.9.1.
- The pinned zebra release is 6.2.2, for CI, the ironwood regtest tier, and the Docker compose stack.

### Fixed
- Spends of the wallet's own transparent outputs are now discovered. zecd left librustzcash's address-index data requests, the ones that find those spends, out of the enhancement drain, so they went unanswered.

### Security
- The `RUSTSEC-2026-0009` advisory exception is gone. The newer dependency line no longer holds `time` back, so the advisory is fixed rather than excepted. `spin` also moves off the yanked 0.9.8.

## [0.5.0-rc4] - 2026-07-27

### Added
- `zecd example-config` prints the annotated example configuration, to stdout or to a file with `-o` (which refuses to overwrite an existing one without `--force`), so a starting config no longer has to be found in a source tree.

### Changed
- The librustzcash crates move up to the newer ironwood release candidates (`zcash_client_backend 0.24.0-rc.4`, `zcash_client_sqlite 0.22.0-rc.4`) and the leaf-crate finals they require; `pczt` is now a final release at 0.9.1.
- The pinned zebra release is 6.2.2, for CI, the ironwood regtest tier, and the Docker compose stack.

### Fixed
- Spends of the wallet's own transparent outputs are now discovered. zecd left librustzcash's address-index data requests, the ones that find those spends, out of the enhancement drain, so they went unanswered.

### Security
- The `RUSTSEC-2026-0009` advisory exception is gone. The newer dependency line no longer holds `time` back, so the advisory is fixed rather than excepted. `spin` also moves off the yanked 0.9.8.

## [0.5.0-rc3] - 2026-07-13

### Changed
- The librustzcash crates are now consumed from crates.io - the wallet crates as release candidates (`zcash_client_backend 0.24.0-rc.1`, `zcash_client_sqlite 0.22.0-rc.1`, `pczt 0.8.0-rc.1`, `zip321 0.9.0-rc.1`) and the rest as finals - instead of a pinned git revision, so a build no longer pulls any git dependency.

## [0.5.0-rc2] - 2026-07-12

### Changed
- librustzcash is repointed from the interim zecrocks fork to the upstream zcash/librustzcash ironwood line; its fixes have landed upstream, so the fork is no longer needed.
- Rebased onto 0.4.3, so the ironwood line now carries every 0.4.x maintenance fix through 0.4.3 (Sapling-output fused-path routing, the `/readyz` "synced" default with per-wallet `scan_lag`, and the host-local datadir-lock documentation).

## [0.5.0-rc1] - 2026-07-09

### Added
- Ironwood (NU6.3 / V6) support: receive discovery, balance rollup, `pool == "ironwood"` labelling, and the Ironwood send and proof path, with an NU6.3 regtest end-to-end covering receive, send, and memo decryption. Compiled unconditionally and activated by consensus height - on for testnet, off for mainnet, opt-in on regtest - so no build flag is needed. Pins librustzcash to a working zecrocks fork, to be repointed to mainline before release.

## [0.4.3] - 2026-07-12

### Added
- Published on crates.io: install with `cargo install zecd`. Registry builds are not bit-reproducible; the Docker images remain so.

### Changed
- `/readyz` now defaults to "synced" readiness (ready only once the wallet has scanned to near the tip and drained the enhancement backlog) and surfaces a per-wallet `scan_lag`; set `readiness = "connected"` for the old reachability-only behavior.
- The example Docker Compose stack pins `zfnd/zebra:6.0.0`.

### Fixed
- A send that pays a Sapling output is routed to the fused build path, since the cached-proving-key path has no Sapling verifying key.

### Security
- Document that the single-instance datadir lock is host-local (it does not span hosts over a network filesystem) and stamp the lockfile with its holder.

## [0.4.2] - 2026-07-07

### Fixed
- `z_sendmany` with `privacyPolicy=AllowFullyTransparent` no longer rejects a bare transparent recipient; the top privacy rung had been dropped, so the send was wrongly refused as needing `AllowRevealedRecipients`.

### Security
- `getrawtransaction`, `sendrawtransaction`, and the transparent address-index lookups no longer leak the upstream zebra host, port, or cookie-file path to the RPC client; the detail is logged server-side and a generic message is returned.
- The age identity must resolve to a regular file with owner-only permissions; a symlink is followed (so a Kubernetes Secret mount still works) and the resolved target's file type and mode are enforced, with a dangling symlink failing closed.
- Bump `crossbeam-epoch` to 0.9.20 for RUSTSEC-2026-0204.

## [0.4.1] - 2026-07-05

### Added
- `signmessage`/`verifymessage` for transparent addresses.

## [0.4.0] - 2026-07-04

### Added
- Opt-in transparent (t-address) receiving, with restore recovery via a configurable `transparent_gap_limit`.
- Transparent spending: sends can be funded from transparent UTXOs (auto-shielded through the builder) with ZIP-317 coin selection and exact fees.
- `transparent_initial_scan` pre-exposure so a stateless restore rediscovers funds sent to high address indices, derived incrementally so a deep scan never freezes the daemon.
- Transparent mempool and block scanning for transparent receive discovery and 0-conf visibility.
- Regtest end-to-end coverage for fully-transparent and tri-pool `z_sendmany`.

### Changed
- `z_sendmany`'s privacy policy gains a fourth rung, `AllowFullyTransparent`, permitting fully-transparent sends; transparent recipients remain rejected under stricter policies.
- Transparent addresses are always issued as bare t-addresses, never embedded in a unified address.

## [0.3.4] - 2026-07-12

### Added
- Published on crates.io: install with `cargo install zecd`. Registry builds are not bit-reproducible; the Docker images remain so.

### Changed
- `/readyz` now defaults to "synced" readiness (ready only once the wallet has scanned to near the tip and drained the enhancement backlog) and surfaces a per-wallet `scan_lag`; set `readiness = "connected"` for the old reachability-only behavior.
- The example Docker Compose stack pins `zfnd/zebra:6.0.0`.

### Fixed
- A send that pays a Sapling output is routed to the fused build path, since the cached-proving-key path has no Sapling verifying key.

### Security
- Document that the single-instance datadir lock is host-local (it does not span hosts over a network filesystem) and stamp the lockfile with its holder.

## [0.3.3] - 2026-07-06

### Security
- `getrawtransaction` and `sendrawtransaction` errors no longer leak the upstream zebra host, port, or cookie-file path to the RPC client; the detail is logged server-side and a generic message is returned.
- The age identity must resolve to a regular file with owner-only permissions; a symlink is followed (so a Kubernetes Secret mount still works) and the resolved target's file type and mode are enforced, with a dangling symlink failing closed.
- Bump `crossbeam-epoch` to 0.9.20 for RUSTSEC-2026-0204.

## [0.3.2] - 2026-07-03

### Added
- `[spend] pipeline_proving` (default off): prove a send off the single-writer actor so a long send no longer freezes background sync.

### Changed
- Readiness (`synced` mode), `getwalletinfo.scanning`, and `getblockchaininfo.initialblockdownload` now also account for the post-scan transaction-enhancement backlog, surfaced per-wallet as `pending_enhancements`; a wallet is not "ready" until memos have been backfilled.
- `z_sendmany`'s `privacyPolicy` is a three-rung ladder (`FullPrivacy` / `AllowRevealedAmounts` / `AllowRevealedRecipients`); a transparent recipient is now rejected under every policy short of `AllowRevealedRecipients`.
- RPC argument errors follow Bitcoin Core's taxonomy (missing -1, wrong type -3, out of range -8) and enforce arity.

### Fixed
- A wallet no longer reports ready while the post-scan enhancement backlog is still draining (memos temporarily missing with no signal).
- Chain-status RPCs (`getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getblockhash`, `getblockheader`) honor `/wallet/<name>` routing instead of always reporting the default wallet.
- `z_sendmany` accepts zero-valued (memo-only) outputs; the privacy-policy collapse that let stricter policies pay transparent recipients is fixed.
- Already-expired sends sync to the real chain tip before spending.
- `gettransaction` no longer over-reports the received amount by the fee.
- `listsinceblock` no longer wedges permanently after a reorg.
- Bound block-cache metadata growth and harden reorg recovery so the cache cannot grow without limit.
- Bound the full zebra request and response round-trip with the request timeout, so a stalled upstream cannot wedge sync.
- Pace reconnects with the exponential backoff after a post-connection failure, so a reachable-but-degraded upstream can no longer drive a tight reconnect loop that pegs a core.

### Security
- `walletlock` zeroizes the decrypted seed immediately via a fast path that bypasses the actor's command queue, so it takes effect even while the actor is mid-proof on a long send.
- Cap a wallet's in-flight async operations to bound a `z_sendmany` denial-of-service.
- Panic-isolate the block-scan and enhancement paths so hostile chain data cannot kill the single-writer actor.
- Gate credentialed zebra RPC connections behind a locality check, refusing cleartext auth to a globally-routable host unless `[backend] allow_remote_cleartext` is set.
- Bind the wallet database to the account viewing key recorded in `keys.toml`, so a mismatched database or keys file is detected instead of silently used.
- Only an explicit environment variable opts out of seed-memory hardening; an unset value no longer disables it.
- Warn at startup when the RPC password is passed via `--rpcpassword`, since it is visible to local users; prefer the environment variable or `password_file`.
- Bump `anyhow` to 1.0.103 for RUSTSEC-2026-0190.
- Harden config clamping, error disclosure, and SIGTERM shutdown.
- Reject unified addresses carrying a transparent receiver in `is_mine`.
- Harden cookie-file writes against symlink and stale-permission exposure.
- Reject out-of-range zebra responses (a mismatched tree-state height or an oversized per-block transaction count) as transport errors before they reach the scanner.
- Warn when an unencrypted wallet auto-unlocks its seed at startup, and document the assumed deployment posture (trust boundary) in the operations guide.

## [0.3.1] - 2026-06-23

### Changed
- Outgoing transaction history is deterministic across a restore from seed.
- Run SQLite `synchronous = NORMAL` on the writer connection (WAL-safe, much faster on networked or encrypted storage).
- Reduce raw-SQL coupling to librustzcash's schema in wallet reads.
- Log the client IP on RPC auth attempts.

### Fixed
- Treat code-less zebra RPC errors as broadcast rejections instead of acceptance.

### Security
- Detect and reject hand-spliced unified addresses across own-address RPCs.
- Refuse to load over-permissive age identity files.

## [0.3.0] - 2026-06-20

### Added
- Make zecd stateless: remove address labels and off-chain state.
- `z_getaddressforaccount` RPC for zcashd-compatible unified-address derivation.
- Orchard proving-key cache to speed up sends.
- mimalloc on musl builds to restore Orchard proving performance.
- Single-instance datadir lock preventing two zecd processes on one directory.
- Bootstrap a wallet from `keys.toml` on an empty data directory.
- Configurable `/readyz` readiness (connected vs fully synced).

### Changed
- Cap the Orchard action count per send to bound memory and proving cost.
- Improve logging (wallet names, RPC auth, zebra connect and disconnect).
- Remove dead code (unused functions, fields, error codes, dependencies).

### Fixed
- Self-payments are no longer hidden from history RPCs.
- Restored wallets correctly detect unfunded addresses as `is_mine`.
- Validate fresh addresses in `listreceivedbyaddress`.

## [0.2.0] - 2026-06-18

Initial release: a Bitcoin Core-style JSON-RPC wallet server for Orchard-shielded
Zcash, backed entirely by librustzcash and running as a light client.

### Added
- bitcoind-compatible JSON-RPC server (framing, error codes, Basic and cookie auth, `rpcauth` multi-user credentials).
- Single-writer wallet actor with a background sync loop; reads served from short-lived connections.
- Orchard unified addresses, per-pool balances, shielded sends, and transaction history, with zcashd-style async `z_sendmany` operation tracking.
- Bitcoin-Core-style passphrase wallet encryption; age-encrypted seed at rest.
- Direct-to-zebra chain backend, watch-only wallets via UFVK import, and configurable shielded pools.
- Health and readiness server, structured logging, reproducible Docker and `.deb` builds, and a tag-driven release workflow.
- Extensive regtest end-to-end harness and Bitcoin Core conformance tests.

### Changed
- Slim zecd to zebra-only: remove lightwalletd, cloud-KMS, SOCKS5, and Prometheus.
- `FullPrivacy` now means a single shielded pool.

### Security
- Pre-release audit hardening; refuse to start on mainnet with the placeholder RPC password; enforce a 12-character passphrase minimum.

[0.10.0]: https://github.com/zecrocks/zecd/compare/v0.9.0...v0.10.0
[0.10.0-rc1]: https://github.com/zecrocks/zecd/compare/v0.9.0...v0.10.0-rc1
[0.9.0]: https://github.com/zecrocks/zecd/compare/v0.8.2...v0.9.0
[0.9.0-rc5]: https://github.com/zecrocks/zecd/compare/v0.9.0-rc4...v0.9.0-rc5
[0.9.0-rc4]: https://github.com/zecrocks/zecd/compare/v0.9.0-rc3...v0.9.0-rc4
[0.9.0-rc3]: https://github.com/zecrocks/zecd/compare/v0.9.0-rc2...v0.9.0-rc3
[0.9.0-rc2]: https://github.com/zecrocks/zecd/compare/v0.9.0-rc1...v0.9.0-rc2
[0.9.0-rc1]: https://github.com/zecrocks/zecd/compare/v0.8.1...v0.9.0-rc1
[0.8.1]: https://github.com/zecrocks/zecd/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/zecrocks/zecd/compare/v0.7.0...v0.8.0
[0.8.0-rc3]: https://github.com/zecrocks/zecd/compare/v0.8.0-rc2...v0.8.0-rc3
[0.8.0-rc2]: https://github.com/zecrocks/zecd/compare/v0.8.0-rc1...v0.8.0-rc2
[0.8.0-rc1]: https://github.com/zecrocks/zecd/compare/v0.7.0...v0.8.0-rc1
[0.7.0]: https://github.com/zecrocks/zecd/compare/v0.6.3...v0.7.0
[0.7.0-rc5]: https://github.com/zecrocks/zecd/compare/v0.7.0-rc4...v0.7.0-rc5
[0.7.0-rc4]: https://github.com/zecrocks/zecd/compare/v0.7.0-rc3...v0.7.0-rc4
[0.7.0-rc3]: https://github.com/zecrocks/zecd/compare/v0.7.0-rc2...v0.7.0-rc3
[0.7.0-rc2]: https://github.com/zecrocks/zecd/compare/v0.7.0-rc1...v0.7.0-rc2
[0.7.0-rc1]: https://github.com/zecrocks/zecd/compare/v0.6.3...v0.7.0-rc1
[0.6.4]: https://github.com/zecrocks/zecd/compare/v0.6.3...v0.6.4
[0.6.4-rc1]: https://github.com/zecrocks/zecd/compare/v0.6.3...v0.6.4-rc1
[0.6.3]: https://github.com/zecrocks/zecd/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/zecrocks/zecd/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/zecrocks/zecd/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/zecrocks/zecd/compare/v0.5.2...v0.6.0
[0.6.0-rc3]: https://github.com/zecrocks/zecd/compare/v0.6.0-rc2...v0.6.0-rc3
[0.6.0-rc2]: https://github.com/zecrocks/zecd/compare/v0.6.0-rc1...v0.6.0-rc2
[0.6.0-rc1]: https://github.com/zecrocks/zecd/compare/v0.5.2...v0.6.0-rc1
[0.5.2]: https://github.com/zecrocks/zecd/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/zecrocks/zecd/compare/v0.5.0...v0.5.1
[0.5.1-rc4]: https://github.com/zecrocks/zecd/compare/v0.5.1-rc3...v0.5.1-rc4
[0.5.1-rc3]: https://github.com/zecrocks/zecd/compare/v0.5.1-rc2...v0.5.1-rc3
[0.5.1-rc2]: https://github.com/zecrocks/zecd/compare/v0.5.1-rc1...v0.5.1-rc2
[0.5.1-rc1]: https://github.com/zecrocks/zecd/compare/v0.5.0...v0.5.1-rc1
[0.5.0]: https://github.com/zecrocks/zecd/compare/v0.4.3...v0.5.0
[0.5.0-rc4]: https://github.com/zecrocks/zecd/compare/v0.5.0-rc3...v0.5.0-rc4
[0.5.0-rc3]: https://github.com/zecrocks/zecd/compare/v0.5.0-rc2...v0.5.0-rc3
[0.5.0-rc2]: https://github.com/zecrocks/zecd/compare/v0.5.0-rc1...v0.5.0-rc2
[0.5.0-rc1]: https://github.com/zecrocks/zecd/compare/v0.4.2...v0.5.0-rc1
[0.4.3]: https://github.com/zecrocks/zecd/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/zecrocks/zecd/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/zecrocks/zecd/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/zecrocks/zecd/compare/v0.3.2...v0.4.0
[0.3.4]: https://github.com/zecrocks/zecd/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/zecrocks/zecd/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/zecrocks/zecd/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/zecrocks/zecd/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/zecrocks/zecd/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zecrocks/zecd/releases/tag/v0.2.0
