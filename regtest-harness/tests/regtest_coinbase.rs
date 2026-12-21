//! Coinbase spending end-to-end: prove zecd can spend block rewards mined directly to its own
//! addresses - both kinds Zcash supports.
//!
//! **Transparent coinbase** (`regtest_transparent_coinbase_shield_and_spend`): consensus requires
//! a transaction spending a transparent coinbase output to have *no transparent outputs at all*
//! (`bad-txns-coinbase-spend-has-transparent-outputs`, active on mainnet/testnet), plus the
//! 100-block maturity rule. So the only legal spend shape is coinbase → shielded with no change -
//! zcashd's `z_shieldcoinbase` - after which the funds spend as ordinary Orchard notes. This test
//! mines coinbases to zecd's own t-address and asserts the whole ladder: the receive is
//! discovered and classified coinbase (`immature_balance`, hidden from `listunspent`); while
//! immature nothing can spend it (t→t send and `z_shieldcoinbase` both `-6`); once mature it
//! surfaces (`listunspent` `generated: true`, spendable balance) but the t→t path *still* refuses
//! it (coinbase is excluded from regular selection); `z_shieldcoinbase` (with a `limit`, then a
//! sweep) shields it - the mined shielding tx provably has an empty `vout` - and the resulting
//! Orchard funds are then spent with a normal `sendtoaddress`.
//!
//! **Shielded coinbase** (`regtest_shielded_coinbase_receive_and_spend`, ZIP-213): a miner may
//! mine directly to a shielded (Orchard) address; such coinbase notes have **no** maturity rule
//! and no spend restriction - they are ordinary notes from birth (zcashd's
//! `mining_shielded_coinbase.py` proves the same). This test points zebra's `miner_address` at
//! zecd's own unified address, receives the Orchard coinbase notes, and spends them long before
//! 100 confirmations. Requires a zebrad whose block template can build shielded coinbase
//! (zebra ≥ 6.0.0 - 5.0.0 builds an Orchard coinbase whose proof fails its own validation), so
//! the test probes by mining its seed blocks and self-skips on a rejected template; set
//! `ZECD_REGTEST_REQUIRE_SHIELDED_COINBASE=1` to make that a hard failure instead (for runs
//! against a zebrad known to support it, e.g. the weekly `latest` leg).
//!
//! **Neither test restarts zebra.** Both derive zecd's miner address *offline* from
//! [`COINBASE_MNEMONIC`] (`derive_address_offline`, the same trick the funder uses) and start
//! zebra mining there from genesis, so the chain is in its final shape before the daemon exists.
//! Do not go back to "start zecd, ask it for an address, restart zebra to mine there": that hands
//! the daemon a chain about to be rewound underneath it - zebra's non-finalized-state backup is
//! written by an asynchronous task, so the restart silently drops the blocks the daemon just
//! scanned, and a wallet that young cannot rewind below its own birthday checkpoint. It wedges,
//! retrying `unrecoverable reorg` forever, and the test dies on a sync timeout. That was
//! previously hidden only by the seconds the daemon spent building its proving key before it
//! first scanned.
//!
//! The wallet's birthday is one past the seed blocks, so the handful of coinbases mined before it
//! exists are below its birthday and invisible - the coinbase set the assertions key on stays
//! exactly the blocks mined after startup.
//!
//! The transparent test runs with NU8 active from [`NU8_HEIGHT`] (its birthday) on the node
//! legs, so the coinbases it counts are v7 transactions (a ZIP 248 coinbase bundle, no
//! null-prevout input); the shielded test stays pre-NU8. The light-mode leg runs both pre-NU8.
//!
//! Neither test needs the funding wallet: the node's own `generate` mines straight
//! to zecd. Runs against whichever node `ZECD_REGTEST_NODE` selects; skips cleanly unless that
//! node's binary variable (`ZEBRAD_BIN` / `ZAKURAD_BIN`) is set.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zecd_regtest_harness::{
    attach_backend, derive_address_offline, pick_port, resolve_node_bin, zecd_backend_is_lwd,
    Zebrad, Zecd, ZecdConfig, SEED_MINER_ADDRESS,
};

/// NU8 activation for the transparent test, which is also its birthday: every coinbase the
/// assertions count is a v7 transaction, whose ZIP 248 coinbase bundle has no null-prevout
/// input. That is the coinbase mainnet mines from block 3,685,000, and the shape the zebra
/// backend once read as an ordinary transaction. A multiple of 3 above the tier's NU7 (12).
const NU8_HEIGHT: u32 = 15;
/// The tier's NU6.3 and NU7, set here only when the environment leaves them unset (a local run).
const DEFAULT_NU63_HEIGHT: u32 = 8;
const DEFAULT_NU7_HEIGHT: u32 = 12;

/// Serializes the two tests: the transparent one sets `ZECD_REGTEST_NU8_HEIGHT` for the
/// process (the node config is written from it and zecd inherits it), which the shielded one
/// must not see. CI runs the binary single-threaded anyway; this keeps a local run honest.
static CHAIN_ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Removes `ZECD_REGTEST_NU8_HEIGHT` again when the transparent test ends, panics included.
struct Nu8Env;

impl Nu8Env {
    fn set() -> Nu8Env {
        if std::env::var_os("ZECD_REGTEST_NU63_HEIGHT").is_none() {
            std::env::set_var("ZECD_REGTEST_NU63_HEIGHT", DEFAULT_NU63_HEIGHT.to_string());
        }
        if std::env::var_os("ZECD_REGTEST_NU7_HEIGHT").is_none() {
            std::env::set_var("ZECD_REGTEST_NU7_HEIGHT", DEFAULT_NU7_HEIGHT.to_string());
        }
        std::env::set_var("ZECD_REGTEST_NU8_HEIGHT", NU8_HEIGHT.to_string());
        Nu8Env
    }
}

impl Drop for Nu8Env {
    fn drop(&mut self) {
        std::env::remove_var("ZECD_REGTEST_NU8_HEIGHT");
    }
}

/// The wallet under test is restored from a known phrase so its miner address can be derived
/// before the daemon exists (see the module docs). This is the repo's committed throwaway testnet
/// phrase - regtest only, it controls nothing of value.
const COINBASE_MNEMONIC: &str = "mechanic vehicle helmet decide plug gorilla frost dial october \
midnight culture idea mountain fame park social drip bid doctor scatter glance defy moment stage";

/// Blocks mined before zecd starts, so `zecd init --restore` has a chain to anchor on. They pay
/// zecd (zebra mines to it from genesis) but sit below its birthday, so the wallet ignores them.
/// Two is the lowest workable count: the birthday is [`BIRTHDAY`] = `SEED_BLOCKS + 1`, and the
/// restore anchors on the tree state at `birthday - 1`, which genesis does not have.
const SEED_BLOCKS: u32 = 2;

/// The restored wallet's birthday. **Inclusive** - the wallet scans this height - so it is one
/// past the seed blocks, leaving every counted coinbase among the blocks mined after startup.
/// (At `SEED_BLOCKS` the last seed block is scanned too, which showed up as one coinbase more
/// than the assertions expect.)
const BIRTHDAY: u32 = SEED_BLOCKS + 1;

/// The transparent test's seed blocks: up to just below [`NU8_HEIGHT`], so its birthday is the
/// activation height and every coinbase it counts is mined under NU8 (on the node legs).
const TRANSPARENT_SEED_BLOCKS: u32 = NU8_HEIGHT - 1;

/// Coinbases mined to zecd before the maturity/aging phase (the deterministic assertion set).
const ZECD_COINBASES: u64 = 8;
/// How long the mature-coinbase `-6` refusal may take (step 8). It selects nothing and proves
/// nothing, so anything beyond a few seconds means the request queued behind the actor rather
/// than being served; 109s was the measured symptom of the spend-search re-fetch loop that
/// `tx_already_recorded` closes. Generous on purpose - a starvation guard, not a latency SLO.
const REFUSAL_MAX_LATENCY: Duration = Duration::from_secs(45);
const SYNC_TIMEOUT: Duration = Duration::from_secs(240);
const OP_TIMEOUT: Duration = Duration::from_secs(240);
const SPEND_TIMEOUT: Duration = Duration::from_secs(240);

/// Poll `getpeerinfo` until zecd reports `conn_state == "ready"`.
///
/// **Call this only once a block at or above the wallet's birthday has been mined.** Both tests
/// restore at a birthday one past the seed blocks, and a wallet whose birthday is above the chain
/// tip has nothing to scan and never leaves `syncing` - so waiting for readiness before mining
/// burns the whole timeout and fails the test.
async fn wait_ready(zecd: &Zecd) {
    let deadline = Instant::now() + SYNC_TIMEOUT;
    loop {
        let peers = zecd
            .call("getpeerinfo", json!([]))
            .await
            .expect("getpeerinfo");
        if peers
            .as_array()
            .and_then(|a| a.first())
            .is_some_and(|p| p["conn_state"] == "ready")
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "zecd never reached ready: {peers}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// zebra's current block height.
async fn zebra_tip(zebrad: &Zebrad) -> u64 {
    zebrad
        .rpc("getblockcount", json!([]))
        .await
        .expect("zebra getblockcount")
        .as_u64()
        .expect("block count")
}

/// Sync zecd to zebra's tip and give the caught-up pass a beat to settle.
async fn sync_to_tip(zecd: &Zecd, zebrad: &Zebrad) {
    let tip = zebra_tip(zebrad).await;
    zecd.wait_until_synced(tip, SYNC_TIMEOUT)
        .await
        .expect("zecd sync to tip");
    tokio::time::sleep(Duration::from_secs(2)).await;
}

/// Drive a `z_shieldcoinbase`-style opid to completion and return the txid.
///
/// This is the poll-sleep-check loop `z_waitforoperation` exists to delete: one blocking call
/// replaces it, and the result is then reaped so the registry doesn't retain it (the wait is
/// deliberately non-destructive). Doubles as this tier's live coverage of the RPC.
async fn await_op_txid(zecd: &Zecd, opid: &str) -> String {
    let waited = zecd
        .call(
            "z_waitforoperation",
            json!([opid, OP_TIMEOUT.as_secs() as i64]),
        )
        .await
        .expect("z_waitforoperation");
    // `finished` distinguishes "the operation ended" from "the wait timed out" - both come back
    // as a successful call, so assert it separately or a slow op reads as a failed one.
    assert_eq!(
        waited["finished"], true,
        "waiting on {opid} timed out rather than observing it finish: {waited}"
    );
    assert_eq!(
        waited["status"], "success",
        "operation {opid} did not succeed: {waited}"
    );
    let txid = waited["result"]["txid"]
        .as_str()
        .expect("op result txid")
        .to_string();

    // The wait left the operation in place, so the reap still finds it exactly once.
    let reaped = zecd
        .call("z_getoperationresult", json!([[opid]]))
        .await
        .expect("z_getoperationresult");
    assert_eq!(
        reaped.as_array().and_then(|a| a.first()).map(|e| &e["id"]),
        Some(&json!(opid)),
        "the non-destructive wait must leave the result for z_getoperationresult: {reaped}"
    );

    txid
}

/// getbalance as float ZEC (fine for assertions against exact zatoshi-derived sums).
async fn balance_zec(zecd: &Zecd) -> f64 {
    zecd.call("getbalance", json!([]))
        .await
        .expect("getbalance")
        .as_f64()
        .expect("balance number")
}

#[tokio::test]
async fn regtest_transparent_coinbase_shield_and_spend() {
    // Runs against whichever node the leg selected (`ZECD_REGTEST_NODE`), so the whole coinbase
    // ladder is exercised on zebra and zakura alike; skips only when that node's binary is absent.
    let Some(zebrad_bin) = resolve_node_bin() else {
        eprintln!(
            "SKIP regtest_transparent_coinbase_shield_and_spend: set the node binary variable \
             (ZEBRAD_BIN / ZAKURAD_BIN) to run the coinbase e2e. The harness still compiled."
        );
        return;
    };
    let _serial = CHAIN_ENV.lock().await;
    // Before anything spawns: the node and zecd read it at startup. Node legs only: light mode
    // stays pre-NU8, as `regtest_nu8_crossing` does.
    let nu8 = (!zecd_backend_is_lwd()).then(Nu8Env::set);

    // 1. zecd's addresses, derived offline before anything runs (see the module docs). Index 0 is
    //    the miner address: librustzcash exposes it at account creation, so the wallet credits
    //    coinbase mined there from the moment it exists, without ever issuing it.
    let taddr = derive_address_offline(COINBASE_MNEMONIC, "transparent", 0)
        .expect("derive zecd's miner t-address offline");
    let own_ua =
        derive_address_offline(COINBASE_MNEMONIC, "orchard", 0).expect("derive zecd's UA offline");

    // 2. zebra mining to zecd from genesis, plus a couple of blocks so zecd can init off a live
    //    chain. No restart, so no block the assertions rely on can be dropped.
    let zebrad = Zebrad::start_with_miner(&zebrad_bin, &taddr)
        .await
        .expect("start zebrad");
    zebrad
        .generate_blocks(TRANSPARENT_SEED_BLOCKS)
        .await
        .expect("seed the chain");

    // 3. zecd with transparent receiving, restored from the phrase the addresses came from.
    //    `AllowFullyTransparent` so the t→t path is *reachable* - the point of the
    //    immature/mature `-6` assertions below is that even the most permissive
    //    transparent-spend policy refuses coinbase UTXOs. The birthday is the seed height, so the
    //    seed blocks' coinbases stay invisible and every counted coinbase is mined below.
    let mut cfg = ZecdConfig::new(zebrad.rpc_port, pick_port().expect("pick zecd rpc port"));
    cfg.transparent = true;
    cfg.privacy_policy = Some("AllowFullyTransparent".to_string());
    cfg.restore_mnemonic = Some(COINBASE_MNEMONIC.to_string());
    cfg.birthday = Some(TRANSPARENT_SEED_BLOCKS + 1);
    // On the zecd-lwd leg the wallet runs in light mode. That is the leg that matters for the
    // maturity ladder: lightwalletd's compact transaction carries no coinbase transaction, so
    // the coinbase marker (`tx_index = 0`) is recorded only because the sync engine fetches the
    // transaction for a coinbase output that pays the wallet. Without that, step 4's
    // immature-coinbase assertions fail there.
    let _zecd_lwd = attach_backend(&mut cfg, zebrad.rpc_port)
        .await
        .expect("attach the selected backend");
    let zecd = Zecd::start(&cfg).await.expect("start zecd");
    // A read RPC, so it needs no readiness - which the wallet cannot report yet, see below.
    assert_eq!(
        zecd.call("getaddressinfo", json!([taddr.clone()]))
            .await
            .expect("getaddressinfo")["ismine"],
        json!(true),
        "the offline-derived miner address must belong to the restored wallet"
    );

    let window_start = zebra_tip(&zebrad).await + 1;
    zebrad
        .generate_blocks(ZECD_COINBASES as u32)
        .await
        .expect("mine zecd's coinbases");
    let hmax = window_start + ZECD_COINBASES - 1;
    wait_ready(&zecd).await;
    sync_to_tip(&zecd, &zebrad).await;

    // 4. Immature: the receives are discovered and classified coinbase - value rides in
    //    `immature_balance`, spendable balance stays zero, and `listunspent` hides them
    //    (Bitcoin Core's AvailableCoins behavior).
    let info = zecd
        .call("getwalletinfo", json!([]))
        .await
        .expect("getwalletinfo");
    let immature = info["immature_balance"].as_f64().expect("immature_balance");
    assert!(
        immature > 0.0,
        "immature coinbase value must surface in immature_balance: {info}"
    );
    assert_eq!(
        balance_zec(&zecd).await,
        0.0,
        "immature coinbase must not count as spendable balance"
    );
    let unspent = zecd
        .call("listunspent", json!([0]))
        .await
        .expect("listunspent");
    assert_eq!(
        unspent.as_array().map(Vec::len),
        Some(0),
        "immature coinbase must not appear in listunspent: {unspent}"
    );

    // 4a. The getbalances extension: `mine.coinbase` is the *mature* (shieldable) coinbase
    //     value, so while everything is immature it stays zero - the value rides in
    //     `mine.immature` until the maturity boundary.
    let gb = zecd
        .call("getbalances", json!([]))
        .await
        .expect("getbalances");
    assert_eq!(
        gb["mine"]["coinbase"].as_f64(),
        Some(0.0),
        "immature coinbase is not yet shieldable: {gb}"
    );
    assert!(
        (gb["mine"]["immature"].as_f64().expect("mine.immature") - immature).abs() < 1e-8,
        "getbalances.mine.immature matches getwalletinfo.immature_balance: {gb}"
    );

    // 4b. The received-by aggregations apply the same maturity rule as the balance buckets:
    //     by default an immature transparent coinbase is NOT counted as received (Core parity -
    //     a reorg can still revoke it), and `include_immature_coinbase` opts the value back in.
    let recv = zecd
        .call("getreceivedbyaddress", json!([taddr]))
        .await
        .expect("getreceivedbyaddress while immature")
        .as_f64()
        .expect("received number");
    assert_eq!(
        recv, 0.0,
        "immature coinbase must not count as received by default"
    );
    let recv_imm = zecd
        .call("getreceivedbyaddress", json!([taddr, 1, true]))
        .await
        .expect("getreceivedbyaddress include_immature_coinbase")
        .as_f64()
        .expect("received number");
    assert!(
        (recv_imm - immature).abs() < 1e-8,
        "include_immature_coinbase counts the immature value ({recv_imm} vs {immature})"
    );
    let lra = zecd
        .call("listreceivedbyaddress", json!([1, false]))
        .await
        .expect("listreceivedbyaddress while immature");
    assert!(
        lra.as_array().is_some_and(|e| !e
            .iter()
            .any(|x| x["address"].as_str() == Some(taddr.as_str()))),
        "an all-immature address is not listed by default: {lra}"
    );
    let lra_imm = zecd
        .call(
            "listreceivedbyaddress",
            json!([1, false, false, null, true]),
        )
        .await
        .expect("listreceivedbyaddress include_immature_coinbase");
    assert!(
        lra_imm.as_array().is_some_and(|e| e
            .iter()
            .any(|x| x["address"].as_str() == Some(taddr.as_str())
                && (x["amount"].as_f64().unwrap_or(0.0) - immature).abs() < 1e-8)),
        "include_immature_coinbase lists the address with the immature total: {lra_imm}"
    );

    // 5. Immature: nothing may spend it. The t→t send has no eligible UTXO at all, and
    //    z_shieldcoinbase finds no *mature* coinbase.
    let err = zecd
        .call("sendtoaddress", json!([SEED_MINER_ADDRESS, 0.5]))
        .await
        .expect_err("t->t send of immature coinbase must fail");
    assert_eq!(err.code(), Some(-6), "expected -6, got {err}");
    assert!(
        !err.to_string().contains("z_shieldcoinbase"),
        "no coinbase is mature yet, so the -6 must not point at z_shieldcoinbase: {err}"
    );
    let err = zecd
        .call("z_shieldcoinbase", json!(["*", own_ua]))
        .await
        .expect_err("shielding immature coinbase must fail");
    assert_eq!(err.code(), Some(-6), "expected -6, got {err}");

    // 6. Age the coinbases: maturity needs `target_height - mined_height >= 100`, so a tip of
    //    `hmax + 99` matures all ZECD_COINBASES at once. The tail blocks also pay zecd but are
    //    themselves immature at that tip (their heights are > hmax), so the *mature* set is
    //    exactly the first ZECD_COINBASES.
    let tip = zebra_tip(&zebrad).await;
    zebrad
        .generate_blocks((hmax + 99 - tip) as u32)
        .await
        .expect("mine the maturity tail");
    sync_to_tip(&zecd, &zebrad).await;

    // 7. Mature: the UTXOs surface in listunspent with `generated: true`, and their value moves
    //    from immature to spendable (the still-immature tail coinbases stay in immature_balance).
    let unspent = zecd
        .call("listunspent", json!([]))
        .await
        .expect("listunspent");
    let entries: Vec<&Value> = unspent
        .as_array()
        .expect("array")
        .iter()
        .filter(|e| e["pool"] == "transparent")
        .collect();
    assert_eq!(
        entries.len(),
        ZECD_COINBASES as usize,
        "exactly the {ZECD_COINBASES} mature coinbase UTXOs are listed: {unspent}"
    );
    for e in &entries {
        assert_eq!(
            e["generated"],
            json!(true),
            "a coinbase UTXO carries generated:true: {e}"
        );
        assert_eq!(e["address"].as_str(), Some(taddr.as_str()));
    }
    // On a node leg they are v7 coinbases (NU8 is active from the birthday), so this ladder runs
    // on the coinbase shape mainnet mines today.
    if nu8.is_some() {
        let newest = entries
            .iter()
            .min_by_key(|e| e["confirmations"].as_i64().expect("confirmations"))
            .expect("a coinbase");
        let cb = zebrad
            .rpc("getrawtransaction", json!([newest["txid"], 1]))
            .await
            .expect("getrawtransaction on a coinbase");
        assert_eq!(cb["version"], json!(7), "a v7 (NU8) coinbase: {cb}");
    }
    let coinbase_total: f64 = entries
        .iter()
        .map(|e| e["amount"].as_f64().expect("amount"))
        .sum();
    let spendable = balance_zec(&zecd).await;
    assert!(
        (spendable - coinbase_total).abs() < 1e-8,
        "mature coinbase value is the spendable balance ({spendable} vs {coinbase_total})"
    );
    let info = zecd
        .call("getwalletinfo", json!([]))
        .await
        .expect("getwalletinfo");
    assert!(
        info["immature_balance"].as_f64().expect("immature_balance") > 0.0,
        "the still-immature tail coinbases stay in immature_balance: {info}"
    );

    // 7a. The balance breakout follows the maturity flip: `mine.coinbase` now reports exactly
    //     the mature set - which here is the *whole* trusted balance, telling a caller that
    //     none of it can move without `z_shieldcoinbase`. `getwalletinfo`'s transparent block
    //     mirrors the same number.
    let gb = zecd
        .call("getbalances", json!([]))
        .await
        .expect("getbalances");
    let shieldable = gb["mine"]["coinbase"].as_f64().expect("mine.coinbase");
    assert!(
        (shieldable - coinbase_total).abs() < 1e-8,
        "mine.coinbase reports the mature coinbase value ({shieldable} vs {coinbase_total}): \
         {gb}"
    );
    assert!(
        (gb["mine"]["trusted"].as_f64().expect("mine.trusted") - shieldable).abs() < 1e-8,
        "the whole trusted balance is coinbase here: {gb}"
    );
    let mirrored = info["transparent"]["coinbase_balance"]
        .as_f64()
        .expect("transparent.coinbase_balance");
    assert!(
        (mirrored - coinbase_total).abs() < 1e-8,
        "getwalletinfo.transparent.coinbase_balance mirrors mine.coinbase: {info}"
    );

    // 7b. Received-by tracks the maturity boundary: the default now counts exactly the mature
    //     set (the same value listunspent/getbalance surface), while include_immature_coinbase
    //     additionally counts the still-immature tail - strictly more.
    let recv_mature = zecd
        .call("getreceivedbyaddress", json!([taddr]))
        .await
        .expect("getreceivedbyaddress once mature")
        .as_f64()
        .expect("received number");
    assert!(
        (recv_mature - coinbase_total).abs() < 1e-8,
        "the matured coinbase value counts as received by default ({recv_mature} vs \
         {coinbase_total})"
    );
    let recv_all = zecd
        .call("getreceivedbyaddress", json!([taddr, 1, true]))
        .await
        .expect("getreceivedbyaddress include_immature_coinbase once mature")
        .as_f64()
        .expect("received number");
    assert!(
        recv_all > recv_mature,
        "include_immature_coinbase additionally counts the immature tail ({recv_all} vs \
         {recv_mature})"
    );

    // 8. Mature but still coinbase: the regular transparent spend path must refuse it -
    //    spending a transparent coinbase output with transparent outputs (recipient + change)
    //    is consensus-invalid on mainnet, so zecd's t→t selection excludes coinbase outright.
    //    It must also refuse *promptly*. This send does no proving and selects nothing, so the
    //    only thing that can make it slow is waiting for the single-writer actor - and that is a
    //    real regression surface, not a hypothetical: servicing a recurring spend-search used to
    //    re-download this address's entire history (it is paid in every block) on every pass,
    //    and this exact call was measured taking 109 seconds to answer. The bound is deliberately
    //    generous against a contended CI runner; it is here to catch an actor starved for
    //    minutes, not to police seconds.
    let refusal_started = Instant::now();
    let err = zecd
        .call("sendtoaddress", json!([SEED_MINER_ADDRESS, 0.5]))
        .await
        .expect_err("t->t send must never select coinbase UTXOs");
    let refusal_took = refusal_started.elapsed();
    assert_eq!(err.code(), Some(-6), "expected -6, got {err}");
    assert!(
        refusal_took < REFUSAL_MAX_LATENCY,
        "a send that selects nothing and proves nothing must fail fast, but the -6 took {:?} \
         (limit {REFUSAL_MAX_LATENCY:?}); the actor is being starved - see tx_already_recorded",
        refusal_took
    );
    // The -6 is self-diagnosing: the wallet's whole spendable balance is mature coinbase, so
    // the error must say so and name the one path that can move it.
    assert!(
        err.to_string().contains("z_shieldcoinbase"),
        "the -6 names z_shieldcoinbase when mature coinbase is the blocker: {err}"
    );

    // 9. z_shieldcoinbase with a limit: shield the two highest-value coinbases, leaving the rest.
    let res = zecd
        .call("z_shieldcoinbase", json!(["*", own_ua, null, 2]))
        .await
        .expect("z_shieldcoinbase limit=2");
    assert_eq!(res["shieldingUTXOs"], json!(2), "shape: {res}");
    assert_eq!(
        res["remainingUTXOs"],
        json!(ZECD_COINBASES - 2),
        "shape: {res}"
    );
    let shielding_value = res["shieldingValue"].as_f64().expect("shieldingValue");
    let remaining_value = res["remainingValue"].as_f64().expect("remainingValue");
    assert!(
        (shielding_value + remaining_value - coinbase_total).abs() < 1e-8,
        "shielding + remaining covers the eligible set: {res}"
    );
    let opid = res["opid"].as_str().expect("opid").to_string();
    let shield_txid = await_op_txid(&zecd, &opid).await;

    // The shielding tx must have an EMPTY vout - the consensus-legal coinbase-spend shape
    // (all value flows to the shielded output; no transparent change).
    let raw = zebrad
        .rpc("getrawtransaction", json!([shield_txid, 1]))
        .await
        .expect("getrawtransaction");
    assert_eq!(
        raw["vout"].as_array().map(Vec::len),
        Some(0),
        "a coinbase-shielding tx has no transparent outputs: {raw}"
    );

    zebrad.generate_blocks(6).await.expect("confirm the shield");
    sync_to_tip(&zecd, &zebrad).await;

    // 10. Sweep the rest with the wildcard + no limit. By now a few tail coinbases have matured
    //     too, so assert the sweep takes everything mature (remaining 0) and at least the
    //     ZECD_COINBASES - 2 leftovers.
    let res = zecd
        .call("z_shieldcoinbase", json!(["*", own_ua]))
        .await
        .expect("z_shieldcoinbase sweep");
    assert!(
        res["shieldingUTXOs"].as_u64().expect("shieldingUTXOs") >= ZECD_COINBASES - 2,
        "the sweep takes at least the leftovers: {res}"
    );
    assert_eq!(res["remainingUTXOs"], json!(0), "shape: {res}");
    let opid = res["opid"].as_str().expect("opid").to_string();
    await_op_txid(&zecd, &opid).await;
    // Confirm deep enough that the shielded notes (external receives under ZIP-315) become
    // spendable for the final send.
    zebrad.generate_blocks(12).await.expect("confirm the sweep");
    sync_to_tip(&zecd, &zebrad).await;

    // 11. The shielded balance now carries the swept coinbase value (minus the two shielding
    //     fees), held as ordinary ironwood notes: `z_shieldcoinbase` paid an Orchard receiver, and
    //     NU6.3 is active on this chain, so the shielded proceeds are Orchard-V3 (ironwood) notes.
    let unspent = zecd
        .call("listunspent", json!([]))
        .await
        .expect("listunspent");
    let shielded_total: f64 = unspent
        .as_array()
        .expect("array")
        .iter()
        .filter(|e| e["pool"] == "ironwood")
        .map(|e| e["amount"].as_f64().expect("amount"))
        .sum();
    assert!(
        shielded_total > 0.0,
        "the shielded coinbase funds are ironwood notes now: {unspent}"
    );

    // 12. Spend the shielded (ex-coinbase) funds with a normal send - the full
    //     coinbase → shield → spend cycle. A self-send to the wallet's own UA is a real Orchard
    //     spend (proof, broadcast, mining) without needing a second wallet.
    let spend_ua = zecd
        .call("getnewaddress", json!([]))
        .await
        .expect("getnewaddress")
        .as_str()
        .expect("ua")
        .to_string();
    let deadline = Instant::now() + SPEND_TIMEOUT;
    let spend_txid = loop {
        sync_to_tip(&zecd, &zebrad).await;
        match zecd.call("sendtoaddress", json!([spend_ua, 1.0])).await {
            Ok(v) => break v.as_str().expect("txid").to_string(),
            // Notes still awaiting confirmations: mine one more and retry (harness idiom).
            Err(e) if e.code() == Some(-6) => {
                assert!(
                    Instant::now() < deadline,
                    "spend of shielded ex-coinbase funds never became possible: {e}"
                );
                zebrad.generate_blocks(1).await.expect("mine one more");
            }
            Err(e) => panic!("sendtoaddress failed: {e}"),
        }
    };
    zebrad.generate_blocks(3).await.expect("mine the spend");
    sync_to_tip(&zecd, &zebrad).await;
    let tx = zecd
        .call("gettransaction", json!([spend_txid]))
        .await
        .expect("gettransaction");
    assert!(
        tx["confirmations"].as_i64().unwrap_or(0) > 0,
        "the ex-coinbase spend confirmed: {tx}"
    );

    println!(
        "transparent-coinbase e2e OK: {ZECD_COINBASES} coinbases received ({coinbase_total} ZEC \
         mature) -> immature guards held -> shielded in 2 txs (empty vout) -> spent {spend_txid}"
    );
}

#[tokio::test]
async fn regtest_shielded_coinbase_receive_and_spend() {
    // Runs on whichever node the leg selected; see the sibling test.
    let Some(zebrad_bin) = resolve_node_bin() else {
        eprintln!(
            "SKIP regtest_shielded_coinbase_receive_and_spend: set the node binary variable \
             (ZEBRAD_BIN / ZAKURAD_BIN) to run the coinbase e2e. The harness still compiled."
        );
        return;
    };
    let _serial = CHAIN_ENV.lock().await;
    let require = std::env::var("ZECD_REGTEST_REQUIRE_SHIELDED_COINBASE").is_ok();

    // 1. zecd's unified address, derived offline before anything runs, so zebra can mine ZIP-213
    //    shielded coinbase straight to it from genesis (see the module docs). A shielded receive
    //    is found by trial decryption, so it needs no prior exposure - any diversifier index of
    //    the account will do.
    let own_ua =
        derive_address_offline(COINBASE_MNEMONIC, "orchard", 0).expect("derive zecd's UA offline");

    // 2. zebra mining to that UA, probed by the seed blocks. zebra 5.0.0 accepts the config but
    //    its Orchard coinbase proof fails its own validation ("could not validate orchard
    //    proof"), so a rejected block skips the test unless the env override demands it.
    //
    //    zakura >= 1.7.0 builds no Orchard-pool coinbase before NU6.3 at all (its wallet stack
    //    dropped pre-NU6.3 Orchard coinbase): a unified miner address is paid through its
    //    transparent receiver there, and refused outright without one. So on that node the chain
    //    is first mined past NU6.3 to a throwaway transparent address, then the node restarts
    //    mining to the UA - before zecd exists, so no wallet ever sees the restart. The wallet's
    //    birthday then follows the tip the node actually restarts at. Every note the test counts
    //    is an Ironwood coinbase; on a node that still mines pre-NU6.3 Orchard coinbase the set
    //    straddles activation as before.
    let mut birthday = BIRTHDAY;
    let zebrad = match Zebrad::start_with_miner(&zebrad_bin, &own_ua).await {
        Ok(z) => z,
        Err(e) if format!("{e:#}").contains("Ironwood-compatible or transparent receiver") => {
            eprintln!(
                "this node mines no Orchard coinbase before NU6.3; mining past activation to a \
                 transparent address first: {e:#}"
            );
            let mut z = Zebrad::start_with_miner(&zebrad_bin, SEED_MINER_ADDRESS)
                .await
                .expect("start the node on a transparent miner address");
            z.generate_blocks(zecd_regtest_harness::NU6_3_ACTIVATION_HEIGHT)
                .await
                .expect("mine past NU6.3 to the transparent address");
            z.restart_with_miner(&own_ua)
                .await
                .expect("restart the node mining to zecd's unified address");
            let restarted_at = u32::try_from(zebra_tip(&z).await).expect("height fits u32");
            assert!(
                restarted_at >= zecd_regtest_harness::NU6_3_ACTIVATION_HEIGHT,
                "the node kept its chain past NU6.3 across the restart (tip {restarted_at})"
            );
            // The seed blocks below then sit above the restart tip, and the wallet's birthday
            // follows them, as it follows the seed blocks on the direct path.
            birthday = restarted_at + SEED_BLOCKS + 1;
            z
        }
        Err(e) => {
            let msg =
                format!("this zebrad cannot mine to a unified address (shielded coinbase): {e:#}");
            assert!(!require, "{msg}");
            eprintln!("SKIP regtest_shielded_coinbase_receive_and_spend: {msg}");
            return;
        }
    };
    if let Err(e) = zebrad.generate_blocks(SEED_BLOCKS).await {
        let msg = format!(
            "this zebrad cannot build a valid shielded-coinbase block (needs zebra >= 6.0.0): \
             {e:#}"
        );
        assert!(!require, "{msg}");
        eprintln!("SKIP regtest_shielded_coinbase_receive_and_spend: {msg}");
        return;
    }

    // 3. zecd restored from the phrase the address came from, with the default Orchard-only
    //    config. Its birthday is the seed height, so the seed blocks' coinbase notes are below it
    //    and every note the assertions count is mined after startup.
    let mut cfg = ZecdConfig::new(zebrad.rpc_port, pick_port().expect("pick zecd rpc port"));
    cfg.restore_mnemonic = Some(COINBASE_MNEMONIC.to_string());
    cfg.birthday = Some(birthday);
    // Light mode on the zecd-lwd leg: the shielded coinbase outputs then arrive as compact-block
    // actions from lightwalletd rather than from a converted full block.
    let _zecd_lwd = attach_backend(&mut cfg, zebrad.rpc_port)
        .await
        .expect("attach the selected backend");
    let zecd = Zecd::start(&cfg).await.expect("start zecd");

    // 4. A few more shielded coinbases, then a confirmations tail - which also pays zecd. The
    //    ZIP-315 untrusted-note policy needs 10
    //    confirmations before an external receive is spendable - that is a *confirmations*
    //    floor, not coinbase maturity; the whole point here is that no 100-block rule applies
    //    to shielded coinbase.
    zebrad
        .generate_blocks(4)
        .await
        .expect("mine more shielded coinbases");
    let coinbase_tip = zebra_tip(&zebrad).await;
    zebrad
        .generate_blocks(12)
        .await
        .expect("confirmations tail");
    wait_ready(&zecd).await;
    sync_to_tip(&zecd, &zebrad).await;

    // 5. The shielded coinbase notes are ordinary notes: full spendable balance at 1+
    //    confirmations, listed with the shielded pool their mining height implies, and - the key
    //    contrast with transparent coinbase at the same depth - NO immature bucket.
    let unspent = zecd
        .call("listunspent", json!([]))
        .await
        .expect("listunspent");
    let entries = unspent.as_array().expect("array");
    assert!(
        entries.len() >= 5,
        "every mined shielded coinbase note is listed with no maturity gate: {unspent}"
    );
    // Pool is keyed on the height that minted each note, because this coinbase set **straddles
    // the NU6.3 activation height**: zebra mines to zecd from genesis and the wallet's birthday is
    // the seed height, so the notes below start a few blocks under NU6_3_ACTIVATION_HEIGHT and
    // run past it. A block mined at or after activation carries an Orchard-V3 (ironwood) coinbase
    // output; an earlier one carries Orchard-V2. So a uniform assertion is wrong in both
    // directions - asserting all-orchard and asserting all-ironwood each fail on whichever note
    // happens to trip first, which is exactly how this showed up in CI (one run reported orchard,
    // the next ironwood, from the same code).
    //
    // Unlike the transparent ladder above - whose shielded proceeds are ironwood because *zecd*
    // authors the `z_shieldcoinbase` transaction - these outputs are authored by the **miner**, so
    // the pool follows the consensus rules in force at the mining height.
    let tip = zebra_tip(&zebrad).await;
    for e in entries {
        // listunspent reports confirmations, so height = tip - confirmations + 1.
        let confs = e["confirmations"].as_u64().expect("confirmations");
        let height = tip - confs + 1;
        let expected = if height >= u64::from(zecd_regtest_harness::NU6_3_ACTIVATION_HEIGHT) {
            "ironwood"
        } else {
            "orchard"
        };
        assert_eq!(
            e["pool"],
            json!(expected),
            "shielded coinbase note mined at height {height} (NU6.3 activates at {}): {e}",
            zecd_regtest_harness::NU6_3_ACTIVATION_HEIGHT
        );
    }
    let coinbase_total: f64 = entries
        .iter()
        .map(|e| e["amount"].as_f64().expect("amount"))
        .sum();
    // `getbalance` applies the ZIP-315 untrusted-note floor (10 confirmations) to external
    // receives - a *confirmations* policy, not coinbase maturity - so compare it against the
    // notes that have cleared that floor. Every note with 10+ confirmations counts, at depths
    // far below 100: the no-maturity property under test.
    let confirmed_total: f64 = entries
        .iter()
        .filter(|e| e["confirmations"].as_i64().unwrap_or(0) >= 10)
        .map(|e| e["amount"].as_f64().expect("amount"))
        .sum();
    assert!(
        confirmed_total > 0.0,
        "some shielded coinbase notes have cleared the ZIP-315 floor: {unspent}"
    );
    let spendable = balance_zec(&zecd).await;
    assert!(
        (spendable - confirmed_total).abs() < 1e-8,
        "shielded coinbase is spendable at the ZIP-315 confirmations floor - no 100-block \
         maturity ({spendable} vs {confirmed_total})"
    );
    let info = zecd
        .call("getwalletinfo", json!([]))
        .await
        .expect("getwalletinfo");
    assert_eq!(
        info["immature_balance"].as_f64(),
        Some(0.0),
        "shielded coinbase has no immature bucket: {info}"
    );
    // The received-by aggregation likewise applies no maturity rule to shielded coinbase: the
    // full received total counts at depths far below 100 (its transparent-coinbase counterpart
    // reports 0 at the same depth - the pool-scoping of the exclusion, asserted live).
    //
    // Aggregate on the address the wallet *recorded* for these notes, not on the `own_ua` string
    // we derived offline to mine to. Both name the same Orchard receiver, but the recorded
    // address is the account's own index-0 entry, whose receiver set need not match the
    // orchard-only unified address `derive-address --address-type orchard` prints - and
    // `getreceivedbyaddress` filters on the recorded string, so the wrong one silently totals 0.
    let recv_addr = entries
        .iter()
        .filter_map(|e| e["address"].as_str())
        .find(|a| !a.is_empty())
        .expect("a shielded coinbase note records its receiving address")
        .to_string();
    let recv = zecd
        .call("getreceivedbyaddress", json!([recv_addr]))
        .await
        .expect("getreceivedbyaddress on the shielded-coinbase address")
        .as_f64()
        .expect("received number");
    assert!(
        (recv - coinbase_total).abs() < 1e-8,
        "shielded coinbase counts as received with no maturity gate ({recv} vs {coinbase_total})"
    );

    // 6. Spend one - far inside the 100-block window that would gate a *transparent* coinbase.
    let spend_ua = zecd
        .call("getnewaddress", json!([]))
        .await
        .expect("getnewaddress")
        .as_str()
        .expect("ua")
        .to_string();
    let deadline = Instant::now() + SPEND_TIMEOUT;
    let spend_txid = loop {
        sync_to_tip(&zecd, &zebrad).await;
        match zecd.call("sendtoaddress", json!([spend_ua, 1.0])).await {
            Ok(v) => break v.as_str().expect("txid").to_string(),
            Err(e) if e.code() == Some(-6) => {
                assert!(
                    Instant::now() < deadline,
                    "spend of a shielded coinbase note never became possible: {e}"
                );
                zebrad.generate_blocks(1).await.expect("mine one more");
            }
            Err(e) => panic!("sendtoaddress failed: {e}"),
        }
    };
    let spend_tip = zebra_tip(&zebrad).await;
    assert!(
        spend_tip - coinbase_tip < 100,
        "the spend happened {} blocks after the coinbase - well inside the 100-block window \
         that gates transparent coinbase, proving shielded coinbase has no maturity rule",
        spend_tip - coinbase_tip
    );
    zebrad.generate_blocks(3).await.expect("mine the spend");
    sync_to_tip(&zecd, &zebrad).await;
    let tx = zecd
        .call("gettransaction", json!([spend_txid]))
        .await
        .expect("gettransaction");
    assert!(
        tx["confirmations"].as_i64().unwrap_or(0) > 0,
        "the shielded-coinbase spend confirmed: {tx}"
    );

    println!(
        "shielded-coinbase e2e OK: {} Orchard coinbase notes ({coinbase_total} ZEC) received \
         and spent {} blocks after mining (no maturity), txid {spend_txid}",
        entries.len(),
        spend_tip - coinbase_tip
    );
}
