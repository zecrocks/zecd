//! NU8 consensus upgrade end-to-end tests:
//!
//!   * `regtest_nu8_v7_coinbase_sends_and_rawtx` - activates NU8 early (height 16, above NU7's 12)
//!     so every coinbase in the wallet's scan window is a **ZIP 248 v7 coinbase**. Verifies:
//!     1. `getblockchaininfo` reports `NU8` (`42e13092`) active at the configured height;
//!     2. `getrawtransaction <coinbase_txid> 1` decodes the v7 coinbase (`version == 7`) on both
//!        the node and `zecd` (and raw hex matches);
//!     3. `z_shieldcoinbase` shields mature v7 coinbases into Ironwood;
//!     4. v6 Ironwood -> Ironwood send succeeds and confirms under NU8 (`version == 6`);
//!     5. ZIP 219 Sapling deposit closure rejects a post-NU8 payment to a Sapling-only receiver.
//!
//!   * `regtest_nu8_zip219_sapling_closure_and_drain` - activates NU8 late (height 200) so the
//!     wallet receives a **Sapling** note under NU7 before crossing NU8 activation. Post-NU8,
//!     verifies:
//!     1. ZIP 219 rejects external deposits into Sapling (Ironwood -> Sapling from the funder);
//!     2. Draining the pre-NU8 Sapling note to an Orchard/Ironwood receiver succeeds as a v6
//!        transaction, leaves ZERO remaining Sapling notes (change routes to Ironwood), and
//!        credits the resulting Ironwood note(s).
//!
//! Dedicated binary because each test controls `ZECD_REGTEST_NU63_HEIGHT`,
//! `ZECD_REGTEST_NU7_HEIGHT`, and `ZECD_REGTEST_NU8_HEIGHT` for its own chain schedule (serialized
//! via `SERIAL` so concurrent `--test-threads` cannot race on process env vars). Always uses the
//! built `zecd` binary for funding (never the pre-NU8 `ZECD_FUNDER_IMAGE`).
//!
//! Requires a node that accepts the `"NU8"` activation-height key (`zfnd/zebra >= 8.0.0-rc.0`,
//! `zakuracore/zakura >= 1.9.0`). Skips cleanly unless the selected node binary (`ZEBRAD_BIN` /
//! `ZAKURAD_BIN`) is set.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zecd_regtest_harness::{
    attach_backend, derive_address_offline, pick_port, resolve_node_bin,
    start_funded_chain_live_with_schedule, zecd_bin, RegtestNode, RpcError, Zebrad, Zecd,
    ZecdConfig, COINBASE_MATURITY, NU6_3_ACTIVATION_HEIGHT, NU8_ACTIVATION_HEIGHT,
};

/// NU7 activation height used across NU8 tests (above NU6.3's 8, multiple of 3 per ZIP 259).
const NU7_HEIGHT: u32 = 12;
/// Late NU8 activation height for the Sapling-drain test: past the ~138-block funded bring-up and
/// pre-NU8 Sapling funding so the wallet holds a confirmed Sapling note when NU8 activates.
const NU8_LATE_HEIGHT: u32 = 200;
/// NU8 consensus branch ID hex (lower-case, matching `getblockchaininfo.upgrades` keys).
const NU8_BRANCH_ID_HEX: &str = "42e13092";
/// Throwaway regtest mnemonic (same published test phrase as `regtest_coinbase.rs`).
const NU8_MINER_MNEMONIC: &str = "mechanic vehicle helmet decide plug gorilla frost dial october \
midnight culture idea mountain fame park social drip bid doctor scatter glance defy moment stage";
/// 1 ZEC in zatoshis.
const FUND_ZATOSHIS: u64 = 100_000_000;
/// The code zecd gives a ZIP 219 rejection (`RPC_INVALID_PARAMETER`).
const RPC_INVALID_PARAMETER: i64 = -8;
/// zecd's ZIP 219 rejection message. Must equal `ZIP219_SAPLING_DEPOSIT_MSG` in
/// `src/wallet/actor.rs`.
const ZIP219_SAPLING_DEPOSIT_MSG: &str = "Cannot move value into the Sapling pool once NU8 is \
     active: ZIP 219 closes Sapling deposits (only Sapling-to-Sapling spends are permitted).";

const SYNC_TIMEOUT: Duration = Duration::from_secs(240);
const OP_TIMEOUT: Duration = Duration::from_secs(240);

/// Serializes tests in this binary because `set_var` mutates process-global activation-height
/// env vars inherited by spawned `zecd` / `Funder` processes.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Restores `ZECD_REGTEST_NU{63,7,8}_HEIGHT` on drop so test execution order can never leak
/// one test's activation schedule into another.
struct RegtestEnvGuard {
    prev: [(&'static str, Option<String>); 3],
}

impl RegtestEnvGuard {
    fn set(nu63: u32, nu7: u32, nu8: u32) -> Self {
        let keys = [
            "ZECD_REGTEST_NU63_HEIGHT",
            "ZECD_REGTEST_NU7_HEIGHT",
            "ZECD_REGTEST_NU8_HEIGHT",
        ];
        let prev = keys.map(|k| (k, std::env::var(k).ok()));
        std::env::set_var("ZECD_REGTEST_NU63_HEIGHT", nu63.to_string());
        std::env::set_var("ZECD_REGTEST_NU7_HEIGHT", nu7.to_string());
        std::env::set_var("ZECD_REGTEST_NU8_HEIGHT", nu8.to_string());
        Self { prev }
    }
}

impl Drop for RegtestEnvGuard {
    fn drop(&mut self) {
        for (k, v) in &self.prev {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

async fn zebra_tip(zebrad: &Zebrad) -> u64 {
    zebrad
        .rpc("getblockcount", json!([]))
        .await
        .expect("node getblockcount")
        .as_u64()
        .expect("block count")
}

async fn sync_to_tip(zecd: &Zecd, zebrad: &Zebrad) {
    let tip = zebra_tip(zebrad).await;
    zecd.wait_until_synced(tip, SYNC_TIMEOUT)
        .await
        .expect("zecd sync to tip");
}

/// Wait for an async opid (`z_shieldcoinbase` / `z_sendmany`) to succeed and return its txid.
async fn await_op_txid(zecd: &Zecd, opid: &str) -> String {
    let waited = zecd
        .call(
            "z_waitforoperation",
            json!([opid, OP_TIMEOUT.as_secs() as i64]),
        )
        .await
        .expect("z_waitforoperation");
    assert_eq!(
        waited["finished"], true,
        "waiting on {opid} timed out: {waited}"
    );
    assert_eq!(
        waited["status"], "success",
        "operation {opid} did not succeed: {waited}"
    );
    let txid = waited["result"]["txid"]
        .as_str()
        .expect("op result txid")
        .to_string();
    // Reap the terminal operation entry.
    let _ = zecd.call("z_getoperationresult", json!([[opid]])).await;
    txid
}

/// Assert that a `z_sendmany` call is rejected - either synchronously at RPC time or as a failed
/// async operation - and return the error code (`None` for a transport error) and message.
async fn expect_sendmany_rejected(
    zecd: &Zecd,
    params: Value,
    label: &str,
) -> (Option<i64>, String) {
    match zecd.call("z_sendmany", params).await {
        Err(RpcError::Rpc { code, message }) => (Some(code), message),
        Err(e) => (None, format!("{e}")),
        Ok(val) => {
            let opid = val
                .as_str()
                .unwrap_or_else(|| panic!("{label}: expected opid string, got {val}"));
            let waited = zecd
                .call(
                    "z_waitforoperation",
                    json!([opid, OP_TIMEOUT.as_secs() as i64]),
                )
                .await
                .expect("z_waitforoperation on expected failure");
            let _ = zecd.call("z_getoperationresult", json!([[opid]])).await;
            assert_eq!(
                waited["finished"], true,
                "{label}: waiting on {opid} timed out: {waited}"
            );
            assert_eq!(
                waited["status"], "failed",
                "{label}: expected failure under ZIP 219, but got: {waited}"
            );
            (
                waited["error"]["code"].as_i64(),
                waited["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            )
        }
    }
}

/// Mine one block at a time until `txid` has at least `min_confs` confirmations in `zecd`.
async fn confirm_tx(zecd: &Zecd, zebrad: &Zebrad, txid: &str, min_confs: i64) {
    let mut confirmed = false;
    for _ in 0..20 {
        zebrad.generate_blocks(1).await.expect("mine block");
        sync_to_tip(zecd, zebrad).await;
        if let Ok(tx) = zecd.call("gettransaction", json!([txid])).await {
            if tx["confirmations"].as_i64().unwrap_or(0) >= min_confs {
                confirmed = true;
                break;
            }
        }
    }
    assert!(
        confirmed,
        "tx {txid} did not reach {min_confs} confirmation(s)"
    );
}

#[tokio::test]
async fn regtest_nu8_v7_coinbase_sends_and_rawtx() {
    let _serial = SERIAL.lock().await;
    let Some(node_bin) = resolve_node_bin() else {
        eprintln!(
            "SKIP regtest_nu8_v7_coinbase_sends_and_rawtx: set {} to run the NU8 e2e. \
             The harness still compiled.",
            RegtestNode::from_env().bin_env()
        );
        return;
    };

    let nu8_height = NU8_ACTIVATION_HEIGHT;
    let _env_guard = RegtestEnvGuard::set(NU6_3_ACTIVATION_HEIGHT, NU7_HEIGHT, nu8_height);

    // 1. Offline-derive the wallet's miner t-address (index 0) and Orchard UA before the chain
    //    exists, so the node mines directly to zecd with no restart.
    let miner_taddr = derive_address_offline(NU8_MINER_MNEMONIC, "transparent", 0)
        .expect("derive miner t-address offline");
    let own_orchard_ua = derive_address_offline(NU8_MINER_MNEMONIC, "orchard", 0)
        .expect("derive own Orchard UA offline");

    // 2. Start node with NU6.3=8, NU7=12, NU8=nu8_height (default 16), mining to zecd.
    let zebrad = Zebrad::start_with_schedule(
        &node_bin,
        &miner_taddr,
        NU6_3_ACTIVATION_HEIGHT,
        Some(NU7_HEIGHT),
        Some(nu8_height),
    )
    .await
    .expect("start regtest node with NU8 scheduled");

    // Mine up to the block right before NU8 activation (heights 1..nu8_height-1). Restoring zecd
    // with birthday = nu8_height keeps every pre-NU8 coinbase below its birthday, so EVERY
    // coinbase output in the wallet is a post-NU8 v7 coinbase.
    let pre_nu8_blocks = nu8_height - 1;
    zebrad
        .generate_blocks(pre_nu8_blocks)
        .await
        .expect("mine pre-NU8 seed blocks");

    // 3. Start zecd with Sapling + Orchard + transparent enabled so we can exercise Ironwood,
    //    transparent sends, v7 coinbase shielding, AND ZIP 219 Sapling deposit rejection.
    let mut cfg = ZecdConfig::new(zebrad.rpc_port, pick_port().expect("pick zecd rpc port"));
    cfg.pools = Some((
        vec!["sapling".into(), "orchard".into()],
        vec!["orchard".into()],
    ));
    cfg.transparent = true;
    cfg.privacy_policy = Some("AllowRevealedAmounts".to_string());
    cfg.restore_mnemonic = Some(NU8_MINER_MNEMONIC.to_string());
    cfg.birthday = Some(nu8_height);
    let _zecd_lwd = attach_backend(&mut cfg, zebrad.rpc_port)
        .await
        .expect("attach backend");
    let zecd = Zecd::start(&cfg)
        .await
        .expect("start zecd against NU8 node");

    // 4. Mine enough post-NU8 blocks that the first several v7 coinbases (starting at nu8_height)
    //    clear the 100-block coinbase maturity window.
    let post_nu8_blocks = COINBASE_MATURITY + 12;
    zebrad
        .generate_blocks(post_nu8_blocks)
        .await
        .expect("mine post-NU8 v7 coinbases past maturity");
    sync_to_tip(&zecd, &zebrad).await;

    // 5. Verify `getblockchaininfo` reports NU8 active with the expected branch ID and height.
    let bci = zecd
        .call("getblockchaininfo", json!([]))
        .await
        .expect("getblockchaininfo");
    let nu8_entry = &bci["upgrades"][NU8_BRANCH_ID_HEX];
    assert_eq!(
        nu8_entry["name"],
        json!("NU8"),
        "getblockchaininfo must advertise NU8 under branch {NU8_BRANCH_ID_HEX}: {bci}"
    );
    assert_eq!(
        nu8_entry["status"],
        json!("active"),
        "NU8 must be active past height {nu8_height}: {bci}"
    );
    assert_eq!(
        nu8_entry["activationheight"],
        json!(nu8_height),
        "NU8 activationheight must match {nu8_height}: {bci}"
    );

    // 6. Verify v7 `getrawtransaction`: fetch the coinbase txid of the NU8 activation block and
    //    confirm both the node and zecd decode it as version 7 with intact outputs and raw hex.
    let nu8_block_hash = zebrad
        .rpc("getblockhash", json!([nu8_height]))
        .await
        .expect("node getblockhash(nu8_height)")
        .as_str()
        .expect("block hash string")
        .to_string();
    let nu8_block = zebrad
        .rpc("getblock", json!([nu8_block_hash, 1]))
        .await
        .expect("node getblock");
    let v7_cb_txid = nu8_block["tx"][0]
        .as_str()
        .expect("coinbase txid at NU8 height")
        .to_string();

    let node_v7_raw = zebrad
        .rpc("getrawtransaction", json!([v7_cb_txid, 1]))
        .await
        .expect("node verbose getrawtransaction on v7 coinbase");
    assert_eq!(
        node_v7_raw["version"],
        json!(7),
        "node coinbase at NU8 height {nu8_height} must be v7: {node_v7_raw}"
    );
    let node_v7_hex = zebrad
        .rpc("getrawtransaction", json!([v7_cb_txid, 0]))
        .await
        .expect("node hex getrawtransaction on v7 coinbase")
        .as_str()
        .expect("node hex string")
        .to_string();

    let zecd_v7_raw = zecd
        .call("getrawtransaction", json!([v7_cb_txid, 1]))
        .await
        .expect("zecd verbose getrawtransaction on v7 coinbase");
    assert_eq!(
        zecd_v7_raw["txid"],
        json!(v7_cb_txid),
        "zecd v7 getrawtransaction txid mismatch: {zecd_v7_raw}"
    );
    assert_eq!(
        zecd_v7_raw["version"],
        json!(7),
        "zecd verbose getrawtransaction must decode v7 coinbase version == 7: {zecd_v7_raw}"
    );
    assert_eq!(
        zecd_v7_raw["coinbase"]["blockHeight"],
        json!(nu8_height),
        "zecd verbose getrawtransaction on v7 coinbase must decode coinbase.blockHeight: \
         {zecd_v7_raw}"
    );
    assert!(
        zecd_v7_raw["valuePoolDeltas"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "zecd verbose getrawtransaction on v7 coinbase must include non-empty valuePoolDeltas: \
         {zecd_v7_raw}"
    );
    assert!(
        zecd_v7_raw["vout"]
            .as_array()
            .is_some_and(|v| !v.is_empty()),
        "zecd verbose getrawtransaction on v7 coinbase must include vout entries: {zecd_v7_raw}"
    );
    let zecd_v7_hex = zecd
        .call("getrawtransaction", json!([v7_cb_txid, 0]))
        .await
        .expect("zecd hex getrawtransaction on v7 coinbase")
        .as_str()
        .expect("zecd hex string")
        .to_string();
    assert_eq!(
        zecd_v7_hex, node_v7_hex,
        "zecd raw hex for v7 coinbase must match node byte-for-byte"
    );

    // 7. Shield mature v7 coinbases into Ironwood via `z_shieldcoinbase`.
    let shield_res = zecd
        .call("z_shieldcoinbase", json!(["*", own_orchard_ua, null, 6]))
        .await
        .expect("z_shieldcoinbase on mature v7 coinbases");
    let shielded_utxos = shield_res["shieldingUTXOs"].as_u64().unwrap_or(0);
    assert!(
        shielded_utxos > 0,
        "z_shieldcoinbase must select mature v7 coinbase UTXOs: {shield_res}"
    );
    let shield_opid = shield_res["opid"]
        .as_str()
        .expect("z_shieldcoinbase opid")
        .to_string();
    let shield_txid = await_op_txid(&zecd, &shield_opid).await;
    confirm_tx(&zecd, &zebrad, &shield_txid, 1).await;
    // Age past the default 10-conf untrusted / 3-conf trusted threshold.
    zebrad
        .generate_blocks(12)
        .await
        .expect("age shielded Ironwood note");
    sync_to_tip(&zecd, &zebrad).await;

    let unspent = zecd
        .call("listunspent", json!([1]))
        .await
        .expect("listunspent after v7 coinbase shield");
    assert!(
        unspent
            .as_array()
            .expect("listunspent array")
            .iter()
            .any(|u| u["pool"] == "ironwood"),
        "z_shieldcoinbase under NU8 must produce an ironwood note: {unspent}"
    );

    // 8. v6 Ironwood -> Ironwood send under NU8.
    let recv_orchard_ua = zecd
        .call("getnewaddress", json!(["", "orchard"]))
        .await
        .expect("getnewaddress orchard")
        .as_str()
        .expect("orchard address string")
        .to_string();
    let iw_opid = zecd
        .call(
            "z_sendmany",
            json!([
                own_orchard_ua,
                [{ "address": recv_orchard_ua, "amount": 1.0 }]
            ]),
        )
        .await
        .expect("Ironwood -> Ironwood z_sendmany under NU8")
        .as_str()
        .expect("ironwood opid")
        .to_string();
    let iw_txid = await_op_txid(&zecd, &iw_opid).await;
    confirm_tx(&zecd, &zebrad, &iw_txid, 1).await;

    let iw_raw = zecd
        .call("getrawtransaction", json!([iw_txid, 1]))
        .await
        .expect("getrawtransaction on NU8 Ironwood send");
    assert_eq!(
        iw_raw["version"],
        json!(6),
        "Ironwood send under NU8 must be a v6 transaction: {iw_raw}"
    );
    zebrad
        .generate_blocks(6)
        .await
        .expect("age Ironwood change");
    sync_to_tip(&zecd, &zebrad).await;

    // 9. ZIP 219 Sapling deposit rejection from Ironwood under NU8.
    let sapling_ua = zecd
        .call("getnewaddress", json!(["", "sapling"]))
        .await
        .expect("getnewaddress sapling")
        .as_str()
        .expect("sapling address string")
        .to_string();
    let (iw_code, iw_err) = expect_sendmany_rejected(
        &zecd,
        json!([
            own_orchard_ua,
            [{ "address": sapling_ua, "amount": 0.1 }],
            1,
            null,
            "AllowRevealedAmounts"
        ]),
        "Ironwood -> Sapling deposit under NU8",
    )
    .await;
    assert_eq!(
        (iw_code, iw_err.as_str()),
        (Some(RPC_INVALID_PARAMETER), ZIP219_SAPLING_DEPOSIT_MSG),
        "expected the ZIP 219 Sapling deposit rejection"
    );
}

#[tokio::test]
async fn regtest_nu8_zip219_sapling_closure_and_drain() {
    let _serial = SERIAL.lock().await;
    let Some(node_bin) = resolve_node_bin() else {
        eprintln!(
            "SKIP regtest_nu8_zip219_sapling_closure_and_drain: set {} to run the NU8 ZIP 219 \
             Sapling drain e2e. The harness still compiled.",
            RegtestNode::from_env().bin_env()
        );
        return;
    };

    let _env_guard = RegtestEnvGuard::set(NU6_3_ACTIVATION_HEIGHT, NU7_HEIGHT, NU8_LATE_HEIGHT);

    // 1. Bring up a funded chain with NU8 activating late (height 200), using the built zecd as
    //    funder so both daemons understand NU8 and v7 coinbases once the chain crosses 200.
    let (zebrad, funder) = start_funded_chain_live_with_schedule(
        &node_bin,
        &zecd_bin(),
        NU6_3_ACTIVATION_HEIGHT,
        Some(NU7_HEIGHT),
        Some(NU8_LATE_HEIGHT),
    )
    .await
    .expect("bring up funded chain with late NU8 activation");
    assert!(
        zebra_tip(&zebrad).await < u64::from(NU8_LATE_HEIGHT),
        "funded bring-up must finish before NU8 activates at {NU8_LATE_HEIGHT}"
    );

    // 2. Start zecd with both Sapling and Orchard enabled.
    let mut cfg = ZecdConfig::new(zebrad.rpc_port, pick_port().expect("pick zecd rpc port"));
    cfg.pools = Some((
        vec!["sapling".into(), "orchard".into()],
        vec!["sapling".into(), "orchard".into()],
    ));
    cfg.privacy_policy = Some("AllowRevealedAmounts".to_string());
    let _zecd_lwd = attach_backend(&mut cfg, zebrad.rpc_port)
        .await
        .expect("attach backend");
    let zecd = Zecd::start(&cfg)
        .await
        .expect("start zecd with sapling+orchard");

    let sapling_ua = zecd
        .call("getnewaddress", json!(["", "sapling"]))
        .await
        .expect("getnewaddress sapling")
        .as_str()
        .expect("sapling UA string")
        .to_string();
    let orchard_ua = zecd
        .call("getnewaddress", json!(["", "orchard"]))
        .await
        .expect("getnewaddress orchard")
        .as_str()
        .expect("orchard UA string")
        .to_string();

    // 2b. Start a second sapling+orchard zecd to test mixed-pool self-merges under NU8:
    //     it receives 1 ZEC in Sapling and 2 ZEC in Ironwood before NU8 so Ironwood > Sapling,
    //     reproducing the fee-burn loop if z_mergetoaddress picked by value instead of draining
    //     Sapling first.
    let mut mix_cfg = ZecdConfig::new(zebrad.rpc_port, pick_port().expect("pick mix zecd port"));
    mix_cfg.pools = Some((
        vec!["sapling".into(), "orchard".into()],
        vec!["sapling".into(), "orchard".into()],
    ));
    mix_cfg.privacy_policy = Some("AllowRevealedAmounts".to_string());
    let _mix_lwd = attach_backend(&mut mix_cfg, zebrad.rpc_port)
        .await
        .expect("attach mix backend");
    let mix_zecd = Zecd::start(&mix_cfg).await.expect("start mixed-pool zecd");
    let mix_sapling_ua = mix_zecd
        .call("getnewaddress", json!(["", "sapling"]))
        .await
        .expect("mix getnewaddress sapling")
        .as_str()
        .expect("mix sapling UA")
        .to_string();
    let mix_orchard_ua = mix_zecd
        .call("getnewaddress", json!(["", "orchard"]))
        .await
        .expect("mix getnewaddress orchard")
        .as_str()
        .expect("mix orchard UA")
        .to_string();

    // 3. Fund zecd's Sapling receiver (and mix_zecd's Sapling 1 ZEC + Ironwood 2 ZEC) BEFORE NU8
    //    activates (height < 200).
    funder
        .send(&sapling_ua, FUND_ZATOSHIS)
        .await
        .expect("fund zecd Sapling receiver under NU7");
    zebrad.generate_blocks(2).await.expect("mine block");
    funder.sync(&zebrad).await.expect("sync funder");
    funder
        .send(&mix_sapling_ua, FUND_ZATOSHIS)
        .await
        .expect("fund mix_zecd Sapling 1 ZEC under NU7");
    zebrad.generate_blocks(2).await.expect("mine block");
    funder.sync(&zebrad).await.expect("sync funder");
    funder
        .send(&mix_orchard_ua, FUND_ZATOSHIS * 2)
        .await
        .expect("fund mix_zecd Ironwood 2 ZEC under NU7");
    zebrad
        .generate_blocks(6)
        .await
        .expect("confirm pre-NU8 funding");
    assert!(
        zebra_tip(&zebrad).await < u64::from(NU8_LATE_HEIGHT),
        "Sapling funding must confirm before NU8 activates at {NU8_LATE_HEIGHT}"
    );
    sync_to_tip(&zecd, &zebrad).await;
    sync_to_tip(&mix_zecd, &zebrad).await;

    // Verify zecd holds ONLY a Sapling note and NO Ironwood note prior to NU8.
    let pre_unspent = zecd
        .call("listunspent", json!([1]))
        .await
        .expect("listunspent pre-NU8");
    let pre_arr = pre_unspent.as_array().expect("listunspent array");
    assert!(
        pre_arr.iter().any(|u| u["pool"] == "sapling"),
        "wallet must hold a Sapling note before NU8: {pre_unspent}"
    );
    assert!(
        !pre_arr.iter().any(|u| u["pool"] == "ironwood"),
        "wallet must not hold any Ironwood note before draining Sapling: {pre_unspent}"
    );

    // 4. Stop exactly one block before NU8. The wallet must sign for the next block.
    let now = zebra_tip(&zebrad).await;
    let to_mine = u32::try_from(u64::from(NU8_LATE_HEIGHT) - 1 - now).unwrap();
    zebrad
        .generate_blocks(to_mine)
        .await
        .expect("mine through NU7");
    sync_to_tip(&zecd, &zebrad).await;
    assert_eq!(zebra_tip(&zebrad).await, u64::from(NU8_LATE_HEIGHT - 1));

    // 5. Spend 0.4 ZEC from the Sapling note. ZIP 219 requires the change to leave
    // Sapling as well. The node must accept the signed v6 transaction under NU8.
    let drain_opid = zecd
        .call(
            "z_sendmany",
            json!([
                sapling_ua,
                [{ "address": orchard_ua, "amount": 0.4 }],
                1,
                null,
                "AllowRevealedAmounts"
            ]),
        )
        .await
        .expect("Sapling -> Ironwood drain z_sendmany post-NU8")
        .as_str()
        .expect("drain opid")
        .to_string();
    let drain_txid = await_op_txid(&zecd, &drain_opid).await;
    confirm_tx(&zecd, &zebrad, &drain_txid, 1).await;

    let drain_raw = zecd
        .call("getrawtransaction", json!([drain_txid, 1]))
        .await
        .expect("getrawtransaction on post-NU8 Sapling drain");
    assert_eq!(
        drain_raw["version"],
        json!(6),
        "Sapling -> Ironwood drain under NU8 must be v6: {drain_raw}"
    );

    // The v6 header begins with a version and version group ID (four bytes each),
    // followed by the little-endian branch ID. Each byte occupies two hex digits.
    let raw = drain_raw["hex"].as_str().expect("raw v6 transaction");
    assert_eq!(&raw[16..24], "9230e142");

    zebrad
        .generate_blocks(6)
        .await
        .expect("confirm Sapling drain");
    sync_to_tip(&zecd, &zebrad).await;

    funder
        .sync(&zebrad)
        .await
        .expect("funder sync past NU8 activation");

    let bci = zecd
        .call("getblockchaininfo", json!([]))
        .await
        .expect("getblockchaininfo post-NU8");
    assert_eq!(
        bci["upgrades"][NU8_BRANCH_ID_HEX]["status"],
        json!("active"),
        "NU8 must be active past height {NU8_LATE_HEIGHT}: {bci}"
    );

    // 6. Check ZIP 219 after activation.
    //    External Ironwood -> Sapling deposit from the funder must fail (ZIP 219 forbids funding
    //    Sapling outputs from external pools post-NU8).
    let ext_err = funder
        .send(&sapling_ua, FUND_ZATOSHIS / 2)
        .await
        .expect_err("external funder deposit to Sapling must be rejected post-NU8");
    // The funder's `z_sendmany` fails in its operation, and `Funder::send` quotes the
    // operation's status JSON.
    let ext_err = format!("{ext_err:#}");
    assert!(
        ext_err.contains(&format!("\"code\":{RPC_INVALID_PARAMETER}"))
            && ext_err.contains(&format!("\"message\":\"{ZIP219_SAPLING_DEPOSIT_MSG}\"")),
        "expected the ZIP 219 Sapling deposit rejection, got: {ext_err}"
    );

    let deadline = Instant::now() + SYNC_TIMEOUT;
    let post_unspent = loop {
        let u = zecd
            .call("listunspent", json!([1]))
            .await
            .expect("listunspent post-drain");
        let arr = u.as_array().expect("listunspent array");
        if arr.iter().any(|n| n["pool"] == "ironwood") {
            break u;
        }
        assert!(
            Instant::now() < deadline,
            "drained Ironwood note never appeared in listunspent: {u}"
        );
        sync_to_tip(&zecd, &zebrad).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    };

    let post_arr = post_unspent.as_array().expect("listunspent array");
    assert!(
        !post_arr.iter().any(|u| u["pool"] == "sapling"),
        "ZIP 219 post-NU8 Sapling drain must leave ZERO Sapling notes (no Sapling change): \
         {post_unspent}"
    );
    assert!(
        post_arr.iter().any(|u| u["pool"] == "ironwood"),
        "post-NU8 Sapling drain must produce Ironwood note(s): {post_unspent}"
    );
    let total_ironwood_zec: f64 = post_arr
        .iter()
        .filter(|u| u["pool"] == "ironwood")
        .filter_map(|u| u["amount"].as_f64())
        .sum();
    assert!(
        total_ironwood_zec > 0.99 && total_ironwood_zec < 1.0,
        "full 1 ZEC Sapling note minus fee must land in Ironwood (got {total_ironwood_zec} ZEC): \
         {post_unspent}"
    );

    // 7. Mixed-pool self-merge termination regression under NU8:
    //    `mix_zecd` holds 1 ZEC in Sapling and 2 ZEC in Ironwood. Merging
    //    `["ANY_SAPLING", "ANY_ORCHARD"]` into its own `mix_orchard_ua` must drain Sapling on
    //    Round 1 (leaving 1 Ironwood note remaining) and finish consolidating on Round 2
    //    (`remainingNotes == 0`) rather than repeatedly re-merging the larger Ironwood note.
    sync_to_tip(&mix_zecd, &zebrad).await;
    let r1 = mix_zecd
        .call(
            "z_mergetoaddress",
            json!([
                ["ANY_SAPLING", "ANY_ORCHARD"],
                mix_orchard_ua,
                null,
                null,
                null,
                null,
                "AllowRevealedAmounts"
            ]),
        )
        .await
        .expect("mixed-pool z_mergetoaddress round 1");
    assert_eq!(r1["mergingNotes"], json!(1), "round 1 mergingNotes: {r1}");
    assert_eq!(
        r1["remainingNotes"],
        json!(1),
        "round 1 remainingNotes: {r1}"
    );
    let r1_val = r1["mergingShieldedValue"]
        .as_f64()
        .expect("round 1 mergingShieldedValue");
    assert!(
        (r1_val - 1.0).abs() < 0.01,
        "round 1 must drain the 1 ZEC Sapling note first, not the 2 ZEC Ironwood note: {r1}"
    );
    let r1_opid = r1["opid"].as_str().expect("round 1 opid").to_string();
    let r1_txid = await_op_txid(&mix_zecd, &r1_opid).await;
    confirm_tx(&mix_zecd, &zebrad, &r1_txid, 1).await;
    zebrad.generate_blocks(10).await.expect("mature round 1");
    sync_to_tip(&mix_zecd, &zebrad).await;

    let mix_after_r1 = mix_zecd
        .call("listunspent", json!([1]))
        .await
        .expect("mix listunspent after r1");
    let mix_after_r1_arr = mix_after_r1.as_array().expect("array");
    assert!(
        !mix_after_r1_arr.iter().any(|u| u["pool"] == "sapling"),
        "round 1 must leave ZERO Sapling notes: {mix_after_r1}"
    );

    let r2 = mix_zecd
        .call(
            "z_mergetoaddress",
            json!([
                ["ANY_SAPLING", "ANY_ORCHARD"],
                mix_orchard_ua,
                null,
                null,
                null,
                null,
                "AllowRevealedAmounts"
            ]),
        )
        .await
        .expect("mixed-pool z_mergetoaddress round 2");
    assert_eq!(r2["mergingNotes"], json!(2), "round 2 mergingNotes: {r2}");
    assert_eq!(
        r2["remainingNotes"],
        json!(0),
        "round 2 must terminate with 0 remainingNotes: {r2}"
    );
    let r2_opid = r2["opid"].as_str().expect("round 2 opid").to_string();
    let r2_txid = await_op_txid(&mix_zecd, &r2_opid).await;
    confirm_tx(&mix_zecd, &zebrad, &r2_txid, 1).await;
}
