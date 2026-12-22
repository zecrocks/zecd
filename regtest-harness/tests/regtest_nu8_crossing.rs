//! Spending funds received **before NU8** in transactions built **after** it, shielded and
//! transparent.
//!
//! NU8 changes the consensus branch id (`0x42e13092`) every transaction commits to, and the wallet
//! stack changes its own rules at the same height. A build that schedules NU8 at another height
//! (or not at all) commits post-activation transactions to the NU7 branch, which the node rejects;
//! notes and UTXOs received under NU7 have to stay spendable across the boundary. Nothing else in
//! the tier reaches this: every other chain stops at NU7.
//!
//! The chain activates NU8 at [`NU8_HEIGHT`], past the funded bring-up. Before it, the funder pays
//! the wallet under test (the *sender*) one shielded note and one transparent UTXO, and the sender
//! makes one Orchard-to-Sapling send, which is allowed before NU8. After the chain crosses NU8 the
//! sender pays a second zecd (the *receiver*):
//!
//! 1. shielded: the pre-NU8 note, to the receiver's Orchard address;
//! 2. transparent to transparent (`AllowFullyTransparent`): the pre-NU8 UTXO, to its t-address;
//! 3. transparent to shielded (`AllowRevealedSenders`): the transparent change, to its Orchard
//!    address;
//!
//! and each must be mined above the activation height, and the receiver must find each payment.
//! Last, the same Orchard-to-Sapling send as before activation is refused: from NU8 a transaction
//! with Sapling outputs may spend only Sapling funds, and the sender holds none.
//!
//! The pinned funder predates NU8, so it is used only before activation; after it, nothing here
//! asks it for anything. Its own binary because it sets `ZECD_REGTEST_NU8_HEIGHT` for the whole
//! process (zecd reads it at startup, and the node config is written from it), and because it
//! needs a node that knows NU8 (zebrad >= 8.0.0-rc.0, zakura >= 1.10.0; the tier's pins are
//! zebrad 8.0.1 and zakurad 1.10.2): `regtest.yml` runs it on both node legs.
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zecd_regtest_harness::{
    attach_backend, pick_port, resolve_node_bin, start_funded_chain_live, RegtestNode, Zebrad,
    Zecd, ZecdConfig, NU6_3_ACTIVATION_HEIGHT,
};

/// NU7 for this chain when the environment does not set one: the tier's `REGTEST_NU7_HEIGHT`.
const DEFAULT_NU7_HEIGHT: u32 = 12;
/// NU8 activation: past the funded bring-up (~block 140), the funding and the pre-NU8 control
/// send, so all of them happen under NU7. A multiple of 3, like every NU7-era height.
const NU8_HEIGHT: u32 = 210;
/// NU8's consensus branch id, as nodes print it in `getblockchaininfo.consensus`.
const NU8_BRANCH_ID: &str = "42e13092";
/// 1 ZEC, in zatoshis.
const ONE_ZEC: u64 = 100_000_000;
/// Chain scans plus Orchard proving, several times over.
const TIMEOUT: Duration = Duration::from_secs(300);

async fn tip(zebrad: &Zebrad) -> u64 {
    zebrad
        .rpc("getblockcount", json!([]))
        .await
        .expect("getblockcount")
        .as_u64()
        .expect("tip height")
}

fn addr(v: Value) -> String {
    v.as_str().expect("address string").to_string()
}

/// Wait for a `z_sendmany` operation to finish and return its status object.
async fn wait_op(zecd: &Zecd, opid: &str) -> Value {
    let waited = zecd
        .call(
            "z_waitforoperation",
            json!([opid, TIMEOUT.as_secs() as i64]),
        )
        .await
        .expect("z_waitforoperation");
    assert_eq!(waited["finished"], true, "{opid} did not finish: {waited}");
    let _ = zecd.call("z_getoperationresult", json!([[opid]])).await;
    waited
}

/// Run one `z_sendmany` and return its txid. A failure with `-6` (an input not yet spendable)
/// mines two blocks and retries until [`TIMEOUT`]; any other failure fails the test at once with
/// its message, which is what a branch-id or proving error looks like.
async fn send(zecd: &Zecd, zebrad: &Zebrad, what: &str, params: Value) -> String {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let opid = zecd
            .call("z_sendmany", params.clone())
            .await
            .unwrap_or_else(|e| panic!("{what}: z_sendmany refused: {e}"));
        let status = wait_op(zecd, opid.as_str().expect("opid")).await;
        if status["status"] == "success" {
            return status["result"]["txid"]
                .as_str()
                .expect("op result txid")
                .to_string();
        }
        assert!(
            status["error"]["code"] == -6 && Instant::now() < deadline,
            "{what} failed: {status}"
        );
        zebrad.generate_blocks(2).await.expect("advance chain");
        let _ = zecd.wait_until_synced_to_node(zebrad, TIMEOUT).await;
    }
}

/// Mine until `txid` is in a block and return that block's height and the transaction's version.
async fn mine_until_mined(zebrad: &Zebrad, txid: &str) -> (u64, u64) {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        zebrad.generate_blocks(1).await.expect("advance chain");
        let tx = zebrad
            .rpc("getrawtransaction", json!([txid, 1]))
            .await
            .expect("getrawtransaction");
        if tx["confirmations"].as_u64().unwrap_or(0) > 0 {
            let height = tx["height"].as_u64().expect("a mined transaction's height");
            let version = tx["version"].as_u64().unwrap_or(0);
            return (height, version);
        }
        assert!(Instant::now() < deadline, "{txid} was never mined: {tx}");
    }
}

/// The receiver's confirmed outputs: `(pool, zatoshis)` pairs from `listunspent 1`.
async fn received(zecd: &Zecd) -> Vec<(String, u64)> {
    let unspent = zecd
        .call("listunspent", json!([1]))
        .await
        .expect("listunspent");
    unspent
        .as_array()
        .expect("listunspent array")
        .iter()
        .map(|u| {
            let pool = u["pool"].as_str().unwrap_or("transparent").to_string();
            // Amounts are 8 dp; round away the float's representation error.
            let zats = (u["amount"].as_f64().expect("amount") * 1e8).round() as u64;
            (pool, zats)
        })
        .collect()
}

#[tokio::test]
async fn regtest_pre_nu8_funds_spend_after_nu8() {
    let Some(node_bin) = resolve_node_bin() else {
        eprintln!(
            "SKIP: set {} to an NU8-capable node (zebrad >= 8.0.0, zakura >= 1.10.0) to run the NU8 crossing \
             e2e. The harness still compiled.",
            RegtestNode::from_env().bin_env()
        );
        return;
    };
    // Before anything spawns: the node config, zecd and the funder all read these at startup.
    if std::env::var_os("ZECD_REGTEST_NU63_HEIGHT").is_none() {
        std::env::set_var(
            "ZECD_REGTEST_NU63_HEIGHT",
            NU6_3_ACTIVATION_HEIGHT.to_string(),
        );
    }
    if std::env::var_os("ZECD_REGTEST_NU7_HEIGHT").is_none() {
        std::env::set_var("ZECD_REGTEST_NU7_HEIGHT", DEFAULT_NU7_HEIGHT.to_string());
    }
    std::env::set_var("ZECD_REGTEST_NU8_HEIGHT", NU8_HEIGHT.to_string());

    let (zebrad, funder) = start_funded_chain_live(&node_bin)
        .await
        .expect("bring up a funded chain that activates NU8 late");
    assert!(
        tip(&zebrad).await < u64::from(NU8_HEIGHT),
        "the funded bring-up must finish before NU8 activates"
    );

    // The sender: Orchard-only shielded, transparent receiving on, and allowed to spend
    // transparent value (the per-call policies below choose the rung for each send).
    let mut sender_cfg = ZecdConfig::new(zebrad.rpc_port, pick_port().expect("pick zecd port"));
    sender_cfg.transparent = true;
    let _sender_lwd = attach_backend(&mut sender_cfg, zebrad.rpc_port)
        .await
        .expect("attach sender backend");
    let sender = Zecd::start(&sender_cfg).await.expect("start the sender");
    let sender_ua = addr(sender.call("getnewaddress", json!([])).await.expect("ua"));
    let sender_taddr = addr(
        sender
            .call("getnewaddress", json!(["", "transparent"]))
            .await
            .expect("sender t-address"),
    );

    // The receiver: a second zecd with a Sapling pool, so it can hand out a Sapling address.
    let mut receiver_cfg = ZecdConfig::new(zebrad.rpc_port, pick_port().expect("pick zecd port"));
    receiver_cfg.transparent = true;
    receiver_cfg.pools = Some((
        vec!["sapling".into(), "orchard".into()],
        vec!["orchard".into()],
    ));
    let _receiver_lwd = attach_backend(&mut receiver_cfg, zebrad.rpc_port)
        .await
        .expect("attach receiver backend");
    let receiver = Zecd::start(&receiver_cfg)
        .await
        .expect("start the receiver");
    let receiver_orchard = addr(
        receiver
            .call("getnewaddress", json!(["", "orchard"]))
            .await
            .expect("receiver orchard address"),
    );
    let receiver_sapling = addr(
        receiver
            .call("getnewaddress", json!(["", "sapling"]))
            .await
            .expect("receiver sapling address"),
    );
    let receiver_taddr = addr(
        receiver
            .call("getnewaddress", json!(["", "transparent"]))
            .await
            .expect("receiver t-address"),
    );

    // Under NU7: one funder transaction pays the sender a shielded note and a transparent UTXO.
    funder
        .send_many(&[
            (sender_ua.clone(), ONE_ZEC),
            (sender_taddr.clone(), ONE_ZEC),
        ])
        .await
        .expect("fund the sender before NU8");
    zebrad.generate_blocks(12).await.expect("confirm funding");
    sender
        .wait_until_synced_to_node(&zebrad, TIMEOUT)
        .await
        .expect("sender at tip after funding");

    // The control: an Orchard-funded payment to a Sapling address is allowed before NU8.
    let control = send(
        &sender,
        &zebrad,
        "the pre-NU8 Orchard-to-Sapling send",
        json!([sender_ua, [{ "address": receiver_sapling, "amount": 0.1 }]]),
    )
    .await;
    let (control_height, _) = mine_until_mined(&zebrad, &control).await;
    assert!(
        control_height < u64::from(NU8_HEIGHT),
        "the control send must be mined under NU7 (height {control_height})"
    );

    // Cross activation, with room for every input to reach the untrusted-confirmations depth.
    let now = tip(&zebrad).await;
    zebrad
        .generate_blocks(u32::try_from(u64::from(NU8_HEIGHT) + 12 - now).expect("block count"))
        .await
        .expect("mine past NU8 activation");
    assert!(tip(&zebrad).await > u64::from(NU8_HEIGHT), "NU8 is active");
    // And the node agrees: its tip is on the NU8 branch, so it validates everything below
    // under NU8's rules rather than ignoring an activation height it does not know.
    let info = zebrad
        .rpc("getblockchaininfo", json!([]))
        .await
        .expect("getblockchaininfo");
    assert_eq!(
        info["consensus"]["chaintip"], NU8_BRANCH_ID,
        "the node runs NU8 from {NU8_HEIGHT}: {info}"
    );
    sender
        .wait_until_synced_to_node(&zebrad, TIMEOUT)
        .await
        .expect("sender at tip after activation");

    // Every input the sender holds was received under NU7.
    let held = received(&sender).await;
    assert!(
        held.iter()
            .any(|(pool, _)| pool == "orchard" || pool == "ironwood"),
        "the sender holds its pre-NU8 shielded value: {held:?}"
    );
    assert!(
        held.iter().any(|(pool, _)| pool == "transparent"),
        "the sender holds its pre-NU8 transparent UTXO: {held:?}"
    );

    // 1. Shielded: the pre-NU8 note (and the control's change) to the receiver's Orchard address.
    let shielded = send(
        &sender,
        &zebrad,
        "the post-NU8 shielded send",
        json!([sender_ua, [{ "address": receiver_orchard, "amount": 0.3 }]]),
    )
    .await;
    let (h, v) = mine_until_mined(&zebrad, &shielded).await;
    assert!(
        h >= u64::from(NU8_HEIGHT),
        "shielded send mined under NU8 ({h})"
    );
    eprintln!("post-NU8 shielded send {shielded}: height {h}, tx version {v}");

    // 2. Transparent to transparent: the pre-NU8 UTXO, with transparent change.
    let t2t = send(
        &sender,
        &zebrad,
        "the post-NU8 t-to-t send",
        json!([
            sender_taddr,
            [{ "address": receiver_taddr, "amount": 0.2 }],
            null,
            null,
            "AllowFullyTransparent"
        ]),
    )
    .await;
    let (h, v) = mine_until_mined(&zebrad, &t2t).await;
    assert!(
        h >= u64::from(NU8_HEIGHT),
        "t-to-t send mined under NU8 ({h})"
    );
    eprintln!("post-NU8 t-to-t send {t2t}: height {h}, tx version {v}");

    // 3. Transparent to shielded: the t-to-t send's transparent change, to an Orchard address.
    let t2z = send(
        &sender,
        &zebrad,
        "the post-NU8 t-to-z send",
        json!([
            "ANY_TADDR",
            [{ "address": receiver_orchard, "amount": 0.2 }],
            null,
            null,
            "AllowRevealedSenders"
        ]),
    )
    .await;
    let (h, v) = mine_until_mined(&zebrad, &t2z).await;
    assert!(
        h >= u64::from(NU8_HEIGHT),
        "t-to-z send mined under NU8 ({h})"
    );
    eprintln!("post-NU8 t-to-z send {t2z}: height {h}, tx version {v}");

    // The receiver finds each payment: the control's Sapling note from under NU7, and the three
    // made under NU8.
    zebrad.generate_blocks(12).await.expect("confirm the sends");
    receiver
        .wait_until_synced_to_node(&zebrad, TIMEOUT)
        .await
        .expect("receiver at tip");
    let got = received(&receiver).await;
    let has = |pools: &[&str], zats: u64| {
        got.iter()
            .any(|(pool, z)| *z == zats && pools.contains(&pool.as_str()))
    };
    assert!(
        has(&["sapling"], 10_000_000),
        "the pre-NU8 Sapling payment: {got:?}"
    );
    assert!(
        has(&["orchard", "ironwood"], 30_000_000),
        "the post-NU8 shielded payment: {got:?}"
    );
    assert!(
        has(&["transparent"], 20_000_000),
        "the post-NU8 t-to-t payment: {got:?}"
    );
    assert!(
        has(&["orchard", "ironwood"], 20_000_000),
        "the post-NU8 t-to-z payment: {got:?}"
    );

    // From NU8 a transaction with Sapling outputs spends only Sapling funds. The sender's
    // shielded value is all Orchard-protocol and confirmed by now, so the control's payment is
    // refused rather than built, and nothing reaches the node.
    sender
        .wait_until_synced_to_node(&zebrad, TIMEOUT)
        .await
        .expect("sender at tip before the Sapling attempt");
    let held = received(&sender).await;
    let shielded_zats: u64 = held
        .iter()
        .filter(|(pool, _)| pool == "orchard" || pool == "ironwood")
        .map(|(_, z)| z)
        .sum();
    assert!(
        shielded_zats > 20_000_000,
        "the sender has confirmed Orchard-protocol value to try with: {held:?}"
    );
    let mempool_before = zebrad
        .rpc("getrawmempool", json!([]))
        .await
        .expect("getrawmempool");
    let opid = sender
        .call(
            "z_sendmany",
            json!([sender_ua, [{ "address": receiver_sapling, "amount": 0.1 }]]),
        )
        .await
        .map(addr);
    match opid {
        Err(e) => eprintln!("post-NU8 Orchard-to-Sapling send refused up front: {e}"),
        Ok(opid) => {
            let status = wait_op(&sender, &opid).await;
            assert_eq!(
                status["status"], "failed",
                "an Orchard-funded payment to a Sapling address must be refused after NU8: \
                 {status}"
            );
            eprintln!(
                "post-NU8 Orchard-to-Sapling send refused: {}",
                status["error"]
            );
        }
    }
    let mempool_after = zebrad
        .rpc("getrawmempool", json!([]))
        .await
        .expect("getrawmempool");
    assert_eq!(
        mempool_before, mempool_after,
        "the refused send must broadcast nothing"
    );

    // A merge of a wallet holding both Sapling and Orchard-side notes. One post-NU8 transaction
    // spends only one side, so it takes two rounds: Sapling first, reporting the rest as
    // remaining, then everything on the Orchard side including the first round's output.
    receiver
        .wait_until_synced_to_node(&zebrad, TIMEOUT)
        .await
        .expect("receiver at tip before merging");
    let shielded = |held: Vec<(String, u64)>| -> Vec<String> {
        let pools = held.into_iter().map(|(pool, _)| pool);
        pools.filter(|pool| pool != "transparent").collect()
    };
    let before = shielded(received(&receiver).await);
    let sapling = before.iter().filter(|pool| *pool == "sapling").count() as u64;
    let orchard_side = before.len() as u64 - sapling;
    assert!(
        sapling > 0 && orchard_side > 0,
        "the receiver holds both sides: {before:?}"
    );
    for (round, merging, remaining) in [(1, sapling, orchard_side), (2, orchard_side + 1, 0)] {
        let plan = receiver
            .call(
                "z_mergetoaddress",
                json!([
                    ["ANY_SAPLING", "ANY_ORCHARD"],
                    receiver_orchard,
                    null,
                    null,
                    null,
                    null,
                    "AllowRevealedAmounts"
                ]),
            )
            .await
            .unwrap_or_else(|e| panic!("merge round {round}: {e}"));
        assert_eq!(plan["mergingNotes"], merging, "round {round}: {plan}");
        assert_eq!(plan["remainingNotes"], remaining, "round {round}: {plan}");
        let status = wait_op(&receiver, plan["opid"].as_str().expect("opid")).await;
        assert_eq!(status["status"], "success", "round {round}: {status}");
        let txid = status["result"]["txid"].as_str().expect("merge txid");
        mine_until_mined(&zebrad, txid).await;
        zebrad.generate_blocks(12).await.expect("confirm the merge");
        receiver
            .wait_until_synced_to_node(&zebrad, TIMEOUT)
            .await
            .expect("receiver at tip after merging");
    }
    let after = shielded(received(&receiver).await);
    assert_eq!(after.len(), 1, "one note is left: {after:?}");
}
