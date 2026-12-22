//! `z_mergetoaddress` consolidation e2e over a deliberately fragmented wallet: more transparent
//! UTXOs (56) than zcashd's default `transparent_limit` (50), plus enough shielded notes (12)
//! to exercise both shielded-merge paths - the manual limited selection (via an explicit
//! `shielded_limit` that binds) and the unlimited `propose_send_max` delegation - through
//! multi-round convergence down to a single note and a final amountless z→t sweep.
//!
//! The transparent set is sized to zcashd's default `transparent_limit` because that default is
//! itself the assertion, and transparent inputs cost no Orchard actions. The note set is sized
//! to the binding limit instead - see [`N_FANOUT_OUTPUTS`].
//!
//! **The fixture is funder-built on purpose.** Fanning a wallet out with its own self-sends
//! cannot work: librustzcash selects notes oldest-first (by commitment tree position), so later
//! fan-out rounds spend the earlier rounds' small payment notes - the first CI run of a
//! self-send version measured it directly (round 4 drew 38 inputs and the wallet topped out at
//! 176 notes instead of 208+). The funder paying N distinct addresses per `z_sendmany` leaves
//! the wallet under test's notes untouched, and its fan-out proofs run on the funder, keeping
//! this binary's wall clock near the tier's envelope.
//!
//! The **>200-notes default-`shielded_limit`** case (a defaults call reporting exactly
//! `mergingNotes: 200` against a 225-note wallet, then draining the rest) costs ~200 actions of
//! proving per round on both the fan-out and merge sides, so it lives in the second, extended
//! -tier test below (`ZECD_REGTEST_EXTENDED=1`, weekly + dispatch), like the other heavy e2es.
//!
//! Skips cleanly unless `ZEBRAD_BIN` is set.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zecd_regtest_harness::{
    attach_backend, extended_enabled, pick_port, resolve_node_bin, start_funded_chain, Funder,
    Lightwalletd, RegtestNode, Zebrad, Zecd, ZecdConfig,
};

const FUND_TIMEOUT: Duration = Duration::from_secs(240);
const SYNC_TIMEOUT: Duration = Duration::from_secs(120);
const OP_TIMEOUT: Duration = Duration::from_secs(600);

/// Transparent fan-out: 2 funder sends x 28 t-outputs x 0.02 ZEC = 56 UTXOs (> the default
/// transparent_limit of 50). Transparent outputs cost the funder no shielded actions, so these
/// are cheap proofs.
const T_FANOUT_TXS: usize = 2;
const T_FANOUT_OUTPUTS: usize = 28;
const T_FANOUT_ZATS: u64 = 2_000_000; // 0.02 ZEC

/// Shielded fan-out: 1 funder send x 12 UA-outputs x 0.005 ZEC = 12 notes.
///
/// Sized to the *behaviour* under test rather than to zcashd's default constants: what the note
/// merges below have to prove is that an explicit `shielded_limit` binds and takes the manual
/// limited-selection path, that a non-binding call rides `propose_send_max` instead, and that
/// the two converge to a single note. None of that needs a large note set - only more eligible
/// notes than the binding limit - and every note here is paid for twice in Orchard actions,
/// once when the funder mints it and again when a merge spends it. The wallet was fanned out to
/// 64 notes (2 x 32) merged at a limit of 40 until 2026-08, which put ~131 actions of proving on
/// the PR tier for assertions that 12 notes make identically. The case that genuinely needs the
/// big set - zcashd's 200-note default `shielded_limit` binding - is the extended-tier test
/// below, which is where it was already placed for the same reason.
const N_FANOUT_TXS: usize = 1;
const N_FANOUT_OUTPUTS: usize = 12;
const N_FANOUT_ZATS: u64 = 500_000; // 0.005 ZEC

/// The explicit `shielded_limit` for the first note merge: binds (14 eligible > 8), so it takes
/// the manual limited-selection path and bounds this binary's biggest proof; the follow-up
/// defaults call then fits the unlimited `propose_send_max` path. Keep it strictly below the
/// eligible count (`N_FANOUT_TXS * N_FANOUT_OUTPUTS` plus the two t->z merge outputs) or round
/// 1 stops exercising the limited path at all.
const NOTE_MERGE_LIMIT: usize = 8;

/// Mine past the untrusted confirmations depth (ZIP-315 default 10) and wait for zecd to scan
/// it: the fan-out lands on the wallet's own *external* addresses, which the confirmations
/// policy treats as third-party receives, and `z_mergetoaddress` has no `minconf` argument
/// (zcashd has none either) - so merge eligibility always means "10+ confirmations" here.
async fn confirm_untrusted(zebrad: &Zebrad, zecd: &Zecd) {
    zebrad
        .generate_blocks(12)
        .await
        .expect("mine past the untrusted depth");
    let tip = zebrad
        .rpc("getblockcount", json!([]))
        .await
        .expect("zebra getblockcount")
        .as_u64()
        .expect("tip height");
    zecd.wait_until_synced(tip, SYNC_TIMEOUT)
        .await
        .expect("zecd scans to the chain tip");
}

/// Drive a merge/send opid to success via `z_waitforoperation` and return the result object.
async fn await_op(zecd: &Zecd, opid: &str, what: &str) -> Value {
    assert!(opid.starts_with("opid-"), "{what}: opid shape: {opid}");
    let waited = zecd
        .call(
            "z_waitforoperation",
            json!([opid, OP_TIMEOUT.as_secs() as i64]),
        )
        .await
        .expect("z_waitforoperation");
    assert_eq!(
        waited["finished"], true,
        "{what}: waiting on {opid} timed out: {waited}"
    );
    assert_eq!(waited["status"], "success", "{what} failed: {waited}");
    waited["result"].clone()
}

/// Count the wallet's confirmed unspent outputs, split (transparent, shielded) by address shape.
async fn unspent_counts(zecd: &Zecd) -> (usize, usize) {
    let lu = zecd
        .call("listunspent", json!([1]))
        .await
        .expect("listunspent");
    let entries = lu.as_array().expect("listunspent array");
    let transparent = entries
        .iter()
        .filter(|n| n["address"].as_str().unwrap_or("").starts_with("tm"))
        .count();
    (transparent, entries.len() - transparent)
}

/// Bring up chain + funder + a transparent-enabled zecd (Orchard action cap lifted - the merge
/// proofs exceed the default 50 in the extended test) and wait for readiness. The returned
/// [`Lightwalletd`] guard (Some on the lwd leg) must be HELD for the test's lifetime - dropping
/// it kills the light upstream, which is exactly the bug the first lwd CI run hit when this
/// helper bound it locally.
async fn merge_stack(zebrad_bin: &std::path::Path) -> (Zebrad, Funder, Zecd, Option<Lightwalletd>) {
    let (zebrad, funder) = start_funded_chain(zebrad_bin)
        .await
        .expect("bring up a funded regtest chain");
    let mut cfg = ZecdConfig::new(zebrad.rpc_port, pick_port().expect("pick zecd rpc port"));
    cfg.transparent = true;
    // Only wide enough for one fan-out round's issuance: `funder_fanout_round` mines and syncs
    // before the next round starts, so the longest run of consecutive *unfunded* exposed
    // addresses is T_FANOUT_OUTPUTS (28), not the full 56. Width is not free - recording a
    // transparent receive re-derives the whole gap window per involved address, so the cost of
    // ingesting one 28-output fan-out tx grows with this limit (zecd says so itself while doing
    // it: "recording transparent receives from block scan (each receive re-derives the gap
    // window)"). At 80 that ingest measured ~47s per round against ~78s for the funder's send.
    cfg.transparent_gap_limit = Some(40);
    cfg.orchard_action_limit = Some(0);
    // And the transaction-size ceiling, for the same reason: these tests measure
    // `shielded_limit`, and zcashd's 200-note default builds a ~634 KB transaction - larger
    // than any node relays, which is exactly what `[spend] max_tx_bytes` refuses by default.
    // Disabling it here keeps the assertion on the limit under test; the node's own relay
    // policy is raised to match on the zakura leg (see `mempool_policy_section`). Zebra's is
    // fixed at 320 KB, so the 200-note merge itself runs on zakura only.
    cfg.max_tx_bytes = Some(0);
    let zecd_lwd = attach_backend(&mut cfg, zebrad.rpc_port)
        .await
        .expect("attach zecd backend");
    let zecd = Zecd::start(&cfg).await.expect("start zecd");
    let deadline = Instant::now() + FUND_TIMEOUT;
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
            break;
        }
        assert!(Instant::now() < deadline, "zecd never reached ready");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    (zebrad, funder, zecd, zecd_lwd)
}

/// One funder fan-out round: pay `zats` to `count` fresh zecd addresses of the given type in a
/// single multi-output `z_sendmany`, then confirm it and let the funder's change reconfirm
/// (its config runs 1-conf trust) so the next round has spendable notes.
async fn funder_fanout_round(
    zebrad: &Zebrad,
    funder: &Funder,
    zecd: &Zecd,
    count: usize,
    zats: u64,
    transparent: bool,
) {
    let mut outputs = Vec::with_capacity(count);
    for _ in 0..count {
        let params = if transparent {
            json!(["", "transparent"])
        } else {
            json!([])
        };
        let addr = zecd
            .call("getnewaddress", params)
            .await
            .expect("getnewaddress")
            .as_str()
            .expect("address string")
            .to_string();
        outputs.push((addr, zats));
    }
    funder
        .send_many(&outputs)
        .await
        .expect("funder fan-out send");
    zebrad
        .generate_blocks(2)
        .await
        .expect("confirm the fan-out round");
    funder
        .sync(zebrad)
        .await
        .expect("funder sync after the round");
}

#[tokio::test]
async fn regtest_mergetoaddress_consolidates_a_fragmented_wallet() {
    let Some(zebrad_bin) = resolve_node_bin() else {
        eprintln!(
            "SKIP regtest_mergetoaddress_consolidates_a_fragmented_wallet: set {} to run the \
             z_mergetoaddress e2e. The harness still compiled.",
            RegtestNode::from_env().bin_env()
        );
        return;
    };
    let t0 = Instant::now();
    let phase = |name: &str| eprintln!("[merge-e2e {:>4}s] {name}", t0.elapsed().as_secs());

    // 1. Stack + funder-built fixture: 56 transparent UTXOs and exactly 64 notes, none of them
    //    created by the wallet under test.
    let (zebrad, funder, zecd, _zecd_lwd) = merge_stack(&zebrad_bin).await;
    let funder_taddr = funder.transparent_address().to_string();
    let own_ua = zecd
        .call("getnewaddress", json!([]))
        .await
        .expect("getnewaddress UA")
        .as_str()
        .expect("address string")
        .to_string();
    phase("stack up");
    for _ in 0..T_FANOUT_TXS {
        funder_fanout_round(
            &zebrad,
            &funder,
            &zecd,
            T_FANOUT_OUTPUTS,
            T_FANOUT_ZATS,
            true,
        )
        .await;
    }
    phase("transparent fan-out done");
    for _ in 0..N_FANOUT_TXS {
        funder_fanout_round(
            &zebrad,
            &funder,
            &zecd,
            N_FANOUT_OUTPUTS,
            N_FANOUT_ZATS,
            false,
        )
        .await;
    }
    confirm_untrusted(&zebrad, &zecd).await;
    let (t_count, z_count) = unspent_counts(&zecd).await;
    assert_eq!(
        t_count,
        T_FANOUT_TXS * T_FANOUT_OUTPUTS,
        "the fan-out produced the full transparent set"
    );
    assert_eq!(
        z_count,
        N_FANOUT_TXS * N_FANOUT_OUTPUTS,
        "the fan-out produced the full note set (funder-paid, so nothing recycled it)"
    );
    phase(&format!("fragmented: {t_count} UTXOs, {z_count} notes"));

    // 2. Refusal matrix, all synchronous.
    let err = zecd
        .call("z_mergetoaddress", json!([["ANY_TADDR"], own_ua]))
        .await
        .expect_err("a transparent source needs AllowRevealedSenders");
    assert_eq!(err.code(), Some(-4), "default policy -> -4: {err}");
    assert!(
        format!("{err}").contains("Insufficient privacy policy"),
        "the -4 names the gate: {err}"
    );
    let err = zecd
        .call(
            "z_mergetoaddress",
            json!([
                ["ANY_TADDR"],
                funder_taddr,
                null,
                null,
                null,
                null,
                "AllowRevealedSenders"
            ]),
        )
        .await
        .expect_err("a fully transparent merge needs AllowFullyTransparent");
    assert_eq!(err.code(), Some(-4), "t->t under senders-only -> -4: {err}");
    let err = zecd
        .call(
            "z_mergetoaddress",
            json!([
                [funder_taddr],
                own_ua,
                null,
                null,
                null,
                null,
                "AllowRevealedSenders"
            ]),
        )
        .await
        .expect_err("a foreign source address is rejected");
    assert_eq!(err.code(), Some(-5), "foreign source -> -5: {err}");
    let err = zecd
        .call(
            "z_mergetoaddress",
            json!([
                ["ANY_TADDR", "ANY_ORCHARD"],
                own_ua,
                null,
                null,
                null,
                null,
                "AllowRevealedSenders"
            ]),
        )
        .await
        .expect_err("mixed source classes are rejected");
    assert_eq!(err.code(), Some(-8), "mixed classes -> -8: {err}");
    phase("refusal matrix done");

    // 3. t→t merge with an explicit limit: 5 smallest UTXOs into one output at an own
    //    t-address, transparent end to end (no proof at all), under AllowFullyTransparent.
    let own_taddr = zecd
        .call("getnewaddress", json!(["", "transparent"]))
        .await
        .expect("getnewaddress transparent")
        .as_str()
        .expect("address string")
        .to_string();
    let resp = zecd
        .call(
            "z_mergetoaddress",
            json!([
                ["ANY_TADDR"],
                own_taddr,
                null,
                5,
                null,
                null,
                "AllowFullyTransparent"
            ]),
        )
        .await
        .expect("t->t merge");
    assert_eq!(
        resp["mergingUTXOs"],
        json!(5),
        "explicit limit binds: {resp}"
    );
    assert_eq!(
        resp["remainingUTXOs"],
        json!(t_count as u64 - 5),
        "the remainder is reported: {resp}"
    );
    assert_eq!(resp["mergingNotes"], json!(0), "no note stats on a t merge");
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "t->t merge").await;
    confirm_untrusted(&zebrad, &zecd).await;
    let (t_after_t2t, _) = unspent_counts(&zecd).await;
    assert_eq!(
        t_after_t2t,
        t_count - 5 + 1,
        "5 UTXOs became 1 (kept transparent)"
    );
    phase("t->t merge done");

    // 4. t→z merges at the default transparent_limit (50): the first call reports exactly 50
    //    merging and the rest remaining; the second call drains the remainder. Values are
    //    consistent across rounds: round 1's remaining is exactly round 2's merging.
    let resp = zecd
        .call(
            "z_mergetoaddress",
            json!([
                ["ANY_TADDR"],
                own_ua,
                null,
                null,
                null,
                null,
                "AllowRevealedSenders"
            ]),
        )
        .await
        .expect("t->z merge round 1");
    assert_eq!(
        resp["mergingUTXOs"],
        json!(50),
        "the default transparent_limit is 50: {resp}"
    );
    assert_eq!(
        resp["remainingUTXOs"],
        json!(t_after_t2t as u64 - 50),
        "the remainder is reported: {resp}"
    );
    let remaining_v = resp["remainingTransparentValue"].as_f64().expect("value");
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "t->z merge round 1").await;
    confirm_untrusted(&zebrad, &zecd).await;
    let resp = zecd
        .call(
            "z_mergetoaddress",
            json!([
                ["ANY_TADDR"],
                own_ua,
                null,
                null,
                null,
                null,
                "AllowRevealedSenders"
            ]),
        )
        .await
        .expect("t->z merge round 2");
    assert_eq!(
        resp["mergingUTXOs"],
        json!(t_after_t2t as u64 - 50),
        "round 2 picks up the remainder: {resp}"
    );
    assert_eq!(
        resp["remainingUTXOs"],
        json!(0),
        "nothing left after: {resp}"
    );
    let merging_v2 = resp["mergingTransparentValue"].as_f64().expect("value");
    assert!(
        (remaining_v - merging_v2).abs() < 1e-8,
        "round 1's remaining value is exactly round 2's merging value \
         ({remaining_v} vs {merging_v2})"
    );
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "t->z merge round 2").await;
    confirm_untrusted(&zebrad, &zecd).await;
    let (t_final, z_with_merge_outputs) = unspent_counts(&zecd).await;
    assert_eq!(t_final, 0, "every transparent UTXO has been shielded");
    assert_eq!(
        z_with_merge_outputs,
        z_count + 2,
        "the two t->z merges each minted one shielded output"
    );
    phase("t->z merges done (0 UTXOs left)");

    // 4a. A SIGHUP reload changes the Orchard-action cap on a running daemon.
    //
    // This wallet runs with the cap disabled, so first set a cap low enough that the next send
    // cannot fit, confirm the daemon rejects it with the `-8` that names the knob, then put the
    // cap back and confirm the same send goes through - all without restarting. That is the
    // whole point: a fragmented payout wallet fails every send until the cap moves, and a live
    // payment wallet should not have to be restarted to change a number.
    zecd.edit_config(|toml| toml.replace("orchard_action_limit = 0", "orchard_action_limit = 1"))
        .expect("lower the action cap in zecd.toml");
    zecd.reload_config().expect("SIGHUP the daemon");

    let capped =
        wait_for_send_outcome(&zecd, &own_ua, Some(-8), "the lowered cap takes effect").await;
    assert_eq!(
        capped.0,
        Some(-8),
        "a send over the reloaded cap is rejected: {:?}",
        capped.1
    );
    assert!(
        capped.1.contains("orchard_action_limit"),
        "the refusal names the knob: {}",
        capped.1
    );
    assert!(
        capped.1.contains("z_mergetoaddress"),
        "and points at consolidating first: {}",
        capped.1
    );

    // Restore it and the same send succeeds, still without a restart.
    zecd.edit_config(|toml| toml.replace("orchard_action_limit = 1", "orchard_action_limit = 0"))
        .expect("restore the action cap");
    zecd.reload_config().expect("SIGHUP the daemon again");
    let restored =
        wait_for_send_outcome(&zecd, &own_ua, None, "the restored cap takes effect").await;
    assert_eq!(
        restored.0, None,
        "with the cap back at 0 the send succeeds: {:?}",
        restored.1
    );

    // A config the resolver refuses must leave the daemon running on its current values rather
    // than taking it down - a typo in an edited file is not a reason to stop serving.
    zecd.edit_config(|toml| format!("{toml}\nnot_a_real_key = true\n"))
        .expect("write an invalid config");
    zecd.reload_config().expect("SIGHUP with a bad config");
    let after_bad =
        wait_for_send_outcome(&zecd, &own_ua, None, "a bad config changes nothing").await;
    assert_eq!(
        after_bad.0, None,
        "the daemon keeps serving on its previous config: {:?}",
        after_bad.1
    );
    zecd.edit_config(|toml| toml.replace("\nnot_a_real_key = true\n", "\n"))
        .expect("undo the invalid config");
    phase("SIGHUP reloads [spend] orchard_action_limit");

    // 4a'. The same, for the *other* send bound: `[spend] max_tx_bytes`.
    //
    // It is worth its own probe rather than folding into the block above, because the two
    // bounds fail for different reasons and an operator has to be able to tell which one
    // stopped a send. This wallet has the ceiling disabled (see `merge_stack`), so drop it to
    // a size no shielded transaction can fit in - one action alone is about 6 KB - and the
    // next send must be refused for its *size*, naming `max_tx_bytes` and not the action cap.
    //
    // This is also the only live proof that the estimate is wired into the send path at all:
    // the arithmetic is unit-tested offline against ZIP 225 and against a transaction zakura
    // measured, but only a real proposal, built against a real wallet, exercises the path from
    // proposal to refusal.
    zecd.edit_config(|toml| toml.replace("max_tx_bytes = 0", "max_tx_bytes = 1000"))
        .expect("lower the size ceiling in zecd.toml");
    zecd.reload_config().expect("SIGHUP the daemon");

    let too_large = wait_for_send_outcome(
        &zecd,
        &own_ua,
        Some(-8),
        "the lowered size ceiling takes effect",
    )
    .await;
    assert_eq!(
        too_large.0,
        Some(-8),
        "a send over the reloaded size ceiling is rejected: {:?}",
        too_large.1
    );
    assert!(
        too_large.1.contains("max_tx_bytes"),
        "the refusal names the knob: {}",
        too_large.1
    );
    assert!(
        !too_large.1.contains("orchard_action_limit"),
        "and not the other bound, which is not what stopped this send: {}",
        too_large.1
    );

    zecd.edit_config(|toml| toml.replace("max_tx_bytes = 1000", "max_tx_bytes = 0"))
        .expect("restore the size ceiling");
    zecd.reload_config().expect("SIGHUP the daemon again");
    let restored = wait_for_send_outcome(
        &zecd,
        &own_ua,
        None,
        "the restored size ceiling takes effect",
    )
    .await;
    assert_eq!(
        restored.0, None,
        "with the ceiling back at 0 the send succeeds: {:?}",
        restored.1
    );
    phase("SIGHUP reloads [spend] max_tx_bytes");

    // 4b. `z_sendmany` accepts the same shielded pool-family wildcards as the merge above.
    //     This wallet's notes are all Orchard-family, so an `ANY_ORCHARD` send must fund and
    //     confirm normally, while `ANY_SAPLING` must report insufficient funds rather than
    //     silently drawing on the Orchard notes - which is the whole point of naming a family:
    //     a shortfall in it is an error, not a top-up from the other side of the turnstile.
    let opid = zecd
        .call(
            "z_sendmany",
            json!(["ANY_ORCHARD", [{"address": own_ua, "amount": 0.01}]]),
        )
        .await
        .expect("z_sendmany from ANY_ORCHARD");
    let result = await_op(
        &zecd,
        opid.as_str().expect("opid string"),
        "ANY_ORCHARD send",
    )
    .await;
    assert!(
        result["txid"].as_str().is_some_and(|t| t.len() == 64),
        "the ANY_ORCHARD send produced a txid: {result}"
    );

    let opid = zecd
        .call(
            "z_sendmany",
            json!(["ANY_SAPLING", [{"address": own_ua, "amount": 0.01}]]),
        )
        .await
        .expect("z_sendmany from ANY_SAPLING is accepted, then fails on funds");
    let waited = zecd
        .call(
            "z_waitforoperation",
            json!([opid, OP_TIMEOUT.as_secs() as i64]),
        )
        .await
        .expect("z_waitforoperation on the ANY_SAPLING send");
    assert_eq!(
        waited["status"], "failed",
        "no Sapling notes to spend: {waited}"
    );
    assert_eq!(
        waited["error"]["code"],
        json!(-6),
        "a shortfall in the named family is insufficient funds, not a top-up: {waited}"
    );
    phase("z_sendmany pool-family wildcards");

    // Confirm what 4a and 4b just spent and minted, then re-read the eligible note set. The
    // count captured before those phases is stale by now: every probe that lands before a SIGHUP
    // takes effect is a real send, so how many notes this wallet holds here is not a fixed
    // number - it has to be read back rather than carried forward. Mining first is what makes
    // the two views agree: `unspent_counts` reads `listunspent 1` while the merge selector
    // honours the untrusted confirmation depth, and 12 blocks satisfies both.
    confirm_untrusted(&zebrad, &zecd).await;
    let (_, z_with_merge_outputs) = unspent_counts(&zecd).await;
    assert!(
        z_with_merge_outputs > NOTE_MERGE_LIMIT,
        "the fixture must still hold more notes than the explicit limit ({z_with_merge_outputs} \
         vs {NOTE_MERGE_LIMIT}) - otherwise round 1 below merges everything and its \"the limit \
         binds\" assertion passes vacuously"
    );

    // 5. Note merges. Round 1: an explicit shielded_limit that binds (8 against the count just
    //    read back) takes the manual limited-selection path and reports the remainder.
    let resp = zecd
        .call(
            "z_mergetoaddress",
            json!([["ANY_ORCHARD"], own_ua, null, null, NOTE_MERGE_LIMIT]),
        )
        .await
        .expect("note merge round 1");
    assert_eq!(
        resp["mergingNotes"],
        json!(NOTE_MERGE_LIMIT as u64),
        "the explicit shielded_limit binds: {resp}"
    );
    assert_eq!(
        resp["remainingNotes"],
        json!((z_with_merge_outputs - NOTE_MERGE_LIMIT) as u64),
        "the remainder is reported: {resp}"
    );
    assert_eq!(
        resp["mergingUTXOs"],
        json!(0),
        "no UTXO stats on a note merge"
    );
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "note merge round 1").await;
    confirm_untrusted(&zebrad, &zecd).await;

    // Round 2: defaults (200 does not bind against the handful left) ride librustzcash's
    // `propose_send_max` path wholesale, with a memo on the merged output for coverage - and
    // because round 1's own output is back in the eligible set, this converges the wallet to a
    // single note.
    let memo_hex = "6d6572676564"; // "merged"
    let resp = zecd
        .call(
            "z_mergetoaddress",
            json!([["ANY_ORCHARD"], own_ua, null, null, null, memo_hex]),
        )
        .await
        .expect("note merge round 2");
    assert_eq!(
        resp["mergingNotes"],
        json!((z_with_merge_outputs - NOTE_MERGE_LIMIT + 1) as u64),
        "round 2 merges the remainder plus round 1's output: {resp}"
    );
    assert_eq!(resp["remainingNotes"], json!(0), "{resp}");
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "note merge round 2").await;
    confirm_untrusted(&zebrad, &zecd).await;
    let (t_end, z_end) = unspent_counts(&zecd).await;
    assert_eq!(t_end, 0);
    assert_eq!(
        z_end, 1,
        "the whole fragmented wallet consolidated to one note"
    );
    phase("note merges done (1 note left)");

    // 6. z→t finale: sweep that note to the funder's t-address under the default policy (the
    //    deshielding direction needs no opt-in), amountless - the exact "send all" that
    //    z_sendmany cannot express without fee arithmetic.
    let resp = zecd
        .call("z_mergetoaddress", json!([["ANY_ORCHARD"], funder_taddr]))
        .await
        .expect("z->t sweep");
    assert_eq!(resp["mergingNotes"], json!(1), "{resp}");
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "z->t sweep").await;
    confirm_untrusted(&zebrad, &zecd).await;
    let bal = zecd
        .call("getbalance", json!([]))
        .await
        .expect("getbalance")
        .as_f64()
        .expect("balance");
    assert!(bal < 1e-8, "the sweep emptied the wallet (got {bal})");
    phase("z->t sweep done (wallet empty)");

    drop(zecd);
    // `zebrad` and `funder` clean up on drop.
}

/// The >200-notes case, and the size ceiling that binds before it.
///
/// A defaults call against a 225-note wallet reports exactly `mergingNotes: 200` (zcashd's
/// default `shielded_limit` binding on the manual selection path), and the follow-up drains
/// the rest. Before that, a deliberately small `[spend] max_tx_bytes` proves the other half of
/// the same behaviour: a merge over the size ceiling **truncates** its selection rather than
/// failing, which is what lets a fragmented wallet consolidate at all under the shipped
/// default (about 78 notes fit in 250000, so the byte cap is what a real deployment meets
/// first, not `shielded_limit`).
///
/// ~200 actions of proving on both the fan-out and the merge sides puts this well past the PR
/// tier's envelope, so it runs on the extended tier (`ZECD_REGTEST_EXTENDED=1`: weekly
/// schedule + workflow dispatch), like the other heavy e2es.
///
/// The 200-input merge serializes to ~634 KB, which no stock node relays. The harness raises
/// zakura's ceiling (`[mempool] max_transaction_bytes`, 250 KB by default) to the consensus block
/// limit and `merge_stack` disables zecd's own, so what the 200 asserts on that leg stays the
/// *selection* limit. Zebra's 320 KB (from 8.0.0) cannot be raised, so its leg consolidates under
/// zecd's shipped `max_tx_bytes` instead: several rounds, each of which zebra must relay.
#[tokio::test]
async fn regtest_mergetoaddress_default_shielded_limit() {
    if !extended_enabled() {
        eprintln!(
            "SKIP regtest_mergetoaddress_default_shielded_limit: set ZECD_REGTEST_EXTENDED=1 to \
             run the extended tier."
        );
        return;
    }
    let Some(zebrad_bin) = resolve_node_bin() else {
        eprintln!(
            "SKIP regtest_mergetoaddress_default_shielded_limit: set {} to run the extended \
             z_mergetoaddress e2e. The harness still compiled.",
            RegtestNode::from_env().bin_env()
        );
        return;
    };
    let t0 = Instant::now();
    let phase = |name: &str| eprintln!("[merge-ext {:>4}s] {name}", t0.elapsed().as_secs());

    // 225 notes across five 45-output funder sends (45 payments + change splits stays under
    // the released funder's default 50-action cap).
    let (zebrad, funder, zecd, _zecd_lwd) = merge_stack(&zebrad_bin).await;
    let own_ua = zecd
        .call("getnewaddress", json!([]))
        .await
        .expect("getnewaddress UA")
        .as_str()
        .expect("address string")
        .to_string();
    for _ in 0..5 {
        funder_fanout_round(&zebrad, &funder, &zecd, 45, N_FANOUT_ZATS, false).await;
    }
    confirm_untrusted(&zebrad, &zecd).await;
    let (_, z_count) = unspent_counts(&zecd).await;
    assert_eq!(
        z_count, 225,
        "the funder fan-out produced the full note set"
    );
    phase("fragmented: 225 notes");

    // A binding `[spend] max_tx_bytes` **truncates** the selection rather than refusing it.
    //
    // This is the difference between a merge and a send. A send pays what the caller asked or
    // nothing, so an over-large one is an error; a merge exists to be called repeatedly and
    // already reports what it left behind, so the size ceiling is just another limit to select
    // under. Under the shipped 250000 the byte cap is what binds first on a wallet like this
    // one - about 78 notes against a `shielded_limit` of 200 - so without truncation a default
    // deployment could not consolidate a fragmented wallet at all.
    //
    // Set the ceiling small enough that the cap is unmistakably *it* rather than any note
    // limit, and small enough that the round it merges leaves the wallet above 200 notes, so
    // the `shielded_limit` assertions below still have something to bind against. The exact
    // count is the byte arithmetic's business (unit-tested in `tx_size`); what matters here is
    // that the call succeeded, selected far fewer notes than `shielded_limit` would have, and
    // accounted for the rest.
    zecd.edit_config(|toml| toml.replace("max_tx_bytes = 0", "max_tx_bytes = 20000"))
        .expect("lower the size ceiling in zecd.toml");
    zecd.reload_config().expect("SIGHUP the daemon");
    let resp = zecd
        .call("z_mergetoaddress", json!([["ANY_ORCHARD"], own_ua]))
        .await
        .expect("a size-capped merge is planned, not refused");
    let capped = resp["mergingNotes"].as_u64().expect("mergingNotes");
    assert!(
        (1..20).contains(&capped),
        "the size ceiling should have bound the selection well below shielded_limit: {resp}"
    );
    assert_eq!(
        resp["remainingNotes"].as_u64(),
        Some(225 - capped),
        "and the rest must be reported as remaining: {resp}"
    );
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "size-capped merge").await;
    confirm_untrusted(&zebrad, &zecd).await;
    // The merged notes are gone and their single output has taken their place.
    let remaining = 225 - capped + 1;
    let (_, z_after_cap) = unspent_counts(&zecd).await;
    assert_eq!(
        z_after_cap as u64, remaining,
        "a truncated merge consolidated its selection and left the rest"
    );
    phase(&format!("size-capped merge done ({capped} notes)"));

    if RegtestNode::from_env() == RegtestNode::Zebra {
        zecd.edit_config(|toml| toml.replace("max_tx_bytes = 20000", "max_tx_bytes = 250000"))
            .expect("set the shipped size ceiling");
        zecd.reload_config().expect("SIGHUP the daemon again");
        let mut left = remaining;
        let mut rounds = 0;
        while left > 1 {
            let resp = zecd
                .call("z_mergetoaddress", json!([["ANY_ORCHARD"], own_ua]))
                .await
                .expect("merge under the shipped ceiling");
            let merging = resp["mergingNotes"].as_u64().expect("mergingNotes");
            assert!(
                merging == left || (50..200).contains(&merging),
                "the size ceiling binds before shielded_limit until the last round: {resp}"
            );
            assert_eq!(
                resp["remainingNotes"].as_u64(),
                Some(left - merging),
                "{resp}"
            );
            let opid = resp["opid"].as_str().expect("opid").to_string();
            await_op(&zecd, &opid, "merge under the shipped ceiling").await;
            confirm_untrusted(&zebrad, &zecd).await;
            left = left - merging + 1;
            rounds += 1;
            phase(&format!("round {rounds}: merged {merging}, {left} left"));
        }
        assert!(rounds > 1, "one round cannot hold {remaining} notes");
        let (_, z_end) = unspent_counts(&zecd).await;
        assert_eq!(z_end, 1, "225 notes converged to one");
        return;
    }

    zecd.edit_config(|toml| toml.replace("max_tx_bytes = 20000", "max_tx_bytes = 0"))
        .expect("restore the size ceiling");
    zecd.reload_config().expect("SIGHUP the daemon again");

    // Defaults, with only the note limit left to bind: 200 against `remaining` eligible.
    let resp = zecd
        .call("z_mergetoaddress", json!([["ANY_ORCHARD"], own_ua]))
        .await
        .expect("default-limit note merge");
    assert_eq!(
        resp["mergingNotes"],
        json!(200),
        "zcashd's default shielded_limit is 200: {resp}"
    );
    assert_eq!(
        resp["remainingNotes"].as_u64(),
        Some(remaining - 200),
        "{resp}"
    );
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "default-limit note merge").await;
    confirm_untrusted(&zebrad, &zecd).await;
    phase("200-note merge done");

    // The follow-up drains the remainder plus the first round's output: one note left.
    let resp = zecd
        .call("z_mergetoaddress", json!([["ANY_ORCHARD"], own_ua]))
        .await
        .expect("drain merge");
    assert_eq!(
        resp["mergingNotes"].as_u64(),
        Some(remaining - 200 + 1),
        "{resp}"
    );
    assert_eq!(resp["remainingNotes"], json!(0), "{resp}");
    let opid = resp["opid"].as_str().expect("opid").to_string();
    await_op(&zecd, &opid, "drain merge").await;
    confirm_untrusted(&zebrad, &zecd).await;
    let (_, z_end) = unspent_counts(&zecd).await;
    assert_eq!(z_end, 1, "225 notes converged to one");
    phase("converged to 1 note");

    drop(zecd);
}

/// Issue small self-sends until one produces `expect` as its error code (`None` meaning the
/// send succeeded), and return that outcome's message.
///
/// A SIGHUP reload is asynchronous with respect to the RPC that follows it - the signal handler
/// re-reads the file on its own task - so a send issued immediately after signalling can still
/// see the old cap. Retrying until the expected outcome appears (or the deadline passes, which
/// fails the assertion in the caller with the last message seen) keeps that from being a race.
///
/// Two details keep the polling from eating the wallet it is probing. It sleeps **before** each
/// probe rather than after: this is a wait for a signal-driven state change, so the first send
/// should come after the daemon has plausibly had the signal, and the common case then costs no
/// wasted send at all. And the amount is small enough to fund from one `N_FANOUT_ZATS` note plus
/// the fee, so a probe that does land before the reload spends one note and returns two (payment
/// plus change) - it can only fragment the fixture further, never consolidate it. The `-8`
/// coverage is unaffected by the size: with the cap at 1 every shielded send exceeds it, since
/// the cheapest possible one still has a spend and two outputs.
async fn wait_for_send_outcome(
    zecd: &Zecd,
    to: &str,
    expect: Option<i64>,
    what: &str,
) -> (Option<i64>, String) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let outcome = match zecd
            .call(
                "z_sendmany",
                json!([to, [{"address": to, "amount": 0.001}]]),
            )
            .await
        {
            // A transport failure has no RPC code; report it as a distinct value so it can
            // never be mistaken for the success case (`None`) and time the loop out instead.
            Err(e) => (Some(e.code().unwrap_or(i64::MIN)), format!("{e}")),
            Ok(opid) => {
                let waited = zecd
                    .call(
                        "z_waitforoperation",
                        json!([opid, OP_TIMEOUT.as_secs() as i64]),
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{what}: z_waitforoperation: {e}"));
                if waited["status"] == "success" {
                    (None, waited.to_string())
                } else {
                    (
                        waited["error"]["code"].as_i64(),
                        waited["error"]["message"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                    )
                }
            }
        };
        if outcome.0 == expect || Instant::now() >= deadline {
            return outcome;
        }
    }
}
