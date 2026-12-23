//! One-time repair of transparent coinbase that 0.11.0-rc1 recorded as an ordinary receive.
//!
//! Against a zebra or zakura node, rc1 did not recognise a coinbase mined from NU8 on, so it
//! recorded the output without its transaction. `transactions.tx_index` stayed NULL, which the
//! wallet reads as "not coinbase": the value is offered for spending before it matures, and
//! `z_shieldcoinbase` cannot find it. An ordinary receive found by the block scan leaves the
//! same row, so the database alone cannot tell the two apart. Each candidate is looked up on
//! the node once, and storing the full transaction of one that is coinbase sets the index.
//!
//! [`DONE_TABLE`] records that the check finished, so later starts skip it. Its `ext_` prefix is
//! reserved by the wallet crate for its callers, and it goes with the database: a wallet rebuilt
//! from the chain has nothing to repair and marks itself done on its first pass.

use std::collections::VecDeque;
use std::path::Path;

use zcash_client_backend::data_api::wallet::decrypt_and_store_transaction;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters as _};
use zcash_protocol::TxId;

use crate::network::ZNetwork;
use crate::wallet::open::{data_db_path, WriteDb};

/// Present once the check has finished on this database.
const DONE_TABLE: &str = "ext_zecd_nu8_coinbase_recheck_done";

/// Lookups per sync pass, so queued commands and new blocks are not held up behind a wallet
/// with many transparent receives.
pub const LOOKUPS_PER_PASS: usize = 32;

/// Progress of the check within this run.
#[derive(Debug, Default)]
pub enum CoinbaseRecheck {
    /// The database has not been asked yet.
    #[default]
    Unread,
    /// Transactions still to look up, and how many turned out to be coinbase so far.
    Pending {
        queue: VecDeque<TxId>,
        repaired: usize,
    },
    Done,
}

fn open(engine_dir: &Path) -> rusqlite::Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open(data_db_path(engine_dir))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

/// The transactions to look up: transparent receives mined from NU8 on that were recorded with
/// neither a block index nor the transaction itself. `None` when the check has already finished
/// on this database.
pub fn candidates(network: &ZNetwork, engine_dir: &Path) -> anyhow::Result<Option<VecDeque<TxId>>> {
    let conn = open(engine_dir)?;
    let done: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [DONE_TABLE],
        |r| r.get(0),
    )?;
    if done {
        return Ok(None);
    }
    let Some(nu8) = network.activation_height(NetworkUpgrade::Nu8) else {
        return Ok(Some(VecDeque::new()));
    };
    let mut stmt = conn.prepare(
        "SELECT t.txid FROM transactions t
         WHERE t.mined_height >= ?1 AND t.tx_index IS NULL AND t.raw IS NULL
           AND EXISTS (SELECT 1 FROM transparent_received_outputs o
                       WHERE o.transaction_id = t.id_tx)
         ORDER BY t.mined_height",
    )?;
    let txids = stmt
        .query_map([u32::from(nu8)], |r| {
            r.get::<_, [u8; 32]>(0).map(TxId::from_bytes)
        })?
        .collect::<Result<_, _>>()?;
    Ok(Some(txids))
}

/// Store `tx` if it is coinbase, which records its block index. Returns whether it was. An
/// ordinary receive is left as the block scan recorded it.
pub fn store_if_coinbase(
    network: &ZNetwork,
    db: &mut WriteDb,
    tx: &Transaction,
    mined: BlockHeight,
) -> anyhow::Result<bool> {
    if !tx.is_coinbase() {
        return Ok(false);
    }
    decrypt_and_store_transaction(network, db, tx, Some(mined))?;
    Ok(true)
}

/// Record that the check finished on this database.
pub fn mark_done(engine_dir: &Path) -> anyhow::Result<()> {
    open(engine_dir)?.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {DONE_TABLE} (id INTEGER PRIMARY KEY)"
    ))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bip0039::{English, Mnemonic};
    use secrecy::SecretVec;
    use zcash_client_backend::data_api::chain::ChainState;
    use zcash_client_backend::data_api::{AccountBirthday, WalletRead, WalletWrite};
    use zcash_primitives::block::BlockHash;
    use zcash_primitives::transaction::v7::{CoinbaseBundle, V7Fields};
    use zcash_primitives::transaction::TransactionData;
    use zcash_protocol::consensus::BranchId;
    use zcash_protocol::value::{ZatBalance, Zatoshis};
    use zcash_transparent::address::TransparentAddress;
    use zcash_transparent::bundle::{Authorized, Bundle, TxOut};

    const COINBASE_HEIGHT: u32 = 3_697_000;
    const VALUE: u64 = 10_000;

    /// A v7 transaction with one output to `to` and no transparent input: a coinbase, which
    /// carries a coinbase bundle instead, or an ordinary transaction.
    fn v7_paying(to: &TransparentAddress, coinbase: bool) -> Transaction {
        let value = Zatoshis::const_from_u64(VALUE);
        let mut fields = V7Fields::default();
        fields.value_deltas.transparent = -ZatBalance::from(value);
        if coinbase {
            fields.value_deltas.coinbase = ZatBalance::from(value);
            fields.coinbase_bundle = Some(
                CoinbaseBundle::new(
                    BlockHeight::from_u32(COINBASE_HEIGHT),
                    value,
                    vec![],
                    b"test".to_vec(),
                    None,
                )
                .unwrap(),
            );
        }
        TransactionData::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(COINBASE_HEIGHT),
            Some(Bundle {
                vin: vec![],
                vout: vec![TxOut::new(value, to.script().into())],
                authorization: Authorized,
            }),
            None,
            None,
            None,
            fields,
        )
        .unwrap()
        .freeze()
        .unwrap()
    }

    fn tx_index(dir: &Path, txid: TxId) -> Option<i64> {
        open(dir)
            .unwrap()
            .query_row(
                "SELECT tx_index FROM transactions WHERE txid = ?1",
                [&txid.as_ref()[..]],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// The rows rc1 left behind are found, a coinbase gets its block index back, an ordinary
    /// receive is left alone, and the finished check survives reopening the database.
    #[test]
    fn a_coinbase_recorded_bare_is_found_and_repaired_once() {
        let dir = tempfile::tempdir().unwrap();
        let net = ZNetwork::Main;
        let mut db = crate::wallet::open::init_dbs(net, dir.path()).unwrap();
        let seed = SecretVec::new(
            Mnemonic::<English>::from_phrase(
                "mechanic vehicle helmet decide plug gorilla frost dial october midnight culture \
                 idea mountain fame park social drip bid doctor scatter glance defy moment stage",
            )
            .unwrap()
            .to_seed("")
            .to_vec(),
        );
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(3_600_000), BlockHash([0u8; 32])),
            None,
        );
        let account = db
            .create_account("primary", &seed, &birthday, None)
            .unwrap()
            .0;
        db.update_chain_tip(BlockHeight::from_u32(COINBASE_HEIGHT + 10))
            .unwrap();
        let ours = *db
            .get_transparent_receivers(account, false, false)
            .unwrap()
            .keys()
            .next()
            .unwrap();

        let coinbase = v7_paying(&ours, true);
        let ordinary = v7_paying(&ours, false);
        assert!(!coinbase.transparent_bundle().unwrap().is_coinbase());

        // Recorded the way rc1 did: the output alone, with no transaction.
        let mut record_bare = |txid: TxId, height: u32| {
            let output = crate::sync::engine::owned_transparent_output(
                &[ours].into(),
                txid,
                0,
                VALUE,
                zcash_transparent::address::Script::from(ours.script()).0 .0,
                Some(height),
            )
            .unwrap();
            db.put_received_transparent_utxo(&output).unwrap();
        };
        let before_nu8 = TxId::from_bytes([1; 32]);
        record_bare(before_nu8, 3_684_999);
        record_bare(coinbase.txid(), COINBASE_HEIGHT);
        record_bare(ordinary.txid(), COINBASE_HEIGHT + 1);

        assert_eq!(tx_index(dir.path(), coinbase.txid()), None);
        assert_eq!(
            candidates(&net, dir.path()).unwrap(),
            Some([coinbase.txid(), ordinary.txid()].into()),
            "both receives from NU8 on are candidates; the earlier one is not"
        );

        let mined = BlockHeight::from_u32(COINBASE_HEIGHT);
        assert!(store_if_coinbase(&net, &mut db, &coinbase, mined).unwrap());
        assert!(!store_if_coinbase(&net, &mut db, &ordinary, mined + 1).unwrap());
        assert_eq!(tx_index(dir.path(), coinbase.txid()), Some(0));
        assert_eq!(tx_index(dir.path(), ordinary.txid()), None);
        assert_eq!(
            candidates(&net, dir.path()).unwrap(),
            Some([ordinary.txid()].into()),
            "a repaired coinbase is no longer a candidate"
        );

        mark_done(dir.path()).unwrap();
        drop(db);
        crate::wallet::open::init_dbs(net, dir.path()).expect("reopens with the marker present");
        assert_eq!(candidates(&net, dir.path()).unwrap(), None);
    }
}
