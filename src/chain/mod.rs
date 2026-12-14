//! The chain-data abstraction: everything the wallet needs from "upstream" (chain tip,
//! compact blocks, tree state, subtree roots, tx broadcast/fetch, mempool visibility),
//! expressed as the [`ChainSource`] trait. Two backends implement it:
//! [`zebra::ZebraSource`] - a native zebrad JSON-RPC client that derives the data directly
//! from a local full node (`getblock`, `z_gettreestate`, `z_getsubtreesbyindex`,
//! `sendrawtransaction`, `getrawmempool`, ...) - and [`lwd::LwdSource`] - a lightwalletd
//! `CompactTxStreamer` gRPC client ("light mode": no local full node required).
//!
//! Everything above this trait - the sync engine, reorg recovery, the rebroadcast loop, the
//! mempool-driven 0-conf flow - is backend-agnostic. [`AnySource`] is the enum the actor
//! stores; a future backend (e.g. an embedded Zaino service) is one more variant + impl.

pub mod hub;
pub mod lwd;
pub mod zebra;

use std::future::Future;

use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_client_backend::proto::service;
use zcash_protocol::consensus::{BlockHeight, BranchId, Parameters};
use zcash_protocol::{ShieldedPool, TxId};

/// The chain tip as reported by the upstream. `hash` is in internal byte order (reverse of
/// the familiar display hex); it may be empty if the upstream didn't report one.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ChainTip {
    pub height: u64,
    pub hash: Vec<u8>,
}

/// A transparent output observed upstream, carrying exactly what
/// `WalletTransparentOutput::from_parts` needs so the actor can feed it to
/// `WalletWrite::put_received_transparent_utxo` - the path by which a wallet learns of transparent
/// *receives* (`decrypt_and_store` only handles shielded outputs).
///
/// Two sources produce these, with slightly different semantics:
///  * the address index (`getaddressutxos`) returns only **currently-unspent** outputs, mined,
///    for a given set of addresses; and
///  * the block scan ([`CompactBlockStream::next`] with `include_transparent`) yields **every**
///    transparent output in each scanned block (the matcher filters to the wallet's addresses).
///    Such an output may already have been spent in a later block; the spend is discovered
///    separately by the enhancement path (librustzcash's `TransactionsInvolvingAddress` request,
///    serviced via `getaddresstxids`), so recording it as a receive is correct.
///
/// `height` is the block height the output was mined at; for a mempool (0-conf) output it is
/// `None` (the matcher feeds that straight to `from_parts` as an unmined output).
#[derive(Clone, Debug)]
pub struct TransparentUtxo {
    /// Internal-byte-order txid of the funding transaction.
    pub txid: TxId,
    /// Output index within that transaction's `vout`.
    pub index: u32,
    /// Value in zatoshis.
    pub value_zat: u64,
    /// The output's `script_pubkey` bytes.
    pub script: Vec<u8>,
    /// The height at which the output was mined, or `None` for a mempool (0-conf) output.
    pub height: Option<u32>,
    /// The full coinbase transaction this output belongs to, when it is a coinbase output
    /// (`None` for all non-coinbase outputs). The block scan already holds the parsed block, so
    /// this costs nothing extra; the sync engine stores it via `decrypt_and_store_transaction`
    /// when the output pays the wallet, which is what records `transactions.tx_index = 0` - the
    /// datum `zcash_client_sqlite` keys **every** coinbase rule on (the 100-block maturity clause
    /// and the `CoinbaseFilter` partition in `get_spendable_transparent_outputs`). Recorded via
    /// `put_received_transparent_utxo` alone, a coinbase UTXO would be silently misclassified as
    /// non-coinbase (spendable while immature, invisible to `z_shieldcoinbase`).
    pub coinbase_tx: Option<std::sync::Arc<zcash_primitives::transaction::Transaction>>,
    /// Whether this output belongs to its block's coinbase transaction. Always set when
    /// `coinbase_tx` is; set **without** it by the lightwalletd backend, whose compact
    /// transaction carries the block position (`CompactTx.index == 0`) but not the transaction
    /// itself. The sync engine then fetches the coinbase transaction once, for an output that
    /// pays the wallet, so the same `tx_index = 0` gets recorded on both backends.
    pub coinbase: bool,
}

/// A transparent **input** seen by the block scan: the outpoint it consumes, plus the transaction
/// consuming it. The matcher tests the outpoint against the wallet's unspent transparent outputs,
/// so a hit means one of the wallet's own UTXOs was just spent.
///
/// This is the spend-side counterpart of [`TransparentUtxo`], and it exists because a transparent
/// spend is otherwise invisible to zecd. The block scan only ever inspected *outputs*, so a spend
/// was discovered solely when librustzcash asked for an address check
/// (`TransactionDataRequest::TransactionsInvolvingAddress`) - which it does not emit for a UTXO
/// zecd recorded itself through the block-scan matcher. The result was a wallet that kept an
/// already-spent output in its unspent set: a balance higher than the wallet really held, and an
/// input that could be selected for a send that then failed at broadcast.
///
/// Both backends already carry this data in bytes they were fetching anyway - zebra parses the
/// full block, and a versioned-protocol lightwalletd puts `prevoutTxid`/`prevoutIndex` on each
/// `CompactTxIn` - so matching costs no extra requests. Only the *spending transaction* of a
/// matched outpoint has to be fetched, and that happens once per real wallet spend.
#[derive(Clone, Debug)]
pub struct TransparentSpend {
    /// Internal-byte-order txid of the transaction whose output is being spent.
    pub prevout_txid: TxId,
    /// Index of the spent output within that transaction's `vout`.
    pub prevout_index: u32,
    /// Internal-byte-order txid of the transaction doing the spending.
    pub spending_txid: TxId,
    /// Height of the block the spend was mined in.
    pub height: u32,
}

/// Upstream identity, used by the wrong-chain guard. `chain_name` follows zcashd's
/// `getblockchaininfo.chain` / lightwalletd's `chain_name`: `"main"`, `"test"`, `"regtest"`.
///
/// The upgrade fields feed the outdated-build detector ([`unsupported_upgrades`]): the node
/// reached its chain tip by validating every activated upgrade, so what *it* reports is the
/// authoritative list of consensus rules this wallet must understand to scan that chain. All
/// three are best-effort - an upstream that doesn't report them yields an empty list / `None`,
/// which simply disables the detection (never an error).
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ServerInfo {
    pub chain_name: String,
    /// The upstream's chain tip height, from the same reply as the branch ids below
    /// (`getblockchaininfo.blocks`, `GetLightdInfo.blockHeight`), so the pair describes one
    /// moment.
    pub tip_height: Option<u32>,
    /// The network upgrades the upstream node knows of (`getblockchaininfo.upgrades`), sorted
    /// by activation height. Empty when the upstream doesn't report them.
    pub upgrades: Vec<UpgradeInfo>,
    /// Consensus branch ID in force at the upstream's chain tip
    /// (`getblockchaininfo.consensus.chaintip`).
    pub tip_branch_id: Option<u32>,
    /// Consensus branch ID the next mined block will follow
    /// (`getblockchaininfo.consensus.nextblock`). Differs from the tip's only on the last
    /// pre-activation block.
    pub next_block_branch_id: Option<u32>,
}

/// One `getblockchaininfo.upgrades` entry, as the upstream reports it.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct UpgradeInfo {
    /// The upgrade's consensus branch ID (the map key, parsed from hex).
    pub branch_id: u32,
    /// The upstream's display name for the upgrade (e.g. `"NU6.3"`). Operator-trusted text -
    /// sanitize before echoing it into logs or errors.
    pub name: String,
    /// The height the upgrade activates (or activated) at, when reported.
    pub activation_height: Option<u32>,
    pub status: UpgradeStatus,
}

/// A `getblockchaininfo.upgrades` entry's `status`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeStatus {
    /// Announced with a future activation height.
    Pending,
    /// In force at the upstream's chain tip.
    Active,
    /// Anything else the upstream reports (zcashd's `"disabled"`, unrecognized strings).
    Other,
}

/// A network upgrade the upstream chain follows (or is about to follow) that this zecd build
/// cannot follow correctly - the "this zecd is outdated" signal. When the NU6.3 (ironwood)
/// upgrade activated, builds that predated it kept fetching post-activation blocks they could
/// not apply and looped on the same sync error forever with no explanation; this is the datum
/// that lets the actor say *why* instead. [`UnsupportedUpgrade::kind`] says which of the two
/// ways a build can be outdated applies.
#[derive(Clone, Debug)]
pub struct UnsupportedUpgrade {
    pub branch_id: u32,
    /// Upstream-reported name, or `"unknown upgrade"` when only a bare branch ID was seen.
    pub name: String,
    /// The activation height the upstream reports.
    pub activation_height: Option<u32>,
    /// Whether the upgrade is already in force at the upstream tip (as opposed to pending at a
    /// future height).
    pub active: bool,
    pub kind: UnsupportedKind,
}

/// The way a build is outdated for one [`UnsupportedUpgrade`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsupportedKind {
    /// This build's [`BranchId`] does not recognize the branch at all, so blocks past the
    /// activation cannot be scanned.
    UnknownBranch,
    /// The branch is known, but this build activates it at `expected` (`None`: not scheduled
    /// on this network at all) rather than the height the upstream reports. Scanning is
    /// unaffected - the blocks parse - but every transaction built from the upstream's
    /// activation height on commits to the wrong consensus branch id and is rejected. This is
    /// the shape of a network upgrade whose height was set after the build was released: NU7
    /// shipped with a testnet height and no mainnet height, so a zecd of that vintage knows
    /// the branch and would have stayed silent until its first post-activation send failed.
    ActivationHeightMismatch { expected: Option<u32> },
    /// The reverse direction: this build schedules the upgrade, and the upstream does not
    /// follow it - its upgrades map stops short of it, or its chain tip is still on the
    /// previous branch past the activation height. That is a node that was not upgraded, and
    /// from the activation height on its chain is a fork the rest of the network abandoned:
    /// scanning it would report blocks, balances and confirmations that do not exist on the
    /// real chain. The reported height is this build's.
    UpstreamNotUpgraded,
}

/// The operator action line for [`UnsupportedKind::UpstreamNotUpgraded`]: the fix is on the
/// node, not in zecd. Shared by the actor's refusal and `zecd chain info`.
pub const NODE_UPGRADE_GUIDANCE: &str = "Upgrade the node to a release that schedules it (zebra \
     7.0.0 or zakura 1.7.0 and later for NU7) and let it re-sync past the activation height; zecd \
     will not sync a wallet against it until then.";

/// The network upgrades the upstream reports that this build cannot follow on `params`'s
/// network. Two checks, one per [`UnsupportedKind`]:
///
/// * a branch ID this build's librustzcash does not recognize (its [`BranchId`] enumeration is
///   the complete set of consensus rules this build can scan under); and
/// * a recognized branch whose upstream-reported activation height differs from the one this
///   build would use. Only entries that report a height are compared - an upstream that omits
///   it says nothing about the schedule, and zebra lists no upgrade until it has a height.
///
/// Only `active`/`pending` entries count - a disabled upgrade will never rule the chain. The
/// `consensus` branch IDs are a belt over the upgrades map: an unrecognized branch ruling the
/// tip (or the very next block) is reported as an active unsupported upgrade even if the
/// upgrades map omitted it, and a mismatched entry whose branch rules the tip or next block is
/// promoted to active.
///
/// The reverse direction - an upgrade this build schedules that the upstream has not adopted
/// ([`UnsupportedKind::UpstreamNotUpgraded`]) - is two more checks:
///
/// * the upgrades map stops short of it: the build schedules an upgrade above the highest
///   activation height the upstream lists, and the map has no entry for its branch. Only
///   upgrades past the upstream's horizon are compared, so a node that leaves an older upgrade
///   out of its map is not mistaken for one that never heard of a newer one. Active once the
///   upstream's tip has reached the height, pending (the advance warning) before it; and
/// * the branch ruling the upstream's tip (or next block) is older than the one this build
///   expects at that height. This is the only check a lightwalletd allows, which reports a tip
///   branch but no map. A tip branch *newer* than expected is the build that is behind, and is
///   reported as an [`UnsupportedKind::ActivationHeightMismatch`] unless the map already did.
///
/// `params` must be the network the upstream was verified to serve; against any other network
/// the height comparison reports every upgrade.
pub fn unsupported_upgrades<P: Parameters>(
    info: &ServerInfo,
    params: &P,
) -> Vec<UnsupportedUpgrade> {
    let known = |id: u32| BranchId::try_from(id).is_ok();
    let in_play =
        |u: &&UpgradeInfo| matches!(u.status, UpgradeStatus::Active | UpgradeStatus::Pending);
    let mut out: Vec<UnsupportedUpgrade> = info
        .upgrades
        .iter()
        .filter(in_play)
        .filter(|u| !known(u.branch_id))
        .map(|u| UnsupportedUpgrade {
            branch_id: u.branch_id,
            name: u.name.clone(),
            activation_height: u.activation_height,
            active: u.status == UpgradeStatus::Active,
            kind: UnsupportedKind::UnknownBranch,
        })
        .collect();
    for u in info.upgrades.iter().filter(in_play) {
        let Some(nu) = BranchId::try_from(u.branch_id)
            .ok()
            .and_then(|b| b.network_upgrade())
        else {
            continue;
        };
        let Some(theirs) = u.activation_height else {
            continue;
        };
        let ours = params.activation_height(nu).map(u32::from);
        if ours != Some(theirs) {
            out.push(UnsupportedUpgrade {
                branch_id: u.branch_id,
                name: u.name.clone(),
                activation_height: Some(theirs),
                active: u.status == UpgradeStatus::Active,
                kind: UnsupportedKind::ActivationHeightMismatch { expected: ours },
            });
        }
    }
    if let Some(horizon) = info
        .upgrades
        .iter()
        .filter_map(|u| u.activation_height)
        .max()
    {
        for s in crate::network::scheduled_upgrades(params) {
            if s.activation_height <= horizon
                || info.upgrades.iter().any(|u| u.branch_id == s.branch_id)
            {
                continue;
            }
            out.push(UnsupportedUpgrade {
                branch_id: s.branch_id,
                name: s.name.to_string(),
                activation_height: Some(s.activation_height),
                active: info.tip_height.is_some_and(|t| t >= s.activation_height),
                kind: UnsupportedKind::UpstreamNotUpgraded,
            });
        }
    }
    for id in [info.tip_branch_id, info.next_block_branch_id]
        .into_iter()
        .flatten()
    {
        match out.iter_mut().find(|u| u.branch_id == id) {
            // The chain is already (or imminently) governed by these rules; a map entry
            // still marked pending is promoted so callers treat it with active severity.
            Some(u) => u.active = true,
            None if !known(id) => out.push(UnsupportedUpgrade {
                branch_id: id,
                name: "unknown upgrade".to_string(),
                activation_height: None,
                active: true,
                kind: UnsupportedKind::UnknownBranch,
            }),
            None => {}
        }
    }
    if let Some(tip) = info.tip_height {
        let consensus = [
            (info.tip_branch_id, tip),
            (info.next_block_branch_id, tip.saturating_add(1)),
        ];
        for (id, height) in consensus {
            let Some(theirs) = id.and_then(|id| BranchId::try_from(id).ok()) else {
                continue;
            };
            let ours = BranchId::for_height(params, BlockHeight::from_u32(height));
            if theirs == ours {
                continue;
            }
            let (behind, kind) = if branch_rank(theirs) < branch_rank(ours) {
                (ours, UnsupportedKind::UpstreamNotUpgraded)
            } else {
                let expected = theirs
                    .network_upgrade()
                    .and_then(|nu| params.activation_height(nu))
                    .map(u32::from);
                (
                    theirs,
                    UnsupportedKind::ActivationHeightMismatch { expected },
                )
            };
            let branch_id = u32::from(behind);
            if let Some(u) = out.iter_mut().find(|u| u.branch_id == branch_id) {
                u.active = true;
                continue;
            }
            let nu = behind.network_upgrade();
            out.push(UnsupportedUpgrade {
                branch_id,
                name: nu
                    .map_or("unknown upgrade", crate::network::upgrade_name)
                    .to_string(),
                activation_height: match kind {
                    UnsupportedKind::UpstreamNotUpgraded => nu
                        .and_then(|nu| params.activation_height(nu))
                        .map(u32::from),
                    _ => None,
                },
                active: true,
                kind,
            });
        }
    }
    out
}

/// A branch's position in upgrade order (Sprout, which no upgrade activates, first), so two
/// branches can be compared as older and newer.
fn branch_rank(b: BranchId) -> usize {
    b.network_upgrade().map_or(0, |nu| {
        crate::network::NETWORK_UPGRADES
            .iter()
            .position(|n| *n == nu)
            .map_or(0, |i| i + 1)
    })
}

/// The upstream's verdict on a broadcast transaction. `error_code == 0` means accepted;
/// anything else is an explicit rejection (the node examined the tx and refused it), which
/// callers surface as `-26` - as distinct from a transport failure, which is the method's
/// `Err` and means "unknown whether anyone saw it".
#[derive(Clone, Debug)]
pub struct BroadcastOutcome {
    pub error_code: i32,
    pub error_message: String,
}

impl BroadcastOutcome {
    pub fn accepted() -> Self {
        BroadcastOutcome {
            error_code: 0,
            error_message: String::new(),
        }
    }
    pub fn is_accepted(&self) -> bool {
        self.error_code == 0
    }
}

/// A transaction fetched from the upstream: raw bytes plus the mined height when the
/// upstream knows it (`None` for mempool transactions).
#[derive(Clone, Debug)]
pub struct FetchedTx {
    pub data: Vec<u8>,
    pub mined_height: Option<u32>,
}

/// One note-commitment-subtree root: the raw node hash (protocol byte order, NOT reversed)
/// and the height of the block that completed the subtree.
#[derive(Clone, Debug)]
pub struct SubtreeRootInfo {
    pub root_hash: Vec<u8>,
    pub completing_height: u32,
}

/// Evidence of a transaction touching a transparent address, as returned by
/// [`ChainSource::transparent_tx_evidence`]. The two backends can naturally produce different
/// amounts of data for the same query, and forcing either shape onto the other wastes a
/// round-trip:
///  * zebra's `getaddresstxids` returns only txids - the caller follows up with a
///    `getrawtransaction` fetch ([`TxEvidence::Txid`]);
///  * lightwalletd's `GetTaddressTxids` streams the **full raw transactions** - the caller can
///    parse and store them directly, skipping the per-txid re-fetch ([`TxEvidence::Raw`]).
#[derive(Clone, Debug)]
pub enum TxEvidence {
    /// The txid alone; fetch the transaction separately if its contents are needed.
    Txid(TxId),
    /// The full raw transaction (and its mined height, when known) - no re-fetch needed.
    Raw(FetchedTx),
}

/// A connected chain-data backend. All methods take `&mut self` (the lightwalletd client
/// requires it) and return `Send` futures so the wallet actor task stays spawnable.
///
/// Error contract: an `Err` from any method is a transport-class failure - the caller should
/// drop the connection and reconnect/fail over. Application-level outcomes that must not
/// kill the connection are encoded in the `Ok` value instead: an upstream tx rejection is
/// `Ok(BroadcastOutcome { error_code != 0, .. })`, an unknown txid is `Ok(None)`.
pub trait ChainSource: Send {
    /// The current chain tip (lightwalletd `GetLatestBlock`; zebra `getblockchaininfo`).
    fn latest_block(&mut self) -> impl Future<Output = anyhow::Result<ChainTip>> + Send;

    /// The commitment-tree state at `height` (lightwalletd `GetTreeState`; zebra
    /// `z_gettreestate`), in lightwalletd's protobuf form so both
    /// `TreeState::to_chain_state` and `AccountBirthday::from_treestate` work unchanged.
    fn tree_state(
        &mut self,
        height: BlockHeight,
    ) -> impl Future<Output = anyhow::Result<service::TreeState>> + Send;

    /// Stream the compact blocks for `start..=end` in order (lightwalletd `GetBlockRange`;
    /// zebra `getblock` + local full-block→CompactBlock conversion).
    ///
    /// When `include_transparent` is set, each streamed item also carries the block's transparent
    /// outputs (see [`CompactBlockStream::next`]) so the caller can discover transparent receives
    /// from the *same* full block it already fetched - no extra per-block or per-address request.
    /// Shielded-only wallets pass `false` so the (non-trivial) per-block transparent extraction is
    /// skipped entirely.
    fn compact_block_range(
        &mut self,
        start: BlockHeight,
        end: BlockHeight,
        include_transparent: bool,
    ) -> impl Future<Output = anyhow::Result<CompactBlockStream>> + Send;

    /// All note-commitment-subtree roots for `protocol`, from index 0 (lightwalletd
    /// `GetSubtreeRoots`; zebra `z_getsubtreesbyindex`).
    fn subtree_roots(
        &mut self,
        protocol: ShieldedPool,
    ) -> impl Future<Output = anyhow::Result<Vec<SubtreeRootInfo>>> + Send;

    /// Upstream identity/liveness (lightwalletd `GetLightdInfo`; zebra `getblockchaininfo`).
    fn server_info(&mut self) -> impl Future<Output = anyhow::Result<ServerInfo>> + Send;

    /// Broadcast raw transaction bytes (lightwalletd `SendTransaction`; zebra
    /// `sendrawtransaction`). See the trait-level error contract.
    fn broadcast_tx(
        &mut self,
        data: Vec<u8>,
    ) -> impl Future<Output = anyhow::Result<BroadcastOutcome>> + Send;

    /// Fetch a transaction by txid (lightwalletd `GetTransaction`; zebra
    /// `getrawtransaction`). `Ok(None)` when the upstream does not know the txid.
    fn fetch_tx(
        &mut self,
        txid: TxId,
    ) -> impl Future<Output = anyhow::Result<Option<FetchedTx>>> + Send;

    /// Evidence of every transaction that touches any of the given **transparent** addresses
    /// within the inclusive height range `[start, end]` (lightwalletd `GetTaddressTxids`; zebra
    /// `getaddresstxids`, which accepts a batch of addresses in one call). Legacy-server compact
    /// blocks omit transparent inputs/outputs, so this is how the wallet discovers *mined*
    /// transparent receives and spends in order to enhance (fetch+store) them. Each address is
    /// the bare encoding (`t1...`/`tm...`). Ordering is not guaranteed, and entries may repeat
    /// across addresses (callers de-dupe / store idempotently). See [`TxEvidence`] for why the
    /// item is an enum rather than a bare txid.
    fn transparent_tx_evidence(
        &mut self,
        addresses: Vec<String>,
        start: u32,
        end: u32,
    ) -> impl Future<Output = anyhow::Result<Vec<TxEvidence>>> + Send;

    /// Whether this backend's compact-block stream can carry each block's transparent outputs
    /// (`compact_block_range` with `include_transparent`). Zebra always can (it parses the full
    /// block locally); a lightwalletd server can only if it speaks the versioned
    /// lightwallet-protocol (`poolTypes` on `BlockRange`), which lightwalletd 0.5.0 and later
    /// do. A server that cannot is refused for a transparent-enabled wallet rather than worked
    /// around - see `actor::transparent_capability_error`, which `actor::prepare_client` checks on
    /// every connect. Capability, not configuration:
    /// constant for the life of the connection.
    fn block_scan_covers_transparent(&self) -> bool;

    /// Subscribe to the mempool (lightwalletd `GetMempoolStream`; zebra a `getrawmempool`
    /// poller). The stream yields the current mempool and newly-arriving transactions, and
    /// **closes (yields `None`) when a new block arrives** - the actor relies on that as its
    /// sync-now signal, so both backends must preserve it.
    fn subscribe_mempool(&mut self) -> impl Future<Output = anyhow::Result<MempoolStream>> + Send;
}

/// The connected backend the actor and `init` hold. Delegates every [`ChainSource`] method to
/// the inner backend. (A future backend is one more variant.)
//
// The variant-size skew is fine here and on the stream enums below: these exist as single
// instances (one per actor / one per scan batch / one per subscription), never in collections,
// so boxing the larger variant would add indirection for no memory win.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum AnySource {
    Zebra(zebra::ZebraSource),
    Lwd(lwd::LwdSource),
}

impl ChainSource for AnySource {
    async fn latest_block(&mut self) -> anyhow::Result<ChainTip> {
        match self {
            AnySource::Zebra(s) => s.latest_block().await,
            AnySource::Lwd(s) => s.latest_block().await,
        }
    }

    async fn tree_state(&mut self, height: BlockHeight) -> anyhow::Result<service::TreeState> {
        match self {
            AnySource::Zebra(s) => s.tree_state(height).await,
            AnySource::Lwd(s) => s.tree_state(height).await,
        }
    }

    async fn compact_block_range(
        &mut self,
        start: BlockHeight,
        end: BlockHeight,
        include_transparent: bool,
    ) -> anyhow::Result<CompactBlockStream> {
        match self {
            AnySource::Zebra(s) => s.compact_block_range(start, end, include_transparent).await,
            AnySource::Lwd(s) => s.compact_block_range(start, end, include_transparent).await,
        }
    }

    async fn subtree_roots(
        &mut self,
        protocol: ShieldedPool,
    ) -> anyhow::Result<Vec<SubtreeRootInfo>> {
        match self {
            AnySource::Zebra(s) => s.subtree_roots(protocol).await,
            AnySource::Lwd(s) => s.subtree_roots(protocol).await,
        }
    }

    async fn server_info(&mut self) -> anyhow::Result<ServerInfo> {
        match self {
            AnySource::Zebra(s) => s.server_info().await,
            AnySource::Lwd(s) => s.server_info().await,
        }
    }

    async fn broadcast_tx(&mut self, data: Vec<u8>) -> anyhow::Result<BroadcastOutcome> {
        match self {
            AnySource::Zebra(s) => s.broadcast_tx(data).await,
            AnySource::Lwd(s) => s.broadcast_tx(data).await,
        }
    }

    async fn fetch_tx(&mut self, txid: TxId) -> anyhow::Result<Option<FetchedTx>> {
        match self {
            AnySource::Zebra(s) => s.fetch_tx(txid).await,
            AnySource::Lwd(s) => s.fetch_tx(txid).await,
        }
    }

    async fn transparent_tx_evidence(
        &mut self,
        addresses: Vec<String>,
        start: u32,
        end: u32,
    ) -> anyhow::Result<Vec<TxEvidence>> {
        match self {
            AnySource::Zebra(s) => s.transparent_tx_evidence(addresses, start, end).await,
            AnySource::Lwd(s) => s.transparent_tx_evidence(addresses, start, end).await,
        }
    }

    fn block_scan_covers_transparent(&self) -> bool {
        match self {
            AnySource::Zebra(s) => s.block_scan_covers_transparent(),
            AnySource::Lwd(s) => s.block_scan_covers_transparent(),
        }
    }

    async fn subscribe_mempool(&mut self) -> anyhow::Result<MempoolStream> {
        match self {
            AnySource::Zebra(s) => s.subscribe_mempool().await,
            AnySource::Lwd(s) => s.subscribe_mempool().await,
        }
    }
}

/// An in-order stream of compact blocks for one requested range.
#[allow(clippy::large_enum_variant)] // single-instance enum; see AnySource
pub enum CompactBlockStream {
    Zebra(zebra::ZebraBlockStream),
    Lwd(lwd::LwdBlockStream),
}

impl CompactBlockStream {
    /// The next block paired with its transparent outputs and inputs, `Ok(None)` at end of range,
    /// or a transport-class error.
    ///
    /// Both vectors are the block's *full* sets (every transparent `vout` and every transparent
    /// input, not just the wallet's - the caller matches outputs against its address set and
    /// inputs against its unspent outpoints), and both are empty unless the stream was opened with
    /// `include_transparent`. Carrying them here lets the wallet discover transparent receives
    /// **and spends** from the block it already downloaded for the shielded scan, at no extra
    /// fetch.
    #[allow(clippy::type_complexity)]
    pub async fn next(
        &mut self,
    ) -> anyhow::Result<Option<(CompactBlock, Vec<TransparentUtxo>, Vec<TransparentSpend>)>> {
        match self {
            CompactBlockStream::Zebra(s) => s.next().await,
            CompactBlockStream::Lwd(s) => s.next().await,
        }
    }
}

/// A live mempool subscription. Yields raw transactions; `Ok(None)` means the upstream
/// closed the stream because a new block arrived (the actor's sync-now signal); `Err` is a
/// transport-class failure (the actor just drops the subscription).
///
/// Both variants are channel-backed with the upstream I/O on a detached task, so
/// constructing one never blocks the caller (the single-writer actor subscribes inline on
/// every caught-up pass).
pub enum MempoolStream {
    Zebra(zebra::ZebraMempoolStream),
    Lwd(lwd::LwdMempoolStream),
    /// One consumer's view of [`hub::ChainHub`]'s single shared subscription. The hub pumps a
    /// `Zebra`/`Lwd` stream and fans it out, so many wallets cost one upstream subscription.
    Hub(hub::HubMempoolStream),
}

impl MempoolStream {
    pub async fn message(&mut self) -> anyhow::Result<Option<service::RawTransaction>> {
        match self {
            MempoolStream::Zebra(s) => s.message().await,
            // lightwalletd's `GetMempoolStream` natively closes on each new block - the same
            // end-of-stream contract the zebra poller synthesizes.
            MempoolStream::Lwd(s) => s.message().await,
            // The fan-out relays that same close to every subscriber.
            MempoolStream::Hub(s) => s.message().await,
        }
    }
}

/// Whether `e` is h2's own load-shed GOAWAY: the *client* library tearing down a healthy
/// connection because too many small DATA frames sat momentarily unpolled
/// (`ENHANCE_YOUR_CALM` with debug data `too_many_data_frames`; see the eager-drain comment
/// on [`lwd::LwdSource`]'s `compact_block_range`). It is not a server failure and not a
/// network failure: the connection is gone, but nothing the wallet already wrote is lost and
/// tonic's channel reconnects transparently on the next call, so a range download can resume
/// from where it stopped ([`crate::sync::engine`] does exactly that).
///
/// The reason survives only in the **`Debug`** rendering of a source deep in the chain (tonic
/// `Status` -> `hyper::Error` -> `h2::Error`), and anyhow's own `Debug` walks sources with
/// `Display`, so neither `{e}` nor `{e:?}` alone is enough - hence the explicit walk. Keep
/// the match this narrow: a plain transport failure or an upstream refusal must surface to
/// the caller rather than be retried in a loop that can never succeed.
///
/// **The initiator is what makes it narrow.** h2 renders a GOAWAY as
/// `GoAway(<debug data>, <reason>, <initiator>)`, and `ENHANCE_YOUR_CALM` alone does not say who
/// sent it: a *server* can send exactly that reason to shed load or rate-limit a client, and
/// that is an upstream refusal, not this. Retrying it would reconnect into the same refusal for
/// as long as the bound below allows. So the text must also name `Library` - h2 itself as the
/// origin - which is precisely the case where the connection died over frames the client failed
/// to poll and where resuming the range is the right answer.
pub fn is_h2_load_shed(e: &anyhow::Error) -> bool {
    fn names_the_load_shed(text: &str) -> bool {
        (text.contains("too_many_data_frames") || text.contains("ENHANCE_YOUR_CALM"))
            && text.contains("Library")
    }
    names_the_load_shed(&format!("{e:?}"))
        || e.chain()
            .any(|cause| names_the_load_shed(&format!("{cause:?}")))
}

/// Aborts a detached backend task when its owning stream is dropped (e.g. the actor
/// reconnects), so an abandoned subscription can't leak its forwarder/poller.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::ZNetwork;
    use zcash_protocol::consensus::NetworkUpgrade;

    fn info(upgrades: Vec<UpgradeInfo>, tip: Option<u32>, next: Option<u32>) -> ServerInfo {
        ServerInfo {
            chain_name: "main".to_string(),
            tip_height: None,
            upgrades,
            tip_branch_id: tip,
            next_block_branch_id: next,
        }
    }

    fn upgrade(branch_id: u32, name: &str, height: u32, status: UpgradeStatus) -> UpgradeInfo {
        UpgradeInfo {
            branch_id,
            name: name.to_string(),
            activation_height: Some(height),
            status,
        }
    }

    /// NU6 (0xc8e71055) is a branch ID every supported build knows; 0xdeadbeef stands in for a
    /// future upgrade this build predates.
    const KNOWN_NU6: u32 = 0xc8e7_1055;
    const FUTURE: u32 = 0xdead_beef;

    /// A fully-recognized upgrade list (the healthy steady state) reports nothing, whatever the
    /// statuses - the detector must never cry wolf on a chain this build fully understands.
    #[test]
    fn all_known_upgrades_are_supported() {
        let mut map = map_through(&ZNetwork::Main, NetworkUpgrade::Nu8);
        for (u, status) in map.iter_mut().zip(
            [UpgradeStatus::Active, UpgradeStatus::Pending]
                .into_iter()
                .cycle(),
        ) {
            u.status = status;
        }
        let i = info(map, Some(KNOWN_NU6), Some(KNOWN_NU6));
        assert!(unsupported_upgrades(&i, &ZNetwork::Main).is_empty());
    }

    /// An upstream that doesn't report upgrades at all (empty map, no consensus IDs) disables
    /// the detection rather than erroring or guessing.
    #[test]
    fn absent_upgrade_data_reports_nothing() {
        assert!(unsupported_upgrades(&info(vec![], None, None), &ZNetwork::Main).is_empty());
    }

    /// The core outdated-build case: the upstream lists an upgrade whose branch ID this build's
    /// `BranchId` cannot parse. Active and pending entries are both reported (pending is the
    /// advance warning that lets an operator update *before* the network switches); a
    /// disabled/other entry is not - it will never rule the chain.
    #[test]
    fn unknown_branch_ids_are_reported_with_their_status() {
        let i = info(
            vec![
                upgrade(KNOWN_NU6, "NU6", 2_726_400, UpgradeStatus::Active),
                upgrade(FUTURE, "NU-Future", 4_100_000, UpgradeStatus::Active),
                upgrade(0xfeed_f00d, "NU-Later", 5_000_000, UpgradeStatus::Pending),
                upgrade(0x0bad_cafe, "NU-Disabled", 0, UpgradeStatus::Other),
            ],
            None,
            None,
        );
        let got = unsupported_upgrades(&i, &ZNetwork::Main);
        assert_eq!(got.len(), 2, "active + pending unknown, never disabled");
        assert!(got[0].active && got[0].branch_id == FUTURE);
        assert_eq!(got[0].name, "NU-Future");
        assert_eq!(got[0].activation_height, Some(4_100_000));
        assert!(!got[1].active && got[1].branch_id == 0xfeed_f00d);
    }

    /// The consensus branch IDs are the belt over the upgrades map: an unrecognized branch
    /// ruling the tip is reported as active-unsupported even when the map omitted it entirely.
    #[test]
    fn unknown_tip_branch_is_reported_without_a_map_entry() {
        let i = info(vec![], Some(FUTURE), Some(FUTURE));
        let got = unsupported_upgrades(&i, &ZNetwork::Main);
        assert_eq!(got.len(), 1, "one entry, not one per consensus field");
        assert!(got[0].active);
        assert_eq!(got[0].branch_id, FUTURE);
        assert_eq!(got[0].name, "unknown upgrade");
    }

    /// A pending map entry whose branch ID already rules the next block is promoted to active
    /// severity: the wallet is about to fetch blocks it cannot apply, so "update before height
    /// H" would be stale advice.
    #[test]
    fn next_block_branch_promotes_a_pending_entry_to_active() {
        let i = info(
            vec![upgrade(
                FUTURE,
                "NU-Future",
                4_100_000,
                UpgradeStatus::Pending,
            )],
            Some(KNOWN_NU6),
            Some(FUTURE),
        );
        let got = unsupported_upgrades(&i, &ZNetwork::Main);
        assert_eq!(got.len(), 1);
        assert!(got[0].active, "imminent activation is active severity");
        assert_eq!(got[0].name, "NU-Future", "the map entry's name is kept");
    }

    const NU7: u32 = 0x7719_0ad9;
    const NU8: u32 = 0x42e1_3092;

    /// The case the height check exists for: a node that has scheduled an upgrade this build
    /// knows by branch ID but has no height for. That was mainnet NU7 until the protocol crate
    /// scheduled it; the fixture is now a regtest schedule without NU7, the one network where
    /// this build can still lack the height. The branch ID is known, so the unknown-branch check
    /// is silent - yet every send from that height on would commit to the previous branch.
    #[test]
    fn a_known_upgrade_this_build_has_not_scheduled_is_reported() {
        use zcash_protocol::local_consensus::LocalNetwork;
        assert_eq!(
            u32::from(BranchId::Nu7),
            NU7,
            "fixture tracks the real branch ID"
        );
        let h = |n| Some(BlockHeight::from_u32(n));
        let without_nu7 = ZNetwork::Regtest(LocalNetwork {
            overwinter: h(1),
            sapling: h(1),
            blossom: h(1),
            heartwood: h(1),
            canopy: h(1),
            nu5: h(1),
            nu6: h(1),
            nu6_1: h(4),
            nu6_2: h(4),
            nu6_3: h(8),
            nu7: None,
            nu8: None,
        });
        let i = info(
            vec![
                upgrade(KNOWN_NU6, "NU6", 1, UpgradeStatus::Active),
                upgrade(NU7, "NU7", 300, UpgradeStatus::Pending),
            ],
            Some(KNOWN_NU6),
            Some(KNOWN_NU6),
        );
        let got = unsupported_upgrades(&i, &without_nu7);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].branch_id, NU7);
        assert_eq!(got[0].activation_height, Some(300));
        assert!(!got[0].active, "pending: the advance warning");
        assert_eq!(
            got[0].kind,
            UnsupportedKind::ActivationHeightMismatch { expected: None }
        );

        // Once the next block follows the NU7 branch, the same entry is active severity.
        let i = ServerInfo {
            next_block_branch_id: Some(NU7),
            ..i
        };
        let got = unsupported_upgrades(&i, &without_nu7);
        assert_eq!(got.len(), 1);
        assert!(got[0].active);
    }

    /// The mainnet schedule an NU8-aware node reports - NU7 at ZIP 259's height, NU8 at
    /// 3,685,000 - agrees with this build whatever has activated, so a current deployment logs
    /// nothing.
    #[test]
    fn the_mainnet_schedule_agrees() {
        assert_eq!(
            ZNetwork::Main.activation_height(NetworkUpgrade::Nu7),
            Some(BlockHeight::from_u32(3_543_405)),
        );
        assert_eq!(
            ZNetwork::Main.activation_height(NetworkUpgrade::Nu8),
            Some(BlockHeight::from_u32(3_685_000)),
        );
        for (nu7_status, nu8_status, tip, next) in [
            (
                UpgradeStatus::Pending,
                UpgradeStatus::Pending,
                KNOWN_NU6,
                KNOWN_NU6,
            ),
            (UpgradeStatus::Active, UpgradeStatus::Pending, NU7, NU7),
            (UpgradeStatus::Active, UpgradeStatus::Pending, NU7, NU8),
            (UpgradeStatus::Active, UpgradeStatus::Active, NU8, NU8),
        ] {
            let i = info(
                vec![
                    upgrade(KNOWN_NU6, "NU6", 2_726_400, UpgradeStatus::Active),
                    upgrade(NU7, "NU7", 3_543_405, nu7_status),
                    upgrade(NU8, "NU8", 3_685_000, nu8_status),
                ],
                Some(tip),
                Some(next),
            );
            assert!(unsupported_upgrades(&i, &ZNetwork::Main).is_empty());
        }
    }

    /// A known upgrade the upstream schedules at a different height from this build is the same
    /// failure (transactions on one side of the boundary commit to the wrong branch), and the
    /// report carries this build's height so an operator can see the disagreement.
    #[test]
    fn a_known_upgrade_at_a_different_height_is_reported_with_both_heights() {
        let mut map = map_through(&ZNetwork::Main, NetworkUpgrade::Nu8);
        for u in map.iter_mut().filter(|u| u.branch_id == KNOWN_NU6) {
            u.activation_height = Some(2_726_401);
        }
        let i = info(map, None, None);
        let got = unsupported_upgrades(&i, &ZNetwork::Main);
        assert_eq!(got.len(), 1);
        assert!(got[0].active);
        assert_eq!(got[0].activation_height, Some(2_726_401));
        assert_eq!(
            got[0].kind,
            UnsupportedKind::ActivationHeightMismatch {
                expected: Some(2_726_400)
            }
        );
    }

    /// The live testnet schedule (NU6.3 and NU7 both in force) agrees with this build, and an
    /// entry that reports no height is never compared - silence about the schedule is not a
    /// disagreement with it.
    #[test]
    fn the_testnet_schedule_agrees_and_heightless_entries_are_skipped() {
        let nu63 = ZNetwork::Test
            .activation_height(NetworkUpgrade::Nu6_3)
            .expect("testnet schedules NU6.3");
        let i = info(
            vec![
                upgrade(
                    u32::from(BranchId::Nu6_3),
                    "NU6.3",
                    u32::from(nu63),
                    UpgradeStatus::Active,
                ),
                upgrade(NU7, "NU7", 4_465_026, UpgradeStatus::Active),
                upgrade(NU8, "NU8", 4_726_000, UpgradeStatus::Pending),
            ],
            Some(NU7),
            Some(NU7),
        );
        assert!(unsupported_upgrades(&i, &ZNetwork::Test).is_empty());

        let heightless = UpgradeInfo {
            branch_id: NU7,
            name: "NU7".to_string(),
            activation_height: None,
            status: UpgradeStatus::Pending,
        };
        let i = info(vec![heightless], None, None);
        assert!(unsupported_upgrades(&i, &ZNetwork::Main).is_empty());
    }

    /// The upgrades map a node reports when it knows `net`'s schedule only up to `through`
    /// (inclusive), every entry active. What an un-upgraded node reports.
    fn map_through(net: &ZNetwork, through: NetworkUpgrade) -> Vec<UpgradeInfo> {
        crate::network::scheduled_upgrades(net)
            .into_iter()
            .take_while(|s| {
                crate::network::NETWORK_UPGRADES
                    .iter()
                    .position(|n| *n == s.upgrade)
                    <= crate::network::NETWORK_UPGRADES
                        .iter()
                        .position(|n| *n == through)
            })
            .map(|s| {
                upgrade(
                    s.branch_id,
                    s.name,
                    s.activation_height,
                    UpgradeStatus::Active,
                )
            })
            .collect()
    }

    /// The field specimen: a Zakura 1.5.1 testnet node that never adopted NU7. Its map stops at
    /// NU6.3, its tip is past NU7's 4,465,026 and its tip branch is still NU6.3 - a fork the rest
    /// of the network left. This build schedules NU7 there, so the node is reported as not
    /// upgraded, active, at this build's height. Before this check the detector found nothing
    /// and `chain info` called the endpoint usable.
    #[test]
    fn a_node_that_did_not_adopt_a_scheduled_upgrade_is_reported() {
        let nu63 = u32::from(BranchId::Nu6_3);
        let i = ServerInfo {
            tip_height: Some(4_465_100),
            ..info(
                map_through(&ZNetwork::Test, NetworkUpgrade::Nu6_3),
                Some(nu63),
                Some(nu63),
            )
        };
        let got = unsupported_upgrades(&i, &ZNetwork::Test);
        // NU8, which the node also lacks, rides along as the advance warning.
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0].kind, UnsupportedKind::UpstreamNotUpgraded);
        assert_eq!(got[0].branch_id, NU7);
        assert_eq!(got[0].name, "NU7");
        assert_eq!(got[0].activation_height, Some(4_465_026));
        assert!(got[0].active);
        assert_eq!(got[1].branch_id, NU8);
        assert_eq!(got[1].kind, UnsupportedKind::UpstreamNotUpgraded);
        assert!(!got[1].active);
    }

    /// The same node before activation - zebra 6.x on mainnet ahead of block 3,543,405 - is the
    /// advance warning: reported, but pending.
    #[test]
    fn a_node_without_a_pending_upgrade_is_warned_about_before_activation() {
        let nu63 = u32::from(BranchId::Nu6_3);
        let i = ServerInfo {
            tip_height: Some(3_500_000),
            ..info(
                map_through(&ZNetwork::Main, NetworkUpgrade::Nu6_3),
                Some(nu63),
                Some(nu63),
            )
        };
        let got = unsupported_upgrades(&i, &ZNetwork::Main);
        assert_eq!(got.len(), 2, "NU7 and NU8 both: {got:?}");
        assert_eq!(got[0].kind, UnsupportedKind::UpstreamNotUpgraded);
        assert_eq!(got[0].activation_height, Some(3_543_405));
        assert!(!got[0].active, "pending until the tip reaches the height");

        // On the last block before activation the node's next block is still NU6.3 where this
        // build expects NU7, which promotes the finding to active.
        let i = ServerInfo {
            tip_height: Some(3_543_404),
            ..i
        };
        let got = unsupported_upgrades(&i, &ZNetwork::Main);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].active);
        assert!(!got[1].active, "NU8 is still ahead");
    }

    /// The case this build's NU8 schedule creates on mainnet: a node that adopted NU7 but not
    /// NU8 (zebra 7.x, zakura before the 7.0 protocol family). Warned ahead of 3,685,000, and
    /// active from the block before it, when the node's next block is still NU7.
    #[test]
    fn a_node_without_nu8_is_warned_about_before_mainnet_activation() {
        let nu7 = u32::from(BranchId::Nu7);
        let i = ServerInfo {
            tip_height: Some(3_676_537),
            ..info(
                map_through(&ZNetwork::Main, NetworkUpgrade::Nu7),
                Some(nu7),
                Some(nu7),
            )
        };
        let got = unsupported_upgrades(&i, &ZNetwork::Main);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].kind, UnsupportedKind::UpstreamNotUpgraded);
        assert_eq!(got[0].branch_id, NU8);
        assert_eq!(got[0].name, "NU8");
        assert_eq!(got[0].activation_height, Some(3_685_000));
        assert!(!got[0].active);

        let i = ServerInfo {
            tip_height: Some(3_684_999),
            ..i
        };
        let got = unsupported_upgrades(&i, &ZNetwork::Main);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].active);
    }

    /// Light mode has no upgrades map, only the tip's branch and height. A tip branch older than
    /// the one this build expects at that height is the same un-upgraded node; one that matches
    /// reports nothing.
    #[test]
    fn a_tip_branch_older_than_expected_is_reported_without_a_map() {
        let nu63 = u32::from(BranchId::Nu6_3);
        let stale = ServerInfo {
            tip_height: Some(4_465_100),
            ..info(vec![], Some(nu63), None)
        };
        let got = unsupported_upgrades(&stale, &ZNetwork::Test);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].kind, UnsupportedKind::UpstreamNotUpgraded);
        assert_eq!(got[0].branch_id, NU7);
        assert_eq!(got[0].activation_height, Some(4_465_026));
        assert!(got[0].active);

        let current = ServerInfo {
            tip_height: Some(4_465_100),
            ..info(vec![], Some(NU7), None)
        };
        assert!(unsupported_upgrades(&current, &ZNetwork::Test).is_empty());
        let before = ServerInfo {
            tip_height: Some(4_465_000),
            ..info(vec![], Some(nu63), None)
        };
        assert!(unsupported_upgrades(&before, &ZNetwork::Test).is_empty());
    }

    /// A tip branch *newer* than this build expects is the build that is behind (the upstream
    /// activated an upgrade this build has not scheduled there), reported as a height mismatch
    /// rather than as a node that did not upgrade.
    #[test]
    fn a_tip_branch_newer_than_expected_is_a_height_mismatch() {
        let i = ServerInfo {
            tip_height: Some(4_465_000),
            ..info(vec![], Some(NU7), None)
        };
        let got = unsupported_upgrades(&i, &ZNetwork::Test);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].branch_id, NU7);
        assert!(got[0].active);
        assert_eq!(
            got[0].kind,
            UnsupportedKind::ActivationHeightMismatch {
                expected: Some(4_465_026)
            }
        );
    }

    /// Only upgrades past the upstream's horizon count as not adopted: a node that leaves an
    /// older upgrade out of its map while listing a newer one has plainly adopted both, and the
    /// healthy current map reports nothing with the tip anywhere.
    #[test]
    fn upgrades_below_the_upstream_horizon_are_not_reported_missing() {
        let mut map = map_through(&ZNetwork::Main, NetworkUpgrade::Nu8);
        map.retain(|u| u.name != "NU6.1");
        let i = ServerInfo {
            tip_height: Some(3_600_000),
            ..info(map, Some(NU7), Some(NU7))
        };
        assert!(unsupported_upgrades(&i, &ZNetwork::Main).is_empty());
    }

    /// h2's load-shed reason survives only in the **`Debug`** rendering of a source deep in
    /// the error chain (tonic `Status` -> `hyper::Error` -> `h2::Error`), while anyhow's own
    /// `Debug` walks sources with `Display`. Pin that: the retry in `sync::engine` exists
    /// only because this classifier can see through to it.
    #[test]
    fn h2_load_shed_is_recognized_from_a_source_debug_rendering() {
        // A source whose `Display` says nothing useful and whose `Debug` carries the reason,
        // exactly as `hyper::Error`/`h2::Error` do.
        #[derive(Debug)]
        enum H2Kind {
            #[allow(dead_code)]
            GoAway(&'static str, H2Reason, Initiator),
        }
        #[derive(Debug)]
        enum H2Reason {
            #[allow(dead_code)]
            EnhanceYourCalm,
        }
        #[derive(Debug)]
        enum Initiator {
            #[allow(dead_code)]
            Library,
            #[allow(dead_code)]
            Remote,
        }
        struct HyperLike(H2Kind);
        impl std::fmt::Debug for HyperLike {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                // h2 spells the reason `ENHANCE_YOUR_CALM` in its own Debug output, and the
                // GOAWAY's third field is the initiator - `Library` for one h2 raised itself.
                write!(
                    f,
                    "hyper::Error(Body, Error {{ kind: GoAway(b\"too_many_data_frames\", \
                     ENHANCE_YOUR_CALM, Library) }}) {:?}",
                    self.0
                )
            }
        }
        impl std::fmt::Display for HyperLike {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                // The Display chain alone never names the reason - that is the whole point.
                f.write_str("error reading a body from connection")
            }
        }
        impl std::error::Error for HyperLike {}

        let shed = anyhow::Error::new(HyperLike(H2Kind::GoAway(
            "too_many_data_frames",
            H2Reason::EnhanceYourCalm,
            Initiator::Library,
        )))
        .context("status: ResourceExhausted, message: \"h2 protocol error\"");
        assert!(
            !format!("{shed:#}").contains("too_many_data_frames"),
            "fixture must not leak the reason into the Display chain, or it proves nothing"
        );
        assert!(is_h2_load_shed(&shed));

        // The flat rendering some layers do produce is matched too.
        assert!(is_h2_load_shed(&anyhow::anyhow!(
            "status: ResourceExhausted, source: Some(GoAway(b\"too_many_data_frames\", \
             ENHANCE_YOUR_CALM, Library))"
        )));
    }

    /// The same reason from the **server** is an upstream refusal, not a client-side load shed.
    /// Retrying it reconnects straight back into whatever made the server shed us, so it has to
    /// surface - which is what the `Library` half of the predicate is for, and it is the one
    /// case the reason string alone cannot distinguish.
    #[test]
    fn a_server_sent_enhance_your_calm_is_not_a_load_shed() {
        for remote in [
            "status: ResourceExhausted, source: Some(GoAway(b\"\", ENHANCE_YOUR_CALM, Remote))",
            "hyper::Error(Body, Error { kind: GoAway(b\"slow down\", ENHANCE_YOUR_CALM, \
             Remote) })",
        ] {
            assert!(
                !is_h2_load_shed(&anyhow::anyhow!("{remote}")),
                "a server-initiated GOAWAY must surface: {remote}"
            );
        }
    }

    /// The retry loop must never swallow an error that reconnecting cannot fix: those have to
    /// surface so the actor can classify and report them.
    #[test]
    fn ordinary_failures_are_not_mistaken_for_a_load_shed() {
        for other in [
            "transport error",
            "connection error detected: unexpected internal error encountered",
            "tree state height mismatch: requested 100, got 99",
            "status: Unavailable, message: \"error trying to connect: dns error\"",
        ] {
            assert!(
                !is_h2_load_shed(&anyhow::anyhow!("{other}")),
                "must not be retried as a load shed: {other}"
            );
        }
    }
}
