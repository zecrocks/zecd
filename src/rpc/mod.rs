//! JSON-RPC method dispatch.

pub mod blockchain;
pub mod control;
pub mod network;
pub mod rawtx;
pub mod signmessage;
pub mod util;
pub mod wallet_methods;

use serde_json::Value;

use crate::coin::Coin;
use crate::error::RpcError;
use crate::server::jsonrpc::RpcRequest;
use crate::state::AppState;

/// Every RPC method name zecd implements, used to validate the `[rpc] allowed_methods`
/// safelist at startup. Keep this in lockstep with the `dispatch` table; the
/// `all_methods_matches_dispatch_tables` test enforces it.
pub const ALL_METHODS: &[&str] = &[
    // Control
    "stop",
    "uptime",
    "help",
    "getrpcinfo",
    // Network
    "getnetworkinfo",
    "getconnectioncount",
    "getpeerinfo",
    "ping",
    // Blockchain
    "getblockchaininfo",
    "getblockcount",
    "getbestblockhash",
    "getblockhash",
    "getblockheader",
    "waitfornewblock",
    "waitforblock",
    "waitforblockheight",
    "waitforsync",
    // Utility
    "validateaddress",
    "signmessage",
    "verifymessage",
    "settxfee",
    "estimatesmartfee",
    "estimatefee",
    "getmempoolinfo",
    // Raw transactions
    "getrawtransaction",
    "sendrawtransaction",
    // Wallet - reads
    "getbalance",
    "getbalances",
    "getunconfirmedbalance",
    "getwalletinfo",
    "getaddressinfo",
    "listtransactions",
    "z_listtransactions",
    "z_listactivity",
    "listsinceblock",
    "gettransaction",
    "listunspent",
    "getreceivedbyaddress",
    "listreceivedbyaddress",
    "listwallets",
    "listwalletdir",
    // Wallet - management (fleet onboarding)
    "createwallet",
    "loadwallet",
    "unloadwallet",
    // Wallet - writes / async
    "getnewaddress",
    "sendtoaddress",
    "sendmany",
    "walletpassphrase",
    "walletlock",
    // Wallet - async operations (zcashd-style)
    "z_sendmany",
    "z_shieldcoinbase",
    "z_mergetoaddress",
    "z_getoperationstatus",
    "z_getoperationresult",
    "z_listoperationids",
    "z_validateaddress",
    "z_waitforoperation",
    // Wallet - address derivation (zcashd-style)
    "z_getaddressforaccount",
    "z_listunifiedreceivers",
];

/// Whether `name` is an RPC method zecd implements (see [`ALL_METHODS`]).
pub fn is_known_method(name: &str) -> bool {
    ALL_METHODS.contains(&name)
}

/// The maximum number of *positional* parameters each method accepts. Bitcoin Core rejects a
/// call carrying more positional arguments than the method declares (it raises the help text,
/// `RPC_MISC_ERROR`/-1); zecd mirrors that via [`check_arity`] in dispatch, closing the gap where
/// handlers silently ignored trailing junk. Counts follow Bitcoin Core's / zcashd's argument
/// lists, plus zecd's own trailing extension args where they exist (e.g. `sendtoaddress`'s
/// `memo` at index 11 → arity 12). Object params are unaffected: an object request body yields
/// zero positional params, so an object-shaped call never trips the bound.
///
/// Kept in lockstep with [`ALL_METHODS`] by the `arity_table_matches_all_methods` test.
const MAX_POSITIONAL_ARGS: &[(&str, usize)] = &[
    // Control
    ("stop", 0),
    ("uptime", 0),
    ("help", 1),
    ("getrpcinfo", 0),
    // Network
    ("getnetworkinfo", 0),
    ("getconnectioncount", 0),
    ("getpeerinfo", 0),
    ("ping", 0),
    // Blockchain
    ("getblockchaininfo", 0),
    ("getblockcount", 0),
    ("getbestblockhash", 0),
    ("getblockhash", 1),
    ("getblockheader", 2),
    ("waitfornewblock", 1),
    ("waitforblock", 2),
    ("waitforblockheight", 2),
    ("waitforsync", 1),
    // Utility
    ("validateaddress", 1),
    ("settxfee", 1),
    ("estimatesmartfee", 2),
    ("estimatefee", 1),
    ("getmempoolinfo", 0),
    // Raw transactions
    ("getrawtransaction", 3),
    ("sendrawtransaction", 2),
    // Wallet - reads
    ("getbalance", 4),
    ("getbalances", 0),
    ("getunconfirmedbalance", 0),
    ("getwalletinfo", 0),
    ("getaddressinfo", 1),
    ("listtransactions", 4),
    ("z_listtransactions", 5),
    ("z_listactivity", 6),
    ("listsinceblock", 4),
    ("gettransaction", 3),
    ("listunspent", 5),
    ("getreceivedbyaddress", 3),
    ("listreceivedbyaddress", 5),
    ("listwallets", 0),
    ("listwalletdir", 0),
    // Wallet - management (fleet onboarding). `createwallet` keeps Bitcoin Core's eight
    // positional parameters so a Core-shaped client's call is accepted (and its
    // spending-wallet flags explicitly refused); zecd's own arguments ride in the options
    // object at param 8.
    ("createwallet", 9),
    ("loadwallet", 2),
    ("unloadwallet", 2),
    // Wallet - writes / async
    ("getnewaddress", 2),
    ("sendtoaddress", 12),
    ("sendmany", 10),
    ("walletpassphrase", 2),
    ("walletlock", 0),
    ("signmessage", 2),
    ("verifymessage", 3),
    // Wallet - async operations (zcashd-style)
    ("z_sendmany", 5),
    ("z_shieldcoinbase", 6),
    ("z_mergetoaddress", 7),
    ("z_getoperationstatus", 1),
    ("z_getoperationresult", 1),
    ("z_listoperationids", 1),
    ("z_validateaddress", 1),
    ("z_waitforoperation", 2),
    // Wallet - address derivation (zcashd-style)
    ("z_getaddressforaccount", 3),
    ("z_listunifiedreceivers", 1),
];

/// Which coins a method serves.
///
/// A method a wallet cannot serve is indistinguishable from one that does not exist, so the
/// gate answers `-32601` - the precedent the removed label methods set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MethodCoins {
    /// Served by every wallet: the shared shell, the chain reads, and the Bitcoin-dialect
    /// wallet surface.
    All,
    /// Served only by the listed coins.
    Only(&'static [Coin]),
}

/// The coins that serve each dispatched method.
///
/// The twelve `z_*` methods are Zcash-only (shielded sends, the shielding/merge sweeps, the
/// async-operation trio, address validation, account address derivation, and full activity);
/// the rest are the Bitcoin-Core dialect zecd implements for any coin. Today every loaded wallet
/// is Zcash, so the gate this table drives can never fire - it lands as machinery with live
/// tests, so the PR that adds an engine changes data rather than dispatch.
///
/// Kept in lockstep with [`ALL_METHODS`] by the `method_coins_table_matches_all_methods` test.
const ZCASH_ONLY: &[Coin] = &[Coin::Zcash];
const METHOD_COINS: &[(&str, MethodCoins)] = &[
    // Control
    ("stop", MethodCoins::All),
    ("uptime", MethodCoins::All),
    ("help", MethodCoins::All),
    ("getrpcinfo", MethodCoins::All),
    // Network
    ("getnetworkinfo", MethodCoins::All),
    ("getconnectioncount", MethodCoins::All),
    ("getpeerinfo", MethodCoins::All),
    ("ping", MethodCoins::All),
    // Blockchain
    ("getblockchaininfo", MethodCoins::All),
    ("getblockcount", MethodCoins::All),
    ("getbestblockhash", MethodCoins::All),
    ("getblockhash", MethodCoins::All),
    ("getblockheader", MethodCoins::All),
    ("waitfornewblock", MethodCoins::All),
    ("waitforblock", MethodCoins::All),
    ("waitforblockheight", MethodCoins::All),
    ("waitforsync", MethodCoins::All),
    // Utility
    ("validateaddress", MethodCoins::All),
    ("estimatesmartfee", MethodCoins::All),
    ("estimatefee", MethodCoins::All),
    ("getmempoolinfo", MethodCoins::All),
    ("signmessage", MethodCoins::All),
    ("verifymessage", MethodCoins::All),
    ("settxfee", MethodCoins::All),
    // Raw transactions
    ("sendrawtransaction", MethodCoins::All),
    ("getrawtransaction", MethodCoins::All),
    // Wallet - reads
    ("getbalance", MethodCoins::All),
    ("getbalances", MethodCoins::All),
    ("getunconfirmedbalance", MethodCoins::All),
    ("getwalletinfo", MethodCoins::All),
    ("listwallets", MethodCoins::All),
    ("listwalletdir", MethodCoins::All),
    ("listtransactions", MethodCoins::All),
    ("listsinceblock", MethodCoins::All),
    ("gettransaction", MethodCoins::All),
    ("listunspent", MethodCoins::All),
    ("getreceivedbyaddress", MethodCoins::All),
    ("listreceivedbyaddress", MethodCoins::All),
    ("getaddressinfo", MethodCoins::All),
    ("z_listtransactions", MethodCoins::Only(ZCASH_ONLY)),
    ("z_listactivity", MethodCoins::Only(ZCASH_ONLY)),
    // Wallet - management (fleet onboarding). Bitcoin-dialect method names, so `All`: what is
    // engine-specific is the format of `createwallet`'s `ufvk` option, not the method itself.
    ("createwallet", MethodCoins::All),
    ("loadwallet", MethodCoins::All),
    ("unloadwallet", MethodCoins::All),
    // Wallet - writes
    ("getnewaddress", MethodCoins::All),
    ("sendtoaddress", MethodCoins::All),
    ("sendmany", MethodCoins::All),
    ("walletpassphrase", MethodCoins::All),
    ("walletlock", MethodCoins::All),
    // Wallet - async operations
    ("z_sendmany", MethodCoins::Only(ZCASH_ONLY)),
    ("z_shieldcoinbase", MethodCoins::Only(ZCASH_ONLY)),
    ("z_mergetoaddress", MethodCoins::Only(ZCASH_ONLY)),
    ("z_getoperationstatus", MethodCoins::Only(ZCASH_ONLY)),
    ("z_getoperationresult", MethodCoins::Only(ZCASH_ONLY)),
    ("z_listoperationids", MethodCoins::Only(ZCASH_ONLY)),
    ("z_validateaddress", MethodCoins::Only(ZCASH_ONLY)),
    ("z_waitforoperation", MethodCoins::Only(ZCASH_ONLY)),
    // Wallet - address derivation (zcashd-style)
    ("z_getaddressforaccount", MethodCoins::Only(ZCASH_ONLY)),
    ("z_listunifiedreceivers", MethodCoins::Only(ZCASH_ONLY)),
];

/// The coins serving `method`, or `None` when the method is unknown.
fn method_coins(method: &str) -> Option<MethodCoins> {
    METHOD_COINS
        .iter()
        .find(|(m, _)| *m == method)
        .map(|(_, c)| *c)
}

/// The positional-argument cap for `method`, or `None` when the method is unknown (the
/// method-not-found path handles those).
fn max_positional_args(method: &str) -> Option<usize> {
    MAX_POSITIONAL_ARGS
        .iter()
        .find(|(m, _)| *m == method)
        .map(|(_, n)| *n)
}

/// Enforce Bitcoin Core's arity rule: a positional call may not carry more arguments than the
/// method declares. Excess positional params are rejected with `RPC_MISC_ERROR` (-1), matching
/// Core (which raises the method help text). Unknown methods are left to the dispatch table's
/// method-not-found handling.
fn check_arity(req: &RpcRequest) -> Result<(), RpcError> {
    if let Some(max) = max_positional_args(&req.method) {
        if req.params.len() > max {
            return Err(RpcError::misc(format!(
                "{} takes at most {} argument(s) ({} provided)",
                req.method,
                max,
                req.params.len()
            )));
        }
    }
    Ok(())
}

/// Route a parsed request to zecd's method table. `wallet` is the wallet name from a
/// `/wallet/<name>` path (or `None` for the default wallet).
pub(crate) async fn dispatch(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    // RPC method safelist: when `[rpc] allowed_methods` is non-empty, ONLY those methods are
    // served. A blocked method is rejected exactly like one that does not exist (-32601 →
    // HTTP 404), so a locked-down server discloses nothing about the surface it has disabled.
    // An empty safelist (the default) imposes no restriction.
    let safelist = &state.config.rpc.allowed_methods;
    if !safelist.is_empty() && !safelist.iter().any(|m| m == &req.method) {
        return Err(RpcError::method_not_found(&req.method));
    }
    // Reject over-arity positional calls before dispatch (Bitcoin Core's help error, -1). Runs
    // after the safelist so a disabled method still reads as method-not-found, not a bad-arity
    // hint about a surface the operator hid.
    check_arity(req)?;
    // Coin gate: a method its wallet's engine cannot serve reads as method-not-found, exactly
    // like a safelisted-out one. Deliberately non-erroring on an unresolvable wallet: dispatch
    // only knows the wallet *name* (handlers resolve the handle themselves), so failing here
    // would reorder every coin-restricted handler's own errors - an unknown wallet must keep
    // answering -18, and a bad parameter must keep answering its own code. Today every loaded
    // wallet is Zcash, so this can never fire.
    if let Some(MethodCoins::Only(coins)) = method_coins(&req.method) {
        if let Ok(wallet) = state.registry.get_coin(wallet) {
            if !coins.contains(&wallet.coin()) {
                return Err(RpcError::method_not_found(&req.method));
            }
        }
    }
    dispatch_zecd(state, wallet, req).await
}

/// Run a synchronous handler without holding a runtime worker hostage.
///
/// Most read RPCs are plain functions that open a SQLite connection and query it, called inline
/// from this async dispatcher. On a small wallet that is invisible. On a large one a single
/// `getwalletinfo` or `listtransactions` is hundreds of milliseconds to seconds of blocking
/// work, and `[rpc] work_queue` admits a hundred requests at once against a worker pool sized
/// to the core count - so a monitoring poll with any concurrency can occupy every worker and
/// starve everything else on the runtime, including the health server, whose handlers do no
/// I/O at all and are only waiting to be polled. That shows up as `/status` and `/readyz`
/// timing out for minutes while `/healthz`, which needs no work, keeps answering.
///
/// `block_in_place` hands this worker's remaining tasks to a replacement thread for the
/// duration, so the rest of the runtime keeps running; the `work_queue` permit still bounds how
/// many of these can be in flight.
///
/// It panics on a current-thread runtime, which is not this binary (`#[tokio::main]` builds the
/// multi-thread scheduler) but may be an embedder's, and is every `#[tokio::test]` by default.
/// So the flavor is checked and the work runs inline when there is no worker to release -
/// nothing is lost there, since a current-thread runtime has no other worker to starve.
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// zecd's method table.
async fn dispatch_zecd(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    match req.method.as_str() {
        // Control
        "stop" => control::stop(state),
        "uptime" => control::uptime(state),
        "help" => control::help(),
        "getrpcinfo" => control::getrpcinfo(state),

        // Network
        "getnetworkinfo" => network::getnetworkinfo(state),
        "getconnectioncount" => network::getconnectioncount(state),
        "getpeerinfo" => network::getpeerinfo(state),
        "ping" => network::ping(),

        // Blockchain
        "getblockchaininfo" => blocking(|| blockchain::getblockchaininfo(state, wallet)),
        "getblockcount" => blockchain::getblockcount(state, wallet),
        "getbestblockhash" => blockchain::getbestblockhash(state, wallet),
        "getblockhash" => blocking(|| blockchain::getblockhash(state, wallet, req)),
        "getblockheader" => blocking(|| blockchain::getblockheader(state, wallet, req)),
        "waitfornewblock" => blockchain::waitfornewblock(state, wallet, req).await,
        "waitforblock" => blockchain::waitforblock(state, wallet, req).await,
        "waitforblockheight" => blockchain::waitforblockheight(state, wallet, req).await,
        "waitforsync" => blockchain::waitforsync(state, wallet, req).await,

        // Utility
        "validateaddress" => blocking(|| util::validateaddress(state, wallet, req)),
        "signmessage" => signmessage::signmessage(state, wallet, req).await,
        "verifymessage" => signmessage::verifymessage(state, wallet, req),
        "settxfee" => util::settxfee(req),
        "estimatesmartfee" => util::estimatesmartfee(req),
        "estimatefee" => util::estimatefee(req),
        "getmempoolinfo" => util::getmempoolinfo(),

        // Raw transactions (served via the wallet's chain upstream connection)
        "getrawtransaction" => rawtx::getrawtransaction(state, wallet, req).await,
        "sendrawtransaction" => rawtx::sendrawtransaction(state, wallet, req).await,

        // Wallet - reads
        "getbalance" => blocking(|| wallet_methods::getbalance(state, wallet, req)),
        "getbalances" => blocking(|| wallet_methods::getbalances(state, wallet)),
        "getunconfirmedbalance" => {
            blocking(|| wallet_methods::getunconfirmedbalance(state, wallet))
        }
        "getwalletinfo" => blocking(|| wallet_methods::getwalletinfo(state, wallet)),
        "getaddressinfo" => blocking(|| wallet_methods::getaddressinfo(state, wallet, req)),
        "listtransactions" => blocking(|| wallet_methods::listtransactions(state, wallet, req)),
        "z_listtransactions" => blocking(|| wallet_methods::z_listtransactions(state, wallet, req)),
        "z_listactivity" => blocking(|| wallet_methods::z_listactivity(state, wallet, req)),
        "listsinceblock" => blocking(|| wallet_methods::listsinceblock(state, wallet, req)),
        "gettransaction" => wallet_methods::gettransaction(state, wallet, req).await,
        "listunspent" => blocking(|| wallet_methods::listunspent(state, wallet, req)),
        "getreceivedbyaddress" => {
            blocking(|| wallet_methods::getreceivedbyaddress(state, wallet, req))
        }
        "listreceivedbyaddress" => {
            blocking(|| wallet_methods::listreceivedbyaddress(state, wallet, req))
        }
        "listwallets" => wallet_methods::listwallets(state),
        "listwalletdir" => wallet_methods::listwalletdir(state),

        // Wallet - management (fleet onboarding)
        "createwallet" => wallet_methods::createwallet(state, &req.params).await,
        "loadwallet" => wallet_methods::loadwallet(state, &req.params).await,
        "unloadwallet" => wallet_methods::unloadwallet(state, &req.params, wallet),

        // Wallet - writes / async
        "getnewaddress" => wallet_methods::getnewaddress(state, wallet, req).await,
        "sendtoaddress" => wallet_methods::sendtoaddress(state, wallet, req).await,
        "sendmany" => wallet_methods::sendmany(state, wallet, req).await,
        "walletpassphrase" => wallet_methods::walletpassphrase(state, wallet, req).await,
        "walletlock" => wallet_methods::walletlock(state, wallet).await,

        // Wallet - async operations (zcashd-style; the send itself runs on a background task)
        "z_sendmany" => blocking(|| wallet_methods::z_sendmany(state, wallet, req)),
        "z_shieldcoinbase" => wallet_methods::z_shieldcoinbase(state, wallet, req).await,
        "z_mergetoaddress" => wallet_methods::z_mergetoaddress(state, wallet, req).await,
        "z_getoperationstatus" => wallet_methods::z_getoperationstatus(state, wallet, req),
        "z_getoperationresult" => wallet_methods::z_getoperationresult(state, wallet, req),
        "z_listoperationids" => wallet_methods::z_listoperationids(state, wallet, req),
        "z_validateaddress" => blocking(|| wallet_methods::z_validateaddress(state, wallet, req)),
        "z_waitforoperation" => wallet_methods::z_waitforoperation(state, wallet, req).await,

        // Wallet - address derivation (zcashd-style; exact-or-next diversified UA)
        "z_getaddressforaccount" => {
            wallet_methods::z_getaddressforaccount(state, wallet, req).await
        }
        "z_listunifiedreceivers" => {
            blocking(|| wallet_methods::z_listunifiedreceivers(state, wallet, req))
        }

        other => Err(RpcError::method_not_found(other)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    /// Extract the method names from a dispatch `match` by scanning the non-test source for
    /// `"name" =>` arms - the only place either dispatch module uses that shape. Splitting at
    /// `#[cfg(test)]` keeps this test's own string literals out of the result.
    fn dispatch_arms(src: &str) -> BTreeSet<String> {
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let mut out = BTreeSet::new();
        for line in code.lines() {
            if let Some(rest) = line.trim_start().strip_prefix('"') {
                if let Some(end) = rest.find('"') {
                    if rest[end + 1..].trim_start().starts_with("=>") {
                        out.insert(rest[..end].to_string());
                    }
                }
            }
        }
        out
    }

    /// `ALL_METHODS` must be exactly the set of methods in the dispatch table - no stale
    /// entries (a safelist would reject a real method) and nothing missing (a real method
    /// couldn't be safelisted). This pins the list to the source of truth without probing
    /// dispatch (which has side effects, e.g. `stop`).
    #[test]
    fn all_methods_matches_dispatch_tables() {
        let from_tables = dispatch_arms(include_str!("mod.rs"));
        let declared: BTreeSet<String> = super::ALL_METHODS.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            from_tables, declared,
            "ALL_METHODS is out of sync with the dispatch table"
        );
        // No duplicates in the declared slice (the set would silently absorb them otherwise).
        assert_eq!(
            super::ALL_METHODS.len(),
            declared.len(),
            "ALL_METHODS contains duplicate method names"
        );
    }

    /// [`super::blocking`] must run the work on both runtime flavors: releasing the worker on
    /// a multi-thread runtime, and running inline on a current-thread one rather than panicking
    /// (`block_in_place` does panic there, and an embedder is free to use one - as is every
    /// `#[tokio::test]` that does not ask for a multi-thread runtime, including most of this
    /// crate's).
    #[test]
    fn blocking_runs_the_work_on_either_runtime_flavor() {
        let current = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(current.block_on(async { super::blocking(|| 7) }), 7);

        let multi = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .unwrap();
        assert_eq!(multi.block_on(async { super::blocking(|| 7) }), 7);

        // And outside a runtime altogether, which is where a synchronous caller of the library
        // would land.
        assert_eq!(super::blocking(|| 7), 7);
    }

    /// The arity table must name exactly the methods in `ALL_METHODS` - no gaps (an unlisted
    /// method would silently keep accepting extra positional junk) and no strays (a typo'd key
    /// never fires). This keeps [`super::check_arity`] total over the dispatch surface.
    #[test]
    fn method_coins_table_matches_all_methods() {
        let declared: BTreeSet<String> = super::ALL_METHODS.iter().map(|s| s.to_string()).collect();
        let coins: BTreeSet<String> = super::METHOD_COINS
            .iter()
            .map(|(m, _)| m.to_string())
            .collect();
        assert_eq!(
            coins, declared,
            "METHOD_COINS is out of sync with ALL_METHODS"
        );
        assert_eq!(
            super::METHOD_COINS.len(),
            coins.len(),
            "METHOD_COINS contains duplicate method names"
        );
    }

    /// The data itself: the `z_*` surface is Zcash-only and everything else is the shared
    /// Bitcoin-Core dialect. Keyed off the name, so a new `z_*` method that forgets its
    /// restriction fails here rather than passing unnoticed.
    #[test]
    fn z_methods_are_zcash_only_and_every_other_method_is_universal() {
        use crate::coin::Coin;
        for (method, coins) in super::METHOD_COINS {
            if method.starts_with("z_") {
                assert_eq!(
                    *coins,
                    super::MethodCoins::Only(&[Coin::Zcash]),
                    "{method} is a Zcash extension and must be gated to Zcash"
                );
            } else {
                assert_eq!(
                    *coins,
                    super::MethodCoins::All,
                    "{method} is part of the shared dialect and must not be coin-gated"
                );
            }
        }
        let zcash_only = super::METHOD_COINS
            .iter()
            .filter(|(_, c)| *c != super::MethodCoins::All)
            .count();
        assert_eq!(zcash_only, 12, "the Zcash-only surface is twelve methods");
    }

    #[test]
    fn arity_table_matches_all_methods() {
        let declared: BTreeSet<String> = super::ALL_METHODS.iter().map(|s| s.to_string()).collect();
        let arity: BTreeSet<String> = super::MAX_POSITIONAL_ARGS
            .iter()
            .map(|(m, _)| m.to_string())
            .collect();
        assert_eq!(
            arity, declared,
            "MAX_POSITIONAL_ARGS is out of sync with ALL_METHODS"
        );
        assert_eq!(
            super::MAX_POSITIONAL_ARGS.len(),
            arity.len(),
            "MAX_POSITIONAL_ARGS contains duplicate method names"
        );
    }
}
