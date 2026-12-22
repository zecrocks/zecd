//! Wallet RPCs mapped onto Orchard shielded operations.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroU32;

use serde_json::{json, Value};
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_protocol::memo::{Memo, MemoBytes};
use zcash_protocol::TxId;
use zip32::DiversifierIndex;
use zip321::{Payment, TransactionRequest};

use crate::amount::{signed_zats_to_value, value_to_zats, zats_to_value};
use crate::coin::Coin;
use crate::config::SendPrivacy;
use crate::error::RpcError;
use crate::operations::{ContextInfo, OperationId};
use crate::pools::ReceiverSet;
use crate::server::jsonrpc::RpcRequest;
use crate::state::AppState;
use crate::wallet::store::Passphrase;
use crate::wallet::{read, ReceiverRequest, SendSource, SyncStatus, WalletHandle};

pub(crate) fn opt_str(req: &RpcRequest, i: usize) -> Option<String> {
    req.param(i).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// Parse a display-hex txid (reversed) into a [`TxId`] (internal byte order).
fn parse_txid(display_hex: &str) -> Option<TxId> {
    let mut bytes = hex::decode(display_hex).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    bytes.reverse();
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(TxId::from_bytes(arr))
}

/// `listwallets` - the names of all loaded wallets (every `[wallets.<name>]` in the config).
pub(crate) fn listwallets(state: &AppState) -> Result<Value, RpcError> {
    Ok(json!(state.registry.names()))
}

/// `listwalletdir` - the wallets available on disk, whether or not they are loaded.
///
/// Bitcoin Core's shape (`{"wallets": [{"name": ...}, ...]}`). For zecd this is the fleet's
/// manifest directory: the wallets an operator has provisioned, which is what they reconcile
/// against when a name is missing from `listwallets`. Configured `[wallets.<name>]` entries are
/// listed too - they are equally "on disk available", and omitting them would make the two RPCs
/// disagree for reasons that have nothing to do with the fleet.
///
/// zecd extension: a `warnings` array naming any manifest that could not be read. Those wallets
/// are skipped at startup rather than taking the daemon down, so this is where an operator sees
/// that a file they wrote is not being served - without it, a skipped wallet is indistinguishable
/// from one that was never provisioned. Absent when there are none, so the Core-shaped response
/// is unchanged for a healthy fleet.
pub(crate) fn listwalletdir(state: &AppState) -> Result<Value, RpcError> {
    let mut names: Vec<String> = state.config.wallets.keys().cloned().collect();
    let mut warnings: Vec<String> = Vec::new();
    if let Some(fleet) = &state.fleet {
        match crate::fleet::load_manifests(fleet.manifest_dir()) {
            Ok((members, skipped)) => {
                names.extend(members.into_iter().map(|m| m.name));
                warnings.extend(
                    skipped
                        .into_iter()
                        .map(|s| format!("{}: {}", s.path.display(), s.reason)),
                );
            }
            // A manifest directory the daemon cannot read is an operator-visible problem, but it
            // must not make listing the rest fail - that is exactly when this RPC is being used.
            Err(e) => {
                tracing::warn!("listwalletdir: reading the fleet manifests: {e:#}");
                warnings.push(format!("{}: {e:#}", fleet.manifest_dir().display()));
            }
        }
    }
    names.sort();
    names.dedup();
    let wallets: Vec<Value> = names
        .into_iter()
        .map(|name| json!({ "name": name }))
        .collect();
    let mut out = json!({ "wallets": wallets });
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
    Ok(out)
}

/// `createwallet "wallet_name" ( disable_private_keys blank passphrase avoid_reuse descriptors
/// load_on_startup external_signer )` - onboard a **view wallet** into the fleet, without
/// restarting the daemon.
///
/// zecd's divergence from Bitcoin Core is forced by what a Zcash wallet is: Core creates a wallet
/// that generates its own keys, while a monitored Zcash wallet is defined by a viewing key it is
/// given. So this RPC requires `ufvk` and `birthday` (in the options object, param 8), and every
/// Core flag that would ask for a *spending* wallet is refused rather than ignored - zecd loads at
/// most one wallet with spending keys, and it is not created over the network. `disable_private_keys`
/// is accepted only as `true`, which is what a fleet wallet is.
///
/// The birthday is required for the same reason it is in a manifest: defaulting it would silently
/// choose between a full-chain rescan and a tip-only scan that misses the wallet's funds.
///
/// Returns Core's `{"name": ..., "warning": ...}`.
pub(crate) async fn createwallet(state: &AppState, params: &[Value]) -> Result<Value, RpcError> {
    let name = params
        .first()
        .and_then(|v| v.as_str())
        .ok_or_else(|| RpcError::invalid_parameter("createwallet requires a wallet name"))?
        .to_string();

    // Core's positional flags. Only the ones that describe a watch-only wallet are honoured; the
    // rest are refused, because silently ignoring a request for a spending wallet would hand back
    // a wallet that cannot do what the caller asked for.
    if let Some(v) = params.get(1) {
        if v.as_bool() == Some(false) {
            return Err(RpcError::invalid_parameter(
                "createwallet on zecd creates a watch-only wallet from a viewing key, so \
                 disable_private_keys must be true (or omitted). zecd loads at most one wallet \
                 with spending keys, created offline with `zecd init`.",
            ));
        }
    }
    for (index, flag) in [(3usize, "passphrase"), (7, "external_signer")] {
        if params.get(index).is_some_and(|v| !v.is_null()) {
            return Err(RpcError::invalid_parameter(format!(
                "createwallet does not support {flag}: a fleet wallet holds no spending material"
            )));
        }
    }

    let options = params.get(8).cloned().unwrap_or(Value::Null);
    let ufvk = options
        .get("ufvk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            RpcError::invalid_parameter(
                "createwallet requires a \"ufvk\" in its options object (param 8): a monitored \
                 Zcash wallet is defined by the viewing key it is given",
            )
        })?
        .to_string();
    let birthday = options
        .get("birthday")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            RpcError::invalid_parameter(
                "createwallet requires a \"birthday\" height in its options object (param 8): \
                 defaulting it would either rescan the whole chain or miss the wallet's funds",
            )
        })?;
    let birthday = u32::try_from(birthday)
        .map_err(|_| RpcError::invalid_parameter("birthday is not a block height"))?;

    let fleet = state.fleet.as_ref().ok_or_else(|| {
        RpcError::wallet(
            "no fleet on this node, so view wallets cannot be onboarded. Set [fleet] \
             enabled = true and restart. The fleet is experimental: its manifest format, \
             [fleet] keys and wallet-management RPCs may change in a patch release. (An \
             embedded host may also have been built without a fleet manager.)"
                .to_string(),
        )
    })?;
    let member = crate::wallet::shard::ShardMember {
        name: name.clone(),
        ufvk,
        birthday: zcash_protocol::consensus::BlockHeight::from_u32(birthday),
    };
    fleet
        .onboard(&state.registry, member, true)
        .await
        .map_err(onboard_error)?;
    Ok(json!({
        "name": name,
        // The wallet is served immediately but has not scanned yet, which a caller reading a zero
        // balance a moment later needs to know.
        "warning": "the wallet is loaded; its balance and history are empty until the shard \
                    scans from its birthday",
    }))
}

/// `unloadwallet ( "wallet_name" load_on_startup )` - stop serving a wallet.
///
/// As in Bitcoin Core, this does not delete anything: the wallet's manifest and its account stay
/// where they are, so a restart (or `loadwallet`) serves it again. Its shard also keeps scanning
/// for it - the account is still in that database, and removing it would rewind the shard and
/// re-scan every other wallet in it, which is a far larger action than "stop answering for this
/// name". That is the whole operation: the name leaves the RPC surface and nothing else changes,
/// which is why the response says so in its `warning` rather than leaving a caller to infer that
/// unloading freed some scanning work. Retiring a wallet for good is a different job: remove its
/// manifest, then rebuild the shard to stop scanning its account.
///
/// The arguments are validated **before** the wallet is resolved, so a malformed call answers the
/// same way whichever wallet it names - the rule `getnewaddress` already follows for its
/// `address_type`.
pub(crate) fn unloadwallet(
    state: &AppState,
    params: &[Value],
    routed: Option<&str>,
) -> Result<Value, RpcError> {
    let name = unloadwallet_target(params, routed)?;
    reject_unsupported_load_on_startup(params.get(1))?;
    // Only fleet wallets are unloadable: `loadwallet` restores from the fleet manifests, so
    // unloading a configured `[wallets.<name>]` entry (the spending wallet included) would be
    // irreversible until a restart - and `listwalletdir` would keep calling it loadable.
    if state.config.wallets.contains_key(name) {
        return Err(RpcError::wallet(format!(
            "wallet '{name}' is a configured [wallets.{name}] entry, which stays loaded for the \
             daemon's lifetime; only fleet wallets can be unloaded (to retire it, remove the \
             config entry and restart)"
        )));
    }
    if !state.registry.remove(name) {
        return Err(RpcError::wallet_not_found(format!(
            "Requested wallet does not exist or is not loaded: {name}"
        )));
    }
    Ok(json!({
        "name": name,
        // Core's `warning` is where a caller learns what this call did not do, and here that is
        // most of what "unload" usually implies: the account stays in its shard, which keeps
        // trial-decrypting every block for it, so nothing is freed and nothing is deleted.
        "warning": "the wallet is no longer served; its account stays in its shard and is still \
                    scanned, so unloading frees no scanning work, and a restart or loadwallet \
                    serves this wallet again",
    }))
}

/// Resolve which wallet `unloadwallet` was asked to unload, from its positional argument and the
/// `/wallet/<name>` route.
///
/// Bitcoin Core accepts either and **refuses** the two when they disagree, which is the behavior
/// worth copying: one of them is a client bug, and quietly preferring either can unload a wallet
/// the caller never named. Core's message is reproduced verbatim so a Core-shaped client's error
/// handling matches.
fn unloadwallet_target<'a>(
    params: &'a [Value],
    routed: Option<&'a str>,
) -> Result<&'a str, RpcError> {
    let named = match params.first() {
        // Absent or an explicit null: Core's "take it from the endpoint" spelling.
        None | Some(Value::Null) => None,
        Some(Value::String(name)) => Some(name.as_str()),
        Some(_) => {
            return Err(RpcError::type_error(
                "unloadwallet wallet_name must be a string",
            ))
        }
    };
    match (named, routed) {
        (Some(named), Some(routed)) if named != routed => Err(RpcError::invalid_parameter(
            "RPC endpoint wallet and wallet_name parameter specify different wallets",
        )),
        (Some(name), _) => Ok(name),
        (None, Some(routed)) => Ok(routed),
        (None, None) => Err(RpcError::invalid_parameter(
            "unloadwallet requires a wallet name",
        )),
    }
}

/// Accept `unloadwallet`'s `load_on_startup` only where zecd can honor it.
///
/// The fleet manifest **is** zecd's startup list, and `unloadwallet` deliberately leaves it in
/// place (that is what lets `loadwallet` restore the wallet). So `true` ("keep loading this wallet
/// at startup") is already the truth and costs nothing to accept, while `false` ("stop loading it
/// at startup") is a promise this RPC cannot keep - and silently ignoring it would have the wallet
/// reappear at the next restart of a daemon the operator believes they retired it from. Refusing
/// it names the manifest the operator actually has to remove, and follows `createwallet`, which
/// likewise rejects the Core flags it cannot honor rather than dropping them.
fn reject_unsupported_load_on_startup(value: Option<&Value>) -> Result<(), RpcError> {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(true)) => Ok(()),
        Some(Value::Bool(false)) => Err(RpcError::invalid_parameter(
            "unloadwallet does not support load_on_startup = false: a fleet wallet's manifest is \
             zecd's startup list, and unloading leaves it in place so loadwallet can restore the \
             wallet. Delete the wallet's manifest from the fleet manifest directory to keep it \
             unloaded across restarts (its account stays in its shard either way)",
        )),
        Some(_) => Err(RpcError::type_error(
            "unloadwallet load_on_startup must be a boolean",
        )),
    }
}

/// `loadwallet "filename" ( load_on_startup )` - serve a wallet that is provisioned but not
/// loaded: one added to the manifest directory while the daemon ran, or one `unloadwallet`
/// dropped.
pub(crate) async fn loadwallet(state: &AppState, params: &[Value]) -> Result<Value, RpcError> {
    let name = params
        .first()
        .and_then(|v| v.as_str())
        .ok_or_else(|| RpcError::invalid_parameter("loadwallet requires a wallet name"))?
        .to_string();
    let fleet = state.fleet.as_ref().ok_or_else(|| {
        RpcError::wallet(
            "no fleet on this node, so wallets cannot be loaded at runtime. Set [fleet] \
             enabled = true and restart. The fleet is experimental: its manifest format, \
             [fleet] keys and wallet-management RPCs may change in a patch release. (An \
             embedded host may also have been built without a fleet manager.)"
                .to_string(),
        )
    })?;
    let (members, _skipped) = crate::fleet::load_manifests(fleet.manifest_dir())
        .map_err(|e| RpcError::wallet(format!("reading the fleet manifests: {e:#}")))?;
    // A skipped manifest is not found here, so an unreadable file for this very name surfaces as
    // "no wallet '<name>'" - correct as far as it goes, and `listwalletdir`'s warnings say why.
    let member = members
        .into_iter()
        .find(|m| m.name == name)
        .ok_or_else(|| {
            RpcError::wallet_not_found(format!(
                "no wallet '{name}' in the fleet manifest directory ({}); see listwalletdir",
                fleet.manifest_dir().display()
            ))
        })?;
    // The manifest is already on disk, so this is a load, not a create.
    fleet
        .onboard(&state.registry, member, false)
        .await
        .map_err(onboard_error)?;
    Ok(json!({ "name": name, "warning": "" }))
}

/// Map an onboarding refusal onto Bitcoin Core's error dialect.
fn onboard_error(e: crate::fleet::OnboardError) -> RpcError {
    use crate::fleet::OnboardError;
    match e {
        // Core's `RPC_WALLET_ALREADY_EXISTS` case.
        OnboardError::NameTaken(_) => RpcError::wallet(e.to_string()),
        OnboardError::BadName(_) | OnboardError::BadKey(_) => {
            RpcError::invalid_parameter(e.to_string())
        }
        OnboardError::Failed(_) => RpcError::wallet(e.to_string()),
    }
}

/// `getnewaddress [label] [address_type]` - a fresh diversified unified address for the wallet's
/// account (new diversifier, not a new derivation path).
///
/// zecd is **stateless**: an address label would land in an off-chain side-table the seed can't
/// rebuild, so the optional `label` argument (param 0) must be empty/omitted - a non-empty label
/// is rejected `-8`. The address itself derives from the seed and is unaffected. Param 0 is kept
/// in Bitcoin Core's position so `address_type` stays at param 1.
///
/// `address_type` doubles as a per-call receiver override (zallet's `receiver_types`, expressed as
/// a single string for Bitcoin-RPC conformance):
/// - empty / `"unified"` / `"default"` -> the wallet's configured `default_receivers`,
/// - a single pool name (`"orchard"`, `"sapling"`),
/// - a comma-separated list (`"sapling,orchard"`).
///
/// Every requested receiver must be a pool enabled on the wallet, else `-8`.
pub(crate) async fn getnewaddress(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    // A label has no on-chain source, so zecd (which is stateless) never stores one.
    if opt_str(req, 0).is_some_and(|s| !s.is_empty()) {
        return Err(RpcError::invalid_parameter(
            "labels are not supported (zecd is stateless); call getnewaddress without a label",
        ));
    }
    // Param 1 (address_type): parse the receiver-override *syntax* before resolving the wallet,
    // so an unknown type is a `-5` regardless of which wallet is targeted (and even when no
    // wallet exists). Enablement is wallet-specific and checked once the handle is in hand.
    let raw_type = opt_str(req, 1);
    let request = parse_receiver_tokens(raw_type.as_deref())?;
    let handle = state.registry.get(wallet)?.clone();
    match &request {
        ReceiverRequest::Shielded(set) if !set.is_subset_of(&handle.enabled_pools) => {
            return Err(RpcError::invalid_parameter(format!(
                "address type requests a receiver not enabled on this wallet; enabled pools: {}",
                handle.enabled_pools.display_names()
            )));
        }
        ReceiverRequest::Transparent if !handle.transparent_enabled => {
            return Err(RpcError::invalid_parameter(
                "transparent addresses are not enabled on this wallet; set [pools] transparent = true",
            ));
        }
        _ => {}
    }
    let addr = handle.get_new_address(request).await?;
    Ok(Value::String(addr))
}

/// Parse the `getnewaddress` `address_type` argument into a [`ReceiverRequest`], validating only
/// its syntax (wallet-independent). Returns `Default` for empty / `unified` / `default`,
/// `Transparent` for a bare `transparent`, `Shielded(set)` for an explicit shielded pool or
/// comma-separated list, or a `-5` for an unknown token. Transparent cannot be combined with
/// shielded receivers (zecd hands out one receiver type at a time). Whether the wallet actually
/// enables the requested type is checked by the caller. `zecd derive-address` parses its
/// `--address-type` flag with this same function, so the CLI and the RPC can't drift.
pub(crate) fn parse_receiver_tokens(
    address_type: Option<&str>,
) -> Result<ReceiverRequest, RpcError> {
    use crate::pools::{Receiver, ReceiverParseError, ReceiverSet};
    let Some(raw) = address_type.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(ReceiverRequest::Default);
    };
    if raw.eq_ignore_ascii_case("unified") || raw.eq_ignore_ascii_case("default") {
        return Ok(ReceiverRequest::Default);
    }
    // A bare "transparent" requests a bare t-address (one receiver type at a time).
    if raw.eq_ignore_ascii_case("transparent") {
        return Ok(ReceiverRequest::Transparent);
    }
    let mut pools = Vec::new();
    for token in raw.split(',') {
        let token = token.trim();
        let pool = Receiver::from_config_str(token).map_err(|e| match e {
            // "ironwood" names a pool this build fully supports - it loads an ironwood proving
            // key and reports `pool == "ironwood"` on the caller's own notes - so answering
            // "unknown address type" would contradict what the caller has already seen. What it
            // is not is a receiver, which is what this argument selects, so say that instead.
            ReceiverParseError::Ironwood => RpcError::invalid_address_or_key(e.to_string()),
            ReceiverParseError::UnknownToken(_) => {
                RpcError::invalid_address_or_key(format!("Unknown address type '{token}'"))
            }
        })?;
        if pool.is_transparent() {
            return Err(RpcError::invalid_address_or_key(
                "transparent cannot be combined with shielded receivers; \
                 request \"transparent\" alone for a bare t-address",
            ));
        }
        pools.push(pool);
    }
    let set = ReceiverSet::new(pools)
        .map_err(|e| RpcError::invalid_address_or_key(format!("Invalid address type: {e}")))?;
    Ok(ReceiverRequest::Shielded(set))
}

/// `z_getaddressforaccount account ( ["receiver_type", ...] diversifier_index )` - derive a
/// Unified Address for the wallet's account, in zcashd's syntax.
///
/// zecd differs from zcashd in two deliberate ways:
/// - **One account per wallet:** `account` must be `0` (the wallet's only account). A different
///   in-range account is `-4`; an out-of-range value is `-8`. Select a different wallet via the
///   `/wallet/<name>` path instead.
/// - **One receiver kind per call:** the valid `receiver_type`s are this wallet's enabled
///   shielded pools (`sapling`/`orchard`) or - on a wallet with `[pools] transparent = true` -
///   `p2pkh` **alone**, which derives the *bare* `t1...`/`tm...` address at the requested index
///   (ZIP-316 forbids a transparent-only UA, and zecd never mixes a transparent receiver into a
///   UA it hands out). Mixing `p2pkh` with a shielded pool is `-8`, as are `p2sh` (zecd derives
///   no script addresses), a pool the wallet has not enabled, and any unknown token.
///
/// `receiver_types` empty/omitted uses the wallet's configured default (its `default_receivers`,
/// or a bare transparent address when `[pools] transparent_default` is set - exactly what
/// `getnewaddress` would hand out), and the response echoes what was actually derived.
/// `diversifier_index` omitted picks the next unused index; given, it re-derives the exact
/// address at that index (idempotent for the same receiver set).
///
/// For `p2pkh` the index is the BIP 44 **external child index**, not a shielded diversifier
/// index: it must be below `2^31` (the non-hardened range) and it is subject to the wallet's
/// recovery-horizon policy, exactly as sequential issuance through `getnewaddress` is - deriving
/// at an index beyond `transparent_initial_scan + transparent_gap_limit` warns loudly, or is
/// refused `-4` under `transparent_allow_beyond_recovery_window = false`. The address is exposed
/// by the call, so a payment to it is credited by the block-scan / mempool matcher.
pub(crate) async fn z_getaddressforaccount(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?.clone();

    let account = parse_account_arg(req.param(0))?;
    let request = parse_receiver_types_array(req.param(1), &handle)?;
    let diversifier_index = parse_diversifier_index_arg(req.param(2))?;

    let derived = handle
        .get_address_for_account(request, diversifier_index)
        .await?;

    Ok(json!({
        "account": account,
        "diversifier_index": derived.index,
        "receiver_types": derived.receiver_types,
        "address": derived.address,
    }))
}

/// Parse `z_getaddressforaccount`'s `account` argument. zecd has a single account per wallet, so
/// only `0` is valid: a different but in-range account is a `-4` (it "has not been generated"),
/// while a value outside zcashd's `0..=(2^31)-2` range - or a non-integer - is a `-8`.
fn parse_account_arg(v: Option<&Value>) -> Result<u64, RpcError> {
    let v = v.ok_or_else(|| {
        RpcError::missing_param("z_getaddressforaccount requires an account number")
    })?;
    // `as_i64` yields `None` for non-integers (strings, floats, oversized), all of which fail
    // the range check identically.
    let n = v.as_i64().ok_or_else(|| {
        RpcError::invalid_parameter("Invalid account number, must be 0 <= account <= (2^31)-2.")
    })?;
    if !(0..=((1i64 << 31) - 2)).contains(&n) {
        return Err(RpcError::invalid_parameter(
            "Invalid account number, must be 0 <= account <= (2^31)-2.",
        ));
    }
    if n != 0 {
        return Err(RpcError::wallet(format!(
            "Error: account {n} has not been generated; \
             zecd wallets have a single account (account 0)."
        )));
    }
    Ok(0)
}

/// Parse `z_getaddressforaccount`'s `receiver_types` array into a [`ReceiverRequest`] validated
/// against this wallet. An omitted/empty array is [`ReceiverRequest::Default`] - whatever
/// `getnewaddress` would hand out (the wallet's `default_receivers`, or a bare transparent
/// address under `transparent_default`).
///
/// `p2pkh` (zcashd's transparent token; `transparent` is accepted as a synonym) selects a bare
/// transparent address, and must appear **alone**: ZIP-316 forbids a transparent-only UA and zecd
/// never mixes a transparent receiver into one, so there is no address shape that could carry
/// both. Every other element must name a shielded pool enabled on this wallet. `p2sh` and any
/// unknown token are rejected `-8`, as is `p2pkh` on a wallet that has not enabled transparent
/// receiving.
fn parse_receiver_types_array(
    v: Option<&Value>,
    handle: &WalletHandle,
) -> Result<ReceiverRequest, RpcError> {
    use crate::pools::{Receiver, ReceiverParseError, ReceiverSet};
    let arr = match v {
        None | Some(Value::Null) => return Ok(ReceiverRequest::Default),
        Some(Value::Array(a)) => a,
        Some(_) => {
            return Err(RpcError::invalid_parameter(
                "Invalid parameter, expected receiver_types to be an array of strings",
            ))
        }
    };
    if arr.is_empty() {
        return Ok(ReceiverRequest::Default);
    }
    let mut pools = Vec::with_capacity(arr.len());
    let mut invalid = Vec::new();
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| RpcError::type_error("receiver type must be a string"))?;
        // zcashd names the transparent receiver "p2pkh"; accept zecd's own "transparent" spelling
        // (the `getnewaddress` address_type token) as a synonym.
        if s.eq_ignore_ascii_case("p2pkh") {
            pools.push(Receiver::Transparent);
            continue;
        }
        match Receiver::from_config_str(s) {
            Ok(p) => pools.push(p),
            // A pool that has no receiver of its own is answered rather than lumped in with the
            // unrecognized tokens: there is a right thing to ask for and the error can name it.
            Err(e @ ReceiverParseError::Ironwood) => {
                return Err(RpcError::invalid_parameter(e.to_string()))
            }
            Err(ReceiverParseError::UnknownToken(_)) => invalid.push(s.to_string()),
        }
    }
    if !invalid.is_empty() {
        // "p2sh" and any unknown token land here: zecd derives no script addresses, and the
        // shielded receivers are named by pool.
        let verb = if invalid.len() == 1 {
            "is an invalid receiver type"
        } else {
            "are invalid receiver types"
        };
        return Err(RpcError::invalid_parameter(format!(
            "{} {verb}. Arguments must be \"p2pkh\", \"sapling\" or \"orchard\".",
            invalid.join(", ")
        )));
    }
    if pools.iter().any(|p| p.is_transparent()) {
        if pools.iter().any(|p| !p.is_transparent()) {
            return Err(RpcError::invalid_parameter(
                "p2pkh cannot be combined with a shielded receiver: a transparent receiver is \
                 handed out as a bare t-address (ZIP-316 forbids a transparent-only unified \
                 address, and zecd never mixes a transparent receiver into one). Request \
                 [\"p2pkh\"] alone for a transparent address.",
            ));
        }
        if !handle.transparent_enabled {
            return Err(RpcError::invalid_parameter(
                "transparent addresses are not enabled on this wallet; set [pools] transparent = true",
            ));
        }
        return Ok(ReceiverRequest::Transparent);
    }
    let set = ReceiverSet::new(pools)
        .map_err(|e| RpcError::invalid_parameter(format!("invalid receiver_types: {e}")))?;
    if !set.is_subset_of(&handle.enabled_pools) {
        return Err(RpcError::invalid_parameter(format!(
            "receiver_types requests a pool not enabled on this wallet; enabled pools: {}",
            handle.enabled_pools.display_names()
        )));
    }
    Ok(ReceiverRequest::Shielded(set))
}

/// Parse `z_getaddressforaccount`'s optional `diversifier_index` argument. `None`/null means
/// "next available". A present value must be a non-negative integer within the 11-byte
/// diversifier space; a fractional/negative/non-numeric value is `-8`, and one that exceeds the
/// space is `-8` "too large" (mirroring zcashd/zallet).
fn parse_diversifier_index_arg(v: Option<&Value>) -> Result<Option<DiversifierIndex>, RpcError> {
    let num = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Number(n)) => n,
        Some(_) => {
            return Err(RpcError::invalid_parameter(
                "Invalid diversifier index, must be an unsigned integer.",
            ))
        }
    };
    // Parse the integer literal directly so the full diversifier range (~2^88) is representable,
    // not just u64. A fractional or negative literal fails this parse.
    let parsed: u128 = num.to_string().parse().map_err(|_| {
        RpcError::invalid_parameter("Invalid diversifier index, must be an unsigned integer.")
    })?;
    DiversifierIndex::try_from(parsed)
        .map(Some)
        .map_err(|_| RpcError::invalid_parameter("diversifier index is too large."))
}

/// A confirmations policy bounding both trusted and untrusted depth at `minconf`, clamped to
/// at least 1 (shielded notes can never be spent at 0 confirmations). Shared by the RPC
/// `minconf` arguments ([`minconf_policy`]) and the embedded [`crate::node::Node::send`], so an
/// in-process caller's depth override cannot drift from the wire one's.
pub(crate) fn symmetrical_confirmations(minconf: u32) -> ConfirmationsPolicy {
    ConfirmationsPolicy::new_symmetrical(
        NonZeroU32::new(minconf.max(1)).expect("clamped to >= 1"),
        // cfg(transparent-inputs) arg: an explicit minconf must not loosen transparent spends
        // to 0-conf.
        false,
    )
}

/// Map `getbalance`'s optional `minconf` argument onto a [`ConfirmationsPolicy`]. Omitted
/// (or null) keeps the wallet's configured policy (`[spend]`; ZIP-315 trusted-3/untrusted-10
/// by default) - so the no-argument balance always equals what a send can actually spend.
/// An explicit `minconf` overrides both bounds symmetrically (Bitcoin Core honors `minconf`
/// the same way). Shielded notes can never be spent at 0 confirmations, so `minconf` 0 is
/// served as 1, like Zallet's balance RPCs.
fn minconf_policy(
    v: Option<&Value>,
    default: ConfirmationsPolicy,
) -> Result<ConfirmationsPolicy, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(default),
        Some(v) => match v.as_i64() {
            // Bitcoin Core accepts any integer here; depths below 1 behave like its
            // default of 0, which for shielded notes means the 1-confirmation minimum.
            Some(n) => Ok(symmetrical_confirmations(
                u32::try_from(n.max(1)).unwrap_or(u32::MAX),
            )),
            None => Err(RpcError::type_error("minconf must be a number")),
        },
    }
}

/// Validate `getbalance`'s legacy first argument, which Bitcoin Core requires to be
/// excluded or `"*"` (anything else is `-32 RPC_METHOD_DEPRECATED`).
pub(crate) fn check_balance_dummy(v: Option<&Value>) -> Result<(), RpcError> {
    match v {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if s == "*" => Ok(()),
        Some(Value::String(_)) => Err(RpcError::new(
            crate::error::codes::RPC_METHOD_DEPRECATED,
            "dummy first argument must be excluded or set to \"*\".",
        )),
        Some(_) => Err(RpcError::type_error("dummy must be a string")),
    }
}

/// `getbalance ["*"] [minconf]` - the spendable balance under the wallet's confirmations
/// policy (or an explicit `minconf` override; see [`minconf_policy`]).
pub(crate) fn getbalance(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    check_balance_dummy(req.param(0))?;
    let handle = state.registry.get(wallet)?;
    let policy = minconf_policy(req.param(1), handle.confirmations)?;
    let info = read::balance(
        handle.network,
        &handle.engine_dir,
        handle.account_scope(),
        policy,
    )?;
    Ok(zats_to_value(info.total_spendable))
}

/// `getunconfirmedbalance` - value received but not yet spendable under the wallet's
/// confirmations policy (incoming 0-conf payments surface here via the mempool stream).
pub(crate) fn getunconfirmedbalance(
    state: &AppState,
    wallet: Option<&str>,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?;
    let info = read::balance(
        handle.network,
        &handle.engine_dir,
        handle.account_scope(),
        handle.confirmations,
    )?;
    Ok(zats_to_value(info.pending))
}

/// `getbalances` - the modern (Bitcoin Core 0.19+) balance triple. The legacy `watchonly`
/// object is always omitted: like Bitcoin Core's descriptor wallets, a zecd watch-only
/// (UFVK) wallet reports its funds under `mine` (the addresses are the wallet's own; only
/// signing is impossible).
///
/// `mine.coinbase` is a zecd extension: the portion of `trusted` that is mature transparent
/// coinbase, which the regular send paths can never select (consensus requires a coinbase
/// spend to have an empty `vout`) - it moves only via `z_shieldcoinbase`. A *subset* of
/// `trusted`, not a fourth bucket, so `trusted + untrusted_pending + immature` still totals
/// the wallet exactly as Bitcoin Core clients expect.
pub(crate) fn getbalances(state: &AppState, wallet: Option<&str>) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?;
    let info = read::balance(
        handle.network,
        &handle.engine_dir,
        handle.account_scope(),
        handle.confirmations,
    )?;
    let mut obj = json!({
        "mine": {
            "trusted": zats_to_value(info.total_spendable),
            "untrusted_pending": zats_to_value(info.pending),
            "immature": zats_to_value(info.immature),
            "coinbase": zats_to_value(info.mature_coinbase),
        },
    });
    // `lastprocessedblock` (Bitcoin Core 26+): the block the balances are anchored to -
    // for zecd that is the fully-scanned height, the same anchor as `getblockcount`.
    if let Some(h) = handle.status().fully_scanned {
        if let Ok(Some((hash, _))) = read::block_info_at(&handle.engine_dir, h) {
            obj["lastprocessedblock"] = json!({ "hash": hash, "height": h });
        }
    }
    Ok(obj)
}

/// `getwalletinfo` - wallet metadata and balances; `scanning` reports sync progress and
/// `unlocked_until` appears only for passphrase-encrypted wallets, like Bitcoin Core.
pub(crate) fn getwalletinfo(state: &AppState, wallet: Option<&str>) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?;
    let info = read::balance(
        handle.network,
        &handle.engine_dir,
        handle.account_scope(),
        handle.confirmations,
    )?;
    let txcount = read::tx_count(&handle.engine_dir, handle.account_scope()).unwrap_or(0);
    let st = handle.status();
    // `scanning` stays truthy while a transaction-enhancement backlog drains, not just during the
    // block scan: the wallet has reached the tip but is still backfilling memos/full tx data, so it
    // isn't yet serving complete history. `progress` is the height-based block-scan ratio
    // (fully-scanned height over the birthday..tip range - honest for the whole scan, unlike the
    // note-weighted upstream ratio it replaced, which read 1.0 from the start of a restore); it
    // holds at 1.0 through the enhancement drain, whose backlog is an open-ended count surfaced on
    // `/status` and factored into readiness rather than squeezed into this [0,1] field. Matches
    // Bitcoin Core's shape (an object while scanning, `false` when idle).
    // `pending_enhancements` is a zecd extension inside Core's object: the enhancement backlog
    // is open-ended work that `progress` (a [0,1] block-scan ratio) cannot express, and until
    // now the count existed only on the health server's `/status` - unreachable for a
    // `default-features = false` embedder, and for anyone driving zecd purely over JSON-RPC. It
    // is the difference between "scanned to the tip" and "serving complete history", since a
    // scanned-but-unenhanced output still has a NULL memo.
    let scanning = if st.scanning || st.pending_enhancements > 0 {
        json!({
            "duration": 0,
            "progress": st.scan_progress,
            "pending_enhancements": st.pending_enhancements,
        })
    } else {
        Value::Bool(false)
    };
    let mut obj = json!({
        "walletname": handle.name,
        "walletversion": 169900,
        "format": "sqlite",
        "balance": zats_to_value(info.total_spendable),
        "unconfirmed_balance": zats_to_value(info.pending),
        "immature_balance": zats_to_value(info.immature),
        "txcount": txcount,
        "keypoolsize": 1,
        "keypoolsize_hd_internal": 0,
        "paytxfee": zats_to_value(0),
        // False for a watch-only wallet (imported UFVK) - Bitcoin Core's signal for
        // "this wallet cannot sign" (`disable_private_keys` wallets report the same).
        "private_keys_enabled": !st.watch_only,
        "avoid_reuse": false,
        "scanning": scanning,
        // zecd extension, and deliberately **top-level rather than inside `scanning`**: that
        // object is Core's, and it is the literal `false` once the wallet is idle - which is
        // exactly the moment a consumer following wallet history as a log is ready to advance
        // its cursor, and therefore exactly when it needs this. Nesting it there made the
        // field unreachable at the only time it matters. Null when not currently determinable
        // (see `SyncStatus::enhanced_through`), which a consumer must read as "hold the
        // cursor", never as "everything is enhanced".
        "enhanced_through": st.enhanced_through,
        "descriptors": false
    });
    // Only present for passphrase-encrypted wallets (matches Bitcoin Core): the unix time the
    // wallet auto-relocks, or 0 if currently locked.
    if st.encrypted {
        obj["unlocked_until"] = json!(st.unlocked_until.unwrap_or(0));
    }
    // zecd extension: `[sync] fetch_memos`. Emitted only when it is off, so the default
    // wallet's response shape is unchanged (Bitcoin Core conformance) and its presence alone is
    // the signal. A consumer that reads memos asserts on this at startup rather than inferring
    // the wallet's kind from memo fields that are simply absent - which is indistinguishable
    // from a history that genuinely carries no memos.
    if !handle.fetch_memos {
        obj["fetch_memos"] = json!(false);
    }
    // zecd extension, same only-when-it-applies convention: why this wallet will never get an
    // account. Only a fleet member whose import was refused has one, and without it such a
    // wallet is a healthy-looking zero balance forever. `waitforsync` carries the same field
    // beside `imported`, which is where a caller polling for readiness meets it.
    if let Some(reason) = st.import_errors.get(&handle.name) {
        obj["import_error"] = json!(reason);
    }
    // zecd extension: surface the transparent receiving configuration so an operator can audit
    // restore coverage (the `gap_limit` is how far past the last funded address a stateless
    // restore rescans the address index). Present only when transparent receiving is enabled, so
    // a shielded-only wallet's response shape is unchanged (Bitcoin Core conformance).
    if handle.transparent_enabled {
        let mut transparent = json!({
            "enabled": true,
            "default": handle.transparent_default,
            "gap_limit": handle.transparent_gap_limit,
            // Mature coinbase value awaiting `z_shieldcoinbase` - a subset of `balance` that
            // no regular send can select (the same number as `getbalances.mine.coinbase`).
            "coinbase_balance": zats_to_value(info.mature_coinbase),
            // The bound a from-seed restore recovers within: `gap_limit` past the restore floor
            // (the larger of `transparent_initial_scan` and the account default address's
            // frontier - the exposure every restore of the seed re-derives at creation). It does
            // not move when addresses are merely issued. See the two-window note in the project docs.
            "recovery_horizon": st.transparent_recovery_horizon,
        });
        // The BIP-44 lookahead window the running wallet is currently scanning *ahead of* its
        // recorded addresses. Both bounds are INCLUSIVE. Anchored on address *exposure* (the
        // last index handed out or funded, or the `transparent_initial_scan` floor), so it
        // follows issuance and can legitimately run past `recovery_horizon`.
        //
        // NB this is the lookahead only: every address with a database row is matched too,
        // including indices below `lookahead_from`. So these bounds describe the forward reach,
        // not the whole matched set.
        //
        // `restorable` answers the question an operator actually has - would these addresses
        // survive a from-seed restore? - so nobody has to compare two integers correctly to get
        // a safety-critical answer right. False means the wallet is currently crediting
        // addresses a restore of the same seed would not rediscover (see
        // `transparent_allow_beyond_recovery_window`). Absent until the matcher is first built,
        // and the window is omitted entirely when the gap limit is 0 (no lookahead at all).
        if let Some(from) = st.transparent_frontier {
            transparent["lookahead_from"] = json!(from);
            if handle.transparent_gap_limit > 0 {
                let through = from
                    .saturating_add(handle.transparent_gap_limit)
                    .saturating_sub(1);
                transparent["lookahead_through"] = json!(through);
                // The unrecoverable band opens exactly when an address has been *exposed at or
                // beyond* the recovery horizon - the same condition `getnewaddress` refuses on
                // when `transparent_allow_beyond_recovery_window` is false. `lookahead_from` is
                // `highest exposed + 1`, so that is `lookahead_from > recovery_horizon`.
                //
                // NB not `lookahead_through < horizon`: account creation exposes the default
                // address (index 0 for about half of all seeds, higher for the rest - the
                // horizon's restore-floor anchor accounts for it either way), so a healthy fresh
                // wallet already sits at `lookahead_from = default index + 1` with its lookahead
                // ending a full gap past that, which would make that comparison report false on
                // the default happy path. The frontier, not the window's far edge, is what
                // issuance moves.
                if let Some(horizon) = st.transparent_recovery_horizon {
                    transparent["restorable"] = json!(from <= horizon);
                }
            }
        }
        // Initial-sync progress (pre-exposing `transparent_initial_scan` external addresses),
        // so an operator can poll the fill rather than scrape the log. Present only while the
        // wallet is/was pre-exposing this process; absent when the depth is 0.
        if let Some((exposed, total)) = st.transparent_preexpose {
            transparent["initial_sync"] = json!({
                "exposed": exposed,
                "total": total,
                "complete": exposed >= total,
            });
        }
        obj["transparent"] = transparent;
    }
    Ok(obj)
}

/// `getaddressinfo <address>` - ownership/validity details for an address; see
/// [`addressinfo_json`] for the response contract.
pub(crate) fn getaddressinfo(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let addr = req.require_str(0, "getaddressinfo requires an address")?;
    let handle = state.registry.get(wallet)?;
    let v = crate::address::validate(&handle.network, addr);
    // For a unified address, surface whether all its receivers belong to this wallet at one
    // diversifier index (`receivers_consistent`): `Some(false)` flags a hand-spliced UA - receivers
    // from different indices, or one of ours mixed with a stranger's - which can never be an address
    // this wallet issued. `None` (foreign or single-receiver) omits the field. This is informational
    // here; the consuming RPCs (getreceivedbyaddress/z_sendmany) reject the spliced case outright.
    let receivers_consistent = if v.is_valid {
        read::classify_unified_receivers(
            handle.network,
            &handle.engine_dir,
            handle.account_scope(),
            addr,
        )
        .consistent_flag()
    } else {
        None
    };
    let ismine = v.is_valid
        && read::is_mine(
            handle.network,
            &handle.engine_dir,
            handle.account_scope(),
            addr,
        );
    // For a transparent address the wallet derived, surface where it sits in the BIP 44 chain.
    // `getnewaddress "" "transparent"` returns a bare string (Bitcoin Core's contract) and zecd
    // keeps no off-chain issuance log, so this is how a caller learns which index it was handed -
    // and how an operator reconciles an issued range against `z_getaddressforaccount`.
    let derivation = if ismine {
        read::transparent_derivation(
            handle.network,
            &handle.engine_dir,
            handle.account_scope(),
            addr,
        )
    } else {
        None
    };
    // For an own *shielded* address, the same read-back: its diversifier index and scope,
    // recovered from the account's viewing key (one diversifier decrypt, no index search). This
    // is the shielded half of `address_index`, and what lets a caller resolve any address
    // history reports back to the index it stored at issuance.
    let shielded_index = if ismine && derivation.is_none() {
        read::diversifier_index_of(
            handle.network,
            &handle.engine_dir,
            handle.account_scope(),
            addr,
        )
        .map(|(index, _scope)| u128::from(index))
    } else {
        None
    };
    addressinfo_json(
        v,
        addr,
        ismine,
        receivers_consistent,
        derivation.map(|d| (d, handle.network)),
        shielded_index,
    )
}

/// `z_validateaddress "address"` - zcashd's shielded-address validator.
///
/// zcashd's version answers only for shielded addresses and reports a valid t-address as
/// `isvalid: false`. zecd's `validateaddress` already validates every address kind, and
/// answering "invalid" about an address the wallet will happily pay is worse than the
/// divergence, so this accepts all of them and names which in `address_type`. Callers that need
/// zcashd's narrower behaviour can branch on that field.
///
/// The reason this exists separately from `validateaddress` is `ismine`: zcashd-lineage tooling
/// uses `z_validateaddress` to decide whether an address is the wallet's own before a self-send
/// or a consolidation. `validateaddress` deliberately carries no ownership signal (validity and
/// ownership are split between it and `getaddressinfo`), so a port has nowhere to ask.
///
/// The wallet is resolved strictly, unlike `validateaddress`'s best-effort lookup: an `ismine`
/// of `false` must mean "not this wallet's", never "there was no wallet to ask".
pub(crate) fn z_validateaddress(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let addr = req.require_str(0, "z_validateaddress requires an address")?;
    let handle = state.registry.get(wallet)?;
    let decoded = crate::address::decode_on_network(&handle.network, addr);
    let ismine = decoded.is_some()
        && read::is_mine(
            handle.network,
            &handle.engine_dir,
            handle.account_scope(),
            addr,
        );
    Ok(z_validateaddress_json(decoded.as_ref(), addr, ismine))
}

/// `z_listunifiedreceivers "unified_address"` - zcashd's shape: the address taken apart into its
/// receivers, one field per receiver present (`p2pkh`/`p2sh`/`sapling`/`orchard`), each
/// re-encoded on its own. The Orchard receiver comes back as a single-receiver Unified Address,
/// since Orchard has no bare encoding.
///
/// This exists because history names each output by the receiver it actually paid (see
/// `display_address`), so a consumer holding a multi-receiver address it handed out needs
/// exactly these strings to match a history entry back to it - and had no way to get them from
/// zecd, short of implementing ZIP 316 parsing itself. Pure and key-free: any valid unified
/// address on this network is taken apart, owned or not, so an integrator can also use it on
/// addresses it is about to pay. An undecodable or wrong-network address is `-5`; a valid
/// address of another kind is `-8`, since a bare address is already its one receiver.
pub(crate) fn z_listunifiedreceivers(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let addr = req.require_str(0, "z_listunifiedreceivers requires a unified address")?;
    let handle = state.registry.get(wallet)?;
    let Some(decoded) = crate::address::decode_on_network(&handle.network, addr) else {
        return Err(RpcError::invalid_address_or_key(format!(
            "Invalid Zcash address: {addr}"
        )));
    };
    let zcash_keys::address::Address::Unified(ua) = decoded else {
        return Err(RpcError::invalid_parameter(format!(
            "{addr} is not a unified address (its kind is {})",
            crate::address::address_type_of(&decoded)
        )));
    };
    let mut out = serde_json::Map::new();
    for (kind, encoded) in crate::address::unified_receivers(&handle.network, &ua) {
        out.insert(kind.to_string(), json!(encoded));
    }
    Ok(Value::Object(out))
}

/// Build the `z_validateaddress` response. `decoded` is `None` for an address that does not
/// parse or belongs to another network, which is `isvalid: false` and nothing else - the same
/// shape `validateaddress` uses, and zcashd's.
fn z_validateaddress_json(
    decoded: Option<&zcash_keys::address::Address>,
    addr: &str,
    ismine: bool,
) -> Value {
    let Some(decoded) = decoded else {
        return json!({ "isvalid": false });
    };
    let mut out = json!({
        "isvalid": true,
        "address": addr,
        "address_type": crate::address::address_type_of(decoded),
        "ismine": ismine,
    });
    // zcashd reports a unified address's receivers; the names are its own vocabulary, in which
    // a transparent receiver is `p2pkh`. Only unified addresses carry a receiver list - for the
    // bare encodings the address kind already is the receiver.
    if matches!(decoded, zcash_keys::address::Address::Unified(_)) {
        out["receivers"] = json!(crate::address::zcashd_receiver_types_of(decoded));
    }
    out
}

/// Build the `getaddressinfo` response. Bitcoin Core throws `-5 Invalid address` for an
/// undecodable address (`isvalid` belongs to `validateaddress`, not this method).
///
/// `derivation` carries the BIP 44 path of an own **transparent** address (with the network the
/// path's coin type comes from); it is `None` for shielded addresses, foreign ones, and imported
/// keys without derivation metadata, and the derivation fields are then omitted entirely.
/// `shielded_index` is the counterpart for an own **shielded** address: its diversifier index.
/// Both kinds report `diversifier_index`, so a caller has one field to read whatever the
/// address kind; the BIP 44 fields (`hdkeypath`/`ischange`/`address_index`) stay transparent-only.
fn addressinfo_json(
    v: crate::address::Validation,
    addr: &str,
    ismine: bool,
    receivers_consistent: Option<bool>,
    derivation: Option<(read::TransparentDerivation, crate::network::ZNetwork)>,
    shielded_index: Option<u128>,
) -> Result<Value, RpcError> {
    if !v.is_valid {
        return Err(RpcError::invalid_address_or_key("Invalid address"));
    }
    let mut out = json!({
        "address": addr,
        // Real scriptPubKey for transparent addresses; shielded addresses have no script
        // form, so the field stays empty (same convention as validateaddress).
        "scriptPubKey": v.script_pub_key.unwrap_or_default(),
        "ismine": ismine,
        // Core: "If we know how to spend coins sent to this address, ignoring the possible
        // lack of private keys" - so a watch-only (UFVK) wallet's own addresses are solvable
        // too; the wallet-level signal is getwalletinfo.private_keys_enabled.
        "solvable": ismine,
        // "(DEPRECATED) Always false" in Bitcoin Core master: per-address watch-only died
        // with legacy wallets (descriptor wallets are watch-only per wallet, like zecd).
        "iswatchonly": false,
        "isscript": v.is_script,
        "iswitness": false,
        // Extension fields (a deliberate divergence from bitcoind): which pools this address can
        // receive into. Mirrors validateaddress - `isvalid_orchard` plus the full `receiver_types`
        // list (`transparent`/`sapling`/`orchard`), so a client sees what a `u1...` carries.
        "isvalid_orchard": v.is_orchard,
        "receiver_types": v.receiver_types,
        // zecd is stateless and keeps no address labels; the field is retained empty for
        // Bitcoin Core shape conformance.
        "labels": Vec::<String>::new(),
    });
    // Extension field: only present for a unified address whose receiver consistency is
    // computable against this wallet's keys (omitted for foreign or single-receiver addresses).
    if let Some(consistent) = receivers_consistent {
        out["receivers_consistent"] = json!(consistent);
    }
    // Derivation of an own transparent address. `hdkeypath` and `ischange` are Bitcoin Core's
    // fields; `address_index` is a zecd extension naming the BIP 44 child index on its own, which
    // is what `z_getaddressforaccount 0 ["p2pkh"] <index>` takes and what an exchange reconciles
    // its issued range against. All three are omitted for anything without a derivation path.
    if let Some((d, network)) = derivation {
        if let Some(path) = d.hd_keypath(network) {
            out["hdkeypath"] = json!(path);
        }
        out["ischange"] = json!(d.is_change());
        out["address_index"] = json!(d.address_index);
        // The transparent child index *is* the diversifier index (ZIP 32 reuses it as the BIP
        // 44 child), reported under the uniform name too so a caller need not branch on kind.
        out["diversifier_index"] = json!(d.address_index);
    }
    // An own shielded address: the index history reports for receipts on it. Nothing else -
    // `ischange` stays a transparent-derivation field (a shielded change address is never
    // handed out, never shown in history, and so never reaches this RPC), so the documented
    // "absent for shielded" shape of the three BIP 44 fields holds.
    if let Some(index) = shielded_index {
        out["diversifier_index"] = json!(index);
    }
    Ok(out)
}

/// The per-output categories. A normal receive or send is one entry; a self-transfer (paid
/// from the account back to one of its own addresses) is Bitcoin Core's send + receive
/// pair, so consolidations and own-address test payments show up in history. Change stays
/// skipped (callers filter it before asking).
fn output_categories(from_account: bool, to_account: bool) -> &'static [&'static str] {
    match (from_account, to_account) {
        (false, true) => &["receive"],
        (true, false) => &["send"],
        (true, true) => &["send", "receive"],
        (false, false) => &[],
    }
}

/// Per-transaction confirmation count: -1 for an expired unmined tx (it can never confirm;
/// Bitcoin Core's "conflicted" signal, so pollers terminate), else anchored to the wallet's
/// fully-scanned height.
fn tx_confirmations(st: &SyncStatus, tx: &read::TxRecord) -> i64 {
    if tx.expired_unmined {
        -1
    } else {
        st.confirmations(tx.mined_height)
    }
}

/// The `time`/`timereceived` of a wallet transaction: the block time once mined, else when the
/// wallet first saw it (the actor's transient in-memory first-seen map, populated by the mempool
/// stream) or created it (librustzcash's `created` column, set for wallet-authored sends). Bitcoin
/// Core's `GetTxTime` / `nTimeReceived` analog. The first-seen time is never persisted (zecd is
/// stateless); after a restart an unmined foreign tx falls back to 0 until the mempool stream
/// re-observes it or it mines.
fn tx_time(tx: &read::TxRecord, first_seen: Option<i64>) -> i64 {
    tx.block_time
        .or(first_seen)
        .or(tx.created_time)
        .unwrap_or(0)
}

/// Append Bitcoin Core's `WalletTxToJSON` block/time fields, shared by `listtransactions`
/// entries, `listsinceblock`, and `gettransaction`:
/// - mined txs carry `blockhash`/`blockheight`/`blockindex`/`blocktime` (hash/index omitted
///   in the rare case the wallet hasn't scanned the block);
/// - unmined txs carry `trusted` instead, like Bitcoin Core: trusted iff the wallet authored
///   the tx (it spends our notes) and it can still be mined;
/// - `walletconflicts` is always present (zecd tracks no conflict set, so it is empty);
/// - `time`/`timereceived` from [`tx_time`].
fn push_wallet_tx_fields(entry: &mut Value, tx: &read::TxRecord, time: i64) {
    let obj = entry.as_object_mut().expect("entry is a JSON object");
    if let Some(h) = tx.mined_height {
        if let Some(hash) = &tx.block_hash {
            obj.insert("blockhash".into(), json!(hash));
        }
        obj.insert("blockheight".into(), json!(h));
        if let Some(i) = tx.tx_index {
            obj.insert("blockindex".into(), json!(i));
        }
        if let Some(t) = tx.block_time {
            obj.insert("blocktime".into(), json!(t));
        }
    } else {
        obj.insert(
            "trusted".into(),
            json!(!tx.expired_unmined && tx.account_balance_delta < 0),
        );
    }
    obj.insert("walletconflicts".into(), json!([]));
    obj.insert("time".into(), json!(time));
    obj.insert("timereceived".into(), json!(time));
}

/// Append an output's shielded memo as extension fields beyond Bitcoin Core's set, using
/// zcashd's `z_viewtransaction` names: `memo` is the raw stored bytes in hex, `memoStr` the
/// decoded text for ZIP-302 text memos.
///
/// **`memo` is emitted from the raw bytes and is never gated on the ZIP-302 parse succeeding**,
/// only `memoStr` is. The two are different questions: a memo whose lead byte is at or below
/// `0xF4` is *declared* to be UTF-8 text, but nothing on the consensus side enforces that, so a
/// protocol embedding arbitrary bytes in that lead-byte space produces a memo that fails
/// `Memo::try_from` while still being perfectly good data the wallet stored. Gating the hex
/// field on the parse dropped those memos from the response entirely - no `memo`, no `memoStr`,
/// and no error - which is silent data loss for the caller and indistinguishable from an output
/// that carried no memo at all.
///
/// The one memo still dropped is the canonical **empty** memo (`0xF6` followed by zeros), which
/// every shielded output without a memo carries: emitting 1024 hex characters of padding on
/// every such entry is noise, and its absence is unambiguous. NB that makes an absent `memo`
/// field mean "empty memo", never "unparseable memo".
fn push_memo_fields(entry: &mut Value, memo: Option<&[u8]>) {
    let Some(bytes) = memo else { return };
    // Parse for two purposes only: recognizing the empty memo, and decoding `memoStr`. A parse
    // failure leaves `parsed` as `None` and the raw bytes are still reported below.
    let parsed = MemoBytes::from_bytes(bytes)
        .ok()
        .and_then(|mb| Memo::try_from(&mb).ok());
    if matches!(parsed, Some(Memo::Empty)) {
        return;
    }
    let obj = entry.as_object_mut().expect("entry is a JSON object");
    obj.insert("memo".into(), json!(hex::encode(bytes)));
    if let Some(Memo::Text(text)) = &parsed {
        obj.insert("memoStr".into(), json!(&**text));
    }
}

/// The address to display for one output. For an outgoing external recipient (`to_account` is
/// `None`) we reduce the recorded recipient to the single on-chain receiver actually paid in
/// this output's pool (`address::single_receiver_for_pool`), so history is identical on the
/// instance that authored the send and after a restore-from-seed - where only the paid
/// receiver, never the full UA the caller typed, is recoverable from chain. (This is the
/// history-display half of zecd's stateless design: the cached recipient UA is off-chain state.)
/// Received and self-transfer outputs (`to_account` is `Some`) keep their recorded address (the
/// wallet's own, already single-receiver under the default Orchard-only `default_receivers`).
fn display_address(network: &crate::network::ZNetwork, out: &read::TxOutputRecord) -> String {
    let Some(addr) = out.to_address.as_deref() else {
        return String::new();
    };
    if let Some(single) = crate::address::single_receiver_for_pool(network, addr, out.pool) {
        return single;
    }
    addr.to_string()
}

/// Build the `listtransactions`-shaped entries for one wallet transaction: one entry per
/// non-change, non-internal output, sends negative (Bitcoin Core's sign convention).
/// `label_filter` of `Some(l)` keeps only entries whose (always-empty, since zecd is stateless)
/// label equals `l` - so any non-`""` filter matches nothing. Shared by `listtransactions` and
/// `listsinceblock`.
///
/// Like Bitcoin Core, every output of a transaction the wallet spent in is a `send` at its full
/// value, even when other parties' inputs funded most of it, so these entries do not sum to
/// what the wallet spent. `fee` is omitted when an input's value is unknown. docs/OPERATIONS.md
/// ("Reading history") explains how to account for such transactions.
fn tx_entries(
    network: &crate::network::ZNetwork,
    tx: &read::TxRecord,
    confirmations: i64,
    time: i64,
    label_filter: Option<&str>,
) -> Vec<Value> {
    let mut entries = Vec::new();
    for out in &tx.outputs {
        if out.is_internal_change() {
            continue;
        }
        let categories = output_categories(out.from_account.is_some(), out.to_account.is_some());
        let address = display_address(network, out);
        // zecd is stateless and keeps no address labels; the field stays empty for Core shape
        // conformance, and a label filter for anything other than "" therefore matches nothing.
        if label_filter.is_some_and(|f| !f.is_empty()) {
            continue;
        }
        for category in categories {
            let amount = if *category == "send" {
                -out.value
            } else {
                out.value
            };
            let mut entry = json!({
                "address": address,
                "category": category,
                "amount": signed_zats_to_value(amount),
                "label": "",
                "vout": out.output_index,
                // zecd extension. `vout` is the output index *within its pool's bundle*, not a
                // transparent outpoint index, so on a transaction with outputs in more than one
                // pool `(txid, vout)` does not identify an output - which is exactly the key a
                // consumer following `listsinceblock` as an incremental cursor would reach for.
                // `(txid, pool, vout)` does. Additive, like `listunspent.pool`.
                "pool": pool_name(out.pool),
                "confirmations": confirmations,
                "txid": tx.txid_hex,
                "bip125-replaceable": "no",
            });
            // zecd extension, `receive` entries only: the diversifier index of the own address
            // this output landed on. Keyed on the category, not on `to_account`, so the send
            // half of a self-transfer pair stays index-free like every other send. Read from the address row the note links to, so it costs
            // nothing and is identical after a from-seed restore. It is the stateless identity
            // every encoding of an address shares - a consumer that stored the index at issuance
            // (`z_getaddressforaccount` returns it, `getaddressinfo` reads it back) matches
            // receipts by integer with no address parsing at all.
            if *category == "receive" {
                if let Some(index) = out.diversifier_index {
                    entry["diversifier_index"] = json!(index);
                }
            }
            if *category == "send" {
                // Bitcoin Core carries `abandoned` on send entries only.
                entry["abandoned"] = json!(tx.expired_unmined);
                if let Some(fee) = tx.fee_paid {
                    entry["fee"] = signed_zats_to_value(-(fee as i64));
                }
            }
            push_memo_fields(&mut entry, out.memo.as_deref());
            push_wallet_tx_fields(&mut entry, tx, time);
            entries.push(entry);
        }
    }
    entries
}

/// True when the wallet funded (sent) this transaction. librustzcash records a `fee_paid` for
/// *every* fully-shielded tx - including pure receives, where it derives the fee from the public
/// value balance even though the wallet never paid it - so `fee_paid.is_some()` is NOT a "we paid
/// it" signal. The balance delta is: a send nets negative (it loses at least the fee), a pure
/// receive nets positive. This mirrors the `trusted` heuristic in [`push_wallet_tx_fields`].
fn wallet_funded_tx(account_balance_delta: i64) -> bool {
    account_balance_delta < 0
}

/// Bitcoin Core's `gettransaction.amount` excludes the fee (reported separately in `fee`):
/// for a wallet-funded tx the balance delta is -(payments + fee), so add the fee back. For a
/// pure receive the balance delta is already the received amount and must be reported as-is -
/// librustzcash still attaches a `fee_paid` to it (derived from the public value balance), but
/// the wallet never paid that fee, so adding it back would over-report the deposit by the fee.
/// A self-transfer nets to just the fee, so it reports 0.
///
/// With no `fee_paid` (typically because another party contributed an input the wallet cannot
/// value), this is the bare balance delta. Core differs here: it reports
/// `net - (outputs - wallet_inputs)`, charging the other parties' contribution to this wallet.
fn gettransaction_amount(account_balance_delta: i64, fee_paid: Option<u64>) -> i64 {
    if wallet_funded_tx(account_balance_delta) {
        account_balance_delta + fee_paid.unwrap_or(0) as i64
    } else {
        account_balance_delta
    }
}

/// One page of history: the pagination window plus the optional mined-height range restricting
/// which transactions are eligible for it.
///
/// The range bounds are `read::TxQuery`'s, so they carry its semantics: `start_height` is
/// inclusive, `end_height` exclusive, and unmined transactions are included only while
/// `end_height` is `None` (zcashd's predicate - an open-ended range keeps them, an upper bound
/// drops them, since an unmined transaction has no height to compare).
#[derive(Debug, Clone, Copy, Default)]
struct HistoryPage {
    from: usize,
    count: usize,
    start_height: Option<u32>,
    end_height: Option<u32>,
}

/// The most recent `count` history entries after skipping `from`, in oldest-to-newest order,
/// shared by `listtransactions` and `z_listtransactions`. Rather than expanding the whole
/// wallet then slicing the tail, fetch transactions newest-first in growing pages and expand
/// only as many as the window needs (zcashd's "iterate backwards until `count + from` items"
/// done in SQL).
///
/// `expand` maps one transaction to its entries in natural (within-tx) order; each tx's
/// entries are pushed reversed so that, after a final reverse of the accumulated
/// newest-first list, the original within-tx order is restored - matching the build-all-then-
/// slice output exactly.
///
/// `omit_memos` is the caller's `!handle.fetch_memos` - see [`read::TxQuery::omit_memos`] for
/// why the suppression lives in the read layer rather than in `expand`.
fn paginate_history(
    wallet_dir: &std::path::Path,
    scope: read::AccountScope,
    page: HistoryPage,
    omit_memos: bool,
    expand: impl Fn(&read::TxRecord) -> Vec<Value>,
) -> Result<Vec<Value>, RpcError> {
    let HistoryPage {
        from,
        count,
        start_height,
        end_height,
    } = page;
    let want = from.saturating_add(count);
    // Grow the transaction page until the window is covered or the wallet is exhausted. Once a
    // page returns fewer txs than requested there are no more, so the doubling is bounded by
    // the wallet size. We over-fetch transactions (not entries): a tx may expand to several
    // entries, so a page of N txs yields >= N entries - enough once N txs cover the window.
    let mut limit: u32 = (want.max(1)).min(u32::MAX as usize) as u32;
    loop {
        let query = read::TxQuery {
            start_height,
            end_height,
            offset: 0,
            limit: Some(limit),
            newest_first: true,
            omit_memos,
        };
        let txs = read::query_transactions(wallet_dir, scope, &query)?;
        let full_page = txs.len() as u32 >= limit;
        let entries = window_history_from_txs(&txs, from, count, &expand);
        // The window is fully covered when either we produced exactly the requested count, or
        // there are no more transactions to fetch (a non-full page is the whole tail).
        if entries.len() >= count || !full_page {
            return Ok(entries);
        }
        // More transactions may exist and the window isn't covered yet; double the page,
        // saturating at u32::MAX (the next pass then sees a non-full page and returns).
        match limit.checked_mul(2) {
            Some(next) => limit = next,
            None => {
                if limit == u32::MAX {
                    return Ok(entries);
                }
                limit = u32::MAX;
            }
        }
    }
}

/// The pure windowing core of [`paginate_history`]: given transactions in newest-first order
/// (a superset of the window suffices), expand each - pushing its entries reversed - to build
/// the newest-first entry list, then take the `[from, from+count)` slice and reverse it back
/// to oldest-first. Equivalent to the old "expand all oldest-first, then return the
/// `count`-long tail after skipping `from`", but without materializing the whole history.
fn window_history_from_txs(
    newest_first_txs: &[read::TxRecord],
    from: usize,
    count: usize,
    expand: impl Fn(&read::TxRecord) -> Vec<Value>,
) -> Vec<Value> {
    let want = from.saturating_add(count);
    let mut entries: Vec<Value> = Vec::new();
    for tx in newest_first_txs {
        let mut tx_entries = expand(tx);
        tx_entries.reverse();
        entries.extend(tx_entries);
        // Short-circuit once enough newest-first entries to satisfy the window are in hand.
        if entries.len() >= want {
            break;
        }
    }
    let start = from.min(entries.len());
    let end = want.min(entries.len());
    let mut window = entries[start..end].to_vec();
    window.reverse();
    window
}

/// Parse an optional block-height positional argument, with Bitcoin Core's argument taxonomy: a
/// non-integer is a type error (-3) and a value outside the representable height range - which
/// includes every negative number - is `-8`. Omitted or null means "no bound".
fn height_param(req: &RpcRequest, i: usize, name: &str) -> Result<Option<u32>, RpcError> {
    match req.param(i).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => {
            let n = v
                .as_i64()
                .ok_or_else(|| RpcError::type_error(format!("{name} must be a number")))?;
            u32::try_from(n)
                .map(Some)
                .map_err(|_| RpcError::invalid_parameter(format!("{name} out of range")))
        }
    }
}

/// Parse `listtransactions`/`z_listtransactions`'s `count` and `from` positional args with
/// Bitcoin Core's strictness: a negative value is `-8`, a non-integer is `-3`.
fn count_from_params(
    req: &RpcRequest,
    count_i: usize,
    from_i: usize,
) -> Result<(usize, usize), RpcError> {
    let count = match req.param(count_i).filter(|v| !v.is_null()) {
        None => 10,
        Some(v) => match v.as_i64() {
            Some(n) if n >= 0 => n as usize,
            Some(_) => return Err(RpcError::invalid_parameter("Negative count")),
            None => return Err(RpcError::type_error("count must be a number")),
        },
    };
    let from = match req.param(from_i).filter(|v| !v.is_null()) {
        None => 0,
        Some(v) => match v.as_i64() {
            Some(n) if n >= 0 => n as usize,
            Some(_) => return Err(RpcError::invalid_parameter("Negative from")),
            None => return Err(RpcError::type_error("from must be a number")),
        },
    };
    Ok((count, from))
}

/// `listtransactions [label] [count] [from]` - the most recent wallet history entries, one
/// per non-change output (see [`tx_entries`] for the entry shape and sign conventions).
pub(crate) fn listtransactions(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    // Param 0 is the label filter: "*" (or omitted/null) means all transactions; any other
    // string returns only entries carrying exactly that label (Bitcoin Core semantics).
    let label_filter = req
        .param(0)
        .and_then(|v| v.as_str())
        .filter(|s| *s != "*")
        .map(str::to_string);
    let (count, skip) = count_from_params(req, 1, 2)?;
    let handle = state.registry.get(wallet)?;
    let network = handle.network;
    let st = handle.status();
    let first_seen = handle.first_seen();

    let page = HistoryPage {
        from: skip,
        count,
        ..HistoryPage::default()
    };
    let entries = paginate_history(
        &handle.engine_dir,
        handle.account_scope(),
        page,
        !handle.fetch_memos,
        |tx| {
            let confirmations = tx_confirmations(&st, tx);
            let time = tx_time(tx, first_seen.get(&tx.txid_hex).copied());
            tx_entries(&network, tx, confirmations, time, label_filter.as_deref())
        },
    )?;
    Ok(Value::Array(entries))
}

/// The shielded value pool name for a `v_tx_outputs.output_pool` code (zcashd's `pool`
/// field): 0 = transparent, 2 = Sapling, 3 = Orchard, 4 = Ironwood (NU6.3, the
/// `ironwood_pool_code_views` migration in the valar fork tags ironwood outputs as code 4).
fn pool_name(pool: i64) -> &'static str {
    match pool {
        0 => "transparent",
        2 => "sapling",
        3 => "orchard",
        4 => "ironwood",
        _ => "unknown",
    }
}

/// zcashd's per-transaction `status` (`WalletTxToJSON`): "mined" once it has a block, else
/// "expired" for an expired-unmined tx, else "waiting". We do not surface "expiringsoon" - it
/// needs the expiry-vs-tip window, which the wallet view does not cheaply expose here.
fn z_tx_status(tx: &read::TxRecord) -> &'static str {
    if tx.mined_height.is_some() {
        "mined"
    } else if tx.expired_unmined {
        "expired"
    } else {
        "waiting"
    }
}

/// Build the `z_listtransactions` entries for one transaction: one object per non-change
/// output, in zcashd's vocabulary (`pool`/`outindex`/`amountZat`/`outgoing`/`status`, plus
/// `memo`/`memoStr`). Self-transfers pair send+receive like `listtransactions`. Each entry
/// repeats the tx-level fields, as zcashd's flattened history does.
fn z_tx_entries(
    network: &crate::network::ZNetwork,
    tx: &read::TxRecord,
    confirmations: i64,
    time: i64,
) -> Vec<Value> {
    let status = z_tx_status(tx);
    let mut entries = Vec::new();
    for out in &tx.outputs {
        if out.is_internal_change() {
            continue;
        }
        let categories = output_categories(out.from_account.is_some(), out.to_account.is_some());
        let address = display_address(network, out);
        for category in categories {
            let send = *category == "send";
            let amount = if send { -out.value } else { out.value };
            let mut entry = json!({
                "txid": tx.txid_hex,
                "status": status,
                "confirmations": confirmations,
                "time": time,
                "walletconflicts": [],
                "pool": pool_name(out.pool),
                "category": category,
                "amount": signed_zats_to_value(amount),
                "amountZat": amount,
                "address": address,
                "outindex": out.output_index,
                // Change is filtered above, but the key is always present (zcashd's
                // `walletInternal`); `outgoing` is true on the send side of a pairing.
                "change": false,
                "outgoing": send,
            });
            // zecd extension, `receive` entries only: the diversifier index of the own address
            // this output landed on. Keyed on the category, not on `to_account`, so the send
            // half of a self-transfer pair stays index-free like every other send. Read from the address row the note links to, so it costs
            // nothing and is identical after a from-seed restore. It is the stateless identity
            // every encoding of an address shares - a consumer that stored the index at issuance
            // (`z_getaddressforaccount` returns it, `getaddressinfo` reads it back) matches
            // receipts by integer with no address parsing at all.
            if *category == "receive" {
                if let Some(index) = out.diversifier_index {
                    entry["diversifier_index"] = json!(index);
                }
            }
            let obj = entry.as_object_mut().expect("entry is a JSON object");
            if let Some(h) = tx.mined_height {
                if let Some(hash) = &tx.block_hash {
                    obj.insert("blockhash".into(), json!(hash));
                }
                obj.insert("blockheight".into(), json!(h));
                if let Some(i) = tx.tx_index {
                    obj.insert("blockindex".into(), json!(i));
                }
                if let Some(t) = tx.block_time {
                    obj.insert("blocktime".into(), json!(t));
                }
            }
            // A non-zero expiry height (0 means "never expires").
            if let Some(e) = tx.expiry_height.filter(|e| *e != 0) {
                obj.insert("expiryheight".into(), json!(e));
            }
            if send {
                if let Some(fee) = tx.fee_paid {
                    obj.insert("fee".into(), signed_zats_to_value(-(fee as i64)));
                    obj.insert("feeZat".into(), json!(-(fee as i64)));
                }
            }
            push_memo_fields(&mut entry, out.memo.as_deref());
            entries.push(entry);
        }
    }
    entries
}

/// `z_listtransactions [count=10] [from=0] [includeWatchonly=false] [start_height] [end_height]`,
/// a zecd extension (no such method exists in zcashd) listing per-output history in zcashd's
/// `z_*` vocabulary: `pool`/`category`/`amount`/`amountZat`/`address`/`outindex`/`outgoing`/
/// `status`, plus `memo`/`memoStr` for shielded outputs and `fee`/`feeZat` on sends.
/// `includeWatchonly` is accepted and ignored (no watch-only support); there is no account
/// filter.
///
/// Pagination is `listtransactions`' (newest-first cursor, oldest-first output). The optional
/// height range is zecd's own addition, because `count`/`from` alone cannot express an
/// *incremental* read: this is the only method carrying `memo`, `pool` and `outindex` on one
/// entry, so a consumer following the wallet as a log has to use it - and with an offset-only
/// cursor, every poll re-reads from the newest end and walks back over history it already has.
/// A height range turns that into "what happened since height N". `start_height` is inclusive
/// and `end_height` exclusive; see [`HistoryPage`] for how unmined transactions interact with
/// the bounds.
pub(crate) fn z_listtransactions(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    // Positional args: count, from, includeWatchonly, start_height, end_height. count/from use
    // zcashd's strictness (negative -> -8, wrong type -> -3).
    let (count, from) = count_from_params(req, 0, 1)?;
    // includeWatchonly: accepted (bool or omitted) and ignored.
    match req.param(2) {
        None | Some(Value::Null) | Some(Value::Bool(_)) => {}
        Some(_) => return Err(RpcError::type_error("includeWatchonly must be a boolean")),
    }
    let start_height = height_param(req, 3, "start_height")?;
    let end_height = height_param(req, 4, "end_height")?;
    // An inverted range can only ever be empty, which almost always means the caller swapped the
    // arguments. Say so rather than returning a confidently empty list.
    if let (Some(start), Some(end)) = (start_height, end_height) {
        if start >= end {
            return Err(RpcError::invalid_parameter(format!(
                "start_height ({start}) must be below end_height ({end}); the range is \
                 [start_height, end_height)"
            )));
        }
    }
    let handle = state.registry.get(wallet)?;
    let network = handle.network;
    let st = handle.status();
    let first_seen = handle.first_seen();

    let page = HistoryPage {
        from,
        count,
        start_height,
        end_height,
    };
    let entries = paginate_history(
        &handle.engine_dir,
        handle.account_scope(),
        page,
        !handle.fetch_memos,
        |tx| {
            let confirmations = tx_confirmations(&st, tx);
            let time = tx_time(tx, first_seen.get(&tx.txid_hex).copied());
            z_tx_entries(&network, tx, confirmations, time)
        },
    )?;
    Ok(Value::Array(entries))
}

#[derive(Debug, PartialEq, Eq)]
struct ActivityParams {
    count: usize,
    from: usize,
    start_height: Option<u32>,
    end_height: Option<u32>,
    min_conf: Option<i64>,
}

/// Parse `z_listactivity`'s positional arguments:
/// `count=10 from=0 includeWatchonly=false start_height=null end_height=null minconf=null`.
///
/// `count`/`from`/the height bounds reuse the exact strictness of `listtransactions` and
/// `z_listtransactions`; `minconf` is an optional non-negative confirmation floor. Returns the
/// parsed values without touching a wallet, so malformed calls fail before wallet resolution.
fn activity_params(req: &RpcRequest) -> Result<ActivityParams, RpcError> {
    let (count, from) = count_from_params(req, 0, 1)?;
    match req.param(2) {
        None | Some(Value::Null) | Some(Value::Bool(_)) => {}
        Some(_) => return Err(RpcError::type_error("includeWatchonly must be a boolean")),
    }
    let start_height = height_param(req, 3, "start_height")?;
    let end_height = height_param(req, 4, "end_height")?;
    if let (Some(start), Some(end)) = (start_height, end_height) {
        if start >= end {
            return Err(RpcError::invalid_parameter(format!(
                "start_height ({start}) must be below end_height ({end}); the range is \
                 [start_height, end_height)"
            )));
        }
    }
    let min_conf = match req.param(5).filter(|v| !v.is_null()) {
        None => None,
        Some(v) => match v.as_i64() {
            Some(n) if n >= 0 => Some(n),
            Some(_) => return Err(RpcError::invalid_parameter("minconf must be non-negative")),
            None => return Err(RpcError::type_error("minconf must be a number")),
        },
    };
    Ok(ActivityParams {
        count,
        from,
        start_height,
        end_height,
        min_conf,
    })
}

/// Whether an output belongs to the selected account on its sent `from` side and/or its
/// received `to` side. In a fleet shard database the merged output row can carry two different
/// account UUIDs, so each side is compared against the scope instead of treating any non-NULL
/// account as this wallet's.
fn activity_involvement(scope: read::AccountScope, out: &read::TxOutputRecord) -> (bool, bool) {
    let from_wallet = out
        .from_account
        .is_some_and(|account| scope.includes(account));
    let to_wallet = out
        .to_account
        .is_some_and(|account| scope.includes(account));
    (from_wallet, to_wallet)
}

/// Render one output for `z_listactivity`, returning `(json, visible_in_legacy_history)`.
///
/// `visible_in_legacy_history` mirrors the legacy per-output history renderers' omission rule
/// (`!is_internal_change()` plus at least one wallet side) without inventing a legacy category,
/// address, or change flag for an internal output. Memos are never read or rendered here.
fn activity_output_json(
    network: &crate::network::ZNetwork,
    scope: read::AccountScope,
    out: &read::TxOutputRecord,
) -> (Value, bool) {
    let (from_wallet, to_wallet) = activity_involvement(scope, out);
    let is_internal = out.is_internal_change();
    let visible_in_history = !is_internal && (from_wallet || to_wallet);
    let address = display_address(network, out);
    let mut obj = json!({
        "pool": pool_name(out.pool),
        "outindex": out.output_index,
        "valueZat": out.value,
        "fromWallet": from_wallet,
        "toWallet": to_wallet,
        "isChange": out.is_change,
        "recipientKeyScope": out.recipient_key_scope,
        "isInternal": is_internal,
        "visibleInHistory": visible_in_history,
    });
    if !address.is_empty() {
        obj["address"] = json!(address);
    }
    (obj, visible_in_history)
}

/// Render one `z_listactivity` transaction record. All monetary values are exact integers in
/// zatoshis; no floating-point field is emitted. `feePaidZat`, when present, is the positive
/// whole-transaction fee recorded by the wallet (not an allocation between accounts and not, by
/// itself, proof that this account funded it).
fn activity_json(
    network: &crate::network::ZNetwork,
    scope: read::AccountScope,
    st: &SyncStatus,
    first_seen: Option<i64>,
    rec: &read::ActivityRecord,
) -> Value {
    let tx = &rec.tx;
    let confirmations = tx_confirmations(st, tx);
    let time = tx_time(tx, first_seen);
    let mut outputs = Vec::with_capacity(tx.outputs.len());
    let mut visible_output_count: u64 = 0;
    for out in &tx.outputs {
        let (entry, visible) = activity_output_json(network, scope, out);
        visible_output_count += u64::from(visible);
        outputs.push(entry);
    }
    let mut entry = json!({
        "txid": tx.txid_hex,
        "status": z_tx_status(tx),
        "confirmations": confirmations,
        "accountBalanceDeltaZat": tx.account_balance_delta,
        "totalSpentZat": rec.total_spent,
        "totalReceivedZat": rec.total_received,
        "hasChange": rec.has_change,
        "isShielding": rec.is_shielding,
        "visibleOutputCount": visible_output_count,
        "outputs": outputs,
    });
    if let Some(fee) = tx.fee_paid {
        if let Ok(fee_zat) = i64::try_from(fee) {
            entry["feePaidZat"] = json!(fee_zat);
        }
    }
    if let Some(expiry) = tx.expiry_height.filter(|height| *height != 0) {
        entry["expiryheight"] = json!(expiry);
    }
    push_wallet_tx_fields(&mut entry, tx, time);
    entry
}

/// Validate the account scope for a full-activity read: scoped and no-account handles are
/// unambiguous; an unscoped handle (`AccountScope::Any`) is accepted only when the database
/// holds at most one account (the conventional wallet layout). Multiple accounts cannot be
/// merged or attributed to one account honestly, so the RPC fails closed with `-4`.
fn resolve_activity_scope(
    engine_dir: &std::path::Path,
    scope: read::AccountScope,
) -> Result<read::AccountScope, RpcError> {
    if matches!(scope, read::AccountScope::Any) && read::account_count(engine_dir)? > 1 {
        return Err(RpcError::wallet(
            "wallet database holds multiple accounts; z_listactivity requires the selected \
             wallet to resolve to one account",
        ));
    }
    Ok(scope)
}

/// `z_listactivity [count=10] [from=0] [includeWatchonly=false] [start_height] [end_height]
/// [minconf]` - full wallet activity, one transaction-level object per wallet-involved
/// transaction in the selected wallet's account scope.
///
/// This is an additive zecd extension for auditing and reconciliation. Unlike
/// `z_listtransactions`/`listtransactions` (which emit one entry per visible output and therefore
/// omit a transaction whose outputs are all internal/change, or which has no recorded output),
/// `z_listactivity` starts from the wallet's transaction inventory and nests every recorded
/// output, including internal ones. A transaction with no visible outputs is represented
/// explicitly with `visibleOutputCount: 0`.
///
/// Parameters mirror `z_listtransactions`' first five positional arguments and add a confirmation
/// floor:
/// - `count` (default 10) and `from` (default 0): transaction-level pagination. `from` skips
///   that many transactions from the newest end; the returned page is ordered oldest-to-newest,
///   matching the existing history RPCs. Negative values are `-8`, non-integers `-3`.
/// - `includeWatchonly` (default false): accepted and type-checked for compatibility, then
///   ignored. zecd has wallet-level watch-only wallets, not per-address watch-only entries, and
///   every transaction recorded by the wallet is included regardless of this flag.
/// - `start_height` (inclusive) / `end_height` (exclusive): mined-height bounds with the same
///   semantics as `z_listtransactions`; unmined transactions are included only when
///   `end_height` is omitted/null. An inverted range is `-8`.
/// - `minconf` (optional): a non-negative confirmation floor applied to the same confirmation
///   count this method reports (mined heights anchored to `fully_scanned`, pending `0`, expired
///   `-1`). Omitted/null includes every status, including expired; `0` includes pending and
///   mined but excludes expired; `1+` requires confirmed transactions. Negative values are `-8`.
///
/// Each result object carries exact zatoshi integer fields:
/// `accountBalanceDeltaZat` (signed net effect on this account, including fee),
/// `totalSpentZat`, `totalReceivedZat`, and `feePaidZat` (positive whole-transaction fee, absent
/// when unknown). `hasChange` and `isShielding` come from the wallet's `v_transactions` view;
/// `isShielding` is a factual wallet classification, not a guess that every omitted transaction
/// is a shielding transaction. Status/block/time fields match the legacy history RPCs
/// (`status` is `"mined"`, `"waiting"`, or `"expired"`; `confirmations` is `-1` for expired;
/// reorged-away transactions revert to pending until re-mined).
///
/// Each `outputs` element reports `pool`, `outindex`, positive `valueZat`, `fromWallet`/
/// `toWallet` (relative to the selected account), `isChange` and `recipientKeyScope` (raw
/// `v_tx_outputs` key-scope code: `0` external, `1` internal, `2` ephemeral, `-1` foreign),
/// `isInternal` (the same change/internal rule legacy history filters on), and
/// `visibleInHistory` (whether legacy history would emit an entry for that output). An `address`
/// is present when the wallet recorded one. Memos are never included.
///
/// Ordering is the same total order as the history queries: `sort_height` (mined height, else a
/// non-zero expiry height), then txid, with outputs ordered by `(pool, output index)`. A
/// multi-output transaction yields one record, so pagination and unique transaction counts
/// cannot be inflated by outputs.
///
/// The selected `/wallet/<name>` route (or default wallet) determines the account. There is no
/// account argument; a database that would leave an unscoped read spanning multiple accounts is
/// refused with a wallet error (`-4`) rather than merging balances or attributing activity
/// ambiguously. The result is complete relative to what this wallet database recorded; it does
/// not prove recovery of all external history, birthday/address/key coverage, or chain finality.
pub(crate) fn z_listactivity(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let ActivityParams {
        count,
        from,
        start_height,
        end_height,
        min_conf,
    } = activity_params(req)?;
    let handle = state.registry.get(wallet)?;
    let scope = resolve_activity_scope(&handle.engine_dir, handle.account_scope())?;
    if count == 0 {
        return Ok(Value::Array(Vec::new()));
    }
    let st = handle.status();
    let mut records = read::query_activity(
        &handle.engine_dir,
        scope,
        &read::ActivityQuery {
            start_height,
            end_height,
            offset: u64::try_from(from).unwrap_or(u64::MAX),
            limit: Some(u64::try_from(count).unwrap_or(u64::MAX)),
            newest_first: true,
            min_conf,
            fully_scanned: st.fully_scanned,
        },
    )?;
    // Page is fetched newest-first (so `from` skips the newest transactions), then presented
    // oldest-first like the other history RPCs.
    records.reverse();
    let network = handle.network;
    let out: Vec<Value> = records
        .iter()
        .map(|rec| {
            activity_json(
                &network,
                scope,
                &st,
                handle.first_seen_of(&rec.tx.txid_hex),
                rec,
            )
        })
        .collect();
    Ok(Value::Array(out))
}

/// Coinbase maturity depth as the aggregations compare it (confirmation counts are `i64` here).
/// The value itself is [`read::COINBASE_MATURITY`], the single source shared with the
/// balance/listunspent SQL; consensus forbids spending a transparent coinbase output below it,
/// so Bitcoin Core's received-by aggregations exclude such value unless
/// `include_immature_coinbase`. Shielded coinbase (ZIP-213) has no maturity rule and is never
/// excluded.
const COINBASE_MATURITY: i64 = read::COINBASE_MATURITY as i64;

/// The key `received_by_address` files an address under: the encoding this wallet issues at that
/// address's diversifier index, so a caller's query and the wallet's stored outputs are compared
/// in one spelling. Falls back to the string as given for anything with no unified encoding of
/// its own - a bare transparent address, which is its own key.
fn received_address_key(handle: &WalletHandle, addr: &str) -> String {
    crate::address::issued_encoding(&handle.network, addr, &handle.default_receivers)
        .unwrap_or_else(|| addr.to_string())
}

/// The `to_address` strings a receipt at `addr`'s diversifier index could be stored under, for
/// the SQL filter. That is every encoding the wallet has recorded at that index, plus `addr`
/// itself - which is what covers a bare transparent address (no diversifier sibling to find) and
/// an address whose row the wallet holds under exactly the queried spelling.
///
/// Never empty, so the filter cannot degenerate into "match nothing" for an address the caller
/// legitimately owns; an index with no receipts simply aggregates to zero.
fn received_address_candidates(handle: &WalletHandle, addr: &str) -> Vec<String> {
    let mut candidates = read::recorded_encodings_of(
        handle.network,
        &handle.engine_dir,
        handle.account_scope(),
        addr,
    );
    if !candidates.iter().any(|c| c == addr) {
        candidates.push(addr.to_string());
    }
    candidates
}

/// Aggregate wallet-received outputs (non-change, paying one of our accounts) per address,
/// counting only transactions with at least `minconf` confirmations. Returns
/// `(amount_zats, confirmations_of_most_recent_counted_tx, txids)` keyed by address.
/// Conflicted txs report -1 confirmations and so never meet `minconf >= 0`.
///
/// Unless `include_immature_coinbase`, an immature **transparent** coinbase output (pool 0 in a
/// `tx_index == 0` transaction, fewer than [`COINBASE_MATURITY`] confirmations) is excluded,
/// matching Bitcoin Core: the value is not spendable yet (`getbalance` reports it as
/// `immature_balance`), so counting it as received would overstate income that a chain reorg
/// can still revoke. Shielded coinbase notes (ZIP-213) carry no maturity rule and always count.
fn received_by_address(
    network: &crate::network::ZNetwork,
    receivers: &ReceiverSet,
    txs: &[read::TxRecord],
    st: &SyncStatus,
    minconf: i64,
    include_immature_coinbase: bool,
) -> HashMap<String, (u64, i64, Vec<String>)> {
    let mut map: HashMap<String, (u64, i64, Vec<String>)> = HashMap::new();
    for tx in txs {
        let conf = tx_confirmations(st, tx);
        if conf < minconf {
            continue;
        }
        let coinbase = tx.tx_index == Some(0);
        for out in &tx.outputs {
            if out.is_internal_change() || out.to_account.is_none() {
                continue;
            }
            if !include_immature_coinbase && coinbase && out.pool == 0 && conf < COINBASE_MATURITY {
                continue;
            }
            let Some(addr) = &out.to_address else {
                continue;
            };
            // Key by the encoding this wallet issues, not the one it happens to have recorded -
            // the same canonicalization `display_address` applies to an incoming output, and the
            // one `received_address_key` applies to the caller's query, so a lookup by any
            // encoding of a diversifier index finds that index's receipts. See
            // `address::issued_encoding`.
            let addr = crate::address::issued_encoding(network, addr, receivers)
                .unwrap_or_else(|| addr.clone());
            let e = map.entry(addr).or_insert((0, i64::MAX, Vec::new()));
            e.0 += out.value.max(0) as u64;
            e.1 = e.1.min(conf);
            e.2.push(tx.txid_hex.clone());
        }
    }
    map
}

/// `getreceivedbyaddress <address> [minconf] [include_immature_coinbase]` - total received by
/// one of the wallet's own addresses, in transactions with at least `minconf` confirmations.
/// Immature transparent coinbase value is excluded unless `include_immature_coinbase` (Core's
/// default-false third parameter); see [`received_by_address`].
///
/// Matching is by **diversifier index**, not by the recorded address string: any encoding of an
/// index the wallet owns - the one `getnewaddress` returned, the all-receivers one the block
/// scanner records when it meets an index with no `addresses` row (every index after a from-seed
/// restore or `zecd rescan`), or a narrower re-encoding of either - answers with that index's
/// receipts, summed across its receivers. String equality was the rule until it was found to
/// return `0.00000000` for a wallet's own `getnewaddress` address after a restore, silently, with
/// the funds reported under an address the wallet never issued. Two halves make it hold: the
/// query and every stored output are put through [`crate::address::issued_encoding`] so they
/// agree on one spelling, and the SQL filter is built from [`read::recorded_encodings_of`] so it
/// still names the strings actually on disk.
///
/// A *spliced* UA (receivers stapled together from different diversifier indices, or one of this
/// wallet's receivers mixed with a stranger's) is caught earlier by [`read::classify_unified_receivers`]
/// and rejected with `-5` rather than silently treated as foreign - so by the time an address is
/// resolved to an index, it is known to sit at exactly one. A **bare transparent address** is
/// still its own key, not a sub-receiver query against the UA enclosing it: a transparent receive
/// is recorded under the t-address that was paid, so asking about the t-address returns it and
/// asking about the enclosing UA returns only that UA's shielded receipts.
pub(crate) fn getreceivedbyaddress(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let addr = req.require_str(0, "getreceivedbyaddress requires an address")?;
    let minconf = depth_param(req.param(1), "minconf", 1)?;
    let include_immature_coinbase = req.param(2).and_then(|v| v.as_bool()).unwrap_or(false);
    let handle = state.registry.get(wallet)?;
    if !crate::address::validate(&handle.network, addr).is_valid {
        return Err(RpcError::invalid_address_or_key(format!(
            "Invalid Zcash address: {addr}"
        )));
    }
    if let read::UaReceivers::Inconsistent(why) = read::classify_unified_receivers(
        handle.network,
        &handle.engine_dir,
        handle.account_scope(),
        addr,
    ) {
        return Err(RpcError::invalid_address_or_key(why));
    }
    if !read::is_mine(
        handle.network,
        &handle.engine_dir,
        handle.account_scope(),
        addr,
    ) {
        return Err(RpcError::wallet("Address not found in wallet"));
    }
    let st = handle.status();
    // Push the single-address filter into SQL rather than loading the whole history; the
    // aggregation then sees only this address's outputs. The filter names every encoding the
    // wallet has recorded at this address's diversifier index, since which one is on disk
    // depends on whether `getnewaddress` or the block scanner wrote the row.
    let candidates = received_address_candidates(&handle, addr);
    let txs = read::received_tx_records(
        &handle.engine_dir,
        handle.account_scope(),
        Some(&candidates),
    )?;
    let total = received_by_address(
        &handle.network,
        &handle.default_receivers,
        &txs,
        &st,
        minconf,
        include_immature_coinbase,
    )
    .remove(&received_address_key(&handle, addr))
    .map(|(amt, _, _)| amt)
    .unwrap_or(0);
    Ok(zats_to_value(total))
}

/// `listreceivedbyaddress [minconf] [include_empty] [include_watchonly] [address_filter]
/// [include_immature_coinbase]` - per-address received totals with the txids that paid them.
/// There is no watch-only support, so `include_watchonly` is accepted and ignored. Immature
/// transparent coinbase value is excluded unless `include_immature_coinbase` (Core's
/// default-false fifth parameter); see [`received_by_address`].
///
/// `address_filter` is pushed into SQL exactly as `getreceivedbyaddress` pushes its address
/// (the [`read::received_tx_records`] filter), so a filtered call loads only that address's
/// outputs instead of scanning the whole history and discarding the rest. The unfiltered
/// call necessarily loads everything - it is a full-history aggregation, like Bitcoin Core's.
/// The in-loop filter below still runs to prune the `include_empty` address universe.
///
/// Every address this reports - the ones that received, and with `include_empty` the ones that
/// have not - is rendered through [`received_address_key`], so the enumeration is in the same
/// spelling `getnewaddress` hands out and feeding any entry back to `getreceivedbyaddress`
/// answers. Without that the recorded strings leak through, and after a from-seed restore or
/// `zecd rescan` those are the block scanner's all-receivers encodings: addresses this wallet
/// never issued, carrying a transparent receiver a shielded-only wallet does not even watch.
pub(crate) fn listreceivedbyaddress(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let minconf = depth_param(req.param(0), "minconf", 1)?;
    let include_empty = req.param(1).and_then(|v| v.as_bool()).unwrap_or(false);
    let address_filter = req.param(3).and_then(|v| v.as_str()).map(str::to_string);
    let include_immature_coinbase = req.param(4).and_then(|v| v.as_bool()).unwrap_or(false);
    let handle = state.registry.get(wallet)?;
    let st = handle.status();
    let candidates = address_filter
        .as_deref()
        .map(|f| received_address_candidates(&handle, f));
    let txs = read::received_tx_records(
        &handle.engine_dir,
        handle.account_scope(),
        candidates.as_deref(),
    )?;
    let mut received = received_by_address(
        &handle.network,
        &handle.default_receivers,
        &txs,
        &st,
        minconf,
        include_immature_coinbase,
    );

    // The address universe: everything that received (already restricted by the pushed-down
    // filter), plus (with include_empty) every address the wallet has ever generated. Both are
    // already in - or are put into - the issued spelling, so the two halves cannot list one
    // diversifier index twice under two encodings.
    let mut addrs: BTreeSet<String> = received.keys().cloned().collect();
    if include_empty {
        addrs.extend(
            read::all_addresses(handle.network, &handle.engine_dir, handle.account_scope())
                .iter()
                .map(|a| received_address_key(&handle, a)),
        );
    }

    // The caller's filter is compared in the same spelling everything else is keyed by, so
    // filtering by any encoding of an index selects that index's entry.
    let filter_key = address_filter
        .as_deref()
        .map(|f| received_address_key(&handle, f));
    let mut out = Vec::new();
    for addr in addrs {
        if filter_key.as_deref().is_some_and(|f| f != addr) {
            continue;
        }
        let (amount, conf, txids) = received.remove(&addr).unwrap_or((0, 0, Vec::new()));
        let conf = if txids.is_empty() { 0 } else { conf };
        out.push(json!({
            "address": addr,
            "amount": zats_to_value(amount),
            "confirmations": conf,
            // zecd is stateless and keeps no address labels; retained empty for Core shape.
            "label": "",
            "txids": txids,
        }));
    }
    Ok(Value::Array(out))
}

/// `listsinceblock [blockhash] [target_confirmations]` - the canonical restart-safe payment
/// poller: returns every wallet tx in blocks after `blockhash` (plus all unmined txs), and a
/// `lastblock` hash to feed back into the next call. Reorged-away transactions are rescanned
/// and re-reported by the sync engine rather than tracked separately, so `removed` is always
/// empty.
///
/// Surviving reorgs is the whole point of the `lastblock` cursor: a poller stores the tip hash
/// and passes it back next call, and that hash is reorged away the first time a 1-block reorg
/// lands (`perform_rewind` deletes its `blocks` row). Bitcoin Core resolves such a stale hash
/// via `findCommonAncestor` and lists from the fork point onward. zecd keeps no stale-branch
/// index to compute the exact fork point, so a **well-formed** reference hash that is not among
/// the wallet's scanned blocks is treated as "since the earliest scanned block" (i.e. list
/// everything): a lower cursor only ever re-reports, never misses, so the poller self-heals
/// instead of wedging on `-5` forever. A **malformed** hash can never be a cursor zecd handed
/// out, so it stays `-5 Block not found` (a clear client error).
pub(crate) fn listsinceblock(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?;
    let st = handle.status();

    // Param 0: list activity *since* this block (exclusive). Omitted/empty means everything.
    // A well-formed hash the wallet no longer has scanned (reorged away, or otherwise off the
    // scanned range) is treated as "since the earliest scanned block" so a poller feeding back a
    // reorged-away cursor never wedges (see the method doc); only a malformed hash is -5.
    let since_height = match req
        .param(0)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        Some(hash) => match read::block_height_by_hash(&handle.engine_dir, hash)? {
            Some(height) => Some(height),
            None if read::is_block_hash_wellformed(hash) => None,
            None => return Err(RpcError::invalid_address_or_key("Block not found")),
        },
        None => None,
    };
    // Param 1: which depth's block hash to return as `lastblock` (>= 1, like Bitcoin Core).
    let target_conf = match req.param(1) {
        None | Some(Value::Null) => 1u32,
        Some(v) => match v.as_i64() {
            Some(n) if (1..=i64::from(u32::MAX)).contains(&n) => n as u32,
            _ => return Err(RpcError::invalid_parameter("Invalid target_confirmations")),
        },
    };

    // Push the since-height filter into SQL: `start_height = since + 1` keeps mined txs above
    // the reference block, and an open `end_height` admits all unmined txs (matching the prior
    // Rust predicate `h > since || mined_height IS NULL`). No reference block means everything.
    let query = read::TxQuery {
        start_height: since_height.map(|h| h.saturating_add(1)),
        end_height: None,
        offset: 0,
        limit: None,
        newest_first: false,
        omit_memos: !handle.fetch_memos,
    };
    let txs = read::query_transactions(&handle.engine_dir, handle.account_scope(), &query)?;
    let network = handle.network;
    let first_seen = handle.first_seen();
    let mut transactions: Vec<Value> = Vec::new();
    for tx in &txs {
        let confirmations = tx_confirmations(&st, tx);
        let time = tx_time(tx, first_seen.get(&tx.txid_hex).copied());
        transactions.extend(tx_entries(&network, tx, confirmations, time, None));
    }

    // `lastblock` is the hash of the block that currently has `target_confirmations`
    // confirmations: pass it back as the next call's blockhash and any tx with fewer
    // confirmations at this point is reported again rather than missed. When the requested
    // depth predates the wallet's scan range, fall back to the earliest scanned block (a
    // lower cursor only re-reports, never misses); a wallet with nothing scanned yet
    // returns the null hash, Bitcoin Core's own out-of-range edge.
    let lastblock = st
        .fully_scanned
        .and_then(|scanned| scanned.checked_sub(target_conf - 1))
        .and_then(|h| read::block_info_at(&handle.engine_dir, h).ok().flatten())
        .map(|(hash, _)| hash)
        .or_else(|| {
            read::first_scanned_block(&handle.engine_dir)
                .ok()
                .flatten()
                .map(|(_, hash)| hash)
        })
        .unwrap_or_else(|| "0".repeat(64));

    Ok(json!({
        "transactions": transactions,
        "removed": [],
        "lastblock": lastblock,
    }))
}

/// `gettransaction <txid>` - detailed info on one wallet transaction: net `amount`
/// (fee-exclusive, see [`gettransaction_amount`]), per-output `details`, and the raw `hex`
/// (fetched from the chain upstream on demand for received txs only seen as compact outputs).
pub(crate) async fn gettransaction(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let txid = req.require_str(0, "gettransaction requires a txid")?;
    let handle = state.registry.get(wallet)?.clone();
    let st = handle.status();
    let rec = read::get_transaction(
        handle.network,
        &handle.engine_dir,
        handle.account_scope(),
        txid,
        !handle.fetch_memos,
    )?
    .ok_or_else(|| RpcError::invalid_address_or_key("Invalid or non-wallet transaction id"))?;

    let details = gettransaction_details(&handle.network, &rec);
    let hex_str = gettransaction_hex(&handle, &rec).await;

    let amount = gettransaction_amount(rec.account_balance_delta, rec.fee_paid);
    let confirmations = tx_confirmations(&st, &rec);
    let time = tx_time(&rec, handle.first_seen_of(txid));
    let mut obj = json!({
        "amount": signed_zats_to_value(amount),
        "confirmations": confirmations,
        "txid": rec.txid_hex,
        "bip125-replaceable": "no",
        "details": details,
        "hex": hex_str,
    });
    // Bitcoin Core only attaches `fee` to transactions the wallet sent; a pure receive omits it
    // (librustzcash records a `fee_paid` even for receives, so gate on the balance-change signal).
    if wallet_funded_tx(rec.account_balance_delta) {
        if let Some(fee) = rec.fee_paid {
            obj["fee"] = signed_zats_to_value(-(fee as i64));
        }
    }
    push_wallet_tx_fields(&mut obj, &rec, time);
    Ok(obj)
}

/// Build `gettransaction.details`: one entry per non-change output and category, sends
/// negative - [`tx_entries`]'s conventions minus the per-tx fields (`confirmations`, `txid`,
/// times), which `gettransaction` carries at the top level instead.
fn gettransaction_details(network: &crate::network::ZNetwork, rec: &read::TxRecord) -> Vec<Value> {
    let mut details = Vec::new();
    for out in &rec.outputs {
        if out.is_internal_change() {
            continue;
        }
        let categories = output_categories(out.from_account.is_some(), out.to_account.is_some());
        let address = display_address(network, out);
        for category in categories {
            let amount = if *category == "send" {
                -out.value
            } else {
                out.value
            };
            let mut d = json!({
                "address": address,
                "category": category,
                "amount": signed_zats_to_value(amount),
                "vout": out.output_index,
                // Same zecd extension `tx_entries` carries, for the same reason: `vout` is the
                // index within this output's own pool bundle, so `(txid, vout)` does not
                // identify an output on a transaction paying more than one pool. These details
                // are built independently of `tx_entries`, which is why the field has to be
                // added in both places rather than inherited.
                "pool": pool_name(out.pool),
                // zecd is stateless and keeps no address labels; retained empty for Core shape.
                "label": "",
            });
            // zecd extension, `receive` entries only: the diversifier index of the own address
            // this output landed on. Keyed on the category, not on `to_account`, so the send
            // half of a self-transfer pair stays index-free like every other send. Read from the address row the note links to, so it costs
            // nothing and is identical after a from-seed restore. It is the stateless identity
            // every encoding of an address shares - a consumer that stored the index at issuance
            // (`z_getaddressforaccount` returns it, `getaddressinfo` reads it back) matches
            // receipts by integer with no address parsing at all.
            if *category == "receive" {
                if let Some(index) = out.diversifier_index {
                    d["diversifier_index"] = json!(index);
                }
            }
            if *category == "send" {
                d["abandoned"] = json!(rec.expired_unmined);
                if let Some(fee) = rec.fee_paid {
                    d["fee"] = signed_zats_to_value(-(fee as i64));
                }
            }
            push_memo_fields(&mut d, out.memo.as_deref());
            details.push(d);
        }
    }
    details
}

/// `gettransaction.hex`: stored raw bytes for txs we created; otherwise fetch the full tx on
/// demand (received txs are only seen as compact blocks until enhanced). Best-effort - an
/// unreachable upstream yields an empty string, not an error.
async fn gettransaction_hex(handle: &crate::wallet::WalletHandle, rec: &read::TxRecord) -> String {
    match &rec.raw {
        Some(raw) => hex::encode(raw),
        None => match parse_txid(&rec.txid_hex) {
            Some(txid) => handle
                .get_raw_tx(txid)
                .await
                .ok()
                .flatten()
                .map(|raw| hex::encode(raw.data))
                .unwrap_or_default(),
            None => String::new(),
        },
    }
}

/// Parse one of `listunspent`'s integer depth params with Bitcoin Core's typed-argument
/// strictness (wrong type is a -3, not silently the default).
pub(crate) fn depth_param(v: Option<&Value>, name: &str, default: i64) -> Result<i64, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_i64()
            .ok_or_else(|| RpcError::type_error(format!("{name} must be a number"))),
    }
}

/// Parse `listunspent`'s `addresses` filter: every entry must be a valid address for the
/// network (-5, like Bitcoin Core) and duplicates are rejected (-8). `None` means no filter.
fn addresses_filter(
    v: Option<&Value>,
    network: &crate::network::ZNetwork,
) -> Result<Option<BTreeSet<String>>, RpcError> {
    let arr = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(a)) if a.is_empty() => return Ok(None),
        Some(Value::Array(a)) => a,
        Some(_) => return Err(RpcError::type_error("addresses must be an array")),
    };
    let mut set = BTreeSet::new();
    for entry in arr {
        let s = entry
            .as_str()
            .ok_or_else(|| RpcError::type_error("addresses entries must be strings"))?;
        if !crate::address::validate(network, s).is_valid {
            return Err(RpcError::invalid_address_or_key(format!(
                "Invalid Zcash address: {s}"
            )));
        }
        if !set.insert(s.to_string()) {
            return Err(RpcError::invalid_parameter(format!(
                "Invalid parameter, duplicated address: {s}"
            )));
        }
    }
    Ok(Some(set))
}

/// Shape and filter the `listunspent` response. Each unspent Orchard note is one entry; the
/// (txid, vout) refers to the shielded action that created the note (no transparent
/// scriptPubKey exists) and `address` is the receiving diversified address when the wallet
/// recorded one (change/internal notes report an empty string, which an address filter never
/// matches).
fn unspent_json(
    notes: &[read::UnspentNote],
    st: &SyncStatus,
    minconf: i64,
    maxconf: i64,
    filter: Option<&BTreeSet<String>>,
    include_unsafe: bool,
) -> Vec<Value> {
    notes
        .iter()
        .map(|n| (st.confirmations(n.mined_height), n))
        .filter(|(conf, n)| {
            // Bitcoin Core: confirmed notes and the wallet's *own* unconfirmed change are
            // safe to spend; a foreign note surfaced at 0-conf (minconf=0, fed by the
            // mempool stream) is not.
            let safe = *conf > 0 || n.trusted;
            *conf >= minconf
                && *conf <= maxconf
                && (include_unsafe || safe)
                && filter.is_none_or(|f| n.address.as_ref().is_some_and(|a| f.contains(a)))
        })
        .map(|(conf, n)| {
            let mut entry = json!({
                "txid": n.txid,
                "vout": n.vout,
                "address": n.address.clone().unwrap_or_default(),
                "amount": zats_to_value(n.value),
                "confirmations": conf,
                "spendable": true,
                "solvable": true,
                "safe": conf > 0 || n.trusted,
                // Shielded-pool label (zecd extension; Bitcoin Core notes are all transparent):
                // "sapling" / "orchard" / "ironwood". Lets a shielded client tell the pool apart.
                "pool": pool_name(n.pool),
            });
            // zcashd `listunspent`: transparent entries carry `generated` - true iff the output
            // was produced by a coinbase transaction. Immature coinbase outputs never reach here
            // (the read query excludes them, matching Core's `AvailableCoins`).
            if n.pool == 0 {
                entry["generated"] = json!(n.generated);
            }
            entry
        })
        .collect()
}

/// `listunspent [minconf] [maxconf] [addresses] [include_unsafe]` - the wallet's unspent
/// Orchard notes in Bitcoin Core's UTXO shape; see [`unspent_json`] for the synthesized
/// `(txid, vout)` convention.
pub(crate) fn listunspent(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let minconf = depth_param(req.param(0), "minconf", 1)?;
    let maxconf = depth_param(req.param(1), "maxconf", 9_999_999)?;
    let handle = state.registry.get(wallet)?;
    let filter = addresses_filter(req.param(2), &handle.network)?;
    let include_unsafe = match req.param(3) {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(RpcError::type_error("include_unsafe must be a boolean")),
    };
    let st = handle.status();
    let notes = read::list_unspent(handle.network, &handle.engine_dir, handle.account_scope())?;
    Ok(Value::Array(unspent_json(
        &notes,
        &st,
        minconf,
        maxconf,
        filter.as_ref(),
        include_unsafe,
    )))
}

/// Whether a positional param was supplied with a value that "turns it on" (anything but
/// null/false/empty array). Used to reject unsupported options that would change money
/// semantics if silently ignored.
fn param_engaged(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Array(a) => !a.is_empty(),
        _ => true,
    }
}

/// The one shielded pool family a wallet-owned source address can hold notes in, or `None` when
/// it carries receivers for both (or neither). This is what an explicit `fromaddress` funds a
/// send from: the account's notes in the pools that address could have received - the same
/// restriction `ANY_SAPLING` / `ANY_ORCHARD` express by wildcard. Notes stay account-scoped
/// within a pool (any diversified address's notes in it qualify), so this is pool-level, not
/// per-address, coin control.
fn shielded_family_of(
    addr: &zcash_keys::address::Address,
) -> Option<crate::wallet::ShieldedFamily> {
    use zcash_protocol::PoolType;
    match (
        addr.can_receive_as(PoolType::SAPLING),
        addr.can_receive_as(PoolType::ORCHARD),
    ) {
        (true, false) => Some(crate::wallet::ShieldedFamily::Sapling),
        (false, true) => Some(crate::wallet::ShieldedFamily::Orchard),
        _ => None,
    }
}

fn build_payment(
    coin: Coin,
    network: &crate::network::ZNetwork,
    privacy: SendPrivacy,
    addr: &str,
    amount: &Value,
    memo_hex: Option<&str>,
    allow_zero: bool,
) -> Result<Payment, RpcError> {
    let zaddr = crate::address::parse_recipient_on_network(coin, network, addr)?;
    let decoded = crate::address::decode_on_network(network, addr);
    // A TEX (ZIP 320) recipient can only be paid by a two-transaction proposal (an ephemeral
    // transparent hop), and zecd sends exactly one transaction per call. Refuse it here, by
    // address, so the caller gets a clear `-8` instead of a refusal from deep in the actor -
    // which still backstops this, on the proposal, before anything is built
    // (`enforce_single_step`).
    if matches!(decoded, Some(zcash_keys::address::Address::Tex(_))) {
        return Err(RpcError::invalid_parameter(format!(
            "Invalid parameter, TEX addresses are not supported as a recipient: {addr}"
        )));
    }
    // A recipient with no shielded receiver (a transparent-only address) forces a transparent
    // output, revealing both the amount and the recipient on-chain - so every policy short of
    // `AllowRevealedRecipients` rejects it up front. Notably `AllowRevealedAmounts` opts into
    // revealing *amounts* (the Sapling↔Orchard turnstile) but not *recipients*, so it rejects a
    // transparent recipient here just as `FullPrivacy` does; zcashd returns -8 for exactly this.
    // This is the cheap per-recipient half of the policy; the no-cross-pool (turnstile) half
    // applies only to `FullPrivacy` and can only be judged once the proposal's input pool is
    // known, so it is enforced on the built proposal in the actor's `do_send`.
    if !privacy.allows_transparent_recipient() {
        let receives_shielded = decoded
            .as_ref()
            .is_some_and(crate::address::has_shielded_receiver);
        if !receives_shielded {
            return Err(RpcError::invalid_parameter(format!(
                "Privacy policy {} rejects {addr}: it has no shielded receiver, so paying it \
                 would reveal the amount and recipient on-chain. Use privacyPolicy \
                 \"AllowRevealedRecipients\" (or set [spend] privacy_policy) to permit this.",
                privacy.policy_name()
            )));
        }
    }
    let zats = value_to_zats(amount)?;
    // Bitcoin Core rejects sending a zero amount with -3 "Invalid amount" (negative and
    // over-MAX_MONEY amounts are already "Amount out of range" in value_to_zats). zcashd's
    // `z_sendmany`, however, permits a zero-valued output - its standard memo-only-send pattern
    // (a shielded recipient, `amount: 0`, and a memo) - so that path passes `allow_zero`.
    if !allow_zero && zats == 0 {
        return Err(RpcError::type_error("Invalid amount"));
    }
    // The Zcash boundary: `value_to_zats` is coin-neutral base units, and this is where they
    // become the engine's own amount type. The cap was already enforced there, so the error
    // arm is unreachable - kept rather than unwrapped so a future change to either range can
    // only produce the same wire error, never a panic.
    let zats = zcash_protocol::value::Zatoshis::from_u64(zats)
        .map_err(|_| RpcError::type_error("Amount out of range"))?;
    // Hex-encoded shielded memo, zcashd's z_sendmany convention (and error messages).
    let memo = match memo_hex {
        None => None,
        Some(h) => {
            let bytes = hex::decode(h).map_err(|_| {
                RpcError::invalid_parameter(
                    "Invalid parameter, expected memo data in hexadecimal format.",
                )
            })?;
            Some(MemoBytes::from_bytes(&bytes).map_err(|_| {
                RpcError::invalid_parameter(
                    "Invalid parameter, memo is longer than the maximum allowed 512 bytes.",
                )
            })?)
        }
    };
    Payment::new(zaddr, Some(zats), memo, None, None, vec![]).map_err(|_| {
        // The only constructible failure here: a memo paired with a memo-less (transparent)
        // recipient (zero-valued transparent outputs were rejected above).
        RpcError::invalid_parameter("Memo cannot be used with a transparent recipient")
    })
}

/// Parse a `verbose` flag with Bitcoin Core's strictness (boolean or omitted, else -3).
fn verbose_param(v: Option<&Value>) -> Result<bool, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(RpcError::type_error("verbose must be a boolean")),
    }
}

/// Shape a send result: bare txid by default; `verbose` adds `fee_reason`, which for zecd is
/// always the ZIP-317 conventional fee (there is no estimator to report).
fn send_result(txid: String, verbose: bool) -> Value {
    if verbose {
        json!({ "txid": txid, "fee_reason": "ZIP 317" })
    } else {
        Value::String(txid)
    }
}

/// `sendtoaddress <address> <amount> [...] [verbose] [memo]` - pay one recipient from the
/// Orchard pool. Sends serialize through the wallet actor (no double-spends under
/// concurrency); fee is always ZIP-317. The trailing `memo` param is a zecd extension.
pub(crate) async fn sendtoaddress(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let addr = req.require_str(0, "sendtoaddress requires an address")?;
    let amount = match req.param(1) {
        None | Some(Value::Null) => {
            return Err(RpcError::missing_param("sendtoaddress requires an amount"))
        }
        Some(v) => v,
    };
    // Params 2/3 (comment, comment_to) are metadata and safe to ignore, but
    // subtractfeefromamount changes who pays the fee: silently ignoring it would debit the
    // sender more than the caller intended. Reject it until it is implemented.
    if req.param(4).is_some_and(param_engaged) {
        return Err(RpcError::invalid_parameter(
            "subtractfeefromamount is not supported (fees are ZIP-317, paid by the sender)",
        ));
    }
    // Param 9 (fee_rate) is an explicit fee instruction. Fees are ZIP-317 - computed by the
    // wallet, never settable - so reject it rather than silently charging a different fee
    // than the caller specified. (conf_target/estimate_mode are estimation *hints* and safe
    // to ignore: the conventional fee already buys next-block inclusion.)
    if req.param(9).is_some_and(param_engaged) {
        return Err(RpcError::invalid_parameter(
            "fee_rate is not supported (fees are ZIP-317, computed by the wallet)",
        ));
    }
    let verbose = verbose_param(req.param(10))?;
    // Param 11 (memo) is a zecd extension beyond Bitcoin Core's argument list: a
    // hex-encoded ZIP-302 memo for the (shielded) recipient, as in zcashd's z_sendmany.
    let memo = match req.param(11) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(RpcError::type_error("memo must be a hex string")),
    };
    let handle = state.registry.get(wallet)?.clone();
    let payment = build_payment(
        handle.coin(),
        &handle.network,
        state.config.spend.privacy,
        addr,
        amount,
        memo,
        false,
    )?;
    let request = TransactionRequest::new(vec![payment])
        .map_err(|e| RpcError::wallet(format!("invalid payment request: {e}")))?;
    let txid = handle
        .send(
            request,
            None,
            state.config.spend.privacy,
            SendSource::Unspecified,
        )
        .await?;
    Ok(send_result(txid.to_string(), verbose))
}

/// `sendmany "" {address: amount, ...} [...]` - pay several recipients in one transaction
/// (one ZIP-317 fee, one anchor).
pub(crate) async fn sendmany(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    // params: [dummy, { "addr": amount, ... }, minconf, comment, subtractfeefrom, ...].
    // The dummy is ignored (legacy) and minconf is an "ignored dummy value" in Bitcoin Core
    // too, but subtractfeefrom changes who pays the fee - reject it rather than silently
    // sending different amounts than the caller intended.
    let recipients = match req.param(1) {
        None | Some(Value::Null) => {
            return Err(RpcError::missing_param(
                "sendmany requires an amounts object",
            ))
        }
        Some(v) => v
            .as_object()
            .ok_or_else(|| RpcError::type_error("amounts must be an address->amount object"))?,
    };
    if req.param(4).is_some_and(param_engaged) {
        return Err(RpcError::invalid_parameter(
            "subtractfeefrom is not supported (fees are ZIP-317, paid by the sender)",
        ));
    }
    // Param 8 (fee_rate): an explicit fee instruction - rejected for the same reason as
    // sendtoaddress's (the wallet computes the ZIP-317 fee; it is never settable).
    if req.param(8).is_some_and(param_engaged) {
        return Err(RpcError::invalid_parameter(
            "fee_rate is not supported (fees are ZIP-317, computed by the wallet)",
        ));
    }
    let verbose = verbose_param(req.param(9))?;
    let handle = state.registry.get(wallet)?.clone();
    let mut payments = Vec::new();
    for (addr, amount) in recipients {
        payments.push(build_payment(
            handle.coin(),
            &handle.network,
            state.config.spend.privacy,
            addr,
            amount,
            None,
            false,
        )?);
    }
    if payments.is_empty() {
        return Err(RpcError::invalid_parameter(
            "sendmany requires at least one recipient",
        ));
    }
    let request = TransactionRequest::new(payments)
        .map_err(|e| RpcError::wallet(format!("invalid payment request: {e}")))?;
    let txid = handle
        .send(
            request,
            None,
            state.config.spend.privacy,
            SendSource::Unspecified,
        )
        .await?;
    Ok(send_result(txid.to_string(), verbose))
}

// ---- Asynchronous operations (zcashd-style `z_sendmany` + `z_getoperation*`) ----

/// Map a zcashd `privacyPolicy` string onto zecd's [`SendPrivacy`] ladder. The leaks a zecd send
/// can cause map onto five rungs: `FullPrivacy` (no leak), `AllowRevealedAmounts` (the
/// Sapling↔Orchard turnstile, revealing the *amount*), `AllowRevealedRecipients` (additionally a
/// transparent *recipient*), `AllowRevealedSenders` (additionally funding the send from
/// transparent UTXOs - `z_sendmany`'s transparent `fromaddress` - revealing the *sender*, with
/// the change shielded), and `AllowFullyTransparent`/`NoPrivacy` (additionally kept-transparent
/// change - a fully transparent spend). zcashd's `AllowLinkingAccountAddresses` implies revealed
/// senders and additionally permits linking a *multi-account* wallet's addresses; zecd is
/// single-account, so there is nothing extra to link and it maps onto `AllowRevealedSenders`.
/// Omitted or `LegacyCompat` fall back to the wallet's configured `[spend] privacy_policy`; an
/// unknown value is `-8`.
fn privacy_from_policy(s: Option<&str>, default: SendPrivacy) -> Result<SendPrivacy, RpcError> {
    match s {
        None | Some("LegacyCompat") => Ok(default),
        Some("FullPrivacy") => Ok(SendPrivacy::FullPrivacy),
        Some("AllowRevealedAmounts") => Ok(SendPrivacy::AllowRevealedAmounts),
        Some("AllowRevealedRecipients") => Ok(SendPrivacy::AllowRevealedRecipients),
        Some("AllowRevealedSenders") | Some("AllowLinkingAccountAddresses") => {
            Ok(SendPrivacy::AllowRevealedSenders)
        }
        // The two most-permissive zcashd policies are the only ones that permit funding a send
        // from transparent UTXOs with kept-transparent change (a fully transparent spend).
        Some("AllowFullyTransparent") | Some("NoPrivacy") => Ok(SendPrivacy::AllowFullyTransparent),
        Some(other) => Err(RpcError::invalid_parameter(format!(
            "Unknown privacy policy: {other}"
        ))),
    }
}

/// Parse the optional `["opid-...", ...]` argument shared by `z_getoperationstatus` and
/// `z_getoperationresult`. Absent/null -> `None` (all of the wallet's operations); otherwise an
/// array of opid strings - a malformed opid or non-string element is `-8`.
fn parse_opid_filter(req: &RpcRequest, i: usize) -> Result<Option<Vec<OperationId>>, RpcError> {
    match req.param(i) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut ids = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v.as_str().ok_or_else(|| {
                    RpcError::invalid_parameter("Invalid operation ID, expected a string")
                })?;
                ids.push(s.parse::<OperationId>()?);
            }
            Ok(Some(ids))
        }
        Some(_) => Err(RpcError::invalid_parameter(
            "Invalid parameter, expected an array of operation ids",
        )),
    }
}

/// `z_sendmany "<fromaddress>" [{"address":..,"amount":..,"memo":..}, ..] (minconf) (fee) (privacyPolicy)`
/// zcashd's asynchronous send. Returns an operation id (`opid-...`) immediately; the
/// transaction is proposed, proved, and broadcast on a background task whose status/result are
/// fetched with `z_getoperationstatus`/`z_getoperationresult`. `fromaddress` must be one of this
/// wallet's own addresses or a wildcard, and selects the funding source: a shielded/unified
/// address spends the account's notes in the pools that address can hold (see
/// [`shielded_family_of`]), `ANY_SAPLING` and `ANY_ORCHARD` spend one
/// shielded pool family only (the same wildcards `z_mergetoaddress` takes, with `ANY_ORCHARD`
/// covering Ironwood since post-NU6.3 an Orchard receiver holds those notes), and a t-address or
/// `ANY_TADDR` spends the wallet's transparent UTXOs - requiring privacyPolicy
/// `AllowRevealedSenders` or weaker - which with a shielded recipient is the t->z *shielding*
/// send (change shields). `ANY_SPROUT` is rejected as unsupported rather than as an unparseable
/// address. Fees are ZIP-317 (an explicit `fee` is `-8`); `minconf` overrides input-selection
/// depth for this send.
pub(crate) fn z_sendmany(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?.clone();

    // fromaddress (arg 0): the send's funding source (input-side coin control, zcashd
    // semantics). `ANY_TADDR` selects any of the wallet's transparent UTXOs; a wallet-owned
    // t-address selects only that address's UTXOs; a shielded/unified address selects the
    // account's notes in the pools that address can hold (pool-level coin control - notes are
    // account-scoped within a pool, so not per-address). Anything else is validated as
    // wallet-owned, mirroring Zallet's `get_account_for_address`.
    let fromaddress = req.require_str(0, "z_sendmany requires a fromaddress")?;
    let source = if fromaddress == "ANY_TADDR" {
        SendSource::Transparent(None)
    } else if fromaddress == "ANY_SAPLING" {
        SendSource::ShieldedFamily(crate::wallet::ShieldedFamily::Sapling)
    } else if fromaddress == "ANY_ORCHARD" {
        // zecd extension, as in `z_mergetoaddress`: zcashd's wildcard set predates Orchard.
        // One family - post-NU6.3 an Orchard receiver holds Ironwood notes.
        SendSource::ShieldedFamily(crate::wallet::ShieldedFamily::Orchard)
    } else if fromaddress == "ANY_SPROUT" {
        // Named explicitly so the answer is "Sprout is not supported" rather than the generic
        // "that is not an address", which is what a caller reading zcashd's docs would get.
        // Matches `z_mergetoaddress`'s wording.
        return Err(RpcError::invalid_parameter(
            "Invalid parameter, Sprout is not supported",
        ));
    } else {
        let Some(decoded) = crate::address::decode_on_network(&handle.network, fromaddress) else {
            return Err(RpcError::invalid_address_or_key(
                "Invalid from address: should be a taddr, zaddr, or unified address",
            ));
        };
        if let read::UaReceivers::Inconsistent(why) = read::classify_unified_receivers(
            handle.network,
            &handle.engine_dir,
            handle.account_scope(),
            fromaddress,
        ) {
            return Err(RpcError::invalid_address_or_key(why));
        }
        if !read::is_mine(
            handle.network,
            &handle.engine_dir,
            handle.account_scope(),
            fromaddress,
        ) {
            return Err(RpcError::invalid_address_or_key(
                "Invalid from address, no payment source found for address.",
            ));
        }
        match decoded {
            zcash_keys::address::Address::Transparent(t) => SendSource::Transparent(Some(t)),
            // A shielded or unified address restricts the send to the pools its receivers can
            // hold: a bare Sapling address (or a Sapling-only UA) spends Sapling notes only, an
            // Orchard-only UA the Orchard family only. Without this, `z_sendmany zs1...` could
            // spend the account's Orchard and Ironwood notes - a source the caller never named.
            // A UA's transparent receiver never makes transparent UTXOs a source.
            ref other => match shielded_family_of(other) {
                Some(family) => SendSource::ShieldedFamily(family),
                None => SendSource::Shielded,
            },
        }
    };

    // amounts (arg 1): a non-empty array of {address, amount, memo?} objects (zcashd's shape,
    // not Bitcoin Core's `{addr: amount}` map).
    let outputs = req
        .param(1)
        .and_then(|v| v.as_array())
        .ok_or_else(|| RpcError::invalid_parameter("Invalid parameter, expected amounts array"))?;
    if outputs.is_empty() {
        return Err(RpcError::invalid_parameter(
            "Invalid parameter, amounts array is empty.",
        ));
    }

    // fee (arg 3): ZIP-317 only - an explicit fee is rejected, never silently applied.
    if req.param(3).is_some_and(param_engaged) {
        return Err(RpcError::invalid_parameter(
            "fee is not supported (fees are ZIP-317, computed by the wallet)",
        ));
    }

    // privacyPolicy (arg 4): per-call override of `[spend] privacy_policy`.
    let privacy = privacy_from_policy(
        req.param(4).and_then(|v| v.as_str()),
        state.config.spend.privacy,
    )?;

    // A transparent funding source spends transparent UTXOs, revealing the sender's addresses
    // and input amounts on-chain - zcashd gates that behind `AllowRevealedSenders`, and so does
    // zecd. Rejected synchronously (zcashd surfaces it from the async operation; front-loading
    // the cheap check is friendlier) with the same `-4` the actor's authoritative re-check uses.
    if matches!(source, SendSource::Transparent(_)) && !privacy.allows_transparent_inputs() {
        return Err(crate::wallet::actor::insufficient_privacy_for_transparent_sender(privacy));
    }

    // minconf (arg 2): honored - mapped onto a per-call symmetric confirmations policy
    // (default = the wallet's configured policy when omitted).
    let policy = minconf_policy(req.param(2), handle.confirmations)?;

    // Build the payments, rejecting unknown keys and duplicate recipients (zcashd does both).
    let mut seen = BTreeSet::new();
    let mut has_transparent_recipient = false;
    let mut payments = Vec::with_capacity(outputs.len());
    for out in outputs {
        let obj = out
            .as_object()
            .ok_or_else(|| RpcError::invalid_parameter("amounts entry must be an object"))?;
        for key in obj.keys() {
            if !matches!(key.as_str(), "address" | "amount" | "memo") {
                return Err(RpcError::invalid_parameter(format!(
                    "Invalid parameter, unrecognized key: {key}"
                )));
            }
        }
        let addr = obj
            .get("address")
            .and_then(|v| v.as_str())
            .ok_or_else(|| RpcError::invalid_parameter("amounts entry requires an address"))?;
        let amount = obj
            .get("amount")
            .ok_or_else(|| RpcError::invalid_parameter("amounts entry requires an amount"))?;
        let memo = match obj.get("memo") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(RpcError::type_error("memo must be a hex string")),
        };
        let decoded = crate::address::decode_on_network(&handle.network, addr);
        let shielded_recipient = decoded
            .as_ref()
            .is_some_and(crate::address::has_shielded_receiver);
        // z_sendmany permits a zero-valued output (zcashd's memo-only-send pattern).
        has_transparent_recipient |= decoded.is_some() && !shielded_recipient;
        // Duplicate recipients: refused by default, as zcashd refuses them. A repeated
        // *shielded* recipient is a legitimate shape - two shielded outputs paying one address
        // is how a batch of memo-carrying payments rides in a single transaction, for a single
        // ZIP-317 fee, and neither consensus nor the wallet objects - so an operator running
        // such a protocol can allow it with `[rpc] allow_duplicate_shielded_recipients`. A
        // repeated *transparent* recipient stays refused regardless: that half is Bitcoin
        // Core's own dedup, and relaxing it was never the ask.
        let duplicate = !seen.insert(addr.to_string());
        let duplicate_permitted =
            shielded_recipient && state.config.rpc.allow_duplicate_shielded_recipients;
        if duplicate && !duplicate_permitted {
            let hint = if shielded_recipient {
                " (set [rpc] allow_duplicate_shielded_recipients to permit repeated shielded \
                 recipients)"
            } else {
                ""
            };
            return Err(RpcError::invalid_parameter(format!(
                "Invalid parameter, duplicated recipient address: {addr}{hint}"
            )));
        }
        payments.push(build_payment(
            handle.coin(),
            &handle.network,
            privacy,
            addr,
            amount,
            memo,
            true,
        )?);
    }

    // Transparent inputs plus a transparent recipient is a *fully transparent* transaction,
    // which needs the top rung even though `AllowRevealedSenders` permits each side separately
    // (zcashd's split of the two; the actor re-checks). Note the recipient may be one of a
    // mixed set - the all-transparent case would take the t->t path, but a mixed one would
    // otherwise slip onto the proposal path.
    if matches!(source, SendSource::Transparent(_))
        && has_transparent_recipient
        && privacy != SendPrivacy::AllowFullyTransparent
    {
        return Err(crate::wallet::actor::insufficient_privacy_for_fully_transparent());
    }

    let request = TransactionRequest::new(payments)
        .map_err(|e| RpcError::wallet(format!("invalid payment request: {e}")))?;

    // Echo the call context (zcashd's `method`/`params` on the status object).
    let context = ContextInfo::new(
        "z_sendmany",
        json!({
            "fromaddress": fromaddress,
            "amounts": Value::Array(outputs.clone()),
            "minconf": req.param(2).cloned().unwrap_or_else(|| json!(1)),
        }),
    );

    // Spawn the send on a background task and return the opid immediately. Every send error
    // (including `-6` insufficient funds) surfaces later via the operation's `error`, never as
    // a synchronous error here. The send still funnels through the single-writer actor, so the
    // no-double-spend invariant holds exactly as for the synchronous sends.
    let send_handle = handle.clone();
    let opid = state
        .operations
        .try_insert(&handle.name, Some(context), async move {
            let txid = send_handle
                .send(request, Some(policy), privacy, source)
                .await?;
            Ok::<Value, RpcError>(json!({ "txid": txid.to_string() }))
        })?;
    Ok(Value::String(opid))
}

/// zcashd's default `limit` for `z_shieldcoinbase` (`SHIELD_COINBASE_DEFAULT_LIMIT`): at most
/// this many coinbase UTXOs are selected when the caller doesn't pass a limit.
const SHIELD_COINBASE_DEFAULT_LIMIT: usize = 50;

/// `z_shieldcoinbase "fromaddress" "tozaddress" ( fee ) ( limit ) ( memo ) ( privacyPolicy )` -
/// sweep mature transparent **coinbase** UTXOs into a single shielded output (zcashd's RPC,
/// zcashd's response shape). Consensus requires a transaction spending a transparent coinbase
/// output to have no transparent outputs at all, so this - coinbase inputs → one shielded
/// payment of `input_total - fee`, **no change** - is the only way zecd spends coinbase funds;
/// the regular send paths exclude them from selection outright.
///
/// The UTXO selection (and the returned `shieldingUTXOs`/`remainingUTXOs` stats) is fixed
/// synchronously, like zcashd; the proving/broadcast then runs under the returned `opid`
/// (`z_getoperationstatus`/`z_getoperationresult`, result `{txid}`).
pub(crate) async fn z_shieldcoinbase(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?.clone();

    // fromaddress (arg 0): a wallet-owned taddr, or "*" for all of the wallet's taddrs. (zcashd's
    // wildcard spans its whole legacy keypool; zecd has one account per wallet, so the sweep
    // cannot correlate unrelated accounts.)
    let fromaddress = req.require_str(0, "z_shieldcoinbase requires a fromaddress")?;
    let from = if fromaddress == "*" {
        crate::wallet::ShieldCoinbaseFrom::AnyTaddr
    } else {
        match crate::address::decode_on_network(&handle.network, fromaddress) {
            Some(zcash_keys::address::Address::Transparent(t)) => {
                crate::wallet::ShieldCoinbaseFrom::Address(t)
            }
            _ => {
                return Err(RpcError::invalid_address_or_key(
                    "Invalid from address: should be a taddr or \"*\".",
                ))
            }
        }
    };

    // toaddress (arg 1): must parse for this network and carry a shielded receiver - the whole
    // point is that the destination is shielded (`propose_shielding_coinbase` re-enforces this).
    // An unparseable toaddress is zcashd's -8 "unknown address format" (unlike fromaddress,
    // which is -5), matching its z_shieldcoinbase exactly.
    let toaddress = req.require_str(1, "z_shieldcoinbase requires a toaddress")?;
    let to_addr =
        crate::address::parse_recipient_on_network(handle.coin(), &handle.network, toaddress)
            .map_err(|_| {
                RpcError::invalid_parameter(format!(
                    "Invalid parameter, unknown address format: {toaddress}"
                ))
            })?;
    let receives_shielded = crate::address::decode_on_network(&handle.network, toaddress)
        .is_some_and(|a| crate::address::has_shielded_receiver(&a));
    if !receives_shielded {
        return Err(RpcError::invalid_parameter(format!(
            "Invalid parameter, toaddress must have a shielded receiver \
             (coinbase funds must be shielded when spent): {toaddress}"
        )));
    }

    // fee (arg 2): ZIP-317 only - an explicit fee is rejected, never silently applied (same as
    // z_sendmany).
    if req.param(2).is_some_and(param_engaged) {
        return Err(RpcError::invalid_parameter(
            "fee is not supported (fees are ZIP-317, computed by the wallet)",
        ));
    }

    // limit (arg 3): max number of coinbase UTXOs to select, highest-value first. zcashd's
    // default is 50; 0 means "as many as fit in the transaction" (the block-space cap).
    let limit = match req.param(3) {
        None | Some(Value::Null) => Some(SHIELD_COINBASE_DEFAULT_LIMIT),
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| {
                RpcError::invalid_parameter("Invalid parameter, limit must be an integer")
            })?;
            if n < 0 {
                return Err(RpcError::invalid_parameter(
                    "Limit on maximum number of utxos cannot be negative",
                ));
            }
            if n == 0 {
                None
            } else {
                Some(n as usize)
            }
        }
    };

    // memo (arg 4): optional hex-encoded memo for the shielded output (zcashd convention).
    let memo = match req.param(4) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => {
            let bytes = hex::decode(s).map_err(|_| {
                RpcError::invalid_parameter(
                    "Invalid parameter, expected memo data in hexadecimal format.",
                )
            })?;
            Some(MemoBytes::from_bytes(&bytes).map_err(|_| {
                RpcError::invalid_parameter(
                    "Invalid parameter, memo is longer than the maximum allowed 512 bytes.",
                )
            })?)
        }
        Some(_) => return Err(RpcError::type_error("memo must be a hex string")),
    };

    // privacyPolicy (arg 5): accepted for zcashd compatibility. Shielding coinbase necessarily
    // reveals the source addresses and amounts (the transparent inputs are public), so policies
    // that forbid revealing senders are rejected up front; everything looser is a no-op here.
    if let Some(v) = req.param(5) {
        if !matches!(v, Value::Null) {
            let name = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_parameter("privacyPolicy must be a string"))?;
            match name {
                "AllowRevealedSenders"
                | "AllowLinkingAccountAddresses"
                | "AllowRevealedRecipients"
                | "AllowFullyTransparent"
                | "NoPrivacy" => {}
                "FullPrivacy" | "AllowRevealedAmounts" | "LegacyCompat" => {
                    return Err(RpcError::invalid_parameter(format!(
                        "The specified privacy policy, {name}, does not permit shielding \
                         coinbase funds (which reveals the source addresses). Use \
                         \"AllowRevealedSenders\" or a weaker policy."
                    )));
                }
                other => {
                    return Err(RpcError::invalid_parameter(format!(
                        "Unknown privacy policy: {other}"
                    )));
                }
            }
        }
    }

    // The synchronous half: build the proposal on the actor (fast - SQL + fee math; no
    // proving). A locked wallet, an unknown source address, or "no coinbase funds" all fail
    // here, synchronously, like zcashd.
    let plan = handle
        .propose_shield_coinbase(from, to_addr, memo, limit)
        .await?;

    let context = ContextInfo::new(
        "z_shieldcoinbase",
        json!({
            "fromaddress": fromaddress,
            "toaddress": toaddress,
        }),
    );

    let shielding_value = plan.shielding_value;
    let remaining_utxos = plan.remaining_utxos;
    let remaining_value = plan.remaining_value;
    let shielding_utxos = plan.shielding_utxos;

    // The async half: prove + store + broadcast under an opid, funnelled through the actor
    // like every send (so it serializes with them - no double-spend surface).
    let exec_handle = handle.clone();
    let opid = state
        .operations
        .try_insert(&handle.name, Some(context), async move {
            let txid = exec_handle.execute_shield_coinbase(plan.proposal).await?;
            Ok::<Value, RpcError>(json!({ "txid": txid.to_string() }))
        })?;

    Ok(json!({
        "remainingUTXOs": remaining_utxos,
        "remainingValue": zats_to_value(remaining_value),
        "shieldingUTXOs": shielding_utxos,
        "shieldingValue": zats_to_value(shielding_value),
        "opid": opid,
    }))
}

/// zcashd's default `transparent_limit` for `z_mergetoaddress`: at most this many transparent
/// UTXOs are merged per call when the caller doesn't pass a limit (`0` = as many as fit the
/// block-space cap).
const MERGE_DEFAULT_TRANSPARENT_LIMIT: usize = 50;

/// zcashd's default `shielded_limit` for `z_mergetoaddress` (its modern Sapling default): at
/// most this many notes are merged per call when the caller doesn't pass a limit (`0` =
/// unlimited by count). Orchard-family selections are additionally clamped to `[spend]
/// orchard_action_limit` (see the actor).
const MERGE_DEFAULT_SHIELDED_LIMIT: usize = 200;

/// `z_mergetoaddress ["fromaddress", ...] "toaddress" (fee) (transparent_limit) (shielded_limit)
/// (memo) (privacyPolicy)` - zcashd's consolidation sweep: merge many UTXOs and/or notes into
/// ONE output at `toaddress`, paying `inputs - fee` (no amount argument, no change in any
/// pool). **Async**: the selection and the `merging*`/`remaining*` stats are fixed
/// synchronously; proving/broadcast runs under the returned `opid`. Call repeatedly (the
/// `remaining*` stats say what a follow-up would pick up) until the wallet is consolidated.
///
/// Sources are one **class** per call - transparent (`ANY_TADDR` or wallet-owned t-addresses)
/// or shielded (`ANY_SAPLING`, zecd's `ANY_ORCHARD` = the Orchard+Ironwood family, or a
/// wallet-owned shielded/UA address = the account's notes) - never both in one transaction
/// (zecd's one-source-per-send invariant; zcashd similarly refuses to mix Sprout and Sapling).
/// The privacy ladder gates the revealing shapes exactly as for `z_sendmany`: a transparent
/// source needs `AllowRevealedSenders`, a fully transparent t→t merge needs
/// `AllowFullyTransparent`, and a transparent payout from shielded notes needs
/// `AllowRevealedRecipients`.
pub(crate) async fn z_mergetoaddress(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?.clone();

    // fromaddresses (arg 0): a non-empty array of wildcards and/or wallet-owned addresses. A
    // missing argument is Bitcoin Core's help error (-1); a present-but-non-array one is -8.
    let entries = req
        .param(0)
        .ok_or_else(|| RpcError::misc("z_mergetoaddress requires a fromaddresses array"))?
        .as_array()
        .ok_or_else(|| {
            RpcError::invalid_parameter("Invalid parameter, expected an array of addresses")
        })?;
    if entries.is_empty() {
        return Err(RpcError::invalid_parameter(
            "Invalid parameter, fromaddresses array is empty.",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut any_taddr = false;
    let mut any_sapling = false;
    let mut any_orchard = false;
    // The pool families the named own shielded/UA addresses can hold notes in.
    let mut own_sapling = false;
    let mut own_orchard = false;
    let mut taddrs: Vec<zcash_transparent::address::TransparentAddress> = Vec::new();
    for v in entries {
        let s = v.as_str().ok_or_else(|| {
            RpcError::invalid_parameter("Invalid parameter, expected a string address")
        })?;
        if !seen.insert(s.to_string()) {
            return Err(RpcError::invalid_parameter(format!(
                "Invalid parameter, duplicated address: {s}"
            )));
        }
        match s {
            "ANY_TADDR" => any_taddr = true,
            "ANY_SAPLING" => any_sapling = true,
            // zecd extension: zcashd's wildcard set predates Orchard. One family - post-NU6.3
            // an Orchard receiver holds Ironwood notes, so the wildcard spans both.
            "ANY_ORCHARD" => any_orchard = true,
            "ANY_SPROUT" => {
                return Err(RpcError::invalid_parameter(
                    "Invalid parameter, Sprout is not supported",
                ))
            }
            addr => {
                let Some(decoded) = crate::address::decode_on_network(&handle.network, addr) else {
                    return Err(RpcError::invalid_address_or_key(
                        "Invalid from address: should be a taddr, zaddr, or unified address",
                    ));
                };
                if let read::UaReceivers::Inconsistent(why) = read::classify_unified_receivers(
                    handle.network,
                    &handle.engine_dir,
                    handle.account_scope(),
                    addr,
                ) {
                    return Err(RpcError::invalid_address_or_key(why));
                }
                if !read::is_mine(
                    handle.network,
                    &handle.engine_dir,
                    handle.account_scope(),
                    addr,
                ) {
                    return Err(RpcError::invalid_address_or_key(
                        "Invalid from address, no payment source found for address.",
                    ));
                }
                match decoded {
                    zcash_keys::address::Address::Transparent(t) => taddrs.push(t),
                    ref other => match shielded_family_of(other) {
                        Some(crate::wallet::ShieldedFamily::Sapling) => own_sapling = true,
                        Some(crate::wallet::ShieldedFamily::Orchard) => own_orchard = true,
                        None => {
                            own_sapling = true;
                            own_orchard = true;
                        }
                    },
                }
            }
        }
    }
    let own_shielded = own_sapling || own_orchard;
    let has_transparent_source = any_taddr || !taddrs.is_empty();
    let has_shielded_source = any_sapling || any_orchard || own_shielded;
    if has_transparent_source && has_shielded_source {
        // The one documented divergence from zcashd (whose t+z merge predates the
        // one-source-per-send model): two calls achieve the same consolidation.
        return Err(RpcError::invalid_parameter(
            "Invalid parameter, transparent and shielded sources cannot be merged in one \
             transaction; call z_mergetoaddress once per source class.",
        ));
    }
    if any_taddr && !taddrs.is_empty() {
        return Err(RpcError::invalid_parameter(
            "Invalid parameter, cannot specify both ANY_TADDR and individual t-addresses",
        ));
    }
    if own_shielded && (any_sapling || any_orchard) {
        return Err(RpcError::invalid_parameter(
            "Invalid parameter, cannot specify both a shielded wildcard and individual \
             shielded addresses",
        ));
    }
    let source = if has_transparent_source {
        crate::wallet::MergeSource::Transparent(if any_taddr { None } else { Some(taddrs) })
    } else {
        use zcash_protocol::ShieldedPool;
        // A wallet-owned shielded/UA address merges the account's notes in the pools that
        // address can hold (notes are account-scoped within a pool, so this is pool-level, not
        // per-address, coin control - the same rule as `z_sendmany`'s `fromaddress`): a bare
        // Sapling address merges Sapling notes only, an Orchard-only UA the Orchard family only,
        // and the union across several named addresses.
        let pools = if own_shielded {
            let mut pools = Vec::new();
            if own_sapling {
                pools.push(ShieldedPool::Sapling);
            }
            if own_orchard {
                pools.push(ShieldedPool::Orchard);
                pools.push(ShieldedPool::Ironwood);
            }
            pools
        } else {
            let mut pools = Vec::new();
            if any_sapling {
                pools.push(ShieldedPool::Sapling);
            }
            if any_orchard {
                pools.push(ShieldedPool::Orchard);
                pools.push(ShieldedPool::Ironwood);
            }
            pools
        };
        crate::wallet::MergeSource::Shielded(pools)
    };

    // toaddress (arg 1): any own or foreign taddr/zaddr; an unparseable one is zcashd's -8
    // "unknown address format" (unlike fromaddresses entries, which are -5). TEX destinations
    // are rejected - paying one is a two-transaction ZIP-320 proposal, and zecd rejects
    // multi-transaction proposals everywhere.
    let toaddress = req.require_str(1, "z_mergetoaddress requires a toaddress")?;
    let to_addr =
        crate::address::parse_recipient_on_network(handle.coin(), &handle.network, toaddress)
            .map_err(|_| {
                RpcError::invalid_parameter(format!(
                    "Invalid parameter, unknown address format: {toaddress}"
                ))
            })?;
    let decoded_to = crate::address::decode_on_network(&handle.network, toaddress);
    if matches!(decoded_to, Some(zcash_keys::address::Address::Tex(_))) {
        return Err(RpcError::invalid_parameter(
            "Invalid parameter, TEX addresses are not supported as a merge destination",
        ));
    }
    let to_transparent = decoded_to
        .as_ref()
        .is_some_and(|a| !crate::address::has_shielded_receiver(a));

    // fee (arg 2): ZIP-317 only - an explicit fee is rejected, never silently applied.
    if req.param(2).is_some_and(param_engaged) {
        return Err(RpcError::invalid_parameter(
            "fee is not supported (fees are ZIP-317, computed by the wallet)",
        ));
    }

    // transparent_limit (arg 3) / shielded_limit (arg 4): zcashd's per-call caps; 0 means "as
    // many as fit". Accepted (and ignored) for the source class they don't apply to, like
    // zcashd.
    let parse_limit = |v: Option<&Value>, default: usize, what: &str| match v {
        None | Some(Value::Null) => Ok(Some(default)),
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| {
                RpcError::invalid_parameter(format!(
                    "Invalid parameter, {what} limit must be an integer"
                ))
            })?;
            if n < 0 {
                return Err(RpcError::invalid_parameter(format!(
                    "Limit on maximum number of {what} inputs cannot be negative"
                )));
            }
            Ok(if n == 0 { None } else { Some(n as usize) })
        }
    };
    let transparent_limit =
        parse_limit(req.param(3), MERGE_DEFAULT_TRANSPARENT_LIMIT, "transparent")?;
    let shielded_limit = parse_limit(req.param(4), MERGE_DEFAULT_SHIELDED_LIMIT, "shielded")?;

    // memo (arg 5): optional hex memo, shielded destinations only (zcashd convention).
    let memo = match req.param(5) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => {
            let bytes = hex::decode(s).map_err(|_| {
                RpcError::invalid_parameter(
                    "Invalid parameter, expected memo data in hexadecimal format.",
                )
            })?;
            Some(MemoBytes::from_bytes(&bytes).map_err(|_| {
                RpcError::invalid_parameter(
                    "Invalid parameter, memo is longer than the maximum allowed 512 bytes.",
                )
            })?)
        }
        Some(_) => return Err(RpcError::type_error("memo must be a hex string")),
    };
    if memo.is_some() && to_transparent {
        return Err(RpcError::invalid_parameter(
            "Memo cannot be used with a transparent recipient",
        ));
    }

    // privacyPolicy (arg 6): per-call override of `[spend] privacy_policy`, the same ladder as
    // `z_sendmany`.
    let privacy = privacy_from_policy(
        req.param(6).and_then(|v| v.as_str()),
        state.config.spend.privacy,
    )?;

    // Synchronous privacy gates (the actor re-checks authoritatively): spending transparent
    // UTXOs reveals the sender (`AllowRevealedSenders`); transparent inputs plus a transparent
    // destination is a fully transparent transaction (`AllowFullyTransparent`); paying a
    // transparent destination from shielded notes reveals the recipient
    // (`AllowRevealedRecipients`, the same `-8` shape as `build_payment`'s).
    if matches!(source, crate::wallet::MergeSource::Transparent(_)) {
        if !privacy.allows_transparent_inputs() {
            return Err(crate::wallet::actor::insufficient_privacy_for_transparent_sender(privacy));
        }
        if to_transparent && privacy != SendPrivacy::AllowFullyTransparent {
            return Err(crate::wallet::actor::insufficient_privacy_for_fully_transparent());
        }
    } else if to_transparent && !privacy.allows_transparent_recipient() {
        return Err(RpcError::invalid_parameter(format!(
            "Privacy policy {} rejects {toaddress}: it has no shielded receiver, so paying it \
             would reveal the amount and recipient on-chain. Use privacyPolicy \
             \"AllowRevealedRecipients\" (or set [spend] privacy_policy) to permit this.",
            privacy.policy_name()
        )));
    }

    // The synchronous half: fix the selection and stats on the actor (SQL + fee math, no
    // proving). A locked wallet, an unknown source address, or "no funds to merge" all fail
    // here, synchronously.
    let plan = handle
        .propose_merge_to_address(
            source,
            to_addr,
            memo,
            transparent_limit,
            shielded_limit,
            privacy,
        )
        .await?;

    let context = ContextInfo::new(
        "z_mergetoaddress",
        json!({
            "fromaddresses": req.param(0).cloned().unwrap_or(Value::Null),
            "toaddress": toaddress,
        }),
    );

    let merging_utxos = plan.merging_utxos;
    let merging_transparent_value = plan.merging_transparent_value;
    let merging_notes = plan.merging_notes;
    let merging_shielded_value = plan.merging_shielded_value;
    let remaining_utxos = plan.remaining_utxos;
    let remaining_transparent_value = plan.remaining_transparent_value;
    let remaining_notes = plan.remaining_notes;
    let remaining_shielded_value = plan.remaining_shielded_value;

    // The async half: prove + store + broadcast under an opid, funnelled through the actor
    // like every send (so it serializes with them - no double-spend surface).
    let exec_handle = handle.clone();
    let opid = state
        .operations
        .try_insert(&handle.name, Some(context), async move {
            let txid = exec_handle.execute_merge_to_address(plan.work).await?;
            Ok::<Value, RpcError>(json!({ "txid": txid.to_string() }))
        })?;

    Ok(json!({
        "remainingUTXOs": remaining_utxos,
        "remainingTransparentValue": zats_to_value(remaining_transparent_value),
        "remainingNotes": remaining_notes,
        "remainingShieldedValue": zats_to_value(remaining_shielded_value),
        "mergingUTXOs": merging_utxos,
        "mergingTransparentValue": zats_to_value(merging_transparent_value),
        "mergingNotes": merging_notes,
        "mergingShieldedValue": zats_to_value(merging_shielded_value),
        "opid": opid,
    }))
}

/// `z_getoperationstatus ([opid, ...])` - status objects for the wallet's async operations
/// (all of them when no array is given). Non-destructive; well-formed-but-unknown ids are
/// silently omitted, a malformed id is `-8`.
pub(crate) fn z_getoperationstatus(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?;
    let ids = parse_opid_filter(req, 0)?;
    let statuses = state.operations.status(&handle.name, ids.as_deref());
    serde_json::to_value(statuses).map_err(|e| RpcError::misc(e.to_string()))
}

/// `z_getoperationresult ([opid, ...])` - like `z_getoperationstatus`, but returns only
/// *finished* operations (success/failed/cancelled) and removes them from memory.
pub(crate) fn z_getoperationresult(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?;
    let ids = parse_opid_filter(req, 0)?;
    let statuses = state.operations.take_results(&handle.name, ids.as_deref());
    serde_json::to_value(statuses).map_err(|e| RpcError::misc(e.to_string()))
}

/// How long `z_waitforoperation` blocks when the caller doesn't say. Generous enough to cover a
/// shielded send end to end (catch-up sync + proving + broadcast) on a release build, short
/// enough that a client which forgets its own timeout still gets an answer.
const DEFAULT_WAIT_OPERATION_TIMEOUT_SECS: i64 = 120;

/// Hard ceiling on a `z_waitforoperation` wait. A blocking call holds one of the server's
/// work-queue permits (`[rpc] work_queue`) for its whole duration, so an unbounded wait would let
/// a handful of clients starve the queue into 503s. Larger requested timeouts are clamped, not
/// rejected (Bitcoin Core's `walletpassphrase` treats its own cap the same way).
const MAX_WAIT_OPERATION_TIMEOUT_SECS: i64 = 3600;

/// `z_waitforoperation "opid" ( timeout )` - block until an async operation
/// (`z_sendmany`/`z_shieldcoinbase`) finishes, then return its status object: the same shape
/// `z_getoperationstatus` returns per operation, **plus a `finished` boolean**, so it is a
/// drop-in for the poll-sleep loop every client otherwise writes by hand. A **zecd extension** -
/// zcashd has no such RPC.
///
/// `timeout` is in seconds (default [`DEFAULT_WAIT_OPERATION_TIMEOUT_SECS`], clamped to
/// [`MAX_WAIT_OPERATION_TIMEOUT_SECS`]); `0` returns the current status immediately, which is the
/// single-operation, non-destructive read `z_getoperationstatus` only offers as an array.
///
/// ## Reading the outcome
///
/// There are exactly four, and `finished` + `status` name them without the caller having to know
/// which status strings are terminal:
///
/// | `finished` | `status` | meaning |
/// |---|---|---|
/// | `true` | `success` | the operation completed; `result` holds it (e.g. `{"txid": ...}`) |
/// | `true` | `failed` | the operation ran and failed; `error` holds the `{code, message}` - a send's `-6`/`-4`/`-25` surfaces *here*, not as an error on this call |
/// | `true` | `cancelled` | the operation was cancelled before it ran |
/// | `false` | `queued` / `executing` | **the wait gave up** - the timeout elapsed (or the daemon began shutting down) while the operation was still running. Nothing is wrong with the operation; call again to keep waiting |
///
/// **Timing out is therefore not an error**, mirroring Bitcoin Core's `waitforblock` family and
/// the last iteration of the loop this replaces: the caller gets one shape and branches on
/// `finished`, rather than having to handle a second failure path just to learn "not yet".
///
/// ## Errors (none of which mean "the operation failed")
///
/// - `-1` no `opid` argument, or more positional arguments than the method takes.
/// - `-3` `opid` present but not a string (it takes one bare id, not the tracking trio's array).
/// - `-8` malformed `opid`; negative or non-integer `timeout`; or an `opid` this wallet has no
///   operation for - never issued, owned by another wallet, or already reaped. That last case
///   is deliberately *not* `z_getoperationstatus`'s silent omission: there is nothing to wait
///   for, and reporting "not finished" would block the caller for the whole timeout on what is
///   really a client bug.
/// - `-18` the `/wallet/<name>` route names a wallet that is not loaded.
///
/// The wait is **non-destructive**: the operation stays in the registry, exactly as if it had
/// been polled. `z_getoperationresult` remains the one destructive reader, so a client can wait
/// and then reap, or wait twice.
pub(crate) async fn z_waitforoperation(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let wallet_name = state.registry.get(wallet)?.name.clone();

    // opid (arg 0): required; a malformed id is -8 (same as the tracking trio's array elements).
    let opid: OperationId = req
        .require_str(0, "z_waitforoperation requires an operation id")?
        .parse()?;

    let timeout_secs = wait_timeout_secs(req, 1)?;

    // The signal carries its *current* value, so an operation that finished before this call
    // (or between the lookup and the await) resolves immediately - there is no lost-wakeup
    // window, and no need to pre-check the status. See `OperationRegistry::subscribe`.
    let mut finished = state
        .operations
        .subscribe(&wallet_name, &opid)
        .ok_or_else(|| wait_unknown_operation(&opid))?;

    if timeout_secs > 0 {
        let wait = tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs as u64),
            finished.wait_for(|done| *done),
        );
        tokio::select! {
            // Both arms are "stop waiting"; the status re-read below reports which happened.
            _ = wait => {}
            _ = state.shutdown_signal() => {}
        }
    }

    let status = state
        .operations
        .status_of(&wallet_name, &opid)
        .ok_or_else(|| wait_unknown_operation(&opid))?;

    // `finished` is the answer to "did the wait observe the operation end, or did it give up?",
    // stated outright so a caller never has to know which `status` strings are terminal. It is
    // `false` exactly when the wait hit its timeout (or the daemon began shutting down) while
    // the operation was still queued/executing; `true` covers success, failure, and
    // cancellation alike, with `status` distinguishing those three.
    let finished = status.is_finished();
    let mut value = serde_json::to_value(status).map_err(|e| RpcError::misc(e.to_string()))?;
    value
        .as_object_mut()
        .expect("an operation status serializes to a JSON object")
        .insert("finished".to_string(), json!(finished));
    Ok(value)
}

/// Parse `z_waitforoperation`'s optional `timeout` (seconds) at positional index `i`: absent or
/// null is [`DEFAULT_WAIT_OPERATION_TIMEOUT_SECS`], a negative value is `-8`, a non-integer is
/// `-8`, and anything above [`MAX_WAIT_OPERATION_TIMEOUT_SECS`] is clamped rather than rejected.
fn wait_timeout_secs(req: &RpcRequest, i: usize) -> Result<i64, RpcError> {
    match req.param(i) {
        None | Some(Value::Null) => Ok(DEFAULT_WAIT_OPERATION_TIMEOUT_SECS),
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| {
                RpcError::invalid_parameter(
                    "Invalid parameter, timeout must be an integer number of seconds",
                )
            })?;
            if n < 0 {
                return Err(RpcError::invalid_parameter("Timeout cannot be negative."));
            }
            Ok(n.min(MAX_WAIT_OPERATION_TIMEOUT_SECS))
        }
    }
}

/// The `-8` `z_waitforoperation` returns for an id this wallet has no operation for. Shared by
/// the pre-wait lookup and the post-wait re-read, which can also miss if a concurrent
/// `z_getoperationresult` reaped the operation while this call was blocked on it.
fn wait_unknown_operation(opid: &OperationId) -> RpcError {
    RpcError::invalid_parameter(format!(
        "No operation exists for id {}. It may never have existed, may belong to another \
         wallet, or may already have been returned by z_getoperationresult.",
        opid.as_str()
    ))
}

/// `z_listoperationids (["status"])` - the opid strings of the wallet's operations, optionally
/// filtered by status string (`queued`/`executing`/`success`/`failed`/`cancelled`); an
/// unrecognized filter returns an empty list.
pub(crate) fn z_listoperationids(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?;
    let filter = req.param(0).and_then(|v| v.as_str());
    Ok(json!(state.operations.list_ids(&handle.name, filter)))
}

/// Bitcoin Core clamps the unlock timeout to this many seconds (~3.17 years); larger values
/// are silently reduced rather than rejected.
const MAX_UNLOCK_TIMEOUT_SECS: i64 = 100_000_000;

/// `walletpassphrase <passphrase> <timeout>` - decrypt the seed into memory for `timeout`
/// seconds (auto-relock after). Wrong passphrase is `-14`; an unencrypted wallet is `-15`.
pub(crate) async fn walletpassphrase(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    let passphrase = req.require_str(0, "walletpassphrase requires a passphrase")?;
    // Timeout (seconds) is required and must be a non-negative integer; huge values are clamped.
    let timeout = req.param(1).and_then(|v| v.as_i64()).ok_or_else(|| {
        RpcError::invalid_parameter("walletpassphrase requires an integer timeout (seconds)")
    })?;
    if timeout < 0 {
        return Err(RpcError::invalid_parameter("Timeout cannot be negative."));
    }
    if passphrase.is_empty() {
        return Err(RpcError::invalid_parameter("passphrase cannot be empty"));
    }
    let timeout = timeout.min(MAX_UNLOCK_TIMEOUT_SECS);
    let handle = state.registry.get(wallet)?.clone();
    handle
        .unlock(Passphrase::from(passphrase.to_owned()), timeout)
        .await?;
    Ok(Value::Null)
}

/// `walletlock` - drop the decrypted seed immediately; sends then fail with `-13` until the
/// next `walletpassphrase`.
pub(crate) async fn walletlock(state: &AppState, wallet: Option<&str>) -> Result<Value, RpcError> {
    let handle = state.registry.get(wallet)?.clone();
    handle.lock().await?;
    Ok(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pools::Receiver;
    use crate::wallet::read::{TxOutputRecord, TxRecord};

    // History-display tests use fake recipient strings that don't decode as Zcash addresses,
    // so `display_address`'s single-receiver reduction is a no-op and the recorded string is
    // shown verbatim; any network works as the reduction context.
    const NET: crate::network::ZNetwork = crate::network::ZNetwork::Test;

    /// The receiver set the renderers canonicalize incoming addresses to. Orchard-only, which is
    /// zecd's default `[pools] default_receivers` and so what these fixtures should be read
    /// against; a test that cares about a wider set builds its own.
    fn receivers() -> ReceiverSet {
        ReceiverSet::single(crate::pools::Receiver::Orchard)
    }

    /// The positional name and the `/wallet/<name>` route must not silently disagree: Bitcoin
    /// Core refuses that call, and here the cost of guessing is unloading a wallet the caller
    /// never named.
    #[test]
    fn unloadwallet_refuses_a_route_that_contradicts_its_argument() {
        let params = vec![json!("view-0001")];
        let err = unloadwallet_target(&params, Some("view-0002"))
            .expect_err("a route naming another wallet is a client bug, not a preference");
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_PARAMETER);

        // Agreeing is fine, and so is either one on its own.
        assert_eq!(
            unloadwallet_target(&params, Some("view-0001")).unwrap(),
            "view-0001"
        );
        assert_eq!(unloadwallet_target(&params, None).unwrap(), "view-0001");
        assert_eq!(
            unloadwallet_target(&[], Some("view-0002")).unwrap(),
            "view-0002"
        );
        // An explicit null is Core's spelling of "take it from the endpoint".
        assert_eq!(
            unloadwallet_target(&[Value::Null], Some("view-0002")).unwrap(),
            "view-0002"
        );
    }

    /// Neither source, or a name that is not a string, leaves nothing to unload.
    #[test]
    fn unloadwallet_needs_a_wallet_name_and_it_must_be_a_string() {
        let err = unloadwallet_target(&[], None).expect_err("no name anywhere");
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_PARAMETER);
        let err = unloadwallet_target(&[json!(42)], Some("view-0001"))
            .expect_err("a non-string name must not fall through to the route");
        assert_eq!(err.code, crate::error::codes::RPC_TYPE_ERROR);
    }

    /// `load_on_startup = false` asks for the wallet to stay unloaded across restarts, which
    /// zecd cannot do while its manifest (the startup list) is deliberately left in place. It is
    /// refused rather than ignored, so the wallet cannot silently return at the next restart.
    #[test]
    fn unloadwallet_rejects_a_load_on_startup_it_cannot_honor() {
        let err = reject_unsupported_load_on_startup(Some(&json!(false)))
            .expect_err("false is a promise this RPC cannot keep");
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_PARAMETER);
        assert!(
            err.message.contains("manifest"),
            "the refusal must name the operator's actual remedy: {}",
            err.message
        );

        // `true` is already true (the manifest stays), and absent/null asks for nothing.
        reject_unsupported_load_on_startup(Some(&json!(true))).expect("true is already the case");
        reject_unsupported_load_on_startup(Some(&Value::Null)).expect("null leaves it unchanged");
        reject_unsupported_load_on_startup(None).expect("an omitted flag asks for nothing");

        let err = reject_unsupported_load_on_startup(Some(&json!("yes")))
            .expect_err("a non-boolean flag is a type error");
        assert_eq!(err.code, crate::error::codes::RPC_TYPE_ERROR);
    }

    /// Extract the shielded set from a [`ReceiverRequest`], or panic (test helper).
    fn shielded_set(r: ReceiverRequest) -> crate::pools::ReceiverSet {
        match r {
            ReceiverRequest::Shielded(s) => s,
            _ => panic!("expected a shielded receiver request"),
        }
    }

    #[test]
    fn receiver_tokens_default_to_default() {
        // Empty / unified / default all mean "use the wallet's configured default_receivers".
        assert!(matches!(
            parse_receiver_tokens(None).unwrap(),
            ReceiverRequest::Default
        ));
        for t in ["", "  ", "unified", "UNIFIED", "default"] {
            assert!(matches!(
                parse_receiver_tokens(Some(t)).unwrap(),
                ReceiverRequest::Default
            ));
        }
    }

    /// Both receiver-taking RPC arguments must give an ironwood token the same answer the config
    /// key does. They render `ReceiverParseError` rather than their own text precisely so the
    /// three surfaces cannot disagree about whether zecd supports ironwood; before that, an
    /// operator asking these got "unknown address type" and an invalid-receiver list, neither of
    /// which mentions that the support they read about lives at the orchard receiver.
    #[test]
    fn receiver_arguments_point_ironwood_at_orchard() {
        let err = parse_receiver_tokens(Some("ironwood")).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);
        assert!(err.message.contains("orchard"), "{}", err.message);
        assert!(
            !err.message.contains("Unknown address type"),
            "{}",
            err.message
        );

        let wallet = handle_with_pools(false, crate::pools::ReceiverSet::single(Receiver::Orchard));
        let err = parse_receiver_types_array(Some(&json!(["ironwood"])), &wallet).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_PARAMETER);
        assert!(err.message.contains("orchard"), "{}", err.message);
        assert!(
            !err.message.contains("invalid receiver type"),
            "{}",
            err.message
        );
    }

    #[test]
    fn receiver_tokens_transparent() {
        // A bare "transparent" (any case) requests a bare t-address.
        assert!(matches!(
            parse_receiver_tokens(Some("transparent")).unwrap(),
            ReceiverRequest::Transparent
        ));
        assert!(matches!(
            parse_receiver_tokens(Some("TRANSPARENT")).unwrap(),
            ReceiverRequest::Transparent
        ));
        // Transparent cannot be mixed with shielded receivers.
        let err = parse_receiver_tokens(Some("orchard,transparent")).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);
    }

    #[test]
    fn receiver_tokens_single_and_list() {
        let one = shielded_set(parse_receiver_tokens(Some("sapling")).unwrap());
        assert!(one.contains(Receiver::Sapling) && !one.contains(Receiver::Orchard));

        let both = shielded_set(parse_receiver_tokens(Some("sapling,orchard")).unwrap());
        assert!(both.contains(Receiver::Sapling) && both.contains(Receiver::Orchard));

        // Whitespace around list members is tolerated.
        let spaced = shielded_set(parse_receiver_tokens(Some(" orchard , sapling ")).unwrap());
        assert!(spaced.contains(Receiver::Sapling) && spaced.contains(Receiver::Orchard));
    }

    #[test]
    fn receiver_tokens_unknown_is_invalid_address_or_key() {
        let err = parse_receiver_tokens(Some("bech32")).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);
        // A list with one bad member is rejected too.
        let err = parse_receiver_tokens(Some("orchard,bogus")).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);
    }

    /// A test [`WalletHandle`] carrying just the pool configuration the receiver-type parsing
    /// consults (no actor, no DB - see [`WalletHandle::for_test`]).
    fn handle_with_pools(
        transparent_enabled: bool,
        enabled: crate::pools::ReceiverSet,
    ) -> WalletHandle {
        let mut h = WalletHandle::for_test("default", NET, SyncStatus::default());
        h.enabled_pools = enabled.clone();
        h.default_receivers = enabled;
        h.transparent_enabled = transparent_enabled;
        h
    }

    /// `z_getaddressforaccount`'s `receiver_types`: `p2pkh` (zcashd's transparent token) selects
    /// a bare transparent address on a transparent-enabled wallet, and is refused everywhere it
    /// cannot be honoured.
    #[test]
    fn receiver_types_array_transparent() {
        use crate::error::codes::RPC_INVALID_PARAMETER;
        let enabled = crate::pools::ReceiverSet::single(Receiver::Orchard);
        let t_wallet = handle_with_pools(true, enabled.clone());

        // "p2pkh" - and zecd's own "transparent" spelling - alone request a bare t-address.
        for token in [json!(["p2pkh"]), json!(["P2PKH"]), json!(["transparent"])] {
            assert!(
                matches!(
                    parse_receiver_types_array(Some(&token), &t_wallet).unwrap(),
                    ReceiverRequest::Transparent
                ),
                "{token} should request a transparent address"
            );
        }

        // Mixing it with a shielded receiver has no representable address shape -> -8.
        let err =
            parse_receiver_types_array(Some(&json!(["p2pkh", "orchard"])), &t_wallet).unwrap_err();
        assert_eq!(err.code, RPC_INVALID_PARAMETER);
        assert!(err.message.contains("bare t-address"), "{}", err.message);

        // p2sh is never derivable (zecd holds no redeem scripts).
        let err = parse_receiver_types_array(Some(&json!(["p2sh"])), &t_wallet).unwrap_err();
        assert_eq!(err.code, RPC_INVALID_PARAMETER);

        // On a wallet without [pools] transparent, p2pkh is -8 with the enabling remedy.
        let shielded_only = handle_with_pools(false, enabled);
        let err = parse_receiver_types_array(Some(&json!(["p2pkh"])), &shielded_only).unwrap_err();
        assert_eq!(err.code, RPC_INVALID_PARAMETER);
        assert!(
            err.message.contains("[pools] transparent = true"),
            "{}",
            err.message
        );
    }

    /// The shielded half of the same argument: omitted/empty defers to the wallet's default,
    /// enabled pools pass, a disabled pool and an unknown token are `-8`.
    #[test]
    fn receiver_types_array_shielded() {
        use crate::error::codes::RPC_INVALID_PARAMETER;
        let wallet = handle_with_pools(false, crate::pools::ReceiverSet::single(Receiver::Orchard));

        for omitted in [None, Some(json!(null)), Some(json!([]))] {
            let parsed = parse_receiver_types_array(omitted.as_ref(), &wallet).unwrap();
            assert!(matches!(parsed, ReceiverRequest::Default), "{omitted:?}");
        }

        let set =
            shielded_set(parse_receiver_types_array(Some(&json!(["orchard"])), &wallet).unwrap());
        assert!(set.contains(Receiver::Orchard));

        // Sapling is a valid pool but not enabled on this wallet.
        let err = parse_receiver_types_array(Some(&json!(["sapling"])), &wallet).unwrap_err();
        assert_eq!(err.code, RPC_INVALID_PARAMETER);

        // An unknown token, and a non-array argument.
        for bad in [json!(["bogus"]), json!("orchard")] {
            assert_eq!(
                parse_receiver_types_array(Some(&bad), &wallet)
                    .unwrap_err()
                    .code,
                RPC_INVALID_PARAMETER,
                "{bad} should be -8"
            );
        }
    }

    // The enablement check `getnewaddress` applies once it has the handle is
    // `ReceiverSet::is_subset_of`, asserted in both directions by `pools::tests::subset_check`;
    // the token parsing that feeds it is `receiver_tokens_single_and_list` above. Composing the
    // two here proved neither.

    #[test]
    fn account_arg_only_zero_is_valid() {
        use crate::error::codes::{RPC_INVALID_PARAMETER, RPC_WALLET_ERROR};

        // The single account is 0.
        assert_eq!(parse_account_arg(Some(&json!(0))).unwrap(), 0);

        // Missing -> -1 (Bitcoin Core's help path for an omitted required argument).
        assert_eq!(
            parse_account_arg(None).unwrap_err().code,
            crate::error::codes::RPC_MISC_ERROR
        );

        // In-range but not the wallet's only account -> -4 "has not been generated".
        let err = parse_account_arg(Some(&json!(1))).unwrap_err();
        assert_eq!(err.code, RPC_WALLET_ERROR);
        assert!(err.message.contains("single account"), "{}", err.message);

        // Out of range / negative / non-integer -> -8.
        for bad in [json!(-1), json!((1i64 << 31) - 1), json!(1.5), json!("0")] {
            assert_eq!(
                parse_account_arg(Some(&bad)).unwrap_err().code,
                RPC_INVALID_PARAMETER,
                "{bad} should be -8"
            );
        }
    }

    #[test]
    fn diversifier_index_arg_parsing() {
        use crate::error::codes::RPC_INVALID_PARAMETER;

        // Omitted / null -> next-available (None).
        assert!(parse_diversifier_index_arg(None).unwrap().is_none());
        assert!(parse_diversifier_index_arg(Some(&Value::Null))
            .unwrap()
            .is_none());

        // A plain non-negative integer round-trips through DiversifierIndex back to the same u128.
        for n in [0u128, 1, 42, 4_500_000_000] {
            let di = parse_diversifier_index_arg(Some(&json!(n)))
                .unwrap()
                .expect("a value");
            assert_eq!(u128::from(di), n);
        }

        // Fractional, negative, and non-numeric are all -8 "unsigned integer".
        for bad in [json!(1.5), json!(-1), json!("3"), json!([])] {
            assert_eq!(
                parse_diversifier_index_arg(Some(&bad)).unwrap_err().code,
                RPC_INVALID_PARAMETER,
                "{bad} should be -8"
            );
        }

        // Beyond the 11-byte (~2^88) diversifier space -> -8 "too large".
        let too_large = json!(1u128 << 100);
        let err = parse_diversifier_index_arg(Some(&too_large)).unwrap_err();
        assert_eq!(err.code, RPC_INVALID_PARAMETER);
        assert!(err.message.contains("too large"), "{}", err.message);
    }

    #[test]
    fn privacy_from_policy_maps_every_case() {
        use SendPrivacy::*;
        // Omitted and LegacyCompat fall back to the configured default (both directions).
        assert_eq!(privacy_from_policy(None, FullPrivacy).unwrap(), FullPrivacy);
        assert_eq!(
            privacy_from_policy(None, AllowRevealedRecipients).unwrap(),
            AllowRevealedRecipients
        );
        assert_eq!(
            privacy_from_policy(Some("LegacyCompat"), FullPrivacy).unwrap(),
            FullPrivacy
        );
        // Explicit FullPrivacy.
        assert_eq!(
            privacy_from_policy(Some("FullPrivacy"), AllowRevealedRecipients).unwrap(),
            FullPrivacy
        );
        // AllowRevealedAmounts is its own rung: cross-pool allowed, transparent recipient not.
        // It must NOT collapse onto AllowRevealedRecipients.
        assert_eq!(
            privacy_from_policy(Some("AllowRevealedAmounts"), FullPrivacy).unwrap(),
            AllowRevealedAmounts
        );
        // AllowRevealedRecipients is its own rung: it must NOT imply transparent inputs.
        assert_eq!(
            privacy_from_policy(Some("AllowRevealedRecipients"), FullPrivacy).unwrap(),
            AllowRevealedRecipients
        );
        // AllowRevealedSenders is a real rung (it gates transparent-funded sends - z_sendmany's
        // transparent fromaddress). AllowLinkingAccountAddresses implies revealed senders in
        // zcashd; zecd is single-account (nothing extra to link), so it maps onto the same rung.
        for p in ["AllowRevealedSenders", "AllowLinkingAccountAddresses"] {
            assert_eq!(
                privacy_from_policy(Some(p), FullPrivacy).unwrap(),
                AllowRevealedSenders,
                "{p}"
            );
        }
        // The fully-transparent policies map onto AllowFullyTransparent (kept-transparent change).
        for p in ["AllowFullyTransparent", "NoPrivacy"] {
            assert_eq!(
                privacy_from_policy(Some(p), FullPrivacy).unwrap(),
                AllowFullyTransparent,
                "{p}"
            );
        }
        // An unknown policy is -8.
        let err = privacy_from_policy(Some("nope"), FullPrivacy).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_PARAMETER);
    }

    #[test]
    fn parse_opid_filter_handles_all_shapes() {
        use crate::error::codes;
        let req = |params: Vec<Value>| RpcRequest {
            id: Value::Null,
            method: "z_getoperationstatus".into(),
            params,
        };
        // Absent or null -> no filter (all of the wallet's ops).
        assert!(parse_opid_filter(&req(vec![]), 0).unwrap().is_none());
        assert!(parse_opid_filter(&req(vec![Value::Null]), 0)
            .unwrap()
            .is_none());
        // A well-formed array parses.
        let ids = parse_opid_filter(
            &req(vec![json!(["opid-00000000-0000-0000-0000-000000000000"])]),
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ids.len(), 1);
        // A malformed opid, a non-string element, and a non-array param are all -8.
        for bad in [json!(["not-an-opid"]), json!([123]), json!("notarray")] {
            let err = parse_opid_filter(&req(vec![bad]), 0).unwrap_err();
            assert_eq!(err.code, codes::RPC_INVALID_PARAMETER);
        }
    }

    #[test]
    fn wait_timeout_parses_defaults_clamps_and_rejects() {
        use crate::error::codes;
        let req = |params: Vec<Value>| RpcRequest {
            id: Value::Null,
            method: "z_waitforoperation".into(),
            params,
        };
        // Absent or null takes the default; an explicit value is honored, including 0 (which
        // means "return the current status without blocking").
        assert_eq!(
            wait_timeout_secs(&req(vec![json!("opid-x")]), 1).unwrap(),
            DEFAULT_WAIT_OPERATION_TIMEOUT_SECS
        );
        assert_eq!(
            wait_timeout_secs(&req(vec![json!("opid-x"), Value::Null]), 1).unwrap(),
            DEFAULT_WAIT_OPERATION_TIMEOUT_SECS
        );
        assert_eq!(
            wait_timeout_secs(&req(vec![json!("opid-x"), json!(0)]), 1).unwrap(),
            0
        );
        assert_eq!(
            wait_timeout_secs(&req(vec![json!("opid-x"), json!(5)]), 1).unwrap(),
            5
        );
        // Past the ceiling it clamps (a blocking call holds a work-queue permit), never errors.
        assert_eq!(
            wait_timeout_secs(&req(vec![json!("opid-x"), json!(i64::MAX)]), 1).unwrap(),
            MAX_WAIT_OPERATION_TIMEOUT_SECS
        );
        // A negative or non-integer timeout is -8.
        for bad in [json!(-1), json!("soon"), json!(1.5), json!([30])] {
            let err = wait_timeout_secs(&req(vec![json!("opid-x"), bad.clone()]), 1).unwrap_err();
            assert_eq!(err.code, codes::RPC_INVALID_PARAMETER, "{bad}");
        }
    }

    fn status(fully_scanned: u32) -> SyncStatus {
        SyncStatus {
            fully_scanned: Some(fully_scanned),
            chain_tip: Some(fully_scanned + 5),
            ..Default::default()
        }
    }

    fn out(
        from: bool,
        to: bool,
        value: i64,
        addr: Option<&str>,
        is_change: bool,
    ) -> TxOutputRecord {
        TxOutputRecord {
            pool: 3,
            output_index: 0,
            from_account: from.then(uuid::Uuid::new_v4),
            to_account: to.then(uuid::Uuid::new_v4),
            to_address: addr.map(str::to_string),
            value,
            is_change,
            // `None` = not received on a known external address: a pure send, or - for the
            // `is_change` outputs the tests build - true internal change. A deliberate
            // self-payment (external scope) is built with [`self_payment_out`].
            recipient_key_scope: None,
            memo: None,
            diversifier_index: None,
        }
    }

    /// A deliberate self-payment: the wallet both spent into this output (`from`) and received
    /// it (`to`) on one of its own *external* (user-facing) addresses. librustzcash flags such
    /// an output `is_change` (the receiving account also spent in the tx - scanning's
    /// `find_received`), but the external key scope keeps it visible as a real send+receive pair.
    fn self_payment_out(value: i64, addr: &str) -> TxOutputRecord {
        TxOutputRecord {
            recipient_key_scope: Some(read::EXTERNAL_KEY_SCOPE),
            ..out(true, true, value, Some(addr), true)
        }
    }

    /// An explicit shielded `fromaddress` funds a send from the pool families its receivers can
    /// hold, and nothing else: a bare Sapling address or a Sapling-only UA is the Sapling family,
    /// an Orchard-only UA the Orchard family (Ironwood included), and a UA carrying both - with or
    /// without a transparent receiver, which never makes UTXOs a source - stays unrestricted.
    #[test]
    fn an_explicit_shielded_source_is_restricted_to_its_receivers_pools() {
        use crate::wallet::ShieldedFamily;
        use zcash_keys::keys::UnifiedAddressRequest;

        let net = crate::network::ZNetwork::Test;
        let mnemonic = <bip0039::Mnemonic<bip0039::English>>::from_phrase(
            "mechanic vehicle helmet decide plug gorilla frost dial october \
             midnight culture idea mountain fame park social drip bid doctor scatter glance defy \
             moment stage",
        )
        .unwrap();
        let ufvk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &net,
            &mnemonic.to_seed(""),
            zip32::AccountId::try_from(0u32).unwrap(),
        )
        .unwrap()
        .to_unified_full_viewing_key();
        // Index 0 carries a valid Sapling receiver for this phrase (its default address index).
        let all = ufvk
            .address(
                zip32::DiversifierIndex::from(0u32),
                UnifiedAddressRequest::ALLOW_ALL,
            )
            .unwrap()
            .encode(&net);
        let only = |r: Receiver| {
            crate::address::issued_encoding(&net, &all, &ReceiverSet::single(r)).unwrap()
        };
        let both = crate::address::issued_encoding(
            &net,
            &all,
            &ReceiverSet::new(vec![Receiver::Sapling, Receiver::Orchard]).unwrap(),
        )
        .unwrap();
        let bare_sapling = crate::address::single_receiver_for_pool(&net, &all, 2).unwrap();
        let family = |s: &str| {
            shielded_family_of(&crate::address::decode_on_network(&net, s).expect("decodes"))
        };

        assert_eq!(family(&bare_sapling), Some(ShieldedFamily::Sapling));
        assert_eq!(
            family(&only(Receiver::Sapling)),
            Some(ShieldedFamily::Sapling)
        );
        assert_eq!(
            family(&only(Receiver::Orchard)),
            Some(ShieldedFamily::Orchard)
        );
        assert_eq!(family(&both), None, "both families: the whole account");
        assert_eq!(
            family(&all),
            None,
            "a transparent receiver beside both shielded ones changes nothing"
        );
    }

    /// The property that makes one display rule right for both directions: a payer and a payee
    /// looking at the same on-chain output print the **same** address.
    ///
    /// Both sides are reduced to the receiver the output actually paid, which is the only thing
    /// the chain carries. Reporting an incoming output under a multi-receiver encoding instead
    /// would have the recipient name an envelope the sender never saw, and would make the string
    /// depend on `[pools] default_receivers` - so changing that setting would rewrite history.
    #[test]
    fn a_payer_and_a_payee_print_the_same_address_for_one_output() {
        use zcash_keys::keys::UnifiedAddressRequest;

        let net = crate::network::ZNetwork::Test;
        // The all-receivers encoding a restored wallet records for a funded index, and the
        // Orchard-only one this wallet issues - two spellings of one diversifier index.
        let mnemonic = <bip0039::Mnemonic<bip0039::English>>::from_phrase(
            "mechanic vehicle helmet decide plug gorilla frost dial october \
             midnight culture idea mountain fame park social drip bid doctor scatter glance defy \
             moment stage",
        )
        .unwrap();
        let ufvk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &net,
            &mnemonic.to_seed(""),
            zip32::AccountId::try_from(0u32).unwrap(),
        )
        .unwrap()
        .to_unified_full_viewing_key();
        let j = zip32::DiversifierIndex::from(0u32);
        let all_receivers = ufvk
            .address(j, UnifiedAddressRequest::ALLOW_ALL)
            .unwrap()
            .encode(&net);
        let orchard_only = crate::address::issued_encoding(
            &net,
            &all_receivers,
            &ReceiverSet::single(crate::pools::Receiver::Orchard),
        )
        .unwrap();

        // The payee's row: received, recorded under whichever encoding was on disk.
        let received = TxOutputRecord {
            to_account: Some(uuid::Uuid::new_v4()),
            from_account: None,
            ..out(false, true, 1, Some(&all_receivers), false)
        };
        // The payer's row: sent, recorded under the address they typed - either spelling.
        let sent_full = out(true, false, 1, Some(&all_receivers), false);
        let sent_narrow = out(true, false, 1, Some(&orchard_only), false);

        let payee = display_address(&net, &received);
        assert_eq!(payee, display_address(&net, &sent_full));
        assert_eq!(payee, display_address(&net, &sent_narrow));
        assert_eq!(
            payee, orchard_only,
            "an Orchard output reduces to the Orchard receiver, whatever envelope carried it"
        );
    }

    /// ZIP-302 text memo bytes (a 512-byte field whose UTF-8 prefix decodes to `s`).
    fn text_memo_bytes(s: &str) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[..s.len()].copy_from_slice(s.as_bytes());
        b
    }

    fn tx(
        mined: Option<u32>,
        expired: bool,
        fee: Option<u64>,
        outputs: Vec<TxOutputRecord>,
    ) -> TxRecord {
        TxRecord {
            mined_height: mined,
            txid_hex: "ab".repeat(32),
            expiry_height: None,
            account_balance_delta: 0,
            fee_paid: fee,
            block_time: mined.map(|_| 1_700_000_000),
            expired_unmined: expired,
            tx_index: mined.map(|_| 2),
            block_hash: mined.map(|_| "cd".repeat(32)),
            created_time: None,
            outputs,
            raw: None,
        }
    }

    #[test]
    fn minconf_policy_maps_bitcoind_semantics() {
        // Omitted/null: the wallet's configured policy (ZIP-315 3/10 unless overridden in
        // `[spend]`), i.e. spendability.
        for v in [None, Some(&Value::Null)] {
            let p = minconf_policy(v, ConfirmationsPolicy::default()).unwrap();
            assert_eq!((p.trusted().get(), p.untrusted().get()), (3, 10));
        }
        // An explicit minconf overrides both bounds symmetrically. 0 (Bitcoin Core's
        // default) is served as 1: shielded notes are never spendable unmined.
        for (arg, want) in [(0, 1), (1, 1), (6, 6)] {
            let p = minconf_policy(Some(&json!(arg)), ConfirmationsPolicy::default()).unwrap();
            assert_eq!((p.trusted().get(), p.untrusted().get()), (want, want));
        }
        // Wrong type is a -3, like Bitcoin Core's typed argument parsing.
        let e = minconf_policy(Some(&json!("six")), ConfirmationsPolicy::default()).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_TYPE_ERROR);
    }

    #[test]
    fn getbalance_dummy_must_be_star() {
        assert!(check_balance_dummy(None).is_ok());
        assert!(check_balance_dummy(Some(&Value::Null)).is_ok());
        assert!(check_balance_dummy(Some(&json!("*"))).is_ok());
        let e = check_balance_dummy(Some(&json!("account1"))).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_METHOD_DEPRECATED);
        let e = check_balance_dummy(Some(&json!(7))).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_TYPE_ERROR);
    }

    fn note(
        conf_height: Option<u32>,
        value: u64,
        trusted: bool,
        address: Option<&str>,
    ) -> read::UnspentNote {
        read::UnspentNote {
            txid: "ab".repeat(32),
            vout: 0,
            value,
            mined_height: conf_height,
            trusted,
            address: address.map(str::to_string),
            pool: 3,
            generated: false,
        }
    }

    #[test]
    fn listunspent_filters_depth_safety_and_addresses() {
        let st = status(100); // fully_scanned 100
        let notes = vec![
            note(Some(91), 10, false, Some("addr-a")),  // 10 conf
            note(Some(100), 20, false, Some("addr-b")), // 1 conf
            note(None, 30, true, None),                 // own unconfirmed change: safe
            note(None, 40, false, Some("addr-a")),      // foreign 0-conf: unsafe
        ];
        // Defaults (minconf 1): the two mined notes.
        let r = unspent_json(&notes, &st, 1, 9_999_999, None, true);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0]["address"], json!("addr-a"));
        assert_eq!(r[0]["safe"], json!(true));
        // minconf 0 picks up both unconfirmed notes; include_unsafe=false drops the
        // foreign one but keeps our own change.
        assert_eq!(unspent_json(&notes, &st, 0, 9_999_999, None, true).len(), 4);
        let safe_only = unspent_json(&notes, &st, 0, 9_999_999, None, false);
        assert_eq!(safe_only.len(), 3);
        assert!(safe_only.iter().all(|e| e["safe"] == json!(true)));
        // maxconf bounds the depth from above.
        assert_eq!(unspent_json(&notes, &st, 1, 5, None, true).len(), 1);
        // The address filter matches the recorded receiving address; notes without one
        // (change) never match.
        let f: BTreeSet<String> = ["addr-a".to_string()].into();
        let r = unspent_json(&notes, &st, 0, 9_999_999, Some(&f), true);
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|e| e["address"] == json!("addr-a")));
    }

    #[test]
    fn listunspent_surfaces_pool_label() {
        let st = status(100);
        let pooled = |pool: i64| read::UnspentNote {
            txid: "cd".repeat(32),
            vout: 0,
            value: 10,
            mined_height: Some(100),
            trusted: true,
            address: None,
            pool,
            generated: false,
        };
        let notes = vec![pooled(2), pooled(3), pooled(4)];
        let r = unspent_json(&notes, &st, 1, 9_999_999, None, true);
        assert_eq!(r[0]["pool"], json!("sapling"));
        assert_eq!(r[1]["pool"], json!("orchard"));
        assert_eq!(r[2]["pool"], json!("ironwood"));
    }

    #[test]
    fn listunspent_param_parsing() {
        // Depth params: strict typing, defaults on omission.
        assert_eq!(depth_param(None, "minconf", 1).unwrap(), 1);
        assert_eq!(depth_param(Some(&json!(6)), "minconf", 1).unwrap(), 6);
        let e = depth_param(Some(&json!("6")), "minconf", 1).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_TYPE_ERROR);

        // Address filter: a valid testnet UA passes, duplicates are -8, garbage is -5,
        // non-arrays are -3, and empty/omitted means no filter.
        let net = crate::network::ZNetwork::Test;
        let ua = "utest12r53eljnr7kev8ychw3ahzjgm6fwxm7fd8vfay7hn9uylj05x0pxxhze800h9dcgyr8hkc7kz3s2crnrhjcy2p90yfce2vl8mq667zw0";
        assert!(addresses_filter(None, &net).unwrap().is_none());
        assert!(addresses_filter(Some(&json!([])), &net).unwrap().is_none());
        let f = addresses_filter(Some(&json!([ua])), &net).unwrap().unwrap();
        assert!(f.contains(ua));
        let e = addresses_filter(Some(&json!([ua, ua])), &net).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_INVALID_PARAMETER);
        let e = addresses_filter(Some(&json!(["nonsense"])), &net).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);
        let e = addresses_filter(Some(&json!("addr")), &net).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_TYPE_ERROR);
    }

    #[test]
    fn send_params_match_bitcoind() {
        let net = crate::network::ZNetwork::Test;
        let revealed = SendPrivacy::AllowRevealedRecipients;
        let ua = "utest12r53eljnr7kev8ychw3ahzjgm6fwxm7fd8vfay7hn9uylj05x0pxxhze800h9dcgyr8hkc7kz3s2crnrhjcy2p90yfce2vl8mq667zw0";
        // Zero amounts are a -3 "Invalid amount" for the Bitcoin-Core-dialect sends (allow_zero
        // = false); positive ones build.
        let e = build_payment(Coin::Zcash, &net, revealed, ua, &json!(0), None, false).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_TYPE_ERROR);
        assert!(e.message.contains("Invalid amount"), "{}", e.message);
        assert!(build_payment(Coin::Zcash, &net, revealed, ua, &json!(0.1), None, false).is_ok());
        // z_sendmany permits a zero-valued output (memo-only send): allow_zero = true accepts it.
        assert!(build_payment(
            Coin::Zcash,
            &net,
            revealed,
            ua,
            &json!(0),
            Some("f00f"),
            true
        )
        .is_ok());
        assert!(build_payment(Coin::Zcash, &net, revealed, ua, &json!(0), None, true).is_ok());

        // A TEX recipient is a -8 under every policy - paying one needs a two-transaction
        // ZIP-320 proposal - while the bare t-address carrying the same key hash still builds
        // wherever transparent recipients are allowed.
        use zcash_keys::encoding::AddressCodec as _;
        let tex = zcash_keys::address::Address::Tex([7u8; 20]).encode(&net);
        let taddr =
            zcash_transparent::address::TransparentAddress::PublicKeyHash([7u8; 20]).encode(&net);
        for policy in [
            SendPrivacy::FullPrivacy,
            SendPrivacy::AllowRevealedAmounts,
            SendPrivacy::AllowRevealedRecipients,
            SendPrivacy::AllowRevealedSenders,
            SendPrivacy::AllowFullyTransparent,
        ] {
            let e = build_payment(Coin::Zcash, &net, policy, &tex, &json!(0.1), None, false)
                .unwrap_err();
            assert_eq!(
                e.code,
                crate::error::codes::RPC_INVALID_PARAMETER,
                "{policy:?}"
            );
            assert!(e.message.contains("TEX"), "{}", e.message);
        }
        assert!(build_payment(
            Coin::Zcash,
            &net,
            revealed,
            &taddr,
            &json!(0.1),
            None,
            false
        )
        .is_ok());

        // verbose: bare txid by default, {txid, fee_reason} object when set, -3 on junk.
        assert!(!verbose_param(None).unwrap());
        assert!(verbose_param(Some(&json!(true))).unwrap());
        assert_eq!(
            verbose_param(Some(&json!("yes"))).unwrap_err().code,
            crate::error::codes::RPC_TYPE_ERROR
        );
        assert_eq!(send_result("ab".repeat(32), false), json!("ab".repeat(32)));
        let v = send_result("ab".repeat(32), true);
        assert_eq!(v["txid"], json!("ab".repeat(32)));
        assert_eq!(v["fee_reason"], json!("ZIP 317"));
    }

    #[test]
    fn memo_fields_ride_on_entries_with_memos() {
        // A text memo yields both hex and decoded forms.
        let mut t = tx(
            Some(50),
            false,
            None,
            vec![out(false, true, 5, Some("ua"), false)],
        );
        t.outputs[0].memo = Some(b"invoice 42".to_vec());
        let e = tx_entries(&NET, &t, 1, 0, None);
        assert_eq!(e[0]["memo"], json!(hex::encode(b"invoice 42")));
        assert_eq!(e[0]["memoStr"], json!("invoice 42"));

        // Empty (0xF6) and absent memos add nothing; an arbitrary-data memo (first byte
        // 0xFF) is hex-only.
        t.outputs[0].memo = Some(vec![0xF6]);
        let e = tx_entries(&NET, &t, 1, 0, None);
        assert!(e[0].get("memo").is_none() && e[0].get("memoStr").is_none());
        t.outputs[0].memo = Some(vec![0xFF, 0x01, 0x02]);
        let e = tx_entries(&NET, &t, 1, 0, None);
        assert_eq!(e[0]["memo"], json!("ff0102"));
        assert!(e[0].get("memoStr").is_none());
    }

    #[test]
    fn sendtoaddress_memo_param_builds_and_validates() {
        let net = crate::network::ZNetwork::Test;
        let p = SendPrivacy::AllowRevealedRecipients;
        let ua = "utest12r53eljnr7kev8ychw3ahzjgm6fwxm7fd8vfay7hn9uylj05x0pxxhze800h9dcgyr8hkc7kz3s2crnrhjcy2p90yfce2vl8mq667zw0";
        // A hex memo to a shielded recipient builds.
        assert!(build_payment(Coin::Zcash, &net, p, ua, &json!(0.1), Some("f00f"), false).is_ok());
        // Bad hex and oversized memos are -8 with zcashd's messages.
        let e =
            build_payment(Coin::Zcash, &net, p, ua, &json!(0.1), Some("xyz"), false).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_INVALID_PARAMETER);
        assert!(e.message.contains("hexadecimal"), "{}", e.message);
        let e = build_payment(
            Coin::Zcash,
            &net,
            p,
            ua,
            &json!(0.1),
            Some(&"ab".repeat(513)),
            false,
        )
        .unwrap_err();
        assert!(e.message.contains("512"), "{}", e.message);
        // A memo to a transparent recipient is rejected.
        use zcash_keys::encoding::AddressCodec as _;
        let taddr =
            zcash_transparent::address::TransparentAddress::PublicKeyHash([0u8; 20]).encode(&net);
        let e = build_payment(
            Coin::Zcash,
            &net,
            p,
            &taddr,
            &json!(0.1),
            Some("f00f"),
            false,
        )
        .unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_INVALID_PARAMETER);
        assert!(e.message.contains("transparent"), "{}", e.message);
    }

    #[test]
    fn full_privacy_rejects_transparent_recipients() {
        use zcash_keys::encoding::AddressCodec as _;
        let net = crate::network::ZNetwork::Test;
        // An Orchard-receiving UA and a bare Sapling address both have a shielded receiver, so
        // both pass the per-recipient FullPrivacy pre-check (whether the *transaction* stays in
        // one pool is decided later, on the built proposal, in the actor).
        let ua = "utest12r53eljnr7kev8ychw3ahzjgm6fwxm7fd8vfay7hn9uylj05x0pxxhze800h9dcgyr8hkc7kz3s2crnrhjcy2p90yfce2vl8mq667zw0";
        let sapling = "ztestsapling1knww2nyjc62njkard0jmx7hlsj6twxmxwprn7anvrv4dc2zxanl3nemc0qx2hvplxmd2uau8gyw";
        let taddr =
            zcash_transparent::address::TransparentAddress::PublicKeyHash([0u8; 20]).encode(&net);

        // FullPrivacy: any shielded recipient passes build_payment; a transparent recipient is
        // -8 with a self-diagnosing message; the default policy allows all of them.
        assert!(build_payment(
            Coin::Zcash,
            &net,
            SendPrivacy::FullPrivacy,
            ua,
            &json!(0.1),
            None,
            false
        )
        .is_ok());
        assert!(build_payment(
            Coin::Zcash,
            &net,
            SendPrivacy::FullPrivacy,
            sapling,
            &json!(0.1),
            None,
            false
        )
        .is_ok());
        let e = build_payment(
            Coin::Zcash,
            &net,
            SendPrivacy::FullPrivacy,
            &taddr,
            &json!(0.1),
            None,
            false,
        )
        .unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_INVALID_PARAMETER);
        assert!(e.message.contains("privacy_policy"), "{}", e.message);
        assert!(e.message.contains("FullPrivacy"), "{}", e.message);

        // AllowRevealedAmounts opts into revealed *amounts* (cross-pool) but NOT revealed
        // *recipients*: shielded recipients pass, but a transparent recipient is still -8 (the
        // bug was that it collapsed onto AllowRevealedRecipients and silently paid transparent).
        let amounts = SendPrivacy::AllowRevealedAmounts;
        assert!(build_payment(Coin::Zcash, &net, amounts, ua, &json!(0.1), None, false).is_ok());
        assert!(build_payment(
            Coin::Zcash,
            &net,
            amounts,
            sapling,
            &json!(0.1),
            None,
            false
        )
        .is_ok());
        let e = build_payment(Coin::Zcash, &net, amounts, &taddr, &json!(0.1), None, false)
            .unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_INVALID_PARAMETER);
        assert!(e.message.contains("AllowRevealedAmounts"), "{}", e.message);

        // AllowRevealedRecipients allows the transparent recipient.
        assert!(build_payment(
            Coin::Zcash,
            &net,
            SendPrivacy::AllowRevealedRecipients,
            &taddr,
            &json!(0.1),
            None,
            false
        )
        .is_ok());

        // AllowFullyTransparent is strictly more permissive than AllowRevealedRecipients, so it
        // must ALSO accept a transparent recipient - otherwise the `build_payment` pre-check -8s
        // the recipient and the fully-transparent (t->t) spend path is unreachable. (Regression
        // guard: the edge-fixes merge left `allows_transparent_recipient` without this rung, which
        // broke the regtest_transparent_t2t e2e.)
        assert!(build_payment(
            Coin::Zcash,
            &net,
            SendPrivacy::AllowFullyTransparent,
            &taddr,
            &json!(0.1),
            None,
            false
        )
        .is_ok());
    }

    /// `z_validateaddress` reports the kind of every address zecd understands, not only
    /// shielded ones as zcashd does, and carries the ownership flag `validateaddress`
    /// deliberately lacks. An address that does not parse is the bare verdict and nothing else.
    #[test]
    fn z_validateaddress_reports_kind_and_ownership() {
        use zcash_keys::address::Address;
        let net = crate::network::regtest();

        let invalid = z_validateaddress_json(None, "nonsense", false);
        assert_eq!(invalid, json!({ "isvalid": false }));
        assert!(
            invalid.get("address").is_none() && invalid.get("ismine").is_none(),
            "an unparseable address echoes nothing: {invalid}"
        );

        // A transparent address: zcashd would call this invalid; zecd names its kind.
        let taddr = "tmGqwWtL7RsbxikDSN26gsbicxVr2xJNe86";
        let decoded =
            Address::decode(&crate::network::ZNetwork::Test, taddr).expect("decode t-addr");
        let v = z_validateaddress_json(Some(&decoded), taddr, false);
        assert_eq!(v["isvalid"], json!(true));
        assert_eq!(v["address_type"], json!("p2pkh"));
        assert_eq!(v["ismine"], json!(false));
        assert!(
            v.get("receivers").is_none(),
            "a bare address is its own receiver, so no list: {v}"
        );

        // A unified address lists its receivers. The address is the development wallet's
        // testnet UA, so this needs no chain or wallet database.
        let ua = concat!(
            "utest12r53eljnr7kev8ychw3ahzjgm6fwxm7fd8vfay7hn9uylj05x0pxxhze800h9dcgyr8",
            "hkc7kz3s2crnrhjcy2p90yfce2vl8mq667zw0"
        );
        let decoded = Address::decode(&crate::network::ZNetwork::Test, ua).expect("decode UA");
        let v = z_validateaddress_json(Some(&decoded), ua, true);
        assert_eq!(v["address_type"], json!("unified"));
        assert_eq!(v["ismine"], json!(true));
        let receivers = v["receivers"].as_array().expect("receiver list");
        assert!(
            !receivers.is_empty() && !receivers.iter().any(|r| r == "transparent"),
            "receivers use zcashd's names, never zecd's `transparent`: {receivers:?}"
        );
        let _ = net;
    }

    #[test]
    fn getaddressinfo_shape_matches_bitcoind() {
        use crate::address::Validation;
        // Invalid addresses are a -5 error, not an isvalid:false body.
        let invalid = Validation {
            is_valid: false,
            is_orchard: false,
            receiver_types: Vec::new(),
            script_pub_key: None,
            is_script: false,
        };
        let e = addressinfo_json(invalid, "nonsense", false, None, None, None).unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);

        // Valid: Bitcoin Core's field set, without an isvalid field. The shape is identical
        // on watch-only (UFVK) wallets: master's `iswatchonly` is deprecated/always-false
        // and `solvable` ignores the lack of private keys, so neither field varies - the
        // watch-only signal is `getwalletinfo.private_keys_enabled`.
        let valid = || Validation {
            is_valid: true,
            is_orchard: true,
            receiver_types: vec!["orchard"],
            script_pub_key: None,
            is_script: false,
        };
        let o = addressinfo_json(valid(), "utest1abc", true, Some(false), None, Some(7)).unwrap();
        // The resolved diversifier index is reported; it is the only derivation-shaped field
        // a shielded address carries (the BIP 44 trio stays absent, asserted below).
        assert_eq!(o["diversifier_index"], json!(7));
        let o = addressinfo_json(valid(), "utest1abc", true, Some(false), None, None).unwrap();
        assert!(o.get("diversifier_index").is_none());
        assert!(o.get("isvalid").is_none());
        assert_eq!(o["address"], json!("utest1abc"));
        assert_eq!(o["ismine"], json!(true));
        // The receiver-consistency flag is surfaced when computable (here: a spliced UA).
        assert_eq!(o["receivers_consistent"], json!(false));
        assert_eq!(o["solvable"], json!(true));
        assert_eq!(o["iswatchonly"], json!(false));
        assert_eq!(o["iswitness"], json!(false));
        assert_eq!(o["scriptPubKey"], json!(""));
        // Extension fields: the address's receiver verdicts.
        assert_eq!(o["isvalid_orchard"], json!(true));
        assert_eq!(o["receiver_types"], json!(["orchard"]));
        // zecd is stateless: the labels field is always empty.
        assert_eq!(o["labels"], json!([]));
        // A shielded address carries no BIP 44 derivation, so the transparent derivation fields
        // are absent entirely rather than present-and-null.
        assert!(o.get("hdkeypath").is_none());
        assert!(o.get("address_index").is_none());
        assert!(o.get("ischange").is_none());
    }

    /// An own transparent address reports where it sits in the BIP 44 chain: Bitcoin Core's
    /// `hdkeypath`/`ischange` plus the `address_index` extension, which is the index
    /// `z_getaddressforaccount 0 ["p2pkh"] <index>` re-derives it at.
    #[test]
    fn getaddressinfo_reports_transparent_derivation() {
        use crate::address::Validation;
        use crate::wallet::read::TransparentDerivation;
        let valid = || Validation {
            is_valid: true,
            is_orchard: false,
            receiver_types: vec!["transparent"],
            script_pub_key: Some("76a914...88ac".to_string()),
            is_script: false,
        };
        let external = TransparentDerivation {
            account_index: Some(0),
            scope: 0,
            address_index: 7,
        };
        let o = addressinfo_json(
            valid(),
            "tmExample",
            true,
            None,
            Some((external, crate::network::ZNetwork::Test)),
            None,
        )
        .unwrap();
        // Testnet's BIP 44 coin type is 1 (mainnet's is 133).
        assert_eq!(o["hdkeypath"], json!("m/44'/1'/0'/0/7"));
        assert_eq!(o["address_index"], json!(7));
        assert_eq!(o["ischange"], json!(false));

        // An internal (change) address is flagged as such, and its path carries change level 1.
        let internal = TransparentDerivation {
            account_index: Some(0),
            scope: 1,
            address_index: 3,
        };
        let o = addressinfo_json(
            valid(),
            "tmChange",
            true,
            None,
            Some((internal, crate::network::ZNetwork::Main)),
            None,
        )
        .unwrap();
        assert_eq!(o["hdkeypath"], json!("m/44'/133'/0'/1/3"));
        assert_eq!(o["ischange"], json!(true));

        // A watch-only account imported from a UFVK records no ZIP 32 derivation, so the full
        // path can't be stated - the index still can.
        let no_account = TransparentDerivation {
            account_index: None,
            scope: 0,
            address_index: 9,
        };
        let o = addressinfo_json(
            valid(),
            "tmWatchOnly",
            true,
            None,
            Some((no_account, crate::network::ZNetwork::Test)),
            None,
        )
        .unwrap();
        assert!(o.get("hdkeypath").is_none());
        assert_eq!(o["address_index"], json!(9));
    }

    #[test]
    fn receive_entry_shape() {
        let t = tx(
            Some(100),
            false,
            None,
            vec![out(false, true, 150_000_000, Some("ua"), false)],
        );
        let st = status(102);
        let e = tx_entries(&NET, &t, tx_confirmations(&st, &t), tx_time(&t, None), None);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0]["category"], "receive");
        assert_eq!(e[0]["amount"].to_string(), "1.50000000");
        assert_eq!(e[0]["confirmations"], json!(3));
        // Mined: Bitcoin Core's block fields, and no `trusted` (that rides on unmined txs).
        assert_eq!(e[0]["blockheight"], json!(100));
        assert_eq!(e[0]["blockhash"], json!("cd".repeat(32)));
        assert_eq!(e[0]["blockindex"], json!(2));
        assert_eq!(e[0]["blocktime"], json!(1_700_000_000));
        assert_eq!(e[0]["walletconflicts"], json!([]));
        assert_eq!(e[0]["time"], json!(1_700_000_000));
        assert_eq!(e[0]["timereceived"], json!(1_700_000_000));
        assert!(e[0].get("trusted").is_none());
        // `abandoned`/`fee` ride on send entries only.
        assert!(e[0].get("abandoned").is_none());
        assert!(e[0].get("fee").is_none());
    }

    #[test]
    fn send_entry_is_negative_with_fee() {
        let t = tx(
            Some(50),
            false,
            Some(10_000),
            vec![out(true, false, 150_000_000, Some("dest"), false)],
        );
        let e = tx_entries(&NET, &t, 1, tx_time(&t, None), None);
        assert_eq!(e[0]["category"], "send");
        assert_eq!(e[0]["amount"].to_string(), "-1.50000000");
        assert_eq!(e[0]["fee"].to_string(), "-0.00010000");
        assert_eq!(e[0]["abandoned"], json!(false));
    }

    #[test]
    fn change_is_skipped_and_self_transfers_pair_up() {
        // Change outputs never produce entries.
        let t = tx(
            Some(50),
            false,
            None,
            vec![out(true, true, 1, Some("self"), true)],
        );
        assert!(tx_entries(&NET, &t, 1, 0, None).is_empty());

        // A self-transfer (from us, to us, not change) is Bitcoin Core's send + receive
        // pair: same address/vout, debit then credit, abandoned/fee on the send only.
        let t = tx(
            Some(50),
            false,
            Some(10_000),
            vec![TxOutputRecord {
                diversifier_index: Some(42),
                ..out(true, true, 200, Some("self"), false)
            }],
        );
        let e = tx_entries(&NET, &t, 1, 0, None);
        assert_eq!(e.len(), 2);
        // The index belongs to the receiving side of the pair: the receive entry carries it
        // and the send entry never does, even though both come from one own output. (It
        // shipped keyed on `to_account`, which put it on the send half too; conformance's
        // "no send entry carries diversifier_index" caught it in CI.)
        assert_eq!(e[1]["diversifier_index"], json!(42));
        assert!(e[0].get("diversifier_index").is_none());
        assert_eq!(e[0]["category"], "send");
        assert_eq!(e[0]["amount"].to_string(), "-0.00000200");
        assert_eq!(e[0]["fee"].to_string(), "-0.00010000");
        assert_eq!(e[0]["abandoned"], json!(false));
        assert_eq!(e[1]["category"], "receive");
        assert_eq!(e[1]["amount"].to_string(), "0.00000200");
        assert!(e[1].get("abandoned").is_none());
        assert_eq!(e[0]["address"], e[1]["address"]);
        assert_eq!(e[0]["vout"], e[1]["vout"]);
    }

    /// `z_listtransactions`'s height bounds follow Core's argument taxonomy: absent/null means
    /// unbounded, a non-integer is `-3`, and anything outside the height range - negatives
    /// included - is `-8`.
    #[test]
    fn height_params_follow_the_core_argument_taxonomy() {
        let req = |v: Value| RpcRequest::positional("z_listtransactions", vec![v]);

        assert_eq!(
            height_param(&RpcRequest::positional("x", vec![]), 0, "start_height").unwrap(),
            None
        );
        assert_eq!(
            height_param(&req(Value::Null), 0, "start_height").unwrap(),
            None
        );
        assert_eq!(
            height_param(&req(json!(42)), 0, "start_height").unwrap(),
            Some(42)
        );

        let e = height_param(&req(json!("100")), 0, "start_height").unwrap_err();
        assert_eq!(e.code, crate::error::codes::RPC_TYPE_ERROR);
        assert!(e.message.contains("start_height"), "{}", e.message);

        for bad in [json!(-1), json!(i64::from(u32::MAX) + 1)] {
            let e = height_param(&req(bad.clone()), 0, "end_height").unwrap_err();
            assert_eq!(
                e.code,
                crate::error::codes::RPC_INVALID_PARAMETER,
                "for {bad}"
            );
            assert!(e.message.contains("end_height"), "{}", e.message);
        }
    }

    /// Every history entry names the pool its output lives in, so `(txid, pool, vout)`
    /// identifies an output. `vout` alone does not: it is the index within the output's own
    /// pool bundle, so a transaction paying two pools emits two entries that agree on `vout`
    /// and differ only in `pool` - the ambiguity that makes a bare `(txid, vout)` cursor over
    /// `listsinceblock` unsound.
    #[test]
    fn history_entries_name_their_pool() {
        let sapling = TxOutputRecord {
            pool: 2,
            output_index: 0,
            ..out(false, true, 100, Some("zs1recipient"), false)
        };
        let ironwood = TxOutputRecord {
            pool: 4,
            output_index: 0,
            ..out(false, true, 200, Some("uironwood"), false)
        };
        let t = tx(Some(50), false, None, vec![sapling, ironwood]);

        let entries = tx_entries(&crate::network::ZNetwork::Test, &t, 3, 0, None);
        assert_eq!(
            entries.len(),
            2,
            "one entry per received output: {entries:?}"
        );
        assert_eq!(entries[0]["pool"], "sapling");
        assert_eq!(entries[1]["pool"], "ironwood");
        // The point of the field: without it these two entries are indistinguishable.
        assert_eq!(entries[0]["vout"], entries[1]["vout"]);
        assert_eq!(entries[0]["txid"], entries[1]["txid"]);
    }

    /// The `memo` hex field reports the stored bytes whether or not they parse as ZIP-302; only
    /// `memoStr` depends on the parse. The regression this guards is a binary memo whose lead
    /// byte falls in the text range (<= 0xF4) but whose body is not valid UTF-8: it parses as
    /// nothing, and gating the hex on the parse dropped it from the response silently.
    #[test]
    fn memo_hex_is_reported_even_when_the_zip302_parse_fails() {
        let fields = |bytes: Option<Vec<u8>>| {
            let mut entry = json!({});
            push_memo_fields(&mut entry, bytes.as_deref());
            entry
        };

        // Text memo: both fields.
        let text = fields(Some(text_memo_bytes("gm")));
        assert_eq!(text["memoStr"], "gm");
        assert_eq!(text["memo"], hex::encode(text_memo_bytes("gm")));

        // Declared text (lead byte <= 0xF4) but not valid UTF-8: a lone 0x80 continuation byte
        // cannot start a UTF-8 sequence, so `Memo::try_from` rejects it. The bytes are still
        // real stored data and must come back.
        let mut binary = vec![0u8; 512];
        binary[0] = 0x01;
        binary[1] = 0x80;
        let bin = fields(Some(binary.clone()));
        assert_eq!(
            bin["memo"],
            hex::encode(&binary),
            "unparseable memo bytes must still be reported as hex"
        );
        assert!(
            bin.get("memoStr").is_none(),
            "memoStr is reserved for memos that decode as text"
        );

        // Arbitrary-format memo (lead byte 0xFF): hex only, no text.
        let mut arbitrary = vec![0u8; 512];
        arbitrary[0] = 0xFF;
        let arb = fields(Some(arbitrary.clone()));
        assert_eq!(arb["memo"], hex::encode(&arbitrary));
        assert!(arb.get("memoStr").is_none());

        // The canonical empty memo stays dropped - every memoless shielded output carries one,
        // and its absence is what callers already read as "no memo".
        let mut empty = vec![0u8; 512];
        empty[0] = 0xF6;
        let e = fields(Some(empty));
        assert!(e.get("memo").is_none() && e.get("memoStr").is_none());

        // No stored memo at all: nothing, as before.
        let none = fields(None);
        assert!(none.get("memo").is_none() && none.get("memoStr").is_none());
    }

    #[test]
    fn self_payment_to_own_external_address_is_not_hidden_as_change() {
        // A payment to one of the wallet's *own* user-facing addresses is flagged `is_change`
        // by librustzcash (the receiving account also spent in the tx), but it was received on
        // an external-scope address, so it is a deliberate self-send - not internal change.
        // Bitcoin Core surfaces it as a send+receive pair, which is also what makes the memo on
        // the receive side reachable. Filtering on raw `is_change` (the old behaviour) wrongly
        // hid the whole self-payment from every history/detail RPC.
        let mut o = self_payment_out(200, "uself");
        o.memo = Some(text_memo_bytes("gm: self-send"));
        let t = tx(Some(50), false, Some(10_000), vec![o]);

        // listtransactions / listsinceblock.
        let e = tx_entries(&NET, &t, 1, 0, None);
        assert_eq!(e.len(), 2, "self-payment pairs send+receive: {e:?}");
        assert_eq!(e[0]["category"], "send");
        assert_eq!(e[0]["amount"].to_string(), "-0.00000200");
        assert_eq!(e[0]["fee"].to_string(), "-0.00010000");
        assert_eq!(e[1]["category"], "receive");
        assert_eq!(e[1]["amount"].to_string(), "0.00000200");
        // The memo rides on the receive side, now that it is no longer hidden.
        assert_eq!(e[1]["memoStr"], json!("gm: self-send"));

        // gettransaction details agree.
        let d = gettransaction_details(&NET, &t);
        assert_eq!(d.len(), 2, "self-payment details pair send+receive: {d:?}");
        assert_eq!(d[0]["category"], "send");
        assert_eq!(d[1]["category"], "receive");
        assert_eq!(d[1]["memoStr"], json!("gm: self-send"));

        // z_listtransactions (zcashd vocabulary) too.
        let z = z_tx_entries(&NET, &t, 1, 0);
        assert_eq!(z.len(), 2, "z_listtransactions pairs send+receive: {z:?}");
        assert_eq!(z[0]["outgoing"], json!(true));
        assert_eq!(z[1]["category"], "receive");
        assert_eq!(z[1]["memoStr"], json!("gm: self-send"));

        // True internal change (same shape but internal/unlinked scope) is still hidden.
        let change = tx(
            Some(50),
            false,
            Some(10_000),
            vec![out(true, true, 200, Some("uchange"), true)],
        );
        assert!(
            tx_entries(&NET, &change, 1, 0, None).is_empty(),
            "internal change stays hidden"
        );
    }

    #[test]
    fn transparent_change_on_internal_scope_is_hidden_without_is_change_flag() {
        // librustzcash records `is_change = 0` for *all* transparent outputs, so the recipient key
        // scope is the only signal that distinguishes change from a self-send. A fully-transparent
        // send routes its change to the wallet's INTERNAL (change) chain; an output received there
        // is change and must be hidden from history even though `is_change` is false - otherwise
        // every transparent send would show a phantom self-payment for its change.
        let transparent_change = TxOutputRecord {
            pool: 0, // transparent
            output_index: 1,
            from_account: Some(uuid::Uuid::new_v4()),
            to_account: Some(uuid::Uuid::new_v4()),
            to_address: Some("tmChangeAddr".to_string()),
            value: 49_990_000,
            is_change: false, // transparent outputs never carry the is_change flag
            recipient_key_scope: Some(1), // internal/change scope
            memo: None,
            diversifier_index: None,
        };
        assert!(
            transparent_change.is_internal_change(),
            "an internal-scope transparent output is change"
        );

        // The same value received on an EXTERNAL transparent address is a deliberate self-send and
        // stays visible (users must always be able to pay their own addresses).
        let transparent_self_send = TxOutputRecord {
            recipient_key_scope: Some(read::EXTERNAL_KEY_SCOPE),
            ..transparent_change.clone()
        };
        assert!(
            !transparent_self_send.is_internal_change(),
            "an external-scope transparent self-send stays visible"
        );

        let t = tx(Some(50), false, Some(10_000), vec![transparent_change]);
        assert!(
            tx_entries(&NET, &t, 1, 0, None).is_empty(),
            "transparent change is hidden from history"
        );
    }

    #[test]
    fn expired_tx_is_conflicted_and_abandoned() {
        let mut t = tx(
            None,
            true,
            Some(10_000),
            vec![out(true, false, 5, Some("dest"), false)],
        );
        t.account_balance_delta = -10_005;
        let st = status(100);
        let conf = tx_confirmations(&st, &t);
        assert_eq!(conf, -1);
        let e = tx_entries(&NET, &t, conf, tx_time(&t, None), None);
        assert_eq!(e[0]["confirmations"], json!(-1));
        assert_eq!(e[0]["abandoned"], json!(true));
        // Expired txs can never be mined, so they are not trusted even though we authored
        // them; mined-only block fields stay absent.
        assert_eq!(e[0]["trusted"], json!(false));
        assert!(e[0].get("blockhash").is_none());
        assert!(e[0].get("blocktime").is_none());
    }

    #[test]
    fn unmined_own_tx_is_trusted_with_first_seen_time() {
        let mut t = tx(
            None,
            false,
            Some(10_000),
            vec![out(true, false, 5, Some("dest"), false)],
        );
        t.account_balance_delta = -10_005;
        // The actor's transient first-seen time (mempool stream) is surfaced while unmined.
        let e = tx_entries(&NET, &t, 0, tx_time(&t, Some(1_700_000_123)), None);
        assert_eq!(e[0]["trusted"], json!(true));
        assert_eq!(e[0]["time"], json!(1_700_000_123));
        assert_eq!(e[0]["timereceived"], json!(1_700_000_123));
        // A foreign unmined receive is untrusted (Bitcoin Core: not our mempool tx).
        let f = tx(
            None,
            false,
            None,
            vec![out(false, true, 5, Some("ua"), false)],
        );
        let e = tx_entries(&NET, &f, 0, tx_time(&f, None), None);
        assert_eq!(e[0]["trusted"], json!(false));
    }

    #[test]
    fn tx_time_falls_back_block_then_first_seen_then_created() {
        let mined = tx(Some(10), false, None, vec![]);
        assert_eq!(tx_time(&mined, Some(5)), 1_700_000_000); // block time wins once mined
        let mut unmined = tx(None, false, None, vec![]);
        unmined.created_time = Some(42);
        assert_eq!(tx_time(&unmined, Some(7)), 7); // first-seen (mempool stream) next
        assert_eq!(tx_time(&unmined, None), 42); // wallet-created timestamp after that
                                                 // Foreign unmined tx with no first-seen yet (e.g. just after a restart): 0 until the
                                                 // mempool stream re-observes it or it mines.
        unmined.created_time = None;
        assert_eq!(tx_time(&unmined, None), 0);
    }

    #[test]
    fn label_filter_matches_only_empty_label_since_zecd_is_stateless() {
        let t = tx(
            Some(50),
            false,
            None,
            vec![out(false, true, 5, Some("dest"), false)],
        );
        // zecd keeps no labels: every entry's label is "", so a non-empty filter matches nothing.
        assert!(tx_entries(&NET, &t, 1, 0, Some("alice")).is_empty());
        // The default/empty label and the no-filter ("*") case both keep the entry.
        assert_eq!(tx_entries(&NET, &t, 1, 0, Some("")).len(), 1);
        assert_eq!(tx_entries(&NET, &t, 1, 0, None).len(), 1);
    }

    #[test]
    fn received_by_address_groups_and_respects_minconf() {
        let st = status(100);
        let txs = vec![
            tx(
                Some(100),
                false,
                None,
                vec![out(false, true, 100, Some("a"), false)],
            ), // 1 conf
            tx(
                Some(91),
                false,
                None,
                vec![out(false, true, 50, Some("a"), false)],
            ), // 10 conf
            tx(
                None,
                false,
                None,
                vec![out(false, true, 7, Some("a"), false)],
            ), // 0 conf
            tx(
                None,
                true,
                None,
                vec![out(false, true, 9, Some("a"), false)],
            ), // expired: -1 conf
            tx(
                Some(100),
                false,
                None,
                vec![out(true, true, 11, Some("a"), true)],
            ), // change: skipped
        ];
        let m = received_by_address(&NET, &receivers(), &txs, &st, 1, false);
        let (amt, conf, txids) = m.get("a").cloned().unwrap();
        assert_eq!(amt, 150);
        assert_eq!(conf, 1); // confirmations of the most recent counted tx
        assert_eq!(txids.len(), 2);
        // minconf 0 picks up the unmined receive but still never the expired/change outputs.
        assert_eq!(
            received_by_address(&NET, &receivers(), &txs, &st, 0, false)
                .get("a")
                .unwrap()
                .0,
            157
        );
    }

    #[test]
    fn received_by_address_applies_transparent_coinbase_maturity() {
        // Tip at 100 (status() scans to `fully_scanned`), so a tx mined at height h has
        // `100 - h + 1` confirmations: mined at 50 -> 51 conf (immature), at 1 -> 100 conf
        // (exactly mature - the `< 100` boundary mirrors the balance/listunspent SQL).
        let st = status(100);
        let t_out = |value, addr: &str| TxOutputRecord {
            pool: 0,
            ..out(false, true, value, Some(addr), false)
        };
        let coinbase = |mined, outputs| TxRecord {
            tx_index: Some(0),
            ..tx(Some(mined), false, None, outputs)
        };
        let txs = vec![
            // Immature transparent coinbase (51 conf): excluded by default.
            coinbase(50, vec![t_out(100, "a")]),
            // Exactly-mature transparent coinbase (100 conf): counted by default.
            coinbase(1, vec![t_out(30, "a")]),
            // Immature *shielded* coinbase (ZIP-213, pool from `out()` = 3): no maturity rule,
            // counted by default at any depth.
            coinbase(50, vec![out(false, true, 7, Some("a"), false)]),
            // An ordinary (non-coinbase) transparent receive at low depth: never excluded.
            tx(Some(90), false, None, vec![t_out(5, "a")]),
        ];
        assert_eq!(
            received_by_address(&NET, &receivers(), &txs, &st, 1, false)
                .get("a")
                .unwrap()
                .0,
            42
        );
        // include_immature_coinbase counts the immature transparent coinbase too.
        assert_eq!(
            received_by_address(&NET, &receivers(), &txs, &st, 1, true)
                .get("a")
                .unwrap()
                .0,
            142
        );
        // minconf still applies on top of the maturity override: at minconf 60 only the
        // 100-conf coinbase survives (both height-50 txs sit at 51 conf, the ordinary receive
        // at 11).
        assert_eq!(
            received_by_address(&NET, &receivers(), &txs, &st, 60, true)
                .get("a")
                .unwrap()
                .0,
            30
        );
    }

    #[test]
    fn gettransaction_amount_adds_fee_back() {
        // Wallet-funded: delta = -(payment + fee); `amount` must be -payment.
        assert_eq!(
            gettransaction_amount(-150_010_000, Some(10_000)),
            -150_000_000
        );
        // Pure receive: no fee known, delta already the received value.
        assert_eq!(gettransaction_amount(250_000_000, None), 250_000_000);
        // Self-transfer: delta is just -fee; nets to 0.
        assert_eq!(gettransaction_amount(-10_000, Some(10_000)), 0);
        // Pure receive where librustzcash still recorded a fee (derived from the public value
        // balance, not paid by the wallet): the positive delta IS the received amount, so the
        // fee must NOT be added back - else the deposit over-reports by the fee.
        assert_eq!(
            gettransaction_amount(250_000_000, Some(10_000)),
            250_000_000
        );
    }

    #[test]
    fn wallet_funded_tx_discriminates_on_balance_sign() {
        // A send loses at least the fee (negative delta); a pure receive nets positive even
        // when librustzcash attaches a fee to it. A zero delta is not "funded" - a wallet that
        // spent always loses the fee, so it can never net exactly zero.
        assert!(wallet_funded_tx(-150_010_000));
        assert!(wallet_funded_tx(-10_000));
        assert!(!wallet_funded_tx(250_000_000));
        assert!(!wallet_funded_tx(0));
    }

    #[test]
    fn confirmations_anchor_to_fully_scanned() {
        let st = status(100); // fully_scanned 100, chain_tip 105
        assert_eq!(st.confirmations(Some(100)), 1);
        assert_eq!(st.confirmations(Some(98)), 3);
        // Mined above the fully-scanned height (scanned-ahead range): not yet counted,
        // matching what getblockcount-based client math would compute.
        assert_eq!(st.confirmations(Some(101)), 0);
        assert_eq!(st.confirmations(None), 0);
    }

    /// Build a `TxRecord` with a distinct txid byte and a list of `(from, to, value,
    /// is_change, output_index)` outputs - enough to make per-tx and within-tx ordering
    /// observable in the windowing tests.
    fn tx_with(
        id: u8,
        mined: Option<u32>,
        expired: bool,
        outs: &[(bool, bool, i64, bool, u32)],
    ) -> TxRecord {
        let outputs = outs
            .iter()
            .map(|&(from, to, value, is_change, idx)| {
                let mut o = out(from, to, value, Some("addr"), is_change);
                o.output_index = idx;
                o
            })
            .collect();
        TxRecord {
            mined_height: mined,
            txid_hex: format!("{id:02x}").repeat(32),
            expiry_height: None,
            account_balance_delta: 0,
            fee_paid: Some(1_000),
            block_time: mined.map(|h| 1_700_000_000 + i64::from(h)),
            expired_unmined: expired,
            tx_index: mined.map(|_| 1),
            block_hash: mined.map(|_| "ee".repeat(32)),
            created_time: None,
            outputs,
            raw: None,
        }
    }

    /// The NEW newest-first windowing (`window_history_from_txs`) must produce byte-identical
    /// JSON to the OLD "expand all oldest-first, then return the `count`-long tail after
    /// skipping `from`" logic, across a matrix of (count, from) including edges. The OLD logic
    /// is kept inline here as the reference oracle.
    #[test]
    fn listtransactions_windowing_matches_old_slice() {
        // A representative history (oldest-first): plain receives, a self-transfer (send +
        // receive), a 2-recipient sendmany (2 sends), a change-only tx (0 entries), an unmined
        // own send, and an expired send.
        let txs_oldest_first = vec![
            tx_with(0x01, Some(10), false, &[(false, true, 100, false, 0)]), // receive
            tx_with(0x02, Some(11), false, &[(false, true, 200, false, 0)]), // receive
            tx_with(0x03, Some(12), false, &[(true, true, 50, false, 0)]),   // self-transfer
            tx_with(
                0x04,
                Some(13),
                false,
                &[(true, false, 60, false, 0), (true, false, 70, false, 1)],
            ), // sendmany
            tx_with(0x05, Some(14), false, &[(true, true, 80, true, 0)]), // change only -> 0 entries
            tx_with(0x06, None, false, &[(true, false, 90, false, 0)]),   // unmined own send
            tx_with(0x07, None, true, &[(true, false, 95, false, 0)]),    // expired send
            tx_with(0x08, Some(15), false, &[(false, true, 110, false, 0)]), // receive
        ];
        let st = status(20);

        // The shared expander, identical to what `listtransactions` feeds the windower.
        let expand = |tx: &TxRecord| {
            let confirmations = tx_confirmations(&st, tx);
            let time = tx_time(tx, None);
            tx_entries(&NET, tx, confirmations, time, None)
        };

        // OLD reference oracle: expand everything oldest-first, slice the `count`-long tail.
        let old = |count: usize, from: usize| -> Vec<Value> {
            let mut entries: Vec<Value> = Vec::new();
            for tx in &txs_oldest_first {
                entries.extend(expand(tx));
            }
            let total = entries.len();
            let end = total.saturating_sub(from);
            let start = end.saturating_sub(count);
            entries[start..end].to_vec()
        };

        // NEW windowing operates on the newest-first tx list.
        let newest_first: Vec<TxRecord> = txs_oldest_first.iter().rev().cloned().collect();

        let total_entries = old(usize::MAX, 0).len();
        assert!(
            total_entries > 5,
            "fixture should expand to several entries"
        );
        for &count in &[0usize, 1, 2, 3, 5, total_entries, total_entries + 5, 1000] {
            for &from in &[0usize, 1, 2, total_entries, total_entries + 5, 1000] {
                let want = old(count, from);
                let got = window_history_from_txs(&newest_first, from, count, expand);
                assert_eq!(got, want, "windowing diverged at count={count} from={from}");
            }
        }
    }

    #[test]
    fn z_listtransactions_entry_shape() {
        // A mined Orchard send carrying a text memo and a known fee.
        let mut t = tx_with(
            0x09,
            Some(50),
            false,
            &[(true, false, 150_000_000, false, 2)],
        );
        t.expiry_height = Some(60);
        t.outputs[0].pool = 3;
        t.outputs[0].memo = Some(b"hello world".to_vec());
        let st = status(52);
        let e = z_tx_entries(&NET, &t, tx_confirmations(&st, &t), tx_time(&t, None));
        assert_eq!(e.len(), 1);
        let s = &e[0];
        assert_eq!(s["pool"], json!("orchard"));
        assert_eq!(s["category"], json!("send"));
        assert_eq!(s["amountZat"], json!(-150_000_000));
        assert_eq!(s["amount"].to_string(), "-1.50000000");
        assert_eq!(s["outindex"], json!(2));
        assert_eq!(s["outgoing"], json!(true));
        assert_eq!(s["change"], json!(false));
        assert_eq!(s["status"], json!("mined"));
        assert_eq!(s["confirmations"], json!(3));
        assert_eq!(s["blockheight"], json!(50));
        assert_eq!(s["blockhash"], json!("ee".repeat(32)));
        assert_eq!(s["expiryheight"], json!(60));
        assert_eq!(s["feeZat"], json!(-1_000));
        assert_eq!(s["fee"].to_string(), "-0.00001000");
        assert_eq!(s["walletconflicts"], json!([]));
        assert_eq!(s["memo"], json!(hex::encode(b"hello world")));
        assert_eq!(s["memoStr"], json!("hello world"));

        // A transparent receive: pool "transparent", positive amounts, no fee/outgoing, and
        // an unmined receive reports status "waiting" with no block fields.
        let mut r = tx_with(0x0a, None, false, &[(false, true, 250, false, 0)]);
        r.fee_paid = None;
        r.outputs[0].pool = 0;
        let e = z_tx_entries(&NET, &r, tx_confirmations(&st, &r), tx_time(&r, None));
        assert_eq!(e[0]["pool"], json!("transparent"));
        assert_eq!(e[0]["category"], json!("receive"));
        assert_eq!(e[0]["amountZat"], json!(250));
        assert_eq!(e[0]["outgoing"], json!(false));
        assert_eq!(e[0]["status"], json!("waiting"));
        assert!(e[0].get("fee").is_none());
        assert!(e[0].get("blockhash").is_none());
        assert!(e[0].get("memo").is_none());

        // An expired unmined tx reports status "expired".
        let x = tx_with(0x0b, None, true, &[(true, false, 5, false, 0)]);
        let e = z_tx_entries(&NET, &x, tx_confirmations(&st, &x), tx_time(&x, None));
        assert_eq!(e[0]["status"], json!("expired"));

        // Change outputs are filtered out (no entries).
        let c = tx_with(0x0c, Some(50), false, &[(true, true, 5, true, 0)]);
        assert!(z_tx_entries(&NET, &c, 1, 0).is_empty());
    }

    #[test]
    fn z_listactivity_params_validate_like_history_and_minconf() {
        use crate::error::codes::{RPC_INVALID_PARAMETER, RPC_TYPE_ERROR};
        let req = |params: Vec<Value>| RpcRequest::positional("z_listactivity", params);

        assert_eq!(
            activity_params(&req(vec![])).unwrap(),
            ActivityParams {
                count: 10,
                from: 0,
                start_height: None,
                end_height: None,
                min_conf: None,
            }
        );
        assert_eq!(
            activity_params(&req(vec![
                json!(20),
                json!(5),
                json!(true),
                json!(100),
                json!(200),
                json!(2)
            ]))
            .unwrap(),
            ActivityParams {
                count: 20,
                from: 5,
                start_height: Some(100),
                end_height: Some(200),
                min_conf: Some(2),
            }
        );
        // Nulls are omitted/defaulted; a boolean includeWatchonly is accepted and ignored.
        assert_eq!(
            activity_params(&req(vec![
                Value::Null,
                Value::Null,
                json!(false),
                Value::Null,
                Value::Null,
                Value::Null
            ]))
            .unwrap(),
            ActivityParams {
                count: 10,
                from: 0,
                start_height: None,
                end_height: None,
                min_conf: None,
            }
        );

        for (params, want_code) in [
            (vec![json!(-1)], RPC_INVALID_PARAMETER),
            (vec![json!(10), json!(-5)], RPC_INVALID_PARAMETER),
            (vec![json!("ten")], RPC_TYPE_ERROR),
            (vec![json!(10), json!("five")], RPC_TYPE_ERROR),
            (vec![json!(10), json!(0), json!("yes")], RPC_TYPE_ERROR),
            (
                vec![json!(10), json!(0), json!(false), json!("soon")],
                RPC_TYPE_ERROR,
            ),
            (
                vec![json!(10), json!(0), json!(false), json!(-1)],
                RPC_INVALID_PARAMETER,
            ),
            (
                vec![json!(10), json!(0), json!(false), json!(50), json!(10)],
                RPC_INVALID_PARAMETER,
            ),
            (
                vec![
                    json!(10),
                    json!(0),
                    json!(false),
                    Value::Null,
                    Value::Null,
                    json!(-1),
                ],
                RPC_INVALID_PARAMETER,
            ),
            (
                vec![
                    json!(10),
                    json!(0),
                    json!(false),
                    Value::Null,
                    Value::Null,
                    json!("two"),
                ],
                RPC_TYPE_ERROR,
            ),
        ] {
            let err = activity_params(&req(params.clone())).unwrap_err();
            assert_eq!(
                err.code, want_code,
                "params {params:?} should be code {want_code}: {}",
                err.message
            );
        }
    }

    #[test]
    fn z_listactivity_keeps_self_shielding_with_no_legacy_entries_explicit() {
        let account = uuid::Uuid::from_u128(7);
        let scope = read::AccountScope::Only(zcash_client_sqlite::AccountUuid::from_uuid(account));
        let internal = TxOutputRecord {
            pool: 3,
            output_index: 0,
            from_account: Some(account),
            to_account: Some(account),
            to_address: Some("u1internal".to_string()),
            value: 100_000_000,
            is_change: true,
            recipient_key_scope: Some(1), // internal/change scope
            memo: Some(b"secret memo".to_vec()),
            diversifier_index: Some(0),
        };
        let mut record_tx = tx(Some(50), false, Some(10_000), vec![internal]);
        record_tx.account_balance_delta = -10_000;
        let rec = read::ActivityRecord {
            tx: record_tx,
            total_spent: 100_010_000,
            total_received: 100_000_000,
            has_change: true,
            is_shielding: true,
        };

        // The legacy per-output renderers both drop this transaction entirely: every output is
        // internal/change. This is the mechanism that makes an audit export built on
        // z_listtransactions miss a wallet-inventory transaction.
        assert!(tx_entries(&NET, &rec.tx, 1, 0, None).is_empty());
        assert!(z_tx_entries(&NET, &rec.tx, 1, 0).is_empty());

        let st = status(52);
        let v = activity_json(&NET, scope, &st, None, &rec);
        assert_eq!(v["txid"], json!(rec.tx.txid_hex));
        assert_eq!(v["status"], json!("mined"));
        assert_eq!(v["confirmations"], json!(3));
        assert_eq!(v["accountBalanceDeltaZat"], json!(-10_000));
        assert_eq!(v["totalSpentZat"], json!(100_010_000));
        assert_eq!(v["totalReceivedZat"], json!(100_000_000));
        assert_eq!(v["feePaidZat"], json!(10_000));
        assert_eq!(v["hasChange"], json!(true));
        assert_eq!(v["isShielding"], json!(true));
        assert_eq!(v["visibleOutputCount"], json!(0));
        assert_eq!(v["outputs"].as_array().unwrap().len(), 1);
        let out = &v["outputs"][0];
        assert_eq!(out["pool"], json!("orchard"));
        assert_eq!(out["outindex"], json!(0));
        assert_eq!(out["valueZat"], json!(100_000_000));
        assert_eq!(out["fromWallet"], json!(true));
        assert_eq!(out["toWallet"], json!(true));
        assert_eq!(out["isChange"], json!(true));
        assert_eq!(out["recipientKeyScope"], json!(1));
        assert_eq!(out["isInternal"], json!(true));
        assert_eq!(out["visibleInHistory"], json!(false));
        assert_eq!(out["address"], json!("u1internal"));
        // No fabricated output-oriented legacy values and no memo data on the audit surface.
        for legacy in [
            "category",
            "amount",
            "amountZat",
            "outgoing",
            "change",
            "fee",
        ] {
            assert!(
                out.get(legacy).is_none(),
                "unexpected legacy field {legacy}"
            );
        }
        let serialized = serde_json::to_string(&v).unwrap();
        assert!(!serialized.contains("memo"), "memo leaked: {serialized}");
        assert!(
            !serialized.contains("secret memo"),
            "memo body leaked: {serialized}"
        );

        // A wallet-involved spend with no recorded output rows at all is still represented,
        // explicitly with an empty output array and zero visible count.
        let mut spend_only = tx(None, false, None, vec![]);
        spend_only.account_balance_delta = -123;
        let rec = read::ActivityRecord {
            tx: spend_only,
            total_spent: 123,
            total_received: 0,
            has_change: false,
            is_shielding: false,
        };
        assert!(tx_entries(&NET, &rec.tx, 0, 0, None).is_empty());
        assert!(z_tx_entries(&NET, &rec.tx, 0, 0).is_empty());
        let v = activity_json(&NET, scope, &status(52), None, &rec);
        assert_eq!(v["outputs"], json!([]));
        assert_eq!(v["visibleOutputCount"], json!(0));
        assert_eq!(v["accountBalanceDeltaZat"], json!(-123));
        assert_eq!(v["totalSpentZat"], json!(123));
        assert_eq!(v["totalReceivedZat"], json!(0));
    }

    #[test]
    fn z_listactivity_renders_external_activity_exact_integers_and_status() {
        let scope = read::AccountScope::Any;
        let st = status(100);

        // Ordinary external receipt: positive delta, one visible external output.
        let mut receive = tx(
            Some(60),
            false,
            None,
            vec![TxOutputRecord {
                pool: 0,
                output_index: 1,
                from_account: None,
                to_account: Some(uuid::Uuid::from_u128(1)),
                to_address: Some("tmReceiver".to_string()),
                value: 150_000_000,
                is_change: false,
                recipient_key_scope: Some(read::EXTERNAL_KEY_SCOPE),
                memo: None,
                diversifier_index: None,
            }],
        );
        receive.account_balance_delta = 150_000_000;
        let rec = read::ActivityRecord {
            tx: receive,
            total_spent: 0,
            total_received: 150_000_000,
            has_change: false,
            is_shielding: false,
        };
        let v = activity_json(&NET, scope, &st, Some(1_700_000_123), &rec);
        assert_eq!(v["status"], json!("mined"));
        assert_eq!(v["confirmations"], json!(41));
        assert_eq!(v["blockheight"], json!(60));
        assert_eq!(v["accountBalanceDeltaZat"], json!(150_000_000));
        assert_eq!(v["visibleOutputCount"], json!(1));
        assert!(v.get("feePaidZat").is_none(), "no fee for a pure receive");
        assert_eq!(v["outputs"][0]["fromWallet"], json!(false));
        assert_eq!(v["outputs"][0]["toWallet"], json!(true));
        assert_eq!(v["outputs"][0]["isInternal"], json!(false));
        assert_eq!(v["outputs"][0]["visibleInHistory"], json!(true));
        assert_eq!(v["outputs"][0]["address"], json!("tmReceiver"));
        assert_eq!(v["isShielding"], json!(false));

        // Explicit transparent-to-shielded payment: a visible shielded output can coexist with
        // the wallet view's isShielding=false flag (an explicit non-change sent payment is
        // recorded). The renderer copies the view metadata rather than inferring from the pool.
        let mut explicit_shielded = tx(
            Some(61),
            false,
            Some(10_000),
            vec![TxOutputRecord {
                pool: 3,
                output_index: 0,
                from_account: Some(uuid::Uuid::from_u128(1)),
                to_account: Some(uuid::Uuid::from_u128(1)),
                to_address: Some("u1ExampleExternal".to_string()),
                value: 150_000_000,
                is_change: false,
                recipient_key_scope: Some(read::EXTERNAL_KEY_SCOPE),
                memo: None,
                diversifier_index: Some(1),
            }],
        );
        explicit_shielded.account_balance_delta = -10_000;
        let rec = read::ActivityRecord {
            tx: explicit_shielded,
            total_spent: 150_010_000,
            total_received: 150_000_000,
            has_change: false,
            is_shielding: false,
        };
        let v = activity_json(&NET, scope, &st, Some(1_700_000_125), &rec);
        assert_eq!(v["isShielding"], json!(false));
        assert_eq!(v["visibleOutputCount"], json!(1));
        assert_eq!(v["accountBalanceDeltaZat"], json!(-10_000));
        assert_eq!(v["outputs"][0]["pool"], json!("orchard"));
        assert_eq!(v["outputs"][0]["fromWallet"], json!(true));
        assert_eq!(v["outputs"][0]["toWallet"], json!(true));
        assert_eq!(v["outputs"][0]["isInternal"], json!(false));
        assert_eq!(v["outputs"][0]["visibleInHistory"], json!(true));

        // Ordinary external send, unmined: exact signed delta and positive fee magnitude.
        let mut send = tx(
            None,
            false,
            Some(10_000),
            vec![TxOutputRecord {
                pool: 0,
                output_index: 0,
                from_account: Some(uuid::Uuid::from_u128(1)),
                to_account: None,
                to_address: Some("tmDestination".to_string()),
                value: 150_000_000,
                is_change: false,
                recipient_key_scope: None,
                memo: None,
                diversifier_index: None,
            }],
        );
        send.account_balance_delta = -150_010_000;
        let rec = read::ActivityRecord {
            tx: send,
            total_spent: 150_010_000,
            total_received: 0,
            has_change: false,
            is_shielding: false,
        };
        let v = activity_json(&NET, scope, &st, Some(1_700_000_124), &rec);
        assert_eq!(v["status"], json!("waiting"));
        assert_eq!(v["confirmations"], json!(0));
        assert_eq!(v["trusted"], json!(true));
        assert_eq!(v["accountBalanceDeltaZat"], json!(-150_010_000));
        assert_eq!(v["feePaidZat"], json!(10_000));
        assert_eq!(v["time"], json!(1_700_000_124));
        assert_eq!(v["timereceived"], json!(1_700_000_124));
        assert!(v.get("blockhash").is_none());
        assert_eq!(v["outputs"][0]["fromWallet"], json!(true));
        assert_eq!(v["outputs"][0]["toWallet"], json!(false));
        assert_eq!(v["outputs"][0]["visibleInHistory"], json!(true));

        // Expired unmined activity stays present and reports the legacy conflicted signal.
        let mut expired = rec.clone();
        expired.tx.mined_height = None;
        expired.tx.block_hash = None;
        expired.tx.block_time = None;
        expired.tx.tx_index = None;
        expired.tx.expired_unmined = true;
        let v = activity_json(&NET, scope, &st, None, &expired);
        assert_eq!(v["status"], json!("expired"));
        assert_eq!(v["confirmations"], json!(-1));
        assert_eq!(v["trusted"], json!(false));

        // A reorged-away transaction is just unmined again: waiting, 0 conf, no block fields.
        let mut reorged = rec;
        reorged.tx.mined_height = None;
        reorged.tx.block_hash = None;
        reorged.tx.block_time = None;
        reorged.tx.tx_index = None;
        let v = activity_json(&NET, scope, &st, None, &reorged);
        assert_eq!(v["status"], json!("waiting"));
        assert_eq!(v["confirmations"], json!(0));
        assert!(v.get("blockhash").is_none());
        assert!(v.get("blocktime").is_none());
    }

    #[test]
    fn z_listactivity_classifies_outputs_from_wallet_metadata_not_amount() {
        let account = uuid::Uuid::from_u128(1);
        let other = uuid::Uuid::from_u128(2);
        let scope = read::AccountScope::Only(zcash_client_sqlite::AccountUuid::from_uuid(account));
        let out = |pool: i64,
                   from: Option<uuid::Uuid>,
                   to: Option<uuid::Uuid>,
                   value: i64,
                   is_change: bool,
                   scope_code: Option<i64>| TxOutputRecord {
            pool,
            output_index: 0,
            from_account: from,
            to_account: to,
            to_address: Some("addr".to_string()),
            value,
            is_change,
            recipient_key_scope: scope_code,
            memo: None,
            diversifier_index: None,
        };
        let check = |o: TxOutputRecord,
                     want_from: bool,
                     want_to: bool,
                     want_internal: bool,
                     want_visible: bool| {
            let (v, visible) = activity_output_json(&NET, scope, &o);
            assert_eq!(v["fromWallet"], json!(want_from), "{v}");
            assert_eq!(v["toWallet"], json!(want_to), "{v}");
            assert_eq!(v["isInternal"], json!(want_internal), "{v}");
            assert_eq!(v["visibleInHistory"], json!(want_visible), "{v}");
            assert_eq!(visible, want_visible);
            assert_eq!(v["valueZat"], json!(o.value));
        };

        // External receive and send, including a zero-valued external output: visibility is
        // driven by key scope/change metadata, never by amount.
        check(
            out(0, None, Some(account), 0, false, Some(0)),
            false,
            true,
            false,
            true,
        );
        check(
            out(3, Some(account), None, 123, false, None),
            true,
            false,
            false,
            true,
        );
        // Transparent change is hidden even though is_change is always false for transparent
        // rows; the internal key scope is the factual signal.
        check(
            out(0, Some(account), Some(account), 123, false, Some(1)),
            true,
            true,
            true,
            false,
        );
        // Shielded self-payment to the wallet's own external address stays visible despite
        // librustzcash's is_change flag.
        check(
            out(3, Some(account), Some(account), 123, true, Some(0)),
            true,
            true,
            false,
            true,
        );
        // Imported/foreign and ephemeral scopes are internal for legacy visibility purposes.
        check(
            out(0, Some(account), Some(account), 123, false, Some(-1)),
            true,
            true,
            true,
            false,
        );
        check(
            out(0, Some(account), Some(account), 123, false, Some(2)),
            true,
            true,
            true,
            false,
        );
        // A cross-account output row is attributed to the selected account only, not to every
        // account UUID present on the merged v_tx_outputs row.
        check(
            out(3, Some(other), Some(account), 50, false, Some(0)),
            false,
            true,
            false,
            true,
        );
        check(
            out(3, Some(account), Some(other), 50, false, Some(0)),
            true,
            false,
            false,
            true,
        );
    }

    #[test]
    fn z_listactivity_rejects_unscoped_multi_account_database() {
        use secrecy::SecretVec;
        use zcash_client_backend::data_api::chain::ChainState;
        use zcash_client_backend::data_api::{AccountBirthday, WalletWrite as _};
        use zcash_primitives::block::BlockHash;
        use zcash_protocol::consensus::BlockHeight;

        let dir = tempfile::tempdir().unwrap();
        let mut db = crate::wallet::open::init_dbs(crate::network::regtest(), dir.path()).unwrap();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(0), BlockHash([0u8; 32])),
            None,
        );
        db.create_account("a", &SecretVec::new(vec![7u8; 64]), &birthday, None)
            .unwrap();
        db.create_account("b", &SecretVec::new(vec![8u8; 64]), &birthday, None)
            .unwrap();
        drop(db);

        let err = resolve_activity_scope(dir.path(), read::AccountScope::Any).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_WALLET_ERROR);
        assert!(err.message.contains("multiple accounts"), "{}", err.message);
        // NoAccount has no rows to disambiguate and stays empty; Any's guard is specifically an
        // unscoped multi-account refusal.
        assert_eq!(
            resolve_activity_scope(dir.path(), read::AccountScope::NoAccount).unwrap(),
            read::AccountScope::NoAccount
        );
    }

    #[test]
    fn z_listactivity_preserves_large_exact_ints_without_float_rounding() {
        let mut t = tx(
            Some(10),
            false,
            Some(100_000_001),
            vec![out(true, false, 2_100_000_000_000_000, Some("dest"), false)],
        );
        t.account_balance_delta = -2_100_000_000_100_000_001;
        let rec = read::ActivityRecord {
            tx: t,
            total_spent: 2_100_000_000_100_000_001,
            total_received: 0,
            has_change: false,
            is_shielding: false,
        };
        let v = activity_json(&NET, read::AccountScope::Any, &status(10), None, &rec);
        assert_eq!(
            v["accountBalanceDeltaZat"].as_i64(),
            Some(-2_100_000_000_100_000_001)
        );
        assert_eq!(v["totalSpentZat"].as_i64(), Some(2_100_000_000_100_000_001));
        assert_eq!(v["feePaidZat"].as_i64(), Some(100_000_001));
        assert_eq!(
            v["outputs"][0]["valueZat"].as_i64(),
            Some(2_100_000_000_000_000)
        );
        let text = serde_json::to_string(&v).unwrap();
        assert!(text.contains("-2100000000100000001"), "{text}");
        assert!(text.contains("2100000000100000001"), "{text}");
        assert!(
            !text.contains("e+"),
            "exponent notation would risk float rounding: {text}"
        );
    }
}
