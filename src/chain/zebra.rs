//! The zebrad backend: [`ZebraSource`] derives everything the wallet needs directly from a
//! full node's JSON-RPC, removing the lightwalletd hop for self-hosted deployments. Each
//! [`ChainSource`] operation maps onto the same node RPCs lightwalletd itself uses:
//!
//! | operation             | zebrad JSON-RPC                                            |
//! |-----------------------|------------------------------------------------------------|
//! | `latest_block`        | `getblockchaininfo` (height + best hash)                   |
//! | `tree_state`          | `z_gettreestate` (finalState hex → protobuf `TreeState`)   |
//! | `compact_block_range` | `getblock verbosity=0` (raw block, parsed + compacted      |
//! |                       | locally) + `getblock verbosity=1` (`trees` sizes)          |
//! | `subtree_roots`       | `z_getsubtreesbyindex`                                     |
//! | `server_info`         | `getblockchaininfo` (`chain`, `upgrades`, `consensus` -    |
//! |                       | the latter two feed the outdated-build detector)           |
//! | `broadcast_tx`        | `sendrawtransaction`                                       |
//! | `fetch_tx`            | `getrawtransaction verbose=1`                              |
//! | `subscribe_mempool`   | `getrawmempool` + `getrawtransaction`, polled; the stream  |
//! |                       | closes when `getbestblockhash` changes (lightwalletd       |
//! |                       | parity: stream-close is the actor's sync-now signal)       |
//!
//! The full-block→CompactBlock conversion ([`block_to_compact`]) is the part lightwalletd
//! otherwise does for us: parse the raw block (`zcash_primitives::block::Block`), then per
//! transaction extract the trial-decryption fields via librustzcash's own `From` impls
//! (Sapling nullifier/cmu/epk + 52-byte ciphertext prefix; Orchard nullifier/cmx/epk +
//! 52-byte prefix). The commitment-tree sizes lightwalletd puts in `chain_metadata` come
//! from the `trees` field of `getblock verbosity=1`, exactly as lightwalletd obtains them.
//!
//! Scope: a zebra endpoint is for a **local node** - connections are plaintext HTTP with
//! optional cookie/basic auth. Because the auth header would otherwise cross the network in
//! cleartext, [`ZebraClient::new`] gates credentialed connections behind a locality check (see
//! [`host_is_local`] / [`CleartextPolicy`]): loopback and - by default - private/LAN ranges are
//! allowed, but a credentialed connect to a globally-routable host is refused unless the operator
//! opts in via `[backend] allow_remote_cleartext`. Genesis is never requested (no scan range
//! starts there and tree-state requests are clamped to height ≥ 1), which matches `Block::read`'s
//! genesis limitation.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;
use zcash_client_backend::proto::compact_formats as pb;
use zcash_client_backend::proto::service;
use zcash_primitives::block::Block;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::{ShieldedPool, TxId};

use super::{
    AbortOnDrop, BroadcastOutcome, ChainSource, ChainTip, CompactBlockStream, FetchedTx,
    MempoolStream, ServerInfo, SubtreeRootInfo, UpgradeInfo, UpgradeStatus,
};
use crate::network::ZNetwork;
use crate::secret::Password;

/// Hard per-request deadline. Every zebra operation is a unary HTTP call to a local node,
/// so unlike the lightwalletd streams there is no long-lived response to keep open; a peer
/// that accepts and then hangs must not stall the sync engine (which, unlike the actor's
/// unary calls, doesn't add its own deadline).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on a JSON-RPC response body. The largest legitimate response is a raw block
/// (≤ 2 MiB consensus) hex-encoded inside a JSON envelope; 64 MiB is comfortably above any
/// of that while still bounding a misbehaving upstream.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// How often the mempool poller re-reads `getrawmempool` / checks for a new block. The
/// lightwalletd stream pushes; polling trades ~this much latency for it.
const MEMPOOL_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Credentials for zebrad's RPC endpoint (`[zebra]` config). A cookie file wins over
/// user/password; both empty means no auth (zebrad with `enable_cookie_auth = false`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZebraAuth {
    pub user: Option<String>,
    pub password: Option<Password>,
    /// Path to zebrad's RPC cookie file; re-read on every connect, since zebrad regenerates
    /// it at startup.
    pub cookie: Option<PathBuf>,
}

impl ZebraAuth {
    /// Whether any credential source is configured, without reading the cookie file. This is
    /// what decides whether the cleartext gate applies, so `zecd config check` can reach the
    /// same verdict as a connect would on a host where zebrad's cookie does not exist yet.
    pub fn is_configured(&self) -> bool {
        self.cookie.is_some() || self.user.is_some() || self.password.is_some()
    }

    /// Configuration-only validation: no file is read, so this is safe to run before deployment.
    /// A cookie supersedes the pair, matching [`header`](Self::header)'s precedence.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.cookie.is_some() {
            return Ok(());
        }
        match (&self.user, &self.password) {
            (Some(_), None) | (None, Some(_)) => Err(anyhow!(
                "[zebra] rpc_user and rpc_password must be set together"
            )),
            _ => Ok(()),
        }
    }

    /// A one-way, credential-free identity for these credentials, for
    /// [`Server::connection_key`](crate::backend::Server::connection_key).
    ///
    /// The connection key has to separate two endpoints that dial the same host with different
    /// credentials - sharing a connection across them would carry one wallet's credential onto
    /// another wallet's traffic - but it does not need the credential itself, only a value that
    /// differs whenever the credential does. So the key carries this digest instead of the
    /// password, which keeps every `HashMap` key in the hub free of a secret.
    ///
    /// Each field is tagged and length-prefixed before hashing, so `(user "ab", password "c")`
    /// and `(user "a", password "bc")` cannot collide.
    pub fn identity_digest(&self) -> String {
        fn field(hasher: &mut Sha256, tag: u8, value: Option<&[u8]>) {
            hasher.update([tag]);
            match value {
                Some(bytes) => {
                    hasher.update([1u8]);
                    hasher.update((bytes.len() as u64).to_le_bytes());
                    hasher.update(bytes);
                }
                None => hasher.update([0u8]),
            }
        }

        let mut hasher = Sha256::new();
        hasher.update(b"zecd zebra auth v1");
        field(&mut hasher, 0, self.user.as_deref().map(str::as_bytes));
        field(
            &mut hasher,
            1,
            self.password.as_ref().map(|p| p.expose().as_bytes()),
        );
        field(
            &mut hasher,
            2,
            self.cookie
                .as_deref()
                .map(|p| p.as_os_str().as_encoded_bytes()),
        );
        hex::encode(hasher.finalize())
    }

    /// Build the `Authorization` header value, if any. Errors are configuration problems
    /// (unreadable cookie, user without password) and should fail the connect loudly.
    pub fn header(&self) -> anyhow::Result<Option<String>> {
        self.validate()?;
        if let Some(path) = &self.cookie {
            let contents = std::fs::read_to_string(path)
                .with_context(|| format!("reading zebra rpc cookie {}", path.display()))?;
            let cred = contents.trim();
            if !cred.contains(':') {
                bail!(
                    "zebra rpc cookie {} is not in user:password form",
                    path.display()
                );
            }
            return Ok(Some(basic(cred)));
        }
        match (&self.user, &self.password) {
            (Some(u), Some(p)) => Ok(Some(basic(&format!("{u}:{}", p.expose())))),
            (None, None) => Ok(None),
            _ => Err(anyhow!(
                "[zebra] rpc_user and rpc_password must be set together"
            )),
        }
    }
}

fn basic(cred: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(cred)
    )
}

/// Parse a display-hex txid (the byte-reversed form the RPC returns) into a [`TxId`] (internal
/// byte order). The inverse of `TxId`'s `Display`.
fn parse_display_txid(s: &str) -> anyhow::Result<TxId> {
    let mut bytes = hex::decode(s.trim()).context("decoding txid hex")?;
    if bytes.len() != 32 {
        bail!("txid is not 32 bytes: {s:?}");
    }
    bytes.reverse();
    let arr: [u8; 32] = bytes.try_into().expect("length checked above");
    Ok(TxId::from_bytes(arr))
}

/// Stand-in `code` for a JSON-RPC error envelope that carries no usable numeric `code`
/// (missing, non-integer, or an explicit `0`). `error_code == 0` is the success sentinel
/// shared by `BroadcastOutcome` and the JSON-RPC success path, so a code-less error must
/// never be parsed as `0` - otherwise a proxy/load-balancer error body without a JSON-RPC
/// code would be indistinguishable from acceptance. `-1` mirrors Bitcoin Core's
/// `RPC_MISC_ERROR` ("unspecified error").
const RPC_ERROR_UNSPECIFIED_CODE: i64 = -1;

/// The most addresses zebra accepts in one `getaddresstxids`/`getaddressutxos` request (zebra
/// 7's `MAX_REQUEST_ADDRESSES`); a larger batch is refused outright.
const MAX_REQUEST_ADDRESSES: usize = 10_000;

/// Whether a JSON-RPC refusal is zebra 7's address-query result limit (`-8`, "more than 100000
/// transactions match; narrow the height range"), the one refusal narrowing the range fixes.
/// Matched on the advice rather than the number, which zebra may make configurable.
fn is_address_query_too_large(code: i64, message: &str) -> bool {
    code == -8 && message.contains("narrow the height range")
}

/// A JSON-RPC call failure, split along the trait's error contract: `Rpc` is the node
/// examining the request and refusing it (the connection is healthy); `Transport` is
/// everything else.
#[derive(Debug)]
enum CallError {
    Transport(anyhow::Error),
    Rpc { code: i64, message: String },
}

impl CallError {
    fn transport(e: impl Into<anyhow::Error>) -> Self {
        CallError::Transport(e.into())
    }
    fn into_anyhow(self, method: &str) -> anyhow::Error {
        match self {
            CallError::Transport(e) => e.context(format!("zebra rpc {method}")),
            CallError::Rpc { code, message } => {
                anyhow!("zebra rpc {method} failed ({code}): {message}")
            }
        }
    }
}

/// How many JSON-RPC calls a [`ZebraClient`] and its clones keep in flight at once.
///
/// Every call is its own HTTP/1.1 request, and hyper's pool opens a connection per concurrent
/// request, so without a bound the concurrency of every caller adds up at the node: the block
/// pump's [`BLOCK_FETCH_CONCURRENCY`], the enhancement drain's `[sync] enhance_concurrency`,
/// the tip and mempool pollers. Measured on a local Zakura node, a drain at 256 concurrent
/// fetches ran *slower* than the sequential one it replaced, where the same setting against a
/// lightwalletd (one HTTP/2 connection, multiplexed) was the fastest. A node's JSON-RPC server
/// has a connection limit of its own (zebra's is 100 by default), and a burst past it is
/// refused, not queued. So the cap lives here, where every path shares it: comfortably above
/// the pump's window, below the node's limit. The semaphore is fair, so a tip refresh queued
/// behind a full pump waits one call's worth, not the pump's.
const MAX_INFLIGHT_CALLS: usize = 64;

/// A cheaply-clonable zebrad JSON-RPC client (hyper pools the underlying connections). Every
/// clone shares one in-flight budget ([`MAX_INFLIGHT_CALLS`]).
#[derive(Clone)]
pub struct ZebraClient {
    http: HyperClient<crate::socks::MaybeSocksConnector, Full<Bytes>>,
    url: hyper::Uri,
    auth_header: Option<String>,
    inflight: std::sync::Arc<tokio::sync::Semaphore>,
}

/// Policy for the plaintext zebra connection's cleartext-credential gate. The zebra RPC is
/// plaintext HTTP, so putting the `Authorization` header on the wire to a host off the local
/// machine risks leaking spend-authority credentials to an eavesdropper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CleartextPolicy {
    /// Treat private / non-globally-routable addresses (RFC1918 `10/172.16/192.168`, link-local,
    /// CGNAT `100.64/10`, IPv6 unique-local `fc00::/7` and link-local `fe80::/10`) as "local", so
    /// a credentialed connect to a container/LAN zebra is allowed without an override. Default
    /// `true` (matches the self-hosted `zebra → zecd` Docker/LAN norm); set `false` for a strict
    /// loopback-only posture. `[backend] rfc1918_is_local`.
    pub rfc1918_is_local: bool,
    /// Allow credentials over cleartext to *any* host, including globally-routable ones - the
    /// escape hatch when the hop is secured out-of-band (SSH/WireGuard tunnel, private overlay).
    /// Default `false`. `[backend] allow_remote_cleartext`.
    pub allow_remote_cleartext: bool,
}

impl Default for CleartextPolicy {
    fn default() -> Self {
        CleartextPolicy {
            rfc1918_is_local: true,
            allow_remote_cleartext: false,
        }
    }
}

/// Parse `host` as an IP literal, accepting an IPv6 literal in URL bracket form (`[::1]`) as
/// well as bare (`::1`). Returns `None` for a hostname (no DNS lookup - the gate fails closed).
fn parse_host_ip(host: &str) -> Option<std::net::IpAddr> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse().ok()
}

/// Is `host` a loopback address (an IP literal that `is_loopback()`, or the name `localhost`)?
/// Hostnames other than `localhost` are treated as non-loopback without a DNS lookup.
pub(crate) fn host_is_loopback(host: &str) -> bool {
    match parse_host_ip(host) {
        Some(ip) => ip.is_loopback(),
        None => host.eq_ignore_ascii_case("localhost"),
    }
}

/// Does `host` sit on the local machine or a private / non-globally-routable network, keeping the
/// plaintext zebra connection off the public internet? Loopback and `localhost` always qualify;
/// private ranges qualify only when `rfc1918_is_local` is set (see [`CleartextPolicy`]). A
/// globally-routable host never qualifies, so credentials there would cross the internet in the
/// clear - that is what the gate refuses. A hostname other than `localhost` is treated as
/// non-local (no DNS lookup - fail closed).
pub(crate) fn host_is_local(host: &str, rfc1918_is_local: bool) -> bool {
    match parse_host_ip(host) {
        Some(ip) => ip.is_loopback() || (rfc1918_is_local && ip_is_private_network(ip)),
        None => host.eq_ignore_ascii_case("localhost"),
    }
}

/// The cleartext-credential gate: refuse to put zebrad's `Authorization` header on a plaintext
/// connection to a globally-routable host. `credentialed` says whether a header would be sent at
/// all (chain data is public, so an unauthenticated remote connect is always allowed).
///
/// A free function rather than an inline check in [`ZebraClient::new`] because it decides purely
/// from configuration - no DNS, no I/O - which lets `zecd config check` report the refusal before
/// deployment instead of leaving the operator with a daemon that starts and then never syncs.
pub(crate) fn cleartext_gate(
    host: &str,
    credentialed: bool,
    policy: CleartextPolicy,
) -> anyhow::Result<()> {
    if credentialed
        && !host_is_local(host, policy.rfc1918_is_local)
        && !policy.allow_remote_cleartext
    {
        bail!(
            "refusing to send zebra RPC credentials in cleartext to the globally-routable \
             host '{host}': the zebra connection is plaintext HTTP, so the Authorization \
             header would cross the public internet in the clear. Point zecd at a loopback or \
             private-network zebra (127.0.0.1/localhost, an RFC1918/container address), tunnel \
             the RPC port over SSH/WireGuard and use the local end, or set `[backend] \
             allow_remote_cleartext = true` if the hop is already secured."
        );
    }
    Ok(())
}

/// Is `ip` in a private / non-globally-routable range (as opposed to loopback, handled by the
/// caller, or a globally-routable public address)?
fn ip_is_private_network(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => ipv4_is_private_network(v4),
        // An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) inherits the mapped v4's class.
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(mapped) => ipv4_is_private_network(mapped),
            None => {
                let seg0 = v6.segments()[0];
                (seg0 & 0xfe00) == 0xfc00 // unique local fc00::/7
                    || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
            }
        },
    }
}

fn ipv4_is_private_network(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private()      // RFC1918 10/8, 172.16/12, 192.168/16
        || ip.is_link_local() // 169.254/16
        // CGNAT 100.64.0.0/10 (RFC 6598) - non-globally-routable, not covered by is_private().
        || (a == 100 && (64..=127).contains(&b))
}

impl ZebraClient {
    /// Build a client for `http://host:port/`. The auth header is resolved here (cookie
    /// read once per connect) so a bad credential setup fails at connect time.
    ///
    /// Cleartext-credential gate: the connection is plaintext HTTP (a zebra endpoint is a local
    /// node by design), so sending RPC credentials to a host off the local machine would leak
    /// them. When credentials are configured for a host that isn't [`host_is_local`] under
    /// `policy`, we refuse the connect unless `policy.allow_remote_cleartext` is set. Private/LAN
    /// ranges count as local by default (`policy.rfc1918_is_local`); loopback always does.
    pub fn new(
        host: &str,
        port: u16,
        auth: &ZebraAuth,
        policy: CleartextPolicy,
        proxy: Option<&crate::socks::SocksProxy>,
    ) -> anyhow::Result<ZebraClient> {
        let url: hyper::Uri = format!("http://{host}:{port}/")
            .parse()
            .with_context(|| format!("invalid zebra rpc address {host}:{port}"))?;
        let auth_header = auth.header()?;
        cleartext_gate(host, auth_header.is_some(), policy)?;
        if !host_is_loopback(host) {
            match proxy {
                // SOCKS carries the bytes, it does not encrypt them: the hop from the proxy to
                // zebra is still cleartext, so the warning stands either way.
                Some(proxy) => tracing::warn!(
                    host,
                    %proxy,
                    "zebra endpoint is non-loopback: JSON-RPC traffic is plaintext HTTP, \
                     including the proxy's hop to it"
                ),
                None => tracing::warn!(
                    host,
                    "zebra endpoint is non-loopback: JSON-RPC traffic is plaintext HTTP"
                ),
            }
        }
        Ok(ZebraClient {
            http: HyperClient::builder(TokioExecutor::new())
                .build(crate::socks::MaybeSocksConnector::new(proxy)),
            url,
            auth_header,
            inflight: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_CALLS)),
        })
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, CallError> {
        // Held for the whole round trip. The semaphore is never closed, so acquiring cannot
        // fail.
        let _inflight = self
            .inflight
            .acquire()
            .await
            .expect("the in-flight semaphore is never closed");
        let body = json!({ "jsonrpc": "2.0", "id": "zecd", "method": method, "params": params });
        let mut req = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(self.url.clone())
            .header(hyper::header::CONTENT_TYPE, "application/json");
        if let Some(auth) = &self.auth_header {
            req = req.header(hyper::header::AUTHORIZATION, auth.clone());
        }
        let req = req
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(CallError::transport)?;

        // One deadline covers the whole round-trip - sending the request, reading the
        // response headers, *and* draining the body. Timing out only `http.request` leaves a
        // header-then-stall upstream free to wedge the body read (`Limited::collect`) forever,
        // which would freeze the sync-batch calls this client serves.
        let (status, body) = tokio::time::timeout(REQUEST_TIMEOUT, async {
            let response = self.http.request(req).await.map_err(CallError::transport)?;
            // RPC-level failures come back with non-200 statuses but still carry the JSON error
            // envelope (Bitcoin-Core convention), so parse the body regardless of status and
            // fall back to the status code only when there is no envelope to read.
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|e| CallError::Transport(anyhow!("reading zebra rpc response: {e}")))?
                .to_bytes();
            Ok::<_, CallError>((status, body))
        })
        .await
        .map_err(|_| {
            CallError::Transport(anyhow!("zebra rpc timed out after {REQUEST_TIMEOUT:?}"))
        })??;

        let envelope: Value = serde_json::from_slice(&body).map_err(|e| {
            CallError::Transport(anyhow!(
                "zebra rpc returned non-JSON response (HTTP {status}): {e}"
            ))
        })?;
        if let Some(err) = envelope.get("error").filter(|e| !e.is_null()) {
            // An error envelope is never a success. Keep its `code` away from the `0`
            // acceptance sentinel: a missing, non-integer, or explicit-zero code becomes
            // RPC_ERROR_UNSPECIFIED_CODE, so only an actual zebra success can reach
            // `BroadcastOutcome::is_accepted()`.
            let code = match err.get("code").and_then(Value::as_i64) {
                Some(0) | None => RPC_ERROR_UNSPECIFIED_CODE,
                Some(code) => code,
            };
            return Err(CallError::Rpc {
                code,
                message: err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error")
                    .to_string(),
            });
        }
        if !status.is_success() {
            return Err(CallError::Transport(anyhow!(
                "zebra rpc returned HTTP {status}"
            )));
        }
        Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
    }

    /// `call` + deserialize, for methods where any RPC error is a transport-class failure.
    async fn call_as<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> anyhow::Result<T> {
        let result = self
            .call(method, params)
            .await
            .map_err(|e| e.into_anyhow(method))?;
        serde_json::from_value(result)
            .with_context(|| format!("decoding zebra rpc {method} response"))
    }

    /// `getaddresstxids` over `[start, end]`, in chain order, however many results that is.
    ///
    /// Zebra 7 refuses a query matching more than 100,000 transactions with `-8` ("narrow the
    /// height range") rather than returning them, where 6.x answered it whole. The spend search
    /// asks for one address from its funding height to the tip in a single call (see the
    /// actor's `tia_check_range`), which a busy address can exceed, and a refusal there would
    /// otherwise be retried unchanged on every enhancement pass. So the range is halved until
    /// each piece fits, lower half first so the concatenation stays in chain order. A single
    /// block over the limit cannot be narrowed and fails like any other refusal.
    async fn address_tx_ids(
        &self,
        addresses: &[String],
        start: u32,
        end: u32,
    ) -> anyhow::Result<Vec<String>> {
        let mut out = Vec::new();
        // Pending ranges, the next to query on top.
        let mut pending = vec![(start, end)];
        while let Some((lo, hi)) = pending.pop() {
            let params = json!([{ "addresses": addresses, "start": lo, "end": hi }]);
            tracing::debug!(
                "getaddresstxids req addrs={} start={lo} end={hi}",
                addresses.len()
            );
            match self.call("getaddresstxids", params).await {
                Ok(result) => {
                    let hexes: Vec<String> = serde_json::from_value(result)
                        .context("decoding zebra rpc getaddresstxids response")?;
                    tracing::debug!("getaddresstxids resp -> {} txid(s)", hexes.len());
                    out.extend(hexes);
                }
                Err(CallError::Rpc { code, message })
                    if lo < hi && is_address_query_too_large(code, &message) =>
                {
                    let mid = lo + (hi - lo) / 2;
                    tracing::debug!(
                        "getaddresstxids over the node's result limit for {lo}..={hi}; \
                         splitting at {mid}"
                    );
                    pending.push((mid + 1, hi));
                    pending.push((lo, mid));
                }
                Err(e) => return Err(e.into_anyhow("getaddresstxids")),
            }
        }
        Ok(out)
    }

    async fn blockchain_info(&self) -> anyhow::Result<BlockchainInfo> {
        self.call_as("getblockchaininfo", json!([])).await
    }

    async fn best_block_hash(&self) -> anyhow::Result<String> {
        self.call_as("getbestblockhash", json!([])).await
    }

    /// Raw block bytes by height (or display-hex hash).
    async fn block_raw(&self, hash_or_height: &str) -> anyhow::Result<Vec<u8>> {
        let hex_str: String = self.call_as("getblock", json!([hash_or_height, 0])).await?;
        hex::decode(hex_str.trim()).context("decoding raw block hex")
    }

    /// The note-commitment-tree sizes after this block, from `getblock verbosity=1`'s
    /// `trees` field - the same place lightwalletd gets `chain_metadata` from. Queried by
    /// hash (not height) so the sizes can't race a reorg against the raw-block fetch.
    async fn block_trees(&self, hash: &str) -> anyhow::Result<(u32, u32, u32)> {
        let verbose: VerboseBlock = self.call_as("getblock", json!([hash, 1])).await?;
        let trees = verbose.trees.unwrap_or_default();
        // A pool that isn't active yet at this block is reported by zebra as an empty object
        // (`"orchard": {}`), i.e. present with no `size`, so a missing size legitimately means
        // 0 here. That makes a *malformed* post-activation response (size omitted when the pool
        // IS active) indistinguishable from the pre-activation case without an activation-height
        // check - see the TODO below; for now both default to 0 as lightwalletd does.
        // TODO(hardening): once validated against a live zebra, error on a missing size for a
        // block at/after the pool's activation height (a hostile/buggy node could otherwise feed
        // a wrong commitment-tree size). Bounded today by the subtree-root sync + the local-node
        // trust model.
        Ok((
            trees.sapling.and_then(|t| t.size).unwrap_or(0),
            trees.orchard.and_then(|t| t.size).unwrap_or(0),
            trees.ironwood.and_then(|t| t.size).unwrap_or(0),
        ))
    }
}

#[derive(Debug, Deserialize)]
struct BlockchainInfo {
    chain: String,
    blocks: u32,
    bestblockhash: String,
    /// Keyed by the upgrade's consensus branch ID in hex. Feeds the outdated-build detector
    /// (`chain::unsupported_upgrades`); defaulted so an upstream that omits the field (or a
    /// minimal fake) still parses - absence just disables the detection.
    #[serde(default)]
    upgrades: std::collections::HashMap<String, UpgradeEntry>,
    #[serde(default)]
    consensus: Option<ConsensusBranchIds>,
}

/// One `getblockchaininfo.upgrades` value: `{ "name": ..., "activationheight": ...,
/// "status": "pending"|"active" }` (zcashd additionally reports `"disabled"`). Every field is
/// defaulted - a partially-shaped entry from an unusual upstream must not fail the whole
/// `getblockchaininfo` parse, which `latest_block`/`server_info` (and thus connect) ride on.
#[derive(Debug, Deserialize)]
struct UpgradeEntry {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "activationheight", default)]
    activation_height: Option<u32>,
    #[serde(default)]
    status: Option<String>,
}

/// `getblockchaininfo.consensus`: the branch IDs (hex) in force at the chain tip and for the
/// next block.
#[derive(Debug, Deserialize)]
struct ConsensusBranchIds {
    #[serde(default)]
    chaintip: Option<String>,
    #[serde(default)]
    nextblock: Option<String>,
}

/// A consensus branch ID as `getblockchaininfo` spells it: bare hex, no `0x` prefix.
fn parse_branch_id(hex_str: &str) -> Option<u32> {
    u32::from_str_radix(hex_str.trim(), 16).ok()
}

/// Convert a `getblockchaininfo` reply into the trait-level [`ServerInfo`]. Upgrade-map keys
/// that don't parse as branch-ID hex are dropped (there is nothing to compare them against);
/// the entries are sorted by activation height (then branch ID) so downstream logging is
/// deterministic despite the map's random iteration order.
fn server_info_from(info: BlockchainInfo) -> ServerInfo {
    let mut upgrades: Vec<UpgradeInfo> = info
        .upgrades
        .into_iter()
        .filter_map(|(key, entry)| {
            let branch_id = parse_branch_id(&key)?;
            Some(UpgradeInfo {
                branch_id,
                name: entry.name.unwrap_or_else(|| "unknown upgrade".to_string()),
                activation_height: entry.activation_height,
                status: match entry.status.as_deref() {
                    Some("active") => UpgradeStatus::Active,
                    Some("pending") => UpgradeStatus::Pending,
                    _ => UpgradeStatus::Other,
                },
            })
        })
        .collect();
    upgrades.sort_by_key(|u| (u.activation_height.unwrap_or(u32::MAX), u.branch_id));
    let (tip_branch_id, next_block_branch_id) = match &info.consensus {
        Some(c) => (
            c.chaintip.as_deref().and_then(parse_branch_id),
            c.nextblock.as_deref().and_then(parse_branch_id),
        ),
        None => (None, None),
    };
    ServerInfo {
        chain_name: info.chain,
        tip_height: Some(info.blocks),
        upgrades,
        tip_branch_id,
        next_block_branch_id,
    }
}

#[derive(Debug, Deserialize)]
struct VerboseBlock {
    #[serde(default)]
    trees: Option<Trees>,
}

#[derive(Debug, Default, Deserialize)]
struct Trees {
    #[serde(default)]
    sapling: Option<TreeSize>,
    #[serde(default)]
    orchard: Option<TreeSize>,
    // Present only on the zebra ironwood branch (its `trees` gains an ironwood entry). Absent on
    // stock zebra → `None` → size 0, which is correct pre-activation and in the default build.
    #[serde(default)]
    ironwood: Option<TreeSize>,
}

#[derive(Debug, Deserialize)]
struct TreeSize {
    #[serde(default)]
    size: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct TreeStateReply {
    hash: String,
    height: u32,
    time: u32,
    #[serde(default)]
    sapling: Option<PoolTreeState>,
    #[serde(default)]
    orchard: Option<PoolTreeState>,
    // Present only when the upstream serves an ironwood treestate (zebra's ironwood branch). Stock
    // zebra omits the field, so `Option` + `unwrap_or_default()` yields an empty tree (= pool not
    // active) - safe to deserialize against either backend.
    #[serde(default)]
    ironwood: Option<PoolTreeState>,
}

#[derive(Debug, Default, Deserialize)]
struct PoolTreeState {
    #[serde(default)]
    commitments: Option<Commitments>,
}

impl PoolTreeState {
    fn final_state(self) -> String {
        self.commitments
            .and_then(|c| c.final_state)
            .unwrap_or_default()
    }
}

#[derive(Debug, Default, Deserialize)]
struct Commitments {
    #[serde(rename = "finalState", default)]
    final_state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SubtreesReply {
    #[serde(default)]
    subtrees: Vec<SubtreeEntry>,
}

#[derive(Debug, Deserialize)]
struct SubtreeEntry {
    root: String,
    end_height: u32,
}

#[derive(Debug, Deserialize)]
struct VerboseTx {
    hex: String,
    #[serde(default)]
    height: Option<i64>,
}

/// A connected zebrad backend.
///
/// `Clone` because [`crate::chain::hub::ChainHub`] hands every consumer its own handle onto one
/// shared connection: the inner [`ZebraClient`] is a hyper client (an HTTP connection pool), so a
/// clone reuses the same pooled connections rather than opening a second endpoint. The block
/// stream already relied on this - it clones the client so streaming does not borrow the source.
#[derive(Clone)]
pub struct ZebraSource {
    client: ZebraClient,
    network: ZNetwork,
    /// zebrad's `getblockchaininfo.chain`, captured at connect, used to fill the protobuf
    /// `TreeState.network` field (informational; nothing in zecd reads it back).
    chain_name: String,
    /// Poll cadence for the synthesized mempool stream; tests shrink this.
    mempool_poll: Duration,
}

impl ZebraSource {
    /// Connect: build the client and verify the node answers (`getblockchaininfo`), which
    /// is the closest analog of the lightwalletd dial. The caller bounds this with its
    /// connect timeout.
    pub async fn connect(
        host: &str,
        port: u16,
        auth: &ZebraAuth,
        network: ZNetwork,
        policy: CleartextPolicy,
        proxy: Option<&crate::socks::SocksProxy>,
    ) -> anyhow::Result<ZebraSource> {
        let client = ZebraClient::new(host, port, auth, policy, proxy)?;
        let info = client.blockchain_info().await?;
        Ok(ZebraSource {
            client,
            network,
            chain_name: info.chain,
            mempool_poll: MEMPOOL_POLL_INTERVAL,
        })
    }

    /// Fetch all completed note-commitment-subtree roots for a zebra pool label
    /// (`"sapling"`/`"orchard"`/`"ironwood"`) via `z_getsubtreesbyindex` from index 0.
    async fn subtree_roots_for_pool(&mut self, pool: &str) -> anyhow::Result<Vec<SubtreeRootInfo>> {
        // start_index 0, no limit: all completed subtrees (what lightwalletd serves).
        let reply: SubtreesReply = self
            .client
            .call_as("z_getsubtreesbyindex", json!([pool, 0]))
            .await?;
        reply
            .subtrees
            .into_iter()
            .map(|s| {
                Ok(SubtreeRootInfo {
                    // Subtree roots are node hashes, not txids/block hashes: the hex is NOT
                    // byte-reversed (lightwalletd decodes it verbatim too).
                    root_hash: hex::decode(&s.root).context("decoding subtree root hex")?,
                    completing_height: s.end_height,
                })
            })
            .collect()
    }

    #[cfg(test)]
    fn with_mempool_poll(mut self, poll: Duration) -> Self {
        self.mempool_poll = poll;
        self
    }
}

impl ChainSource for ZebraSource {
    async fn latest_block(&mut self) -> anyhow::Result<ChainTip> {
        let info = self.client.blockchain_info().await?;
        // The RPC reports the hash as display hex (byte-reversed); the trait contract (and
        // lightwalletd's BlockId) is internal byte order.
        let mut hash = hex::decode(&info.bestblockhash).context("decoding bestblockhash")?;
        hash.reverse();
        Ok(ChainTip {
            height: u64::from(info.blocks),
            hash,
        })
    }

    async fn tree_state(&mut self, height: BlockHeight) -> anyhow::Result<service::TreeState> {
        let reply: TreeStateReply = self
            .client
            .call_as("z_gettreestate", json!([u32::from(height).to_string()]))
            .await?;
        // The birthday anchor is derived from this height (`AccountBirthday::from_treestate`),
        // and the scanner asserts the chain state sits exactly one block below the scan range,
        // so a wrong height silently corrupts the anchor and later panics the scanner. Reject a
        // mismatch as a transport error here (mirrors the raw-block `claimed_height` guard).
        if reply.height != u32::from(height) {
            bail!(
                "zebra served tree state for height {} but height {} was requested",
                reply.height,
                u32::from(height),
            );
        }
        // Identical mapping to lightwalletd's GetTreeState: hash/height/time pass through
        // (hash stays display hex; `to_chain_state` reverses it), and the tree fields are
        // the `commitments.finalState` hex (empty when the pool isn't active yet).
        Ok(service::TreeState {
            network: self.chain_name.clone(),
            height: u64::from(reply.height),
            hash: reply.hash,
            time: reply.time,
            sapling_tree: reply.sapling.unwrap_or_default().final_state(),
            orchard_tree: reply.orchard.unwrap_or_default().final_state(),
            // Maps the upstream ironwood treestate when present (zebra's ironwood branch). Empty
            // (= pool not active) against stock zebra and in the released-mode default build.
            ironwood_tree: reply.ironwood.unwrap_or_default().final_state(),
        })
    }

    async fn compact_block_range(
        &mut self,
        start: BlockHeight,
        end: BlockHeight,
        include_transparent: bool,
    ) -> anyhow::Result<CompactBlockStream> {
        let (tx, rx) = mpsc::channel(BLOCK_FETCH_BUFFER);
        let task = tokio::spawn(pump_blocks(
            self.client.clone(),
            self.network,
            u32::from(start),
            u32::from(end),
            include_transparent,
            tx,
        ));
        Ok(CompactBlockStream::Zebra(ZebraBlockStream {
            rx,
            _task: AbortOnDrop(task),
        }))
    }

    async fn subtree_roots(
        &mut self,
        protocol: ShieldedPool,
    ) -> anyhow::Result<Vec<SubtreeRootInfo>> {
        let pool = match protocol {
            ShieldedPool::Sapling => "sapling",
            ShieldedPool::Orchard => "orchard",
            // `ShieldedPool` is non-exhaustive at the librustzcash level now that Ironwood is a
            // variant. Ironwood subtree roots are not pre-seeded (the scan-model upstream builds the
            // Ironwood tree during `put_blocks`), so nothing calls this arm with Ironwood today; map
            // the pool name for completeness.
            ShieldedPool::Ironwood => "ironwood",
        };
        self.subtree_roots_for_pool(pool).await
    }

    async fn server_info(&mut self) -> anyhow::Result<ServerInfo> {
        let info = self.client.blockchain_info().await?;
        Ok(server_info_from(info))
    }

    async fn broadcast_tx(&mut self, data: Vec<u8>) -> anyhow::Result<BroadcastOutcome> {
        match self
            .client
            .call("sendrawtransaction", json!([hex::encode(&data)]))
            .await
        {
            Ok(_txid) => Ok(BroadcastOutcome::accepted()),
            // The node examined the tx and refused it: an application-level rejection, not
            // a transport failure (mirrors lightwalletd's SendResponse.error_code != 0).
            Err(CallError::Rpc { code, message }) => Ok(BroadcastOutcome {
                error_code: i32::try_from(code).unwrap_or(i32::MIN),
                error_message: message,
            }),
            Err(e) => Err(e.into_anyhow("sendrawtransaction")),
        }
    }

    async fn fetch_tx(&mut self, txid: TxId) -> anyhow::Result<Option<FetchedTx>> {
        // `TxId`'s Display is the byte-reversed hex the RPC expects.
        let reply = self
            .client
            .call("getrawtransaction", json!([txid.to_string(), 1]))
            .await;
        let verbose: VerboseTx = match reply {
            Ok(v) => serde_json::from_value(v).context("decoding getrawtransaction response")?,
            // -5 (RPC_INVALID_ADDRESS_OR_KEY) is "no such transaction" in both zcashd and
            // zebrad: an application-level miss, the connection stays healthy.
            Err(CallError::Rpc { code: -5, .. }) => return Ok(None),
            Err(CallError::Rpc { message, .. })
                if message.to_lowercase().contains("no such mempool") =>
            {
                return Ok(None)
            }
            Err(e) => return Err(e.into_anyhow("getrawtransaction")),
        };
        let data = hex::decode(verbose.hex.trim()).context("decoding raw transaction hex")?;
        // zebra reports `height: -1` (zcashd omits it) for mempool transactions.
        let mined_height = verbose
            .height
            .filter(|h| *h > 0)
            .and_then(|h| u32::try_from(h).ok());
        Ok(Some(FetchedTx { data, mined_height }))
    }

    async fn transparent_tx_evidence(
        &mut self,
        addresses: Vec<String>,
        start: u32,
        end: u32,
    ) -> anyhow::Result<Vec<super::TxEvidence>> {
        // zcashd/zebra `getaddresstxids` takes an object param (with a batch of addresses) and
        // returns display-hex txids in chain order - txids only, so the evidence is
        // `TxEvidence::Txid` and the caller re-fetches any tx it needs. Valid-but-unseen
        // addresses yield `[]`; an error is transport/application and propagates (dropping the
        // client). The batch is split at zebra's per-request address limit and the range at its
        // result limit (see `address_tx_ids`), so neither shows through to the caller.
        let mut out = Vec::new();
        for batch in addresses.chunks(MAX_REQUEST_ADDRESSES) {
            for h in self.client.address_tx_ids(batch, start, end).await? {
                out.push(super::TxEvidence::Txid(parse_display_txid(&h)?));
            }
        }
        Ok(out)
    }

    fn block_scan_covers_transparent(&self) -> bool {
        // The zebra backend parses every full block locally, so `include_transparent` always
        // yields each block's complete transparent output set.
        true
    }

    async fn subscribe_mempool(&mut self) -> anyhow::Result<MempoolStream> {
        // Baseline tip: the stream synthesizes lightwalletd's close-on-new-block by ending
        // itself once the best hash moves away from this.
        let baseline = self.client.best_block_hash().await?;
        let (tx, rx) = mpsc::channel(64);
        let task = tokio::spawn(poll_mempool(
            self.client.clone(),
            baseline,
            tx,
            self.mempool_poll,
        ));
        Ok(MempoolStream::Zebra(ZebraMempoolStream {
            rx,
            _task: AbortOnDrop(task),
        }))
    }
}

/// How many blocks a [`ZebraBlockStream`] materializes at once.
///
/// A full node serves a compact block in two dependent round trips - the raw bytes by height,
/// then the `trees` sizes keyed by the hash the parse yields - and has no range request to
/// batch them into. Fetched one block at a time, a scan is `2 x blocks` sequential round
/// trips: on a 238,000-block restore, 476,000 of them, which even against a node on loopback
/// dominated everything else the sync did (measured: 803 s against a local node, where a
/// lightwalletd across the internet took 214 s for the same wallet).
///
/// The two halves of a pair are dependent, but the pairs for different blocks are not, so this
/// many blocks are kept in flight and the results are re-ordered before they reach the
/// scanner, which requires ascending height. Sized for a co-located node, the intended
/// `zebra://` deployment: the bound is the node's own request handling rather than a link.
/// It is a window, not a rate - memory is bounded by this many parsed blocks.
const BLOCK_FETCH_CONCURRENCY: usize = 32;

/// How many materialized blocks may queue ahead of the scanner, on top of the
/// [`BLOCK_FETCH_CONCURRENCY`] in flight. Bounds what a fast node can build up in front of a
/// consumer that is busy writing the previous block to the cache.
const BLOCK_FETCH_BUFFER: usize = 64;

/// One materialized block: its compact form plus the transparent data harvested from the same
/// parse (both empty for a shielded-only wallet).
type MaterializedBlock = (
    pb::CompactBlock,
    Vec<crate::chain::TransparentUtxo>,
    Vec<crate::chain::TransparentSpend>,
);

/// Materializes the compact blocks for one scan range, [`BLOCK_FETCH_CONCURRENCY`] at a time:
/// two RPCs per block (raw bytes by height, then `trees` sizes by the parsed hash), converted
/// locally, delivered in ascending height order through a bounded channel.
pub struct ZebraBlockStream {
    /// Materialized blocks in ascending height order; an error ends the range at the block
    /// that hit it, exactly as the sequential stream this replaced did.
    rx: mpsc::Receiver<anyhow::Result<MaterializedBlock>>,
    /// Aborts the fetch task when the stream is dropped, so abandoning a range (a reorg, a
    /// shutdown) stops the work rather than letting it run to the end of the range.
    _task: AbortOnDrop,
}

/// Fetch and convert one block: the two dependent RPCs, the parse, and the checks that the
/// node served the block that was asked for.
async fn materialize_block(
    client: &ZebraClient,
    network: &ZNetwork,
    height: u32,
    include_transparent: bool,
) -> anyhow::Result<MaterializedBlock> {
    let raw = client.block_raw(&height.to_string()).await?;
    let block =
        Block::read(&raw[..], network).with_context(|| format!("parsing block {height}"))?;
    // The coinbase-claimed height is the only height a raw block carries; a mismatch
    // means the node served something other than what we asked for.
    if block.claimed_height() != BlockHeight::from_u32(height) {
        bail!(
            "zebra served block claiming height {} for requested height {height}",
            u32::from(block.claimed_height()),
        );
    }
    // The scanner's per-block transaction index is a 16-bit integer, so more than
    // `u16::MAX` transactions overflows it and panics librustzcash. A real block can't
    // hold that many (non-consensus), so this only guards a malicious or buggy upstream;
    // reject it as a transport error before `block_to_compact` feeds the scanner.
    if block.vtx().len() > usize::from(u16::MAX) {
        bail!(
            "zebra served block {height} with {} transactions, exceeding the {} the scanner supports",
            block.vtx().len(),
            u16::MAX,
        );
    }
    let (sapling_size, orchard_size, ironwood_size) = client
        .block_trees(&block.header().hash().to_string())
        .await?;
    // The raw block was already fetched and parsed for the shielded compact block, so
    // harvesting its transparent outputs here is free (no extra request). The matcher
    // filters to the wallet's addresses; we just surface every output.
    let (transparent, spends) = if include_transparent {
        (
            block_transparent_outputs(&block, height),
            block_transparent_spends(&block, height),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let compact = block_to_compact(&block, sapling_size, orchard_size, ironwood_size);
    Ok((compact, transparent, spends))
}

/// Drive one range: keep [`BLOCK_FETCH_CONCURRENCY`] blocks in flight and forward them in
/// height order. `buffered` (not `buffer_unordered`) is what preserves the order the scanner
/// requires - the fetches overlap, only the delivery is serialized.
///
/// Stops at the first error, which the consumer surfaces as the range's failure, and when
/// the consumer goes away (a dropped stream closes the channel).
async fn pump_blocks(
    client: ZebraClient,
    network: ZNetwork,
    start: u32,
    end: u32,
    include_transparent: bool,
    tx: mpsc::Sender<anyhow::Result<MaterializedBlock>>,
) {
    use futures_util::stream::{self, StreamExt as _};

    let mut blocks = stream::iter(start..=end)
        .map(|height| {
            let client = client.clone();
            async move { materialize_block(&client, &network, height, include_transparent).await }
        })
        .buffered(BLOCK_FETCH_CONCURRENCY);

    while let Some(result) = blocks.next().await {
        let failed = result.is_err();
        if tx.send(result).await.is_err() || failed {
            return;
        }
    }
}

impl ZebraBlockStream {
    /// The next block in the range, or `None` once the range is exhausted.
    pub async fn next(&mut self) -> anyhow::Result<Option<MaterializedBlock>> {
        match self.rx.recv().await {
            Some(result) => result.map(Some),
            None => Ok(None),
        }
    }
}

/// Every transparent output in `block`, tagged with the mining `height`, as
/// [`crate::chain::TransparentUtxo`]s. The wallet matches these against its own transparent
/// addresses to discover receives - compact blocks omit transparent I/O, and librustzcash's
/// `decrypt_and_store` only records shielded outputs, so this is the receive-discovery source.
fn block_transparent_outputs(block: &Block, height: u32) -> Vec<crate::chain::TransparentUtxo> {
    let mut out = Vec::new();
    for tx in block.vtx() {
        let Some(bundle) = tx.transparent_bundle() else {
            continue;
        };
        let txid = tx.txid();
        // Tag each coinbase output with its full parsed transaction (shared via one `Arc` per
        // block): the sync engine must store the tx itself for a matched coinbase receive, so
        // `zcash_client_sqlite` records `tx_index = 0` - the signal its coinbase-maturity and
        // `CoinbaseFilter` SQL keys on (see `TransparentUtxo::coinbase_tx`).
        let coinbase_tx = tx.is_coinbase().then(|| std::sync::Arc::new(tx.clone()));
        for (index, txout) in bundle.vout.iter().enumerate() {
            out.push(crate::chain::TransparentUtxo {
                txid,
                index: index as u32,
                value_zat: u64::from(txout.value()),
                script: txout.script_pubkey().0 .0.clone(),
                height: Some(height),
                coinbase_tx: coinbase_tx.clone(),
                coinbase: coinbase_tx.is_some(),
            });
        }
    }
    out
}

/// Every transparent input in `block`, as [`TransparentSpend`] candidates for the wallet's
/// unspent-outpoint matcher. Free, like the output harvest above: the block is already parsed.
///
/// Coinbase transactions are skipped - their single input is the null prevout, which spends
/// nothing and can never match a wallet outpoint.
fn block_transparent_spends(block: &Block, height: u32) -> Vec<crate::chain::TransparentSpend> {
    let mut out = Vec::new();
    for tx in block.vtx() {
        let Some(bundle) = tx.transparent_bundle() else {
            continue;
        };
        if tx.is_coinbase() {
            continue;
        }
        let spending_txid = tx.txid();
        for txin in &bundle.vin {
            out.push(crate::chain::TransparentSpend {
                prevout_txid: TxId::from_bytes(*txin.prevout().hash()),
                prevout_index: txin.prevout().n(),
                spending_txid,
                height,
            });
        }
    }
    out
}

/// Convert a parsed full block into the CompactBlock lightwalletd would serve for it: per
/// transaction, the txid plus the Sapling/Orchard trial-decryption fields (via
/// librustzcash's own `From` impls, which take the 52-byte ciphertext prefixes), and the
/// end-of-block commitment-tree sizes as `chain_metadata`. Like current lightwalletd, every
/// transaction is included (transparent-only ones simply carry no shielded elements; the
/// scanner ignores them) and `index` is the tx's position in the block.
pub fn block_to_compact(
    block: &Block,
    sapling_size: u32,
    orchard_size: u32,
    ironwood_size: u32,
) -> pb::CompactBlock {
    let header = block.header();
    let vtx = block
        .vtx()
        .iter()
        .enumerate()
        .map(|(index, tx)| pb::CompactTx {
            index: index as u64,
            txid: tx.txid().as_ref().to_vec(),
            fee: 0,
            spends: tx
                .sapling_bundle()
                .map(|b| b.shielded_spends().iter().map(Into::into).collect())
                .unwrap_or_default(),
            outputs: tx
                .sapling_bundle()
                .map(|b| b.shielded_outputs().iter().map(Into::into).collect())
                .unwrap_or_default(),
            actions: tx
                .orchard_bundle()
                .map(|b| b.actions().iter().map(Into::into).collect())
                .unwrap_or_default(),
            // Ironwood (V6) bundle actions reuse Orchard's action/note crypto, so the same
            // `CompactOrchardAction` conversion applies and the scanner reads them. Upstream now
            // exposes `Transaction::ironwood_bundle()` and the `CompactTx.ironwood_actions` proto
            // field unconditionally; pre-activation blocks carry no ironwood bundle, so the default
            // build simply emits an empty list (behavior unchanged) until NU6.3 is active.
            ironwood_actions: tx
                .ironwood_bundle()
                .map(|b| b.actions().iter().map(Into::into).collect())
                .unwrap_or_default(),
            vin: vec![],
            vout: vec![],
        })
        .collect();
    pb::CompactBlock {
        height: u64::from(u32::from(block.claimed_height())),
        hash: header.hash().0.to_vec(),
        prev_hash: header.prev_block.0.to_vec(),
        time: header.time,
        header: vec![],
        vtx,
        chain_metadata: Some(pb::ChainMetadata {
            sapling_commitment_tree_size: sapling_size,
            orchard_commitment_tree_size: orchard_size,
            // From the block's ironwood tree size (the zebra ironwood branch's `trees` ironwood
            // entry). 0 pre-activation and on stock zebra - the only case the default build sees.
            ironwood_commitment_tree_size: ironwood_size,
        }),
    }
}

/// The consumer half of the synthesized mempool stream.
pub struct ZebraMempoolStream {
    rx: mpsc::Receiver<anyhow::Result<service::RawTransaction>>,
    /// Aborts the poller when the stream is dropped (e.g. the actor reconnects).
    _task: AbortOnDrop,
}

impl ZebraMempoolStream {
    pub async fn message(&mut self) -> anyhow::Result<Option<service::RawTransaction>> {
        match self.rx.recv().await {
            Some(Ok(raw)) => Ok(Some(raw)),
            Some(Err(e)) => Err(e),
            // Channel closed: the poller saw a new block (or finished after an error it
            // already reported) - lightwalletd's close-on-new-block signal.
            None => Ok(None),
        }
    }
}

/// The mempool poller: yield every current and newly-arriving mempool transaction exactly
/// once, then return (closing the channel) when a new block arrives. Errors are reported
/// once and end the stream - the actor treats that as "drop the subscription" and the next
/// caught-up pass resubscribes.
async fn poll_mempool(
    client: ZebraClient,
    baseline_best_hash: String,
    tx: mpsc::Sender<anyhow::Result<service::RawTransaction>>,
    poll: Duration,
) {
    let mut seen: HashSet<String> = HashSet::new();
    loop {
        let txids: Vec<String> = match client.call_as("getrawmempool", json!([])).await {
            Ok(ids) => ids,
            Err(e) => {
                let _ = tx.send(Err(e)).await;
                return;
            }
        };
        // Bound `seen` to the current mempool: drop txids that have left it (mined or evicted)
        // so the set can't grow without bound if the tip doesn't advance for a long time. A tx
        // that leaves and later reappears is then re-yielded, which is the correct "fresh
        // arrival to scan" behavior.
        let current: HashSet<String> = txids.iter().cloned().collect();
        seen.retain(|t| current.contains(t));
        for txid in txids {
            if !seen.insert(txid.clone()) {
                continue;
            }
            match client.call("getrawtransaction", json!([txid, 1])).await {
                Ok(v) => {
                    let Ok(verbose) = serde_json::from_value::<VerboseTx>(v) else {
                        continue;
                    };
                    let Ok(data) = hex::decode(verbose.hex.trim()) else {
                        continue;
                    };
                    let raw = service::RawTransaction { data, height: 0 };
                    if tx.send(Ok(raw)).await.is_err() {
                        return; // subscriber dropped the stream
                    }
                }
                // The tx left the mempool between the two calls (mined or evicted): skip only on
                // a genuine "no such transaction". Any other RPC error ends the stream (reported
                // once) rather than being silently swallowed, matching `fetch_tx`.
                Err(CallError::Rpc { code: -5, .. }) => continue,
                Err(CallError::Rpc { message, .. })
                    if message.to_lowercase().contains("no such mempool") =>
                {
                    continue
                }
                Err(e) => {
                    let _ = tx.send(Err(e.into_anyhow("getrawtransaction"))).await;
                    return;
                }
            }
        }
        tokio::time::sleep(poll).await;
        match client.best_block_hash().await {
            // New block: close the stream (the actor's signal to sync immediately).
            Ok(best) if best != baseline_best_hash => return,
            Ok(_) => {}
            Err(e) => {
                let _ = tx.send(Err(e)).await;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};

    #[test]
    fn host_is_loopback_classifies_local_and_remote() {
        // Loopback IP literals (v4 whole /8, v6, and URL-bracketed v6) and the name `localhost`.
        for h in [
            "127.0.0.1",
            "127.5.6.7",
            "::1",
            "[::1]",
            "localhost",
            "LocalHost",
        ] {
            assert!(host_is_loopback(h), "{h} should be loopback");
        }
        // Anything routable, or a hostname other than `localhost`, is treated as remote.
        for h in [
            "10.0.0.5",
            "192.168.1.2",
            "0.0.0.0",
            "zebra.internal",
            "example.com",
        ] {
            assert!(!host_is_loopback(h), "{h} should be non-loopback");
        }
    }

    #[test]
    fn host_is_local_classifies_private_and_public() {
        // Loopback + private/non-routable ranges count as local when rfc1918_is_local is on.
        for h in [
            "127.0.0.1",
            "localhost",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "172.18.0.2", // a typical Docker user-bridge address
            "192.168.1.2",
            "169.254.7.7", // link-local
            "100.64.0.1",  // CGNAT (RFC 6598)
            "::1",
            "[fc00::1]",       // IPv6 unique-local
            "fe80::1",         // IPv6 link-local
            "::ffff:10.0.0.5", // IPv4-mapped private v6
        ] {
            assert!(host_is_local(h, true), "{h} should be local");
        }
        // Globally-routable hosts, and hostnames other than `localhost`, are never local.
        for h in [
            "203.0.113.5", // TEST-NET-3, stands in for a public IP
            "8.8.8.8",
            "172.32.0.1",   // just outside the 172.16/12 block
            "100.128.0.1",  // just outside CGNAT 100.64/10
            "2606:4700::1", // public v6
            "zebra.internal",
            "example.com",
        ] {
            assert!(!host_is_local(h, true), "{h} should be non-local");
        }
        // With rfc1918_is_local off, only loopback stays local - private ranges are treated as
        // remote (the strict posture).
        assert!(host_is_local("127.0.0.1", false));
        assert!(host_is_local("localhost", false));
        assert!(!host_is_local("10.0.0.5", false));
        assert!(!host_is_local("192.168.1.2", false));
    }

    fn creds() -> ZebraAuth {
        ZebraAuth {
            user: Some("u".into()),
            password: Some("p".into()),
            cookie: None,
        }
    }

    /// Default policy: private ranges are local, no remote override.
    fn default_policy() -> CleartextPolicy {
        CleartextPolicy::default()
    }

    #[test]
    fn client_refuses_cleartext_credentials_to_public_host() {
        let err = match ZebraClient::new("203.0.113.5", 8234, &creds(), default_policy(), None) {
            Ok(_) => panic!("credentialed public connect must be refused"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("cleartext"),
            "message should explain why: {err}"
        );
        assert!(
            err.contains("allow_remote_cleartext"),
            "message should name the override: {err}"
        );
    }

    #[test]
    fn client_allows_credentials_to_loopback_and_private_hosts() {
        // Loopback never leaves the machine; private/LAN ranges are allowed by default.
        for h in [
            "127.0.0.1",
            "localhost",
            "10.0.0.5",
            "172.18.0.2",
            "192.168.1.2",
        ] {
            assert!(
                ZebraClient::new(h, 8234, &creds(), default_policy(), None).is_ok(),
                "{h} should be allowed under the default policy"
            );
        }
    }

    #[test]
    fn client_refuses_private_host_under_strict_loopback_policy() {
        // rfc1918_is_local = false tightens the gate to loopback-only.
        let strict = CleartextPolicy {
            rfc1918_is_local: false,
            allow_remote_cleartext: false,
        };
        assert!(ZebraClient::new("10.0.0.5", 8234, &creds(), strict, None).is_err());
        assert!(ZebraClient::new("127.0.0.1", 8234, &creds(), strict, None).is_ok());
    }

    #[test]
    fn client_allows_credentials_to_public_host_when_opted_in() {
        let allow = CleartextPolicy {
            rfc1918_is_local: true,
            allow_remote_cleartext: true,
        };
        assert!(
            ZebraClient::new("203.0.113.5", 8234, &creds(), allow, None).is_ok(),
            "explicit allow_remote_cleartext override"
        );
    }

    #[test]
    fn client_allows_unauthenticated_public_connect() {
        // No credentials to leak, so the gate does not apply (traffic is still public chain data).
        assert!(
            ZebraClient::new(
                "203.0.113.5",
                8234,
                &ZebraAuth::default(),
                default_policy(),
                None
            )
            .is_ok(),
            "no-auth remote connect is allowed"
        );
    }

    /// Real mainnet block 415000 (the `zcash_primitives` test vector): one transparent-only
    /// coinbase transaction, Overwinter era. Ground truth (independent, from block
    /// explorers): hash `0000000001ab37793ce771262b2ffa082519aa3fe891250a1adb43baaf856168`,
    /// prev `00000000037e7ff9f4199871b4ae31e5cf4dd26384f7933ef4d84a9e3bb47452`, time
    /// 1540144808 (2018-10-21 18:00:08 UTC), coinbase txid
    /// `ce93a30a82e4fb43c7a45afcbd97970473a56872ad6ac3bec995fa4bbc733066`.
    const BLOCK_415000_HEX: &str = include_str!("testdata/block_mainnet_415000.hex");
    const BLOCK_415000_HASH: &str =
        "0000000001ab37793ce771262b2ffa082519aa3fe891250a1adb43baaf856168";
    const BLOCK_415000_PREV: &str =
        "00000000037e7ff9f4199871b4ae31e5cf4dd26384f7933ef4d84a9e3bb47452";
    const BLOCK_415000_COINBASE_TXID: &str =
        "ce93a30a82e4fb43c7a45afcbd97970473a56872ad6ac3bec995fa4bbc733066";

    /// Decode a display-order (RPC) hex hash into internal byte order.
    fn internal(display_hex: &str) -> Vec<u8> {
        let mut b = hex::decode(display_hex).unwrap();
        b.reverse();
        b
    }

    /// An in-process zebrad: a single JSON-RPC POST endpoint answering from canned state.
    /// This is the offline test double for every RPC `ZebraSource` issues; the regtest e2e
    /// exercises the same code against a real zebrad.
    struct Fake {
        chain: String,
        blocks: u32,
        best: String,
        /// `getblock` responses keyed by the hash-or-height parameter, per verbosity.
        raw_blocks: HashMap<String, String>,
        verbose_blocks: HashMap<String, Value>,
        /// Extra latency for a `getblock verbosity=0` reply, keyed like `raw_blocks`. Slept
        /// *after* the state lock is released, so slow blocks do not serialize the others.
        block_delay: HashMap<String, Duration>,
        /// Requests currently being served, and the most ever served at once.
        inflight: usize,
        max_inflight: usize,
        treestate: Value,
        subtrees: Value,
        mempool: Vec<String>,
        raw_txs: HashMap<String, Value>,
        /// `getaddresstxids` responses keyed by transparent address → display-hex txids.
        addr_txids: HashMap<String, Vec<String>>,
        /// Mined heights for `addr_txids` entries, for range filtering; a txid without one
        /// matches every range.
        addr_txid_heights: HashMap<String, u32>,
        /// When set, `getaddresstxids` refuses a query matching more than this many txids the
        /// way zebra 7 does, and the ranges it was asked for are recorded in `addr_ranges`.
        addr_result_cap: Option<usize>,
        addr_ranges: Vec<(u32, u32)>,
        /// `Err((code, message))` makes `sendrawtransaction` reject.
        send: Result<String, (i64, String)>,
        /// When set, `sendrawtransaction` returns this exact `error` object verbatim,
        /// overriding `send`. Lets a test inject a malformed envelope (e.g. one with no
        /// numeric `code`, as a fronting proxy might emit).
        send_error_object: Option<Value>,
        /// Authorization header values observed, in order.
        seen_auth: Vec<Option<String>>,
        /// When set, `getblockchaininfo` includes these as its `upgrades` / `consensus`
        /// fields (both omitted by default, like a minimal upstream - the parser must not
        /// depend on them).
        upgrades: Option<Value>,
        consensus: Option<Value>,
    }

    impl Fake {
        fn new() -> Self {
            Fake {
                chain: "main".into(),
                blocks: 415000,
                best: BLOCK_415000_HASH.into(),
                raw_blocks: HashMap::new(),
                verbose_blocks: HashMap::new(),
                block_delay: HashMap::new(),
                inflight: 0,
                max_inflight: 0,
                treestate: Value::Null,
                subtrees: Value::Null,
                mempool: Vec::new(),
                raw_txs: HashMap::new(),
                addr_txids: HashMap::new(),
                addr_txid_heights: HashMap::new(),
                addr_result_cap: None,
                addr_ranges: Vec::new(),
                send: Ok("00".repeat(32)),
                send_error_object: None,
                seen_auth: Vec::new(),
                upgrades: None,
                consensus: None,
            }
        }
    }

    type Shared = Arc<Mutex<Fake>>;

    async fn handler(
        State(state): State<Shared>,
        headers: axum::http::HeaderMap,
        Json(req): Json<Value>,
    ) -> Json<Value> {
        // The lock is released before any sleep, in a block rather than an explicit `drop`:
        // the edition-2021 `Send` analysis only sees the guard's scope end at the block.
        let (response, delay) = {
            let mut fake = state.lock().unwrap();
            fake.inflight += 1;
            fake.max_inflight = fake.max_inflight.max(fake.inflight);
            fake.seen_auth.push(
                headers
                    .get(axum::http::header::AUTHORIZATION)
                    .map(|v| v.to_str().unwrap().to_string()),
            );
            let method = req["method"].as_str().unwrap_or_default().to_string();
            let params = req["params"].clone();
            let delay = (method == "getblock" && params[1].as_i64() == Some(0))
                .then(|| {
                    fake.block_delay
                        .get(params[0].as_str().unwrap_or_default())
                        .copied()
                })
                .flatten();
            let reply = |v: Value| Json(json!({ "result": v, "error": null, "id": "zecd" }));
            let err = |code: i64, msg: &str| {
                Json(json!({
                    "result": null,
                    "error": { "code": code, "message": msg },
                    "id": "zecd"
                }))
            };
            let response = match method.as_str() {
                "getblockchaininfo" => {
                    let mut body = json!({
                        "chain": fake.chain,
                        "blocks": fake.blocks,
                        "bestblockhash": fake.best,
                    });
                    if let Some(u) = &fake.upgrades {
                        body["upgrades"] = u.clone();
                    }
                    if let Some(c) = &fake.consensus {
                        body["consensus"] = c.clone();
                    }
                    reply(body)
                }
                "getbestblockhash" => reply(json!(fake.best)),
                "getblock" => {
                    let key = params[0].as_str().unwrap_or_default().to_string();
                    let verbosity = params[1].as_i64().unwrap_or(1);
                    if verbosity == 0 {
                        match fake.raw_blocks.get(&key) {
                            Some(hex) => reply(json!(hex)),
                            None => err(-8, "Block not found"),
                        }
                    } else {
                        match fake.verbose_blocks.get(&key) {
                            Some(v) => reply(v.clone()),
                            None => err(-8, "Block not found"),
                        }
                    }
                }
                "z_gettreestate" => reply(fake.treestate.clone()),
                "z_getsubtreesbyindex" => reply(fake.subtrees.clone()),
                "getrawmempool" => reply(json!(fake.mempool)),
                "getrawtransaction" => {
                    let txid = params[0].as_str().unwrap_or_default();
                    match fake.raw_txs.get(txid) {
                        Some(v) => reply(v.clone()),
                        None => err(-5, "No such mempool or main chain transaction"),
                    }
                }
                "getaddresstxids" => {
                    // Param is an object `{ "addresses": [...], "start": N, "end": M }`.
                    let arg = &params[0];
                    let addrs = arg["addresses"].as_array().cloned().unwrap_or_default();
                    let lo = arg["start"].as_u64().unwrap_or(0) as u32;
                    let hi = arg["end"].as_u64().unwrap_or(u64::from(u32::MAX)) as u32;
                    let txids: Vec<String> = addrs
                        .iter()
                        .filter_map(|a| a.as_str())
                        .flat_map(|a| fake.addr_txids.get(a).cloned().unwrap_or_default())
                        .filter(|t| {
                            fake.addr_txid_heights
                                .get(t)
                                .is_none_or(|h| (lo..=hi).contains(h))
                        })
                        .collect();
                    match fake.addr_result_cap {
                        Some(cap) => {
                            fake.addr_ranges.push((lo, hi));
                            if txids.len() > cap {
                                err(
                                    -8,
                                    &format!(
                                        "more than {cap} transactions match; narrow the height \
                                         range"
                                    ),
                                )
                            } else {
                                reply(json!(txids))
                            }
                        }
                        None => reply(json!(txids)),
                    }
                }
                "sendrawtransaction" => match (&fake.send_error_object, &fake.send) {
                    (Some(error), _) => Json(json!({
                        "result": null,
                        "error": error.clone(),
                        "id": "zecd"
                    })),
                    (None, Ok(txid)) => reply(json!(txid)),
                    (None, Err((code, msg))) => err(*code, msg),
                },
                other => err(-32601, &format!("Method not found: {other}")),
            };
            (response, delay)
        };
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        state.lock().unwrap().inflight -= 1;
        response
    }

    async fn serve(fake: Shared) -> SocketAddr {
        let app = Router::new().route("/", post(handler)).with_state(fake);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        addr
    }

    async fn source_for(fake: Shared) -> ZebraSource {
        let addr = serve(fake).await;
        ZebraSource::connect(
            &addr.ip().to_string(),
            addr.port(),
            &ZebraAuth::default(),
            ZNetwork::Main,
            CleartextPolicy::default(),
            None,
        )
        .await
        .expect("connect to fake zebrad")
    }

    #[tokio::test]
    async fn a_configured_proxy_carries_the_whole_json_rpc_session() {
        // The fake zebrad is the only thing listening; the proxy forwards to it.
        let upstream = serve(Arc::new(Mutex::new(Fake::new()))).await;
        let proxy = crate::socks::test_proxy::TestProxy::start(upstream).await;

        // Name a destination that resolves nowhere, on a port nothing listens on. A direct dial
        // cannot possibly succeed, so a working client proves every byte went via the proxy.
        let mut src = ZebraSource::connect(
            "zebrad.test.invalid",
            1,
            &ZebraAuth::default(),
            ZNetwork::Main,
            CleartextPolicy::default(),
            Some(&proxy.proxy()),
        )
        .await
        .expect("connect through the SOCKS proxy");

        // The connect itself is a getblockchaininfo round-trip; do one more call so the assertion
        // covers the pooled request path rather than only the dial.
        src.latest_block().await.expect("tip through the proxy");
        assert_eq!(proxy.targets(), vec!["zebrad.test.invalid:1".to_string()]);
    }

    #[tokio::test]
    async fn without_a_proxy_the_same_unresolvable_endpoint_fails() {
        // The negative twin of the test above: it is the proxy doing the work, not a fallback.
        let err = ZebraSource::connect(
            "zebrad.test.invalid",
            1,
            &ZebraAuth::default(),
            ZNetwork::Main,
            CleartextPolicy::default(),
            None,
        )
        .await;
        assert!(
            err.is_err(),
            "a direct dial to an unresolvable host must fail"
        );
    }

    #[tokio::test]
    async fn transparent_txids_maps_getaddresstxids() {
        let mut fake = Fake::new();
        let addr = "t1KnownTransparentAddressForTest".to_string();
        // A display-hex txid (64 chars). `parse_display_txid` reverses to internal order, and
        // `TxId::to_string` reverses back, so the round-trip equals the input.
        let txid_hex = format!("aa{}", "bb".repeat(31));
        fake.addr_txids.insert(addr.clone(), vec![txid_hex.clone()]);
        let mut src = source_for(Arc::new(Mutex::new(fake))).await;

        let got = src
            .transparent_tx_evidence(vec![addr], 1, 100)
            .await
            .unwrap();
        assert_eq!(got.len(), 1);
        // zebra evidence is txid-only (the RPC returns no tx bodies).
        let super::super::TxEvidence::Txid(txid) = &got[0] else {
            panic!("zebra must return TxEvidence::Txid");
        };
        assert_eq!(txid.to_string(), txid_hex);

        // An address with no recorded txids yields an empty list, not an error.
        let none = src
            .transparent_tx_evidence(vec!["t1Unseen".into()], 1, 100)
            .await
            .unwrap();
        assert!(none.is_empty());

        // A batch query returns the union across addresses (zebra accepts many per call).
        let mut fake2 = Fake::new();
        let (a, b) = ("t1Aaa".to_string(), "t1Bbb".to_string());
        fake2
            .addr_txids
            .insert(a.clone(), vec![format!("11{}", "22".repeat(31))]);
        fake2
            .addr_txids
            .insert(b.clone(), vec![format!("33{}", "44".repeat(31))]);
        let mut src2 = source_for(Arc::new(Mutex::new(fake2))).await;
        let both = src2
            .transparent_tx_evidence(vec![a, b], 1, 100)
            .await
            .unwrap();
        assert_eq!(both.len(), 2, "batch query unions txids across addresses");
    }

    /// Zebra 7 refuses an address query matching more than its result limit instead of
    /// answering it. The source narrows the range until each piece fits and returns the union
    /// in chain order, so the spend search over a busy address still converges; a single block
    /// over the limit cannot be narrowed and surfaces as an error.
    #[tokio::test]
    async fn an_oversized_address_query_is_split_by_height() {
        let mut fake = Fake::new();
        let addr = "t1BusyAddress".to_string();
        let txids: Vec<String> = (1u32..=10)
            .map(|h| format!("{h:02x}{}", "00".repeat(31)))
            .collect();
        for (h, t) in (1u32..=10).zip(&txids) {
            fake.addr_txid_heights.insert(t.clone(), h * 10);
        }
        fake.addr_txids.insert(addr.clone(), txids.clone());
        fake.addr_result_cap = Some(3);
        let fake = Arc::new(Mutex::new(fake));
        let mut src = source_for(fake.clone()).await;

        let got: Vec<String> = src
            .transparent_tx_evidence(vec![addr.clone()], 1, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|e| match e {
                super::super::TxEvidence::Txid(t) => t.to_string(),
                other => panic!("zebra returns txids, got {other:?}"),
            })
            .collect();
        assert_eq!(got, txids, "every txid, once, in chain order");
        let ranges = fake.lock().unwrap().addr_ranges.clone();
        assert_eq!(ranges[0], (1, 100), "the whole range is tried first");
        assert!(ranges.len() > 1, "and narrowed when refused");

        // Four txids in one block: no narrower range exists, so the refusal stands.
        let mut fake = Fake::new();
        let dense: Vec<String> = (1u32..=4)
            .map(|i| format!("{i:02x}{}", "11".repeat(31)))
            .collect();
        for t in &dense {
            fake.addr_txid_heights.insert(t.clone(), 50);
        }
        fake.addr_txids.insert(addr.clone(), dense);
        fake.addr_result_cap = Some(3);
        let mut src = source_for(Arc::new(Mutex::new(fake))).await;
        let err = src
            .transparent_tx_evidence(vec![addr], 1, 100)
            .await
            .expect_err("a single block over the limit cannot be narrowed");
        assert!(
            format!("{err:#}").contains("narrow the height range"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn latest_block_and_server_info_from_getblockchaininfo() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        let mut src = source_for(fake).await;

        let tip = src.latest_block().await.unwrap();
        assert_eq!(tip.height, 415000);
        // The RPC hash is display hex; the trait contract is internal byte order.
        assert_eq!(tip.hash, internal(BLOCK_415000_HASH));

        let info = src.server_info().await.unwrap();
        assert_eq!(info.chain_name, "main");
        // A minimal upstream reply (no `upgrades`/`consensus` fields, like this fake's
        // default) must still parse - the detection is best-effort, never a hard dependency.
        assert!(info.upgrades.is_empty());
        assert_eq!(info.tip_branch_id, None);
        assert_eq!(info.next_block_branch_id, None);
    }

    /// `server_info` parses zebra's `getblockchaininfo.upgrades` map (keys are consensus
    /// branch IDs in hex) and the `consensus` branch IDs - the raw material for the
    /// outdated-build detector (`chain::unsupported_upgrades`). Entries come back sorted by
    /// activation height (the map's iteration order is random), a non-hex key is dropped, and
    /// a partially-shaped entry still parses with defaults.
    #[tokio::test]
    async fn server_info_parses_upgrades_and_consensus_branch_ids() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        fake.lock().unwrap().upgrades = Some(json!({
            // Realistic zebra entries, deliberately inserted out of height order.
            "c8e71055": { "name": "NU6", "activationheight": 2726400, "status": "active" },
            "c2d6d0b4": { "name": "NU5", "activationheight": 1687104, "status": "active" },
            "deadbeef": { "name": "NU-Future", "activationheight": 4900000, "status": "pending" },
            // A key that isn't branch-ID hex has nothing to compare against: dropped.
            "not-hex": { "name": "Bogus", "activationheight": 1, "status": "active" },
            // A shape-degraded entry (no name/height/status) still parses.
            "0badcafe": {},
        }));
        fake.lock().unwrap().consensus = Some(json!({
            "chaintip": "c8e71055",
            "nextblock": "c8e71055",
        }));
        let mut src = source_for(fake).await;

        let info = src.server_info().await.unwrap();
        let ids: Vec<u32> = info.upgrades.iter().map(|u| u.branch_id).collect();
        assert_eq!(
            ids,
            vec![0xc2d6_d0b4, 0xc8e7_1055, 0xdead_beef, 0x0bad_cafe],
            "sorted by activation height, heightless entries last, non-hex key dropped"
        );
        assert_eq!(info.upgrades[0].name, "NU5");
        assert_eq!(info.upgrades[0].activation_height, Some(1_687_104));
        assert_eq!(info.upgrades[0].status, UpgradeStatus::Active);
        assert_eq!(info.upgrades[2].status, UpgradeStatus::Pending);
        // The degraded entry defaults rather than failing the parse.
        assert_eq!(info.upgrades[3].name, "unknown upgrade");
        assert_eq!(info.upgrades[3].activation_height, None);
        assert_eq!(info.upgrades[3].status, UpgradeStatus::Other);
        assert_eq!(info.tip_branch_id, Some(0xc8e7_1055));
        assert_eq!(info.next_block_branch_id, Some(0xc8e7_1055));
    }

    /// Regression guard for the tip-advance step of the -25 (already-expired) send fix: a
    /// spend's expiry height is derived from the wallet DB's chain tip, so before building one
    /// the actor pulls the upstream's *real* tip into the DB and scans up to it (`do_send` →
    /// `sync_to_tip_for_send` → `fetch_and_store_chain_tip`, then a catch-up scan). This covers
    /// the tip-advance half: the DB starts at a stale height far below the upstream's, and one
    /// call must advance it to the upstream tip (the actor then scans the gap so the anchor is
    /// valid too). If the tip didn't advance, a send would expire against the stale height.
    #[tokio::test]
    async fn fetch_and_store_chain_tip_advances_a_stale_wallet_db_height() {
        use zcash_client_backend::data_api::chain::ChainState;
        use zcash_client_backend::data_api::{AccountBirthday, WalletRead, WalletWrite};
        use zcash_primitives::block::BlockHash;

        // Upstream reports height 415000 (the fixture tip).
        let fake = Arc::new(Mutex::new(Fake::new()));
        let mut src = source_for(fake).await;

        // A wallet DB whose recorded tip lags the chain by a wide margin - the sync-starvation
        // condition that produced already-expired sends. (`chain_height` reads the scan-queue
        // extent, which `update_chain_tip` only populates for heights at/after the account's
        // birthday and the network's shielded activation - use regtest, which activates at
        // height 1, so both the stale and the real tip register.)
        let net = crate::network::regtest();
        let dir = tempfile::tempdir().unwrap();
        let mut db = crate::wallet::open::init_dbs(net, dir.path()).expect("init dbs");
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(0), BlockHash([0u8; 32])),
            None,
        );
        db.create_account(
            "t",
            &secrecy::SecretVec::new(vec![1u8; 64]),
            &birthday,
            None,
        )
        .expect("create account");
        db.update_chain_tip(BlockHeight::from_u32(100))
            .expect("seed a stale tip");
        assert_eq!(db.chain_height().unwrap(), Some(BlockHeight::from_u32(100)));

        // One refresh pulls the real tip into the DB, so the next spend expires against it.
        let (tip, hash) = crate::wallet::actor::fetch_and_store_chain_tip(&mut src, &mut db)
            .await
            .expect("refresh tip");
        assert_eq!(tip, BlockHeight::from_u32(415000));
        assert_eq!(hash, internal(BLOCK_415000_HASH));
        assert_eq!(
            db.chain_height().unwrap(),
            Some(BlockHeight::from_u32(415000)),
            "the wallet DB tip must advance to the upstream tip"
        );
    }

    #[tokio::test]
    async fn basic_auth_and_cookie_auth_send_the_right_header() {
        // user/password.
        let fake = Arc::new(Mutex::new(Fake::new()));
        let addr = serve(fake.clone()).await;
        let auth = ZebraAuth {
            user: Some("u".into()),
            password: Some("p".into()),
            cookie: None,
        };
        let mut src = ZebraSource::connect(
            &addr.ip().to_string(),
            addr.port(),
            &auth,
            ZNetwork::Main,
            CleartextPolicy::default(),
            None,
        )
        .await
        .unwrap();
        src.latest_block().await.unwrap();
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("u:p")
        );
        assert!(fake
            .lock()
            .unwrap()
            .seen_auth
            .iter()
            .all(|a| a.as_deref() == Some(expected.as_str())));

        // Cookie file (zebrad regenerates it at startup; we read it at connect).
        let dir = tempfile::tempdir().unwrap();
        let cookie = dir.path().join(".cookie");
        std::fs::write(&cookie, "__cookie__:s3cret\n").unwrap();
        let fake2 = Arc::new(Mutex::new(Fake::new()));
        let addr2 = serve(fake2.clone()).await;
        let auth = ZebraAuth {
            user: None,
            password: None,
            cookie: Some(cookie),
        };
        let mut src = ZebraSource::connect(
            &addr2.ip().to_string(),
            addr2.port(),
            &auth,
            ZNetwork::Main,
            CleartextPolicy::default(),
            None,
        )
        .await
        .unwrap();
        src.latest_block().await.unwrap();
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("__cookie__:s3cret")
        );
        assert!(fake2
            .lock()
            .unwrap()
            .seen_auth
            .iter()
            .all(|a| a.as_deref() == Some(expected.as_str())));

        // A user without a password (or vice versa) is a configuration error.
        assert!(ZebraAuth {
            user: Some("u".into()),
            password: None,
            cookie: None
        }
        .header()
        .is_err());
        // A malformed cookie (no colon) is refused rather than sent as garbage.
        let bad = dir.path().join("bad-cookie");
        std::fs::write(&bad, "nocolon\n").unwrap();
        assert!(ZebraAuth {
            user: None,
            password: None,
            cookie: Some(bad)
        }
        .header()
        .is_err());
    }

    #[tokio::test]
    async fn tree_state_maps_z_gettreestate_like_lightwalletd() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        fake.lock().unwrap().treestate = json!({
            "hash": BLOCK_415000_HASH,
            "height": 415000,
            "time": 1540144808,
            // Pools report finalState hex under commitments; pre-activation pools omit it.
            "sapling": { "commitments": {} },
            "orchard": {},
        });
        let mut src = source_for(fake).await;
        let ts = src.tree_state(BlockHeight::from_u32(415000)).await.unwrap();
        assert_eq!(ts.height, 415000);
        assert_eq!(
            ts.hash, BLOCK_415000_HASH,
            "hash passes through as display hex"
        );
        assert_eq!(ts.time, 1540144808);
        assert_eq!(
            ts.sapling_tree, "",
            "absent finalState maps to the empty string"
        );
        assert_eq!(ts.orchard_tree, "");
        // The protobuf converts exactly like a lightwalletd-served TreeState: empty tree
        // strings parse as empty frontiers and the hash round-trips into internal order.
        let cs = ts.to_chain_state().expect("converts to ChainState");
        assert_eq!(u32::from(cs.block_height()), 415000);
        assert_eq!(cs.block_hash().0.to_vec(), internal(BLOCK_415000_HASH));

        // Non-empty finalState hex must pass through verbatim (lightwalletd does not
        // re-encode it; the consumer decodes).
        let fake = Arc::new(Mutex::new(Fake::new()));
        fake.lock().unwrap().treestate = json!({
            "hash": BLOCK_415000_HASH,
            "height": 415000,
            "time": 1540144808,
            "sapling": { "commitments": { "finalState": "0123ab" } },
            "orchard": { "commitments": { "finalState": "cdef45" } },
        });
        let mut src = source_for(fake).await;
        let ts = src.tree_state(BlockHeight::from_u32(415000)).await.unwrap();
        assert_eq!(ts.sapling_tree, "0123ab");
        assert_eq!(ts.orchard_tree, "cdef45");
    }

    /// A node serving a tree state for the wrong height must fail the request, not feed the
    /// scanner a corrupted birthday anchor (which it enforces with a panic). Mirrors the
    /// raw-block `claimed_height` guard.
    #[tokio::test]
    async fn tree_state_rejects_height_mismatch() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        fake.lock().unwrap().treestate = json!({
            "hash": BLOCK_415000_HASH,
            "height": 415000,
            "time": 1540144808,
            "sapling": { "commitments": {} },
            "orchard": {},
        });
        let mut src = source_for(fake).await;
        // Request one block earlier than the node returns.
        let err = src
            .tree_state(BlockHeight::from_u32(414999))
            .await
            .expect_err("height mismatch must error");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("414999") && msg.contains("415000"),
            "got: {msg}"
        );
    }

    #[tokio::test]
    async fn subtree_roots_decode_hex_without_reversal() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        fake.lock().unwrap().subtrees = json!({
            "pool": "orchard",
            "start_index": 0,
            "subtrees": [
                { "root": "0a0b0c", "end_height": 5 },
                { "root": "0d0e0f", "end_height": 9 },
            ],
        });
        let mut src = source_for(fake).await;
        let roots = src.subtree_roots(ShieldedPool::Orchard).await.unwrap();
        assert_eq!(roots.len(), 2);
        // Subtree roots are node hashes: decoded verbatim, never byte-reversed.
        assert_eq!(roots[0].root_hash, vec![0x0a, 0x0b, 0x0c]);
        assert_eq!(roots[0].completing_height, 5);
        assert_eq!(roots[1].root_hash, vec![0x0d, 0x0e, 0x0f]);
        assert_eq!(roots[1].completing_height, 9);
    }

    #[tokio::test]
    async fn broadcast_maps_acceptance_and_rejection() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        let mut src = source_for(fake.clone()).await;
        let outcome = src.broadcast_tx(vec![0xab; 8]).await.unwrap();
        assert!(outcome.is_accepted());

        // An explicit node rejection is an application-level outcome (Ok), carrying the
        // node's code and message - never a transport error.
        fake.lock().unwrap().send = Err((-26, "tx unpaid action limit exceeded".into()));
        let outcome = src.broadcast_tx(vec![0xab; 8]).await.unwrap();
        assert_eq!(outcome.error_code, -26);
        assert_eq!(outcome.error_message, "tx unpaid action limit exceeded");
        assert!(!outcome.is_accepted());
    }

    #[tokio::test]
    async fn broadcast_codeless_error_envelope_is_a_rejection_not_acceptance() {
        // A valid-JSON error envelope carrying a message but no numeric `code` - the shape a
        // proxy/load balancer fronting zebra can emit. It must parse as a rejection, never as
        // an accepted broadcast: a `code` defaulting to 0 would collide with the acceptance
        // sentinel and tell the caller a never-relayed tx succeeded.
        let fake = Arc::new(Mutex::new(Fake::new()));
        let mut src = source_for(fake.clone()).await;

        // Missing `code` entirely.
        fake.lock().unwrap().send_error_object = Some(json!({ "message": "rejected by proxy" }));
        let outcome = src.broadcast_tx(vec![0xab; 8]).await.unwrap();
        assert!(
            !outcome.is_accepted(),
            "a code-less error must not look like acceptance"
        );
        assert_ne!(outcome.error_code, 0);
        assert_eq!(outcome.error_message, "rejected by proxy");

        // Explicit `code: 0` (also collides with the success sentinel) and a non-integer code.
        for body in [
            json!({ "code": 0, "message": "zero code" }),
            json!({ "code": "oops", "message": "string code" }),
        ] {
            fake.lock().unwrap().send_error_object = Some(body);
            let outcome = src.broadcast_tx(vec![0xab; 8]).await.unwrap();
            assert!(!outcome.is_accepted());
            assert_ne!(outcome.error_code, 0);
        }
    }

    #[tokio::test]
    async fn fetch_tx_returns_bytes_height_and_not_found() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        let txid = TxId::from_bytes([0x11; 32]);
        // `TxId`'s Display is the reversed hex the RPC speaks.
        fake.lock().unwrap().raw_txs.insert(
            txid.to_string(),
            json!({ "hex": "deadbeef", "height": 415000 }),
        );
        let mempool_txid = TxId::from_bytes([0x22; 32]);
        fake.lock().unwrap().raw_txs.insert(
            mempool_txid.to_string(),
            json!({ "hex": "cafe", "height": -1 }),
        );
        let mut src = source_for(fake).await;

        let mined = src.fetch_tx(txid).await.unwrap().expect("known txid");
        assert_eq!(mined.data, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(mined.mined_height, Some(415000));

        // zebra reports height -1 for mempool transactions: bytes, but no mined height.
        let unmined = src
            .fetch_tx(mempool_txid)
            .await
            .unwrap()
            .expect("mempool txid");
        assert_eq!(unmined.data, vec![0xca, 0xfe]);
        assert_eq!(unmined.mined_height, None);

        // -5 is an application-level miss (Ok(None)), not a transport failure.
        assert!(src
            .fetch_tx(TxId::from_bytes([0x33; 32]))
            .await
            .unwrap()
            .is_none());
    }

    /// The block-range path end to end against a real mainnet block: raw bytes are fetched
    /// by height, parsed, cross-checked against the claimed height, and compacted with the
    /// tree sizes from `getblock verbosity=1` - every assertion is against independently
    /// known values (block explorer data), not against our own conversion code.
    #[tokio::test]
    async fn block_range_compacts_a_real_block() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        {
            let mut f = fake.lock().unwrap();
            f.raw_blocks
                .insert("415000".into(), BLOCK_415000_HEX.trim().into());
            // The verbose (trees) lookup is by the parsed block's hash, not by height.
            f.verbose_blocks.insert(
                BLOCK_415000_HASH.into(),
                json!({ "hash": BLOCK_415000_HASH, "trees": { "sapling": { "size": 7 }, "orchard": {} } }),
            );
        }
        let mut src = source_for(fake).await;
        let mut stream = src
            .compact_block_range(
                BlockHeight::from_u32(415000),
                BlockHeight::from_u32(415000),
                true,
            )
            .await
            .unwrap();

        let (cb, transparent, _spends) = stream.next().await.unwrap().expect("one block");
        assert_eq!(cb.height, 415000);
        assert_eq!(
            cb.hash,
            internal(BLOCK_415000_HASH),
            "hash in internal byte order"
        );
        assert_eq!(cb.prev_hash, internal(BLOCK_415000_PREV));
        assert_eq!(cb.time, 1540144808);
        assert_eq!(
            cb.vtx.len(),
            1,
            "every tx is included (lightwalletd parity)"
        );
        let tx = &cb.vtx[0];
        assert_eq!(tx.index, 0);
        assert_eq!(
            tx.txid,
            internal(BLOCK_415000_COINBASE_TXID),
            "txid in protocol order"
        );
        assert!(tx.spends.is_empty() && tx.outputs.is_empty() && tx.actions.is_empty());
        let meta = cb.chain_metadata.as_ref().expect("chain metadata");
        assert_eq!(meta.sapling_commitment_tree_size, 7);
        assert_eq!(
            meta.orchard_commitment_tree_size, 0,
            "absent pool size maps to 0"
        );

        // `include_transparent` harvested the block's transparent outputs from the same parsed
        // block. This block's lone (coinbase) tx has transparent outputs (the miner reward +
        // founders'/funding-stream outputs), all tagged with the block height and the coinbase
        // txid - the receive-discovery source for the wallet's transparent addresses.
        assert!(
            !transparent.is_empty(),
            "the coinbase tx's transparent outputs were extracted"
        );
        for u in &transparent {
            assert_eq!(u.height, Some(415000));
            assert_eq!(
                &u.txid.as_ref()[..],
                &internal(BLOCK_415000_COINBASE_TXID)[..]
            );
            // Coinbase outputs carry their full parsed transaction, so the sync engine can store
            // it and have `zcash_client_sqlite` record `tx_index = 0` - the datum every coinbase
            // rule (100-block maturity, `CoinbaseFilter`) keys on for a matched receive.
            let tx = u
                .coinbase_tx
                .as_ref()
                .expect("a coinbase output is tagged with its transaction");
            assert_eq!(&tx.txid().as_ref()[..], &u.txid.as_ref()[..]);
            assert!(tx
                .transparent_bundle()
                .expect("coinbase has a transparent bundle")
                .is_coinbase());
        }

        assert!(stream.next().await.unwrap().is_none(), "range exhausted");
    }

    /// A node serving the wrong block for a requested height (or garbage) must fail the
    /// stream, not feed the scanner mislabeled data.
    #[tokio::test]
    async fn block_range_rejects_height_mismatch_and_garbage() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        {
            let mut f = fake.lock().unwrap();
            // Block 415000's bytes served for height 5: the coinbase-claimed height exposes it.
            f.raw_blocks
                .insert("5".into(), BLOCK_415000_HEX.trim().into());
            f.raw_blocks.insert("6".into(), "00ff00ff".into());
        }
        let mut src = source_for(fake).await;

        let mut stream = src
            .compact_block_range(BlockHeight::from_u32(5), BlockHeight::from_u32(5), false)
            .await
            .unwrap();
        let err = stream.next().await.expect_err("height mismatch must error");
        assert!(
            err.to_string().contains("claiming height 415000"),
            "got: {err:#}"
        );

        let mut stream = src
            .compact_block_range(BlockHeight::from_u32(6), BlockHeight::from_u32(6), false)
            .await
            .unwrap();
        assert!(
            stream.next().await.is_err(),
            "unparseable block bytes must error"
        );
    }

    /// A block with more than `u16::MAX` transactions would overflow the scanner's 16-bit
    /// per-block transaction index and panic librustzcash. Such a block is non-consensus (only
    /// a malicious or buggy upstream produces it), so the stream must reject it as a transport
    /// error before it reaches `block_to_compact`.
    #[tokio::test]
    async fn block_range_rejects_more_than_u16_max_transactions() {
        fn compact_size(n: u64, out: &mut Vec<u8>) {
            if n < 0xFD {
                out.push(n as u8);
            } else if n <= 0xFFFF {
                out.push(0xFD);
                out.extend_from_slice(&(n as u16).to_le_bytes());
            } else if n <= 0xFFFF_FFFF {
                out.push(0xFE);
                out.extend_from_slice(&(n as u32).to_le_bytes());
            } else {
                out.push(0xFF);
                out.extend_from_slice(&n.to_le_bytes());
            }
        }

        // One over the 16-bit limit: a valid coinbase plus this many minimal transactions. The
        // bytes only need to *parse* - we want the vtx-count guard, not a parse error, to reject.
        const TX_COUNT: u64 = u16::MAX as u64 + 1; // 65_536

        let mut raw = Vec::new();
        // Block header: version, prev, merkle, final_sapling_root, time, bits, nonce, empty solution.
        raw.extend_from_slice(&4i32.to_le_bytes());
        raw.extend_from_slice(&[0u8; 32]);
        raw.extend_from_slice(&[0u8; 32]);
        raw.extend_from_slice(&[0u8; 32]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&[0u8; 32]);
        raw.push(0x00); // solution: empty vector

        compact_size(TX_COUNT, &mut raw);

        // Coinbase (v1) claiming height 1: a single NULL-prevout input whose scriptSig pushes
        // the 1-byte height, and no outputs.
        raw.extend_from_slice(&1u32.to_le_bytes()); // version
        raw.push(0x01); // one input
        raw.extend_from_slice(&[0u8; 32]); // prevout hash (NULL)
        raw.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // prevout index (NULL)
        raw.extend_from_slice(&[0x02, 0x01, 0x01]); // scriptSig: push the 1-byte height 0x01
        raw.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // sequence
        raw.push(0x00); // no outputs
        raw.extend_from_slice(&0u32.to_le_bytes()); // lock_time

        // The remaining minimal empty v1 transactions.
        let mut mintx = Vec::new();
        mintx.extend_from_slice(&1u32.to_le_bytes()); // version
        mintx.push(0x00); // no inputs
        mintx.push(0x00); // no outputs
        mintx.extend_from_slice(&0u32.to_le_bytes()); // lock_time
        for _ in 0..(TX_COUNT - 1) {
            raw.extend_from_slice(&mintx);
        }

        let fake = Arc::new(Mutex::new(Fake::new()));
        fake.lock()
            .unwrap()
            .raw_blocks
            .insert("1".into(), hex::encode(&raw));
        let mut src = source_for(fake).await;

        let mut stream = src
            .compact_block_range(BlockHeight::from_u32(1), BlockHeight::from_u32(1), false)
            .await
            .unwrap();
        let err = stream
            .next()
            .await
            .expect_err("an over-large block must error, not panic");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("65536") && msg.contains("transactions"),
            "got: {msg}"
        );
    }

    /// A minimal raw block whose coinbase claims `height`: a v4 header with an empty Equihash
    /// solution and one output-less coinbase. Enough to parse, claim a height, and hash (the
    /// header time is the height, so every block hashes differently). Heights are limited to
    /// `17..=127` so the BIP 34 height push is a single byte.
    fn minimal_block(height: u8) -> Vec<u8> {
        assert!((17..=127).contains(&height), "single-byte height push");
        let mut raw = Vec::new();
        raw.extend_from_slice(&4i32.to_le_bytes()); // version
        raw.extend_from_slice(&[0u8; 32]); // prev hash
        raw.extend_from_slice(&[0u8; 32]); // merkle root
        raw.extend_from_slice(&[0u8; 32]); // final sapling root
        raw.extend_from_slice(&u32::from(height).to_le_bytes()); // time
        raw.extend_from_slice(&0u32.to_le_bytes()); // bits
        raw.extend_from_slice(&[0u8; 32]); // nonce
        raw.push(0x00); // solution: empty vector
        raw.push(0x01); // one transaction
        raw.extend_from_slice(&1u32.to_le_bytes()); // coinbase: version
        raw.push(0x01); // one input
        raw.extend_from_slice(&[0u8; 32]); // prevout hash (NULL)
        raw.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // prevout index (NULL)
        raw.extend_from_slice(&[0x02, 0x01, height]); // scriptSig: push the 1-byte height
        raw.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // sequence
        raw.push(0x00); // no outputs
        raw.extend_from_slice(&0u32.to_le_bytes()); // lock_time
        raw
    }

    /// The full-node backend has no range request, so the stream materializes each block with
    /// two dependent round trips of its own. Those must overlap across blocks - issued one
    /// block at a time they made a node on loopback the slowest upstream there was - and yet
    /// the scanner requires ascending height, so delivery stays ordered even when the node
    /// answers for later blocks first. A block that fails to parse ends the range at that
    /// block, after everything below it, exactly as the sequential stream did.
    #[tokio::test]
    async fn block_range_overlaps_fetches_and_delivers_in_height_order() {
        const FIRST: u8 = 17;
        const LAST: u8 = 24;
        const PER_BLOCK: Duration = Duration::from_millis(200);
        let count = u32::from(LAST - FIRST + 1);

        let fake = Arc::new(Mutex::new(Fake::new()));
        {
            let mut f = fake.lock().unwrap();
            for height in FIRST..=LAST {
                let raw = minimal_block(height);
                let hash = Block::read(&raw[..], &ZNetwork::Main)
                    .expect("the minimal block parses")
                    .header()
                    .hash()
                    .to_string();
                f.raw_blocks.insert(height.to_string(), hex::encode(&raw));
                f.verbose_blocks.insert(
                    hash,
                    json!({ "trees": { "sapling": { "size": u32::from(height) } } }),
                );
                // The lowest block is the slowest to arrive, so a stream that delivered in
                // arrival order would hand the scanner the highest block first.
                f.block_delay
                    .insert(height.to_string(), PER_BLOCK * u32::from(LAST - height + 1));
            }
            f.raw_blocks
                .insert((LAST + 1).to_string(), "00ff00ff".into());
        }
        let mut src = source_for(fake).await;

        let started = std::time::Instant::now();
        let mut stream = src
            .compact_block_range(
                BlockHeight::from_u32(FIRST.into()),
                BlockHeight::from_u32((LAST + 1).into()),
                false,
            )
            .await
            .unwrap();
        let mut heights = Vec::new();
        let err = loop {
            match stream.next().await {
                Ok(Some((cb, _, _))) => {
                    assert_eq!(
                        cb.chain_metadata.unwrap().sapling_commitment_tree_size,
                        cb.height as u32,
                        "the trees lookup is keyed by the block's own hash"
                    );
                    heights.push(cb.height);
                }
                Ok(None) => panic!("the unparseable block must end the range with an error"),
                Err(e) => break e,
            }
        };
        let elapsed = started.elapsed();

        assert_eq!(
            heights,
            (u64::from(FIRST)..=u64::from(LAST)).collect::<Vec<_>>(),
            "every block, in ascending height order, before the error"
        );
        assert!(
            format!("{err:#}").contains(&format!("parsing block {}", LAST + 1)),
            "got: {err:#}"
        );
        // Served one at a time the delays add up (count + ... + 1 units); overlapped, the
        // range costs its slowest block (count units). Half the sum is a comfortable line
        // between the two.
        let sequential = PER_BLOCK * (count * (count + 1) / 2);
        assert!(
            elapsed < sequential / 2,
            "fetches overlapped: {elapsed:?} against {sequential:?} served sequentially"
        );
    }

    /// Every clone of the client shares one in-flight budget, so however many callers issue
    /// calls at once - the block pump, a drain at `enhance_concurrency` 256, the pollers - the
    /// node sees at most `MAX_INFLIGHT_CALLS` at a time. Measured on a local node, an unbounded
    /// drain ran slower than the sequential one; a node's own connection limit refuses a burst
    /// past it rather than queueing.
    #[tokio::test]
    async fn concurrent_calls_are_capped_at_the_in_flight_limit() {
        const CALLS: usize = 3 * MAX_INFLIGHT_CALLS + 8;
        let fake = Arc::new(Mutex::new(Fake::new()));
        {
            let mut f = fake.lock().unwrap();
            f.raw_blocks.insert("5".into(), "00".into());
            // Long enough that the first wave is all in flight before any of it completes.
            f.block_delay.insert("5".into(), Duration::from_millis(300));
        }
        let src = source_for(Arc::clone(&fake)).await;

        let calls = (0..CALLS).map(|_| {
            let client = src.client.clone();
            async move { client.block_raw("5").await }
        });
        for result in futures_util::future::join_all(calls).await {
            result.expect("every call completes");
        }

        let max_inflight = fake.lock().unwrap().max_inflight;
        assert_eq!(
            max_inflight, MAX_INFLIGHT_CALLS,
            "the node saw exactly the cap at peak: neither more (the cap held) nor fewer (the \
             calls were really concurrent)"
        );
    }

    /// The synthesized mempool stream preserves lightwalletd's semantics: every current and
    /// newly-arriving tx is yielded exactly once, and the stream closes (yields `None`)
    /// when a new block arrives.
    #[tokio::test]
    async fn mempool_stream_yields_dedupes_and_closes_on_new_block() {
        let fake = Arc::new(Mutex::new(Fake::new()));
        {
            let mut f = fake.lock().unwrap();
            f.mempool = vec!["aa".repeat(32)];
            f.raw_txs
                .insert("aa".repeat(32), json!({ "hex": "0101", "height": -1 }));
        }
        let mut src = source_for(fake.clone())
            .await
            .with_mempool_poll(Duration::from_millis(20));
        let MempoolStream::Zebra(mut stream) = src.subscribe_mempool().await.unwrap() else {
            panic!("zebra source must yield a zebra mempool stream");
        };

        // The current mempool is streamed first.
        let first = stream.message().await.unwrap().expect("first mempool tx");
        assert_eq!(first.data, vec![0x01, 0x01]);
        assert_eq!(
            first.height, 0,
            "mempool txs report height 0 (lightwalletd parity)"
        );

        // A tx that arrives later is picked up by a subsequent poll; the first tx is not
        // re-yielded.
        {
            let mut f = fake.lock().unwrap();
            f.mempool = vec!["aa".repeat(32), "bb".repeat(32)];
            f.raw_txs
                .insert("bb".repeat(32), json!({ "hex": "0202", "height": -1 }));
        }
        let second = stream.message().await.unwrap().expect("newly-arriving tx");
        assert_eq!(second.data, vec![0x02, 0x02]);

        // A new block closes the stream - the actor's sync-now signal.
        fake.lock().unwrap().best = "11".repeat(32);
        assert!(
            stream.message().await.unwrap().is_none(),
            "stream must close once the best block hash moves"
        );
    }

    /// A v7 coinbase transaction carries a `CoinbaseBundle` and an empty `vin` (`bundle.is_coinbase()`
    /// is false, while `tx.is_coinbase()` is true). `block_transparent_outputs` must still classify
    /// its outputs as coinbase (populating `coinbase = true` and `coinbase_tx = Some(...)`) so the
    /// wallet stores `tx_index = 0` for 100-block maturity and `z_shieldcoinbase`, and
    /// `block_transparent_spends` must ignore it.
    #[test]
    fn v7_coinbase_outputs_are_tagged_as_coinbase() {
        use zcash_primitives::transaction::{
            v7::{CoinbaseBundle, V7Fields, ValueDeltas},
            Authorized, TransactionData,
        };
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::value::{ZatBalance, Zatoshis};
        use zcash_transparent::address::TransparentAddress;
        use zcash_transparent::bundle::{Bundle as TransparentBundle, TxOut};

        let height = 4_726_000u32;
        let subsidy = Zatoshis::const_from_u64(625_000_000);
        let cb = CoinbaseBundle::new(
            BlockHeight::from_u32(height),
            subsidy,
            vec![],
            b"nu8".to_vec(),
            None,
        )
        .expect("valid v7 coinbase bundle");
        let taddr = TransparentAddress::PublicKeyHash([0x42; 20]);
        let transparent_bundle = TransparentBundle {
            vin: vec![],
            vout: vec![TxOut::new(subsidy, taddr.script().into())],
            authorization: zcash_transparent::bundle::Authorized,
        };
        let mut deltas = ValueDeltas::default();
        deltas.transparent = -ZatBalance::from(subsidy);
        deltas.coinbase = ZatBalance::from(subsidy);
        let mut fields = V7Fields::default();
        fields.value_deltas = deltas;
        fields.coinbase_bundle = Some(cb);

        let coinbase_tx = TransactionData::<Authorized>::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(height),
            Some(transparent_bundle),
            None,
            None,
            None,
            fields,
        )
        .expect("valid v7 coinbase tx")
        .freeze()
        .expect("freeze v7 coinbase tx");
        assert!(coinbase_tx.is_coinbase());
        assert!(
            !coinbase_tx.transparent_bundle().unwrap().is_coinbase(),
            "precondition: v7 coinbases have empty vin so Bundle::is_coinbase is false"
        );

        let mut raw = Vec::new();
        raw.extend_from_slice(&4i32.to_le_bytes()); // version
        raw.extend_from_slice(&[0u8; 32]); // prev hash
        raw.extend_from_slice(&[0u8; 32]); // merkle root
        raw.extend_from_slice(&[0u8; 32]); // final sapling root
        raw.extend_from_slice(&height.to_le_bytes()); // time
        raw.extend_from_slice(&0u32.to_le_bytes()); // bits
        raw.extend_from_slice(&[0u8; 32]); // nonce
        raw.push(0x00); // empty Equihash solution
        raw.push(0x01); // 1 transaction
        coinbase_tx.write(&mut raw).expect("serialize v7 coinbase");

        let block = Block::read(&raw[..], &ZNetwork::Test).expect("parse v7 coinbase block");
        assert_eq!(block.claimed_height(), BlockHeight::from_u32(height));

        let outs = block_transparent_outputs(&block, height);
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].txid, coinbase_tx.txid());
        assert_eq!(outs[0].value_zat, u64::from(subsidy));
        assert!(
            outs[0].coinbase,
            "v7 coinbase output must set coinbase=true"
        );
        assert!(
            outs[0].coinbase_tx.is_some(),
            "v7 coinbase output must attach full coinbase_tx"
        );

        let spends = block_transparent_spends(&block, height);
        assert!(spends.is_empty());
    }
}
