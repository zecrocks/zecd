//! End-to-end regtest harness for `zecd`.
//!
//! Orchestrates a `zebrad` (Regtest, PoW disabled) node and drives the real `zecd` daemon over
//! its Bitcoin-Core-style JSON-RPC - `zecd` talks straight to zebrad. There is intentionally
//! **no `zingo-infra`/`zcash_local_net` dependency**, and no compile-time zebra dependency
//! either: blocks are mined with zebrad's own Regtest-only `generate` RPC (zebra ≥ 2.0.0),
//! which runs the template→assemble→submit flow server-side against the node's own network
//! parameters. The harness is a pure black-box JSON-RPC driver, so it works unmodified against
//! any zebrad release.
//!
//! The funded tests bring up a second `zecd` as the [funding wallet](Funder). It talks straight
//! to the same zebrad, so funding needs no lightwalletd; `lightwalletd` is spawned only when the
//! `zecd` **under test** runs in light mode (`ZECD_REGTEST_BACKEND=lwd`, see [`attach_backend`]).
//!
//! Binaries are supplied by the caller via `$ZEBRAD_BIN` / `$LIGHTWALLETD_BIN` (see
//! [`resolve_bin`]); in CI zebrad is extracted from the official `zfnd/zebra` image and
//! lightwalletd is built from a release tag. `zecd` itself is the built release binary; the
//! funder's `zecd` comes from `$ZECD_FUNDER_BIN` (see [`funder_bin`]).

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

/// The default loopback port window probed by [`pick_port`]: 20000..32000, entirely below the
/// 32768 ephemeral floor. Narrowed per process by `ZECD_REGTEST_PORT_LO`/`_SPAN` - see
/// [`port_window`].
const DEFAULT_PORT_LO: u16 = 20000;
const DEFAULT_PORT_SPAN: u16 = 12000;

/// The loopback port window this process probes, as `(lo, span)`.
///
/// Defaults to the whole non-ephemeral range. `ZECD_REGTEST_PORT_LO` and `ZECD_REGTEST_PORT_SPAN`
/// narrow it to a slice, which is how several harness test binaries run **concurrently**: the CI
/// driver (`run-tests.sh`) hands each one a disjoint slice, so two processes can never probe the
/// same port. Without that, [`pick_port`]'s probe-then-release-then-bind-later pattern leaves a
/// window in which a sibling process binds the port between our probe and its real owner's bind -
/// harmless when the binaries run one at a time (as they did when this was written), a flake
/// source the moment they overlap.
fn port_window() -> (u16, u16) {
    fn from_env(var: &str) -> Option<u16> {
        std::env::var(var)
            .ok()?
            .trim()
            .parse()
            .ok()
            .filter(|v| *v > 0)
    }
    let lo = from_env("ZECD_REGTEST_PORT_LO").unwrap_or(DEFAULT_PORT_LO);
    let span = from_env("ZECD_REGTEST_PORT_SPAN").unwrap_or(DEFAULT_PORT_SPAN);
    // Never let a bad slice push the window into (or past) the ephemeral range.
    let span = span.min(32768u16.saturating_sub(lo));
    (lo, span)
}

/// Pick an unused loopback TCP port for a daemon to bind later.
///
/// Deliberately NOT `bind(":0")`-and-release: `:0` hands out ports from the kernel's *ephemeral*
/// range (32768-60999 on Linux), where any concurrent outbound connection - zebra↔zecd RPC,
/// reqwest clients, the mempool poller - can grab the released port before its real owner binds
/// it. That race cost a CI run (zecd's health server lost its pre-picked port to a client socket
/// and the run continued without health endpoints). Instead, probe sequentially from a
/// PID-seeded offset in a range *below* the ephemeral floor, which client sockets never touch;
/// the cursor never re-probes a handed-out port within a process, so back-to-back picks can't
/// collide with each other either.
///
/// Every probe claims its index with a single `fetch_add`, which is what makes concurrent callers
/// safe. An earlier version loaded the cursor, probed, and stored the advanced value as three
/// separate operations - fine while the harness ran one test at a time, but two threads would then
/// read the same cursor value, probe the same port, both find it bindable (neither has bound it
/// yet - that happens later, in the daemon) and both return it. The second daemon to start died
/// with `Address already in use`. An atomic read-modify-write per attempt gives every caller a
/// distinct index, and because the counter only ever moves forward no thread can re-probe a port
/// another one is still holding un-bound.
pub fn pick_port() -> Result<u16> {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::OnceLock;
    let (lo, span) = port_window();
    if span == 0 {
        bail!("empty loopback port window at {lo}");
    }
    static CURSOR: OnceLock<AtomicU32> = OnceLock::new();
    let cursor = CURSOR.get_or_init(|| AtomicU32::new(std::process::id()));
    for _ in 0..span {
        let off = cursor.fetch_add(1, Ordering::Relaxed);
        let port = lo + (off % u32::from(span)) as u16;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    bail!("no free loopback port in {lo}..{}", lo + span)
}

/// Resolve a required external binary from `$<env_var>`, returning `None` if unset or missing so
/// callers can skip the live test cleanly.
pub fn resolve_bin(env_var: &str) -> Option<PathBuf> {
    std::env::var(env_var)
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
}

/// Which zebrad-dialect node the live tier drives, selected by the `ZECD_REGTEST_NODE`
/// environment variable. Both nodes speak the same Bitcoin-Core-style JSON-RPC dialect, accept
/// the same regtest config, and mine via the same Regtest-only `generate` RPC, so the harness
/// code path is *identical* - only the binary (and the env var pointing at it) differs. This is
/// what makes the harness a true black-box driver: `zecd` can't tell the two apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegtestNode {
    /// The Zcash Foundation's `zebrad` (the default). Binary from `$ZEBRAD_BIN`.
    Zebra,
    /// `zakurad` - Zakura, a performance-oriented `zebrad` fork that keeps zebra's RPC and
    /// config surface (<https://github.com/zakura-core/zakura>). Binary from `$ZAKURAD_BIN`.
    Zakura,
}

impl RegtestNode {
    /// Resolve the node from `ZECD_REGTEST_NODE` (case-insensitive; default [`RegtestNode::Zebra`]).
    /// An unrecognised value falls back to zebra with a warning so a typo can't silently pick the
    /// wrong backend.
    pub fn from_env() -> RegtestNode {
        match std::env::var("ZECD_REGTEST_NODE") {
            Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
                "" | "zebra" | "zebrad" => RegtestNode::Zebra,
                "zakura" | "zakurad" => RegtestNode::Zakura,
                other => {
                    eprintln!(
                        "WARN ZECD_REGTEST_NODE={other:?} is not recognised; \
                         defaulting to zebra (valid: zebra, zakura)"
                    );
                    RegtestNode::Zebra
                }
            },
            Err(_) => RegtestNode::Zebra,
        }
    }

    /// The env var holding this node's binary path (`ZEBRAD_BIN` / `ZAKURAD_BIN`).
    pub fn bin_env(self) -> &'static str {
        match self {
            RegtestNode::Zebra => "ZEBRAD_BIN",
            RegtestNode::Zakura => "ZAKURAD_BIN",
        }
    }

    /// A short human label (`zebra` / `zakura`) for skip messages and diagnostics.
    pub fn label(self) -> &'static str {
        match self {
            RegtestNode::Zebra => "zebra",
            RegtestNode::Zakura => "zakura",
        }
    }
}

/// Resolve the [selected node](RegtestNode::from_env)'s binary (`$ZEBRAD_BIN` or `$ZAKURAD_BIN`),
/// returning `None` if unset or missing so callers can skip the live test cleanly. This is the
/// backend-agnostic replacement for `resolve_bin("ZEBRAD_BIN")`: the default is zebra, and setting
/// `ZECD_REGTEST_NODE=zakura` points the whole suite at `zakurad` instead.
pub fn resolve_node_bin() -> Option<PathBuf> {
    resolve_bin(RegtestNode::from_env().bin_env())
}

// =============================== zebrad (Regtest validator) ===============================

/// Height at which NU6.1 and NU6.2 activate on our regtest chain. NU5/NU6 are active from genesis;
/// NU6.1's activation block requires ZIP-271 lockbox disbursements out of the deferred pool, which
/// only accrues once NU6 is live - so NU6.1/NU6.2 activate a few blocks in, after a pool exists.
/// Must match `zecd`'s `network::regtest`.
const NU6_2_ACTIVATION_HEIGHT: u32 = 4;
/// Height at which NU6.3 (ironwood) activates on the regtest chain. NU6.3 is active on mainnet and
/// testnet, so the harness chain activates it too - every regtest flow runs on the pool real users
/// are on. This value is the canonical reference for the cross-component schedule: it MUST equal
/// `zecd`'s `network::regtest()` `nu6_3` height, which both the wallet under test and the
/// [`Funder`] pick up from `ZECD_REGTEST_NU63_HEIGHT` - a mismatch diverges the NU6.3 consensus
/// branch id and zebra rejects the tx (loud failure, not silent). Needs zebrad >= 6.2.2, which
/// accepts the `"NU6.3"` activation-height key.
pub const NU6_3_ACTIVATION_HEIGHT: u32 = 8;

/// NU8 activation height for the early-NU8 flow in `tests/regtest_nu8.rs`, above NU7's 12. That
/// test exports it as `ZECD_REGTEST_NU8_HEIGHT` for the node, zecd and the funder it starts. No CI
/// workflow sets the variable, and the CI regtest tier does not run `regtest_nu8`.
pub const NU8_ACTIVATION_HEIGHT: u32 = 16;

/// NU7 activation height for the regtest chain, from `ZECD_REGTEST_NU7_HEIGHT` - the same variable
/// `zecd`'s `network::regtest()` reads, so the node, the wallet under test and the [`Funder`]
/// (which inherits the environment) agree by construction. CI sets it to 12 for the whole tier
/// (`REGTEST_NU7_HEIGHT` in `regtest.yml`, also part of the chain-snapshot cache key), since NU7
/// is scheduled on both public networks; that needs a funder release that reads the variable
/// (0.9.0-rc2 or later). Unset, as in a plain local run, leaves NU7 off the chain. A height must
/// sit above [`NU6_3_ACTIVATION_HEIGHT`] and be a multiple of 3 (ZIP 259 requires every NU7
/// activation height to be). Needs a node that accepts the `NU7` activation-height key
/// (zebrad >= 7.0.0-rc.0, zakura >= 1.5.0).
///
/// A set but unparseable value panics rather than silently dropping NU7, for the reason
/// `network::regtest()` gives: a schedule disagreement surfaces far away as an opaque rejection.
pub fn regtest_nu7_height() -> Option<u32> {
    let s = std::env::var("ZECD_REGTEST_NU7_HEIGHT").ok()?;
    Some(
        s.trim().parse().unwrap_or_else(|_| {
            panic!("ZECD_REGTEST_NU7_HEIGHT must be a block height, got {s:?}")
        }),
    )
}

/// NU8 activation height for the regtest chain, from `ZECD_REGTEST_NU8_HEIGHT` - the same variable
/// `zecd`'s `network::regtest()` reads, so the node and every `zecd` instance agree by
/// construction. Unset leaves NU8 off the chain (the main CI tier stays at NU7 until a post-NU8
/// `zecd` release can replace the pinned funder image and NU8 is scheduled on mainnet; dedicated
/// NU8 coverage lives in `regtest_nu8`). When set, the height must sit strictly above NU7's
/// activation height. Needs a node that accepts the `NU8` activation-height key
/// (zebrad >= 8.0.0-rc.0, zakura >= 1.9.0).
///
/// A set but unparseable value panics rather than silently dropping NU8, matching
/// [`regtest_nu7_height`] and `network::regtest()`.
pub fn regtest_nu8_height() -> Option<u32> {
    let s = std::env::var("ZECD_REGTEST_NU8_HEIGHT").ok()?;
    Some(
        s.trim().parse().unwrap_or_else(|_| {
            panic!("ZECD_REGTEST_NU8_HEIGHT must be a block height, got {s:?}")
        }),
    )
}
/// ZIP-271 one-time lockbox disbursement paid in the NU6.1 activation block's coinbase. A P2SH
/// regtest address and a token amount (<= the pool accrued by [`NU6_2_ACTIVATION_HEIGHT`]).
const LOCKBOX_DISBURSEMENT_ADDR: &str = "t27eWDgjFYJGVXmzrXeVjnb5J3uXDM9xH9v";
const LOCKBOX_DISBURSEMENT_ZATS: u64 = 1;

/// A throwaway transparent address used as zebra's coinbase recipient when the caller doesn't need
/// to control the coinbase: the unfunded e2e, and the seed blocks a funded run mines before the
/// [`Funder`] exists. Nothing in the harness holds its key.
pub const SEED_MINER_ADDRESS: &str = "t27eWDgjFYJGVXmzrXeVjnb5J3uXDM9xH9v";

/// A second throwaway transparent address, distinct from [`SEED_MINER_ADDRESS`], for tests that
/// need two *different* coinbase recipients - the reorg e2e mines its replacement chain to this
/// one so the replacement blocks are guaranteed to differ from the originals.
pub const ALT_MINER_ADDRESS: &str = "tmGqwWtL7RsbxikDSN26gsbicxVr2xJNe86";

/// A running `zebrad`-dialect Regtest node. Drives whichever binary the caller passes (the
/// Zcash Foundation's `zebrad` or Zakura's `zakurad`, see [`RegtestNode`]) the same way: both
/// take the same regtest config and mine via the same Regtest-only `generate` RPC.
pub struct Zebrad {
    child: Child,
    /// JSON-RPC port (cookie auth disabled so zecd can connect).
    pub rpc_port: u16,
    net_port: u16,
    bin: PathBuf,
    config_path: PathBuf,
    /// NU6.3 (ironwood) activation height. Preserved across `restart_with_miner` so the rebuilt
    /// config keeps the same schedule.
    nu6_3_height: u32,
    /// NU7 activation height written into the node's config (`None`: the node does not schedule
    /// NU7). Normally [`regtest_nu7_height`]; [`Zebrad::start_without_nu7`] leaves it out to
    /// stand up a node that never adopted the upgrade. Preserved across restarts.
    nu7_height: Option<u32>,
    /// NU8 activation height written into the node's config (`None`: the node does not schedule
    /// NU8). Normally [`regtest_nu8_height`]. Preserved across restarts.
    nu8_height: Option<u32>,
    _dir: tempfile::TempDir,
}

/// Spawn `zebrad --config <config_path> start`. Set ZEBRAD_STDERR to a file path to capture its
/// logs (zebra logs to stdout, so route both there); otherwise discard them to keep test output
/// clean.
fn spawn_zebrad(bin: &Path, config_path: &Path) -> Result<Child> {
    let (out, err) = match std::env::var_os("ZEBRAD_STDERR") {
        Some(p) => {
            let f = std::fs::File::create(&p).context("create ZEBRAD_STDERR file")?;
            let f2 = f.try_clone().context("clone ZEBRAD_STDERR file")?;
            (Stdio::from(f), Stdio::from(f2))
        }
        None => (Stdio::null(), Stdio::null()),
    };
    let mut cmd = Command::new(bin);
    // zebrad/zakurad read `ZEBRA_*` (resp. `ZAKURA_*`) environment variables as config overrides
    // (config-rs), and an unrelated variable like `ZEBRA_TAG` in a CI job makes the node exit at
    // startup with "Configuration error: unknown field". Scrub both prefixes so the harness only
    // ever configures the node through the config file it writes. (`ZEBRAD_BIN`/`ZAKURAD_BIN`
    // don't match, no trailing underscore after the prefix, so the binary selectors survive.)
    for (key, _) in std::env::vars_os() {
        let key_str = key.to_string_lossy();
        if key_str.starts_with("ZEBRA_") || key_str.starts_with("ZAKURA_") {
            cmd.env_remove(key);
        }
    }
    cmd.args(["--config", config_path.to_str().unwrap(), "start"])
        .stdout(out)
        .stderr(err)
        .spawn()
        .with_context(|| format!("spawn zebrad ({})", bin.display()))
}

/// Recursively copy a directory tree. Used by the chain snapshot to hand each stack its own
/// copy of a prebuilt zebra state directory and funder datadir, rather than letting concurrent
/// stacks share (and corrupt) one.
///
/// Copies everything it finds, deliberately: a wallet database's `-wal`/`-shm` sidecars are part
/// of its state, and skipping them silently rolls the wallet back to its last checkpoint.
fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst).with_context(|| format!("create {}", dst.display()))?;
    for entry in std::fs::read_dir(src).with_context(|| format!("read {}", src.display()))? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_all(&from, &to)?;
        } else {
            std::fs::copy(&from, &to)
                .with_context(|| format!("copy {} -> {}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

impl Zebrad {
    /// Launch `zebrad` in Regtest mode (mining to a throwaway address) and wait until its
    /// JSON-RPC answers.
    pub async fn start(bin: &Path) -> Result<Zebrad> {
        Self::start_with_miner(bin, SEED_MINER_ADDRESS).await
    }

    /// Launch `zebrad` mining its coinbase to `miner_address`, so a wallet that controls that
    /// address can spend the matured coinbase (used to fund the shielded wallet under test).
    /// The chain always activates NU6.3 at [`NU6_3_ACTIVATION_HEIGHT`], matching mainnet/testnet.
    pub async fn start_with_miner(bin: &Path, miner_address: &str) -> Result<Zebrad> {
        Self::start_inner(bin, miner_address, NU6_3_ACTIVATION_HEIGHT).await
    }

    /// Launch `zebrad` with NU7 (and NU8) left out of its activation table, whatever
    /// `ZECD_REGTEST_NU7_HEIGHT`/`ZECD_REGTEST_NU8_HEIGHT` say: a node that was never upgraded
    /// for NU7. Past the height the zecd under test activates NU7 at, this node keeps mining on the
    /// NU6.3 rules - the fork an un-upgraded node follows on a public network.
    pub async fn start_without_nu7(bin: &Path) -> Result<Zebrad> {
        Self::start_scheduled(bin, SEED_MINER_ADDRESS, NU6_3_ACTIVATION_HEIGHT, None, None).await
    }

    /// Launch `zebrad` mining to `miner_address` with explicit NU6.3/NU7/NU8 activation heights
    /// (ignoring `ZECD_REGTEST_NU7_HEIGHT` / `ZECD_REGTEST_NU8_HEIGHT`). Callers must ensure the
    /// matching env vars are set before spawning any `zecd` instances against this node.
    pub async fn start_with_schedule(
        bin: &Path,
        miner_address: &str,
        nu6_3_height: u32,
        nu7_height: Option<u32>,
        nu8_height: Option<u32>,
    ) -> Result<Zebrad> {
        Self::start_scheduled(bin, miner_address, nu6_3_height, nu7_height, nu8_height).await
    }

    async fn start_inner(bin: &Path, miner_address: &str, nu6_3_height: u32) -> Result<Zebrad> {
        Self::start_scheduled(
            bin,
            miner_address,
            nu6_3_height,
            regtest_nu7_height(),
            regtest_nu8_height(),
        )
        .await
    }

    async fn start_scheduled(
        bin: &Path,
        miner_address: &str,
        nu6_3_height: u32,
        nu7_height: Option<u32>,
        nu8_height: Option<u32>,
    ) -> Result<Zebrad> {
        let dir = tempfile::tempdir().context("create zebrad dir")?;
        let rpc_port = pick_port()?;
        let net_port = pick_port()?;
        let config_path = dir.path().join("zebrad.toml");
        let cache_dir = dir.path().join("state");
        std::fs::write(
            &config_path,
            zebrad_toml(
                net_port,
                rpc_port,
                miner_address,
                &cache_dir.to_string_lossy(),
                nu6_3_height,
                nu7_height,
                nu8_height,
                RegtestNode::from_env(),
            ),
        )
        .context("write zebrad.toml")?;
        let child = spawn_zebrad(bin, &config_path)?;
        let mut zebrad = Zebrad {
            child,
            rpc_port,
            net_port,
            bin: bin.to_path_buf(),
            config_path,
            nu6_3_height,
            nu7_height,
            nu8_height,
            _dir: dir,
        };
        zebrad.wait_until_rpc_up().await?;
        Ok(zebrad)
    }

    /// Restart `zebrad` mining to a different address, preserving the chain (persistent state).
    /// Used by the funded e2e to stop minting coinbases to the funder so its existing coinbases
    /// can age past maturity while a throwaway address mines the tail.
    pub async fn restart_with_miner(&mut self, miner_address: &str) -> Result<()> {
        self.wait_for_tip_backup().await;
        self.stop_gracefully().await;
        let cache_dir = self.state_dir();
        std::fs::write(
            &self.config_path,
            zebrad_toml(
                self.net_port,
                self.rpc_port,
                miner_address,
                &cache_dir.to_string_lossy(),
                self.nu6_3_height,
                self.nu7_height,
                self.nu8_height,
                RegtestNode::from_env(),
            ),
        )
        .context("rewrite zebrad.toml for restart")?;
        self.child = spawn_zebrad(&self.bin, &self.config_path)?;
        self.wait_until_rpc_up().await?;
        Ok(())
    }

    /// Wait until the node's non-finalized state backup holds the current tip, so a restart
    /// keeps the blocks mined just before it.
    ///
    /// On regtest nothing ever finalizes, so every block lives only in the non-finalized state,
    /// which the node persists by a background task writing one file per block (named by the
    /// block hash) into `<cache_dir>/non_finalized_state/<network>/`, at most every 5 seconds.
    /// Stopping before that task catches up loses the blocks it had not written: zakura 1.7.0
    /// came back at height 0 from a 108-block chain stopped right after mining it. Waiting on the
    /// tip's own file is the exact condition, so no sleep is needed. A node that keeps no such
    /// backup never produces the file; after the timeout the restart proceeds as before.
    async fn wait_for_tip_backup(&self) {
        let Ok(tip) = self.rpc("getbestblockhash", json!([])).await else {
            return;
        };
        let Some(hash) = tip.as_str().map(str::to_owned) else {
            return;
        };
        // The file name is the hash hex in one byte order or the other depending on the node's
        // encoding; accept either.
        let reversed: String = hash
            .as_bytes()
            .chunks(2)
            .rev()
            .map(|pair| String::from_utf8_lossy(pair).into_owned())
            .collect();
        let backup_root = self.state_dir().join("non_finalized_state");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let found = std::fs::read_dir(&backup_root)
                .into_iter()
                .flatten()
                .flatten()
                .any(|net| {
                    let dir = net.path();
                    dir.join(&hash).exists() || dir.join(&reversed).exists()
                });
            if found || Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Stop `zebrad` via the regtest `stop` RPC (which raises SIGINT) and wait for the process
    /// to exit, so zebra backs up its non-finalized state on the way out.
    ///
    /// **A SIGKILL here loses blocks.** The non-finalized state is written by an asynchronous
    /// task, so killing zebrad drops the recent, not-yet-finalized blocks and can reset the chain
    /// toward genesis - which on a funded chain means losing the funder's coinbases. Falls back to
    /// a kill only after the process ignores the request for a minute.
    async fn stop_gracefully(&mut self) {
        let _ = self.rpc("stop", json!([])).await;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
    }

    /// The chain-state directory (zebra's `cache_dir`), the half of this instance worth
    /// snapshotting.
    pub fn state_dir(&self) -> PathBuf {
        self._dir.path().join("state")
    }

    /// Start `zebrad` on a **copy** of an existing chain-state directory rather than from
    /// genesis: the restore half of [`snapshot`]. The state is copied, never opened in place, so
    /// one snapshot serves any number of concurrent stacks and no test can corrupt it for the
    /// others.
    pub async fn start_from_state(
        bin: &Path,
        miner_address: &str,
        state_src: &Path,
    ) -> Result<Zebrad> {
        let dir = tempfile::tempdir().context("create zebrad dir")?;
        let cache_dir = dir.path().join("state");
        copy_dir_all(state_src, &cache_dir)
            .with_context(|| format!("copy chain state from {}", state_src.display()))?;
        let net_port = pick_port()?;
        let rpc_port = pick_port()?;
        let config_path = dir.path().join("zebrad.toml");
        let nu6_3_height = NU6_3_ACTIVATION_HEIGHT;
        let nu7_height = regtest_nu7_height();
        let nu8_height = regtest_nu8_height();
        std::fs::write(
            &config_path,
            zebrad_toml(
                net_port,
                rpc_port,
                miner_address,
                &cache_dir.to_string_lossy(),
                nu6_3_height,
                nu7_height,
                nu8_height,
                RegtestNode::from_env(),
            ),
        )
        .context("write zebrad.toml")?;
        let child = spawn_zebrad(bin, &config_path)?;
        let mut zebrad = Zebrad {
            child,
            rpc_port,
            net_port,
            bin: bin.to_path_buf(),
            config_path,
            nu6_3_height,
            nu7_height,
            nu8_height,
            _dir: dir,
        };
        zebrad.wait_until_rpc_up().await?;
        Ok(zebrad)
    }

    fn rpc_url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.rpc_port)
    }

    async fn wait_until_rpc_up(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut last_err = anyhow!("no getblocktemplate attempt completed");
        loop {
            // A dead zebrad can never become mineable - fail immediately with the exit status
            // instead of burning the whole timeout on connection-refused.
            if let Ok(Some(status)) = self.child.try_wait() {
                bail!(
                    "zebrad exited during startup ({status}); \
                     set ZEBRAD_STDERR=<file> to capture its logs"
                );
            }
            // `getblocktemplate` succeeds only once zebra's RPC is up *and* it considers itself
            // synced to the chain tip (mempool active) - which is exactly the precondition for
            // `generate_blocks`. On a fresh node, and especially under the load of several test
            // nodes running at once, this readiness lags RPC availability by a moment, so we poll
            // the template endpoint itself rather than just `getblockchaininfo`.
            match zebra_rpc_call(&self.rpc_url(), "getblocktemplate", json!([])).await {
                Ok(_) => return Ok(()),
                // The node is up and has looked at the miner address: a refusal to build the
                // coinbase for it is a property of the address and the height, not of readiness,
                // and retrying cannot change it. Fail now so a caller can react (see
                // `regtest_coinbase`'s shielded test) instead of after the whole timeout.
                Err(e) if format!("{e:#}").contains("could not construct coinbase tx") => {
                    return Err(
                        e.context("zebrad refused to build a coinbase for its miner address")
                    );
                }
                Err(e) => last_err = e,
            }
            if Instant::now() >= deadline {
                bail!("zebrad did not become mineable within 120s; last error: {last_err:#}");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Issue a raw JSON-RPC call to this zebrad (test/diagnostic helper).
    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        zebra_rpc_call(&self.rpc_url(), method, params).await
    }

    /// Mine `n` blocks via zebrad's Regtest-only `generate` RPC (zebra ≥ 2.0.0). Server-side it
    /// runs the same `getblocktemplate` → assemble → `submitblock` flow zebra's own regtest tests
    /// use, against the node's own network parameters - so the harness needs no zebra crates and
    /// can't drift from the running node's consensus rules. Regtest disables PoW, so there is no
    /// solving step.
    pub async fn generate_blocks(&self, n: u32) -> Result<()> {
        let hashes = zebra_rpc_call(&self.rpc_url(), "generate", json!([n]))
            .await
            .context("generate")?;
        // `generate` returns the array of mined block hashes; a short array means some block
        // was rejected - fail loudly so the chain can't silently stop advancing.
        let mined = hashes.as_array().map(|a| a.len()).unwrap_or(0);
        if mined != n as usize {
            bail!("generate mined {mined} of {n} requested blocks: {hashes}");
        }
        Ok(())
    }

    /// Pause the process with SIGSTOP, simulating a *hung* upstream: the kernel keeps its
    /// sockets alive - TCP connects succeed and segments are ACKed - but no JSON-RPC request is
    /// ever answered. This is the failure mode a kill can't reproduce (a dead process refuses
    /// connections immediately) and the one only the client's per-RPC deadlines can detect.
    /// Resume with [`Zebrad::resume`].
    pub fn pause(&self) -> Result<()> {
        signal_process(self.child.id(), "STOP")
    }

    /// Resume a [`Zebrad::pause`]d process (SIGCONT); it picks up where it stopped.
    pub fn resume(&self) -> Result<()> {
        signal_process(self.child.id(), "CONT")
    }
}

impl Drop for Zebrad {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// zebrad Regtest config for zebra 6.x. Note: no `[mining] debug_like_zcashd` (removed after
/// 2.x), `disable_pow = true` so submitted blocks need no PoW, and `enable_cookie_auth = false`
/// so lightwalletd can use the rpcuser/rpcpassword from its `zcash.conf`.
#[allow(clippy::too_many_arguments)]
fn zebrad_toml(
    net_port: u16,
    rpc_port: u16,
    miner_address: &str,
    cache_dir: &str,
    nu6_3_height: u32,
    nu7_height: Option<u32>,
    nu8_height: Option<u32>,
    node: RegtestNode,
) -> String {
    let nu6_2 = NU6_2_ACTIVATION_HEIGHT;
    let lockbox_addr = LOCKBOX_DISBURSEMENT_ADDR;
    let lockbox_amount = LOCKBOX_DISBURSEMENT_ZATS;
    // NU6.3 (ironwood) activation. Needs zebrad >= 6.2.2; older releases have no `"NU6.3"` key and
    // reject an unknown activation-height entry at startup.
    let nu6_3_line = format!("\"NU6.3\" = {nu6_3_height}\n");
    // NU7, only when asked for (see `regtest_nu7_height`). Needs zebrad >= 7.0.0-rc.0 / zakura
    // >= 1.5.0; an older node rejects the unknown key at startup.
    let nu7_line = nu7_height
        .map(|h| format!("NU7 = {h}\n"))
        .unwrap_or_default();
    // NU8, only when asked for (see `regtest_nu8_height`). Needs zebrad >= 8.0.0-rc.0 / zakura
    // >= 1.9.0; an older node rejects the unknown key at startup.
    let nu8_line = nu8_height
        .map(|h| format!("NU8 = {h}\n"))
        .unwrap_or_default();
    let mempool_section = mempool_policy_section(node);
    // zakurad runs a second, QUIC P2P stack on every network but mainnet, bound to a fixed
    // `0.0.0.0:8234`. From zakura 1.5.0 a taken port fails startup, so concurrent harness nodes
    // kill each other. Nothing here peers over that stack, so turn it off, as zakura already does
    // on mainnet. zebrad rejects the key, so only zakura gets it.
    let p2p_stack_line = match node {
        RegtestNode::Zebra => "",
        RegtestNode::Zakura => "p2p_stack = \"legacy\"\n",
    };
    format!(
        r#"[network]
network = "Regtest"
listen_addr = "127.0.0.1:{net_port}"
{p2p_stack_line}
[network.testnet_parameters]
disable_pow = true

# NU5/NU6 from genesis, then NU6.1+NU6.2 at NU6_2_ACTIVATION_HEIGHT. NU6.1 can't activate at
# height 1: its activation block must carry ZIP-271 one-time lockbox disbursements, and the
# deferred (lockbox) pool only accrues once NU6 is active - so we let NU6 run for a few blocks to
# build a pool, then disburse a token amount at the NU6.1/NU6.2 activation block. zebra's
# getblocktemplate emits the disbursement output automatically from the config below.
# zecd's regtest network must match these heights (network::regtest).
[network.testnet_parameters.activation_heights]
NU5 = 1
NU6 = 1
"NU6.1" = {nu6_2}
"NU6.2" = {nu6_2}
{nu6_3_line}{nu7_line}{nu8_line}
# A deferred (lockbox) funding stream so the pool has something to disburse at NU6.1.
[[network.testnet_parameters.funding_streams]]
[network.testnet_parameters.funding_streams.height_range]
start = 1
end = 1_000_000
[[network.testnet_parameters.funding_streams.recipients]]
receiver = "Deferred"
numerator = 12
addresses = []

# The ZIP-271 one-time disbursement paid at the NU6.1 activation block. The amount need only be
# <= the pool accrued by then; the residual stays in the lockbox.
[[network.testnet_parameters.lockbox_disbursements]]
address = "{lockbox_addr}"
amount = {lockbox_amount}

{mempool_section}[mining]
miner_address = "{miner_address}"

[state]
# Persistent (not ephemeral) so the chain survives a restart with a different miner address - the
# funded e2e mines the funder's coinbases, then restarts mining to a throwaway address to age them
# past coinbase maturity (see Zebrad::restart_with_miner).
ephemeral = false
cache_dir = "{cache_dir}"

[rpc]
listen_addr = "127.0.0.1:{rpc_port}"
enable_cookie_auth = false
"#
    )
}

/// The node-local mempool policy this regtest chain needs, as a `zebrad.toml` section (empty for
/// zebra).
///
/// zakura caps an individual mempool transaction at 250 000 bytes by default
/// (`[mempool] max_transaction_bytes`) - a relay policy of its own, with no consensus force and
/// no counterpart in zebra, which has no such key at all. A 200-input Orchard merge, which is
/// exactly what `regtest_mergetoaddress_default_shielded_limit` builds to pin zcashd's default
/// `shielded_limit`, serializes to ~634 KB, so on the zakura leg the node refused a transaction
/// zecd had built correctly and the test read it as a wallet failure (every extended run since
/// the zakura leg was promoted to the full test list).
///
/// Raising the policy to the consensus block limit lets the regtest node relay anything the
/// wallet can legally build, which is what the suite is here to exercise - the same reason it
/// disables proof-of-work. It hides nothing an operator would meet by default: zecd's own
/// `[spend] orchard_action_limit` (default 50) binds long before 250 KB, and only a config that
/// lifts that cap - as the merge e2e deliberately does - can build a transaction a stock zakura
/// node would decline to relay.
///
/// Written for zakura only. Zebra's mempool config is `deny_unknown_fields`, so an unknown key
/// there is a startup failure, not an ignored line.
fn mempool_policy_section(node: RegtestNode) -> String {
    match node {
        RegtestNode::Zebra => String::new(),
        RegtestNode::Zakura => format!(
            "[mempool]\n\
             # Relay anything that fits in a block; see mempool_policy_section().\n\
             max_transaction_bytes = {MAX_BLOCK_BYTES}\n\n"
        ),
    }
}

/// The Zcash consensus maximum block size, and so the largest transaction that can ever be
/// mined. Used as the regtest mempool's per-transaction ceiling.
const MAX_BLOCK_BYTES: u64 = 2_000_000;

// =============================== lightwalletd (indexer) ===============================

/// A running `lightwalletd` pointed at a regtest zebrad.
pub struct Lightwalletd {
    child: Child,
    /// gRPC port serving the lightwalletd `CompactTxStreamer` protocol.
    pub grpc_port: u16,
    _dir: tempfile::TempDir,
}

impl Lightwalletd {
    /// Launch `lightwalletd` against the given zebrad RPC port and wait until its gRPC server is up.
    pub async fn start(bin: &Path, zebrad_rpc_port: u16) -> Result<Lightwalletd> {
        let grpc_port = pick_port()?;
        Self::start_on(bin, zebrad_rpc_port, grpc_port).await
    }

    /// Launch on a *fixed* gRPC port. Used by the fault tests to bring lightwalletd back on
    /// the same address a running zecd is configured for (a fresh data dir re-ingests the
    /// chain from zebra, which takes seconds on a regtest chain).
    pub async fn start_on(
        bin: &Path,
        zebrad_rpc_port: u16,
        grpc_port: u16,
    ) -> Result<Lightwalletd> {
        let dir = tempfile::tempdir().context("create lightwalletd dir")?;
        let http_port = pick_port()?;
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir)?;

        // lightwalletd reads the node's RPC connection details from a zcash.conf-style file.
        let zcash_conf = dir.path().join("zcash.conf");
        std::fs::write(
            &zcash_conf,
            format!("rpcuser=zecdtest\nrpcpassword=zecdtest\nrpcbind=127.0.0.1\nrpcport={zebrad_rpc_port}\n"),
        )
        .context("write zcash.conf")?;

        let log_file = dir.path().join("lightwalletd.log");
        let child = Command::new(bin)
            .args([
                "--no-tls-very-insecure",
                "--grpc-bind-addr",
                &format!("127.0.0.1:{grpc_port}"),
                "--http-bind-addr",
                &format!("127.0.0.1:{http_port}"),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--log-file",
                log_file.to_str().unwrap(),
                "--zcash-conf-path",
                zcash_conf.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawn lightwalletd ({})", bin.display()))?;

        let lwd = Lightwalletd {
            child,
            grpc_port,
            _dir: dir,
        };
        lwd.wait_until_ready(&log_file).await?;
        Ok(lwd)
    }

    /// Kill the process, simulating an upstream outage. The gRPC port is freed (new
    /// connections are refused) and can be reused by a later [`Lightwalletd::start_on`].
    pub fn stop(self) {
        // Drop runs kill + wait.
    }

    /// Pause the process with SIGSTOP, simulating a *hung* upstream: the kernel keeps its
    /// sockets alive - TCP connects succeed and segments are ACKed - but no request is ever
    /// answered. This is the failure mode a kill can't reproduce (a dead process refuses
    /// connections immediately) and the one only HTTP/2 keepalive / per-RPC deadlines can
    /// detect. Resume with [`Lightwalletd::resume`].
    pub fn pause(&self) -> Result<()> {
        signal_process(self.child.id(), "STOP")
    }

    /// Resume a [`Lightwalletd::pause`]d process (SIGCONT); it picks up where it stopped.
    pub fn resume(&self) -> Result<()> {
        signal_process(self.child.id(), "CONT")
    }

    async fn wait_until_ready(&self, log_file: &Path) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if let Ok(log) = std::fs::read_to_string(log_file) {
                if log.contains("Starting insecure no-TLS (plaintext) server") {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                let log = std::fs::read_to_string(log_file).unwrap_or_default();
                bail!(
                    "lightwalletd did not become ready within 90s; log tail:\n{}",
                    tail(&log, 20)
                );
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

impl Drop for Lightwalletd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Whether the zecd under test should use a lightwalletd upstream ("light mode") instead of
/// zebrad - the `ZECD_REGTEST_BACKEND=lwd` convention, used by the CI lwd matrix leg to rerun
/// the opted-in suites against the light backend.
pub fn zecd_backend_is_lwd() -> bool {
    std::env::var("ZECD_REGTEST_BACKEND")
        .is_ok_and(|v| v.eq_ignore_ascii_case("lwd") || v.eq_ignore_ascii_case("lightwalletd"))
}

/// Point `cfg` at the backend selected by `ZECD_REGTEST_BACKEND`: in lwd mode, spawn a
/// **dedicated** lightwalletd for the zecd under test (separate from the funder's instance, so
/// fault-injection against zecd's upstream never stalls the funder) and wire its gRPC port
/// into the config; in zebra mode (the default), leave the config pointing at zebrad. The
/// returned supervisor must be kept alive for the daemon's lifetime; killing/pausing it is the
/// light-mode analog of pausing zebrad.
pub async fn attach_backend(
    cfg: &mut ZecdConfig,
    zebrad_rpc_port: u16,
) -> Result<Option<Lightwalletd>> {
    if !zecd_backend_is_lwd() {
        return Ok(None);
    }
    let bin = resolve_bin("LIGHTWALLETD_BIN").ok_or_else(|| {
        anyhow::anyhow!(
            "ZECD_REGTEST_BACKEND=lwd needs $LIGHTWALLETD_BIN (the lightwalletd binary)"
        )
    })?;
    let lwd = Lightwalletd::start(&bin, zebrad_rpc_port).await?;
    cfg.lightwalletd_grpc_port = Some(lwd.grpc_port);
    Ok(Some(lwd))
}

// =============================== funder (a released zecd) ===============================

/// A valid 24-word BIP-39 test mnemonic (the canonical all-zero-entropy vector). Regtest only - it
/// controls throwaway coinbase funds, never anything of value.
const FUNDER_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon art";

/// The funder wallet's birthday. Height 2 is the lowest usable value: `zecd init --restore`
/// anchors the wallet on the tree state at `birthday - 1`, and genesis has none.
const FUNDER_BIRTHDAY: u32 = 2;

/// Derive the funder's transparent address at an explicit external `index` **offline** (`zecd
/// derive-address`): no chain, no wallet database, no daemon - which is what lets zebra mine to
/// the funder from genesis, with no seed blocks and no miner-swap restart.
///
/// Runs the **built** zecd (`zecd_bin`), not [`funder_bin`]: derivation is deterministic BIP-44
/// math, identical across versions, and the pinned release playing the funder may predate the
/// subcommand. [`start_funded_chain`] asserts the funder daemon agrees with this derivation once
/// its wallet exists.
///
/// Two indices matter. **Index 0** is the miner address: librustzcash exposes it at account
/// creation, so the funder's wallet credits coinbase mined there from the moment it exists -
/// without ever having to issue it. **Index 1** is what the fresh wallet's first
/// `getnewaddress "" "transparent"` issues (index 0 being already exposed, the issuance frontier
/// starts past it), which is what makes the daemon-vs-offline derivation check possible.
pub fn derive_funder_transparent_address(index: u32) -> Result<String> {
    let addr = derive_address_offline(FUNDER_MNEMONIC, "transparent", index)?;
    anyhow::ensure!(
        addr.starts_with("tm"),
        "derive-address printed {addr:?}, not a regtest t-address"
    );
    Ok(addr)
}

/// Derive a wallet address **offline** from `mnemonic` - no chain, no wallet database, no daemon -
/// via `zecd derive-address`. `address_type` takes `getnewaddress`'s `address_type` syntax
/// (`transparent`, `orchard`, `sapling,orchard`, ...) and `index` is the diversifier index (a
/// BIP-44 external child index for `transparent`).
///
/// This is what lets a test point zebra's `miner_address` at a wallet that does not exist yet, so
/// the chain is already in its final shape before the daemon ever scans a block. The alternative -
/// start the daemon, ask it for an address, then restart zebra to mine there - hands the daemon a
/// chain that is about to be rewound underneath it: zebra's non-finalized-state backup is written
/// asynchronously, so the restart drops the very blocks the daemon just scanned, and a young
/// wallet cannot rewind below its own birthday checkpoint.
pub fn derive_address_offline(mnemonic: &str, address_type: &str, index: u32) -> Result<String> {
    let out = Command::new(zecd_bin())
        // `--conf /dev/null` bypasses any zecd.toml a default datadir might hold: this derivation
        // has no deployment context, so nothing but the network flag may influence it.
        .args([
            "--conf",
            "/dev/null",
            "--regtest",
            "derive-address",
            "--mnemonic",
            "--address-type",
            address_type,
            "--index",
            &index.to_string(),
        ])
        .env("ZECD_MNEMONIC", mnemonic)
        .stdin(Stdio::null())
        .output()
        .context("spawn zecd derive-address")?;
    if !out.status.success() {
        bail!(
            "zecd derive-address failed ({}):\n{}",
            out.status,
            tail(&String::from_utf8_lossy(&out.stderr), 30)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// One provisioned view wallet: independent key material the monitoring daemon is given a
/// *viewing* key for, plus an address to pay it at.
///
/// This is the fleet's real deployment shape - the spending wallets live somewhere else (a cold
/// signer, another daemon) and the monitor only ever holds viewing keys - so the harness mints
/// them the same way: a throwaway zecd wallet the fleet daemon never sees, of which only the UFVK
/// crosses over.
#[derive(Clone, Debug)]
pub struct ViewWallet {
    pub name: String,
    pub ufvk: String,
    /// A shielded address of this wallet, for the funder to pay.
    pub address: String,
    pub mnemonic: String,
}

/// Mint `count` independent view wallets, concurrently.
///
/// Each is a real `zecd init` in its own throwaway datadir (zecd allows one spending wallet per
/// datadir, so they cannot share one), from which only the mnemonic is kept; the UFVK and a
/// receiving address are then derived **offline** with `derive-address --json`, which is the same
/// path an operator provisioning a fleet from a cold seed would take.
///
/// The inits need a reachable upstream (an account birthday is anchored on the tree state below
/// it), hence `zebra_rpc_port`. They are spawned concurrently because the wall clock here is
/// process startup, not work.
pub async fn provision_view_wallets(
    zebra_rpc_port: u16,
    count: usize,
    birthday: u32,
) -> Result<Vec<ViewWallet>> {
    let mut tasks = Vec::with_capacity(count);
    for index in 0..count {
        tasks.push(tokio::task::spawn_blocking(move || {
            mint_view_wallet(zebra_rpc_port, index, birthday)
        }));
    }
    let mut wallets = Vec::with_capacity(count);
    for task in tasks {
        wallets.push(task.await.context("provisioning task panicked")??);
    }
    Ok(wallets)
}

/// Mint one view wallet: `zecd init` in a throwaway datadir for the mnemonic, then offline
/// derivation for the viewing key and an address.
fn mint_view_wallet(zebra_rpc_port: u16, index: usize, birthday: u32) -> Result<ViewWallet> {
    let dir = tempfile::tempdir().context("create provisioning datadir")?;
    std::fs::write(
        dir.path().join("zecd.toml"),
        format!(
            "network = \"regtest\"\ndatadir = \"{datadir}\"\ndefault_wallet = \"default\"\n\n\
             [wallets.default]\ndir = \"{datadir}/default\"\n\n\
             [backend]\nserver = \"zebra://127.0.0.1:{zebra_rpc_port}\"\nconnect_timeout_secs = 5\n",
            datadir = dir.path().display()
        ),
    )
    .context("write provisioning zecd.toml")?;

    let out = Command::new(zecd_bin())
        .args([
            "--datadir",
            dir.path().to_str().unwrap(),
            "--regtest",
            "init",
            "--wallet",
            "default",
            "--birthday",
            &birthday.to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .context("spawn zecd init for a view wallet")?;
    if !out.status.success() {
        bail!(
            "zecd init for view wallet {index} failed ({}):\n{}",
            out.status,
            tail(&String::from_utf8_lossy(&out.stderr), 30)
        );
    }
    // `zecd init` prints the generated mnemonic - and nothing else - on stdout.
    let mnemonic = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if mnemonic.is_empty() {
        bail!("zecd init printed no mnemonic for view wallet {index}");
    }

    // Offline from here: the UFVK and an address, straight out of `derive-address --json`.
    let derived = derive_json_offline(&mnemonic)?;
    let ufvk = derived["ufvk"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("derive-address --json printed no ufvk"))?
        .to_string();
    let address = derived["addresses"][0]["address"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("derive-address --json printed no address"))?
        .to_string();
    Ok(ViewWallet {
        name: format!("view-{index:04}"),
        ufvk,
        address,
        mnemonic,
    })
}

/// `zecd derive-address --mnemonic --json` for an Orchard receiver at index 0, offline.
///
/// Orchard on purpose: every diversifier index has a valid Orchard receiver, while a UA that also
/// requires Sapling does not - index 0 simply has no address for about half of all seeds (the
/// default-address gotcha), which would make provisioning fail at random.
fn derive_json_offline(mnemonic: &str) -> Result<Value> {
    let out = Command::new(zecd_bin())
        .args([
            "--conf",
            "/dev/null",
            "--regtest",
            "derive-address",
            "--mnemonic",
            "--address-type",
            "orchard",
            "--index",
            "0",
            "--json",
        ])
        .env("ZECD_MNEMONIC", mnemonic)
        .stdin(Stdio::null())
        .output()
        .context("spawn zecd derive-address --json")?;
    if !out.status.success() {
        bail!(
            "zecd derive-address --json failed ({}):\n{}",
            out.status,
            tail(&String::from_utf8_lossy(&out.stderr), 30)
        );
    }
    serde_json::from_slice(&out.stdout).context("parse derive-address --json output")
}

/// Coinbase blocks the funder gets to actually spend. Every block mined once zebra points at the
/// funder pays it, so what really matters is how many are *mature* when we shield:
/// `FUNDER_COINBASES + MATURITY_TAIL - `[`COINBASE_MATURITY`] `= 30`. That has to stay under
/// `z_shieldcoinbase`'s default 50-UTXO limit, and to be worth more than any test spends (a
/// regtest coinbase is several ZEC; the whole tier spends a handful).
pub const FUNDER_COINBASES: u32 = 20;
/// Zcash's transparent-coinbase maturity: a coinbase output is unspendable until this many blocks
/// deep. `z_shieldcoinbase` filters immature UTXOs itself, so the funder may hold them - unlike the
/// old lightwalletd-backed funder, which had to be kept clear of them entirely.
pub const COINBASE_MATURITY: u32 = 100;
/// Blocks mined after the funder's coinbases so they clear [`COINBASE_MATURITY`], with slack.
pub const MATURITY_TAIL: u32 = COINBASE_MATURITY + 10;
/// Blocks mined after the shielding transaction confirms, so its note is comfortably spendable.
/// The funder runs at a confirmation depth of 1 (see [`write_funder_toml`]), so this is generous.
pub const SHIELD_CONFIRMATIONS: u32 = 6;
/// How many coinbase UTXOs one `z_shieldcoinbase` sweeps. Deliberately well under both zcashd's
/// default of 50 and the ~30 the funder has mature: a regtest coinbase is worth several ZEC, so ten
/// is far more than the whole tier spends, and a small input count keeps the shielding transaction
/// ordinary rather than the largest one the node will ever be asked to mine.
const SHIELD_UTXO_LIMIT: u32 = 10;
/// Upper bound on the blocks [`Funder::wait_until_mined`] will mine waiting for a transaction.
const MINE_UNTIL_CONFIRMED_BLOCKS: u32 = 20;

/// Locate the `zecd` binary that plays the **funder**: `$ZECD_FUNDER_BIN` when set (CI extracts it
/// from a digest-pinned `ghcr.io/zecrocks/zecd` release image), else the built binary.
///
/// Running a *released* zecd as the funder keeps the two sides of every funded test independent: a
/// regression on this branch cannot mask itself by being present in both the wallet under test and
/// the wallet paying it. It also makes the funded tier cross-version coverage - the last release
/// funds HEAD - which is the shape a real deployment upgrades through. Falling back to the built
/// binary keeps a bare `cargo test` working with no extra setup.
pub fn funder_bin() -> PathBuf {
    resolve_bin("ZECD_FUNDER_BIN").unwrap_or_else(zecd_bin)
}

/// A funding wallet: a second `zecd` daemon that owns the regtest chain's coinbase.
///
/// Regtest can't mine a coinbase straight into a shielded note the wallet under test would see, so
/// this is how funds get in: zebra mines transparent coinbase to the funder's t-address, it matures
/// (100 blocks), the funder sweeps it into a shielded note with `z_shieldcoinbase`, and then pays
/// the wallet under test. The funder talks straight to zebrad's JSON-RPC, so **funding needs no
/// lightwalletd** - the only reason the suite still builds one is the zecd-under-test's light mode.
///
/// Bring-up: the funder's t-address is derived **offline** (`zecd derive-address`, see
/// [`derive_funder_transparent_address`]), so zebra mines to the funder from its very first
/// block and the wallet is created afterwards, against the already-grown chain:
///
/// ```text
/// let taddr = derive_funder_transparent_address(0)     // offline, before any chain exists
/// Zebrad::start_with_miner(node_bin, &taddr)
/// zebrad.generate_blocks(FUNDER_COINBASES + MATURITY)
/// let funder = Funder::init(zebrad.rpc_port)           // birthday 2, chain already live
/// funder.sync(&zebrad); let txid = funder.shield(); funder.wait_until_mined(&zebrad, &txid)
/// funder.send(target, zatoshis)
/// ```
///
/// No restart, so zebra's asynchronous non-finalized-state backup (which can drop just-mined
/// blocks across a restart) never comes into play. [`start_funded_chain`] is that whole sequence
/// in one call; every funded e2e opens with it.
pub struct Funder {
    child: Child,
    base_url: String,
    user: String,
    password: String,
    http: reqwest::Client,
    /// The wallet's own **Orchard-only** unified address: the `z_sendmany` source and the
    /// `z_shieldcoinbase` destination, so the funder's own funds stay in one pool.
    source_ua: String,
    /// A **multi-receiver** (Sapling + Orchard) unified address, which is what tests pay. Handing
    /// out more than one receiver keeps the outgoing-history reduction under test: zecd records the
    /// single receiver it actually paid, so a payee whose address carries only one receiver would
    /// make that reduction a no-op and the assertion vacuous.
    pay_to_ua: String,
    /// The wallet's first **issued** external transparent address (index 1 - index 0 is exposed
    /// at account creation and serves as the miner address; see
    /// [`derive_funder_transparent_address`]). Tests use it as an external transparent
    /// counterparty.
    taddr: String,
    _dir: tempfile::TempDir,
}

impl Funder {
    /// Initialise the funding wallet from [`FUNDER_MNEMONIC`] against a live regtest chain and
    /// bring its daemon up. The chain must already hold a block at `FUNDER_BIRTHDAY - 1` (init
    /// anchors the account on that tree state).
    pub async fn init(zebra_rpc_port: u16) -> Result<Funder> {
        Self::init_with_bin(&funder_bin(), zebra_rpc_port).await
    }

    /// Initialise the funding wallet using an explicit `zecd` binary rather than [`funder_bin`].
    /// Used by upgrade tests (e.g. `regtest_nu8`) whose consensus rules postdate the pinned
    /// `ZECD_FUNDER_IMAGE` release and therefore need the built `zecd` binary to fund the chain.
    pub async fn init_with_bin(bin: &Path, zebra_rpc_port: u16) -> Result<Funder> {
        if !bin.exists() {
            bail!(
                "funder zecd binary not found at {} - build it first \
                 (cargo build --release --bin zecd) or set $ZECD_FUNDER_BIN",
                bin.display()
            );
        }
        let dir = tempfile::tempdir().context("create funder dir")?;
        let cfg = FunderConfig {
            zebra_rpc_port,
            rpc_port: pick_port()?,
            health_port: pick_port()?,
            user: "funder",
            password: "funder",
        };

        write_funder_toml(dir.path(), &cfg)?;
        // The funder runs a *pinned older release*, so the invariant on `write_funder_toml` -
        // only long-stable keys, because a knob added on this branch would be an unknown field
        // to that release - is exactly the "valid for one build, refused by another" case
        // `config check` exists for. Ask the funder's own binary whether it accepts the file,
        // which turns a violation into a named unknown key instead of the opaque daemon startup
        // timeout every funded test would otherwise report.
        assert_funder_config_check_passes(bin, dir.path())?;
        funder_init_with_retry(bin, dir.path(), &cfg).await?;

        // Discard the daemon's logs unless ZECD_STDERR asks for them, exactly like `Zecd::start`
        // (both then interleave into the test output under `--nocapture`, each line tagged with
        // its instance so concurrent daemons stay distinguishable).
        let (out, err) = zecd_daemon_stdio();
        let mut child = Command::new(bin)
            .args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                "run",
            ])
            .stdout(out)
            .stderr(err)
            .spawn()
            .context("spawn funder zecd daemon")?;
        forward_daemon_logs(&format!("funder:{}", cfg.rpc_port), &mut child);

        let mut funder = Funder {
            child,
            base_url: format!("http://127.0.0.1:{}/", cfg.rpc_port),
            user: cfg.user.to_string(),
            password: cfg.password.to_string(),
            http: reqwest::Client::new(),
            source_ua: String::new(),
            pay_to_ua: String::new(),
            taddr: String::new(),
            _dir: dir,
        };
        funder.wait_until_rpc_up().await?;

        // Resolve the addresses once. The transparent one is the wallet's first external index (a
        // fresh wallet, so the issuance frontier hasn't moved), which is what zebra will mine to;
        // the Orchard-only unified address is the funder's own source, and the Sapling+Orchard one
        // is what tests pay.
        funder.taddr = funder
            .call("getnewaddress", json!(["", "transparent"]))
            .await
            .context("funder getnewaddress transparent")?
            .as_str()
            .ok_or_else(|| anyhow!("funder getnewaddress transparent did not return a string"))?
            .to_string();
        funder.source_ua = funder
            .call("getnewaddress", json!([]))
            .await
            .context("funder getnewaddress")?
            .as_str()
            .ok_or_else(|| anyhow!("funder getnewaddress did not return a string"))?
            .to_string();
        funder.pay_to_ua = funder
            .call("getnewaddress", json!(["", "sapling,orchard"]))
            .await
            .context("funder getnewaddress (multi-receiver)")?
            .as_str()
            .ok_or_else(|| anyhow!("funder getnewaddress did not return a string"))?
            .to_string();
        Ok(funder)
    }

    /// Bring up a funder daemon on a **copy** of an existing datadir, skipping `init` and the
    /// chain work that produced its balance: the restore half of the chain snapshot. The
    /// addresses are passed in rather than re-issued, because re-issuing would move the wallet's
    /// state - a fresh `getnewaddress "" "transparent"` would hand out index 2 (index 1 having
    /// been issued and funded before the snapshot was taken), and shielded diversifiers are
    /// clock-derived, so they would not reproduce either.
    pub async fn attach(
        zebra_rpc_port: u16,
        datadir_src: &Path,
        source_ua: String,
        pay_to_ua: String,
        taddr: String,
    ) -> Result<Funder> {
        let bin = funder_bin();
        if !bin.exists() {
            bail!(
                "funder zecd binary not found at {} - build it first \
                 (cargo build --release --bin zecd) or set $ZECD_FUNDER_BIN",
                bin.display()
            );
        }
        let dir = tempfile::tempdir().context("create funder dir")?;
        copy_dir_all(datadir_src, dir.path())
            .with_context(|| format!("copy funder datadir from {}", datadir_src.display()))?;
        let cfg = FunderConfig {
            zebra_rpc_port,
            rpc_port: pick_port()?,
            health_port: pick_port()?,
            user: "funder",
            password: "funder",
        };
        // Overwrite the snapshot's config: its ports belong to the stack that built it.
        write_funder_toml(dir.path(), &cfg)?;
        assert_funder_config_check_passes(&bin, dir.path())?;

        let (out, err) = zecd_daemon_stdio();
        let mut child = Command::new(&bin)
            .args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                "run",
            ])
            .stdout(out)
            .stderr(err)
            .spawn()
            .context("spawn funder zecd daemon")?;
        forward_daemon_logs(&format!("funder:{}", cfg.rpc_port), &mut child);

        let mut funder = Funder {
            child,
            base_url: format!("http://127.0.0.1:{}/", cfg.rpc_port),
            user: cfg.user.to_string(),
            password: cfg.password.to_string(),
            http: reqwest::Client::new(),
            source_ua,
            pay_to_ua,
            taddr,
            _dir: dir,
        };
        funder.wait_until_rpc_up().await?;
        Ok(funder)
    }

    /// Stop the funder daemon and wait for it to exit, so SQLite checkpoints its write-ahead log
    /// before the datadir is archived. Snapshotting a wallet database without its `-wal` would
    /// silently roll it back to the last checkpoint.
    async fn stop_gracefully(&mut self) {
        let _ = self.call("stop", json!([])).await;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
    }

    /// The funder's data directory - the half of this instance worth snapshotting.
    pub fn datadir(&self) -> &Path {
        self._dir.path()
    }

    /// The funder's own Orchard-only unified address (its `z_sendmany` source).
    pub fn source_address(&self) -> &str {
        &self.source_ua
    }

    /// The funder's first issued transparent address - a wallet-owned t-address tests pay when
    /// they need an external transparent counterparty. (Not the miner address; that is index 0,
    /// derived offline by [`start_funded_chain`] before this wallet existed.)
    pub fn transparent_address(&self) -> &str {
        &self.taddr
    }

    /// The funder's unified address: what tests pay when they send funds back. Carries **both** a
    /// Sapling and an Orchard receiver, so a payer's history has a reduction to actually perform.
    pub fn unified_address(&self) -> &str {
        &self.pay_to_ua
    }

    /// Wait until the funder has scanned up to `zebrad`'s current tip, so a balance or a send
    /// reflects everything mined so far. (zecd syncs continuously in the background, so unlike a
    /// CLI wallet there is nothing to drive here - only to wait for.)
    ///
    /// This polls `getblockchaininfo` rather than calling `waitforblockheight`: the funder is a
    /// pinned released binary, and the wait RPCs postdate every release it may be. Keep it that
    /// way until the pin moves past them.
    pub async fn sync(&self, zebrad: &Zebrad) -> Result<()> {
        let target = zebrad
            .rpc("getblockcount", json!([]))
            .await
            .context("funder sync: read zebra tip")?
            .as_u64()
            .ok_or_else(|| anyhow!("zebra getblockcount did not return a number"))?;
        let timeout = Duration::from_secs(300);
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(info) = self.call("getblockchaininfo", json!([])).await {
                if info.get("blocks").and_then(|b| b.as_u64()).unwrap_or(0) >= target {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                bail!("funder did not sync to height {target} within {timeout:?}");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Sweep [`SHIELD_UTXO_LIMIT`] of the funder's mature transparent coinbase into one shielded
    /// note (`z_shieldcoinbase "*" <own UA>`), returning the transaction id so the caller can wait
    /// for it to mine.
    ///
    /// The result is a *single* note with no change, so the caller must confirm it before the
    /// funder can spend it - [`start_funded_chain`] does that.
    pub async fn shield(&self) -> Result<String> {
        let res = self
            .call(
                "z_shieldcoinbase",
                json!(["*", self.source_ua, null, SHIELD_UTXO_LIMIT]),
            )
            .await
            .context("funder z_shieldcoinbase")?;
        let shielded = res
            .get("shieldingUTXOs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if shielded == 0 {
            bail!(
                "funder z_shieldcoinbase selected no coinbase UTXOs - the chain has not matured \
                 100 blocks past the funder's coinbases, or the funder has not scanned them yet: \
                 {res}"
            );
        }
        let opid = res
            .get("opid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("z_shieldcoinbase returned no opid: {res}"))?
            .to_string();
        let result = self.await_opid(&opid, Duration::from_secs(600)).await?;
        result["txid"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("z_shieldcoinbase operation carried no txid: {result}"))
    }

    /// Mine until `txid` has at least one confirmation, one block at a time.
    ///
    /// Mining a run of blocks in a single `generate` call makes the node's mempool see the tip jump
    /// by more than one block, which resets it ("switched best chain, skipped blocks") and can drop
    /// a transaction that was accepted moments earlier - so a broadcast is not enough on its own,
    /// and neither is mining a fixed number of blocks and hoping. Confirming block by block also
    /// turns "the funder ended up with no money" into an error that names the transaction that
    /// never mined.
    pub async fn wait_until_mined(&self, zebrad: &Zebrad, txid: &str) -> Result<()> {
        for _ in 0..MINE_UNTIL_CONFIRMED_BLOCKS {
            zebrad.generate_blocks(1).await.context("mine one block")?;
            self.sync(zebrad).await?;
            let tx = self.call("gettransaction", json!([txid])).await;
            if let Ok(tx) = tx {
                if tx
                    .get("confirmations")
                    .and_then(|c| c.as_i64())
                    .unwrap_or(0)
                    >= 1
                {
                    return Ok(());
                }
            }
        }
        let mempool = self
            .call("getmempoolinfo", json!([]))
            .await
            .unwrap_or(Value::Null);
        bail!(
            "funder transaction {txid} did not mine within \
             {MINE_UNTIL_CONFIRMED_BLOCKS} blocks (node mempool: {mempool})"
        )
    }

    /// The funder's spendable balance in zatoshis, as `z_sendmany` would see it.
    async fn spendable_zats(&self) -> Result<u64> {
        let bal = self
            .call("getbalance", json!([]))
            .await
            .context("funder getbalance")?;
        let zec: f64 = bal
            .as_f64()
            .ok_or_else(|| anyhow!("funder getbalance did not return a number: {bal}"))?;
        Ok((zec * 1e8).round() as u64)
    }

    /// Send `zatoshis` to `to_address` (any address type: unified, Sapling, or a bare t-address).
    /// Waits for the transaction to be broadcast, not for it to mine.
    pub async fn send(&self, to_address: &str, zatoshis: u64) -> Result<()> {
        self.send_with_memo(to_address, zatoshis, None).await
    }

    /// Send `zatoshis` to `to_address`, optionally attaching a ZIP-302 **text** memo (hex-encoded
    /// here, since `z_sendmany` takes memos as hex). Used to exercise the recipient's receive-memo
    /// path: it must surface the memo on the received output.
    pub async fn send_with_memo(
        &self,
        to_address: &str,
        zatoshis: u64,
        memo: Option<&str>,
    ) -> Result<()> {
        let mut output = json!({ "address": to_address, "amount": zec_str(zatoshis) });
        if let Some(text) = memo {
            output["memo"] = json!(hex_encode(text.as_bytes()));
        }
        let opid = self
            .call("z_sendmany", json!([self.source_ua, [output]]))
            .await
            .with_context(|| format!("funder z_sendmany {zatoshis} zat to {to_address}"))?
            .as_str()
            .ok_or_else(|| anyhow!("z_sendmany did not return an opid"))?
            .to_string();
        self.await_opid(&opid, Duration::from_secs(600))
            .await
            .map(|_| ())
    }

    /// Pay many recipients in ONE `z_sendmany` (each `(address, zatoshis)`; addresses must be
    /// distinct - z_sendmany rejects duplicate recipients). This is the cheap way to fragment a
    /// wallet under test: fan-out proofs run on the funder, and the recipient's own notes are
    /// never spent building the fixture (its selection can't cannibalize the fragments the way
    /// self-send rounds do). Callers batching multiple rounds must confirm the funder's change
    /// between rounds (mine + [`Funder::sync`]), and must stay under the funder's per-send
    /// Orchard action cap (a released zecd's default is 50, so at most ~45 shielded outputs
    /// per call once change splits are counted).
    pub async fn send_many(&self, outputs: &[(String, u64)]) -> Result<()> {
        let amounts: Vec<Value> = outputs
            .iter()
            .map(|(addr, zats)| json!({ "address": addr, "amount": zec_str(*zats) }))
            .collect();
        let opid = self
            .call("z_sendmany", json!([self.source_ua, amounts]))
            .await
            .with_context(|| format!("funder z_sendmany with {} outputs", outputs.len()))?
            .as_str()
            .ok_or_else(|| anyhow!("z_sendmany did not return an opid"))?
            .to_string();
        self.await_opid(&opid, Duration::from_secs(600))
            .await
            .map(|_| ())
    }

    /// Drive an async operation (`z_sendmany` / `z_shieldcoinbase`) to completion and return its
    /// `result` object, failing with the operation's own error so a funding failure names its cause
    /// rather than surfacing later as an unexplained zero balance. Polls the **destructive**
    /// `z_getoperationresult`, which only ever reports a finished operation - so a returned entry
    /// is always terminal.
    ///
    /// A poll loop rather than `z_waitforoperation`, deliberately: the funder is a pinned released
    /// binary and that RPC postdates every release it may be. The zecd *under test* is HEAD, so
    /// tests waiting on their own daemon's operations should use `z_waitforoperation` instead.
    async fn await_opid(&self, opid: &str, timeout: Duration) -> Result<Value> {
        let deadline = Instant::now() + timeout;
        loop {
            let res = self
                .call("z_getoperationresult", json!([[opid]]))
                .await
                .context("funder z_getoperationresult")?;
            if let Some(entry) = res.as_array().and_then(|a| a.first()) {
                if entry.get("status").and_then(|s| s.as_str()) != Some("success") {
                    bail!("funder operation {opid} failed: {entry}");
                }
                return Ok(entry.get("result").cloned().unwrap_or(Value::Null));
            }
            if Instant::now() >= deadline {
                bail!("funder operation {opid} did not finish within {timeout:?}");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        zecd_rpc_call(
            &self.http,
            self.base_url.clone(),
            &self.user,
            &self.password,
            method,
            params,
        )
        .await
        .map_err(|e| anyhow!("funder {method}: {e}"))
    }

    async fn wait_until_rpc_up(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                bail!(
                    "funder zecd exited during startup ({status}); \
                     set ZECD_STDERR=1 to capture its logs"
                );
            }
            if self.call("uptime", json!([])).await.is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("funder zecd RPC did not come up within 60s");
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}

impl Drop for Funder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Bring up a regtest chain whose [`Funder`] holds spendable shielded funds - the opening move of
/// every funded e2e, in one call.
///
/// Returns the running node and the funded wallet. The funder's t-address is derived offline
/// before the node exists, so zebra mines to the funder from genesis: no seed blocks to a
/// throwaway address, no miner-swap restart, and no recovery logic for a restart dropping
/// just-mined blocks. From the first block on **every mined block pays the funder**, which is
/// harmless - `z_shieldcoinbase` filters immature coinbase itself, so accruing more never breaks
/// the shield.
pub async fn start_funded_chain_live(node_bin: &Path) -> Result<(Zebrad, Funder)> {
    start_funded_chain_live_at(node_bin, NU6_3_ACTIVATION_HEIGHT).await
}

/// [`start_funded_chain_live`] on a chain that activates NU6.3 at `nu6_3_height` instead of
/// [`NU6_3_ACTIVATION_HEIGHT`].
///
/// With a height past the bring-up (which ends near block 140), the funder's shielded coinbase is
/// a **legacy Orchard** note rather than an ironwood one, and so is anything it pays before the
/// chain reaches that height: the only way to hold Orchard-pool value when NU6.3 activates, which
/// every wallet funded before mainnet's activation does. zecd and the funder must be given the
/// same height through `ZECD_REGTEST_NU63_HEIGHT`, or their consensus diverges from the node's.
/// Always a live bring-up: the chain snapshot is built at the standard height.
pub async fn start_funded_chain_live_at(
    node_bin: &Path,
    nu6_3_height: u32,
) -> Result<(Zebrad, Funder)> {
    start_funded_chain_live_with_schedule(
        node_bin,
        &funder_bin(),
        nu6_3_height,
        regtest_nu7_height(),
        regtest_nu8_height(),
    )
    .await
}

/// [`start_funded_chain_live`] with explicit node upgrade heights and an explicit funder binary.
/// Used by upgrade-boundary tests (such as `regtest_nu8`) that need the built `zecd` binary as
/// funder and a custom activation height (e.g. NU8 activating after the funded bring-up so a
/// pre-NU8 Sapling note can be received and then drained post-NU8).
pub async fn start_funded_chain_live_with_schedule(
    node_bin: &Path,
    funder_bin: &Path,
    nu6_3_height: u32,
    nu7_height: Option<u32>,
    nu8_height: Option<u32>,
) -> Result<(Zebrad, Funder)> {
    // Mine to index 0: exposed at account creation, so the funder's wallet will credit these
    // coinbases without ever issuing the address. (Its first *issued* address is index 1.)
    let miner_taddr = derive_funder_transparent_address(0)
        .context("derive the funder's miner address offline")?;
    let zebrad =
        Zebrad::start_scheduled(node_bin, &miner_taddr, nu6_3_height, nu7_height, nu8_height)
            .await
            .context("start the regtest node mining to the funder")?;
    zebrad
        .generate_blocks(FUNDER_COINBASES + MATURITY_TAIL)
        .await
        .context("mine and mature the funder's coinbases")?;

    let funder = Funder::init_with_bin(funder_bin, zebrad.rpc_port)
        .await
        .context("initialise the funding wallet")?;
    // Cross-version derivation check: the daemon (possibly a pinned older release) and the built
    // binary's offline derive-address must agree on the same mnemonic's addresses, or the
    // coinbase the node has been mining belongs to nobody. The daemon's first issued address is
    // index 1 - account creation already exposed index 0, so a fresh wallet's issuance frontier
    // starts past it (the same fact that makes index 0 safe to mine to above). If this fires,
    // either a derivation path changed across versions or librustzcash stopped exposing index 0
    // at creation; both need eyes, not a workaround.
    let expected_issued = derive_funder_transparent_address(1)
        .context("derive the funder's expected first issued address offline")?;
    anyhow::ensure!(
        funder.transparent_address() == expected_issued,
        "the funder daemon issued {} as its first transparent address, but offline \
         derive-address puts index 1 at {expected_issued} (and mined-to index 0 at {miner_taddr})",
        funder.transparent_address()
    );
    funder
        .sync(&zebrad)
        .await
        .context("funder sync (coinbase)")?;
    let shield_txid = funder
        .shield()
        .await
        .context("shield the funder's coinbase")?;
    funder
        .wait_until_mined(&zebrad, &shield_txid)
        .await
        .context("confirm the funder's shielding transaction")?;
    zebrad
        .generate_blocks(SHIELD_CONFIRMATIONS)
        .await
        .context("age the funder's shielded note")?;
    funder
        .sync(&zebrad)
        .await
        .context("funder sync (shielded)")?;

    // Fail here rather than in whichever test first tries to be paid: a funder with no spendable
    // balance surfaces downstream as an opaque -6 on a send, minutes and one indirection away from
    // whatever actually went wrong.
    anyhow::ensure!(
        funder.spendable_zats().await? > 0,
        "the funder shielded its coinbase in {shield_txid} but has no spendable balance"
    );
    Ok((zebrad, funder))
}

/// How long to let zebra's non-finalized state backup task run before stopping the node for a
/// snapshot. Its own rate limit is `MIN_DURATION_BETWEEN_BACKUP_UPDATES` (5s); this adds margin.
const NON_FINALIZED_BACKUP_GRACE: Duration = Duration::from_secs(9);

/// Path to a prebuilt chain snapshot, from `ZECD_REGTEST_CHAIN_SNAPSHOT`. Unset (the default, and
/// what a local `cargo test` sees) means every funded binary builds its own chain, exactly as
/// before.
const CHAIN_SNAPSHOT_ENV: &str = "ZECD_REGTEST_CHAIN_SNAPSHOT";

fn chain_snapshot_path() -> Option<PathBuf> {
    std::env::var(CHAIN_SNAPSHOT_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
}

/// Bring up a regtest chain whose funder already holds a spendable shielded balance.
///
/// Every funded binary starts here, and building that state live is expensive and identical
/// every time: mine `FUNDER_COINBASES + MATURITY_TAIL` blocks (the 100-block coinbase maturity is
/// consensus, so it cannot be shortened), start the funder, shield its coinbase (a proof), and
/// age the note. Measured at ~89s per binary, paid by 12 of them on the zebra leg.
///
/// So if `ZECD_REGTEST_CHAIN_SNAPSHOT` names a snapshot built by the `build-chain-snapshot`
/// binary, restore from it instead. **Failure to restore is never fatal**: a stale, truncated or
/// wrong-version snapshot logs a warning and falls back to the live bring-up, so the worst a bad
/// snapshot costs is the time it was meant to save. That matters more than it looks - a snapshot
/// that silently changed what the funded tier runs on would be far worse than a slow one.
pub async fn start_funded_chain(node_bin: &Path) -> Result<(Zebrad, Funder)> {
    if let Some(src) = chain_snapshot_path() {
        if src.join("meta.json").is_file() {
            match restore_chain_snapshot(node_bin, &src).await {
                Ok(pair) => return Ok(pair),
                Err(e) => eprintln!(
                    "WARN chain snapshot at {} is unusable, falling back to a live bring-up: {e:#}",
                    src.display()
                ),
            }
        } else {
            eprintln!(
                "WARN {CHAIN_SNAPSHOT_ENV}={} holds no meta.json; falling back to a live bring-up",
                src.display()
            );
        }
    }
    start_funded_chain_live(node_bin).await
}

/// Archive a funded chain so other stacks can restore it. Stops both daemons first - see
/// [`Zebrad::stop_gracefully`] and [`Funder::stop_gracefully`] for why a kill would corrupt what
/// we are about to copy - and consumes them, since neither is usable afterwards.
pub async fn save_chain_snapshot(
    node_bin: &Path,
    mut zebrad: Zebrad,
    mut funder: Funder,
    dest: &Path,
) -> Result<()> {
    // Deliberately NOT the running node's tip. zebra keeps recent blocks in its non-finalized
    // state and writes them out asynchronously, so the height on disk trails the height the RPC
    // reports and a stop can drop the difference - the same hazard `restart_with_miner`
    // documents. Recording the live tip produced a snapshot claiming 137 whose state came back
    // at 131, which every restore then correctly rejected: 13 fallbacks, a green run, and a
    // snapshot that had never once been used. So the tip is left unset here and filled in below
    // from a real restore of the finished archive.
    let meta = json!({
        "tip": 0,
        "source_ua": funder.source_address(),
        "pay_to_ua": funder.unified_address(),
        "taddr": funder.transparent_address(),
        "miner_taddr": derive_funder_transparent_address(0)
            .context("re-derive the funder's miner address")?,
    });

    // Order matters: the funder talks to zebra, so stop it first.
    funder.stop_gracefully().await;

    // Give zebra's non-finalized state backup task time to run before stopping the node.
    //
    // zebra keeps recent blocks in memory and persists them from a *rate-limited* background loop
    // (`zebra-state/src/service/non_finalized_state/backup.rs`: it joins the state-changed signal
    // with a `MIN_DURATION_BETWEEN_BACKUP_UPDATES` sleep, 5s at the time of writing). There is no
    // flush on shutdown - the task simply logs "is Zebra shutting down?" and exits - and no RPC
    // that forces one. So blocks mined inside that window are lost on the stop, which is what
    // cost the first snapshot its last 6 blocks (recorded 137, restored 131).
    //
    // Waiting out the window is the difference between archiving the chain that was built and
    // archiving most of it. It is a timing constant in someone else's crate, though, so it is
    // belt and braces only: the restore verification below records the height that actually
    // survived, so a changed constant costs a few blocks, never a broken snapshot.
    tokio::time::sleep(NON_FINALIZED_BACKUP_GRACE).await;
    zebrad.stop_gracefully().await;

    if dest.exists() {
        std::fs::remove_dir_all(dest).with_context(|| format!("clear {}", dest.display()))?;
    }
    std::fs::create_dir_all(dest).with_context(|| format!("create {}", dest.display()))?;
    copy_dir_all(&zebrad.state_dir(), &dest.join("zebra-state")).context("archive chain state")?;
    copy_dir_all(funder.datadir(), &dest.join("funder-datadir")).context("archive funder")?;
    std::fs::write(dest.join("meta.json"), serde_json::to_vec_pretty(&meta)?)
        .context("write snapshot meta.json")?;

    // Restore what was just written, exactly as a test binary will, and record the height that
    // survived. Two things fall out of doing this here rather than trusting the archive:
    // the recorded tip is by construction one a restore can reach, and a snapshot that cannot be
    // restored at all fails *this* step loudly instead of turning into a silent fallback in every
    // funded binary. The funder is re-attached and its balance re-checked too, since a chain that
    // came back short could leave its wallet ahead of the chain.
    let (verify_zebrad, verify_funder) = restore_chain_snapshot(node_bin, dest)
        .await
        .context("verify the snapshot by restoring it")?;
    let tip = verify_zebrad
        .rpc("getblockcount", json!([]))
        .await
        .context("read the restored tip")?
        .as_u64()
        .ok_or_else(|| anyhow!("getblockcount did not return a height"))?;
    drop(verify_funder);
    drop(verify_zebrad);

    let mut meta = meta;
    meta["tip"] = json!(tip);
    std::fs::write(dest.join("meta.json"), serde_json::to_vec_pretty(&meta)?)
        .context("rewrite snapshot meta.json with the verified tip")?;
    eprintln!(
        "chain snapshot written to {} and verified by restore (tip {tip})",
        dest.display()
    );
    Ok(())
}

/// Restore a chain built by [`save_chain_snapshot`]. Verifies what it restored rather than
/// trusting it: the node must come back at or above the recorded tip, and the funder must report
/// a spendable balance. Either check failing raises, and the caller falls back to a live
/// bring-up - which is the whole reason those checks are here rather than in a comment.
async fn restore_chain_snapshot(node_bin: &Path, src: &Path) -> Result<(Zebrad, Funder)> {
    let meta: serde_json::Value = serde_json::from_slice(
        &std::fs::read(src.join("meta.json")).context("read snapshot meta.json")?,
    )
    .context("parse snapshot meta.json")?;
    let field = |k: &str| -> Result<String> {
        meta.get(k)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("snapshot meta.json has no string field {k:?}"))
    };
    let recorded_tip = meta
        .get("tip")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow!("snapshot meta.json has no tip"))?;

    let zebrad =
        Zebrad::start_from_state(node_bin, &field("miner_taddr")?, &src.join("zebra-state"))
            .await
            .context("start the node on the snapshot chain state")?;
    let tip = zebrad
        .rpc("getblockcount", json!([]))
        .await
        .context("read the restored tip")?
        .as_u64()
        .unwrap_or(0);
    anyhow::ensure!(
        tip >= recorded_tip,
        "restored chain is at height {tip} but the snapshot recorded {recorded_tip}: the state \
         was archived from a node that had not flushed, or the copy is truncated"
    );

    let funder = Funder::attach(
        zebrad.rpc_port,
        &src.join("funder-datadir"),
        field("source_ua")?,
        field("pay_to_ua")?,
        field("taddr")?,
    )
    .await
    .context("attach the funder to the snapshot datadir")?;
    funder
        .sync(&zebrad)
        .await
        .context("funder sync after restore")?;
    let spendable = funder.spendable_zats().await?;
    anyhow::ensure!(
        spendable > 0,
        "the restored funder has no spendable balance (chain tip {tip}); the snapshot datadir is \
         stale or was archived before its shielding confirmed"
    );
    eprintln!("restored funded chain from {} (tip {tip})", src.display());
    Ok((zebrad, funder))
}

/// The node's current best-block height.
async fn zebra_block_count(zebrad: &Zebrad) -> Result<u64> {
    zebrad
        .rpc("getblockcount", json!([]))
        .await
        .context("getblockcount")?
        .as_u64()
        .ok_or_else(|| anyhow!("getblockcount did not return a number"))
}

/// The funder daemon's own endpoints and credentials - everything [`write_funder_toml`] needs that
/// isn't derived from the datadir.
struct FunderConfig {
    zebra_rpc_port: u16,
    rpc_port: u16,
    health_port: u16,
    user: &'static str,
    password: &'static str,
}

/// Write the funder's `zecd.toml`.
///
/// Deliberately **not** [`write_zecd_toml`]: that writer tracks the config surface of the branch
/// under test, and zecd rejects unknown config keys - so a knob added on this branch would break a
/// funder running a pinned older release. Only long-stable keys belong here.
///
/// The `[spend]` confirmation depths are load-bearing: `z_shieldcoinbase` produces a *single*
/// shielded output with no change, so at the default depths (3 trusted / 10 untrusted) a funder
/// paying two tests in a row would hit `-6` on the second send while its own change confirmed. The
/// harness owns the chain and mines every block itself, so there is no reorg risk to hedge against.
fn write_funder_toml(dir: &Path, cfg: &FunderConfig) -> Result<()> {
    let toml = format!(
        r#"network = "regtest"
datadir = "{datadir}"
default_wallet = "default"

[wallets.default]
dir = "{datadir}/default"

[pools]
# Both shielded pools are enabled but only Orchard is a default receiver, so the funder's own
# address (its spend source and shielding destination) stays single-pool while it can still hand
# out a multi-receiver address for tests to pay - see `Funder::pay_to_ua`.
enabled = ["sapling", "orchard"]
default_receivers = ["orchard"]
transparent = true

[backend]
server = "zebra://127.0.0.1:{zebra_rpc_port}"
connect_timeout_secs = 5
reconnect_base_secs = 1
reconnect_max_secs = 2

[rpc]
bind = "127.0.0.1"
port = {rpc_port}
user = "{user}"
password = "{password}"

[keys]
auto_unlock = true

[sync]
interval_secs = 2
rebroadcast_secs = 2

[health]
enabled = true
bind = "127.0.0.1"
port = {health_port}

[spend]
trusted_confirmations = 1
untrusted_confirmations = 1
"#,
        datadir = dir.display(),
        zebra_rpc_port = cfg.zebra_rpc_port,
        rpc_port = cfg.rpc_port,
        user = cfg.user,
        password = cfg.password,
        health_port = cfg.health_port,
    );
    std::fs::write(dir.join("zecd.toml"), toml)?;
    Ok(())
}

/// `zecd init --restore` the funder's wallet, retried while the upstream settles (the chain is
/// only a couple of blocks old and several stacks may be starting at once). The datadir is reset
/// between attempts so a partial init can't wedge the next one; the mnemonic goes in on stdin,
/// never on the command line.
async fn funder_init_with_retry(bin: &Path, dir: &Path, cfg: &FunderConfig) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match run_funder_init(bin, dir) {
            Ok(()) => return Ok(()),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e.context("funder zecd init failed after retries"));
                }
                for entry in std::fs::read_dir(dir).context("read funder datadir for reset")? {
                    let path = entry?.path();
                    if path.is_dir() {
                        let _ = std::fs::remove_dir_all(&path);
                    } else {
                        let _ = std::fs::remove_file(&path);
                    }
                }
                write_funder_toml(dir, cfg)?;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

fn run_funder_init(bin: &Path, dir: &Path) -> Result<()> {
    let mut child = Command::new(bin)
        .args([
            "--datadir",
            dir.to_str().unwrap(),
            "--regtest",
            "init",
            "--restore",
            "--birthday",
            &FUNDER_BIRTHDAY.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn funder zecd init")?;
    {
        use std::io::Write as _;
        // Dropping the handle closes the pipe, so init sees EOF after the phrase.
        child
            .stdin
            .take()
            .context("funder init stdin not piped")?
            .write_all(format!("{FUNDER_MNEMONIC}\n").as_bytes())
            .context("write the mnemonic to funder zecd init")?;
    }
    let out = child
        .wait_with_output()
        .context("wait for funder zecd init")?;
    if !out.status.success() {
        bail!(
            "funder zecd init failed ({}):\n{}",
            out.status,
            tail(&String::from_utf8_lossy(&out.stderr), 30)
        );
    }
    Ok(())
}

// =============================== zecd (the system under test) ===============================

/// Locate the built `zecd` binary: `$ZECD_BIN` if set, else the parent crate's release build.
pub fn zecd_bin() -> PathBuf {
    if let Ok(p) = std::env::var("ZECD_BIN") {
        return PathBuf::from(p);
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .map(|p| p.join("target/release/zecd"))
        .unwrap_or_else(|| PathBuf::from("zecd"))
}

/// The stdout/stderr wiring for a zecd daemon spawn: piped when `ZECD_STDERR` asks for the
/// daemon's logs (hand the spawned child to [`forward_daemon_logs`] to stream them), discarded
/// otherwise. Split from the forwarding half because `Command` needs the `Stdio`s before spawn
/// and the forwarder needs the child after.
fn zecd_daemon_stdio() -> (Stdio, Stdio) {
    if std::env::var_os("ZECD_STDERR").is_some() {
        (Stdio::piped(), Stdio::piped())
    } else {
        (Stdio::null(), Stdio::null())
    }
}

/// Stream a just-spawned daemon's piped stdout/stderr into the test output, prefixing every line
/// with `[tag]` so the interleaved logs of concurrently running daemons stay attributable to one
/// instance. Without the prefix the logs are unusable for diagnosis: the CI driver runs several
/// test binaries at once, each with multiple zecd instances, and **every daemon logs under the
/// same `[default]` wallet name** - a naive extraction of one wallet's lines yields an
/// impossible interleaving (e.g. a "frontier" that appears to retreat). The RPC port is the tag
/// of choice: unique per instance (see `pick_port`) and printed by the harness's own messages.
///
/// A no-op when the child's streams were not piped (`ZECD_STDERR` unset - logs discarded).
fn forward_daemon_logs(tag: &str, child: &mut Child) {
    let streams: [Option<Box<dyn std::io::Read + Send>>; 2] = [
        child.stdout.take().map(|s| Box::new(s) as _),
        child.stderr.take().map(|s| Box::new(s) as _),
    ];
    for stream in streams.into_iter().flatten() {
        let tag = tag.to_string();
        // A plain thread, not a tokio task: the reads are blocking, and the forwarder must keep
        // draining (or the child blocks on a full pipe) even while the test's runtime is busy.
        std::thread::spawn(move || {
            use std::io::BufRead as _;
            for line in std::io::BufReader::new(stream).lines() {
                match line {
                    Ok(l) => eprintln!("[{tag}] {l}"),
                    Err(_) => break,
                }
            }
        });
    }
}

/// Whether the extended ("big run") regtest tier is enabled: set `ZECD_REGTEST_EXTENDED=1`.
/// PR runs skip these tests (each spins a full zebra+lightwalletd stack); the scheduled and
/// manually dispatched workflow runs set the variable.
pub fn extended_enabled() -> bool {
    std::env::var("ZECD_REGTEST_EXTENDED").is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Whether the **stress** regtest tier is enabled: set `ZECD_REGTEST_STRESS=1`. Distinct from
/// (and heavier than) the extended tier - building thousands of notes and timing multi-minute
/// sends would blow up even the weekly extended run - so it is gated separately and driven only
/// by an explicit workflow dispatch and a rare (monthly) schedule, never on push/PR.
pub fn stress_enabled() -> bool {
    std::env::var("ZECD_REGTEST_STRESS").is_ok_and(|v| !v.is_empty() && v != "0")
}

/// How many notes the stress test should build before measuring a send, from
/// `ZECD_STRESS_NOTE_COUNT` (default 256). The dispatch can dial this from a quick smoke (a few
/// hundred) to a heavy soak (thousands) without code changes.
pub fn stress_note_count() -> usize {
    std::env::var("ZECD_STRESS_NOTE_COUNT")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(256)
}

/// A running `zecd` daemon plus the HTTP client and credentials to drive it.
pub struct Zecd {
    child: Child,
    /// The instance's RPC port - also its log tag (see [`forward_daemon_logs`]), so a
    /// respawn on the same datadir keeps the same discriminator.
    rpc_port: u16,
    /// The `[health]` port this instance was configured with, so [`Zecd::health_get`] can
    /// reach `/healthz`, `/readyz` and `/status` without the caller rebuilding the URL.
    health_port: u16,
    base_url: String,
    user: String,
    password: String,
    http: reqwest::Client,
    /// The default wallet's generated mnemonic, captured from `zecd init`'s stdout. `None`
    /// when the wallet was restored ([`ZecdConfig::restore_mnemonic`]) - a restore prints none.
    pub mnemonic: Option<String>,
    _datadir: tempfile::TempDir,
}

/// How `zecd` should reach the regtest chain (a local zebrad's JSON-RPC, or a lightwalletd in
/// front of it) and what RPC port/creds to expose.
pub struct ZecdConfig {
    /// zebrad JSON-RPC port zecd connects to (`zebra://127.0.0.1:<port>`) when
    /// `lightwalletd_grpc_port` is unset.
    pub zebra_rpc_port: u16,
    /// When set, zecd connects to this local lightwalletd gRPC port instead of zebrad
    /// (`server = "http://127.0.0.1:<port>"` - light mode over the harness's plaintext
    /// lightwalletd). See [`attach_backend`] for the `ZECD_REGTEST_BACKEND` convention.
    pub lightwalletd_grpc_port: Option<u16>,
    pub rpc_port: u16,
    /// The `[health]` port zecd is configured with. Picked via [`pick_port`] in
    /// [`ZecdConfig::new`] - NOT derived as `rpc_port + 1`: a derived port never advances the
    /// pick cursor, so the very next [`pick_port`] call (e.g. [`attach_backend`]'s dedicated
    /// lightwalletd, which runs before zecd binds anything) would probe it, find it unbound,
    /// and hand the same port to another component. That exact collision put the funded
    /// test's lightwalletd on zecd's health port: zecd came up "without health endpoints",
    /// and the outage phase's health poll then waited forever on a listener that never
    /// existed - a multi-hour CI hang.
    pub health_port: u16,
    pub rpc_user: String,
    pub rpc_password: String,
    /// `[sync] rebroadcast_secs` - tight by default so outage tests don't idle a minute.
    pub rebroadcast_secs: u64,
    /// `[sync] fetch_memos`: `Some(false)` disables memo retrieval (the memo-backfill half of
    /// the enhancement drain), `None` omits the key (zecd defaults to `true`). The funded e2e's
    /// memo-less twin phase runs a watch-only restore with it off, then flips it back on over
    /// the same data directory to prove the skipped memos backfill without a rescan.
    pub fetch_memos: Option<bool>,
    /// Additional **spending** `[wallets.<name>]` entries beyond `default` (each gets its own
    /// `zecd init --wallet <name>` before the daemon starts). NB: zecd permits only ONE
    /// spending wallet, so configuring any of these alongside the spending `default` makes the
    /// daemon refuse to start - that refusal is what [`Zecd::start_expect_refusal`] asserts.
    pub extra_wallets: Vec<String>,
    /// Additional **watch-only** `[wallets.<name>]` entries, each created `--ufvk` from the
    /// `default` wallet's exported UFVK (a watch-only replica of the single spending wallet).
    /// Any number are allowed alongside the spending `default`.
    pub extra_watch_only_wallets: Vec<String>,
    /// Restore the default wallet from this mnemonic (`zecd init --restore`, phrase on stdin)
    /// instead of generating a fresh one.
    pub restore_mnemonic: Option<String>,
    /// Create the default wallet watch-only from this Unified Full Viewing Key
    /// (`zecd init --ufvk`) instead of a mnemonic.
    pub ufvk: Option<String>,
    /// `--birthday` for the restore/watch-only paths (a fresh init defaults near the tip on
    /// its own).
    pub birthday: Option<u32>,
    /// `[spend] cache_proving_key`: `Some(true/false)` writes the knob explicitly, `None`
    /// omits it (zecd defaults to `true`). No test sets it today - both routes prove from one
    /// shared key set since the Zakura forks, so the binary that flipped it was removed - but
    /// the knob is still real, and this is how a test would pin the fused route deliberately.
    pub cache_proving_key: Option<bool>,
    /// `[spend] privacy_policy`: `Some("AllowFullyTransparent")` etc. writes the knob explicitly,
    /// `None` omits it (zecd defaults to `AllowRevealedRecipients`). The fully-transparent spend
    /// e2e sets it to `AllowFullyTransparent`.
    pub privacy_policy: Option<String>,
    /// `[spend] pipeline_proving`: `Some(true/false)` writes the knob explicitly, `None` omits it
    /// (zecd defaults to `false`). The stress test runs with it on to exercise the off-actor
    /// proving pipeline (sync stays live during a send).
    pub pipeline_proving: Option<bool>,
    /// `[spend] orchard_action_limit`: `Some(n)` writes the cap (`0` disables it), `None` omits it
    /// (zecd defaults to 50). The stress test lifts the cap so its big fan-out/sweep sends aren't
    /// rejected.
    pub orchard_action_limit: Option<usize>,
    /// `[spend] max_tx_bytes`: `Some(n)` writes the transaction-size ceiling (`0` disables it),
    /// `None` omits it (zecd defaults to 250000, matching zakura's relay policy). The merge e2e
    /// disables it for the same reason it disables the action cap: it is measuring a third
    /// limit, `shielded_limit`, and a 200-note merge is larger than any node relays.
    pub max_tx_bytes: Option<usize>,
    /// Optional `[pools]` section as `(enabled, default_receivers)`. `None` omits the section
    /// (the Orchard-only default). Used by the multi-pool (Sapling) e2e.
    pub pools: Option<(Vec<String>, Vec<String>)>,
    /// Write `[pools] transparent = true` so the wallet can hand out bare transparent addresses
    /// (`getnewaddress "" "transparent"`). Used by the transparent e2e. Emits a `[pools]` section
    /// even when `pools` is `None` (keeping the Orchard-only enabled default).
    pub transparent: bool,
    /// `[pools] transparent_gap_limit` - the external transparent gap limit, i.e. the
    /// stateless-restore scan depth. `None` omits it (zecd defaults to 20). Only meaningful with
    /// `transparent = true`. The transparent-gap restore e2e sets it small (a beyond-gap receive
    /// is missed) vs large (the same receive is recovered).
    pub transparent_gap_limit: Option<u32>,
    /// `[pools] transparent_initial_scan` - the A18 initial scan depth (pre-expose + scan external
    /// indices `0..N` on startup, independent of the gap limit). `None` omits it (defaults to 0).
    /// The gap e2e uses it to prove a *small* gap plus a large initial scan still recovers a
    /// high-index receive.
    pub transparent_initial_scan: Option<u32>,
    /// `[pools] transparent_allow_beyond_recovery_window` - when `Some(false)`, `getnewaddress`
    /// fails closed once the recovery window is exhausted instead of issuing (warn-only) beyond it.
    /// `None` omits it (zecd defaults to `true`). Only meaningful with `transparent = true`.
    pub transparent_allow_beyond_recovery_window: Option<bool>,
    /// `[pools] transparent_gap_warn_threshold` - warn when fewer than this many in-window slots
    /// remain. `None` omits it (zecd defaults to 5). Only meaningful with `transparent = true`.
    pub transparent_gap_warn_threshold: Option<u32>,
    /// `[health] readiness` - `Some("scanned")` etc. writes the mode explicitly, `None` omits it
    /// (zecd defaults to `"synced"`). The transparent e2e runs under `"scanned"` to pin the
    /// no-flap contract: `/readyz` must stay 200 through a send while the recurring transparent
    /// spend-search backlog transiently rises.
    pub readiness: Option<String>,
    /// View wallets the daemon monitors as a **fleet**: each becomes a manifest under
    /// `<datadir>/fleet/zec/wallets.d/`, and the daemon groups them into shard databases that scan once for
    /// all of their accounts. Empty (the default) writes no manifests and no `[fleet]` section,
    /// so the daemon behaves exactly as it always has.
    pub fleet: Vec<ViewWallet>,
    /// `[fleet] shard_size` - view wallets per shard database. `None` omits it (zecd defaults to
    /// 128). The fleet e2e sets it small so a handful of wallets still spans several shards,
    /// which is what exercises the placement and per-shard scanning rather than one big database.
    pub fleet_shard_size: Option<usize>,
    /// When `Some`, the spending `default` wallet is created passphrase-encrypted
    /// (`zecd init --encrypt`, passphrase supplied via `ZECD_WALLET_PASSPHRASE`): it starts
    /// locked and needs `walletpassphrase` before sending. `None` = unencrypted (identity model).
    pub encrypt_passphrase: Option<String>,
    /// Per-wallet `[wallets.<name>] server` overrides, for stacks where one daemon serves
    /// wallets on different upstreams (a zebra-backed wallet beside a lightwalletd-backed one).
    /// A wallet not named here falls back to the global `[backend] server`.
    pub wallet_servers: Vec<(String, String)>,
}

impl ZecdConfig {
    /// Test-friendly defaults: zecd points at the given zebrad JSON-RPC port, `user`/`pass`
    /// credentials, 2s rebroadcast, fast reconnect backoff (written by [`write_zecd_toml`]).
    pub fn new(zebra_rpc_port: u16, rpc_port: u16) -> ZecdConfig {
        ZecdConfig {
            zebra_rpc_port,
            lightwalletd_grpc_port: None,
            rpc_port,
            health_port: pick_port().expect("pick zecd health port"),
            rpc_user: "user".to_string(),
            rpc_password: "pass".to_string(),
            rebroadcast_secs: 2,
            fetch_memos: None,
            extra_wallets: Vec::new(),
            extra_watch_only_wallets: Vec::new(),
            restore_mnemonic: None,
            ufvk: None,
            birthday: None,
            cache_proving_key: None,
            privacy_policy: None,
            pipeline_proving: None,
            orchard_action_limit: None,
            max_tx_bytes: None,
            pools: None,
            transparent: false,
            transparent_gap_limit: None,
            transparent_initial_scan: None,
            transparent_allow_beyond_recovery_window: None,
            transparent_gap_warn_threshold: None,
            readiness: None,
            fleet: Vec::new(),
            fleet_shard_size: None,
            encrypt_passphrase: None,
            wallet_servers: Vec::new(),
        }
    }

    /// The `[health]` port (`/healthz`, `/readyz`, `/status`) the daemon is configured with -
    /// a [`pick_port`]-reserved port (see the `health_port` field for why it must not be
    /// derived from the RPC port).
    pub fn health_port(&self) -> u16 {
        self.health_port
    }
}

impl Zecd {
    /// Write a regtest `zecd.toml`, run `zecd init` (retried while lightwalletd catches up to the
    /// chain tip), then spawn the daemon. Returns once the RPC is up; call
    /// [`Zecd::wait_until_synced`] to wait for the scan to reach the tip.
    pub async fn start(cfg: &ZecdConfig) -> Result<Zecd> {
        let (datadir, mnemonic) = Self::prepare_datadir(cfg).await?;

        // Set ZECD_STDERR (to any value) to stream the daemon's logs into the test output
        // (use with `--nocapture`); otherwise discard them. The daemon inherits RUST_LOG from
        // the environment, so `RUST_LOG=zecd=debug,info ZECD_STDERR=1` gives a full sync/rewind
        // trace in CI. Mirrors the ZEBRAD_STDERR hook above. Every line is prefixed with this
        // instance's RPC port so concurrent daemons stay distinguishable (see
        // [`forward_daemon_logs`]).
        let (out, err) = zecd_daemon_stdio();
        let mut child = Command::new(zecd_bin())
            .args([
                "--datadir",
                datadir.path().to_str().unwrap(),
                "--regtest",
                "run",
            ])
            .stdout(out)
            .stderr(err)
            .spawn()
            .context("spawn zecd daemon")?;
        forward_daemon_logs(&format!("zecd:{}", cfg.rpc_port), &mut child);

        let zecd = Zecd {
            child,
            rpc_port: cfg.rpc_port,
            health_port: cfg.health_port,
            base_url: format!("http://127.0.0.1:{}/", cfg.rpc_port),
            user: cfg.rpc_user.clone(),
            password: cfg.rpc_password.clone(),
            http: reqwest::Client::new(),
            mnemonic,
            _datadir: datadir,
        };

        zecd.wait_until_rpc_up().await?;
        Ok(zecd)
    }

    /// Set up a datadir with the spending `default` wallet, then attempt `zecd init --wallet
    /// <name>` for a **second spending** wallet, expecting zecd's init-time guard to refuse it
    /// (zecd allows only one spending wallet). `cfg.extra_wallets` must list `name` so the
    /// config the guard scans contains both wallets. Returns the refusal's stderr; errors if
    /// the second init unexpectedly succeeded.
    pub async fn init_second_spending_expect_refusal(
        cfg: &ZecdConfig,
        name: &str,
    ) -> Result<String> {
        let datadir = tempfile::tempdir().context("create zecd datadir")?;
        let bin = zecd_bin();
        if !bin.exists() {
            bail!(
                "zecd binary not found at {} - build it first (cargo build --release --bin zecd) \
                 or set $ZECD_BIN",
                bin.display()
            );
        }
        write_zecd_toml(datadir.path(), cfg).context("write zecd.toml")?;
        init_default_with_retry(&bin, datadir.path(), cfg).await?;

        // The guard runs before any network I/O, so this fails fast offline.
        let out = Command::new(&bin)
            .args([
                "--datadir",
                datadir.path().to_str().unwrap(),
                "--regtest",
                "init",
                "--wallet",
                name,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .context("spawn second zecd init")?;
        anyhow::ensure!(
            !out.status.success(),
            "zecd init of a second spending wallet was expected to fail but succeeded"
        );
        Ok(String::from_utf8_lossy(&out.stderr).into_owned())
    }

    /// Prepare a datadir: write `zecd.toml`, init the `default` wallet (retried while
    /// lightwalletd warms up), then init any watch-only replicas. (Only one spending wallet is
    /// permitted, so extra *spending* wallets are never initialised here.)
    async fn prepare_datadir(cfg: &ZecdConfig) -> Result<(tempfile::TempDir, Option<String>)> {
        let datadir = tempfile::tempdir().context("create zecd datadir")?;
        let bin = zecd_bin();
        if !bin.exists() {
            bail!(
                "zecd binary not found at {} - build it first (cargo build --release --bin zecd) \
                 or set $ZECD_BIN",
                bin.display()
            );
        }

        write_zecd_toml(datadir.path(), cfg).context("write zecd.toml")?;
        // Every regtest is a free assertion that the `zecd config` commands agree with the
        // daemon: this exact file is about to be handed to a zecd that must start on it, so a
        // check that rejects it (or a daemon that refuses a file the check passed) is a real
        // disagreement between the two - on a production-shaped config rather than a fixture,
        // across both backends and every tier. Same for what `config show` renders from it.
        assert_config_commands_agree(&bin, datadir.path())?;
        // Fleet manifests, before the daemon starts: one small TOML per view wallet, which is
        // all a monitored wallet is (a name, a viewing key, a birthday).
        if !cfg.fleet.is_empty() {
            // The fleet's default paths sit under its own coin directory, like the wallet
            // data - so provision where the daemon will actually look, rather than relying on
            // the one-time layout migration to move them.
            let manifest_dir = datadir.path().join("fleet").join("zec").join("wallets.d");
            std::fs::create_dir_all(&manifest_dir).context("create the fleet manifest dir")?;
            for wallet in &cfg.fleet {
                std::fs::write(
                    manifest_dir.join(format!("{}.toml", wallet.name)),
                    format!(
                        "ufvk = \"{}\"\nbirthday = {}\n",
                        wallet.ufvk,
                        cfg.birthday.unwrap_or(2)
                    ),
                )
                .with_context(|| format!("write the manifest for '{}'", wallet.name))?;
            }
        }
        let mnemonic = init_default_with_retry(&bin, datadir.path(), cfg).await?;

        // Watch-only replicas derive from the default wallet's exported UFVK (read straight from
        // the on-disk DB; no running daemon needed). `init --ufvk` fetches GetTreeState(birthday-1),
        // so use the lowest height with a real block (2) when no birthday is configured.
        if !cfg.extra_watch_only_wallets.is_empty() {
            let ufvk = export_ufvk_from_datadir(datadir.path(), "default")
                .context("export default UFVK for watch-only replicas")?;
            let birthday = cfg.birthday.unwrap_or(2);
            for name in &cfg.extra_watch_only_wallets {
                run_zecd_init_watch_only(&bin, datadir.path(), name, &ufvk, Some(birthday))
                    .with_context(|| format!("init watch-only wallet '{name}'"))?;
            }
        }

        Ok((datadir, mnemonic))
    }

    /// Run `zecd export-ufvk` against this daemon's datadir and return the printed Unified
    /// Full Viewing Key (the last stdout line). Safe while the daemon runs: the command only
    /// reads the wallet DB.
    pub fn export_ufvk(&self, wallet: &str) -> Result<String> {
        export_ufvk_from_datadir(self._datadir.path(), wallet)
    }

    /// The daemon's data directory (owned by this handle; deleted when it drops). Lets tests
    /// inspect and tamper with on-disk wallet state (`keys.toml`, `data.sqlite`) around
    /// restarts, e.g. the account-to-keys binding e2e.
    pub fn datadir(&self) -> &Path {
        self._datadir.path()
    }

    /// Wallet `name`'s directory: `<datadir>/<name>`, holding `keys.toml` and one subdirectory
    /// per coin. Ask for it here rather than joining the name onto [`Zecd::datadir`].
    pub fn wallet_dir(&self, name: &str) -> PathBuf {
        self._datadir.path().join(name)
    }

    /// Wallet `name`'s Zcash **engine** directory: `<datadir>/<name>/zec/lrz`, holding
    /// everything librustzcash owns - `data.sqlite` (and, from an older zecd, the on-disk block
    /// cache's `blockmeta.sqlite` and `blocks/`). This, not [`Zecd::wallet_dir`], is where a
    /// test tampering with the wallet database looks.
    pub fn engine_dir(&self, name: &str) -> PathBuf {
        self.wallet_dir(name).join("zec").join("lrz")
    }

    /// Gracefully stop the daemon (the `stop` RPC, falling back to kill), keeping the data
    /// directory intact so a test can modify on-disk state and relaunch against it with
    /// [`Zecd::respawn`] or [`Zecd::respawn_expect_startup_failure`].
    pub async fn stop_keeping_datadir(&mut self) -> Result<()> {
        let _ = self.call("stop", json!([])).await;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return Ok(());
                }
            }
        }
    }

    /// Relaunch the daemon on the kept data directory (after [`Zecd::stop_keeping_datadir`])
    /// with the same config, and wait for the RPC to come back up.
    pub async fn respawn(&mut self) -> Result<()> {
        let (out, err) = zecd_daemon_stdio();
        self.child = Command::new(zecd_bin())
            .args([
                "--datadir",
                self._datadir.path().to_str().unwrap(),
                "--regtest",
                "run",
            ])
            .stdout(out)
            .stderr(err)
            .spawn()
            .context("respawn zecd")?;
        forward_daemon_logs(&format!("zecd:{}", self.rpc_port), &mut self.child);
        self.wait_until_rpc_up().await?;
        Ok(())
    }

    /// Relaunch the daemon on the kept data directory and expect startup to FAIL: wait for
    /// the process to exit nonzero and return its stderr (for asserting on the refusal
    /// message). Errors if the daemon comes up or exits cleanly. Used by the binding e2e:
    /// a swapped `data.sqlite` must refuse to serve.
    pub async fn respawn_expect_startup_failure(&mut self) -> Result<String> {
        let mut child = Command::new(zecd_bin())
            .args([
                "--datadir",
                self._datadir.path().to_str().unwrap(),
                "--regtest",
                "run",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("respawn zecd expecting a startup failure")?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let mut stderr = String::new();
                    if let Some(mut pipe) = child.stderr.take() {
                        use std::io::Read as _;
                        let _ = pipe.read_to_string(&mut stderr);
                    }
                    anyhow::ensure!(
                        !status.success(),
                        "zecd was expected to refuse startup but exited cleanly; stderr:\n\
                         {stderr}"
                    );
                    return Ok(stderr);
                }
                Ok(None) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("zecd was expected to refuse startup but is still running after 60s");
                }
                Err(e) => return Err(anyhow!("waiting for zecd to exit: {e}")),
            }
        }
    }

    /// Stop the daemon, delete every wallet's `data.sqlite` (and the compact-block cache), and
    /// restart against the *same* data directory - simulating a disposable/empty data directory
    /// next to a preserved `keys.toml`. Exercises the Phase-1 bootstrap rebuild path on a real
    /// chain. `keys.toml`, the age identity, and `zecd.toml` are left untouched, so the daemon
    /// rebuilds the account from `keys.toml` (immediately for an auto-unlock wallet, at the first
    /// `walletpassphrase` for an encrypted one). The RPC port/credentials are unchanged.
    pub async fn restart_wiping_data_db(&mut self) -> Result<()> {
        let _ = self.child.kill();
        let _ = self.child.wait();

        // Remove each wallet's derived state, keeping its keys.toml. The databases live in the
        // wallet's per-coin engine directory (`<wallet>/zec/lrz/`); `keys.toml` sits above it at
        // the wallet root, which is exactly what makes this wipe possible.
        for entry in std::fs::read_dir(self._datadir.path()).context("read datadir for wipe")? {
            let path = entry.context("datadir entry")?.path();
            if path.is_dir() {
                let engine = path.join("zec").join("lrz");
                let _ = std::fs::remove_dir_all(engine.join("blocks"));
                for name in ["data.sqlite", "data.sqlite-wal", "data.sqlite-shm"] {
                    let _ = std::fs::remove_file(engine.join(name));
                }
            }
        }

        let (out, err) = zecd_daemon_stdio();
        let mut child = Command::new(zecd_bin())
            .args([
                "--datadir",
                self._datadir.path().to_str().unwrap(),
                "--regtest",
                "run",
            ])
            .stdout(out)
            .stderr(err)
            .spawn()
            .context("respawn zecd on the wiped data directory")?;
        forward_daemon_logs(&format!("zecd:{}", self.rpc_port), &mut child);
        self.child = child;
        self.wait_until_rpc_up().await?;
        Ok(())
    }

    /// Graceful shutdown via the `stop` RPC: asserts bitcoind's reply shape ("zecd stopping"),
    /// then waits for the process to exit cleanly (status 0).
    pub async fn shutdown(mut self) -> Result<()> {
        let reply = self
            .call("stop", json!([]))
            .await
            .map_err(|e| anyhow!("stop RPC failed: {e}"))?;
        anyhow::ensure!(
            reply == json!("zecd stopping"),
            "unexpected stop reply: {reply}"
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    anyhow::ensure!(status.success(), "zecd exited with {status} after stop");
                    return Ok(());
                }
                Ok(None) => {
                    anyhow::ensure!(
                        Instant::now() < deadline,
                        "zecd did not exit within 30s of the stop RPC"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(e) => return Err(anyhow!("waiting for zecd to exit: {e}")),
            }
        }
    }

    /// Gracefully stop the daemon (via the `stop` RPC) and relaunch it against the *same*
    /// datadir/wallet with a (possibly different) config - e.g. flipping
    /// `[sync] fetch_memos`. The wallet DB, keys, and funds persist across the restart;
    /// `cfg` must keep the same RPC port so this handle's `base_url` stays valid. Used by the
    /// funded e2e's memo-less phase to re-open one funded wallet under a changed knob.
    pub async fn restart(&mut self, cfg: &ZecdConfig) -> Result<()> {
        let _ = self.call("stop", json!([])).await;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        write_zecd_toml(self._datadir.path(), cfg).context("rewrite zecd.toml for restart")?;
        self.child = Command::new(zecd_bin())
            .args([
                "--datadir",
                self._datadir.path().to_str().unwrap(),
                "--regtest",
                "run",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("respawn zecd")?;
        self.base_url = format!("http://127.0.0.1:{}/", cfg.rpc_port);
        self.user = cfg.rpc_user.clone();
        self.password = cfg.rpc_password.clone();
        self.wait_until_rpc_up().await?;
        Ok(())
    }

    /// Send `SIGHUP` to the daemon, which makes it re-read its `zecd.toml` and apply the
    /// settings that can change under a running wallet. Pairs with [`Zecd::edit_config`].
    ///
    /// Unix-only, like the signal; the daemon is spawned as a child process, so this needs no
    /// privileges beyond owning it.
    pub fn reload_config(&self) -> Result<()> {
        let pid = self.child.id();
        // Shelling out to `kill` rather than pulling in a libc dependency and an unsafe block
        // for one signal. The harness already runs on Linux CI runners, where this is present.
        let status = std::process::Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .context("run kill -HUP")?;
        anyhow::ensure!(status.success(), "kill -HUP {pid} failed: {status}");
        Ok(())
    }

    /// Rewrite the daemon's `zecd.toml`, applying `edit` to its current text. For testing a
    /// configuration reload: change the file, then [`Zecd::reload_config`].
    pub fn edit_config(&self, edit: impl FnOnce(String) -> String) -> Result<()> {
        let path = self._datadir.path().join("zecd.toml");
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        std::fs::write(&path, edit(text)).with_context(|| format!("write {}", path.display()))?;
        Ok(())
    }

    /// Run `zecd chain-info --json` against this instance's own configuration (same datadir,
    /// same `zecd.toml`, so the same upstream the daemon dials) and return whether it exited
    /// zero, with its JSON report. `chain-info` takes no datadir lock, so it runs beside the live
    /// daemon.
    pub fn chain_info(&self) -> Result<(bool, Value)> {
        let out = Command::new(zecd_bin())
            .args([
                "--datadir",
                self._datadir.path().to_str().unwrap(),
                "--regtest",
                "chain-info",
                "--json",
            ])
            .output()
            .context("spawn zecd chain-info")?;
        let report = serde_json::from_slice(&out.stdout).with_context(|| {
            format!(
                "zecd chain-info --json printed no JSON ({}):\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
        })?;
        Ok((out.status.success(), report))
    }

    /// GET one of the health endpoints (`"/healthz"`, `"/readyz"`, `"/status"`) and return its
    /// JSON body. These are a separate, unauthenticated listener, so this bypasses the RPC port
    /// and its credentials entirely - which is the point of probing them: they are what a
    /// monitoring stack watches, and they must keep answering while the RPC side is busy.
    ///
    /// `/readyz` answers 503 when not ready and `/healthz` returns plain text rather than JSON;
    /// both are reported as `Ok` with the body parsed where it can be, so a caller can assert on
    /// the status as data instead of on a transport error.
    pub async fn health_get(&self, path: &str) -> Result<(reqwest::StatusCode, Value)> {
        let url = format!("http://127.0.0.1:{}{path}", self.health_port);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .with_context(|| format!("body of {url}"))?;
        let json = serde_json::from_str(&body).unwrap_or(Value::String(body));
        Ok((status, json))
    }

    /// Issue a JSON-RPC call, returning the `result` on success or an error carrying the
    /// Bitcoin Core error `code` (so tests can assert e.g. `-6` for insufficient funds).
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.call_at(self.base_url.clone(), method, params).await
    }

    /// Issue a JSON-RPC call against a named wallet's `/wallet/<name>` endpoint (multiwallet
    /// routing; the bare [`Zecd::call`] serves the default wallet).
    pub async fn call_wallet(
        &self,
        wallet: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.call_at(format!("{}wallet/{wallet}", self.base_url), method, params)
            .await
    }

    async fn call_at(&self, url: String, method: &str, params: Value) -> Result<Value, RpcError> {
        zecd_rpc_call(&self.http, url, &self.user, &self.password, method, params).await
    }

    /// The current best-block height as seen by zecd (`getblockcount`).
    pub async fn block_count(&self) -> Result<u64> {
        self.call("getblockcount", json!([]))
            .await
            .map_err(|e| anyhow!("{e}"))?
            .as_u64()
            .ok_or_else(|| anyhow!("getblockcount did not return a number"))
    }

    /// Block until zecd has **scanned** up to the node's current tip.
    ///
    /// Reach for this before asserting on confirmed state after mining. Polling a balance instead
    /// is not equivalent: a transparent receive is visible in `getbalance` from the mempool while
    /// still unmined, so a balance wait can be satisfied before the funding block has been scanned,
    /// leaving `listunspent` (minconf 1) empty and the assertion racing the scan.
    pub async fn wait_until_synced_to_node(
        &self,
        zebrad: &Zebrad,
        timeout: Duration,
    ) -> Result<()> {
        let target = zebra_block_count(zebrad).await?;
        self.wait_until_synced(target, timeout).await
    }

    /// Block until zecd has *scanned* to `target` - `getblockchaininfo.blocks`, the height at
    /// which balances and history are accurate.
    ///
    /// This asks the daemon the question directly (`waitforblockheight`) instead of polling a
    /// proxy for it. Never substitute a balance poll: the mempool stream credits an incoming
    /// payment at 0 confirmations, so a balance is satisfied *before* the confirming block is
    /// scanned - which is how a test can go on to read a height-dependent field (confirmations,
    /// `listsinceblock`, a `blockhash`) that the wallet has not written yet.
    ///
    /// The server-side wait is capped per call so a hung daemon still surfaces as this
    /// function's own timeout rather than an indefinite block.
    pub async fn wait_until_synced(&self, target: u64, timeout: Duration) -> Result<()> {
        self.wait_until_synced_inner(None, target, timeout).await
    }

    /// [`Zecd::wait_until_synced`] for a named wallet (`/wallet/<name>`). Each wallet scans on
    /// its own actor - and, when it overrides `[backend] server`, over its own upstream - so a
    /// multi-wallet stack has to wait for each one it is about to read.
    pub async fn wait_until_wallet_synced(
        &self,
        wallet: &str,
        target: u64,
        timeout: Duration,
    ) -> Result<()> {
        self.wait_until_synced_inner(Some(wallet), target, timeout)
            .await
    }

    async fn wait_until_synced_inner(
        &self,
        wallet: Option<&str>,
        target: u64,
        timeout: Duration,
    ) -> Result<()> {
        const MAX_SERVER_WAIT: Duration = Duration::from_secs(5);
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let which = wallet.unwrap_or("default");
                bail!("zecd wallet '{which}' did not sync to height {target} within {timeout:?}");
            }
            // Never 0: that is `waitforblockheight`'s "wait indefinitely".
            let wait_ms = remaining.min(MAX_SERVER_WAIT).as_millis().max(1) as u64;
            let params = json!([target, wait_ms]);
            let call = match wallet {
                Some(name) => self.call_wallet(name, "waitforblockheight", params).await,
                None => self.call("waitforblockheight", params).await,
            };
            match call {
                Ok(v) => {
                    if v.get("height").and_then(|h| h.as_u64()).unwrap_or(0) >= target {
                        return Ok(());
                    }
                }
                // The daemon may not be serving yet (restart tests reuse this); retry until the
                // deadline rather than failing on the first refused connection.
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    }

    async fn wait_until_rpc_up(&self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if self.call("uptime", json!([])).await.is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("zecd RPC did not come up within 30s");
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}

impl Drop for Zecd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A JSON-RPC failure: either a transport problem or a Bitcoin-Core-style `{code, message}`.
#[derive(Debug)]
pub enum RpcError {
    Transport(String),
    Rpc { code: i64, message: String },
}

impl RpcError {
    fn transport(s: String) -> Self {
        RpcError::Transport(s)
    }
    /// The Bitcoin Core error code, if this was an RPC-level error.
    pub fn code(&self) -> Option<i64> {
        match self {
            RpcError::Rpc { code, .. } => Some(*code),
            RpcError::Transport(_) => None,
        }
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Transport(s) => write!(f, "transport error: {s}"),
            RpcError::Rpc { code, message } => write!(f, "rpc error {code}: {message}"),
        }
    }
}

// =============================== helpers ===============================

/// JSON-RPC 1.0 call to a `zecd` (bitcoind's envelope, HTTP Basic auth), shared by the daemon
/// under test ([`Zecd::call`]) and the [`Funder`]'s own daemon.
async fn zecd_rpc_call(
    http: &reqwest::Client,
    url: String,
    user: &str,
    password: &str,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let body = json!({ "jsonrpc": "1.0", "id": "harness", "method": method, "params": params });
    let resp = http
        .post(url)
        .basic_auth(user, Some(password))
        .json(&body)
        .send()
        .await
        .map_err(|e| RpcError::transport(e.to_string()))?;
    let envelope: Value = resp
        .json()
        .await
        .map_err(|e| RpcError::transport(format!("decoding response: {e}")))?;
    if let Some(err) = envelope.get("error").filter(|e| !e.is_null()) {
        let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
        let message = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        return Err(RpcError::Rpc { code, message });
    }
    Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
}

/// Format zatoshis as an 8-dp ZEC decimal string, the amount shape zecd's send RPCs take.
pub fn zec_str(zat: u64) -> String {
    format!("{}.{:08}", zat / 100_000_000, zat % 100_000_000)
}

/// Lowercase hex, for the `z_sendmany` memo field (a text memo goes on the wire hex-encoded).
/// A four-line helper rather than a `hex` dependency the harness needs nowhere else.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// JSON-RPC 2.0 call to zebrad; returns the `result` or an error carrying the message.
async fn zebra_rpc_call(url: &str, method: &str, params: Value) -> Result<Value> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let resp = reqwest::Client::new()
        .post(url)
        .json(&body)
        .send()
        .await
        .context("zebra rpc request")?;
    let envelope: Value = resp.json().await.context("decode zebra rpc response")?;
    if let Some(err) = envelope.get("error").filter(|e| !e.is_null()) {
        bail!("zebra rpc error from {method}: {err}");
    }
    Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
}

fn tail(s: &str, lines: usize) -> String {
    let all: Vec<&str> = s.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// Send a named signal (e.g. `STOP`, `CONT`) to a process via the portable `kill` binary
/// (avoids a libc dependency for the harness's two niche uses).
fn signal_process(pid: u32, sig: &str) -> Result<()> {
    let status = Command::new("kill")
        .arg(format!("-{sig}"))
        .arg(pid.to_string())
        .status()
        .with_context(|| format!("spawn kill -{sig} {pid}"))?;
    anyhow::ensure!(status.success(), "kill -{sig} {pid} exited with {status}");
    Ok(())
}

fn reset_datadir(datadir: &Path, cfg: &ZecdConfig) -> Result<()> {
    for entry in std::fs::read_dir(datadir).context("read datadir for reset")? {
        let path = entry?.path();
        if path.is_dir() {
            let _ = std::fs::remove_dir_all(&path);
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
    write_zecd_toml(datadir, cfg)
}

/// Run `zecd init` for one wallet, returning the generated mnemonic (printed on stdout by a
/// fresh init; `None` on the restore path, which prints none). The restore path applies to
/// the default wallet only: the phrase from [`ZecdConfig::restore_mnemonic`] is fed on stdin
/// and `--birthday` is passed when set.
fn run_zecd_init(
    bin: &Path,
    datadir: &Path,
    wallet: &str,
    cfg: &ZecdConfig,
) -> Result<Option<String>> {
    let mut args: Vec<String> = vec![
        "--datadir".into(),
        datadir.to_str().unwrap().into(),
        "--regtest".into(),
        "init".into(),
        "--wallet".into(),
        wallet.into(),
    ];
    let restore = (wallet == "default")
        .then(|| cfg.restore_mnemonic.clone())
        .flatten();
    let ufvk = (wallet == "default").then(|| cfg.ufvk.clone()).flatten();
    if restore.is_some() {
        args.push("--restore".into());
    }
    if let Some(key) = &ufvk {
        args.push("--ufvk".into());
        args.push(key.clone());
    }
    if restore.is_some() || ufvk.is_some() {
        if let Some(b) = cfg.birthday {
            args.push("--birthday".into());
            args.push(b.to_string());
        }
    }
    // The spending `default` wallet may be created passphrase-encrypted; the passphrase is
    // passed out-of-band via `ZECD_WALLET_PASSPHRASE` (never on the command line). `--encrypt`
    // is incompatible with `--ufvk`, so it only applies to the seed-bearing default wallet.
    let encrypt = (wallet == "default" && ufvk.is_none())
        .then(|| cfg.encrypt_passphrase.clone())
        .flatten();
    if encrypt.is_some() {
        args.push("--encrypt".into());
    }
    let mut command = Command::new(bin);
    command
        .args(&args)
        .stdin(if restore.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(pass) = &encrypt {
        command.env("ZECD_WALLET_PASSPHRASE", pass);
    }
    let mut child = command.spawn().context("spawn zecd init")?;
    if let Some(phrase) = &restore {
        use std::io::Write as _;
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(format!("{phrase}\n").as_bytes())
            .context("write the mnemonic to zecd init")?;
    }
    let out = child.wait_with_output().context("wait for zecd init")?;
    if !out.status.success() {
        bail!(
            "zecd init --wallet {wallet} failed ({}):\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let phrase = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok((!phrase.is_empty()).then_some(phrase))
}

/// Init the `default` wallet, retried while lightwalletd catches up to the chain tip. Just
/// after launch lightwalletd may still be ingesting from zebrad, so `zecd init` (which contacts
/// it for `get_latest_block` + `get_tree_state`) is retried, resetting the datadir between
/// attempts so a partial init can't wedge the next one. Returns the generated mnemonic.
async fn init_default_with_retry(
    bin: &Path,
    datadir: &Path,
    cfg: &ZecdConfig,
) -> Result<Option<String>> {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match run_zecd_init(bin, datadir, "default", cfg) {
            Ok(mnemonic) => return Ok(mnemonic),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e.context("zecd init failed after retries"));
                }
                reset_datadir(datadir, cfg)?;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

/// Run `zecd init --wallet <wallet> --ufvk <ufvk>` to create a watch-only wallet (no spending
/// material). `birthday` sets the scan start (`init --ufvk` fetches GetTreeState(birthday-1),
/// so genesis/height-1 are rejected - pass ≥ 2).
fn run_zecd_init_watch_only(
    bin: &Path,
    datadir: &Path,
    wallet: &str,
    ufvk: &str,
    birthday: Option<u32>,
) -> Result<()> {
    let mut args: Vec<String> = vec![
        "--datadir".into(),
        datadir.to_str().unwrap().into(),
        "--regtest".into(),
        "init".into(),
        "--wallet".into(),
        wallet.into(),
        "--ufvk".into(),
        ufvk.into(),
    ];
    if let Some(b) = birthday {
        args.push("--birthday".into());
        args.push(b.to_string());
    }
    let out = Command::new(bin)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn zecd init --ufvk")?
        .wait_with_output()
        .context("wait for zecd init --ufvk")?;
    if !out.status.success() {
        bail!(
            "zecd init --wallet {wallet} --ufvk failed ({}):\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Run the `zecd config` commands against a datadir's freshly written `zecd.toml` and require
/// them to agree with the daemon that is about to start on that same file: `config check` must
/// pass it, and what `config show` renders from it must itself be a config `config check`
/// accepts. Offline and read-only (no datadir lock, nothing written to the datadir), so it
/// costs three process spawns.
///
/// The second half is the renderer's schema contract - `config show` prints every resolved
/// setting by its real key, so a renderer that drifts from what the parser accepts emits
/// something that looks authoritative and that zecd would refuse. Offline fixtures pin that
/// property already; running it here puts it on the widest configs in the tree, and on the
/// shapes only the harness builds - light mode, transparent pools, multiwallet, the `[spend]`
/// knobs.
///
/// Warnings are expected here and do not fail the check - at this point no wallet has been
/// initialised yet, which the command reports as exactly that. `--strict` would turn that
/// normal state into a failure.
fn assert_config_commands_agree(bin: &Path, datadir: &Path) -> Result<()> {
    let conf = datadir.join("zecd.toml");
    run_config_check(bin, &conf)
        .context("zecd config check rejected the config this test is about to run zecd on")?;

    let out = Command::new(bin)
        .args(["config", "show", "--conf", conf.to_str().unwrap()])
        .output()
        .context("spawn zecd config show")?;
    if !out.status.success() {
        bail!(
            "zecd config show failed on the config this test is about to run zecd on ({}):\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Rendered outside the datadir: the daemon reads only `zecd.toml`, but a test that asserts
    // on datadir contents should not have to know about this check.
    let rendered_dir = tempfile::tempdir().context("temp dir for the rendered config")?;
    let rendered = rendered_dir.path().join("effective.toml");
    std::fs::write(&rendered, &out.stdout).context("write the rendered config")?;
    run_config_check(bin, &rendered)
        .context("zecd config check rejected the config zecd config show rendered")?;
    Ok(())
}

/// Run `zecd config check` on the funder's `zecd.toml` **with the funder's own binary**, which
/// is the whole point: that binary is a pinned older release, so this is the "a config valid for
/// one build is refused by another" case, checked offline before the daemon starts.
///
/// It gives [`write_funder_toml`]'s invariant - only long-stable keys, because a knob added on
/// this branch is an unknown field to the pinned release - an enforcer other than a comment.
/// Without it, violating that invariant surfaces as every funded test timing out waiting for a
/// funder that exited at startup.
///
/// A funder release predating `config check` answers with a usage error, which
/// [`run_config_check`] would report as a *config* failure - sending the reader to
/// [`write_funder_toml`] when the real cause is the pin. So probe for the subcommand first and
/// name that cause instead.
///
/// A missing subcommand is a hard failure, not a skip. `ZECD_FUNDER_IMAGE` is pinned by this
/// repo, so a funder that cannot answer is a pin someone edited rather than an environment we
/// happen to run in (the distinction from `ZECD_REGTEST_REQUIRE_SHIELDED_COINBASE`, which keys
/// on whichever zebrad image is present and so defaults the other way) - and a silent skip
/// inside a green run is exactly how this assertion sat inert for its whole life.
/// [`allow_funder_without_config_check`] is the deliberate escape hatch.
fn assert_funder_config_check_passes(bin: &Path, dir: &Path) -> Result<()> {
    let probe = Command::new(bin)
        .args(["config", "check", "--help"])
        .output()
        .context("spawn zecd config check --help")?;
    if !probe.status.success() {
        if !allow_funder_without_config_check() {
            bail!(
                "the pinned funder zecd has no `config check` (exit {}): ZECD_FUNDER_IMAGE points \
                 at a release older than 0.6.0. Advance the pin, or set \
                 ZECD_REGTEST_ALLOW_FUNDER_WITHOUT_CONFIG_CHECK=1 to skip this assertion - which \
                 is what a bisect walking the pin backwards wants.",
                probe.status
            );
        }
        eprintln!(
            "WARN skipping the funder config assertion by request \
             (ZECD_REGTEST_ALLOW_FUNDER_WITHOUT_CONFIG_CHECK): the pinned funder zecd has no \
             `config check` (exit {})",
            probe.status
        );
        return Ok(());
    }
    run_config_check(bin, &dir.join("zecd.toml")).context(
        "the pinned funder release rejects the config the harness wrote for it - \
         write_funder_toml must use only keys that release knows",
    )
}

/// Whether a funder binary without `config check` is tolerated:
/// `ZECD_REGTEST_ALLOW_FUNDER_WITHOUT_CONFIG_CHECK=1`. Every release from 0.6.0 on carries the
/// command, so the only thing this is for is walking `ZECD_FUNDER_IMAGE` *backwards* - a bisect
/// chasing some unrelated symptom, which should not have every funded stack die at funder init.
fn allow_funder_without_config_check() -> bool {
    std::env::var("ZECD_REGTEST_ALLOW_FUNDER_WITHOUT_CONFIG_CHECK")
        .is_ok_and(|v| !v.is_empty() && v != "0")
}

/// One `zecd config check --conf <file>` run; `Err` carries the command's own output, which is
/// the part worth reading when it fails.
fn run_config_check(bin: &Path, conf: &Path) -> Result<()> {
    let out = Command::new(bin)
        .args(["config", "check", "--conf", conf.to_str().unwrap()])
        .output()
        .context("spawn zecd config check")?;
    if !out.status.success() {
        bail!(
            "({}):\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Run `zecd export-ufvk --wallet <wallet>` against a datadir (reads the wallet DB directly; no
/// running daemon required) and return the printed Unified Full Viewing Key (the last non-empty
/// stdout line).
fn export_ufvk_from_datadir(datadir: &Path, wallet: &str) -> Result<String> {
    let out = Command::new(zecd_bin())
        .args([
            "--datadir",
            datadir.to_str().unwrap(),
            "--regtest",
            "export-ufvk",
            "--wallet",
            wallet,
        ])
        .output()
        .context("spawn zecd export-ufvk")?;
    if !out.status.success() {
        bail!(
            "zecd export-ufvk failed ({}):\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("export-ufvk printed nothing on stdout"))
}

fn write_zecd_toml(datadir: &Path, cfg: &ZecdConfig) -> Result<()> {
    // The single upstream: a local zebrad JSON-RPC endpoint (full mode), or - when
    // `lightwalletd_grpc_port` is set - a local plaintext lightwalletd (light mode).
    let server = match cfg.lightwalletd_grpc_port {
        Some(grpc_port) => format!("http://127.0.0.1:{grpc_port}"),
        None => format!("zebra://127.0.0.1:{}", cfg.zebra_rpc_port),
    };
    // NB no `[backend] assume_transparent_in_compact_blocks` in light mode. The harness builds
    // lightwalletd from a release that advertises the versioned protocol
    // (`GetLightdInfo.lightwalletProtocolVersion`, first populated in v0.5.4), so zecd's own
    // connect-time probe decides - which is the path a real light-mode deployment takes, and the
    // one the transparent lwd suites never exercised while the harness asserted the capability
    // out of band. A local `LIGHTWALLETD_BIN` older than 0.5.4 now refuses transparent wallets,
    // exactly as it would in production.
    // Optional `[spend]` knobs: `cache_proving_key` (no current test - see the field's docs),
    // `privacy_policy` (fully-transparent spend e2e), `pipeline_proving` and
    // `orchard_action_limit` (stress test), `max_tx_bytes` (merge e2e). Emit the section only
    // if at least one is set.
    let spend_section = {
        let mut lines = String::new();
        if let Some(b) = cfg.cache_proving_key {
            lines.push_str(&format!("cache_proving_key = {b}\n"));
        }
        if let Some(p) = &cfg.privacy_policy {
            lines.push_str(&format!("privacy_policy = \"{p}\"\n"));
        }
        if let Some(b) = cfg.pipeline_proving {
            lines.push_str(&format!("pipeline_proving = {b}\n"));
        }
        if let Some(n) = cfg.orchard_action_limit {
            lines.push_str(&format!("orchard_action_limit = {n}\n"));
        }
        if let Some(n) = cfg.max_tx_bytes {
            lines.push_str(&format!("max_tx_bytes = {n}\n"));
        }
        if lines.is_empty() {
            String::new()
        } else {
            format!("\n[spend]\n{lines}")
        }
    };
    // The default wallet plus any extra `[wallets.<name>]` entries (multiwallet tests). No
    // explicit `dir`: the wallets land wherever zecd puts them by default (`<datadir>/<name>`,
    // with the databases under `<name>/zec/lrz/`), so the harness exercises the same path
    // resolution an operator gets. Tests that need a path ask [`Zecd::wallet_dir`] or
    // [`Zecd::engine_dir`] rather than assuming one.
    //
    // A per-wallet `server` override, when this stack gives the wallet its own upstream.
    let wallet_server =
        |name: &str| match cfg.wallet_servers.iter().find(|(wallet, _)| wallet == name) {
            Some((_, server)) => format!("server = \"{server}\"\n"),
            None => String::new(),
        };
    let mut wallets = format!("[wallets.default]\n{}", wallet_server("default"));
    for name in cfg
        .extra_wallets
        .iter()
        .chain(&cfg.extra_watch_only_wallets)
    {
        wallets.push_str(&format!("\n[wallets.{name}]\n{}", wallet_server(name)));
    }
    // Optional [pools] section (multi-pool / Sapling e2e, and/or transparent receiving); omitted
    // entirely → Orchard-only, no transparent.
    let pools = if cfg.pools.is_some() || cfg.transparent {
        let mut s = String::from("\n[pools]\n");
        if let Some((enabled, receivers)) = &cfg.pools {
            let list = |v: &[String]| {
                v.iter()
                    .map(|p| format!("\"{p}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            s.push_str(&format!(
                "enabled = [{}]\ndefault_receivers = [{}]\n",
                list(enabled),
                list(receivers)
            ));
        }
        if cfg.transparent {
            s.push_str("transparent = true\n");
            if let Some(g) = cfg.transparent_gap_limit {
                s.push_str(&format!("transparent_gap_limit = {g}\n"));
            }
            if let Some(n) = cfg.transparent_initial_scan {
                s.push_str(&format!("transparent_initial_scan = {n}\n"));
            }
            if let Some(a) = cfg.transparent_allow_beyond_recovery_window {
                s.push_str(&format!("transparent_allow_beyond_recovery_window = {a}\n"));
            }
            if let Some(t) = cfg.transparent_gap_warn_threshold {
                s.push_str(&format!("transparent_gap_warn_threshold = {t}\n"));
            }
        }
        s
    } else {
        String::new()
    };
    wallets.push_str(&pools);
    // `[fleet]` only when there is a fleet: an absent section is the pre-fleet default, and every
    // other regtest must keep exercising exactly that.
    if !cfg.fleet.is_empty() {
        wallets.push_str("\n[fleet]\n");
        // The fleet is experimental and off by default, so a harness that writes manifests must
        // also ask for it - exactly as a real deployment does.
        wallets.push_str("enabled = true\n");
        if let Some(n) = cfg.fleet_shard_size {
            wallets.push_str(&format!("shard_size = {n}\n"));
        }
    }
    // Fast reconnect backoff (1..2s) so outage-recovery tests converge quickly.
    let toml = format!(
        r#"network = "regtest"
datadir = "{datadir}"
default_wallet = "default"

{wallets}
[backend]
server = "{server}"
connect_timeout_secs = 5
reconnect_base_secs = 1
reconnect_max_secs = 2

[rpc]
bind = "127.0.0.1"
port = {rpc_port}
user = "{user}"
password = "{password}"

[keys]
auto_unlock = true

[sync]
interval_secs = 2
rebroadcast_secs = {rebroadcast}
{fetch_memos}
[health]
enabled = true
bind = "127.0.0.1"
port = {health_port}
{readiness}{spend_section}"#,
        datadir = datadir.display(),
        wallets = wallets,
        server = server,
        rpc_port = cfg.rpc_port,
        user = cfg.rpc_user,
        password = cfg.rpc_password,
        rebroadcast = cfg.rebroadcast_secs,
        fetch_memos = match cfg.fetch_memos {
            Some(b) => format!("fetch_memos = {b}\n"),
            None => String::new(),
        },
        health_port = cfg.health_port(),
        readiness = cfg
            .readiness
            .as_ref()
            .map(|m| format!("readiness = \"{m}\"\n"))
            .unwrap_or_default(),
        spend_section = spend_section,
    );
    std::fs::write(datadir.join("zecd.toml"), toml)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_port_stays_below_the_ephemeral_floor_and_binds() {
        let mut last = None;
        for _ in 0..8 {
            let port = pick_port().expect("pick a port");
            assert!(
                (20000..32000).contains(&port),
                "picked port {port} outside the non-ephemeral probe range"
            );
            assert_ne!(Some(port), last, "cursor must advance between picks");
            let _hold = TcpListener::bind(("127.0.0.1", port)).expect("picked port is bindable");
            last = Some(port);
        }
    }

    /// Concurrent callers must never be handed the same port. This is the shape that broke the
    /// tier when the harness first ran a binary's two tests side by side: both stacks got the
    /// same port from `pick_port`, and the second daemon to bind it died with `Address already
    /// in use`. Ports are held (not released) until every thread has picked, which is what the
    /// real callers do - they hand the port to a daemon that binds it moments later.
    #[test]
    fn concurrent_picks_never_collide() {
        const THREADS: usize = 8;
        const PER_THREAD: usize = 16;
        let picked = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    let mut held = Vec::new();
                    for _ in 0..PER_THREAD {
                        let port = pick_port().expect("pick a port");
                        held.push((port, TcpListener::bind(("127.0.0.1", port))));
                    }
                    picked.lock().unwrap().extend(held);
                });
            }
        });
        let picked = picked.into_inner().unwrap();
        assert_eq!(picked.len(), THREADS * PER_THREAD);
        for (port, bound) in &picked {
            assert!(bound.is_ok(), "port {port} was handed out twice");
        }
        let unique: std::collections::HashSet<u16> = picked.iter().map(|(p, _)| *p).collect();
        assert_eq!(unique.len(), picked.len(), "duplicate ports handed out");
    }

    /// The zakura-only mempool relay policy: present, naming the consensus block limit, on the
    /// zakura leg and absent on zebra - where the key does not exist and zebra's
    /// `deny_unknown_fields` config would refuse to start on it.
    #[test]
    fn the_mempool_relay_policy_is_written_for_zakura_only() {
        assert_eq!(mempool_policy_section(RegtestNode::Zebra), "");
        let zakura = mempool_policy_section(RegtestNode::Zakura);
        assert!(zakura.starts_with("[mempool]\n"), "{zakura}");
        assert!(
            zakura.contains(&format!("max_transaction_bytes = {MAX_BLOCK_BYTES}")),
            "{zakura}"
        );
        // A trailing blank line: the section is spliced straight in front of `[mining]`.
        assert!(zakura.ends_with("\n\n"), "{zakura}");

        // And it lands in the rendered config as its own top-level table, ahead of `[mining]`.
        let render =
            |node| zebrad_toml(1, 2, SEED_MINER_ADDRESS, "/tmp/state", 8, None, None, node);
        let zakura_toml = render(RegtestNode::Zakura);
        let mempool_at = zakura_toml
            .find("\n[mempool]\n")
            .expect("[mempool] section");
        let mining_at = zakura_toml.find("\n[mining]\n").expect("[mining] section");
        assert!(mempool_at < mining_at, "{zakura_toml}");
        assert!(!render(RegtestNode::Zebra).contains("[mempool]"));
    }

    /// NU7 is written into the activation table only when a height is given, directly after
    /// NU6.3 so the table stays in upgrade order; the default config is unchanged.
    #[test]
    fn the_nu7_activation_line_is_written_only_when_asked_for() {
        let without = zebrad_toml(
            1,
            2,
            SEED_MINER_ADDRESS,
            "/tmp/state",
            8,
            None,
            None,
            RegtestNode::Zebra,
        );
        assert!(!without.contains("NU7"), "{without}");
        assert!(!without.contains("NU8"), "{without}");
        let with = zebrad_toml(
            1,
            2,
            SEED_MINER_ADDRESS,
            "/tmp/state",
            8,
            Some(12),
            None,
            RegtestNode::Zebra,
        );
        assert!(with.contains("\"NU6.3\" = 8\nNU7 = 12\n"), "{with}");
        assert!(!with.contains("NU8"), "{with}");
    }

    /// NU8 is written into the activation table only when a height is given, directly after NU7
    /// so the table stays in upgrade order.
    #[test]
    fn the_nu8_activation_line_is_written_only_when_asked_for() {
        let with = zebrad_toml(
            1,
            2,
            SEED_MINER_ADDRESS,
            "/tmp/state",
            8,
            Some(12),
            Some(16),
            RegtestNode::Zebra,
        );
        assert!(
            with.contains("\"NU6.3\" = 8\nNU7 = 12\nNU8 = 16\n"),
            "{with}"
        );
    }

    #[test]
    fn port_window_defaults_to_the_whole_non_ephemeral_range() {
        // No env set in this process (the parallel driver sets it per test *binary*, and the unit
        // tests run in the lib target, which the driver never slices).
        let (lo, span) = port_window();
        assert_eq!((lo, span), (DEFAULT_PORT_LO, DEFAULT_PORT_SPAN));
        assert!(u32::from(lo) + u32::from(span) <= 32768);
    }
}
