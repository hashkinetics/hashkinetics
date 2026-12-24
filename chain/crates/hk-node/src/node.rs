//! Node trait implementation — mirrors the engine example's node.rs with HkContext.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::task::JoinHandle;
use tracing::{error, info, Instrument};

use malachitebft_app_channel::app::events::{RxEvent, TxEvent};
use malachitebft_app_channel::app::node::{EngineHandle, Node, NodeHandle};
use malachitebft_app_channel::app::types::Keypair;

use hk_consensus::{HkAddress, HkContext, HkHeight, HkPriv, HkPub, HkSigningProvider};

use crate::codec::HkCodec;
use crate::config::{load_config, Config};
use crate::genesis::HkGenesis;
use crate::state::HkApp;

/// HR-7 (v0.19.12): one line per attach naming the state file and where its tree stands —
/// the position the file carried, leaf 0 of a fresh tree when no file existed, or used up (a
/// file at the end of its tree, or a damaged or foreign file the attach retired, which `HkPriv`
/// also logs as one `error!` line; `hk_crypto::hashsig::HashSigner::attach_persistence_with_floor`).
/// `start` attaches `consensus_state.bin`, the master seed's epoch-0 tree; a validator
/// whose key has rotated moves to its epoch's file once the chain state is restored
/// (`HkApp::adopt_epoch_signer`), so the line says which tree it describes.
fn log_signer_attached(sk: &HkPriv, state_file: &std::path::Path, state_file_existed: bool) {
    let file = state_file
        .file_name()
        .map_or_else(|| state_file.display().to_string(), |n| n.to_string_lossy().into_owned());
    let exhausted = sk.remaining() == 0;
    let stands = if exhausted {
        "used up: this tree will not sign again".to_string()
    } else if state_file_existed {
        format!("resuming at leaf {} (position read from the file)", sk.used())
    } else {
        "no file: a fresh tree starts at leaf 0".to_string()
    };
    info!(
        state_file = file.as_str(),
        used = sk.used(),
        remaining = sk.remaining(),
        exhausted,
        "consensus signer attached to {} (the master seed's epoch-0 tree; a rotated key moves to its epoch's file once the chain state is restored) — {}",
        file,
        stands
    );
}

/// v0.19.14: one `hk-node start` per validator home. The operational signer keeps its place in
/// the one-time tree in memory and reads the state file only when it attaches, so a home is
/// run by exactly one process. `start` takes an exclusive advisory lock on `<HOME>/signer.lock`
/// before the signer attaches and holds it until the process ends; while it is held, a second
/// `start` on the same home is refused. The operating system releases the lock when the process
/// ends, however it ends, so nothing is left to clean up. The lock is per host: it does
/// not see the same home started on another machine, nor a copy of the home. When taking the
/// lock fails for any reason other than a held lock (as on a file system that cannot lock),
/// the node says so once and starts (the rule is then the operator's to keep). The lock is
/// the file itself: an operator must never delete `signer.lock` while a node runs on the home.
pub(crate) fn lock_home(home: &std::path::Path) -> eyre::Result<()> {
    let path = home.join("signer.lock");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        // The lock file is the owner's alone: no other local user can open it to hold the lock.
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path).map_err(|e| eyre::eyre!("{}", lock_open_error(&path, &e)))?;
    match file.try_lock() {
        Ok(()) => {
            // Held for the life of the process: this handle is never closed.
            std::mem::forget(file);
            info!(lock = %path.display(), "home locked: no second hk-node start on this home on this host while this process runs");
            Ok(())
        }
        Err(std::fs::TryLockError::WouldBlock) => eyre::bail!(
            "another hk-node process is running on this home ({}): a validator home runs in \
             exactly one process. Stop that process first, and never run a copy of a home beside it.",
            home.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => {
            tracing::warn!(
                %e,
                lock = %path.display(),
                "the home cannot be locked on this file system — make sure no second process runs this home"
            );
            Ok(())
        }
    }
}

/// v0.19.14: why the home lock could not be opened. A lock file that this node's user may not
/// open is named with the two causes that keep a user out (the file, or the home, belongs to
/// another user; or the file's mode), with what to do.
fn lock_open_error(path: &std::path::Path, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "cannot open the home lock {}: {e}. This node's user may not open the lock file: it, or \
             the home, belongs to another user than the one this node runs as (as when a node was \
             started on this home as that user before), or its mode keeps this user out. \
             Run the node as the user that owns the home, or give the lock file to this node's user \
             (chown) while no node runs on the home. Never delete the lock file while a node runs \
             on the home",
            path.display()
        )
    } else {
        format!("cannot open the home lock {}: {e}", path.display())
    }
}

/// v0.19.14: the switches made for throwaway runs and benches, as the environment `var` sets
/// them: no store at all, a mempool log that is not synced, a window of decided heights with
/// no bound, one commit made to fail (the devnet gate's
/// `HK_DEVNET_FAIL_COMMIT_AT`, state.rs). On a network that pins its proof system (a real network: the same signal the
/// verifier check in `start` uses) a node refuses to start with one of them set, unless `HK_ALLOW_DEVNET_SWITCHES=1`
/// says the operator means it. `HK_NO_PERSIST` and `HK_DEVNET_FAIL_COMMIT_AT` are named when
/// they are set at all (the second whatever its value, also one the node reads as no height),
/// the other two at the value `0`, where the node acts on them.
/// The fifth is the rotation demo's trigger, `HK_ROTATE_EVERY`: with it a seat issues a key
/// rotation every so many heights, so its blocks carry a certificate and its home takes a
/// new signer state file each time. It is named at a number above 0, where the node acts on
/// it. `HK_MIN_BLOCK_INTERVAL_MS` (how long a round-0 proposer waits; `0` is the bench value)
/// is not on the list: it changes when this node proposes, and nothing of what a node
/// writes, checks or signs.
fn devnet_switches_set(var: impl Fn(&str) -> Option<String>) -> Vec<&'static str> {
    let mut set = Vec::new();
    if var("HK_NO_PERSIST").is_some() {
        set.push("HK_NO_PERSIST");
    }
    if var("HK_WAL_FSYNC").as_deref() == Some("0") {
        set.push("HK_WAL_FSYNC=0");
    }
    if var("HK_DECIDED_WINDOW").and_then(|v| v.parse::<u64>().ok()) == Some(0) {
        set.push("HK_DECIDED_WINDOW=0");
    }
    if var("HK_DEVNET_FAIL_COMMIT_AT").is_some() {
        set.push("HK_DEVNET_FAIL_COMMIT_AT");
    }
    if var("HK_ROTATE_EVERY").and_then(|v| v.parse::<u64>().ok()).is_some_and(|n| n > 0) {
        set.push("HK_ROTATE_EVERY");
    }
    set
}

#[derive(Clone)]
pub struct App {
    pub home_dir: PathBuf,
    pub start_height: Option<HkHeight>,
    /// Filled by `start` before it starts the engine; `get_signing_provider` hands the engine
    /// this same signer, and HkApp holds it for live key rotation. Shared across clones (Arc),
    /// so the clone the engine uses reads what `start` wrote.
    rotation_slot: Arc<Mutex<Option<HkPriv>>>,
    /// v0.19.14: this seat's sign record, opened by `start` before it starts the engine and
    /// handed to the engine's provider beside the signer (`get_signing_provider`); HkApp holds
    /// the same record and closes a height in it when the height is decided.
    record_slot: Arc<Mutex<Option<hk_consensus::SignRecord>>>,
}

impl App {
    pub fn new(home_dir: PathBuf, start_height: Option<HkHeight>) -> Self {
        Self {
            home_dir,
            start_height,
            rotation_slot: Arc::new(Mutex::new(None)),
            record_slot: Arc::new(Mutex::new(None)),
        }
    }

    fn config_path(&self) -> PathBuf {
        self.home_dir.join("config.toml")
    }

    fn genesis_path(&self) -> PathBuf {
        self.home_dir.join("genesis.json")
    }

    fn key_path(&self) -> PathBuf {
        self.home_dir.join("priv_validator_key.json")
    }
}

pub struct Handle {
    pub app: JoinHandle<()>,
    pub engine: EngineHandle,
    pub tx_event: TxEvent<HkContext>,
}

#[async_trait]
impl NodeHandle<HkContext> for Handle {
    fn subscribe(&self) -> RxEvent<HkContext> {
        self.tx_event.subscribe()
    }

    async fn kill(&self, _reason: Option<String>) -> eyre::Result<()> {
        self.engine.actor.kill_and_wait(None).await?;
        self.app.abort();
        self.engine.handle.abort();
        Ok(())
    }
}

#[async_trait]
impl Node for App {
    type Context = HkContext;
    type Config = Config;
    type Genesis = HkGenesis;
    /// The key file is the validator's 32-byte master seed. Both keys derive from it:
    /// consensus = LMS/HSS (HkPriv), network identity = libp2p Ed25519.
    type PrivateKeyFile = [u8; 32];
    type SigningProvider = HkSigningProvider;
    type NodeHandle = Handle;

    fn get_home_dir(&self) -> PathBuf {
        self.home_dir.to_owned()
    }

    fn load_config(&self) -> eyre::Result<Self::Config> {
        load_config(self.config_path())
    }

    fn get_address(&self, pk: &HkPub) -> HkAddress {
        HkAddress::from_public_key(pk)
    }

    fn get_public_key(&self, pk: &HkPriv) -> HkPub {
        pk.public()
    }

    /// Network/transport identity: libp2p Ed25519 (peer auth, NOT ledger
    /// security — the consensus votes are hash-based), derived from the master
    /// seed through a tagged SHAKE-256 (v0.19.10, I-1). Until then the transport
    /// secret WAS the 32-byte master seed, the same bytes that derive the HSS
    /// operational keys and the SLH-DSA root that certifies rotations: a leak of
    /// the transport key would have been a full seat takeover. Key separation
    /// costs one derivation; every seat's peer ID changes once at the upgrade
    /// (`persistent_peers` are plain multiaddrs, so dialing is unaffected).
    fn get_keypair(&self, pk: HkPriv) -> Keypair {
        let transport_seed = hk_crypto::hash::shake256_32("hk/v1/transport-identity", &[&pk.seed]);
        Keypair::ed25519_from_bytes(transport_seed).unwrap()
    }

    fn load_private_key(&self, file: Self::PrivateKeyFile) -> HkPriv {
        HkPriv::from_seed(file)
    }

    /// K2 (v0.16.0): `priv_validator_key.json` may be sealed (`hk-node key-seal HOME`);
    /// the passphrase comes from `HK_KEY_PASSPHRASE`, `HK_KEY_PASSPHRASE_FILE`, a systemd
    /// `LoadCredential=hk-key-passphrase:…`, or a prompt when started on a terminal.
    fn load_private_key_file(&self) -> eyre::Result<Self::PrivateKeyFile> {
        let raw = crate::keys::read_secret(&self.key_path(), crate::keys::Secret::ValidatorKey)?;
        serde_json::from_str(&raw).map_err(Into::into)
    }

    fn get_signing_provider(&self, _private_key: HkPriv) -> Self::SigningProvider {
        // The operational signer `start` built and stashed — a shared handle, so the engine's
        // provider and HkApp advance the SAME tree (single writer + live rotation), and the
        // signer owns the durable state file (reserve-then-sign). v0.19.14: the provider is
        // always the handle `start` stashed before it starts the engine, its only caller: one
        // tree, one signer, one writer of the state file.
        let sk = self
            .rotation_slot
            .lock()
            .unwrap()
            .clone()
            .expect("`start` stashes the operational signer before the engine asks for its provider");
        // v0.19.14: and on this seat's sign record, which `start` opened from the home: the
        // engine never signs a vote or a proposal the record does not allow.
        let record = self
            .record_slot
            .lock()
            .unwrap()
            .clone()
            .expect("`start` opens the sign record before the engine asks for its provider");
        HkSigningProvider::with_record(sk, record)
    }

    fn load_genesis(&self) -> eyre::Result<Self::Genesis> {
        let raw = std::fs::read_to_string(self.genesis_path())?;
        serde_json::from_str(&raw).map_err(Into::into)
    }

    async fn start(&self) -> eyre::Result<Handle> {
        // v0.19.14: one process per home, before anything of the signer is read (`lock_home`).
        lock_home(&self.home_dir)?;
        let config = self.load_config()?;
        let span = tracing::error_span!("node", moniker = %config.moniker);
        let _enter = span.enter();
        // v0.19.13: the value-sync response budget in effect (`config::load_config` holds the
        // configured number to the request-response frame).
        tracing::info!(
            sync_response_bytes = config.value_sync.max_response_size.0,
            rpc_frame_bytes = config.consensus.p2p.rpc_max_size.0,
            "Value-sync response budget in effect"
        );

        // v0.19.14: the genesis is read here, before the key and the signer, so that a start
        // which is refused for its switches (below) has touched nothing of either.
        let genesis = self.load_genesis()?;
        // v0.19.14: which `HK_*` variables this process was started with, by name only (a
        // value can be a secret), so the node's log shows what was set.
        let mut overrides: Vec<String> = std::env::vars_os()
            .filter_map(|(k, _)| k.into_string().ok())
            .filter(|k| k.starts_with("HK_"))
            .collect();
        overrides.sort();
        info!(?overrides, "HK_ environment variables set for this process (names only)");
        // v0.19.14: the throwaway-run switches are refused on a pinned network
        // (`devnet_switches_set`).
        let switches = devnet_switches_set(|k| std::env::var(k).ok());
        if !switches.is_empty() && genesis.vk_pins.is_some() {
            let meant = std::env::var("HK_ALLOW_DEVNET_SWITCHES").map(|v| v == "1").unwrap_or(false);
            if !meant {
                eyre::bail!(
                    "this network pins its proof system (genesis.vk_pins) and {} set: these \
                     switches are for throwaway runs and benches, not for a node of a real \
                     network. Remove {} from the environment (the unit file) and start again. \
                     HK_ALLOW_DEVNET_SWITCHES=1 overrides for a deliberate experiment.",
                    if switches.len() == 1 { format!("{} is", switches[0]) } else { format!("{} are", switches.join(", ")) },
                    if switches.len() == 1 { "it" } else { "them" },
                );
            }
            tracing::warn!(?switches, "throwaway-run switches are in effect on a pinned network (HK_ALLOW_DEVNET_SWITCHES=1)");
        }

        let private_key_file = self.load_private_key_file()?;
        let private_key = self.load_private_key(private_key_file);
        let public_key = self.get_public_key(&private_key);
        let address = self.get_address(&public_key);
        // Build the ONE operational signer now (persistent) and stash a shared clone: the
        // engine's provider (via get_signing_provider) and HkApp then advance the SAME tree
        // — single writer, plus a handle HkApp uses to rotate the live key. HkApp signs no
        // consensus messages itself; it only swaps the tree when a RotationCert commits.
        let state_path = self.home_dir.join("consensus_state.bin");
        let state_file_existed = std::fs::symlink_metadata(&state_path).is_ok();
        let op_handle = private_key.into_persistent(state_path.clone());
        log_signer_attached(&op_handle, &state_path, state_file_existed);
        *self.rotation_slot.lock().unwrap() = Some(op_handle.clone());
        // HK-R6: shared validator-set history. HkApp maintains it (genesis seed,
        // snapshot reseed, append per committed rotation); the engine reads it via
        // `HkContext::validator_set_at` so commit certificates are verified against
        // the set AS OF their height — sync/replay now crosses rotation boundaries.
        let set_history: hk_consensus::SetHistory = Default::default();
        let ctx = HkContext::with_history(set_history.clone());

        // Genesis-gate: our genesis digest IS our network identity. Hash the EXACT
        // genesis bytes (SHA-256 == the published `sha256sum genesis.json` fingerprint)
        // and hand it to the network layer BEFORE the engine spawns, so identify
        // advertises it and any peer on a different genesis (an "island" chain) is
        // refused at connect time. Also bound into chain_id + surfaced by hk_chainInfo.
        let genesis_digest: [u8; 32] = {
            use sha2::{Digest, Sha256};
            let bytes = std::fs::read(self.genesis_path())?;
            let mut d = [0u8; 32];
            d.copy_from_slice(Sha256::digest(&bytes).as_slice());
            d
        };
        malachitebft_network::hk_set_genesis_digest(genesis_digest);
        // v0.19.14: this seat's sign record (`hk_consensus::sign_record`), from
        // `<HOME>/sign_record.bin`. It belongs to this seat on this network; a file that is
        // damaged, cannot be read or belongs elsewhere stops the start here, before the engine
        // exists. The engine's provider asks it before every vote and proposal signature. A
        // run that keeps nothing (`HK_NO_PERSIST`: no store, the chain starts at its first
        // height again) keeps its record in memory too.
        let record_path = self.home_dir.join("sign_record.bin");
        let sign_record = if std::env::var("HK_NO_PERSIST").is_ok() {
            info!("HK_NO_PERSIST set: the sign record is kept in memory for this run");
            hk_consensus::SignRecord::in_memory()
        } else {
            let found = std::fs::symlink_metadata(&record_path).is_ok();
            let record = hk_consensus::SignRecord::open(
                record_path.clone(),
                hk_consensus::sign_record::seat_id(&genesis_digest, address.as_bytes()),
            )
            .map_err(|e| eyre::eyre!("{e}"))?;
            let (height, places) = record.stands_at();
            if found {
                info!(
                    file = %record_path.display(),
                    height,
                    places,
                    "sign record read: this seat signs nothing below this height, and each round and step of it for one message only"
                );
            } else {
                info!(
                    file = %record_path.display(),
                    "no sign record in this home yet: it is written with this seat's first signature"
                );
            }
            record
        };
        *self.record_slot.lock().unwrap() = Some(sign_record.clone());
        // N1 (v0.15.2): advertise our version to peers too (identify agent tag), and
        // remember our own libp2p id so `hk_getPeers` can name it.
        malachitebft_network::hk_set_node_version(crate::NODE_VERSION);
        let self_peer_id = self.get_keypair(op_handle.clone()).public().to_peer_id().to_string();
        info!(
            genesis_digest = %hex::encode(genesis_digest),
            peer_id = %self_peer_id,
            version = crate::NODE_VERSION,
            "genesis fingerprint pinned — network identity (island peers refused)"
        );

        let initial_validator_set = genesis.validator_set()?;

        info!(%address, validators = initial_validator_set.len(), "Starting HashKinetics node");

        let (mut channels, engine_handle) = malachitebft_app_channel::start_engine(
            ctx.clone(),
            self.clone(),
            config.clone(),
            HkCodec, // WAL codec
            HkCodec, // network codec
            self.start_height,
            initial_validator_set,
        )
        .await?;

        let tx_event = channels.events.clone();

        // WS2: wire the real SP1 STARK verifier if a prover URL is configured. Without it
        // the chain keeps hk-state's RejectAll default — shielded txs are refused, never
        // trusted. (vks are fetched from hk-prove once; mainnet pins them in genesis.)
        // K6 (v0.15.1): the verifying keys come from a FILE first — `HK_VKS_FILE`, else
        // `<HOME>/vks.json` (the join kit ships it) — and only then from a prover URL.
        // A node on a pinned genesis therefore needs no prover to verify; the file is
        // checked against the pins exactly like a fetched set.
        #[cfg(feature = "sp1-verify")]
        let pool_verifier: Option<crate::state::PoolVerifiers> = {
            let explicit = std::env::var("HK_VKS_FILE").ok().filter(|p| !p.is_empty()).map(std::path::PathBuf::from);
            let default_file = self.home_dir.join("vks.json");
            let vks_file = explicit.or_else(|| default_file.exists().then_some(default_file));
            let prover_url = std::env::var("HK_PROVER_URL").ok().filter(|u| !u.is_empty());
            match (vks_file, prover_url) {
                (Some(path), _) => {
                    match crate::verifier::from_vks_file(&path, genesis.vk_pins.as_ref()).await {
                        Ok(v) => {
                            info!(path = %path.display(), "SP1 pool verifier wired from the vks file (no prover needed to verify; in-node STARK verification live, incl. aggregates)");
                            Some(v)
                        }
                        Err(e) => {
                            error!(%e, path = %path.display(), "SP1 verifier init FAILED from the vks file — shielded txs will be rejected");
                            None
                        }
                    }
                }
                (None, Some(url)) => {
                    match crate::verifier::from_prover_url(&url, genesis.vk_pins.as_ref()).await {
                        Ok(v) => {
                            info!(%url, "SP1 pool verifier wired (in-node STARK verification live, incl. aggregates)");
                            Some(v)
                        }
                        Err(e) => {
                            error!(%e, %url, "SP1 verifier init FAILED — shielded txs will be rejected");
                            None
                        }
                    }
                }
                (None, None) => {
                    info!("neither a vks file nor HK_PROVER_URL — shielded txs will be rejected (RejectAll default)");
                    None
                }
            }
        };
        #[cfg(not(feature = "sp1-verify"))]
        let pool_verifier: Option<crate::state::PoolVerifiers> = None;

        // K5 (2026-09-04, from the first external operator's wedge at height 479): on a
        // network that PINS its proof system (genesis.vk_pins), running without the
        // verifier is not a mode — it is a guaranteed app_hash divergence at the first
        // shielded block (the node refuses a valid proof, computes a different state and
        // wedges; CHANGELOG 0.10.9 tells the story from our own fleet). Refuse to start
        // instead: loudly, with the fix in the message. Devnets built without pins are
        // unaffected; `HK_ALLOW_UNVERIFIED=1` overrides for deliberate experiments.
        let allow_unverified = std::env::var("HK_ALLOW_UNVERIFIED").map(|v| v == "1").unwrap_or(false);
        if pool_verifier.is_none() && genesis.vk_pins.is_some() && !allow_unverified {
            eyre::bail!(
                "this network pins its proof system (genesis.vk_pins) but no STARK verifier is wired: \
                 put the kit's verifying keys next to the genesis (copy networks/<net>/vks.json to \
                 <HOME>/vks.json, or set HK_VKS_FILE=<path>) — no prover needed — or set \
                 HK_PROVER_URL=https://prover.hashkinetics.org (reachable at startup). Starting \
                 without a verifier wedges the node at the first shielded block (app_hash \
                 divergence). HK_ALLOW_UNVERIFIED=1 overrides for experiments."
            );
        }

        // `op_handle` (built above, shared with the engine's provider) lets HkApp rotate the
        // live operational key when a RotationCert commits.
        let mut state = HkApp::new(
            address,
            &genesis,
            private_key_file,
            op_handle,
            // v0.19.14: the same sign record the engine's provider asks; `commit` closes a
            // decided height in it.
            sign_record,
            self.home_dir.clone(),
            set_history,
            pool_verifier,
        )?;
        // Genesis-gate: bind identity to genesis — sets the digest + derives chain_id
        // from it, so hk_chainInfo distinguishes the canonical chain from any island.
        state.set_genesis_digest(genesis_digest);

        // P3.0/WS-B: durable node. Restore Σ + history + mempool from the home dir,
        // then attach the store so every commit persists. The engine's start height
        // comes from the rehydrated decided log via `start_height()` — a restarted
        // node RESUMES (replay-or-sync), it never silently restarts from genesis.
        // HK_NO_PERSIST=1 keeps the old in-memory behavior (throwaway runs).
        if std::env::var("HK_NO_PERSIST").is_err() {
            let store = Arc::new(crate::store::NodeStore::open(&self.home_dir)?);
            state.restore_from_store(&store)?;
            state.attach_store(store);
        } else {
            info!("HK_NO_PERSIST set — running in-memory (no block log, no snapshots)");
        }
        // R2/WS-F: if the restored chain says our validator entry rotated to epoch E,
        // swap the live signer to that epoch's tree BEFORE consensus starts (the engine
        // holds a clone of the same handle; per-epoch state files resume their counters).
        state.adopt_epoch_signer();

        // 0.7: spawn the RPC server sharing the chain/mempool/receipts handles.
        if config.hk_rpc.enabled {
            let mut handles = state.handles();
            handles.self_peer_id = self_peer_id.clone();
            // HR-1 (v0.19.11): the P2.3 aggregation door — closed unless config.toml opens it
            // (`hk_rpc.accept_bundles`; rpc.rs `bundles_open`).
            handles.accept_bundles = config.hk_rpc.accept_bundles;
            // C2.3: single-hop tx gossip — locally admitted txs push to peer RPCs.
            if !config.hk_rpc.gossip_peers.is_empty() {
                handles.gossip =
                    Some(crate::gossip::spawn(config.hk_rpc.gossip_peers.clone()));
            }
            match config.hk_rpc.listen_addr.parse() {
                Ok(addr) => {
                    tokio::spawn(async move {
                        if let Err(e) = crate::rpc::serve(addr, handles).await {
                            error!(%e, "RPC server exited");
                        }
                    });
                }
                Err(e) => error!(%e, addr = %config.hk_rpc.listen_addr, "bad hk_rpc.listen_addr — RPC disabled"),
            }
        }

        // R1.b: tick-based rotation-threshold check — the commit-path R1 check
        // is blind when this node isn't committing (parked / wedged / minority),
        // which is exactly when a validator historically burned its tree to zero.
        state.spawn_rotation_tick(config.hk_rpc.gossip_peers.clone());

        let span = tracing::error_span!("node", moniker = %config.moniker);
        let app_handle = tokio::spawn(
            async move {
                if let Err(e) = crate::app::run(&mut state, &mut channels).await {
                    error!(%e, "Application error");
                }
            }
            .instrument(span),
        );

        Ok(Handle { app: app_handle, engine: engine_handle, tx_event })
    }

    async fn run(self) -> eyre::Result<()> {
        let handles = self.start().await?;
        handles.app.await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v0.19.14: the first lock of a home is taken and held; a second one on the same home is
    /// refused while it is held; another home is free.
    /// Caught mutant: drop the `try_lock` (answer `Ok` after the open) and the `expect_err` fails.
    #[test]
    fn a_home_is_locked_once_and_another_home_is_free() {
        let base = std::env::temp_dir().join(format!("hk_home_lock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (a, b) = (base.join("a"), base.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();

        lock_home(&a).expect("the first lock of a home is taken");
        assert!(a.join("signer.lock").exists(), "the lock is a file in the home");
        let refused = lock_home(&a).expect_err("a second lock of the same home is refused");
        assert!(refused.to_string().contains("another hk-node process"), "{refused}");
        lock_home(&b).expect("another home is free");

        // A home that does not exist cannot be opened: an error, not a start without a lock.
        assert!(lock_home(&base.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// v0.19.14: a home lock this node's user may not open is named with what keeps a user
    /// out (the file, or the home, belongs to another user, or the file's mode) and with what
    /// to do; any other failure of the open keeps the plain message.
    /// Caught mutant: give the plain message for every failure and the second assertion fails.
    #[test]
    fn a_home_lock_of_another_user_is_named_with_what_to_do() {
        let path = std::path::Path::new("home/signer.lock");
        let denied = lock_open_error(path, &std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(denied.starts_with("cannot open the home lock home/signer.lock: "), "{denied}");
        assert!(denied.contains("belongs to another user"), "{denied}");
        assert!(denied.contains("or its mode keeps this user out"), "{denied}");
        assert!(denied.contains("Run the node as the user that owns the home"), "{denied}");
        assert!(denied.contains("Never delete the lock file while a node runs on the home"), "{denied}");
        let missing = lock_open_error(path, &std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(missing.starts_with("cannot open the home lock home/signer.lock: "), "{missing}");
        assert!(!missing.contains("another user"), "{missing}");

        // Through `lock_home`, on a lock file whose mode lets nobody open it. (A user that
        // may open any file is not refused, and takes the lock.)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let home = std::env::temp_dir().join(format!("hk_home_lock_owner_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&home);
            std::fs::create_dir_all(&home).unwrap();
            let lock = home.join("signer.lock");
            std::fs::write(&lock, b"").unwrap();
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
            if let Err(refused) = lock_home(&home) {
                assert!(refused.to_string().contains("belongs to another user"), "{refused}");
                assert!(lock.exists(), "the lock file is left as it is");
            }
            let _ = std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600));
            let _ = std::fs::remove_dir_all(&home);
        }
    }

    /// v0.19.14: `HK_NO_PERSIST` and `HK_DEVNET_FAIL_COMMIT_AT` are named when they are set at
    /// all, `HK_WAL_FSYNC` and `HK_DECIDED_WINDOW` only at the value `0`, `HK_ROTATE_EVERY`
    /// only at a number above 0, and `HK_MIN_BLOCK_INTERVAL_MS` at no value.
    /// Caught mutant: read `HK_WAL_FSYNC` or `HK_DECIDED_WINDOW` as "set" and the two
    /// assertions on their other values fail; leave `HK_ROTATE_EVERY` out and its first
    /// assertion fails.
    #[test]
    fn the_throwaway_switches_are_named_as_the_node_reads_them() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        assert!(devnet_switches_set(env(&[])).is_empty());
        assert_eq!(devnet_switches_set(env(&[("HK_NO_PERSIST", "")])), vec!["HK_NO_PERSIST"]);
        assert_eq!(
            devnet_switches_set(env(&[("HK_NO_PERSIST", "1"), ("HK_WAL_FSYNC", "0"), ("HK_DECIDED_WINDOW", "0")])),
            vec!["HK_NO_PERSIST", "HK_WAL_FSYNC=0", "HK_DECIDED_WINDOW=0"]
        );
        // The gate's failing commit is named whatever its value.
        assert_eq!(devnet_switches_set(env(&[("HK_DEVNET_FAIL_COMMIT_AT", "12")])), vec!["HK_DEVNET_FAIL_COMMIT_AT"]);
        assert_eq!(devnet_switches_set(env(&[("HK_DEVNET_FAIL_COMMIT_AT", "")])), vec!["HK_DEVNET_FAIL_COMMIT_AT"]);
        // Values the node does not act on: the mempool log stays synced, the window bounded.
        assert!(devnet_switches_set(env(&[("HK_WAL_FSYNC", "1"), ("HK_DECIDED_WINDOW", "512")])).is_empty());
        assert!(devnet_switches_set(env(&[("HK_WAL_FSYNC", ""), ("HK_DECIDED_WINDOW", "none")])).is_empty());
        // The rotation demo's trigger is named at a number above 0, where the node acts on it,
        // and stands last in the list.
        assert_eq!(devnet_switches_set(env(&[("HK_ROTATE_EVERY", "30")])), vec!["HK_ROTATE_EVERY"]);
        assert_eq!(
            devnet_switches_set(env(&[("HK_ROTATE_EVERY", "1"), ("HK_NO_PERSIST", "1")])),
            vec!["HK_NO_PERSIST", "HK_ROTATE_EVERY"]
        );
        assert!(devnet_switches_set(env(&[("HK_ROTATE_EVERY", "0")])).is_empty());
        assert!(devnet_switches_set(env(&[("HK_ROTATE_EVERY", "often")])).is_empty());
        // The block-time floor is not on the list, at the bench value either.
        assert!(devnet_switches_set(env(&[("HK_MIN_BLOCK_INTERVAL_MS", "0")])).is_empty());
    }

    /// v0.19.14: the provider the engine is given asks the very record `start` opened: what
    /// one handle admits, the provider's record holds, and a height closed through the
    /// node's handle is closed for the provider.
    /// Caught mutant: build the provider with `HkSigningProvider::new` and the second
    /// assertion fails.
    #[test]
    fn the_engines_provider_asks_the_record_start_opened() {
        use hk_consensus::sign_record::{Allowed, Refusal, Step};
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let app = App::new(std::env::temp_dir(), None);
                let record = hk_consensus::SignRecord::in_memory();
                *app.rotation_slot.lock().unwrap() = Some(HkPriv::from_seed([0x61u8; 32]));
                *app.record_slot.lock().unwrap() = Some(record.clone());
                // A clone of the app, as the engine holds one.
                let provider = app.clone().get_signing_provider(HkPriv::from_seed([0x62u8; 32]));
                assert_eq!(record.admit(5, 0, Step::Prevote, false, [1u8; 32]), Ok(Allowed::New));
                assert_eq!(provider.record().stands_at(), (5, 1));
                record.close_height(5);
                assert_eq!(
                    provider.record().admit(5, 0, Step::Prevote, false, [1u8; 32]),
                    Err(Refusal::BelowHeight { record_height: 6 })
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
