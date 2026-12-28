//! hk-node — the HashKinetics node binary.
//!
//! Commands:
//!   hk-node testnet <N> <HOME>   generate an N-validator local devnet under HOME
//!                                (seeded with the P0 demo genesis + RPC enabled);
//!                                with --own-addresses each node gets a loopback address
//!                                of its own (127.0.0.1, 127.0.0.2, ...); with
//!                                --powers P0,P1,... the seats get these voting powers,
//!                                one per node (every seat has power 1 without it)
//!   hk-node start <NODE_HOME>    run one node
//!   hk-node demo  <RPC_URL>      drive the P0 storyline over a live node's RPC
//!   hk-node close-sign-record <HOME> <DECIDED-HEIGHT> [--confirm]
//!                                for a seat whose node is stopped: close its sign record
//!                                through the height above a decided height read on a live
//!                                seat, so the seat signs again two heights above it
//!
//! Consensus votes are hash-based (LMS/HSS over SHAKE-256) — quantum-secure, not
//! Ed25519. The operational key's monotone state is persisted (reserve-then-sign) so a
//! restart never reuses a leaf; exhaustion rotates under the stateless SLH-DSA root.
//! See docs/MAINNET-KEY-MANAGEMENT.md. Ed25519 remains ONLY as libp2p transport identity.

/// The release label this binary reports (`hk-node --version`, the usage banner).
/// Bump with every node release; the crate version is workspace-wide and not it.
pub const NODE_VERSION: &str = "v0.19.15";

mod account;
mod app;
mod attest;
mod batch;
mod faucet;
mod bench_agg;
mod codec;
mod config;
mod demo;
mod demo_agg;
mod demo_disclose;
mod demo_economy;
mod demo_mandates;
mod demo_shielded;
mod eth;
mod genesis;
mod gossip;
mod keys;
mod mempool;
mod node;
mod rpc;
mod state;
mod store;
mod storm;
mod streaming;
mod wallet_cli;
#[cfg(feature = "sp1-verify")]
mod verifier;

use std::path::PathBuf;

use hk_consensus::{op_seed, Approval, HkPriv, RootSecret, RotationCert, SetChange, SetChangeBody, SetChangeCert};

use crate::genesis::{GenesisValidator, HkGenesis};
use crate::node::App;

const CONSENSUS_BASE_PORT: usize = 27000;
const METRICS_BASE_PORT: usize = 29000;
const RPC_BASE_PORT: usize = 26000;
const CHAIN_START_TIME: u64 = 1_000;

fn main() -> eyre::Result<()> {
    // v0.16.1: a reader closing stdout early (`hk-node account-info DIR | head -1`) is a
    // quiet exit, not a "failed printing to stdout: Broken pipe" panic. Rust ignores SIGPIPE
    // at startup; put the default disposition back before any thread exists.
    #[cfg(unix)]
    // SAFETY: called first thing in main, single-threaded, no signal handler installed yet.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // LMS/HSS keygen + signing use large stack frames — run everything on a 64 MiB
    // stack (Windows main-thread default is ~1 MiB, which overflows on keygen).
    let args: Vec<String> = std::env::args().collect();
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || real_main(args))
        .unwrap()
        .join()
        .unwrap()
}

fn real_main(args: Vec<String>) -> eyre::Result<()> {
    match args.get(1).map(String::as_str) {
        Some("--version") | Some("version") => {
            println!("hk-node {NODE_VERSION}");
            Ok(())
        }
        Some("testnet") => {
            // `testnet [N] [HOME]`, and the option `--own-addresses` anywhere beside them
            // (`testnet_args`): each node of the devnet then gets a loopback address of its
            // own. Without the option every node is on 127.0.0.1, as before.
            // The option `--powers P0,P1,...` gives the seats their voting powers, one number
            // per node (`testnet_options`); without it every seat has power 1, as before. The
            // two options work together.
            let (rest, powers) = testnet_options(&args[2..])?;
            let (n, home, own_addresses) = testnet_args(&rest)?;
            match powers {
                Some(powers) => cmd_testnet_with(n, &home, own_addresses, Some(&powers)),
                None if own_addresses => cmd_testnet_on(n, &home, true),
                None => cmd_testnet(n, &home),
            }
        }
        Some("start") => {
            let home = PathBuf::from(
                args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node start <NODE_HOME>"))?,
            );
            // Consensus vote signing (hash-based) runs on tokio worker threads — give
            // them a 32 MiB stack too.
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(32 * 1024 * 1024)
                .build()?;
            rt.block_on(run_node(home))
        }
        Some("demo") => {
            let url = args.get(2).cloned().unwrap_or_else(|| "http://127.0.0.1:26000".into());
            demo::run(&url)
        }
        Some("demo-shielded") => {
            let url = args.get(2).cloned().unwrap_or_else(|| "http://127.0.0.1:26000".into());
            let prover = args.get(3).cloned().unwrap_or_else(|| "http://127.0.0.1:9911".into());
            demo_shielded::run(&url, &prover)
        }
        Some("demo-disclose") => {
            let url = args.get(2).cloned().unwrap_or_else(|| "http://127.0.0.1:26000".into());
            let prover = args.get(3).cloned().unwrap_or_else(|| "http://127.0.0.1:9911".into());
            demo_disclose::run(&url, &prover)
        }
        Some("demo-agg") => {
            let url = args.get(2).cloned().unwrap_or_else(|| "http://127.0.0.1:26000".into());
            let prover = args.get(3).cloned().unwrap_or_else(|| "http://127.0.0.1:9911".into());
            demo_agg::run(&url, &prover)
        }
        Some("demo-mandates") => {
            let url = args.get(2).cloned().unwrap_or_else(|| "http://127.0.0.1:26000".into());
            let prover = args.get(3).cloned().unwrap_or_else(|| "http://127.0.0.1:9911".into());
            demo_mandates::run(&url, &prover)
        }
        Some("demo-economy") => {
            // THE client demo: the whole machine economy in one command (~5 min).
            let url = args.get(2).cloned().unwrap_or_else(|| "http://127.0.0.1:26000".into());
            let prover = args.get(3).cloned().unwrap_or_else(|| "http://127.0.0.1:9911".into());
            demo_economy::run(&url, &prover)
        }
        Some("wallet") => {
            // P3.0b: wallet v1 — a real user wallet over RPC + hk-prove.
            wallet_cli::run(&args[2..])
        }
        Some("keygen") => {
            // P3.0c operator-side: generate key material + the public validator.json.
            let home = PathBuf::from(
                args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node keygen <HOME> [MONIKER]"))?,
            );
            let moniker = args.get(3).cloned().unwrap_or_else(|| "validator".into());
            cmd_keygen(&home, &moniker)
        }
        Some("genesis-build") => {
            // P3.0c coordinator-side: validators.json (array) → genesis.json.
            // U4.b: fee policy + allocations are genesis facts (see cmd_genesis_build).
            let vals = args.get(2).cloned().ok_or_else(|| {
                eyre::eyre!("usage: hk-node genesis-build <VALIDATORS.json> <OUT-genesis.json> [--fee-micro N] [--fee-from H] [--fee-asset HEX] [--alloc AUTH0:MICRO ...] [--asset SYMBOL:DECIMALS:ISSUER-AUTH0:FLAGS[:ID-hex] ...] [--demo-accounts [ORG-USD]]  (env: HK_PROVER_URL to pin, HK_CHAIN_START_TIME)")
            })?;
            let out = args.get(3).cloned().unwrap_or_else(|| "genesis.json".into());
            cmd_genesis_build(&vals, &out, &args[4.min(args.len())..])
        }
        Some("config-gen") => {
            // P3.0c operator-side: WAN-ready config.toml.
            cmd_config_gen(&args[2..])
        }
        Some("issue-rotation") => {
            // R2: mint a root-signed RotationCert OFFLINE (the stateless SLH-DSA root
            // never exhausts — this works even when the operational tree is at zero).
            // Submit the output to ANY live peer: it rides that peer's next proposal.
            // L-2 (R17): from a chain's rotation-v2 height the cert must be chain-bound —
            // pass CHAIN_ID (`hk_chainInfo.chain_id`) and VALID_FROM_HEIGHT = the tip + 1.
            // EPOCH is required and has no default: the operator names it, by the rule the
            // usage text gives (`rotation_epoch_arg`). VALID_FROM_HEIGHT may be left out; when
            // it is given it is a whole number, and anything else is answered with the usage
            // line before the home is looked at (`rotation_valid_from_arg`).
            let home = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("{}", ISSUE_ROTATION_USAGE))?);
            let epoch = rotation_epoch_arg(args.get(3).map(String::as_str))?;
            let valid_from = rotation_valid_from_arg(args.get(4).map(String::as_str))?;
            let chain_id = args.get(5).cloned();
            cmd_issue_rotation(&home, epoch, valid_from, chain_id.as_deref())
        }
        Some("close-sign-record") => {
            // Offline, for a home whose node is stopped: close this seat's sign record
            // through the height above a decided height the operator read on a live seat
            // (`cmd_close_sign_record`). The one word that may follow the height says that a
            // height far above what the home shows, or a home part of which cannot be read,
            // is meant.
            let home = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("{}", CLOSE_SIGN_RECORD_USAGE))?);
            let decided = decided_height_arg(args.get(3).map(String::as_str))?;
            let confirmed = match args.get(4).map(String::as_str) {
                None => false,
                Some(word) if word == CLOSE_SIGN_RECORD_CONFIRM => true,
                Some(other) => eyre::bail!("{other:?} is no word of this command\n{}", CLOSE_SIGN_RECORD_USAGE),
            };
            if args.len() > 5 {
                eyre::bail!("{}", CLOSE_SIGN_RECORD_USAGE);
            }
            cmd_close_sign_record(&home, decided, confirmed)
        }
        Some("set-change") => {
            // V1: validator-set changes on a running chain — propose (build the body) →
            // approve (each seat signs with its root, on its own machine) → assemble
            // (collect approvals, verify, print the cert) → hk_submitSetChange on any peer.
            cmd_set_change(&args[2..])
        }
        Some("agg-bench") => {
            // C1p2.a: the aggregation scaling curve — T_agg(N) = a + b·N (prover only).
            let url = args.get(2).cloned().unwrap_or_else(|| "http://127.0.0.1:9911".into());
            let mut ns = vec![4usize, 10, 50, 100, 256];
            if let Some(p) = args.iter().position(|a| a == "--n") {
                if let Some(csv) = args.get(p + 1) {
                    ns = csv.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                }
            }
            bench_agg::run(&url, ns)
        }
        Some("storm") => {
            // P3.1/C1: transparent load harness → the capacity sheet.
            let url = args.get(2).cloned().unwrap_or_else(|| "http://127.0.0.1:26000".into());
            let rate = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            let dur = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(60);
            let nodes = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(4);
            storm::run(&url, rate, dur, nodes)
        }
        // ---- U1/U2: self-custodied accounts + the faucet ----------------------
        Some("account-new") => {
            let dir = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node account-new <DIR>"))?);
            account::cmd_new(&dir)
        }
        Some("account-info") => {
            let dir = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node account-info <DIR>"))?);
            account::cmd_info(&dir)
        }
        Some("account-balance") => {
            let rpc = args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node account-balance <RPC> <ID-hex|DIR>"))?;
            let who = args.get(3).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node account-balance <RPC> <ID-hex|DIR>"))?;
            account::cmd_balance(&rpc, &who)
        }
        Some("account-send") => {
            // HR-9 (v0.19.12): a recipient with no account is refused unless
            // `--allow-new-recipient` (anywhere in the line) says the sender holds its auth commit.
            let usage = "usage: hk-node account-send <DIR> <RPC> <TO-hex> <AMOUNT-micro> [ASSET-hex] [--allow-new-recipient]";
            let (allow_new_recipient, args) = account::take_allow_new_recipient(&args);
            let dir = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!(usage))?);
            let rpc = args.get(3).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let to = args.get(4).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let amount: u128 = args.get(5).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!(usage))?;
            account::cmd_send(&dir, &rpc, &to, amount, args.get(6).map(|s| s.as_str()), allow_new_recipient)
        }
        Some("account-create") => {
            let usage = "usage: hk-node account-create <DIR> <RPC> <AUTH-COMMIT-hex> <AMOUNT-micro> [ASSET-hex]";
            let dir = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!(usage))?);
            let rpc = args.get(3).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let auth = args.get(4).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let amount: u128 = args.get(5).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!(usage))?;
            account::cmd_create(&dir, &rpc, &auth, amount, args.get(6).map(|s| s.as_str()))
        }
        Some("account-adopt-demo") => {
            let usage = "usage: hk-node account-adopt-demo <DIR> <NAME> [RPC]";
            let dir = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!(usage))?);
            let name = args.get(3).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let rpc = args.get(4).cloned().unwrap_or_else(|| "http://127.0.0.1:26000".into());
            account::cmd_adopt_demo(&dir, &name, &rpc)
        }
        // ---- X1: issued assets (docs/X1-ISSUED-ASSETS.md) ----------------------------
        Some("asset-id") => {
            // Offline: the id an issuer account gets for a symbol.
            let usage = "usage: hk-node asset-id <ISSUER-hex|DIR> <SYMBOL>";
            let who = args.get(2).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let sym = args.get(3).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            account::cmd_asset_id(&who, &sym)
        }
        Some("asset") => account::cmd_asset(&args[2..]),
        // ---- K1/K2 (v0.16.0): keys at rest ------------------------------------------------
        Some("key-seal") | Some("key-unseal") => {
            // The validator seed. Sealed files are read by `start`, `issue-rotation` and
            // `set-change approve` with HK_KEY_PASSPHRASE / _FILE / LoadCredential / prompt.
            let cmd = args[1].as_str();
            let home = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node {cmd} <HOME>"))?);
            // Both commands write the key file of the home anew: the owner guard first
            // (`node::ensure_home_owner`).
            node::ensure_home_owner(&home)?;
            let key_path = home.join("priv_validator_key.json");
            if cmd == "key-seal" {
                let mut pass = None;
                keys::seal_path(&key_path, keys::Secret::ValidatorKey, &mut pass)?;
                println!("the node now needs the passphrase to start — see docs/VALIDATOR-ONBOARDING.md (keys at rest):");
                println!("  systemd : LoadCredential=hk-key-passphrase:/etc/hk/key-passphrase   (root-only file)");
                println!("  shell   : HK_KEY_PASSPHRASE_FILE=/etc/hk/key-passphrase hk-node start {}", home.display());
                if std::env::var("HK_KEY_KEYFILE").map(|v| !v.trim().is_empty()).unwrap_or(false) {
                    println!("  key file: the unit also needs Environment=HK_KEY_KEYFILE=<path> (or LoadCredential=hk-key-keyfile:<path> + HK_KEY_KEYFILE=%d/hk-key-keyfile)");
                }
                println!("  note    : consensus_state.bin (the live LMS tree state) stays plain in v0.16.0 — see the doc");
            } else {
                keys::unseal_path(&key_path, keys::Secret::ValidatorKey)?;
            }
            Ok(())
        }
        Some("keyfile-new") => {
            // A key-file second factor: 32 random bytes the backup never carries. Point
            // HK_KEY_KEYFILE / HK_WALLET_KEYFILE at it before `key-seal` / `account-seal`.
            let path = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node keyfile-new <PATH>"))?);
            keys::keyfile_new(&path)
        }
        Some("passphrase-new") => {
            // 7 words from a 512-word list = 63 bits (clear your scrollback after copying it).
            let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(7);
            println!("{}", hk_wallet::sealed::generate_passphrase(n));
            Ok(())
        }
        Some("account-seal") | Some("account-unseal") => {
            // account.json (transparent keychain) + wallet.json (shielded master) in DIR,
            // one passphrase for both — the GUI wallet reads the same envelope.
            let cmd = args[1].as_str();
            let dir = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node {cmd} <DIR>"))?);
            let files = ["account.json", "wallet.json", "shield.json"];
            let present: Vec<PathBuf> = files.iter().map(|f| dir.join(f)).filter(|p| p.exists()).collect();
            if present.is_empty() {
                eyre::bail!("nothing to {cmd} in {} (no account.json / wallet.json / shield.json)", dir.display());
            }
            let mut pass = None;
            for p in &present {
                if cmd == "account-seal" {
                    keys::seal_path(p, keys::Secret::Wallet, &mut pass)?;
                } else {
                    keys::unseal_path(p, keys::Secret::Wallet)?;
                }
            }
            if cmd == "account-seal" {
                println!("every account-*/wallet/faucet-serve command on this DIR now needs the passphrase:");
                println!("  HK_WALLET_PASSPHRASE_FILE=<path> (or HK_WALLET_PASSPHRASE, LoadCredential=hk-wallet-passphrase:…, or the prompt)");
            }
            Ok(())
        }
        // ---- K6 (v0.15.1): the join kit ships the verifying keys ----------------------
        Some("vks-fetch") => {
            // Coordinator/operator-side: pull the three vks from a prover (http or https),
            // optionally check them against a genesis' pins, write `vks.json` — the file a
            // node reads via HK_VKS_FILE / <HOME>/vks.json so it never needs the prover.
            let usage = "usage: hk-node vks-fetch <PROVER_URL> [-o vks.json] [--genesis genesis.json]";
            let url = args.get(2).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let mut out = PathBuf::from("vks.json");
            let mut gen: Option<PathBuf> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "-o" => { out = PathBuf::from(args.get(i + 1).ok_or_else(|| eyre::eyre!(usage))?); i += 2 }
                    "--genesis" => { gen = Some(PathBuf::from(args.get(i + 1).ok_or_else(|| eyre::eyre!(usage))?)); i += 2 }
                    _ => return Err(eyre::eyre!(usage)),
                }
            }
            cmd_vks_fetch(&url, &out, gen.as_deref())
        }
        // ---- B1: the bridge attestation service (docs/BRIDGE-SEPOLIA-USDC-PLAN.md) ----------
        Some("attest-serve") => {
            let cfg = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node attest-serve <CONFIG.toml>   (env: ETH_RPC_URL, ETH_ATTESTOR_KEY_FILE, HK_WALLET_PASSPHRASE_FILE)"))?);
            attest::cmd_serve(&cfg)
        }
        Some("attest-cosign") => {
            let cfg = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node attest-cosign <CONFIG.toml>   (env: ETH_ATTESTOR_KEY_FILE)"))?);
            attest::cmd_cosign(&cfg)
        }
        Some("attest-ledger") => attest::cmd_ledger(&args[2..]),
        Some("attest-key-new") => {
            let out = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!("usage: hk-node attest-key-new <OUT-FILE>   (writes 32 bytes of hex, 0600; prints only the address)"))?);
            attest::cmd_key_new(&out)
        }
        Some("faucet-serve") => {
            let usage = "usage: hk-node faucet-serve <WALLET-DIR> <RPC> [--listen 127.0.0.1:9922] [--drip MICRO] [--asset HEX] [--drip-asset HEX:MICRO]... [--cooldown-secs N] [--daily-cap N] [--low-micro N] [--reserve-micro N]   (env: HK_FAUCET_LOW_MICRO, HK_FAUCET_RESERVE_MICRO; P6.2: --drip-asset serves an issued asset from the same account — its float is bridged in, never minted)";
            let dir = PathBuf::from(args.get(2).cloned().ok_or_else(|| eyre::eyre!(usage))?);
            let rpc = args.get(3).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let mut listen = "127.0.0.1:9922".to_string();
            let mut drip: u128 = 100_000; // $0.10 default — staging supply is tiny
            let mut asset: Option<String> = None;
            let mut drip_assets: Vec<(hk_primitives::H256, u128)> = Vec::new();
            let mut cooldown: u64 = 86_400;
            let mut daily_cap: u32 = 200;
            // K3: low watermark + reserve floor (flags win over env; defaults are drip-relative).
            let env_u128 = |k: &str| std::env::var(k).ok().and_then(|s| s.trim().parse::<u128>().ok());
            let mut low_micro: Option<u128> = env_u128("HK_FAUCET_LOW_MICRO");
            let mut reserve_micro: Option<u128> = env_u128("HK_FAUCET_RESERVE_MICRO");
            let rest: Vec<String> = args[4..].to_vec();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--listen" => { listen = rest.get(i + 1).cloned().ok_or_else(|| eyre::eyre!(usage))?; i += 2 }
                    "--drip" => { drip = rest.get(i + 1).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!(usage))?; i += 2 }
                    "--asset" => { asset = rest.get(i + 1).cloned(); i += 2 }
                    "--drip-asset" => {
                        let spec = rest.get(i + 1).cloned().ok_or_else(|| eyre::eyre!(usage))?;
                        let (hex_id, micro) = spec.split_once(':').ok_or_else(|| eyre::eyre!("--drip-asset wants <64-hex>:<MICRO>, got {spec}"))?;
                        let id = account::parse_h256(hex_id)?;
                        let micro: u128 = micro.trim().parse().map_err(|_| eyre::eyre!("--drip-asset: bad amount in {spec}"))?;
                        if micro == 0 { return Err(eyre::eyre!("--drip-asset: the drip must be above zero")); }
                        drip_assets.retain(|(a, _)| *a != id);
                        drip_assets.push((id, micro));
                        i += 2
                    }
                    "--cooldown-secs" => { cooldown = rest.get(i + 1).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!(usage))?; i += 2 }
                    "--daily-cap" => { daily_cap = rest.get(i + 1).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!(usage))?; i += 2 }
                    "--low-micro" => { low_micro = Some(rest.get(i + 1).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!(usage))?); i += 2 }
                    "--reserve-micro" => { reserve_micro = Some(rest.get(i + 1).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!(usage))?); i += 2 }
                    _ => return Err(eyre::eyre!(usage)),
                }
            }
            let asset = match asset {
                Some(a) => account::parse_h256(&a)?,
                None => demo::usd(),
            };
            faucet::serve(faucet::FaucetCfg {
                wallet_dir: dir,
                node_rpc: rpc,
                listen,
                drip,
                asset,
                cooldown: std::time::Duration::from_secs(cooldown),
                daily_cap,
                low_micro: low_micro.unwrap_or(drip.saturating_mul(50)),
                reserve_micro: reserve_micro.unwrap_or(drip.saturating_mul(2)),
                drip_assets,
            })
        }
        Some("verify-disclosure") => {
            // OFFLINE: reads one JSON file, touches no network, needs no node.
            let path = args
                .get(2)
                .cloned()
                .ok_or_else(|| eyre::eyre!("usage: hk-node verify-disclosure <package.json>"))?;
            let raw = std::fs::read_to_string(&path)?;
            let pkg: hk_wallet::DisclosurePackage = serde_json::from_str(&raw)?;
            match hk_wallet::verify_disclosure(&pkg) {
                Ok(d) => {
                    println!("✓ DISCLOSURE VERIFIED (offline) — chain {}", pkg.chain_id);
                    println!("  amount     : {} micro-units", d.value);
                    println!("  memo       : {:?}", String::from_utf8_lossy(&d.memo));
                    println!("  recipient  : tag {}…", hex::encode(&d.owner_tag[..8]));
                    println!("  commitment : {}…  (tree index {})", hex::encode(&d.commitment[..8]), d.leaf_index);
                    println!("  anchor     : {}   ← cross-check this root on-chain", hex::encode(d.anchor));
                    Ok(())
                }
                Err(e) => {
                    eprintln!("✗ package REJECTED: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("pool-path") => {
            // H3 (v0.16.1): fetch ONE authentication path from a node and prove, locally,
            // that it folds to the root the node states AND to the pool's current root —
            // what the GUI wallet does before every spend, as a one-line diagnostic.
            let usage = "usage: hk-node pool-path <RPC> <LEAF-INDEX> [ASSET-hex64]   (P6: the asset's pool; default the legacy pool)";
            let rpc = args.get(2).cloned().ok_or_else(|| eyre::eyre!(usage))?;
            let index: u64 = args.get(3).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!(usage))?;
            let asset = args.get(4).cloned();
            let mut params = serde_json::json!({ "index": index });
            if let Some(a) = &asset {
                params["asset"] = serde_json::json!(a);
            }
            let v = demo::rpc(&rpc, "hk_getPoolPath", params);
            let r = v.get("result").ok_or_else(|| eyre::eyre!("hk_getPoolPath: {v}"))?;
            let h32 = |s: Option<&serde_json::Value>| -> eyre::Result<[u8; 32]> {
                let b = hex::decode(s.and_then(|x| x.as_str()).unwrap_or(""))?;
                b.as_slice().try_into().map_err(|_| eyre::eyre!("not 32 bytes"))
            };
            let cm = h32(r.get("commitment"))?;
            let root = h32(r.get("root"))?;
            let siblings = r
                .get("siblings")
                .and_then(|s| s.as_array())
                .ok_or_else(|| eyre::eyre!("no siblings"))?
                .iter()
                .map(|s| h32(Some(s)))
                .collect::<eyre::Result<Vec<_>>>()?;
            let folded = hk_wallet::fold_path(&cm, &siblings, index);
            let mut info_params = serde_json::json!({});
            if let Some(a) = &asset {
                info_params["asset"] = serde_json::json!(a);
            }
            let pool_root = demo::rpc(&rpc, "hk_getPoolInfo", info_params)
                .get("result")
                .and_then(|i| i.get("root"))
                .and_then(|s| s.as_str())
                .unwrap_or("?")
                .to_string();
            println!("leaf {index}: commitment {}  siblings {}  total {}", hex::encode(cm), siblings.len(), r.get("total").and_then(|t| t.as_u64()).unwrap_or(0));
            println!("  stated root : {}", hex::encode(root));
            println!("  folds to    : {}  {}", hex::encode(folded), if folded == root { "✓" } else { "✗ MISMATCH" });
            println!("  pool root   : {pool_root}  {}", if pool_root == hex::encode(root) { "✓ current" } else { "(differs — the pool moved on; still a valid anchor while recent)" });
            if folded != root {
                eyre::bail!("the node's path does not fold to its stated root");
            }
            Ok(())
        }
        _ => {
            eprintln!("HashKinetics node {NODE_VERSION} (hash-based consensus + shielded pool + disclosure + durable store)");
            eprintln!("usage: hk-node testnet <N> <HOME> [--own-addresses] [--powers P0,P1,...] | start <NODE_HOME> | wallet <CMD …> | keygen <HOME> [MONIKER] | issue-rotation <HOME> <EPOCH> [VALID_FROM] [CHAIN_ID] | close-sign-record <HOME> <DECIDED-HEIGHT> [--confirm] | set-change propose|approve|assemble … | genesis-build <VALIDATORS.json> <OUT.json> | config-gen <HOME> --listen … --peers … | storm <RPC> [RATE] [DURATION_S] | demo <RPC> | demo-economy <RPC> <PROVER> | demo-shielded <RPC> <PROVER> | demo-disclose <RPC> <PROVER> | demo-agg <RPC> <PROVER> | demo-mandates <RPC> <PROVER> | verify-disclosure <package.json>");
            eprintln!("join a testnet: docs/VALIDATOR-ONBOARDING.md (keygen → send validator.json → receive genesis → config-gen → start)");
            eprintln!("accounts (U1): account-new DIR · account-info DIR · account-balance RPC ID|DIR · account-send DIR RPC TO MICRO [ASSET] [--allow-new-recipient] · account-create DIR RPC AUTH_COMMIT MICRO [ASSET] · faucet-serve DIR RPC [--drip …]");
            eprintln!("verifying keys (K6): vks-fetch PROVER_URL [-o vks.json] [--genesis genesis.json]  — a node reads HK_VKS_FILE or <HOME>/vks.json and needs no prover to verify");
            eprintln!("keys at rest (K1/K2): key-seal|key-unseal HOME (priv_validator_key.json; HK_KEY_PASSPHRASE[_FILE] / LoadCredential=hk-key-passphrase) · account-seal|account-unseal DIR (account.json + wallet.json; HK_WALLET_PASSPHRASE[_FILE] / LoadCredential=hk-wallet-passphrase) · keyfile-new PATH (second factor via HK_KEY_KEYFILE / HK_WALLET_KEYFILE) · passphrase-new [WORDS]");
            eprintln!("bridge (B1): attest-serve CONFIG.toml · attest-cosign CONFIG.toml · attest-ledger LEDGER list [STATE] | resolve KIND ID STATE [--hk-txid X] [--eth-tx X] · attest-key-new OUT-FILE   (docs/BRIDGE-SEPOLIA-USDC-PLAN.md)");
            eprintln!("issued assets (X1): asset-id ISSUER|DIR SYMBOL · asset register DIR RPC SYMBOL DECIMALS FLAGS(m/f/p/s|-) · asset mint DIR RPC ASSET TO MICRO [--allow-new-recipient] · asset burn DIR RPC ASSET MICRO [DEST-hex] · asset freeze|unfreeze DIR RPC ASSET ACCOUNT · asset pause|unpause DIR RPC ASSET · asset info RPC ASSET|SYMBOL@ISSUER · asset list RPC");
            eprintln!("wallet: init DIR ACCOUNT-DIR|demo-name [RPC] · status DIR [RPC] · address DIR [RPC] · scan DIR [RPC] · transfer DIR TO USD [RPC] [--allow-new-recipient] · shield DIR USD [RPC] [PROVER] · unshield DIR USD [RPC] [PROVER] · pay DIR HKADDR USD [MEMO] [RPC] [PROVER] · disclose DIR COMMITMENT OUT.json [RPC]");
            eprintln!("pool (H3): pool-path RPC LEAF-INDEX  — fetch one authentication path and re-fold it locally");
            // v0.16.1: an unknown command is a FAILURE (exit 2), not a successful usage print —
            // `hk-node account-unseal DIR && shred -u passfile` on an older binary shredded the
            // passphrase file because the usage text exited 0 (K3 migration, 2026-09-05).
            if args.len() > 1 {
                std::process::exit(2);
            }
            Ok(())
        }
    }
}

async fn run_node(home: PathBuf) -> eyre::Result<()> {
    use malachitebft_app_channel::app::node::Node;
    // R11: `hk_chainInfo.process.uptime_secs` counts from here.
    crate::state::mark_process_start();
    let app = App::new(home, None);
    app.run().await
}

/// P2.5: pin the proof-system vks into genesis when a prover is reachable at
/// generation time. Nodes then REFUSE any other proof system — which also makes
/// fetching vk BYTES from a hosted prover trustless for external validators.
/// K6: `vks-fetch` — the three verifying keys as a file the join kit ships.
fn cmd_vks_fetch(url: &str, out: &PathBuf, genesis: Option<&std::path::Path>) -> eyre::Result<()> {
    let v = demo::rpc(url, "vks", serde_json::json!({}));
    let r = v.get("result").ok_or_else(|| eyre::eyre!("prover at {url} returned no result: {v}"))?;
    // The decoded bytes of the three keys, in the order spend, mint, agg: the pins are
    // computed over them and the file is written from them.
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut pins = Vec::new();
    for key in ["spend_vk", "mint_vk", "agg_vk"] {
        let hexs = r.get(key).and_then(|x| x.as_str()).ok_or_else(|| eyre::eyre!("prover response missing {key}"))?;
        let bytes = hex::decode(hexs).map_err(|e| eyre::eyre!("{key} hex: {e}"))?;
        pins.push((key, hex::encode(hk_crypto::hash::shake256_32(hk_crypto::hash::DOM_VK_PIN, &[&bytes])), bytes.len()));
        keys.push(bytes);
    }
    if let Some(g) = genesis {
        let raw = std::fs::read_to_string(g).map_err(|e| eyre::eyre!("{}: {e}", g.display()))?;
        let hg: HkGenesis = serde_json::from_str(&raw)?;
        match hg.vk_pins {
            Some(p) => {
                let want = [("spend_vk", p.spend), ("mint_vk", p.mint), ("agg_vk", p.agg)];
                for ((key, got, _), (_, w)) in pins.iter().zip(want.iter()) {
                    if got != w {
                        eyre::bail!("{key} PIN MISMATCH: genesis {w}, prover {got} — not writing; this prover serves a different proof system than the genesis pins");
                    }
                }
                println!("✓ all three vks match the pins in {}", g.display());
            }
            None => println!("(genesis {} carries no vk pins — nothing to check against)", g.display()),
        }
    }
    // Written by the one writer of the file, the same a node's own save uses
    // (`node::write_vks_file`): fixed key order, lower-case hex, atomically.
    let written = crate::node::write_vks_file(out, &keys[0], &keys[1], &keys[2])
        .map_err(|e| eyre::eyre!("{}: {e}", out.display()))?;
    println!("✓ verifying keys written: {} ({written} bytes)", out.display());
    for (key, pin, len) in &pins {
        println!("  {key:8} {len} bytes · pin {pin}");
    }
    println!("\na node reads this file via HK_VKS_FILE=<path> (or as <HOME>/vks.json) and needs no prover to verify");
    Ok(())
}

fn fetch_vk_pins() -> Option<crate::genesis::VkPins> {
    match std::env::var("HK_PROVER_URL") {
        Ok(url) if !url.is_empty() => {
            let v = demo::rpc(&url, "vks", serde_json::json!({}));
            let pin = |k: &str| -> Option<String> {
                let hexs = v.get("result")?.get(k)?.as_str()?;
                let bytes = hex::decode(hexs).ok()?;
                Some(hex::encode(hk_crypto::hash::shake256_32(
                    hk_crypto::hash::DOM_VK_PIN,
                    &[&bytes],
                )))
            };
            match (pin("spend_vk"), pin("mint_vk"), pin("agg_vk")) {
                (Some(spend), Some(mint), Some(agg)) => {
                    println!("pinning proof-system vks into genesis (fetched from {url})");
                    Some(crate::genesis::VkPins { spend, mint, agg })
                }
                _ => {
                    eprintln!("WARN: could not fetch vks from {url} — genesis is UNPINNED");
                    None
                }
            }
        }
        _ => None,
    }
}

/// The option of `hk-node testnet` that gives each node of the devnet a loopback address of
/// its own (`devnet_addresses`).
const TESTNET_OWN_ADDRESSES: &str = "--own-addresses";

/// The arguments of `hk-node testnet`, as they follow the command's name: the number of nodes
/// (4 when it is not given), the devnet's folder (`devnet` when it is not given), and whether
/// `--own-addresses` stands among them. The option may stand anywhere; the number and the
/// folder are read in this order from what is left, as they were before the option existed.
fn testnet_args(rest: &[String]) -> eyre::Result<(usize, PathBuf, bool)> {
    let own_addresses = rest.iter().any(|arg| arg == TESTNET_OWN_ADDRESSES);
    let positional: Vec<&String> = rest.iter().filter(|arg| arg.as_str() != TESTNET_OWN_ADDRESSES).collect();
    let n: usize = positional.first().map(|s| s.parse()).transpose()?.unwrap_or(4);
    let home = PathBuf::from(positional.get(1).map(|s| s.to_string()).unwrap_or_else(|| "devnet".into()));
    Ok((n, home, own_addresses))
}

/// The most nodes of a devnet whose nodes each have a loopback address of their own: the
/// addresses 127.0.0.1 to 127.0.0.254.
const DEVNET_OWN_ADDRESSES_MAX: usize = 254;

/// The loopback address of each node of a generated devnet, by the node's number. Without
/// `own_addresses` every node is on 127.0.0.1 and the nodes differ by their ports alone. With
/// it, node 0 is on 127.0.0.1, node 1 on 127.0.0.2, and so on: a node's connection limits
/// count by source address, so the nodes of such a devnet meet them as the nodes of a
/// network do, one address each. The ports are the same in both forms.
fn devnet_addresses(n: usize, own_addresses: bool) -> eyre::Result<Vec<std::net::Ipv4Addr>> {
    if !own_addresses {
        return Ok(vec![std::net::Ipv4Addr::LOCALHOST; n]);
    }
    if n > DEVNET_OWN_ADDRESSES_MAX {
        eyre::bail!(
            "{TESTNET_OWN_ADDRESSES} gives each node an address from 127.0.0.1 to 127.0.0.{DEVNET_OWN_ADDRESSES_MAX}: a devnet of {n} nodes has more nodes than that. Generate at most {DEVNET_OWN_ADDRESSES_MAX} nodes, or leave the option out"
        );
    }
    Ok((0..n).map(|i| std::net::Ipv4Addr::new(127, 0, 0, (i + 1) as u8)).collect())
}

/// The addresses the generator writes into the config.toml of one node of a devnet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DevnetNodeAddrs {
    /// The node's own p2p listen address, a multiaddr.
    listen: String,
    /// The other nodes' p2p addresses, quoted and joined: the node's persistent peers.
    peers: String,
    /// The node's own metrics address.
    metrics: String,
    /// The node's own RPC address.
    rpc: String,
    /// The other nodes' RPC addresses, quoted and joined: the node's gossip peers.
    gossip_peers: String,
}

/// What the generator writes for node `i` of a devnet whose nodes have `addresses`
/// (`devnet_addresses`): its own three listen addresses at its own address, and every other
/// node at that node's address, as a persistent peer and as a gossip peer.
fn devnet_node_addrs(i: usize, addresses: &[std::net::Ipv4Addr]) -> DevnetNodeAddrs {
    let own = addresses[i];
    let others = || (0..addresses.len()).filter(move |j| *j != i);
    let peers: Vec<String> =
        others().map(|j| format!("\"/ip4/{}/tcp/{}\"", addresses[j], CONSENSUS_BASE_PORT + j)).collect();
    // C2.3: every other node's RPC — a tx submitted to ANY devnet node reaches
    // every proposer's mempool one hop later.
    let gossip_peers: Vec<String> =
        others().map(|j| format!("\"http://{}:{}\"", addresses[j], RPC_BASE_PORT + j)).collect();
    DevnetNodeAddrs {
        listen: format!("/ip4/{own}/tcp/{}", CONSENSUS_BASE_PORT + i),
        peers: peers.join(", "),
        metrics: format!("{own}:{}", METRICS_BASE_PORT + i),
        rpc: format!("{own}:{}", RPC_BASE_PORT + i),
        gossip_peers: gossip_peers.join(", "),
    }
}

/// The option of `hk-node testnet` that sets the seats' voting powers: `--powers` followed by
/// the powers, or `--powers=` with the powers behind it (`testnet_options`).
const TESTNET_POWERS: &str = "--powers";

/// The voting powers the option names: whole numbers of at least 1, separated by commas, one
/// per node in the nodes' order (`4,4,4,4,1,1,1` gives the first four seats power 4 and the
/// last three power 1).
fn parse_powers(text: &str) -> eyre::Result<Vec<u64>> {
    let mut powers = Vec::new();
    for part in text.split(',') {
        let power: u64 = part
            .trim()
            .parse()
            .map_err(|_| eyre::eyre!("{TESTNET_POWERS} takes whole numbers separated by commas, one per node (for example 4,4,4,4,1,1,1); `{part}` is not one"))?;
        if power == 0 {
            eyre::bail!("{TESTNET_POWERS}: a seat's voting power is at least 1");
        }
        powers.push(power);
    }
    Ok(powers)
}

/// The arguments of `hk-node testnet` without the powers option, and the powers it named, if
/// it stands among them. The option may stand anywhere, in either form (`--powers 4,4,1` or
/// `--powers=4,4,1`); what is left is read by `testnet_args` as before, so it works together
/// with `--own-addresses`. An option without its numbers, and the option twice, are refused.
fn testnet_options(rest: &[String]) -> eyre::Result<(Vec<String>, Option<Vec<u64>>)> {
    let mut left = Vec::with_capacity(rest.len());
    let mut powers: Option<Vec<u64>> = None;
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        let named = if arg == TESTNET_POWERS {
            Some(args.next().ok_or_else(|| eyre::eyre!("{TESTNET_POWERS} needs the powers behind it, one per node (for example {TESTNET_POWERS} 4,4,4,4,1,1,1)"))?.as_str())
        } else {
            arg.strip_prefix(TESTNET_POWERS).and_then(|behind| behind.strip_prefix('='))
        };
        match named {
            Some(text) => {
                if powers.is_some() {
                    eyre::bail!("{TESTNET_POWERS} is given twice: give it once");
                }
                powers = Some(parse_powers(text)?);
            }
            None => left.push(arg.clone()),
        }
    }
    Ok((left, powers))
}

/// The voting power of each of the `n` seats of a generated devnet: `powers` as the option
/// named them, which must be one per node, or 1 for every seat without the option.
fn devnet_powers(n: usize, powers: Option<&[u64]>) -> eyre::Result<Vec<u64>> {
    match powers {
        None => Ok(vec![1; n]),
        Some(powers) if powers.len() == n => Ok(powers.to_vec()),
        Some(powers) => eyre::bail!(
            "{TESTNET_POWERS} names {} powers and the devnet has {n} nodes: give one power per node",
            powers.len()
        ),
    }
}

/// `hk-node testnet <N> <HOME>`: a devnet of N nodes on 127.0.0.1.
fn cmd_testnet(n: usize, home: &PathBuf) -> eyre::Result<()> {
    cmd_testnet_on(n, home, false)
}

/// The devnet generator. `own_addresses`: each node gets a loopback address of its own
/// (`devnet_addresses`); without it every node is on 127.0.0.1. Every seat has power 1.
fn cmd_testnet_on(n: usize, home: &PathBuf, own_addresses: bool) -> eyre::Result<()> {
    cmd_testnet_with(n, home, own_addresses, None)
}

/// The devnet generator with the seats' voting powers: `powers` gives node i's seat the
/// power `powers[i]` (`devnet_powers`: one per node); `None` gives every seat power 1, the
/// form the generator had before the option. Nothing else of a generated devnet depends on
/// the powers.
fn cmd_testnet_with(n: usize, home: &PathBuf, own_addresses: bool, powers: Option<&[u64]>) -> eyre::Result<()> {
    // The seats' powers and the nodes' addresses, settled before anything is written.
    let powers = devnet_powers(n, powers)?;
    let addresses = devnet_addresses(n, own_addresses)?;
    // The generator writes a key file, a genesis and a config into every node home. Where
    // such a home is there already and holds a key file, the owner guard comes first, for
    // all of them and before anything is written (`node::ensure_home_owner`).
    for i in 0..n {
        let dir = home.join(format!("node{i}"));
        if dir.join("priv_validator_key.json").exists() {
            node::ensure_home_owner(&dir)?;
        }
        // The generator writes a NEW key into every home and makes both files of that key's
        // first tree. A home that holds such a file holds it for an earlier key: it is never
        // replaced, and the new key is not written beside it. Asked for every home before
        // anything is written.
        for file in [state::signer_state_path(&dir, 0), state::signer_reserve_path(&dir, 0)] {
            if std::fs::symlink_metadata(&file).is_ok() {
                eyre::bail!(
                    "{} already holds signer files of an earlier key ({}): the generator makes a new key for this home and replaces no signer file. Remove the old devnet folder, or name a new one, and run it again",
                    dir.display(),
                    file.display()
                );
            }
        }
    }
    // Each validator gets a 32-byte master seed; the consensus (LMS/HSS) public key is
    // derived from it. Keygen is done once per validator here (a second or two each).
    // H12 (v0.13.2): the highest-value key in the system comes straight from the OS CSPRNG.
    let seeds: Vec<[u8; 32]> = (0..n).map(|_| os_seed()).collect();
    println!("generating {n} hash-based validator keys (LMS/HSS keygen — a moment each)...");

    let vk_pins = fetch_vk_pins();

    let genesis = HkGenesis {
        chain_start_time: CHAIN_START_TIME,
        validators: seeds
            .iter()
            .zip(powers.iter())
            .map(|(seed, power)| GenesisValidator {
                root_pk: RootSecret::from_seed(seed).public_bytes().to_vec(),
                public_key: HkPriv::from_seed(*seed).public(),
                voting_power: *power,
            })
            .collect(),
        // Seed the P0 storyline accounts (org funded $50, agents, merchant).
        chain: Some(demo::genesis(CHAIN_START_TIME)),
        vk_pins,
    };
    let genesis_json = serde_json::to_string_pretty(&genesis)?;

    for (i, seed) in seeds.iter().enumerate() {
        let dir = home.join(format!("node{i}"));
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("genesis.json"), &genesis_json)?;
        std::fs::write(dir.join("priv_validator_key.json"), serde_json::to_string_pretty(seed)?)?;
        // BOTH files of the seat's first tree, right after its key file: the main state file
        // at the first leaf behind the reserve and a live reserve file
        // (`state::make_first_tree_files`). A node signs only with a tree whose files exist,
        // so a generated home never holds a key without them. Each file is made only where no
        // entry of its name stands: the generator writes a new key into every home, and a
        // signer file of an older key is never replaced.
        let (_, made_main, made_reserve) = state::make_first_tree_files(&dir, seed)?;
        if !made_main || !made_reserve {
            eyre::bail!(
                "{} already holds signer files of an earlier key: the generator makes a new key for this home and replaces no signer file. Remove the old devnet folder, or name a new one, and run it again",
                dir.display()
            );
        }

        // The node's own listen addresses and the other nodes as its persistent peers and its
        // gossip peers (`devnet_node_addrs`): all on 127.0.0.1, or each node at its own
        // loopback address when the generator was asked for that.
        let addrs = devnet_node_addrs(i, &addresses);
        // HR-1 (v0.19.11): the loopback devnet opens the P2.3 aggregation door — `demo-agg`
        // submits its bundle to node0 — the one place the door is open by default. Its nodes
        // hold seats, so the door's second switch goes into their environment as well
        // (`devnet_env`, written below).
        let config = config_template(
            &format!("hk-{i}"),
            &addrs.listen,
            &addrs.peers,
            false,
            &addrs.metrics,
            &addrs.rpc,
            &addrs.gossip_peers,
            true,
        );
        std::fs::write(dir.join("config.toml"), config)?;
        if own_addresses {
            println!("wrote {}  (p2p {} · rpc {}) ", dir.display(), addrs.listen, addrs.rpc);
        } else {
            println!("wrote {}  (rpc :{}) ", dir.display(), RPC_BASE_PORT + i);
        }
    }

    // The environment the nodes of this devnet are started with (`devnet_env`): every one of
    // them holds a seat, and a seat keeps the bundle door closed without its second switch.
    std::fs::create_dir_all(home)?;
    let env_file = home.join(DEVNET_ENV_FILE);
    std::fs::write(&env_file, devnet_env())?;
    println!("wrote {}  (the environment of this devnet's nodes)", env_file.display());

    println!("\nDevnet ready: {n} validators under {}", home.display());
    println!("Start each in its own terminal:  hk-node start {}\\node<i>", home.display());
    println!(
        "Every node of a devnet holds a seat: start each with the lines of {} in its environment ({}), or hk_submitBundle stays closed (demo-agg needs it open)",
        env_file.display(),
        devnet_env().trim_end()
    );
    println!("Then run the demo against node0:  hk-node demo http://127.0.0.1:{RPC_BASE_PORT}");
    if own_addresses {
        println!(
            "Each node of this devnet has a loopback address of its own (node0 127.0.0.1, node1 127.0.0.2, and so on), for its p2p, RPC and metrics addresses: a system that answers on 127.0.0.1 alone needs the other addresses added to its loopback interface before the nodes start"
        );
    }
    Ok(())
}

/// The file the devnet generator writes beside the node homes: the environment every node of
/// that devnet is started with, one NAME=VALUE line each (`devnet_env`). A launcher passes
/// the lines to each `hk-node start`; a unit takes the file as its `EnvironmentFile`.
const DEVNET_ENV_FILE: &str = "devnet.env";

/// The environment of a generated devnet's nodes, as lines of NAME=VALUE. Every node of a
/// devnet holds a seat, and a node that holds a seat keeps `hk_submitBundle` closed although
/// its config.toml opens it, unless the second switch of the bundle door is set (rpc.rs
/// `BUNDLES_ON_A_SEAT_ENV`). The generator writes `accept_bundles = true` into every
/// config.toml and this line beside the homes, so `demo-agg` finds the door open on a devnet
/// whose nodes are started with it.
fn devnet_env() -> String {
    format!("{}=1\n", crate::rpc::BUNDLES_ON_A_SEAT_ENV)
}

/// The node's config.toml, complete (config.rs relies on no engine defaults). `accept_bundles`
/// is HR-1's switch (v0.19.11): true only for the loopback devnet (`testnet`), false for every
/// WAN seat `config-gen` writes — `hk_submitBundle` is closed unless the operator opens it.
fn config_template(
    moniker: &str,
    listen_addr: &str,
    peers: &str,
    metrics_enabled: bool,
    metrics_addr: &str,
    rpc_addr: &str,
    gossip_peers: &str,
    accept_bundles: bool,
) -> String {
    // The `[hk_p2p]` section is written with every key as a comment at its default. Each
    // default, each floor and each time in the section's lines is read here from the crate
    // that holds the rule, so the file a generator writes names the numbers the node runs
    // with when the key is absent.
    let p2p_limits = malachitebft_network::HkP2pLimits::default();
    let p2p_switches = malachitebft_network::HkSwitches::default();
    let p2p_numbers = malachitebft_network::HkNumbers::default();
    let p2p_public_peers = p2p_limits.public_peers;
    let p2p_inbound_connections = p2p_limits.inbound_connections;
    let p2p_inbound_per_address = p2p_limits.inbound_per_address;
    let p2p_new_per_address = p2p_limits.new_per_address;
    let p2p_cooldown = p2p_limits.cooldown_secs;
    let p2p_floor_inbound_connections = malachitebft_network::HkP2pLimits::FLOOR_INBOUND_CONNECTIONS;
    let p2p_floor_inbound_per_address = malachitebft_network::HkP2pLimits::FLOOR_INBOUND_PER_ADDRESS;
    let p2p_floor_new_per_address = malachitebft_network::HkP2pLimits::FLOOR_NEW_PER_ADDRESS;
    let p2p_new_window = malachitebft_network::hk_limits::NEW_PER_ADDRESS_WINDOW.as_secs();
    let p2p_gossip_gate = p2p_switches.gate;
    let p2p_identify_deadline_closes = p2p_switches.close_at_long_deadline;
    let p2p_identify_secs = malachitebft_network::hk_gate::HK_IDENTIFY_TICKS_OTHER;
    let p2p_relay_check = p2p_numbers.relay_check;
    let p2p_stall_close = p2p_numbers.stall_close;
    let p2p_stall_secs = malachitebft_network::hk_gate::HK_STALL_TICKS_CLOSED;
    let p2p_sync_status_rules = p2p_numbers.sync_status_rules;
    let p2p_large_frames_total = p2p_numbers.large_frames_total;
    let p2p_large_frame_bytes = malachitebft_network::hk_gate::HK_LARGE_FRAME_BYTES;
    let p2p_large_window = malachitebft_network::hk_gate::HK_LARGE_FRAMES_WINDOW.as_secs();
    let p2p_floor_large_frames_total = malachitebft_network::hk_gate::HK_LARGE_FRAMES_TOTAL_FLOOR;
    let p2p_sync_public_in_service = p2p_numbers.sync.public_in_service;
    let p2p_sync_listed_in_service = p2p_numbers.sync.listed_in_service;
    let p2p_sync_public_bytes = p2p_numbers.sync.public_bytes;
    let p2p_sync_listed_bytes = p2p_numbers.sync.listed_bytes;
    let p2p_sync_peer_bytes = p2p_numbers.sync.peer_bytes;
    let p2p_floor_in_service = malachitebft_network::HkSyncBudget::FLOOR_IN_SERVICE;
    let p2p_floor_sync_bytes = malachitebft_network::HkSyncBudget::FLOOR_BYTES;
    let p2p_sync_window = malachitebft_network::hk_gate::HK_SYNC_BYTES_WINDOW.as_secs();
    format!(
        r#"moniker = "{moniker}"

[logging]
log_level = "info"
log_format = "plaintext"

[consensus]
enabled = true
# With the HSS bottom tree at H5 + aux cache, LMS sign/verify are ~ms, so blocks decide
# at round 0 in ~1.4 s — the phase timeouts are upper bounds the happy path rarely hits.
# `timeout_propose` only bites when a proposer is ABSENT (round change), so 2 s detects a
# dead proposer a second faster than the old 3 s without risking premature round changes
# (proposals arrive ~300 ms after round start). Don't go much lower on this devnet.
# v0.18.2 (R15): signing is ~0.2 ms, so blocks decide as fast as the round trips allow; the
# node paces its own round-0 proposals to a floor (HK_MIN_BLOCK_INTERVAL_MS, default 1000 —
# keep it below timeout_propose / 2; the node clamps it there anyway).
timeout_propose = "2s"
timeout_propose_delta = "500ms"
timeout_prevote = "2s"
timeout_prevote_delta = "500ms"
timeout_precommit = "2s"
timeout_precommit_delta = "500ms"
timeout_commit = "0s"
timeout_rebroadcast = "5s"
value_payload = "proposal-and-parts"

[consensus.vote_sync]
mode = "request-response"

[consensus.p2p]
listen_addr = "{listen_addr}"
# A persistent peer is an address this node dials and keeps dialling, written as
# "/ip4/<address>/tcp/<port>" or "/dns/<name>/tcp/<port>". The id of the node that answers the
# dial is remembered for the address while this node runs, and such a peer needs no place among
# hk_p2p.public_peers. An address may end in "/p2p/<peer id>": this node then takes only a node
# with that id at the address, and while another node answers there it dials the address again
# at a slow pace and names it in an ERROR line. The ending reserves nothing by itself: to keep
# a place for a peer that connects to this node, name its id in hk_p2p.trusted_peer_ids.
persistent_peers = [{peers}]
transport = "tcp"
discovery = {{ enabled = false }}
# P2.5: the wire codec is BINCODE — proofs ride raw (a 2.7 MB core STARK costs ~2.7 MB;
# under the old JSON codec it cost ~11 MB and hit MessageTooLarge at the 8 MiB default).
# 32 MiB kept as headroom for blocks carrying several core-mode proofs at once.
pubsub_max_size = "32 MiB"
rpc_max_size = "32 MiB"

[consensus.p2p.protocol]
type = "gossipsub"
mesh_n = 6
mesh_n_high = 12
mesh_n_low = 4
mesh_outbound_min = 2

[value_sync]
enabled = true
status_update_interval = "10s"
request_timeout = "10s"
max_request_size = "1 MiB"
# Sync responses carry whole decided values (batched) — proof blocks are MB-scale raw.
# v0.19.13: the budget fits the request-response frame (rpc_max_size above, less 1 MiB). The node
# holds a larger number in an older config.toml to that bound when it loads the file.
max_response_size = "31 MiB"
parallel_requests = 5
scoring_strategy = "ema"
inactive_threshold = "60s"
# R5: 5×20 = 100 heights in flight (queue capacity derives from this product).
# The patched sync engine refills the window on every response, so throughput is
# RTT/apply-bound, not status-tick-bound (was ~46 blk/min, burst-then-idle).
# This value is the size of the requests this node sends, and it also bounds what the node
# answers per request, never under 20 heights.
batch_size = 20

[metrics]
enabled = {metrics_enabled}
listen_addr = "{metrics_addr}"

[runtime]
flavor = "single_threaded"

# The p2p layer of this node: its connection limits, its switches and its budgets. Every key is
# optional and stands below as a comment at its default: take the comment mark in front of a
# key away to set it. A number below its floor is raised to the floor and the node says so; no
# value written here stops a start. The node's start line shows every value in effect.
# A key written in this section that is none of the keys below changes nothing, and the node names
# it in one ERROR line at each start. Four of the switches can also be set by the environment of the
# process, with no edit of this file: HK_P2P_GOSSIP_GATE, HK_P2P_RELAY_CHECK, HK_P2P_STALL_CLOSE and
# HK_P2P_SYNC_STATUS_RULES, each 1 for on or 0 for off. The environment wins over this file, and the
# start line names the switches it set.
[hk_p2p]
# The places for peers that this node neither dials (persistent_peers) nor lists (trusted_peer_ids).
# public_peers = {p2p_public_peers}
# The inbound connections that are not yet admitted, at most (floor {p2p_floor_inbound_connections}).
# inbound_connections = {p2p_inbound_connections}
# The inbound connections from one source address, at most (floor {p2p_floor_inbound_per_address}).
# inbound_per_address = {p2p_inbound_per_address}
# The new inbound connections from one source address in {p2p_new_window} seconds, at most (floor {p2p_floor_new_per_address}).
# new_per_address = {p2p_new_per_address}
# The seconds for which a source address is refused after it passed new_per_address.
# cooldown = {p2p_cooldown}
# Peer ids, as text, that need no place among public_peers: the peers that connect to this node and must find a place. An entry that never connects changes nothing.
# trusted_peer_ids = []
# The gossip gate. true: only a peer that identified on this network's genesis and was placed exists for gossip and for sync. false: every peer is served from its first connection.
# gossip_gate = {p2p_gossip_gate}
# true: a connection of a peer this node does not dial is closed when it has not identified within {p2p_identify_secs} seconds. false: it is counted and stays open.
# identify_deadline_closes = {p2p_identify_deadline_closes}
# The check before relay. true: a gossip message is relayed and handed on only after its shape and the budgets of the peer that delivered it were checked. false: a message is relayed when it arrives.
# relay_check = {p2p_relay_check}
# true: the connections of a peer this node dials are closed, once, when gossip messages waited for it and it took none for {p2p_stall_secs} seconds; it is dialled again. false: that is counted.
# stall_close = {p2p_stall_close}
# The status rules of sync. true: only the status of a peer this node dials sets the sync target freely. false: sync follows every peer's status.
# sync_status_rules = {p2p_sync_status_rules}
# The gossip frames above {p2p_large_frame_bytes} bytes taken in {p2p_large_window} seconds from all peers together that this node neither dials nor lists (floor {p2p_floor_large_frames_total}).
# large_frames_total = {p2p_large_frames_total}
# The sync requests of public peers that are taken and not yet answered, at most (floor {p2p_floor_in_service}).
# sync_public_in_service = {p2p_sync_public_in_service}
# The sync requests of listed peers that are taken and not yet answered, at most (floor {p2p_floor_in_service}).
# sync_listed_in_service = {p2p_sync_listed_in_service}
# The bytes of sync answers for all public peers together in {p2p_sync_window} seconds (floor {p2p_floor_sync_bytes}).
# sync_public_bytes = {p2p_sync_public_bytes}
# The bytes of sync answers for all listed peers together in {p2p_sync_window} seconds (floor {p2p_floor_sync_bytes}).
# sync_listed_bytes = {p2p_sync_listed_bytes}
# The bytes of sync answers for one public peer in {p2p_sync_window} seconds (floor {p2p_floor_sync_bytes}).
# sync_peer_bytes = {p2p_sync_peer_bytes}

[hk_rpc]
enabled = true
listen_addr = "{rpc_addr}"
# C2.3: peer RPC endpoints to push admitted txs to (single-hop tx gossip).
# Empty = v0 behavior (submit to your home node; only it can propose your tx).
gossip_peers = [{gossip_peers}]
# HR-1 (v0.19.11): the P2.3 aggregation door. false = hk_submitBundle is refused — the default for a networked
# seat (there is no aggregator role yet). true only on a loopback devnet that runs demo-agg.
# A node that holds a seat keeps hk_submitBundle closed although this line says true, unless
# HK_RPC_ACCEPT_BUNDLES_ON_A_SEAT=1 is in its environment as well (a generated devnet: devnet.env).
accept_bundles = {accept_bundles}
"#
    )
}

// ---------------------------------------------------------------------------
// P3.0c — the testnet kit: keygen → genesis ceremony → per-node WAN config.
// The localhost `testnet` generator stays for devnets; these three commands are
// the JOIN FLOW for external validators (docs/VALIDATOR-ONBOARDING.md).
// ---------------------------------------------------------------------------

/// Operator-side: generate this validator's key material in HOME.
/// `priv_validator_key.json` is SECRET; `validator.json` is the public blob the
/// operator sends to the genesis coordinator (exactly the shape genesis embeds).
///
/// The files, in this order: the key file; BOTH files of the key's first tree (the main state
/// file at the first leaf behind the reserve and a live reserve file,
/// `state::make_first_tree_files`); then `validator.json`. A node signs only with a tree whose
/// files exist, so a home is complete only when `validator.json` stands, and that file is
/// written last.
///
/// A home that holds a key file and no `validator.json` was left by a run that ended early.
/// When it holds no trace of a node's run either (`KEYGEN_RUN_TRACES`, and the names
/// `keygen_named_run_trace` knows by their form), this command FINISHES it: it reads the key
/// back (never a new one), makes each of the two tree files that is not there, and writes
/// `validator.json`. With `validator.json` present, or with a trace of a run, it refuses as
/// before: the key of such a home may have signed.
///
/// A signer file that stands in the home is never taken for this key's on its name alone:
///
/// - Where no key file stands, the home must hold no signer file of any epoch. The look
///   comes before the new key is written, so a refusal leaves the home as it was.
/// - Where the command finishes a home, each of the two files of the first tree that stands
///   must be, byte for byte, the file this command makes for the home's key: the main state
///   file at its birth position and the live reserve record with nothing taken from it
///   (`first_tree_files_are_as_born`). A file that holds anything else, or a reserve file
///   without the main state file, is the file of a tree that may have signed or of another
///   key, and the home is not finished.
///
/// On a home whose lock file stands the command takes the home lock first and is refused
/// while a node holds it (`node::lock_home_for_command`); it makes no lock file itself.
/// `validator.json` is written through the durable write, so a run that ends inside that
/// write leaves no part of the file under its name.
fn cmd_keygen(home: &PathBuf, moniker: &str) -> eyre::Result<()> {
    std::fs::create_dir_all(home)?;
    let key_path = home.join("priv_validator_key.json");
    let vj = home.join("validator.json");
    // The home lock, where a lock file stands: held until this command ends.
    let _lock = crate::node::lock_home_for_command(
        home,
        crate::node::LockFile::OnlyWhereItStands,
        "Stop the node first; a home a node has run on holds a key that may have signed, and its key is not made again",
    )?;
    let finishing = std::fs::symlink_metadata(&key_path).is_ok();
    let seed: [u8; 32] = if finishing {
        if std::fs::symlink_metadata(&vj).is_ok() {
            eyre::bail!("{} already exists — refusing to overwrite a validator key", key_path.display());
        }
        let trace = match keygen_run_trace(home) {
            Some(name) => Some(name.to_string()),
            None => keygen_named_run_trace(home)?,
        };
        if let Some(trace) = trace {
            eyre::bail!(
                "{} already exists and this home holds {trace}, which a node's run leaves: its key may have signed, so keygen does not finish this home. Make a new key in a new home",
                key_path.display()
            );
        }
        // This run writes into an existing home: it runs as the user that owns the key file.
        crate::node::ensure_home_owner(home)?;
        println!(
            "{} exists and this home holds no validator.json and no trace of a node's run: finishing the home with the key it holds...",
            key_path.display()
        );
        let raw = keys::read_secret(&key_path, keys::Secret::ValidatorKey)?;
        let seed: [u8; 32] = serde_json::from_str(&raw)?;
        // Before anything is made: each file of the first tree that stands is the one this
        // command makes for this key, or the home is not finished and nothing is written.
        first_tree_files_are_as_born(home, &seed)?;
        seed
    } else {
        // Before the key is written: a signer file in a home without a key is an earlier
        // key's, and no new key is written beside it.
        if let Some(name) = signer_file_in(home)? {
            eyre::bail!(
                "{} holds the signer file {name} and no key file: it is the file of an earlier key and is not replaced, and no new key was written beside it. Make the key in a new, empty home",
                home.display()
            );
        }
        println!("generating hash-based validator key (LMS/HSS keygen — a moment)...");
        let seed: [u8; 32] = os_seed(); // H12: OS CSPRNG, no userspace generator state
        // K2 (v0.16.0): written plain unless HK_KEY_PASSPHRASE is exported, in which case the
        // seed is sealed from its first byte on disk. `hk-node key-seal HOME` does it later.
        keys::write_secret(&key_path, &serde_json::to_string_pretty(&seed)?, keys::Secret::ValidatorKey)?;
        seed
    };
    let sealed_now = keys::is_sealed_file(&key_path);
    // Both files of the first tree, before validator.json. Each is made only where no entry
    // of its name stands; in a new home both are made here.
    let (public_key, made_main, made_reserve) = state::make_first_tree_files(home, &seed)?;
    if !finishing && !(made_main && made_reserve) {
        eyre::bail!(
            "{} held signer files before its key was made: they are not this key's and were not replaced. Make the key in a new, empty home",
            home.display()
        );
    }
    let gv = GenesisValidator {
        root_pk: RootSecret::from_seed(&seed).public_bytes().to_vec(),
        public_key,
        voting_power: 1,
    };
    hk_crypto::fsutil::write_atomic(&vj, serde_json::to_string_pretty(&gv)?.as_bytes())
        .map_err(|e| eyre::eyre!("{} could not be written: {e}", vj.display()))?;
    println!("✓ key material written:");
    println!(
        "    {}  (SECRET — never leaves this machine; back it up{})",
        key_path.display(),
        if sealed_now { "; SEALED with HK_KEY_PASSPHRASE" } else { "" }
    );
    if !sealed_now {
        println!("    ↳ encrypt it at rest:  hk-node key-seal {}   (docs/VALIDATOR-ONBOARDING.md → keys at rest)", home.display());
    }
    println!("    {}  (PUBLIC — send THIS to the genesis coordinator)", vj.display());
    println!("  moniker           : {moniker}");
    println!("  root identity     : SLH-DSA-192s {}…", hex::encode(&gv.root_pk[..8.min(gv.root_pk.len())]));
    println!("  consensus address : {}", hk_consensus::HkAddress::from_public_key(&gv.public_key));
    println!("\nAlso send the coordinator your PUBLIC consensus multiaddr, e.g.:");
    println!("    /ip4/<YOUR-PUBLIC-IP>/tcp/27000");
    Ok(())
}

/// The names a node's run leaves in its home: the home lock, the sign record, the engine's
/// log folder, the block log and its held blocks, the mempool log, the state images and the
/// search index. `hk-node keygen` finishes a home that holds a key file and no
/// `validator.json` only while none of these names stands in it.
const KEYGEN_RUN_TRACES: &[&str] = &[
    "signer.lock",
    "sign_record.bin",
    "wal",
    "blocks",
    "blocks-held",
    "mempool.wal",
    "snapshot.bin",
    "snapshot2.bin",
    "snapshot3.bin",
    "snapshot4.bin",
    "snapshot4.prev.bin",
    "index3.bin",
];

/// The first name of `KEYGEN_RUN_TRACES` that stands in `home`, if one does.
fn keygen_run_trace(home: &std::path::Path) -> Option<&'static str> {
    KEYGEN_RUN_TRACES.iter().copied().find(|name| std::fs::symlink_metadata(home.join(name)).is_ok())
}

/// Whether `name` has the form of a rotation certificate file: `rotation_e`, digits, `.json`.
/// A running node leaves such a file in its home for every certificate it issues, and
/// `hk-node issue-rotation` writes its certificate under the same form
/// (`state::rotation_cert_file_name`).
fn is_rotation_cert_file_name(name: &str) -> bool {
    name.strip_prefix("rotation_e")
        .and_then(|rest| rest.strip_suffix(".json"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// The key epoch a signer file's name carries: a main state file (`state::main_file_epoch`)
/// or a reserve file (`hk_crypto::hashsig::reserve_file_epoch`). `None` for every other name.
fn signer_file_epoch(name: &str) -> Option<u64> {
    state::main_file_epoch(name).or_else(|| hk_crypto::hashsig::reserve_file_epoch(name))
}

/// The names in `home`, sorted. A home that cannot be listed is an error: a command that
/// decides by the names in a home does not go on without them.
fn names_in_home(home: &std::path::Path) -> eyre::Result<Vec<String>> {
    let not_read = |e: std::io::Error| eyre::eyre!("the names in {} cannot be read: {e}", home.display());
    let mut names = Vec::new();
    for entry in std::fs::read_dir(home).map_err(not_read)? {
        names.push(entry.map_err(not_read)?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

/// The traces of a node's run that `KEYGEN_RUN_TRACES` cannot name, because their names
/// carry a number: a rotation certificate file (`is_rotation_cert_file_name`), and a signer
/// file of a key epoch above 0, which only a rotation brings. The first such name in `home`,
/// if one stands there. The two files of the first tree are no trace by their names: a key
/// generation makes them, and `first_tree_files_are_as_born` looks at what they hold.
fn keygen_named_run_trace(home: &std::path::Path) -> eyre::Result<Option<String>> {
    Ok(names_in_home(home)?
        .into_iter()
        .find(|name| is_rotation_cert_file_name(name) || signer_file_epoch(name).is_some_and(|epoch| epoch >= 1)))
}

/// The first signer file in `home`, of any key epoch, by its name: a main state file or a
/// reserve file.
fn signer_file_in(home: &std::path::Path) -> eyre::Result<Option<String>> {
    Ok(names_in_home(home)?.into_iter().find(|name| signer_file_epoch(name).is_some()))
}

/// For a home that `hk-node keygen` finishes: each of the two files of the first tree that
/// stands in `home` is, byte for byte, the file a key generation makes for the key `seed`:
/// the main state file at its birth position (`HashSigner::main_birth_record`) and the live
/// reserve record with nothing taken from it (`ReserveRecord::born_live`). A file that is
/// absent passes: the command makes it. Everything else is an error, and the home is not
/// finished:
///
/// - a file that holds other bytes: a tree that has signed, or the file of another key;
/// - a file that cannot be read;
/// - a reserve file without the main state file. A key generation makes the main state
///   file first, so it never leaves that pair behind, and a main state file made beside
///   such a reserve file would start at the birth position whatever the lost one held.
///
/// The files are read through the one reader of a signer state path
/// (`hk_crypto::hashsig::read_state_entry`); nothing is written. ONE key generation, made
/// only when a file stands.
fn first_tree_files_are_as_born(home: &std::path::Path, seed: &[u8; 32]) -> eyre::Result<()> {
    use hk_crypto::hashsig::StateEntry;

    let main_path = state::signer_state_path(home, 0);
    let reserve_path = state::signer_reserve_path(home, 0);
    let main = hk_crypto::hashsig::read_state_entry(&main_path);
    let reserve = hk_crypto::hashsig::read_state_entry(&reserve_path);
    if main == StateEntry::Absent && reserve == StateEntry::Absent {
        return Ok(());
    }
    if main == StateEntry::Absent {
        eyre::bail!(
            "{} stands in this home without the main state file {}: a key generation makes the main state file first, so this pair is not what one left behind, and the tree of this home's key may have signed. keygen does not finish this home, and nothing was written. Make a new key in a new home",
            reserve_path.display(),
            main_path.display()
        );
    }
    let (tree, tree_key) = hk_crypto::hashsig::generate_consensus(&op_seed(seed, 0));
    let born_main = tree
        .main_birth_record()
        .ok_or_else(|| eyre::eyre!("the first tree of this home's key has no main state file to be born with"))?;
    let born_reserve = hk_crypto::hashsig::ReserveRecord::born_live(0, &tree_key.0).encode();
    for (path, entry, born) in [(&main_path, &main, &born_main), (&reserve_path, &reserve, &born_reserve)] {
        match entry {
            StateEntry::Absent => {}
            StateEntry::Bytes { bytes, .. } if bytes == born => {}
            StateEntry::Bytes { .. } => eyre::bail!(
                "{} stands in this home and is not the file a key generation makes for this home's key: it is the file of a tree that may have signed, or of another key. keygen does not finish this home, and nothing was written. Make a new key in a new home",
                path.display()
            ),
            StateEntry::NotReadable(why) => eyre::bail!(
                "{} stands in this home and cannot be read ({why}), so it is not known to be the file a key generation makes for this home's key. keygen does not finish this home, and nothing was written",
                path.display()
            ),
        }
    }
    Ok(())
}

/// The usage line of `hk-node issue-rotation`.
const ISSUE_ROTATION_USAGE: &str = "usage: hk-node issue-rotation <HOME> <EPOCH> [VALID_FROM_HEIGHT] [CHAIN_ID]";

/// The rule for the EPOCH of `hk-node issue-rotation`, as the tool prints it: every node takes
/// a rotation only at an epoch above the one the chain holds for the seat, and a seat never
/// goes back to an epoch whose tree it has signed with.
const ROTATION_EPOCH_RULE: &str = "EPOCH is above the epoch hk_getValidators shows for this seat on a live peer, and above every epoch this seat has used (this home's consensus_state_e<N>.bin files name the epochs it signed with)";

/// The EPOCH argument of `hk-node issue-rotation`: required, a number, with no default. The
/// tool runs offline and does not know the seat's epoch on the chain, so the operator names
/// the epoch, and a missing or unreadable one is answered with the usage line and the rule
/// instead of a certificate for an epoch nobody chose.
fn rotation_epoch_arg(arg: Option<&str>) -> eyre::Result<u64> {
    let Some(text) = arg else {
        eyre::bail!("{}\nEPOCH is required: {}.", ISSUE_ROTATION_USAGE, ROTATION_EPOCH_RULE);
    };
    text.trim().parse::<u64>().map_err(|_| {
        eyre::eyre!(
            "EPOCH must be a whole number, got {:?}\n{}\n{}.",
            text,
            ISSUE_ROTATION_USAGE,
            ROTATION_EPOCH_RULE
        )
    })
}

/// The VALID_FROM_HEIGHT argument of `hk-node issue-rotation`: it may be left out (`None`),
/// and when it is given it is a whole number. Anything else (a number written with
/// separators, a chain id in its place) is answered with the usage line, before the home is
/// looked at and before anything is written: a height that was not read is never taken for 0.
fn rotation_valid_from_arg(arg: Option<&str>) -> eyre::Result<Option<u64>> {
    let Some(text) = arg else {
        return Ok(None);
    };
    text.trim().parse::<u64>().map(Some).map_err(|_| {
        eyre::eyre!(
            "VALID_FROM_HEIGHT must be a whole number without separators, got {:?}: nothing was written\n{}",
            text,
            ISSUE_ROTATION_USAGE
        )
    })
}

/// The signing domain of the certificate `hk-node issue-rotation` makes, the chain id that
/// goes into it, and its `valid_from` height, from the arguments alone: no key is read and
/// nothing is written before this has answered. `v2_from_of` gives the height from which a
/// chain takes only chain-bound (v2) certificates (`genesis::rotation_v2_from_for`;
/// `u64::MAX` for a chain that names no such height).
///
/// - Without a chain id: a v1 certificate, as every release to v0.19.4 made it.
/// - With a chain id on a chain that names a v2 height: VALID_FROM_HEIGHT is required. A
///   height that is left out or 0 is refused, on whichever side of the v2 height 0 lies: the
///   operator reads the tip and passes the tip + 1. A height at or above the v2 height
///   gives a v2 certificate bound to the chain, a lower one a v1 certificate.
/// - With a chain id on a chain that names no v2 height: a v1 certificate.
fn rotation_domain_for(
    chain_id: Option<&str>,
    valid_from: Option<u64>,
    v2_from_of: impl Fn(&str) -> u64,
) -> eyre::Result<(hk_consensus::rotation::RotationDomain, String, u64)> {
    use hk_consensus::rotation::RotationDomain;

    let Some(id) = chain_id.map(str::trim).filter(|id| !id.is_empty()) else {
        return Ok((RotationDomain::V1, String::new(), valid_from.unwrap_or(0)));
    };
    let v2_from = v2_from_of(id);
    let valid_from = valid_from.unwrap_or(0);
    if v2_from != u64::MAX && valid_from == 0 {
        eyre::bail!(
            "chain {id} accepts only chain-bound (v2) rotation certs from height {v2_from}: pass \
             VALID_FROM_HEIGHT = the tip + 1 (`hk_chainInfo.height` + 1 on any live peer) — a v2 \
             verifier reads it as the freshness anchor. No certificate was issued and nothing was \
             written\n{}",
            ISSUE_ROTATION_USAGE
        );
    }
    if valid_from >= v2_from {
        Ok((RotationDomain::V2, id.to_string(), valid_from))
    } else {
        println!("chain {id} switches to chain-bound (v2) rotation certs at height {v2_from}; {valid_from} is before it — minting v1");
        Ok((RotationDomain::V1, String::new(), valid_from))
    }
}

/// The lowest key epoch above every epoch for which `home` holds a signer file (a main state
/// file or a reserve file), by the names in the home: 1 for a home that holds none or only
/// the files of the first tree. `hk-node issue-rotation` prints it beside the rule for the
/// epoch; the seat's epoch on the chain, which the tool cannot read, may stand higher.
fn lowest_free_epoch(home: &std::path::Path) -> eyre::Result<u64> {
    let highest = names_in_home(home)?.iter().filter_map(|name| signer_file_epoch(name)).max();
    Ok(highest.map_or(1, |epoch| epoch.saturating_add(1)))
}

/// R2 (staging incident #1): mint a root-signed RotationCert OFFLINE. The stateless
/// SLH-DSA root signs regardless of the operational tree's leaf budget — this is the
/// revival path for a validator whose HSS tree exhausted (it can no longer sign votes,
/// so it can never PROPOSE its own cert; any live peer carries it instead).
///
/// Flow: run this on the validator's machine (needs priv_validator_key.json) →
/// submit the printed JSON to a live validator's firewalled RPC (`hk_submitRotation`) →
/// the cert rides that node's next proposal → on commit every node swaps this validator's
/// key in the set, and the node makes the new tree live on this home when exactly this
/// certificate commits: a running node at that commit (`apply_rotations`), a stopped node at
/// its next start (`adopt_epoch_signer`).
///
/// The tool is for a home whose node is DOWN (a running node issues by itself, and on a
/// request file: `state::ROTATE_REQUEST_FILE`). It calls the owner guard first. It writes the
/// PENDING birth record of the new tree into the home (`signer_reserve_e<EPOCH>.bin`: the
/// certificate's digest and bytes) BEFORE it writes or prints the certificate, refuses when
/// the home already holds a file of that epoch (a birth record or a main state file), and
/// never writes a main state file: the node makes that file, at the first leaf behind the
/// reserve, at the commit of exactly this certificate. The certificate is signed hedged, so
/// the record names this one certificate.
///
/// L-2 (R17, reported 2026-10-06): the certificate's signing domain follows the chain's
/// rule where it will commit (`hk_consensus::rotation`). Without `chain_id` this mints the
/// v1 certificate every release to v0.19.4 minted (and `chain/gate-s.sh` still exercises);
/// a chain past its rotation-v2 height refuses it with "signed under the v1 domain". With
/// `chain_id` (`hk_chainInfo.chain_id` on any live peer) the domain is chosen exactly as a
/// running node chooses it (`RotationCert::issue_hedged_for` against `genesis::rotation_v2_from_for`,
/// testnet-1 hard-wired, other chains `HK_ROTATION_V2_HEIGHT`), and `valid_from` must then
/// be the tip + 1 (`hk_chainInfo.height` + 1): a v2 verifier refuses a certificate that
/// names a height past its commit or more than `ROTATION_FRESHNESS_HORIZON` blocks before it.
/// Read the tip on the node you will SUBMIT to (R17 review, 2026-10-06): `hk_submitRotation`
/// judges the window at its own tip + 2, so a node that lags the peer the tip was read from
/// by two or more blocks refuses the certificate as "past its activation height" even
/// though commit would take it later — submit to the node the tip came from, or to one at
/// least as far along.
///
/// The epoch is the operator's to name (`rotation_epoch_arg`: required, no default). The tool
/// runs offline and cannot read the seat's epoch on the chain, so it prints the rule beside
/// the epoch it was given (`ROTATION_EPOCH_RULE`).
///
/// The order of its steps: the owner guard; the epoch (at least 1 and below the bound of
/// every node's door for rotation certificates, `state::ROTATION_DOOR_EPOCH_BOUND`); the
/// signing domain from CHAIN_ID and VALID_FROM_HEIGHT (`rotation_domain_for`); the home lock,
/// which is refused while a node runs on the home (`node::lock_home_for_command`); the files
/// of the epoch. Only then is the key read and anything made, so a run that is refused for
/// its arguments, for a running node or for an epoch the home holds has generated no key
/// and written no record. The certificate file is written through the durable write; when
/// that write fails the certificate is printed, because its birth record stands and the
/// epoch is taken.
fn cmd_issue_rotation(home: &PathBuf, epoch: u64, valid_from: Option<u64>, chain_id: Option<&str>) -> eyre::Result<()> {
    use hk_consensus::rotation::{RotationDomain, ROTATION_FRESHNESS_HORIZON};

    // This command writes the certificate file into the home: it runs as the user that owns
    // the home's key file, and is refused before it writes when it does not
    // (`node::ensure_home_owner`).
    crate::node::ensure_home_owner(home)?;
    if epoch == 0 {
        eyre::bail!("epoch must be ≥ 1 (0 is the genesis key; certs are strictly monotone)");
    }
    // No node queues or proposes a certificate at or above the bound of its door, so none is
    // signed for such an epoch and no birth record is written for it.
    if epoch >= state::ROTATION_DOOR_EPOCH_BOUND {
        eyre::bail!(
            "epoch {epoch} is not below {}, the bound of every node's door for rotation certificates: no certificate was issued and nothing was written. {}.",
            state::ROTATION_DOOR_EPOCH_BOUND,
            ROTATION_EPOCH_RULE
        );
    }
    let (domain, chain, valid_from) = rotation_domain_for(chain_id, valid_from, crate::genesis::rotation_v2_from_for)?;
    let key_path = home.join("priv_validator_key.json");
    if std::fs::symlink_metadata(&key_path).is_err() {
        eyre::bail!("{} is not there (run on the VALIDATOR's machine): nothing was written", key_path.display());
    }
    // The home lock, held until this command ends: the tool works in a home whose node is
    // down, and a node that runs issues by itself.
    let _lock = crate::node::lock_home_for_command(
        home,
        crate::node::LockFile::Make,
        &format!(
            "A node that is running issues by itself: create the file {} in its home instead of running this tool",
            state::ROTATE_REQUEST_FILE
        ),
    )?;
    // The home holds files of that epoch: the tree of that epoch was born on this home
    // before, or a certificate for it was issued here. Nothing is issued for it a second time.
    let reserve_path = state::signer_reserve_path(home, epoch);
    let main_path = state::signer_state_path(home, epoch);
    if std::fs::symlink_metadata(&reserve_path).is_ok() || std::fs::symlink_metadata(&main_path).is_ok() {
        eyre::bail!(
            "this home already holds files of epoch {epoch}: name a higher epoch. The lowest epoch above every signer file of this home is {}",
            lowest_free_epoch(home)?
        );
    }
    let raw = keys::read_secret(&key_path, keys::Secret::ValidatorKey)
        .map_err(|e| eyre::eyre!("{e} (run on the VALIDATOR's machine)"))?;
    let seed: [u8; 32] = serde_json::from_str(&raw)?;
    let root = RootSecret::from_seed(&seed);
    println!("deriving epoch-{epoch} operational tree (LMS/HSS keygen — a moment)...");
    let new_op_pk = HkPriv::from_seed(op_seed(&seed, epoch)).public();
    println!("signing the rotation cert with the SLH-DSA root (stateless — never exhausts)...");
    // Signed hedged: two certificates with equal fields differ, so the birth record below
    // names this one certificate and no other.
    let cert = RotationCert::issue_hedged(&root, domain, &chain, new_op_pk, epoch, valid_from)
        .map_err(|e| eyre::eyre!("{e}"))?;
    // The certificate as the file holds it and as `hk_submitRotation` takes it, made before
    // the birth record is written: once the record stands, nothing is left that can fail
    // before the certificate is handed out.
    let cert_json = serde_json::to_string(&serde_json::json!({ "cert": cert }))?;
    // The PENDING birth record of the new tree, durable in the home BEFORE the certificate is
    // written out or printed: the tree becomes usable only when exactly this certificate
    // commits while this home holds the record. No main state file is written here, ever: the
    // node makes it at that commit.
    let digest = cert.digest();
    let record = hk_crypto::hashsig::ReserveRecord::born_pending(epoch, &cert.new_op_pk.0, digest, &cert.to_record_bytes())
        .map_err(|e| eyre::eyre!("the birth record for epoch {epoch} could not be made: {e}"))?;
    match hk_crypto::hashsig::create_reserve(&reserve_path, &record) {
        Ok(true) => {}
        Ok(false) => eyre::bail!("this home already holds files of epoch {epoch}: name a higher epoch"),
        // The creation can answer an error after the file was made: the path is read again.
        Err(e) => {
            if !hk_crypto::hashsig::read_reserve(&reserve_path, epoch, &cert.new_op_pk.0).is_pending_with(&digest) {
                eyre::bail!(
                    "the birth record {} could not be written ({e}): no certificate was issued. Free space in the home or give it to this user, and run the command again",
                    reserve_path.display()
                );
            }
        }
    }
    println!(
        "✓ birth record for epoch {epoch} written: {}. The tree becomes usable when exactly this certificate commits while this home holds the record",
        reserve_path.display()
    );
    // The certificate file, through the durable write. The birth record stands and the epoch
    // is taken on this home, so a file that cannot be written must not take the certificate
    // with it: the certificate is printed, and the command ends as failed.
    let out = home.join(state::rotation_cert_file_name(epoch));
    if let Err(e) = hk_crypto::fsutil::write_atomic(&out, cert_json.as_bytes()) {
        println!("{cert_json}");
        eyre::bail!(
            "the rotation certificate could not be written to {} ({e}). It is issued and its birth record stands: the line printed above is the certificate, as hk_submitRotation takes it. Keep that line; a second run for epoch {epoch} is refused",
            out.display()
        );
    }
    println!("✓ rotation cert written: {}", out.display());
    println!("  root identity : SLH-DSA-192s {}…", hex::encode(&cert.root_pk[..8]));
    println!("  new epoch     : {epoch}");
    println!("  the rule      : {ROTATION_EPOCH_RULE}");
    if let Ok(free) = lowest_free_epoch(home) {
        println!("  next epoch    : the lowest epoch above every signer file of this home is now {free}");
    }
    match domain {
        RotationDomain::V2 => println!(
            "  domain        : v2, bound to chain {chain}; valid_from_height {valid_from} — commit it within {ROTATION_FRESHNESS_HORIZON} blocks (re-issue at the tip otherwise)"
        ),
        RotationDomain::V1 => println!(
            "  domain        : v1 (no chain binding) — refused by a chain past its rotation-v2 height: pass CHAIN_ID + the tip + 1 there"
        ),
    }
    println!("\nsubmit it through a live validator's firewalled RPC (the cert rides that node's next proposal;");
    println!("your own node only while its tree can still sign; the public endpoint refuses it):");
    println!(
        "  printf '{{\"method\":\"hk_submitRotation\",\"params\":%s}}' \"$(cat {})\" | \\",
        out.display()
    );
    println!("    curl -s -X POST <PEER_RPC> -d @-");
    println!("\nonce exactly this certificate commits, the node makes the epoch-{epoch} tree live on this home:");
    println!("a running node at that commit, a stopped node on its next start. Keep the birth record where it is.");
    println!("a node that is running issues by itself: create the file {} in its home instead of running this tool.", state::ROTATE_REQUEST_FILE);
    println!("never restore a signer state file from a backup and never copy one between hosts; if the node");
    println!("retired a damaged one it could read, its bytes are beside it as <file>.damaged-<unix seconds> — leave them there.");
    Ok(())
}

/// The usage line of `hk-node close-sign-record`.
const CLOSE_SIGN_RECORD_USAGE: &str = "usage: hk-node close-sign-record <HOME> <DECIDED-HEIGHT> [--confirm]";

/// The word that may follow the height of `hk-node close-sign-record`: the operator says
/// that the height is meant although it stands far above what the home shows, or although
/// part of what the home shows could not be read (`close_verdict`).
const CLOSE_SIGN_RECORD_CONFIRM: &str = "--confirm";

/// The DECIDED-HEIGHT argument of `hk-node close-sign-record`: required, a whole number,
/// with no default. A missing or unreadable one is answered with the usage line, before the
/// home is looked at.
fn decided_height_arg(arg: Option<&str>) -> eyre::Result<u64> {
    let Some(text) = arg else {
        eyre::bail!(
            "{}\nDECIDED-HEIGHT is required: the height hk_chainInfo shows on a live seat of this network, read now",
            CLOSE_SIGN_RECORD_USAGE
        );
    };
    text.trim().parse::<u64>().map_err(|_| {
        eyre::eyre!(
            "DECIDED-HEIGHT must be a whole number without separators, got {:?}: nothing was written\n{}",
            text,
            CLOSE_SIGN_RECORD_USAGE
        )
    })
}

/// What a home shows of the heights its node ran at, for `hk-node close-sign-record`
/// (`home_shows`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HomeShows {
    /// The highest height the home shows its node was IN, with what shows it, in words: the
    /// height the engine's log names, or one above a block or a state image the home holds
    /// (a node that applied a block was in the height after it). `None`: the home shows none.
    ran_in: Option<(u64, String)>,
    /// What of the home could not be read, each in words: it may show a height that is not
    /// counted above.
    not_read: Vec<String>,
}

impl HomeShows {
    /// The home shows that its node was in `height`: kept when it is above the height held.
    fn note(&mut self, height: u64, what: String) {
        if self.ran_in.as_ref().map_or(true, |(known, _)| height > *known) {
            self.ran_in = Some((height, what));
        }
    }
}

/// Read what `home` shows of the heights its node ran at: the height its engine log names,
/// the highest block of its block log and of its held blocks, and the height of every state
/// image that decodes. Whatever of these cannot be read is listed, not passed over. The
/// engine's log is opened for reading only (`node::engine_log_names`) and no signer file is
/// opened at all; the block log and the images are read through the node's store, which
/// changes no block and no image. The caller holds the home lock.
fn home_shows(home: &std::path::Path) -> eyre::Result<HomeShows> {
    use crate::node::EngineLogNames;
    use crate::store::{CandidateState, SnapshotName};

    let mut shows = HomeShows::default();
    match crate::node::engine_log_names(home)? {
        EngineLogNames::NoHeight => {}
        EngineLogNames::Height(height) => shows.note(height, format!("{ENGINE_LOG_SHOWS} {height}")),
        EngineLogNames::HeaderUnreadable(why) => {
            shows.not_read.push(format!("the header of the engine log wal/consensus.wal ({why})"))
        }
    }
    // The node's store keeps its chain under the folder `blocks`. A home without that folder
    // was never run by a node that keeps its chain, and the store, which makes the folder
    // when it opens, is not opened on it.
    let blocks_dir = home.join("blocks");
    match std::fs::metadata(&blocks_dir) {
        Ok(entry) if entry.is_dir() => {}
        Ok(_) => {
            shows.not_read.push("the block log (what stands at blocks is no folder)".to_string());
            return Ok(shows);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let unread: Vec<&str> = SnapshotName::ALL
                .iter()
                .map(|name| name.file_name())
                .chain(["blocks-held"])
                .filter(|name| std::fs::symlink_metadata(home.join(name)).is_ok())
                .collect();
            if !unread.is_empty() {
                shows.not_read.push(format!("{} (this home holds no folder blocks)", unread.join(", ")));
            }
            return Ok(shows);
        }
        Err(e) => {
            shows.not_read.push(format!("the block log in the folder blocks ({e})"));
            return Ok(shows);
        }
    }
    let store = crate::store::NodeStore::open(home)
        .map_err(|e| eyre::eyre!("the block log of {} cannot be opened: {e}. Nothing was written to the sign record", home.display()))?;
    match store.block_log_heights() {
        Ok(heights) => {
            if let Some(highest) = heights.last().copied() {
                shows.note(highest.saturating_add(1), format!("the block log holds block {highest}"));
            }
            // A segment file whose heights the listing did not give was passed over as not
            // readable: it may hold blocks above the highest one counted.
            for name in names_in_home(&blocks_dir)? {
                let id = name
                    .strip_prefix("seg")
                    .and_then(|rest| rest.strip_suffix(".hkb"))
                    .and_then(|digits| digits.parse::<u64>().ok());
                let Some(id) = id else { continue };
                let first = id.saturating_mul(crate::store::SEGMENT_SPAN);
                let at = heights.partition_point(|height| *height < first);
                let gives_a_height = heights.get(at).is_some_and(|height| *height - first < crate::store::SEGMENT_SPAN);
                if !gives_a_height {
                    shows.not_read.push(format!("the segment file blocks/{name} of the block log"));
                }
            }
        }
        Err(e) => shows.not_read.push(format!("the block log in the folder blocks ({e})")),
    }
    match store.held_listing() {
        Ok(_) => {
            let held = store.held_heights();
            if let Some(highest) = held.last().copied() {
                shows.note(highest.saturating_add(1), format!("the folder blocks-held holds block {highest}"));
            }
        }
        Err(e) => shows.not_read.push(format!("the held blocks in the folder blocks-held ({e})")),
    }
    for candidate in store.snapshot_candidates() {
        let name = candidate.name.file_name();
        match candidate.state {
            CandidateState::Decodes { height } => {
                shows.note(height.saturating_add(1), format!("the state image {name} is of height {height}"))
            }
            CandidateState::Undecodable(why) | CandidateState::Unreadable(why) => {
                shows.not_read.push(format!("the state image {name} ({why})"))
            }
        }
    }
    Ok(shows)
}

/// How `home_shows` begins what it says of the height the engine's log names; the height
/// follows. `close_verdict` knows by it that the height a home shows comes from that log.
const ENGINE_LOG_SHOWS: &str = "the engine log wal/consensus.wal names height";

/// THE RULE of `hk-node close-sign-record`, from the decided height the operator named, what
/// the home shows (`HomeShows`) and whether the operator confirmed. `Err` is the refusal, in
/// words; nothing is written after one.
///
/// The command closes the record through the height above `decided`, the height that was in
/// progress when `decided` was read and at which this seat may have signed.
///
/// - That height is BELOW a height the home shows its node was in: refused, whatever the
///   operator confirmed. The decided height was misread or mistyped; the seat could sign
///   again at a height it was in. Where it is the engine's log that names a height more than
///   `node::LOG_HEIGHT_MARGIN` above the one the operator gave, the refusal also says how to
///   tell a height the seat was in from a number that is no height of this chain (the
///   height two live seats show), and what to do with a log of the second kind: the log is
///   moved out of the home by the operator, and the command is run again. The command
///   itself passes over nothing a home shows.
/// - Part of what the home shows could not be read: refused until the operator confirms.
/// - That height is more than `node::LOG_HEIGHT_MARGIN` above what the home shows, or the
///   home shows no height at all: refused until the operator confirms. A record that is
///   closed too high cannot be lowered again, and the seat signs nothing below it.
fn close_verdict(decided: u64, shows: &HomeShows, confirmed: bool) -> Result<(), String> {
    let through = decided.saturating_add(1);
    let signs_from = through.saturating_add(1);
    let margin = crate::node::LOG_HEIGHT_MARGIN;
    let confirm = CLOSE_SIGN_RECORD_CONFIRM;
    if let Some((ran_in, what)) = &shows.ran_in {
        if through < *ran_in {
            let far_log = if what.starts_with(ENGINE_LOG_SHOWS) && *ran_in > through.saturating_add(margin) {
                format!(
                    " The engine log names a height more than {margin} heights above the one you gave, and no seat stands that far above the chain of its network: read hk_chainInfo.height on two live seats. If they show a height near {}, give that height. If they show a height near {decided}, the number in the engine log is no height of this chain: move the file wal/consensus.wal out of the home, keep it, and run this command again with the same height; the sign record then stands above every height this seat can have signed at, and the node starts without that log.",
                    ran_in - 1
                )
            } else if what.starts_with(ENGINE_LOG_SHOWS) {
                format!(
                    " If the live seats show less than that, the engine log names a height this chain has not reached: wait until the chain has passed height {}, then run this command with the height the seats show.",
                    ran_in - 1
                )
            } else {
                String::new()
            };
            return Err(format!(
                "{what}, so this home's node was in height {ran_in}, and a decided height of {decided} closes the sign record only through height {through}: this seat could sign again at a height it was in. The decided height of a live seat is at least {}: read hk_chainInfo.height on a live seat again.{far_log} Nothing was written",
                ran_in - 1
            ));
        }
    }
    if confirmed {
        return Ok(());
    }
    if !shows.not_read.is_empty() {
        return Err(format!(
            "part of what this home shows of its node's heights could not be read: {}. The decided height {decided} cannot be held against it. Make it readable and run the command again; or, when {decided} is the height a live seat shows now, run it again with {confirm} behind the height. Nothing was written",
            shows.not_read.join("; ")
        ));
    }
    match &shows.ran_in {
        None => Err(format!(
            "this home shows no height its node ran at (no engine log that names one, no block and no state image), so the decided height {decided} cannot be held against anything here. A sign record that is closed too high cannot be lowered again: this seat would sign nothing below height {signs_from}. When {decided} is the height a live seat shows now, run the command again with {confirm} behind the height. Nothing was written"
        )),
        Some((ran_in, what)) if through > ran_in.saturating_add(margin) => Err(format!(
            "the decided height {decided} is more than {margin} heights above what this home shows ({what}). A sign record that is closed too high cannot be lowered again: this seat would sign nothing below height {signs_from}, {} heights above the height its node was in. When {decided} is the height a live seat shows now, run the command again with {confirm} behind the height. Nothing was written",
            signs_from - ran_in
        )),
        Some(_) => Ok(()),
    }
}

/// The name of the seat of the key `seed` on the network of the home's genesis, as the
/// seat's sign record carries it (`hk_consensus::sign_record::seat_id`): made of the digest
/// of the home's `genesis.json` and of the address of the seed's own key, as a node's start
/// makes it. ONE key generation.
fn seat_of_home(home: &std::path::Path, seed: &[u8; 32]) -> eyre::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let genesis_path = home.join("genesis.json");
    let bytes = std::fs::read(&genesis_path).map_err(|e| eyre::eyre!("{}: {e}", genesis_path.display()))?;
    let mut genesis_digest = [0u8; 32];
    genesis_digest.copy_from_slice(Sha256::digest(&bytes).as_slice());
    let address = hk_consensus::HkAddress::from_public_key(&HkPriv::from_seed_unattached(*seed).public());
    Ok(hk_consensus::sign_record::seat_id(&genesis_digest, address.as_bytes()))
}

/// `hk-node close-sign-record <HOME> <DECIDED-HEIGHT> [--confirm]`: close this seat's sign
/// record, OFFLINE, through the height above a decided height that the operator read on a
/// live seat of the network (`hk_chainInfo.height`). It is the way out for a seat whose home
/// holds no sign record that vouches for the heights it would pass again (the record file
/// is gone, or the home comes from a release that kept none): afterwards the record stands
/// above every height the seat can have signed at, a start reads it from its file, and the
/// seat signs again from two heights above the decided one.
///
/// What it does, in this order, and it writes nothing before the last step:
///
/// 1. The owner guard, then the home lock: refused while a node runs on the home.
/// 2. The record is opened for this seat on this network (`seat_of_home`): a file that is
///    damaged, cannot be read or belongs to another seat or network is refused and left as
///    it is. A record that stands at or above the height the command would move it to is
///    left where it stands: a record is never lowered.
/// 3. With the decided height T it closes through T + 1, the height that was in progress
///    when T was read, so the seat signs from T + 2.
/// 4. It refuses when T + 1 lies below a height the home shows its node was in
///    (`home_shows`, `close_verdict`): the engine log's height, one above the highest block
///    the home holds, one above every state image that decodes. Where part of that cannot
///    be read it refuses until the operator confirms.
/// 5. It refuses a T far above what the home shows until the operator confirms, and says
///    how far: a record that is closed too high cannot be lowered again.
/// 6. The record is written and synced, the file and its directory
///    (`SignRecord::close_height_durably`), then read back from its file; any failure is an
///    error and a non-zero exit.
/// 7. It opens no signer state file, and the engine's log only for reading.
/// 8. It says that the operator must be sure no other process runs this seat: the home lock
///    holds on this machine only.
///
/// The price, which it prints: the seat does not help decide height T + 1, and it signs
/// nothing until its node has caught up to height T + 2.
fn cmd_close_sign_record(home: &PathBuf, decided: u64, confirmed: bool) -> eyre::Result<()> {
    let key_path = home.join("priv_validator_key.json");
    if std::fs::symlink_metadata(&key_path).is_err() {
        eyre::bail!(
            "{} is not there: {} is not the home of a seat. Nothing was written",
            key_path.display(),
            home.display()
        );
    }
    // The record is closed through the height above the decided one and stands one above that.
    let Some(signs_from) = decided.checked_add(2) else {
        eyre::bail!("{decided} is no height a chain reaches: nothing was written\n{}", CLOSE_SIGN_RECORD_USAGE);
    };
    let through = signs_from - 1;
    crate::node::ensure_home_owner(home)?;
    // Held until this command ends: no node starts on the home meanwhile.
    let _lock = crate::node::lock_home_for_command(
        home,
        crate::node::LockFile::Make,
        "Stop the node first, and be sure that no other process runs this seat",
    )?;
    let raw = keys::read_secret(&key_path, keys::Secret::ValidatorKey)?;
    let seed: [u8; 32] = serde_json::from_str(&raw)?;
    let seat = seat_of_home(home, &seed)?;
    let record_path = home.join("sign_record.bin");
    let record_stood = std::fs::symlink_metadata(&record_path).is_ok();
    let record = hk_consensus::SignRecord::open(record_path.clone(), seat)
        .map_err(|e| eyre::eyre!("{e}. Nothing was written"))?;
    let (stood_at, _) = record.stands_at();
    if stood_at >= signs_from {
        println!(
            "the sign record {} stands at height {stood_at}, at or above height {signs_from}: a record is never lowered, and nothing was written. This seat signs nothing below height {stood_at}",
            record_path.display()
        );
        return Ok(());
    }
    let shows = home_shows(home)?;
    close_verdict(decided, &shows, confirmed).map_err(|refusal| eyre::eyre!("{refusal}"))?;
    record.close_height_durably(through).map_err(|e| {
        eyre::eyre!(
            "the sign record {} could not be written ({e}): nothing is closed in the file. Make the home writable for this user and run the command again; do not start the node before",
            record_path.display()
        )
    })?;
    // Read back from the file, as a start of the node reads it.
    let read_back = hk_consensus::SignRecord::open(record_path.clone(), seat)
        .map_err(|e| eyre::eyre!("the sign record was written and does not read back: {e}"))?;
    if read_back.stands_at() != (signs_from, 0) {
        eyre::bail!(
            "the sign record {} was written and reads back at height {}, not at height {signs_from}: do not start the node, and run the command again",
            record_path.display(),
            read_back.stands_at().0
        );
    }
    println!("✓ sign record closed: {}", record_path.display());
    if record_stood {
        println!("  it stood at       : height {stood_at}");
    } else {
        println!("  it stood at       : no record file stood in this home");
    }
    println!("  closed through    : height {through} (the decided height {decided} and the height in progress above it)");
    println!("  signs again from  : height {signs_from}");
    match &shows.ran_in {
        Some((ran_in, what)) => println!(
            "  the home shows    : {what}; the record now stands {} heights above the height its node was in",
            signs_from - ran_in
        ),
        None => println!("  the home shows    : no height its node ran at"),
    }
    println!("  the price         : this seat does not help decide height {through}, and it signs nothing until its node has caught up to height {signs_from}");
    println!("  left as they were : the signer state files and the engine log (the log was opened for reading only)");
    println!("\nbe sure that no other process runs this seat (on another machine, or on a copy of this home): the home lock holds on this machine only.");
    println!("then start the node: it reads the record from its file and follows the chain.");
    Ok(())
}

/// V1 (v0.14): validator-set changes on a running chain. Three verbs, one certificate:
///
///   hk-node set-change propose <HOME> --admit <validator.json> [--power 1] --not-before H --not-after H2
///   hk-node set-change propose <HOME> --remove <root_pk_hex>          --not-before H --not-after H2
///       → prints `set-change.json` (the BODY; chain id read from <HOME>/genesis.json)
///   hk-node set-change approve <HOME> <set-change.json>
///       → on EACH approving seat's machine (needs its priv_validator_key.json): signs the body
///         with the seat's stateless SLH-DSA root → prints `approval-<root8>.json`
///   hk-node set-change assemble <set-change.json> <approval.json>… [-o cert.json]
///       → verifies every approval, prints the certificate; submit it through ANY live peer:
///         printf '{"method":"hk_submitSetChange","params":%s}' "$(cat cert.json)" | curl -s -X POST <RPC> -d @-
///
/// Authority = strictly more than ⅔ of the CURRENT seats' voting power, checked by every
/// node at propose and at commit; the change takes effect one height after it commits.
///
/// The three verbs handle a body only when its window is at most
/// `hk_consensus::setchange::MAX_SET_CHANGE_WINDOW` blocks wide
/// (`SetChangeBody::check_window_width`, a rule of these tools and of the RPC door, not of
/// commit). Approvers who need longer get a later `--not-before`, not a wider window.
///
/// The three verbs handle an admit only when its operational key has the shape of a consensus
/// key, the shape of the key in every `validator.json` that `hk-node keygen` prints
/// (`rpc::admit_key_verdict`, again a rule of these tools and of the RPC door, not of commit):
/// `propose` writes no body for another key, `approve` signs none, `assemble` writes no
/// certificate over one.
fn cmd_set_change(args: &[String]) -> eyre::Result<()> {
    let usage = "usage: hk-node set-change propose <HOME> (--admit <validator.json> [--power N] | --remove <root_hex> | --set-power <root_hex> --power N) --not-before H --not-after H | approve <HOME> <set-change.json> | assemble <set-change.json> <approval.json>... [-o cert.json]";
    match args.first().map(String::as_str) {
        Some("propose") => {
            let home = PathBuf::from(args.get(1).ok_or_else(|| eyre::eyre!("{usage}"))?);
            let mut admit: Option<PathBuf> = None;
            let mut remove: Option<String> = None;
            let mut set_power: Option<String> = None;
            let mut power: u64 = 1;
            let mut not_before: Option<u64> = None;
            let mut not_after: Option<u64> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--admit" => { admit = args.get(i + 1).map(PathBuf::from); i += 2 }
                    "--remove" => { remove = args.get(i + 1).cloned(); i += 2 }
                    "--set-power" => { set_power = args.get(i + 1).cloned(); i += 2 }
                    "--power" => { power = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(1); i += 2 }
                    "--not-before" => { not_before = args.get(i + 1).and_then(|v| v.parse().ok()); i += 2 }
                    "--not-after" => { not_after = args.get(i + 1).and_then(|v| v.parse().ok()); i += 2 }
                    other => eyre::bail!("unknown flag {other}\n{usage}"),
                }
            }
            let (not_before, not_after) = match (not_before, not_after) {
                (Some(a), Some(b)) if b >= a => (a, b),
                _ => eyre::bail!("--not-before and --not-after (≥ not-before) are required — a certificate must expire\n{usage}"),
            };
            // The body is written into the home: the owner guard first (`node::ensure_home_owner`).
            crate::node::ensure_home_owner(&home)?;
            let chain_id = chain_id_of_home(&home)?;
            let change = match (admit, remove, set_power) {
                (Some(vj), None, None) => {
                    let raw = std::fs::read_to_string(&vj)
                        .map_err(|e| eyre::eyre!("{}: {e}", vj.display()))?;
                    let gv: GenesisValidator = serde_json::from_str(&raw)?;
                    if gv.root_pk.len() != 48 {
                        eyre::bail!("{}: root_pk must be 48 bytes (SLH-DSA-192s)", vj.display());
                    }
                    SetChange::Admit { root_pk: gv.root_pk, public_key: gv.public_key, voting_power: power }
                }
                (None, Some(hexroot), None) => {
                    let root_pk = hex::decode(hexroot.trim()).map_err(|e| eyre::eyre!("--remove: bad hex: {e}"))?;
                    if root_pk.len() != 48 {
                        eyre::bail!("--remove: root_pk must be 48 bytes (96 hex chars)");
                    }
                    SetChange::Remove { root_pk }
                }
                (None, None, Some(hexroot)) => {
                    // G1 (v0.18.0): the handover tool — a seat's weight changed by certificate.
                    let root_pk = hex::decode(hexroot.trim()).map_err(|e| eyre::eyre!("--set-power: bad hex: {e}"))?;
                    if root_pk.len() != 48 {
                        eyre::bail!("--set-power: root_pk must be 48 bytes (96 hex chars)");
                    }
                    SetChange::SetPower { root_pk, voting_power: power }
                }
                _ => eyre::bail!("exactly one of --admit / --remove / --set-power\n{usage}"),
            };
            let body = SetChangeBody { chain_id: chain_id.clone(), change, not_before, not_after };
            body.check_shape().map_err(|e| eyre::eyre!(e))?;
            // No body is written for a window wider than the tools handle.
            body.check_window_width().map_err(|e| eyre::eyre!(e))?;
            // No body is written for an admit whose operational key is not a consensus key.
            rpc::admit_key_verdict(&body.change).map_err(|e| eyre::eyre!(e))?;
            let out = home.join("set-change.json");
            std::fs::write(&out, serde_json::to_string_pretty(&body)?)?;
            println!("✓ set-change body written: {}", out.display());
            println!("  chain id  : {chain_id}");
            match &body.change {
                SetChange::Admit { root_pk, public_key, voting_power } => {
                    println!("  ADMIT     : root {}… · address {} · power {voting_power}",
                        hex::encode(&root_pk[..8]), hk_consensus::HkAddress::from_public_key(public_key));
                }
                SetChange::Remove { root_pk } => println!("  REMOVE    : root {}…", hex::encode(&root_pk[..8])),
                SetChange::SetPower { root_pk, voting_power } => println!("  SET-POWER : root {}… → power {voting_power}", hex::encode(&root_pk[..8])),
            }
            println!("  window    : commit height {not_before} … {not_after} (effective one height after commit)");
            println!("\nnext: on EACH approving seat's machine:  hk-node set-change approve <HOME> {}", out.display());
            println!("      (approvals from strictly more than 2/3 of the current voting power are required)");
            Ok(())
        }
        Some("approve") => {
            let home = PathBuf::from(args.get(1).ok_or_else(|| eyre::eyre!("{usage}"))?);
            let body_path = PathBuf::from(args.get(2).ok_or_else(|| eyre::eyre!("{usage}"))?);
            // The approval is written into the home: the owner guard first (`node::ensure_home_owner`).
            crate::node::ensure_home_owner(&home)?;
            let body: SetChangeBody = serde_json::from_str(&std::fs::read_to_string(&body_path)
                .map_err(|e| eyre::eyre!("{}: {e}", body_path.display()))?)?;
            body.check_shape().map_err(|e| eyre::eyre!(e))?;
            // A seat's root signs a body only inside the maximum window width: that is what
            // bounds how long any certificate approved with this tool stays usable.
            body.check_window_width().map_err(|e| eyre::eyre!(e))?;
            // A seat's root signs an admit only for an operational key in the shape of a
            // consensus key.
            rpc::admit_key_verdict(&body.change).map_err(|e| eyre::eyre!(e))?;
            // Refuse to sign for a different network than this home's genesis, if it has one.
            if let Ok(cid) = chain_id_of_home(&home) {
                if cid != body.chain_id {
                    eyre::bail!("this home is on {cid}; the body is for {} — refusing to approve", body.chain_id);
                }
            }
            let key_path = home.join("priv_validator_key.json");
            let raw = keys::read_secret(&key_path, keys::Secret::ValidatorKey)
                .map_err(|e| eyre::eyre!("{e} (run on the SEAT's machine)"))?;
            let seed: [u8; 32] = serde_json::from_str(&raw)?;
            let root = RootSecret::from_seed(&seed);
            println!("signing the set-change body with this seat's SLH-DSA root (stateless — never exhausts)...");
            let approval = Approval::sign(&root, &body);
            let tag = hex::encode(&approval.root_pk[..4]);
            let out = home.join(format!("approval-{tag}.json"));
            std::fs::write(&out, serde_json::to_string(&approval)?)?;
            println!("✓ approval written: {}", out.display());
            println!("  seat root : {}…", hex::encode(&approval.root_pk[..8]));
            println!("\nsend it to the coordinator; assemble with:  hk-node set-change assemble {} <approvals…>", body_path.display());
            Ok(())
        }
        Some("assemble") => {
            let body_path = PathBuf::from(args.get(1).ok_or_else(|| eyre::eyre!("{usage}"))?);
            let body: SetChangeBody = serde_json::from_str(&std::fs::read_to_string(&body_path)
                .map_err(|e| eyre::eyre!("{}: {e}", body_path.display()))?)?;
            // The coordinator learns here, before any approval is read, that the RPC door
            // takes no certificate over this body.
            body.check_window_width().map_err(|e| eyre::eyre!(e))?;
            // The same for an admit whose operational key is not a consensus key.
            rpc::admit_key_verdict(&body.change).map_err(|e| eyre::eyre!(e))?;
            let mut out_path = PathBuf::from("set-change-cert.json");
            let mut approvals: Vec<Approval> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "-o" {
                    out_path = PathBuf::from(args.get(i + 1).ok_or_else(|| eyre::eyre!("-o needs a path"))?);
                    i += 2;
                    continue;
                }
                let a: Approval = serde_json::from_str(&std::fs::read_to_string(&args[i])
                    .map_err(|e| eyre::eyre!("{}: {e}", args[i]))?)?;
                if !a.verify(&body) {
                    eyre::bail!("{}: approval signature does NOT verify over this body", args[i]);
                }
                if approvals.iter().any(|x| x.root_pk == a.root_pk) {
                    println!("  (duplicate approval from root {}… skipped)", hex::encode(&a.root_pk[..8]));
                } else {
                    println!("  ✓ approval from root {}…", hex::encode(&a.root_pk[..8]));
                    approvals.push(a);
                }
                i += 1;
            }
            if approvals.is_empty() {
                eyre::bail!("no approvals given\n{usage}");
            }
            let cert = SetChangeCert { body, approvals };
            std::fs::write(&out_path, serde_json::to_string(&serde_json::json!({ "cert": cert }))?)?;
            println!("✓ certificate written: {} ({} approvals)", out_path.display(), cert.approvals.len());
            println!("  the chain checks the supermajority against the CURRENT set at propose and at commit.");
            println!("\nsubmit it through ANY live peer (it rides that peer's next proposal inside its window):");
            println!("  printf '{{\"method\":\"hk_submitSetChange\",\"params\":%s}}' \"$(cat {})\" | curl -s -X POST <PEER_RPC> -d @-", out_path.display());
            println!("  then:  curl -s -X POST <PEER_RPC> -d '{{\"method\":\"hk_getValidators\"}}'   # seats + pending_set_changes");
            Ok(())
        }
        _ => eyre::bail!("{usage}"),
    }
}

/// The chain id a node home is on: SHA-256 of its genesis.json, first 4 bytes — exactly
/// what `hk_chainInfo.chain_id` reports.
fn chain_id_of_home(home: &PathBuf) -> eyre::Result<String> {
    use sha2::{Digest, Sha256};
    let gpath = home.join("genesis.json");
    let bytes = std::fs::read(&gpath).map_err(|e| eyre::eyre!("{}: {e}", gpath.display()))?;
    let d = Sha256::digest(&bytes);
    Ok(format!("hashkinetics-1-{}", hex::encode(&d[..4])))
}

/// Coordinator-side: assemble genesis from the collected validator.json blobs
/// (a JSON array). Set HK_PROVER_URL to pin the proof system (public testnets
/// must ALWAYS pin); HK_CHAIN_START_TIME overrides the deterministic clock epoch.
/// Coordinator-side genesis. U4.b (v0.13.0): the fee policy and the allocations are
/// GENESIS facts — pinned in the bytes whose digest is the chain id — so a network
/// launches with fees from block 1 and a funded faucet treasury, no coordinated
/// activation roll, no operator environment to agree on.
///
///   --fee-micro N        envelope fee in micro-units (default 100; 0 = no fee)
///   --fee-from H         first height charged (default 1)
///   --alloc AUTH0:MICRO  fund a self-custodied account at genesis. AUTH0 is the
///                        account's auth commitment at nonce 0 (`hk-node account-info`
///                        prints it as "genesis auth"); the id is DERIVED from it
///                        (squat-proof, exactly like `Tx::AccountCreate`). Repeatable.
///   --demo-accounts [$]  include the five PUBLIC-seed demo accounts (org funded, default
///                        $50) so the showreel/demos run against this network. They are
///                        public by design — never fund them beyond demo money.
fn cmd_genesis_build(validators_path: &str, out_path: &str, rest: &[String]) -> eyre::Result<()> {
    let raw = std::fs::read_to_string(validators_path)?;
    let validators: Vec<GenesisValidator> = serde_json::from_str(&raw)?;
    if validators.is_empty() {
        eyre::bail!("no validators in {validators_path}");
    }
    let start_time = std::env::var("HK_CHAIN_START_TIME")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(CHAIN_START_TIME);

    let (mut fee_micro, mut fee_from) = (100u128, 1u64);
    let mut fee_asset: Option<hk_primitives::H256> = None;
    let mut allocs: Vec<(hk_primitives::H256, hk_primitives::Amount)> = Vec::new();
    // X1: (symbol, decimals, issuer auth0, policy, explicit id) — the issuer is a
    // genesis account named by its nonce-0 auth commitment, like --alloc.
    let mut assets: Vec<(String, u8, hk_primitives::H256, hk_state::assets::AssetPolicy, Option<hk_primitives::H256>)> = Vec::new();
    let mut demo_org_usd: Option<u128> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--fee-micro" => {
                fee_micro = rest.get(i + 1).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!("--fee-micro N"))?;
                i += 2;
            }
            "--fee-from" => {
                fee_from = rest.get(i + 1).and_then(|s| s.parse().ok()).ok_or_else(|| eyre::eyre!("--fee-from H"))?;
                i += 2;
            }
            "--fee-asset" => {
                let hexs = rest.get(i + 1).ok_or_else(|| eyre::eyre!("--fee-asset HEX"))?;
                fee_asset = Some(account::parse_h256(hexs)?);
                i += 2;
            }
            "--asset" => {
                let spec = rest.get(i + 1).ok_or_else(|| eyre::eyre!("--asset SYMBOL:DECIMALS:ISSUER-AUTH0:FLAGS[:ID-hex]"))?;
                let parts: Vec<&str> = spec.split(':').collect();
                if parts.len() < 4 || parts.len() > 5 {
                    eyre::bail!("--asset wants SYMBOL:DECIMALS:ISSUER-AUTH0:FLAGS[:ID-hex], got '{spec}'");
                }
                if !hk_state::assets::valid_symbol(parts[0]) {
                    eyre::bail!("--asset: bad symbol '{}' (1-16 of [A-Za-z0-9._-], letter first)", parts[0]);
                }
                let decimals: u8 = parts[1].parse().map_err(|_| eyre::eyre!("--asset: bad decimals '{}'", parts[1]))?;
                let issuer_auth = account::parse_h256(parts[2])?;
                let policy = hk_state::assets::AssetPolicy::from_flags(parts[3]).map_err(|e| eyre::eyre!("--asset: {e}"))?;
                let id = match parts.get(4) {
                    Some(h) => Some(account::parse_h256(h)?),
                    None => None,
                };
                assets.push((parts[0].to_string(), decimals, issuer_auth, policy, id));
                i += 2;
            }
            "--alloc" => {
                let spec = rest.get(i + 1).ok_or_else(|| eyre::eyre!("--alloc AUTH0:MICRO"))?;
                let (auth_hex, amt) = spec
                    .split_once(':')
                    .ok_or_else(|| eyre::eyre!("--alloc wants AUTH0-hex:AMOUNT-micro, got '{spec}'"))?;
                let auth = account::parse_h256(auth_hex)?;
                let amount: u128 = amt.parse().map_err(|_| eyre::eyre!("bad amount '{amt}'"))?;
                allocs.push((auth, amount));
                i += 2;
            }
            "--demo-accounts" => {
                let usd = rest.get(i + 1).filter(|s| !s.starts_with("--")).and_then(|s| s.parse::<u128>().ok());
                demo_org_usd = Some(usd.unwrap_or(50));
                i += if usd.is_some() { 2 } else { 1 };
            }
            other => eyre::bail!("unknown flag {other}"),
        }
    }
    if fee_from == 0 {
        eyre::bail!("--fee-from must be ≥ 1 (heights start at 1)");
    }

    let mut chain = hk_state::Genesis { time: start_time, accounts: vec![], alloc: vec![], fee: None, assets: vec![] };
    if let Some(org_usd) = demo_org_usd {
        chain.accounts = demo::genesis_accounts();
        chain.alloc = vec![(demo::account_id("org"), demo::usd(), org_usd * 1_000_000)];
    }
    for (auth0, amount) in &allocs {
        let id = account::derived_id(auth0);
        if chain.accounts.iter().any(|a| a.id == id) {
            eyre::bail!("duplicate allocation for {}", hex::encode(id.0));
        }
        chain.accounts.push(hk_state::GenesisAccount { id, auth_commit: *auth0 });
        chain.alloc.push((id, demo::usd(), *amount));
    }
    chain.fee = Some(hk_state::GenesisFee { micro: fee_micro, from_height: fee_from, asset: fee_asset });
    for (symbol, decimals, issuer_auth, policy, explicit_id) in &assets {
        let issuer = account::derived_id(issuer_auth);
        if !chain.accounts.iter().any(|a| a.id == issuer) {
            // An issuer that holds no allocation still needs an account to sign from.
            chain.accounts.push(hk_state::GenesisAccount { id: issuer, auth_commit: *issuer_auth });
        }
        // No explicit id → the runtime rule, so `hk-node asset-id` agrees with genesis.
        let id = explicit_id.unwrap_or_else(|| hk_state::assets::derive_asset_id(&issuer, symbol));
        if chain.assets.iter().any(|a| a.id == id) {
            eyre::bail!("duplicate genesis asset {}", hex::encode(id.0));
        }
        chain.assets.push(hk_state::GenesisAsset { id, symbol: symbol.clone(), decimals: *decimals, issuer, policy: *policy });
    }
    // The state machine's own genesis validation (symbols, duplicates, fee-asset policy)
    // runs here so a bad file never leaves the coordinator's machine.
    hk_state::State::from_genesis(&chain).map_err(|e| eyre::eyre!("genesis refused by the state machine: {e}"))?;

    let vk_pins = fetch_vk_pins();
    if vk_pins.is_none() {
        eprintln!("WARN: building an UNPINNED genesis — set HK_PROVER_URL; a public testnet must always pin");
    }
    let genesis = HkGenesis { chain_start_time: start_time, validators, chain: Some(chain), vk_pins };
    let bytes = serde_json::to_string_pretty(&genesis)?;
    std::fs::write(out_path, &bytes)?;
    let digest = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(bytes.as_bytes()))
    };
    println!(
        "✓ genesis written to {out_path} — {} validators · chain_start_time {start_time} · vk pins: {}",
        genesis.validators.len(),
        if genesis.vk_pins.is_some() { "YES" } else { "NO (devnet only!)" }
    );
    println!("  fee policy       : {fee_micro} micro per envelope from height {fee_from} (genesis-bound){}",
        match fee_asset { Some(a) => format!(" in asset {}", hex::encode(a.0)), None => String::new() });
    for a in &genesis.chain.as_ref().expect("set above").assets {
        println!("  asset            : {} {} · decimals {} · issuer {} · policy {}", hex::encode(a.id.0), a.symbol, a.decimals, hex::encode(a.issuer.0), a.policy.flags());
    }
    let c = genesis.chain.as_ref().expect("set above");
    for (id, _asset, amount) in &c.alloc {
        println!("  allocation       : {} ← {amount} micro", hex::encode(id.0));
    }
    if demo_org_usd.is_some() {
        println!("  demo accounts    : org/agent-a/agent-b/agent-c/merchant (PUBLIC seeds — demo money only)");
    }
    println!("  genesis digest   : {digest}");
    println!("  chain id         : hashkinetics-1-{}", &digest[..8]);
    println!("  Distribute this EXACT file to every operator — byte-identical, or app hashes fork at height 1.");
    Ok(())
}

/// Operator-side: write a WAN-ready config.toml into HOME.
fn cmd_config_gen(rest: &[String]) -> eyre::Result<()> {
    let usage = "usage: hk-node config-gen <HOME> --listen /ip4/0.0.0.0/tcp/27000 --peers /ip4/A.B.C.D/tcp/27000,/ip4/… [--moniker NAME] [--rpc 127.0.0.1:26000] [--metrics 127.0.0.1:29000] [--gossip-peers http://A.B.C.D:26000,…]\n  a --peers address may end in /p2p/<PEER ID>: the node then takes only a node with that id at the address. The ending reserves nothing: to keep a place for a peer that connects to this node, name its id in hk_p2p.trusted_peer_ids of config.toml";
    let home = PathBuf::from(rest.first().ok_or_else(|| eyre::eyre!("{usage}"))?);
    let (mut listen, mut peers, mut metrics) = (None::<String>, None::<String>, None::<String>);
    let mut moniker = "hk-validator".to_string();
    let mut rpc_addr = "127.0.0.1:26000".to_string();
    let mut gossip = String::new();
    let mut i = 1;
    while i < rest.len() {
        match rest[i].as_str() {
            "--listen" => { listen = rest.get(i + 1).cloned(); i += 2 }
            "--peers" => { peers = rest.get(i + 1).cloned(); i += 2 }
            "--moniker" => { moniker = rest.get(i + 1).cloned().ok_or_else(|| eyre::eyre!("{usage}"))?; i += 2 }
            "--rpc" => { rpc_addr = rest.get(i + 1).cloned().ok_or_else(|| eyre::eyre!("{usage}"))?; i += 2 }
            "--metrics" => { metrics = rest.get(i + 1).cloned(); i += 2 }
            "--gossip-peers" => { gossip = rest.get(i + 1).cloned().unwrap_or_default(); i += 2 }
            other => eyre::bail!("unknown flag {other}\n{usage}"),
        }
    }
    let listen = listen.ok_or_else(|| eyre::eyre!("--listen is required\n{usage}"))?;
    let quoted: Vec<String> = peers
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!("\"{}\"", s.trim()))
        .collect();
    let gossip_quoted: Vec<String> = gossip
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!("\"{}\"", s.trim()))
        .collect();
    // config.toml is written into the home. Where the home holds a key file already, the
    // owner guard comes first (`node::ensure_home_owner`); a home without one has no owner
    // to compare with yet.
    if home.join("priv_validator_key.json").exists() {
        node::ensure_home_owner(&home)?;
    }
    std::fs::create_dir_all(&home)?;
    // HR-1 (v0.19.11): a WAN seat's aggregation door stays closed (no aggregator role yet).
    let cfg = config_template(
        &moniker,
        &listen,
        &quoted.join(", "),
        metrics.is_some(),
        metrics.as_deref().unwrap_or("127.0.0.1:29000"),
        &rpc_addr,
        &gossip_quoted.join(", "),
        false,
    );
    std::fs::write(home.join("config.toml"), cfg)?;
    println!(
        "✓ config.toml written to {} — listen {listen} · {} peer(s) · rpc {rpc_addr}{}",
        home.display(),
        quoted.len(),
        if metrics.is_some() { " · metrics ON" } else { "" }
    );
    println!("  Place the coordinator's genesis.json beside it, then:  hk-node start {}", home.display());
    println!("  (RPC binds {rpc_addr} — keep it loopback unless fronted by a proxy: it has NO auth.)");
    Ok(())
}

/// H12 (v0.13.2): 32 bytes straight from the operating system's CSPRNG (the same
/// source `account-new` has always used); validator master seeds never come from a
/// userspace generator.
fn os_seed() -> [u8; 32] {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    seed
}

/// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): the generators write the bundle door's
/// switch — true on the loopback devnet (`demo-agg` keeps working), false on every WAN seat
/// `config-gen` writes — and the template still loads as the node's `Config`.
#[cfg(test)]
mod hr1_tests {
    use super::config_template;
    use crate::config::Config;

    fn template(accept_bundles: bool) -> String {
        config_template(
            "hk-test",
            "/ip4/127.0.0.1/tcp/27000",
            "\"/ip4/127.0.0.1/tcp/27001\"",
            false,
            "127.0.0.1:29000",
            "127.0.0.1:26000",
            "\"http://127.0.0.1:26001\"",
            accept_bundles,
        )
    }

    /// Kill: drop the `accept_bundles` line from the template, or hard-code it — the devnet's
    /// nodes stop answering `hk_submitBundle`, or a `config-gen` seat opens its door.
    #[test]
    fn hr1_config_template_writes_the_bundle_switch_it_was_given() {
        let open = template(true);
        assert!(open.contains("\naccept_bundles = true\n"), "{open}");
        let closed = template(false);
        assert!(closed.contains("\naccept_bundles = false\n"), "{closed}");
        assert!(closed.contains("# HR-1 (v0.19.11): the P2.3 aggregation door."), "{closed}");
        // the whole template loads as the node's Config (the engine sections included), and
        // the switch reads back as written
        let cfg: Config = toml::from_str(&open).expect("the devnet template parses");
        assert!(cfg.hk_rpc.accept_bundles);
        assert!(cfg.hk_rpc.enabled);
        assert_eq!(cfg.hk_rpc.listen_addr, "127.0.0.1:26000");
        assert_eq!(cfg.hk_rpc.gossip_peers, vec!["http://127.0.0.1:26001".to_string()]);
        let cfg: Config = toml::from_str(&closed).expect("the config-gen template parses");
        assert!(!cfg.hk_rpc.accept_bundles);
        assert_eq!(cfg.moniker, "hk-test");
        assert_eq!(crate::NODE_VERSION, "v0.19.15");
    }
}

/// The set-change tools and the width of a window: `propose`, `approve` and `assemble`
/// handle a body whose window is at most `MAX_SET_CHANGE_WINDOW` blocks wide, wherever the
/// window starts. Each test works in a home of its own under the OS temp dir, with a
/// throwaway genesis file (the tools read only its hash) and, where a seat signs, a
/// throwaway seed written for the test.
#[cfg(test)]
mod set_change_window_tests {
    use super::{chain_id_of_home, cmd_set_change};
    use hk_consensus::setchange::MAX_SET_CHANGE_WINDOW;
    use hk_consensus::{SetChange, SetChangeBody, SetChangeCert};
    use std::path::PathBuf;

    /// The seat's root signature is SLH-DSA: it runs on the stack the binary gives its
    /// commands, not on a test thread's default.
    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    fn test_home(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hk-set-change-window-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("genesis.json"), format!("{{\"test_home\":\"{tag}\"}}")).unwrap();
        d
    }

    fn text(p: &PathBuf) -> String {
        p.display().to_string()
    }

    fn run(args: &[&str]) -> eyre::Result<()> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        cmd_set_change(&args)
    }

    /// A hand-written, in-shape body for the home's own chain: remove a root, window as given.
    fn write_body(home: &PathBuf, not_before: u64, not_after: u64) -> PathBuf {
        let body = SetChangeBody {
            chain_id: chain_id_of_home(home).unwrap(),
            change: SetChange::Remove { root_pk: vec![0x11; 48] },
            not_before,
            not_after,
        };
        assert!(body.check_shape().is_ok());
        let path = home.join("hand-written-body.json");
        std::fs::write(&path, serde_json::to_string_pretty(&body).unwrap()).unwrap();
        path
    }

    fn approval_files(home: &PathBuf) -> Vec<PathBuf> {
        std::fs::read_dir(home)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("approval-")))
            .collect()
    }

    #[test]
    fn propose_writes_a_body_only_inside_the_maximum_window_width() {
        let home = test_home("propose");
        let root = "11".repeat(48);
        let out = home.join("set-change.json");

        let e = run(&["propose", &text(&home), "--remove", &root, "--not-before", "1000", "--not-after", "21001"])
            .expect_err("a window one block over the maximum is declined")
            .to_string();
        assert!(e.contains("the window is 20001 blocks wide (not_before 1000, not_after 21001)"), "{e}");
        assert!(e.contains("choose a later --not-before, not a wider window"), "{e}");
        assert!(!out.exists(), "no body is written for a declined window");

        // the maximum itself is written
        run(&["propose", &text(&home), "--remove", &root, "--not-before", "1000", "--not-after", "21000"])
            .expect("a window of exactly the maximum is proposed");
        let body: SetChangeBody = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!((body.not_before, body.not_after), (1000, 21000));
        assert_eq!(body.not_after - body.not_before, MAX_SET_CHANGE_WINDOW);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn approve_signs_a_body_only_inside_the_maximum_window_width() {
        on_big_stack(|| {
            let home = test_home("approve");
            // the seat's seed is there and the body is for this home's chain: the width is
            // the one thing between this body and a signature
            std::fs::write(home.join("priv_validator_key.json"), serde_json::to_string(&[7u8; 32]).unwrap()).unwrap();
            let wide = write_body(&home, 1000, 21001);
            let e = run(&["approve", &text(&home), &text(&wide)])
                .expect_err("a window one block over the maximum is declined")
                .to_string();
            assert!(e.contains("the window is 20001 blocks wide (not_before 1000, not_after 21001)"), "{e}");
            assert!(e.contains("choose a later --not-before, not a wider window"), "{e}");
            assert!(approval_files(&home).is_empty(), "nothing is signed for a declined window");
            let _ = std::fs::remove_dir_all(&home);
        });
    }

    #[test]
    fn assemble_writes_a_certificate_only_inside_the_maximum_window_width() {
        let home = test_home("assemble");
        let wide = write_body(&home, 1000, 21001);
        let out = home.join("cert.json");
        let e = run(&["assemble", &text(&wide), "-o", &text(&out)])
            .expect_err("a window one block over the maximum is declined")
            .to_string();
        assert!(e.contains("the window is 20001 blocks wide (not_before 1000, not_after 21001)"), "{e}");
        assert!(!out.exists(), "no certificate is written for a declined window");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_window_that_opens_later_and_is_no_wider_passes_propose_approve_and_assemble() {
        on_big_stack(|| {
            let home = test_home("later");
            std::fs::write(home.join("priv_validator_key.json"), serde_json::to_string(&[7u8; 32]).unwrap()).unwrap();
            let root = "11".repeat(48);
            // 60,000 blocks ahead of a tip at 5,000,000 and 5,000 blocks wide
            let (not_before, not_after) = (5_060_000u64, 5_065_000u64);
            run(&[
                "propose", &text(&home), "--remove", &root,
                "--not-before", &not_before.to_string(), "--not-after", &not_after.to_string(),
            ])
            .expect("propose takes a later window of the recipe's width");
            let body_path = home.join("set-change.json");
            run(&["approve", &text(&home), &text(&body_path)]).expect("approve signs it");
            let approvals = approval_files(&home);
            assert_eq!(approvals.len(), 1);
            let out = home.join("cert.json");
            run(&["assemble", &text(&body_path), &text(&approvals[0]), "-o", &text(&out)])
                .expect("assemble takes it");

            let file: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
            let cert: SetChangeCert = serde_json::from_value(file["cert"].clone()).unwrap();
            assert_eq!((cert.body.not_before, cert.body.not_after), (not_before, not_after));
            assert!(cert.body.check_window_width().is_ok());
            assert_eq!(cert.approvals.len(), 1);
            assert!(cert.approvals[0].verify(&cert.body));
            let _ = std::fs::remove_dir_all(&home);
        });
    }
}

/// `issue-rotation` takes its epoch from the operator and has no default, and the set-change
/// tools handle an admit only when its operational key has the shape of a consensus key. Each
/// test of the tools works in a home of its own under the OS temp dir, with a throwaway
/// genesis file (the tools read only its hash) and, where a seat signs, a throwaway seed
/// written for the test.
#[cfg(test)]
mod rotation_epoch_and_admit_key_tests {
    use super::{chain_id_of_home, cmd_set_change, rotation_epoch_arg, ISSUE_ROTATION_USAGE, ROTATION_EPOCH_RULE};
    use crate::genesis::GenesisValidator;
    use hk_consensus::{HkPub, SetChange, SetChangeBody, SetChangeCert};
    use std::path::PathBuf;

    /// The seat's root signature is SLH-DSA: it runs on the stack the binary gives its
    /// commands, not on a test thread's default.
    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    fn test_home(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hk-set-change-admit-key-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("genesis.json"), format!("{{\"test_home\":\"{tag}\"}}")).unwrap();
        d
    }

    fn text(p: &PathBuf) -> String {
        p.display().to_string()
    }

    fn run(args: &[&str]) -> eyre::Result<()> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        cmd_set_change(&args)
    }

    /// A made-up operational key in the shape of a consensus key: the prefix every key from
    /// `generate_consensus` starts with, then `tag` up to the length.
    fn shaped_key(tag: u8) -> HkPub {
        let mut key = hk_crypto::hashsig::CONSENSUS_PK_PREFIX.to_vec();
        key.resize(hk_crypto::hashsig::CONSENSUS_PK_LEN, tag);
        HkPub(key)
    }

    /// Keys without the shape of a consensus key: one byte, one byte longer than a consensus
    /// key under its prefix, and the length of one under another prefix.
    fn unshaped_keys() -> Vec<(&'static str, HkPub)> {
        let mut longer = shaped_key(9).0;
        longer.push(9);
        vec![
            ("a 1-byte key", HkPub(vec![9u8])),
            ("a 61-byte key", HkPub(longer)),
            ("a 60-byte key under another prefix", HkPub(vec![9u8; hk_crypto::hashsig::CONSENSUS_PK_LEN])),
        ]
    }

    /// A validator file in the form `set-change propose --admit` reads, with `key` as its
    /// operational key.
    fn write_validator_json(home: &PathBuf, key: HkPub) -> PathBuf {
        let validator = GenesisValidator { root_pk: vec![0x22; 48], public_key: key, voting_power: 1 };
        let path = home.join("validator.json");
        std::fs::write(&path, serde_json::to_string(&validator).unwrap()).unwrap();
        path
    }

    /// A hand-written admit body for the home's own chain. It passes the body's own shape
    /// check and the window rule, whatever its key.
    fn write_admit_body(home: &PathBuf, key: HkPub) -> PathBuf {
        let body = SetChangeBody {
            chain_id: chain_id_of_home(home).unwrap(),
            change: SetChange::Admit { root_pk: vec![0x22; 48], public_key: key, voting_power: 1 },
            not_before: 1000,
            not_after: 6000,
        };
        assert!(body.check_shape().is_ok());
        assert!(body.check_window_width().is_ok());
        let path = home.join("hand-written-admit.json");
        std::fs::write(&path, serde_json::to_string_pretty(&body).unwrap()).unwrap();
        path
    }

    fn approval_files(home: &PathBuf) -> Vec<PathBuf> {
        std::fs::read_dir(home)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("approval-")))
            .collect()
    }

    /// The EPOCH of `issue-rotation` is the operator's to name: a number is taken as it is,
    /// and a missing or unreadable one is answered with the usage line and the rule, never
    /// with an epoch the tool chose. The rule names the seat's epoch on a live peer.
    /// Caught mutant: answer a missing or unreadable epoch with 1.
    #[test]
    fn issue_rotation_takes_its_epoch_from_the_operator_and_has_no_default() {
        assert_eq!(rotation_epoch_arg(Some("7")).unwrap(), 7);
        assert_eq!(rotation_epoch_arg(Some(" 151 ")).unwrap(), 151);

        let missing = rotation_epoch_arg(None).expect_err("no epoch is no certificate").to_string();
        assert!(missing.contains(ISSUE_ROTATION_USAGE), "{missing}");
        assert!(missing.contains("EPOCH is required"), "{missing}");
        assert!(missing.contains(ROTATION_EPOCH_RULE), "{missing}");
        for unreadable in ["", "one", "-1", "1.5"] {
            let e = rotation_epoch_arg(Some(unreadable)).expect_err("not a number is no certificate").to_string();
            assert!(e.contains("EPOCH must be a whole number"), "{unreadable:?}: {e}");
            assert!(e.contains(ISSUE_ROTATION_USAGE), "{unreadable:?}: {e}");
            assert!(e.contains(ROTATION_EPOCH_RULE), "{unreadable:?}: {e}");
        }

        assert!(ISSUE_ROTATION_USAGE.contains("<EPOCH>"), "the usage line shows EPOCH as required");
        assert!(!ISSUE_ROTATION_USAGE.contains("[EPOCH]"));
        assert!(ROTATION_EPOCH_RULE.contains("above the epoch hk_getValidators shows for this seat on a live peer"));
        assert!(ROTATION_EPOCH_RULE.contains("above every epoch this seat has used"));
    }

    #[test]
    fn propose_writes_an_admit_body_only_for_a_consensus_key() {
        let home = test_home("propose");
        let out = home.join("set-change.json");
        for (what, key) in unshaped_keys() {
            let validator = write_validator_json(&home, key);
            let e = run(&[
                "propose", &text(&home), "--admit", &text(&validator),
                "--not-before", "1000", "--not-after", "6000",
            ])
            .expect_err("an admit whose key is not a consensus key is declined")
            .to_string();
            assert!(e.contains("the operational key of this admit is not a consensus key"), "{what}: {e}");
            assert!(e.contains("validator.json"), "{what}: {e}");
            assert!(!out.exists(), "{what}: no body is written");
        }

        let validator = write_validator_json(&home, shaped_key(9));
        run(&[
            "propose", &text(&home), "--admit", &text(&validator),
            "--not-before", "1000", "--not-after", "6000",
        ])
        .expect("an admit with a consensus key is proposed");
        let body: SetChangeBody = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(
            body.change,
            SetChange::Admit { root_pk: vec![0x22; 48], public_key: shaped_key(9), voting_power: 1 }
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn approve_signs_an_admit_only_for_a_consensus_key() {
        on_big_stack(|| {
            let home = test_home("approve");
            // the seat's seed is there and the body is for this home's chain: the key is the
            // one thing between this body and a signature
            std::fs::write(home.join("priv_validator_key.json"), serde_json::to_string(&[7u8; 32]).unwrap()).unwrap();
            for (what, key) in unshaped_keys() {
                let body = write_admit_body(&home, key);
                let e = run(&["approve", &text(&home), &text(&body)])
                    .expect_err("an admit whose key is not a consensus key is declined")
                    .to_string();
                assert!(e.contains("the operational key of this admit is not a consensus key"), "{what}: {e}");
                assert!(approval_files(&home).is_empty(), "{what}: nothing is signed");
            }
            let _ = std::fs::remove_dir_all(&home);
        });
    }

    #[test]
    fn assemble_writes_a_certificate_over_an_admit_only_for_a_consensus_key() {
        let home = test_home("assemble");
        let out = home.join("cert.json");
        for (what, key) in unshaped_keys() {
            let body = write_admit_body(&home, key);
            let e = run(&["assemble", &text(&body), "-o", &text(&out)])
                .expect_err("an admit whose key is not a consensus key is declined")
                .to_string();
            assert!(e.contains("the operational key of this admit is not a consensus key"), "{what}: {e}");
            assert!(!out.exists(), "{what}: no certificate is written");
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn an_admit_with_a_consensus_key_passes_propose_approve_and_assemble() {
        on_big_stack(|| {
            let home = test_home("passes");
            std::fs::write(home.join("priv_validator_key.json"), serde_json::to_string(&[7u8; 32]).unwrap()).unwrap();
            let validator = write_validator_json(&home, shaped_key(9));
            run(&[
                "propose", &text(&home), "--admit", &text(&validator),
                "--not-before", "1000", "--not-after", "6000",
            ])
            .expect("propose takes an admit with a consensus key");
            let body_path = home.join("set-change.json");
            run(&["approve", &text(&home), &text(&body_path)]).expect("approve signs it");
            let approvals = approval_files(&home);
            assert_eq!(approvals.len(), 1);
            let out = home.join("cert.json");
            run(&["assemble", &text(&body_path), &text(&approvals[0]), "-o", &text(&out)])
                .expect("assemble takes it");

            let file: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
            let cert: SetChangeCert = serde_json::from_value(file["cert"].clone()).unwrap();
            assert_eq!(crate::rpc::admit_key_verdict(&cert.body.change), Ok(()));
            assert_eq!(cert.approvals.len(), 1);
            assert!(cert.approvals[0].verify(&cert.body));
            let _ = std::fs::remove_dir_all(&home);
        });
    }
}

/// What the devnet generator gives its nodes for the bundle door: the opening in every
/// config.toml and the door's second switch in the environment of the devnet.
#[cfg(test)]
mod devnet_env_tests {
    use super::{config_template, devnet_env, DEVNET_ENV_FILE};

    /// The nodes of a generated devnet all hold seats. The generator opens the bundle door in
    /// the config.toml it writes for each, and writes the door's second switch as a
    /// NAME=VALUE line into the environment file of the devnet: the name the node reads, the
    /// value 1, and the value the sentence of a seat's closed door asks for.
    /// Caught mutant: write no line, another name or another value and the first assertion
    /// fails; write `accept_bundles = false` for a devnet and the last one fails.
    #[test]
    fn the_devnet_generator_writes_the_second_switch_of_the_bundle_door_for_its_seats() {
        assert_eq!(devnet_env(), "HK_RPC_ACCEPT_BUNDLES_ON_A_SEAT=1\n");
        assert_eq!(devnet_env(), format!("{}=1\n", crate::rpc::BUNDLES_ON_A_SEAT_ENV));
        assert!(crate::rpc::BUNDLES_CLOSED_ON_A_SEAT.contains(devnet_env().trim_end()));
        assert_eq!(DEVNET_ENV_FILE, "devnet.env");
        // every line is NAME=VALUE with no blank in it: a launcher passes the lines as they
        // are, and a unit reads the file as its environment file
        for line in devnet_env().lines() {
            let (name, value) = line.split_once('=').expect("NAME=VALUE");
            assert!(!name.is_empty() && !value.is_empty() && !line.contains(char::is_whitespace), "{line:?}");
        }
        // the devnet's config.toml opens the door, as the generator calls the template
        let devnet = config_template(
            "hk-0",
            "/ip4/127.0.0.1/tcp/27000",
            "\"/ip4/127.0.0.1/tcp/27001\"",
            false,
            "127.0.0.1:29000",
            "127.0.0.1:26000",
            "\"http://127.0.0.1:26001\"",
            true,
        );
        assert!(devnet.contains("\naccept_bundles = true\n"), "{devnet}");
        let cfg: crate::config::Config = toml::from_str(&devnet).expect("the devnet template parses");
        assert!(cfg.hk_rpc.accept_bundles);
    }
}

/// The commands that make a home's signer files: `keygen` and the devnet generator make both
/// files of the first tree, `keygen` finishes a home that was left with a key file alone, and
/// `issue-rotation` writes a pending birth record and the certificate and never a main state
/// file. Each test works in a home of its own under the OS temp dir.
///
/// Run: `cargo test --release --offline --locked -p hk-node signer_file_commands -- --nocapture`
#[cfg(test)]
mod signer_file_commands_tests {
    use super::{
        cmd_issue_rotation, cmd_keygen, cmd_testnet, is_rotation_cert_file_name, keygen_named_run_trace, keygen_run_trace,
        lowest_free_epoch, rotation_domain_for, rotation_valid_from_arg, ISSUE_ROTATION_USAGE, KEYGEN_RUN_TRACES,
    };
    use crate::genesis::GenesisValidator;
    use hk_consensus::rotation::RotationDomain;
    use crate::state::{attach_registered_tree, born_here, signer_reserve_path, signer_state_path};
    use hk_consensus::hashsig_scheme::AttachOutcome;
    use hk_consensus::{HkPriv, RootSecret, RotationCert};
    use hk_crypto::hashsig::{self, NoReserve, ReserveClass, ReserveStatus, MAIN_BIRTH_POSITION};
    use std::path::{Path, PathBuf};

    /// The commands make keys and root signatures: they run on the stack the binary gives
    /// its commands, not on a test thread's default.
    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    /// A path of its own that names nothing yet.
    fn new_path(tag: &str) -> PathBuf {
        static PATHS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "hk-signer-file-commands-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
            PATHS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    /// The names a directory holds, sorted.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The position in the header of the state file at `path`.
    fn header_of(path: &Path) -> u64 {
        let record = std::fs::read(path).unwrap();
        u64::from_le_bytes(record[..8].try_into().unwrap())
    }

    /// The seed in the home's key file.
    fn seed_of(home: &Path) -> [u8; 32] {
        let raw = crate::keys::read_secret(&home.join("priv_validator_key.json"), crate::keys::Secret::ValidatorKey)
            .expect("the key file reads");
        serde_json::from_str(&raw).expect("a seed")
    }

    /// A home that holds a key file and nothing else, as a key generation that ended right
    /// after the key file left it.
    fn home_with_a_key_alone(tag: &str, seed: [u8; 32]) -> PathBuf {
        let home = new_path(tag);
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("priv_validator_key.json"), serde_json::to_string_pretty(&seed).unwrap()).unwrap();
        home
    }

    /// Both files of the first tree stand in `home` for the key `seed`: the main state file
    /// at leaf 1,024, a live reserve file at cursor 0, each the owner's alone.
    fn assert_first_tree_files(home: &Path, seed: &[u8; 32]) {
        let key = HkPriv::from_seed_unattached(*seed).public();
        let main = signer_state_path(home, 0);
        let reserve = signer_reserve_path(home, 0);
        assert_eq!(header_of(&main), MAIN_BIRTH_POSITION);
        match hashsig::read_reserve(&reserve, 0, &key.0) {
            ReserveClass::Usable { record, .. } => {
                assert_eq!((record.status(), record.cursor(), record.digests().len()), (ReserveStatus::Live, 0, 0));
            }
            other => panic!("the reserve file is not the live reserve of the home's key: {other:?}"),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for file in [&main, &reserve] {
                assert_eq!(std::fs::metadata(file).unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
    }

    /// `keygen` makes both files of the first tree before `validator.json`, and a node's
    /// attach on that home resumes at leaf 1,024. A second `keygen` on the finished home is
    /// refused and changes nothing. A home with a key file and no `validator.json` and no
    /// trace of a run is FINISHED with the key it holds: the missing files are made and the
    /// key file is not written. A main state file that stands and does not hold what a key
    /// generation makes for the home's key is left as it is, and the home is not finished.
    /// With a trace of a run the home is not finished and nothing is written.
    /// Caught mutant: leave a file out of keygen; write `validator.json` before the files;
    /// make a new key for a half-made home; finish a home a node has run on; finish a home
    /// beside a signer file whatever it holds.
    #[test]
    fn keygen_makes_both_files_of_the_first_tree_and_finishes_a_home_that_holds_a_key_alone() {
        on_big_stack(|| {
            // A new home.
            let home = new_path("keygen");
            cmd_keygen(&home, "test").expect("keygen makes a home");
            assert_eq!(
                names_in(&home),
                vec!["consensus_state.bin", "priv_validator_key.json", "signer_reserve_e0.bin", "validator.json"]
            );
            let seed = seed_of(&home);
            assert_first_tree_files(&home, &seed);
            let listed: GenesisValidator =
                serde_json::from_str(&std::fs::read_to_string(home.join("validator.json")).unwrap()).unwrap();
            let handle = HkPriv::from_seed_unattached(seed);
            assert_eq!(listed.public_key, handle.public());
            assert_eq!(listed.root_pk, RootSecret::from_seed(&seed).public_bytes().to_vec());
            assert_eq!(
                attach_registered_tree(&handle, &seed, 0, &home, &listed.public_key),
                Ok(AttachOutcome::Resumed { position: MAIN_BIRTH_POSITION })
            );
            let sig = handle.sign(b"the first signature").expect("the seat signs");
            assert_eq!(hashsig::leaf_index(&sig.0), Some(MAIN_BIRTH_POSITION));

            // The finished home: refused, nothing changes.
            let key_file = std::fs::read(home.join("priv_validator_key.json")).unwrap();
            let refused = cmd_keygen(&home, "test").expect_err("a finished home is not made again").to_string();
            assert!(refused.contains("already exists"), "{refused}");
            assert_eq!(std::fs::read(home.join("priv_validator_key.json")).unwrap(), key_file);
            let _ = std::fs::remove_dir_all(&home);

            // A key file alone: finished with that key.
            let seed = [0xC1u8; 32];
            let home = home_with_a_key_alone("keygen-half", seed);
            let key_file = std::fs::read(home.join("priv_validator_key.json")).unwrap();
            cmd_keygen(&home, "test").expect("keygen finishes the home");
            assert_eq!(std::fs::read(home.join("priv_validator_key.json")).unwrap(), key_file, "the key is the one it held");
            assert_first_tree_files(&home, &seed);
            let listed: GenesisValidator =
                serde_json::from_str(&std::fs::read_to_string(home.join("validator.json")).unwrap()).unwrap();
            assert_eq!(listed.public_key, HkPriv::from_seed_unattached(seed).public());
            let _ = std::fs::remove_dir_all(&home);

            // A key file and a main state file that does not hold what a key generation makes
            // for this key: the file is left as it is, the home is not finished, and nothing
            // is made beside it (no reserve file, no validator.json).
            let seed = [0xC2u8; 32];
            let home = home_with_a_key_alone("keygen-half-main", seed);
            std::fs::write(signer_state_path(&home, 0), b"what stood there").unwrap();
            let names = names_in(&home);
            let refused = cmd_keygen(&home, "test")
                .expect_err("a signer file is not taken for this key's on its name alone")
                .to_string();
            assert!(refused.contains("is not the file a key generation makes for this home's key"), "{refused}");
            assert!(refused.contains("nothing was written"), "{refused}");
            assert_eq!(std::fs::read(signer_state_path(&home, 0)).unwrap(), b"what stood there");
            assert_eq!(names_in(&home), names, "no reserve file and no validator.json are made");
            let _ = std::fs::remove_dir_all(&home);

            // A trace of a node's run: not finished, nothing written.
            for trace in ["sign_record.bin", "blocks", "signer.lock"] {
                assert!(KEYGEN_RUN_TRACES.contains(&trace));
                let home = home_with_a_key_alone("keygen-run", [0xC3u8; 32]);
                std::fs::write(home.join(trace), b"x").unwrap();
                assert_eq!(keygen_run_trace(&home), Some(trace));
                let names = names_in(&home);
                let refused = cmd_keygen(&home, "test").expect_err("a home a node ran on is not finished").to_string();
                assert!(refused.contains(trace), "{refused}");
                assert_eq!(names_in(&home), names);
                let _ = std::fs::remove_dir_all(&home);
            }
        });
    }

    /// The devnet generator makes both files of the first tree in every node home, for the
    /// key the genesis registers for that seat, and refuses to write a new key into a home
    /// that holds signer files.
    /// Caught mutant: leave the files out of the generator; replace a signer file.
    #[test]
    fn the_devnet_generator_makes_both_files_of_every_seats_first_tree() {
        on_big_stack(|| {
            let devnet = new_path("generator");
            cmd_testnet(2, &devnet).expect("the generator makes a devnet");
            let genesis: crate::genesis::HkGenesis =
                serde_json::from_str(&std::fs::read_to_string(devnet.join("node0").join("genesis.json")).unwrap()).unwrap();
            for i in 0..2usize {
                let home = devnet.join(format!("node{i}"));
                let seed = seed_of(&home);
                assert_first_tree_files(&home, &seed);
                assert_eq!(genesis.validators[i].public_key, HkPriv::from_seed_unattached(seed).public());
            }
            let main = std::fs::read(signer_state_path(&devnet.join("node0"), 0)).unwrap();
            let key_file = std::fs::read(devnet.join("node0").join("priv_validator_key.json")).unwrap();
            let refused = cmd_testnet(2, &devnet).expect_err("signer files of an earlier key are not replaced").to_string();
            assert!(refused.contains("already holds signer files"), "{refused}");
            assert_eq!(std::fs::read(signer_state_path(&devnet.join("node0"), 0)).unwrap(), main);
            assert_eq!(
                std::fs::read(devnet.join("node0").join("priv_validator_key.json")).unwrap(),
                key_file,
                "and no new key is written beside them"
            );
            let _ = std::fs::remove_dir_all(&devnet);
        });
    }

    /// `issue-rotation` writes the pending birth record of the new tree and the certificate
    /// file, and no main state file: the record is of the certificate's key, lists the
    /// certificate's digest and holds its bytes, so the certificate was born on this home. A
    /// second run for that epoch is refused and changes nothing, and so is a run for an epoch
    /// whose main state file stands; neither writes a certificate.
    /// Caught mutant: write a main state file; write the record live; print a certificate
    /// without a record; sign a second certificate for an epoch the home holds a file of.
    #[test]
    fn issue_rotation_writes_a_pending_birth_record_and_the_certificate_and_never_a_main_state_file() {
        on_big_stack(|| {
            let seed = [0xC4u8; 32];
            let home = home_with_a_key_alone("issue-rotation", seed);
            assert_eq!(lowest_free_epoch(&home).unwrap(), 1, "a home without signer files");
            cmd_issue_rotation(&home, 3, None, None).expect("issue-rotation issues");
            assert_eq!(
                names_in(&home),
                vec!["priv_validator_key.json", "rotation_e3.json", "signer.lock", "signer_reserve_e3.bin"],
                "the record and the certificate, the home's lock file, and no main state file"
            );
            assert_eq!(lowest_free_epoch(&home).unwrap(), 4, "above the epoch that was issued");
            let printed: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(home.join("rotation_e3.json")).unwrap()).unwrap();
            let cert: RotationCert = serde_json::from_value(printed["cert"].clone()).expect("a certificate");
            assert_eq!(cert.epoch, 3);
            assert_eq!(cert.new_op_pk, HkPriv::from_seed_unattached(hk_consensus::op_seed(&seed, 3)).public());
            assert!(born_here(&home, &cert));
            let reserve = signer_reserve_path(&home, 3);
            match hashsig::read_reserve(&reserve, 3, &cert.new_op_pk.0) {
                ReserveClass::NoReserve(NoReserve::Pending { record, .. }) => {
                    assert_eq!(record.digests().to_vec(), vec![cert.digest()]);
                    assert_eq!(record.certificate().map(|bytes| bytes.to_vec()), Some(cert.to_record_bytes()));
                }
                other => panic!("the birth record is not pending: {other:?}"),
            }

            // The same epoch again: refused, nothing changes.
            let record = std::fs::read(&reserve).unwrap();
            let printed = std::fs::read(home.join("rotation_e3.json")).unwrap();
            let refused = cmd_issue_rotation(&home, 3, None, None).expect_err("the home holds a file of that epoch").to_string();
            assert!(refused.contains("already holds files of epoch 3"), "{refused}");
            assert!(refused.contains("The lowest epoch above every signer file of this home is 4"), "{refused}");
            assert_eq!(std::fs::read(&reserve).unwrap(), record);
            assert_eq!(std::fs::read(home.join("rotation_e3.json")).unwrap(), printed);

            // An epoch whose main state file stands: refused, and no record is written.
            std::fs::write(signer_state_path(&home, 4), b"a main state file").unwrap();
            let refused = cmd_issue_rotation(&home, 4, None, None).expect_err("the home holds a file of that epoch").to_string();
            assert!(refused.contains("already holds files of epoch 4"), "{refused}");
            assert!(refused.contains("The lowest epoch above every signer file of this home is 5"), "{refused}");
            assert!(!signer_reserve_path(&home, 4).exists() && !home.join("rotation_e4.json").exists());
            let _ = std::fs::remove_dir_all(&home);
        });
    }

    /// `issue-rotation` judges its arguments before it reads a key or writes anything. A
    /// VALID_FROM_HEIGHT that is given and is no whole number is answered with the usage
    /// line and is never taken for 0. With a chain id on a chain that names a height for
    /// chain-bound certificates, a height that is left out or 0 is refused; a height at or
    /// above the chain's gives a chain-bound certificate and a lower one a certificate of
    /// the first form; a chain that names no such height, and a call without a chain id,
    /// give the first form. An epoch at or above the bound of a node's door is refused, and
    /// the home holds no new name after any of these refusals.
    /// Caught mutant: read an unreadable height as 0; make a certificate of the first form
    /// for a missing height on a chain that names one; sign for an epoch at the bound; take
    /// the home lock before the arguments are judged (a lock file appears).
    #[test]
    fn issue_rotation_judges_its_arguments_before_it_reads_a_key_or_writes_anything() {
        assert_eq!(rotation_valid_from_arg(None).unwrap(), None);
        assert_eq!(rotation_valid_from_arg(Some("5047300")).unwrap(), Some(5_047_300));
        assert_eq!(rotation_valid_from_arg(Some(" 0 ")).unwrap(), Some(0));
        for unreadable in ["5,047,300", "hashkinetics-1-4e4ea68d", "", "-1", "1.5"] {
            let e = rotation_valid_from_arg(Some(unreadable)).expect_err("no number is no height").to_string();
            assert!(e.contains("VALID_FROM_HEIGHT must be a whole number"), "{unreadable:?}: {e}");
            assert!(e.contains("nothing was written"), "{unreadable:?}: {e}");
            assert!(e.contains(ISSUE_ROTATION_USAGE), "{unreadable:?}: {e}");
        }

        let named_at = |height: u64| move |_: &str| height;
        let first_form = |valid_from: u64| (RotationDomain::V1, String::new(), valid_from);
        // Without a chain id: the first form, at the height given or at 0.
        assert_eq!(rotation_domain_for(None, None, named_at(0)).unwrap(), first_form(0));
        assert_eq!(rotation_domain_for(Some("  "), Some(9), named_at(0)).unwrap(), first_form(9));
        // A chain that names a height: a height left out, or 0, is refused wherever 0 lies.
        for chain_height in [0u64, 1, 1_000] {
            for missing in [None, Some(0u64)] {
                let e = rotation_domain_for(Some("chain-x"), missing, named_at(chain_height))
                    .expect_err("a chain-bound chain takes no certificate without its height")
                    .to_string();
                assert!(e.contains("pass VALID_FROM_HEIGHT = the tip + 1"), "{chain_height} {missing:?}: {e}");
                assert!(e.contains("nothing was written"), "{chain_height} {missing:?}: {e}");
                assert!(e.contains(ISSUE_ROTATION_USAGE), "{chain_height} {missing:?}: {e}");
            }
        }
        assert_eq!(
            rotation_domain_for(Some(" chain-x "), Some(1_000), named_at(1_000)).unwrap(),
            (RotationDomain::V2, "chain-x".to_string(), 1_000)
        );
        assert_eq!(rotation_domain_for(Some("chain-x"), Some(999), named_at(1_000)).unwrap(), first_form(999));
        // A chain that names no height for chain-bound certificates.
        assert_eq!(rotation_domain_for(Some("chain-x"), None, named_at(u64::MAX)).unwrap(), first_form(0));
        assert_eq!(rotation_domain_for(Some("chain-x"), Some(77), named_at(u64::MAX)).unwrap(), first_form(77));

        // An epoch at or above the bound of a node's door: refused, and the home is as it was.
        on_big_stack(|| {
            let home = home_with_a_key_alone("issue-rotation-arguments", [0xC9u8; 32]);
            let names = names_in(&home);
            let bound = crate::state::ROTATION_DOOR_EPOCH_BOUND;
            assert_eq!(bound, 1 << 32);
            for epoch in [bound, bound + 1, u64::MAX] {
                let e = cmd_issue_rotation(&home, epoch, None, None)
                    .expect_err("no certificate at or above the bound")
                    .to_string();
                assert!(e.contains(&format!("epoch {epoch} is not below 4294967296")), "{e}");
                assert!(e.contains("nothing was written"), "{e}");
            }
            let e = cmd_issue_rotation(&home, 0, None, None).expect_err("epoch 0 is the first key").to_string();
            assert!(e.contains("epoch must be"), "{e}");
            assert_eq!(names_in(&home), names, "no lock file, no record and no certificate");
            let _ = std::fs::remove_dir_all(&home);
        });
    }

    /// `issue-rotation` and `keygen` work in a home only while no node holds its lock: both
    /// are refused while it is held and write nothing, `issue-rotation` names the request
    /// file of a running node, and both go on once the lock is free.
    /// Caught mutant: leave the lock out of either command, and it writes beside a node.
    #[test]
    fn issue_rotation_and_keygen_are_refused_while_a_node_holds_the_home_lock() {
        on_big_stack(|| {
            let home = home_with_a_key_alone("held-lock", [0xCAu8; 32]);
            let held = crate::node::lock_home_for_command(&home, crate::node::LockFile::Make, "")
                .expect("the lock of the home is taken, as a node's start takes it");
            let names = names_in(&home);
            let refused = cmd_issue_rotation(&home, 3, None, None).expect_err("a node holds the home").to_string();
            assert!(refused.contains("holds the lock of this home"), "{refused}");
            assert!(refused.contains(crate::state::ROTATE_REQUEST_FILE), "{refused}");
            let refused = cmd_keygen(&home, "test").expect_err("a node holds the home").to_string();
            assert!(refused.contains("holds the lock of this home"), "{refused}");
            assert_eq!(names_in(&home), names, "neither command wrote anything");

            drop(held);
            cmd_issue_rotation(&home, 3, None, None).expect("the home is free: the certificate is issued");
            assert!(home.join("rotation_e3.json").exists() && signer_reserve_path(&home, 3).exists());
            let _ = std::fs::remove_dir_all(&home);
        });
    }

    /// `keygen` takes a signer file of the first tree for its key's only when the file
    /// holds, byte for byte, what a key generation makes for that key. A home whose two
    /// files are as born is finished and the files stay as they are; so is a home that a
    /// run left after the main state file. A main state file of a tree that has signed, a
    /// reserve record of another key and a reserve file without its main state file are
    /// refused, and nothing is made beside them. A home without a key file that holds a
    /// signer file of any epoch gets no key. A rotation certificate file and a signer file
    /// of a later epoch are traces of a node's run.
    /// Caught mutant: finish a home beside whatever stands at a signer path; make a main
    /// state file beside a reserve file; write the new key before the look at the signer
    /// files; leave the certificate files out of the traces.
    #[test]
    fn keygen_takes_a_signer_file_for_its_keys_only_when_it_is_as_a_key_generation_left_it() {
        on_big_stack(|| {
            // A home keygen made, its validator.json gone: both files are as born, the home
            // is finished again and the files are the same bytes.
            let home = new_path("keygen-as-born");
            cmd_keygen(&home, "test").expect("keygen makes a home");
            let seed = seed_of(&home);
            let (main, reserve) = (signer_state_path(&home, 0), signer_reserve_path(&home, 0));
            let (main_born, reserve_born) = (std::fs::read(&main).unwrap(), std::fs::read(&reserve).unwrap());
            std::fs::remove_file(home.join("validator.json")).unwrap();
            cmd_keygen(&home, "test").expect("a home whose files are as born is finished");
            assert_eq!(std::fs::read(&main).unwrap(), main_born);
            assert_eq!(std::fs::read(&reserve).unwrap(), reserve_born);
            assert_first_tree_files(&home, &seed);
            assert!(home.join("validator.json").exists());

            // A run that ended after the main state file: the reserve file is made.
            std::fs::remove_file(home.join("validator.json")).unwrap();
            std::fs::remove_file(&reserve).unwrap();
            cmd_keygen(&home, "test").expect("a home with the main state file as born is finished");
            assert_eq!(std::fs::read(&main).unwrap(), main_born);
            assert_eq!(std::fs::read(&reserve).unwrap(), reserve_born);

            // The tree has signed: its main state file is no longer as born.
            std::fs::remove_file(home.join("validator.json")).unwrap();
            {
                let handle = HkPriv::from_seed_unattached(seed);
                let key = handle.public();
                assert_eq!(
                    attach_registered_tree(&handle, &seed, 0, &home, &key),
                    Ok(AttachOutcome::Resumed { position: MAIN_BIRTH_POSITION })
                );
                handle.sign(b"a signature of the first tree").expect("the seat signs");
            }
            assert_ne!(std::fs::read(&main).unwrap(), main_born, "the tree has signed");
            let names = names_in(&home);
            let refused = cmd_keygen(&home, "test").expect_err("a tree that has signed is not finished").to_string();
            assert!(refused.contains("consensus_state.bin"), "{refused}");
            assert!(refused.contains("is not the file a key generation makes for this home's key"), "{refused}");
            assert_eq!(names_in(&home), names, "nothing is made");

            // The main state file as born beside the reserve record of another key.
            std::fs::write(&main, &main_born).unwrap();
            let other_key = HkPriv::from_seed_unattached([0xCBu8; 32]).public();
            std::fs::write(&reserve, hashsig::ReserveRecord::born_live(0, &other_key.0).encode()).unwrap();
            let refused = cmd_keygen(&home, "test").expect_err("another key's reserve record is not this key's").to_string();
            assert!(refused.contains("signer_reserve_e0.bin"), "{refused}");
            assert!(refused.contains("is not the file a key generation makes for this home's key"), "{refused}");
            assert!(!home.join("validator.json").exists());

            // A reserve file without its main state file: no main state file is made beside it.
            std::fs::write(&reserve, &reserve_born).unwrap();
            std::fs::remove_file(&main).unwrap();
            let names = names_in(&home);
            let refused = cmd_keygen(&home, "test").expect_err("a key generation leaves no reserve file alone").to_string();
            assert!(refused.contains("without the main state file"), "{refused}");
            assert_eq!(names_in(&home), names, "no main state file is made beside the reserve file");
            let _ = std::fs::remove_dir_all(&home);

            // No key file and a signer file of any epoch: no key is written, at the first
            // run and at the second.
            for name in ["consensus_state.bin", "signer_reserve_e0.bin", "consensus_state_e3.bin", "signer_reserve_e7.bin"] {
                let home = new_path("keygen-earlier-key");
                std::fs::create_dir_all(&home).unwrap();
                std::fs::write(home.join(name), b"an earlier key's file").unwrap();
                for run in ["the first run", "the second run"] {
                    let refused = cmd_keygen(&home, "test").expect_err("no key beside an earlier key's file").to_string();
                    assert!(refused.contains(name) && refused.contains("no new key was written"), "{run}: {refused}");
                    assert_eq!(names_in(&home), vec![name.to_string()], "{run}: the home is as it was");
                }
                let _ = std::fs::remove_dir_all(&home);
            }

            // The traces of a run that carry a number in their names.
            for trace in ["rotation_e1.json", "rotation_e42.json", "consensus_state_e2.bin", "signer_reserve_e2.bin"] {
                let home = home_with_a_key_alone("keygen-named-trace", [0xCCu8; 32]);
                std::fs::write(home.join(trace), b"x").unwrap();
                assert_eq!(keygen_run_trace(&home), None, "{trace} is none of the fixed names");
                assert_eq!(keygen_named_run_trace(&home).unwrap().as_deref(), Some(trace));
                let names = names_in(&home);
                let refused = cmd_keygen(&home, "test").expect_err("a home a node ran on is not finished").to_string();
                assert!(refused.contains(trace) && refused.contains("which a node's run leaves"), "{refused}");
                assert_eq!(names_in(&home), names);
                let _ = std::fs::remove_dir_all(&home);
            }
            for name in ["rotation_e1.json", "rotation_e0.json", "rotation_e007.json", "rotation_e18446744073709551616.json"] {
                assert!(is_rotation_cert_file_name(name), "{name}");
            }
            for name in ["rotation_e.json", "rotation_e1.json.tmp", "rotation_ex.json", "rotation_e-1.json", "rotation.json", "a-rotation_e1.json"] {
                assert!(!is_rotation_cert_file_name(name), "{name}");
            }
            // The two files of the first tree are no trace by their names.
            let home = home_with_a_key_alone("keygen-first-tree-names", [0xCDu8; 32]);
            std::fs::write(signer_state_path(&home, 0), b"x").unwrap();
            std::fs::write(signer_reserve_path(&home, 0), b"x").unwrap();
            assert_eq!(keygen_named_run_trace(&home).unwrap(), None);
            let _ = std::fs::remove_dir_all(&home);
        });
    }
}

/// The `[hk_p2p]` section of the config template, and the addresses the devnet generator
/// gives its nodes.
///
/// Run: `cargo test --release --offline --locked -p hk-node p2p_template_and_generator -- --nocapture`
#[cfg(test)]
mod p2p_template_and_generator_tests {
    use super::{cmd_testnet_on, config_template, devnet_addresses, devnet_node_addrs, testnet_args, DevnetNodeAddrs};
    use crate::config::{Config, HkP2pConfig};
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    fn template() -> String {
        config_template("hk-0", "/ip4/127.0.0.1/tcp/27000", "\"/ip4/127.0.0.1/tcp/27001\"", false, "127.0.0.1:29000", "127.0.0.1:26000", "", false)
    }

    /// The lines of the template's `[hk_p2p]` section, without the header.
    fn section_lines(text: &str) -> Vec<String> {
        let from = text.find("\n[hk_p2p]\n").expect("the template holds the section") + "\n[hk_p2p]\n".len();
        let to = text.find("\n[hk_rpc]\n").expect("the template holds [hk_rpc]");
        assert!(from < to, "the section stands before [hk_rpc]");
        text[from..to].lines().map(str::to_string).collect()
    }

    /// The template holds the section, before `[hk_rpc]`, which stays the file's last section.
    /// Every key of the section stands in it exactly once, as a comment, with one line of
    /// plain words above it; no key is written live. With the comment marks taken away, each
    /// key reads at the default of the crate that holds the rule, so the file names the
    /// numbers a node runs with when the key is absent.
    /// Caught mutant: leave a key out of the template; write a key live; write a default in
    /// the template that is not the crate's.
    #[test]
    fn the_template_holds_the_section_with_every_key_as_a_comment_at_its_default() {
        let text = template();
        assert!(text.trim_end().ends_with("accept_bundles = false"), "the template's last section is [hk_rpc]");
        let lines = section_lines(&text);
        let mut uncommented = String::new();
        for key in HkP2pConfig::KEYS {
            let mark = format!("# {key} = ");
            let at: Vec<usize> = (0..lines.len()).filter(|i| lines[*i].starts_with(&mark)).collect();
            assert_eq!(at.len(), 1, "{key} stands once in the section, as a comment: {lines:?}");
            let above = &lines[at[0] - 1];
            assert!(above.starts_with("# ") && !above.contains(" = "), "one line of plain words above {key}: {above}");
            uncommented.push_str(&lines[at[0]]["# ".len()..]);
            uncommented.push('\n');
        }
        for line in &lines {
            assert!(line.is_empty() || line.starts_with('#'), "no key of the section is written live: {line}");
        }
        // the whole file loads, with every key absent
        let whole: Config = toml::from_str(&text).expect("the template loads");
        assert!(whole.hk_p2p.is_unwritten());

        // the comment marks taken away: every key is read, and each at the crate's default
        let section: HkP2pConfig = toml::from_str(&uncommented).expect("the section's keys load");
        assert!(section.not_read.is_empty(), "{:?}", section.not_read);
        let limits = malachitebft_network::HkP2pLimits::default();
        assert_eq!(section.public_peers, Some(limits.public_peers));
        assert_eq!(section.inbound_connections, Some(limits.inbound_connections));
        assert_eq!(section.inbound_per_address, Some(limits.inbound_per_address));
        assert_eq!(section.new_per_address, Some(limits.new_per_address));
        assert_eq!(section.cooldown, Some(limits.cooldown_secs));
        assert!(section.trusted_peer_ids.is_empty());
        let switches = malachitebft_network::HkSwitches::default();
        assert_eq!(section.gossip_gate, Some(switches.gate));
        assert_eq!(section.identify_deadline_closes, Some(switches.close_at_long_deadline));
        let numbers = malachitebft_network::HkNumbers::default();
        assert_eq!(section.relay_check, Some(numbers.relay_check));
        assert_eq!(section.stall_close, Some(numbers.stall_close));
        assert_eq!(section.sync_status_rules, Some(numbers.sync_status_rules));
        assert_eq!(section.large_frames_total, Some(numbers.large_frames_total));
        assert_eq!(section.sync_public_in_service, Some(numbers.sync.public_in_service));
        assert_eq!(section.sync_listed_in_service, Some(numbers.sync.listed_in_service));
        assert_eq!(section.sync_public_bytes, Some(numbers.sync.public_bytes));
        assert_eq!(section.sync_listed_bytes, Some(numbers.sync.listed_bytes));
        assert_eq!(section.sync_peer_bytes, Some(numbers.sync.peer_bytes));
        // so a file with every key written as the template names it runs as a file without
        // the section does
        assert_eq!(crate::node::p2p_settings(&section, 2), crate::node::p2p_settings(&HkP2pConfig::default(), 2));

        // the shipped switches: the gate, the check before relay, the stall close and the
        // status rules are on; the close at the long identify deadline is off
        assert!(text.contains("\n# gossip_gate = true\n"), "{text}");
        assert!(text.contains("\n# identify_deadline_closes = false\n"), "{text}");
        assert!(text.contains("\n# relay_check = true\n"), "{text}");
        assert!(text.contains("\n# stall_close = true\n"), "{text}");
        assert!(text.contains("\n# sync_status_rules = true\n"), "{text}");
        // the sync server takes six requests of public peers at a time and six of listed
        // peers: a peer that asks with the default of five ranges at a time is served whole
        assert!(text.contains("\n# sync_public_in_service = 6\n"), "{text}");
        assert!(text.contains("\n# sync_listed_in_service = 6\n"), "{text}");

        // what a persistent peer's address may end in, and where a place is reserved
        assert!(text.contains("/p2p/<peer id>"), "{text}");
        assert!(text.contains("hk_p2p.trusted_peer_ids"), "{text}");
    }

    fn texts(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    /// The generator's arguments are read as before the option existed, and the option is
    /// read wherever it stands.
    /// Caught mutant: take the option for the number of nodes or for the folder; switch the
    /// option on without being asked.
    #[test]
    fn the_generator_reads_its_arguments_in_every_form_and_its_option_anywhere() {
        let read = |args: &[&str]| testnet_args(&texts(args)).expect("the arguments are read");
        assert_eq!(read(&[]), (4, PathBuf::from("devnet"), false));
        assert_eq!(read(&["3"]), (3, PathBuf::from("devnet"), false));
        assert_eq!(read(&["7", "net"]), (7, PathBuf::from("net"), false));
        assert_eq!(read(&["--own-addresses"]), (4, PathBuf::from("devnet"), true));
        assert_eq!(read(&["3", "--own-addresses"]), (3, PathBuf::from("devnet"), true));
        assert_eq!(read(&["--own-addresses", "3", "net"]), (3, PathBuf::from("net"), true));
        assert_eq!(read(&["3", "--own-addresses", "net"]), (3, PathBuf::from("net"), true));
        assert_eq!(read(&["3", "net", "--own-addresses"]), (3, PathBuf::from("net"), true));
        assert!(testnet_args(&texts(&["many"])).is_err(), "a number of nodes that is no number is refused, as before");
    }

    /// Without the option every node is on 127.0.0.1 and the generator writes what it wrote
    /// before the option existed; with it node 0 is on 127.0.0.1, node 1 on 127.0.0.2 and so
    /// on, each node listens on its own address, and every other node stands in its
    /// persistent peers and its gossip peers at that node's address. The ports are the same.
    /// Caught mutant: give two nodes one address under the option; keep 127.0.0.1 in the
    /// peers of a node; change an address of the default form.
    #[test]
    fn each_node_gets_a_loopback_address_of_its_own_only_when_the_generator_is_asked() {
        // the default form
        let default = devnet_addresses(3, false).expect("addresses");
        assert_eq!(default, vec![Ipv4Addr::LOCALHOST; 3]);
        assert_eq!(devnet_addresses(1_000, false).expect("addresses").len(), 1_000);
        assert_eq!(
            devnet_node_addrs(1, &default),
            DevnetNodeAddrs {
                listen: "/ip4/127.0.0.1/tcp/27001".to_string(),
                peers: "\"/ip4/127.0.0.1/tcp/27000\", \"/ip4/127.0.0.1/tcp/27002\"".to_string(),
                metrics: "127.0.0.1:29001".to_string(),
                rpc: "127.0.0.1:26001".to_string(),
                gossip_peers: "\"http://127.0.0.1:26000\", \"http://127.0.0.1:26002\"".to_string(),
            }
        );
        assert_eq!(devnet_node_addrs(0, &devnet_addresses(1, false).expect("addresses")).peers, "");

        // an address per node
        let own = devnet_addresses(3, true).expect("addresses");
        assert_eq!(own, vec![Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)]);
        assert_eq!(
            devnet_node_addrs(1, &own),
            DevnetNodeAddrs {
                listen: "/ip4/127.0.0.2/tcp/27001".to_string(),
                peers: "\"/ip4/127.0.0.1/tcp/27000\", \"/ip4/127.0.0.3/tcp/27002\"".to_string(),
                metrics: "127.0.0.2:29001".to_string(),
                rpc: "127.0.0.2:26001".to_string(),
                gossip_peers: "\"http://127.0.0.1:26000\", \"http://127.0.0.3:26002\"".to_string(),
            }
        );
        // node 0 keeps 127.0.0.1, where the demos look for it
        assert_eq!(devnet_node_addrs(0, &own).rpc, "127.0.0.1:26000");
        // every node has an address of its own, all of them loopback addresses
        let most = devnet_addresses(254, true).expect("addresses");
        assert_eq!(most.len(), 254);
        assert_eq!(most[253], Ipv4Addr::new(127, 0, 0, 254));
        assert!(most.iter().all(Ipv4Addr::is_loopback));
        let mut each_once = most.clone();
        each_once.sort();
        each_once.dedup();
        assert_eq!(each_once.len(), 254);
        assert!(devnet_addresses(255, true).is_err(), "more nodes than addresses is refused before anything is written");
        assert!(devnet_addresses(0, true).expect("addresses").is_empty());

        // the config.toml written from them loads and carries them
        let addrs = devnet_node_addrs(2, &own);
        let text = config_template("hk-2", &addrs.listen, &addrs.peers, false, &addrs.metrics, &addrs.rpc, &addrs.gossip_peers, true);
        let cfg: Config = toml::from_str(&text).expect("the devnet's config.toml loads");
        assert_eq!(cfg.consensus.p2p.listen_addr.to_string(), "/ip4/127.0.0.3/tcp/27002");
        let peers: Vec<String> = cfg.consensus.p2p.persistent_peers.iter().map(|peer| peer.to_string()).collect();
        assert_eq!(peers, vec!["/ip4/127.0.0.1/tcp/27000".to_string(), "/ip4/127.0.0.2/tcp/27001".to_string()]);
        assert_eq!(cfg.hk_rpc.listen_addr, "127.0.0.3:26002");
        assert_eq!(cfg.hk_rpc.gossip_peers, vec!["http://127.0.0.1:26000".to_string(), "http://127.0.0.2:26001".to_string()]);
    }

    /// The generator, asked for an address per node, writes each node's config.toml with that
    /// node's own address, and the other node in it at the other node's address.
    /// Caught mutant: take the option and write every node on 127.0.0.1 all the same.
    #[test]
    fn a_devnet_generated_with_the_option_has_a_node_on_each_address() {
        // The generator makes keys: it runs on the stack the binary gives its commands.
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                let devnet = std::env::temp_dir().join(format!(
                    "hk-own-addresses-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
                ));
                let _ = std::fs::remove_dir_all(&devnet);
                cmd_testnet_on(2, &devnet, true).expect("the generator makes a devnet");
                let config = |i: usize| -> Config {
                    let text = std::fs::read_to_string(devnet.join(format!("node{i}")).join("config.toml")).expect("the config is written");
                    toml::from_str(&text).expect("the config loads")
                };
                let (node0, node1) = (config(0), config(1));
                assert_eq!(node0.consensus.p2p.listen_addr.to_string(), "/ip4/127.0.0.1/tcp/27000");
                assert_eq!(node1.consensus.p2p.listen_addr.to_string(), "/ip4/127.0.0.2/tcp/27001");
                assert_eq!(node0.consensus.p2p.persistent_peers.len(), 1);
                assert_eq!(node0.consensus.p2p.persistent_peers[0].to_string(), "/ip4/127.0.0.2/tcp/27001");
                assert_eq!(node1.consensus.p2p.persistent_peers[0].to_string(), "/ip4/127.0.0.1/tcp/27000");
                assert_eq!(node0.hk_rpc.listen_addr, "127.0.0.1:26000");
                assert_eq!(node1.hk_rpc.listen_addr, "127.0.0.2:26001");
                assert_eq!(node0.hk_rpc.gossip_peers, vec!["http://127.0.0.2:26001".to_string()]);
                assert!(node0.hk_p2p.is_unwritten() && node1.hk_p2p.is_unwritten(), "the section's keys stay comments");
                let _ = std::fs::remove_dir_all(&devnet);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

/// The option of `hk-node testnet` that sets the seats' voting powers: how it is read, alone
/// and together with `--own-addresses`, and what the generator writes with it.
///
/// Run: `cargo test --release --offline --locked -p hk-node devnet_powers_option -- --nocapture`
#[cfg(test)]
mod devnet_powers_option_tests {
    use super::*;

    fn args(of: &[&str]) -> Vec<String> {
        of.iter().map(|arg| arg.to_string()).collect()
    }

    /// The option is read in both of its forms and anywhere among the arguments; what is
    /// left is read as before, with `--own-addresses` or without it. Without the option
    /// nothing is named and every seat has power 1. Powers that are no whole numbers of at
    /// least 1, the option without its numbers, the option twice, and a number of powers
    /// that is not the number of nodes are refused.
    /// Caught mutant: read the powers as a node count or a folder; take a power of 0; give
    /// the powers to the first nodes and 1 to the rest.
    #[test]
    fn the_powers_option_is_read_alone_and_together_with_own_addresses() {
        let read = |of: &[&str]| -> (usize, PathBuf, bool, Option<Vec<u64>>) {
            let (left, powers) = testnet_options(&args(of)).expect("the options are read");
            let (n, home, own_addresses) = testnet_args(&left).expect("the arguments are read");
            (n, home, own_addresses, powers)
        };
        // Without the option: as before.
        assert_eq!(read(&[]), (4, PathBuf::from("devnet"), false, None));
        assert_eq!(read(&["3", "net", "--own-addresses"]), (3, PathBuf::from("net"), true, None));
        // Alone.
        let gate = Some(vec![4u64, 4, 4, 4, 1, 1, 1]);
        assert_eq!(read(&["7", "net", "--powers", "4,4,4,4,1,1,1"]), (7, PathBuf::from("net"), false, gate.clone()));
        assert_eq!(read(&["--powers=4,4,4,4,1,1,1", "7", "net"]), (7, PathBuf::from("net"), false, gate.clone()));
        assert_eq!(read(&["7", "--powers", "4, 4,4,4,1,1,1", "net"]), (7, PathBuf::from("net"), false, gate.clone()));
        // Together with own addresses, in any order.
        assert_eq!(read(&["7", "net", "--own-addresses", "--powers", "4,4,4,4,1,1,1"]), (7, PathBuf::from("net"), true, gate.clone()));
        assert_eq!(read(&["--powers=4,4,4,4,1,1,1", "--own-addresses", "7", "net"]), (7, PathBuf::from("net"), true, gate.clone()));
        assert_eq!(read(&["--own-addresses", "7", "--powers", "4,4,4,4,1,1,1"]), (7, PathBuf::from("devnet"), true, gate));

        // What is refused.
        for bad in [&["--powers"][..], &["--powers", "4,x"], &["--powers", "4,,1"], &["--powers=0,1"], &["--powers", "1", "--powers", "1"], &["--powers="]] {
            assert!(testnet_options(&args(bad)).is_err(), "{bad:?}");
        }
        assert_eq!(parse_powers("4,4,1").expect("three powers"), vec![4, 4, 1]);
        assert_eq!(parse_powers("18446744073709551615").expect("the highest power"), vec![u64::MAX]);

        // One power per node, or 1 for every seat.
        assert_eq!(devnet_powers(3, None).expect("the default"), vec![1, 1, 1]);
        assert_eq!(devnet_powers(3, Some(&[4, 2, 1])).expect("one per node"), vec![4, 2, 1]);
        assert!(devnet_powers(4, Some(&[4, 2, 1])).is_err(), "fewer powers than nodes");
        assert!(devnet_powers(2, Some(&[4, 2, 1])).is_err(), "more powers than nodes");
        assert!(devnet_powers(0, Some(&[])).is_ok());
    }

    /// A devnet generated with the powers option, together with own addresses: the genesis
    /// every node holds gives each seat its power in the nodes' order, the nodes have their
    /// own addresses, and a number of powers that is not the number of nodes writes nothing.
    /// Caught mutant: take the option and write power 1 for every seat; write the powers in
    /// another order than the nodes'.
    #[test]
    fn a_devnet_generated_with_powers_gives_each_seat_its_power_also_with_own_addresses() {
        // The generator makes keys: it runs on the stack the binary gives its commands.
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                let devnet = std::env::temp_dir().join(format!(
                    "hk-devnet-powers-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
                ));
                let _ = std::fs::remove_dir_all(&devnet);

                // Three powers for two nodes: refused before anything is written.
                assert!(cmd_testnet_with(2, &devnet, true, Some(&[4, 1, 1])).is_err());
                assert!(std::fs::symlink_metadata(&devnet).is_err(), "nothing was written");

                cmd_testnet_with(2, &devnet, true, Some(&[4, 1])).expect("the generator makes a devnet");
                let genesis = |i: usize| -> HkGenesis {
                    let text = std::fs::read_to_string(devnet.join(format!("node{i}")).join("genesis.json")).expect("the genesis is written");
                    serde_json::from_str(&text).expect("the genesis loads")
                };
                for i in 0..2 {
                    let powers: Vec<u64> = genesis(i).validators.iter().map(|seat| seat.voting_power).collect();
                    assert_eq!(powers, vec![4, 1], "node {i}");
                }
                let config = |i: usize| -> crate::config::Config {
                    let text = std::fs::read_to_string(devnet.join(format!("node{i}")).join("config.toml")).expect("the config is written");
                    toml::from_str(&text).expect("the config loads")
                };
                assert_eq!(config(0).consensus.p2p.listen_addr.to_string(), "/ip4/127.0.0.1/tcp/27000");
                assert_eq!(config(1).consensus.p2p.listen_addr.to_string(), "/ip4/127.0.0.2/tcp/27001");
                let _ = std::fs::remove_dir_all(&devnet);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

/// `hk-node close-sign-record`: the rule it decides by, and the command on a home of its own
/// under the OS temp dir. A home here holds a throwaway seed and a throwaway genesis file
/// (the command reads only its hash), an engine log written through the engine's own log
/// crate, and block files that are names alone (the listing of a block log reads names).
///
/// Run: `cargo test --release --offline --locked -p hk-node close_sign_record -- --nocapture`
#[cfg(test)]
mod close_sign_record_tests {
    use super::{
        close_verdict, cmd_close_sign_record, decided_height_arg, home_shows, seat_of_home, HomeShows,
        CLOSE_SIGN_RECORD_CONFIRM, CLOSE_SIGN_RECORD_USAGE,
    };
    use crate::node::LOG_HEIGHT_MARGIN;
    use hk_consensus::sign_record::{Refusal, Step};
    use hk_consensus::SignRecord;
    use malachitebft_app_channel::app::wal::Log as EngineLog;
    use std::path::{Path, PathBuf};

    /// The command makes a key: it runs on the stack the binary gives its commands, not on
    /// a test thread's default.
    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    /// A home of its own that holds a key file for `seed` and a genesis file.
    fn new_home(tag: &str, seed: [u8; 32]) -> PathBuf {
        static HOMES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let home = std::env::temp_dir().join(format!(
            "hk-close-sign-record-{tag}-{}-{}",
            std::process::id(),
            HOMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("priv_validator_key.json"), serde_json::to_string_pretty(&seed).unwrap()).unwrap();
        std::fs::write(home.join("genesis.json"), format!("{{\"test_home\":\"{tag}\"}}")).unwrap();
        home
    }

    fn log_path(home: &Path) -> PathBuf {
        home.join("wal").join("consensus.wal")
    }

    /// An engine log of height `sequence` without entries, in `home`.
    fn write_log(home: &Path, sequence: u64) {
        std::fs::create_dir_all(home.join("wal")).unwrap();
        let path = log_path(home);
        let _ = std::fs::remove_file(&path);
        let mut log = EngineLog::open(&path).expect("a new log opens");
        log.restart(sequence).expect("the sequence is written");
        log.flush().expect("the log is flushed");
    }

    /// The names a directory holds, sorted.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A home that shows its node was in `height`, and nothing that could not be read.
    fn shows(height: u64) -> HomeShows {
        HomeShows { ran_in: Some((height, format!("the engine log wal/consensus.wal names height {height}"))), not_read: Vec::new() }
    }

    /// The rule: the record is closed through the height above the decided one. That
    /// height below a height the home shows is refused whatever the operator confirmed; a
    /// height up to 20,000 above what the home shows is taken; one further above, a home
    /// that shows no height and a home part of which could not be read are refused until
    /// the operator confirms.
    /// Caught mutant: let the word lift the refusal of a height below what the home shows;
    /// take a far height unasked; pass over what could not be read.
    #[test]
    fn the_record_is_closed_at_or_above_what_the_home_shows_and_far_above_it_only_when_confirmed() {
        assert_eq!(LOG_HEIGHT_MARGIN, 20_000);
        // The node was in height 9: a decided height of 7 closes only through 8.
        for confirmed in [false, true] {
            let refused = close_verdict(7, &shows(9), confirmed).expect_err("below what the home shows");
            assert!(refused.contains("the engine log wal/consensus.wal names height 9"), "{refused}");
            assert!(refused.contains("closes the sign record only through height 8"), "{refused}");
            assert!(refused.contains("is at least 8"), "{refused}");
            assert!(refused.ends_with("Nothing was written"), "{refused}");
        }
        // A decided height of 8 closes through 9, the height the node was in.
        assert_eq!(close_verdict(8, &shows(9), false), Ok(()));
        assert_eq!(close_verdict(8 + LOG_HEIGHT_MARGIN, &shows(9), false), Ok(()), "20,000 above is taken");

        let far = close_verdict(9 + LOG_HEIGHT_MARGIN, &shows(9), false).expect_err("further above is not taken unasked");
        assert!(far.contains("more than 20000 heights above what this home shows"), "{far}");
        assert!(far.contains(&format!("sign nothing below height {}", 11 + LOG_HEIGHT_MARGIN)), "{far}");
        assert!(far.contains(CLOSE_SIGN_RECORD_CONFIRM) && far.ends_with("Nothing was written"), "{far}");
        assert_eq!(close_verdict(9 + LOG_HEIGHT_MARGIN, &shows(9), true), Ok(()));

        // A home that shows no height.
        let nothing = HomeShows::default();
        let refused = close_verdict(100, &nothing, false).expect_err("nothing to hold the height against");
        assert!(refused.contains("shows no height its node ran at"), "{refused}");
        assert!(refused.contains(CLOSE_SIGN_RECORD_CONFIRM), "{refused}");
        assert_eq!(close_verdict(100, &nothing, true), Ok(()));

        // A home part of which could not be read.
        let unread = HomeShows { not_read: vec!["the state image snapshot4.bin (an error)".to_string()], ..shows(9) };
        let refused = close_verdict(8, &unread, false).expect_err("what could not be read may show a higher height");
        assert!(refused.contains("could not be read: the state image snapshot4.bin (an error)"), "{refused}");
        assert!(refused.contains(CLOSE_SIGN_RECORD_CONFIRM), "{refused}");
        assert_eq!(close_verdict(8, &unread, true), Ok(()));
        assert!(close_verdict(7, &unread, true).is_err(), "below what the home shows stays refused");
    }

    /// A height the engine log names far above the height the operator gave is refused like
    /// every height below what the home shows, whatever the operator confirmed, and the
    /// refusal says how to tell a height the seat was in from a number that is no height of
    /// this chain, and what to do with such a log. Up to 20,000 above the height given, and
    /// for a block or a state image, the refusal names no way past what the home shows.
    /// Caught mutant: name the way past the log for a height near the one given; name it for
    /// a block or a state image; leave it out far above; take the height once it is named.
    #[test]
    fn far_above_the_height_given_the_refusal_says_what_to_do_with_a_log_of_no_height_of_the_chain() {
        const WAY: &str = "move the file wal/consensus.wal out of the home, keep it, and run this command again with the same height";
        // A decided height of 7 closes through 8; the log names a height more than 20,000 above.
        let named = 9 + LOG_HEIGHT_MARGIN + 2;
        for confirmed in [false, true] {
            let refused = close_verdict(7, &shows(named), confirmed).expect_err("below what the home shows, whatever the word");
            assert!(refused.contains(WAY), "{refused}");
            assert!(refused.contains("read hk_chainInfo.height on two live seats"), "{refused}");
            assert!(refused.contains(&format!("a height near {}, give that height", named - 1)), "{refused}");
            assert!(refused.contains("a height near 7, the number in the engine log is no height of this chain"), "{refused}");
            assert!(refused.ends_with("Nothing was written"), "{refused}");
        }
        // 20,000 above the height the command closes through: refused, the log stays, and the
        // refusal says what to do when the live seats show less than the log's number
        let at_the_margin = close_verdict(7, &shows(8 + LOG_HEIGHT_MARGIN), true).expect_err("below what the home shows");
        assert!(!at_the_margin.contains("move the file"), "{at_the_margin}");
        assert!(
            at_the_margin.contains(&format!("wait until the chain has passed height {}, then run this command", 7 + LOG_HEIGHT_MARGIN)),
            "{at_the_margin}"
        );
        assert!(!close_verdict(7, &shows(named), true).expect_err("far above").contains("wait until the chain has passed"));
        // one height further the way is named
        let one_further = close_verdict(7, &shows(9 + LOG_HEIGHT_MARGIN), true).expect_err("below what the home shows");
        assert!(one_further.contains(WAY), "{one_further}");
        // a block or a state image far above: refused, and no way past it is named
        for what in ["the block log holds block 900000", "the state image snapshot4.bin is of height 900000"] {
            let other = HomeShows { ran_in: Some((900_001, what.to_string())), not_read: Vec::new() };
            let refused = close_verdict(7, &other, true).expect_err("below what the home shows");
            assert!(refused.contains(what) && !refused.contains("move the file"), "{refused}");
            assert!(!refused.contains("wait until the chain has passed"), "{refused}");
        }
    }

    /// The command on a home whose block log holds block 12 and whose engine log names
    /// height 9: a decided height of 11 is refused and nothing is written; a decided height
    /// of 12 closes the record through 13, the record reads back for this seat and stands
    /// at 14, and the engine log keeps its bytes. A second run and a run with a lower height
    /// change nothing: a record is never lowered. A height far above is closed only with
    /// the word.
    /// Caught mutant: close through the decided height itself; write a record for a height
    /// below what the home shows; lower a record that stands; write without the word.
    #[test]
    fn the_command_closes_the_record_through_the_height_above_the_decided_one_and_never_lowers_it() {
        on_big_stack(|| {
            let seed = [0xD1u8; 32];
            let home = new_home("closes", seed);
            write_log(&home, 9);
            std::fs::create_dir_all(home.join("blocks")).unwrap();
            std::fs::write(home.join("blocks").join("b000000000012.bin"), b"a block file by its name").unwrap();
            let log_bytes = std::fs::read(log_path(&home)).unwrap();
            let record_path = home.join("sign_record.bin");

            let seen = home_shows(&home).expect("the home is read");
            assert_eq!(seen.ran_in, Some((13, "the block log holds block 12".to_string())));
            assert!(seen.not_read.is_empty(), "{:?}", seen.not_read);

            let refused = cmd_close_sign_record(&home, 11, false).expect_err("below what the home shows").to_string();
            assert!(refused.contains("the block log holds block 12"), "{refused}");
            assert!(refused.contains("Nothing was written"), "{refused}");
            assert!(cmd_close_sign_record(&home, 11, true).is_err(), "and the word does not lift that refusal");
            assert!(!record_path.exists(), "no record was written");

            cmd_close_sign_record(&home, 12, false).expect("the record is closed");
            let seat = seat_of_home(&home, &seed).expect("the seat of the home");
            let record = SignRecord::open(record_path.clone(), seat).expect("the record reads for this seat on this network");
            assert_eq!(record.stands_at(), (14, 0));
            assert_eq!(
                record.admit(13, 0, Step::Prevote, false, [1u8; 32]),
                Err(Refusal::BelowHeight { record_height: 14 }),
                "the height above the decided one is closed"
            );
            drop(record);
            let written = std::fs::read(&record_path).unwrap();
            assert_eq!(std::fs::read(log_path(&home)).unwrap(), log_bytes, "the engine log is as it was");
            assert_eq!(
                names_in(&home),
                vec!["blocks", "genesis.json", "priv_validator_key.json", "sign_record.bin", "signer.lock", "wal"],
                "the record and the home's lock file, and no signer file"
            );

            // A record is never lowered, and a run that changes nothing is no error.
            cmd_close_sign_record(&home, 12, false).expect("the same height again");
            cmd_close_sign_record(&home, 5, false).expect("a lower height");
            assert_eq!(std::fs::read(&record_path).unwrap(), written);

            // Far above what the home shows: only with the word.
            let far = 13 + LOG_HEIGHT_MARGIN;
            let refused = cmd_close_sign_record(&home, far, false).expect_err("far above what the home shows").to_string();
            assert!(refused.contains("more than 20000 heights above what this home shows"), "{refused}");
            assert!(refused.contains(CLOSE_SIGN_RECORD_CONFIRM), "{refused}");
            assert_eq!(std::fs::read(&record_path).unwrap(), written);
            cmd_close_sign_record(&home, far, true).expect("the operator confirmed");
            let record = SignRecord::open(record_path.clone(), seat).expect("the record reads");
            assert_eq!(record.stands_at(), (far + 2, 0));
            let _ = std::fs::remove_dir_all(&home);
        });
    }

    /// The command writes nothing where it must not: on a record of another seat or a
    /// damaged one (the file keeps its bytes), while a node holds the home lock, on a home
    /// part of which cannot be read until the operator confirms, on a folder that is no
    /// home, and for a height it cannot read.
    /// Caught mutant: open the record without the seat; leave the lock out; pass over an
    /// engine log or a state image that cannot be read.
    #[test]
    fn the_command_is_refused_for_another_seats_record_under_a_held_lock_and_for_a_home_it_cannot_read() {
        on_big_stack(|| {
            let seed = [0xD2u8; 32];
            let home = new_home("refused", seed);
            write_log(&home, 9);
            let record_path = home.join("sign_record.bin");

            // The record of another seat, then a file that is no record: refused, bytes kept.
            SignRecord::open(record_path.clone(), [9u8; 32])
                .expect("no file: an empty record")
                .close_height_durably(3)
                .expect("another seat's record is written");
            let of_another_seat = std::fs::read(&record_path).unwrap();
            let refused = cmd_close_sign_record(&home, 100, true).expect_err("another seat's record").to_string();
            assert!(refused.contains("belongs to another seat or another network"), "{refused}");
            assert!(refused.ends_with("Nothing was written"), "{refused}");
            assert_eq!(std::fs::read(&record_path).unwrap(), of_another_seat);
            std::fs::write(&record_path, b"not a sign record").unwrap();
            let refused = cmd_close_sign_record(&home, 100, true).expect_err("a damaged record").to_string();
            assert!(refused.contains("cannot be used"), "{refused}");
            assert_eq!(std::fs::read(&record_path).unwrap(), b"not a sign record");
            std::fs::remove_file(&record_path).unwrap();

            // While a node holds the home lock.
            let held = crate::node::lock_home_for_command(&home, crate::node::LockFile::Make, "")
                .expect("the lock of the home is taken, as a node's start takes it");
            let refused = cmd_close_sign_record(&home, 8, false).expect_err("a node holds the home").to_string();
            assert!(refused.contains("holds the lock of this home"), "{refused}");
            assert!(refused.contains("Stop the node first"), "{refused}");
            assert!(!record_path.exists());
            drop(held);

            // An engine log whose header cannot be read: refused until the operator confirms.
            std::fs::write(log_path(&home), [0xFFu8; 12]).unwrap();
            let refused = cmd_close_sign_record(&home, 8, false).expect_err("the log cannot be read").to_string();
            assert!(refused.contains("could not be read: the header of the engine log wal/consensus.wal"), "{refused}");
            assert!(!record_path.exists());
            assert_eq!(std::fs::read(log_path(&home)).unwrap(), vec![0xFFu8; 12], "the log is left as it is");
            assert_eq!(names_in(&home.join("wal")), vec!["consensus.wal"], "and is not moved aside");

            // A state image that does not decode: the same, and the image is left as it is.
            write_log(&home, 9);
            std::fs::create_dir_all(home.join("blocks")).unwrap();
            std::fs::write(home.join("snapshot4.bin"), b"no state image").unwrap();
            let refused = cmd_close_sign_record(&home, 8, false).expect_err("an image cannot be read").to_string();
            assert!(refused.contains("could not be read: the state image snapshot4.bin"), "{refused}");
            assert!(!record_path.exists());
            cmd_close_sign_record(&home, 8, true).expect("the operator confirmed");
            let seat = seat_of_home(&home, &seed).expect("the seat of the home");
            assert_eq!(SignRecord::open(record_path.clone(), seat).expect("the record reads").stands_at(), (10, 0));
            assert_eq!(std::fs::read(home.join("snapshot4.bin")).unwrap(), b"no state image");

            // A height no chain reaches, and a folder that is no home.
            for no_height in [u64::MAX, u64::MAX - 1] {
                assert!(cmd_close_sign_record(&home, no_height, true).is_err(), "{no_height}");
            }
            let no_home = home.join("blocks");
            let refused = cmd_close_sign_record(&no_home, 8, true).expect_err("no key file").to_string();
            assert!(refused.contains("is not the home of a seat"), "{refused}");
            assert_eq!(names_in(&no_home), Vec::<String>::new(), "nothing is made in a folder that is no home");
            let _ = std::fs::remove_dir_all(&home);
        });

        // The height is the operator's to name: a whole number, and nothing else.
        assert_eq!(decided_height_arg(Some(" 5047300 ")).unwrap(), 5_047_300);
        for unreadable in [None, Some("5,047,300"), Some(""), Some("-1"), Some("tip")] {
            let e = decided_height_arg(unreadable).expect_err("no number is no height").to_string();
            assert!(e.contains(CLOSE_SIGN_RECORD_USAGE), "{unreadable:?}: {e}");
        }
        assert!(CLOSE_SIGN_RECORD_USAGE.contains("hk-node close-sign-record <HOME> <DECIDED-HEIGHT>"));
    }
}
