//! In-node SP1 STARK verification (P2.0/WS2) — the real `ProofVerifier` that replaces
//! hk-state's RejectAll default.
//!
//! How the chain checks a shielded tx: the state machine DERIVES the expected public
//! statement from the transaction's fields (anchor, nullifier, out_commitment, fee, and
//! the tx_binding rule H(credit ‖ fee)), then calls us. We require (1) the proof's
//! committed public values to BYTE-MATCH that expectation (the guest commits bincode, so
//! we compare against `bincode(expected)`), and (2) the STARK to verify under the pinned
//! verifying key. Anything else is false — never an error the caller could misread.
//!
//! vk provenance: `Node::start` asks its sources in a fixed order — the file `HK_VKS_FILE`
//! names, `<HOME>/vks.json` (the join kit's file), the set built into this binary
//! ([`BUILT_IN_VKS_JSON`], only on a genesis with pins), the prover `HK_PROVER_URL` names
//! (http or https) — and uses the first set that passes [`check_vk_set`]. The genesis pins
//! decide, so every source is equal and none needs trust; a node on a pinned genesis needs
//! no prover to verify (K6, v0.15.1).
//!
//! F1: hk-prove makes SP1 proofs as raw STARKs, in core or compressed form, with no pairing
//! wrap, and `client.verify` checks them here. The closures below decode a proof and hand
//! it to the client; a proof that does not decode, or does not verify, answers false. When
//! a transaction carries the proof, block apply then refuses that transaction (its receipt
//! says `pool proof rejected`), gives its fee back and applies the rest of the block, and
//! the RPC door refuses it before it enters the mempool.
//!
//! R11 (v0.17.0): the client is VERIFY-ONLY. Until v0.16.1 the node built the SDK's full
//! `CpuProver` — the whole proving engine (recursion programs for every shard shape, the
//! shrink and wrap provers) stood up just so `verify` could be called: ~5 minutes of init on
//! a 2-vCPU host and a multi-GB resident set that never produced a proof (INCIDENTS #6,
//! the "8 GB minimum" line). The SDK's `LightProver` builds only the verifier machines and
//! carries the pinned recursion-vk root; `prove` on it is an error by design. Verification
//! is the SAME code path (`SP1Verifier` via `SP1NodeCore`) with the same embedded vk root,
//! so what the fleet accepted before it accepts now, and nothing more — a client-only
//! change, no consensus impact. Init time is measured and published
//! (`hk_chainInfo.process.verifier_init_ms`) so the claim is checkable on every node.

use std::sync::Arc;

use eyre::{eyre, Result};
use serde_json::{json, Value};
use tracing::info;

use hk_spend_circuit::{MintPublic, SpendPublic};
use hk_state::pool::ProofVerifier;
use sp1_sdk::prelude::*;
use sp1_sdk::{ProverClient, SP1ProofWithPublicValues, SP1VerifyingKey};

/// (proof bytes, expected public-value bytes) -> valid? The prover-client type stays
/// inferred inside these closures — we never have to name SDK internals.
type VerifyFn = Box<dyn Fn(&[u8], &[u8]) -> bool + Send + Sync>;

pub struct Sp1PoolVerifier {
    spend: VerifyFn,
    mint: VerifyFn,
}

impl ProofVerifier for Sp1PoolVerifier {
    fn verify_spend(&self, proof: &[u8], expected: &SpendPublic) -> bool {
        match bincode::serialize(expected) {
            Ok(b) => (self.spend)(proof, &b),
            Err(_) => false,
        }
    }
    fn verify_mint(&self, proof: &[u8], expected: &MintPublic) -> bool {
        match bincode::serialize(expected) {
            Ok(b) => (self.mint)(proof, &b),
            Err(_) => false,
        }
    }
}

/// The three verifying keys as the prover's `vks` method returns them and as the join
/// kit ships them (`networks/<net>/vks.json`): hex-encoded bincode of each
/// `SP1VerifyingKey`. 104 bytes each on testnet-1 — small enough to pin and to ship.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct VkSet {
    pub spend_vk: String,
    pub mint_vk: String,
    pub agg_vk: String,
}

impl VkSet {
    /// Accepts either the bare object or the prover's `{"result": {…}}` envelope.
    pub fn from_json(v: &Value) -> Result<Self> {
        let obj = v.get("result").unwrap_or(v);
        serde_json::from_value(obj.clone()).map_err(|e| eyre!("vks: {e}"))
    }
}

/// Fetch the vks from a prover (http or https — K6).
pub fn fetch_vks(url: &str) -> Result<VkSet> {
    let resp = http_json(url, &json!({"method": "vks"}))?;
    if resp.get("result").is_none() {
        return Err(eyre!("prover at {url} returned no result: {resp}"));
    }
    VkSet::from_json(&resp)
}

/// Read the vks from the join kit's file (K6, v0.15.1): a node on a pinned genesis then
/// needs NO prover at all — verification is local, the file is checked against the pins.
pub fn read_vks_file(path: &std::path::Path) -> Result<VkSet> {
    let raw = std::fs::read_to_string(path).map_err(|e| eyre!("{}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| eyre!("{}: not JSON: {e}", path.display()))?;
    VkSet::from_json(&v)
}

/// The verifying keys of testnet-1, built into the binary: the kit file itself
/// (`networks/testnet-1/vks.json`), so the binary and the kit hold the same bytes. It is
/// one network's set and is treated like a set from any other source: `Node::start` uses it
/// only where it passes [`check_vk_set`] against the pins of the genesis in the home, and
/// never asks it on a genesis without pins, where nothing could tell whose keys it holds.
pub const BUILT_IN_VKS_JSON: &str = include_str!("../../../../networks/testnet-1/vks.json");

/// The built-in set, read as the node reads any `vks.json`.
pub fn built_in_vks() -> Result<VkSet> {
    let v: Value =
        serde_json::from_str(BUILT_IN_VKS_JSON).map_err(|e| eyre!("the built-in set: not JSON: {e}"))?;
    VkSet::from_json(&v)
}

/// A set of verifying keys that passed [`check_vk_set`]: the bytes the pins were computed
/// over, and the keys decoded from those same bytes. A file the node writes from a checked
/// set carries the hex of these bytes (`crate::node::write_vks_file`).
pub struct CheckedVks {
    pub spend_bytes: Vec<u8>,
    pub mint_bytes: Vec<u8>,
    pub agg_bytes: Vec<u8>,
    spend_vk: SP1VerifyingKey,
    mint_vk: SP1VerifyingKey,
    agg_vk: SP1VerifyingKey,
}

/// THE CHECK EVERY SOURCE OF THE KEYS GOES THROUGH (P2.5: the proof system a chain accepts
/// is a genesis fact). Each string is hex; on a genesis with pins the SHAKE-256 pin of each
/// key's bytes equals the genesis pin of the same name (spend with spend, mint with mint,
/// agg with agg); the bytes decode as verifying keys. A set that fails any step is an `Err`
/// that says which step, and the caller turns to its next source. Without pins a set that
/// decodes is taken as it came (devnet). No SP1 client is built here: the check costs a few
/// hashes, so the choice of a source can be made, and tested, before the client exists
/// ([`build_verifiers`]).
pub fn check_vk_set(
    set: &VkSet,
    pins: Option<&crate::genesis::VkPins>,
    source: &str,
) -> Result<CheckedVks> {
    let spend_bytes = hex::decode(&set.spend_vk).map_err(|e| eyre!("spend_vk hex: {e}"))?;
    let mint_bytes = hex::decode(&set.mint_vk).map_err(|e| eyre!("mint_vk hex: {e}"))?;
    let agg_bytes = hex::decode(&set.agg_vk).map_err(|e| eyre!("agg_vk hex: {e}"))?;
    if let Some(p) = pins {
        for (name, bytes, want) in [
            ("spend", &spend_bytes, &p.spend),
            ("mint", &mint_bytes, &p.mint),
            ("agg", &agg_bytes, &p.agg),
        ] {
            let got = hex::encode(hk_crypto::hash::shake256_32(
                hk_crypto::hash::DOM_VK_PIN,
                &[bytes],
            ));
            if &got != want {
                return Err(eyre!("{name} vk PIN MISMATCH (genesis {want}, {source} {got})"));
            }
        }
    }
    let spend_vk: SP1VerifyingKey =
        bincode::deserialize(&spend_bytes).map_err(|e| eyre!("spend_vk decode: {e}"))?;
    let mint_vk: SP1VerifyingKey =
        bincode::deserialize(&mint_bytes).map_err(|e| eyre!("mint_vk decode: {e}"))?;
    let agg_vk: SP1VerifyingKey =
        bincode::deserialize(&agg_bytes).map_err(|e| eyre!("agg_vk decode: {e}"))?;
    // Said once the whole check has passed, so these lines name only a set the node uses.
    if pins.is_some() {
        info!(%source, "verifying keys MATCH the genesis pins");
    } else {
        info!(%source, "genesis carries no vk pins — trust-on-fetch (devnet posture)");
    }
    info!(%source, "spend+mint+agg verifying keys loaded");
    Ok(CheckedVks { spend_bytes, mint_bytes, agg_bytes, spend_vk, mint_vk, agg_vk })
}

/// Construct the node's verifiers around a checked set: a verify-only client (R11).
pub async fn build_verifiers(keys: CheckedVks) -> crate::state::PoolVerifiers {
    let CheckedVks { spend_vk, mint_vk, agg_vk, .. } = keys;
    let spend_vk_hash = spend_vk.hash_u32();
    let mint_vk_hash = mint_vk.hash_u32();

    // R11 (v0.17.0): `.light()` — verifier machines + the pinned recursion-vk root, no
    // proving engine. `.cpu()` was ~5 min / multi-GB on the fleet for the same `verify`.
    let t0 = std::time::Instant::now();
    let client = Arc::new(ProverClient::builder().light().build().await);
    let init_ms = t0.elapsed().as_millis() as u64;
    crate::state::set_verifier_init_ms(init_ms);
    info!(
        init_ms,
        sp1_circuit = client.version(),
        rss_mib = crate::state::rss_bytes().map(|b| b >> 20),
        "verify-only SP1 client ready (R11: no proving engine in the node)"
    );

    let c = client.clone();
    let spend: VerifyFn = Box::new(move |proof_bytes, expected_public| {
        let Ok(p) = bincode::deserialize::<SP1ProofWithPublicValues>(proof_bytes) else {
            return false;
        };
        if p.public_values.as_slice() != expected_public {
            return false;
        }
        c.verify(&p, &spend_vk, None).is_ok()
    });
    let c = client.clone();
    let mint: VerifyFn = Box::new(move |proof_bytes, expected_public| {
        let Ok(p) = bincode::deserialize::<SP1ProofWithPublicValues>(proof_bytes) else {
            return false;
        };
        if p.public_values.as_slice() != expected_public {
            return false;
        }
        c.verify(&p, &mint_vk, None).is_ok()
    });
    let c = client.clone();
    let agg: crate::state::AggVerifyFn = Arc::new(move |proof_bytes, expected_digest| {
        let Ok(p) = bincode::deserialize::<SP1ProofWithPublicValues>(proof_bytes) else {
            return false;
        };
        if p.public_values.as_slice() != expected_digest {
            return false;
        }
        c.verify(&p, &agg_vk, None).is_ok()
    });

    crate::state::PoolVerifiers {
        pool: Arc::new(Sp1PoolVerifier { spend, mint }),
        agg,
        spend_vk_hash,
        mint_vk_hash,
    }
}

/// Blocking JSON POST (startup-only). K6: http AND https — the previous raw-TcpStream
/// client could not reach `https://prover.hashkinetics.org`, so K5 refused to start the
/// stock binary on exactly the instruction the join kit gave (found by the first external
/// operator, 2026-09-05).
fn http_json(base: &str, body: &Value) -> Result<Value> {
    crate::demo::post_json(base, body, 60).map_err(|e| eyre!("prover: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two public kit files of testnet-1, as the repository holds them.
    const KIT_VKS: &str = include_str!("../../../../networks/testnet-1/vks.json");
    const KIT_GENESIS: &str = include_str!("../../../../networks/testnet-1/genesis.json");

    fn kit_genesis() -> Value {
        serde_json::from_str(KIT_GENESIS).expect("the kit genesis is JSON")
    }

    fn kit_pins() -> crate::genesis::VkPins {
        serde_json::from_value(kit_genesis()["vk_pins"].clone()).expect("the kit genesis pins its proof system")
    }

    /// The same pin with its first hex digit changed.
    fn changed(pin: &str) -> String {
        let first = if pin.starts_with('0') { '1' } else { '0' };
        format!("{first}{}", &pin[1..])
    }

    fn pin_of(bytes: &[u8]) -> String {
        hex::encode(hk_crypto::hash::shake256_32(hk_crypto::hash::DOM_VK_PIN, &[bytes]))
    }

    /// The built-in set is the kit file's three strings, and each key hashes to the pin of
    /// its own name in the kit genesis and decodes as a verifying key: a change of either
    /// kit file that parts them fails here, at build time of the release.
    /// Caught mutant: pair a key with another key's pin and its `assert_eq` fails.
    #[test]
    fn the_built_in_keys_are_the_keys_the_testnet_1_genesis_pins() {
        let kit: Value = serde_json::from_str(KIT_VKS).expect("the kit vks file is JSON");
        let genesis = kit_genesis();
        let set = built_in_vks().expect("the built-in set reads as a vks file");
        for (key, built_in, pin) in [
            ("spend_vk", &set.spend_vk, "spend"),
            ("mint_vk", &set.mint_vk, "mint"),
            ("agg_vk", &set.agg_vk, "agg"),
        ] {
            assert_eq!(Some(built_in.as_str()), kit[key].as_str(), "{key}: the built-in string is the kit file's");
            let bytes = hex::decode(built_in).expect("a key is hex");
            assert_eq!(
                Some(pin_of(&bytes).as_str()),
                genesis["vk_pins"][pin].as_str(),
                "{key} hashes to the genesis pin {pin}"
            );
            assert!(bincode::deserialize::<SP1VerifyingKey>(&bytes).is_ok(), "{key} decodes as a verifying key");
        }
        // And through the node's own check, which keeps the bytes it hashed.
        let checked = match check_vk_set(&set, Some(&kit_pins()), "the built-in set") {
            Ok(checked) => checked,
            Err(e) => panic!("the built-in set passes the check under the kit genesis: {e}"),
        };
        assert_eq!(checked.spend_bytes, hex::decode(&set.spend_vk).unwrap());
        assert_eq!(checked.mint_bytes, hex::decode(&set.mint_vk).unwrap());
        assert_eq!(checked.agg_bytes, hex::decode(&set.agg_vk).unwrap());
    }

    /// A set passes the check only when every key matches the pin of its own name: one
    /// changed pin, whichever of the three, refuses the whole set and the reason names the
    /// key; two keys that changed places are refused too.
    /// Caught mutant: leave one of the three out of the pin loop and its case passes the check.
    #[test]
    fn a_set_passes_the_check_only_under_the_pins_of_its_own_keys() {
        let set = built_in_vks().unwrap();
        let reason = |set: &VkSet, pins: &crate::genesis::VkPins| match check_vk_set(set, Some(pins), "a test set") {
            Ok(_) => None,
            Err(e) => Some(e.to_string()),
        };
        assert_eq!(reason(&set, &kit_pins()), None);

        let mut pins = kit_pins();
        pins.spend = changed(&pins.spend);
        assert!(reason(&set, &pins).is_some_and(|r| r.starts_with("spend vk PIN MISMATCH")));
        let mut pins = kit_pins();
        pins.mint = changed(&pins.mint);
        assert!(reason(&set, &pins).is_some_and(|r| r.starts_with("mint vk PIN MISMATCH")));
        let mut pins = kit_pins();
        pins.agg = changed(&pins.agg);
        assert!(reason(&set, &pins).is_some_and(|r| r.starts_with("agg vk PIN MISMATCH")));

        // Each key is held to the pin of its own name.
        let swapped = VkSet { spend_vk: set.mint_vk.clone(), mint_vk: set.spend_vk.clone(), agg_vk: set.agg_vk.clone() };
        assert!(reason(&swapped, &kit_pins()).is_some_and(|r| r.starts_with("spend vk PIN MISMATCH")));

        // A string that is not hex is refused before any pin is read.
        let not_hex = VkSet { spend_vk: "not hex".into(), ..set.clone() };
        assert!(reason(&not_hex, &kit_pins()).is_some_and(|r| r.starts_with("spend_vk hex")));
    }

    /// Without pins the check has nothing to hold a set to: a set that decodes is taken as
    /// it came, and bytes that are no verifying key are still refused.
    #[test]
    fn without_pins_a_set_is_held_only_to_its_form() {
        let set = built_in_vks().unwrap();
        assert!(check_vk_set(&set, None, "a test set").is_ok());
        let no_key = VkSet { agg_vk: "00".into(), ..set };
        let refused = check_vk_set(&no_key, None, "a test set").err().expect("bytes that are no key are refused");
        assert!(refused.to_string().starts_with("agg_vk decode"), "{refused}");
    }
}
