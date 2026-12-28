//! THE P0 STORYLINE, AS A TEST. This is the demo script in executable form:
//! $50 org mandate → 3 agents (oversubscribed) → one overspends → rejected →
//! revoke kills the subtree → 1,000 paid API calls settle through one PayWord word →
//! replay + tampered signatures rejected → two nodes replaying the same blocks reach
//! the identical state commitment (the determinism consensus needs).

use crate::tx::{signing_digest, SignedTx, Tx};
use crate::{Genesis, GenesisAccount, GenesisFee, State};
use hk_crypto::hash::{shake256_32, DOM_ACCOUNT_ID};
use hk_crypto::lamport;
use hk_crypto::payword::PaywordChain;
use hk_primitives::{Amount, H256};

fn h(b: u8) -> H256 {
    H256([b; 32])
}

/// Test-side wallet: derives the whole L-ratchet chain from a seed.
/// NOTE (Lamport hygiene): if a tx is REJECTED on-chain, the wallet must roll back
/// its local nonce to retry — re-signing a DIFFERENT payload at the same index leaks
/// additional OTS chunks. Acceptable on devnet, forbidden in production wallets
/// (production keys are XMSS/LMS multi-use anyway).
struct Keychain {
    id: H256,
    seed: Vec<u8>,
    next_nonce: u64,
}

impl Keychain {
    fn new(name: &[u8]) -> Self {
        Self {
            id: H256(shake256_32(DOM_ACCOUNT_ID, &[name])),
            seed: name.to_vec(),
            next_nonce: 0,
        }
    }
    fn commit_at(&self, nonce: u64) -> H256 {
        let (_, pk) = lamport::keygen(&self.seed, nonce);
        H256(lamport::pk_commit(&pk))
    }
    fn genesis(&self) -> GenesisAccount {
        GenesisAccount { id: self.id, auth_commit: self.commit_at(0) }
    }
    fn sign(&mut self, payload: Tx) -> SignedTx {
        let nonce = self.next_nonce;
        let (sk, pk) = lamport::keygen(&self.seed, nonce);
        let next_auth = self.commit_at(nonce + 1);
        let digest = signing_digest(&payload, &self.id, nonce, &next_auth).unwrap();
        let sig = lamport::sign(&sk, &digest);
        self.next_nonce += 1;
        SignedTx { sender: self.id, nonce, payload, next_auth, lamport_pk: pk, sig }
    }
    /// Local rollback after an on-chain rejection.
    fn rollback(&mut self) {
        self.next_nonce -= 1;
    }
}

#[test]
fn p0_demo_storyline() {
    const M: Amount = 1_000_000; // $1 in micro-units
    let usd = h(9);
    let mut org = Keychain::new(b"org");
    let mut a = Keychain::new(b"agent-a");
    let mut b = Keychain::new(b"agent-b");
    let mut c = Keychain::new(b"agent-c");
    let mut merchant = Keychain::new(b"merchant");

    let genesis = Genesis {
        time: 1_000,
        accounts: vec![org.genesis(), a.genesis(), b.genesis(), c.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usd, 50 * M)], fee: None, assets: vec![]
    };
    let mut st = State::from_genesis(&genesis).unwrap();

    let (m0, ma, mb, mc) = (h(0xA0), h(0xA1), h(0xA2), h(0xA3));
    let expiry = 1_000_000u64;

    // ---- Block 1: org builds the tree. Kids oversubscribe: 20+25+20 = 65 > 50 root.
    let mk = |id, parent, holder, buffer_max, per_tx, initial, tier| Tx::MandateCreate {
        id,
        parent,
        holder,
        asset: usd,
        rate_per_sec: 0,
        buffer_max,
        per_tx_max: per_tx,
        initial_buffer: initial,
        expiry,
        tier,
    };
    let txs1 = vec![
        org.sign(mk(m0, None, org.id, 50 * M, 50 * M, 50 * M, 2)),
        org.sign(mk(ma, Some(m0), a.id, 20 * M, 20 * M, 20 * M, 0)),
        org.sign(mk(mb, Some(m0), b.id, 25 * M, 20 * M, 25 * M, 0)),
        org.sign(mk(mc, Some(m0), c.id, 20 * M, 20 * M, 20 * M, 0)),
    ];
    let r1 = st.apply_block(1, 1_010, &txs1).unwrap();
    assert!(r1.iter().all(|r| r.result.is_ok()), "{r1:?}");

    // ---- Block 2: A pays 20, B pays 20, C tries 20 → root envelope has only 10 left.
    let txs2 = vec![
        a.sign(Tx::MandateSpend { leaf: ma, to: merchant.id, amount: 20 * M }),
        b.sign(Tx::MandateSpend { leaf: mb, to: merchant.id, amount: 20 * M }),
        c.sign(Tx::MandateSpend { leaf: mc, to: merchant.id, amount: 20 * M }),
    ];
    let r2 = st.apply_block(2, 1_020, &txs2).unwrap();
    assert!(r2[0].result.is_ok());
    assert!(r2[1].result.is_ok());
    let overspend_err = r2[2].result.as_ref().unwrap_err();
    assert!(overspend_err.contains("insufficient buffer at depth 1"), "got: {overspend_err}");
    c.rollback(); // wallet-side: rejected tx didn't consume the on-chain nonce
    assert_eq!(st.balance(&org.id, &usd), 10 * M);
    assert_eq!(st.balance(&merchant.id, &usd), 40 * M);

    // ---- Block 3: revoke C's mandate; B opens a 1,000-call PayWord channel; merchant
    //      settles all 1,000 calls with ONE 32-byte word; C tries again → revoked.
    let chain = PaywordChain::mint(b"payword-seed", b"demo-session", 1_000);
    let tip = H256(chain.tip());
    let ch_id = State::derive_channel_id(&b.id, &merchant.id, &tip, 1); // b's on-chain nonce is 1
    let txs3 = vec![
        org.sign(Tx::MandateRevoke { target: mc }),
        b.sign(Tx::ChannelOpen {
            id: ch_id,
            mandate: mb,
            payee: merchant.id,
            asset: usd,
            tip,
            unit_price: 5_000,      // half a cent per call
            max_steps: 1_000,       // escrow = 5_000 × 1_000 = 5M = B's remaining buffer
            expiry: 900_000,
        }),
        merchant.sign(Tx::ChannelSettle { id: ch_id, word: H256(chain.pay(1_000).unwrap()), step: 1_000 }),
        c.sign(Tx::MandateSpend { leaf: mc, to: merchant.id, amount: M }),
    ];
    let r3 = st.apply_block(3, 1_030, &txs3).unwrap();
    assert!(r3[0].result.is_ok(), "{:?}", r3[0]);
    assert!(r3[1].result.is_ok(), "{:?}", r3[1]);
    assert!(r3[2].result.is_ok(), "{:?}", r3[2]);
    let revoked_err = r3[3].result.as_ref().unwrap_err();
    assert!(revoked_err.contains("revoked at depth 0"), "got: {revoked_err}");
    c.rollback();

    let ch = st.channels.get(&ch_id).unwrap();
    assert_eq!(ch.escrow_remaining, 0);
    assert_eq!(ch.state.highest_step_settled, 1_000);
    assert_eq!(st.balance(&org.id, &usd), 5 * M); // 50 − 20 − 20 − 5 escrow
    assert_eq!(st.balance(&merchant.id, &usd), 45 * M); // 20 + 20 + 5 settled

    // ---- Block 4: replay and forgery are rejected.
    let mut tampered = org.sign(Tx::Transfer { to: a.id, asset: usd, amount: M });
    tampered.sig[100] ^= 1;
    let txs4 = vec![
        txs2[0].clone(), // replay A's already-executed spend
        tampered,
    ];
    let r4 = st.apply_block(4, 1_040, &txs4).unwrap();
    let replay_err = r4[0].result.as_ref().unwrap_err();
    assert!(replay_err.contains("bad nonce"), "got: {replay_err}");
    let forge_err = r4[1].result.as_ref().unwrap_err();
    assert!(forge_err.contains("bad signature"), "got: {forge_err}");
    org.rollback();

    // ---- Determinism: a second node replaying the same blocks reaches the SAME
    //      commitment — this is the property consensus certifies.
    let mut st2 = State::from_genesis(&genesis).unwrap();
    st2.apply_block(1, 1_010, &txs1).unwrap();
    st2.apply_block(2, 1_020, &txs2).unwrap();
    st2.apply_block(3, 1_030, &txs3).unwrap();
    st2.apply_block(4, 1_040, &txs4).unwrap();
    assert_eq!(st.state_commitment(), st2.state_commitment());
}

#[test]
fn channel_refund_after_expiry() {
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut org = Keychain::new(b"org2");
    let mut merchant = Keychain::new(b"merchant2");
    let genesis = Genesis {
        time: 100,
        accounts: vec![org.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usd, 10 * M)], fee: None, assets: vec![]
    };
    let mut st = State::from_genesis(&genesis).unwrap();

    let m0 = h(0xB0);
    let chain = PaywordChain::mint(b"s", b"ctx", 100);
    let tip = H256(chain.tip());

    // org holds the root mandate itself and opens a channel under it (nonce 1).
    let ch_id = State::derive_channel_id(&org.id, &merchant.id, &tip, 1);
    let txs = vec![
        org.sign(Tx::MandateCreate {
            id: m0, parent: None, holder: org.id, asset: usd, rate_per_sec: 0,
            buffer_max: 10 * M, per_tx_max: 10 * M, initial_buffer: 10 * M, expiry: 10_000, tier: 2,
        }),
        org.sign(Tx::ChannelOpen {
            id: ch_id, mandate: m0, payee: merchant.id, asset: usd, tip,
            unit_price: 10_000, max_steps: 100, expiry: 500, // escrow 1M
        }),
        merchant.sign(Tx::ChannelSettle { id: ch_id, word: H256(chain.pay(40).unwrap()), step: 40 }),
    ];
    let r = st.apply_block(1, 110, &txs).unwrap();
    assert!(r.iter().all(|x| x.result.is_ok()), "{r:?}");

    // Refund before expiry fails; after expiry returns the remaining 60 steps' escrow.
    let refund_early = vec![org.sign(Tx::ChannelRefund { id: ch_id })];
    let r_early = st.apply_block(2, 200, &refund_early).unwrap();
    assert!(r_early[0].result.as_ref().unwrap_err().contains("not yet expired"));
    org.rollback();

    let refund_late = vec![org.sign(Tx::ChannelRefund { id: ch_id })];
    let r_late = st.apply_block(3, 600, &refund_late).unwrap();
    assert!(r_late[0].result.is_ok(), "{:?}", r_late[0]);
    assert_eq!(st.balance(&org.id, &usd), 9 * M + 600_000); // 10M − 1M escrow + 0.6M refund
    assert_eq!(st.balance(&merchant.id, &usd), 400_000); // 40 × 10_000

    // Settle after refund is rejected.
    let late_settle = vec![merchant.sign(Tx::ChannelSettle { id: ch_id, word: H256(chain.pay(50).unwrap()), step: 50 })];
    let r_settle = st.apply_block(4, 700, &late_settle).unwrap();
    assert!(r_settle[0].result.as_ref().unwrap_err().contains("refunded"));
}

#[test]
fn attenuation_enforced_at_creation() {
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut org = Keychain::new(b"org3");
    let genesis = Genesis { time: 100, accounts: vec![org.genesis()], alloc: vec![(org.id, usd, M)], fee: None, assets: vec![] };
    let mut st = State::from_genesis(&genesis).unwrap();
    let (m0, bad) = (h(0xC0), h(0xC1));
    let txs = vec![
        org.sign(Tx::MandateCreate {
            id: m0, parent: None, holder: org.id, asset: usd, rate_per_sec: 0,
            buffer_max: M, per_tx_max: M, initial_buffer: M, expiry: 1_000, tier: 2,
        }),
        // Child tries to OUTLIVE the parent — must be rejected (Biscuit-style narrowing).
        org.sign(Tx::MandateCreate {
            id: bad, parent: Some(m0), holder: org.id, asset: usd, rate_per_sec: 0,
            buffer_max: M, per_tx_max: M, initial_buffer: 0, expiry: 2_000, tier: 0,
        }),
    ];
    let r = st.apply_block(1, 110, &txs).unwrap();
    assert!(r[0].result.is_ok());
    assert!(r[1].result.as_ref().unwrap_err().contains("attenuation"), "{:?}", r[1]);
}

// ---- P2.0: the shielded pool ----

use crate::pool::{full_tree_path, ProofVerifier};
use hk_spend_circuit as circuit;
use std::sync::Arc;

/// Test verifier: the "proof" is the JSON of the public statement the WALLET computed.
/// Verifying = the chain's independently derived expectation matches the wallet's — which
/// exercises the entire binding rule (anchor, nullifier, out_commitment, fee, tx_binding).
/// WS2 swaps this for the real SP1 STARK verifier; the state machine is identical.
struct JsonEchoVerifier;

impl ProofVerifier for JsonEchoVerifier {
    fn verify_spend(&self, proof: &[u8], expected: &circuit::SpendPublic) -> bool {
        serde_json::from_slice::<circuit::SpendPublic>(proof).map(|p| p == *expected).unwrap_or(false)
    }
    fn verify_mint(&self, proof: &[u8], expected: &circuit::MintPublic) -> bool {
        serde_json::from_slice::<circuit::MintPublic>(proof).map(|p| p == *expected).unwrap_or(false)
    }
}

/// P2.3: a PROOF-LESS pool tx is accepted iff the block's aggregation coverage contains
/// its (kind, expected-publics) key — installed by the node only after the batch's
/// aggregate STARK verified. Coverage expires with the block.
#[test]
fn aggregated_coverage_accepts_proofless_txs() {
    use crate::pool::cover_key;
    use hk_spend_circuit::agg::KIND_MINT;

    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut org = Keychain::new(b"org-agg");
    let genesis = Genesis {
        time: 100,
        accounts: vec![org.genesis()],
        alloc: vec![(org.id, usd, 10 * M)], fee: None, assets: vec![]
    };
    let mut st = State::from_genesis(&genesis).unwrap(); // verifier = RejectAll

    let master: &[u8] = b"agg-note-master";
    let owner = circuit::address_tag(&circuit::spend_root(master, 2), &circuit::derive_nk(master));
    let note = circuit::Note { value: (5 * M) as u64, owner, rho: [0x91; 32], rcm: [0x92; 32] };
    let cm = circuit::commit_note(&note);
    let mint_tx = Tx::MintToPool {
        asset: usd,
        value: 5 * M,
        commitment: H256(cm),
        proof: Vec::new(), // PROOF-LESS — rides the aggregate
        stealth_ct: Vec::new(),
    };

    // Without coverage: refused (RejectAll + empty coverage — the secure default).
    let b1 = vec![org.sign(mint_tx.clone())];
    let r1 = st.apply_block(1, 110, &b1).unwrap();
    assert!(r1[0].result.as_ref().unwrap_err().contains("proof rejected"), "{:?}", r1[0]);
    org.rollback();

    // The node verified the batch aggregate → installs coverage → the SAME tx applies.
    let expected = crate::expected_mint_public(&H256(cm), 5 * M);
    let pb = bincode::serialize(&expected).unwrap();
    st.set_block_coverage([cover_key(KIND_MINT, &pb)].into_iter().collect());
    let b2 = vec![org.sign(mint_tx)];
    let r2 = st.apply_block(2, 120, &b2).unwrap();
    assert!(r2[0].result.is_ok(), "{:?}", r2[0]);
    assert_eq!(st.pool.total_shielded, 5 * M);

    // Coverage expired with block 2: a fresh proof-less mint is refused again.
    let note2 = circuit::Note { value: M as u64, owner, rho: [0x93; 32], rcm: [0x94; 32] };
    let b3 = vec![org.sign(Tx::MintToPool {
        asset: usd,
        value: M,
        commitment: H256(circuit::commit_note(&note2)),
        proof: Vec::new(),
        stealth_ct: Vec::new(),
    })];
    let r3 = st.apply_block(3, 130, &b3).unwrap();
    assert!(r3[0].result.as_ref().unwrap_err().contains("proof rejected"), "{:?}", r3[0]);
    org.rollback();
}

/// P2.4: a mandate-bound unshield clears the whole ancestor chain on the PUBLIC fee —
/// caps enforced in consensus while balances stay hidden. Overspend gets the iconic
/// receipt; the rejected note's nullifier is NOT burned.
#[test]
fn mandated_unshield_respects_the_envelope() {
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut org = Keychain::new(b"org-mand");
    let mut agent = Keychain::new(b"agent-mand");
    let merchant = Keychain::new(b"merchant-mand");
    let genesis = Genesis {
        time: 100,
        accounts: vec![org.genesis(), agent.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usd, 50 * M)], fee: None, assets: vec![]
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    st.verifier = Arc::new(JsonEchoVerifier);

    // Mandates: root ENVELOPE $15 (per-tx allowance wide, so attenuation holds), agent
    // leaf capped $20 — oversubscribed on purpose.
    let (m0, ma) = (h(0xD0), h(0xD1));
    let mk = |id, parent, holder, buffer: Amount, per_tx: Amount| Tx::MandateCreate {
        id, parent, holder, asset: usd, rate_per_sec: 0, buffer_max: buffer, per_tx_max: per_tx,
        initial_buffer: buffer, expiry: 1_000_000, tier: 0,
    };
    let b1 = vec![
        org.sign(mk(m0, None, org.id, 15 * M, 50 * M)),
        org.sign(mk(ma, Some(m0), agent.id, 20 * M, 20 * M)),
    ];
    let r1 = st.apply_block(1, 110, &b1).unwrap();
    assert!(r1.iter().all(|r| r.result.is_ok()), "{r1:?}");

    // Agent holds a $20 shielded note (minted directly for the test).
    let master: &[u8] = b"agent-note";
    let nk = circuit::derive_nk(master);
    let owner = circuit::address_tag(&circuit::spend_root(master, 2), &nk);
    let note = circuit::Note { value: (20 * M) as u64, owner, rho: [0xA1; 32], rcm: [0xA2; 32] };
    let cm = circuit::commit_note(&note);
    let mint_pub = circuit::MintPublic { commitment: cm, value: (20 * M) as u64 };
    let b2 = vec![org.sign(Tx::MintToPool {
        asset: usd, value: 20 * M, commitment: H256(cm),
        proof: serde_json::to_vec(&mint_pub).unwrap(), stealth_ct: Vec::new(),
    })];
    assert!(st.apply_block(2, 120, &b2).unwrap()[0].result.is_ok());
    let anchor = *st.pool.latest_anchor().unwrap();

    // Agent tries to unshield $16 under its $20 leaf — but the ROOT envelope is $15.
    let (siblings, _) = full_tree_path(&[cm], 0);
    let fee = 16 * M;
    let binding = circuit::tx_binding_for(&merchant.id.0, fee as u64);
    let (sig, ots_path) = circuit::spend_auth(master, 2, 0, &binding);
    let witness = circuit::SpendWitness {
        in_note: note, path: circuit::MerklePath { siblings, index: 0 }, sig, ots_path, nk,
        out_note: circuit::Note { value: (4 * M) as u64, owner, rho: [0xA3; 32], rcm: [0xA4; 32] },
        out2_note: circuit::Note { value: 0, owner: [0; 32], rho: [0xA5; 32], rcm: [0xA6; 32] },
        fee: fee as u64, tx_binding: binding,
    };
    let spend_public = circuit::run(&witness).unwrap();
    let mk_spend = |fee: Amount, public: &circuit::SpendPublic| Tx::ShieldedSpend {
        anchor: H256(anchor), nullifier: H256(public.nullifier),
        out_commitment: H256(public.out_commitment), out2_commitment: H256(public.out2_commitment),
        fee, credit: Some(merchant.id), mandate: Some(ma),
        proof: serde_json::to_vec(public).unwrap(),
        stealth_ct: Vec::new(), stealth_ct2: Vec::new(),
    };
    // Overspend: leaf allows 16, the ROOT (depth 1) has only 15 → the iconic receipt.
    let b3 = vec![agent.sign(mk_spend(fee, &spend_public))];
    let r3 = st.apply_block(3, 130, &b3).unwrap();
    let err = r3[0].result.as_ref().unwrap_err();
    assert!(err.contains("insufficient buffer at depth 1"), "got: {err}");
    agent.rollback();
    assert!(!st.pool.nullifiers.contains(&spend_public.nullifier), "nothing half-applied");

    // A $10 unshield fits every envelope — but only the HOLDER may use the mandate.
    let fee2 = 10 * M;
    let binding2 = circuit::tx_binding_for(&merchant.id.0, fee2 as u64);
    let (sig2, ots_path2) = circuit::spend_auth(master, 2, 1, &binding2);
    let witness2 = circuit::SpendWitness {
        in_note: circuit::Note { value: (20 * M) as u64, owner, rho: [0xA1; 32], rcm: [0xA2; 32] },
        path: { let (s, _) = full_tree_path(&[cm], 0); circuit::MerklePath { siblings: s, index: 0 } },
        sig: sig2, ots_path: ots_path2, nk,
        out_note: circuit::Note { value: (10 * M) as u64, owner, rho: [0xA7; 32], rcm: [0xA8; 32] },
        out2_note: circuit::Note { value: 0, owner: [0; 32], rho: [0xA9; 32], rcm: [0xAA; 32] },
        fee: fee2 as u64, tx_binding: binding2,
    };
    let public2 = circuit::run(&witness2).unwrap();
    // Wrong holder (org relays a mandate it doesn't hold) → refused.
    let b4 = vec![org.sign(mk_spend(fee2, &public2))];
    let r4 = st.apply_block(4, 140, &b4).unwrap();
    assert!(r4[0].result.as_ref().unwrap_err().contains("holder"), "{:?}", r4[0]);
    org.rollback();
    // The holder succeeds; the merchant is paid; the mandate envelope shrinks.
    let b5 = vec![agent.sign(mk_spend(fee2, &public2))];
    let r5 = st.apply_block(5, 150, &b5).unwrap();
    assert!(r5[0].result.is_ok(), "{:?}", r5[0]);
    assert_eq!(st.balance(&merchant.id, &usd), 10 * M);
    assert_eq!(st.pool.total_shielded, 10 * M);
}

/// The P2.0 storyline: secure default refuses everything → org shields $5 → spends a
/// hidden note (change stays shielded, $1 unshields to the merchant via the fee channel)
/// → double spend / unknown anchor / creditless fee all refused → two nodes replay to the
/// identical commitment, pool and all.
#[test]
fn shielded_pool_storyline() {
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut org = Keychain::new(b"org-pool");
    let mut merchant = Keychain::new(b"merchant-pool");
    let genesis = Genesis {
        time: 100,
        accounts: vec![org.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usd, 10 * M)], fee: None, assets: vec![]
    };
    let mut st = State::from_genesis(&genesis).unwrap();

    // WALLET side (v3): the org's shielded ADDRESS — spend-tree root + nullifier key.
    let master: &[u8] = b"org-shield-master";
    let nk = circuit::derive_nk(master);
    let owner = circuit::address_tag(&circuit::spend_root(master, 2), &nk);
    let note = circuit::Note { value: (5 * M) as u64, owner, rho: [0x51; 32], rcm: [0x52; 32] };
    let cm = circuit::commit_note(&note);
    let mint_public = circuit::MintPublic { commitment: cm, value: (5 * M) as u64 };
    let mint_tx = Tx::MintToPool {
        asset: usd,
        value: 5 * M,
        commitment: H256(cm),
        proof: serde_json::to_vec(&mint_public).unwrap(),
        stealth_ct: Vec::new(),
    };

    // Block 1 — SECURE DEFAULT: no verifier wired ⇒ even a well-formed mint is refused.
    let b1 = vec![org.sign(mint_tx.clone())];
    let r1 = st.apply_block(1, 110, &b1).unwrap();
    assert!(r1[0].result.as_ref().unwrap_err().contains("proof rejected"), "{:?}", r1[0]);
    org.rollback();

    // Node config: inject the verifier (WS2 injects the real SP1 one here).
    st.verifier = Arc::new(JsonEchoVerifier);

    // Block 2 — shield $5: balance drops, commitment enters the tree, ledger knows $5.
    let b2 = vec![org.sign(mint_tx.clone())];
    let r2 = st.apply_block(2, 120, &b2).unwrap();
    assert!(r2[0].result.is_ok(), "{:?}", r2[0]);
    assert_eq!(st.balance(&org.id, &usd), 5 * M);
    assert_eq!(st.pool.total_shielded, 5 * M);
    assert_eq!(st.pool.tree.next_index(), 1);
    let anchor = *st.pool.latest_anchor().unwrap();

    // WALLET side (v3): rebuild the path, authorize with spend-tree leaf 0, TWO outputs
    // (pay stays shielded as the change; $1 unshields via the fee) — run natively.
    let (siblings, root) = full_tree_path(&[cm], 0);
    assert_eq!(root, anchor, "wallet view of the tree == chain anchor");
    let fee = M; // the unshielded part, paid transparently to the merchant
    let out_note = circuit::Note {
        value: (4 * M) as u64,
        owner, // change back to our own address
        rho: [0x61; 32],
        rcm: [0x62; 32],
    };
    let out2_note = circuit::Note { value: 0, owner: [0x0F; 32], rho: [0x71; 32], rcm: [0x72; 32] };
    let binding = circuit::tx_binding_for(&merchant.id.0, fee as u64);
    let (sig, ots_path) = circuit::spend_auth(master, 2, 0, &binding);
    let witness = circuit::SpendWitness {
        in_note: note,
        path: circuit::MerklePath { siblings, index: 0 },
        sig,
        ots_path,
        nk,
        out_note,
        out2_note,
        fee: fee as u64,
        tx_binding: binding,
    };
    let spend_public = circuit::run(&witness).expect("wallet witness satisfies the statement");
    assert_eq!(spend_public.merkle_root, anchor);
    let spend_tx = Tx::ShieldedSpend {
        anchor: H256(anchor),
        nullifier: H256(spend_public.nullifier),
        out_commitment: H256(spend_public.out_commitment),
        out2_commitment: H256(spend_public.out2_commitment),
        fee,
        credit: Some(merchant.id),
        mandate: None,
        proof: serde_json::to_vec(&spend_public).unwrap(),
        stealth_ct: Vec::new(),
        stealth_ct2: Vec::new(),
    };

    // Block 3 — the spend: nullifier burned, change admitted, $1 unshielded to merchant.
    let b3 = vec![merchant.sign(spend_tx.clone())]; // merchant RELAYS; the proof authorizes
    let r3 = st.apply_block(3, 130, &b3).unwrap();
    assert!(r3[0].result.is_ok(), "{:?}", r3[0]);
    assert_eq!(st.balance(&merchant.id, &usd), M);
    assert_eq!(st.pool.total_shielded, 4 * M);
    assert!(st.pool.nullifiers.contains(&spend_public.nullifier));
    assert_eq!(st.pool.tree.next_index(), 3, "mint + two spend outputs");

    // Block 4 — double spend: same nullifier again → refused by consensus.
    let b4 = vec![merchant.sign(spend_tx.clone())];
    let r4 = st.apply_block(4, 140, &b4).unwrap();
    assert!(r4[0].result.as_ref().unwrap_err().contains("double spend"), "{:?}", r4[0]);
    merchant.rollback();

    // Block 5 — an anchor the chain never had, and a fee with nobody to pay: both refused.
    let b5 = vec![
        org.sign(Tx::ShieldedSpend {
            anchor: h(0xEE),
            nullifier: h(0xE1),
            out_commitment: h(0xE2),
            out2_commitment: h(0xE5),
            fee: 0,
            credit: None,
            mandate: None,
            proof: serde_json::to_vec(&spend_public).unwrap(),
            stealth_ct: Vec::new(),
            stealth_ct2: Vec::new(),
        }),
        merchant.sign(Tx::ShieldedSpend {
            anchor: H256(*st.pool.latest_anchor().unwrap()),
            nullifier: h(0xE3),
            out_commitment: h(0xE4),
            out2_commitment: h(0xE6),
            fee: M,
            credit: None,
            mandate: None,
            proof: serde_json::to_vec(&spend_public).unwrap(),
            stealth_ct: Vec::new(),
            stealth_ct2: Vec::new(),
        }),
    ];
    let r5 = st.apply_block(5, 150, &b5).unwrap();
    assert!(r5[0].result.as_ref().unwrap_err().contains("unknown pool anchor"), "{:?}", r5[0]);
    assert!(r5[1].result.as_ref().unwrap_err().contains("requires a credit account"), "{:?}", r5[1]);
    org.rollback();
    merchant.rollback();

    // Determinism: a second node with the same verifier SCHEDULE replays every block to
    // the identical commitment — pool root, anchors, nullifiers, ledger and all.
    let mut st2 = State::from_genesis(&genesis).unwrap();
    st2.apply_block(1, 110, &b1).unwrap();
    st2.verifier = Arc::new(JsonEchoVerifier);
    st2.apply_block(2, 120, &b2).unwrap();
    st2.apply_block(3, 130, &b3).unwrap();
    st2.apply_block(4, 140, &b4).unwrap();
    st2.apply_block(5, 150, &b5).unwrap();
    assert_eq!(st.state_commitment(), st2.state_commitment());
}

/// P3.0 / WS-B KEYSTONE: snapshot → bincode → restore reaches the IDENTICAL state
/// commitment, and the restored machine keeps running identically — including the
/// pool frontier (which the commitment does NOT cover: index+root only, so this test
/// is what proves a snapshot carries enough to keep appending correctly).
#[test]
fn snapshot_roundtrip_identical_commitment_and_keeps_running() {
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut org = Keychain::new(b"snap-org");
    let mut a = Keychain::new(b"snap-agent");
    let mut merchant = Keychain::new(b"snap-merchant");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![org.genesis(), a.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usd, 50 * M)], fee: None, assets: vec![]
    };
    let mut st = State::from_genesis(&genesis).unwrap();

    // A real storyline so every module has content: mandates + a spend + a channel.
    let (m0, ma) = (h(0xF0), h(0xF1));
    let chain = PaywordChain::mint(b"snap-seed", b"snap-session", 100);
    let tip = H256(chain.tip());
    let txs1 = vec![
        org.sign(Tx::MandateCreate {
            id: m0, parent: None, holder: org.id, asset: usd, rate_per_sec: 0,
            buffer_max: 50 * M, per_tx_max: 50 * M, initial_buffer: 50 * M,
            expiry: 1_000_000, tier: 2,
        }),
        org.sign(Tx::MandateCreate {
            id: ma, parent: Some(m0), holder: a.id, asset: usd, rate_per_sec: 0,
            buffer_max: 20 * M, per_tx_max: 20 * M, initial_buffer: 20 * M,
            expiry: 1_000_000, tier: 0,
        }),
    ];
    assert!(st.apply_block(1, 1_010, &txs1).unwrap().iter().all(|r| r.result.is_ok()));
    let ch_id = State::derive_channel_id(&a.id, &merchant.id, &tip, 0);
    let txs2 = vec![
        a.sign(Tx::ChannelOpen {
            id: ch_id, mandate: ma, payee: merchant.id, asset: usd, tip,
            unit_price: 5_000, max_steps: 100, expiry: 900_000,
        }),
        merchant.sign(Tx::ChannelSettle { id: ch_id, word: H256(chain.pay(40).unwrap()), step: 40 }),
    ];
    assert!(st.apply_block(2, 1_020, &txs2).unwrap().iter().all(|r| r.result.is_ok()));

    // Pool content without proof machinery: the fields are consensus state; poke them
    // the way applied mints/spends would (frontier appends, nullifier, ledger, anchor).
    st.pool.tree.append([0xC1; 32]).unwrap();
    st.pool.tree.append([0xC2; 32]).unwrap();
    st.pool.tree.append([0xC3; 32]).unwrap();
    st.pool.nullifiers.insert([0xD1; 32]);
    st.pool.total_shielded = 777;
    st.pool.seal_anchor();

    // Snapshot → bytes → restore.
    let bytes = bincode::serialize(&st.to_snapshot()).expect("snapshot serializes");
    let snap: crate::StateSnapshot = bincode::deserialize(&bytes).expect("snapshot deserializes");
    let mut st2 = State::from_snapshot(snap);
    assert_eq!(st.state_commitment(), st2.state_commitment(), "restore == original C(Σ)");

    // Frontier + recomputed empty ladder must keep producing the SAME roots.
    st.pool.tree.append([0xC4; 32]).unwrap();
    st2.pool.tree.append([0xC4; 32]).unwrap();
    assert_eq!(st.pool.tree.root(), st2.pool.tree.root(), "restored frontier keeps appending");
    st.pool.seal_anchor();
    st2.pool.seal_anchor();

    // And the whole machine keeps running identically on the next block.
    let txs3 = vec![merchant.sign(Tx::Transfer { to: a.id, asset: usd, amount: 3_000 })];
    st.apply_block(3, 1_030, &txs3).unwrap();
    st2.apply_block(3, 1_030, &txs3).unwrap();
    assert_eq!(st.state_commitment(), st2.state_commitment(), "replays stay in lockstep");
}

/// U1 — THE FAUCET FLOW, AS A TEST: a funded account creates + funds a brand-new
/// runtime account (id derived from its auth commitment), and the newcomer can spend
/// immediately with its own L-ratchet. Squat, duplicate, and overdraft all refuse
/// without moving money.
#[test]
fn u1_runtime_account_creation_faucet_flow() {
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut faucet = Keychain::new(b"faucet-treasury");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![faucet.genesis()],
        alloc: vec![(faucet.id, usd, 100 * M)], fee: None, assets: vec![]
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    let bal = |st: &State, id: H256| st.balances.get(&(id, usd)).copied().unwrap_or(0);

    // The newcomer generates keys FIRST; the id derives from the auth commitment.
    let mut alice = Keychain::new(b"alice-fresh-entropy");
    let alice_auth0 = alice.commit_at(0);
    let alice_id = H256(shake256_32(DOM_ACCOUNT_ID, &[&alice_auth0.0]));
    alice.id = alice_id; // envelopes must be sent as the DERIVED id

    // 1) Squat attempt: id ≠ H(auth_commit) → refused, faucet not debited.
    let squat = faucet.sign(Tx::AccountCreate {
        id: h(0xAA),
        auth_commit: alice_auth0,
        asset: usd,
        amount: 5 * M,
    });
    let r = st.apply_block(1, 1_010, &[squat]).unwrap();
    assert!(r[0].result.is_err(), "squatted id must refuse");
    assert_eq!(bal(&st, faucet.id), 100 * M, "failed create must not debit");
    faucet.rollback();

    // 2) The real create + fund.
    let create = faucet.sign(Tx::AccountCreate {
        id: alice_id,
        auth_commit: alice_auth0,
        asset: usd,
        amount: 5 * M,
    });
    let r = st.apply_block(2, 1_020, &[create]).unwrap();
    assert!(r[0].result.is_ok(), "{:?}", r[0].result);
    assert_eq!(bal(&st, alice_id), 5 * M);
    assert_eq!(bal(&st, faucet.id), 95 * M);

    // 3) Duplicate create of the same id → refused, no double-debit.
    let dup = faucet.sign(Tx::AccountCreate {
        id: alice_id,
        auth_commit: alice_auth0,
        asset: usd,
        amount: 5 * M,
    });
    let r = st.apply_block(3, 1_030, &[dup]).unwrap();
    assert!(r[0].result.is_err(), "duplicate id must refuse");
    assert_eq!(bal(&st, faucet.id), 95 * M);
    faucet.rollback();

    // 4) The newcomer spends immediately — her ratchet starts at nonce 0.
    let pay = alice.sign(Tx::Transfer { to: faucet.id, asset: usd, amount: 2 * M });
    let r = st.apply_block(4, 1_040, &[pay]).unwrap();
    assert!(r[0].result.is_ok(), "{:?}", r[0].result);
    assert_eq!(bal(&st, alice_id), 3 * M);
    assert_eq!(bal(&st, faucet.id), 97 * M);

    // 5) Unfunded creation (amount = 0) is legal — account exists, balance zero.
    let mut bob = Keychain::new(b"bob-fresh-entropy");
    let bob_auth0 = bob.commit_at(0);
    let bob_id = H256(shake256_32(DOM_ACCOUNT_ID, &[&bob_auth0.0]));
    bob.id = bob_id;
    let create0 = faucet.sign(Tx::AccountCreate {
        id: bob_id,
        auth_commit: bob_auth0,
        asset: usd,
        amount: 0,
    });
    let r = st.apply_block(5, 1_050, &[create0]).unwrap();
    assert!(r[0].result.is_ok(), "{:?}", r[0].result);
    assert_eq!(bal(&st, bob_id), 0);
}

#[test]
fn u4_flat_protocol_fee_burn_refund_and_activation() {
    const M: Amount = 1_000_000;
    let usd = h(9); // == FEE_ASSET
    let mut org = Keychain::new(b"u4-org");
    let mut bob = Keychain::new(b"u4-bob");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![org.genesis(), bob.genesis()],
        alloc: vec![(org.id, usd, 10 * M), (bob.id, usd, 150)], fee: None, assets: vec![]
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    st.fee_micro = 100;
    st.fee_from = 3; // activation boundary: heights 1–2 are free
    let bal = |st: &State, id: H256| st.balances.get(&(id, usd)).copied().unwrap_or(0);
    let pre_fee_commitment_is_v11_shaped = st.fees_burned == 0;
    assert!(pre_fee_commitment_is_v11_shaped);

    // 1) PRE-ACTIVATION: a transfer at height 1 pays no fee.
    let t = org.sign(Tx::Transfer { to: bob.id, asset: usd, amount: 1 * M });
    let r = st.apply_block(1, 1_010, &[t]).unwrap();
    assert!(r[0].result.is_ok());
    assert_eq!(bal(&st, org.id), 9 * M, "no fee before activation");
    assert_eq!(st.fees_burned, 0);

    // 2) Empty block crosses the boundary.
    st.apply_block(2, 1_020, &[]).unwrap();

    // 3) POST-ACTIVATION: fee charged and BURNED on success.
    let t = org.sign(Tx::Transfer { to: bob.id, asset: usd, amount: 1 * M });
    let r = st.apply_block(3, 1_030, &[t]).unwrap();
    assert!(r[0].result.is_ok());
    assert_eq!(bal(&st, org.id), 8 * M - 100, "amount + fee left the sender");
    assert_eq!(st.fees_burned, 100);
    let c_after_burn = st.state_commitment();

    // 4) REFUSAL REFUNDS: an overdraft refuses and the fee comes back.
    let before = bal(&st, org.id);
    let t = org.sign(Tx::Transfer { to: bob.id, asset: usd, amount: 100 * M });
    let r = st.apply_block(4, 1_040, &[t]).unwrap();
    assert!(r[0].result.is_err(), "overdraft must refuse");
    assert_eq!(bal(&st, org.id), before, "refused tx must not cost the fee");
    assert_eq!(st.fees_burned, 100, "no burn on refusal");
    org.rollback();

    // 5) The tx's own spend sees the post-fee balance: a full-balance sweep refuses.
    let sweep = org.sign(Tx::Transfer { to: bob.id, asset: usd, amount: before });
    let r = st.apply_block(5, 1_050, &[sweep]).unwrap();
    assert!(r[0].result.is_err(), "full-balance sweep can no longer pay amount+fee");
    assert_eq!(bal(&st, org.id), before);
    org.rollback();

    // 6) Too poor for the fee itself → InsufficientFee (bob holds 150 + 2M received).
    //    Drain bob down first so only 50 micro remain.
    let drain = bob.sign(Tx::Transfer { to: org.id, asset: usd, amount: 2 * M });
    let r = st.apply_block(6, 1_060, &[drain]).unwrap();
    assert!(r[0].result.is_ok());
    assert_eq!(bal(&st, bob.id), 150 - 100, "bob paid the fee on his drain tx");
    let broke = bob.sign(Tx::Transfer { to: org.id, asset: usd, amount: 1 });
    let r = st.apply_block(7, 1_070, &[broke]).unwrap();
    let msg = r[0].result.clone().unwrap_err();
    assert!(msg.contains("protocol fee"), "expected the fee refusal, got: {msg}");
    bob.rollback();

    // 7) Snapshot v2 roundtrip preserves the burn counter AND the commitment.
    let snap = st.to_snapshot();
    let back = State::from_snapshot(snap);
    assert_eq!(back.fees_burned, st.fees_burned);
    assert_eq!(back.state_commitment(), st.state_commitment());
    // Fee CONFIG is deliberately not snapshotted — the node re-injects it.
    assert_eq!(back.fee_from, u64::MAX);
    let _ = c_after_burn;
}

#[test]
fn u4b_genesis_bound_fee_policy_applies_from_block_one() {
    const M: Amount = 1_000_000;
    let usd = h(9); // == FEE_ASSET
    let mut org = Keychain::new(b"u4b-org");
    let bob = Keychain::new(b"u4b-bob");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![org.genesis(), bob.genesis()],
        alloc: vec![(org.id, usd, 10 * M)],
        fee: Some(GenesisFee { micro: 100, from_height: 1, asset: None }),
        assets: vec![],
    };
    let st0 = State::from_genesis(&genesis).unwrap();
    assert_eq!((st0.fee_micro, st0.fee_from), (100, 1), "genesis pins the policy");
    // The pinned policy is NOT part of C(Σ) at genesis (fees_burned is still 0), so a
    // genesis with a fee field and one without agree on the empty chain's commitment —
    // policy lives in the genesis DIGEST (the chain id), the state hashes outcomes.
    let plain = State::from_genesis(&Genesis { fee: None, ..genesis.clone() }).unwrap();
    assert_eq!(st0.state_commitment(), plain.state_commitment());

    let mut st = st0;
    let bal = |st: &State, id: H256| st.balances.get(&(id, usd)).copied().unwrap_or(0);
    let t = org.sign(Tx::Transfer { to: bob.id, asset: usd, amount: 1 * M });
    let r = st.apply_block(1, 1_010, &[t]).unwrap();
    assert!(r[0].result.is_ok(), "{:?}", r[0].result);
    assert_eq!(bal(&st, org.id), 9 * M - 100, "fee charged on the very first block");
    assert_eq!(st.fees_burned, 100);

    // JSON round-trip keeps the field; a genesis without it deserializes to None.
    let js = serde_json::to_string(&genesis).unwrap();
    assert!(js.contains("\"fee\""));
    let back: Genesis = serde_json::from_str(&js).unwrap();
    assert_eq!(back.fee, genesis.fee);
    let legacy: Genesis = serde_json::from_str(r#"{"time":1,"accounts":[],"alloc":[]}"#).unwrap();
    assert!(legacy.fee.is_none(), "pre-v0.13 genesis files still parse");
    assert!(!serde_json::to_string(&legacy).unwrap().contains("fee"), "None is not serialized");
}

// ---------------------------------------------------------------------------------
// X1 — issued assets (docs/X1-ISSUED-ASSETS.md)
// ---------------------------------------------------------------------------------

fn x1_policy(flags: &str) -> crate::assets::AssetPolicy {
    crate::assets::AssetPolicy::from_flags(flags).unwrap()
}

/// Apply one tx as its own block; return the receipt string ("ok" or the error).
fn x1_apply(st: &mut State, h: u64, tx: SignedTx) -> Result<Vec<crate::Event>, String> {
    let r = st.apply_block(h, 1_000 + h, &[tx]).unwrap();
    r.into_iter().next().unwrap().result
}

fn x1_held_equals_issued(st: &State, asset: &H256) {
    let (held, issued) = st.asset_conservation(asset).expect("registered");
    assert_eq!(held, issued, "I5' conservation: held {held} != issued {issued}");
}

#[test]
fn x1_register_mint_freeze_pause_burn_storyline() {
    use crate::assets::derive_asset_id;
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut issuer = Keychain::new(b"x1-issuer");
    let mut alice = Keychain::new(b"x1-alice");
    let mut bob = Keychain::new(b"x1-bob");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![issuer.genesis(), alice.genesis(), bob.genesis()],
        alloc: vec![(issuer.id, usd, 10 * M), (alice.id, usd, 10 * M), (bob.id, usd, 10 * M)],
        fee: Some(GenesisFee { micro: 100, from_height: 1, asset: None }),
        assets: vec![],
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    let c0 = st.state_commitment();
    let usdc = derive_asset_id(&issuer.id, "USDC.t");
    let mut height = 0u64;
    let mut next = || { height += 1; height };

    // 1) Squat: an id that is not H(sender, symbol) → refused; a stranger cannot claim it either.
    let squat = issuer.sign(Tx::AssetRegister { asset: h(0xC0), symbol: "USDC.t".into(), decimals: 6, policy: x1_policy("mfps") });
    let r = x1_apply(&mut st, next(), squat);
    assert!(r.unwrap_err().contains("asset id does not match"));
    issuer.rollback();
    let steal = alice.sign(Tx::AssetRegister { asset: usdc, symbol: "USDC.t".into(), decimals: 6, policy: x1_policy("mfps") });
    assert!(x1_apply(&mut st, next(), steal).unwrap_err().contains("asset id does not match"));
    alice.rollback();
    assert_ne!(st.state_commitment(), c0, "height moved — but the registry is still empty");
    assert!(st.assets.is_empty());

    // 2) The real registration: freezable, pausable, mintable, pool-eligible.
    let reg = issuer.sign(Tx::AssetRegister { asset: usdc, symbol: "USDC.t".into(), decimals: 6, policy: x1_policy("mfps") });
    let ev = x1_apply(&mut st, next(), reg).unwrap();
    assert!(matches!(ev[0], crate::Event::AssetRegistered { asset, .. } if asset == usdc));
    let dup = issuer.sign(Tx::AssetRegister { asset: usdc, symbol: "USDC.t".into(), decimals: 6, policy: x1_policy("m") });
    assert!(x1_apply(&mut st, next(), dup).unwrap_err().contains("already registered"));
    issuer.rollback();
    let bad_sym = issuer.sign(Tx::AssetRegister { asset: derive_asset_id(&issuer.id, "1bad"), symbol: "1bad".into(), decimals: 6, policy: x1_policy("m") });
    assert!(x1_apply(&mut st, next(), bad_sym).unwrap_err().contains("bad asset symbol"));
    issuer.rollback();

    // 3) Mint: issuer only, mintable only, to a frozen account never.
    let not_issuer = alice.sign(Tx::AssetMint { asset: usdc, to: alice.id, amount: 5 * M });
    assert!(x1_apply(&mut st, next(), not_issuer).unwrap_err().contains("not the asset's issuer"));
    alice.rollback();
    let mint = issuer.sign(Tx::AssetMint { asset: usdc, to: alice.id, amount: 5 * M });
    assert!(x1_apply(&mut st, next(), mint).is_ok());
    assert_eq!(st.balance(&alice.id, &usdc), 5 * M);
    assert_eq!(st.assets[&usdc].supply, 5 * M);
    x1_held_equals_issued(&st, &usdc);

    // 4) Transfer works; freeze bob → neither direction moves; unfreeze → moves again.
    let pay = alice.sign(Tx::Transfer { to: bob.id, asset: usdc, amount: 2 * M });
    assert!(x1_apply(&mut st, next(), pay).is_ok());
    let freeze = issuer.sign(Tx::AssetFreeze { asset: usdc, account: bob.id, frozen: true });
    assert!(x1_apply(&mut st, next(), freeze).is_ok());
    let to_bob = alice.sign(Tx::Transfer { to: bob.id, asset: usdc, amount: M });
    assert_eq!(x1_apply(&mut st, next(), to_bob).unwrap_err(), "frozen by issuer");
    alice.rollback();
    let from_bob = bob.sign(Tx::Transfer { to: alice.id, asset: usdc, amount: M });
    assert_eq!(x1_apply(&mut st, next(), from_bob).unwrap_err(), "frozen by issuer");
    bob.rollback();
    // The native asset is unregistered: bob's USD still moves — the gate is per asset.
    let usd_ok = bob.sign(Tx::Transfer { to: alice.id, asset: usd, amount: M });
    assert!(x1_apply(&mut st, next(), usd_ok).is_ok());
    let mint_frozen = issuer.sign(Tx::AssetMint { asset: usdc, to: bob.id, amount: M });
    assert_eq!(x1_apply(&mut st, next(), mint_frozen).unwrap_err(), "frozen by issuer");
    issuer.rollback();
    let unfreeze = issuer.sign(Tx::AssetFreeze { asset: usdc, account: bob.id, frozen: false });
    assert!(x1_apply(&mut st, next(), unfreeze).is_ok());
    let from_bob = bob.sign(Tx::Transfer { to: alice.id, asset: usdc, amount: M });
    assert!(x1_apply(&mut st, next(), from_bob).is_ok());
    assert_eq!(st.balance(&bob.id, &usdc), M);
    x1_held_equals_issued(&st, &usdc);

    // 5) Pause: nothing moves, not even a mint; the issuer can still unpause.
    let pause = issuer.sign(Tx::AssetPause { asset: usdc, paused: true });
    assert!(x1_apply(&mut st, next(), pause).is_ok());
    let paused_pay = alice.sign(Tx::Transfer { to: bob.id, asset: usdc, amount: M });
    assert_eq!(x1_apply(&mut st, next(), paused_pay).unwrap_err(), "asset paused");
    alice.rollback();
    let paused_mint = issuer.sign(Tx::AssetMint { asset: usdc, to: alice.id, amount: M });
    assert_eq!(x1_apply(&mut st, next(), paused_mint).unwrap_err(), "asset paused");
    issuer.rollback();
    let paused_burn = alice.sign(Tx::AssetBurn { asset: usdc, amount: M, destination: vec![] });
    assert_eq!(x1_apply(&mut st, next(), paused_burn).unwrap_err(), "asset paused");
    alice.rollback();
    let unpause = issuer.sign(Tx::AssetPause { asset: usdc, paused: false });
    assert!(x1_apply(&mut st, next(), unpause).is_ok());

    // 6) Burn with a destination: holder-signed, supply accounting, bound on the payload.
    let long = alice.sign(Tx::AssetBurn { asset: usdc, amount: M, destination: vec![7u8; 65] });
    assert!(x1_apply(&mut st, next(), long).unwrap_err().contains("destination too long"));
    alice.rollback();
    let burn = alice.sign(Tx::AssetBurn { asset: usdc, amount: M, destination: b"eth:0xabc".to_vec() });
    let ev = x1_apply(&mut st, next(), burn).unwrap();
    assert!(matches!(&ev[0], crate::Event::AssetBurned { amount, destination, .. } if *amount == M && destination == b"eth:0xabc"));
    assert_eq!(st.assets[&usdc].burned, M);
    assert_eq!(st.balance(&alice.id, &usdc), 3 * M);
    x1_held_equals_issued(&st, &usdc);
    let too_much = bob.sign(Tx::AssetBurn { asset: usdc, amount: 2 * M, destination: vec![] });
    assert!(x1_apply(&mut st, next(), too_much).unwrap_err().contains("insufficient balance"));
    bob.rollback();

    // 7) Policy is law: an asset registered without `m`/`f`/`p` refuses those verbs.
    let fixed = derive_asset_id(&issuer.id, "FIXED");
    let reg2 = issuer.sign(Tx::AssetRegister { asset: fixed, symbol: "FIXED".into(), decimals: 0, policy: x1_policy("-") });
    assert!(x1_apply(&mut st, next(), reg2).is_ok());
    for tx in [
        Tx::AssetMint { asset: fixed, to: alice.id, amount: 1 },
        Tx::AssetFreeze { asset: fixed, account: alice.id, frozen: true },
        Tx::AssetPause { asset: fixed, paused: true },
    ] {
        let s = issuer.sign(tx);
        assert!(x1_apply(&mut st, next(), s).unwrap_err().contains("policy forbids"));
        issuer.rollback();
    }
    // Unknown asset: every verb refuses the same way.
    let unknown = issuer.sign(Tx::AssetMint { asset: h(0xD1), to: alice.id, amount: 1 });
    assert!(x1_apply(&mut st, next(), unknown).unwrap_err().contains("unknown asset"));
    issuer.rollback();

    // 8) The registry is in Σ: two states differing only in a frozen set differ in commitment.
    let mut twin = State::from_snapshot(st.to_snapshot());
    assert_eq!(twin.state_commitment(), st.state_commitment());
    twin.assets.get_mut(&usdc).unwrap().frozen.insert(bob.id);
    assert_ne!(twin.state_commitment(), st.state_commitment());
}

#[test]
fn x1_wire_variants_are_appended_last() {
    // bincode enum tags are u32 LE in declaration order. Every pre-X1 variant keeps its
    // tag (AccountCreate = 9); the five X1 variants follow — old blocks decode unchanged.
    let tag = |tx: &Tx| u32::from_le_bytes(bincode::serialize(tx).unwrap()[..4].try_into().unwrap());
    let id = h(1);
    assert_eq!(tag(&Tx::Transfer { to: id, asset: id, amount: 1 }), 0);
    assert_eq!(tag(&Tx::AccountCreate { id, auth_commit: id, asset: id, amount: 0 }), 9);
    assert_eq!(tag(&Tx::AssetRegister { asset: id, symbol: "A".into(), decimals: 0, policy: x1_policy("-") }), 10);
    assert_eq!(tag(&Tx::AssetMint { asset: id, to: id, amount: 1 }), 11);
    assert_eq!(tag(&Tx::AssetBurn { asset: id, amount: 1, destination: vec![] }), 12);
    assert_eq!(tag(&Tx::AssetFreeze { asset: id, account: id, frozen: true }), 13);
    assert_eq!(tag(&Tx::AssetPause { asset: id, paused: true }), 14);
    // JSON form (the signing digest) carries the destination as hex, like every byte field.
    let j = serde_json::to_string(&Tx::AssetBurn { asset: id, amount: 1, destination: vec![0xab, 0xcd] }).unwrap();
    assert!(j.contains("\"destination\":\"abcd\""), "{j}");
    let back: Tx = serde_json::from_str(&j).unwrap();
    assert!(matches!(back, Tx::AssetBurn { destination, .. } if destination == vec![0xab, 0xcd]));
}

#[test]
fn x1_genesis_assets_fee_asset_and_snapshot_v3() {
    use crate::assets::AssetPolicy;
    const M: Amount = 1_000_000;
    let hkn = h(9); // the historical fee asset id, registered as the native asset
    let mut treasury = Keychain::new(b"x1-treasury");
    let mut user = Keychain::new(b"x1-user");
    let native = crate::GenesisAsset { id: hkn, symbol: "HKN".into(), decimals: 6, issuer: treasury.id, policy: AssetPolicy::default() };
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![treasury.genesis(), user.genesis()],
        alloc: vec![(treasury.id, hkn, 100 * M), (user.id, hkn, 10 * M)],
        fee: Some(GenesisFee { micro: 100, from_height: 1, asset: None }),
        assets: vec![native.clone()],
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    // Allocations of a genesis-registered asset ARE its supply — conservation from block 0.
    assert_eq!(st.assets[&hkn].supply, 110 * M);
    x1_held_equals_issued(&st, &hkn);
    // A fee burn is accounted through fees_burned, and I5' still balances.
    let pay = user.sign(Tx::Transfer { to: treasury.id, asset: hkn, amount: M });
    assert!(x1_apply(&mut st, 1, pay).is_ok());
    assert_eq!(st.fees_burned, 100);
    x1_held_equals_issued(&st, &hkn);
    // The native asset has no issuer powers: the "issuer" cannot mint or pause it.
    let mint = treasury.sign(Tx::AssetMint { asset: hkn, to: user.id, amount: M });
    assert!(x1_apply(&mut st, 2, mint).unwrap_err().contains("policy forbids"));
    treasury.rollback();

    // Snapshot v3 round-trips the registry and the commitment.
    let bytes = bincode::serialize(&st.to_snapshot()).unwrap();
    let snap: crate::StateSnapshot = bincode::deserialize(&bytes).unwrap();
    let mut back = State::from_snapshot(snap);
    back.fee_micro = st.fee_micro;
    back.fee_from = st.fee_from;
    assert_eq!(back.assets, st.assets);
    assert_eq!(back.state_commitment(), st.state_commitment());

    // A genesis whose fee asset is pausable or freezable is refused at load.
    let mut bad = genesis.clone();
    bad.assets[0].policy = AssetPolicy::from_flags("p").unwrap();
    assert_eq!(State::from_genesis(&bad).err().unwrap(), crate::StateError::BadFeeAssetPolicy);
    let mut bad2 = genesis.clone();
    bad2.assets.push(native.clone());
    assert_eq!(State::from_genesis(&bad2).err().unwrap(), crate::StateError::DuplicateAsset);

    // `fee.asset` names another fee asset: the envelope fee is charged there.
    let gas = h(0x6A);
    let mut g2 = genesis.clone();
    g2.fee = Some(GenesisFee { micro: 100, from_height: 1, asset: Some(gas) });
    g2.alloc.push((user.id, gas, 1_000));
    let mut st2 = State::from_genesis(&g2).unwrap();
    assert_eq!(st2.fee_asset, gas);
    let mut user2 = Keychain::new(b"x1-user");
    let pay = user2.sign(Tx::Transfer { to: treasury.id, asset: hkn, amount: M });
    assert!(x1_apply(&mut st2, 1, pay).is_ok());
    assert_eq!(st2.balance(&user.id, &gas), 900);
    assert_eq!(st2.balance(&user.id, &hkn), 9 * M, "the HKN balance paid no fee");
}

#[test]
fn x1_gates_reach_mandates_channels_and_the_pool() {
    use crate::assets::derive_asset_id;
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut issuer = Keychain::new(b"x1g-issuer");
    let mut org = Keychain::new(b"x1g-org");
    let mut agent = Keychain::new(b"x1g-agent");
    let merchant = Keychain::new(b"x1g-merchant");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![issuer.genesis(), org.genesis(), agent.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usd, 10 * M)],
        fee: None,
        assets: vec![],
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    let usdc = derive_asset_id(&issuer.id, "USDC.t");
    let novault = derive_asset_id(&issuer.id, "NOVAULT"); // not pool-eligible
    let mut height = 0u64;
    let mut next = || { height += 1; height };

    for (asset, sym, flags) in [(usdc, "USDC.t", "mfps"), (novault, "NOVAULT", "mfp")] {
        let reg = issuer.sign(Tx::AssetRegister { asset, symbol: sym.into(), decimals: 6, policy: x1_policy(flags) });
        assert!(x1_apply(&mut st, next(), reg).is_ok());
        let mint = issuer.sign(Tx::AssetMint { asset, to: org.id, amount: 10 * M });
        assert!(x1_apply(&mut st, next(), mint).is_ok());
    }

    // A mandate tree denominated in USDC.t: the ROOT funder (org) is the payer of every spend.
    let (m0, ma) = (h(0xB0), h(0xB1));
    let mk = |id, parent, holder, asset| Tx::MandateCreate {
        id, parent, holder, asset, rate_per_sec: 0, buffer_max: 5 * M, per_tx_max: 5 * M,
        initial_buffer: 5 * M, expiry: 1_000_000, tier: 1,
    };
    assert!(x1_apply(&mut st, next(), org.sign(mk(m0, None, org.id, usdc))).is_ok());
    assert!(x1_apply(&mut st, next(), org.sign(mk(ma, Some(m0), agent.id, usdc))).is_ok());
    let spend = agent.sign(Tx::MandateSpend { leaf: ma, to: merchant.id, amount: M });
    assert!(x1_apply(&mut st, next(), spend).is_ok());
    // Freeze the ORG (the funder): the agent's spend is refused although the agent is not frozen.
    assert!(x1_apply(&mut st, next(), issuer.sign(Tx::AssetFreeze { asset: usdc, account: org.id, frozen: true })).is_ok());
    let spend = agent.sign(Tx::MandateSpend { leaf: ma, to: merchant.id, amount: M });
    assert_eq!(x1_apply(&mut st, next(), spend).unwrap_err(), "frozen by issuer");
    agent.rollback();
    // A channel open draws escrow from the funder → same gate.
    let tip = h(0x77);
    let nonce = st.accounts[&agent.id].nonce;
    let ch = State::derive_channel_id(&agent.id, &merchant.id, &tip, nonce);
    let open = agent.sign(Tx::ChannelOpen { id: ch, mandate: ma, payee: merchant.id, asset: usdc, tip, unit_price: 1_000, max_steps: 10, expiry: 1_000_000 });
    assert_eq!(x1_apply(&mut st, next(), open).unwrap_err(), "frozen by issuer");
    agent.rollback();
    assert!(x1_apply(&mut st, next(), issuer.sign(Tx::AssetFreeze { asset: usdc, account: org.id, frozen: false })).is_ok());
    let nonce = st.accounts[&agent.id].nonce;
    let ch = State::derive_channel_id(&agent.id, &merchant.id, &tip, nonce);
    let open = agent.sign(Tx::ChannelOpen { id: ch, mandate: ma, payee: merchant.id, asset: usdc, tip, unit_price: 1_000, max_steps: 10, expiry: 1_000_000 });
    assert!(x1_apply(&mut st, next(), open).is_ok());
    // Escrow counts toward conservation while the channel is open.
    x1_held_equals_issued(&st, &usdc);
    // Pause the asset: the refund path is a movement too.
    assert!(x1_apply(&mut st, next(), issuer.sign(Tx::AssetPause { asset: usdc, paused: true })).is_ok());
    let t = 2_000_000u64; // past the channel's expiry; later blocks must not go back in time
    let refund = agent.sign(Tx::ChannelRefund { id: ch });
    height += 1;
    let r = st.apply_block(height, t, &[refund]).unwrap();
    assert_eq!(r[0].result.as_ref().unwrap_err(), "asset paused");
    agent.rollback();
    height += 1;
    let unpause = issuer.sign(Tx::AssetPause { asset: usdc, paused: false });
    let r = st.apply_block(height, t + 1, &[unpause]).unwrap();
    assert!(r[0].result.is_ok(), "{:?}", r[0].result);
    let refund = agent.sign(Tx::ChannelRefund { id: ch });
    height += 1;
    let r = st.apply_block(height, t + 2, &[refund]).unwrap();
    assert!(r[0].result.is_ok(), "{:?}", r[0].result);
    x1_held_equals_issued(&st, &usdc);

    // The pool: a registered asset without `s` never enters it (checked before any proof).
    let shield = org.sign(Tx::MintToPool { asset: novault, value: M, commitment: h(0x55), proof: vec![1], stealth_ct: vec![] });
    height += 1;
    let r = st.apply_block(height, t + 3, &[shield]).unwrap();
    assert_eq!(r[0].result.as_ref().unwrap_err(), "asset is not pool-eligible");
    org.rollback();
}

/// HR-8 (v0.19.12, documentation + this pin; no rule changed): an issuer freeze closes only
/// the FROZEN party's own channel exit — `ChannelSettle` gates the payee, `ChannelRefund`
/// gates the payer — for as long as the freeze lasts, and a pause closes both. Pinned here,
/// with conservation after every step: (1) a frozen payee cannot settle, the payer's
/// post-expiry refund still runs and returns the unsettled steps whole, after which
/// settlement is closed for good even once the payee is unfrozen; (2) a frozen payer cannot
/// refund, the payee still settles, and the refund runs again once the freeze is lifted;
/// (3) a freeze of the ROOT funder reaches neither exit of a channel already open (the funder
/// is not a channel party); (4) a channel can be opened TO an already-frozen payee (the open
/// gates the funder only); (5) a PAUSE closes both exits — the payee's settle and the payer's
/// refund past expiry — while it lasts, nothing leaves the escrow meanwhile, and both exits
/// run once the asset is unpaused.
/// KILL: gate `do_channel_settle` on the payer too, or `do_channel_refund` on the payee,
/// and the refund of step (1) or the settle of step (2) is refused; drop either gate and the
/// refusal that opens step (1) or step (2) passes; let either exit through a pause (a
/// freeze-only check there) and the matching refusal of step (5) passes.
#[test]
fn hr8_a_freeze_closes_only_the_frozen_partys_exit() {
    use crate::assets::derive_asset_id;
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut issuer = Keychain::new(b"hr8-issuer");
    let mut org = Keychain::new(b"hr8-org");
    let mut agent = Keychain::new(b"hr8-agent");
    let mut merchant = Keychain::new(b"hr8-merchant");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![issuer.genesis(), org.genesis(), agent.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usd, 10 * M)],
        fee: None,
        assets: vec![],
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    let usdc = derive_asset_id(&issuer.id, "USDC.t");
    // One tx per block, `dt` seconds after the previous one — the exits depend on expiry.
    // `clock` = (height, time).
    fn at(st: &mut State, clock: &mut (u64, u64), dt: u64, tx: SignedTx) -> Result<(), String> {
        clock.0 += 1;
        clock.1 += dt;
        let r = st.apply_block(clock.0, clock.1, &[tx]).unwrap();
        r.into_iter().next().unwrap().result.map(|_| ())
    }
    // A channel of 10 steps at 1,000 micro from `agent` to `payee` under leaf `ma`,
    // expiring `life` seconds after its open; conservation checked once it is open.
    #[allow(clippy::too_many_arguments)]
    fn open(st: &mut State, clock: &mut (u64, u64), agent: &mut Keychain, payee: H256, ma: H256, usdc: H256, tip: H256, life: u64) -> H256 {
        let nonce = st.accounts[&agent.id].nonce;
        let id = State::derive_channel_id(&agent.id, &payee, &tip, nonce);
        let expiry = st.time + 1 + life;
        let tx = agent.sign(Tx::ChannelOpen { id, mandate: ma, payee, asset: usdc, tip, unit_price: 1_000, max_steps: 10, expiry });
        assert!(at(st, clock, 1, tx).is_ok());
        x1_held_equals_issued(st, &usdc);
        id
    }
    let mut clock = (0u64, 1_000u64);
    let reg = issuer.sign(Tx::AssetRegister { asset: usdc, symbol: "USDC.t".into(), decimals: 6, policy: x1_policy("mfp") });
    assert!(at(&mut st, &mut clock, 1, reg).is_ok());
    assert!(at(&mut st, &mut clock, 1, issuer.sign(Tx::AssetMint { asset: usdc, to: org.id, amount: 10 * M })).is_ok());
    // The tree: the org funds, the agent holds the leaf and opens channels to the merchant.
    let (m0, ma) = (h(0xC0), h(0xC1));
    let mk = |id, parent, holder| Tx::MandateCreate {
        id, parent, holder, asset: usdc, rate_per_sec: 0, buffer_max: 5 * M, per_tx_max: 5 * M,
        initial_buffer: 5 * M, expiry: 10_000_000, tier: 1,
    };
    assert!(at(&mut st, &mut clock, 1, org.sign(mk(m0, None, org.id))).is_ok());
    assert!(at(&mut st, &mut clock, 1, org.sign(mk(ma, Some(m0), agent.id))).is_ok());
    let chain = PaywordChain::mint(b"hr8-payword", b"hr8-session", 10);
    let tip = H256(chain.tip());
    let payee = merchant.id;
    let freeze = |issuer: &mut Keychain, who: H256, frozen: bool| issuer.sign(Tx::AssetFreeze { asset: usdc, account: who, frozen });
    let settle = |merchant: &mut Keychain, id: H256, step: u32| {
        merchant.sign(Tx::ChannelSettle { id, word: H256(chain.pay(step).unwrap()), step })
    };

    // (1) A frozen PAYEE: its exit (settle) is closed; the payer's refund at expiry is not —
    //     and it sweeps the unsettled steps whole, after which settlement is closed for good.
    let a = open(&mut st, &mut clock, &mut agent, payee, ma, usdc, tip, 100);
    assert!(at(&mut st, &mut clock, 1, freeze(&mut issuer, merchant.id, true)).is_ok());
    assert_eq!(at(&mut st, &mut clock, 1, settle(&mut merchant, a, 3)).unwrap_err(), "frozen by issuer");
    merchant.rollback();
    x1_held_equals_issued(&st, &usdc);
    let agent_before = st.balance(&agent.id, &usdc);
    assert!(at(&mut st, &mut clock, 200, agent.sign(Tx::ChannelRefund { id: a })).is_ok(), "the payer's exit is open");
    assert_eq!(st.balance(&agent.id, &usdc), agent_before + 10 * 1_000, "the whole escrow, earned steps included");
    x1_held_equals_issued(&st, &usdc);
    assert!(at(&mut st, &mut clock, 1, freeze(&mut issuer, merchant.id, false)).is_ok());
    assert_eq!(at(&mut st, &mut clock, 1, settle(&mut merchant, a, 3)).unwrap_err(), "channel already refunded");
    merchant.rollback();
    x1_held_equals_issued(&st, &usdc);

    // (2) A frozen PAYER: its exit (refund) is closed even past expiry; the payee still
    //     settles; the refund runs once the freeze is lifted.
    let b = open(&mut st, &mut clock, &mut agent, payee, ma, usdc, tip, 100);
    assert!(at(&mut st, &mut clock, 1, freeze(&mut issuer, agent.id, true)).is_ok());
    assert_eq!(at(&mut st, &mut clock, 200, agent.sign(Tx::ChannelRefund { id: b })).unwrap_err(), "frozen by issuer");
    agent.rollback();
    x1_held_equals_issued(&st, &usdc);
    let merchant_before = st.balance(&merchant.id, &usdc);
    assert!(at(&mut st, &mut clock, 1, settle(&mut merchant, b, 4)).is_ok(), "the payee's exit is open");
    assert_eq!(st.balance(&merchant.id, &usdc), merchant_before + 4 * 1_000);
    x1_held_equals_issued(&st, &usdc);
    assert!(at(&mut st, &mut clock, 1, freeze(&mut issuer, agent.id, false)).is_ok());
    let agent_before = st.balance(&agent.id, &usdc);
    assert!(at(&mut st, &mut clock, 1, agent.sign(Tx::ChannelRefund { id: b })).is_ok());
    assert_eq!(st.balance(&agent.id, &usdc), agent_before + 6 * 1_000, "the unsettled steps come back");
    x1_held_equals_issued(&st, &usdc);

    // (3) A frozen ROOT FUNDER: neither exit of an already-open channel is touched (the
    //     funder is not a channel party — the refund credits the payer, not the funder).
    let c = open(&mut st, &mut clock, &mut agent, payee, ma, usdc, tip, 100);
    assert!(at(&mut st, &mut clock, 1, freeze(&mut issuer, org.id, true)).is_ok());
    assert!(at(&mut st, &mut clock, 1, settle(&mut merchant, c, 2)).is_ok());
    assert!(at(&mut st, &mut clock, 200, agent.sign(Tx::ChannelRefund { id: c })).is_ok(), "the funder's freeze does not reach the channel");
    x1_held_equals_issued(&st, &usdc);
    assert!(at(&mut st, &mut clock, 1, freeze(&mut issuer, org.id, false)).is_ok());

    // (4) The open gates the funder only: a channel can be opened TO a frozen payee, and is
    //     closed on the payee's side from its first block.
    assert!(at(&mut st, &mut clock, 1, freeze(&mut issuer, merchant.id, true)).is_ok());
    let d = open(&mut st, &mut clock, &mut agent, payee, ma, usdc, tip, 100);
    assert_eq!(at(&mut st, &mut clock, 1, settle(&mut merchant, d, 1)).unwrap_err(), "frozen by issuer");
    merchant.rollback();
    assert!(at(&mut st, &mut clock, 1, freeze(&mut issuer, merchant.id, false)).is_ok());
    assert!(at(&mut st, &mut clock, 1, settle(&mut merchant, d, 1)).is_ok());
    x1_held_equals_issued(&st, &usdc);

    // (5) A PAUSE closes both exits, with nobody frozen: the payee's settle and the payer's
    //     refund past expiry are both refused while it lasts, and the escrow stays whole —
    //     once unpaused, the settle pays 5 steps and the refund returns the other 5.
    let e = open(&mut st, &mut clock, &mut agent, payee, ma, usdc, tip, 100);
    assert!(at(&mut st, &mut clock, 1, issuer.sign(Tx::AssetPause { asset: usdc, paused: true })).is_ok());
    assert_eq!(at(&mut st, &mut clock, 1, settle(&mut merchant, e, 5)).unwrap_err(), "asset paused", "the payee's exit is closed");
    merchant.rollback();
    assert_eq!(at(&mut st, &mut clock, 200, agent.sign(Tx::ChannelRefund { id: e })).unwrap_err(), "asset paused", "the payer's exit is closed");
    agent.rollback();
    x1_held_equals_issued(&st, &usdc);
    assert!(at(&mut st, &mut clock, 1, issuer.sign(Tx::AssetPause { asset: usdc, paused: false })).is_ok());
    let merchant_before = st.balance(&merchant.id, &usdc);
    assert!(at(&mut st, &mut clock, 1, settle(&mut merchant, e, 5)).is_ok(), "the payee's exit reopens");
    assert_eq!(st.balance(&merchant.id, &usdc), merchant_before + 5 * 1_000);
    let agent_before = st.balance(&agent.id, &usdc);
    assert!(at(&mut st, &mut clock, 1, agent.sign(Tx::ChannelRefund { id: e })).is_ok(), "the payer's exit reopens");
    assert_eq!(st.balance(&agent.id, &usdc), agent_before + 5 * 1_000, "the unsettled steps come back whole");
    x1_held_equals_issued(&st, &usdc);
}

/// HR-4 (v0.19.12): the one-pass registry view `asset_conservation_all` is the per-asset
/// view `asset_conservation`, pair for pair, on a state that exercises every term — four
/// registered assets (one of them the fee asset, registered at genesis, with fees burned),
/// balances in several assets, a burn, an open channel, the legacy pool pinned to a
/// registered asset and a second per-asset pool — and it lists exactly the registry.
/// KILL: drop any one term from `asset_conservation_all` (the channel walk, the legacy
/// pool, the per-asset pool, the burn or the fee burn) or change its arithmetic, and one of
/// the four pairs disagrees with `asset_conservation`.
#[test]
fn hr4_asset_conservation_all_matches_the_per_asset_view() {
    use crate::assets::{derive_asset_id, AssetPolicy};
    const M: Amount = 1_000_000;
    let hkn = h(9); // the fee asset's id, registered at genesis as the native asset
    let mut issuer = Keychain::new(b"hr4-issuer");
    let mut org = Keychain::new(b"hr4-org");
    let mut agent = Keychain::new(b"hr4-agent");
    let merchant = Keychain::new(b"hr4-merchant");
    let native = crate::GenesisAsset { id: hkn, symbol: "HKN".into(), decimals: 6, issuer: issuer.id, policy: AssetPolicy::default() };
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![issuer.genesis(), org.genesis(), agent.genesis(), merchant.genesis()],
        alloc: vec![(org.id, hkn, 50 * M), (issuer.id, hkn, 10 * M), (agent.id, hkn, 10 * M), (merchant.id, hkn, 10 * M)],
        fee: Some(GenesisFee { micro: 100, from_height: 1, asset: None }),
        assets: vec![native],
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    st.verifier = Arc::new(JsonEchoVerifier);
    st.multi_pool_from = 0; // a devnet: additional pools from genesis
    let usdc = derive_asset_id(&issuer.id, "USDC.t");
    let eur = derive_asset_id(&issuer.id, "EUR.t");
    let fixed = derive_asset_id(&issuer.id, "FIXED");
    let mut height = 0u64;
    let mut next = || { height += 1; height };

    // Three runtime registrations beside the genesis one, with balances in each of them.
    for (asset, sym, flags) in [(usdc, "USDC.t", "mfps"), (eur, "EUR.t", "mfps"), (fixed, "FIXED", "m")] {
        let reg = issuer.sign(Tx::AssetRegister { asset, symbol: sym.into(), decimals: 6, policy: x1_policy(flags) });
        assert!(x1_apply(&mut st, next(), reg).is_ok());
        for (to, amount) in [(org.id, 10 * M), (agent.id, 3 * M), (merchant.id, M)] {
            let mint = issuer.sign(Tx::AssetMint { asset, to, amount });
            assert!(x1_apply(&mut st, next(), mint).is_ok());
        }
    }
    // A burn; the fee burns ride every envelope above (the fee asset is registered).
    assert!(x1_apply(&mut st, next(), agent.sign(Tx::AssetBurn { asset: eur, amount: M, destination: vec![] })).is_ok());
    assert!(st.fees_burned > 0 && st.assets[&eur].burned == M);
    // An open channel in USDC.t under a tree the org funds.
    let (m0, ma) = (h(0xD0), h(0xD1));
    let mk = |id, parent, holder| Tx::MandateCreate {
        id, parent, holder, asset: usdc, rate_per_sec: 0, buffer_max: 5 * M, per_tx_max: 5 * M,
        initial_buffer: 5 * M, expiry: 1_000_000, tier: 1,
    };
    assert!(x1_apply(&mut st, next(), org.sign(mk(m0, None, org.id))).is_ok());
    assert!(x1_apply(&mut st, next(), org.sign(mk(ma, Some(m0), agent.id))).is_ok());
    let tip = h(0x7A);
    let nonce = st.accounts[&agent.id].nonce;
    let ch = State::derive_channel_id(&agent.id, &merchant.id, &tip, nonce);
    let open = agent.sign(Tx::ChannelOpen { id: ch, mandate: ma, payee: merchant.id, asset: usdc, tip, unit_price: 1_000, max_steps: 10, expiry: 1_000_000 });
    assert!(x1_apply(&mut st, next(), open).is_ok());
    assert_eq!(st.channels[&ch].escrow_remaining, 10_000);
    // The legacy pool pins the first asset shielded (USDC.t); EUR.t gets its own pool.
    let (_, _, usdc_shield) = p6_shield(usdc, 2 * M, b"hr4-master-usdc", 0x41);
    assert!(x1_apply(&mut st, next(), org.sign(usdc_shield)).is_ok());
    let (_, _, eur_shield) = p6_shield(eur, M, b"hr4-master-eur", 0x42);
    assert!(x1_apply(&mut st, next(), org.sign(eur_shield)).is_ok());
    assert_eq!(st.pool.asset, Some(usdc));
    assert!(st.pools.contains_key(&eur) && !st.pools.contains_key(&usdc));

    let all = st.asset_conservation_all();
    assert_eq!(all.len(), 4);
    assert_eq!(all.keys().copied().collect::<Vec<_>>(), st.assets.keys().copied().collect::<Vec<_>>(), "exactly the registry");
    for (id, pair) in &all {
        assert_eq!(Some(*pair), st.asset_conservation(id), "asset {}", hex::encode(id.0));
        assert_eq!(pair.0, pair.1, "I5' holds for {}", hex::encode(id.0));
    }
    // Every term left a mark: the fee burn (issued below the allocation), the burn, the
    // escrow and both pools are inside the matching pairs.
    assert_eq!(all[&hkn].1, 80 * M - st.fees_burned);
    assert_eq!(all[&eur].1, 14 * M - M);
    assert_eq!(all[&usdc].0, st.balance(&org.id, &usdc) + st.balance(&agent.id, &usdc) + st.balance(&merchant.id, &usdc) + 10_000 + 2 * M);
    assert_eq!(st.shielded_of(&eur), M);
    // An unregistered asset is in neither view.
    let unregistered = h(0x9A);
    assert!(!all.contains_key(&unregistered) && st.asset_conservation(&unregistered).is_none());
}

// ---------------------------------------------------------------------------------
// P6 — one shielded pool per asset (docs/P6-MULTI-ASSET-POOL.md)
// ---------------------------------------------------------------------------------

/// A shield of `value` into a pool, as the wallet would build it (JsonEcho proof).
fn p6_shield(asset: H256, value: Amount, master: &[u8], rho: u8) -> (circuit::Note, [u8; 32], Tx) {
    let nk = circuit::derive_nk(master);
    let owner = circuit::address_tag(&circuit::spend_root(master, 2), &nk);
    let note = circuit::Note { value: value as u64, owner, rho: [rho; 32], rcm: [rho ^ 0xFF; 32] };
    let cm = circuit::commit_note(&note);
    let public = circuit::MintPublic { commitment: cm, value: value as u64 };
    let tx = Tx::MintToPool {
        asset,
        value,
        commitment: H256(cm),
        proof: serde_json::to_vec(&public).unwrap(),
        stealth_ct: Vec::new(),
    };
    (note, cm, tx)
}

/// A spend of `note` (leaf `index` of `leaves`, under the pool whose root that folds to),
/// unshielding `fee` to `credit`, authorized with spend-tree leaf `ots`.
fn p6_spend(
    note: &circuit::Note, leaves: &[[u8; 32]], index: u64, master: &[u8], ots: u32, fee: Amount,
    credit: &H256, rho: u8,
) -> ([u8; 32], circuit::SpendPublic, Tx) {
    let nk = circuit::derive_nk(master);
    let owner = circuit::address_tag(&circuit::spend_root(master, 2), &nk);
    let (siblings, root) = full_tree_path(leaves, index);
    let out_note = circuit::Note { value: note.value - fee as u64, owner, rho: [rho; 32], rcm: [rho ^ 0xAA; 32] };
    let out2_note = circuit::Note { value: 0, owner: [0x0F; 32], rho: [rho ^ 1; 32], rcm: [rho ^ 0xBB; 32] };
    let binding = circuit::tx_binding_for(&credit.0, fee as u64);
    let (sig, ots_path) = circuit::spend_auth(master, 2, ots, &binding);
    let witness = circuit::SpendWitness {
        in_note: note.clone(),
        path: circuit::MerklePath { siblings, index },
        sig,
        ots_path,
        nk,
        out_note,
        out2_note,
        fee: fee as u64,
        tx_binding: binding,
    };
    let public = circuit::run(&witness).expect("witness satisfies the statement");
    assert_eq!(public.merkle_root, root);
    let tx = Tx::ShieldedSpend {
        anchor: H256(root),
        nullifier: H256(public.nullifier),
        out_commitment: H256(public.out_commitment),
        out2_commitment: H256(public.out2_commitment),
        fee,
        credit: Some(*credit),
        mandate: None,
        proof: serde_json::to_vec(&public).unwrap(),
        stealth_ct: Vec::new(),
        stealth_ct2: Vec::new(),
    };
    (root, public, tx)
}

#[test]
fn p6_second_asset_gets_its_own_pool_and_spends_route_by_anchor() {
    use crate::assets::derive_asset_id;
    use crate::PoolKey;
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut issuer = Keychain::new(b"p6-issuer");
    let mut org = Keychain::new(b"p6-org");
    let mut merchant = Keychain::new(b"p6-merchant");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![issuer.genesis(), org.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usd, 10 * M)],
        fee: None,
        assets: vec![],
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    st.verifier = Arc::new(JsonEchoVerifier);
    st.multi_pool_from = 0; // a devnet: active from genesis
    let usdc = derive_asset_id(&issuer.id, "USDC.t");
    let eur = derive_asset_id(&issuer.id, "EUR.t"); // registered without `s`
    let mut height = 0u64;
    let mut next = || { height += 1; height };

    for (asset, sym, flags) in [(usdc, "USDC.t", "mfps"), (eur, "EUR.t", "mfp")] {
        let reg = issuer.sign(Tx::AssetRegister { asset, symbol: sym.into(), decimals: 6, policy: x1_policy(flags) });
        assert!(x1_apply(&mut st, next(), reg).is_ok());
        let mint = issuer.sign(Tx::AssetMint { asset, to: org.id, amount: 10 * M });
        assert!(x1_apply(&mut st, next(), mint).is_ok());
    }
    let before = st.state_commitment();

    // 1. The legacy pool pins the first asset shielded (the test asset), exactly as v1.
    let (usd_note, usd_cm, usd_shield) = p6_shield(usd, 5 * M, b"p6-master-usd", 0x11);
    assert!(x1_apply(&mut st, next(), org.sign(usd_shield)).is_ok());
    assert_eq!(st.pool.asset, Some(usd));
    assert!(st.pools.is_empty(), "no additional pool yet");
    assert_eq!(st.pool_key_of_asset(&usd).unwrap(), PoolKey::Legacy);

    // 2. A second, pool-eligible asset gets its OWN pool; the legacy pool is untouched.
    let legacy_root_before = st.pool.tree.root();
    let (usdc_note, usdc_cm, usdc_shield) = p6_shield(usdc, 3 * M, b"p6-master-usdc", 0x21);
    assert!(x1_apply(&mut st, next(), org.sign(usdc_shield)).is_ok());
    assert_eq!(st.pool_key_of_asset(&usdc).unwrap(), PoolKey::Asset(usdc));
    let p = st.pools.get(&usdc).expect("USDC.t pool exists");
    assert_eq!(p.asset, Some(usdc));
    assert_eq!(p.tree.next_index(), 1);
    assert_eq!(p.total_shielded, 3 * M);
    assert_eq!(st.pool.tree.root(), legacy_root_before, "legacy pool untouched");
    assert_eq!(st.pool.tree.next_index(), 1);
    assert_eq!(st.balance(&org.id, &usdc), 7 * M);
    assert_ne!(st.state_commitment(), before, "the 0xB6 section entered the commitment");
    x1_held_equals_issued(&st, &usdc);
    assert_eq!(st.shielded_of(&usdc), 3 * M);
    assert_eq!(st.shielded_of(&usd), 5 * M);

    // 3. An asset registered WITHOUT `s` never gets a pool (checked before any proof).
    let (_, _, eur_shield) = p6_shield(eur, M, b"p6-master-eur", 0x31);
    assert_eq!(x1_apply(&mut st, next(), org.sign(eur_shield)).unwrap_err(), "asset is not pool-eligible");
    org.rollback();
    assert!(!st.pools.contains_key(&eur));

    // 4. Spends route by ANCHOR: the USDC.t note spends in the USDC.t pool (credit in USDC.t),
    //    the legacy pool's nullifier set and tree do not move.
    let (usdc_root, usdc_public, usdc_spend) =
        p6_spend(&usdc_note, &[usdc_cm], 0, b"p6-master-usdc", 0, M, &merchant.id, 0x41);
    assert_eq!(st.pool_key_of_anchor(&H256(usdc_root)), Some(PoolKey::Asset(usdc)));
    assert!(x1_apply(&mut st, next(), merchant.sign(usdc_spend.clone())).is_ok());
    assert_eq!(st.balance(&merchant.id, &usdc), M, "unshield credited in the pool's asset");
    assert_eq!(st.balance(&merchant.id, &usd), 0);
    let p = st.pools.get(&usdc).unwrap();
    assert!(p.nullifiers.contains(&usdc_public.nullifier));
    assert_eq!(p.tree.next_index(), 3, "shield + two spend outputs");
    assert_eq!(p.total_shielded, 2 * M);
    assert!(!st.pool.nullifiers.contains(&usdc_public.nullifier), "nullifier lives in its pool only");
    assert_eq!(st.pool.tree.next_index(), 1);
    x1_held_equals_issued(&st, &usdc);

    // 5. The same nullifier again → double spend in ITS pool (routing is stable).
    assert!(x1_apply(&mut st, next(), merchant.sign(usdc_spend)).unwrap_err().contains("double spend"));
    merchant.rollback();

    // 6. The legacy note spends in the legacy pool, credit in the test asset.
    let (usd_root, _, usd_spend) = p6_spend(&usd_note, &[usd_cm], 0, b"p6-master-usd", 0, M, &merchant.id, 0x51);
    assert_eq!(st.pool_key_of_anchor(&H256(usd_root)), Some(PoolKey::Legacy));
    assert!(x1_apply(&mut st, next(), merchant.sign(usd_spend)).is_ok());
    assert_eq!(st.balance(&merchant.id, &usd), M);
    assert_eq!(st.pool.total_shielded, 4 * M);
    assert_eq!(st.pools[&usdc].total_shielded, 2 * M, "USDC.t pool untouched by a legacy spend");

    // 7. Snapshot round trip carries every pool; the commitment agrees.
    let snap = st.to_snapshot();
    let mut back = State::from_snapshot(snap);
    back.multi_pool_from = 0;
    assert_eq!(back.state_commitment(), st.state_commitment());
    assert_eq!(back.pools.len(), 1);

    // 8. Block end seals every pool: the USDC.t root is a recent anchor after a quiet block.
    let quiet_root = st.pools[&usdc].tree.root();
    height += 1;
    st.apply_block(height, 1_000 + height, &[]).unwrap();
    assert!(st.pools[&usdc].is_recent_anchor(&quiet_root));
}

#[test]
fn p6_before_the_activation_height_a_second_asset_is_refused_exactly_as_v1() {
    use crate::assets::derive_asset_id;
    const M: Amount = 1_000_000;
    let usd = h(9);
    let mut issuer = Keychain::new(b"p6b-issuer");
    let mut org = Keychain::new(b"p6b-org");
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![issuer.genesis(), org.genesis()],
        alloc: vec![(org.id, usd, 10 * M)],
        fee: None,
        assets: vec![],
    };
    let mut st = State::from_genesis(&genesis).unwrap();
    st.verifier = Arc::new(JsonEchoVerifier);
    st.multi_pool_from = 100; // the activation is ahead
    let usdc = derive_asset_id(&issuer.id, "USDC.t");
    let eurc = derive_asset_id(&issuer.id, "EURC.t");
    let mut hgt = 0u64;
    for (asset, sym) in [(usdc, "USDC.t"), (eurc, "EURC.t")] {
        let reg = issuer.sign(Tx::AssetRegister { asset, symbol: sym.into(), decimals: 6, policy: x1_policy("mfps") });
        hgt += 1;
        assert!(x1_apply(&mut st, hgt, reg).is_ok());
        hgt += 1;
        assert!(x1_apply(&mut st, hgt, issuer.sign(Tx::AssetMint { asset, to: org.id, amount: 10 * M })).is_ok());
    }
    // The legacy pool takes the FIRST asset shielded, whatever it is (v1 rule).
    let (_, _, s1) = p6_shield(usdc, M, b"p6b-m1", 0x61);
    hgt += 1;
    assert!(x1_apply(&mut st, hgt, org.sign(s1)).is_ok());
    assert_eq!(st.pool.asset, Some(usdc));
    // A second asset before the height: the v1 refusal, no pool created, commitment layout intact.
    let c = st.state_commitment();
    let (_, _, s2) = p6_shield(eurc, M, b"p6b-m2", 0x71);
    hgt += 1;
    assert_eq!(x1_apply(&mut st, hgt, org.sign(s2.clone())).unwrap_err(), "pool asset mismatch");
    org.rollback();
    assert!(st.pools.is_empty());
    // The unregistered genesis asset can never open a per-asset pool (X5 needs a registration).
    let (_, _, s3) = p6_shield(usd, M, b"p6b-m3", 0x81);
    hgt += 1;
    assert_eq!(x1_apply(&mut st, hgt, org.sign(s3.clone())).unwrap_err(), "pool asset mismatch");
    org.rollback();
    // Same shields at the activation height: EURC.t is accepted into its own pool; the
    // unregistered asset is refused for eligibility now, not for the height.
    while hgt < 99 {
        hgt += 1;
        st.apply_block(hgt, 1_000 + hgt, &[]).unwrap();
    }
    assert!(x1_apply(&mut st, 100, org.sign(s2)).is_ok());
    assert_eq!(st.pools.len(), 1);
    assert!(st.pools.contains_key(&eurc));
    assert_ne!(st.state_commitment(), c);
    assert_eq!(x1_apply(&mut st, 101, org.sign(s3)).unwrap_err(), "asset is not pool-eligible");
    org.rollback();
}

// ---------------------------------------------------------------------------------
// R17 (H-1, reported 2026-10-06) — MandateTree authorization is asset-bound
// ---------------------------------------------------------------------------------
//
// The reporter's attack: the org funds a USDC root and delegates a USDC child to an
// agent; the agent (holder of the child) hangs a GRANDCHILD in HKT under it — the tree
// never compared assets — and every sink then debits the ROOT's funding account in the
// LEAF's asset: the org's HKT leaves through a mandate it only ever granted in USDC.
// The tests pin BOTH sides of the activation: byte-identical acceptance before
// `mandate_asset_from` (what testnet-1 replays), refusal from it.

const MICRO: Amount = 1_000_000;

/// A zero-rate mandate with `cap` as buffer, per-tx cap and initial buffer.
fn r17_mandate(id: H256, parent: Option<H256>, holder: H256, asset: H256, cap: Amount) -> Tx {
    Tx::MandateCreate {
        id, parent, holder, asset, rate_per_sec: 0, buffer_max: cap, per_tx_max: cap,
        initial_buffer: cap, expiry: 1_000_000, tier: 0,
    }
}

/// org holds 50 USDC and 50 HKT; agent and merchant hold nothing.
fn r17_genesis(org: &Keychain, agent: &Keychain, merchant: &Keychain, usdc: H256, hkt: H256) -> Genesis {
    Genesis {
        time: 1_000,
        accounts: vec![org.genesis(), agent.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usdc, 50 * MICRO), (org.id, hkt, 50 * MICRO)],
        fee: None,
        assets: vec![],
    }
}

#[test]
fn r17_before_the_height_a_cross_asset_grandchild_drains_the_root_funder_exactly_as_before() {
    let (usdc, hkt) = (h(9), h(7));
    let mut org = Keychain::new(b"r17a-org");
    let mut agent = Keychain::new(b"r17a-agent");
    let merchant = Keychain::new(b"r17a-merchant");
    let genesis = r17_genesis(&org, &agent, &merchant, usdc, hkt);
    let mut st = State::from_genesis(&genesis).unwrap();
    assert_eq!(st.mandate_asset_from, u64::MAX, "never, unless the node injects a height");
    let (m0, m1, m2) = (h(0xE0), h(0xE1), h(0xE2));

    // Block 1: org funds a USDC root and delegates a USDC child to the agent.
    let b1 = vec![
        org.sign(r17_mandate(m0, None, org.id, usdc, 20 * MICRO)),
        org.sign(r17_mandate(m1, Some(m0), agent.id, usdc, 20 * MICRO)),
    ];
    // Block 2: the agent, holder of the child, hangs an HKT grandchild under it — the
    // pre-R17 tree only narrows expiry and per_tx_max, so this is ACCEPTED.
    let b2 = vec![agent.sign(r17_mandate(m2, Some(m1), agent.id, hkt, 20 * MICRO))];
    // Block 3: the sinks debit the root's funder in the LEAF's asset — HKT the org
    // never delegated — through MandateSpend and through a channel's escrow.
    let chain = PaywordChain::mint(b"r17a-seed", b"r17a", 1_000);
    let tip = H256(chain.tip());
    let ch_id = State::derive_channel_id(&agent.id, &merchant.id, &tip, 2); // agent's nonce after b2 + spend
    let b3 = vec![
        agent.sign(Tx::MandateSpend { leaf: m2, to: merchant.id, amount: 10 * MICRO }),
        agent.sign(Tx::ChannelOpen {
            id: ch_id, mandate: m2, payee: merchant.id, asset: hkt, tip,
            unit_price: 10_000, max_steps: 1_000, expiry: 900_000, // escrow 10 HKT
        }),
    ];
    for (hgt, blk) in [(1u64, &b1), (2, &b2), (3, &b3)] {
        let r = st.apply_block(hgt, 1_000 + hgt, blk).unwrap();
        assert!(r.iter().all(|r| r.result.is_ok()), "block {hgt}: {r:?}");
    }
    assert_eq!(st.balance(&org.id, &hkt), 30 * MICRO, "the org's HKT left through a USDC mandate");
    assert_eq!(st.balance(&merchant.id, &hkt), 10 * MICRO);
    assert_eq!(st.channels[&ch_id].escrow_remaining, 10 * MICRO);
    assert_eq!(st.channels[&ch_id].state.asset, hkt);
    assert_eq!(st.balance(&org.id, &usdc), 50 * MICRO, "the delegated asset never moved");

    // Byte-identical: a node with the activation AHEAD of it replays the same blocks to
    // the same commitment as one that never activates — the new rule ran nowhere.
    let mut ahead = State::from_genesis(&genesis).unwrap();
    ahead.mandate_asset_from = 1_000_000;
    for (hgt, blk) in [(1u64, &b1), (2, &b2), (3, &b3)] {
        let r = ahead.apply_block(hgt, 1_000 + hgt, blk).unwrap();
        assert!(r.iter().all(|r| r.result.is_ok()), "block {hgt}: {r:?}");
    }
    assert_eq!(ahead.state_commitment(), st.state_commitment());
}

#[test]
fn r17_from_the_height_a_cross_asset_child_is_refused_and_a_same_asset_tree_works_end_to_end() {
    let (usdc, hkt) = (h(9), h(7));
    let mut org = Keychain::new(b"r17b-org");
    let mut agent = Keychain::new(b"r17b-agent");
    let mut merchant = Keychain::new(b"r17b-merchant");
    let genesis = r17_genesis(&org, &agent, &merchant, usdc, hkt);
    let mut st = State::from_genesis(&genesis).unwrap();
    st.mandate_asset_from = 0; // a devnet: active from genesis
    let (m0, m1, m2, m3, mh) = (h(0xE3), h(0xE4), h(0xE5), h(0xE6), h(0xE7));

    let b1 = vec![
        org.sign(r17_mandate(m0, None, org.id, usdc, 20 * MICRO)),
        org.sign(r17_mandate(m1, Some(m0), agent.id, usdc, 20 * MICRO)),
    ];
    let r1 = st.apply_block(1, 1_001, &b1).unwrap();
    assert!(r1.iter().all(|r| r.result.is_ok()), "{r1:?}");

    // The attack at creation: refused, tree untouched, nonce not consumed.
    let err = x1_apply(&mut st, 2, agent.sign(r17_mandate(m2, Some(m1), agent.id, hkt, 20 * MICRO))).unwrap_err();
    assert!(err.contains("mandate asset mismatch"), "got: {err}");
    agent.rollback();
    assert!(st.mandates.get(&m2).is_none());
    assert_eq!(st.mandates.iter().count(), 2, "the tree is exactly the two USDC nodes");
    assert_eq!(st.accounts[&agent.id].nonce, 0, "a refused tx does not ratchet");
    // The same refusal is not holder-dependent: the ROOT holder cannot do it either.
    let err = x1_apply(&mut st, 3, org.sign(r17_mandate(m2, Some(m0), org.id, hkt, 20 * MICRO))).unwrap_err();
    assert!(err.contains("mandate asset mismatch"), "got: {err}");
    org.rollback();

    // Same asset: the grandchild is accepted and the whole storyline still runs —
    // spend, channel open, settle — with the funder debited in the delegated asset.
    assert!(x1_apply(&mut st, 4, agent.sign(r17_mandate(m3, Some(m1), agent.id, usdc, 20 * MICRO))).is_ok());
    assert!(x1_apply(&mut st, 5, agent.sign(Tx::MandateSpend { leaf: m3, to: merchant.id, amount: 5 * MICRO })).is_ok());
    let chain = PaywordChain::mint(b"r17b-seed", b"r17b", 100);
    let tip = H256(chain.tip());
    let ch_id = State::derive_channel_id(&agent.id, &merchant.id, &tip, 2);
    assert!(x1_apply(&mut st, 6, agent.sign(Tx::ChannelOpen {
        id: ch_id, mandate: m3, payee: merchant.id, asset: usdc, tip,
        unit_price: 50_000, max_steps: 100, expiry: 900_000, // escrow 5 USDC
    })).is_ok());
    assert!(x1_apply(&mut st, 7, merchant.sign(Tx::ChannelSettle { id: ch_id, word: H256(chain.pay(100).unwrap()), step: 100 })).is_ok());
    assert_eq!(st.balance(&org.id, &usdc), 40 * MICRO);
    assert_eq!(st.balance(&merchant.id, &usdc), 10 * MICRO);
    assert_eq!(st.balance(&org.id, &hkt), 50 * MICRO, "HKT never moved");
    assert_eq!(st.mandates.get(&m0).unwrap().buffer, 10 * MICRO, "the root envelope drew down in its own unit");

    // A ROOT has no parent to match: the org may still open an HKT tree, and it works.
    assert!(x1_apply(&mut st, 8, org.sign(r17_mandate(mh, None, agent.id, hkt, 5 * MICRO))).is_ok());
    assert!(x1_apply(&mut st, 9, agent.sign(Tx::MandateSpend { leaf: mh, to: merchant.id, amount: 5 * MICRO })).is_ok());
    assert_eq!(st.balance(&org.id, &hkt), 45 * MICRO);
    assert_eq!(st.balance(&merchant.id, &hkt), 5 * MICRO);
}

#[test]
fn r17_from_the_height_the_sinks_refuse_a_cross_asset_tree_built_before_it() {
    let (usdc, hkt) = (h(9), h(7));
    let mut org = Keychain::new(b"r17c-org");
    let mut agent = Keychain::new(b"r17c-agent");
    let merchant = Keychain::new(b"r17c-merchant");
    let genesis = r17_genesis(&org, &agent, &merchant, usdc, hkt);
    let mut st = State::from_genesis(&genesis).unwrap();
    st.mandate_asset_from = 10; // the activation is ahead
    let (m0, m1, m2) = (h(0xE8), h(0xE9), h(0xEA));

    // Before the height the cross-asset grandchild is accepted (the replayed past).
    let b1 = vec![
        org.sign(r17_mandate(m0, None, org.id, usdc, 20 * MICRO)),
        org.sign(r17_mandate(m1, Some(m0), agent.id, usdc, 20 * MICRO)),
    ];
    assert!(st.apply_block(1, 1_001, &b1).unwrap().iter().all(|r| r.result.is_ok()));
    assert!(x1_apply(&mut st, 2, agent.sign(r17_mandate(m2, Some(m1), agent.id, hkt, 20 * MICRO))).is_ok());
    let mut hgt = 2;
    while hgt < 9 {
        hgt += 1;
        st.apply_block(hgt, 1_000 + hgt, &[]).unwrap();
    }

    // At the height: both sinks refuse the HKT leaf under the USDC root, nothing moves.
    let err = x1_apply(&mut st, 10, agent.sign(Tx::MandateSpend { leaf: m2, to: merchant.id, amount: 10 * MICRO })).unwrap_err();
    assert!(err.contains("mandate asset mismatch"), "got: {err}");
    agent.rollback();
    let chain = PaywordChain::mint(b"r17c-seed", b"r17c", 1_000);
    let tip = H256(chain.tip());
    let ch_id = State::derive_channel_id(&agent.id, &merchant.id, &tip, 1);
    let err = x1_apply(&mut st, 11, agent.sign(Tx::ChannelOpen {
        id: ch_id, mandate: m2, payee: merchant.id, asset: hkt, tip,
        unit_price: 10_000, max_steps: 1_000, expiry: 900_000,
    })).unwrap_err();
    assert!(err.contains("mandate asset mismatch"), "got: {err}");
    agent.rollback();
    assert_eq!(st.balance(&org.id, &hkt), 50 * MICRO, "the funder's HKT is untouched");
    assert_eq!(st.balance(&merchant.id, &hkt), 0);
    assert!(st.channels.is_empty());
    assert_eq!(st.mandates.get(&m0).unwrap().buffer, 20 * MICRO, "no envelope drew down");
    assert_eq!(st.mandates.get(&m2).unwrap().buffer, 20 * MICRO);
    assert_eq!(st.accounts[&agent.id].nonce, 1, "a refused tx does not ratchet");

    // The USDC child under the USDC root is still a working mandate.
    assert!(x1_apply(&mut st, 12, agent.sign(Tx::MandateSpend { leaf: m1, to: merchant.id, amount: 10 * MICRO })).is_ok());
    assert_eq!(st.balance(&org.id, &usdc), 40 * MICRO);
    assert_eq!(st.balance(&merchant.id, &usdc), 10 * MICRO);
}

/// The shielded storyline on one side of the activation: a USDC root → USDC child
/// (agent) and an HKT root held by the agent; two HKT notes in the legacy pool; an
/// unshield under the USDC child (block 3), then one under the HKT root (block 4).
/// Returns the state, the two receipts, the two leaf ids and block 3's nullifier.
type R17Receipt = Result<Vec<crate::Event>, String>;
fn r17_shielded_storyline(mandate_asset_from: u64) -> (State, R17Receipt, R17Receipt, H256, H256, [u8; 32]) {
    let (usdc, hkt) = (h(9), h(7));
    let mut org = Keychain::new(b"r17d-org");
    let mut agent = Keychain::new(b"r17d-agent");
    let merchant = Keychain::new(b"r17d-merchant");
    let genesis = r17_genesis(&org, &agent, &merchant, usdc, hkt);
    let mut st = State::from_genesis(&genesis).unwrap();
    st.verifier = Arc::new(JsonEchoVerifier);
    st.mandate_asset_from = mandate_asset_from;
    let (m0, m1, mh) = (h(0xEB), h(0xEC), h(0xED));

    let b1 = vec![
        org.sign(r17_mandate(m0, None, org.id, usdc, 20 * MICRO)),
        org.sign(r17_mandate(m1, Some(m0), agent.id, usdc, 20 * MICRO)),
        org.sign(r17_mandate(mh, None, agent.id, hkt, 20 * MICRO)),
    ];
    assert!(st.apply_block(1, 1_001, &b1).unwrap().iter().all(|r| r.result.is_ok()));
    // The org shields two HKT notes — the legacy pool pins HKT (the first asset shielded).
    let (n1, cm1, s1) = p6_shield(hkt, 10 * MICRO, b"r17d-note-1", 0x61);
    let (n2, cm2, s2) = p6_shield(hkt, 10 * MICRO, b"r17d-note-2", 0x71);
    assert!(st.apply_block(2, 1_002, &[org.sign(s1), org.sign(s2)]).unwrap().iter().all(|r| r.result.is_ok()));
    assert_eq!(st.pool.asset, Some(hkt));
    assert_eq!(st.balance(&org.id, &hkt), 30 * MICRO);

    // Block 3: unshield 5 HKT to the merchant under the USDC child.
    let (_, pub1, mut sp1) = p6_spend(&n1, &[cm1, cm2], 0, b"r17d-note-1", 0, 5 * MICRO, &merchant.id, 0x81);
    if let Tx::ShieldedSpend { mandate, .. } = &mut sp1 {
        *mandate = Some(m1);
    }
    let r_usdc = x1_apply(&mut st, 3, agent.sign(sp1));
    if r_usdc.is_err() {
        agent.rollback();
    }
    // Block 4: unshield 5 HKT under the HKT root — the right asset on either side.
    let (_, _, mut sp2) = p6_spend(&n2, &[cm1, cm2], 1, b"r17d-note-2", 0, 5 * MICRO, &merchant.id, 0x91);
    if let Tx::ShieldedSpend { mandate, .. } = &mut sp2 {
        *mandate = Some(mh);
    }
    let r_hkt = x1_apply(&mut st, 4, agent.sign(sp2));
    (st, r_usdc, r_hkt, m1, mh, pub1.nullifier)
}

/// The shielded sink: a mandated unshield draws the mandate down by the public fee, so
/// the mandate's asset MUST be the pool's. A USDC leaf capping an HKT-pool unshield is
/// accepted before the height (the caps accounted in the wrong unit — no funder debit
/// here, so this is the whole of the harm) and refused from it; an HKT mandate on the
/// same pool works on both sides.
#[test]
fn r17_a_mandated_unshield_must_match_the_pool_asset_from_the_height() {
    let (usdc, hkt) = (h(9), h(7));
    let merchant = Keychain::new(b"r17d-merchant");

    // Before the height: accepted — the USDC envelope was drawn down by an HKT fee.
    let (st, r_usdc, r_hkt, m1, mh, nf) = r17_shielded_storyline(u64::MAX);
    assert!(r_usdc.is_ok(), "{r_usdc:?}");
    assert!(r_hkt.is_ok(), "{r_hkt:?}");
    assert_eq!(st.balance(&merchant.id, &hkt), 10 * MICRO);
    assert_eq!(st.mandates.get(&m1).unwrap().buffer, 15 * MICRO, "USDC cap drawn in HKT units");
    assert_eq!(st.mandates.get(&mh).unwrap().buffer, 15 * MICRO);
    assert!(st.pool.nullifiers.contains(&nf));
    assert_eq!(st.pool.total_shielded, 10 * MICRO);

    // From the height: the USDC mandate is refused on the HKT pool, nothing half-applied;
    // the HKT mandate still caps the HKT unshield.
    let (st, r_usdc, r_hkt, m1, mh, nf) = r17_shielded_storyline(0);
    let err = r_usdc.unwrap_err();
    assert!(err.contains("mandate asset mismatch"), "got: {err}");
    assert!(!st.pool.nullifiers.contains(&nf), "the refused note is not burned");
    assert_eq!(st.mandates.get(&m1).unwrap().buffer, 20 * MICRO, "the USDC envelope is untouched");
    assert!(r_hkt.is_ok(), "{r_hkt:?}");
    assert_eq!(st.balance(&merchant.id, &hkt), 5 * MICRO);
    assert_eq!(st.balance(&merchant.id, &usdc), 0);
    assert_eq!(st.mandates.get(&mh).unwrap().buffer, 15 * MICRO);
    assert_eq!(st.pool.total_shielded, 15 * MICRO);
}

// ---------------------------------------------------------------------------------------
// R18 (reported 2026-10-04 by 'secwatch-hunt'; confirmed 2026-10-08 against v0.19.6): the
// PayWord settlement caps. `verify_settlement` hashes `step` links from the revealed word
// back to the tip with no early exit, inside apply, under the chain lock; a settle with
// `step = u32::MAX` on a channel opened with `max_steps = u32::MAX` was ≈ 4.29 × 10⁹
// hashes per validator per block — free (fee refunded, nonce not ratcheted) and so
// replayable every block. From `payword_cap_from`: `max_steps ≤ MAX_CHANNEL_STEPS` at
// open and `step − highest_step_settled ≤ MAX_SETTLE_DELTA` at settle, both refused BEFORE
// a link is hashed. The tests pin BOTH sides of the activation: byte-identical acceptance
// before the height (what testnet-1 replays), refusal from it, the refusal preceding the
// hashing, and the receipt strings wallets and the explorer key on.

use crate::{MAX_CHANNEL_STEPS, MAX_SETTLE_DELTA};

/// org holds 50 USDC and funds a root mandate it holds itself (cap 50 USDC), so one
/// keychain opens the channels and one is paid.
fn r18_genesis(org: &Keychain, merchant: &Keychain, usdc: H256) -> Genesis {
    Genesis {
        time: 1_000,
        accounts: vec![org.genesis(), merchant.genesis()],
        alloc: vec![(org.id, usdc, 50 * MICRO)],
        fee: None,
        assets: vec![],
    }
}

#[test]
fn r18_before_the_height_a_long_channel_and_a_wide_settle_apply_exactly_as_before() {
    let usdc = h(9);
    let mut org = Keychain::new(b"r18a-org");
    let mut merchant = Keychain::new(b"r18a-merchant");
    let genesis = r18_genesis(&org, &merchant, usdc);
    let mut st = State::from_genesis(&genesis).unwrap();
    assert_eq!(st.payword_cap_from, u64::MAX, "never, unless the node injects a height");
    let m0 = h(0xF0);

    // The chain the settle reveals from has 65,537 words (2 MiB, a fraction of a second):
    // the channel is `MAX_CHANNEL_STEPS + 1` steps long, but only the revealed prefix has
    // to exist — the open never looks past the tip.
    let chain = PaywordChain::mint(b"r18a-seed", b"r18a", (MAX_SETTLE_DELTA + 1) as u32);
    let tip = H256(chain.tip());
    let ch_id = State::derive_channel_id(&org.id, &merchant.id, &tip, 1); // org's nonce after the mandate
    let b1 = vec![org.sign(r17_mandate(m0, None, org.id, usdc, 50 * MICRO))];
    // Block 2: a channel one step longer than the cap — escrow 131,073 micro at 1/step.
    let b2 = vec![org.sign(Tx::ChannelOpen {
        id: ch_id, mandate: m0, payee: merchant.id, asset: usdc, tip,
        unit_price: 1, max_steps: (MAX_CHANNEL_STEPS + 1) as u32, expiry: 900_000,
    })];
    // Block 3: a settle one link wider than the cap, with the real word — ACCEPTED.
    let step = (MAX_SETTLE_DELTA + 1) as u32;
    let b3 = vec![merchant.sign(Tx::ChannelSettle { id: ch_id, word: H256(chain.pay(step).unwrap()), step })];
    for (hgt, blk) in [(1u64, &b1), (2, &b2), (3, &b3)] {
        let r = st.apply_block(hgt, 1_000 + hgt, blk).unwrap();
        assert!(r.iter().all(|r| r.result.is_ok()), "block {hgt}: {r:?}");
    }
    let ch = &st.channels[&ch_id];
    assert_eq!(ch.state.max_steps, MAX_CHANNEL_STEPS + 1, "the pre-R18 open took any u32");
    assert_eq!(ch.state.highest_step_settled, MAX_SETTLE_DELTA + 1);
    assert_eq!(ch.escrow_remaining, (MAX_CHANNEL_STEPS - MAX_SETTLE_DELTA) as Amount);
    assert_eq!(st.balance(&merchant.id, &usdc), (MAX_SETTLE_DELTA + 1) as Amount);
    assert_eq!(st.balance(&org.id, &usdc), 50 * MICRO - (MAX_CHANNEL_STEPS + 1) as Amount);
    // The mirrors' helpers answer on this side of the height too (a client refuses by
    // them everywhere, at once): the delta is what consensus will cap, the links are
    // what the from-the-tip verifier hashes.
    assert_eq!(st.settle_delta(&ch_id, step + 1), Some(1));
    assert_eq!(st.settle_links(&ch_id, step + 1), Some(MAX_SETTLE_DELTA + 2));

    // Byte-identical: a node with the activation AHEAD of it replays the same blocks to
    // the same commitment as one that never activates — the new rule ran nowhere.
    let mut ahead = State::from_genesis(&genesis).unwrap();
    ahead.payword_cap_from = 1_000_000;
    for (hgt, blk) in [(1u64, &b1), (2, &b2), (3, &b3)] {
        let r = ahead.apply_block(hgt, 1_000 + hgt, blk).unwrap();
        assert!(r.iter().all(|r| r.result.is_ok()), "block {hgt}: {r:?}");
    }
    assert_eq!(ahead.state_commitment(), st.state_commitment());
}

#[test]
fn r18_from_the_height_the_caps_refuse_before_hashing_and_a_long_channel_settles_in_pieces() {
    let usdc = h(9);
    let mut org = Keychain::new(b"r18b-org");
    let mut merchant = Keychain::new(b"r18b-merchant");
    let genesis = r18_genesis(&org, &merchant, usdc);
    let mut st = State::from_genesis(&genesis).unwrap();
    st.payword_cap_from = 0; // a devnet: active from genesis
    let m0 = h(0xF1);
    assert!(x1_apply(&mut st, 1, org.sign(r17_mandate(m0, None, org.id, usdc, 50 * MICRO))).is_ok());
    let org_usdc = st.balance(&org.id, &usdc);

    // A channel at the cap is exactly two full-width pieces (2¹⁷ = 2 · 2¹⁶ — the review
    // of 2026-10-08 cut the cap from 2²⁴ to the proposer's budget, lib.rs
    // `MAX_CHANNEL_STEPS`): 131,072 words exist on the payer's side (4 MiB).
    assert_eq!(MAX_CHANNEL_STEPS, 2 * MAX_SETTLE_DELTA, "the cap is two settle widths");
    let chain = PaywordChain::mint(b"r18b-seed", b"r18b", MAX_CHANNEL_STEPS as u32);
    let tip = H256(chain.tip());
    let ch_id = State::derive_channel_id(&org.id, &merchant.id, &tip, 1);

    // One step past the cap: refused with the pinned receipt, channel absent, escrow and
    // the envelope untouched, nonce not consumed — decided before the holder/nonce reads.
    let err = x1_apply(&mut st, 2, org.sign(Tx::ChannelOpen {
        id: ch_id, mandate: m0, payee: merchant.id, asset: usdc, tip,
        unit_price: 1, max_steps: (MAX_CHANNEL_STEPS + 1) as u32, expiry: 900_000,
    })).unwrap_err();
    assert_eq!(err, "channel too long (131073 steps, max 131072)");
    org.rollback();
    assert!(st.channels.is_empty());
    assert_eq!(st.balance(&org.id, &usdc), org_usdc);
    assert_eq!(st.mandates.get(&m0).unwrap().buffer, 50 * MICRO, "no envelope drew down");
    assert_eq!(st.accounts[&org.id].nonce, 1, "a refused tx does not ratchet");
    // u32::MAX — the reported shape — is the same refusal, with the number it asked for.
    let err = x1_apply(&mut st, 3, org.sign(Tx::ChannelOpen {
        id: ch_id, mandate: m0, payee: merchant.id, asset: usdc, tip,
        unit_price: 1, max_steps: u32::MAX, expiry: 900_000,
    })).unwrap_err();
    assert_eq!(err, "channel too long (4294967295 steps, max 131072)");
    org.rollback();

    // Exactly the cap: accepted (inclusive). Escrow 2¹⁷ micro at 1/step.
    assert!(x1_apply(&mut st, 4, org.sign(Tx::ChannelOpen {
        id: ch_id, mandate: m0, payee: merchant.id, asset: usdc, tip,
        unit_price: 1, max_steps: MAX_CHANNEL_STEPS as u32, expiry: 900_000,
    })).is_ok());
    assert_eq!(st.channels[&ch_id].state.max_steps, MAX_CHANNEL_STEPS);
    assert_eq!(st.balance(&org.id, &usdc), org_usdc - MAX_CHANNEL_STEPS as Amount);

    // THE PROOF THAT THE CAP PRECEDES THE HASHING: a garbage word at the channel's own
    // max (2¹⁷ links from a fresh channel, in range for `BadStep`) is refused as
    // `SettleDeltaTooLarge`, not as `BadSettlement` — a garbage word that WAS hashed can
    // only ever come back "invalid payword settlement proof". (Had it hashed, this test
    // would also take 2¹⁷ SHAKE-256s before saying so.)
    let garbage = h(0x5A);
    let err = x1_apply(&mut st, 5, merchant.sign(Tx::ChannelSettle { id: ch_id, word: garbage, step: MAX_CHANNEL_STEPS as u32 })).unwrap_err();
    assert_eq!(err, "settle delta too large (131072 links past the highest settled step, max 65536 per settlement)");
    merchant.rollback();
    // One link over the cap, the same way (this is the receipt a wallet keys on).
    let err = x1_apply(&mut st, 6, merchant.sign(Tx::ChannelSettle { id: ch_id, word: garbage, step: (MAX_SETTLE_DELTA + 1) as u32 })).unwrap_err();
    assert_eq!(err, "settle delta too large (65537 links past the highest settled step, max 65536 per settlement)");
    merchant.rollback();
    assert_eq!(st.channels[&ch_id].state.highest_step_settled, 0, "nothing settled");
    assert_eq!(st.balance(&merchant.id, &usdc), 0);
    assert_eq!(st.accounts[&merchant.id].nonce, 0, "a refused tx does not ratchet");
    // The pre-R18 refusals keep their precedence: beyond `max_steps` is `BadStep`, not
    // the cap (the cap is read AFTER the range check, on the same `prev`).
    let err = x1_apply(&mut st, 7, merchant.sign(Tx::ChannelSettle { id: ch_id, word: garbage, step: (MAX_CHANNEL_STEPS + 1) as u32 })).unwrap_err();
    assert_eq!(err, "settle step invalid (stale, zero, or beyond max)");
    merchant.rollback();
    // The mirrors' helpers agree with the handler's arithmetic on the fresh channel:
    // the helper REPORTS the over-cap delta the handler just refused, and answers `None`
    // wherever the handler refuses before hashing.
    let s1 = MAX_SETTLE_DELTA as u32;
    assert_eq!(st.settle_delta(&ch_id, s1 + 1), Some(MAX_SETTLE_DELTA + 1), "the helper reports, the handler refuses");
    assert_eq!(st.settle_delta(&ch_id, 0), None, "zero");
    assert_eq!(st.settle_delta(&ch_id, (MAX_CHANNEL_STEPS + 1) as u32), None, "beyond max");
    assert_eq!(st.settle_delta(&h(0xEE), 1), None, "unknown channel");

    // Exactly the cap with the real word: accepted — the first piece of the channel.
    assert!(x1_apply(&mut st, 8, merchant.sign(Tx::ChannelSettle { id: ch_id, word: H256(chain.pay(s1).unwrap()), step: s1 })).is_ok());
    assert_eq!(st.channels[&ch_id].state.highest_step_settled, MAX_SETTLE_DELTA);
    assert_eq!(st.balance(&merchant.id, &usdc), MAX_SETTLE_DELTA as Amount);
    // From the climbed `highest`: the delta is counted from it, `None` at or below it,
    // and the links the from-the-tip verifier hashes are `step`, not the delta.
    let hi = s1;
    assert_eq!(st.settle_delta(&ch_id, hi + 1), Some(1));
    assert_eq!(st.settle_delta(&ch_id, hi + s1), Some(MAX_SETTLE_DELTA), "the second piece, exactly the cap");
    assert_eq!(st.settle_delta(&ch_id, hi + s1 + 1), None, "beyond max precedes the cap, as in the handler");
    assert_eq!(st.settle_delta(&ch_id, hi), None, "stale");
    assert_eq!(st.settle_links(&ch_id, hi + 1), Some(MAX_SETTLE_DELTA + 1));
    assert_eq!(st.settle_links(&ch_id, hi), None);
    // The cap is the ONLY new refusal: at exactly the cap from the climbed `highest` the
    // word IS hashed (2¹⁷ links), and a wrong one comes back as it always did.
    let s2 = MAX_CHANNEL_STEPS as u32;
    let err = x1_apply(&mut st, 9, merchant.sign(Tx::ChannelSettle { id: ch_id, word: garbage, step: s2 })).unwrap_err();
    assert_eq!(err, "invalid payword settlement proof");
    merchant.rollback();
    assert_eq!(st.channels[&ch_id].state.highest_step_settled, MAX_SETTLE_DELTA);
    // The second piece with the real word: the channel settles completely in two txs.
    assert!(x1_apply(&mut st, 10, merchant.sign(Tx::ChannelSettle { id: ch_id, word: H256(chain.pay(s2).unwrap()), step: s2 })).is_ok());
    assert_eq!(st.channels[&ch_id].state.highest_step_settled, MAX_CHANNEL_STEPS);
    assert_eq!(st.balance(&merchant.id, &usdc), MAX_CHANNEL_STEPS as Amount);
    assert_eq!(st.channels[&ch_id].escrow_remaining, 0, "nothing left in escrow: the merchant collected it all");
    // A fully settled channel refuses in O(1) on both sides of its top: stale at the top,
    // beyond max past it — never the cap, never a hash.
    let err = x1_apply(&mut st, 11, merchant.sign(Tx::ChannelSettle { id: ch_id, word: garbage, step: s2 })).unwrap_err();
    assert_eq!(err, "settle step invalid (stale, zero, or beyond max)");
    merchant.rollback();
    let err = x1_apply(&mut st, 12, merchant.sign(Tx::ChannelSettle { id: ch_id, word: garbage, step: s2 + 1 })).unwrap_err();
    assert_eq!(err, "settle step invalid (stale, zero, or beyond max)");
    merchant.rollback();
    assert_eq!(st.settle_delta(&ch_id, s2), None);
    assert_eq!(st.settle_links(&ch_id, s2 + 1), None);
}

// ---------------------------------------------------------------------------------
// The scratch copy (`State::scratch`): a second state that applies a block exactly as
// the original would, through the original's own verifier, and whose changes never reach
// the original. A node tries the transactions of a block it is about to propose on one.
// ---------------------------------------------------------------------------------

/// A verifier that answers as `JsonEchoVerifier` does and counts how often it is asked.
#[derive(Default)]
struct CountingEcho {
    calls: std::sync::atomic::AtomicUsize,
}

impl CountingEcho {
    fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl ProofVerifier for CountingEcho {
    fn verify_spend(&self, proof: &[u8], expected: &circuit::SpendPublic) -> bool {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        JsonEchoVerifier.verify_spend(proof, expected)
    }
    fn verify_mint(&self, proof: &[u8], expected: &circuit::MintPublic) -> bool {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        JsonEchoVerifier.verify_mint(proof, expected)
    }
}

/// The name of a transaction's kind. The match names every kind: a kind added to `Tx`
/// does not compile here until it is named, and `scratch_scene` then owes a transaction of
/// it.
fn scratch_kind(tx: &Tx) -> &'static str {
    match tx {
        Tx::Transfer { .. } => "transfer",
        Tx::MandateCreate { .. } => "mandate_create",
        Tx::MandateSpend { .. } => "mandate_spend",
        Tx::MandateRevoke { .. } => "mandate_revoke",
        Tx::ChannelOpen { .. } => "channel_open",
        Tx::ChannelSettle { .. } => "channel_settle",
        Tx::ChannelRefund { .. } => "channel_refund",
        Tx::MintToPool { .. } => "shield",
        Tx::ShieldedSpend { .. } => "shielded_spend",
        Tx::AccountCreate { .. } => "account_create",
        Tx::AssetRegister { .. } => "asset_register",
        Tx::AssetMint { .. } => "asset_mint",
        Tx::AssetBurn { .. } => "asset_burn",
        Tx::AssetFreeze { .. } => "asset_freeze",
        Tx::AssetPause { .. } => "asset_pause",
    }
}

/// How many kinds of transaction there are (`scratch_kind` names each).
const SCRATCH_KINDS: usize = 15;

/// The height and the block time of the block `scratch_scene`'s candidates are made for.
const SCRATCH_HEIGHT: u64 = 3;
const SCRATCH_TIME: u64 = 1_030;

/// What `scratch_scene` hands a test.
struct ScratchScene {
    /// A chain after two blocks: a mandate tree, a registered asset, two open channels (one
    /// of them past its expiry at `SCRATCH_TIME`) and a shielded note; the fee policy from
    /// its genesis and the three activation heights set to values that are not the defaults.
    state: State,
    /// The verifier that chain was given.
    verifier: Arc<CountingEcho>,
    /// Candidates for the block at `SCRATCH_HEIGHT`, in order, each well signed: one
    /// transaction of every kind that applies, and between them nine that apply refuses (an
    /// account that exists, a revoked mandate, an unknown channel, a proof that does not
    /// verify, a spent nullifier, a frozen account, a nonce that is not next, a fee the
    /// balance does not cover, an unknown account).
    candidates: Vec<SignedTx>,
}

/// The same scene at every call: every key, word and note is derived from fixed seeds.
fn scratch_scene() -> ScratchScene {
    use crate::assets::derive_asset_id;
    const M: Amount = 1_000_000;
    let usd = h(9); // == FEE_ASSET
    let mut org = Keychain::new(b"scratch-org");
    let mut agent = Keychain::new(b"scratch-agent");
    let mut merchant = Keychain::new(b"scratch-merchant");
    let mut issuer = Keychain::new(b"scratch-issuer");
    let mut faucet = Keychain::new(b"scratch-faucet");
    let mut shielder = Keychain::new(b"scratch-shielder");
    let mut poor = Keychain::new(b"scratch-poor");
    let mut stranger = Keychain::new(b"scratch-stranger"); // not in the genesis
    let genesis = Genesis {
        time: 1_000,
        accounts: vec![
            org.genesis(),
            agent.genesis(),
            merchant.genesis(),
            issuer.genesis(),
            faucet.genesis(),
            shielder.genesis(),
            poor.genesis(),
        ],
        alloc: vec![
            (org.id, usd, 50 * M),
            (agent.id, usd, M),
            (merchant.id, usd, M),
            (issuer.id, usd, M),
            (faucet.id, usd, 10 * M),
            (shielder.id, usd, 10 * M),
            (poor.id, usd, 50), // less than one fee
        ],
        fee: Some(GenesisFee { micro: 100, from_height: 1, asset: None }),
        assets: vec![],
    };
    let verifier = Arc::new(CountingEcho::default());
    let mut st = State::from_genesis(&genesis).unwrap();
    st.verifier = verifier.clone();
    st.multi_pool_from = 2;
    st.mandate_asset_from = 1;
    st.payword_cap_from = 1;

    let (m0, ma, mc, md) = (h(0xE0), h(0xE1), h(0xE2), h(0xE3));
    let mandate = |id, parent, holder, cap: Amount, tier| Tx::MandateCreate {
        id,
        parent,
        holder,
        asset: usd,
        rate_per_sec: 0,
        buffer_max: cap,
        per_tx_max: cap,
        initial_buffer: cap,
        expiry: 1_000_000,
        tier,
    };
    let usdc = derive_asset_id(&issuer.id, "USDC.t");

    // The shielded note of block 1, and its spend (the pool storyline's construction).
    let master: &[u8] = b"scratch-shield-master";
    let nk = circuit::derive_nk(master);
    let owner = circuit::address_tag(&circuit::spend_root(master, 2), &nk);
    let note = circuit::Note { value: (5 * M) as u64, owner, rho: [0x51; 32], rcm: [0x52; 32] };
    let cm = circuit::commit_note(&note);
    let shield = |value: Amount, commitment: [u8; 32]| Tx::MintToPool {
        asset: usd,
        value,
        commitment: H256(commitment),
        proof: serde_json::to_vec(&circuit::MintPublic { commitment, value: value as u64 }).unwrap(),
        stealth_ct: Vec::new(),
    };

    // ---- Block 1: the mandate tree, the asset and its first units, the first note.
    let b1 = vec![
        org.sign(mandate(m0, None, org.id, 40 * M, 2)),
        org.sign(mandate(ma, Some(m0), agent.id, 20 * M, 0)),
        org.sign(mandate(mc, Some(m0), merchant.id, 5 * M, 0)),
        issuer.sign(Tx::AssetRegister { asset: usdc, symbol: "USDC.t".into(), decimals: 6, policy: x1_policy("mfps") }),
        issuer.sign(Tx::AssetMint { asset: usdc, to: agent.id, amount: 5 * M }),
        shielder.sign(shield(5 * M, cm)),
    ];
    let r1 = st.apply_block(1, 1_010, &b1).unwrap();
    assert!(r1.iter().all(|r| r.result.is_ok()), "{r1:?}");

    // ---- Block 2: two channels under the agent's mandate; the first expires at 1,025.
    let words_old = PaywordChain::mint(b"scratch-seed", b"scratch-old", 100);
    let words_live = PaywordChain::mint(b"scratch-seed", b"scratch-live", 100);
    let words_new = PaywordChain::mint(b"scratch-seed", b"scratch-new", 10);
    let (tip_old, tip_live, tip_new) = (H256(words_old.tip()), H256(words_live.tip()), H256(words_new.tip()));
    let ch_old = State::derive_channel_id(&agent.id, &merchant.id, &tip_old, agent.next_nonce);
    let open_old = agent.sign(Tx::ChannelOpen {
        id: ch_old, mandate: ma, payee: merchant.id, asset: usd, tip: tip_old,
        unit_price: 1_000, max_steps: 100, expiry: 1_025,
    });
    let ch_live = State::derive_channel_id(&agent.id, &merchant.id, &tip_live, agent.next_nonce);
    let open_live = agent.sign(Tx::ChannelOpen {
        id: ch_live, mandate: ma, payee: merchant.id, asset: usd, tip: tip_live,
        unit_price: 1_000, max_steps: 100, expiry: 900_000,
    });
    let r2 = st.apply_block(2, 1_020, &[open_old, open_live]).unwrap();
    assert!(r2.iter().all(|r| r.result.is_ok()), "{r2:?}");
    let anchor = *st.pool.latest_anchor().unwrap();

    // The spend of the first note: 4 stay shielded, 1 is paid to the merchant.
    let (siblings, root) = full_tree_path(&[cm], 0);
    assert_eq!(root, anchor);
    let fee = M;
    let binding = circuit::tx_binding_for(&merchant.id.0, fee as u64);
    let (sig, ots_path) = circuit::spend_auth(master, 2, 0, &binding);
    let witness = circuit::SpendWitness {
        in_note: note,
        path: circuit::MerklePath { siblings, index: 0 },
        sig,
        ots_path,
        nk,
        out_note: circuit::Note { value: (4 * M) as u64, owner, rho: [0x61; 32], rcm: [0x62; 32] },
        out2_note: circuit::Note { value: 0, owner: [0x0F; 32], rho: [0x71; 32], rcm: [0x72; 32] },
        fee: fee as u64,
        tx_binding: binding,
    };
    let spend_public = circuit::run(&witness).expect("the witness satisfies the statement");
    let spend = Tx::ShieldedSpend {
        anchor: H256(anchor),
        nullifier: H256(spend_public.nullifier),
        out_commitment: H256(spend_public.out_commitment),
        out2_commitment: H256(spend_public.out2_commitment),
        fee,
        credit: Some(merchant.id),
        mandate: None,
        proof: serde_json::to_vec(&spend_public).unwrap(),
        stealth_ct: Vec::new(),
        stealth_ct2: Vec::new(),
    };
    let second_note = circuit::Note { value: M as u64, owner, rho: [0x53; 32], rcm: [0x54; 32] };

    // A new account for the faucet to create: its id derives from its first key.
    let newcomer_auth = Keychain::new(b"scratch-newcomer").commit_at(0);
    let newcomer = H256(shake256_32(DOM_ACCOUNT_ID, &[&newcomer_auth.0]));
    let create = Tx::AccountCreate { id: newcomer, auth_commit: newcomer_auth, asset: usd, amount: 2 * M };

    // ---- The candidates for block 3. A keychain is rolled back after a transaction that
    // apply refuses, so that its next transaction is signed for the nonce the chain holds.
    let mut candidates = Vec::new();
    candidates.push(org.sign(Tx::Transfer { to: merchant.id, asset: usd, amount: M }));
    candidates.push(faucet.sign(create.clone()));
    candidates.push(faucet.sign(create)); // refused: the account exists
    faucet.rollback();
    candidates.push(org.sign(mandate(md, Some(m0), merchant.id, M, 0)));
    candidates.push(agent.sign(Tx::MandateSpend { leaf: ma, to: merchant.id, amount: M }));
    candidates.push(org.sign(Tx::MandateRevoke { target: mc }));
    candidates.push(merchant.sign(Tx::MandateSpend { leaf: mc, to: merchant.id, amount: M })); // refused: revoked
    merchant.rollback();
    let ch_new = State::derive_channel_id(&agent.id, &merchant.id, &tip_new, agent.next_nonce);
    candidates.push(agent.sign(Tx::ChannelOpen {
        id: ch_new, mandate: ma, payee: merchant.id, asset: usd, tip: tip_new,
        unit_price: 1_000, max_steps: 10, expiry: 900_000,
    }));
    candidates.push(merchant.sign(Tx::ChannelSettle { id: ch_live, word: H256(words_live.pay(40).unwrap()), step: 40 }));
    candidates.push(merchant.sign(Tx::ChannelSettle { id: h(0xEE), word: h(1), step: 1 })); // refused: unknown channel
    merchant.rollback();
    candidates.push(agent.sign(Tx::ChannelRefund { id: ch_old }));
    candidates.push(shielder.sign(shield(M, circuit::commit_note(&second_note))));
    candidates.push(shielder.sign(Tx::MintToPool {
        asset: usd,
        value: M,
        commitment: h(0x77),
        proof: b"not a proof".to_vec(),
        stealth_ct: Vec::new(),
    })); // refused: the proof does not verify
    shielder.rollback();
    candidates.push(merchant.sign(spend.clone()));
    candidates.push(merchant.sign(spend)); // refused: the nullifier is spent
    merchant.rollback();
    candidates.push(issuer.sign(Tx::AssetRegister {
        asset: derive_asset_id(&issuer.id, "FIXED"),
        symbol: "FIXED".into(),
        decimals: 0,
        policy: x1_policy("-"),
    }));
    candidates.push(issuer.sign(Tx::AssetMint { asset: usdc, to: merchant.id, amount: M }));
    candidates.push(agent.sign(Tx::AssetBurn { asset: usdc, amount: M, destination: b"x".to_vec() }));
    candidates.push(issuer.sign(Tx::AssetFreeze { asset: usdc, account: agent.id, frozen: true }));
    candidates.push(agent.sign(Tx::Transfer { to: merchant.id, asset: usdc, amount: M })); // refused: frozen
    // not rolled back: the next transaction of the agent names a nonce that is not next
    candidates.push(agent.sign(Tx::Transfer { to: merchant.id, asset: usd, amount: 1 })); // refused: bad nonce
    candidates.push(issuer.sign(Tx::AssetPause { asset: usdc, paused: true }));
    candidates.push(poor.sign(Tx::Transfer { to: org.id, asset: usd, amount: 1 })); // refused: the fee
    candidates.push(stranger.sign(Tx::Transfer { to: org.id, asset: usd, amount: 1 })); // refused: unknown account

    ScratchScene { state: st, verifier, candidates }
}

/// A scratch copy is the state: the same commitment, height, time, fee policy, activation
/// heights, burned fees and block coverage, and the very verifier the state asks. A block
/// applied to the copy changes the copy and leaves the state as it was; the state then
/// applies the same block to the same receipts and the same commitment. An image made
/// through the snapshot path carries neither the configuration nor the verifier.
/// Caught mutant: apply to the state in the place of the copy; leave the verifier or one
/// configuration value out of the copy.
#[test]
fn a_scratch_copy_is_the_state_and_shares_its_verifier() {
    let scene = scratch_scene();
    let (mut st, verifier, candidates) = (scene.state, scene.verifier, scene.candidates);
    // block coverage, as a node installs it before it applies a block
    st.set_block_coverage([[0x5Au8; 32]].into_iter().collect());
    let before = st.state_commitment();

    let mut copy = st.scratch();
    assert_eq!(copy.state_commitment(), before);
    assert_eq!((copy.height, copy.time), (st.height, st.time));
    assert_eq!((copy.height, copy.time), (SCRATCH_HEIGHT - 1, 1_020));
    // the configuration: the values of the state, none of them a default
    assert_eq!((copy.fee_micro, copy.fee_from, copy.fee_asset), (100, 1, crate::FEE_ASSET));
    assert_eq!((copy.multi_pool_from, copy.mandate_asset_from, copy.payword_cap_from), (2, 1, 1));
    assert_eq!(
        (copy.fee_micro, copy.fee_from, copy.fee_asset, copy.multi_pool_from, copy.mandate_asset_from, copy.payword_cap_from),
        (st.fee_micro, st.fee_from, st.fee_asset, st.multi_pool_from, st.mandate_asset_from, st.payword_cap_from)
    );
    assert_eq!(copy.fees_burned, st.fees_burned);
    assert!(st.fees_burned > 0, "the two blocks of the scene burned fees");
    assert_eq!(copy.agg_cover, st.agg_cover);
    assert_eq!(copy.agg_cover.len(), 1);
    // the verifier is the state's own: one object, and its answers are counted in one place
    assert!(std::ptr::eq(Arc::as_ptr(&copy.verifier) as *const (), Arc::as_ptr(&st.verifier) as *const ()));
    let asked = verifier.calls();

    let on_the_copy = copy.apply_block(SCRATCH_HEIGHT, SCRATCH_TIME, &candidates).unwrap();
    assert!(on_the_copy.iter().any(|r| r.result.is_ok()) && on_the_copy.iter().any(|r| r.result.is_err()));
    assert!(verifier.calls() > asked, "the copy asked the state's verifier");
    assert_ne!(copy.state_commitment(), before, "the block changed the copy");
    assert!(copy.agg_cover.is_empty(), "and its coverage ended with its block");
    // the state is as it was
    assert_eq!(st.state_commitment(), before);
    assert_eq!((st.height, st.time, st.agg_cover.len()), (SCRATCH_HEIGHT - 1, 1_020, 1));

    // and it applies the same block to the same receipts and the same commitment
    let on_the_state = st.apply_block(SCRATCH_HEIGHT, SCRATCH_TIME, &candidates).unwrap();
    assert_eq!(format!("{on_the_state:?}"), format!("{on_the_copy:?}"));
    assert_eq!(st.state_commitment(), copy.state_commitment());

    // an image made through the snapshot path has neither the configuration nor the verifier
    let image = State::from_snapshot(st.to_snapshot());
    assert_eq!(image.state_commitment(), st.state_commitment());
    assert_eq!((image.fee_micro, image.fee_from, image.mandate_asset_from), (0, u64::MAX, u64::MAX));
    assert!(!std::ptr::eq(Arc::as_ptr(&image.verifier) as *const (), Arc::as_ptr(&st.verifier) as *const ()));
}

/// Over every kind of transaction: the receipts of a run on a scratch copy are apply's
/// receipts, and the copy after the run is the chain after it committed the kept list. The
/// candidates hold one applying transaction of each kind and nine that apply refuses. The run
/// on the copy takes the signatures as verified, as a proposer's dry run does; a chain of its
/// own applies the same list and verifies them. Then the chain commits only the transactions
/// the copy applied: every one applies, with the events the copy gave, and the chain stands
/// on the copy's commitment, because a refusal leaves the state as it was.
/// Caught mutant: let a refused transaction change the copy (a fee that is not given back, a
/// nonce that moves); make the copy without a configuration value.
#[test]
fn over_every_kind_the_scratch_runs_receipts_are_applys_and_its_end_is_the_chain_after_the_kept_list() {
    let scene = scratch_scene();
    let (mut chain, candidates) = (scene.state, scene.candidates);
    let mut twin = scratch_scene().state;
    assert_eq!(chain.state_commitment(), twin.state_commitment(), "the scene is the same at every call");

    // the run on the copy, and apply itself on a chain of its own
    let mut copy = chain.scratch();
    let verified = vec![true; candidates.len()];
    let dry = copy.apply_block_verified(SCRATCH_HEIGHT, SCRATCH_TIME, &candidates, Some(&verified)).unwrap();
    let applied = twin.apply_block(SCRATCH_HEIGHT, SCRATCH_TIME, &candidates).unwrap();
    assert_eq!(format!("{dry:?}"), format!("{applied:?}"), "the receipts of the run on the copy are apply's");
    assert_eq!(copy.state_commitment(), twin.state_commitment());

    // every kind applied once, and the nine refusals are there
    let kept_kinds: std::collections::BTreeSet<&str> = candidates
        .iter()
        .zip(&dry)
        .filter(|(_, r)| r.result.is_ok())
        .map(|(tx, _)| scratch_kind(&tx.payload))
        .collect();
    assert_eq!(kept_kinds.len(), SCRATCH_KINDS, "a transaction of every kind applied: {kept_kinds:?}");
    let refusals: Vec<&String> = dry.iter().filter_map(|r| r.result.as_ref().err()).collect();
    assert_eq!(refusals.len(), 9, "{refusals:?}");
    for words in [
        "account already exists",
        "revoked",
        "unknown channel",
        "pool proof rejected",
        "double spend",
        "frozen by issuer",
        "bad nonce",
        "protocol fee",
        "unknown account",
    ] {
        assert!(refusals.iter().any(|r| r.contains(words)), "{words}: {refusals:?}");
    }

    // the chain commits the kept list alone
    let kept: Vec<SignedTx> =
        candidates.iter().zip(&dry).filter(|(_, r)| r.result.is_ok()).map(|(tx, _)| tx.clone()).collect();
    let committed = chain.apply_block(SCRATCH_HEIGHT, SCRATCH_TIME, &kept).unwrap();
    assert!(committed.iter().all(|r| r.result.is_ok()), "{committed:?}");
    let events_on_the_copy: Vec<String> =
        dry.iter().filter(|r| r.result.is_ok()).map(|r| format!("{:?}", r.result)).collect();
    let events_on_the_chain: Vec<String> = committed.iter().map(|r| format!("{:?}", r.result)).collect();
    assert_eq!(events_on_the_copy, events_on_the_chain);
    assert_eq!(chain.state_commitment(), copy.state_commitment(), "the chain after the kept list is the copy");
}
