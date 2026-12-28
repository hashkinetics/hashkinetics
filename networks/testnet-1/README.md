# HashKinetics testnet-1 — join as a full node

> **Current release: v0.19.15 (2026-12-28, client-only, hardening. It renews how a validator keeps its one-time signing keys, how a node starts when a file in its home is damaged or missing, what a proposer puts into a block, who may call a node's operator methods, how a node treats its peers, and what a node does when a disk fills. Credits follow with the details. A new section `[hk_p2p]` in config.toml, two operator views, `hk_p2pInfo` and `hk_signerInfo`, and a new offline command, `hk-node close-sign-record` (`docs/RPC.md`, `docs/VALIDATOR-ONBOARDING.md`). A source build needs Rust 1.89. It changes no rule for which blocks are valid and has no activation height, but every node restarts on it once, with a gap, validators one at a time; read the notes on the new files in a validator home before you upgrade; your node's peer id does not change if it runs v0.19.10 or later, and from an older release it changes once, as at v0.19.10). Before it v0.19.14 (2026-12-22, client-only, security and hardening. This release hardens how a node starts and restores, how a validator signs, how the consensus engine keeps its log and handles certificates, and what a node reports about its validator set. The details follow once every seat has upgraded. Credits follow with the details. `hk_chainInfo` and `hk_getValidators` answer two new fields, `set_hash` and `seats_hash` (`docs/RPC.md`). A source build needs Rust 1.89. No activation height, but every node restarts on it once, with a gap; your node's peer id does not change if it runs v0.19.10 or later, and from an older release it changes once, as at v0.19.10). Before it v0.19.13 (2026-11-22, client-only, security — how a node handles peer-to-peer frames and handshakes, votes on proposals, admits transactions and serves sync is hardened; some of the issues were reported privately, and the details follow once every seat has upgraded; a node holds its value-sync response budget to what one request-response frame carries, so no `config.toml` needs an edit; six new `hk_submitTx` / `hk_gossipTxs` answers (`docs/RPC.md`); no consensus rule, no height, but every node restarts on it once, with a gap; your node's peer id does not change if it runs v0.19.10 or later, and from an older release it changes once, as at v0.19.10). Before it v0.19.12 (2026-11-16, client-only, security — proposal handling, transaction admission and block reads hardened against issues reported privately, the details once every seat has upgraded; a damaged signer state file retires its tree; sealed key files open only within the KDF bounds; a validator restarted in the middle of a height finishes it — a node stuck that way on an older release recovers when restarted on this one; no consensus rule, no height, but every node restarts on it once, with a gap; your node's peer id does not change if it runs v0.19.10 or later, and from an older release it changes once, as at v0.19.10). Before it v0.19.11 (2026-11-08, client-only, security — the aggregation door `hk_submitBundle` is closed by default; every node restarts on it once, with a gap) and v0.19.10 (2026-11-03, client-only, security — VZ-2: the "abstain while behind" evidence is signature-verified and power-weighted, so a peer without a validator key can no longer silence a node; no consensus rule, no height, but every node restarts on it once, with a gap; your node's peer id changes once). Before them v0.19.9 (2026-10-22, client-only, security — RZ-1: a malformed consensus signature is refused instead of panicking the verifier, which could leave a seat quiet until restarted; no consensus rule, no height, but every validator restarts on it once, with a gap). Before it v0.19.8 (2026-10-09, security — R18: PayWord settlement bounded, a CONSENSUS CHANGE active since height 2,038,500: every node must run ≥ v0.19.8) and v0.19.6 (2026-10-06, security — R17: asset-bound mandates, a CONSENSUS CHANGE active since height 1,872,500: every node must run ≥ v0.19.6; validators restart on it once, with a gap). Previous: v0.19.4 (2026-09-22, client-only, security — R16: the signer's state write is durable; validators restart on it once, with a gap); before it v0.19.3 (2026-09-13, client-only — N2: a restarted validator always learns its peers' gossipsub subscriptions; operators restart with a gap: stop, wait 45 s, start, never a rolling restart). Consensus rules: v0.19.0 (2026-09-09) — P6: one shielded pool per asset, a CONSENSUS CHANGE that activated at height 190,000 on 2026-09-09: every node must run ≥ v0.19.0 to follow the chain past it** (nothing changed at the height itself; the first second-asset shield after it — the bridged `USDC.sep`, at height 214,097 — is the block an older node rejects and islands on). Between them, client-only and with no deadline: v0.19.1 (2026-09-09) carries the bridge subcommands and a CLI wallet bound to a real account; v0.19.2 (2026-09-13) lets the faucet drip issued assets (P6.2 — test USDC in the wallets). v0.18.2 (2026-09-08, client-only) made every consensus signature ~2,500× cheaper and paces blocks to a 1 s floor. Before P6, v0.18.1 was the minimum from height 110,000 (the G1 activation; a node still on ≤ v0.17 — or on the withdrawn v0.18.0, which named 200,000 — stopped following there). `CHECKSUMS` in this directory carries the sha256 rows for the release assets — hk-node v0.13.0 through v0.19.15 (v0.19.5 and v0.19.7 were built and never released), the desktop wallet builds up to v0.15.0, the Linux zip v0.14.1, and the Android APKs v0.2.0 and v0.3.0 — verify before you run anything. (Since v0.17.0 the node verifies with a verify-only STARK client — a restart costs seconds and the resident set is tens of MiB; since v0.15.1 the kit carries the verifying keys, `vks.json`, and the node's client speaks https; since v0.15.2 your node advertises its version to its peers and shows up on [hashkinetics.org/network#live](https://www.hashkinetics.org/network#live) the moment it connects to the gateway). Minimum to sync: v0.13.0 — testnet-1 launched 2026-09-02 from a fresh
> genesis with the protocol fee (100 micro per envelope, burned) **bound in the genesis
> from height 1** and the faucet treasury allocated at genesis — no activation heights,
> no coordinated rolls for the fee. Appended transaction kinds activate by height instead:
> the first validator-set change makes v0.14.0 the minimum, the first issued-asset
> transaction makes v0.15.0 the minimum — an older node halts at that block by design. (Its predecessor, `staging-1`, ran
> 2026-08-27 → 2026-09-02, stopped at height 107,182 and is archived — see `../staging-1/`.)

The public testnet (the chain behind [hashkinetics.org/explorer](https://www.hashkinetics.org/explorer)
and `https://rpc.hashkinetics.org`). The validator set as it is now is read live (`hk_getValidators` on that RPC); at genesis it was the four founding seats,
and seven external operators were admitted on the running chain between 2026-09-05 and
2026-09-12 (≈ 1,271,700 blocks at ≈ 1.6 s/block on 2026-09-26); anyone
can run a **full node** that syncs it, verifies every block, and serves its own RPC
and explorer. External operators start as **observers**; since v0.14.0 a voting seat
is admitted on the RUNNING chain by a certificate approved by more than ⅔ of the
current seats' root keys — no new genesis (`docs/V1-VALIDATOR-SET-CHANGES.md`)
(`docs/VALIDATOR-ONBOARDING.md`). From height 110,000 (v0.18.1, bootstrap governance)
the four genesis seats weigh 4 each by a published rule, so the founding seats hold more
than ⅔ on their own while `hk_getValidators` on `https://rpc.hashkinetics.org` answers `founders_alone_decide: true` (the powers and the quorum are in the same answer;
seat #11 on 2026-09-12 was the last admitted on founding approvals alone — from the next admission onward
every admission certificate carries an external co-signature by policy (the rule, checked against the
current set, forces it once `founders_alone_decide` in that answer is `false`, by further admissions or by the handover)); the weight returns to external
seats by `SetPower` certificate on a dated milestone (`docs/V1-VALIDATOR-SET-CHANGES.md` §6).
**Every node must run ≥ v0.19.0 (the consensus rules since height 190,000). Every node must run ≥ v0.19.6 from height 1,872,500 (R17, the asset-bound mandate rule) and ≥ v0.19.8 from height 2,038,500 (R18, the PayWord settlement caps); run the current release, v0.19.15 (hardening, client-only — every node restarts on it).** Since v0.15.0 the chain carries **issued assets**:
an issuer registers an asset, mints, burns, freezes and pauses under a policy fixed at
registration, with supply in the state commitment (`docs/X1-ISSUED-ASSETS.md`;
`hk-node asset …`, `hk_getAssets`). Just want to use it? `https://www.hashkinetics.org/faucet`
and the wallets — Windows v0.15.0 and the Android app on Google Play (0.4.2); both wallets have carried test `USDC.sep` beside `HKN` since 2026-09-13 (`docs/WALLET-GUIDE.md`); every transaction pays 100 micro. Bridged `USDC.sep` comes from Sepolia USDC through the B1 bridge (`docs/BRIDGE-GUIDE.md`; 1-of-1 founder-run attestor, labelled as such).

**Identity, not topology, defines the network.** The `genesis.json` here — chain id,
validator roots, vk pins — IS the network. A node on this genesis with these peers is
on the real chain; a node that generates its own genesis is simply running a private
devnet (also fine — that's what the demos use). Nothing can fork this chain without
⅔ of its validator keys, so an "accidental island" is impossible: you're either
verifying our history from block 1 or you're on your own chain by construction.

## Join (one screen)

```bash
git clone https://github.com/hashkinetics/hashkinetics
cd hashkinetics/chain && cargo build --release

# your node identity (never leaves your machine):
./target/release/hk-node keygen ~/hk-testnet-1 my-observer

# the network artifacts (this directory): the pinned genesis AND the verifying keys
cp ../networks/testnet-1/genesis.json ~/hk-testnet-1/genesis.json
cp ../networks/testnet-1/vks.json     ~/hk-testnet-1/vks.json      # since v0.15.1: verify without our prover

# config with the published bootstrap peers:
./target/release/hk-node config-gen ~/hk-testnet-1 \
  --listen /ip4/0.0.0.0/tcp/27000 \
  --peers $(paste -sd, ../networks/testnet-1/PEERS.txt)

./target/release/hk-node start ~/hk-testnet-1
```

**The verifier must be wired to sync**, and since v0.15.1 the kit carries what it needs:
`vks.json` holds the three SP1 verifying keys (104 bytes each); the node reads
`<HOME>/vks.json` (or `HK_VKS_FILE=<path>`), checks every key against the genesis
`vk_pins`, and verifies every STARK locally — **no prover connection, ever**. A
tampered or foreign `vks.json` is refused at startup (`PIN MISMATCH`). The old way,
`HK_PROVER_URL=https://prover.hashkinetics.org` (fetch the same keys from our prover at
startup), still works — and since v0.15.1 the node's own HTTP client speaks https, which
it did not before: on v0.13–v0.15.0 that instruction was impossible on the stock binary
(found by the first external operator, 2026-09-05; `docs/INCIDENTS.md` #10). Without a
verifier a node on this genesis refuses to start (K5) rather than wedge at the first
shielded block.

Startup must print `SP1 pool verifier wired from the vks file` and `verifying keys MATCH the genesis pins`, then sync heights.
Regenerate the file yourself if you distrust ours: `hk-node vks-fetch https://prover.hashkinetics.org -o vks.json --genesis genesis.json` writes it only if the keys match the pins.
Your RPC is at `:26000` — point `explorer/index.html` at it and you have your own
window into the chain, served from your own verification.

## Verify you're on the real network

The genesis fingerprint (SHA-256 of `genesis.json` in this directory):

```
4e4ea68d48cba1ad4cc7155c19e7768f1fa2cbc99ba0f2b47c58948ec9e971c7
```

Check it (`sha256sum genesis.json`) before starting your node. Then, running:

```bash
curl -s -X POST http://127.0.0.1:26000 -d '{"method":"hk_chainInfo","params":{}}'
```

The `chain_id` and `app_hash` at any height must match what
`https://rpc.hashkinetics.org` reports — same input, same hash, no trust required.

## Notes

- Observers hold a validator keypair (from `keygen`) but are not in the validator
  set: you sync and verify, you don't vote. No stake, no cost, no GPU (testnet-1). At mainnet a node needs a Node Key — a software license, not a token; Node Keys are available at https://nodes.hashkinetics.org. Keep that
  key: it is exactly what a seat admission (v0.14.0) registers, and the seated node
  starts voting from the next height with no restart.
- Bootstrap peers are DNS-based (`PEERS.txt`) — IPs may change; the names won't.
- The chain id is bound to genesis: a node reports `hashkinetics-1-<first 8 hex of
  the genesis digest>` — for this network, `hashkinetics-1-4e4ea68d`. A node on a
  different genesis reports a different id and is visibly not this chain. `hk_chainInfo`
  also returns the full `genesis_digest` (the fingerprint above).
- Identity, not topology: nodes **refuse to peer across genesis**. A node whose genesis
  digest differs from ours is dropped at connect time, so an "island" chain cannot attach
  to the network — you are either syncing OUR genesis from block 1 or on your own chain.
- Syncing crosses validator-key-rotation boundaries (v0.10.7): certificates are
  verified against the set as of their height, so a fresh node can walk the whole
  chain from block 1 — including every epoch the validators have rotated through.
- Fees: every transaction envelope pays **100 micro** of the test asset (burned). Keep a
  little balance back — a full-balance sweep refuses honestly. `hk_chainInfo.fee` shows
  the policy and the running burn counter.
- Memory (v0.13.0, R10 v2): a node keeps only the newest 512 decided heights in RAM
  (`HK_DECIDED_WINDOW`) and serves older history to syncing peers straight from its
  block log; a restart resumes at the chain's height whatever the block log looks like.
  `hk_chainInfo.history` shows what a node can serve from disk.
- Sync throughput: solved. v0.10.8 parallelized catch-up verification (R5.2) —
  measured **71 blocks/min** on deep backlogs on staging-1 (up from ~2),
  faster than the chain advances — and since v0.10.9 syncing spends **zero**
  signer leaves.
