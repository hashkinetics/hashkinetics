# HashKinetics ($HKN)

**A post-quantum L1 that enforces AI-agent spending limits it cannot see.**

[**hashkinetics.org**](https://www.hashkinetics.org) · [**Live explorer**](https://www.hashkinetics.org/explorer) · [**Public RPC**](https://rpc.hashkinetics.org) · [**X @hashkinetics**](https://x.com/hashkinetics) · [**Discord**](https://discord.gg/Q7qF87Bzbh) · [**Telegram**](https://t.me/hashkinetics) · validators@hashkinetics.org · [**Node Keys**](https://nodes.hashkinetics.org)

`testnet-1: LIVE since 2026-09-02` · `node v0.19.15 (current release; hardening, client-only) · consensus v0.19.0 + the R17 / R18 rules (heights 1,872,500 / 2,038,500) · wallet v0.15.0 (test USDC) · Android wallet 0.4.2 on Google Play (test USDC)` · `validator set: live from hk_getValidators` · `seats change on the running chain (v0.14.0)` · `bootstrap governance: genesis seats weigh 4 from height 110,000 (v0.18.1)` · `issued assets with issuer controls (v0.15.0)` · `spend proof: 1.24 s (GPU)` · `274 tx/s storm-measured` · `testnet only`

---

## The idea in 90 seconds

AI agents already pay for things (x402 crossed hundreds of millions of transactions in year one) and already lose money (a third of enterprises running agents report direct financial losses). Every vendor's answer is a spending cap **in an app layer** — a promise, revocable by whoever holds the API.

HashKinetics moves the cap into consensus:

- **Allowances, not keys to the vault.** An organization funds a hierarchical **MandateTree**; agents get drip-fed, capped budget envelopes. An overspend isn't declined by a server — it's **refused by the chain**, with a signed receipt (`insufficient buffer at depth 1`). Revocation cascades through the subtree in one transaction.
- **Shielded by default.** Balances, amounts and recipients live in a commitment pool (STARK spend proofs verified in-consensus, ML-KEM-768 stealth addresses); the account that submits a shielded payment is public. The chain enforces budgets **over balances it cannot read**. The chain's STARK proofs are not zero-knowledge (SP1's documentation), so a proof can reveal some information about the transaction it proves. There is **no master view key — structurally, not by policy**.
- **Lawful disclosure without surveillance.** One-time, offline-verifiable disclosure packages and epoch-scoped viewing keys: a court can compel exactly one payment or one epoch — measured: one key opened its payment and **0 of the other 21**.
- **Hash functions only.** Every signature that moves money or votes in consensus is hash-based (SLH-DSA roots, LMS/HSS operational trees, WOTS, PayWord). STARK proofs — no pairings, no lattice signatures in the money path. The one assumption a quantum computer doesn't touch.
- **Machine-speed micropayments.** PayWord channels: 1,000 metered API calls settle as ONE on-chain transaction; each payment costs the payer a 32-byte preimage and the verifier one hash.

## Live right now

A public **testnet-1** runs since 2026-09-02 (the validator set as it is now: `hk_getValidators` on `https://rpc.hashkinetics.org`, or [hashkinetics.org/network](https://www.hashkinetics.org/network)) — real hash-signed BFT, pinned genesis, protocol fee bound into the genesis from block 1, shielded pool active (one pool per asset since height 190,000), ≈ 1,858,600 blocks at ≈ 1.3 s/block by 2026-10-06 (1,858,614 at 15:11 UTC); the current release is v0.19.15 (2026-12-28, hardening, client-only — no activation height; every node restarts on it) (consensus rules v0.19.0 plus the R17 and R18 rules active since heights 1,872,500 and 2,038,500; its predecessor staging-1 ran 107k blocks and is archived). Every release since launch has rolled onto the running chain, with no new genesis — v0.13.2 (hardening), v0.14.0 (seat changes), v0.15.0 (issued assets), v0.17.0 (verify-only client), v0.18.1 (bootstrap governance), v0.19.0 (one pool per asset), through v0.19.3 (2026-09-13, client-only), v0.19.4 (2026-09-22, security), v0.19.6 (2026-10-06, security + the R17 consensus rule at 1,872,500), v0.19.8 (2026-10-09, security + the R18 consensus rule at 2,038,500) and the client-only security releases since, through v0.19.12 — and seven external seats were admitted on the running chain between 2026-09-05 and 2026-09-12.

- **Explorer:** [hashkinetics.org/explorer](https://www.hashkinetics.org/explorer) — commitments, nullifiers, one running total. Payments inside the shielded pool put no amount, recipient or memo on the chain in the clear; the account that submits one is public. The chain's STARK proofs are not zero-knowledge (SP1's documentation), so a proof can reveal some information about the transaction it proves.
- **RPC:** `https://rpc.hashkinetics.org` (JSON-RPC over POST; try `{"method":"hk_chainInfo","params":{}}`).
- The pool shows a **$8 shielded economy** placed by the public demo suite: mandate-fed purchases, stealth bonuses wallets discovered by scanning, a rogue agent refused on-chain, and a disclosure package verified offline.
- Validator epochs are public: when a validator rotates its consensus tree under its SLH-DSA root, the explorer shows the new epoch badge. Rotations are **automatic** since v0.10.5 (leaf-budget threshold) — the fleet has rotated itself through dozens of epochs unattended, zero blocks missed.
- **The chain's identity is cryptographic:** `chain_id` is derived from the genesis digest (testnet-1: `hashkinetics-1-4e4ea68d`; staging-1 was `hashkinetics-1-557f2ea6`), `hk_chainInfo` returns the full fingerprint, and nodes **refuse to peer across genesis** — you are either verifying this history from block 1 or you're on your own chain, by construction (v0.10.6).
- Since v0.10.7, commit certificates verify against the validator set **as of their height** — a new node syncs from genesis across every key-rotation boundary in the chain's history. That's what makes external validators possible on a chain whose keys retire themselves. Since v0.14.0 the **validator set itself changes on the running chain** — a seat is admitted or removed by a certificate approved by strictly more than ⅔ of the current seats' root keys, no new genesis (`docs/V1-VALIDATOR-SET-CHANGES.md`; rolled to the fleet 2026-09-04, chain never paused).
- Since v0.15.0 the chain carries **issued assets**: an issuer registers an asset under an id only it can claim (`H(issuer ‖ symbol)`), mints, burns, freezes an account and pauses the asset under a policy fixed at registration; per-asset supply lives in the state commitment and every movement of a registered asset passes one gate — the floor a stablecoin issuer needs before it deploys (`docs/X1-ISSUED-ASSETS.md`; `hk_getAssets` on the public RPC; devnet gate 40/40).

## Field report: the chain that refused to reuse a leaf

On 2026-08-28 the staging chain **halted itself at height 10,848**. A validator's LMS/HSS operational tree holds ~32,768 one-time signatures; at ~3 consensus signatures per height, that's ~10.9K blocks — and the fuse burned on schedule. Faced with signing leaf 32,769, the node **panicked rather than reuse a one-time key**. That is the designed behavior: reserve-then-sign, persisted before release, no reuse under any failure that preserves the last durable write (the directory entry is fsynced too since v0.19.4 — R16).

Recovery was the designed path too: rotation certificates signed by the stateless SLH-DSA root (which never exhausts), quorum re-formed, the rotated epoch visible on the public explorer. The outage was an ops gap, not a crypto gap — the trigger for automatic rotation wasn't armed. The fixes shipped as the R-series (v0.10.5–v0.10.8): threshold rotation that fires itself, survivable exhaustion, peer-carried revival certs (`issue-rotation` + `hk_submitRotation` — used for three real revivals since), leaf-budget gauges, continuation-driven sync, and per-height validator-set verification. Operator guidance: `docs/VALIDATOR-ONBOARDING.md` §7.

We publish incidents like this because a settlement rail's credibility is its failure behavior. **The chain chose halt over key reuse. That's the product working.**

## Measured numbers (receipts, not projections)

Everything below was measured on real hardware and is reproducible from this repo. Full provenance: `docs/CAPACITY-SHEET.md`.

| What | Number | Where |
|---|---|---|
| Shielded spend proof (full statement: commitment, 32-level Merkle, in-circuit WOTS auth) | **1.24 s** | SP1-CUDA, RTX 5090 |
| Chain throughput, storm-measured end-to-end (submit→commit, 4 validators) | **274 tx/s sustained** (1,024-cap config) · 123 tx/s (256-cap) | `hk-node storm` |
| Aggregation curve, N=4→256 (6 points, linear, no wall) | **T_agg(N) ≈ 2.66 s + 0.2882 s·N** | `hk-node agg-bench` |
| 256 shielded spends folded to ONE proof | **75.4 s, one GPU** | same run |
| Aggregate proof size at ANY N | **1,242 KB, constant** | 4 txs or 256 — same bytes |
| Validator cost per block of shielded txs | **ONE STARK verify (~100 ms), constant in N** | in-consensus |
| Crash recovery | `kill -9` all four validators → **byte-identical state commitment**, resume not resync | durable store |
| Micropayments | 1,000 metered calls settled by **one 32-byte word** | PayWord channels |
| Disclosure scope | one key opened its payment, **0 of 21 others** | CVA packages |

Numbers we do **not** claim: anything WAN-paced (not measured yet), anything audited (nothing is audited yet), any TPS beyond the measured configs. The aggregation farm table extrapolates the measured curve and says so: ~296 GPUs of this class saturate 1,024 shielded proofs/s, measured sequentially — concurrency only improves it.

## Try it (10 minutes, one machine)

Runs in WSL2/Linux (the SP1 verifier is POSIX-only). Rust stable required; GPU only needed for *proving* (verification is CPU-cheap; a devnet without shielded proving needs no GPU).

```bash
git clone https://github.com/hashkinetics/hashkinetics
cd hashkinetics/chain && cargo build --release

# 4-validator devnet (add --prover-url http://127.0.0.1:9911 if the GPU prover is up):
./devnet.sh --fresh -n 4

# the six-act machine economy (budgets, stealth pay, a refused rogue, offline disclosure):
./target/release/hk-node demo-economy http://127.0.0.1:26000

# load harness — reproduce the 274 tx/s row yourself:
./target/release/hk-node storm http://127.0.0.1:26000

# the aggregation curve (needs the GPU prover, zkvm-bakeoff/sp1):
./target/release/hk-node agg-bench http://127.0.0.1:9911 --n 4,10,25
```

Every claim in the table above has a command that reproduces it.

## Get ON the chain (since v0.11 — the front door; v0.13.0 pays shielded too)

You no longer need a genesis seat — and you no longer need a terminal. **Windows users: download `HashKinetics-Wallet.exe` v0.15.0 (2026-09-13, attached to release v0.19.2; sha256 `6120771f…`)** (unsigned testnet build — SmartScreen will warn; verify the published sha256): create a wallet, tap the faucet, pay anyone. **Android users: [HashKinetics Wallet on Google Play](https://play.google.com/store/apps/details?id=org.hashkinetics.wallet) (0.4.2 as of 2026-12-21; Android 8.0 or newer, 64-bit; Google Play installs it and brings its updates)** — the same journey, the same files, receive by QR. Your keys never leave your machine, and your first payment signs with your own hash-based one-time key at index 0.

One writer per wallet directory: never open the same `account.json` / `shield.json` from two running wallets; never run the `hk-node` CLI (`account-send`, `account-create`, `asset …`, `wallet …`) on a directory a running wallet has open, nor two CLI commands on one directory at once — the CLI writes the same `account.json`; and never keep a wallet directory in a cloud-synced folder opened on two machines. Two writers over one `account.json` can sign two transactions at the same one-time ratchet index, and two over one `shield.json` can both hand out the same one-time spend key (`docs/WALLET-GUIDE.md` §5).

Prefer the CLI? Generate a keychain locally, paste one string into the faucet, and you hold a funded, spendable account whose id nobody can squat (`id = H(auth commit)`, checked in consensus):

```bash
# 1 · keys are born on YOUR machine and never leave it
./target/release/hk-node account-new ~/my-account       # prints your account id + auth commit

# 2 · paste the AUTH COMMIT at https://www.hashkinetics.org/faucet  (or curl the faucet directly)

# 3 · you're a chain user — check, then pay anyone:
./target/release/hk-node account-balance https://rpc.hashkinetics.org ~/my-account
./target/release/hk-node account-send ~/my-account https://rpc.hashkinetics.org <TO-ID> 50000
# or sponsor a friend onto the chain from your own balance:
./target/release/hk-node account-create ~/my-account https://rpc.hashkinetics.org <THEIR-AUTH-COMMIT> 10000
```

Your first spend signs with your own hash-based ratchet at index 0 — the same one-time-signature discipline the validators live by, in your hands. ⚠ v0.11.0 is a consensus-breaking upgrade: nodes below it cannot decode blocks containing an account creation.

Then **watch it land**: the explorer at [hashkinetics.org/explorer](https://www.hashkinetics.org/explorer) now answers *anything* — paste a block height, a transaction id, an account id, or a nullifier into one search box and get the full picture, with shareable deep links (`#tx=…`, `#account=…`, `#block=…`). The wallet links every payment straight to its proof on-chain. Shielded holdings are not on the chain in the clear, so the explorer cannot show them. (v0.11.2) **Since v0.13.0 the wallet is fee-aware and shielded:** it shows the chain's fee, refuses locally what the chain would refuse, and can shield, unshield, pay a stealth address and export a one-time disclosure — proofs made on the public prover (trusted with the value of each spend it proves until the circuit change; see the honesty ledger below). **Since wallet v0.15.0 / Android v0.3.0 (2026-09-13, P6.2) both wallets carry every registered asset:** an asset dropdown (chips on Android) — `HKN`, `USDC.sep`, anything the chain registers — with the balance, Send and the whole shielded panel following the choice in that asset's own pool, plus a **Get test USDC** button (the faucet's `USDC.sep` float is bridged from Sepolia, never minted). The desktop wallet is now a shell over `hk-wallet-core` v0.2.0, the same library the Android app runs.

## Issue an asset (since v0.15.0 — the floor a stablecoin issuer needs)

Any funded account can become an issuer. The asset id is derived from *your* account and the symbol, so nobody can squat it; the policy you register with is the policy the chain enforces forever after — mint, freeze an account, pause the asset, allow shielding — and every movement of your asset passes one consensus gate. Supply lives in the state commitment; `hk_getAsset` reports it with the node's own conservation check.

```bash
# the id your account gets for a symbol (offline)
./target/release/hk-node asset-id ~/my-account USDC.t

# register (policy flags: m=mintable f=freezable p=pausable s=shieldable, or - for none), then mint, freeze, pause, burn
./target/release/hk-node asset register ~/my-account https://rpc.hashkinetics.org USDC.t 6 mfps
./target/release/hk-node asset mint     ~/my-account https://rpc.hashkinetics.org <ASSET-ID> <TO-ID> 5000000
./target/release/hk-node asset freeze   ~/my-account https://rpc.hashkinetics.org <ASSET-ID> <ACCOUNT-ID>   # unfreeze to lift
./target/release/hk-node asset pause    ~/my-account https://rpc.hashkinetics.org <ASSET-ID>                # unpause to lift
./target/release/hk-node asset burn     <holder-dir> https://rpc.hashkinetics.org <ASSET-ID> 1000000 <DESTINATION-hex>
./target/release/hk-node asset info     https://rpc.hashkinetics.org USDC.t@<YOUR-ACCOUNT-ID>            # supply, burned, paused, frozen, conserved
```

A frozen account's transfer comes back as `rejected: frozen by issuer`; a paused asset's as `rejected: asset paused` — receipts the explorer shows. What is *not* here yet: attested minting verified **in consensus** — since 2026-09-09 `USDC.sep` is minted by its issuer account against Sepolia USDC locked in `HKVault`, and a burn naming a Sepolia address is turned into an `unlock`, but the attestation is a 1-of-1 founder-run service off-chain (B1, `docs/BRIDGE-GUIDE.md`, labelled as such); the in-consensus attested-mint path with a bonded hash-signed relayer is designed, not built; every issued asset on testnet-1 is a test asset. Rule, gates and commitment layout: `docs/X1-ISSUED-ASSETS.md`. ⚠ The first asset transaction on testnet-1 makes v0.15.0 the minimum node version from that block.

## Run a full node on testnet-1 (now, no permission needed)

`networks/testnet-1/` holds the pinned genesis, the bootstrap peers and — since v0.15.1 — the three STARK verifying keys (`vks.json`, pinned by the genesis, so your node verifies every proof locally and never depends on our prover). Clone, build, point your node at them, and you're syncing and independently verifying the live chain, serving your own RPC and explorer — and, since v0.15.2, shown on the network's live roll call ([hashkinetics.org/network#live](https://www.hashkinetics.org/network#live), read from the gateway's own peer table through `hk_getPeers`) the moment you connect. One screen of commands, no GPU, no stake: `networks/testnet-1/README.md` (run the current release, v0.19.15 — hardening, client-only; v0.19.0 is the consensus minimum since height 190,000, v0.19.6 from 1,872,500 and v0.19.8 from 2,038,500 — each consensus change raises the minimum at the block where it first applies). The genesis digest is the network's fingerprint; your node's `app_hash` at any height must equal what `rpc.hashkinetics.org` reports — same input, same hash, no trust required.

### Keys at rest and disk (since v0.16.0)

Every secret file — the validator seed, `account.json`, `wallet.json`, the GUI's `shield.json` — can be stored **sealed**: `hk-node key-seal ~/hk-validator`, `hk-node account-seal <DIR>`, or the wallet's *Protect with a passphrase* (Argon2id 512 MiB, ≈1 s once per unlock → XChaCha20-Poly1305; the passphrase comes from `HK_KEY_PASSPHRASE` / `HK_WALLET_PASSPHRASE`, a `_FILE`, a systemd `LoadCredential=`, or a prompt; weak passphrases are refused, `hk-node passphrase-new` prints seven random words, and an optional key file — `hk-node keyfile-new`, `*_KEYFILE` — is a second factor the backup never carries). Plain files keep working; sealing is per file and reversible. On disk, committed blocks are packed into 1,024-block segments off the commit path, whole old segments can be pruned with `HK_RETAIN_BLOCKS`, and the search index survives restarts (`docs/VALIDATOR-ONBOARDING.md` §5a–5b). The faucet runs as a hot wallet with a small float refilled from a cold treasury (`docs/FAUCET-RUNBOOK.md`).

## Run a validator

The testnet recruits external validators now — one Linux box, **no GPU, no stake, no cost** — and external seats are admitted on the running chain (the set as it is now: `hk_getValidators` on `https://rpc.hashkinetics.org`, or [hashkinetics.org/network](https://www.hashkinetics.org/network)): on 2026-09-05 an independent operator who had re-verified the chain from genesis on the public kit was admitted on the running chain by a certificate from 3 of the 4 founding seats' roots (block 72219, effective 72220), and on 2026-09-06 a second operator by 4 of 5 (block 96629, effective 96630 — every approval signed from a sealed key file); six seats from block 96630, no new genesis, chain never paused; on 2026-09-07 a third operator was seated in block 128613 by the four founding seats alone (the first admission under G1) — eleven seats by 2026-09-12 (the eighth seated 2026-09-09 in block 209,149; the ninth and tenth on 2026-09-11 in blocks 303,291 and 319,494, each after its stated app_hash matched the public chain; the tenth is the first professional operator, running PoS infrastructure since 2018; the eleventh on 2026-09-12 in block 379,143 — the last seat admitted on founding approvals alone). **From height 110,000 (v0.18.1, G1 bootstrap governance) the four genesis seats weigh 4 each** — a published rule in the binary, not a certificate — so the founding fleet holds more than ⅔ on its own while `hk_getValidators` on `https://rpc.hashkinetics.org` answers `founders_alone_decide: true`: an external seat can then neither stall the chain by going down nor veto a set change, a new seat can be admitted on founding approvals alone, and the weight comes back to external seats by `SetPower` certificate on a dated schedule with a receipt (`docs/V1-VALIDATOR-SET-CHANGES.md` §6). Your keys are generated on your machine and never leave it; your permanent identity is a stateless SLH-DSA root; exhaustion and downtime are liveness faults only, never fund-loss — proven the hard way: this network's val-0 ran its tree to zero, was revived by a root-signed cert carried through a peer (`issue-rotation` → `hk_submitRotation`), and rejoined with a fresh tree. The whole flow is in this repo.

At mainnet each node needs a Node Key — a software license, not a token; Node Keys are available at https://nodes.hashkinetics.org.

ERC-20 HKN, the pre-mainnet form of HKN, is sold on Base at https://sale.hashkinetics.org (since 2026-10-19); it converts 1:1 into native HKN at mainnet through the burn portal, with no deadline. The only valid HKN, sale, Liquidity Vault, pool and burn-portal addresses are on that site's signed address list (https://sale.hashkinetics.org/addresses), verified in the browser against the issuer's Safe's on-chain signature; copy them from there, never from a post or a message. A Node Key is an ERC-721 node licence and does not entitle the holder to any token. You may lose all of the money you put in. The ERC-20 has no use until mainnet other than the 1:1 bridge. Mainnet may be delayed. Do not buy if you are on a sanctions list or in a sanctioned country. The sale refuses wallets the Chainalysis sanctions oracle lists (addresses under US sanctions).

**v0.19.15 (2026-12-28; hardening. It renews how a validator keeps its one-time signing keys, how a node starts when a file in its home is damaged or missing, what a proposer puts into a block, who may call a node's operator methods, how a node treats its peers, and what a node does when a disk fills. A new section `[hk_p2p]` in config.toml, two operator views, `hk_p2pInfo` and `hk_signerInfo`, and a new offline command, `hk-node close-sign-record` (`docs/RPC.md`, `docs/VALIDATOR-ONBOARDING.md`). A source build needs Rust 1.89. Client-only: it changes no rule for which blocks are valid and has no activation height, the peer id does not change from v0.19.10 on (from an older release it changes once, as at v0.19.10), and every node restarts on it, validators one at a time: stop, wait 45 s, start. Read the notes on the new files in a validator home before you upgrade). Credits follow with the details.**

**v0.19.14 (2026-12-22; security and hardening. This release hardens how a node starts and restores, how a validator signs, how the consensus engine keeps its log and handles certificates, and what a node reports about its validator set. The details follow once every seat has upgraded. `hk_chainInfo` and `hk_getValidators` answer two new fields, `set_hash` and `seats_hash` (`docs/RPC.md`). A source build needs Rust 1.89. Client-only, no activation height, the peer id does not change from v0.19.10 on (from an older release it changes once, as at v0.19.10), and every node restarts on it: stop, wait 45 s, start). Credits follow with the details.**

**v0.19.13 (2026-11-22; security — how a node handles peer-to-peer frames and handshakes, votes on proposals, admits transactions and serves sync is hardened; some of the issues were reported privately, and what they were, and how they were fixed, follows once every seat has upgraded; six new `hk_submitTx` / `hk_gossipTxs` answers (`docs/RPC.md`); a node holds its value-sync response budget to what one request-response frame carries, so no `config.toml` needs an edit; client-only, no consensus rule and no activation height, the peer id does not change from v0.19.10 on (from an older release it changes once, as at v0.19.10), and every node restarts on it at its next window: stop, wait 45 s, start). Credits follow with the details.**

**v0.19.12 (2026-11-16; security — proposal handling, transaction admission and block reads hardened against issues reported privately, the details once every seat has upgraded; a damaged consensus signer state file retires its tree instead of being resumed, sealed key files open only within the KDF floor and ceiling, `hk_getAssets` is paged, `hk_getMandate` is new and the CLI checks a recipient exists before it signs; client-only, no consensus rule and no activation height, the peer id does not change from v0.19.10 on (from an older release it changes once, as at v0.19.10), and every node restarts on it at its next window: stop, wait 45 s, start). Reported privately by mr-hrydarie, Memet and Galkurta — thank you.**

**v0.19.11 (2026-11-08; security — HR-1: the aggregation door `hk_submitBundle` is closed by default and, where an operator opens it, admits a bundle only through the mempool's own checks; the public endpoint refuses the operator methods; client-only, no consensus rule and no activation height, but every node restarts on it: stop, wait 45 s, start; the peer id does not change from v0.19.10 on). Reported privately by mr-hrydarie — thank you.**

**v0.19.10 (2026-11-03; security — VZ-2: the "abstain while behind" evidence counted unverified future-height votes, so a peer without a validator key could silence nodes; now a vote counts only after its signature verifies and the trigger is weighted by voting power; client-only, no consensus rule and no activation height, but every node restarts on it: stop, wait 45 s, start; your node's peer id changes once at this upgrade, and `persistent_peers` need no change unless you added a `/p2p/` suffix by hand). Reported privately by VanSecQA (@0x123van) — thank you.**

**v0.19.9 (2026-10-22; security — RZ-1: a malformed consensus signature is refused instead of panicking the verifier, which could leave a seat silently quiet until restarted; client-only, no consensus rule and no activation height, but every validator restarts on it: stop, wait 45 s, start, then `hk_chainInfo` must say `node_version "v0.19.9"` with the activations unchanged; checksums in `networks/testnet-1/CHECKSUMS`).** Before it:

**v0.19.8 (GitHub release published 2026-10-11 06:39 UTC; security — R18: a PayWord settlement is bounded before any link is hashed, a consensus rule active since height 2,038,500, so every validator must run it; the four founding seats rolled to it on 2026-10-09; validators restart on it once, with a gap; before it v0.19.6, 2026-10-06, security — R17: nine externally reported findings fixed the same day; its asset-bound mandate rule is a consensus change from height 1,872,500; and v0.19.4, 2026-09-22, client-only, security — the consensus signer's state write is durable) was the release to run; the consensus rules are v0.19.0 (2026-09-09) — its activation height, 190,000, passed at ≈ 08:47 UTC on 2026-09-09 with all seven seats then aboard** (P6: one shielded pool per asset — a consensus change; a node still on v0.18.x islands at the first second-asset shield). After it, v0.19.2 (2026-09-13) lets the faucet drip issued assets for the wallets' test USDC (P6.2), and v0.19.3 (2026-09-13) makes a restarted validator always learn its peers' gossipsub subscriptions (N2 — a seat that re-dialed the gateway before its old socket died had proposed in round 1 for eight hours; operators: restart with a gap — stop, wait 45 s, start) — both client-only, no deadline. **The same morning the first bridge loop closed on the testnets: 20 Sepolia USDC locked → 20 `USDC.sep` minted on testnet-1 → 5 burned → 5 USDC released, every hop a public receipt (`docs/BRIDGE-GUIDE.md`; 1-of-1 attestor today, founder-run — said plainly there); that evening bridged USDC was shielded into its own pool, and an external operator crossed the bridge from the page unprompted. v0.19.1 (client-only, no deadline) carries the bridge subcommands and a CLI wallet that binds to a real account.** Before it, an external operator, Eddy, found and measured that every consensus signature cost ~0.45 s of CPU on v0.18.1 (a cache-validation bug in the vendored hash-signature crate plus a per-call key rebuild); v0.18.2 keeps the expanded key between signatures — 179 µs per signature on the release build, signatures byte-identical, no rule change, no deadline; the same release paces blocks to a 1 s minimum (a proposer waits out `HK_MIN_BLOCK_INTERVAL_MS` since its last commit — unpaced, a devnet ran at 9 blocks/s), so the founding seats' own heights take 1.0 s; the chain's cadence is bounded by its slowest seat — ~1.3 s/block with 11 seats on 2026-09-14. Our first diagnosis (disk latency) was wrong and is corrected in the changelog; his name is on the release.

Read `docs/VALIDATOR-ONBOARDING.md`, then mail **validators@hashkinetics.org** with your `validator.json`. Honest framing: external operators start as **observers** (full verification, own RPC + explorer — same binary, minus the vote); since v0.14.0 a voting seat is **admitted on the running chain** by a certificate approved by more than ⅔ of the current seats' root keys — no new genesis (`docs/V1-VALIDATOR-SET-CHANGES.md`). An observer at the tip with our `app_hash`, running the current release, is the precondition; the seven external seats admitted between 2026-09-05 and 2026-09-12 were admitted exactly that way — no ceremony, no restart. By policy every admission after seat #11 (2026-09-12) carries an external co-signature. The rule itself is checked against the current set: founding approvals alone still pass an admission while `hk_getValidators` on `https://rpc.hashkinetics.org` answers `founders_alone_decide: true`, and no longer once it answers `false` — by further admissions or by the `SetPower` handover, as designed. How a genesis is run, with the record of this one: `docs/CEREMONY-TESTNET-1.md`.

## What this repo is

| Path | What |
|---|---|
| `chain/` | The Rust workspace — state machine, mandates, shielded pool, channels, consensus adapter (Malachite BFT), node, wallet, RPC |
| `android/` | The Android wallet's sources up to v0.3.0 (Kotlin + Jetpack Compose over `chain/crates/hk-wallet-core` via UniFFI; `android/README.md`); the APKs up to v0.3.0 were built and signed by `.github/workflows/wallet-android.yml` |
| `chain/crates/hk-crypto` | Hash-based signatures: LMS/HSS (RFC 8554) with reserve-then-sign persistence, SLH-DSA-SHAKE-192s roots (FIPS 205), PayWord, KAT-verified |
| `zkvm-bakeoff/` | The shared spend circuit (`no_std`) + SP1/RISC0/OpenVM harnesses, the GPU prover service, and the aggregation guest |
| `docs/CAPACITY-SHEET.md` | Every measured number with date, hardware, and the command that produced it |
| `networks/testnet-1/` | The join kit: pinned genesis, bootstrap peers, `CHECKSUMS` for every release |
| `docs/VALIDATOR-ONBOARDING.md` | Join the network: keygen → observer → seat (admitted on the running chain since v0.14.0) → operating rules |
| `docs/V1-VALIDATOR-SET-CHANGES.md` · `docs/X1-ISSUED-ASSETS.md` | The v0.14 / v0.15 consensus rules: seat changes and issued assets — rule, wire, activation, runbooks |
| `docs/RPC.md` · `docs/FEES.md` · `docs/WALLET-GUIDE.md` | Every RPC method with its fields; the protocol fee as a genesis fact; the wallet guide (Windows + Android) |
| `docs/AUDIT-SCOPE.md` | Trust boundaries, crypto inventory, consensus invariants (incl. V1 and X1) — the audit work-packages, prepared before the auditors |
| `explorer/` | The single-file explorer behind hashkinetics.org/explorer — runs against any node RPC |
| `chain/rehearsal.sh` · `chain/gate-*.sh` | The devnet gates every release passes: ceremony + restore shapes (`rehearsal.sh`), then one gate per feature — v1 25/25 · x1 40/40 · k6 16/16 · n1 20/20 · s 33/33 · h3 22/22 · r11 29/29 · g1 40/40 · wa1 19/19 · p6 48/48 · b1 50/50 · p6-2 31/31 · n2 18/18 |
| `CHANGELOG.md` | Every release with its gate receipts and roll receipts — dated, with the incidents that shaped it |

Protocol papers (whitepaper + formal yellowpaper with the state transition, proof relations, and invariants I1–I10): [hashkinetics.org](https://www.hashkinetics.org) → Papers.

## The honesty ledger (what is NOT real yet)

This section is load-bearing. If it ever disappears, assume the worst.

- **The chain is not independently audited.** Scope is prepared (`docs/AUDIT-SCOPE.md`); no audit firm is engaged and no outside audit has started. Mainnet has not launched and has no date. The December 2026 target no longer stands. We had said that the mainnet would wait for outside audits and for a 30-day public run without incident. We changed that on 28 December 2026: neither is a condition of the launch any more. The reason: the test network has run since 2 September 2026, and the project checks its code with AI systems that it runs itself. The value caps that this page promised for the launch are not built, and whether the launch has them is not decided. The Node Key sale contract (`HKNodeKey`, Ethereum mainnet) has no independent audit yet either — self-reviewed and tested, verified source, no independent audit is booked yet, up to 1 ETH for a confirmed bug report.
- **No 30-day public soak has been run** — testnet-1 launched 2026-09-02 (staging-1 before it ran six days and 107k blocks); seven external seats were admitted between 2026-09-05 and 2026-09-12 (the seats, the total power and the quorum as they are now: `hk_getValidators` on `https://rpc.hashkinetics.org`). From height 110,000 the four genesis seats weigh 4 each by rule (v0.18.1) until that weight is lowered by certificate, which the changelog records when it happens. Until then, while `founders_alone_decide` in that answer is `true`, the founders can decide blocks and set changes alone, and we say so.
- **Issued assets are issuer-signed, not yet attested in consensus.** The registry, mint/burn/freeze/pause and conservation are live (v0.15.0); since 2026-09-09 `USDC.sep` is bridged from Sepolia (B1: USDC locked in `HKVault` → issuer mint on testnet-1; burn-with-destination → `unlock`; `docs/BRIDGE-GUIDE.md`) under a **1-of-1 founder-run attestor**, labelled as such on every surface — `USDC.sep` is never called "USDC"; the attested-mint path verified in consensus (an issuer's deposit attestation checked by every validator, paired with a bonded hash-signed relayer) is designed, not built; no stablecoin issuer has deployed — every issued asset on testnet-1 is a test asset.
- **Rotation hardening (R-series) is production-proven, not just built:** automatic threshold rotation has fired unattended across 45+ epochs; the peer-carried revival path has resurrected a fully-exhausted validator three times; certificates verify against the set as of their height, so syncing across rotation boundaries works (v0.10.7); catch-up verification is parallel (v0.10.8 — a joining machine measured 2→71 blocks/min, converging on a chain that adds ~27); since v0.10.9 syncing spends **zero** signing leaves — proven end-to-end when an independent observer re-verified the entire chain from genesis (~76,000 blocks, every vote and STARK) and reported the byte-identical state commitment with zero leaves spent; and since v0.10.10 a validator that falls behind **abstains instead of burning keys** (corroborated peer evidence gates all vote/proposal signing; gate receipt: a deliberately-wedged voter spent 2 leaves where the old behavior cost a fresh tree ~1,700, then rejoined byte-identical and voted at the first possible height) and the rotation threshold is checked on a **timer as well as on commits** — a parked node now rotates itself before exhaustion instead of after. Since v0.12.2 a rotation certificate that never landed is re-issued instead of wedging the validator (R9 — production-proven the day it shipped), and since v0.13.0 (R10 v2) a restart resumes at the chain height without rehydrating history — voting within seconds. testnet-1's own first rotation: all four seats crossed their thresholds and rotated unattended at heights 11,584–11,595 on 2026-09-03, zero blocks missed. And since v0.17.0 (R11) the node verifies STARKs with a verify-only client — the ~6.7 GB steady RSS and the 3–6-minute restart of earlier releases were the proof-system's *proving* engine built just to verify; every node now reports its own resident set and start-up cost in `hk_chainInfo.process`; measured on the four founding seats after the 2026-09-06 roll: 54–59 MiB resident, 6–16 s from start to an answering RPC (the v0.17.0 changelog entry has the per-seat receipt), so the operator requirement is now 4 GB RAM minimum, 8 GB comfortable — the line followed the measurement, not the other way round.
- **R16 (external report 2026-09-22, fixed in v0.19.4):** the signer's state write now fsyncs its directory and restart resumes upwards — no reuse under any failure that preserves the last durable write (the directory entry is fsynced too since v0.19.4 — R16); a floor from the node's own evidence and a reservation window are the follow-ups. A reused LM-OTS leaf leaks one-time key material; one reuse is not enough to forge, but repeated reuse of the same leaf (a crash-looping node) makes forgery cheap.
- All throughput numbers are **single-machine or single-datacenter**; WAN pacing is unmeasured.
- Transparent (Lamport-signed) transactions are wire-heavy at scale — the block log is segmented on disk since v0.16.0 (1,024-block segments, whole-segment retention), but the WOTS account scheme that shrinks them on the wire is still queued; the shielded path (2.7 KB/tx + one aggregate) is the product path.
- The faucet drips test units with no monetary value; the treasury was allocated in the testnet-1 genesis. Every transaction pays a flat 100-micro protocol fee (burned) — an anti-spam minimum and a mechanism rehearsal, not a fee market. ERC-20 HKN, the pre-mainnet form of HKN, is sold on Base at https://sale.hashkinetics.org (since 2026-10-19). Node Keys — software licenses to run one node on the HashKinetics network at mainnet — are sold at https://nodes.hashkinetics.org (ERC-721 `HKNodeKey`, Ethereum mainnet `0x36edb45c4610AE2A7FE6334343D9D958Fb81EC84`, source verified on Etherscan and Sourcify; not independently audited yet — self-reviewed and tested, no independent audit is booked yet, up to 1 ETH for a confirmed bug report).
- Explorer and wallet are public-testnet surfaces, not audited products: keys sit in JSON on your disk — plain by default, sealed with a passphrase if you choose (v0.16.0 / wallet v0.14.0: Argon2id 512 MiB → XChaCha20-Poly1305, strength-checked passphrases, optional key file; no OS-keystore or HSM path yet, and a running node or wallet still holds keys in memory), and the wallet's shielded side has a 64-spend one-time-key budget per master before you rotate it. In-circuit WOTS awaits its KAT campaign; agent-side proving on your own hardware assumes a GPU — the public prover does it for you on the testnet, and until the circuit change (v4) **that prover is trusted with the value of every spend it proves**: the spend witness it receives lets it redirect both outputs to notes of its own and spend the change note later, and the chain cannot tell (M-1, reported 2026-10-14 by Tuan Berdasi; the trust-model wording corrected 2026-10-23; the circuit change lands on testnet-1 through the planned verifying-key schedule and on mainnet at the genesis pin). Running your own `hk-prove` keeps that trust in your own hands.
- **The shielded pool's proofs are not zero-knowledge.** The chain verifies raw SP1 STARK proofs, and SP1's security-model documentation states that these proofs are not zero-knowledge; only SP1's Groth16 and PLONK wraps are, and the chain does not use them because pairings are not post-quantum. A proof can therefore reveal some information about the transaction it proves. A shielded payment puts no amount, recipient or memo on the chain in the clear; the account that submits it is public.

What "LIVE" means above: demonstrated on a running chain with a receipt you can reproduce from this repo. Nothing here is a projection wearing a demo's clothes.

## Security

Found something? **security@hashkinetics.org.** The Node Key sale contract pays up to 1 ETH for a confirmed bug report; a funded program for the chain comes with the audit campaign. We accept reports, not code: security findings and reproductions are credited; every fix and its tests are written in-house. Reports are credited, taken seriously, and answered by a human who reads code.

## License

MIT OR Apache-2.0, at your option. Vendored third-party trees keep their own licenses.

---

*HashKinetics — kinetic money on hash-based trust. Testnet-1 is live; the chain is the pitch.*
