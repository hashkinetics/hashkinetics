//! Minimal JSON-RPC-ish HTTP server (0.7) — zero extra deps, tokio only.
//!
//! POST any path with body `{"method":"...","params":{...}}` → `{"result":...}`
//! or `{"error":"..."}`. Agent-first surface; nothing EVM-shaped.
//!
//! Methods:
//!   hk_chainInfo                              -> {chain_id, height, app_hash, set_hash, seats_hash (v0.19.14),
//!                                                 signer: {epoch, remaining, capacity,  (R4)
//!                                                          silenced,  (v0.19.14: true while
//!                                                 this seat signs nothing because a decided
//!                                                 block is not in its block log)
//!                                                          state,  (one word for where the
//!                                                 seat's key stands: signing, held, used-up,
//!                                                 key-not-registered, no-tree, no-seat)
//!                                                          key_registered,  (whether the key the
//!                                                 chain registers for the seat is the key this node
//!                                                 derives: true, false, null with no seat) and all other
//!                                                 fields of `hk_signerInfo`'s `signer` but `not_taken`}
//!                                                 process: {rss_bytes, uptime_secs,
//!                                                           verifier_init_ms,   (R11, v0.17.0)
//!                                                           proof_check_panics, (v0.19.14)
//!                                                           engine_log_faults,  (faults of the
//!                                                 engine's log since this process started, one
//!                                                 per episode)
//!                                                           disk_free_bytes,    (v0.19.4: free
//!                                                 bytes on the block log's filesystem; null off-Unix)
//!                                                           block_disk_low, block_disk_low_bytes,
//!                                                           block_disk_reads, block_disk_turns_low}
//!                                                 (the free-space floor of the block disk: whether the
//!                                                 disk reads under it, the floor in effect in bytes with
//!                                                 0 = off, the reads behind the answer, the turns to low)
//!                                                 history: also {ram_window_heights, ram_window_bytes,
//!                                                 ram_window_bytes_max, held_blocks, held_bytes, held_from,
//!                                                 held_moved, held_set_aside, packings_skipped, late_files}
//!                                                 (the window of decided blocks in memory; the blocks kept
//!                                                 on the home disk for the block directory; packings set
//!                                                 aside; late_files: the block files that stood beside a
//!                                                 segment of their own span when a packing pass last listed
//!                                                 the block directory, 0 until a pass has listed it)
//!                                                 proposer_dry_run: {on, left_out, panics,
//!                                                                    left_out_then_applied,
//!                                                                    kept_then_refused}  (this node's
//!                                                 dry run of the blocks it builds: whether it is on,
//!                                                 and its counts since the process started)
//!                                                 rpc: {operator_refused, operator_served[]}  (the
//!                                                 operator gate's counts since the process started:
//!                                                 calls it did not serve, and calls it served per
//!                                                 entry of the node's operator list, by position
//!                                                 and never by address)
//!                                                 activations: {mandate_asset_from,   (R17, v0.19.6:
//!                                                               rotation_v2_from,     the heights THIS
//!                                                               payword_cap_from}}    node will switch rules at — null = never; the roll
//!                                                 call reads them off every seat before a height is named;
//!                                                 payword_cap_from = R18, 2026-10-08: the PayWord caps)
//!   hk_submitRotation {cert}                   -> {accepted, epoch, queued}  (R2: peer-carried
//!                                                 revival — cert from `hk-node issue-rotation`;
//!                                                 L-2: judged by the rule at tip + 1 — domain +
//!                                                 valid_from_height window — exactly as commit will)
//!   hk_getAccount   {id}                      -> {found, nonce, auth_commit, balances[]}
//!                                                 (HR-9, v0.19.12: `balances[]` is answered for an
//!                                                 id with NO account too — found false, nonce and
//!                                                 auth_commit null — so a credit to a never-created
//!                                                 id is visible instead of hidden)
//!   hk_getAsset     {asset | issuer+symbol}   -> {found, asset: {symbol, issuer, policy,
//!                                                 supply, burned, circulating, held, conserved,
//!                                                 paused, frozen_count}}            (X1)
//!   hk_getAssets    {from?, limit?<=1000}     -> {count, total, from, limit, next, fee_asset,
//!                                                 assets[]}   (X1; HR-4, v0.19.12: PAGED —
//!                                                 `count` = `total` = the whole registry, `assets[]`
//!                                                 the page, `next` the following page's `from` or
//!                                                 null; the conservation receipts of a page come
//!                                                 from ONE pass over balances and channels, and one
//!                                                 call runs at a time per node — "busy — retry")
//!   hk_balance      {id, asset}               -> {amount}            (u128 as string)
//!   hk_mandateAvailable {leaf, at?}           -> {available}         (string | null)
//!   hk_getMandate   {id}                      -> {found, id, parent, root, holder, funder, asset,
//!                                                 rate_per_sec, buffer_max, per_tx_max, buffer,
//!                                                 last_accrual, expiry, tier, revoked}
//!                                                 (HR-5, v0.19.12: `holder` spends and delegates;
//!                                                 `funder` = the root's funding account, which
//!                                                 pays — the two can differ)
//!   hk_submitTx     {tx}                       -> {accepted, txid}
//!   hk_getReceipt   {txid}                     -> {found: true, detail}  (a receipt of a committed
//!                                                 block; the detail of a refusal begins with
//!                                                 `rejected`)
//!                                               | {found: false, not_proposed: {reason, height}}
//!                                                 (no receipt, and this node's own proposer left
//!                                                 the transaction out of the block it was building
//!                                                 at `height`, because applying it to the chain as
//!                                                 it stood would have been refused; `reason` is the
//!                                                 chain's own wording with no `rejected` in front.
//!                                                 The transaction is in no block and took no nonce
//!                                                 and no fee. This node's answer alone, and not
//!                                                 final: another proposer may still include the
//!                                                 transaction, and then a receipt is answered)
//!                                               | {found: false}  (neither)
//!   hk_getPoolInfo  {asset?}                   -> {legacy, version, asset?, root, latest_anchor,
//!                                                  next_index, nullifiers, total_shielded}
//!                                                 (P6: `asset` = that asset's pool; absent = legacy)
//!   hk_getPools                                -> {count, multi_pool_from, pools: [hk_getPoolInfo…]}  (P6)
//!   hk_getPoolLeaves {asset?, from?, limit?<=10000} -> {asset, leaves: [hex; ...], from, count, total, next}  (H3: paged)
//!   hk_getPoolNotes  {asset?, from?, limit?<=10000} -> {asset, notes: [{index, commitment, stealth_ct}], from,
//!                                                 count, total, next}   (H3, v0.16.1: paged — `next`
//!                                                 is the wallet's scan cursor; null = end)
//!   hk_getPoolPath   {asset?, index}           -> {asset, index, commitment, siblings[TREE_DEPTH], root, total}
//!                                                 (H3: one authentication path; spenders no longer
//!                                                 download every commitment)
//!
//! P3.0b explorer surface (store-backed — reads the durable block log, no app locks):
//!   hk_getBlock     {height}                   -> full block: txs (public summaries) +
//!                                                 per-tx receipts + aggregate verdict + cert
//!   hk_getBlocks    {before?, limit?<=50}      -> newest-first block list (v0.19.12: plus
//!                                                 truncated + next_before when the call's byte
//!                                                 budget ended the page)
//!   hk_getValidators                           -> the live validator set + power (+ queued set changes); v0.19.14: + set_hash, seats_hash
//!   hk_getPeers                                -> this node's live p2p peer table (N1, v0.15.2):
//!                                                 {self, count, inbound, outbound, public_addr,
//!                                                  identified, islands_refused, untagged_refused,
//!                                                  broadcast_refused (v0.19.10), peers[{peer_id,
//!                                                  direction, addr (masked /24 · /48), private_addr,
//!                                                  version, genesis, connected_secs, last_connection_secs, reconnects}]};
//!                                                 + admitted (a count) and, per peer, admitted:
//!                                                 whether the peer identified on this network's
//!                                                 genesis and was placed
//!   hk_p2pInfo                                 -> THE OPERATOR'S VIEW of the p2p layer, served only
//!                                                 on the node's own machine (`OPERATOR_VIEWS`):
//!                                                 {self, count, admitted, classes, limits, limiter,
//!                                                  switches, numbers, sync_budget, listed_peer_ids,
//!                                                  totals, sync, loop: {ticks, uptime_secs,
//!                                                  uncounted_secs}, peers[{peer_id, direction, addr,
//!                                                  private_addr, class, admitted, identified,
//!                                                  connections, counts}]}
//!   hk_signerInfo                              -> THE OPERATOR'S VIEW of this seat's signer, served only
//!                                                 on the node's own machine (`OPERATOR_VIEWS`):
//!                                                 {signer: {epoch, remaining, capacity, silenced, state,
//!                                                  key_registered, refused_asks, silences,
//!                                                  rotation: null | {issued_epoch, waiting_s, peers_ok,
//!                                                  peers, not_taken[{peer, reason}]},
//!                                                  reserve: {state, reserve_only, left, budget_left,
//!                                                  rounds_left, marked_spent, repeat_spent, lock_repeats,
//!                                                  released, kept, evidence_raises,
//!                                                  evidence_raise_leaves},
//!                                                  leaf_alarms, leaf_alarm_height, twin_alarms,
//!                                                  twin_alarm_height}}
//!                                                 (`hk_chainInfo.signer` shows anyone all of this except
//!                                                 `not_taken`, which is in this view only. With
//!                                                 `SIGNER_NUMBERS_PUBLIC` false it would show of `reserve`
//!                                                 the `state` word alone and none of the four alarm fields)
//!   hk_submitSetChange {cert}                -> {accepted, queued}  (V1: a seat admitted/removed
//!                                                 by a supermajority of the current seats' roots;
//!                                                 rides this node's next proposal)
//!   hk_getMempool                              -> {count, txids[<=100]}
//!
//! PRIVACY NOTE: these endpoints expose only what consensus already made public —
//! the transparent skeleton. Shielded txs show commitments/nullifiers/fee, NEVER
//! amounts or parties. The explorer built on this is itself a privacy demo.
//!
//! All 32-byte ids are lowercase hex (64 chars).
//!
//! R17 (reported 2026-10-06; L-5 + L-6 — client-side only, no consensus impact, no gate):
//!   * L-5: the pool feed is paged UNDER its lock and only the page leaves the lock
//!     (`with_pool_feed`). v0.16.1 (H3) paged this way; the P6 refactor (v0.19.0) cloned
//!     the ENTIRE feed — stealth ciphertexts included — per call, and the commit path takes
//!     the same lock while holding the chain lock, so one scanner on a big pool stalled
//!     commit on every node it polled. `hk_getPoolPath` now copies the 32-byte leaves only,
//!     and (R17 review, 2026-10-06) at most `POOL_PATH_SLOTS` of those full-leaf copies +
//!     O(n) tree builds run at once — past that, "busy — retry", the feed lock untouched.
//!     Response shapes are unchanged byte for byte.
//!   * L-6: `hk_submitRotation` / `hk_submitSetChange` are unauthenticated (Origin check
//!     only) with no per-IP limit, and ran the ≈1.7 ms SLH-DSA-192s verify (a 16,224-byte
//!     signature) FIRST, under the validator-set mutex, for any blob a stranger posted.
//!     Now every free refusal — shape, membership, epoch / window, queue dedup — comes
//!     first (`rotation_preflight`, `set_change_preflight`), the verify runs on a snapshot
//!     with no lock held, the free checks are re-run under the lock before anything is
//!     queued, and at most `CERT_VERIFY_SLOTS` verifies run at once across both methods:
//!     callers past that get a "busy — retry" error instead of pinning every worker thread.
//!   * L-2 (consensus, gated — `genesis::rotation_v2_from_for`): a rotation certificate is
//!     judged here by `hk_consensus::rotation::RotationRules` at `tip + 1` (the earliest
//!     height it can commit at): before the chain's v2 height the v1 rule, byte for byte;
//!     from it only the chain-bound v2 domain, with `valid_from_height` enforced as a
//!     freshness window (not from the future, not more than `ROTATION_FRESHNESS_HORIZON`
//!     blocks old). The window is a free check and runs in the preflight; the domain is the
//!     signature itself. `hk_chainInfo.activations` publishes the heights.
//!
//! R18 (reported 2026-10-04, confirmed 2026-10-08; client-side here, no gate): `hk_submitTx`
//! and `hk_gossipTxs` refuse, through the mempool door (`Mempool::envelope_verdict` /
//! `try_admit_verified`), a `ChannelOpen` past `hk_state::MAX_CHANNEL_STEPS` and a
//! `ChannelSettle` more than `hk_state::MAX_SETTLE_DELTA` links past its channel's settled
//! step — the settle whose apply was ≈ 4.29e9 SHAKE-256 links under the chain mutex, free to
//! the sender and replayable every block. Reasons: `channel too long (N steps, max M)` /
//! `settle delta too large (D links past the highest settled step, max M per settlement)` —
//! hk-state's receipt wording, byte for byte (mempool.rs `AdmitError::as_str`; docs/RPC.md)
//! — and, since the same-day review, `settle too costly to propose (L links from the tip,
//! max B per block …)` for a settle no block this node builds could carry (mempool.rs).
//! The consensus rule behind them is height-gated (`hk_state::State::payword_cap_from`), and
//! `hk_chainInfo.activations.payword_cap_from` publishes that height exactly as the two R17
//! ones. R18 review (2026-10-08): `hk_submitBundle` was a sibling path into the SAME hash
//! loop that bypassed both mirrors and the proposer's budget — `build_batch` places the
//! bundle's txs ahead of the pool without costing them, and an invalid aggregate only logs
//! (the block still applies, so its `ChannelSettle`s were hashed by every validator) — so
//! an unauthenticated caller could put up to `MAX_TXS_PER_BLOCK` over-cap settles into an
//! UPGRADED proposer's next block, before or after the height. A bundle is now refused
//! unless every tx is a proof-less `MintToPool` / `ShieldedSpend` — what P2.3 defines a
//! bundle as, and exactly what `demo_agg` builds (`bundle_shape_verdict`). Nothing else on
//! this surface changes.
//!
//! HR-1 (mr-hrydarie, reported 2026-11-04, confirmed 2026-11-08; v0.19.11, client-side, no gate,
//! no activation height): `hk_submitBundle` queued a bundle for the proposer after the shape
//! check alone — no envelope or signature, no sender, nonce, anchor or nullifier check, no
//! bound on the aggregate bytes but the 8 MiB body cap — behind nothing but the browser-Origin
//! check, and `build_batch` rides the head bundle whole: a 1,024-tx garbage bundle pre-empted
//! this node's whole block, committed as all-Err receipts, and wrote its aggregate into every
//! node's block log; and because the commit prune pushed EVERY block tx's (sender, nonce) into
//! the mempool's `remove_included`, a refused bundle tx naming a victim's pending slot evicted
//! the victim's honest tx fleet-wide. The one legitimate caller in the tree is the devnet's
//! `demo-agg`; there is no aggregator role. v0.19.11:
//!   * THE SWITCH — the door is closed unless the operator opens it: `hk_rpc.accept_bundles`
//!     (config.rs; false by default, false on every seat `config-gen` writes, true only in the
//!     devnet generator) or HK_RPC_ACCEPT_BUNDLES=1 (`BundleSwitches`, the mirror of
//!     `browser_ops_allowed`). A closed door answers before reading `params`. A node that
//!     holds a seat keeps the door closed although its operator opened it (`bundle_door`:
//!     this node's root is looked up in the validator set the node holds at every call, so a
//!     node that is admitted to the set later closes its door by itself), unless
//!     HK_RPC_ACCEPT_BUNDLES_ON_A_SEAT=1 stands beside the opening, as on a loopback devnet,
//!     whose nodes all hold seats. That value alone opens nothing. A start is never refused
//!     over the door: node.rs says one ERROR line (`BUNDLES_CLOSED_ON_A_SEAT`) and the door
//!     answers with the same sentence.
//!   * THE HONEST DOOR — when open, a bundle queues only if every tx in it would apply
//!     (`submit_bundle`): the free refusals first — `bundle_shape_verdict` now also demands
//!     right-length envelopes (`PK_LEN` / `SIG_LEN`) and bounded stealth ciphertexts
//!     (`mempool::MAX_STEALTH_CT_BYTES`), the aggregate is capped at `MAX_BUNDLE_AGG_BYTES`,
//!     and under the queue lock the H4 cap, the queue's bound in encoded bytes
//!     (`BUNDLE_QUEUE_MAX_BYTES`) and dedup plus E1 (no (sender, nonce) slot or
//!     nullifier that a queued bundle already carries) — then ONE admission slot per node
//!     (`BUNDLE_ADMIT`, F1), the envelope hashes with no lock held, and under the chain lock a
//!     dry run of every tx through `Mempool::try_admit_verified` on a SCRATCH pool (the live
//!     mempool is never touched: nothing from a bundle is WAL'd, gossiped or indexed), so a
//!     legitimate bundle's sequential nonces pass and a refused tx is named with hk_submitTx's
//!     own reason.
//!   * E3 — `hk_submitTx` / `hk_gossipTxs` refuse a proof-less pool tx at the door
//!     (`refuse_proof_less_pool_tx`): uncovered, it could only ride a block and die at apply.
//!   * E4 — the commit prune is receipt-aware (state.rs `commit_prune_sets` in
//!     `apply_batch_to_chain`, `Mempool::remove_refused`): an applied tx prunes its slot, a
//!     refused tx prunes only its identical pending copy.
//! Not in this release: verifying the aggregate at submit, a per-block byte budget in
//! `build_batch`, any change to the state machine, the batch encoding, consensus or the store.
//!
//! v0.19.12 (HR-4, HR-5, HR-9; client-side, no gate, no consensus change): `hk_getAssets` is
//! paged and computes a page's conservation receipts in ONE pass over balances and channels
//! under the chain lock, one call in flight per node (`get_assets`, `ASSET_SCAN`);
//! `hk_getMandate` is new (a node's holder AND funder — the two can differ for a root);
//! `hk_getAccount` answers `balances[]` for an id with no account (a credit to a never-created
//! id is visible); `hk_getAccountTxs` also lists a `MandateCreate` under the holder it names
//! (HR-5: the node-local index records the holder as a counterparty — blocks indexed by this
//! version). Nothing else on this surface changes for these three; the other changes follow.
//!
//! v0.19.12 (client-side, no gate, no consensus change):
//!   * `hk_submitTx` / `hk_gossipTxs` refuse, by the tx's own bytes and before any hash
//!     (mempool.rs `Mempool::field_bounds`), an `AssetRegister` whose symbol
//!     fails hk-state's symbol rule — `bad asset symbol (N B; 1-16 of [A-Za-z0-9._-], letter
//!     first)` — an `AssetBurn` whose destination is longer than 64 bytes — `burn destination too
//!     long (N B, max 64)` — and a tx larger than `mempool::MAX_TX_BYTES` in the block encoding —
//!     `transaction too large (N B encoded, max 4194304)`; `hk_submitBundle` also refuses a
//!     bundle whose txs exceed one block's transaction budget (`batch::MAX_BATCH_TX_BYTES`).
//!   * The pool holds a byte cap beside its count cap: `hk_submitTx` / `hk_gossipTxs` answer
//!     `mempool full (P B pending + N B, max M B) — retry later` past the pool's bytes
//!     (`mempool::MAX_POOL_BYTES`, `HK_MEMPOOL_BYTES`) and `too many bytes pending for this
//!     sender (P B pending + N B, max M B) — retry later, once some are included` past one
//!     sender's (`mempool::MAX_SENDER_PENDING_BYTES`).
//!   * `hk_getBlock`, `hk_getTx` and `hk_getBlocks` share `BLOCK_READ_SLOTS` permits, taken
//!     before any block is loaded; past them a call answers `busy: 2 block reads already in
//!     flight — retry in a moment`.
//!   * A tx summary (`hk_getBlock` `txs[]`, `hk_getTx` `summary`) shows at most
//!     `SUMMARY_SYMBOL_SHOWN` (64) bytes of an asset symbol and `SUMMARY_DESTINATION_SHOWN`
//!     (128) bytes of a burn destination (hex); when it cuts one it adds `symbol_len` /
//!     `destination_len` (the real length) and `truncated: true` in `fields`. A value inside
//!     the bounds — every value the chain accepts — is shown exactly as before, with no new key.
//!   * `hk_getBlock` reuses each tx's txid for its summary and its receipt; the answer is
//!     otherwise unchanged.
//!   * `hk_getBlocks` stops once a call has loaded `BLOCKS_READ_BUDGET` (64 MiB) of stored
//!     blocks and then adds `truncated: true` and `next_before` (the `before` of the call that
//!     continues); a page inside the budget has the earlier shape.
//!   * `hk_submitTx` / `hk_gossipTxs` answer a refusal decided by the tx's own bytes first
//!     (`admit_one`); for a tx those checks pass, the other refusals keep their wording and
//!     their order, with the two byte caps above and HR-2's duplicate-output refusal added.
//!   * `hk_getAsset` holds the `ASSET_SCAN` slot `hk_getAssets` holds (its conservation scan
//!     runs under the chain lock): past it, `busy: an asset registry scan is already in flight
//!     — retry in a moment`.
//!   * `hk_getAccountTxs` selects its page in one pass over the account's rows
//!     (`get_account_txs`); the answer is unchanged, row for row.
//!   * `hk_getMempool` answers from the txids the pool stored when each tx entered it
//!     (`get_mempool`); the response is unchanged.
//!
//! v0.19.13 (client-side, no gate; the rules are the pool's, mempool.rs):
//!   * `hk_submitTx` / `hk_gossipTxs` do not take back, for 16 blocks, a transaction that a
//!     block refused after the envelope checks: `this transaction was refused in a block — the
//!     same signed bytes are admitted again once the chain is at height H`. Nothing follows for
//!     its sender, whoever sends the bytes: its other transactions are admitted as usual.
//!   * They refuse a transfer or a shield of amount zero by the tx's own bytes (`zero amount`),
//!     and — for the sender's next transaction only, the one at the account's current nonce —
//!     a transaction whose sender cannot pay the envelope fee charged at the next height and a
//!     transfer or a shield whose amount the balance does not cover, in hk-state's receipt
//!     wording.
//!   * A pool tx's proof is verified before the tx enters the pool when the node has a verifier
//!     (`door_proof_check`): after the checks above, against the tx's own public values, with
//!     no lock held, `POOL_PROOF_VERIFY_SLOTS` verification at a time (`busy: … retry later`
//!     beyond, nothing queued). A proof that does not verify is refused (`pool proof rejected
//!     (it does not verify)`); the same bytes sent again get that answer at once, with no
//!     verification and no further effect; and the sender's transactions that carry a pool
//!     proof — only those — wait (`a pool transaction of this sender was refused — … height H`),
//!     longer with each further transaction of that sender whose proof fails. A verification
//!     that gives no answer refuses the tx and counts the wait, and the txid is not remembered.
//!     Without a verifier the pool holds one such tx per sender and 8 MiB of them in all, and
//!     the door answers `… retry later` beyond that.
//!
//! The operator gate (client-side, no gate height, no consensus rule; `OperatorGate`):
//!   * `hk_submitRotation`, `hk_submitSetChange`, `hk_gossipTxs` and `hk_submitBundle` are
//!     served only to a socket peer whose address is on the node's operator list, and never
//!     to a request that carries a header a proxy adds to what it passes on
//!     (`FORWARDING_HEADERS`: `x-forwarded-for`, `x-real-ip`, `forwarded`, `via`,
//!     `x-forwarded-host`, `x-forwarded-proto`, `cf-connecting-ip`, `true-client-ip`,
//!     `x-client-ip`). The Origin test stands in front of both. Of the other methods the two
//!     operator views alone come through the gate, served to the node's own machine only.
//!   * The list: `hk_rpc.operator_allow` in config.toml (addresses and networks). Without the
//!     key it is the node's own machine and the addresses of `hk_rpc.gossip_peers`; with the
//!     key, the node's own machine and the key's entries; with the key written empty, no one.
//!     The node's own machine is its loopback addresses and, when `hk_rpc.listen_addr` names
//!     one address and not a wildcard, that address.
//!   * A refused call is answered HTTP 403 with what to do, counted in
//!     `hk_chainInfo.rpc.operator_refused`, and named in the node's log at most once per
//!     address in ten minutes, sixteen addresses at most. A served call is counted in
//!     `hk_chainInfo.rpc.operator_served` under its entry's position.
//!   * A node that pushes to a peer reads the status of the answer (gossip.rs `post_checked`):
//!     a push the peer did not serve is said in the sender's log.
//!
//! The RPC's threads and what a call holds (client-side, no gate height, no consensus rule):
//!   * The server and the gossip worker run on a runtime of their own (node.rs
//!     `build_rpc_runtime`), so no request occupies a thread of the runtime consensus runs on.
//!   * The handlers that verify, walk the state, read blocks or take the chain lock
//!     (`BLOCKING_METHODS`) run on that runtime's blocking threads (`run_handler`). The accept
//!     loop, the reads that take no chain lock and the gossip worker keep the async workers,
//!     so a read that waits for a block to be applied holds none of them.
//!   * `hk_chainInfo` answers from the head the application publishes (state.rs `ChainHead`)
//!     and from constants copied at start (`ChainConstants`): it takes no chain lock and
//!     hashes nothing. `hk_getValidators`, `hk_submitRotation`, `hk_submitSetChange` and
//!     `hk_getBlocks` read the tip from the head too.
//!   * `hk_getPools` hashes the pool roots after it released the chain lock, and
//!     `hk_getAsset` / `hk_getAssets` share one conservation walk per height (`AssetWalks`)
//!     and build their answers after they released it.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use hk_consensus::rotation::RotationRules;
use hk_consensus::{HkAddress, HkValidatorSet, RotationCert, SetChange, SetChangeCert};
use hk_crypto::lamport::{PK_LEN, SIG_LEN};
use hk_crypto::slhdsa_adapter::{ROOT_PK_LEN, ROOT_SIG_LEN};
use hk_primitives::{AccountId, Amount, AssetId, H256};
use hk_state::tx::{SignedTx, Tx};
use hk_state::PoolKey;

use crate::batch::{txid, Batch, MAX_BATCH_TX_BYTES, MAX_TXS_PER_BLOCK};
use crate::config::{canonical_ip, gossip_peer_host, GossipPeerHost, HkRpcConfig, OperatorNet};
use crate::mempool::{stealth_ct_over_cap, tx_encoded_len, Mempool, MAX_STEALTH_CT_BYTES};
use crate::state::SharedHandles;

/// H1 (v0.13.2): a request must arrive within this window, headers and body — a
/// half-open connection used to pin a task and up to 1 MiB of buffer forever.
const RPC_CONN_TIMEOUT: Duration = Duration::from_secs(10);
/// H1: at most this many connections are served concurrently; the rest get a fast
/// 503 instead of queueing behind a slowloris.
const RPC_MAX_CONNS: usize = 256;

/// L-6 (R17, reported 2026-10-06): at most this many SLH-DSA-192s root-signature verifies
/// (≈1.7 ms of CPU each; one per approval for a set change) run at once across
/// `hk_submitRotation` + `hk_submitSetChange`. Both are unauthenticated with no per-IP
/// limit, so without a bound a flood of well-shaped garbage certs could occupy all
/// RPC_MAX_CONNS worker slots in verifies. Legitimate traffic is a handful of certs per
/// epoch — two slots are plenty; the rest answer "busy — retry" (`busy_error`).
const CERT_VERIFY_SLOTS: usize = 2;
static CERT_VERIFY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(CERT_VERIFY_SLOTS);

/// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11), F1: at most ONE bundle admission — the
/// per-tx envelope hashes plus the scratch-pool dry run of `submit_bundle`, up to 1,024 txs —
/// runs at once per node, `try_acquire` like `CERT_VERIFY`; the rest answer "busy — retry".
/// Every free refusal (closed door, parse, shape, lengths, byte caps, queue cap / dedup /
/// overlap) comes BEFORE the slot, so a flood of garbage never touches it. A bundle is a few
/// txs every few blocks on the one devnet that opens the door; one slot is plenty.
static BUNDLE_ADMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// L-5 residual (R17 review, 2026-10-06): `hk_getPoolPath` still copies 32 B × every leaf
/// of a pool UNDER the feed lock (32 MB at a million notes) and then hashes the whole tree
/// (`full_tree_path`, O(n) SHAKEs) per call — the page-sized copy of L-5 bounds the two
/// scanner methods, not this one, and the commit path takes the feed lock with the chain
/// lock held. Until the per-pool tree is cached (a separate item, MBP §7), at most this
/// many path builds run at once across every pool, `try_acquire` like `CERT_VERIFY`: one
/// unauthenticated scanner can no longer serialize commit behind 256 full-feed copies. A
/// wallet needs one path per spend; two slots are plenty.
const POOL_PATH_SLOTS: usize = 2;
static POOL_PATH: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(POOL_PATH_SLOTS);

/// v0.19.13: at most this many pool-proof verifications of the door (`door_proof_check`,
/// behind `hk_submitTx` and `hk_gossipTxs`) run at once in the process, `try_acquire` like
/// `CERT_VERIFY`: past them a pool tx is answered "busy … retry later" at once and nothing
/// queues. A verification runs with no lock held and only for a tx that passed every check of
/// admission, and once a proof of a sender does not verify, that sender's transactions that
/// carry a pool proof wait before the next one is looked at (`Mempool::note_refused_proof`).
/// One slot: the verification runs on a blocking thread of the runtime that serves the request
/// (`BLOCKING_METHODS`), one at a time; a second caller is answered busy at once.
const POOL_PROOF_VERIFY_SLOTS: usize = 1;
static POOL_PROOF_VERIFY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(POOL_PROOF_VERIFY_SLOTS);

/// HR-4 (v0.19.12): `hk_getAssets` is paged — at most this
/// many registry entries per call (`limit`, the default and the cap; `from` is the index of
/// the first — `asset_page`). A page's conservation receipts come from one pass over the
/// registry and every balance and channel (`asset_conservation_all`); the page bounds the
/// entries and the JSON a call returns.
pub(crate) const ASSET_PAGE_MAX: usize = 1_000;

/// HR-4: at most ONE registry scan (`hk_getAssets`: one `asset_conservation_all` pass under the
/// chain lock plus a page of JSON) runs at once per node, `try_acquire` like `POOL_PATH` — the
/// rest answer "busy — retry" and never queue on the lock the commit path needs. The pass is
/// O(assets + balances + channels) for the whole page instead of O(page × (balances +
/// channels)); the slot keeps a flood of callers from stacking even that.
static ASSET_SCAN: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// v0.19.12: at most this many block reads — `hk_getBlock`, `hk_getTx`, `hk_getBlocks`
/// together — run at once per node, each holding one permit of `BLOCK_READ` from before its
/// first block is loaded until its summaries are built (`try_acquire` like `POOL_PATH`; past them a
/// call answers "busy — retry", `block_read_busy`, and loads nothing). Every call gives its
/// permit back when it ends (pinned by the tests below), and the busy answer names the
/// limit and asks the client to retry in a moment. The explorer polls one at a time, so
/// two are plenty.
const BLOCK_READ_SLOTS: usize = 2;
static BLOCK_READ: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(BLOCK_READ_SLOTS);

/// v0.19.12: the stored-block bytes (`StoredBlock::value_bytes`) one `hk_getBlocks` call
/// loads before it stops and names where to continue (`truncated`, `next_before`). The check
/// runs before each load, so a call loads at most this plus one block.
const BLOCKS_READ_BUDGET: usize = 64 * 1024 * 1024;

/// v0.19.12: the most bytes of an asset symbol `tx_summary` shows (cut on a character
/// boundary). The chain accepts 16 (`hk_state::assets::MAX_SYMBOL_LEN`), so every registered
/// symbol is shown whole.
const SUMMARY_SYMBOL_SHOWN: usize = 64;

/// v0.19.12: the most bytes of a burn destination `tx_summary` shows (as hex, so up to
/// 256 characters). The chain accepts 64 (`hk_state::assets::MAX_BURN_DESTINATION`), so every
/// accepted burn's destination is shown whole — the bridge attestor compares it in full
/// (attest.rs).
const SUMMARY_DESTINATION_SHOWN: usize = 128;

/// L-6: `hk_submitSetChange` refuses, before verifying, a certificate whose window opens
/// more than this many blocks past the tip. A queued cert sits in RAM until its window
/// opens (propose keeps it while `not_before > height`), so this bounds how long an
/// accepted cert can park: ≈18 days at testnet-1's 1.6 s cadence. A certificate for a
/// later window is assembled closer to it, not parked on a node.
const SET_CHANGE_HORIZON: u64 = 1_000_000;

/// The RPC server. `operators` is this node's operator gate (`OperatorGate`, built once at
/// start from config.toml): every connection is judged against it by the address the socket
/// itself reports for its peer, which is taken at accept and handed to `handle_conn`.
pub async fn serve(addr: SocketAddr, h: SharedHandles, operators: Arc<OperatorGate>) -> eyre::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    info!(%addr, timeout_s = RPC_CONN_TIMEOUT.as_secs(), max_conns = RPC_MAX_CONNS, "RPC listening");
    serve_on(listener, h, operators).await
}

/// `serve` on a listener that is bound already. The accept loop and every connection's task
/// run on the runtime this is spawned on (node.rs: the RPC's own); a connection's task does
/// the socket work and the cheap handlers there and hands the other handlers to that
/// runtime's blocking threads (`run_handler`), so the loop keeps accepting whatever the
/// handlers in flight are doing.
pub(crate) async fn serve_on(listener: TcpListener, h: SharedHandles, operators: Arc<OperatorGate>) -> eyre::Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(RPC_MAX_CONNS));
    loop {
        let (mut sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                warn!(%e, "accept failed");
                continue;
            }
        };
        let h = h.clone();
        let slots = slots.clone();
        let operators = operators.clone();
        tokio::spawn(async move {
            let Ok(_permit) = slots.try_acquire() else {
                let _ = respond(&mut sock, 503, &json!({"error":"rpc busy — try again"})).await;
                return;
            };
            if let Err(e) = handle_conn(&mut sock, peer.ip(), &h, &operators).await {
                // A caller that leaves in mid-request ends its connection here. The line is
                // behind a limiter: whoever opens and drops connections causes at most one
                // line per interval, and that line carries how many were held back.
                match CONN_ERROR_LINE.admit() {
                    Some(held_back) => warn!(%e, held_back, "rpc conn error"),
                    None => debug!(%e, "rpc conn error (said in the log once per interval)"),
                }
            }
        });
    }
}

/// H2 (v0.13.2): operator methods a web page must never be able to drive. A browser
/// always sends `Origin` on a cross-site POST; CORS only hides the RESPONSE, the
/// request still runs — so these are refused outright when an Origin is present.
/// Read methods and `hk_submitTx` stay browser-callable (the explorer, the site,
/// the wallet). Override for a deliberately browser-driven devnet: HK_RPC_ALLOW_BROWSER_OPS=1.
const OPERATOR_METHODS: &[&str] = &["hk_submitRotation", "hk_submitSetChange", "hk_gossipTxs", "hk_submitBundle"];

fn browser_ops_allowed() -> bool {
    std::env::var("HK_RPC_ALLOW_BROWSER_OPS").map(|v| v == "1").unwrap_or(false)
}

/// The limiter of the line for a connection that ended in a read or a write error
/// (`serve_on`): at most one line per `hk_log::LOG_LIMIT_INTERVAL` for the whole process,
/// with the number of lines held back since the one before it.
static CONN_ERROR_LINE: malachitebft_network::hk_log::LogLimit = malachitebft_network::hk_log::LogLimit::new();

/// The limiter of the line for an operator method that a browser page called (`read_call`).
/// A proxy that sets an Origin header on what it passes on makes every public call of an
/// operator method such a call: the line is written at most once per
/// `hk_log::LOG_LIMIT_INTERVAL`, with the number held back since the one before it.
static BROWSER_OPERATOR_CALL_LINE: malachitebft_network::hk_log::LogLimit =
    malachitebft_network::hk_log::LogLimit::new();

// ---------------------------------------------------------------------------------------------
// The operator gate. Each of `OPERATOR_METHODS` is served only to a socket peer whose address
// is on this node's operator list, and never to a request that carries a forwarding header.
// The Origin test above stays in front of both. Of the read methods only `OPERATOR_VIEWS` come
// through the gate; `hk_submitTx` does not. Nothing here is asked at commit or at replay of a
// block: the gate decides which calls this node's RPC takes, never what a block may carry.
// ---------------------------------------------------------------------------------------------

/// The request headers a reverse proxy adds to what it passes on. A request that carries one
/// of them was not written by its socket peer: the peer is the proxy (on a seat whose proxy
/// runs on the same machine that is a loopback address, which the operator list holds), and
/// the caller is somebody the socket does not show. No operator method is served to such a
/// request. The gate sees only a proxy that marks what it forwards: on a seat behind a proxy,
/// the proxy's own rule for the operator methods stays in force. The names are the ones the
/// common proxies and edge networks write: the caller's address (`x-forwarded-for`,
/// `x-real-ip`, `forwarded`, `cf-connecting-ip`, `true-client-ip`, `x-client-ip`), the proxy's
/// own mark (`via`), and the host and scheme the caller asked for (`x-forwarded-host`,
/// `x-forwarded-proto`). A client that writes none of them is not touched by the longer list:
/// this node's own pushes carry none (gossip.rs).
const FORWARDING_HEADERS: [&str; 9] = [
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "via",
    "x-forwarded-host",
    "x-forwarded-proto",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
];

/// The names of `FORWARDING_HEADERS` as the texts for a refused caller and the node's log
/// write them. A test holds this text and the list together.
const FORWARDING_HEADERS_TEXT: &str = "x-forwarded-for, x-real-ip, forwarded, via, x-forwarded-host, x-forwarded-proto, cf-connecting-ip, true-client-ip or x-client-ip";

/// A refused address is named in this node's log once per this interval (`RefusalLines`), and
/// so is, on the sending side, a peer that refuses this node's pushes (gossip.rs).
pub(crate) const OPERATOR_LOG_INTERVAL: Duration = Duration::from_secs(600);

/// The most refused addresses the log names per `OPERATOR_LOG_INTERVAL`: callers nobody
/// listed cannot make the log grow faster than this many lines per interval. Every refusal is
/// counted whether it is named or not (`OperatorCounters`).
const OPERATOR_REFUSAL_ROWS: usize = 16;

/// A gossip peer written by host name is looked up again once per this interval, so a name
/// that did not resolve when the node started (or that moved) is on the list without a
/// restart.
const OPERATOR_LOOKUP_INTERVAL: Duration = Duration::from_secs(600);

/// How long one lookup of a host name may take; past it the name counts as not resolved for
/// this round. The lookups of one round run side by side, so a round is bounded by this wait
/// whatever the number of names.
const OPERATOR_LOOKUP_WAIT: Duration = Duration::from_secs(3);

/// Where a node's operator list comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperatorListKind {
    /// config.toml has no `hk_rpc.operator_allow`: loopback and the gossip peers' addresses.
    Default,
    /// config.toml has `hk_rpc.operator_allow`: loopback and the entries of that list, or
    /// nothing at all when the list is written empty.
    Configured,
}

impl OperatorListKind {
    /// The word the start line and the operator texts use for the kind.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            OperatorListKind::Default => "default",
            OperatorListKind::Configured => "configured",
        }
    }
}

/// A node's operator list: whose calls of the operator methods it serves. The list is a row
/// of ENTRIES, and an entry holds the networks one line of the configuration stands for:
///   * entry 0 of every list that is not empty: this machine (IPv4 `127.0.0.0/8`, IPv6 `::1`,
///     and the one address the RPC listens on when that is no wildcard and no loopback
///     address, `with_listener_address`);
///   * the default list: then one entry per `hk_rpc.gossip_peers` entry, in the file's order,
///     holding that peer's address (every address a host name resolved to; none for a name
///     that did not resolve, and for an entry no host is read from);
///   * the configured list: then one entry per `hk_rpc.operator_allow` entry, in the file's
///     order (none for an entry that is not an address or a network).
/// A list written empty (`operator_allow = []`) has no entry, entry 0 included: it serves no
/// one. An entry's position never moves while the node runs, so a count kept per position
/// (`OperatorCounters`) is a count per configured line and shows no address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OperatorList {
    kind: OperatorListKind,
    entries: Vec<Vec<OperatorNet>>,
}

impl OperatorList {
    /// Entry 0: this machine.
    fn loopback() -> Vec<OperatorNet> {
        vec![
            OperatorNet::new(IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 0)), 8),
            OperatorNet::host(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ]
    }

    /// The list of a node whose config.toml has no `hk_rpc.operator_allow`. `peers` holds,
    /// per gossip peer and in the file's order, the addresses that peer is known by (the
    /// result of `peer_addresses`). The function is pure: what a lookup gave comes in as an
    /// argument.
    pub(crate) fn default_for(peers: &[Vec<IpAddr>]) -> Self {
        let mut entries = Vec::with_capacity(peers.len() + 1);
        entries.push(Self::loopback());
        entries.extend(peers.iter().map(|addrs| addrs.iter().map(|addr| OperatorNet::host(*addr)).collect::<Vec<_>>()));
        Self { kind: OperatorListKind::Default, entries }
    }

    /// The list of a node whose config.toml has `hk_rpc.operator_allow = written`, and the
    /// entries that are not read: each with its position in the file's list (from 1) and why.
    /// An entry that is not read holds nothing, and the others stand. The gossip peers are
    /// not on this list unless it names them.
    pub(crate) fn configured(written: &[String]) -> (Self, Vec<(usize, String)>) {
        let mut not_read = Vec::new();
        let mut entries = Vec::new();
        if !written.is_empty() {
            entries.push(Self::loopback());
        }
        for (i, text) in written.iter().enumerate() {
            match OperatorNet::parse(text) {
                Ok(net) => entries.push(vec![net]),
                Err(why) => {
                    entries.push(Vec::new());
                    not_read.push((i + 1, why));
                }
            }
        }
        (Self { kind: OperatorListKind::Configured, entries }, not_read)
    }

    /// This list with the address the RPC listens on (`listener_own_address`) as one more
    /// address of entry 0, this machine. A call made on the node's own machine to a listener
    /// that is bound to one interface address arrives from that address, not from loopback,
    /// so without it such a node could not be handed a certificate on its own machine. `None`
    /// (a wildcard listener, or an address that is not read) adds nothing, an address entry 0
    /// already holds adds nothing, and a list written empty stays empty: it serves no one.
    /// The number of entries and every entry's position stay as they were.
    pub(crate) fn with_listener_address(mut self, own: Option<IpAddr>) -> Self {
        if let (Some(own), Some(this_machine)) = (own, self.entries.first_mut()) {
            let own = canonical_ip(own);
            if !own.is_unspecified() && !this_machine.iter().any(|net| net.contains(own)) {
                this_machine.push(OperatorNet::host(own));
            }
        }
        self
    }

    /// The first entry that holds `peer` (compared in its canonical form, `canonical_ip`), by
    /// position; `None` for an address no entry holds.
    pub(crate) fn entry_of(&self, peer: IpAddr) -> Option<usize> {
        self.entries.iter().position(|nets| nets.iter().any(|net| net.contains(peer)))
    }

    pub(crate) fn kind(&self) -> OperatorListKind {
        self.kind
    }

    /// How many entries the list has (entry 0 included).
    pub(crate) fn entries(&self) -> usize {
        self.entries.len()
    }

    /// How many addresses and networks the entries hold together.
    pub(crate) fn networks(&self) -> usize {
        self.entries.iter().map(Vec::len).sum()
    }
}

/// What the gate says of one call of an operator method or of an operator view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperatorVerdict {
    /// The socket peer is on the list, under the entry at this position, and the request
    /// carries no forwarding header: the call goes to its handler.
    Served(usize),
    /// The socket peer's address is on no entry of the list (a view: it is not on entry 0).
    NotListed,
    /// The socket peer is listed and the request carries a forwarding header.
    Forwarded,
}

/// Whether a header block carries one of `FORWARDING_HEADERS`. A header's name is what stands
/// before the first colon of a line, compared without case and without the blanks around it.
/// A line is read whether it ends in CR LF, in a lone LF or in a lone CR, and a line that
/// starts with blanks (the continuation of the header before it) is looked at like any other:
/// a header whose value is written on the following line counts by its name, and a name
/// written on a continuation line counts too. Reading more lines as headers than a strict
/// parser would can only refuse a call, never serve one.
fn carries_forwarding_header(headers: &str) -> bool {
    headers.split(['\r', '\n']).any(|line| match line.split_once(':') {
        Some((name, _value)) => {
            let name = name.trim();
            FORWARDING_HEADERS.iter().any(|header| name.eq_ignore_ascii_case(header))
        }
        None => false,
    })
}

/// THE DECISION of the operator gate, for one call of an operator method: a pure function of
/// the socket peer's address, the request's header block and the node's operator list. It
/// reads no clock, no file, no environment and no lock. The address is compared in its
/// canonical form (an IPv4 address mapped into IPv6 is that IPv4 address); the header names
/// are compared without case. The address is judged first: a caller that is not listed hears
/// that, whatever its headers say.
pub(crate) fn operator_call_verdict(peer: IpAddr, headers: &str, list: &OperatorList) -> OperatorVerdict {
    let Some(entry) = list.entry_of(canonical_ip(peer)) else {
        return OperatorVerdict::NotListed;
    };
    if carries_forwarding_header(headers) {
        return OperatorVerdict::Forwarded;
    }
    OperatorVerdict::Served(entry)
}

/// The answer a refused caller reads (HTTP 403): what the method is, why this call is not
/// served, and what to do. `None` for a served call.
fn operator_refusal_text(method: &str, verdict: OperatorVerdict) -> Option<String> {
    match verdict {
        OperatorVerdict::Served(_) => None,
        OperatorVerdict::NotListed => Some(format!(
            "{method} is an operator method and this address is not on this node's operator list. The node's operator adds it to hk_rpc.operator_allow in config.toml and restarts the node; until then a certificate or a transaction can be handed to this node on its own machine (its loopback address is always served unless the list was emptied)"
        )),
        OperatorVerdict::Forwarded => Some(format!(
            "{method} is an operator method, and operator methods are not served through a proxy: this request carries a forwarding header ({FORWARDING_HEADERS_TEXT}). A certificate or a transaction is handed to this node directly, from an address on its operator list or on its own machine"
        )),
    }
}

/// The operator's views: read methods that show what only the node's operator is to see.
/// Each comes through the operator gate as an operator method does, and of the node's operator
/// list only entry 0, this machine, serves a view: it is served to no other address, to no
/// request that carries a forwarding header and to no browser page. A view changes nothing on
/// the node. The gate counts its calls with those of the operator methods (`OperatorCounters`).
const OPERATOR_VIEWS: &[&str] = &["hk_p2pInfo", "hk_signerInfo"];

/// Whether the numbers of this seat's signer are part of what ANYONE can read in
/// `hk_chainInfo.signer`: the numbers of the reserve of the seat's tree (under `reserve`:
/// `reserve_only`, `left`, `budget_left`, `rounds_left`, `marked_spent`, `repeat_spent`,
/// `lock_repeats`, `released`, `kept`, `evidence_raises`, `evidence_raise_leaves`) and the
/// four fields of the signs of a second signer (`leaf_alarms`, `leaf_alarm_height`,
/// `twin_alarms`, `twin_alarm_height`).
///
/// It is `true`: `hk_chainInfo.signer` shows all of them to anyone, beside its other fields.
/// With `false` it shows of `reserve` the `state` word alone and none of the four alarm
/// fields; every other field of the object stands, and the numbers are read in the
/// operator's view alone, `hk_signerInfo`, which is served on the node's own machine only.
///
/// The operator's view holds all of them whatever this says, and the peers that did not
/// take a waiting rotation certificate, with their reasons, are in the operator's view
/// alone whatever this says. This is the one place that decides it: the constant is the
/// argument of `public_signer_object`'s one caller, the `hk_chainInfo` arm of `dispatch`.
const SIGNER_NUMBERS_PUBLIC: bool = true;

/// The answer a caller reads when an operator view is not served to it (HTTP 403): what the
/// method is, why this call is not served, and what to do. `None` for a served call.
fn operator_view_refusal_text(method: &str, verdict: OperatorVerdict) -> Option<String> {
    match verdict {
        OperatorVerdict::Served(_) => None,
        OperatorVerdict::NotListed => Some(format!(
            "{method} is an operator view, and operator views are served on the node's own machine only, whatever other addresses its operator list holds. Read it on the node's own machine (its loopback address is always served unless the list was emptied)"
        )),
        OperatorVerdict::Forwarded => Some(format!(
            "{method} is an operator view, and operator views are not served through a proxy: this request carries a forwarding header ({FORWARDING_HEADERS_TEXT}). Read it directly, on the node's own machine"
        )),
    }
}

/// Which keys were named in the log, and when. A key is named at most once per
/// `OPERATOR_LOG_INTERVAL`, and the table holds at most `cap` keys: a key that is not in a
/// full table is named only in place of one whose own interval has passed. So the lines of
/// one table are at most `cap` per interval, whoever sends what. `note` answers whether to
/// write the line; the caller writes it. The gate keys the table by refused address; the
/// gossip client by the peer that refused a push.
pub(crate) struct RefusalLines<K> {
    rows: Vec<(K, Instant)>,
    cap: usize,
    /// Refusals that were noted and not named since the last line.
    unnamed: u64,
}

impl<K> RefusalLines<K> {
    pub(crate) const fn new(cap: usize) -> Self {
        Self { rows: Vec::new(), cap, unnamed: 0 }
    }

    /// How many keys the table holds.
    #[cfg(test)]
    pub(crate) fn rows(&self) -> usize {
        self.rows.len()
    }
}

impl<K: PartialEq> RefusalLines<K> {
    /// One refusal of `key` at `now`. `Some(n)`: name it in the log now; `n` refusals were
    /// noted and not named since the last line of this table. `None`: no line (the key was
    /// named less than an interval ago, or the table is full of keys named less than an
    /// interval ago).
    pub(crate) fn note(&mut self, key: K, now: Instant) -> Option<u64> {
        let due = |named: Instant| now.saturating_duration_since(named) >= OPERATOR_LOG_INTERVAL;
        match self.rows.iter().position(|(held, _)| *held == key) {
            Some(i) if due(self.rows[i].1) => self.rows[i].1 = now,
            Some(_) => {
                self.unnamed = self.unnamed.saturating_add(1);
                return None;
            }
            None if self.rows.len() < self.cap => self.rows.push((key, now)),
            None => {
                let oldest_due = (0..self.rows.len())
                    .filter(|i| due(self.rows[*i].1))
                    .min_by_key(|i| self.rows[*i].1);
                match oldest_due {
                    Some(i) => self.rows[i] = (key, now),
                    None => {
                        self.unnamed = self.unnamed.saturating_add(1);
                        return None;
                    }
                }
            }
        }
        Some(std::mem::take(&mut self.unnamed))
    }
}

/// What the operator gate did since the process started, as `hk_chainInfo.rpc` shows it.
/// `refused` counts every call of an operator method the gate did not serve. `served` counts
/// the calls it handed to their handlers, per ENTRY POSITION of the operator list
/// (`OperatorList`): position 0 is this machine, the others are the lines of the node's own
/// configuration in the file's order. A reader of the public answer learns how many lines the
/// list has and how often each was used, and no address. Both are receipts an operator
/// compares: a peer whose pushes arrive shows as a count that grows at its position, a peer
/// whose pushes are refused as `refused` growing while its position stays where it was.
pub(crate) struct OperatorCounters {
    refused: std::sync::atomic::AtomicU64,
    served: Mutex<Vec<u64>>,
}

impl OperatorCounters {
    pub(crate) const fn new() -> Self {
        Self { refused: std::sync::atomic::AtomicU64::new(0), served: Mutex::new(Vec::new()) }
    }

    /// Make room for a list of `entries` entries (the counts kept so far stay).
    fn size_for(&self, entries: usize) {
        let mut served = self.served.lock().unwrap_or_else(|e| e.into_inner());
        if served.len() < entries {
            served.resize(entries, 0);
        }
    }

    fn note_refused(&self) {
        self.refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// One served call under the entry at `entry`, a position the list gave: the row of
    /// counts is as long as the list and no longer.
    fn note_served(&self, entry: usize) {
        let mut served = self.served.lock().unwrap_or_else(|e| e.into_inner());
        if served.len() <= entry {
            served.resize(entry + 1, 0);
        }
        served[entry] = served[entry].saturating_add(1);
    }

    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn served(&self) -> Vec<u64> {
        self.served.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The `rpc` object of `hk_chainInfo`.
    fn to_json(&self) -> Value {
        json!({
            "operator_refused": self.refused(),
            "operator_served": self.served(),
        })
    }
}

/// The process's counters of the operator gate (`hk_chainInfo.rpc`): one RPC server per
/// process, one row of counts.
static OPERATOR_COUNTERS: OperatorCounters = OperatorCounters::new();

/// A node's operator gate: its operator list, the table that bounds the refusal lines, and
/// the counters. Built once at start (`operator_gate_at_start`), shared by the RPC server's
/// connections behind an `Arc`. The list can be replaced while the node runs (a new lookup of
/// a gossip peer's host name); a call is judged against the list as it stands when the call
/// is read.
pub struct OperatorGate {
    list: RwLock<Arc<OperatorList>>,
    refusals: Mutex<RefusalLines<IpAddr>>,
    counters: &'static OperatorCounters,
}

impl OperatorGate {
    /// The gate of this process's RPC server: it counts into `hk_chainInfo.rpc`.
    pub(crate) fn for_node(list: OperatorList) -> Arc<Self> {
        Self::with_counters(list, &OPERATOR_COUNTERS)
    }

    /// A gate that counts into `counters` (the node's gate counts into the process's; a test
    /// brings its own, so no test reads another's counts).
    fn with_counters(list: OperatorList, counters: &'static OperatorCounters) -> Arc<Self> {
        counters.size_for(list.entries());
        Arc::new(Self {
            list: RwLock::new(Arc::new(list)),
            refusals: Mutex::new(RefusalLines::new(OPERATOR_REFUSAL_ROWS)),
            counters,
        })
    }

    /// The list as it stands.
    pub(crate) fn list(&self) -> Arc<OperatorList> {
        self.list.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Put `list` in place of the one the gate holds; `true` when the two differ.
    fn replace(&self, list: OperatorList) -> bool {
        let mut held = self.list.write().unwrap_or_else(|e| e.into_inner());
        if **held == list {
            return false;
        }
        self.counters.size_for(list.entries());
        *held = Arc::new(list);
        true
    }

    /// One call of the operator method or view `method`, read at `now` from the socket peer `peer`
    /// with the header block `headers`: the verdict of `operator_call_verdict` against the list as
    /// it stands (a view: against its entry 0 alone), counted (`OperatorCounters`), and a refusal
    /// named in the log within the bound of `RefusalLines`. No lock is held when this returns.
    fn judge(&self, method: &str, peer: IpAddr, headers: &str, now: Instant) -> OperatorVerdict {
        let peer = canonical_ip(peer);
        let (list, view) = (self.list(), OPERATOR_VIEWS.contains(&method));
        let verdict = match operator_call_verdict(peer, headers, &list) {
            _ if view && list.entry_of(peer) != Some(0) => OperatorVerdict::NotListed,
            verdict => verdict,
        };
        match verdict {
            OperatorVerdict::Served(entry) => self.counters.note_served(entry),
            OperatorVerdict::NotListed | OperatorVerdict::Forwarded => {
                self.counters.note_refused();
                let line = self.refusals.lock().unwrap_or_else(|e| e.into_inner()).note(peer, now);
                match (line, verdict) {
                    (None, _) => debug!(method, %peer, "operator call refused (this address was named in the log within the last ten minutes, or the table of named addresses is full)"),
                    (Some(unnamed_before), OperatorVerdict::Forwarded) => warn!(
                        method,
                        %peer,
                        unnamed_before,
                        "operator call refused: the request carries a forwarding header (x-forwarded-for, x-real-ip, forwarded, via, x-forwarded-host, x-forwarded-proto, cf-connecting-ip, true-client-ip or x-client-ip), and operator methods are not served through a proxy. A certificate or a transaction is handed to this node directly, from an address on its operator list or on this machine. This address is named here once in ten minutes; hk_chainInfo.rpc.operator_refused counts every refusal"
                    ),
                    (Some(unnamed_before), _) if view => warn!(method, %peer, unnamed_before, "operator call refused: the method is an operator view, and an operator view is served to this machine alone, whatever other addresses the operator list holds (a list written empty serves no one). It is read on this machine: at the address hk_rpc.listen_addr names, or at the loopback address where that names a wildcard. This address is named here once in ten minutes; hk_chainInfo.rpc.operator_refused counts every refusal"),
                    (Some(unnamed_before), _) => warn!(
                        method,
                        %peer,
                        unnamed_before,
                        "operator call refused: the caller's address is not on this node's operator list. If the caller is a peer of this network, name its address in hk_rpc.operator_allow in config.toml (a list written there stands in place of the gossip peers' addresses: name every peer that pushes to this node) and restart this node at a time when every other seat signs; until then the peer's certificate can be handed to this node on this machine. This address is named here once in ten minutes; hk_chainInfo.rpc.operator_refused counts every refusal"
                    ),
                }
            }
        }
        verdict
    }
}

/// One lookup of a host name: its addresses in canonical form, or `None` when the name gave
/// none within `OPERATOR_LOOKUP_WAIT`.
async fn lookup_host_name(name: String) -> Option<Vec<IpAddr>> {
    match tokio::time::timeout(OPERATOR_LOOKUP_WAIT, tokio::net::lookup_host((name, 0u16))).await {
        Ok(Ok(found)) => {
            let addrs: Vec<IpAddr> = found.map(|addr| canonical_ip(addr.ip())).collect();
            (!addrs.is_empty()).then_some(addrs)
        }
        _ => None,
    }
}

/// One round of lookups for the gossip peers' hosts, in the file's order: a literal address
/// is itself, a name is looked up (all names side by side), and `None` stands for a name that
/// gave nothing this round and for an entry no host is read from.
async fn lookup_peer_hosts(hosts: &[Option<GossipPeerHost>]) -> Vec<Option<Vec<IpAddr>>> {
    let lookups: Vec<_> = hosts
        .iter()
        .map(|host| match host {
            Some(GossipPeerHost::Name(name)) => Some(tokio::spawn(lookup_host_name(name.clone()))),
            _ => None,
        })
        .collect();
    let mut found = Vec::with_capacity(hosts.len());
    for (host, lookup) in hosts.iter().zip(lookups) {
        found.push(match (host, lookup) {
            (Some(GossipPeerHost::Address(addr)), _) => Some(vec![*addr]),
            (_, Some(lookup)) => lookup.await.ok().flatten(),
            _ => None,
        });
    }
    found
}

/// The addresses each gossip peer is known by after a round of lookups, in the file's order
/// (what `OperatorList::default_for` takes). A round that gave addresses for a peer puts them
/// in place of the earlier ones, every address of the answer, sorted and each once. A round
/// that gave none for a peer keeps what that peer was known by: a resolver that is down for
/// a while takes no listed peer off the list. At start nothing is held yet, so a name that
/// does not resolve holds no address and the node starts all the same. Pure: the lookups'
/// results come in as an argument.
fn peer_addresses(held: &[Vec<IpAddr>], looked_up: &[Option<Vec<IpAddr>>]) -> Vec<Vec<IpAddr>> {
    looked_up
        .iter()
        .enumerate()
        .map(|(i, found)| match found {
            Some(addrs) => {
                let mut addrs: Vec<IpAddr> = addrs.iter().map(|addr| canonical_ip(*addr)).collect();
                addrs.sort();
                addrs.dedup();
                addrs
            }
            None => held.get(i).cloned().unwrap_or_default(),
        })
        .collect()
}

/// The operator gate of a node that starts with the RPC section `cfg` (`Node::start`).
///   * `hk_rpc.operator_allow` present: the list is read from it (`OperatorList::configured`).
///     An entry that is not an address or a network is one WARN and lists nothing; an empty
///     list is one WARN, because it also closes the node's own machine.
///   * absent: loopback and the gossip peers (`OperatorList::default_for`). A peer written by
///     host name is looked up now and again every `OPERATOR_LOOKUP_INTERVAL` (one INFO line
///     when the list changes). A name that does not resolve now is one WARN that names the
///     config line to add, and the start goes on: that peer's calls are refused until the
///     name resolves.
/// In both cases the one address the RPC listens on (`hk_rpc.listen_addr`, when it is no
/// wildcard) belongs to entry 0, this machine (`OperatorList::with_listener_address`), unless
/// the list was written empty.
/// The addresses of the list are written at DEBUG only; the start line of `Node::start` says
/// the number of entries and the kind.
pub(crate) async fn operator_gate_at_start(cfg: &HkRpcConfig) -> Arc<OperatorGate> {
    let own = listener_own_address(&cfg.listen_addr);
    if let Some(written) = &cfg.operator_allow {
        let (list, not_read) = OperatorList::configured(written);
        let list = list.with_listener_address(own);
        for (position, why) in not_read {
            warn!(
                position,
                entry = %written[position - 1],
                reason = %why,
                "hk_rpc.operator_allow: this entry is not read and lists nothing; the other entries stand"
            );
        }
        if written.is_empty() {
            warn!("hk_rpc.operator_allow is written empty: the operator methods (hk_submitRotation, hk_submitSetChange, hk_gossipTxs, hk_submitBundle) are served to no one, this machine included. Take the key out of config.toml for the default list (this machine and the gossip peers), or name the addresses to serve");
        }
        debug!(?list, "the operator list (configured)");
        return OperatorGate::for_node(list);
    }
    let hosts: Vec<Option<GossipPeerHost>> = cfg.gossip_peers.iter().map(|entry| gossip_peer_host(entry)).collect();
    let looked_up = lookup_peer_hosts(&hosts).await;
    for ((entry, host), found) in cfg.gossip_peers.iter().zip(&hosts).zip(&looked_up) {
        match (host, found) {
            (None, _) => warn!(
                gossip_peer = %entry,
                "hk_rpc.gossip_peers: no host is read from this entry, so the operator list holds no address for it and that peer's operator calls are refused. Write the entry as \"http://host:port\", or name the peer's address in hk_rpc.operator_allow"
            ),
            (Some(GossipPeerHost::Name(name)), None) => warn!(
                host = %name,
                "a gossip peer's host name did not resolve: the operator list holds no address for it, and that peer's operator calls (its transaction gossip, a rotation certificate it carries) are refused until the name resolves; it is looked up again every ten minutes. To list the peer by address instead, add to [hk_rpc] in config.toml: operator_allow = [\"<the address of each peer that pushes to this node>\"] (a list written there stands in place of the gossip peers' addresses: name every peer in it)"
            ),
            _ => {}
        }
    }
    let held = peer_addresses(&[], &looked_up);
    let list = default_list_of(&held, own);
    debug!(?list, "the operator list (default)");
    let gate = OperatorGate::for_node(list);
    if hosts.iter().any(|host| matches!(host, Some(GossipPeerHost::Name(_)))) {
        tokio::spawn(operator_lookup_rounds(gate.clone(), hosts, held, own));
    }
    gate
}

/// The one address the RPC listens on, as `hk_rpc.listen_addr` writes it: `Some` for a
/// listener bound to one address (in its canonical form, `canonical_ip`), `None` for a
/// wildcard (`0.0.0.0`, `::`) and for a text no socket address is read from (the RPC does not
/// start on such a text).
fn listener_own_address(listen_addr: &str) -> Option<IpAddr> {
    let bound: SocketAddr = listen_addr.parse().ok()?;
    let own = canonical_ip(bound.ip());
    (!own.is_unspecified()).then_some(own)
}

/// The default list of a node whose gossip peers are known by `held` (`peer_addresses`) and
/// whose RPC listens on `own` (`listener_own_address`): what the start and every later lookup
/// round put into the gate, so the listener's address stays on the list through the rounds.
fn default_list_of(held: &[Vec<IpAddr>], own: Option<IpAddr>) -> OperatorList {
    OperatorList::default_for(held).with_listener_address(own)
}

/// The lookup rounds of a default list that holds host names: every `OPERATOR_LOOKUP_INTERVAL`
/// the names are looked up again (`lookup_peer_hosts`, `peer_addresses`) and the gate's list
/// follows. One INFO line when the list changes, with the numbers of entries and addresses
/// and no address. A round reads no chain state and takes no lock but the gate's own.
async fn operator_lookup_rounds(
    gate: Arc<OperatorGate>,
    hosts: Vec<Option<GossipPeerHost>>,
    mut held: Vec<Vec<IpAddr>>,
    own: Option<IpAddr>,
) {
    loop {
        tokio::time::sleep(OPERATOR_LOOKUP_INTERVAL).await;
        let looked_up = lookup_peer_hosts(&hosts).await;
        held = peer_addresses(&held, &looked_up);
        let list = default_list_of(&held, own);
        let (entries, networks) = (list.entries(), list.networks());
        if gate.replace(list) {
            info!(entries, networks, "the operator list changed: a gossip peer's host name gives other addresses than before (the entries stay, their addresses follow the name)");
        }
    }
}

/// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): the P2.3 aggregation door is closed unless
/// the operator opens it — `hk_rpc.accept_bundles = true` in config.toml (`SharedHandles::
/// accept_bundles`, copied in node.rs; false by default and on every seat `config-gen` writes)
/// or HK_RPC_ACCEPT_BUNDLES=1 for one process, the mirror of `browser_ops_allowed`. There is
/// no aggregator role yet; the one legitimate caller in the tree is the devnet's `demo-agg`,
/// and the devnet generator opens the door for it.
///
/// A node that holds a seat keeps the door closed although it was opened, unless the second
/// switch stands beside the opening (`BUNDLES_ON_A_SEAT_ENV`). The three answers of the door
/// are `BundleDoor`; the rule is `bundle_door_verdict`, and `bundle_door` reads what it needs
/// from the handles at every call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BundleDoor {
    /// The operator opened the door, and this node holds no seat or the second switch is set.
    Open,
    /// The operator did not open the door.
    Closed,
    /// The operator opened the door and this node holds a seat without the second switch:
    /// the door answers `BUNDLES_CLOSED_ON_A_SEAT`.
    ClosedOnASeat,
}

/// The environment value that opens the bundle door for one process, as
/// `hk_rpc.accept_bundles = true` does in config.toml.
const BUNDLES_ENV: &str = "HK_RPC_ACCEPT_BUNDLES";

/// The second switch of the bundle door, an environment value: set to 1, it lets a node that
/// holds a seat keep an opened door open. It opens nothing by itself. A loopback devnet sets
/// it, because every node of a devnet holds a seat (main.rs writes it for the devnet it
/// generates). state.rs reads the same name where the proposer decides whether a queued
/// bundle rides its block.
pub(crate) const BUNDLES_ON_A_SEAT_ENV: &str = "HK_RPC_ACCEPT_BUNDLES_ON_A_SEAT";

/// What a node that holds a seat says about a bundle door that was opened on it: the door's
/// answer to every `hk_submitBundle` call, and the one ERROR line of a start (node.rs).
pub(crate) const BUNDLES_CLOSED_ON_A_SEAT: &str = "hk_submitBundle stays closed on this node because it holds a seat; remove accept_bundles from config.toml, or set HK_RPC_ACCEPT_BUNDLES_ON_A_SEAT=1 on a devnet";

/// Whether the environment of this process holds `name` with the value 1.
fn env_is_one(name: &str) -> bool {
    std::env::var(name).map(|v| v == "1").unwrap_or(false)
}

/// The two environment values of the bundle door.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BundleSwitches {
    /// `BUNDLES_ENV` is 1: the door is opened for this process.
    pub opened: bool,
    /// `BUNDLES_ON_A_SEAT_ENV` is 1: a node that holds a seat keeps an opened door open.
    pub on_a_seat: bool,
}

impl BundleSwitches {
    /// The two values as the environment of this process holds them now.
    pub(crate) fn of_this_process() -> Self {
        Self { opened: env_is_one(BUNDLES_ENV), on_a_seat: env_is_one(BUNDLES_ON_A_SEAT_ENV) }
    }
}

/// The rule of the bundle door: it is open only if the operator opened it (`opened`:
/// config.toml or `BUNDLES_ENV`) AND this node holds no seat or the second switch is set.
/// The second switch without an opening leaves the door closed.
pub(crate) fn bundle_door_verdict(opened: bool, seated: bool, on_a_seat: bool) -> BundleDoor {
    if !opened {
        BundleDoor::Closed
    } else if seated && !on_a_seat {
        BundleDoor::ClosedOnASeat
    } else {
        BundleDoor::Open
    }
}

/// Whether this node's root is in the validator set the node holds now
/// (`SharedHandles::own_root`, `SharedHandles::validators`). The set's own lock, alone and
/// for the walk only.
fn holds_a_seat(h: &SharedHandles) -> bool {
    let set = h.validators.lock().unwrap_or_else(|e| e.into_inner());
    set.iter().any(|v| v.root_pk == h.own_root)
}

/// The bundle door of this node at this moment (`bundle_door_verdict`). Membership in the set
/// is read here, at every call: a node that is admitted to the set closes its door with the
/// block that admits it, and a node that leaves the set has the door its operator configured.
pub(crate) fn bundle_door(h: &SharedHandles, switches: BundleSwitches) -> BundleDoor {
    bundle_door_verdict(h.accept_bundles || switches.opened, holds_a_seat(h), switches.on_a_seat)
}

/// C2.1: the shared admission gate for `hk_submitTx` AND `hk_gossipTxs`.
/// Lock order: chain BEFORE mempool (the commit path's order — no deadlocks).
/// WAL on success only: the WAL replays through this same gate at restart, so
/// what was never admissible is never persisted.
///
/// R17 review (2026-10-06): the two M-2 hashes — `pk_commit` over the 16 KiB key and the
/// 256-SHAKE Lamport verify, ≈ 0.3 ms — are state-free, so they run HERE, before either
/// lock, and only the state-dependent binding runs under the locks
/// (`Mempool::try_admit_verified`). The first cut verified inside `try_admit`, i.e. with
/// the chain lock held: a flood of right-length junk on these two unauthenticated methods
/// held the lock the commit path needs for a verify per request, 256 workers deep (the
/// L-6 shape). Verdicts and their precedence are unchanged (mempool.rs
/// `hoisted_verdict_and_try_admit_agree`).
///
/// R18 (2026-10-08): an over-cap `ChannelOpen` is refused inside `envelope_verdict`, i.e.
/// before the hashes; an over-cap `ChannelSettle` under the locks, one channel lookup,
/// before the account walk (mempool.rs `r18_caps_refuse_the_same_through_both_doors`).
///
/// HR-1 (v0.19.11, E3): a proof-less pool tx is refused first of all — by its payload, before
/// the hashes and outside the mempool's verdict (`refuse_proof_less_pool_tx`): its only
/// legitimate carrier is a bundle, and uncovered it would ride a block and die at apply.
///
/// v0.19.12: the asset field rules (symbol, burn destination) and the per-tx byte cap
/// (`mempool::MAX_TX_BYTES`) ride inside `envelope_verdict` too — refused by the tx's own bytes,
/// before the hashes (mempool.rs `Mempool::field_bounds`). A refusal the verdict reached by
/// the tx's own bytes (`hash_free_refusal`: lengths, the R18 open cap, the stealth cap, the
/// field and size rules) is answered first; then the txid is computed and handed to the
/// pool's checks (`try_admit_verified_with_id`). For any tx the verdict passes (every honest
/// one) those checks run in this order: the count cap, the pool's bytes, the duplicate, the
/// slot, the sender's pending bytes (the two byte caps are new in v0.19.12), the R18 settle
/// checks, then the account walk; the older reasons keep their wording. A frame that fails
/// both a hash-free check and one of the pool checks (full, a byte cap, duplicate, slot
/// taken, an R18 settle cap) hears the hash-free one, the first the verdict reached; a bad
/// signature is still judged at the end of the account walk.
///
/// v0.19.13: a `Transfer` or `MintToPool` of amount zero is one more refusal by the tx's own
/// bytes. The pool's checks (mempool.rs `check_gated`) gain, after the nonce window, the memory
/// of txids a block refused and — for a tx that carries a pool proof — its sender's proof
/// wait; after the signature, at the account's current nonce only, the fee and the amount, as
/// apply orders them; and, last, the quota of pool txs with an unverified proof. Before the tx
/// enters the pool, a pool tx's proof is verified when the node has a verifier
/// (`door_proof_check`): the pool's checks run once with nothing indexed, the proof is verified
/// with no lock held on the door's verification slot (`POOL_PROOF_VERIFY_SLOTS`), and the
/// checks run again with the push. Both doors come through here, so both refuse the same
/// frames for the same reasons.
fn admit_one(h: &SharedHandles, tx: &SignedTx) -> Result<[u8; 32], String> {
    admit_one_with(h, tx, &POOL_PROOF_VERIFY)
}

/// v0.19.13: `admit_one` on the given proof-verification slot — the node's is
/// `POOL_PROOF_VERIFY`; a test brings its own, so no test waits on another's.
fn admit_one_with(h: &SharedHandles, tx: &SignedTx, verify_slots: &tokio::sync::Semaphore) -> Result<[u8; 32], String> {
    refuse_proof_less_pool_tx(tx)?;
    let verdict = Mempool::envelope_verdict(tx);
    if let Some(e) = verdict.hash_free_refusal() {
        return Err(e.as_str());
    }
    let id = txid(tx);
    let proof_checked = match door_proof_check(h, tx, &id, &verdict, verify_slots) {
        Ok(checked) => checked,
        Err(e) => return Err(e.as_str()),
    };
    let admitted = {
        let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
        let mut mp = h.mempool.lock().unwrap_or_else(|e| e.into_inner());
        if proof_checked {
            mp.try_admit_proof_checked_with_id(tx.clone(), id, &chain, &verdict)
        } else {
            mp.try_admit_verified_with_id(tx.clone(), id, &chain, &verdict)
        }
    };
    match admitted {
        Ok(id) => {
            // The transaction is pending in this node's pool again: a row that says this
            // node's proposer left it out of an earlier block (state.rs `NotProposed`) no
            // longer describes it, and `hk_getReceipt` answers it as pending until a block
            // carries it or a proposer leaves it out anew. The table's own lock, taken alone:
            // the chain's and the pool's were released above.
            h.not_proposed.forget([id]);
            if let Some(store) = &h.store {
                if let Err(e) = store.wal_append(tx) {
                    warn!(%e, "mempool WAL append failed");
                }
            }
            Ok(id)
        }
        Err(e) => Err(e.as_str()),
    }
}

/// v0.19.13: the door's check of a pool tx's proof, before the tx enters the pool. `Ok(true)`:
/// the node has a verifier and the proof verifies against the tx's own public values.
/// `Ok(false)`: nothing was verified — the tx carries no proof of its own, or the node has no
/// verifier (the pool then holds the tx to its quota of unverified ones). In order:
///   1. under the locks (chain before mempool): the verifier, then `Mempool::precheck_with_id`
///      — a txid remembered at step 4 is answered `pool proof rejected` at
///      once, and so is, with its own reason, a frame the pool refuses anyway (not the
///      account's key, a bad signature, a zero amount, a value the balance does not cover, the
///      sender's proof wait, a full pool): none of them costs a verification;
///   2. the slot (`POOL_PROOF_VERIFY_SLOTS` in the process), or "busy" at once;
///   3. no lock held: the verification (`mempool::pool_proof_verifies`), behind a panic
///      boundary;
///   4. a proof that does not verify: the txid is remembered, so the same bytes are answered
///      in step 1 from now on, and the sender's transactions that carry a pool proof wait —
///      longer with each new txid of that sender that fails here
///      (`Mempool::note_refused_proof`). A verification that gives no answer refuses the tx
///      and counts the wait, and the txid is not remembered.
/// What apply checks against its state (the anchor, the nullifier) stays at apply.
fn door_proof_check(
    h: &SharedHandles,
    tx: &SignedTx,
    id: &[u8; 32],
    verdict: &crate::mempool::EnvelopeVerdict,
    slots: &tokio::sync::Semaphore,
) -> Result<bool, crate::mempool::AdmitError> {
    if !crate::mempool::carries_pool_proof(tx) {
        return Ok(false);
    }
    let verifier = {
        let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
        let mp = h.mempool.lock().unwrap_or_else(|e| e.into_inner());
        let Some(verifier) = mp.proof_verifier() else {
            return Ok(false);
        };
        mp.precheck_with_id(tx, id, &chain, verdict)?;
        verifier
    };
    let Ok(_permit) = slots.try_acquire() else {
        return Err(crate::mempool::AdmitError::ProofVerifyBusy);
    };
    // `Ok(verdict)`: the verifier's own answer; `Err`: the verification gave no answer
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::mempool::pool_proof_verifies(&*verifier, tx)
    }));
    if matches!(outcome, Ok(true)) {
        return Ok(true);
    }
    let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
    let mut mp = h.mempool.lock().unwrap_or_else(|e| e.into_inner());
    mp.note_refused_proof(tx.sender, *id, outcome.is_ok(), chain.height);
    Err(crate::mempool::AdmitError::PoolProofRejected)
}

/// The methods whose handlers run on the blocking threads of the runtime that serves the
/// request (`run_handler`), and not on its async workers: every method that holds one of the
/// slots above while it works. `hk_submitTx` and `hk_gossipTxs` verify a pool tx's proof and
/// hash every envelope; `hk_submitRotation` and `hk_submitSetChange` verify root signatures;
/// `hk_submitBundle` runs a bundle's admission; `hk_getAsset` and `hk_getAssets` walk the
/// state; `hk_getBlock`, `hk_getBlocks` and `hk_getTx` read and decode blocks;
/// `hk_getPoolPath` builds a tree. And every read that takes the chain lock: `hk_getAccount`,
/// `hk_balance`, `hk_mandateAvailable`, `hk_getMandate`, `hk_getChannel`, `hk_getPoolInfo`,
/// `hk_getPools`, `hk_getPoolLeaves`, `hk_getPoolNotes` and `hk_nullifierSpent` wait for that
/// lock while a block is being applied, and a read that waits holds a blocking thread and no
/// async worker. Whatever these do, and however many of them are in flight, the async workers
/// stay with the accept loop, the other methods and the gossip worker.
const BLOCKING_METHODS: &[&str] = &[
    "hk_submitTx",
    "hk_gossipTxs",
    "hk_submitRotation",
    "hk_submitSetChange",
    "hk_submitBundle",
    "hk_getAsset",
    "hk_getAssets",
    "hk_getBlock",
    "hk_getBlocks",
    "hk_getTx",
    "hk_getPoolPath",
    "hk_getAccount",
    "hk_balance",
    "hk_mandateAvailable",
    "hk_getMandate",
    "hk_getChannel",
    "hk_getPoolInfo",
    "hk_getPools",
    "hk_getPoolLeaves",
    "hk_getPoolNotes",
    "hk_nullifierSpent",
];

/// The answer of `method`, from the place its handler runs: a method of `BLOCKING_METHODS` on
/// a blocking thread of the runtime this is called on (node.rs gives the RPC's runtime a
/// bounded number of them, each with the stack signature and proof verification need), every
/// other method here, on the async worker that read the request. The slots, the locks and the
/// answers of a handler are the same in either place. A handler that ends without an answer
/// (it panicked, or the runtime is shutting down) is answered as an error.
async fn run_handler(method: &str, params: Value, h: &SharedHandles) -> Value {
    if !BLOCKING_METHODS.contains(&method) {
        return dispatch(method, &params, h);
    }
    let (method, h) = (method.to_string(), h.clone());
    match tokio::task::spawn_blocking(move || dispatch(&method, &params, &h)).await {
        Ok(result) => result,
        Err(e) => {
            warn!(%e, "an RPC handler ended without an answer");
            json!({"error": "the call ended without an answer — retry in a moment"})
        }
    }
}

/// One call as it was read from a connection: past the Origin test and the operator gate, on
/// its way to its handler.
struct Call {
    method: String,
    params: Value,
}

/// One connection, from its request to its answer. The request arrives within
/// `RPC_CONN_TIMEOUT`, headers and body, or is answered 408 (`read_call` is the part under
/// that window); the handler then runs where `run_handler` puts it, for as long as it takes;
/// and the answer is taken by the caller within `RPC_CONN_TIMEOUT` again, or the connection
/// is closed. `peer` is the address the socket reports for the other end (taken at accept,
/// never read from the request), and `operators` the node's operator gate.
async fn handle_conn(
    sock: &mut tokio::net::TcpStream,
    peer: IpAddr,
    h: &SharedHandles,
    operators: &OperatorGate,
) -> eyre::Result<()> {
    let call = match tokio::time::timeout(RPC_CONN_TIMEOUT, read_call(sock, peer, operators)).await {
        Ok(read) => match read? {
            Some(call) => call,
            None => return Ok(()),
        },
        Err(_) => {
            let _ = respond(sock, 408, &json!({"error":"request timed out"})).await;
            return Ok(());
        }
    };
    let result = run_handler(&call.method, call.params, h).await;
    let status = if result.get("error").is_some() { 400 } else { 200 };
    match tokio::time::timeout(RPC_CONN_TIMEOUT, respond(sock, status, &result)).await {
        Ok(written) => written,
        Err(_) => {
            debug!(method = %call.method, "the answer of an RPC call was not taken within the window: the connection is closed");
            Ok(())
        }
    }
}

/// The request of one connection, read and judged: `Some` is a call for its handler; `None`
/// is a connection that sent nothing, or a request that was answered here (too large, not
/// JSON, or refused). An operator method or view passes the Origin test first, then the gate
/// (`OperatorGate::judge`), and only then is a call for its handler. Every other method is
/// one as it came.
async fn read_call(
    sock: &mut tokio::net::TcpStream,
    peer: IpAddr,
    operators: &OperatorGate,
) -> eyre::Result<Option<Call>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    // Read until headers complete.
    let header_end = loop {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 1_048_576 {
            respond(sock, 413, &json!({"error":"headers too large"})).await?;
            return Ok(None);
        }
    };

    let headers = String::from_utf8_lossy(&buf[..header_end]).to_lowercase();
    let content_len: usize = headers
        .split("\r\n")
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    // H1: the body cap is enforced before reading it, not after.
    if content_len > 8_388_608 {
        respond(sock, 413, &json!({"error":"body too large"})).await?;
        return Ok(None);
    }
    // H2: a browser page is calling (cross-site POSTs always carry Origin).
    let from_browser = headers.split("\r\n").any(|l| l.starts_with("origin:"));

    while buf.len() < header_end + content_len {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 8_388_608 {
            respond(sock, 413, &json!({"error":"body too large"})).await?;
            return Ok(None);
        }
    }

    let body = &buf[header_end..(header_end + content_len).min(buf.len())];
    let req: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            respond(sock, 400, &json!({"error": format!("bad json: {e}")})).await?;
            return Ok(None);
        }
    };

    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    if from_browser && OPERATOR_METHODS.contains(&method) && !browser_ops_allowed() {
        // The line is behind a limiter (`BROWSER_OPERATOR_CALL_LINE`): whoever sends such
        // requests causes at most one line per interval. Every such call is answered 403.
        match BROWSER_OPERATOR_CALL_LINE.admit() {
            Some(held_back) => warn!(method, held_back, "operator RPC method refused: called from a browser origin"),
            None => debug!(method, "operator RPC method refused: called from a browser origin (said in the log once per interval)"),
        }
        respond(sock, 403, &json!({"error": format!("{method} is an operator method and cannot be called from a browser page")})).await?;
        return Ok(None);
    }
    // The operator gate, for the operator methods only and whether or not an Origin was sent:
    // the socket peer's address against the node's operator list, and no forwarding header.
    if OPERATOR_METHODS.contains(&method) {
        let verdict = operators.judge(method, peer, &headers, Instant::now());
        if let Some(text) = operator_refusal_text(method, verdict) {
            respond(sock, 403, &json!({"error": text})).await?;
            return Ok(None);
        }
    }
    // An operator view (`OPERATOR_VIEWS`) passes the same two tests in the same order: the
    // Origin test, then the gate, which serves a view to this machine alone (entry 0 of the
    // list) and with no forwarding header. The line of a refused browser call is behind a
    // limiter: whoever sends such requests causes at most one line per interval.
    if OPERATOR_VIEWS.contains(&method) {
        if from_browser && !browser_ops_allowed() {
            static LINE: malachitebft_network::hk_log::LogLimit = malachitebft_network::hk_log::LogLimit::new();
            if let Some(held_back) = LINE.admit() {
                warn!(method, held_back, "operator view refused: called from a browser origin");
            }
            respond(sock, 403, &json!({"error": format!("{method} is an operator view and cannot be called from a browser page")})).await?;
            return Ok(None);
        }
        let verdict = operators.judge(method, peer, &headers, Instant::now());
        if let Some(text) = operator_view_refusal_text(method, verdict) {
            respond(sock, 403, &json!({"error": text})).await?;
            return Ok(None);
        }
    }
    Ok(Some(Call { method: method.to_string(), params }))
}

/// H4/H5 (v0.13.2) bounds on unauthenticated ingress.
const BUNDLE_QUEUE_MAX: usize = 64;
const GOSSIP_MAX_TXS: usize = 1_024;

/// The most encoded bytes the bundle queue holds, over all queued bundles
/// (`bundle_encoded_len`): 64 MiB. A bundle that would take the queue past it is refused with
/// the advice of the count bound, and the queue stays as it was (`bundle_queue_verdict`). A
/// bundle of the demo is under 2 MiB, nearly all of it the aggregate.
const BUNDLE_QUEUE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// The bytes one bundle takes in a block: its transactions as a batch encodes them
/// (`tx_encoded_len`, a size walk per tx, no hash and no copy) and its aggregate.
fn bundle_encoded_len(txs: &[SignedTx], agg: &[u8]) -> usize {
    txs.iter().map(tx_encoded_len).fold(agg.len(), usize::saturating_add)
}

/// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): the most aggregate bytes `hk_submitBundle`
/// takes. An aggregate STARK is 1,242 KB and constant in N — the P2.3 measurement
/// (docs/MASTER-BUILD-PLAN.md, the metrics table: "Aggregate STARK (any N): 1,242 KB
/// constant"; `demo-agg` prints the size it got) — so 2 MiB is ≈ 1.6× headroom. Until this the
/// only bound was the 8 MiB body cap, and a garbage aggregate rode whole into every node's
/// block log once the proposer picked the bundle (≈ 4 MiB per pre-empted block in the report).
/// Re-pin on an SP1 upgrade that changes the compressed-proof size; the error names the
/// legitimate size so a real aggregator that outgrows it knows what to ask for. `pub(crate)`
/// (v0.19.12): mempool.rs checks at compile time that a block at
/// `batch::MAX_BATCH_TX_BYTES` plus this aggregate fits the proposal frame.
pub(crate) const MAX_BUNDLE_AGG_BYTES: usize = 2 * 1024 * 1024;

/// HR-1: the one shape a `MintToPool` / `ShieldedSpend` has when its truth is a block
/// aggregate's — an EMPTY `proof` (P2.3). `bundle_shape_verdict` requires it of every bundle
/// tx; `admit_one` refuses it (`refuse_proof_less_pool_tx`), because through `hk_submitTx` /
/// `hk_gossipTxs` such a tx can only ride uncovered and die at apply (`pool proof rejected`),
/// a block slot burnt for the price of an envelope.
fn proof_less_pool_tx(tx: &SignedTx) -> bool {
    matches!(&tx.payload, Tx::MintToPool { proof, .. } | Tx::ShieldedSpend { proof, .. } if proof.is_empty())
}

/// HR-1 (E3): the `hk_submitTx` / `hk_gossipTxs` refusal of a proof-less pool tx — at the
/// door, before the envelope hashes, and NOT inside `Mempool::envelope_verdict`: the bundle
/// door's scratch dry run (`submit_bundle`) runs that same verdict on txs that are proof-less
/// by definition. There is a second reason the two must stay apart: a proof-less pool tx in
/// the same block as a bundle enters the aggregate digest (state.rs `apply_batch_to_chain`
/// folds EVERY proof-less pool tx of the block into it), so one such pool tx would refuse the
/// whole honest bundle beside it. The reason tells the caller where such a tx belongs. The one
/// legitimate proof-less sender in the tree, `demo_agg`, submits its spends through
/// `hk_submitBundle` only (its step [5] fallback spend carries a proof); the CLI wallet
/// (`wallet_cli.rs`), the desktop/Android core (`hk-wallet-core` `shield.rs`) and the demos
/// attach the prover's proof to every pool tx they send through `hk_submitTx`.
fn refuse_proof_less_pool_tx(tx: &SignedTx) -> Result<(), String> {
    if proof_less_pool_tx(tx) {
        return Err("a proof-less pool tx can only be covered by a bundle's aggregate — submit it through hk_submitBundle".into());
    }
    Ok(())
}

/// R18 review (2026-10-08): what `hk_submitBundle` may queue — P2.3's definition of a
/// bundle, exactly: proof-less pool txs (`MintToPool` / `ShieldedSpend` with an empty
/// `proof`) whose truth the ONE aggregate STARK carries, and no more of them than a block
/// holds (`build_batch` would never pick a longer bundle, and a queued bundle it never
/// picks sits at the head of the queue until its txs commit some other way). Anything else
/// — a `ChannelSettle` above all — has no business in a bundle: it rode ahead of the pool,
/// uncosted by the proposer's settle-link budget and unseen by the mempool's two caps, so
/// the bundle path was the one door through which an over-cap settle reached an UPGRADED
/// proposer's own block (the module doc). The verdict reads payloads only; the mempool
/// never sees bundle txs, so it is judged here, before the queue.
///
/// HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): two more payload-reading, state-free rules
/// per tx, so that the report's frames — keyless, with megabytes of advisory bytes — are
/// refused for free, before the queue lock and the admission slot: the envelope must have the
/// one shape a Lamport signature can verify in (`PK_LEN` / `SIG_LEN`, the rule
/// `Mempool::envelope_verdict` applies to every other tx — a bundle tx is account-signed like
/// any other), and every stealth ciphertext must be inside `MAX_STEALTH_CT_BYTES` (one number
/// for both doors, mempool.rs). Whether each tx would APPLY — sender, nonce, key, anchor,
/// nullifier, signature — is `submit_bundle`'s dry run, after this.
///
/// v0.19.12: and the bundle's txs must fit one block's transaction budget —
/// `batch::MAX_BATCH_TX_BYTES` over `mempool::tx_encoded_len` — because `build_batch` rides a
/// bundle whole or not at all (a size walk per tx, no hash).
pub(crate) fn bundle_shape_verdict(txs: &[SignedTx]) -> Result<(), String> {
    if txs.len() > MAX_TXS_PER_BLOCK {
        return Err(format!("bad txs: a bundle may carry at most {MAX_TXS_PER_BLOCK} txs (one block)"));
    }
    for (i, t) in txs.iter().enumerate() {
        if !proof_less_pool_tx(t) {
            return Err(format!(
                "bad txs: a bundle may carry only proof-less MintToPool / ShieldedSpend txs covered by its aggregate (tx {i} is not one — submit it through hk_submitTx)"
            ));
        }
        if t.lamport_pk.len() != PK_LEN || t.sig.len() != SIG_LEN {
            return Err(format!(
                "bad txs: tx {i} has a malformed envelope ({} B pk, {} B sig) — a bundle tx is account-signed like any other",
                t.lamport_pk.len(),
                t.sig.len()
            ));
        }
        if let Some(n) = stealth_ct_over_cap(t) {
            return Err(format!("bad txs: tx {i} carries a {n}-byte stealth ciphertext (max {MAX_STEALTH_CT_BYTES})"));
        }
    }
    let bytes = txs.iter().map(tx_encoded_len).fold(0usize, usize::saturating_add);
    if bytes > MAX_BATCH_TX_BYTES {
        return Err(format!(
            "bad txs: the bundle's txs take {bytes} B in a block (max {MAX_BATCH_TX_BYTES}, one block's transaction budget)"
        ));
    }
    Ok(())
}

/// HR-1 (E1 + H4): the free checks on the bundle QUEUE, run under its lock before the
/// admission slot and again before the push (the queue may have changed in between): the H4
/// cap and aggregate-bytes dedup (v0.13.2), and no overlap with a queued bundle — a
/// (sender, nonce) slot or a `ShieldedSpend` nullifier that a queued bundle already carries
/// refuses the new one (two bundles claiming one slot cannot both apply; the loser would ride
/// a later block as all-Err receipts). The two sets are rebuilt from the queue each call: at
/// most `BUNDLE_QUEUE_MAX` × `MAX_TXS_PER_BLOCK` entries.
///
/// The queue is also bounded in bytes: the encoded bytes of the queued bundles and of the new
/// one together (`bundle_encoded_len`: transactions and aggregate) stay within
/// `BUNDLE_QUEUE_MAX_BYTES`. The sum is taken from the queue at each call, like the two sets.
fn bundle_queue_verdict(q: &[(Vec<SignedTx>, Vec<u8>)], txs: &[SignedTx], agg: &[u8]) -> Result<(), String> {
    if q.len() >= BUNDLE_QUEUE_MAX {
        return Err(format!("bundle queue full (max {BUNDLE_QUEUE_MAX}) — retry after the next block"));
    }
    let queued = q.iter().map(|(btxs, a)| bundle_encoded_len(btxs, a)).fold(0usize, usize::saturating_add);
    if queued.saturating_add(bundle_encoded_len(txs, agg)) > BUNDLE_QUEUE_MAX_BYTES {
        return Err(format!("bundle queue full (max {BUNDLE_QUEUE_MAX_BYTES} bytes) — retry after the next block"));
    }
    if q.iter().any(|(_, a)| a.as_slice() == agg) {
        return Err("duplicate bundle (same aggregate proof already queued)".into());
    }
    let mut slots: HashSet<(AccountId, u64)> = HashSet::new();
    let mut nullifiers: HashSet<[u8; 32]> = HashSet::new();
    for t in q.iter().flat_map(|(btxs, _)| btxs.iter()) {
        slots.insert((t.sender, t.nonce));
        if let Tx::ShieldedSpend { nullifier, .. } = &t.payload {
            nullifiers.insert(nullifier.0);
        }
    }
    for (i, t) in txs.iter().enumerate() {
        let nullifier_queued =
            matches!(&t.payload, Tx::ShieldedSpend { nullifier, .. } if nullifiers.contains(&nullifier.0));
        if slots.contains(&(t.sender, t.nonce)) || nullifier_queued {
            return Err(format!("bad txs: a queued bundle already carries tx {i}'s (sender, nonce) slot or nullifier"));
        }
    }
    Ok(())
}

/// `hk_submitBundle` (P2.3; R18 review; HR-1, mr-hrydarie, reported 2026-11-04, v0.19.11):
/// queue a bundle — proof-less pool txs + ONE aggregate STARK — for this node's next proposal
/// (`build_batch` rides the head bundle whole, ahead of the pool; every validator verifies the
/// aggregate once at commit). The door is CLOSED unless `open` (`bundle_door`: the operator's
/// `hk_rpc.accept_bundles`, or HK_RPC_ACCEPT_BUNDLES=1, on a node that holds no seat or has the
/// second switch) — there is no aggregator role yet — and
/// an open door admits a bundle only if every tx in it would apply, in this order:
///   1. free, no lock: the aggregate cap `MAX_BUNDLE_AGG_BYTES` on the hex string's LENGTH,
///      before it is decoded and before the txs are parsed (S3); the parse, by reference —
///      the body may be 8 MiB (S4); `bundle_shape_verdict` (the R18 shape, the HR-1 envelope
///      lengths and stealth caps); the aggregate cap again on the decoded bytes;
///   2. free, the queue lock only: `bundle_queue_verdict` (cap, the queue's bytes, dedup, E1
///      overlap);
///   3. the one admission slot (`BUNDLE_ADMIT`, F1) — or "busy", so a flood of well-shaped
///      bundles costs this node one dry run at a time and the garbage above costs it nothing;
///   4. no lock held: per tx the txid and `Mempool::envelope_verdict` — the key commitment and
///      the Lamport verify over the tx's own bytes, ≈ 0.3 ms each — failing fast on a
///      hash-free refusal. Every hash of the admission happens here (S1);
///   5. the chain lock (R17 order: chain before mempool; the live mempool is NEVER taken):
///      every tx in order through `Mempool::try_admit_verified_with_id` on a SCRATCH pool —
///      account, nonce, anchor, nullifier, the key→account binding along the pending ratchet,
///      the signature at its own position, nothing hashed — so a legitimate bundle's sequential
///      nonces pass (the live pool would answer NonceGap for the 2nd..nth, and nothing from a
///      bundle may be WAL'd, gossiped or indexed into it) and a refusal names the tx with
///      hk_submitTx's reason for the same frame;
///   6. the queue lock again: `push_bundle` — the free queue checks re-run against the queue
///      as it is NOW (it may have changed since step 2), then the push.
/// The dry run judges a bundle against the CHAIN, not the live pool: whole from each sender's
/// current nonce (one outstanding bundle per account; at most `mempool::NONCE_WINDOW` txs per
/// sender). v0.19.13: for each sender's first tx — the one at its current nonce — the dry run
/// asks what hk_submitTx asks: the envelope fee, and a shield's value against the balance; a
/// shield of value zero is refused by its own bytes; behind that first tx no balance is
/// judged. The live pool's txid memories and proof waits are not read: the scratch pool has
/// none. Takes the handles it touches rather than `SharedHandles` so
/// `hr1_tests` drives it without a node; `dispatch` calls it through `submit_bundle_at` with
/// `bundle_door(h, ..)`, `&h.chain`, `&h.bundles`, `&BUNDLE_ADMIT`. Not in this release:
/// verifying the aggregate at submit — a
/// queued bundle whose aggregate is invalid still rides one of this node's blocks and its txs
/// are refused there, by every node, as before.
fn submit_bundle(
    params: &Value,
    open: bool,
    chain: &Mutex<hk_state::State>,
    bundles: &Mutex<Vec<(Vec<SignedTx>, Vec<u8>)>>,
    admit: &tokio::sync::Semaphore,
) -> Value {
    if !open {
        return json!({"error": "hk_submitBundle is closed on this node (hk_rpc.accept_bundles = false): there is no aggregator role yet — a devnet opens it with accept_bundles = true or HK_RPC_ACCEPT_BUNDLES=1"});
    }
    let agg_hex = params.get("agg_proof").and_then(|p| p.as_str()).unwrap_or("");
    // HR-1 (S3): the aggregate cap on the hex string, before `hex::decode` allocates and
    // decodes it and before the tx parse — two hex digits per byte, an odd digit rounds up.
    if agg_hex.len() > 2 * MAX_BUNDLE_AGG_BYTES {
        return agg_too_large(agg_hex.len().div_ceil(2));
    }
    // HR-1 (S4): the txs are read from `params` by reference — `serde_json::from_value` needs
    // an owned `Value`, i.e. a clone of a body of up to 8 MiB first.
    let null = Value::Null;
    let txs_val = params.get("txs").unwrap_or(&null);
    let (txs, agg) = match (Vec::<SignedTx>::deserialize(txs_val), hex::decode(agg_hex)) {
        (Ok(txs), Ok(agg)) if !txs.is_empty() && !agg.is_empty() => (txs, agg),
        (Err(e), _) => return json!({"error": format!("bad txs: {e}")}),
        (_, Err(e)) => return json!({"error": format!("bad agg_proof hex: {e}")}),
        _ => return json!({"error": "txs (non-empty) and agg_proof required"}),
    };
    // R18 review + HR-1: shape, envelope lengths, stealth caps — payloads only, no lock.
    if let Err(reason) = bundle_shape_verdict(&txs) {
        warn!(txs = txs.len(), "hk_submitBundle refused: {reason}");
        return json!({"error": reason});
    }
    // unreachable while `hex::decode` is exact (the hex-length check above already bounds the
    // decoded size); kept as the belt if the aggregate ever arrives in another encoding.
    if agg.len() > MAX_BUNDLE_AGG_BYTES {
        return agg_too_large(agg.len());
    }
    // H4 + E1 under the queue lock, dropped before the slot.
    {
        let q = bundles.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(reason) = bundle_queue_verdict(&q, &txs, &agg) {
            return json!({"error": reason});
        }
    }
    // F1: one admission in flight per node; the permit is held until the push.
    let Ok(_permit) = admit.try_acquire() else {
        return json!({"error": "busy: a bundle admission is already in flight — retry in a moment"});
    };
    // The hashes, no lock held: each tx's txid (the dry run and the push reuse it — S1: nothing
    // is hashed under a lock) and its envelope verdict. A bad signature is not judged here: the
    // scratch pool judges it at its own position, after the account and key checks, so the
    // reason a caller reads is the one hk_submitTx would give for the same frame.
    let mut judged: Vec<([u8; 32], crate::mempool::EnvelopeVerdict)> = Vec::with_capacity(txs.len());
    for (i, t) in txs.iter().enumerate() {
        let id = txid(t);
        let v = Mempool::envelope_verdict(t);
        // unreachable after `bundle_shape_verdict` (the lengths and the stealth cap are its
        // rules, a bundle tx is never a `ChannelOpen`, an `AssetRegister` or an `AssetBurn`, and
        // its shape keeps it far under `mempool::MAX_TX_BYTES`); kept so a future shape
        // change cannot hash past a `BadEnvelope`.
        if let Some(e) = v.hash_free_refusal() {
            return json!({"error": format!("bad txs: tx {i} would not apply: {}", e.as_str())});
        }
        judged.push((id, v));
    }
    // The dry run: the chain lock only, nothing hashed; the scratch pool indexes as it goes
    // and dies here.
    {
        let chain = chain.lock().unwrap_or_else(|e| e.into_inner());
        let mut scratch = Mempool::new(txs.len());
        for (i, (t, (id, v))) in txs.iter().zip(&judged).enumerate() {
            if let Err(e) = scratch.try_admit_verified_with_id(t.clone(), *id, &chain, v) {
                return json!({"error": format!("bad txs: tx {i} would not apply: {}", e.as_str())});
            }
        }
    }
    let ids: Vec<String> = judged.iter().map(|(id, _)| hex::encode(id)).collect();
    let mut q = bundles.lock().unwrap_or_else(|e| e.into_inner());
    match push_bundle(&mut q, txs, agg, ids) {
        Ok(ids) => json!({"result": {"accepted": true, "txids": ids}}),
        Err(reason) => json!({"error": reason}),
    }
}

/// `hk_submitBundle` behind its door (`BundleDoor`). A node that holds a seat, with a door its
/// operator opened and without the second switch, answers the one sentence that says why and
/// what to do (`BUNDLES_CLOSED_ON_A_SEAT`), before `params` is read and before any check, as a
/// door that was never opened does. Every other answer is `submit_bundle`'s.
fn submit_bundle_at(
    door: BundleDoor,
    params: &Value,
    chain: &Mutex<hk_state::State>,
    bundles: &Mutex<Vec<(Vec<SignedTx>, Vec<u8>)>>,
    admit: &tokio::sync::Semaphore,
) -> Value {
    if door == BundleDoor::ClosedOnASeat {
        return json!({"error": BUNDLES_CLOSED_ON_A_SEAT});
    }
    submit_bundle(params, door == BundleDoor::Open, chain, bundles, admit)
}

/// HR-1: the one wording of the aggregate cap, whether the hex string's length or the decoded
/// bytes tripped it. It names the legitimate size so a real aggregator that outgrows the cap
/// knows what to ask for.
fn agg_too_large(bytes: usize) -> Value {
    json!({"error": format!("bad agg_proof: {bytes} bytes (max {MAX_BUNDLE_AGG_BYTES} — an aggregate STARK is ~1,242 KB)")})
}

/// HR-1 (E1, review item S2): the push, under the queue lock the caller holds. The free queue
/// checks (`bundle_queue_verdict`: cap, bytes, dedup, overlap) re-run against the queue AS IT IS NOW —
/// it may have changed since `submit_bundle` judged it before the admission slot — and then the
/// bundle is pushed. `ids` are the txs' txids (hex), computed once with no lock held, handed
/// back for the response. A refusal leaves the queue untouched.
fn push_bundle(
    q: &mut Vec<(Vec<SignedTx>, Vec<u8>)>,
    txs: Vec<SignedTx>,
    agg: Vec<u8>,
    ids: Vec<String>,
) -> Result<Vec<String>, String> {
    bundle_queue_verdict(q, &txs, &agg)?;
    q.push((txs, agg));
    Ok(ids)
}

/// The name under which an operator field of the node (state.rs `operator_fields`) stands
/// INSIDE `hk_chainInfo.signer`: the requests this seat's sign record refused, as
/// `refused_asks`, and the silences that stand on it, as `silences`. `None` for every other
/// operator field: those are keys of the answer itself.
fn signer_field_name(operator_field: &str) -> Option<&'static str> {
    match operator_field {
        "signer_refused_asks" => Some("refused_asks"),
        "signer_silences" => Some("silences"),
        _ => None,
    }
}

/// A `signer` object, whole: the gauge's own fields, then `beside` (the fields state.rs
/// gives for the reader: `signer_fields_public` or `signer_fields_operator`), then the two
/// fields of the sign record that `operator_fields` holds for the signer, under their names
/// here (`signer_field_name`). The public answer and the operator's view are both put
/// together by this one function, so they differ in `beside` alone.
///
/// The gauge's fields (state.rs `SignerGauge`, one copy under the gauge's own lock alone;
/// the application sets it from the key handle's read-only views after every attach, at
/// every tick and at every commit, so nothing here waits for a signature or reads a file):
///   * `epoch`, `remaining`, `capacity`: this node's consensus-signer leaf budget;
///   * `silenced`: true while this seat signs nothing because a decided block could not be
///     written to its block log (state.rs `after_block_write`); false at all other times,
///     and on a node that holds no seat. It is read from the sign record; no chain lock is
///     taken here, so the record's lock and the chain lock are never held together;
///   * `state`: where this seat's key stands, in one word: "signing" (a tree is attached
///     and has leaves), "held" (the tree's state file is there and cannot be read: nothing
///     is signed, nothing is written, the node reads the file again every minute), "used-up"
///     (the attached tree has no leaf left, or was retired), "key-not-registered" (the key
///     the chain registers for the seat is not the key this node derives for the seat's
///     epoch), "no-tree" (a seat with no tree attached), "no-seat" (this node's root holds
///     no seat). `remaining` counts leaves only in the state "signing" and is 0 in every
///     other one;
///   * `key_registered`: whether the key the chain registers for this seat is the key this
///     node derives for the seat's epoch: true, false, or null on a node that holds no
///     seat. While it is false the seat signs nothing.
fn signer_object(
    h: &SharedHandles,
    beside: serde_json::Map<String, Value>,
    operator_fields: &serde_json::Map<String, Value>,
) -> serde_json::Map<String, Value> {
    let gauge = *h.signer_gauge.lock().unwrap_or_else(|e| e.into_inner());
    let mut signer = serde_json::Map::new();
    signer.insert("epoch".to_string(), json!(gauge.epoch));
    signer.insert("remaining".to_string(), json!(gauge.remaining));
    signer.insert("capacity".to_string(), json!(hk_crypto::hashsig::CONSENSUS_CAPACITY));
    signer.insert("silenced".to_string(), json!(h.sign_record.is_silenced()));
    signer.insert("state".to_string(), json!(gauge.state.as_str()));
    signer.insert("key_registered".to_string(), json!(gauge.key_registered));
    for (key, value) in beside {
        signer.insert(key, value);
    }
    for (key, value) in operator_fields {
        if let Some(name) = signer_field_name(key) {
            signer.insert(name.to_string(), value.clone());
        }
    }
    signer
}

/// THE `signer` OBJECT OF `hk_chainInfo`, which anyone can read. `numbers_public` decides
/// whether it holds the numbers of the seat's reserve and the four fields of the signs of a
/// second signer (state.rs `signer_fields_public`): with `true` all of them, with `false` of
/// `reserve` the `state` word alone and none of the alarm fields. Every other field is the
/// same in both. It never names a peer and never carries a reason of a rotation push: those
/// are in the operator's view alone (`signer_info`).
///
/// Its one caller outside the tests is the `hk_chainInfo` arm of `dispatch`, which hands in
/// `SIGNER_NUMBERS_PUBLIC`. `operator_fields` is state.rs `operator_fields(h)`, which that
/// arm reads once for the whole answer.
fn public_signer_object(
    h: &SharedHandles,
    now: std::time::Instant,
    numbers_public: bool,
    operator_fields: &serde_json::Map<String, Value>,
) -> serde_json::Map<String, Value> {
    signer_object(h, crate::state::signer_fields_public(h, now, numbers_public), operator_fields)
}

/// `hk_signerInfo`: THE OPERATOR'S VIEW of this seat's signer. It is served only on the node's
/// own machine (`OPERATOR_VIEWS`), as `hk_p2pInfo` is. The answer is one object, `signer`:
/// every field `hk_chainInfo.signer` can hold, whatever `SIGNER_NUMBERS_PUBLIC` says (the
/// gauge's fields, `refused_asks`, `silences`, `rotation`, `reserve` with all its numbers,
/// and the four alarm fields), and inside `rotation`, while a rotation of this seat's key
/// waits, `not_taken`: the peers that did not take the certificate at its last push, each
/// with the address this node pushes to and what that push said (state.rs
/// `signer_fields_operator`). It changes nothing on the node and takes no chain lock.
fn signer_info(h: &SharedHandles, now: std::time::Instant) -> Value {
    let operator_fields = crate::state::operator_fields(h);
    let signer = signer_object(h, crate::state::signer_fields_operator(h, now), &operator_fields);
    json!({"result": {"signer": signer}})
}

fn dispatch(method: &str, params: &Value, h: &SharedHandles) -> Value {
    match method {
        "hk_chainInfo" => {
            // The operator fields of this node (state.rs `operator_fields`), read once for
            // the whole answer, under small locks of their own.
            let operator_fields = crate::state::operator_fields(h);
            // The `signer` object as anyone reads it (`public_signer_object`): the signer
            // gauge's own fields (one copy, under the gauge's own lock alone; this handler
            // waits for no signature and reads no file), the fields state.rs gives beside
            // them, and the sign record's two. THIS IS THE ONE CALL that hands in
            // `SIGNER_NUMBERS_PUBLIC`, which decides whether the numbers of the seat's
            // reserve and the counts of the signs of a second signer are in it.
            let signer = public_signer_object(h, std::time::Instant::now(), SIGNER_NUMBERS_PUBLIC, &operator_fields);
            // The chain's head as the application published it (state.rs `ChainHead`): the
            // height, the commitment, the fees burned and the validator set's two digests
            // (`HkValidatorSet::set_hash`, `seats_hash`) of ONE height, in one copy. This
            // handler takes no chain lock and no validator-set lock and hashes nothing: it
            // answers while a block is being applied, and what it answers belongs together.
            let head = h.head.get();
            let mut answer = json!({"result": {
                "chain_id": h.chain_id,
                // Genesis-gate: the network's identity fingerprint (== `sha256sum
                // genesis.json`). A joiner confirms this matches before trusting a node.
                "genesis_digest": hex::encode(h.genesis_digest),
                // N1 (v0.15.2): an operator can prove which binary answers, and how many
                // peers it holds (the full table is `hk_getPeers`).
                "node_version": crate::NODE_VERSION,
                "peers": malachitebft_network::hk_peers().len(),
                "height": head.height,
                "app_hash": hex::encode(head.app_hash),
                // v0.19.14: the validator set this node holds, by its two digests. `set_hash`
                // covers every seat's address, root key, operational key, epoch and power;
                // `seats_hash` covers address, root key and power, so it changes with a seat
                // or a power and stays the same through key rotations. Nodes that hold the
                // same set answer the same two values. Neither is part of `app_hash`. They are
                // the digests of the set as it stands after the block at `height`.
                "set_hash": hex::encode(head.set_hash),
                "seats_hash": hex::encode(head.seats_hash),
                // R4: THIS node's consensus-signer leaf budget (the fuse, visible), and what
                // else anyone reads of the signer (`signer_object` names each field).
                "signer": signer,
                // U4: the flat envelope fee — policy this node enforces + total burned. The
                // policy is a constant of the chain, copied into the handles at start; the
                // total is the head's.
                "fee": {
                    "micro": h.constants.fee_micro.to_string(),
                    "from_height": h.constants.fee_from,
                    "burned_micro": head.fees_burned.to_string(),
                },
                // R10 v2: what this node serves to syncing peers from disk (gap-free
                // suffix floor; null until the first block lands) + its RAM window.
                "history": {
                    "disk_from": h.store.as_ref().map(|s| s.disk_min()).filter(|m| *m > 0),
                    "ram_window": crate::state::decided_window(),
                    "indexed_txs": h.tx_index.lock().unwrap_or_else(|e| e.into_inner()).len(),
                    // C2.8 (v0.16.0): null = archive node (keeps every block); N = this node
                    // prunes whole segments older than tip−N, and `disk_from` moves up.
                    "retain_blocks": Some(crate::state::retain_blocks()).filter(|r| *r > 0),
                },
                // R11 (v0.17.0): what THIS process costs — resident set (Linux + macOS
                // since v0.19.4; null elsewhere), seconds since start, and how long the
                // verify-only STARK client took to come up (null = no verifier wired). The
                // onboarding doc's RAM line is checkable on any node with one call.
                // v0.19.4: free bytes on the filesystem holding the block log (incident #13
                // was a full disk) — null without a store or off-Unix.
                "process": {
                    "rss_bytes": crate::state::rss_bytes(),
                    "uptime_secs": crate::state::uptime_secs(),
                    "verifier_init_ms": crate::state::verifier_init_ms(),
                    // v0.19.14: pool-proof checks that panicked since this process started,
                    // at the application of a block and in the proposer's dry run of a block
                    // this node builds (both ask the chain's verifier). Each was run once
                    // more: one that panicked again counted as a proof that does not verify,
                    // one that answered is judged by that answer (state.rs
                    // `GuardedProofVerifier`). 0 on a node that met none.
                    "proof_check_panics": crate::state::proof_check_panics(),
                    // Faults of the engine's log since this process started: entries that
                    // could not be read back at a start, bytes cut when the log was opened, a
                    // log set aside, and each episode of writes, flushes or reads that failed
                    // (an episode is counted once, at its first failure after a success). The
                    // node goes on through each of them and says so in its own lines; this
                    // number lets a reader see them without the journal. 0 on a node that met
                    // none.
                    "engine_log_faults": malachitebft_app_channel::app::engine::wal::log_faults(),
                    "disk_free_bytes": h.store.as_ref().and_then(|s| crate::state::disk_free_bytes(s.blocks_dir())),
                },
                // The proposer's dry run of this node (state.rs `DryRunGauge`): before it
                // proposes a block, the node applies the selected pending transactions to a
                // scratch copy of the chain and leaves out the ones the chain would refuse.
                // `on`: whether this node does that (HK_PROPOSER_DRY_RUN=0 at start switches
                // it off). The counts are since the process started: `left_out`, the
                // transactions left out; `panics`, the dry runs that gave no answer (the
                // block then carried no pending transaction); `left_out_then_applied`, the
                // transactions a dry run left out at a height that the block committed at
                // that height applied without a refusal; `kept_then_refused`, the
                // transactions a dry run kept that the committed block refused, counted when
                // that block carries exactly the list the dry run kept. The last two are 0
                // while the dry run and the chain agree; a block of another proposer can
                // move the first of them with no fault. Read without a lock: no chain lock
                // is taken for this answer.
                "proposer_dry_run": {
                    "on": h.dry_run.on(),
                    "left_out": h.dry_run.left_out(),
                    "panics": h.dry_run.panics(),
                    "left_out_then_applied": h.dry_run.left_out_then_applied(),
                    "kept_then_refused": h.dry_run.kept_then_refused(),
                },
                // What this node's operator gate did since the process started
                // (`OperatorCounters`): `operator_refused` counts the calls of an operator
                // method it did not serve; `operator_served` the calls it handed to their
                // handlers, one number per entry of the node's operator list in the list's
                // order (position 0 is the node's own machine). The answer names positions
                // and never an address. A count that grows at a peer's position says that
                // peer's pushes arrive; a zero there says only that none arrived yet.
                "rpc": OPERATOR_COUNTERS.to_json(),
                // R17 (v0.19.6) + R18 (2026-10-08): the activation heights THIS binary holds
                // for this chain — null = never (`u64::MAX`). The roll call reads them off
                // every seat: a height is named for testnet-1 only once each seat answers the
                // same number, and a node that answers differently is the one that will island.
                "activations": {
                    "mandate_asset_from": activation_height(h.constants.mandate_asset_from),
                    "rotation_v2_from": activation_height(h.rotation_v2_from),
                    // R18: the PayWord caps (MAX_SETTLE_DELTA links per settle,
                    // MAX_CHANNEL_STEPS per channel) as a consensus rule; the mempool
                    // mirrors them from the moment this binary runs, gate or no gate.
                    "payword_cap_from": activation_height(h.constants.payword_cap_from),
                },
            }});
            // The operator fields of this node (state.rs `operator_fields`): each pair is
            // one more key of the answer. They are read without a chain lock, as everything
            // else in this answer is.
            //
            // Two of them belong to the signer and stand INSIDE the `signer` object, under
            // the names `refused_asks` and `silences` (`signer_field_name`); they are not
            // keys of the answer itself, and `public_signer_object` has put them there. The
            // other fields of the signer stand there too (state.rs `signer_fields_public`):
            // `rotation` (a rotation of this seat's key that waits for its commit, or null)
            // and `reserve` (the reserve of the seat's tree: its state word, and, while
            // `SIGNER_NUMBERS_PUBLIC` says so, the leaves and the budget that are left and
            // what was spent, beside the counts of the signs of a second signer).
            // `remaining` keeps its meaning (the ordinary leaves of a tree that signs): read
            // `state` and `reserve.state` beside it. All of it is read under small locks of
            // its own: no chain lock, no validator-set lock and not the key handle's lock.
            if let Some(result) = answer.get_mut("result").and_then(Value::as_object_mut) {
                for (key, value) in operator_fields {
                    if signer_field_name(&key).is_none() {
                        result.insert(key, value);
                    }
                }
                // The block fields of `history` (state.rs `block_history_fields`): the window
                // of decided blocks this node keeps in memory, as its heights, their bytes
                // and the byte bound (a block that left the window is served from disk);
                // the blocks kept on the home disk because the block directory did not take
                // them (`held_blocks`, `held_bytes`, `held_from`, `held_moved`,
                // `held_set_aside`; 0 held on a node whose block disk takes its writes);
                // `packings_skipped`, the packings of block files the store's guard set
                // aside; and `late_files`, the block files that stood beside a segment of
                // their own span when a packing pass last listed the block directory (0
                // until a pass has listed it). The store's fields are null on a node without
                // a store.
                //
                // Beside them, from the same seam: the image writer's fields
                // (`last_image_height`, the height of the last state image it finished, or
                // null; `image_cadences_skipped` and `index_cadences_skipped`, the cadences
                // it was busy at; `image_writes_failed`; `image_cadences_behind`, the image
                // cadences since it last finished an image; `image_writer_stalled`, true
                // when that count has reached four; `image_writer`, "thread" or "commit"),
                // and `catch_up`: null, or for a node that started below the height it ran
                // at the height it started at (`from`), the height it catches up through
                // (`through`), its tip (`at`), the heights left (`behind`), `done` and the
                // reason (`why`). A reader takes a field an older node lacks as unknown.
                if let Some(history) = result.get_mut("history").and_then(Value::as_object_mut) {
                    for (key, value) in crate::state::block_history_fields(h) {
                        history.insert(key, value);
                    }
                }
                // The block-disk fields of `process` (state.rs `block_disk_fields`), beside
                // `disk_free_bytes`: `block_disk_low` is true while the block disk reads
                // under this node's free-space floor (the node then builds its blocks without
                // transactions and votes only for such blocks), and `block_disk_low_bytes`
                // is the floor in effect in bytes (0 = off).
                // `block_disk_reads` counts the reads behind the answer.
                if let Some(process) = result.get_mut("process").and_then(Value::as_object_mut) {
                    for (key, value) in crate::state::block_disk_fields(h) {
                        process.insert(key, value);
                    }
                }
            }
            answer
        }
        // R2: accept a root-signed RotationCert on behalf of ANOTHER validator (an
        // exhausted signer can't propose its own revival — peers carry it). Validated
        // against the live set here AND re-validated at propose + commit; the root
        // signature makes this trustless (nothing to spoof, replay is epoch-monotone).
        // L-6 (R17): the body lives in `submit_rotation` — free refusals first, the verify
        // on a snapshot with no lock held, bounded by CERT_VERIFY_SLOTS. L-2: judged by the
        // rule at tip + 1, the earliest height the cert can commit at (the tip is read from
        // the published head, state.rs `ChainHead`; this handler takes no chain lock).
        "hk_submitRotation" => match params.get("cert") {
            Some(c) => match serde_json::from_value::<RotationCert>(c.clone()) {
                Ok(cert) => {
                    // The seat's own rule at this door: a certificate of this node's own root
                    // that was not issued on this node's home is not queued
                    // (`own_rotation_door_refusal`). It comes first: nothing of such a
                    // certificate is verified.
                    if let Some(reason) = own_rotation_door_refusal(&h.own_root, h.home_dir.as_deref(), &cert) {
                        refused(reason)
                    } else {
                        // the tip as the head publishes it: no chain lock for a certificate
                        let tip = h.head.get().height;
                        let rules = RotationRules::new(tip.saturating_add(1), &h.chain_id, h.rotation_v2_from);
                        submit_rotation(&h.validators, &h.foreign_rotations, &CERT_VERIFY, &rules, cert)
                    }
                }
                Err(e) => json!({"error": format!("bad cert: {e}")}),
            },
            None => json!({"error": "params.cert required (output of `hk-node issue-rotation`)"}),
        },
        // HR-9 (v0.19.12): the body is `get_account` — it answers the id's balances whether
        // or not an account exists at it, so a credit to a never-created id is visible.
        "hk_getAccount" => get_account(&h.chain, params),
        // X1: the issued-asset registry. `asset` (hex) OR `issuer` + `symbol` (the id rule).
        // One entry, one conservation scan: the per-asset view stays linear. v0.19.12 (HR-4
        // review): the scan holds the `ASSET_SCAN` slot `hk_getAssets` holds — `get_asset`.
        // Both methods share one conservation walk per height (`AssetWalks`).
        "hk_getAsset" => get_asset_walked(&h.chain, &h.asset_walks, &ASSET_SCAN, params),
        // HR-4 (v0.19.12): paged, one conservation pass, one scan in flight — `get_assets`.
        "hk_getAssets" => get_assets_walked(&h.chain, &h.asset_walks, &ASSET_SCAN, params),
        "hk_balance" => match (param_h256(params, "id"), param_h256(params, "asset")) {
            (Some(id), Some(asset)) => {
                let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
                // AccountId/AssetId are aliases of H256 — pass the H256 values directly.
                json!({"result": {"amount": chain.balance(&id, &asset).to_string()}})
            }
            _ => json!({"error": "id and asset must be 64-char hex"}),
        },
        "hk_mandateAvailable" => match param_h256(params, "leaf") {
            Some(leaf) => {
                let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
                let at = params.get("at").and_then(|v| v.as_u64()).unwrap_or(chain.time);
                match chain.mandates.available(&leaf, at) {
                    Ok(a) => json!({"result": {"available": a.to_string()}}),
                    Err(e) => json!({"result": {"available": null, "reason": e.to_string()}}),
                }
            }
            None => json!({"error": "leaf must be 64-char hex"}),
        },
        // HR-5 (v0.19.12): one mandate node, holder AND funder — `get_mandate`.
        "hk_getMandate" => get_mandate(&h.chain, params),
        "hk_submitTx" => {
            let tx_val = params.get("tx").cloned().unwrap_or(Value::Null);
            match serde_json::from_value::<SignedTx>(tx_val) {
                Ok(tx) => match admit_one(h, &tx) {
                    Ok(id) => {
                        // C2.3: single-hop push to peers (local admissions only —
                        // gossip-received txs never re-forward, so no loops).
                        if let Some(g) = &h.gossip {
                            g.enqueue(tx);
                        }
                        json!({"result": {"accepted": true, "txid": hex::encode(id)}})
                    }
                    Err(reason) => {
                        json!({"result": {"accepted": false, "reason": reason}})
                    }
                },
                Err(e) => json!({"error": format!("bad tx: {e}")}),
            }
        }
        // C2.3: peer ingress. Same admission gate as hk_submitTx, but NEVER
        // re-forwarded (single-hop by construction). Duplicate/stale refusals here
        // are business as usual — most gossiped txs race their own origin copies.
        "hk_gossipTxs" => {
            let txs: Vec<SignedTx> = params
                .get("txs")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            // H5 (v0.13.2): one gossip call carries at most a block's worth; a peer
            // that floods gets refused, not served. Duplicates are already refused by
            // the mempool's admission gate (the seen-set is the mempool itself).
            if txs.len() > GOSSIP_MAX_TXS {
                return json!({"error": format!("too many txs in one gossip call (max {GOSSIP_MAX_TXS})")});
            }
            let (mut admitted, mut dropped) = (0usize, 0usize);
            for tx in txs {
                match admit_one(h, &tx) {
                    Ok(_) => admitted += 1,
                    Err(_) => dropped += 1,
                }
            }
            json!({"result": {"admitted": admitted, "dropped": dropped}})
        }
        "hk_getChannel" => match param_h256(params, "id") {
            Some(id) => {
                let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
                match chain.channels.get(&id) {
                    Some(ch) => json!({"result": {
                        "found": true,
                        "payer": hex::encode(ch.state.payer.0),
                        "payee": hex::encode(ch.state.payee.0),
                        "asset": hex::encode(ch.state.asset.0),
                        "mandate": hex::encode(ch.state.mandate.0),
                        "tip": hex::encode(ch.state.tip.0),
                        "unit_price": ch.state.unit_price.to_string(),
                        "max_steps": ch.state.max_steps,
                        "highest_step_settled": ch.state.highest_step_settled,
                        "escrow_remaining": ch.escrow_remaining.to_string(),
                        "expiry": ch.state.expiry,
                        "refunded": ch.refunded,
                    }}),
                    None => json!({"result": {"found": false}}),
                }
            }
            None => json!({"error": "id must be 64-char hex"}),
        },
        // P2.3: proof-less pool txs + ONE aggregate STARK. The proposer includes the
        // bundle whole; every validator verifies the aggregate once at commit.
        // HR-1 (mr-hrydarie, reported 2026-11-04; v0.19.11): closed unless the operator opened
        // it (`bundle_door`), and an open door admits only a bundle whose every tx would
        // apply — the body is `submit_bundle`: the free refusals (R18 shape, envelope lengths,
        // byte caps, the H4 queue checks, E1 overlap) before one admission slot, the envelope
        // hashes with no lock held, then the scratch-pool dry run under the chain lock.
        // A node that holds a seat keeps an opened door closed unless the second switch is
        // set; whether it holds one is read from the set at this call (`submit_bundle_at`).
        "hk_submitBundle" => submit_bundle_at(
            bundle_door(h, BundleSwitches::of_this_process()),
            params,
            &h.chain,
            &h.bundles,
            &BUNDLE_ADMIT,
        ),
        "hk_getPoolInfo" => {
            // P6: `asset` (64-hex, optional) selects a per-asset pool; absent = the legacy
            // pool — every pre-P6 wallet keeps working unchanged.
            let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
            match pool_key_param(params, &chain) {
                Err(e) => json!({"error": e}),
                Ok(key) => match chain.pool_ref(key) {
                    None => json!({"error": "no pool for that asset yet"}),
                    Some(p) => json!({"result": pool_json(key, p)}),
                },
            }
        }
        "hk_getPools" => {
            // P6: every pool, the legacy one first. Under the chain lock each pool's view is
            // copied (`PoolView`: the frontier tree and the counters, a few KB per pool); the
            // roots are hashed and the answer is built after the lock is released.
            let (views, multi_pool_from) = {
                let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
                let views: Vec<PoolView> = chain.pools_iter().map(|(k, p)| PoolView::of(k, p)).collect();
                (views, chain.multi_pool_from)
            };
            let pools: Vec<Value> = views.iter().map(PoolView::json).collect();
            json!({"result": {
                "count": pools.len(),
                "multi_pool_from": if multi_pool_from == u64::MAX { Value::Null } else { json!(multi_pool_from) },
                "pools": pools,
            }})
        }
        // ---- H3 (v0.16.1): the pool feed is PAGED. `from` (leaf index, default 0) and
        // `limit` (default and cap POOL_PAGE_MAX) — the answer carries `total` and `next`
        // (null when the page reached the end). A wallet keeps `next` as its scan cursor and
        // asks only for what it has not seen; a spender asks `hk_getPoolPath` for one
        // authentication path instead of downloading every commitment.
        // L-5 (R17): each arm hands `with_pool_feed` a closure that copies exactly what the
        // answer needs — a page of leaves, a page of notes, or the bare 32-byte leaves — and
        // nothing else leaves the lock. The JSON shapes are the v0.19.0 ones, byte for byte.
        "hk_getPoolLeaves" => {
            // P6: `asset` (optional) selects the per-asset feed; absent = the legacy pool.
            match with_pool_feed(&h.chain, &h.pool_notes, &h.pool_notes_by_asset, params, |feed| {
                page_of(feed, params, |(l, _)| l.0)
            }) {
                Err(e) => json!({"error": e}),
                Ok((page, asset)) => json!({"result": {
                    "asset": asset,
                    "leaves": page.items.iter().map(hex::encode).collect::<Vec<_>>(),
                    "from": page.from,
                    "count": page.to - page.from,
                    "total": page.total,
                    "next": page.next,
                }}),
            }
        }
        "hk_getPoolNotes" => {
            // For scanners: (leaf index, commitment, stealth payload). P6: per pool.
            match with_pool_feed(&h.chain, &h.pool_notes, &h.pool_notes_by_asset, params, |feed| {
                page_of(feed, params, |(l, ct)| (l.0, ct.clone()))
            }) {
                Err(e) => json!({"error": e}),
                Ok((page, asset)) => json!({"result": {
                    "asset": asset,
                    "notes": page.items.iter().enumerate().map(|(i, (l, ct))| json!({
                        "index": page.from + i,
                        "commitment": hex::encode(l),
                        "stealth_ct": hex::encode(ct),
                    })).collect::<Vec<_>>(),
                    "from": page.from,
                    "count": page.to - page.from,
                    "total": page.total,
                    "next": page.next,
                }}),
            }
        }
        "hk_getPoolPath" => {
            // One leaf's authentication path (siblings bottom→top) + the root it folds to,
            // computed from the node's full leaf list. The proof binds the root; the chain
            // accepts it only while that root is a recent anchor — a wrong path can only
            // cost the spender a rejected tx, never a coin. P6: per pool (`asset`).
            // L-5: the tree is still rebuilt per call (O(n) hashing — caching it is a
            // separate item), but only the 32-byte leaves are copied out of the lock, never
            // the ≈1.2 KB stealth ciphertext beside each one; the copy + the build are
            // bounded by POOL_PATH_SLOTS (`pool_path`).
            pool_path(&h.chain, &h.pool_notes, &h.pool_notes_by_asset, &POOL_PATH, params)
        }
        // Three answers, by what this node holds for the txid:
        //   (a) a receipt of a committed block: `{found: true, detail}`. The detail of a
        //       refusal begins with the word `rejected`. A receipt always comes first.
        //   (b) no receipt, and a row in this node's table of "not proposed" answers
        //       (state.rs `NotProposed`): `{found: false, not_proposed: {reason, height}}`.
        //       This node's own proposer left the transaction out of a block it built,
        //       because applying it to the chain as it stood would have been refused.
        //       `reason` is the refusal in the chain's own words, with no `rejected` in front
        //       of it; `height` is the height of the block the node was building. The
        //       transaction is in no block and took no nonce and no fee. The answer is this
        //       node's alone and it is not final: another node's proposer may still include
        //       the transaction, and then a receipt, applied or rejected, is answered for
        //       the same txid.
        //   (c) neither: `{found: false}`.
        // The receipt log's lock is released before the table's is taken, and each is taken
        // alone.
        "hk_getReceipt" => match param_h256(params, "txid") {
            Some(id) => {
                let receipt = h.receipts.lock().unwrap_or_else(|e| e.into_inner()).get(&id.0).cloned();
                match receipt {
                    Some(detail) => json!({"result": {"found": true, "detail": detail}}),
                    None => match h.not_proposed.get(&id.0) {
                        Some((reason, height)) => json!({"result": {
                            "found": false,
                            "not_proposed": {"reason": reason, "height": height},
                        }}),
                        None => json!({"result": {"found": false}}),
                    },
                }
            }
            None => json!({"error": "txid must be 64-char hex"}),
        },

        // ---- v0.11.2 search surface (node-local indexes; see state.rs::index_txs) ----
        // A txid resolves to its block + full summary — the receipt ring may evict old
        // entries, but the index + block log answer forever. v0.19.12: the body is
        // `get_tx`, under the shared block-read slot.
        "hk_getTx" => get_tx(h.store.as_deref(), &h.tx_index, &h.receipts, &BLOCK_READ, params),
        // An account's transaction history (sender or counterparty), newest first. v0.19.12:
        // the body is `get_account_txs` — one pass selects the page.
        "hk_getAccountTxs" => get_account_txs(&h.acct_index, params),

        // ---- P3.0b explorer surface ----
        "hk_nullifierSpent" => match param_h256(params, "nullifier") {
            // Wallets use this to tell spent notes from live ones (a nullifier is a
            // one-way tag: it cannot be computed without nk).
            // P6: `asset` (optional) selects the pool; absent = the legacy pool.
            Some(nf) => {
                let chain = h.chain.lock().unwrap_or_else(|e| e.into_inner());
                match pool_key_param(params, &chain) {
                    Err(e) => json!({"error": e}),
                    Ok(key) => {
                        let spent = chain.pool_ref(key).is_some_and(|p| p.nullifiers.contains(&nf.0));
                        json!({"result": {"spent": spent}})
                    }
                }
            }
            None => json!({"error": "nullifier must be 64-char hex"}),
        },
        "hk_getValidators" => {
            // The height first, from the published head (state.rs `ChainHead`), before any
            // other lock: this handler takes no chain lock, so it never holds the set-change
            // queue while it waits for one, and a proposal that needs the queue is not held
            // up behind a block that is being applied.
            let height = h.head.get().height;
            // v0.19.14: one owned copy of the set for the whole answer, and its two digests
            // (the digests of exactly the seats listed below), taken with no lock held. The
            // validator-set lock is released before the queue lock is taken.
            let vs = h.validators.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let (set_hash, seats_hash) = (vs.set_hash(), vs.seats_hash());
            // The queued certificates as the answer shows them, copied under the queue's lock,
            // which is released before the rest of the answer is built.
            let pending_set_changes: Vec<Value> = {
                let queued = h.pending_set_changes.lock().unwrap_or_else(|e| e.into_inner());
                queued.iter().map(|c| {
                    let change = match &c.body.change {
                        hk_consensus::SetChange::Admit { root_pk, voting_power, .. } =>
                            json!({"admit": hex::encode(root_pk), "voting_power": voting_power}),
                        hk_consensus::SetChange::Remove { root_pk } =>
                            json!({"remove": hex::encode(root_pk)}),
                        hk_consensus::SetChange::SetPower { root_pk, voting_power } =>
                            json!({"set_power": hex::encode(root_pk), "voting_power": voting_power}),
                    };
                    json!({
                        "change": change,
                        "not_before": c.body.not_before,
                        "not_after": c.body.not_after,
                        "approvals": c.approvals.len(),
                    })
                }).collect()
            };
            let total = vs.total_voting_power();
            // G1 (v0.18.0): the arithmetic every operator should be able to read off the
            // node — who is a genesis seat, what the founders and the externals weigh, where
            // the quorum line is, and how much power may be absent before commits stop.
            let founding: u64 = vs.iter().filter(|v| h.genesis_roots.contains(&v.root_pk)).map(|v| v.voting_power).sum();
            let quorum = hk_consensus::quorum_power(total);
            let bootstrap = crate::genesis::bootstrap_for(&h.chain_id).map(|b| json!({
                "height": b.height,
                "founding_power": b.founding_power,
                "active": height >= b.height,
            }));
            json!({"result": {
                "count": vs.len(),
                "total_power": total,
                // v0.19.14: the two digests of exactly the set listed in `validators`.
                "set_hash": hex::encode(set_hash),
                "seats_hash": hex::encode(seats_hash),
                "founding_power": founding,
                "external_power": total.saturating_sub(founding),
                "quorum_power": quorum,
                "max_absent_power": total.saturating_sub(quorum),
                "founders_alone_decide": founding >= quorum,
                "bootstrap": bootstrap,
                "validators": vs.iter().map(|v| json!({
                    "address": v.address.to_string(),
                    "voting_power": v.voting_power,
                    "epoch": v.epoch,
                    "root_pk": hex::encode(&v.root_pk),
                    "genesis": h.genesis_roots.contains(&v.root_pk),
                })).collect::<Vec<_>>(),
                "pending_set_changes": pending_set_changes,
            }})
        }
        // N1 (v0.15.2): this node's live p2p peer table, straight from the swarm — who is
        // connected, which way, from where (masked), on which genesis and node version.
        // Measured, not configured: an entry exists only while a connection is open. The
        // gateway's table is the network's public roll call (every kit node bootstraps
        // through it); a node that peers only with other operators is not visible here.
        "hk_getPeers" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            get_peers(&malachitebft_network::hk_peers(), h, now)
        }
        // The operator's view of the p2p layer (`p2p_info`). It reaches this arm only through
        // the operator gate (`OPERATOR_VIEWS`, `read_call`): the answer names each peer's class
        // and shows the limits, so it is read on the node's own machine alone.
        "hk_p2pInfo" => p2p_info(&malachitebft_network::hk_peers(), h),
        // The operator's view of this seat's signer (`signer_info`). It reaches this arm only
        // through the operator gate (`OPERATOR_VIEWS`, `read_call`): it names the peers that
        // did not take a waiting rotation certificate, with what each of them said, so it is
        // read on the node's own machine alone.
        "hk_signerInfo" => signer_info(h, std::time::Instant::now()),
        // V1: queue a validator-set change certificate. Checked against the live set
        // here (chain id, supermajority of CURRENT seats, window not yet closed) and
        // re-checked at propose + commit by every node; the root signatures make it
        // trustless to carry — anyone may relay a valid certificate.
        // L-6 (R17): the body lives in `submit_set_change` — free refusals first (shape,
        // chain id, window, membership, power, subject, queue dedup), then the per-approval
        // verify on a snapshot with no lock held, bounded by CERT_VERIFY_SLOTS.
        "hk_submitSetChange" => match params.get("cert") {
            Some(c) => match serde_json::from_value::<SetChangeCert>(c.clone()) {
                Ok(cert) => {
                    // This node's own rule at this door (state.rs `set_change_door_refusal`):
                    // a certificate that carries a body this node saw apply, and that would
                    // change the set again, is not queued. It comes first, before the
                    // certificate is taken into the queue and before anything of it is
                    // verified, and it is answered as every refusal of this door is.
                    if let Some(text) = crate::state::set_change_door_refusal(h, &cert) {
                        refused(text)
                    } else {
                        // the tip as the head publishes it: no chain lock for a certificate
                        let tip = h.head.get().height;
                        submit_set_change(&h.validators, &h.pending_set_changes, &CERT_VERIFY, &h.chain_id, tip, cert)
                    }
                }
                Err(e) => json!({"error": format!("bad cert: {e}")}),
            },
            None => json!({"error": "params.cert required (output of `hk-node set-change assemble`)"}),
        },
        // v0.19.12: the body is `get_mempool` — the txids the pool stored.
        "hk_getMempool" => get_mempool(&h.mempool),
        // v0.19.12: the two block reads below and `hk_getTx` share the block-read slot;
        // the bodies are `get_block` / `get_blocks`.
        "hk_getBlock" => get_block(h.store.as_deref(), &h.receipts, h.chain_start_time, &BLOCK_READ, params),
        "hk_getBlocks" => {
            // the tip the walk starts from is the published head's: no chain lock
            get_blocks_below(
                h.store.as_deref(),
                h.head.get().height,
                h.chain_start_time,
                &BLOCK_READ,
                params,
                BLOCKS_READ_BUDGET,
            )
        }

        other => json!({"error": format!("unknown method: {other}")}),
    }
}

/// `hk_getPeers`: this node's peer table as anyone may read it. `peers` is the table as the
/// swarm holds it, `now` the time in Unix seconds. Of what the p2p layer decides about a
/// peer, the public answer shows this alone: `admitted` per peer (the peer identified on this
/// network's genesis and was placed) and the number of admitted peers. A peer's class, its
/// counts, the limits and the limiter's counters are in the operator's view (`p2p_info`) and
/// never here.
fn get_peers(peers: &[malachitebft_network::HkPeer], h: &SharedHandles, now: u64) -> Value {
    let (mut inbound, mut outbound, mut public_addr, mut identified, mut admitted) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut list = Vec::with_capacity(peers.len());
    for p in peers {
        let (addr, private) = mask_multiaddr(&p.remote_addr);
        if p.direction == "inbound" { inbound += 1 } else { outbound += 1 }
        if !private { public_addr += 1 }
        if p.identified { identified += 1 }
        if p.admitted { admitted += 1 }
        let genesis = match (p.identified, p.genesis) {
            (false, _) => "pending",
            (true, Some(g)) if g == h.genesis_digest => "match",
            (true, Some(_)) => "mismatch",
            (true, None) => "untagged",
        };
        list.push(json!({
            "peer_id": p.peer_id,
            "direction": p.direction,
            "addr": addr,
            "private_addr": private,
            // null = a ≤ v0.15.1 node (genesis tag only) or identify not yet received
            "version": p.node_version,
            "genesis": genesis,
            "identified": p.identified,
            // whether the peer identified on this network's genesis and was placed: only
            // such a peer exists for gossip and for sync while the gossip gate is on
            "admitted": p.admitted,
            "connected_secs": now.saturating_sub(p.connected_at),
            "connections": p.connections,
            // v0.19.3: a restart that dialed in before its old socket died keeps the entry
            // (connected_secs runs on) — these show it: seconds since the LATEST connection
            // and how many connections arrived beyond the first.
            "last_connection_secs": now.saturating_sub(p.last_connection_at),
            "reconnects": p.reconnects,
        }));
    }
    json!({"result": {
        "self": {
            "peer_id": h.self_peer_id,
            "version": crate::NODE_VERSION,
            "genesis_digest": hex::encode(h.genesis_digest),
        },
        "count": peers.len(),
        "inbound": inbound,
        "outbound": outbound,
        "public_addr": public_addr,
        "identified": identified,
        // the peers of the table that stand admitted
        "admitted": admitted,
        "islands_refused": malachitebft_network::hk_islands_refused(),
        // v0.19.10: the gate fails closed (untagged or foreign-protocol peers dropped),
        // and the broadcast carrier accepts Sync frames only.
        "untagged_refused": malachitebft_network::hk_untagged_refused(),
        "broadcast_refused": malachitebft_network::hk_broadcast_refused(),
        "peers": list,
        "note": "live from this node's swarm; addresses masked to /24 (v4) · /48 (v6) — a peer's real source address, not what it claims to listen on; private_addr = loopback/RFC 1918/CGNAT/ULA (the founding fleet peers over its private network)",
    }})
}

/// The class of a peer in a word, for the operator's view.
fn peer_class_name(class: malachitebft_network::PeerClass) -> &'static str {
    match class {
        malachitebft_network::PeerClass::Dialled => "dialled",
        malachitebft_network::PeerClass::Listed => "listed",
        malachitebft_network::PeerClass::Public => "public",
    }
}

/// The counts of one peer, or of all peers together, for the operator's view: the three
/// counts by kind of message (`accepted`, `refused`, `outside_gate`, each an object with one
/// number per kind) and every other count under the name the network crate gives it.
fn peer_counts_json(counts: &malachitebft_network::HkPeerCounts) -> Value {
    use malachitebft_network::{HkKind, HkPeerCounts};
    let by_kind = |of: fn(&HkPeerCounts, HkKind) -> u64| -> Value {
        let mut kinds = serde_json::Map::new();
        for kind in HkKind::ALL {
            kinds.insert(kind.name().to_string(), json!(of(counts, kind)));
        }
        Value::Object(kinds)
    };
    let mut shown = serde_json::Map::new();
    shown.insert("accepted".to_string(), by_kind(HkPeerCounts::accepted_of));
    shown.insert("refused".to_string(), by_kind(HkPeerCounts::refused_of));
    shown.insert("outside_gate".to_string(), by_kind(HkPeerCounts::outside_gate_of));
    for (name, count) in [
        ("identify_late", counts.identify_late),
        ("identify_late_closed", counts.identify_late_closed),
        ("identify_errors", counts.identify_errors),
        ("identify_error_closed", counts.identify_error_closed),
        ("pool_refused", counts.pool_refused),
        ("connections_over_bound", counts.connections_over_bound),
        ("connections_over_bound_closed", counts.connections_over_bound_closed),
        ("carrier_foreign_topics", counts.carrier_foreign_topics),
        ("send_queue_full", counts.send_queue_full),
        ("send_timeout", counts.send_timeout),
        ("gossip_outside_subscriptions", counts.gossip_outside_subscriptions),
        ("gossip_outside_messages", counts.gossip_outside_messages),
        ("gossip_outside_control", counts.gossip_outside_control),
        ("gossip_outside_sends", counts.gossip_outside_sends),
        ("relay_shape", counts.relay_shape),
        ("relay_shape_panicked", counts.relay_shape_panicked),
        ("relay_forward_budget", counts.relay_forward_budget),
        ("relay_large_of_peer", counts.relay_large_of_peer),
        ("relay_large_total", counts.relay_large_total),
        ("relay_without_source", counts.relay_without_source),
        ("relay_unknown_channel", counts.relay_unknown_channel),
        ("own_above_rate", counts.own_above_rate),
        ("own_above_rate_sustained", counts.own_above_rate_sustained),
        ("stalled", counts.stalled),
        ("stall_closed", counts.stall_closed),
        ("stall_close_held", counts.stall_close_held),
        ("sync_over_in_service", counts.sync_over_in_service),
        ("sync_over_peer_bytes", counts.sync_over_peer_bytes),
        ("sync_over_pool_bytes", counts.sync_over_pool_bytes),
        ("sync_answer_bytes", counts.sync_answer_bytes),
        ("gossip_publishes_over_bound", counts.gossip_publishes_over_bound),
        ("gossip_forwards_over_bound", counts.gossip_forwards_over_bound),
        ("gossip_handlers_stopped", counts.gossip_handlers_stopped),
        ("gossip_waiting_publish_bytes", counts.gossip_waiting_publish_bytes),
        ("gossip_waiting_forward_bytes", counts.gossip_waiting_forward_bytes),
    ] {
        shown.insert(name.to_string(), json!(count));
    }
    Value::Object(shown)
}

/// The `loop` object of the operator's view: the ticks the network loop's own clock has
/// counted, the whole seconds of real time since the loop started, and the seconds of real
/// time the clock did not count (the second less the first, never below 0).
fn loop_view_json(view: malachitebft_network::HkLoopView) -> Value {
    json!({
        "ticks": view.ticks,
        "uptime_secs": view.uptime_secs,
        "uncounted_secs": view.uncounted_secs(),
    })
}

/// `hk_p2pInfo`: THE OPERATOR'S VIEW of this node's p2p layer. It is served only on the node's
/// own machine (`OPERATOR_VIEWS`): the answer names each peer's class and shows the limits
/// and what was refused, which says to a reader when a limit is reached. `peers` is the table
/// as the swarm holds it.
///   * per peer: its class (`dialled`, `listed` or `public`), whether it stands admitted, and
///     its counts (`peer_counts_json`); the address is masked as in `hk_getPeers`;
///   * `classes`: the peers of the table by class; `totals`: the counts of all peers together
///     since the process started;
///   * `limits`, `switches`, `numbers`, `sync_budget`, `listed_peer_ids`: what is IN EFFECT, as
///     the network crate answers it (node.rs `p2p_in_effect`), never what config.toml wrote;
///   * `limiter`: whether the connection limiter enforces, what it refused before the
///     handshake, by rule, and `reserved_not_cooled`: the times a cool-down was due for a
///     reserved address and did not start (a configured persistent address and the last
///     address of a listed or dialled peer are never cooled);
///   * `sync_budget` also shows `request_charge_bytes`: what a sync request is charged when it
///     is taken, one part in `hk_gate::HK_SYNC_CHARGE_PARTS` of the bytes of one peer's window.
///     The reply corrects the charge to the bytes sent, and a request that ends without a
///     reply gets it back whole;
///   * `numbers` also shows `stall_secs_idle`: the seconds without a waiting message that end
///     the time a peer took nothing;
///   * `sync`: the counts of the sync rules and of the sync server's channels;
///   * `loop`: the clock of the network loop beside the real time (`hk_loop_view`): `ticks`,
///     the seconds the loop's own clock has counted; `uptime_secs`, the seconds since the loop
///     started; `uncounted_secs`, the difference. The deadlines of the p2p layer are counted
///     in ticks, so a difference that grows says that they are met late. All three are 0
///     until a loop has started.
/// The per-peer values are up to a second old. The answer takes no chain lock.
fn p2p_info(peers: &[malachitebft_network::HkPeer], h: &SharedHandles) -> Value {
    use malachitebft_network::hk_gate;
    let in_effect = crate::node::p2p_in_effect();
    let limiter = malachitebft_network::hk_limits_counters();
    let loop_view = malachitebft_network::hk_loop_view();
    let (mut admitted, mut dialled, mut listed, mut public) = (0usize, 0usize, 0usize, 0usize);
    let mut list = Vec::with_capacity(peers.len());
    for p in peers {
        if p.admitted { admitted += 1 }
        match p.class {
            malachitebft_network::PeerClass::Dialled => dialled += 1,
            malachitebft_network::PeerClass::Listed => listed += 1,
            malachitebft_network::PeerClass::Public => public += 1,
        }
        let (addr, private) = mask_multiaddr(&p.remote_addr);
        list.push(json!({
            "peer_id": p.peer_id,
            "direction": p.direction,
            "addr": addr,
            "private_addr": private,
            "class": peer_class_name(p.class),
            "admitted": p.admitted,
            "identified": p.identified,
            "connections": p.connections,
            "counts": peer_counts_json(&p.counts),
        }));
    }
    json!({"result": {
        "self": {
            "peer_id": h.self_peer_id,
            "version": crate::NODE_VERSION,
        },
        "count": peers.len(),
        "admitted": admitted,
        "classes": {
            "dialled": dialled,
            "listed": listed,
            "public": public,
        },
        "limits": {
            "public_peers": in_effect.limits.public_peers,
            "inbound_connections": in_effect.limits.inbound_connections,
            "inbound_per_address": in_effect.limits.inbound_per_address,
            "new_per_address": in_effect.limits.new_per_address,
            "cooldown_secs": in_effect.limits.cooldown_secs,
        },
        "limiter": {
            "enforces": malachitebft_network::hk_limits_enforcing(),
            "refused_total": limiter.refused_total,
            "refused_per_address": limiter.refused_per_address,
            "refused_rate": limiter.refused_rate,
            "refused_cooling": limiter.refused_cooling,
            "reserve_used": limiter.reserve_used,
            "reserved_not_cooled": limiter.reserved_not_cooled,
        },
        "switches": {
            "gossip_gate": in_effect.gossip_gate,
            "identify_deadline_closes": in_effect.identify_deadline_closes,
            "relay_check": in_effect.relay_check,
            "relay_shape_installed": in_effect.relay_shape_installed,
            "stall_close": in_effect.stall_close,
            "sync_status_rules": in_effect.sync_status_rules,
        },
        "numbers": {
            "identify_secs_dialled": hk_gate::HK_IDENTIFY_TICKS_DIALLED,
            "identify_secs_other": hk_gate::HK_IDENTIFY_TICKS_OTHER,
            "large_frame_bytes": hk_gate::HK_LARGE_FRAME_BYTES,
            "large_frames_per_peer": hk_gate::HK_LARGE_FRAMES_PER_PEER,
            "large_frames_total": in_effect.large_frames_total,
            "stall_secs_counted": hk_gate::HK_STALL_TICKS_COUNTED,
            "stall_secs_closed": hk_gate::HK_STALL_TICKS_CLOSED,
            "stall_secs_idle": hk_gate::HK_STALL_IDLE_TICKS,
        },
        "sync_budget": {
            "public_in_service": in_effect.sync_budget.public_in_service,
            "listed_in_service": in_effect.sync_budget.listed_in_service,
            "public_bytes": in_effect.sync_budget.public_bytes,
            "listed_bytes": in_effect.sync_budget.listed_bytes,
            "peer_bytes": in_effect.sync_budget.peer_bytes,
            "request_charge_bytes": in_effect.sync_budget.peer_bytes / hk_gate::HK_SYNC_CHARGE_PARTS,
        },
        "listed_peer_ids": in_effect.listed_peer_ids,
        "totals": peer_counts_json(&malachitebft_network::hk_counts()),
        "sync": {
            // whether a class of a peer was given to the sync rules at least once: from then
            // on the status rules hold in this process
            "peer_classes_given": malachitebft_sync::handle::hk_peer_classes_given(),
            "peers_set_aside": malachitebft_sync::handle::hk_sync_peers_set_aside(),
            "requests_to_others": malachitebft_sync::handle::hk_sync_requests_to_others(),
            // the sync server: response channels dropped by age, requests dropped because
            // the channels were full, replies for a request that was no longer held, and
            // held requests that were let go without a reply
            "channels_swept": malachitebft_network::hk_sync_channels_swept(),
            "requests_dropped_full": malachitebft_network::hk_sync_requests_dropped_full(),
            "replies_without_request": malachitebft_app_channel::app::engine::network::hk_gone_replies(),
            "requests_let_go": malachitebft_app_channel::app::engine::network::hk_inbound_requests_let_go(),
            "carrier_foreign_topics": malachitebft_network::hk_carrier_foreign_topics(),
        },
        "loop": loop_view_json(loop_view),
        "peers": list,
        "note": "the operator's view: served on the node's own machine only. Values in effect are read from the running node; per-peer values are up to a second old; addresses are masked as in hk_getPeers",
    }})
}

/// `hk_getMempool`: the pending count and the first 100 txids in pool order. v0.19.12: the
/// txids are the ones the pool stored when each tx entered it
/// (`Mempool::pending_ids`); the call copies at most 100 of them and writes them as hex.
/// Same response as before.
fn get_mempool(mempool: &Mutex<Mempool>) -> Value {
    let (count, ids): (usize, Vec<[u8; 32]>) = {
        let mp = mempool.lock().unwrap_or_else(|e| e.into_inner());
        (mp.len(), mp.pending_ids().take(100).copied().collect())
    };
    json!({"result": {
        "count": count,
        "txids": ids.iter().map(hex::encode).collect::<Vec<_>>(),
    }})
}

/// v0.19.12: the answer past the `BLOCK_READ_SLOTS` permits — the `POOL_PATH` wording.
fn block_read_busy() -> Value {
    json!({"error": format!("busy: {BLOCK_READ_SLOTS} block reads already in flight — retry in a moment")})
}

/// `hk_getTx` (v0.11.2; v0.19.12): a txid → its block, index, public summary and
/// receipt, from the node-local index and the block log. The block load and decode hold one
/// `BLOCK_READ_SLOTS` permit (`slots`; "busy — retry" past them), taken only when there is a
/// block to load — an unindexed txid, or a node without a store, answers without one. The block
/// is still decoded whole: bincode cannot skip the txs ahead of the one asked for without
/// decoding them. The summary is built from the tx and its own txid; the receipt is looked
/// up by the txid asked for. Takes the handles it touches so the tests drive it without a node.
fn get_tx(
    store: Option<&crate::store::NodeStore>,
    tx_index: &Mutex<std::collections::HashMap<[u8; 32], (u64, u32)>>,
    receipts: &Mutex<crate::state::ReceiptLog>,
    slots: &tokio::sync::Semaphore,
    params: &Value,
) -> Value {
    let Some(id) = param_h256(params, "txid") else {
        return json!({"error": "txid must be 64-char hex"});
    };
    let hit = tx_index.lock().unwrap_or_else(|e| e.into_inner()).get(&id.0).copied();
    let Some((height, idx)) = hit else {
        return json!({"result": {"found": false}});
    };
    let summary = match store {
        Some(store) => {
            let Ok(_permit) = slots.try_acquire() else {
                return block_read_busy();
            };
            store
                .load_block(height)
                .ok()
                .flatten()
                .and_then(|sb| Batch::decode(&sb.value_bytes))
                .and_then(|b| b.txs.get(idx as usize).map(|t| tx_summary(t, &txid(t))))
        }
        None => None,
    };
    let receipt = receipts.lock().unwrap_or_else(|e| e.into_inner()).get(&id.0).cloned();
    json!({"result": {
        "found": true,
        "txid": hex::encode(id.0),
        "height": height,
        "index": idx,
        "summary": summary,
        "receipt": receipt,
    }})
}

/// One row of the node-local account index: (txid, height, kind) — state.rs `index_txs_into`.
type AcctRow = ([u8; 32], u64, &'static str);

/// `hk_getAccountTxs` (v0.11.2; v0.19.12): an account's history — as sender or
/// counterparty, and since v0.19.12 as the holder a `MandateCreate` names (HR-5) — newest
/// first, `limit` rows (default 25, at most 100) of `total`. One pass over the account's rows
/// keeps the page's rows in a heap of at most `limit` keys (`newest_rows`); the page is then
/// ordered and the JSON built. The answer equals a stable newest-first sort of the whole list
/// cut to `limit`, row for row.
/// Takes the handle it touches so the tests drive it
/// without a node.
fn get_account_txs(
    acct_index: &Mutex<std::collections::HashMap<AccountId, Vec<AcctRow>>>,
    params: &Value,
) -> Value {
    let Some(id) = param_h256(params, "id") else {
        return json!({"error": "id must be 64-char hex"});
    };
    let limit = params
        .get("limit")
        .and_then(|l| l.as_u64())
        .unwrap_or(25)
        .min(100) as usize;
    let (total, mut page) = {
        let ai = acct_index.lock().unwrap_or_else(|e| e.into_inner());
        match ai.get(&id) {
            Some(v) => (v.len(), newest_rows(v, limit)),
            None => (0, Vec::new()),
        }
    };
    // Newest first, and among equal heights in index order — the stable sort's order.
    page.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    let txs: Vec<Value> = page
        .into_iter()
        .map(|(_, (t, ht, kind))| json!({"txid": hex::encode(t), "height": ht, "kind": kind}))
        .collect();
    json!({"result": {"id": hex::encode(id.0), "total": total, "txs": txs}})
}

/// The `limit` newest rows of an account's index list, in no particular order, each with its
/// rank key `(height, Reverse(position))`: a higher height ranks first, and among equal heights
/// the row indexed earlier — exactly the order of a stable newest-first sort by height (R10 v2:
/// the background history pass appends OLD heights after live commits, so the list itself is
/// not in height order). One pass from the end of the list, where live commits append in
/// height order — so the page usually fills from the last `limit` rows and every earlier row
/// costs one compare — keeping at most `limit` keys in a heap; nothing else is copied.
fn newest_rows(rows: &[AcctRow], limit: usize) -> Vec<((u64, std::cmp::Reverse<usize>), AcctRow)> {
    use std::cmp::Reverse;
    if limit == 0 {
        return Vec::new();
    }
    let mut heap: std::collections::BinaryHeap<Reverse<(u64, Reverse<usize>)>> =
        std::collections::BinaryHeap::with_capacity(limit.saturating_add(1));
    for (i, row) in rows.iter().enumerate().rev() {
        let key = (row.1, Reverse(i));
        if heap.len() < limit {
            heap.push(Reverse(key));
        } else if heap.peek().is_some_and(|Reverse(min)| key > *min) {
            heap.pop();
            heap.push(Reverse(key));
        }
    }
    heap.into_iter().map(|Reverse(key)| (key, rows[(key.1).0])).collect()
}

/// `hk_getBlock` (P3.0b; v0.19.12): one stored block with its txs' public summaries and
/// receipts. The load, the decode and the answer hold one `BLOCK_READ_SLOTS` permit (`slots`;
/// "busy — retry" past them). Each tx's txid serves both its summary and its receipt
/// lookup; the receipts are looked up in one pass, before any JSON is built.
/// Takes the handles it touches so the tests drive it
/// without a node.
fn get_block(
    store: Option<&crate::store::NodeStore>,
    receipts: &Mutex<crate::state::ReceiptLog>,
    chain_start_time: u64,
    slots: &tokio::sync::Semaphore,
    params: &Value,
) -> Value {
    let Some(store) = store else {
        return json!({"error": "persistence disabled on this node (HK_NO_PERSIST)"});
    };
    let Some(height) = params.get("height").and_then(|v| v.as_u64()) else {
        return json!({"error": "height (number) required"});
    };
    let Ok(_permit) = slots.try_acquire() else {
        return block_read_busy();
    };
    let sb = match store.load_block(height) {
        Ok(Some(sb)) => sb,
        Ok(None) => return json!({"result": {"found": false}}),
        Err(e) => {
            warn!(height, %e, "block load failed");
            return json!({"error": "block load failed (see node log)"});
        }
    };
    let batch = Batch::decode(&sb.value_bytes);
    let block_txs: &[SignedTx] = batch.as_ref().map(|b| b.txs.as_slice()).unwrap_or(&[]);
    // every txid once …
    let ids: Vec<[u8; 32]> = block_txs.iter().map(txid).collect();
    // … each receipt looked up by it …
    let found: Vec<Option<String>> = {
        let rlog = receipts.lock().unwrap_or_else(|e| e.into_inner());
        ids.iter().map(|id| rlog.get(id).cloned()).collect()
    };
    // … and the JSON built from both.
    let txs: Vec<Value> = block_txs
        .iter()
        .zip(ids.iter().zip(found))
        .map(|(stx, (id, receipt))| {
            let mut v = tx_summary(stx, id);
            v["receipt"] = match receipt {
                Some(d) => {
                    let ok = d.starts_with("ok");
                    json!({"found": true, "ok": ok, "detail": d})
                }
                None => json!({"found": false}),
            };
            v
        })
        .collect();
    json!({"result": {
        "found": true,
        "height": sb.height,
        "time": chain_start_time + sb.height,
        "parent_app_hash": batch.as_ref().map(|b| hex::encode(b.parent_app_hash)),
        "tx_count": txs.len(),
        "txs": txs,
        "aggregate": {
            "present": batch.as_ref().map(|b| !b.agg_proof.is_empty()).unwrap_or(false),
            "verified": sb.agg_valid,
        },
        "rotations": batch.as_ref().map(|b| b.rotations.len()).unwrap_or(0),
        // v0.15.2: validator-set change certificates carried by this block
        // (V1) — the explorer surface could not show the block that seated
        // testnet-1's first external validator (72219) until this existed.
        "set_changes": batch.as_ref().map(|b| b.set_changes.iter().map(|c| {
            let (kind, root_pk, power) = match &c.body.change {
                hk_consensus::SetChange::Admit { root_pk, voting_power, .. } =>
                    ("admit", hex::encode(root_pk), Some(*voting_power)),
                hk_consensus::SetChange::Remove { root_pk } =>
                    ("remove", hex::encode(root_pk), None),
                hk_consensus::SetChange::SetPower { root_pk, voting_power } =>
                    ("set_power", hex::encode(root_pk), Some(*voting_power)),
            };
            json!({"change": kind, "root_pk": root_pk, "voting_power": power,
                   "approvals": c.approvals.len(),
                   "not_before": c.body.not_before, "not_after": c.body.not_after})
        }).collect::<Vec<_>>()).unwrap_or_default(),
        "certificate": {
            "round": sb.certificate.round.as_i64(),
            "value_id": hex::encode(sb.certificate.value_id.as_bytes()),
            "signatures": sb.certificate.commit_signatures.len(),
        },
    }})
}

/// `hk_getBlocks` (P3.0b, R10 v2; v0.19.12): newest-first block summaries, walking down
/// from `before − 1` (default: the tip) over the gap-free disk suffix, at most `limit` (≤ 50).
/// The walk holds one `BLOCK_READ_SLOTS` permit (`slots`; "busy — retry" past them) and stops
/// once it has loaded `budget` bytes of stored blocks (`BLOCKS_READ_BUDGET` from `dispatch`;
/// checked before each load, so at most that plus one block). The answer then adds
/// `truncated: true` and `next_before` — the `before` of the call that continues, the same
/// value a caller paging by the lowest height it received computes. A page inside the budget
/// has the pre-v0.19.12 shape exactly. Takes the handles it touches so the tests drive it
/// without a node. This form reads the tip from the chain it is given; the node's own call
/// hands the tip of the published head to `get_blocks_below` and takes no chain lock.
#[cfg(test)]
fn get_blocks(
    store: Option<&crate::store::NodeStore>,
    chain: &Mutex<hk_state::State>,
    chain_start_time: u64,
    slots: &tokio::sync::Semaphore,
    params: &Value,
    budget: usize,
) -> Value {
    let latest = chain.lock().unwrap_or_else(|e| e.into_inner()).height;
    get_blocks_below(store, latest, chain_start_time, slots, params, budget)
}

/// `hk_getBlocks` for a chain whose tip is `latest` (`get_blocks` describes the walk and the
/// answer). It takes no lock of the chain: `dispatch` hands it the height of the published
/// head (state.rs `ChainHead`).
fn get_blocks_below(
    store: Option<&crate::store::NodeStore>,
    latest: u64,
    chain_start_time: u64,
    slots: &tokio::sync::Semaphore,
    params: &Value,
    budget: usize,
) -> Value {
    let Some(store) = store else {
        return json!({"error": "persistence disabled on this node (HK_NO_PERSIST)"});
    };
    let before = params.get("before").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
    let limit = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(20)
        .min(50) as usize;
    let Ok(_permit) = slots.try_acquire() else {
        return block_read_busy();
    };
    // R10 v2: walk DOWN from the chain tip over the gap-free disk suffix —
    // no per-call directory listing (that was a 100k-entry scan on every
    // explorer poll). `earliest` is the suffix floor restore measured.
    let earliest = store.disk_min();
    let (earliest_v, latest_v) = if earliest == 0 || earliest > latest {
        (Value::Null, Value::Null)
    } else {
        (json!(earliest), json!(latest))
    };
    let mut blocks = Vec::with_capacity(limit);
    let mut loaded: usize = 0;
    let mut next_before: Option<u64> = None;
    let mut hgt = before.saturating_sub(1).min(latest);
    let floor = earliest.max(1);
    while blocks.len() < limit && earliest != 0 && hgt >= floor {
        // The byte budget, before the next load.
        if loaded >= budget {
            next_before = Some(hgt.saturating_add(1));
            break;
        }
        if let Ok(Some(sb)) = store.load_block(hgt) {
            loaded = loaded.saturating_add(sb.value_bytes.len());
            let batch = Batch::decode(&sb.value_bytes);
            blocks.push(json!({
                "height": sb.height,
                "time": chain_start_time + sb.height,
                "tx_count": batch.as_ref().map(|b| b.txs.len()).unwrap_or(0),
                "aggregate": batch.as_ref().map(|b| !b.agg_proof.is_empty()).unwrap_or(false),
                "rotations": batch.as_ref().map(|b| b.rotations.len()).unwrap_or(0),
                "set_changes": batch.as_ref().map(|b| b.set_changes.len()).unwrap_or(0),
                "value_id": hex::encode(&sb.certificate.value_id.as_bytes()[..8]),
            }));
        }
        if hgt == 0 {
            break;
        }
        hgt -= 1;
    }
    let mut result = json!({"blocks": blocks, "earliest": earliest_v, "latest": latest_v});
    if let Some(next) = next_before {
        result["truncated"] = json!(true);
        result["next_before"] = json!(next);
    }
    json!({"result": result})
}

/// v0.19.12: `s` cut to at most `max` bytes, on a character boundary.
fn str_prefix(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Public per-tx summary for the explorer: kind + the tx's PUBLIC fields only. What's
/// listed here is already on-chain in the clear (the transparent skeleton); shielded
/// txs surface commitments/nullifiers/fee — NEVER amounts, senders, or recipients.
///
/// v0.19.12: `id` is the tx's txid, passed in by the caller (`get_block` looks the tx's
/// receipt up by the same id). The two variable-length fields shown —
/// `AssetRegister.symbol` and `AssetBurn.destination` — are cut to `SUMMARY_SYMBOL_SHOWN` /
/// `SUMMARY_DESTINATION_SHOWN` bytes, and a cut one is followed by `symbol_len` /
/// `destination_len` (the real length) and `truncated: true`. A value inside its bound —
/// every value the chain accepts — is shown exactly as before, with no new key, so the
/// explorer and the bridge attestor (attest.rs reads `fields.destination`) see no change for
/// an accepted tx. No other field shown here has a variable length (proofs and stealth
/// ciphertexts are not shown).
fn tx_summary(stx: &SignedTx, id: &[u8; 32]) -> Value {
    use hk_state::tx::Tx;
    let (kind, fields) = match &stx.payload {
        Tx::Transfer { to, asset, amount } => ("transfer", json!({
            "to": hex::encode(to.0), "asset": hex::encode(asset.0),
            "amount": amount.to_string(),
        })),
        Tx::MandateCreate { id, parent, holder, .. } => ("mandate_create", json!({
            "id": hex::encode(id.0),
            "parent": parent.map(|p| hex::encode(p.0)),
            "holder": hex::encode(holder.0),
        })),
        Tx::MandateSpend { leaf, to, amount } => ("mandate_spend", json!({
            "leaf": hex::encode(leaf.0), "to": hex::encode(to.0),
            "amount": amount.to_string(),
        })),
        Tx::MandateRevoke { target } => ("mandate_revoke", json!({
            "target": hex::encode(target.0),
        })),
        Tx::ChannelOpen { id, payee, unit_price, max_steps, .. } => ("channel_open", json!({
            "id": hex::encode(id.0), "payee": hex::encode(payee.0),
            "unit_price": unit_price.to_string(), "max_steps": max_steps,
        })),
        Tx::ChannelSettle { id, step, .. } => ("channel_settle", json!({
            "id": hex::encode(id.0), "step": step,
        })),
        Tx::ChannelRefund { id } => ("channel_refund", json!({
            "id": hex::encode(id.0),
        })),
        Tx::MintToPool { value, commitment, proof, .. } => ("shield", json!({
            "value": value.to_string(), "commitment": hex::encode(commitment.0),
            "via_aggregate": proof.is_empty(),
        })),
        Tx::ShieldedSpend { nullifier, fee, credit, mandate, proof, .. } => ("shielded_spend", json!({
            "nullifier": hex::encode(nullifier.0), "fee": fee.to_string(),
            "credit": credit.map(|c| hex::encode(c.0)),
            "mandate": mandate.map(|m| hex::encode(m.0)),
            "via_aggregate": proof.is_empty(),
        })),
        // U1: runtime account creation (the faucet flow) — visible in the explorer.
        Tx::AccountCreate { id, asset, amount, .. } => ("account_create", json!({
            "id": hex::encode(id.0), "asset": hex::encode(asset.0), "amount": amount.to_string(),
        })),
        // X1: issued assets — the five issuer verbs, all public by construction.
        Tx::AssetRegister { asset, symbol, decimals, policy } => {
            let mut f = json!({
                "asset": hex::encode(asset.0), "symbol": str_prefix(symbol, SUMMARY_SYMBOL_SHOWN),
                "decimals": decimals, "policy": policy.flags(),
            });
            if symbol.len() > SUMMARY_SYMBOL_SHOWN {
                f["symbol_len"] = json!(symbol.len());
                f["truncated"] = json!(true);
            }
            ("asset_register", f)
        }
        Tx::AssetMint { asset, to, amount } => ("asset_mint", json!({
            "asset": hex::encode(asset.0), "to": hex::encode(to.0), "amount": amount.to_string(),
        })),
        Tx::AssetBurn { asset, amount, destination } => {
            let shown = &destination[..destination.len().min(SUMMARY_DESTINATION_SHOWN)];
            let mut f = json!({
                "asset": hex::encode(asset.0), "amount": amount.to_string(),
                "destination": hex::encode(shown),
            });
            if destination.len() > SUMMARY_DESTINATION_SHOWN {
                f["destination_len"] = json!(destination.len());
                f["truncated"] = json!(true);
            }
            ("asset_burn", f)
        }
        Tx::AssetFreeze { asset, account, frozen } => ("asset_freeze", json!({
            "asset": hex::encode(asset.0), "account": hex::encode(account.0), "frozen": frozen,
        })),
        Tx::AssetPause { asset, paused } => ("asset_pause", json!({
            "asset": hex::encode(asset.0), "paused": paused,
        })),
    };
    json!({
        "txid": hex::encode(id),
        "sender": hex::encode(stx.sender.0),
        "nonce": stx.nonce,
        "kind": kind,
        "fields": fields,
    })
}

/// X1: one registry entry as the explorer/wallet sees it, with the conservation
/// receipt (`held` must equal `issued` on every honest node — invariant I5'). HR-4
/// (v0.19.12): the `(held, issued)` pair is the caller's — `hk_getAsset` and `hk_getAssets`
/// both take it from one `asset_conservation_all` pass per height (`AssetWalks`).
/// The entry is given as an `AssetView`, the copy a handler takes under the chain lock, so
/// the JSON is built with no lock held.
fn asset_json(view: &AssetView, conserved: (Amount, Amount)) -> Value {
    let (held, issued) = conserved;
    json!({
        "asset": hex::encode(view.id.0),
        "symbol": view.symbol,
        "decimals": view.decimals,
        "issuer": hex::encode(view.issuer.0),
        "policy": {
            "flags": view.policy.flags(),
            "mintable": view.policy.mintable,
            "freezable": view.policy.freezable,
            "pausable": view.policy.pausable,
            "pool_eligible": view.policy.pool_eligible,
        },
        "supply": view.supply.to_string(),
        "burned": view.burned.to_string(),
        "circulating": issued.to_string(),
        "held": held.to_string(),
        "conserved": held == issued,
        "paused": view.paused,
        "frozen_count": view.frozen_count,
        "registered_at": view.registered_at,
        // P6: this asset's shielded ledger across every pool that denominates it.
        "shielded": view.shielded.to_string(),
    })
}

/// One registry entry as a handler copies it out of the chain: the fields `asset_json` shows,
/// the frozen set as its size and the asset's shielded ledger as its sum. A few hundred bytes
/// per entry, whatever the size of the frozen set.
struct AssetView {
    id: AssetId,
    symbol: String,
    decimals: u8,
    issuer: AccountId,
    policy: hk_state::assets::AssetPolicy,
    supply: Amount,
    burned: Amount,
    paused: bool,
    frozen_count: usize,
    registered_at: u64,
    shielded: Amount,
}

impl AssetView {
    fn of(id: &AssetId, info: &hk_state::assets::AssetInfo, chain: &hk_state::State) -> Self {
        Self {
            id: *id,
            symbol: info.symbol.clone(),
            decimals: info.decimals,
            issuer: info.issuer,
            policy: info.policy,
            supply: info.supply,
            burned: info.burned,
            paused: info.paused,
            frozen_count: info.frozen.len(),
            registered_at: info.registered_at,
            shielded: chain.shielded_of(id),
        }
    }
}

/// The conservation receipts of every registered asset, as one walk of the state gives them
/// (`hk_state::State::asset_conservation_all`): `(held, issued)` per asset.
type Conserved = BTreeMap<AssetId, (Amount, Amount)>;

/// One conservation walk per height, shared by `hk_getAsset` and `hk_getAssets`: the receipts
/// of the last walk are kept with the height of the chain they were taken at, and a call at
/// that height reads them instead of walking every balance and channel again. The state
/// changes only with a block and every block moves the height, so receipts kept for a height
/// are that height's. The caller holds the chain lock (and the one `ASSET_SCAN` slot) when it
/// asks, so the height it names and the state a walk reads are the same; the cell's own lock
/// is taken under the chain lock and by nothing else.
#[derive(Clone, Default)]
pub struct AssetWalks {
    kept: Arc<Mutex<Option<(u64, Arc<Conserved>)>>>,
    /// How many walks ran since the cell was made.
    walked: Arc<std::sync::atomic::AtomicU64>,
}

impl AssetWalks {
    /// The receipts of the chain at `height`: the kept ones when the last walk was at this
    /// height; otherwise `walk` is run (over the chain the caller holds) and its receipts are
    /// kept in their place.
    fn at(&self, height: u64, walk: impl FnOnce() -> Conserved) -> Arc<Conserved> {
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, conserved)) = kept.as_ref() {
            if *at == height {
                return conserved.clone();
            }
        }
        let conserved = Arc::new(walk());
        self.walked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *kept = Some((height, conserved.clone()));
        conserved
    }

    /// How many walks ran since the cell was made.
    #[cfg(test)]
    fn walked(&self) -> u64 {
        self.walked.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// `(from, to, limit, next)` for a page of the asset registry (HR-4, v0.19.12): `from`
/// clamped to `total`, `limit` defaulted and capped at `ASSET_PAGE_MAX` (never zero), `next`
/// the index after this page or `None` once the page reached the end — the H3 paging
/// contract of the pool feed, with the effective `limit` echoed.
fn asset_page(params: &Value, total: usize) -> (usize, usize, usize, Option<usize>) {
    let from = params.get("from").and_then(|v| v.as_u64()).unwrap_or(0).min(total as u64) as usize;
    let limit = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|l| usize::try_from(l).unwrap_or(ASSET_PAGE_MAX).clamp(1, ASSET_PAGE_MAX))
        .unwrap_or(ASSET_PAGE_MAX);
    let to = from.saturating_add(limit).min(total);
    let next = (to < total).then_some(to);
    (from, to, limit, next)
}

/// `hk_getAsset` (X1; v0.19.12, HR-4 review): one registry entry with its conservation receipt.
/// The receipt is a scan of every balance and every channel under the chain lock — the lock the
/// commit path needs — so the call holds the one `ASSET_SCAN` slot `hk_getAssets` holds
/// (`try_acquire`; a caller past it is told to retry, in `get_assets`' words, and never queues on
/// the lock). The id is parsed (and, for `issuer` + `symbol`, derived — one SHAKE) before the
/// slot and the lock; a missing id needs neither. Same response as before. Takes the handles it
/// touches so the tests drive it without a node. This form brings a cell of its own, so it
/// walks at every call; the node's call is `get_asset_walked` with the node's cell.
#[cfg(test)]
fn get_asset(chain: &Mutex<hk_state::State>, slots: &tokio::sync::Semaphore, params: &Value) -> Value {
    get_asset_walked(chain, &AssetWalks::default(), slots, params)
}

/// `hk_getAsset` over the conservation cell `walks` (`get_asset` describes the answer). Under
/// the chain lock the entry is copied (`AssetView`) and its receipt is read from the walk of
/// this height, which is run only when no call walked at this height before (`AssetWalks`:
/// the receipts of every registered asset in one pass, each equal to the one-asset view's).
/// The answer is built after the lock is released.
fn get_asset_walked(
    chain: &Mutex<hk_state::State>,
    walks: &AssetWalks,
    slots: &tokio::sync::Semaphore,
    params: &Value,
) -> Value {
    let id = match param_h256(params, "asset") {
        Some(a) => Some(a),
        None => match (param_h256(params, "issuer"), params.get("symbol").and_then(|v| v.as_str())) {
            (Some(issuer), Some(sym)) => Some(hk_state::assets::derive_asset_id(&issuer, sym)),
            _ => None,
        },
    };
    let Some(id) = id else {
        return json!({"error": "asset (64-char hex) or issuer (64-char hex) + symbol required"});
    };
    let Ok(_permit) = slots.try_acquire() else {
        return json!({"error": "busy: an asset registry scan is already in flight — retry in a moment"});
    };
    let found: Option<(AssetView, (Amount, Amount))> = {
        let chain = chain.lock().unwrap_or_else(|e| e.into_inner());
        chain.assets.get(&id).map(|info| {
            let conserved = walks.at(chain.height, || chain.asset_conservation_all());
            (AssetView::of(&id, info, &chain), conserved.get(&id).copied().unwrap_or((0, 0)))
        })
    };
    match found {
        Some((view, conserved)) => json!({"result": {"found": true, "asset": asset_json(&view, conserved)}}),
        None => json!({"result": {"found": false, "asset_id": hex::encode(id.0)}}),
    }
}

/// `hk_getAssets` (HR-4, v0.19.12): one page of the registry. The call holds the one
/// `ASSET_SCAN` slot (`try_acquire` — a caller past it is told to retry and never queues on
/// the chain lock), takes the chain lock once, computes the conservation receipts of the
/// WHOLE registry in one pass (`asset_conservation_all`: a walk of balances and a walk of
/// channels, not one per asset) and renders the page. `count` stays the whole registry's
/// size — the field the gates and the explorer read — alongside `total`; `assets[]` is the
/// page. A registry under the cap answers in one page, shape as before plus the paging
/// fields. Takes the handles it touches so the tests can drive it without a node. This form
/// brings a cell of its own, so it walks at every call; the node's call is `get_assets_walked`
/// with the node's cell.
#[cfg(test)]
fn get_assets(chain: &Mutex<hk_state::State>, slots: &tokio::sync::Semaphore, params: &Value) -> Value {
    get_assets_walked(chain, &AssetWalks::default(), slots, params)
}

/// `hk_getAssets` over the conservation cell `walks` (`get_assets` describes the answer).
/// Under the chain lock the page's entries are copied (`AssetView`) and the receipts are read
/// from the walk of this height, which is run only when no call walked at this height before
/// (`AssetWalks`): however many callers ask, the state is walked at most once per block, and
/// one caller at a time. The page's JSON is built after the lock is released.
fn get_assets_walked(
    chain: &Mutex<hk_state::State>,
    walks: &AssetWalks,
    slots: &tokio::sync::Semaphore,
    params: &Value,
) -> Value {
    let Ok(_permit) = slots.try_acquire() else {
        return json!({"error": "busy: an asset registry scan is already in flight — retry in a moment"});
    };
    let (total, from, limit, next, fee_asset, page, conserved) = {
        let chain = chain.lock().unwrap_or_else(|e| e.into_inner());
        let total = chain.assets.len();
        let (from, to, limit, next) = asset_page(params, total);
        let conserved: Arc<Conserved> = if to > from {
            walks.at(chain.height, || chain.asset_conservation_all())
        } else {
            Arc::new(BTreeMap::new())
        };
        let page: Vec<AssetView> =
            chain.assets.iter().skip(from).take(to - from).map(|(id, info)| AssetView::of(id, info, &chain)).collect();
        (total, from, limit, next, chain.fee_asset, page, conserved)
    };
    let list: Vec<Value> =
        page.iter().map(|view| asset_json(view, conserved.get(&view.id).copied().unwrap_or((0, 0)))).collect();
    json!({"result": {
        "count": total,
        "total": total,
        "from": from,
        "limit": limit,
        "next": next,
        "fee_asset": hex::encode(fee_asset.0),
        "assets": list,
    }})
}

/// X1: every non-zero transparent balance `id` holds, by asset, with the asset's symbol
/// (when registered) and whether the issuer froze this account in it.
fn account_balances_json(chain: &hk_state::State, id: &H256) -> Vec<Value> {
    chain
        .balances
        .range((*id, H256([0u8; 32]))..=(*id, H256([0xffu8; 32])))
        .filter(|(_, amt)| **amt > 0)
        .map(|((_, asset), amt)| {
            json!({
                "asset": hex::encode(asset.0),
                "symbol": chain.assets.get(asset).map(|i| i.symbol.clone()),
                "amount": amt.to_string(),
                "frozen": chain.assets.get(asset).map(|i| i.frozen.contains(id)).unwrap_or(false),
            })
        })
        .collect()
}

/// `hk_getAccount`. HR-9 (v0.19.12): the chain credits any 32-byte id — `Transfer`,
/// `AssetMint`, `MandateSpend`, an unshield and a channel's payee never check that an
/// account exists — so a credit to a never-created id sits as a balance nobody can spend until
/// an `AccountCreate` with the auth commitment the id derives from binds it (never, for a
/// mistyped id). This method answers `balances[]` for the id either way, so such a balance is
/// visible (`found`, `nonce` and
/// `auth_commit` keep their meaning: `false` / `null` when no account exists). Takes the
/// chain handle so the tests can drive it without a node.
fn get_account(chain: &Mutex<hk_state::State>, params: &Value) -> Value {
    let Some(id) = param_h256(params, "id") else {
        return json!({"error": "id must be 64-char hex"});
    };
    let chain = chain.lock().unwrap_or_else(|e| e.into_inner());
    // X1: every transparent balance this id holds, by asset (a wallet must show two
    // balances once issued assets exist).
    let balances = account_balances_json(&chain, &id);
    match chain.accounts.get(&id) {
        Some(acc) => json!({"result": {
            "found": true,
            "nonce": acc.nonce,
            "auth_commit": hex::encode(acc.auth_commit.0),
            "balances": balances,
        }}),
        None => json!({"result": {
            "found": false,
            "nonce": Value::Null,
            "auth_commit": Value::Null,
            "balances": balances,
        }}),
    }
}

/// `hk_getMandate` (HR-5, v0.19.12): one mandate node as the chain holds it. `holder` spends
/// from the node, opens channels and creates children under it, and revokes its children (a
/// root's holder also revokes the root); `funder` is `root_funding` of the node's root — the
/// account the spends draw on. For a root the two need not be the same account: a root's
/// holder is whatever its `MandateCreate` named, the sender became the funder, and the funder
/// has no verb over such a root (a funder-side revoke is a planned consensus change) — this
/// view shows both so a funder can see what it signed. Lookups only, under the chain lock.
/// Takes the chain handle so the tests can drive it without a node.
fn get_mandate(chain: &Mutex<hk_state::State>, params: &Value) -> Value {
    let Some(id) = param_h256(params, "id") else {
        return json!({"error": "id must be 64-char hex"});
    };
    let chain = chain.lock().unwrap_or_else(|e| e.into_inner());
    let Some(node) = chain.mandates.get(&id) else {
        return json!({"result": {"found": false}});
    };
    let root = chain.mandates.root_of(&id).unwrap_or(id);
    json!({"result": {
        "found": true,
        "id": hex::encode(id.0),
        "parent": node.parent.map(|p| hex::encode(p.0)),
        "root": hex::encode(root.0),
        "holder": hex::encode(&node.holder_key),
        "funder": chain.root_funding.get(&root).map(|f| hex::encode(f.0)),
        "asset": hex::encode(node.asset.0),
        "rate_per_sec": node.rate_per_sec.to_string(),
        "buffer_max": node.buffer_max.to_string(),
        "per_tx_max": node.per_tx_max.to_string(),
        "buffer": node.buffer.to_string(),
        "last_accrual": node.last_accrual,
        "expiry": node.expiry,
        "tier": node.tier,
        "revoked": node.revoked,
    }})
}

/// P6: the pool an RPC call addresses — `asset` (64-hex) names a per-asset pool, or the
/// legacy pool when it is that pool's pinned asset; absent = the legacy pool.
fn pool_key_param(params: &Value, chain: &hk_state::State) -> Result<hk_state::PoolKey, String> {
    match params.get("asset") {
        None | Some(Value::Null) => Ok(hk_state::PoolKey::Legacy),
        Some(_) => match param_h256(params, "asset") {
            None => Err("asset must be 64-char hex".into()),
            Some(a) => {
                if chain.pool.asset == Some(a) {
                    Ok(hk_state::PoolKey::Legacy)
                } else {
                    Ok(hk_state::PoolKey::Asset(a))
                }
            }
        },
    }
}

/// P6: one pool's public view.
fn pool_json(key: hk_state::PoolKey, p: &hk_state::pool::PoolState) -> Value {
    PoolView::of(key, p).json()
}

/// One pool's public view as a handler copies it out of the chain: the pool's frontier tree
/// (a few KB, whatever the number of notes) and its counters. The root is hashed from the
/// copy when the JSON is built (`json`), so a handler that copies under the chain lock hashes
/// after it released the lock (`hk_getPools`).
struct PoolView {
    legacy: bool,
    version: u8,
    asset: Option<AssetId>,
    tree: hk_state::pool::IncrementalTree,
    latest_anchor: Option<[u8; 32]>,
    nullifiers: usize,
    total_shielded: Amount,
}

impl PoolView {
    fn of(key: hk_state::PoolKey, p: &hk_state::pool::PoolState) -> Self {
        Self {
            legacy: matches!(key, hk_state::PoolKey::Legacy),
            version: p.version,
            asset: p.asset,
            tree: p.tree.clone(),
            latest_anchor: p.latest_anchor().copied(),
            nullifiers: p.nullifiers.len(),
            total_shielded: p.total_shielded,
        }
    }

    /// The view as `hk_getPoolInfo` and `hk_getPools` answer it.
    fn json(&self) -> Value {
        json!({
            "legacy": self.legacy,
            "version": self.version,
            "asset": self.asset.map(|a| hex::encode(a.0)),
            "root": hex::encode(self.tree.root()),
            "latest_anchor": self.latest_anchor.map(hex::encode),
            "next_index": self.tree.next_index(),
            "nullifiers": self.nullifiers,
            "total_shielded": self.total_shielded.to_string(),
        })
    }
}

/// One pool's note feed as the node indexes it: (commitment, stealth ciphertext) in leaf
/// order (`SharedHandles::pool_notes` / `pool_notes_by_asset`).
type PoolFeed = Vec<(H256, Vec<u8>)>;

/// L-5 (R17, reported 2026-10-06): run `f` over the leaf feed an RPC call addresses, UNDER
/// that feed's lock, and return what it produced + the asset label (`None` = the legacy
/// pool; the answer's `asset`). `f` decides what gets copied out — a page, or the bare
/// 32-byte leaves — so the lock is held for one bounded copy, never for a clone of the
/// whole feed (what v0.19.0's `pool_feed` did, ciphertexts included: ≈1.2 KB × every note,
/// per call, while the commit path waits on this lock with the chain lock held).
/// An `asset` that is the legacy pool's pinned asset reads the legacy feed; an asset
/// without a pool yet reads an empty feed (a scanner sees `total: 0`).
/// Lock order: chain (released) → the one feed lock; never both at once.
fn with_pool_feed<R>(
    chain: &Mutex<hk_state::State>,
    legacy: &Mutex<PoolFeed>,
    by_asset: &Mutex<BTreeMap<AssetId, PoolFeed>>,
    params: &Value,
    f: impl FnOnce(&[(H256, Vec<u8>)]) -> R,
) -> Result<(R, Option<String>), String> {
    let key = {
        let chain = chain.lock().unwrap_or_else(|e| e.into_inner());
        pool_key_param(params, &chain)?
    };
    match key {
        PoolKey::Legacy => {
            let notes = legacy.lock().unwrap_or_else(|e| e.into_inner());
            Ok((f(notes.as_slice()), None))
        }
        PoolKey::Asset(a) => {
            let by = by_asset.lock().unwrap_or_else(|e| e.into_inner());
            let feed = by.get(&a).map(Vec::as_slice).unwrap_or(&[]);
            Ok((f(feed), Some(hex::encode(a.0))))
        }
    }
}

/// `hk_getPoolPath` (H3 + L-5): one leaf's authentication path (siblings bottom → top) and
/// the root it folds to, from the pool's full leaf list. The 32-byte leaves are copied
/// under the feed lock, the tree is built outside it, and the whole call holds one of
/// `slots` (`POOL_PATH_SLOTS`) — `try_acquire`, so a caller past the bound gets a "busy —
/// retry" error and never queues on the lock the commit path needs. Takes the handles it
/// touches so `r17_tests` can drive it without a node; `dispatch` only routes to it.
fn pool_path(
    chain: &Mutex<hk_state::State>,
    legacy: &Mutex<PoolFeed>,
    by_asset: &Mutex<BTreeMap<AssetId, PoolFeed>>,
    slots: &tokio::sync::Semaphore,
    params: &Value,
) -> Value {
    let Some(index) = params.get("index").and_then(|v| v.as_u64()) else {
        return json!({"error": "index (leaf index, integer) required"});
    };
    let Ok(_permit) = slots.try_acquire() else {
        return json!({"error": format!(
            "busy: {POOL_PATH_SLOTS} pool-path builds already in flight — retry in a moment"
        )});
    };
    match with_pool_feed(chain, legacy, by_asset, params, |feed| feed.iter().map(|(l, _)| l.0).collect::<Vec<[u8; 32]>>()) {
        Err(e) => json!({"error": e}),
        Ok((leaves, asset)) => {
            if (index as usize) >= leaves.len() {
                json!({"error": format!("index {index} out of range (pool has {} commitments)", leaves.len())})
            } else {
                let (siblings, root) = hk_state::pool::full_tree_path(&leaves, index);
                json!({"result": {
                    "asset": asset,
                    "index": index,
                    "commitment": hex::encode(leaves[index as usize]),
                    "siblings": siblings.iter().map(hex::encode).collect::<Vec<_>>(),
                    "root": hex::encode(root),
                    "total": leaves.len(),
                }})
            }
        }
    }
}

/// One page of a pool feed, cut under the lock (L-5): `items` is `feed[from..to]` through
/// the arm's projection, `total` the feed's length, `next` the following page's `from`
/// (`None` once this page reached the end) — the H3 paging contract, unchanged.
#[derive(Debug)]
struct PoolPage<T> {
    from: usize,
    to: usize,
    total: usize,
    next: Option<usize>,
    items: Vec<T>,
}

/// `params`'s page of `feed` (`pool_page` arithmetic), each item through `project` — the
/// only copy a paged pool read makes.
fn page_of<T>(feed: &[(H256, Vec<u8>)], params: &Value, project: impl Fn(&(H256, Vec<u8>)) -> T) -> PoolPage<T> {
    let (from, to, next) = pool_page(params, feed.len());
    PoolPage { from, to, total: feed.len(), next, items: feed[from..to].iter().map(project).collect() }
}

fn param_h256(params: &Value, key: &str) -> Option<H256> {
    let s = params.get(key)?.as_str()?;
    let bytes = hex::decode(s).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(H256(arr))
}

/// H3 (v0.16.1): the largest page the pool feed answers in one call. A page of notes is
/// ~2.4 KB each (ML-KEM ciphertext + sealed note as hex), so this is ≈ 24 MB worst case —
/// bounded on the node whatever the pool grows to; wallets page with `next`.
pub(crate) const POOL_PAGE_MAX: usize = 10_000;

/// `(from, to, next)` for a paged read of `total` items: `from` clamped to `total`,
/// `limit` defaulted and capped at `POOL_PAGE_MAX`, `next` = the index after this page or
/// `None` when the page reached the end.
fn pool_page(params: &Value, total: usize) -> (usize, usize, Option<usize>) {
    let from = params.get("from").and_then(|v| v.as_u64()).unwrap_or(0).min(total as u64) as usize;
    let limit = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|l| (l as usize).clamp(1, POOL_PAGE_MAX))
        .unwrap_or(POOL_PAGE_MAX);
    let to = from.saturating_add(limit).min(total);
    let next = (to < total).then_some(to);
    (from, to, next)
}

// ---- L-6 (R17, reported 2026-10-06): the operator submits ------------------------------
//
// Both handlers follow one shape: (1) snapshot the validator set — an `Arc` clone — and
// DROP its lock; (2) every free refusal, under the queue's lock only, via a `*_preflight`
// that also answers "already queued"; (3) one of CERT_VERIFY_SLOTS or `busy_error`;
// (4) the SLH-DSA verify on the snapshot, no lock held; (5) re-lock, re-run the free
// checks (the set or the queue may have moved under the verify), then queue. The bodies
// take the handles they touch rather than `SharedHandles` so `r17_tests` can drive them
// without a node; `dispatch` only parses `params.cert` around them.

/// What a free pre-check says about a submitted certificate.
enum Preflight {
    /// Every free check passed — spend a verify slot on it.
    Verify,
    /// An equivalent certificate is already queued; that copy was verified when it was
    /// queued and already rides the next proposal, so the submitted bytes change nothing
    /// and are not verified (a flood of re-submits costs the node a few compares).
    AlreadyQueued,
}

fn busy_error() -> Value {
    json!({"error": format!(
        "busy: {CERT_VERIFY_SLOTS} root-signature verifications already in flight — retry in a moment"
    )})
}

fn refused(reason: String) -> Value {
    json!({"result": {"accepted": false, "reason": reason}})
}

/// R17: an activation height as `hk_chainInfo` reports it — `null` for never (`u64::MAX`).
fn activation_height(h: u64) -> Option<u64> {
    (h != u64::MAX).then_some(h)
}

/// The free checks of `hk_submitRotation`, in the order they refuse: the cert's root must
/// be a seated validator's; its epoch must be strictly newer than that seat's (epochs are
/// monotone — a replay or rollback is stale); this node's door rule for rotation certificates
/// (`state::rotation_door_verdict`: the epoch below `state::ROTATION_DOOR_EPOCH_BOUND`, the
/// new key in the shape of a consensus key); L-2: under the v2 rule its
/// `valid_from_height` must sit inside the freshness window (`RotationCert::check_window`
/// — a u64 compare, nothing signed); the signature must be the one size SLH-DSA-192s
/// produces (anything else cannot verify, so it never reaches the verifier); and no cert
/// for that root at this epoch or newer may already be queued. Nothing here costs more than
/// a 48-byte compare per seat. `apply_rotation` repeats the first two and the window
/// (cheaply) in front of the signature — this is the gate in front of it. The door rule is
/// this door's and the propose queue's alone: `apply_rotation` does not ask it, so it decides
/// what this node queues, never what a block may carry. The chain-id binding of L-2 is the
/// v2 signature domain itself (the cert carries no chain-id field), so it is the verify.
fn rotation_preflight(
    set: &HkValidatorSet,
    queue: &[RotationCert],
    rules: &RotationRules<'_>,
    cert: &RotationCert,
) -> Result<Preflight, String> {
    let seat = set
        .iter()
        .find(|v| v.root_pk == cert.root_pk)
        .ok_or_else(|| "rotation cert: no validator with that root identity".to_string())?;
    if cert.epoch <= seat.epoch {
        return Err(format!("rotation cert: stale (cert epoch {}, current {})", cert.epoch, seat.epoch));
    }
    crate::state::rotation_door_verdict(cert)?;
    cert.check_window(rules)?;
    if cert.root_sig.len() != ROOT_SIG_LEN {
        return Err(format!(
            "rotation cert: root_sig must be {ROOT_SIG_LEN} bytes (SLH-DSA-192s), got {}",
            cert.root_sig.len()
        ));
    }
    if queue.iter().any(|x| x.root_pk == cert.root_pk && x.epoch >= cert.epoch) {
        return Ok(Preflight::AlreadyQueued);
    }
    Ok(Preflight::Verify)
}

/// THE SEAT'S OWN RULE at the rotation door: a certificate of THIS node's own root is queued
/// here only when it was issued on this node's home (`state::born_here`: the home's pending
/// birth record lists exactly this certificate). `own_root` is this node's root key
/// (`SharedHandles::own_root`; empty where the handles belong to no seat's root), `home` the
/// node's home (`SharedHandles::home_dir`). `Some` is the refusal's text; a certificate of
/// another root, and one that was born here, is `None` and goes on to the door's other checks.
/// Handles without a home cannot show a birth record, so a certificate of their own root is
/// refused. Nothing is verified and nothing is written here; no block is judged by it.
fn own_rotation_door_refusal(own_root: &[u8], home: Option<&std::path::Path>, cert: &RotationCert) -> Option<String> {
    if own_root.is_empty() || cert.root_pk != own_root {
        return None;
    }
    match home {
        Some(home) if crate::state::born_here(home, cert) => None,
        _ => Some(crate::state::not_born_here_text(cert.epoch)),
    }
}

fn rotation_accepted(cert: &RotationCert, queued: bool) -> Value {
    json!({"result": {"accepted": true, "epoch": cert.epoch, "queued": queued,
        "note": if queued {
            "cert rides this node's next proposal"
        } else {
            "a cert for that root at this epoch or newer is already queued — it rides this node's next proposal"
        }}})
}

/// `hk_submitRotation` (R2 + L-6 + L-2): queue a foreign validator's root-signed rotation
/// cert for this node's next proposal, judged by `rules` (the chain's rotation rule at
/// tip + 1). Responses: `{accepted: true, epoch, queued, note}` for a verified or
/// already-queued cert (the v0.19.4 shape), `{accepted: false, reason}` for a refused one,
/// `{error}` when every verify slot is busy.
fn submit_rotation(
    validators: &Mutex<HkValidatorSet>,
    queue: &Mutex<Vec<RotationCert>>,
    slots: &tokio::sync::Semaphore,
    rules: &RotationRules<'_>,
    cert: RotationCert,
) -> Value {
    let set = validators.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let gate = {
        let q = queue.lock().unwrap_or_else(|e| e.into_inner());
        rotation_preflight(&set, &q, rules, &cert)
    };
    match gate {
        Err(reason) => return refused(reason),
        Ok(Preflight::AlreadyQueued) => return rotation_accepted(&cert, false),
        Ok(Preflight::Verify) => {}
    }
    let Ok(permit) = slots.try_acquire() else {
        return busy_error();
    };
    // The expensive part — on the snapshot, no lock held. `apply_rotation` is the exact
    // check propose and commit run; its `Err` text is what callers saw before R17.
    if let Err(reason) = set.apply_rotation(&cert, rules) {
        return refused(reason);
    }
    drop(permit);
    let set = validators.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
    match rotation_preflight(&set, &q, rules, &cert) {
        Err(reason) => refused(reason),
        Ok(Preflight::AlreadyQueued) => rotation_accepted(&cert, false),
        Ok(Preflight::Verify) => {
            // A newer cert for the same root retires any older queued copy (R9: never
            // stack beside the entry that wedged us).
            q.retain(|x| !(x.root_pk == cert.root_pk && x.epoch < cert.epoch));
            q.push(cert.clone());
            rotation_accepted(&cert, true)
        }
    }
}

/// The key-shape rule of the set-change tools (`hk-node set-change propose | approve |
/// assemble`) and of the `hk_submitSetChange` door: the operational key of an `Admit` has the
/// shape of a consensus key (`hk_crypto::hashsig::is_consensus_public_key`), which is the
/// shape of the key in every `validator.json` that `hk-node keygen` prints. `Remove` and
/// `SetPower` name no key and pass. It is a function of its own and deliberately not part of
/// `SetChangeBody::check_shape`: `check_shape` runs at commit, and a key rule there would be
/// a rule of block validity. Here it only makes a tool or this door decline a body, and the
/// text says what the operator does next.
pub(crate) fn admit_key_verdict(change: &SetChange) -> Result<(), String> {
    match change {
        SetChange::Admit { public_key, .. } if !hk_crypto::hashsig::is_consensus_public_key(&public_key.0) => {
            Err(format!(
                "set change: the operational key of this admit is not a consensus key ({} bytes with the prefix of a key `hk-node keygen` makes; got {} bytes). Take the validator.json that `hk-node keygen` printed on the new seat's machine, unchanged, and propose the body again.",
                hk_crypto::hashsig::CONSENSUS_PK_LEN,
                public_key.0.len()
            ))
        }
        _ => Ok(()),
    }
}

/// The free checks of `hk_submitSetChange`, in the order they refuse: body shape (window
/// ordered, key sizes, power ≥ 1), the shape of an admit's operational key
/// (`admit_key_verdict`: a rule of the operator tools and of this door, not of commit), chain
/// id, window against the tip (closed, or opening
/// past SET_CHANGE_HORIZON), the window's width (at most
/// `hk_consensus::setchange::MAX_SET_CHANGE_WINDOW` blocks: a rule of the operator tools and
/// of this door, not of commit), approvals present / well-sized / distinct / from seated roots
/// / strictly more than ⅔ of the current power (exactly as `verify_against` counts, minus
/// the signatures), the subject as commit would judge it against the set as it stands (a
/// change that is already applied would only be queued and dropped at the next propose —
/// refuse it here with the reason instead), and the pending-queue dedup. The reason texts
/// match `verify_against` / `apply_set_change` where the check is the same one.
fn set_change_preflight(
    set: &HkValidatorSet,
    queue: &[SetChangeCert],
    chain_id: &str,
    tip: u64,
    cert: &SetChangeCert,
) -> Result<Preflight, String> {
    let body = &cert.body;
    body.check_shape()?;
    admit_key_verdict(&body.change)?;
    if body.chain_id != chain_id {
        return Err(format!("set change: for chain {} — this is {chain_id}", body.chain_id));
    }
    if body.not_after < tip {
        return Err(format!("window closed: not_after {} < tip {tip}", body.not_after));
    }
    if body.not_before > tip.saturating_add(SET_CHANGE_HORIZON) {
        return Err(format!(
            "window too far ahead: not_before {} > tip {tip} + {SET_CHANGE_HORIZON} — assemble it closer to its window",
            body.not_before
        ));
    }
    // The width rule of the tools and of this door (never of commit). It comes after the two
    // checks against the tip, so a window that is closed or opens past the horizon is
    // answered with that reason.
    body.check_window_width()?;
    if cert.approvals.is_empty() {
        return Err("set change: no approvals".into());
    }
    let total = set.total_voting_power();
    let mut approving: u64 = 0;
    let mut seen: Vec<&[u8]> = Vec::with_capacity(cert.approvals.len());
    for a in &cert.approvals {
        if a.root_pk.len() != ROOT_PK_LEN || a.root_sig.len() != ROOT_SIG_LEN {
            return Err(format!(
                "set change: an approval must be a {ROOT_PK_LEN}-byte root + {ROOT_SIG_LEN}-byte SLH-DSA-192s signature"
            ));
        }
        if seen.iter().any(|s| *s == a.root_pk.as_slice()) {
            return Err("set change: duplicate approval from one root".into());
        }
        let seat = set
            .iter()
            .find(|v| v.root_pk == a.root_pk)
            .ok_or_else(|| "set change: approval from a root that is not seated".to_string())?;
        seen.push(&a.root_pk);
        approving = approving.saturating_add(seat.voting_power);
    }
    if approving.saturating_mul(3) <= total.saturating_mul(2) {
        return Err(format!("set change: approving power {approving} is not > 2/3 of {total}"));
    }
    let seated = |root: &[u8]| set.iter().find(|v| v.root_pk == root);
    match &body.change {
        SetChange::Admit { root_pk, public_key, .. } => {
            if seated(root_pk).is_some() {
                return Err("set change: already applied — that root is seated".into());
            }
            let addr = HkAddress::from_public_key(public_key);
            if set.iter().any(|v| v.address == addr) {
                return Err("set change: operational key collides with a seated address".into());
            }
        }
        SetChange::Remove { root_pk } => {
            if seated(root_pk).is_none() {
                return Err("set change: already applied — that root is not seated".into());
            }
            if set.len() == 1 {
                return Err("set change: refusing to remove the last seat".into());
            }
        }
        SetChange::SetPower { root_pk, voting_power } => match seated(root_pk) {
            None => return Err("set change: set-power for a root that is not seated".into()),
            Some(v) if v.voting_power == *voting_power => {
                return Err(format!("set change: already applied — that seat already weighs {voting_power}"));
            }
            Some(_) => {}
        },
    }
    if queue.iter().any(|x| x.body == *body) {
        return Ok(Preflight::AlreadyQueued);
    }
    Ok(Preflight::Verify)
}

fn set_change_accepted(cert: &SetChangeCert, queued: bool) -> Value {
    json!({"result": {"accepted": true, "queued": queued,
        "approvals": cert.approvals.len(),
        "window": [cert.body.not_before, cert.body.not_after],
        "note": if queued {
            "cert rides this node's next proposal inside its window"
        } else {
            "an identical cert is already queued — it rides this node's next proposal inside its window"
        }}})
}

/// `hk_submitSetChange` (V1 + L-6): queue a validator-set change certificate for this
/// node's next proposal. `tip` is the chain height the window is judged against.
/// Responses: `{accepted: true, queued, approvals, window, note}` for a verified or
/// already-queued cert (the v0.19.4 shape), `{accepted: false, reason}` for a refused
/// one, `{error}` when every verify slot is busy.
fn submit_set_change(
    validators: &Mutex<HkValidatorSet>,
    queue: &Mutex<Vec<SetChangeCert>>,
    slots: &tokio::sync::Semaphore,
    chain_id: &str,
    tip: u64,
    cert: SetChangeCert,
) -> Value {
    let set = validators.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let gate = {
        let q = queue.lock().unwrap_or_else(|e| e.into_inner());
        set_change_preflight(&set, &q, chain_id, tip, &cert)
    };
    match gate {
        Err(reason) => return refused(reason),
        Ok(Preflight::AlreadyQueued) => return set_change_accepted(&cert, false),
        Ok(Preflight::Verify) => {}
    }
    let Ok(permit) = slots.try_acquire() else {
        return busy_error();
    };
    // The expensive part — every approval's root signature, on the snapshot, no lock
    // held. `verify_against` is the exact check propose and commit run.
    if let Err(reason) = cert.verify_against(&set, chain_id) {
        return refused(reason);
    }
    drop(permit);
    let set = validators.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
    match set_change_preflight(&set, &q, chain_id, tip, &cert) {
        Err(reason) => refused(reason),
        Ok(Preflight::AlreadyQueued) => set_change_accepted(&cert, false),
        Ok(Preflight::Verify) => {
            q.push(cert.clone());
            set_change_accepted(&cert, true)
        }
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

async fn respond(sock: &mut tokio::net::TcpStream, status: u16, body: &Value) -> eyre::Result<()> {
    let payload = serde_json::to_vec(body)?;
    let reason = if status == 200 { "OK" } else { "ERR" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\n\r\n",
        payload.len()
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(&payload).await?;
    sock.flush().await?;
    Ok(())
}

/// N1 (v0.15.2): mask a multiaddr's host for public display — IPv4 to its /24, IPv6 to
/// its /48 (a v4-mapped v6 address is masked like v4), DNS names kept as they are.
/// Returns `(masked, is_private)`; private = loopback, unspecified, RFC 1918, CGNAT
/// (100.64/10), link-local, or a v6 ULA — i.e. a peer on the same private network.
pub(crate) fn mask_multiaddr(addr: &str) -> (String, bool) {
    let parts: Vec<&str> = addr.split('/').collect();
    let mut out: Vec<String> = Vec::with_capacity(parts.len());
    let mut private = false;
    let mut i = 0;
    while i < parts.len() {
        let p = parts[i];
        if (p == "ip4" || p == "ip6") && i + 1 < parts.len() {
            let (masked, prv) = mask_host(p, parts[i + 1]);
            private |= prv;
            out.push(p.to_string());
            out.push(masked);
            i += 2;
        } else {
            out.push(p.to_string());
            i += 1;
        }
    }
    (out.join("/"), private)
}

fn mask_v4(ip: std::net::Ipv4Addr) -> (String, bool) {
    let o = ip.octets();
    let private = ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_private()
        || ip.is_link_local()
        || (o[0] == 100 && (o[1] & 0xc0) == 64);
    (format!("{}.{}.{}.0", o[0], o[1], o[2]), private)
}

fn mask_host(proto: &str, host: &str) -> (String, bool) {
    if proto == "ip4" {
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return mask_v4(ip);
        }
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        if let Some(v4) = ip.to_ipv4_mapped() {
            let (m, prv) = mask_v4(v4);
            return (format!("::ffff:{m}"), prv);
        }
        let s = ip.segments();
        let private = ip.is_loopback()
            || ip.is_unspecified()
            || (s[0] & 0xfe00) == 0xfc00
            || (s[0] & 0xffc0) == 0xfe80;
        return (format!("{:x}:{:x}:{:x}::", s[0], s[1], s[2]), private);
    }
    (host.to_string(), false)
}

#[cfg(test)]
mod n1_tests {
    use super::mask_multiaddr;

    #[test]
    fn masks_public_and_private_hosts() {
        assert_eq!(mask_multiaddr("/ip4/203.0.113.77/tcp/27000"), ("/ip4/203.0.113.0/tcp/27000".into(), false));
        assert_eq!(mask_multiaddr("/ip4/10.42.7.9/tcp/27000"), ("/ip4/10.42.7.0/tcp/27000".into(), true));
        assert_eq!(mask_multiaddr("/ip4/127.0.0.1/tcp/27001"), ("/ip4/127.0.0.0/tcp/27001".into(), true));
        assert_eq!(mask_multiaddr("/ip4/100.64.3.4/tcp/1"), ("/ip4/100.64.3.0/tcp/1".into(), true));
        assert_eq!(mask_multiaddr("/ip4/100.128.3.4/tcp/1"), ("/ip4/100.128.3.0/tcp/1".into(), false));
        assert_eq!(
            mask_multiaddr("/ip6/2a02:c207:2355:1558::1/tcp/27000"),
            ("/ip6/2a02:c207:2355::/tcp/27000".into(), false)
        );
        assert_eq!(mask_multiaddr("/ip6/fd00:1::5/tcp/27000"), ("/ip6/fd00:1:0::/tcp/27000".into(), true));
        assert_eq!(mask_multiaddr("/ip6/::1/tcp/27000"), ("/ip6/0:0:0::/tcp/27000".into(), true));
        assert_eq!(
            mask_multiaddr("/ip6/::ffff:203.0.113.9/tcp/27000"),
            ("/ip6/::ffff:203.0.113.0/tcp/27000".into(), false)
        );
        assert_eq!(
            mask_multiaddr("/dns4/seed.hashkinetics.org/tcp/27000"),
            ("/dns4/seed.hashkinetics.org/tcp/27000".into(), false)
        );
        // garbage stays garbage, never panics
        assert_eq!(mask_multiaddr("/ip4/not-an-ip/tcp/1"), ("/ip4/not-an-ip/tcp/1".into(), false));
        assert_eq!(mask_multiaddr(""), ("".into(), false));
    }

    #[test]
    fn peer_agent_tags_parse_both_generations() {
        use malachitebft_network::{hk_peer_genesis_digest, hk_peer_node_version};
        let digest = "4e4ea68d48cba1ad4cc7155c19e7768f1fa2cbc99ba0f2b47c58948ec9e971c7";
        let old = format!("hashkinetics/1/genesis/{digest}");
        let new = format!("hashkinetics/1/genesis/{digest}/hk-node/v0.15.2");
        let want = hex::decode(digest).unwrap();
        assert_eq!(hk_peer_genesis_digest(&old).unwrap().to_vec(), want);
        assert_eq!(hk_peer_genesis_digest(&new).unwrap().to_vec(), want);
        assert_eq!(hk_peer_node_version(&old), None);
        assert_eq!(hk_peer_node_version(&new).as_deref(), Some("v0.15.2"));
        // not a tag / wrong length / junk after the digest / non-ASCII boundaries: never gate, never panic
        assert_eq!(hk_peer_genesis_digest("hashkinetics/1"), None);
        assert_eq!(hk_peer_genesis_digest(&format!("hashkinetics/1/genesis/{}", &digest[..63])), None);
        assert_eq!(hk_peer_genesis_digest(&format!("hashkinetics/1/genesis/{digest}x")), None);
        assert_eq!(hk_peer_genesis_digest("hashkinetics/1/genesis/ééééééééééééééééééééééééééééééééé"), None);
        assert_eq!(hk_peer_node_version(&format!("hashkinetics/1/genesis/{digest}/hk-node/")), None);
        assert_eq!(hk_peer_node_version(&format!("hashkinetics/1/genesis/{digest}/hk-node/v0.15.2 <script>")), None);
    }
}

/// R18 review (2026-10-08): the bundle door admits P2.3's bundle and nothing else.
#[cfg(test)]
mod r18_tests {
    use super::{bundle_shape_verdict, MAX_TXS_PER_BLOCK};
    use hk_crypto::lamport::{PK_LEN, SIG_LEN};
    use hk_primitives::H256;
    use hk_state::tx::{SignedTx, Tx};

    /// Frames with right-length junk keys: the verdict reads payloads and lengths only (the
    /// aggregate is the proof; whether the key is the account's is `submit_bundle`'s dry run).
    /// HR-1 (v0.19.11): an EMPTY key / signature — the pre-HR-1 fixture — is refused by the
    /// length rule now, so the shape semantics are asserted on frames that pass it.
    fn frame(payload: Tx) -> SignedTx {
        SignedTx {
            sender: H256([1; 32]),
            nonce: 0,
            payload,
            next_auth: H256([0; 32]),
            lamport_pk: vec![0xAA; PK_LEN],
            sig: vec![0xBB; SIG_LEN],
        }
    }
    fn spend(proof: Vec<u8>) -> SignedTx {
        frame(Tx::ShieldedSpend {
            anchor: H256([2; 32]),
            nullifier: H256([3; 32]),
            out_commitment: H256([4; 32]),
            out2_commitment: H256([5; 32]),
            fee: 0,
            credit: None,
            mandate: None,
            proof,
            stealth_ct: vec![],
            stealth_ct2: vec![],
        })
    }
    fn mint(proof: Vec<u8>) -> SignedTx {
        frame(Tx::MintToPool { asset: H256([9; 32]), value: 1, commitment: H256([6; 32]), proof, stealth_ct: vec![] })
    }

    #[test]
    fn r18_a_bundle_carries_only_proof_less_pool_txs() {
        // exactly what demo_agg builds: proof-less spends (and mints) under one aggregate
        assert_eq!(bundle_shape_verdict(&[spend(vec![]), spend(vec![]), mint(vec![])]), Ok(()));
        // the reported bypass: a ChannelSettle (over-cap or not) rode the bundle uncosted
        let settle = frame(Tx::ChannelSettle { id: H256([7; 32]), word: H256([8; 32]), step: u32::MAX });
        let err = bundle_shape_verdict(&[spend(vec![]), settle.clone()]).unwrap_err();
        assert!(err.starts_with("bad txs: a bundle may carry only proof-less MintToPool / ShieldedSpend txs"), "{err}");
        assert!(err.contains("tx 1 is not one"), "{err}");
        assert!(bundle_shape_verdict(&[settle]).is_err());
        // an over-cap ChannelOpen, a transfer: the same refusal — nothing but pool txs
        let open = frame(Tx::ChannelOpen {
            id: H256([7; 32]), mandate: H256([1; 32]), payee: H256([2; 32]), asset: H256([9; 32]),
            tip: H256([3; 32]), unit_price: 1, max_steps: u32::MAX, expiry: 1,
        });
        assert!(bundle_shape_verdict(&[open]).is_err());
        assert!(bundle_shape_verdict(&[frame(Tx::Transfer { to: H256([2; 32]), asset: H256([9; 32]), amount: 1 })]).is_err());
        // a pool tx that carries its own proof is the classic per-proof path, not a bundle
        assert!(bundle_shape_verdict(&[spend(vec![1, 2, 3])]).is_err());
        assert!(bundle_shape_verdict(&[mint(vec![1])]).is_err());
        // HR-1 (v0.19.11): a keyless frame — the report's PoC shape, and this fixture before
        // HR-1 — is refused by the length rule, after the proof-less rule, at its position
        let mut keyless = spend(vec![]);
        keyless.lamport_pk = vec![];
        keyless.sig = vec![];
        assert_eq!(
            bundle_shape_verdict(&[spend(vec![]), keyless]).unwrap_err(),
            "bad txs: tx 1 has a malformed envelope (0 B pk, 0 B sig) — a bundle tx is account-signed like any other"
        );
        // longer than a block: never picked by build_batch, so never queued
        let too_long: Vec<SignedTx> = (0..=MAX_TXS_PER_BLOCK).map(|_| spend(vec![])).collect();
        assert_eq!(
            bundle_shape_verdict(&too_long).unwrap_err(),
            format!("bad txs: a bundle may carry at most {MAX_TXS_PER_BLOCK} txs (one block)")
        );
        assert_eq!(bundle_shape_verdict(&too_long[..MAX_TXS_PER_BLOCK]), Ok(()));
    }

    /// v0.19.12: a bundle whose txs exceed one block's transaction budget is refused at
    /// the door — `build_batch` rides a bundle whole or not at all. Spends with the largest
    /// stealth fields the door takes: as many as the budget holds pass, one more is refused (and
    /// the byte budget binds before the count). KILL: drop the byte check from
    /// `bundle_shape_verdict` and the over-budget bundle passes — no block could carry it.
    #[test]
    fn a_bundle_over_one_blocks_transaction_budget_is_refused() {
        use crate::batch::MAX_BATCH_TX_BYTES;
        use crate::mempool::{tx_encoded_len, MAX_STEALTH_CT_BYTES};
        let fat = || {
            let mut t = spend(vec![]);
            if let Tx::ShieldedSpend { stealth_ct, stealth_ct2, .. } = &mut t.payload {
                *stealth_ct = vec![0x5c; MAX_STEALTH_CT_BYTES];
                *stealth_ct2 = vec![0x5c; MAX_STEALTH_CT_BYTES];
            }
            t
        };
        let size = tx_encoded_len(&fat());
        let fit = MAX_BATCH_TX_BYTES / size;
        assert!(fit < MAX_TXS_PER_BLOCK, "{fit} txs of {size} B: the byte budget binds before the count");
        let txs: Vec<SignedTx> = (0..=fit).map(|_| fat()).collect();
        assert_eq!(bundle_shape_verdict(&txs[..fit]), Ok(()));
        assert_eq!(
            bundle_shape_verdict(&txs).unwrap_err(),
            format!(
                "bad txs: the bundle's txs take {} B in a block (max {MAX_BATCH_TX_BYTES}, one block's transaction budget)",
                (fit + 1) * size
            )
        );
    }
}

#[cfg(test)]
mod h3_tests {
    use super::{pool_page, POOL_PAGE_MAX};
    use serde_json::json;

    #[test]
    fn h3_pool_pages_are_bounded_and_chain_to_the_end() {
        // empty pool: nothing, no next
        assert_eq!(pool_page(&json!({}), 0), (0, 0, None));
        // default page covers a small pool in one go
        assert_eq!(pool_page(&json!({}), 7), (0, 7, None));
        // explicit pages chain: 0..3 → next 3, 3..6 → next 6, 6..7 → end
        assert_eq!(pool_page(&json!({"limit": 3}), 7), (0, 3, Some(3)));
        assert_eq!(pool_page(&json!({"from": 3, "limit": 3}), 7), (3, 6, Some(6)));
        assert_eq!(pool_page(&json!({"from": 6, "limit": 3}), 7), (6, 7, None));
        // past the end: empty page, no next (a wallet whose cursor == total asks exactly this)
        assert_eq!(pool_page(&json!({"from": 7}), 7), (7, 7, None));
        assert_eq!(pool_page(&json!({"from": 99}), 7), (7, 7, None));
        // limit is capped, never zero
        assert_eq!(pool_page(&json!({"limit": 0}), 7), (0, 1, Some(1)));
        assert_eq!(pool_page(&json!({"limit": 1_000_000}), 3 * POOL_PAGE_MAX), (0, POOL_PAGE_MAX, Some(POOL_PAGE_MAX)));
    }
}

/// v0.19.12 (HR-4, HR-5, HR-9): the read methods the
/// release paged, added or widened, driven over the handles their bodies take (`SharedHandles`
/// needs a genesis and a signer, as `r17_tests` notes) on the shared fixture: a chain with
/// three registered assets, balances in several of them, a mandate tree with a designated
/// holder, an open channel and a credit to an id that has no account.
#[cfg(test)]
mod v0_19_12_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;
    use hk_state::assets::{derive_asset_id, AssetPolicy};
    use tokio::sync::Semaphore;

    /// A root held by its funder (account 1) …
    const ROOT: H256 = H256([0xA0; 32]);
    /// … its child, held by account 2 …
    const LEAF: H256 = H256([0xA1; 32]);
    /// … and a second root account 1 funds but account 3 holds (a designated holder).
    const ROOT_FOREIGN: H256 = H256([0xA2; 32]);
    /// An id nobody ever created an account for.
    const GHOST: u8 = 99;

    /// Three assets registered by account 1 (`A`, `B`, `C`; 1,800 / 700 / 9 minted) with
    /// balances in accounts 1–3; the mandate tree above in `A`; a channel from account 2 to
    /// account 3 in `A` (escrow 50, drawn from the funder through the whole chain); a 5-unit
    /// transfer from account 3 to the never-created id 99. Returns the chain and `[A, B, C]`.
    fn fixture() -> (hk_state::State, [H256; 3]) {
        let mut chain = mini_chain(3);
        let a = derive_asset_id(&acct(1), "A");
        let b = derive_asset_id(&acct(1), "B");
        let c = derive_asset_id(&acct(1), "C");
        let mut height = 0u64;
        let mut apply = |chain: &mut hk_state::State, tx: SignedTx| {
            height += 1;
            let r = chain.apply_block(height, 10 + height, &[tx]).expect("block applies");
            assert!(r[0].result.is_ok(), "height {height}: {:?}", r[0].result);
        };
        let mut n1 = 0u64;
        let mut sign1 = |payload: Tx| {
            let tx = sign_at(1, n1, payload);
            n1 += 1;
            tx
        };
        for (asset, sym) in [(a, "A"), (b, "B"), (c, "C")] {
            apply(&mut chain, sign1(Tx::AssetRegister { asset, symbol: sym.into(), decimals: 6, policy: AssetPolicy::from_flags("mf").unwrap() }));
        }
        for (asset, to, amount) in [(a, 1, 300), (a, 2, 1_000), (a, 3, 500), (b, 2, 700), (c, 3, 9)] {
            apply(&mut chain, sign1(Tx::AssetMint { asset, to: acct(to), amount }));
        }
        let mk = |id, parent, holder| Tx::MandateCreate {
            id, parent, holder, asset: a, rate_per_sec: 0, buffer_max: 1_000, per_tx_max: 1_000,
            initial_buffer: 1_000, expiry: 1_000_000, tier: 1,
        };
        apply(&mut chain, sign1(mk(ROOT, None, acct(1))));
        apply(&mut chain, sign1(mk(LEAF, Some(ROOT), acct(2))));
        apply(&mut chain, sign1(mk(ROOT_FOREIGN, None, acct(3))));
        // account 2 (the leaf's holder) opens a 5 × 10 channel to account 3: escrow 50 leaves
        // the funder (account 1) and the mandate chain's buffers drop to 950
        let tip = H256([0x77; 32]);
        let ch = hk_state::State::derive_channel_id(&acct(2), &acct(3), &tip, 0);
        apply(&mut chain, sign_at(2, 0, Tx::ChannelOpen { id: ch, mandate: LEAF, payee: acct(3), asset: a, tip, unit_price: 10, max_steps: 5, expiry: 1_000_000 }));
        // account 3 credits an id that has no account
        apply(&mut chain, sign_at(3, 0, Tx::Transfer { to: acct(GHOST), asset: ASSET, amount: 5 }));
        assert_eq!(chain.channels.len(), 1);
        (chain, [a, b, c])
    }

    fn id_of(entry: &Value) -> H256 {
        H256(hex::decode(entry["asset"].as_str().unwrap()).unwrap().try_into().unwrap())
    }

    /// HR-4: the registry page arithmetic — `pool_page`'s contract with the effective limit
    /// echoed. KILL: drop the `.clamp(1, ASSET_PAGE_MAX)` (the 1,000,000 and 0 cases) or the
    /// `.min(total)` on `from` (the 99 case).
    #[test]
    fn hr4_asset_pages_are_bounded_and_chain_to_the_end() {
        assert_eq!(asset_page(&json!({}), 0), (0, 0, ASSET_PAGE_MAX, None));
        assert_eq!(asset_page(&json!({}), 7), (0, 7, ASSET_PAGE_MAX, None));
        assert_eq!(asset_page(&json!({"limit": 3}), 7), (0, 3, 3, Some(3)));
        assert_eq!(asset_page(&json!({"from": 3, "limit": 3}), 7), (3, 6, 3, Some(6)));
        assert_eq!(asset_page(&json!({"from": 6, "limit": 3}), 7), (6, 7, 3, None));
        assert_eq!(asset_page(&json!({"from": 7}), 7), (7, 7, ASSET_PAGE_MAX, None));
        assert_eq!(asset_page(&json!({"from": 99}), 7), (7, 7, ASSET_PAGE_MAX, None));
        assert_eq!(asset_page(&json!({"from": u64::MAX}), 7), (7, 7, ASSET_PAGE_MAX, None));
        assert_eq!(asset_page(&json!({"limit": 0}), 7), (0, 1, 1, Some(1)));
        assert_eq!(asset_page(&json!({"limit": 1_000_000}), 3 * ASSET_PAGE_MAX), (0, ASSET_PAGE_MAX, ASSET_PAGE_MAX, Some(ASSET_PAGE_MAX)));
        assert_eq!(asset_page(&json!({"limit": u64::MAX}), 2), (0, 2, ASSET_PAGE_MAX, None));
    }

    /// HR-4: `hk_getAssets` answers the whole registry's `count` with a page of entries whose
    /// conservation receipts equal the per-asset view's, pages chain to the end, and a caller
    /// past the one scan slot is told to retry. KILL: drop `try_acquire` from `get_assets`
    /// (the busy case), make `asset_json` fall back to `chain.asset_conservation` (every entry
    /// still agrees — the KILL for the one-pass view is hk-state's
    /// `hr4_asset_conservation_all_matches_the_per_asset_view`), or answer `count` as the
    /// page's length (the `{"limit": 2}` case: `count` must stay 3 — `gate-x1.sh` reads it).
    #[test]
    fn hr4_get_assets_pages_the_registry_and_holds_one_scan_slot() {
        let (chain, [a, _, _]) = fixture();
        let chain = Mutex::new(chain);
        let slots = Semaphore::new(1);
        let all = get_assets(&chain, &slots, &json!({}));
        let res = &all["result"];
        assert_eq!(res["count"], json!(3), "{all}");
        assert_eq!(res["total"], json!(3));
        assert_eq!(res["from"], json!(0));
        assert_eq!(res["limit"], json!(ASSET_PAGE_MAX));
        assert_eq!(res["next"], Value::Null);
        let entries = res["assets"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        {
            let st = chain.lock().unwrap();
            assert_eq!(res["fee_asset"], json!(hex::encode(st.fee_asset.0)));
            assert_eq!(entries.iter().map(id_of).collect::<Vec<_>>(), st.assets.keys().copied().collect::<Vec<_>>(), "registry order");
            for entry in entries {
                let (held, issued) = st.asset_conservation(&id_of(entry)).expect("registered");
                assert_eq!(entry["held"], json!(held.to_string()), "{entry}");
                assert_eq!(entry["circulating"], json!(issued.to_string()), "{entry}");
                assert_eq!(entry["conserved"], json!(true), "{entry}");
            }
            // asset A: balances 250 + 1,000 + 500 plus the channel's 50 of escrow = 1,800 minted
            assert_eq!(st.asset_conservation(&a), Some((1_800, 1_800)));
            assert_eq!(st.balance(&acct(1), &a), 250);
        }
        assert_eq!(slots.available_permits(), 1, "the slot comes back");
        // pages chain: 2 + 1, `count` the whole registry throughout
        let ids = |v: &Value| v["result"]["assets"].as_array().unwrap().iter().map(id_of).collect::<Vec<_>>();
        let p1 = get_assets(&chain, &slots, &json!({"limit": 2}));
        assert_eq!((ids(&p1).len(), p1["result"]["next"].clone(), p1["result"]["count"].clone(), p1["result"]["limit"].clone()), (2, json!(2), json!(3), json!(2)));
        let p2 = get_assets(&chain, &slots, &json!({"from": 2, "limit": 2}));
        assert_eq!((ids(&p2).len(), p2["result"]["next"].clone(), p2["result"]["from"].clone()), (1, Value::Null, json!(2)));
        let mut chained = ids(&p1);
        chained.extend(ids(&p2));
        assert_eq!(chained, ids(&all));
        // past the end: an empty page, the count unchanged, no next
        let p3 = get_assets(&chain, &slots, &json!({"from": 99}));
        assert_eq!((ids(&p3).len(), p3["result"]["count"].clone(), p3["result"]["next"].clone()), (0, json!(3), Value::Null));
        // the slot is held: told to retry — nothing locked, nothing answered
        let held = Semaphore::new(1);
        let permit = held.try_acquire().unwrap();
        let busy = get_assets(&chain, &held, &json!({}));
        assert_eq!(busy["error"], json!("busy: an asset registry scan is already in flight — retry in a moment"), "{busy}");
        drop(permit);
        assert_eq!(get_assets(&chain, &held, &json!({}))["result"]["count"], json!(3));
        assert_eq!(held.available_permits(), 1);
    }

    /// HR-9: `hk_getAccount` on an id with no account answers its balances — the ghost credit
    /// is discoverable — with `found: false`, `nonce: null`, `auth_commit: null`; an existing
    /// account keeps its shape. KILL: answer `{found: false}` alone for a missing account (the
    /// pre-v0.19.12 arm) and the ghost's `balances[]` is gone.
    #[test]
    fn hr9_get_account_shows_a_ghost_balance_without_an_account() {
        let (chain, [a, _, _]) = fixture();
        let chain = Mutex::new(chain);
        let ghost = get_account(&chain, &json!({"id": hex::encode(acct(GHOST).0)}));
        let res = &ghost["result"];
        assert_eq!(res["found"], json!(false), "{ghost}");
        assert_eq!(res["nonce"], Value::Null);
        assert_eq!(res["auth_commit"], Value::Null);
        let bal = res["balances"].as_array().unwrap();
        assert_eq!(bal.len(), 1, "{ghost}");
        assert_eq!(bal[0]["asset"], json!(hex::encode(ASSET.0)));
        assert_eq!(bal[0]["amount"], json!("5"));
        assert_eq!(bal[0]["symbol"], Value::Null, "an unregistered asset has no symbol");
        assert_eq!(bal[0]["frozen"], json!(false));
        // an existing account: the shape as before, every balance by asset
        let two = get_account(&chain, &json!({"id": hex::encode(acct(2).0)}));
        assert_eq!(two["result"]["found"], json!(true));
        assert_eq!(two["result"]["nonce"], json!(1));
        assert_eq!(two["result"]["auth_commit"].as_str().unwrap().len(), 64);
        let bal = two["result"]["balances"].as_array().unwrap();
        assert!(bal.iter().any(|e| e["asset"] == json!(hex::encode(a.0)) && e["amount"] == json!("1000") && e["symbol"] == json!("A")), "{two}");
        assert!(bal.iter().any(|e| e["asset"] == json!(hex::encode(ASSET.0)) && e["amount"] == json!("1000")), "{two}");
        // an id nobody ever credited: found false, no balances; a bad id: the error
        let none = get_account(&chain, &json!({"id": hex::encode([0xEE; 32])}));
        assert_eq!(none["result"]["found"], json!(false));
        assert!(none["result"]["balances"].as_array().unwrap().is_empty());
        assert_eq!(get_account(&chain, &json!({"id": "zz"}))["error"], json!("id must be 64-char hex"));
    }

    /// HR-5: `hk_getMandate` shows a node's holder AND its funder, for a root held by its
    /// funder, a child held by another account, and a root whose designated holder is not its
    /// funder — the shape the funder has no verb over. KILL: answer `funder` from the node's
    /// own `holder_key` instead of `root_funding` and the child's and the foreign root's
    /// `funder` assertions fail.
    #[test]
    fn hr5_get_mandate_shows_holder_and_funder_for_root_child_and_designated_holder() {
        let (chain, [a, _, _]) = fixture();
        let chain = Mutex::new(chain);
        let one = json!(hex::encode(acct(1).0));
        let root = get_mandate(&chain, &json!({"id": hex::encode(ROOT.0)}));
        let r = &root["result"];
        assert_eq!(r["found"], json!(true), "{root}");
        assert_eq!(r["id"], json!(hex::encode(ROOT.0)));
        assert_eq!(r["parent"], Value::Null);
        assert_eq!(r["root"], json!(hex::encode(ROOT.0)));
        assert_eq!(r["holder"], one);
        assert_eq!(r["funder"], one);
        assert_eq!(r["asset"], json!(hex::encode(a.0)));
        assert_eq!((r["rate_per_sec"].clone(), r["buffer_max"].clone(), r["per_tx_max"].clone()), (json!("0"), json!("1000"), json!("1000")));
        assert_eq!(r["buffer"], json!("950"), "the channel's escrow was drawn through the whole chain");
        assert_eq!((r["expiry"].clone(), r["tier"].clone(), r["revoked"].clone()), (json!(1_000_000), json!(1), json!(false)));
        assert!(r["last_accrual"].as_u64().is_some());
        // the child: held by account 2, funded by account 1 through its root
        let leaf = get_mandate(&chain, &json!({"id": hex::encode(LEAF.0)}));
        let l = &leaf["result"];
        assert_eq!(l["holder"], json!(hex::encode(acct(2).0)), "the designated holder");
        assert_eq!(l["funder"], one, "the root's funder pays");
        assert_eq!(l["parent"], json!(hex::encode(ROOT.0)));
        assert_eq!(l["root"], json!(hex::encode(ROOT.0)));
        assert_eq!(l["buffer"], json!("950"));
        // a root whose holder is not its funder: both named, so the funder can see what it signed
        let foreign = get_mandate(&chain, &json!({"id": hex::encode(ROOT_FOREIGN.0)}));
        let f = &foreign["result"];
        assert_eq!(f["holder"], json!(hex::encode(acct(3).0)));
        assert_eq!(f["funder"], one);
        assert_eq!(f["parent"], Value::Null);
        assert_eq!(f["buffer"], json!("1000"));
        // unknown and malformed ids
        assert_eq!(get_mandate(&chain, &json!({"id": hex::encode([0xEE; 32])}))["result"]["found"], json!(false));
        assert_eq!(get_mandate(&chain, &json!({}))["error"], json!("id must be 64-char hex"));
    }

    // ---- v0.19.12: block reads and transaction summaries ----

    /// A block store in a fresh temp dir holding `blocks` (height → txs) as `save_block` writes
    /// them, under a stand-in certificate; the disk floor set to 1, as restore would.
    fn store_with(tag: &str, blocks: &[(u64, Vec<SignedTx>)]) -> (std::path::PathBuf, crate::store::NodeStore) {
        let home = std::env::temp_dir().join(format!(
            "hk-block-reads-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let store = crate::store::NodeStore::open(&home).expect("store opens");
        for (height, txs) in blocks {
            let batch = Batch {
                parent_app_hash: [0x11; 32],
                txs: txs.clone(),
                rotations: vec![],
                agg_proof: vec![],
                set_changes: vec![],
            };
            store
                .save_block(&crate::store::StoredBlock {
                    height: *height,
                    value_bytes: batch.encode(),
                    certificate: crate::codec::RawCommitCertificate {
                        height: hk_consensus::HkHeight::new(*height),
                        round: malachitebft_app_channel::app::types::core::Round::ZERO,
                        value_id: hk_consensus::HkValueId::new([0xAB; 32]),
                        commit_signatures: vec![],
                    },
                    agg_valid: false,
                })
                .expect("block saved");
        }
        store.set_disk_min(1);
        (home, store)
    }

    /// The three block reads share `BLOCK_READ_SLOTS` permits, taken before a block is
    /// loaded: with both held each answers "busy — retry" (a free refusal still answers, and an
    /// unindexed txid needs no permit), and every call gives its permit back. `hk_getBlock`
    /// reports each tx's receipt under the txid it computed; `hk_getTx` gives the same
    /// summary and the bare receipt string. KILL: drop the `try_acquire` from any of the three
    /// (its busy assertion fails), or look a receipt up by another id (the receipt assertions).
    #[test]
    fn block_reads_share_a_slot_and_answer_busy_past_it() {
        let t0 = transfer(1, 0);
        let t1 = transfer(2, 0);
        let (home, store) = store_with("slots", &[(1, vec![t0.clone(), t1.clone()]), (2, vec![])]);
        let receipts = Mutex::new(crate::state::ReceiptLog::new(16));
        receipts.lock().unwrap().restore(vec![
            (txid(&t0), "ok: 1 event(s)".to_string()),
            (txid(&t1), "rejected: bad nonce".to_string()),
        ]);
        let tx_index = Mutex::new(std::collections::HashMap::from([(txid(&t1), (1u64, 1u32))]));
        let mut st = hk_state::State::default();
        st.height = 2;
        let chain = Mutex::new(st);
        let slots = Semaphore::new(BLOCK_READ_SLOTS);
        let busy = json!(format!("busy: {BLOCK_READ_SLOTS} block reads already in flight — retry in a moment"));
        let t1_hex = hex::encode(txid(&t1));
        {
            let _held = (slots.try_acquire().unwrap(), slots.try_acquire().unwrap());
            assert_eq!(get_block(Some(&store), &receipts, 0, &slots, &json!({"height": 1}))["error"], busy);
            assert_eq!(get_tx(Some(&store), &tx_index, &receipts, &slots, &json!({"txid": t1_hex}))["error"], busy);
            assert_eq!(get_blocks(Some(&store), &chain, 0, &slots, &json!({}), BLOCKS_READ_BUDGET)["error"], busy);
            // the free answers need no permit
            assert_eq!(
                get_block(Some(&store), &receipts, 0, &slots, &json!({}))["error"],
                json!("height (number) required")
            );
            assert_eq!(
                get_block(None, &receipts, 0, &slots, &json!({"height": 1}))["error"],
                json!("persistence disabled on this node (HK_NO_PERSIST)")
            );
            let unindexed = json!({"txid": hex::encode([0xEE; 32])});
            assert_eq!(get_tx(Some(&store), &tx_index, &receipts, &slots, &unindexed)["result"]["found"], json!(false));
        }
        assert_eq!(slots.available_permits(), BLOCK_READ_SLOTS);
        // a permit free: the block, every txid once, each receipt under its own txid
        let block = get_block(Some(&store), &receipts, 0, &slots, &json!({"height": 1}));
        let txs = block["result"]["txs"].as_array().unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(block["result"]["tx_count"], json!(2));
        assert_eq!(txs[0]["txid"], json!(hex::encode(txid(&t0))));
        assert_eq!(txs[1]["txid"], json!(t1_hex));
        assert_eq!(txs[0]["receipt"], json!({"found": true, "ok": true, "detail": "ok: 1 event(s)"}));
        assert_eq!(txs[1]["receipt"], json!({"found": true, "ok": false, "detail": "rejected: bad nonce"}));
        assert_eq!(get_block(Some(&store), &receipts, 0, &slots, &json!({"height": 9}))["result"]["found"], json!(false));
        // `hk_getTx`: the same summary (without the block's receipt key) and the bare receipt
        let one = get_tx(Some(&store), &tx_index, &receipts, &slots, &json!({"txid": t1_hex}));
        assert_eq!(one["result"]["summary"], tx_summary(&t1, &txid(&t1)));
        assert_eq!(one["result"]["receipt"], json!("rejected: bad nonce"));
        assert_eq!((one["result"]["height"].clone(), one["result"]["index"].clone()), (json!(1), json!(1)));
        // `hk_getBlocks`: newest first
        let page = get_blocks(Some(&store), &chain, 0, &slots, &json!({}), BLOCKS_READ_BUDGET);
        let heights: Vec<u64> =
            page["result"]["blocks"].as_array().unwrap().iter().map(|b| b["height"].as_u64().unwrap()).collect();
        assert_eq!(heights, vec![2, 1]);
        assert_eq!(slots.available_permits(), BLOCK_READ_SLOTS, "every call gave its permit back");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// `hk_getBlocks` stops loading once a call has loaded its byte budget and names where
    /// to continue (`truncated`, `next_before`); the follow-up call walks on from there with no
    /// gap and no repeat; a page inside the budget keeps the pre-v0.19.12 shape (no new key).
    /// KILL: drop the budget check (all three blocks load in the first call), or name the wrong
    /// cursor (the follow-up repeats or skips a height).
    #[test]
    fn get_blocks_stops_at_its_byte_budget_and_names_where_to_continue() {
        let blocks: Vec<(u64, Vec<SignedTx>)> = (1..=3u64).map(|h| (h, vec![transfer(1, h)])).collect();
        let (home, store) = store_with("budget", &blocks);
        let mut st = hk_state::State::default();
        st.height = 3;
        let chain = Mutex::new(st);
        let slots = Semaphore::new(BLOCK_READ_SLOTS);
        let heights = |v: &Value| -> Vec<u64> {
            v["result"]["blocks"].as_array().unwrap().iter().map(|b| b["height"].as_u64().unwrap()).collect()
        };
        let one_block = store.load_block(3).unwrap().unwrap().value_bytes.len();
        // a budget one block wide: the first load reaches it, the walk stops before the second
        let page = get_blocks(Some(&store), &chain, 0, &slots, &json!({"limit": 10}), one_block);
        assert_eq!(heights(&page), vec![3]);
        assert_eq!(page["result"]["truncated"], json!(true));
        assert_eq!(page["result"]["next_before"], json!(3));
        // the caller continues from the cursor and walks the rest
        let rest = get_blocks(Some(&store), &chain, 0, &slots, &json!({"limit": 10, "before": 3}), 10 * one_block);
        assert_eq!(heights(&rest), vec![2, 1]);
        assert!(rest["result"].get("truncated").is_none() && rest["result"].get("next_before").is_none());
        // a page inside the budget: the pre-v0.19.12 shape, key for key
        let full = get_blocks(Some(&store), &chain, 0, &slots, &json!({}), BLOCKS_READ_BUDGET);
        assert_eq!(heights(&full), vec![3, 2, 1]);
        let mut keys: Vec<&str> = full["result"].as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["blocks", "earliest", "latest"]);
        assert_eq!((full["result"]["earliest"].clone(), full["result"]["latest"].clone()), (json!(1), json!(3)));
        assert_eq!(slots.available_permits(), BLOCK_READ_SLOTS);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// `tx_summary` shows at most `SUMMARY_SYMBOL_SHOWN` bytes of a symbol and
    /// `SUMMARY_DESTINATION_SHOWN` of a destination, names the real length and `truncated: true`
    /// when it cut, cuts a symbol on a character boundary, and leaves every value inside the
    /// bounds — every value the chain accepts — byte for byte as before. KILL: drop either cut
    /// (the long symbol or destination comes back whole), or add the length keys always (the
    /// byte-identical assertions fail).
    #[test]
    fn tx_summary_cuts_long_fields_and_keeps_accepted_ones_byte_identical() {
        let id = [0x42; 32];
        let a = H256([0xA5; 32]);
        let frame = |payload: Tx| SignedTx {
            sender: acct(1),
            nonce: 7,
            payload,
            next_auth: H256([0; 32]),
            lamport_pk: vec![],
            sig: vec![],
        };
        // the summary as v0.19.11 built it
        let before = |stx: &SignedTx, kind: &str, fields: Value| {
            json!({
                "txid": hex::encode(id),
                "sender": hex::encode(stx.sender.0),
                "nonce": stx.nonce,
                "kind": kind,
                "fields": fields,
            })
        };
        let same = |got: Value, want: Value| {
            assert_eq!(serde_json::to_string(&got).unwrap(), serde_json::to_string(&want).unwrap());
        };
        // accepted values: byte for byte as before
        let reg = frame(Tx::AssetRegister {
            asset: a,
            symbol: "USDC.t".into(),
            decimals: 6,
            policy: AssetPolicy::from_flags("mf").unwrap(),
        });
        same(
            tx_summary(&reg, &id),
            before(&reg, "asset_register", json!({"asset": hex::encode(a.0), "symbol": "USDC.t", "decimals": 6, "policy": "mf"})),
        );
        let burn = frame(Tx::AssetBurn { asset: a, amount: 5, destination: vec![0x7e; 64] });
        same(
            tx_summary(&burn, &id),
            before(&burn, "asset_burn", json!({"asset": hex::encode(a.0), "amount": "5", "destination": hex::encode([0x7e; 64])})),
        );
        let pay = frame(Tx::Transfer { to: acct(2), asset: a, amount: 9 });
        same(
            tx_summary(&pay, &id),
            before(&pay, "transfer", json!({"to": hex::encode(acct(2).0), "asset": hex::encode(a.0), "amount": "9"})),
        );
        // at the bounds: whole, no new key
        let at = frame(Tx::AssetRegister {
            asset: a,
            symbol: "S".repeat(SUMMARY_SYMBOL_SHOWN),
            decimals: 0,
            policy: AssetPolicy::default(),
        });
        let f = tx_summary(&at, &id)["fields"].clone();
        assert_eq!(f["symbol"], json!("S".repeat(SUMMARY_SYMBOL_SHOWN)));
        assert!(f.get("symbol_len").is_none() && f.get("truncated").is_none(), "{f}");
        let at = frame(Tx::AssetBurn { asset: a, amount: 1, destination: vec![1; SUMMARY_DESTINATION_SHOWN] });
        let f = tx_summary(&at, &id)["fields"].clone();
        assert_eq!(f["destination"], json!(hex::encode([1u8; SUMMARY_DESTINATION_SHOWN])));
        assert!(f.get("destination_len").is_none() && f.get("truncated").is_none(), "{f}");
        // past them: cut, the real length beside it, `truncated`
        let big = "A".repeat(1024 * 1024);
        let reg = frame(Tx::AssetRegister { asset: a, symbol: big.clone(), decimals: 0, policy: AssetPolicy::default() });
        let f = tx_summary(&reg, &id)["fields"].clone();
        assert_eq!(f["symbol"], json!(&big[..SUMMARY_SYMBOL_SHOWN]));
        assert_eq!(f["symbol_len"], json!(big.len()));
        assert_eq!(f["truncated"], json!(true));
        // a cut never splits a character: a two-byte 'é' straddling the bound is left out whole
        let straddle = format!("{}\u{e9}tail", "B".repeat(SUMMARY_SYMBOL_SHOWN - 1));
        let reg = frame(Tx::AssetRegister { asset: a, symbol: straddle.clone(), decimals: 0, policy: AssetPolicy::default() });
        let f = tx_summary(&reg, &id)["fields"].clone();
        assert_eq!(f["symbol"], json!("B".repeat(SUMMARY_SYMBOL_SHOWN - 1)));
        assert_eq!(f["symbol_len"], json!(straddle.len()));
        let dest = vec![0xC3u8; 1000];
        let f = tx_summary(&frame(Tx::AssetBurn { asset: a, amount: 1, destination: dest.clone() }), &id)["fields"].clone();
        assert_eq!(f["destination"], json!(hex::encode(&dest[..SUMMARY_DESTINATION_SHOWN])));
        assert_eq!(f["destination_len"], json!(1000));
        assert_eq!(f["truncated"], json!(true));
        let over = frame(Tx::AssetBurn { asset: a, amount: 1, destination: vec![1; SUMMARY_DESTINATION_SHOWN + 1] });
        let f = tx_summary(&over, &id)["fields"].clone();
        assert_eq!(f["destination_len"], json!(SUMMARY_DESTINATION_SHOWN + 1));
        assert_eq!(f["truncated"], json!(true));
    }

    /// HR-4 review (v0.19.12): `hk_getAsset` runs its conservation scan under the `ASSET_SCAN`
    /// slot, like `hk_getAssets`: with the slot held it answers "busy — retry" (the missing-id
    /// refusal still answers, needing neither slot nor lock); free, it answers as before — the
    /// entry with its receipt, by id or by issuer + symbol, `found: false` for an unknown id —
    /// and gives the slot back. KILL: drop the `try_acquire` from `get_asset`.
    #[test]
    fn hr4_get_asset_holds_the_scan_slot() {
        let (chain, [a, _, _]) = fixture();
        let chain = Mutex::new(chain);
        let slots = Semaphore::new(1);
        let by_id = json!({"asset": hex::encode(a.0)});
        {
            let _in_flight = slots.try_acquire().unwrap();
            assert_eq!(
                get_asset(&chain, &slots, &by_id)["error"],
                json!("busy: an asset registry scan is already in flight — retry in a moment")
            );
            assert_eq!(
                get_asset(&chain, &slots, &json!({}))["error"],
                json!("asset (64-char hex) or issuer (64-char hex) + symbol required")
            );
        }
        let one = get_asset(&chain, &slots, &by_id);
        assert_eq!(one["result"]["found"], json!(true), "{one}");
        let (held, issued) = chain.lock().unwrap().asset_conservation(&a).expect("registered");
        assert_eq!(one["result"]["asset"]["held"], json!(held.to_string()));
        assert_eq!(one["result"]["asset"]["circulating"], json!(issued.to_string()));
        assert_eq!(one["result"]["asset"]["conserved"], json!(true));
        assert_eq!(one["result"]["asset"]["symbol"], json!("A"));
        // by issuer + symbol: the same entry
        assert_eq!(get_asset(&chain, &slots, &json!({"issuer": hex::encode(acct(1).0), "symbol": "A"})), one);
        let unknown = H256([0xEE; 32]);
        assert_eq!(
            get_asset(&chain, &slots, &json!({"asset": hex::encode(unknown.0)}))["result"],
            json!({"found": false, "asset_id": hex::encode(unknown.0)})
        );
        assert_eq!(slots.available_permits(), 1, "the slot comes back");
    }

    /// `admit_one` answers a refusal the tx's own bytes decide — a shield over the byte cap and
    /// a bad symbol here — while the chain lock is held elsewhere: the answers come, in the
    /// mempool's words, and nothing is indexed. An honest tx is then admitted under `txid`'s
    /// id, and its duplicate is refused with the same reason as before. KILL: take the locks
    /// before `hash_free_refusal` (the call waits on the held lock and the receive times out).
    #[test]
    fn admit_one_answers_a_refusal_by_the_txs_own_bytes_without_the_locks() {
        use crate::mempool::{AdmitError, MAX_TX_BYTES};
        let h = crate::state::SharedHandles::for_tests(mini_chain(1));
        // right-length envelopes (the lengths check passes); the signatures are never reached
        let mut oversize = sign_at(1, 0, transfer_payload(1));
        oversize.payload =
            Tx::MintToPool { asset: ASSET, value: 1, commitment: H256([6; 32]), proof: vec![0; MAX_TX_BYTES], stealth_ct: vec![] };
        let mut bad_symbol = sign_at(1, 0, transfer_payload(1));
        bad_symbol.payload =
            Tx::AssetRegister { asset: H256([3; 32]), symbol: "1BAD".into(), decimals: 6, policy: AssetPolicy::default() };
        let want = vec![
            Err(AdmitError::TxTooLarge { len: tx_encoded_len(&oversize) }.as_str()),
            Err(AdmitError::BadSymbol { len: 4 }.as_str()),
        ];
        let held = h.chain.lock().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        let worker = {
            let h = h.clone();
            let frames = vec![oversize, bad_symbol];
            std::thread::spawn(move || {
                for t in frames {
                    let _ = send.send(admit_one(&h, &t));
                }
            })
        };
        let wait = std::time::Duration::from_secs(10);
        let got: Vec<Result<[u8; 32], String>> = (0..2)
            .map(|_| recv.recv_timeout(wait).expect("answered without waiting for the chain lock"))
            .collect();
        drop(held);
        worker.join().unwrap();
        assert_eq!(got, want);
        assert_eq!(h.mempool.lock().unwrap().len(), 0);
        // an honest tx through the locked path: the id `txid` gives, then the duplicate's reason
        let good = transfer(1, 0);
        assert_eq!(admit_one(&h, &good), Ok(txid(&good)));
        assert_eq!(admit_one(&h, &good), Err(AdmitError::DuplicateTx.as_str()));
        assert_eq!(h.mempool.lock().unwrap().len(), 1);
    }

    /// v0.19.12: `hk_getAccountTxs` selects its page in one pass (`newest_rows`) and answers
    /// what a stable newest-first sort of the whole list cut to the limit gives, row for row: an
    /// index whose heights are out of insertion order (the background history pass appends old
    /// heights after live commits), ties at every height, every limit up to the cap. KILL: break
    /// the tie order in `newest_rows` (a tie across the page edge picks the later-indexed row), or
    /// rank by position instead of height (the history rows come first).
    #[test]
    fn account_txs_page_matches_the_full_stable_sort() {
        let me = acct(7);
        let mut rows: Vec<AcctRow> = Vec::new();
        let row = |n: usize, height: u64, kind: &'static str| {
            let mut t = [0u8; 32];
            t[..8].copy_from_slice(&(n as u64).to_le_bytes());
            (t, height, kind)
        };
        // live commits at heights 100..140, two rows each, then the history pass's 1..=30 —
        // with a third row at 139 and at 120 appended late, out of order
        for height in 100..140u64 {
            rows.push(row(rows.len(), height, "transfer"));
            rows.push(row(rows.len(), height, "shield"));
        }
        for height in 1..=30u64 {
            rows.push(row(rows.len(), height, "mandate_create"));
        }
        rows.push(row(rows.len(), 139, "asset_burn"));
        rows.push(row(rows.len(), 120, "asset_mint"));
        let index = Mutex::new(std::collections::HashMap::from([(me, rows.clone())]));
        // the reference: the whole list, stable-sorted newest first, then cut
        let reference = |limit: usize| -> Vec<Value> {
            let mut sorted: Vec<&AcctRow> = rows.iter().collect();
            sorted.sort_by(|a, b| b.1.cmp(&a.1));
            sorted
                .into_iter()
                .take(limit)
                .map(|(t, ht, kind)| json!({"txid": hex::encode(t), "height": ht, "kind": kind}))
                .collect()
        };
        let id = hex::encode(me.0);
        for limit in [0usize, 1, 2, 3, 4, 25, 80, 81, 82, 100, 112, 1_000] {
            let got = get_account_txs(&index, &json!({"id": id, "limit": limit}));
            assert_eq!(got["result"]["total"], json!(rows.len()), "limit {limit}");
            assert_eq!(got["result"]["txs"], json!(reference(limit.min(100))), "limit {limit}");
        }
        assert_eq!(get_account_txs(&index, &json!({"id": id}))["result"]["txs"], json!(reference(25)), "the default");
        let nobody = hex::encode([0xEE; 32]);
        assert_eq!(
            get_account_txs(&index, &json!({"id": nobody}))["result"],
            json!({"id": nobody, "total": 0, "txs": []})
        );
        assert_eq!(get_account_txs(&index, &json!({}))["error"], json!("id must be 64-char hex"));
    }

    /// v0.19.12: `hk_getMempool` answers from the txids the pool stored, with the
    /// response it always had — the whole pool's `count` and the first 100 txids in pool order,
    /// each the hash of its tx. KILL: answer from anything but the pool's own order or ids (the
    /// comparison with hashing the pool fails), or cut `txids` elsewhere than at 100.
    #[test]
    fn get_mempool_answers_from_the_stored_ids() {
        let mempool = Mutex::new(Mempool::new(1_024));
        // 120 frames from two senders through the restore path (no chain checks)
        let frames: Vec<SignedTx> = (0..120u64)
            .map(|n| SignedTx {
                sender: acct(1 + (n % 2) as u8),
                nonce: n,
                payload: Tx::Transfer { to: acct(9), asset: ASSET, amount: 1 },
                next_auth: H256([0; 32]),
                lamport_pk: vec![],
                sig: vec![],
            })
            .collect();
        assert_eq!(mempool.lock().unwrap().restore_unchecked(frames), (120, 0));
        let got = get_mempool(&mempool);
        // the reference: the txids of the pool's first 100 txs, in pool order
        let want: Vec<String> = mempool.lock().unwrap().iter().take(100).map(|t| hex::encode(txid(t))).collect();
        assert_eq!(got, json!({"result": {"count": 120, "txids": want}}));
        // a small pool: every id, in order
        let small = Mutex::new(Mempool::new(16));
        let one = transfer(1, 0);
        small.lock().unwrap().try_admit(one.clone(), &mini_chain(1)).unwrap();
        assert_eq!(get_mempool(&small), json!({"result": {"count": 1, "txids": [hex::encode(txid(&one))]}}));
        assert_eq!(get_mempool(&Mutex::new(Mempool::new(4))), json!({"result": {"count": 0, "txids": []}}));
    }
}

/// R17 (reported 2026-10-06): L-5 — the pool feed is paged under its lock and a page is a
/// slice of the feed; L-6 — the operator submits refuse for free before the SLH-DSA verify,
/// verify with no lock held, and answer "busy" past the verify slots. `SharedHandles` needs
/// a genesis and a signer (`HkApp::new`), so the handler bodies are driven here over the
/// handles they take; `dispatch`'s `params.cert` plumbing around them is unchanged and is
/// exercised by gate-h3 / gate-v1 / gate-g1 against a live devnet.
#[cfg(test)]
mod r17_tests {
    use super::*;
    use hk_consensus::rotation::RotationDomain;
    use hk_consensus::{Approval, HkPub, HkValidator, RootSecret, SetChangeBody};
    use tokio::sync::Semaphore;

    const CHAIN: &str = "hashkinetics-test";

    /// SLH-DSA operations allocate large fixed arrays — anything that reaches the verifier
    /// runs on the stack the node gives its workers (main.rs: 32 MiB).
    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new().stack_size(32 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    fn feed_of(tag: u8, n: u8) -> PoolFeed {
        (0..n).map(|i| (H256([tag ^ i; 32]), vec![tag, i, i, i, i])).collect()
    }

    fn accepted(v: &Value) -> Option<bool> {
        v.get("result")?.get("accepted")?.as_bool()
    }
    fn queued(v: &Value) -> Option<bool> {
        v.get("result")?.get("queued")?.as_bool()
    }
    fn reason(v: &Value) -> String {
        v.get("result").and_then(|r| r.get("reason")).and_then(|r| r.as_str()).unwrap_or("").to_string()
    }
    fn error(v: &Value) -> String {
        v.get("error").and_then(|e| e.as_str()).unwrap_or("").to_string()
    }

    #[test]
    fn l5_pool_pages_are_slices_of_the_feed_and_chain_to_the_end() {
        let chain = Mutex::new(hk_state::State::default());
        let legacy_feed = feed_of(0x10, 7);
        let asset = H256([0xaa; 32]);
        let asset_feed = feed_of(0x20, 5);
        let legacy = Mutex::new(legacy_feed.clone());
        let by_asset = Mutex::new(BTreeMap::from([(asset, asset_feed.clone())]));
        let notes = |params: &Value| {
            with_pool_feed(&chain, &legacy, &by_asset, params, |feed| page_of(feed, params, |(l, ct)| (*l, ct.clone())))
        };

        // legacy pool: a page is exactly feed[from..to], with the H3 cursor arithmetic
        let (p, asset_label) = notes(&json!({"limit": 3})).unwrap();
        assert_eq!(asset_label, None);
        assert_eq!((p.from, p.to, p.total, p.next), (0, 3, 7, Some(3)));
        assert_eq!(p.items, legacy_feed[0..3].to_vec());
        let (p, _) = notes(&json!({"from": 3, "limit": 3})).unwrap();
        assert_eq!((p.from, p.to, p.next), (3, 6, Some(6)));
        assert_eq!(p.items, legacy_feed[3..6].to_vec());
        let (p, _) = notes(&json!({"from": 6, "limit": 3})).unwrap();
        assert_eq!((p.from, p.to, p.next), (6, 7, None));
        assert_eq!(p.items, legacy_feed[6..7].to_vec());
        // past the end: an empty page, no next (a wallet whose cursor == total asks this)
        let (p, _) = notes(&json!({"from": 99})).unwrap();
        assert_eq!((p.from, p.to, p.total, p.next), (7, 7, 7, None));
        assert!(p.items.is_empty());
        // pages concatenate to the whole feed
        let (mut cursor, mut all) = (Some(0usize), Vec::new());
        while let Some(from) = cursor {
            let (p, _) = notes(&json!({"from": from, "limit": 2})).unwrap();
            all.extend(p.items);
            cursor = p.next;
        }
        assert_eq!(all, legacy_feed);

        // by-asset arm: its own feed, labelled; an asset without a pool is an empty feed
        let (p, asset_label) = notes(&json!({"asset": hex::encode(asset.0), "from": 2, "limit": 2})).unwrap();
        assert_eq!(asset_label, Some(hex::encode(asset.0)));
        assert_eq!((p.from, p.to, p.total, p.next), (2, 4, 5, Some(4)));
        assert_eq!(p.items, asset_feed[2..4].to_vec());
        let other = H256([0xbb; 32]);
        let (p, asset_label) = notes(&json!({"asset": hex::encode(other.0)})).unwrap();
        assert_eq!(asset_label, Some(hex::encode(other.0)));
        assert_eq!((p.from, p.to, p.total, p.next), (0, 0, 0, None));
        assert_eq!(notes(&json!({"asset": "zz"})).unwrap_err(), "asset must be 64-char hex");

        // the leaves-only copy hk_getPoolPath makes: every commitment, nothing else
        let (leaves, _) = with_pool_feed(&chain, &legacy, &by_asset, &json!({}), |feed| {
            feed.iter().map(|(l, _)| l.0).collect::<Vec<[u8; 32]>>()
        })
        .unwrap();
        assert_eq!(leaves, legacy_feed.iter().map(|(l, _)| l.0).collect::<Vec<_>>());
        // and the leaves page projects the same commitments
        let (p, _) = with_pool_feed(&chain, &legacy, &by_asset, &json!({"from": 1, "limit": 4}), |feed| {
            page_of(feed, &json!({"from": 1, "limit": 4}), |(l, _)| l.0)
        })
        .unwrap();
        assert_eq!(p.items, leaves[1..5].to_vec());
    }

    #[test]
    fn l5_pool_path_is_bounded_by_its_slots_and_folds_to_the_root() {
        // R17 review (2026-10-06): the full-feed leaf copy + O(n) tree build of
        // hk_getPoolPath hold one of POOL_PATH_SLOTS; past the bound the caller is told to
        // retry and the feed lock is never taken.
        let chain = Mutex::new(hk_state::State::default());
        let legacy_feed = feed_of(0x10, 5);
        let legacy = Mutex::new(legacy_feed.clone());
        let by_asset = Mutex::new(BTreeMap::new());
        let no_slots = Semaphore::new(0);
        let r = pool_path(&chain, &legacy, &by_asset, &no_slots, &json!({"index": 0}));
        assert!(error(&r).contains("busy: 2 pool-path builds"), "{r}");
        // a missing index is refused before a slot is needed
        let r = pool_path(&chain, &legacy, &by_asset, &no_slots, &json!({}));
        assert!(error(&r).contains("index (leaf index, integer) required"), "{r}");

        // with slots: the answer is `full_tree_path` over the bare leaves, shape unchanged,
        // and the slot comes back
        let slots = Semaphore::new(POOL_PATH_SLOTS);
        let leaves: Vec<[u8; 32]> = legacy_feed.iter().map(|(l, _)| l.0).collect();
        let (siblings, root) = hk_state::pool::full_tree_path(&leaves, 3);
        let r = pool_path(&chain, &legacy, &by_asset, &slots, &json!({"index": 3}));
        assert_eq!(r["result"]["index"], json!(3), "{r}");
        assert_eq!(r["result"]["commitment"], json!(hex::encode(leaves[3])));
        assert_eq!(r["result"]["root"], json!(hex::encode(root)));
        assert_eq!(r["result"]["total"], json!(5));
        assert_eq!(r["result"]["asset"], Value::Null);
        let got: Vec<String> =
            r["result"]["siblings"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
        assert_eq!(got, siblings.iter().map(hex::encode).collect::<Vec<_>>());
        assert_eq!(slots.available_permits(), POOL_PATH_SLOTS);
        // out of range: refused, and the slot still comes back
        let r = pool_path(&chain, &legacy, &by_asset, &slots, &json!({"index": 5}));
        assert!(error(&r).contains("out of range (pool has 5 commitments)"), "{r}");
        assert_eq!(slots.available_permits(), POOL_PATH_SLOTS);
        // an asset without a pool is an empty feed: every index is out of range
        let r = pool_path(&chain, &legacy, &by_asset, &slots, &json!({"asset": hex::encode([0xbb; 32]), "index": 0}));
        assert!(error(&r).contains("pool has 0 commitments"), "{r}");
        assert_eq!(slots.available_permits(), POOL_PATH_SLOTS);
    }

    /// A made-up operational key in the shape of a consensus key: the prefix every key from
    /// `generate_consensus` starts with, then `tag` up to the length. No tree stands behind
    /// it; the doors read a key's shape and nothing else of it.
    fn shaped_key(tag: u8) -> HkPub {
        let mut key = hk_crypto::hashsig::CONSENSUS_PK_PREFIX.to_vec();
        key.resize(hk_crypto::hashsig::CONSENSUS_PK_LEN, tag);
        HkPub(key)
    }

    fn one_seat(seed: u8, epoch: u64) -> (RootSecret, HkValidator) {
        let root = RootSecret::from_seed(&[seed; 32]);
        let mut v = HkValidator::new(root.public_bytes().to_vec(), shaped_key(seed), 1);
        v.epoch = epoch;
        (root, v)
    }

    fn garbage_rotation(root_pk: Vec<u8>, epoch: u64, sig_len: usize) -> RotationCert {
        RotationCert { root_pk, new_op_pk: shaped_key(7), epoch, valid_from_height: 0, root_sig: vec![0u8; sig_len] }
    }

    /// The v0.19.4 rule: a chain that never activates v2, judged at tip + 1 = 101.
    const V1_RULES: RotationRules<'static> = RotationRules { height: 101, chain_id: CHAIN, v2_from: u64::MAX };
    /// The devnet rule: v2 from genesis, judged at tip + 1.
    fn v2_rules(tip: u64) -> RotationRules<'static> {
        RotationRules::new(tip + 1, CHAIN, 0)
    }

    #[test]
    fn l6_rotation_free_refusals_come_before_the_verify_and_the_slot() {
        let (_, seat) = one_seat(1, 3);
        let root = seat.root_pk.clone();
        let validators = Mutex::new(HkValidatorSet::new([seat]));
        let queue = Mutex::new(Vec::new());
        // zero permits: anything that reaches the verifier answers "busy" — so every
        // refusal below provably happened before the slot (and the verify) was needed
        let no_slots = Semaphore::new(0);

        let r = submit_rotation(&validators, &queue, &no_slots, &V1_RULES, garbage_rotation(vec![9u8; ROOT_PK_LEN], 4, ROOT_SIG_LEN));
        assert_eq!(accepted(&r), Some(false));
        assert!(reason(&r).contains("no validator with that root identity"), "{r}");
        for stale in [0, 2, 3] {
            let r = submit_rotation(&validators, &queue, &no_slots, &V1_RULES, garbage_rotation(root.clone(), stale, ROOT_SIG_LEN));
            assert_eq!(accepted(&r), Some(false));
            assert!(reason(&r).contains("stale (cert epoch"), "{r}");
        }
        let r = submit_rotation(&validators, &queue, &no_slots, &V1_RULES, garbage_rotation(root.clone(), 4, 10));
        assert_eq!(accepted(&r), Some(false));
        assert!(reason(&r).contains("root_sig must be"), "{r}");
        assert!(queue.lock().unwrap().is_empty());

        // a well-shaped cert that passes every free check needs a slot: none → busy, nothing queued
        let r = submit_rotation(&validators, &queue, &no_slots, &V1_RULES, garbage_rotation(root.clone(), 4, ROOT_SIG_LEN));
        assert!(error(&r).contains("busy"), "{r}");
        assert!(queue.lock().unwrap().is_empty());

        // L-2: under v2 the valid_from_height window is a free refusal too — from the
        // future, or older than the horizon, never reaches the verifier. At the RPC the
        // rule sits at tip + 1 (the earliest block the cert can commit in), so the
        // activation it is judged against is tip + 2: naming that height is fine, one
        // past it is "from the future".
        let tip = 500_000u64;
        let mut future = garbage_rotation(root.clone(), 4, ROOT_SIG_LEN);
        future.valid_from_height = tip + 3;
        let r = submit_rotation(&validators, &queue, &no_slots, &v2_rules(tip), future);
        assert_eq!(accepted(&r), Some(false));
        assert!(reason(&r).contains("valid_from_height 500003 is past its activation height 500002"), "{r}");
        let mut edge = garbage_rotation(root.clone(), 4, ROOT_SIG_LEN);
        edge.valid_from_height = tip + 2;
        let r = submit_rotation(&validators, &queue, &no_slots, &v2_rules(tip), edge);
        assert!(error(&r).contains("busy"), "{r}"); // inside the window → the verify's turn
        let mut old = garbage_rotation(root.clone(), 4, ROOT_SIG_LEN);
        old.valid_from_height = tip + 1 - hk_consensus::rotation::ROTATION_FRESHNESS_HORIZON - 1;
        let r = submit_rotation(&validators, &queue, &no_slots, &v2_rules(tip), old);
        assert_eq!(accepted(&r), Some(false));
        assert!(reason(&r).contains("stale — valid_from_height"), "{r}");
        // the same values under the v1 rule are not read at all (v0.19.4 behaviour): busy
        let mut legacy = garbage_rotation(root.clone(), 4, ROOT_SIG_LEN);
        legacy.valid_from_height = tip + 2;
        let r = submit_rotation(&validators, &queue, &no_slots, &V1_RULES, legacy);
        assert!(error(&r).contains("busy"), "{r}");
        // inside the window it is the verify's turn: busy
        let mut fresh = garbage_rotation(root.clone(), 4, ROOT_SIG_LEN);
        fresh.valid_from_height = tip + 1;
        let r = submit_rotation(&validators, &queue, &no_slots, &v2_rules(tip), fresh);
        assert!(error(&r).contains("busy"), "{r}");
        assert!(queue.lock().unwrap().is_empty());

        // dedup precedes the verify: with a cert for this root at epoch 4 already queued, a
        // garbage epoch-4 copy is "already queued" — never verified, never a slot
        queue.lock().unwrap().push(garbage_rotation(root.clone(), 4, ROOT_SIG_LEN));
        let r = submit_rotation(&validators, &queue, &no_slots, &V1_RULES, garbage_rotation(root.clone(), 4, ROOT_SIG_LEN));
        assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(false)));
        assert_eq!(queue.lock().unwrap().len(), 1);
        // but a NEWER epoch is not a duplicate — it needs the slot
        let r = submit_rotation(&validators, &queue, &no_slots, &V1_RULES, garbage_rotation(root, 5, ROOT_SIG_LEN));
        assert!(error(&r).contains("busy"), "{r}");
        assert_eq!(queue.lock().unwrap().len(), 1);
    }

    #[test]
    fn l6_rotation_verify_runs_outside_the_lock_and_returns_its_slot() {
        on_big_stack(|| {
            let (root, seat) = one_seat(1, 3);
            let root_pk = seat.root_pk.clone();
            let validators = Mutex::new(HkValidatorSet::new([seat]));
            let queue = Mutex::new(Vec::new());
            let slots = Semaphore::new(CERT_VERIFY_SLOTS);

            // garbage signature of the right size: the verify runs, fails, the slot comes back
            let r = submit_rotation(&validators, &queue, &slots, &V1_RULES, garbage_rotation(root_pk.clone(), 4, ROOT_SIG_LEN));
            assert_eq!(accepted(&r), Some(false));
            assert!(reason(&r).contains("invalid or stale"), "{r}");
            assert!(queue.lock().unwrap().is_empty());
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);

            // a real cert: verified and queued once; a re-submit is "already queued"
            let c4 = RotationCert::issue(&root, RotationDomain::V1, "", shaped_key(4), 4, 0);
            let r = submit_rotation(&validators, &queue, &slots, &V1_RULES, c4.clone());
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(true)));
            assert_eq!(r["result"]["epoch"], json!(4));
            let r = submit_rotation(&validators, &queue, &slots, &V1_RULES, c4.clone());
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(false)));
            assert_eq!(queue.lock().unwrap().len(), 1);
            // a newer real cert retires the older queued copy
            let c5 = RotationCert::issue(&root, RotationDomain::V1, "", shaped_key(5), 5, 0);
            let r = submit_rotation(&validators, &queue, &slots, &V1_RULES, c5);
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(true)));
            {
                let q = queue.lock().unwrap();
                assert_eq!(q.len(), 1);
                assert_eq!(q[0].epoch, 5);
            }
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);
        });
    }

    #[test]
    fn l2_rotation_rpc_demands_v2_from_the_height_and_names_a_v1_cert() {
        on_big_stack(|| {
            let (root, seat) = one_seat(1, 3);
            let validators = Mutex::new(HkValidatorSet::new([seat]));
            let queue = Mutex::new(Vec::new());
            let slots = Semaphore::new(CERT_VERIFY_SLOTS);
            let tip = 1_000u64;

            // a v1 cert (a ≤ v0.19.4 issuer, or `issue-rotation` without the chain id) on a
            // chain past its v2 height: the verify ran (slot taken and returned), the reason
            // says v1 so the operator re-issues instead of suspecting a forgery
            let v1 = RotationCert::issue(&root, RotationDomain::V1, "", shaped_key(4), 4, tip + 1);
            let r = submit_rotation(&validators, &queue, &slots, &v2_rules(tip), v1.clone());
            assert_eq!(accepted(&r), Some(false));
            assert!(reason(&r).contains("signed under the v1 domain"), "{r}");
            assert!(reason(&r).contains("issue-rotation <HOME> 4 <TIP+1> hashkinetics-test"), "{r}");
            assert!(queue.lock().unwrap().is_empty());
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);

            // a v2 cert for ANOTHER chain: refused (the chain id is in the signed bytes)
            let elsewhere = RotationCert::issue(&root, RotationDomain::V2, "hashkinetics-1-deadbeef", shaped_key(4), 4, tip + 1);
            let r = submit_rotation(&validators, &queue, &slots, &v2_rules(tip), elsewhere);
            assert_eq!(accepted(&r), Some(false));
            assert!(reason(&r).contains("v2 domain, chain hashkinetics-test"), "{r}");
            assert!(queue.lock().unwrap().is_empty());

            // the same seat's v2 cert for this chain, issued at the tip: queued
            let v2 = RotationCert::issue_for(&root, CHAIN, 0, shaped_key(4), 4, tip + 1);
            let r = submit_rotation(&validators, &queue, &slots, &v2_rules(tip), v2.clone());
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(true)));
            assert_eq!(queue.lock().unwrap().len(), 1);
            // and the v1 copy is refused on a chain BEFORE its height only as "not v1" would
            // be — i.e. the v2 cert is refused there, the v1 one is what that chain takes
            let before = RotationRules::new(tip + 1, CHAIN, u64::MAX);
            let queue2 = Mutex::new(Vec::new());
            let r = submit_rotation(&validators, &queue2, &slots, &before, v2);
            assert_eq!(accepted(&r), Some(false));
            assert!(reason(&r).contains("invalid or stale (cert epoch 4, current 3)"), "{r}");
            let r = submit_rotation(&validators, &queue2, &slots, &before, v1);
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(true)));
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);
        });
    }

    fn admit_body(root_pk: Vec<u8>, key: u8, not_before: u64, not_after: u64) -> SetChangeBody {
        SetChangeBody {
            chain_id: CHAIN.into(),
            change: SetChange::Admit { root_pk, public_key: shaped_key(key), voting_power: 1 },
            not_before,
            not_after,
        }
    }

    fn garbage_approvals(seats: &[&HkValidator]) -> Vec<Approval> {
        seats.iter().map(|v| Approval { root_pk: v.root_pk.clone(), root_sig: vec![0u8; ROOT_SIG_LEN] }).collect()
    }

    #[test]
    fn l6_set_change_free_refusals_come_before_the_verify_and_the_slot() {
        let tip = 100u64;
        let (_, s1) = one_seat(1, 0);
        let (_, s2) = one_seat(2, 0);
        let (_, s3) = one_seat(3, 0);
        let validators = Mutex::new(HkValidatorSet::new([s1.clone(), s2.clone(), s3.clone()]));
        let queue = Mutex::new(Vec::new());
        let no_slots = Semaphore::new(0);
        let newcomer = RootSecret::from_seed(&[9u8; 32]).public_bytes().to_vec();
        let all3 = garbage_approvals(&[&s1, &s2, &s3]);
        let submit = |body: SetChangeBody, approvals: Vec<Approval>| {
            submit_set_change(&validators, &queue, &no_slots, CHAIN, tip, SetChangeCert { body, approvals })
        };
        let refuses = |body: SetChangeBody, approvals: Vec<Approval>, needle: &str| {
            let r = submit(body, approvals);
            assert_eq!(accepted(&r), Some(false), "{r}");
            assert!(reason(&r).contains(needle), "wanted {needle:?} in {r}");
        };

        // shape, chain id, window — none of them looks at the set
        refuses(admit_body(newcomer.clone(), 9, 150, 140), all3.clone(), "not_after < not_before");
        let mut wrong = admit_body(newcomer.clone(), 9, 101, 500);
        wrong.chain_id = "hashkinetics-1-deadbeef".into();
        refuses(wrong, all3.clone(), "for chain hashkinetics-1-deadbeef — this is hashkinetics-test");
        refuses(admit_body(newcomer.clone(), 9, 1, 99), all3.clone(), "window closed: not_after 99 < tip 100");
        refuses(
            admit_body(newcomer.clone(), 9, tip + SET_CHANGE_HORIZON + 1, u64::MAX),
            all3.clone(),
            "window too far ahead",
        );
        // approvals: present, well-sized, distinct, seated, > 2/3
        refuses(admit_body(newcomer.clone(), 9, 101, 500), vec![], "no approvals");
        refuses(
            admit_body(newcomer.clone(), 9, 101, 500),
            vec![Approval { root_pk: s1.root_pk.clone(), root_sig: vec![0u8; 5] }],
            "SLH-DSA-192s signature",
        );
        refuses(admit_body(newcomer.clone(), 9, 101, 500), garbage_approvals(&[&s1, &s1, &s2]), "duplicate approval");
        let (_, stranger) = one_seat(8, 0);
        refuses(admit_body(newcomer.clone(), 9, 101, 500), garbage_approvals(&[&s1, &s2, &stranger]), "not seated");
        refuses(admit_body(newcomer.clone(), 9, 101, 500), garbage_approvals(&[&s1, &s2]), "approving power 2 is not > 2/3 of 3");
        // the subject, as commit would judge it
        refuses(admit_body(s1.root_pk.clone(), 1, 101, 500), all3.clone(), "already applied — that root is seated");
        refuses(admit_body(newcomer.clone(), 1, 101, 500), all3.clone(), "operational key collides");
        let mut rm = admit_body(newcomer.clone(), 9, 101, 500);
        rm.change = SetChange::Remove { root_pk: newcomer.clone() };
        refuses(rm, all3.clone(), "already applied — that root is not seated");
        let mut sp = admit_body(newcomer.clone(), 9, 101, 500);
        sp.change = SetChange::SetPower { root_pk: newcomer.clone(), voting_power: 2 };
        refuses(sp, all3.clone(), "set-power for a root that is not seated");
        let mut same = admit_body(newcomer.clone(), 9, 101, 500);
        same.change = SetChange::SetPower { root_pk: s1.root_pk.clone(), voting_power: 1 };
        refuses(same, all3.clone(), "already applied — that seat already weighs 1");
        assert!(queue.lock().unwrap().is_empty());

        // every free check passes → a slot is needed: none → busy, nothing queued
        let good = admit_body(newcomer.clone(), 9, 101, 500);
        let r = submit(good.clone(), all3.clone());
        assert!(error(&r).contains("busy"), "{r}");
        assert!(queue.lock().unwrap().is_empty());

        // dedup precedes the verify: an identical body already queued → "already queued",
        // the garbage approvals are never verified and no slot is taken
        queue.lock().unwrap().push(SetChangeCert { body: good.clone(), approvals: all3.clone() });
        let r = submit(good, all3);
        assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(false)));
        assert_eq!(r["result"]["approvals"], json!(3));
        assert_eq!(r["result"]["window"], json!([101, 500]));
        assert_eq!(queue.lock().unwrap().len(), 1);
    }

    #[test]
    fn l6_set_change_verify_runs_outside_the_lock_and_returns_its_slot() {
        on_big_stack(|| {
            let tip = 10u64;
            let (root1, s1) = one_seat(1, 0);
            let validators = Mutex::new(HkValidatorSet::new([s1.clone()]));
            let queue = Mutex::new(Vec::new());
            let slots = Semaphore::new(CERT_VERIFY_SLOTS);
            let newcomer = RootSecret::from_seed(&[2u8; 32]).public_bytes().to_vec();
            let body = admit_body(newcomer, 2, tip + 1, tip + 400);

            // a garbage signature of the right size: the verify runs, fails, the slot comes back
            let r = submit_set_change(&validators, &queue, &slots, CHAIN, tip, SetChangeCert {
                body: body.clone(),
                approvals: garbage_approvals(&[&s1]),
            });
            assert_eq!(accepted(&r), Some(false));
            assert!(reason(&r).contains("invalid approval signature"), "{r}");
            assert!(queue.lock().unwrap().is_empty());
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);

            // a real 1-of-1 approval: verified and queued once; a re-submit is "already queued"
            let cert = SetChangeCert { body: body.clone(), approvals: vec![Approval::sign(&root1, &body)] };
            let r = submit_set_change(&validators, &queue, &slots, CHAIN, tip, cert.clone());
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(true)));
            assert_eq!(r["result"]["approvals"], json!(1));
            assert_eq!(r["result"]["window"], json!([11, 410]));
            let r = submit_set_change(&validators, &queue, &slots, CHAIN, tip, cert);
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(false)));
            assert_eq!(queue.lock().unwrap().len(), 1);
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);
        });
    }

    #[test]
    fn the_preflight_refuses_an_over_wide_window_after_the_horizon() {
        let max = hk_consensus::setchange::MAX_SET_CHANGE_WINDOW;
        let tip = 100u64;
        let (_, s1) = one_seat(1, 0);
        let (_, s2) = one_seat(2, 0);
        let (_, s3) = one_seat(3, 0);
        let set = HkValidatorSet::new([s1.clone(), s2.clone(), s3.clone()]);
        let newcomer = RootSecret::from_seed(&[9u8; 32]).public_bytes().to_vec();
        let all3 = garbage_approvals(&[&s1, &s2, &s3]);
        let cert_for = |not_before: u64, not_after: u64| SetChangeCert {
            body: admit_body(newcomer.clone(), 9, not_before, not_after),
            approvals: all3.clone(),
        };
        let preflight = |not_before: u64, not_after: u64| {
            set_change_preflight(&set, &[], CHAIN, tip, &cert_for(not_before, not_after))
        };

        // one block over the maximum, open and inside the horizon: declined, and the text
        // names the width, both ends and the way to give approvers longer
        let e = preflight(101, 101 + max + 1).err().expect("one block over the maximum is declined");
        assert!(e.contains("the window is 20001 blocks wide (not_before 101, not_after 20102)"), "{e}");
        assert!(e.contains("the most is 20000"), "{e}");
        assert!(e.contains("choose a later --not-before, not a wider window"), "{e}");
        let e = preflight(0, u64::MAX).err().expect("the widest window is declined");
        assert!(e.contains(&format!("the window is {} blocks wide", u64::MAX)), "{e}");

        // the maximum itself, the runbook's recipe, and a window that opens 60,000 blocks
        // ahead and is 5,000 wide pass every free check
        assert!(matches!(preflight(101, 101 + max), Ok(Preflight::Verify)));
        assert!(matches!(preflight(tip + 50, tip + 5_000), Ok(Preflight::Verify)));
        assert!(matches!(preflight(tip + 60_000, tip + 65_000), Ok(Preflight::Verify)));

        // the checks against the tip answer first: a window past the horizon keeps that reason
        let e = preflight(tip + SET_CHANGE_HORIZON + 1, u64::MAX).err().expect("past the horizon");
        assert!(e.contains("window too far ahead"), "{e}");
        assert!(!e.contains("blocks wide"), "{e}");

        // through the door the width is a free refusal: no verify slot is asked for, and
        // nothing is queued
        let validators = Mutex::new(set.clone());
        let queue = Mutex::new(Vec::new());
        let no_slots = Semaphore::new(0);
        let r = submit_set_change(&validators, &queue, &no_slots, CHAIN, tip, cert_for(101, 101 + max + 1));
        assert_eq!(accepted(&r), Some(false), "{r}");
        assert!(reason(&r).contains("the window is 20001 blocks wide"), "{r}");
        let r = submit_set_change(&validators, &queue, &no_slots, CHAIN, tip, cert_for(101, 101 + max));
        assert!(error(&r).contains("busy"), "{r}");
        assert!(queue.lock().unwrap().is_empty());
    }

    #[test]
    fn the_door_queues_a_well_signed_certificate_only_inside_the_maximum_window_width() {
        on_big_stack(|| {
            let max = hk_consensus::setchange::MAX_SET_CHANGE_WINDOW;
            let tip = 10u64;
            let (root1, s1) = one_seat(1, 0);
            let validators = Mutex::new(HkValidatorSet::new([s1.clone()]));
            let queue = Mutex::new(Vec::new());
            let slots = Semaphore::new(CERT_VERIFY_SLOTS);
            let newcomer = RootSecret::from_seed(&[2u8; 32]).public_bytes().to_vec();

            // a real 1-of-1 approval over a window one block over the maximum: the signatures
            // hold (the acceptance check that commit runs takes it), the door does not queue it
            let wide = admit_body(newcomer.clone(), 2, tip + 1, tip + 1 + max + 1);
            let cert = SetChangeCert { body: wide.clone(), approvals: vec![Approval::sign(&root1, &wide)] };
            let set = validators.lock().unwrap().clone();
            assert!(cert.verify_against(&set, CHAIN).is_ok());
            let r = submit_set_change(&validators, &queue, &slots, CHAIN, tip, cert.clone());
            assert_eq!(accepted(&r), Some(false), "{r}");
            assert!(reason(&r).contains("the window is 20001 blocks wide"), "{r}");
            assert!(queue.lock().unwrap().is_empty());
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);
            // the same free checks run once more under the queue lock, after the signatures:
            // asked there, with the queue as it stands, the answer is the same
            let again = set_change_preflight(&set, &queue.lock().unwrap(), CHAIN, tip, &cert);
            assert!(again.err().expect("declined after the signatures too").contains("blocks wide"));

            // a window that opens 60,000 blocks ahead and is 5,000 wide: verified and queued
            let later = admit_body(newcomer, 2, tip + 60_000, tip + 65_000);
            let cert = SetChangeCert { body: later.clone(), approvals: vec![Approval::sign(&root1, &later)] };
            let r = submit_set_change(&validators, &queue, &slots, CHAIN, tip, cert);
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(true)), "{r}");
            assert_eq!(r["result"]["window"], json!([tip + 60_000, tip + 65_000]));
            assert_eq!(queue.lock().unwrap().len(), 1);
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);
        });
    }

    /// The first key epoch the rotation door does not take.
    const EPOCH_BOUND: u64 = crate::state::ROTATION_DOOR_EPOCH_BOUND;

    /// Keys without the shape of a consensus key: one byte, one byte longer than a consensus
    /// key under its prefix, and the length of one under another prefix.
    fn unshaped_keys() -> Vec<HkPub> {
        let mut longer = shaped_key(7).0;
        longer.push(7);
        vec![HkPub(vec![7u8]), HkPub(longer), HkPub(vec![7u8; hk_crypto::hashsig::CONSENSUS_PK_LEN])]
    }

    /// The kit genesis of testnet-1, as the repository holds it.
    const KIT_GENESIS: &str = include_str!("../../../../networks/testnet-1/genesis.json");

    /// Every validator key of the testnet-1 genesis has the shape the doors ask for, and an
    /// admit of each passes the key rule of the set-change door: the shape constant fits the
    /// keys the public network was started with.
    /// Caught mutant: change a byte of `CONSENSUS_PK_PREFIX` or `CONSENSUS_PK_LEN`.
    #[test]
    fn every_validator_key_of_the_testnet_1_genesis_has_the_shape_of_a_consensus_key() {
        let genesis: Value = serde_json::from_str(KIT_GENESIS).expect("the kit genesis is JSON");
        let validators = genesis["validators"].as_array().expect("the kit genesis lists its validators");
        assert_eq!(validators.len(), 4, "testnet-1 started with four seats");
        for (i, v) in validators.iter().enumerate() {
            let key: Vec<u8> =
                serde_json::from_value(v["public_key"].clone()).expect("a validator key is an array of bytes");
            assert!(hk_crypto::hashsig::is_consensus_public_key(&key), "genesis validator #{i}");
            let root_pk: Vec<u8> =
                serde_json::from_value(v["root_pk"].clone()).expect("a root key is an array of bytes");
            let admit = SetChange::Admit { root_pk, public_key: HkPub(key), voting_power: 1 };
            assert_eq!(admit_key_verdict(&admit), Ok(()), "genesis validator #{i}");
        }
    }

    /// The rotation door's free checks take a certificate at any epoch above the seat's and
    /// below the bound, also far above the seat's epoch: a seat at epoch 0 (a root as it
    /// stands after it was admitted, also when it was seated before and its earlier epochs
    /// are used) passes with a certificate at a high epoch. At the bound and above, the
    /// highest epoch included, the door declines, and the text sends the operator to an
    /// epoch above every one the seat has used. A key that is empty, one byte, one byte too
    /// long or of the right length under another prefix is declined. All of it comes before a
    /// verify slot is asked for.
    /// Caught mutant: take `rotation_door_verdict` out of `rotation_preflight`; bound the epoch
    /// by a distance from the seat's epoch (the high epochs are declined); compare with `>`
    /// (the bound itself passes); ask the key's length alone or its prefix alone.
    #[test]
    fn the_rotation_door_takes_a_certificate_only_below_the_epoch_bound_and_with_a_consensus_key() {
        let (_, rotated) = one_seat(1, 3);
        let (_, at_zero) = one_seat(2, 0);
        let set = HkValidatorSet::new([rotated.clone(), at_zero.clone()]);
        let cert = |root_pk: &[u8], key: HkPub, epoch: u64| RotationCert {
            root_pk: root_pk.to_vec(),
            new_op_pk: key,
            epoch,
            valid_from_height: 0,
            root_sig: vec![0u8; ROOT_SIG_LEN],
        };
        let verdict = |c: &RotationCert| rotation_preflight(&set, &[], &V1_RULES, c);

        // in shape and below the bound: every free check passes, whatever the distance
        for seat in [&rotated, &at_zero] {
            for epoch in [seat.epoch + 1, seat.epoch + 16, seat.epoch + 17, 1_000_000, EPOCH_BOUND - 1] {
                assert!(
                    matches!(verdict(&cert(&seat.root_pk, shaped_key(9), epoch)), Ok(Preflight::Verify)),
                    "seat at epoch {}, certificate at epoch {epoch}",
                    seat.epoch
                );
            }
        }
        // at the bound and above: declined, and the text names no epoch below the seat's used ones
        assert_eq!(EPOCH_BOUND, 1u64 << 32);
        for epoch in [EPOCH_BOUND, EPOCH_BOUND + 1, u64::MAX] {
            let e = verdict(&cert(&at_zero.root_pk, shaped_key(9), epoch)).err().expect("declined at the bound");
            assert!(e.contains(&format!("epoch {epoch} is not below {EPOCH_BOUND}")), "{e}");
            assert!(e.contains("above every epoch the seat's home has used"), "{e}");
        }
        // a key out of shape: declined, with its length
        for key in unshaped_keys().into_iter().chain([HkPub(vec![])]) {
            let len = key.0.len();
            let e = verdict(&cert(&at_zero.root_pk, key, 1)).err().expect("declined for its key");
            assert!(e.contains("new_op_pk is not a consensus key"), "{e}");
            assert!(e.contains(&format!("got {len} bytes")), "{e}");
            assert!(e.contains("hk-node issue-rotation"), "{e}");
        }

        // through the door with no verify slot: the two refusals are free, a certificate
        // that passes them asks for a slot, and nothing is queued
        let validators = Mutex::new(set.clone());
        let queue = Mutex::new(Vec::new());
        let no_slots = Semaphore::new(0);
        let submit = |c: RotationCert| submit_rotation(&validators, &queue, &no_slots, &V1_RULES, c);
        let r = submit(cert(&at_zero.root_pk, shaped_key(9), EPOCH_BOUND));
        assert_eq!(accepted(&r), Some(false), "{r}");
        assert!(reason(&r).contains("is not below"), "{r}");
        let r = submit(cert(&at_zero.root_pk, HkPub(vec![7u8; hk_crypto::hashsig::CONSENSUS_PK_LEN]), 1));
        assert_eq!(accepted(&r), Some(false), "{r}");
        assert!(reason(&r).contains("not a consensus key"), "{r}");
        let r = submit(cert(&at_zero.root_pk, shaped_key(9), EPOCH_BOUND - 1));
        assert!(error(&r).contains("busy"), "{r}");
        assert!(queue.lock().unwrap().is_empty());
    }

    /// With real signatures: a seat at epoch 0 rotates through the door to a high epoch with
    /// a key as a node generates it, and the certificate is queued. A well-signed certificate
    /// with a key out of shape, and one at the highest epoch, are taken by `apply_rotation`
    /// (the check a block's certificates are judged by) and declined by the door: the door
    /// rule decides what this node queues, never what a block may carry.
    /// Caught mutant: put the door rule into `apply_rotation` (its two `is_ok` fail); decline a
    /// generated key (the first submit is refused).
    #[test]
    fn the_rotation_door_queues_a_generated_key_at_a_high_epoch_and_is_no_rule_of_apply_rotation() {
        on_big_stack(|| {
            let (root, at_zero) = one_seat(2, 0);
            let validators = Mutex::new(HkValidatorSet::new([at_zero]));
            let queue = Mutex::new(Vec::new());
            let slots = Semaphore::new(CERT_VERIFY_SLOTS);

            let generated = hk_consensus::HkPriv::from_seed([0x71u8; 32]).public();
            assert!(hk_crypto::hashsig::is_consensus_public_key(&generated.0));
            let high = RotationCert::issue(&root, RotationDomain::V1, "", generated, EPOCH_BOUND - 1, 0);
            let r = submit_rotation(&validators, &queue, &slots, &V1_RULES, high);
            assert_eq!((accepted(&r), queued(&r)), (Some(true), Some(true)), "{r}");
            assert_eq!(r["result"]["epoch"], json!(EPOCH_BOUND - 1));
            queue.lock().unwrap().clear();

            let set = validators.lock().unwrap().clone();
            let odd_key = HkPub(vec![7u8; hk_crypto::hashsig::CONSENSUS_PK_LEN]);
            let odd = RotationCert::issue(&root, RotationDomain::V1, "", odd_key, 1, 0);
            assert!(set.apply_rotation(&odd, &V1_RULES).is_ok(), "apply_rotation reads no key shape");
            let r = submit_rotation(&validators, &queue, &slots, &V1_RULES, odd);
            assert_eq!(accepted(&r), Some(false), "{r}");
            assert!(reason(&r).contains("not a consensus key"), "{r}");

            let top = RotationCert::issue(&root, RotationDomain::V1, "", shaped_key(9), u64::MAX, 0);
            assert!(set.apply_rotation(&top, &V1_RULES).is_ok(), "apply_rotation has no epoch bound");
            let r = submit_rotation(&validators, &queue, &slots, &V1_RULES, top);
            assert_eq!(accepted(&r), Some(false), "{r}");
            assert!(reason(&r).contains("is not below"), "{r}");

            assert!(queue.lock().unwrap().is_empty());
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);
        });
    }

    /// The set-change door takes an admit only when its operational key has the shape of a
    /// consensus key. A key of one byte, one byte too long, or of the right length under
    /// another prefix is declined before a verify slot is asked for, and the text says which
    /// file to take; the body's own shape check, which commit runs, takes each of them. A
    /// removal and a change of power name no key and pass.
    /// Caught mutant: take `admit_key_verdict` out of `set_change_preflight`; put the key rule
    /// into `check_shape` (its `is_ok` fails).
    #[test]
    fn the_set_change_door_takes_an_admit_only_with_a_consensus_key() {
        let tip = 100u64;
        let (_, s1) = one_seat(1, 0);
        let (_, s2) = one_seat(2, 0);
        let (_, s3) = one_seat(3, 0);
        let set = HkValidatorSet::new([s1.clone(), s2.clone(), s3.clone()]);
        let newcomer = RootSecret::from_seed(&[9u8; 32]).public_bytes().to_vec();
        let all3 = garbage_approvals(&[&s1, &s2, &s3]);
        let with_change = |change: SetChange| {
            let mut body = admit_body(newcomer.clone(), 9, 101, 500);
            body.change = change;
            SetChangeCert { body, approvals: all3.clone() }
        };
        let admit = |key: HkPub| {
            with_change(SetChange::Admit { root_pk: newcomer.clone(), public_key: key, voting_power: 1 })
        };
        let preflight = |cert: &SetChangeCert| set_change_preflight(&set, &[], CHAIN, tip, cert);

        assert!(matches!(preflight(&admit(shaped_key(9))), Ok(Preflight::Verify)));
        for key in unshaped_keys() {
            let len = key.0.len();
            let cert = admit(key);
            assert!(cert.body.check_shape().is_ok(), "the body's shape check has no key rule ({len} bytes)");
            let e = preflight(&cert).err().expect("declined for its key");
            assert!(e.contains("the operational key of this admit is not a consensus key"), "{e}");
            assert!(e.contains(&format!("got {len} bytes")), "{e}");
            assert!(e.contains("validator.json"), "{e}");
        }
        let remove = with_change(SetChange::Remove { root_pk: s1.root_pk.clone() });
        assert!(matches!(preflight(&remove), Ok(Preflight::Verify)));
        let set_power = with_change(SetChange::SetPower { root_pk: s1.root_pk.clone(), voting_power: 2 });
        assert!(matches!(preflight(&set_power), Ok(Preflight::Verify)));

        // through the door with no verify slot: the key rule is a free refusal
        let validators = Mutex::new(set.clone());
        let queue = Mutex::new(Vec::new());
        let no_slots = Semaphore::new(0);
        let odd_key = HkPub(vec![9u8; hk_crypto::hashsig::CONSENSUS_PK_LEN]);
        let r = submit_set_change(&validators, &queue, &no_slots, CHAIN, tip, admit(odd_key));
        assert_eq!(accepted(&r), Some(false), "{r}");
        assert!(reason(&r).contains("not a consensus key"), "{r}");
        let r = submit_set_change(&validators, &queue, &no_slots, CHAIN, tip, admit(shaped_key(9)));
        assert!(error(&r).contains("busy"), "{r}");
        assert!(queue.lock().unwrap().is_empty());
    }

    /// With a real approval: an admit whose key is out of shape is taken by the check a
    /// block's certificates are judged by (`apply_set_change` seats the newcomer) and declined
    /// by the door, so the key rule decides what this node queues, never what a block may
    /// carry.
    /// Caught mutant: put the key rule into `check_shape` or `verify_against`.
    #[test]
    fn the_admit_key_rule_is_the_doors_and_no_rule_of_apply_set_change() {
        on_big_stack(|| {
            let tip = 10u64;
            let (root1, s1) = one_seat(1, 0);
            let set = HkValidatorSet::new([s1]);
            let validators = Mutex::new(set.clone());
            let queue = Mutex::new(Vec::new());
            let slots = Semaphore::new(CERT_VERIFY_SLOTS);
            let newcomer = RootSecret::from_seed(&[2u8; 32]).public_bytes().to_vec();
            let mut body = admit_body(newcomer.clone(), 2, tip + 1, tip + 400);
            body.change = SetChange::Admit {
                root_pk: newcomer,
                public_key: HkPub(vec![2u8; hk_crypto::hashsig::CONSENSUS_PK_LEN]),
                voting_power: 1,
            };
            let cert = SetChangeCert { body: body.clone(), approvals: vec![Approval::sign(&root1, &body)] };

            let seated = hk_consensus::apply_set_change(&set, &cert, tip + 1, CHAIN);
            assert!(matches!(seated, Ok(Some(ref new_set)) if new_set.len() == 2), "the certificate applies");
            let r = submit_set_change(&validators, &queue, &slots, CHAIN, tip, cert);
            assert_eq!(accepted(&r), Some(false), "{r}");
            assert!(reason(&r).contains("not a consensus key"), "{r}");
            assert!(queue.lock().unwrap().is_empty());
            assert_eq!(slots.available_permits(), CERT_VERIFY_SLOTS);
        });
    }
}

/// HR-1 (mr-hrydarie, reported 2026-11-04, confirmed 2026-11-08): `hk_submitBundle` queued a
/// bundle for the proposer after a shape check only — no envelope, sender, nonce, anchor or
/// nullifier check, no bound on the aggregate bytes but the 8 MiB body cap — and the commit
/// prune evicted a victim's pending tx on a refused bundle tx's (sender, nonce) (that half is
/// mempool.rs `hr1_a_refused_twin_does_not_evict_the_victims_pending_tx` and state.rs
/// `hr1_tests`). `submit_bundle` is driven here over the handles it takes, as `r17_tests`
/// drives the operator submits, and `dispatch` itself over `SharedHandles::for_tests`. The
/// chain and the signers are the shared fixture (`mempool::test_fixtures`): genesis accounts
/// behind real L-ratchet commitments, funded, the genesis pool's first anchor as the recent
/// anchor, `demo::Wallet` (the faucet's and the CLI's signer) signing at any ratchet position.
/// A zero-permit `Semaphore` stands for "an admission is in flight": a refusal that still comes
/// back through it provably happened before the slot.
#[cfg(test)]
mod hr1_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;
    use crate::mempool::AdmitError;
    use tokio::sync::Semaphore;

    type Queue = Mutex<Vec<(Vec<SignedTx>, Vec<u8>)>>;

    /// The report's frame: no key, no signature, an arbitrary sender at nonce 0, empty fields.
    fn keyless_frame(i: usize) -> SignedTx {
        let mut nf = [0u8; 32];
        nf[..8].copy_from_slice(&(i as u64).to_le_bytes());
        SignedTx {
            sender: H256([0xAB; 32]),
            nonce: 0,
            payload: Tx::ShieldedSpend {
                anchor: H256([0; 32]),
                nullifier: H256(nf),
                out_commitment: H256([0; 32]),
                out2_commitment: H256([0; 32]),
                fee: 0,
                credit: None,
                mandate: None,
                proof: vec![],
                stealth_ct: vec![],
                stealth_ct2: vec![],
            },
            next_auth: H256([0; 32]),
            lamport_pk: vec![],
            sig: vec![],
        }
    }
    /// A stand-in aggregate: the door reads its length and its identity only (verifying it at
    /// submit is not in this release).
    fn agg(tag: u8) -> Vec<u8> {
        vec![tag; 64]
    }
    fn params(txs: &[SignedTx], agg: &[u8]) -> Value {
        json!({"txs": serde_json::to_value(txs).unwrap(), "agg_proof": hex::encode(agg)})
    }
    fn submit(open: bool, chain: &Mutex<hk_state::State>, q: &Queue, slots: &Semaphore, txs: &[SignedTx], agg: &[u8]) -> Value {
        submit_bundle(&params(txs, agg), open, chain, q, slots)
    }
    fn error(v: &Value) -> String {
        v.get("error").and_then(|e| e.as_str()).unwrap_or("").to_string()
    }
    fn accepted(v: &Value) -> bool {
        v["result"]["accepted"] == json!(true)
    }
    fn would_not_apply(i: usize, e: AdmitError) -> String {
        format!("bad txs: tx {i} would not apply: {}", e.as_str())
    }
    fn ids(txs: &[SignedTx]) -> Vec<String> {
        txs.iter().map(|t| hex::encode(txid(t))).collect()
    }
    fn agg_too_large_msg(bytes: usize) -> String {
        format!("bad agg_proof: {bytes} bytes (max {MAX_BUNDLE_AGG_BYTES} — an aggregate STARK is ~1,242 KB)")
    }
    const CLOSED: &str = "hk_submitBundle is closed on this node (hk_rpc.accept_bundles = false): there is no aggregator role yet — a devnet opens it with accept_bundles = true or HK_RPC_ACCEPT_BUNDLES=1";
    const E3: &str = "a proof-less pool tx can only be covered by a bundle's aggregate — submit it through hk_submitBundle";

    /// Kill: drop the `open` check from `submit_bundle` (or default `accept_bundles` to true)
    /// and a networked seat queues any stranger's bundle for its next block again.
    #[test]
    fn hr1_the_bundle_door_is_closed_by_default() {
        // the default the door reads from config.toml (handles() sets the same false)
        assert!(!crate::config::HkRpcConfig::default().accept_bundles);
        let chain = Mutex::new(mini_chain(1));
        let q: Queue = Mutex::new(Vec::new());
        let bundle = demo_bundle(&chain.lock().unwrap(), 1, 0x10);
        // zero permits and garbage params alike: the closed door answers before the parse,
        // before every check and before the slot — a closed door costs nothing
        let no_slots = Semaphore::new(0);
        for p in [params(&bundle, &agg(1)), json!({}), json!({"txs": "garbage", "agg_proof": "zz"}), Value::Null] {
            let r = submit_bundle(&p, false, &chain, &q, &no_slots);
            assert_eq!(error(&r), CLOSED, "{r}");
        }
        assert!(q.lock().unwrap().is_empty());
        // the same bundle through the open door, with a slot: queued — the switch is the door
        let r = submit(true, &chain, &q, &Semaphore::new(1), &bundle, &agg(1));
        assert!(accepted(&r), "{r}");
        assert_eq!(q.lock().unwrap().len(), 1);
    }

    /// Caught mutant: drop `bundle_door(h, ..)` from the `hk_submitBundle` arm of `dispatch` (pass an
    /// open door) and (a) fails — a networked seat's door is open; drop the env-var half of
    /// `bundle_door` and (c) fails; dry-run on `h.mempool` instead of a scratch pool and the
    /// live-pool assertion in (b) fails. ONE test drives `dispatch` for this method:
    /// HK_RPC_ACCEPT_BUNDLES is process-global, so a second test setting it would race this one.
    #[test]
    #[allow(non_snake_case)]
    fn hr1_dispatch_hk_submitBundle_follows_the_switch_and_never_touches_the_live_pool() {
        // this test owns HK_RPC_ACCEPT_BUNDLES for the process: a shell that exports it (the
        // devnet convenience) must not turn (a) into a failure unrelated to the code
        std::env::remove_var("HK_RPC_ACCEPT_BUNDLES");
        let mut h = SharedHandles::for_tests(mini_chain(3));
        let bundle = demo_bundle(&h.chain.lock().unwrap(), 1, 0x10);
        let second = demo_bundle(&h.chain.lock().unwrap(), 2, 0x60);
        let third = demo_bundle(&h.chain.lock().unwrap(), 3, 0x70);
        let a = anchor(&h.chain.lock().unwrap());
        // (a) the default handles: closed, before the params are read
        assert!(!h.accept_bundles);
        for p in [params(&bundle, &agg(1)), json!({}), Value::Null] {
            let r = dispatch("hk_submitBundle", &p, &h);
            assert_eq!(error(&r), CLOSED, "{r}");
        }
        assert!(h.bundles.lock().unwrap().is_empty());
        // (b) the operator's switch: a demo-shaped bundle queues; the LIVE mempool saw nothing;
        // the slot came back
        h.accept_bundles = true;
        let r = dispatch("hk_submitBundle", &params(&bundle, &agg(1)), &h);
        assert!(accepted(&r), "{r}");
        assert_eq!(r["result"]["txids"], json!(ids(&bundle)));
        assert_eq!(h.bundles.lock().unwrap().len(), 1);
        assert_eq!(h.mempool.lock().unwrap().len(), 0, "nothing from a bundle enters the live pool");
        assert_eq!(BUNDLE_ADMIT.available_permits(), 1);
        // a refused bundle through dispatch: hk_submitTx's reason, nothing queued, the slot back
        let wrong_key = vec![sign_as(2, 3, 0, spend_payload(a, 0x20))];
        let r = dispatch("hk_submitBundle", &params(&wrong_key, &agg(2)), &h);
        assert_eq!(error(&r), would_not_apply(0, AdmitError::AuthMismatch), "{r}");
        assert_eq!(h.bundles.lock().unwrap().len(), 1);
        assert_eq!(BUNDLE_ADMIT.available_permits(), 1);
        // (c) the env var opens a closed door for one process, and closes it again when unset
        h.accept_bundles = false;
        assert_eq!(error(&dispatch("hk_submitBundle", &params(&second, &agg(3)), &h)), CLOSED);
        std::env::set_var("HK_RPC_ACCEPT_BUNDLES", "1");
        let r = dispatch("hk_submitBundle", &params(&second, &agg(3)), &h);
        std::env::remove_var("HK_RPC_ACCEPT_BUNDLES");
        assert!(accepted(&r), "{r}");
        assert_eq!(h.bundles.lock().unwrap().len(), 2);
        assert_eq!(error(&dispatch("hk_submitBundle", &params(&third, &agg(4)), &h)), CLOSED);
        assert_eq!(h.bundles.lock().unwrap().len(), 2);
        assert_eq!(h.mempool.lock().unwrap().len(), 0);
        assert_eq!(BUNDLE_ADMIT.available_permits(), 1);
        // the queue holds what was submitted, whole — what `build_batch` rides
        let q = h.bundles.lock().unwrap();
        assert_eq!(q[0].0.iter().map(txid).collect::<Vec<_>>(), bundle.iter().map(txid).collect::<Vec<_>>());
        assert_eq!(q[0].1, agg(1));
        assert_eq!(q[1].0.iter().map(txid).collect::<Vec<_>>(), second.iter().map(txid).collect::<Vec<_>>());
        assert_eq!(q[1].1, agg(3));
    }

    /// Kill: judge the 2nd and 3rd spend against the chain's nonce instead of the scratch
    /// pool's ratchet (NonceGap) and the demo-shaped bundle stops queueing. (A dry run on the
    /// LIVE pool is invisible here — this test takes no mempool handle;
    /// `hr1_dispatch_hk_submitBundle_follows_the_switch_and_never_touches_the_live_pool`
    /// catches it.)
    #[test]
    fn hr1_the_switch_opens_the_door_for_a_demo_shaped_bundle() {
        let chain = Mutex::new(mini_chain(2));
        let q: Queue = Mutex::new(Vec::new());
        let slots = Semaphore::new(1);
        let bundle = demo_bundle(&chain.lock().unwrap(), 1, 0x10);
        let r = submit(true, &chain, &q, &slots, &bundle, &agg(1));
        assert!(accepted(&r), "{r}");
        let got: Vec<String> =
            r["result"]["txids"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().to_string()).collect();
        assert_eq!(got, ids(&bundle));
        {
            let q = q.lock().unwrap();
            assert_eq!(q.len(), 1);
            assert_eq!(q[0].0.iter().map(txid).collect::<Vec<_>>(), bundle.iter().map(txid).collect::<Vec<_>>());
            assert_eq!(q[0].1, agg(1));
        }
        // the slot came back
        assert_eq!(slots.available_permits(), 1);
        // the dry run applied nothing: the account's nonce and the pool's nullifiers are as at
        // genesis — and the LIVE mempool is untouchable from here by construction
        // (`submit_bundle` takes no mempool handle; the scratch pool dies with the chain lock;
        // the dispatch test above asserts it on the real handles)
        {
            let c = chain.lock().unwrap();
            assert_eq!(c.accounts[&acct(1)].nonce, 0);
            assert!(c.pool.nullifiers.is_empty());
        }
        // a shield rides a bundle too: a proof-less mint, then two spends, from another account
        let a = anchor(&chain.lock().unwrap());
        let mixed = vec![
            sign_at(2, 0, mint_payload(vec![0x5c; LEGIT_CT + 6])),
            sign_at(2, 1, sealed_spend_payload(a, 0x20, vec![0x5c; LEGIT_CT], vec![0x5c; LEGIT_CT])),
            sign_at(2, 2, sealed_spend_payload(a, 0x21, vec![0x5c; LEGIT_CT], vec![])),
        ];
        let r = submit(true, &chain, &q, &slots, &mixed, &agg(2));
        assert!(accepted(&r), "{r}");
        assert_eq!(q.lock().unwrap().len(), 2);
        assert_eq!(slots.available_permits(), 1);
    }

    /// Kill: drop the length rule from `bundle_shape_verdict` and the report's 1,024 keyless
    /// frames reach the slot (busy here; with a slot, the hashes and the chain lock).
    #[test]
    fn hr1_keyless_frames_are_refused_free_before_the_slot() {
        let chain = Mutex::new(mini_chain(1));
        let q: Queue = Mutex::new(Vec::new());
        // the permit is held by "an admission in flight": anything reaching the slot answers busy
        let no_slots = Semaphore::new(0);
        let frames: Vec<SignedTx> = (0..MAX_TXS_PER_BLOCK).map(keyless_frame).collect();
        let r = submit(true, &chain, &q, &no_slots, &frames, &agg(1));
        assert_eq!(
            error(&r),
            "bad txs: tx 0 has a malformed envelope (0 B pk, 0 B sig) — a bundle tx is account-signed like any other",
            "{r}"
        );
        // the rule reads both fields and names the lengths it saw
        let mut half = keyless_frame(0);
        half.lamport_pk = vec![0xAA; PK_LEN];
        let r = submit(true, &chain, &q, &no_slots, &[half], &agg(1));
        assert_eq!(
            error(&r),
            format!("bad txs: tx 0 has a malformed envelope ({PK_LEN} B pk, 0 B sig) — a bundle tx is account-signed like any other")
        );
        let mut long = keyless_frame(0);
        long.lamport_pk = vec![0xAA; PK_LEN + 1];
        long.sig = vec![0xBB; SIG_LEN];
        let r = submit(true, &chain, &q, &no_slots, &[long], &agg(1));
        assert!(error(&r).contains(&format!("({} B pk, {SIG_LEN} B sig)", PK_LEN + 1)), "{r}");
        // one more than a block: the R18 count rule first, still free
        let too_many: Vec<SignedTx> = (0..=MAX_TXS_PER_BLOCK).map(keyless_frame).collect();
        let r = submit(true, &chain, &q, &no_slots, &too_many, &agg(1));
        assert_eq!(error(&r), format!("bad txs: a bundle may carry at most {MAX_TXS_PER_BLOCK} txs (one block)"));
        // the position is named: a good tx 0 followed by a keyless tx 1
        let good = demo_bundle(&chain.lock().unwrap(), 1, 0x10);
        let r = submit(true, &chain, &q, &no_slots, &[good[0].clone(), keyless_frame(1)], &agg(1));
        assert!(error(&r).starts_with("bad txs: tx 1 has a malformed envelope"), "{r}");
        // and a good bundle with no slot answers busy — every refusal above came before it
        let r = submit(true, &chain, &q, &no_slots, &good, &agg(1));
        assert!(error(&r).starts_with("busy:"), "{r}");
        assert!(q.lock().unwrap().is_empty());
        // the same frames through `bundle_shape_verdict` directly; the R18 semantics intact
        assert!(bundle_shape_verdict(&frames).is_err());
        assert_eq!(bundle_shape_verdict(&good), Ok(()));
    }

    /// Kill: skip the scratch-pool dry run (queue after the shape check, as before v0.19.11)
    /// and every bundle below is queued for the proposer.
    #[test]
    fn hr1_right_length_junk_unknown_sender_and_wrong_key_are_refused() {
        let chain = Mutex::new(mini_chain(2));
        let q: Queue = Mutex::new(Vec::new());
        let slots = Semaphore::new(1);
        let a = anchor(&chain.lock().unwrap());
        // right-length junk keys for an unknown sender: the account walk's first refusal, worded
        // as hk_submitTx words it (the junk signature is judged after the account, not before)
        let mut junk = keyless_frame(0);
        junk.lamport_pk = vec![0xAA; PK_LEN];
        junk.sig = vec![0xBB; SIG_LEN];
        let r = submit(true, &chain, &q, &slots, &[junk], &agg(1));
        assert_eq!(error(&r), would_not_apply(0, AdmitError::UnknownSender), "{r}");
        // a known account signed under the wrong key: a VALID Lamport signature whose key does
        // not open the account's commitment
        let wrong_key = sign_as(1, 2, 0, spend_payload(a, 0x21));
        let r = submit(true, &chain, &q, &slots, &[wrong_key], &agg(1));
        assert_eq!(error(&r), would_not_apply(0, AdmitError::AuthMismatch), "{r}");
        // the account's own key, the signature zeroed: judged last, like at hk_submitTx
        let mut nosig = sign_at(1, 0, spend_payload(a, 0x22));
        nosig.sig = vec![0; SIG_LEN];
        let r = submit(true, &chain, &q, &slots, &[nosig], &agg(1));
        assert_eq!(error(&r), would_not_apply(0, AdmitError::BadSignature), "{r}");
        // an anchor no pool knows
        let stale = sign_at(1, 0, spend_payload(H256([0xAA; 32]), 0x23));
        let r = submit(true, &chain, &q, &slots, &[stale], &agg(1));
        assert_eq!(error(&r), would_not_apply(0, AdmitError::UnknownAnchor), "{r}");
        // a good tx 0 and a wrong-key tx 1 (along the pending ratchet): the position is named
        let good = sign_at(1, 0, spend_payload(a, 0x24));
        let bad_second = sign_as(1, 2, 1, spend_payload(a, 0x25));
        let r = submit(true, &chain, &q, &slots, &[good, bad_second], &agg(1));
        assert_eq!(error(&r), would_not_apply(1, AdmitError::AuthMismatch), "{r}");
        // nothing queued, the slot always came back, the chain untouched
        assert!(q.lock().unwrap().is_empty());
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(chain.lock().unwrap().accounts[&acct(1)].nonce, 0);
    }

    /// Kill: drop the aggregate cap (or the stealth cap from `bundle_shape_verdict`) and the
    /// oversize bundles below reach the slot (`busy` here, with no permit; with a slot they
    /// queue — up to 8 MiB of aggregate per block into every node's log); drop the hex-length
    /// check (S3) alone and the two over-cap strings below are parsed first — the non-hex one
    /// answers `bad txs: …` (its garbage txs are judged first), the odd-length one
    /// `bad agg_proof hex: Odd number of digits` — instead of the size; the decoded-length
    /// check after the decode is the belt neither string reaches.
    #[test]
    fn hr1_the_aggregate_and_stealth_fields_are_bounded() {
        let chain = Mutex::new(mini_chain(1));
        let q: Queue = Mutex::new(Vec::new());
        let no_slots = Semaphore::new(0);
        let mib = 1024 * 1024;
        let bundle = demo_bundle(&chain.lock().unwrap(), 1, 0x10);
        // one byte over: refused by the size, before the slot
        let r = submit(true, &chain, &q, &no_slots, &bundle, &vec![0x11; MAX_BUNDLE_AGG_BYTES + 1]);
        assert_eq!(error(&r), agg_too_large_msg(MAX_BUNDLE_AGG_BYTES + 1), "{r}");
        // S3: the hex string's length is judged before it is decoded and before the txs are
        // parsed — an over-cap string that is not even hex, beside garbage txs, is refused by the
        // size (an odd digit counts as a whole byte)
        let not_hex = "zz".repeat(MAX_BUNDLE_AGG_BYTES + 1);
        let r = submit_bundle(&json!({"txs": "garbage", "agg_proof": not_hex}), true, &chain, &q, &no_slots);
        assert_eq!(error(&r), agg_too_large_msg(MAX_BUNDLE_AGG_BYTES + 1), "{r}");
        let odd = format!("{}f", "00".repeat(MAX_BUNDLE_AGG_BYTES));
        let r = submit_bundle(&params(&bundle, &[]).as_object().map(|o| {
            let mut o = o.clone();
            o.insert("agg_proof".into(), json!(odd));
            Value::Object(o)
        }).unwrap(), true, &chain, &q, &no_slots);
        assert_eq!(error(&r), agg_too_large_msg(MAX_BUNDLE_AGG_BYTES + 1), "{r}");
        // under the hex cap but not hex: the decode names it (the size check did not fire)
        let r = submit_bundle(&json!({"txs": serde_json::to_value(&bundle).unwrap(), "agg_proof": "zz"}), true, &chain, &q, &no_slots);
        assert!(error(&r).starts_with("bad agg_proof hex:"), "{r}");
        // the real thing's size — 1,242 KB — and exactly the cap are not refused by the size
        // check: with no slot they reach the slot (busy)
        for n in [1_242 * 1024, MAX_BUNDLE_AGG_BYTES] {
            let r = submit(true, &chain, &q, &no_slots, &bundle, &vec![0x22; n]);
            assert!(error(&r).starts_with("busy:"), "{n}: {r}");
        }
        // … and with a slot the 1,242 KB one queues
        let r = submit(true, &chain, &q, &Semaphore::new(1), &bundle, &vec![0x22; 1_242 * 1024]);
        assert!(accepted(&r), "{r}");
        // the stealth fields: one byte over on any of them is refused by the shape check, free
        let a = anchor(&chain.lock().unwrap());
        let over = MAX_STEALTH_CT_BYTES + 1;
        let cases = [
            sign_at(1, 0, sealed_spend_payload(a, 0x30, vec![0; over], vec![])),
            sign_at(1, 0, sealed_spend_payload(a, 0x31, vec![], vec![0; over])),
            sign_at(1, 0, mint_payload(vec![0; over])),
        ];
        for tx in cases {
            let r = submit(true, &chain, &q, &no_slots, &[tx], &agg(3));
            assert_eq!(
                error(&r),
                format!("bad txs: tx 0 carries a {over}-byte stealth ciphertext (max {MAX_STEALTH_CT_BYTES})"),
                "{r}"
            );
        }
        // a 1 MiB ciphertext names its size, and the position is named
        let big = sign_at(1, 1, mint_payload(vec![0; mib]));
        let r = submit(true, &chain, &q, &no_slots, &[bundle[0].clone(), big], &agg(3));
        assert_eq!(
            error(&r),
            format!("bad txs: tx 1 carries a {mib}-byte stealth ciphertext (max {MAX_STEALTH_CT_BYTES})")
        );
        // the legitimate size (1,192 B plus a memo) and exactly the cap pass the shape check
        let legit = sign_at(1, 0, sealed_spend_payload(a, 0x32, vec![0; LEGIT_CT + 8], vec![0; MAX_STEALTH_CT_BYTES]));
        assert_eq!(bundle_shape_verdict(&[legit]), Ok(()));
        assert_eq!(q.lock().unwrap().len(), 1);
    }

    /// Kill: drop the overlap check from `bundle_queue_verdict` and two bundles claiming one
    /// (sender, nonce) or one nullifier both reach the slot (`busy` here, with no permit; with a
    /// slot both queue) — the loser rides a later block as all-Err receipts (and, before E4,
    /// evicted the victim's pending tx with them).
    #[test]
    fn hr1_a_second_bundle_overlapping_a_queued_one_is_refused() {
        let chain = Mutex::new(mini_chain(3));
        let q: Queue = Mutex::new(Vec::new());
        let slots = Semaphore::new(1);
        let a = anchor(&chain.lock().unwrap());
        let first = demo_bundle(&chain.lock().unwrap(), 1, 0x10);
        let r = submit(true, &chain, &q, &slots, &first, &agg(1));
        assert!(accepted(&r), "{r}");
        let no_slots = Semaphore::new(0);
        // the same slot (account 1, nonce 0), a fresh nullifier, another aggregate: refused free
        let same_slot = vec![sign_at(1, 0, spend_payload(a, 0x40))];
        let r = submit(true, &chain, &q, &no_slots, &same_slot, &agg(2));
        assert_eq!(error(&r), "bad txs: a queued bundle already carries tx 0's (sender, nonce) slot or nullifier", "{r}");
        // another account, but its tx 1 reuses the first bundle's third nullifier: refused free,
        // the position named
        let same_nf = vec![sign_at(2, 0, spend_payload(a, 0x50)), sign_at(2, 1, spend_payload(a, 0x12))];
        let r = submit(true, &chain, &q, &no_slots, &same_nf, &agg(3));
        assert_eq!(error(&r), "bad txs: a queued bundle already carries tx 1's (sender, nonce) slot or nullifier", "{r}");
        // the same aggregate bytes again: the H4 dedup, still free
        let second = demo_bundle(&chain.lock().unwrap(), 2, 0x60);
        let r = submit(true, &chain, &q, &no_slots, &second, &agg(1));
        assert_eq!(error(&r), "duplicate bundle (same aggregate proof already queued)", "{r}");
        assert_eq!(q.lock().unwrap().len(), 1);
        // a disjoint bundle (account 2, fresh nullifiers, its own aggregate): queued behind the first
        let r = submit(true, &chain, &q, &slots, &second, &agg(4));
        assert!(accepted(&r), "{r}");
        assert_eq!(q.lock().unwrap().len(), 2);
        // the H4 cap, free: with the queue full, a disjoint honest bundle is refused by the cap
        {
            let mut qq = q.lock().unwrap();
            while qq.len() < BUNDLE_QUEUE_MAX {
                let i = qq.len();
                qq.push((vec![keyless_frame(i)], vec![i as u8; 3]));
            }
        }
        let third = demo_bundle(&chain.lock().unwrap(), 3, 0x70);
        let r = submit(true, &chain, &q, &no_slots, &third, &agg(5));
        assert_eq!(error(&r), format!("bundle queue full (max {BUNDLE_QUEUE_MAX}) — retry after the next block"), "{r}");
        assert_eq!(q.lock().unwrap().len(), BUNDLE_QUEUE_MAX);
    }

    /// Kill: delete the `bundle_queue_verdict` re-run from `push_bundle` and the three pushes
    /// below land — a bundle judged free before the slot would ride into a queue that filled,
    /// or took its aggregate, slot or nullifier, while the dry run held the chain lock.
    #[test]
    fn hr1_push_bundle_rechecks_the_queue_before_the_push() {
        let chain = mini_chain(3);
        let a = anchor(&chain);
        let first = demo_bundle(&chain, 1, 0x10);
        let mut q: Vec<(Vec<SignedTx>, Vec<u8>)> = vec![(first.clone(), agg(1))];
        // the queue already carries the slot (account 1, nonce 0) …
        let same_slot = vec![sign_at(1, 0, spend_payload(a, 0x40))];
        assert_eq!(
            push_bundle(&mut q, same_slot.clone(), agg(2), ids(&same_slot)),
            Err("bad txs: a queued bundle already carries tx 0's (sender, nonce) slot or nullifier".to_string())
        );
        // … the nullifier (the first bundle's third, 0x12, reused by tx 1 of another account) …
        let same_nf = vec![sign_at(2, 0, spend_payload(a, 0x50)), sign_at(2, 1, spend_payload(a, 0x12))];
        assert_eq!(
            push_bundle(&mut q, same_nf.clone(), agg(3), ids(&same_nf)),
            Err("bad txs: a queued bundle already carries tx 1's (sender, nonce) slot or nullifier".to_string())
        );
        // … and the aggregate bytes
        let second = demo_bundle(&chain, 2, 0x60);
        assert_eq!(
            push_bundle(&mut q, second.clone(), agg(1), ids(&second)),
            Err("duplicate bundle (same aggregate proof already queued)".to_string())
        );
        assert_eq!(q.len(), 1, "a refusal leaves the queue untouched");
        // the disjoint bundle is pushed, its ids echoed back as given
        assert_eq!(push_bundle(&mut q, second.clone(), agg(4), ids(&second)), Ok(ids(&second)));
        assert_eq!(q.len(), 2);
        assert_eq!(q[1].0.iter().map(txid).collect::<Vec<_>>(), second.iter().map(txid).collect::<Vec<_>>());
        assert_eq!(q[1].1, agg(4));
        // the cap: a queue that filled in the meantime refuses a disjoint honest bundle
        while q.len() < BUNDLE_QUEUE_MAX {
            let i = q.len();
            q.push((vec![keyless_frame(i)], vec![i as u8; 3]));
        }
        let third = demo_bundle(&chain, 3, 0x70);
        assert_eq!(
            push_bundle(&mut q, third.clone(), agg(5), ids(&third)),
            Err(format!("bundle queue full (max {BUNDLE_QUEUE_MAX}) — retry after the next block"))
        );
        assert_eq!(q.len(), BUNDLE_QUEUE_MAX);
    }

    /// Kill: dry-run each tx in a FRESH scratch pool (or in none) and a bundle that collides
    /// with itself queues; `build_batch` would ride it and every tx past the first copy dies.
    #[test]
    fn hr1_intra_bundle_duplicate_slot_or_nullifier_is_refused() {
        let chain = Mutex::new(mini_chain(1));
        let q: Queue = Mutex::new(Vec::new());
        let slots = Semaphore::new(1);
        let a = anchor(&chain.lock().unwrap());
        let s = |nonce: u64, nf: u8| sign_at(1, nonce, spend_payload(a, nf));
        // the same slot twice with two payloads → the scratch pool's DuplicateSlot on tx 1
        let r = submit(true, &chain, &q, &slots, &[s(0, 0x10), s(0, 0x11)], &agg(1));
        assert_eq!(error(&r), would_not_apply(1, AdmitError::DuplicateSlot { pending_nonce: 0 }), "{r}");
        // the same tx twice → DuplicateTx
        let r = submit(true, &chain, &q, &slots, &[s(0, 0x10), s(0, 0x10)], &agg(1));
        assert_eq!(error(&r), would_not_apply(1, AdmitError::DuplicateTx), "{r}");
        // one nullifier spent twice at consecutive nonces → NullifierPending on tx 1
        let r = submit(true, &chain, &q, &slots, &[s(0, 0x10), s(1, 0x10)], &agg(1));
        assert_eq!(error(&r), would_not_apply(1, AdmitError::NullifierPending), "{r}");
        // a nonce gap inside the bundle → NonceGap (a bundle is whole from the chain's nonce up)
        let r = submit(true, &chain, &q, &slots, &[s(0, 0x10), s(2, 0x12)], &agg(1));
        assert_eq!(error(&r), would_not_apply(1, AdmitError::NonceGap { got: 2, missing: 1 }), "{r}");
        // out of nonce order → NonceGap on tx 0
        let r = submit(true, &chain, &q, &slots, &[s(1, 0x11), s(0, 0x10)], &agg(1));
        assert_eq!(error(&r), would_not_apply(0, AdmitError::NonceGap { got: 1, missing: 0 }), "{r}");
        assert!(q.lock().unwrap().is_empty());
        assert_eq!(slots.available_permits(), 1);
        // the honest shape queues
        let r = submit(true, &chain, &q, &slots, &[s(0, 0x10), s(1, 0x11), s(2, 0x12)], &agg(1));
        assert!(accepted(&r), "{r}");
        assert_eq!(q.lock().unwrap().len(), 1);
    }

    /// Kill: drop the `refuse_proof_less_pool_tx` call from `admit_one` and the proof-less
    /// spend and mint below are admitted to the live pool through `hk_submitTx` and
    /// `hk_gossipTxs` (the mempool itself checks no proof — the last lines show it), ride a
    /// block uncovered and die at apply — a block slot for the price of an envelope.
    #[test]
    #[allow(non_snake_case)]
    fn hr1_a_proof_less_pool_tx_is_refused_at_hk_submitTx_and_hk_gossipTxs() {
        let h = SharedHandles::for_tests(mini_chain(2));
        let a = anchor(&h.chain.lock().unwrap());
        let proof_less_spend = sign_at(1, 0, spend_payload(a, 0x10));
        let proof_less_mint = sign_at(2, 0, mint_payload(vec![0x5c; LEGIT_CT]));
        // through the real doors: the E3 reason, and the live pool untouched
        for tx in [&proof_less_spend, &proof_less_mint] {
            let r = dispatch("hk_submitTx", &json!({"tx": tx}), &h);
            assert_eq!(r["result"]["accepted"], json!(false), "{r}");
            assert_eq!(r["result"]["reason"], json!(E3), "{r}");
        }
        let r = dispatch("hk_gossipTxs", &json!({"txs": [proof_less_spend, proof_less_mint]}), &h);
        assert_eq!(r["result"]["dropped"], json!(2), "{r}");
        assert_eq!(r["result"]["admitted"], json!(0), "{r}");
        assert_eq!(h.mempool.lock().unwrap().len(), 0);
        // a pool tx that carries its proof reaches the normal admission: refused for ITS reason
        // (a stale anchor here), never E3 …
        let mut stale = spend_payload(H256([0xAA; 32]), 0x11);
        if let Tx::ShieldedSpend { proof, .. } = &mut stale {
            *proof = vec![1, 2, 3];
        }
        let r = dispatch("hk_submitTx", &json!({"tx": sign_at(1, 0, stale)}), &h);
        assert_eq!(r["result"]["accepted"], json!(false), "{r}");
        assert_eq!(r["result"]["reason"], json!(AdmitError::UnknownAnchor.as_str()), "{r}");
        // … and admitted when it would apply (the mempool checks no proof)
        let mut proven = spend_payload(a, 0x12);
        if let Tx::ShieldedSpend { proof, .. } = &mut proven {
            *proof = vec![1, 2, 3];
        }
        let proven = sign_at(1, 0, proven);
        let r = dispatch("hk_submitTx", &json!({"tx": proven}), &h);
        assert_eq!(r["result"]["accepted"], json!(true), "{r}");
        assert_eq!(r["result"]["txid"], json!(hex::encode(txid(&proven))));
        let shield = sign_at(2, 0, proven_mint_payload(vec![0x5c; LEGIT_CT]));
        assert_eq!(dispatch("hk_submitTx", &json!({"tx": shield}), &h)["result"]["accepted"], json!(true));
        assert_eq!(h.mempool.lock().unwrap().len(), 2);
        // the two gates are complementary — what a bundle must carry is what hk_submitTx
        // refuses — and the mempool judges no proof (the bundle dry run relies on that)
        assert_eq!(refuse_proof_less_pool_tx(&proof_less_spend), Err(E3.to_string()));
        assert_eq!(refuse_proof_less_pool_tx(&proof_less_mint), Err(E3.to_string()));
        assert_eq!(bundle_shape_verdict(&[proof_less_spend.clone(), proof_less_mint]), Ok(()));
        let transfer = sign_at(1, 0, Tx::Transfer { to: acct(2), asset: ASSET, amount: 1 });
        assert_eq!(refuse_proof_less_pool_tx(&transfer), Ok(()));
        let mut mp = Mempool::new(4);
        mp.try_admit(proof_less_spend, &h.chain.lock().unwrap()).expect("the mempool judges no proof");
    }

    /// Kill: drop the `try_acquire` and two concurrent floods of well-formed bundles hash and
    /// dry-run in parallel on every worker; the slot caps it at one per node.
    #[test]
    fn hr1_busy_when_an_admission_is_in_flight() {
        let chain = Mutex::new(mini_chain(2));
        let q: Queue = Mutex::new(Vec::new());
        let slots = Semaphore::new(1);
        let bundle = demo_bundle(&chain.lock().unwrap(), 1, 0x10);
        let a = anchor(&chain.lock().unwrap());
        // the permit is held by an admission in flight: a bundle that passes every free check
        // answers busy, nothing queued
        let in_flight = slots.try_acquire().unwrap();
        let r = submit(true, &chain, &q, &slots, &bundle, &agg(1));
        assert_eq!(error(&r), "busy: a bundle admission is already in flight — retry in a moment", "{r}");
        assert!(q.lock().unwrap().is_empty());
        // the free refusals do not wait for the slot (the keyless and the bounds tests pin the rest)
        let r = submit(true, &chain, &q, &slots, &[keyless_frame(0)], &agg(1));
        assert!(error(&r).starts_with("bad txs: tx 0 has a malformed envelope"), "{r}");
        drop(in_flight);
        // the slot comes back after a refusal in the dry run …
        let wrong_key = sign_as(1, 2, 0, spend_payload(a, 0x20));
        let r = submit(true, &chain, &q, &slots, &[wrong_key], &agg(1));
        assert!(error(&r).contains("would not apply"), "{r}");
        assert_eq!(slots.available_permits(), 1);
        // … and after a success
        let r = submit(true, &chain, &q, &slots, &bundle, &agg(1));
        assert!(accepted(&r), "{r}");
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(q.lock().unwrap().len(), 1);
    }
}

/// v0.19.13: the door (`admit_one`, behind `hk_submitTx` and `hk_gossipTxs`) — a transaction a
/// block refused, a pool tx's proof verified before the tx enters the pool, the memory of
/// failed proofs and the proof wait, the verification slot, the quota without a verifier —
/// and the bundle door's fee check. The pool's own rules are tested in mempool.rs
/// `v0_19_13_tests`. A test that verifies a proof brings its own slot (`admit_one_with`), so
/// no test waits on another's.
///
/// Run: `cargo test --offline -p hk-node v0_19_13 -- --nocapture`
#[cfg(test)]
mod v0_19_13_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;
    use crate::mempool::AdmitError;
    use tokio::sync::Semaphore;

    /// Handles over `mini_chain(n)` whose pool has the stand-in verifier (`EchoVerifier`: a
    /// proof verifies exactly when it is the bincode of the tx's own public values).
    fn handles_with_verifier(n: u8) -> (SharedHandles, Arc<EchoVerifier>) {
        let h = SharedHandles::for_tests(mini_chain(n));
        let verifier = Arc::new(EchoVerifier::default());
        h.mempool.lock().unwrap().set_proof_verifier(verifier.clone());
        (h, verifier)
    }

    /// Both doors refuse, for 16 blocks, a transaction that a block refused, with the one
    /// message that names the height, whoever sends it. Nobody waits: another transaction of
    /// the same sender is admitted at once. At that height the same signed bytes are admitted.
    /// Caught mutant: drop the memory's check from the pool's `check_gated` — both doors take the
    /// refused bytes back at once.
    #[test]
    #[allow(non_snake_case)]
    fn a_transaction_a_block_refused_is_refused_at_hk_submitTx_and_hk_gossipTxs_for_sixteen_blocks() {
        let h = SharedHandles::for_tests(mini_chain(2));
        let t = sign_at(1, 0, transfer_payload(2));
        // the block at height 1 refused `t` after the envelope checks
        {
            let mut chain = h.chain.lock().unwrap();
            chain.height = 1;
            let refused = crate::mempool::RefusedTx { sender: acct(1), nonce: 0, id: txid(&t), pool_proof: false };
            assert_eq!(h.mempool.lock().unwrap().note_block(1, &chain, &[refused], &[]), 0);
        }
        let reason = AdmitError::RefusedRecently { until: 17 }.as_str();
        assert!(reason.ends_with("height 17"), "{reason}");
        let r = dispatch("hk_submitTx", &json!({"tx": t}), &h);
        assert_eq!(r["result"]["accepted"], json!(false), "{r}");
        assert_eq!(r["result"]["reason"], json!(reason), "{r}");
        // the gossip door drops it too; another tx of the same sender, at the same nonce, is
        // admitted beside it: nobody waits
        let r = dispatch("hk_gossipTxs", &json!({"txs": [t, transfer(1, 0)]}), &h);
        assert_eq!(r["result"]["admitted"], json!(1), "{r}");
        assert_eq!(r["result"]["dropped"], json!(1), "{r}");
        assert_eq!(h.mempool.lock().unwrap().remove_included(&[(acct(1), 0)]), 1);
        // one block short of the height: still refused; at it: admitted, the same signed bytes
        h.chain.lock().unwrap().height = 16;
        let r = dispatch("hk_submitTx", &json!({"tx": t}), &h);
        assert_eq!(r["result"]["reason"], json!(reason), "{r}");
        h.chain.lock().unwrap().height = 17;
        let r = dispatch("hk_submitTx", &json!({"tx": t}), &h);
        assert_eq!(r["result"]["accepted"], json!(true), "{r}");
        assert_eq!(r["result"]["txid"], json!(hex::encode(txid(&t))));
    }

    /// With a verifier, the door verifies a pool tx's proof against the tx's own public values
    /// before the tx enters the pool, after its cheap checks. One that verifies is admitted and
    /// is not held to the quota of unverified ones. One that does not is refused, and nothing
    /// enters the pool; the same bytes sent again are answered at once, without the verifier
    /// and with no further effect; the sender's transactions that carry a pool proof wait and
    /// its other transactions do not; and only a new transaction of that sender whose proof
    /// fails lengthens the wait.
    /// Caught mutant: skip `door_proof_check` (the failing proof is admitted), verify before the pool's
    /// checks (the frame under another account's key, or the shield above the balance, is
    /// verified), drop the memory of failed proofs (the repeat is verified again and doubles
    /// the wait), or hold every tx of the sender (its transfer is refused).
    #[test]
    fn with_a_verifier_a_proof_that_does_not_verify_is_refused_once_and_only_its_senders_pool_txs_wait() {
        let (h, verifier) = handles_with_verifier(3);
        let slots = Semaphore::new(POOL_PROOF_VERIFY_SLOTS);
        let pool_len = || h.mempool.lock().unwrap().len();
        let wait_of = |i: u8, height: u64| h.mempool.lock().unwrap().proof_wait_until(&acct(i), height);
        // a shield whose proof speaks of another value (6) than the shield does (5)
        let failing = |sender: u8, nonce: u64, c: u8| {
            let mut payload = echo_mint_payload(6, c);
            if let Tx::MintToPool { value, .. } = &mut payload {
                *value = 5;
            }
            sign_at(sender, nonce, payload)
        };
        // two shields of account 1 whose proofs verify: each verified once and admitted — a
        // verified pool tx is not held to "one unverified pool tx per sender"
        let first = sign_at(1, 0, echo_mint_payload(1, 0x71));
        let second = sign_at(1, 1, echo_mint_payload(2, 0x72));
        assert_eq!(admit_one_with(&h, &first, &slots), Ok(txid(&first)));
        assert_eq!(admit_one_with(&h, &second, &slots), Ok(txid(&second)));
        assert_eq!((verifier.calls(), pool_len()), (2, 2));
        // a spend is verified the same way, against its own anchor, nullifier and outputs
        let a = anchor(&h.chain.lock().unwrap());
        let spend = sign_at(3, 0, echo_spend_payload(a, 0x51));
        assert_eq!(admit_one_with(&h, &spend, &slots), Ok(txid(&spend)));
        assert_eq!((verifier.calls(), pool_len()), (3, 3));
        // a frame the pool refuses anyway is answered without a verification: not the
        // account's key, a duplicate, a shield of more than the balance
        let not_its_key = sign_as(2, 3, 0, echo_mint_payload(1, 0x73));
        assert_eq!(admit_one_with(&h, &not_its_key, &slots), Err(AdmitError::AuthMismatch.as_str()));
        assert_eq!(admit_one_with(&h, &first, &slots), Err(AdmitError::DuplicateTx.as_str()));
        let above = sign_at(2, 0, echo_mint_payload(1_001, 0x77));
        assert_eq!(
            admit_one_with(&h, &above, &slots),
            Err(AdmitError::InsufficientBalance { have: 1_000, need: 1_001 }.as_str())
        );
        assert_eq!(verifier.calls(), 3);
        // a proof that does not verify: refused, nothing enters the pool, the slot comes back,
        // and account 2's proof wait runs to height 2
        let rejected = AdmitError::PoolProofRejected.as_str();
        assert_eq!(rejected, "pool proof rejected (it does not verify)");
        let junk = failing(2, 0, 0x74);
        assert_eq!(admit_one_with(&h, &junk, &slots), Err(rejected.clone()));
        assert_eq!((verifier.calls(), pool_len(), slots.available_permits()), (4, 3, POOL_PROOF_VERIFY_SLOTS));
        assert_eq!(wait_of(2, 0), Some(2));
        // the same bytes again, through either door: the same answer at once — no verification,
        // and the wait as it was
        assert_eq!(admit_one_with(&h, &junk, &slots), Err(rejected.clone()));
        let r = dispatch("hk_gossipTxs", &json!({"txs": [junk]}), &h);
        assert_eq!(r["result"]["dropped"], json!(1), "{r}");
        assert_eq!((verifier.calls(), wait_of(2, 0)), (4, Some(2)));
        // the wait holds account 2's txs that carry a pool proof — also one whose proof would
        // verify — and not its transfer
        let good = sign_at(2, 0, echo_mint_payload(1, 0x75));
        assert_eq!(admit_one_with(&h, &good, &slots), Err(AdmitError::ProofWait { until: 2 }.as_str()));
        let plain = transfer(2, 0);
        assert_eq!(admit_one_with(&h, &plain, &slots), Ok(txid(&plain)));
        assert_eq!((verifier.calls(), pool_len()), (4, 4));
        // at the height the door named the remembered bytes are still answered at once: the
        // wait is over and is not renewed …
        h.chain.lock().unwrap().height = 2;
        assert_eq!(admit_one_with(&h, &junk, &slots), Err(rejected.clone()));
        assert_eq!((verifier.calls(), wait_of(2, 2)), (4, None));
        // … a NEW tx of account 2 whose proof fails is verified, and the wait doubles …
        let another = failing(2, 1, 0x78);
        assert_eq!(admit_one_with(&h, &another, &slots), Err(rejected));
        assert_eq!((verifier.calls(), wait_of(2, 2)), (5, Some(6)));
        // … and after it a pool tx of account 2 whose proof verifies is admitted
        h.chain.lock().unwrap().height = 6;
        let good = sign_at(2, 1, echo_mint_payload(1, 0x75));
        assert_eq!(admit_one_with(&h, &good, &slots), Ok(txid(&good)));
        assert_eq!((verifier.calls(), pool_len()), (6, 5));
    }

    /// At most `POOL_PROOF_VERIFY_SLOTS` (one) verification is in flight: with the slot taken the
    /// door answers "busy" at once — nothing verified, nothing admitted, no one made to wait —
    /// and admits the same tx once the slot is free. A tx that carries no proof needs no slot.
    /// Caught mutant: drop the `try_acquire` from `door_proof_check` — a verification runs beside the
    /// one in flight.
    #[test]
    fn a_verification_beyond_the_slot_in_flight_is_answered_busy() {
        assert_eq!(POOL_PROOF_VERIFY_SLOTS, 1);
        let (h, verifier) = handles_with_verifier(2);
        let slots = Semaphore::new(POOL_PROOF_VERIFY_SLOTS);
        let shield = sign_at(1, 0, echo_mint_payload(1, 0x71));
        // a verification in flight holds the slot
        let in_flight = slots.try_acquire().unwrap();
        let busy = AdmitError::ProofVerifyBusy.as_str();
        assert!(busy.starts_with("busy") && busy.ends_with("retry later"), "{busy}");
        assert_eq!(admit_one_with(&h, &shield, &slots), Err(busy));
        assert_eq!(verifier.calls(), 0);
        assert_eq!(h.mempool.lock().unwrap().len(), 0);
        assert_eq!(h.mempool.lock().unwrap().proof_wait_until(&acct(1), 0), None);
        // a tx that carries no proof needs no slot
        let plain = transfer(2, 0);
        assert_eq!(admit_one_with(&h, &plain, &slots), Ok(txid(&plain)));
        // the slot free again: verified and admitted, and the slot comes back
        drop(in_flight);
        assert_eq!(admit_one_with(&h, &shield, &slots), Ok(txid(&shield)));
        assert_eq!((verifier.calls(), slots.available_permits()), (1, POOL_PROOF_VERIFY_SLOTS));
    }

    /// Without a verifier both doors hold pool txs that carry a proof to the pool's quota: a
    /// sender's second one is answered "retry later"; another sender's first is admitted.
    /// Caught mutant: drop the quota from the pool's `check_gated` — the second one is admitted.
    #[test]
    #[allow(non_snake_case)]
    fn without_a_verifier_a_senders_second_unverified_pool_tx_is_answered_retry_later_at_hk_submitTx_and_hk_gossipTxs() {
        let h = SharedHandles::for_tests(mini_chain(2));
        let shield = |sender: u8, nonce: u64, c: u8| {
            let mut payload = proven_mint_payload(vec![0x5c; LEGIT_CT]);
            if let Tx::MintToPool { commitment, .. } = &mut payload {
                *commitment = H256([c; 32]);
            }
            sign_at(sender, nonce, payload)
        };
        let first = shield(1, 0, 0x61);
        assert_eq!(dispatch("hk_submitTx", &json!({"tx": first}), &h)["result"]["accepted"], json!(true));
        let second = shield(1, 1, 0x62);
        let reason = AdmitError::UncheckedProofPending.as_str();
        assert!(reason.contains("retry later"), "{reason}");
        let r = dispatch("hk_submitTx", &json!({"tx": second}), &h);
        assert_eq!(r["result"]["accepted"], json!(false), "{r}");
        assert_eq!(r["result"]["reason"], json!(reason), "{r}");
        let r = dispatch("hk_gossipTxs", &json!({"txs": [second, shield(2, 0, 0x63)]}), &h);
        assert_eq!(r["result"]["admitted"], json!(1), "{r}");
        assert_eq!(r["result"]["dropped"], json!(1), "{r}");
        assert_eq!(h.mempool.lock().unwrap().len(), 2);
    }

    /// The bundle door's dry run asks the envelope fee of a sender's first tx: a bundle whose
    /// sender cannot pay it is refused with hk_submitTx's reason and nothing is queued; the
    /// same bundle queues once the sender can pay.
    /// Caught mutant: drop `fee_and_amount_cover` from the pool's `check_gated` — the bundle of the
    /// sender that cannot pay queues.
    #[test]
    fn a_bundle_whose_sender_cannot_pay_the_fee_is_refused_at_the_bundle_door() {
        let chain = Mutex::new(mini_chain_with_fee(1, 100));
        chain.lock().unwrap().balances.insert((acct(1), hk_state::FEE_ASSET), 99);
        let queue: Mutex<Vec<(Vec<SignedTx>, Vec<u8>)>> = Mutex::new(Vec::new());
        let slot = Semaphore::new(1);
        let bundle = demo_bundle(&chain.lock().unwrap(), 1, 0x10);
        let params = json!({"txs": serde_json::to_value(&bundle).unwrap(), "agg_proof": hex::encode([0xA6u8; 64])});
        let r = submit_bundle(&params, true, &chain, &queue, &slot);
        let want =
            format!("bad txs: tx 0 would not apply: {}", AdmitError::InsufficientFee { have: 99, need: 100 }.as_str());
        assert_eq!(r["error"], json!(want), "{r}");
        assert!(queue.lock().unwrap().is_empty());
        assert_eq!(slot.available_permits(), 1);
        // with the fee in its balance the same bundle queues
        chain.lock().unwrap().balances.insert((acct(1), hk_state::FEE_ASSET), 100);
        let r = submit_bundle(&params, true, &chain, &queue, &slot);
        assert_eq!(r["result"]["accepted"], json!(true), "{r}");
        assert_eq!(queue.lock().unwrap().len(), 1);
    }
}

/// v0.19.14: the validator set's two digests in `hk_chainInfo` and `hk_getValidators`.
///
/// Run: `cargo test --offline -p hk-node v0_19_14_set_hash -- --nocapture`
#[cfg(test)]
mod v0_19_14_set_hash_tests {
    use super::*;
    use hk_consensus::{HkPub, HkValidator};

    /// A seat with made-up keys (no LMS key generation).
    fn seat(tag: u8, power: u64) -> HkValidator {
        HkValidator::new(vec![tag; 48], HkPub(vec![tag; 60]), power)
    }

    /// Both methods answer the two digests of the set the node holds, the same values from
    /// both, beside what they answered before, and `validators[]` is listed in the order the
    /// digests are taken over. When the set changes, both answers follow it: a key rotation
    /// moves `set_hash` only, a seat that leaves moves both. `hk_getValidators` takes its
    /// digests over the set it lists; `hk_chainInfo` answers the digests of the head the
    /// application publishes with each block, so the set is put in place here as a block
    /// puts it: the set, then the head beside it.
    /// Caught mutant: leave a field out of either answer, answer one digest under the other's
    /// name, or take the digests from another set than the one the handles hold.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_and_hk_getValidators_answer_the_digests_of_the_set_the_node_holds() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        // the set in the handles, and the head of the chain beside it
        let hold = |set: &HkValidatorSet| {
            *h.validators.lock().unwrap() = set.clone();
            let head = crate::state::ChainHead::of(&h.chain.lock().unwrap(), set);
            h.head.publish(head);
        };
        let set = HkValidatorSet::new([seat(1, 4), seat(2, 4), seat(3, 1)]);
        hold(&set);
        let (set_hash, seats_hash) = (hex::encode(set.set_hash()), hex::encode(set.seats_hash()));
        assert_ne!(set_hash, seats_hash);

        let info = dispatch("hk_chainInfo", &json!({}), &h);
        let vals = dispatch("hk_getValidators", &json!({}), &h);
        for r in [&info["result"], &vals["result"]] {
            assert_eq!(r["set_hash"], json!(set_hash), "{r}");
            assert_eq!(r["seats_hash"], json!(seats_hash), "{r}");
        }
        // what they answered before is still there
        assert_eq!(info["result"]["height"], json!(0), "{info}");
        assert!(info["result"]["app_hash"].is_string(), "{info}");
        assert_eq!(vals["result"]["count"], json!(3), "{vals}");
        assert_eq!(vals["result"]["total_power"], json!(9), "{vals}");
        // the seats are listed in the order the digests are taken over
        let listed: Vec<String> = vals["result"]["validators"]
            .as_array()
            .expect("validators[]")
            .iter()
            .map(|v| v["address"].as_str().expect("address").to_string())
            .collect();
        let held: Vec<String> = set.iter().map(|v| v.address.to_string()).collect();
        assert_eq!(listed, held);

        // a seat rotates its key: both answers follow, `set_hash` moves and `seats_hash` stays
        let rotated = set.rotate_operational_key(&seat(3, 1).address, HkPub(vec![9u8; 60]));
        hold(&rotated);
        let info = dispatch("hk_chainInfo", &json!({}), &h);
        let vals = dispatch("hk_getValidators", &json!({}), &h);
        assert_ne!(info["result"]["set_hash"], json!(set_hash), "{info}");
        for r in [&info["result"], &vals["result"]] {
            assert_eq!(r["set_hash"], json!(hex::encode(rotated.set_hash())), "{r}");
            assert_eq!(r["seats_hash"], json!(seats_hash), "{r}");
        }

        // a seat leaves: both digests move, in both answers
        let fewer = HkValidatorSet::new([seat(1, 4), seat(2, 4)]);
        hold(&fewer);
        let info = dispatch("hk_chainInfo", &json!({}), &h);
        let vals = dispatch("hk_getValidators", &json!({}), &h);
        for r in [&info["result"], &vals["result"]] {
            assert_eq!(r["set_hash"], json!(hex::encode(fewer.set_hash())), "{r}");
            assert_eq!(r["seats_hash"], json!(hex::encode(fewer.seats_hash())), "{r}");
            assert_ne!(r["seats_hash"], json!(seats_hash), "{r}");
        }
    }
}

/// v0.19.14: what `hk_chainInfo` says about this process's proof checks and about the
/// silence of its seat.
///
/// Run: `cargo test --offline -p hk-node v0_19_14 -- --nocapture`
#[cfg(test)]
mod v0_19_14_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;

    /// `hk_chainInfo.process.proof_check_panics` is a number: the pool-proof checks of block
    /// application that panicked since this process started (each counted once and run once more).
    /// Caught mutant: take the `proof_check_panics` key out of the `process` object.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_names_the_count_of_proof_checks_that_panicked() {
        let h = SharedHandles::for_tests(mini_chain(1));
        let r = dispatch("hk_chainInfo", &json!({}), &h);
        assert!(r["result"]["process"]["proof_check_panics"].is_u64(), "{r}");
    }

    /// `hk_chainInfo.signer.silenced` follows the seat's sign record: false, true while the
    /// record is silenced, false again when the silence is lifted; the signer's other fields
    /// stay beside it.
    /// Caught mutant: answer a fixed value under `silenced`, or leave the key out.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_says_whether_the_seat_is_silenced() {
        let h = SharedHandles::for_tests(mini_chain(1));
        let silenced = |h: &SharedHandles| dispatch("hk_chainInfo", &json!({}), h)["result"]["signer"]["silenced"].clone();
        assert_eq!(silenced(&h), json!(false));
        assert!(h.sign_record.silence());
        assert_eq!(silenced(&h), json!(true));
        let signer = dispatch("hk_chainInfo", &json!({}), &h)["result"]["signer"].clone();
        assert!(signer["epoch"].is_u64() && signer["remaining"].is_u64() && signer["capacity"].is_u64(), "{signer}");
        assert!(h.sign_record.lift_silence().was_silenced());
        assert_eq!(silenced(&h), json!(false));
    }
}

#[cfg(test)]
mod engine_log_field_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;

    /// `hk_chainInfo.process.engine_log_faults` is a number, and it is the engine's own count
    /// (`wal::log_faults`): the value read through the RPC lies between two reads of that
    /// count taken around the call (the count never falls, and other tests of this crate may
    /// raise it meanwhile).
    /// Caught mutant: take the `engine_log_faults` key out of the `process` object, or answer
    /// a fixed number above the count.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_shows_the_engine_log_fault_count() {
        use malachitebft_app_channel::app::engine::wal::log_faults;
        let h = SharedHandles::for_tests(mini_chain(1));
        let before = log_faults();
        let r = dispatch("hk_chainInfo", &json!({}), &h);
        let after = log_faults();
        let shown = r["result"]["process"]["engine_log_faults"].as_u64().unwrap_or_else(|| panic!("{r}"));
        assert!(before <= shown && shown <= after, "{before} <= {shown} <= {after}");
    }
}

/// The operator gate: who is served the operator methods, what a refused caller reads, how
/// the refusal lines are bounded, and what `hk_chainInfo.rpc` shows. Loopback and
/// documentation addresses only; no test looks a name up.
///
/// Run: `cargo test --offline -p hk-node operator_gate -- --nocapture`
#[cfg(test)]
mod operator_gate_tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// `addr` in its IPv6-mapped form, as a listener on an IPv6 wildcard reports an IPv4 caller.
    fn mapped(addr: &str) -> IpAddr {
        match ip(addr) {
            IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
            v6 => v6,
        }
    }

    /// The header block of a request that carries `extra` (whole header lines, each with its
    /// line end) beside what every client sends.
    fn headers_with(extra: &str) -> String {
        format!("POST / HTTP/1.1\r\nHost: node.example\r\n{extra}Content-Type: application/json\r\nContent-Length: 2\r\n\r\n")
    }

    /// Counters of a test's own.
    fn own_counters() -> &'static OperatorCounters {
        Box::leak(Box::new(OperatorCounters::new()))
    }

    fn texts(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|e| e.to_string()).collect()
    }

    /// The default list of a node with two gossip peers, one known by an IPv4 address and one
    /// by an IPv6 address.
    fn default_list() -> OperatorList {
        OperatorList::default_for(&[vec![ip("192.0.2.7")], vec![ip("2001:db8::7")]])
    }

    fn verdict(peer: IpAddr, list: &OperatorList) -> OperatorVerdict {
        operator_call_verdict(peer, &headers_with(""), list)
    }

    /// Without the config key the list holds this machine and each gossip peer's address;
    /// with the key, this machine and the key's entries, and the gossip peers only if the key
    /// names them; with the key written empty, no one, this machine included.
    /// Caught mutant: drop the gossip peers' addresses from the default; add them to a
    /// configured list; leave this machine on an emptied list.
    #[test]
    fn the_default_list_is_loopback_and_the_gossip_peers() {
        let default = default_list();
        assert_eq!(default.kind(), OperatorListKind::Default);
        assert_eq!(default.entries(), 3);
        assert_eq!(default.networks(), 4);
        for loopback in ["127.0.0.1", "127.0.0.2", "127.255.255.254", "::1"] {
            assert_eq!(verdict(ip(loopback), &default), OperatorVerdict::Served(0), "{loopback}");
        }
        assert_eq!(verdict(ip("192.0.2.7"), &default), OperatorVerdict::Served(1));
        assert_eq!(verdict(ip("2001:db8::7"), &default), OperatorVerdict::Served(2));
        for stranger in ["192.0.2.8", "192.0.2.6", "198.51.100.1", "2001:db8::8", "::2", "128.0.0.1", "126.255.255.255", "0.0.0.0", "::"] {
            assert_eq!(verdict(ip(stranger), &default), OperatorVerdict::NotListed, "{stranger}");
        }
        // a node with no gossip peer: this machine alone
        let alone = OperatorList::default_for(&[]);
        assert_eq!(alone.entries(), 1);
        assert_eq!(verdict(ip("127.0.0.1"), &alone), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("192.0.2.7"), &alone), OperatorVerdict::NotListed);

        // a list written in config.toml: this machine and its entries; the gossip peer
        // 192.0.2.7 is not on it, because the list does not name it
        let (configured, not_read) = OperatorList::configured(&texts(&["198.51.100.0/24", "2001:db8:5::9"]));
        assert!(not_read.is_empty(), "{not_read:?}");
        assert_eq!(configured.kind(), OperatorListKind::Configured);
        assert_eq!(configured.entries(), 3);
        assert_eq!(verdict(ip("198.51.100.44"), &configured), OperatorVerdict::Served(1));
        assert_eq!(verdict(ip("2001:db8:5::9"), &configured), OperatorVerdict::Served(2));
        assert_eq!(verdict(ip("127.0.0.1"), &configured), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("::1"), &configured), OperatorVerdict::Served(0));
        for unnamed in ["192.0.2.7", "2001:db8::7", "198.51.101.1", "2001:db8:5::a"] {
            assert_eq!(verdict(ip(unnamed), &configured), OperatorVerdict::NotListed, "{unnamed}");
        }
        // an entry that is not read lists nothing and keeps its position; the others stand
        let (partly, not_read) = OperatorList::configured(&texts(&["peer.example", "203.0.113.9"]));
        assert_eq!(not_read.len(), 1);
        assert_eq!(not_read[0].0, 1, "the first entry of the file's list");
        assert_eq!(partly.entries(), 3);
        assert_eq!(verdict(ip("203.0.113.9"), &partly), OperatorVerdict::Served(2));
        assert_eq!(verdict(ip("127.0.0.1"), &partly), OperatorVerdict::Served(0));

        // a list written empty: no entry, and no caller is served, this machine included
        let (emptied, not_read) = OperatorList::configured(&[]);
        assert!(not_read.is_empty());
        assert_eq!(emptied.kind(), OperatorListKind::Configured);
        assert_eq!(emptied.entries(), 0);
        for anyone in ["127.0.0.1", "::1", "192.0.2.7", "2001:db8::7"] {
            assert_eq!(verdict(ip(anyone), &emptied), OperatorVerdict::NotListed, "{anyone}");
            assert_eq!(verdict(mapped(anyone), &emptied), OperatorVerdict::NotListed, "{anyone}, mapped");
        }
    }

    /// The gate a node starts with, from its RPC section: the same three cases, read from
    /// the config as `Node::start` hands it over. The gossip peers are literal addresses, so
    /// nothing is looked up.
    /// Caught mutant: treat a present empty list as an absent one; take the port, or the text
    /// after the last colon of a bracketed address, for the peer's host.
    #[test]
    fn the_gate_a_node_starts_with_follows_its_config() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let section = |operator_allow: Option<Vec<String>>| HkRpcConfig {
            enabled: true,
            gossip_peers: texts(&["http://192.0.2.7:26000", "http://[2001:db8::7]:26000/", "http://127.0.0.1:26001", "http://"]),
            operator_allow,
            ..HkRpcConfig::default()
        };

        // no key: this machine and every gossip peer's address
        let list = rt.block_on(operator_gate_at_start(&section(None))).list();
        assert_eq!(list.kind(), OperatorListKind::Default);
        assert_eq!(list.entries(), 5, "this machine and one entry per gossip peer, the unreadable one included");
        assert_eq!(verdict(ip("192.0.2.7"), &list), OperatorVerdict::Served(1));
        assert_eq!(verdict(ip("2001:db8::7"), &list), OperatorVerdict::Served(2));
        assert_eq!(verdict(ip("127.0.0.1"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("::1"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("198.51.100.9"), &list), OperatorVerdict::NotListed);

        // the key: this machine and its entries, the gossip peers no longer
        let written = texts(&["198.51.100.9", "not an entry", "203.0.113.0/24"]);
        let list = rt.block_on(operator_gate_at_start(&section(Some(written)))).list();
        assert_eq!(list.kind(), OperatorListKind::Configured);
        assert_eq!(list.entries(), 4);
        assert_eq!(verdict(ip("198.51.100.9"), &list), OperatorVerdict::Served(1));
        assert_eq!(verdict(ip("203.0.113.50"), &list), OperatorVerdict::Served(3));
        assert_eq!(verdict(ip("127.0.0.1"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("192.0.2.7"), &list), OperatorVerdict::NotListed);
        assert_eq!(verdict(ip("2001:db8::7"), &list), OperatorVerdict::NotListed);

        // the key written empty: no one
        let list = rt.block_on(operator_gate_at_start(&section(Some(Vec::new())))).list();
        assert_eq!(list.kind(), OperatorListKind::Configured);
        assert_eq!(list.entries(), 0);
        for anyone in ["127.0.0.1", "::1", "192.0.2.7"] {
            assert_eq!(verdict(ip(anyone), &list), OperatorVerdict::NotListed, "{anyone}");
        }
    }

    /// A node whose RPC listens on one address that is no loopback address serves a call
    /// from that address as a call on its own machine: the address belongs to entry 0, with
    /// the default list and with a configured one, and no entry moves. A wildcard listener, a
    /// loopback listener and a text no address is read from add nothing, and a list written
    /// empty stays empty. A lookup round keeps the address.
    /// Caught mutant: leave the listener's address off the list; add it as an entry of its
    /// own (every later position moves); add a wildcard's address; add it to an emptied list.
    #[test]
    fn the_one_address_the_rpc_listens_on_is_served_as_this_machine() {
        // what is read from `hk_rpc.listen_addr`
        assert_eq!(listener_own_address("192.0.2.50:26000"), Some(ip("192.0.2.50")));
        assert_eq!(listener_own_address("[2001:db8::50]:26000"), Some(ip("2001:db8::50")));
        assert_eq!(listener_own_address("[::ffff:192.0.2.50]:26000"), Some(ip("192.0.2.50")));
        assert_eq!(listener_own_address("127.0.0.1:26000"), Some(ip("127.0.0.1")));
        for none in ["0.0.0.0:26000", "[::]:26000", "[::ffff:0.0.0.0]:26000", "192.0.2.50", "node.example:26000", ""] {
            assert_eq!(listener_own_address(none), None, "{none:?}");
        }

        // the default list: the address is this machine's, the peers keep their positions
        let own = Some(ip("192.0.2.50"));
        let list = default_list_of(&[vec![ip("192.0.2.7")], vec![ip("2001:db8::7")]], own);
        assert_eq!(list.entries(), 3, "no entry is added");
        assert_eq!(list.networks(), 5, "one address more, in entry 0");
        assert_eq!(verdict(ip("192.0.2.50"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(mapped("192.0.2.50"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("127.0.0.1"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("192.0.2.7"), &list), OperatorVerdict::Served(1));
        assert_eq!(verdict(ip("2001:db8::7"), &list), OperatorVerdict::Served(2));
        for neighbour in ["192.0.2.49", "192.0.2.51", "198.51.100.1"] {
            assert_eq!(verdict(ip(neighbour), &list), OperatorVerdict::NotListed, "{neighbour}");
        }
        // a request from that address through a proxy is a forwarded request like any other
        assert_eq!(
            operator_call_verdict(ip("192.0.2.50"), &headers_with("X-Forwarded-For: 203.0.113.9\r\n"), &list),
            OperatorVerdict::Forwarded
        );
        // the list of a later lookup round is made the same way, so the address stays
        assert_eq!(default_list_of(&[vec![ip("192.0.2.7")], vec![ip("2001:db8::7")]], own), list);
        assert_eq!(verdict(ip("192.0.2.50"), &default_list_of(&[vec![], vec![ip("2001:db8::77")]], own)), OperatorVerdict::Served(0));

        // nothing is added for a wildcard, for a loopback address, or without an address
        for nothing in [None, Some(ip("0.0.0.0")), Some(ip("::")), Some(mapped("0.0.0.0")), Some(ip("127.0.0.1")), Some(ip("::1"))] {
            assert_eq!(default_list().with_listener_address(nothing), default_list(), "{nothing:?}");
        }
        assert_eq!(verdict(ip("0.0.0.0"), &default_list().with_listener_address(Some(ip("0.0.0.0")))), OperatorVerdict::NotListed);

        // a configured list: this machine holds the address too; a list written empty holds no one
        let (configured, _) = OperatorList::configured(&texts(&["198.51.100.7"]));
        let configured = configured.with_listener_address(own);
        assert_eq!(configured.entries(), 2);
        assert_eq!(verdict(ip("192.0.2.50"), &configured), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("198.51.100.7"), &configured), OperatorVerdict::Served(1));
        let emptied = OperatorList::configured(&[]).0.with_listener_address(own);
        assert_eq!(emptied.entries(), 0);
        for anyone in ["192.0.2.50", "127.0.0.1", "::1"] {
            assert_eq!(verdict(ip(anyone), &emptied), OperatorVerdict::NotListed, "{anyone}");
        }

        // the gate a node starts with reads the address from its config, in each case
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let section = |listen_addr: &str, operator_allow: Option<Vec<String>>| HkRpcConfig {
            enabled: true,
            listen_addr: listen_addr.to_string(),
            gossip_peers: texts(&["http://192.0.2.7:26000"]),
            operator_allow,
            ..HkRpcConfig::default()
        };
        let list = rt.block_on(operator_gate_at_start(&section("192.0.2.50:26000", None))).list();
        assert_eq!((list.entries(), list.kind()), (2, OperatorListKind::Default));
        assert_eq!(verdict(ip("192.0.2.50"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("192.0.2.7"), &list), OperatorVerdict::Served(1));
        let list = rt.block_on(operator_gate_at_start(&section("192.0.2.50:26000", Some(texts(&["198.51.100.7"]))))).list();
        assert_eq!(verdict(ip("192.0.2.50"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("192.0.2.7"), &list), OperatorVerdict::NotListed);
        let list = rt.block_on(operator_gate_at_start(&section("192.0.2.50:26000", Some(Vec::new())))).list();
        assert_eq!(verdict(ip("192.0.2.50"), &list), OperatorVerdict::NotListed);
        let list = rt.block_on(operator_gate_at_start(&section("0.0.0.0:26000", None))).list();
        assert_eq!(list.networks(), 3, "a wildcard listener: loopback and the peer");
        assert_eq!(verdict(ip("192.0.2.50"), &list), OperatorVerdict::NotListed);
    }

    /// A caller is judged by its canonical address: an IPv4 caller that a socket reports in
    /// the IPv6-mapped form matches the IPv4 entry, the mapped IPv4 loopback is this machine,
    /// and so is IPv6 loopback.
    /// Caught mutant: compare the address before making it canonical.
    #[test]
    fn a_mapped_address_counts_as_its_ipv4_address() {
        let list = default_list();
        assert_eq!(mapped("192.0.2.7").to_string(), "::ffff:192.0.2.7");
        assert_eq!(verdict(mapped("192.0.2.7"), &list), OperatorVerdict::Served(1));
        assert_eq!(verdict(mapped("127.0.0.1"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(mapped("127.3.2.1"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("::1"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(mapped("192.0.2.8"), &list), OperatorVerdict::NotListed);
        // the same for entries of a configured list: an address, and a network
        let (configured, _) = OperatorList::configured(&texts(&["198.51.100.7", "203.0.113.0/24"]));
        assert_eq!(verdict(mapped("198.51.100.7"), &configured), OperatorVerdict::Served(1));
        assert_eq!(verdict(mapped("203.0.113.200"), &configured), OperatorVerdict::Served(2));
        assert_eq!(verdict(mapped("198.51.100.8"), &configured), OperatorVerdict::NotListed);
        // and for a peer whose address reached the list in the mapped form
        let from_mapped = OperatorList::default_for(&[vec![mapped("192.0.2.7")]]);
        assert_eq!(from_mapped, OperatorList::default_for(&[vec![ip("192.0.2.7")]]));
        assert_eq!(verdict(ip("192.0.2.7"), &from_mapped), OperatorVerdict::Served(1));
    }

    /// A request that carries one of the forwarding headers is not an operator call,
    /// however the header is spelled: any case, with other forwarding headers beside it, its
    /// value on a continuation line, its name on a continuation line, a blank before the
    /// colon, lines that end in a lone LF. A header that only mentions one of the names in its
    /// value, or whose name merely contains one, is not a forwarding header. An address that
    /// is not listed is refused as not listed, whatever its headers say.
    /// Caught mutant: compare the names with case; look at the first forwarding header only;
    /// skip lines that start with a blank; take a name off the list.
    #[test]
    fn a_forwarding_header_is_seen_in_every_spelling() {
        let list = default_list();
        let loopback = ip("127.0.0.1");
        // the list, name by name, and the text that names it to a refused caller
        assert_eq!(
            FORWARDING_HEADERS,
            [
                "x-forwarded-for", "x-real-ip", "forwarded", "via", "x-forwarded-host", "x-forwarded-proto",
                "cf-connecting-ip", "true-client-ip", "x-client-ip",
            ]
        );
        for name in FORWARDING_HEADERS {
            assert!(FORWARDING_HEADERS_TEXT.contains(name), "{name} is named to a refused caller");
            // each name alone marks a request, in lower case and in upper case
            for spelled in [name.to_string(), name.to_uppercase()] {
                let headers = headers_with(&format!("{spelled}: 203.0.113.9\r\n"));
                assert_eq!(operator_call_verdict(loopback, &headers, &list), OperatorVerdict::Forwarded, "{spelled}");
                assert_eq!(operator_call_verdict(ip("192.0.2.7"), &headers, &list), OperatorVerdict::Forwarded, "{spelled} from a listed peer");
                assert_eq!(operator_call_verdict(ip("198.51.100.1"), &headers, &list), OperatorVerdict::NotListed, "{spelled} from a stranger");
            }
        }
        let forwarded = [
            // the marks a proxy or an edge network adds beside the caller's address
            "Via: 1.1 edge.example\r\n",
            "via: 1.1 edge.example\r\n",
            "X-Forwarded-Host: node.example\r\n",
            "X-Forwarded-Proto: https\r\n",
            "CF-Connecting-IP: 203.0.113.9\r\n",
            "True-Client-IP: 203.0.113.9\r\n",
            "X-Client-IP: 203.0.113.9\r\n",
            "X-Note: a\r\n Via: 1.1 edge.example\r\n",
            "X-Client-IP :\r\n 203.0.113.9\r\n",
            "x-forwarded-for: 203.0.113.9\r\n",
            "X-Forwarded-For: 203.0.113.9\r\n",
            "X-FORWARDED-FOR: 203.0.113.9\r\n",
            "x-real-ip: 203.0.113.9\r\n",
            "X-Real-IP: 203.0.113.9\r\n",
            "X-REAL-IP:203.0.113.9\r\n",
            "forwarded: for=203.0.113.9\r\n",
            "Forwarded: for=203.0.113.9;proto=https\r\n",
            "FORWARDED: for=\"[2001:db8::9]\"\r\n",
            // two forwarding headers, and one of each
            "X-Forwarded-For: 203.0.113.9\r\nX-Real-IP: 203.0.113.9\r\n",
            "X-Note: a\r\nForwarded: for=203.0.113.9\r\nX-Forwarded-For: 203.0.113.9\r\nX-Real-IP: 203.0.113.9\r\n",
            // an empty value, and a value on a continuation line
            "X-Forwarded-For:\r\n",
            "X-Forwarded-For:\r\n 203.0.113.9\r\n",
            "X-Real-IP:\r\n\t203.0.113.9\r\n",
            "Forwarded:\r\n  for=203.0.113.9;\r\n  proto=https\r\n",
            // the name on a continuation line of another header
            "X-Note: a\r\n X-Forwarded-For: 203.0.113.9\r\n",
            "X-Note: a\r\n\tforwarded: for=203.0.113.9\r\n",
            // a blank before the colon
            "X-Forwarded-For : 203.0.113.9\r\n",
            "x-real-ip\t: 203.0.113.9\r\n",
            // lines that end in a lone LF, or a lone CR
            "X-Note: a\nX-Forwarded-For: 203.0.113.9\n",
            "X-Note: a\rForwarded: for=203.0.113.9\r",
        ];
        for extra in forwarded {
            let headers = headers_with(extra);
            assert_eq!(operator_call_verdict(loopback, &headers, &list), OperatorVerdict::Forwarded, "{extra:?}");
            assert_eq!(operator_call_verdict(ip("::1"), &headers, &list), OperatorVerdict::Forwarded, "{extra:?} from ::1");
            assert_eq!(operator_call_verdict(ip("192.0.2.7"), &headers, &list), OperatorVerdict::Forwarded, "{extra:?} from a listed peer");
            // the block as the server reads it (lower case throughout)
            assert_eq!(operator_call_verdict(loopback, &headers.to_lowercase(), &list), OperatorVerdict::Forwarded, "{extra:?}, lower case");
            // an address that is not listed is not listed
            assert_eq!(operator_call_verdict(ip("198.51.100.1"), &headers, &list), OperatorVerdict::NotListed, "{extra:?} from a stranger");
        }
        let not_forwarded = [
            "",
            "X-Note: forwarded: for=203.0.113.9\r\n",
            "User-Agent: x-forwarded-for\r\n",
            "X-Note: x-real-ip: 203.0.113.9\r\n",
            "X-Forwarded-Port: 443\r\n",
            "X-Forwarded-Hosts: node.example\r\n",
            "X-Real-IP-Note: 203.0.113.9\r\n",
            "Not-Forwarded: for=203.0.113.9\r\n",
            "X-Via: 1.1 edge.example\r\n",
            "Via-Note: 1.1 edge.example\r\n",
            "User-Agent: via true-client-ip\r\n",
            "X-Note: via: 1.1 edge.example\r\n",
            "X-Client-IP-Note: 203.0.113.9\r\n",
            "Origin: https://page.example\r\n",
        ];
        for extra in not_forwarded {
            let headers = headers_with(extra);
            assert_eq!(operator_call_verdict(loopback, &headers, &list), OperatorVerdict::Served(0), "{extra:?}");
            assert_eq!(operator_call_verdict(ip("192.0.2.7"), &headers, &list), OperatorVerdict::Served(1), "{extra:?} from a listed peer");
        }
    }

    /// What a refused caller reads: the method, why, and what to do. The answer for an
    /// address that is not listed promises the node's own machine as the way in unless the
    /// list was emptied, and the lists keep that promise: this machine is served by every
    /// list that has an entry.
    #[test]
    fn a_refused_caller_reads_what_to_do() {
        assert_eq!(operator_refusal_text("hk_submitRotation", OperatorVerdict::Served(0)), None);
        assert_eq!(
            operator_refusal_text("hk_submitRotation", OperatorVerdict::NotListed).as_deref(),
            Some("hk_submitRotation is an operator method and this address is not on this node's operator list. The node's operator adds it to hk_rpc.operator_allow in config.toml and restarts the node; until then a certificate or a transaction can be handed to this node on its own machine (its loopback address is always served unless the list was emptied)")
        );
        for method in OPERATOR_METHODS {
            let not_listed = operator_refusal_text(method, OperatorVerdict::NotListed).expect("a text");
            assert!(not_listed.starts_with(&format!("{method} is an operator method")), "{not_listed}");
            let forwarded = operator_refusal_text(method, OperatorVerdict::Forwarded).expect("a text");
            assert!(forwarded.starts_with(&format!("{method} is an operator method")), "{forwarded}");
            assert!(forwarded.contains("operator methods are not served through a proxy"), "{forwarded}");
            assert!(!forwarded.contains("hk_rpc.operator_allow"), "a proxied request is not cured by a list entry: {forwarded}");
        }
        // the promise of the text
        let lists = [
            default_list(),
            OperatorList::default_for(&[]),
            OperatorList::configured(&texts(&["198.51.100.7"])).0,
            OperatorList::configured(&texts(&["not an entry"])).0,
        ];
        for list in &lists {
            for loopback in [ip("127.0.0.1"), ip("::1"), mapped("127.0.0.1")] {
                assert_eq!(verdict(loopback, list), OperatorVerdict::Served(0), "{loopback} on {list:?}");
            }
        }
    }

    /// A documentation address by number: 1,000 of them are 1,000 addresses. They lie in a
    /// subnet of their own, so none of them is an address the lists of these tests name.
    fn stranger(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, n))
    }

    /// The table that bounds the refusal lines: 1,000 refused addresses are at most 16 rows
    /// and 16 lines, an address is named once per interval, and a row is given to another
    /// address only when its own interval has passed. Every instant is the start plus a
    /// number of seconds: the test reads no clock after its first line.
    /// Caught mutant: name every refusal; let the table grow past its bound; name an address
    /// again before its interval has passed; never name again an address that was named once.
    #[test]
    fn refusal_lines_are_bounded() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let interval = OPERATOR_LOG_INTERVAL.as_secs();
        assert_eq!(interval, 600);
        assert_eq!(OPERATOR_REFUSAL_ROWS, 16);

        let mut table: RefusalLines<IpAddr> = RefusalLines::new(OPERATOR_REFUSAL_ROWS);
        let mut lines = 0u64;
        let mut unnamed = 0u64;
        // 1,000 addresses, three times within the first interval
        for round in 0..3u64 {
            for n in 0..1_000u16 {
                match table.note(stranger(n), at(round * 100)) {
                    Some(before) => {
                        assert_eq!(before, 0, "nothing went unnamed before the first sixteen lines");
                        lines += 1;
                    }
                    None => unnamed += 1,
                }
                assert!(table.rows() <= OPERATOR_REFUSAL_ROWS);
            }
        }
        assert_eq!(lines, 16, "the first sixteen addresses, once each");
        assert_eq!(unnamed, 3_000 - 16);
        assert_eq!(table.rows(), 16);
        // one second before the interval ends: still no line for a named address
        assert_eq!(table.note(stranger(0), at(interval - 1)), None);
        unnamed += 1;
        // at the interval: the address is named again, and the line carries what went unnamed
        assert_eq!(table.note(stranger(0), at(interval)), Some(unnamed));
        assert_eq!(table.note(stranger(0), at(interval + 1)), None);
        // an address the table does not hold takes a row whose interval has passed
        assert_eq!(table.note(stranger(5_000), at(interval + 2)), Some(1));
        assert_eq!(table.note(stranger(5_000), at(interval + 3)), None);
        assert_eq!(table.rows(), 16);

        // a full table whose rows were all named within the interval gives no row away
        let mut full: RefusalLines<IpAddr> = RefusalLines::new(OPERATOR_REFUSAL_ROWS);
        for n in 0..16u16 {
            assert_eq!(full.note(stranger(n), at(u64::from(n))), Some(0));
        }
        assert_eq!(full.note(stranger(100), at(interval - 1)), None, "the oldest row was named 599 s ago");
        assert_eq!(full.note(stranger(100), at(interval)), Some(1), "the oldest row's interval has passed");
        assert_eq!(full.note(stranger(101), at(interval)), None, "the next row's has not");
        assert_eq!(full.rows(), 16);

        // one address, refused once a second for two intervals and a second: three lines
        let mut one: RefusalLines<IpAddr> = RefusalLines::new(OPERATOR_REFUSAL_ROWS);
        let named = (0..=2 * interval).filter(|secs| one.note(stranger(7), at(*secs)).is_some()).count();
        assert_eq!(named, 3, "at 0 s, at 600 s and at 1,200 s");
        assert_eq!(one.rows(), 1);

        // a table of another size holds that size
        let mut small: RefusalLines<&str> = RefusalLines::new(2);
        assert_eq!(small.note("a", at(0)), Some(0));
        assert_eq!(small.note("b", at(0)), Some(0));
        assert_eq!(small.note("c", at(0)), None);
        assert_eq!(small.rows(), 2);
    }

    /// The gate counts what it judges: every refusal in one number, every served call under
    /// the position of its entry, a zero for an entry nothing came from. The counts name
    /// positions and no address. A list put in place of the gate's own is what the next call
    /// is judged against, and the counts stay.
    /// Caught mutant: count a refusal as served or not at all; count every served call under
    /// position 0; answer the addresses of the list.
    #[test]
    fn the_gate_counts_refusals_and_served_calls_per_entry() {
        let counters = own_counters();
        let gate = OperatorGate::with_counters(default_list(), counters);
        assert_eq!(counters.refused(), 0);
        assert_eq!(counters.served(), vec![0, 0, 0], "one count per entry from the start");
        let now = Instant::now();
        let plain = headers_with("");
        let through_a_proxy = headers_with("X-Forwarded-For: 203.0.113.9\r\n");

        for _ in 0..3 {
            assert_eq!(gate.judge("hk_gossipTxs", ip("127.0.0.1"), &plain, now), OperatorVerdict::Served(0));
        }
        assert_eq!(gate.judge("hk_submitRotation", ip("192.0.2.7"), &plain, now), OperatorVerdict::Served(1));
        assert_eq!(gate.judge("hk_submitRotation", mapped("192.0.2.7"), &plain, now), OperatorVerdict::Served(1));
        assert_eq!(gate.judge("hk_submitRotation", ip("198.51.100.1"), &plain, now), OperatorVerdict::NotListed);
        assert_eq!(gate.judge("hk_gossipTxs", ip("198.51.100.2"), &plain, now), OperatorVerdict::NotListed);
        assert_eq!(gate.judge("hk_submitSetChange", ip("127.0.0.1"), &through_a_proxy, now), OperatorVerdict::Forwarded);
        assert_eq!(gate.judge("hk_submitBundle", ip("192.0.2.7"), &through_a_proxy, now), OperatorVerdict::Forwarded);

        assert_eq!(counters.refused(), 4);
        assert_eq!(counters.served(), vec![3, 2, 0]);
        let shown = counters.to_json();
        assert_eq!(shown, json!({"operator_refused": 4, "operator_served": [3, 2, 0]}));
        let text = shown.to_string();
        for address in ["192.0.2", "2001:db8", "127.0.0", "198.51.100"] {
            assert!(!text.contains(address), "{text}");
        }
        // the refusal lines of the gate stay within the table's bound
        for n in 0..1_000u16 {
            assert_eq!(gate.judge("hk_gossipTxs", stranger(n), &plain, now), OperatorVerdict::NotListed);
        }
        assert_eq!(counters.refused(), 1_004);
        assert!(gate.refusals.lock().unwrap().rows() <= OPERATOR_REFUSAL_ROWS);

        // the same list again changes nothing; another address under the second peer's entry
        // is what the next call is judged against
        assert!(!gate.replace(default_list()));
        assert!(gate.replace(OperatorList::default_for(&[vec![ip("192.0.2.7")], vec![ip("2001:db8::77")]])));
        assert_eq!(gate.judge("hk_gossipTxs", ip("2001:db8::7"), &plain, now), OperatorVerdict::NotListed);
        assert_eq!(gate.judge("hk_gossipTxs", ip("2001:db8::77"), &plain, now), OperatorVerdict::Served(2));
        assert_eq!(counters.refused(), 1_005);
        assert_eq!(counters.served(), vec![3, 2, 1]);
    }

    /// `hk_chainInfo.rpc` shows the process's counts: `operator_refused` is a number that
    /// lies between two reads of the process's count taken around the call (other tests may
    /// raise it meanwhile), and `operator_served` a row of numbers with one place per entry
    /// of the node's list. A call the node's gate refuses is in the answer that follows.
    /// Caught mutant: take the `rpc` object or one of its keys out of the answer; answer the
    /// counts of something other than the node's gate.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_shows_the_operator_counts_of_the_process() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        // the gate as `Node::start` makes it: it counts into the process's counters
        let gate = OperatorGate::for_node(OperatorList::default_for(&[vec![ip("192.0.2.7")], vec![], vec![ip("192.0.2.9")]]));

        let before = OPERATOR_COUNTERS.refused();
        let r = dispatch("hk_chainInfo", &json!({}), &h);
        let after = OPERATOR_COUNTERS.refused();
        let rpc = &r["result"]["rpc"];
        let shown = rpc["operator_refused"].as_u64().unwrap_or_else(|| panic!("{r}"));
        assert!(before <= shown && shown <= after, "{before} <= {shown} <= {after}");
        let served = rpc["operator_served"].as_array().unwrap_or_else(|| panic!("{r}"));
        assert!(served.len() >= 4, "one place per entry of the node's list: {rpc}");
        assert!(served.iter().all(Value::is_u64), "{rpc}");
        // what the answer held before is still there
        assert!(r["result"]["process"]["proof_check_panics"].is_u64(), "{r}");
        assert!(r["result"]["activations"].is_object(), "{r}");

        // a refused and a served call of the node's gate are in the next answer
        let served_before: u64 = served.iter().filter_map(Value::as_u64).sum();
        let now = Instant::now();
        assert_eq!(gate.judge("hk_gossipTxs", ip("198.51.100.1"), &headers_with(""), now), OperatorVerdict::NotListed);
        assert_eq!(gate.judge("hk_gossipTxs", ip("192.0.2.9"), &headers_with(""), now), OperatorVerdict::Served(3));
        let r = dispatch("hk_chainInfo", &json!({}), &h);
        let rpc = &r["result"]["rpc"];
        assert!(rpc["operator_refused"].as_u64().unwrap_or_else(|| panic!("{r}")) > shown, "{rpc}");
        let served_after: u64 = rpc["operator_served"].as_array().unwrap_or_else(|| panic!("{r}")).iter().filter_map(Value::as_u64).sum();
        assert!(served_after > served_before, "{rpc}");
    }

    /// What the lookups of the gossip peers' hosts make of the default list: a name that
    /// gives several addresses lists them all under its one entry; a name that gives none
    /// lists nothing, and the list is made all the same (the node starts); a later round that
    /// gives nothing for a peer keeps what the peer was known by; a name that moves is
    /// followed; an entry never changes its position.
    /// Caught mutant: take the first address of an answer only; forget a peer's addresses
    /// when a round gives none; drop the entry of a name that did not resolve.
    #[test]
    fn a_peer_name_lists_every_address_it_resolves_to_and_an_unresolved_name_lists_none() {
        // the first round, at start: a literal address, a name with four answers (unordered,
        // one twice, one in the mapped form), a name that did not resolve, an unreadable entry
        let at_start = vec![
            Some(vec![ip("192.0.2.7")]),
            Some(vec![ip("198.51.100.2"), ip("198.51.100.1"), ip("198.51.100.2"), mapped("198.51.100.3"), ip("2001:db8::5")]),
            None,
            None,
        ];
        let held = peer_addresses(&[], &at_start);
        assert_eq!(
            held,
            vec![
                vec![ip("192.0.2.7")],
                vec![ip("198.51.100.1"), ip("198.51.100.2"), ip("198.51.100.3"), ip("2001:db8::5")],
                vec![],
                vec![],
            ]
        );
        let list = OperatorList::default_for(&held);
        assert_eq!(list.entries(), 5, "this machine and one entry per gossip peer");
        assert_eq!(list.networks(), 2 + 1 + 4);
        assert_eq!(verdict(ip("127.0.0.1"), &list), OperatorVerdict::Served(0));
        assert_eq!(verdict(ip("192.0.2.7"), &list), OperatorVerdict::Served(1));
        for of_the_name in ["198.51.100.1", "198.51.100.2", "198.51.100.3", "2001:db8::5"] {
            assert_eq!(verdict(ip(of_the_name), &list), OperatorVerdict::Served(2), "{of_the_name}");
        }
        assert_eq!(verdict(ip("198.51.100.4"), &list), OperatorVerdict::NotListed);

        // a later round: the resolver gives nothing for the first name, and the second name
        // resolves now
        let later = vec![Some(vec![ip("192.0.2.7")]), None, Some(vec![ip("203.0.113.5")]), None];
        let held = peer_addresses(&held, &later);
        let list = OperatorList::default_for(&held);
        assert_eq!(list.entries(), 5);
        for of_the_name in ["198.51.100.1", "198.51.100.2", "198.51.100.3", "2001:db8::5"] {
            assert_eq!(verdict(ip(of_the_name), &list), OperatorVerdict::Served(2), "{of_the_name} is kept");
        }
        assert_eq!(verdict(ip("203.0.113.5"), &list), OperatorVerdict::Served(3));

        // the first name moves: its new address is listed, the old ones no longer
        let moved = vec![Some(vec![ip("192.0.2.7")]), Some(vec![ip("198.51.100.77")]), None, None];
        let held = peer_addresses(&held, &moved);
        let list = OperatorList::default_for(&held);
        assert_eq!(list.entries(), 5);
        assert_eq!(verdict(ip("198.51.100.77"), &list), OperatorVerdict::Served(2));
        assert_eq!(verdict(ip("198.51.100.1"), &list), OperatorVerdict::NotListed);
        assert_eq!(verdict(ip("203.0.113.5"), &list), OperatorVerdict::Served(3), "kept through a round that gave nothing");

        // the same answers in another order are the same list
        let a = peer_addresses(&[], &[Some(vec![ip("198.51.100.2"), ip("198.51.100.1")])]);
        let b = peer_addresses(&[], &[Some(vec![ip("198.51.100.1"), ip("198.51.100.2"), ip("198.51.100.1")])]);
        assert_eq!(OperatorList::default_for(&a), OperatorList::default_for(&b));
    }

    /// One request through `handle_conn`, over a loopback socket, judged as coming from
    /// `peer` (the address `serve` takes from the accepted socket). `extra_headers` are whole
    /// header lines. Returns the status and the JSON body of the answer.
    fn call(h: &SharedHandles, gate: &OperatorGate, peer: IpAddr, extra_headers: &str, method: &str) -> (u16, Value) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
            let addr = listener.local_addr().expect("the port");
            let body = json!({"method": method, "params": {}}).to_string();
            let request = format!(
                "POST / HTTP/1.1\r\nHost: {addr}\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let client = tokio::spawn(async move {
                let mut sock = tokio::net::TcpStream::connect(addr).await.expect("the client connects");
                sock.write_all(request.as_bytes()).await.expect("the request is written");
                let mut answer = Vec::new();
                sock.read_to_end(&mut answer).await.expect("the answer is read");
                answer
            });
            let (mut sock, _) = listener.accept().await.expect("the server accepts");
            handle_conn(&mut sock, peer, h, gate).await.expect("the request is handled");
            drop(sock);
            let answer = client.await.expect("the client ends");
            let answer = String::from_utf8(answer).expect("the answer is text");
            let status: u16 = answer
                .split_ascii_whitespace()
                .nth(1)
                .and_then(|code| code.parse().ok())
                .unwrap_or_else(|| panic!("no status in {answer}"));
            let json_at = answer.find("\r\n\r\n").unwrap_or_else(|| panic!("no body in {answer}")) + 4;
            let body: Value = serde_json::from_str(&answer[json_at..]).unwrap_or_else(|e| panic!("{e}: {answer}"));
            (status, body)
        })
    }

    /// Whether an answer is the gate's refusal (and not the answer of the method's handler).
    fn refused_by_the_gate(status: u16, body: &Value, method: &str) -> bool {
        let text = body["error"].as_str().unwrap_or("");
        status == 403 && text.starts_with(&format!("{method} is an operator method"))
    }

    /// From an address that is not on the list each of the four operator methods is refused,
    /// with an Origin header and without one, and from a listed address each reaches its
    /// handler. Every other method is served to anyone.
    /// Caught mutant: judge by something other than the socket peer's address; leave a method
    /// out of the gate; put `hk_submitTx` or a read behind the gate; ask the gate only when
    /// an Origin header is present.
    #[test]
    fn an_operator_method_is_served_only_to_a_listed_address() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let counters = own_counters();
        let gate = OperatorGate::with_counters(default_list(), counters);
        let origin = "Origin: https://page.example\r\n";

        let strangers = [ip("198.51.100.1"), ip("2001:db8::99"), mapped("198.51.100.1")];
        let mut refused = 0u64;
        for stranger in strangers {
            for method in OPERATOR_METHODS {
                let (status, body) = call(&h, &gate, stranger, "", method);
                assert!(refused_by_the_gate(status, &body, method), "{method} from {stranger}: {status} {body}");
                let text = body["error"].as_str().expect("the refusal's text");
                assert!(text.contains("this address is not on this node's operator list"), "{text}");
                assert!(text.contains("hk_rpc.operator_allow"), "{text}");
                refused += 1;
                // with an Origin header the call is refused too (by the Origin test, which
                // stands in front, or by the gate where a devnet switched that test off)
                let (status, body) = call(&h, &gate, stranger, origin, method);
                assert_eq!(status, 403, "{method} from {stranger} with an Origin: {body}");
                if browser_ops_allowed() {
                    refused += 1;
                }
            }
        }
        assert_eq!(counters.refused(), refused);
        assert_eq!(counters.served(), vec![0, 0, 0], "nothing reached a handler");

        // from listed addresses every one of the four reaches its handler
        let listed = [(ip("127.0.0.1"), 0usize), (ip("::1"), 0), (mapped("127.0.0.1"), 0), (ip("192.0.2.7"), 1), (mapped("192.0.2.7"), 1), (ip("2001:db8::7"), 2)];
        let mut served = vec![0u64, 0, 0];
        for (peer, entry) in listed {
            for method in OPERATOR_METHODS {
                let (status, body) = call(&h, &gate, peer, "", method);
                assert_ne!(status, 403, "{method} from {peer}: {body}");
                assert!(!refused_by_the_gate(status, &body, method), "{method} from {peer}: {body}");
                served[entry] += 1;
            }
            // the handler's own answer: a gossip call that carries no transaction
            let (status, body) = call(&h, &gate, peer, "", "hk_gossipTxs");
            assert_eq!((status, &body), (200, &json!({"result": {"admitted": 0, "dropped": 0}})), "from {peer}");
            served[entry] += 1;
            // and a certificate call that carries none hears so from the handler
            let (status, body) = call(&h, &gate, peer, "", "hk_submitRotation");
            assert_eq!(status, 400, "from {peer}: {body}");
            assert!(body["error"].as_str().unwrap_or("").starts_with("params.cert required"), "{body}");
            served[entry] += 1;
        }
        assert_eq!(counters.served(), served);
        assert_eq!(counters.refused(), refused, "no listed call was refused");

        // the Origin test stands in front of the gate: a listed address with an Origin header
        // is refused as a browser page, and the gate is not asked
        if !browser_ops_allowed() {
            for method in OPERATOR_METHODS {
                let (status, body) = call(&h, &gate, ip("127.0.0.1"), origin, method);
                assert_eq!(status, 403, "{method}: {body}");
                assert!(body["error"].as_str().unwrap_or("").ends_with("cannot be called from a browser page"), "{body}");
            }
            assert_eq!(counters.served(), served);
            assert_eq!(counters.refused(), refused);
        }

        // every other method is served to anyone, listed or not, with an Origin or without
        for peer in [ip("198.51.100.1"), ip("127.0.0.1")] {
            for extra in ["", origin] {
                let (status, body) = call(&h, &gate, peer, extra, "hk_getMempool");
                assert_eq!(status, 200, "a read from {peer}: {body}");
                assert!(body["result"].is_object(), "{body}");
                let (status, body) = call(&h, &gate, peer, extra, "hk_chainInfo");
                assert_eq!(status, 200, "a read from {peer}: {body}");
                assert!(body["result"]["rpc"]["operator_refused"].is_u64(), "{body}");
                // a submit with no transaction in it hears so from its handler
                let (status, body) = call(&h, &gate, peer, extra, "hk_submitTx");
                assert_eq!(status, 400, "hk_submitTx from {peer}: {body}");
                assert!(body["error"].as_str().unwrap_or("").starts_with("bad tx"), "{body}");
            }
        }
        assert_eq!(counters.served(), served, "the gate is asked for the operator methods only");
        assert_eq!(counters.refused(), refused);

        // a list written empty refuses this machine too
        let emptied = OperatorGate::with_counters(OperatorList::configured(&[]).0, own_counters());
        for peer in [ip("127.0.0.1"), ip("::1")] {
            for method in OPERATOR_METHODS {
                let (status, body) = call(&h, &emptied, peer, "", method);
                assert!(refused_by_the_gate(status, &body, method), "{method} from {peer}: {status} {body}");
            }
            let (status, _) = call(&h, &emptied, peer, "", "hk_getMempool");
            assert_eq!(status, 200);
        }
    }

    /// A request that carries a forwarding header, from this machine (where a proxy on the
    /// same host connects from), is refused for each of the four operator methods; the same
    /// request for `hk_submitTx` or a read is served.
    /// Caught mutant: look for the forwarding headers only when an Origin header is present;
    /// refuse a forwarded `hk_submitTx` or read.
    #[test]
    fn a_forwarded_request_is_not_an_operator_call() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let counters = own_counters();
        let gate = OperatorGate::with_counters(default_list(), counters);
        let marks = [
            "X-Forwarded-For: 203.0.113.9\r\n",
            "X-Real-IP: 203.0.113.9\r\n",
            "Forwarded: for=203.0.113.9\r\n",
            "x-forwarded-for: 203.0.113.9\r\n",
            "X-FORWARDED-FOR: 203.0.113.9\r\nX-REAL-IP: 203.0.113.9\r\n",
            "X-Forwarded-For:\r\n 203.0.113.9\r\n",
            // a proxy that passes the caller's address on under none of the three names above
            "Via: 1.1 edge.example\r\n",
            "X-Forwarded-Host: node.example\r\n",
            "X-Forwarded-Proto: https\r\n",
            "CF-Connecting-IP: 203.0.113.9\r\n",
            "True-Client-IP: 203.0.113.9\r\n",
            "X-Client-IP: 203.0.113.9\r\n",
        ];
        let mut refused = 0u64;
        for mark in marks {
            for peer in [ip("127.0.0.1"), ip("::1"), ip("192.0.2.7")] {
                for method in OPERATOR_METHODS {
                    let (status, body) = call(&h, &gate, peer, mark, method);
                    assert!(refused_by_the_gate(status, &body, method), "{method} from {peer} with {mark:?}: {status} {body}");
                    let text = body["error"].as_str().expect("the refusal's text");
                    assert!(text.contains("operator methods are not served through a proxy"), "{text}");
                    assert!(text.contains(FORWARDING_HEADERS_TEXT), "the answer names the headers that count: {text}");
                    refused += 1;
                }
            }
            // what a proxy passes on for everybody is served as before
            let (status, body) = call(&h, &gate, ip("127.0.0.1"), mark, "hk_getMempool");
            assert_eq!(status, 200, "a read with {mark:?}: {body}");
            let (status, body) = call(&h, &gate, ip("127.0.0.1"), mark, "hk_submitTx");
            assert_eq!(status, 400, "hk_submitTx with {mark:?}: {body}");
            assert!(body["error"].as_str().unwrap_or("").starts_with("bad tx"), "{body}");
        }
        assert_eq!(counters.refused(), refused);
        assert_eq!(counters.served(), vec![0, 0, 0]);
        // the same callers without the header are served
        let (status, body) = call(&h, &gate, ip("127.0.0.1"), "", "hk_gossipTxs");
        assert_eq!((status, &body), (200, &json!({"result": {"admitted": 0, "dropped": 0}})));
        assert_eq!(counters.served(), vec![1, 0, 0]);
    }
}

/// The RPC's threads and what a call holds. `hk_chainInfo` answers from the published head
/// while the chain lock is held elsewhere; `hk_getValidators` takes no chain lock and leaves
/// the set-change queue free; the asset methods share one conservation walk per height;
/// `hk_getPools` answers each pool as the one-pool view does; a request served through the
/// runtime the node builds runs on the RPC's threads, where a root signature is verified; and
/// handlers that are held leave the accept loop, a cheap read, an operator call and the
/// gossip worker free. The waits here bound a test that fails; none is reached by a test that
/// passes.
///
/// Run: `cargo test --release --offline --locked -p hk-node rpc_threads -- --nocapture`
#[cfg(test)]
mod rpc_threads_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;
    use crate::state::{ChainConstants, ChainHead};
    use hk_consensus::rotation::RotationDomain;
    use hk_consensus::{HkPub, HkValidator, RootSecret};
    use hk_state::assets::{derive_asset_id, AssetPolicy};
    use hk_state::pool::ProofVerifier;
    use std::sync::mpsc;
    use tokio::sync::Semaphore;

    /// The bound of every wait of this module.
    const A_LONG_WAIT: Duration = Duration::from_secs(60);

    /// A head no chain of these tests stands at: every value of it is its own.
    fn a_head() -> ChainHead {
        ChainHead { height: 41, app_hash: [0xA1; 32], fees_burned: 7, set_hash: [0xB2; 32], seats_hash: [0xC3; 32] }
    }

    /// Wait, `limit` at most, until `done` answers true. Answers whether it did.
    fn wait_until(limit: Duration, done: impl Fn() -> bool) -> bool {
        let started = Instant::now();
        while started.elapsed() < limit {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        done()
    }

    /// `method` through `dispatch` on a thread of its own: its answer, or `None` when none
    /// came within `A_LONG_WAIT`.
    fn dispatched_beside(h: &SharedHandles, method: &'static str) -> Option<Value> {
        let (answered, answer) = mpsc::channel();
        let h = h.clone();
        std::thread::spawn(move || {
            let _ = answered.send(dispatch(method, &json!({}), &h));
        });
        answer.recv_timeout(A_LONG_WAIT).ok()
    }

    /// `hk_chainInfo` answers while another thread holds the chain lock, and what it answers
    /// of the chain and of the set is the published head's: height, commitment, fees burned
    /// and the two digests. The fee policy and the activation heights are the constants the
    /// handles were made with. The answer stays the head's when the chain and the set in the
    /// handles are other values.
    /// Caught mutant: leave the chain lock in `hk_chainInfo` (no answer comes while the lock
    /// is held), or answer a value of the chain or of the set in the place of the head's.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_answers_from_the_head_while_the_chain_lock_is_held() {
        let h = SharedHandles::for_tests(mini_chain_with_fee(1, 10));
        assert_eq!(h.constants, ChainConstants::of(&h.chain.lock().unwrap()));
        // made for the chain as given: its height, its commitment, the placeholder set
        {
            let chain = h.chain.lock().unwrap();
            let set = h.validators.lock().unwrap().clone();
            assert_eq!(h.head.get(), ChainHead::of(&chain, &set));
            assert_eq!(h.head.get().app_hash, chain.state_commitment().0);
        }
        h.head.publish(a_head());
        // the chain and the set move on without a head: the answer is the head's all the same
        h.chain.lock().unwrap().height = 99;

        let answered = {
            let _held = h.chain.lock().unwrap();
            dispatched_beside(&h, "hk_chainInfo")
        };
        let info = answered.expect("hk_chainInfo answers while the chain lock is held elsewhere");
        let r = &info["result"];
        assert_eq!(r["height"], json!(41), "{info}");
        assert_eq!(r["app_hash"], json!(hex::encode([0xA1u8; 32])), "{info}");
        assert_eq!(r["set_hash"], json!(hex::encode([0xB2u8; 32])), "{info}");
        assert_eq!(r["seats_hash"], json!(hex::encode([0xC3u8; 32])), "{info}");
        assert_eq!(r["fee"]["burned_micro"], json!("7"), "{info}");
        // the constants of the chain, as the handles hold them
        assert_eq!(r["fee"]["micro"], json!("10"), "{info}");
        assert_eq!(r["fee"]["from_height"], json!(1), "{info}");
        assert_eq!(r["activations"]["mandate_asset_from"], json!(activation_height(h.constants.mandate_asset_from)));
        assert_eq!(r["activations"]["payword_cap_from"], json!(activation_height(h.constants.payword_cap_from)));
        // what the answer held beside the chain's values is still there
        assert!(r["signer"]["silenced"].is_boolean() && r["process"]["proof_check_panics"].is_u64(), "{info}");
        assert!(r["history"]["indexed_txs"].is_u64() && r["rpc"]["operator_refused"].is_u64(), "{info}");
    }

    /// `hk_getValidators` answers while another thread holds the chain lock, and the
    /// set-change queue can be locked meanwhile: the handler reads the height from the head
    /// and never waits for the chain with the queue in its hands.
    /// Caught mutant: read the height from the chain after the queue is taken (the call does
    /// not answer while the lock is held, and the queue cannot be locked).
    #[test]
    #[allow(non_snake_case)]
    fn hk_getValidators_takes_no_chain_lock_and_leaves_the_set_change_queue_free() {
        let h = SharedHandles::for_tests(mini_chain(1));
        let held = h.chain.lock().unwrap();
        let answered = dispatched_beside(&h, "hk_getValidators");
        // whether or not the call has answered, the queue is free for a proposal
        let queue_free = h.pending_set_changes.try_lock().is_ok();
        drop(held);
        assert!(queue_free, "the set-change queue is not held by a call that waits for the chain lock");
        let vals = answered.expect("hk_getValidators answers while the chain lock is held elsewhere");
        assert_eq!(vals["result"]["count"], json!(1), "{vals}");
        assert_eq!(vals["result"]["pending_set_changes"], json!([]), "{vals}");
        let set = h.validators.lock().unwrap().clone();
        assert_eq!(vals["result"]["set_hash"], json!(hex::encode(set.set_hash())), "{vals}");
    }

    /// `mini_chain(2)` with one asset registered by account 1 (block 1) and 300 of it minted
    /// to account 2 (block 2). Returns the chain, at height 2, and the asset.
    fn chain_with_an_asset() -> (hk_state::State, H256) {
        let mut chain = mini_chain(2);
        let asset = derive_asset_id(&acct(1), "A");
        let register = sign_at(
            1,
            0,
            Tx::AssetRegister { asset, symbol: "A".into(), decimals: 6, policy: AssetPolicy::from_flags("mf").unwrap() },
        );
        let mint = sign_at(1, 1, Tx::AssetMint { asset, to: acct(2), amount: 300 });
        for (height, tx) in [(1u64, register), (2, mint)] {
            let receipts = chain.apply_block(height, 10 + height, &[tx]).expect("the block applies");
            assert!(receipts[0].result.is_ok(), "height {height}: {:?}", receipts[0].result);
        }
        (chain, asset)
    }

    /// Calls of `hk_getAssets` and `hk_getAsset` at one height share one walk of the state,
    /// and their answers are the ones a walk per call gives. A page that holds no entry and
    /// an asset that is not registered walk nothing. A call at the next height walks again
    /// and answers the new state's receipts.
    /// Caught mutant: walk at every call; keep the receipts whatever the height (the answer
    /// after the block is the one before it); key the cell by something a block does not move.
    #[test]
    fn asset_calls_at_one_height_share_one_walk_and_a_call_at_the_next_height_walks_again() {
        let (chain, asset) = chain_with_an_asset();
        let chain = Mutex::new(chain);
        let walks = AssetWalks::default();
        let slots = Semaphore::new(1);
        let by_id = json!({"asset": hex::encode(asset.0)});

        let first = get_assets_walked(&chain, &walks, &slots, &json!({}));
        assert_eq!(first["result"]["count"], json!(1), "{first}");
        assert_eq!(first["result"]["assets"][0]["held"], json!("300"), "{first}");
        assert_eq!(walks.walked(), 1);
        let second = get_assets_walked(&chain, &walks, &slots, &json!({}));
        let one = get_asset_walked(&chain, &walks, &slots, &by_id);
        assert_eq!(walks.walked(), 1, "three calls at one height: one walk");
        assert_eq!(second, first);
        assert_eq!(one["result"]["found"], json!(true), "{one}");
        assert_eq!(one["result"]["asset"], first["result"]["assets"][0], "{one}");
        // the shared walk answers what a walk of the call's own answers
        assert_eq!(first, get_assets(&chain, &slots, &json!({})));
        assert_eq!(one, get_asset(&chain, &slots, &by_id));
        // nothing to show a receipt for: no walk
        let empty = get_assets_walked(&chain, &walks, &slots, &json!({"from": 99}));
        assert_eq!((empty["result"]["count"].clone(), empty["result"]["assets"].clone()), (json!(1), json!([])));
        let unknown = get_asset_walked(&chain, &walks, &slots, &json!({"asset": hex::encode([0xEEu8; 32])}));
        assert_eq!(unknown["result"]["found"], json!(false), "{unknown}");
        // a caller past the slot is told to retry: no walk
        {
            let _in_flight = slots.try_acquire().unwrap();
            let busy = get_assets_walked(&chain, &walks, &slots, &json!({}));
            assert!(busy["error"].as_str().unwrap_or("").starts_with("busy"), "{busy}");
        }
        assert_eq!(walks.walked(), 1);

        // the next block mints 5 more: the next call walks, and answers the new state
        {
            let mut st = chain.lock().unwrap();
            let height = st.height + 1;
            let mint = sign_at(1, 2, Tx::AssetMint { asset, to: acct(2), amount: 5 });
            let receipts = st.apply_block(height, 10 + height, &[mint]).expect("the block applies");
            assert!(receipts[0].result.is_ok(), "{:?}", receipts[0].result);
        }
        let third = get_assets_walked(&chain, &walks, &slots, &json!({}));
        assert_eq!(walks.walked(), 2, "a call at a new height walks again");
        assert_eq!(third, get_assets(&chain, &slots, &json!({})), "the answer of a walk of its own");
        assert_eq!(chain.lock().unwrap().asset_conservation(&asset), Some((305, 305)));
        let entry = third["result"]["assets"][0].clone();
        assert_eq!((entry["held"].clone(), entry["circulating"].clone(), entry["conserved"].clone()), (json!("305"), json!("305"), json!(true)));
        let one = get_asset_walked(&chain, &walks, &slots, &by_id);
        assert_eq!(walks.walked(), 2, "and the calls that follow at that height read it");
        assert_eq!(one["result"]["asset"], entry);
        assert_eq!(slots.available_permits(), 1, "the slot comes back");
    }

    /// `hk_getPools` answers each pool as `hk_getPoolInfo` answers it: the root hashed from
    /// the copy the handler takes under the chain lock is the pool's root.
    /// Caught mutant: copy another tree than the pool's, or leave a field out of the copy.
    #[test]
    #[allow(non_snake_case)]
    fn hk_getPools_answers_each_pool_as_hk_getPoolInfo_does() {
        let h = SharedHandles::for_tests(mini_chain(1));
        let pools = dispatch("hk_getPools", &json!({}), &h);
        let info = dispatch("hk_getPoolInfo", &json!({}), &h);
        assert_eq!(pools["result"]["count"], json!(1), "{pools}");
        assert_eq!(pools["result"]["pools"][0], info["result"], "{pools}");
        let chain = h.chain.lock().unwrap();
        let one = &pools["result"]["pools"][0];
        assert_eq!(one["legacy"], json!(true), "{pools}");
        assert_eq!(one["root"], json!(hex::encode(chain.pool.tree.root())), "{pools}");
        assert_eq!(one["latest_anchor"], json!(chain.pool.latest_anchor().map(hex::encode)), "{pools}");
        assert_eq!(one["next_index"], json!(chain.pool.tree.next_index()), "{pools}");
        assert_eq!(one["total_shielded"], json!(chain.pool.total_shielded.to_string()), "{pools}");
        let multi_pool_from =
            if chain.multi_pool_from == u64::MAX { Value::Null } else { json!(chain.multi_pool_from) };
        assert_eq!(pools["result"]["multi_pool_from"], multi_pool_from, "{pools}");
    }

    /// A made-up operational key in the shape of a consensus key: the prefix every key from
    /// `generate_consensus` starts with, then `tag` up to the length. No tree stands behind it.
    fn shaped_key(tag: u8) -> HkPub {
        let mut key = hk_crypto::hashsig::CONSENSUS_PK_PREFIX.to_vec();
        key.resize(hk_crypto::hashsig::CONSENSUS_PK_LEN, tag);
        HkPub(key)
    }

    /// A one-seat set under a real root, at epoch 0, and a certificate of that root for the
    /// seat's next epoch (under the v1 domain: the handles of these tests name no v2 height).
    /// Both are made on a blocking thread of `rt`: signing under a root needs the large stack
    /// those threads have.
    fn a_seat_and_its_certificate(rt: &tokio::runtime::Runtime, seed: u8) -> (HkValidatorSet, RotationCert) {
        rt.block_on(async move {
            tokio::task::spawn_blocking(move || {
                let root = RootSecret::from_seed(&[seed; 32]);
                let seat = HkValidator::new(root.public_bytes().to_vec(), shaped_key(seed), 1);
                let cert = RotationCert::issue(&root, RotationDomain::V1, "", shaped_key(seed.wrapping_add(1)), 1, 0);
                (HkValidatorSet::new([seat]), cert)
            })
            .await
        })
        .expect("the key and the certificate are made on a blocking thread of the RPC's runtime")
    }

    /// The RPC server over `h` on a loopback port, spawned on `rt` as `Node::start` spawns it,
    /// behind a gate of the test's own that lists this machine. Returns the address.
    fn serve_on_a_loopback_port(rt: &tokio::runtime::Runtime, h: &SharedHandles) -> SocketAddr {
        let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).expect("a loopback port");
        let addr = listener.local_addr().expect("the port");
        let counters: &'static OperatorCounters = Box::leak(Box::new(OperatorCounters::new()));
        let gate = OperatorGate::with_counters(OperatorList::default_for(&[]), counters);
        rt.spawn(serve_on(listener, h.clone(), gate));
        addr
    }

    /// One call over HTTP, from the calling thread: the status and the JSON body of the answer.
    fn post(addr: SocketAddr, method: &str, params: Value) -> (u16, Value) {
        use std::io::{Read as _, Write as _};
        let body = json!({"method": method, "params": params}).to_string();
        let mut sock = std::net::TcpStream::connect(addr).expect("the client connects");
        sock.set_read_timeout(Some(A_LONG_WAIT)).expect("a read timeout");
        sock.set_write_timeout(Some(A_LONG_WAIT)).expect("a write timeout");
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(request.as_bytes()).expect("the request is written");
        let mut answer = Vec::new();
        sock.read_to_end(&mut answer).expect("the answer is read");
        let answer = String::from_utf8(answer).expect("the answer is text");
        let status: u16 = answer
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("no status in {answer}"));
        let json_at = answer.find("\r\n\r\n").unwrap_or_else(|| panic!("no body in {answer}")) + 4;
        let body: Value = serde_json::from_str(&answer[json_at..]).unwrap_or_else(|e| panic!("{e}: {answer}"));
        (status, body)
    }

    /// A stand-in verifier that answers as the `EchoVerifier` does and keeps the name of the
    /// thread each check ran on.
    #[derive(Default)]
    struct NamesItsThread {
        echo: EchoVerifier,
        threads: Mutex<Vec<Option<String>>>,
    }

    impl NamesItsThread {
        fn note_the_thread(&self) {
            self.threads.lock().unwrap().push(std::thread::current().name().map(str::to_string));
        }
    }

    impl ProofVerifier for NamesItsThread {
        fn verify_spend(&self, proof: &[u8], expected: &hk_spend_circuit::SpendPublic) -> bool {
            self.note_the_thread();
            self.echo.verify_spend(proof, expected)
        }
        fn verify_mint(&self, proof: &[u8], expected: &hk_spend_circuit::MintPublic) -> bool {
            self.note_the_thread();
            self.echo.verify_mint(proof, expected)
        }
    }

    /// Every thread of the runtime the node builds for the RPC carries the RPC's name, async
    /// workers and blocking threads alike. A request served through that runtime has its
    /// handler run there: the proof of a pool tx is checked on a thread named for the RPC,
    /// and a rotation certificate's root signature is verified there, on the stack those
    /// threads have, with the certificate queued and a certificate whose signature does not
    /// verify refused.
    /// Caught mutant: build the runtime without the thread name or with the default stack;
    /// run the handler on a thread that is not the runtime's.
    #[test]
    fn a_request_runs_on_the_rpc_threads_and_a_root_signature_is_verified_there() {
        let rt = crate::node::build_rpc_runtime(&HkRpcConfig::default()).expect("the RPC's runtime builds");
        assert_eq!(crate::node::RPC_THREAD_NAME, "hk-rpc");
        assert_eq!(rt.metrics().num_workers(), 2, "the default number of async workers");
        let (worker, blocking) = rt.block_on(async {
            let worker =
                tokio::spawn(async { std::thread::current().name().map(str::to_string) }).await.expect("a task");
            let blocking = tokio::task::spawn_blocking(|| std::thread::current().name().map(str::to_string))
                .await
                .expect("a blocking task");
            (worker, blocking)
        });
        assert_eq!(worker.as_deref(), Some("hk-rpc"), "an async worker");
        assert_eq!(blocking.as_deref(), Some("hk-rpc"), "a blocking thread");

        let (set, cert) = a_seat_and_its_certificate(&rt, 0x31);
        let h = SharedHandles::for_tests(mini_chain(2));
        *h.validators.lock().unwrap() = set;
        let verifier = Arc::new(NamesItsThread::default());
        h.mempool.lock().unwrap().set_proof_verifier(verifier.clone());
        let addr = serve_on_a_loopback_port(&rt, &h);

        // a pool tx: its proof is checked once, by the handler, on a thread of the RPC's runtime
        let shield = sign_at(1, 0, echo_mint_payload(1, 0x71));
        let (status, body) = post(addr, "hk_submitTx", json!({"tx": shield}));
        assert_eq!((status, &body["result"]["accepted"]), (200, &json!(true)), "{body}");
        assert_eq!(*verifier.threads.lock().unwrap(), vec![Some("hk-rpc".to_string())]);

        // a certificate whose root signature does not verify: the verification ran and refused it
        let mut forged = cert.clone();
        forged.root_sig[0] ^= 1;
        let (status, body) = post(addr, "hk_submitRotation", json!({"cert": forged}));
        assert_eq!((status, &body["result"]["accepted"]), (200, &json!(false)), "{body}");
        assert!(h.foreign_rotations.lock().unwrap().is_empty());
        // the certificate as its root signed it: verified there and queued
        let (status, body) = post(addr, "hk_submitRotation", json!({"cert": cert}));
        assert_eq!(status, 200, "{body}");
        assert_eq!((&body["result"]["accepted"], &body["result"]["queued"]), (&json!(true), &json!(true)), "{body}");
        assert_eq!(h.foreign_rotations.lock().unwrap().len(), 1);
        // a method whose handler runs on the async worker is served by the same runtime
        let (status, body) = post(addr, "hk_getMempool", json!({}));
        assert_eq!((status, &body["result"]["count"]), (200, &json!(1)), "{body}");
    }

    /// A peer on a loopback port that takes one push (the head, then the body its
    /// content-length names), answers 200 and hands the request over. Returns the peer's RPC
    /// base address and where the request arrives.
    fn a_peer_that_takes_one_push() -> (String, mpsc::Receiver<Vec<u8>>) {
        use std::io::{Read as _, Write as _};
        let peer = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let base = format!("http://{}", peer.local_addr().expect("the port"));
        let (request_seen, requests) = mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = peer.accept() else { return };
            let _ = sock.set_read_timeout(Some(A_LONG_WAIT));
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&chunk[..n]),
                }
                if let Some(head_end) = find_subslice(&request, b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request[..head_end]).to_lowercase();
                    let body_len: usize = head
                        .split("\r\n")
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if request.len() >= head_end + 4 + body_len {
                        break;
                    }
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            let _ = request_seen.send(request);
        });
        (base, requests)
    }

    /// Handlers that are held leave the rest of the RPC free. The test holds the chain lock,
    /// and three calls of methods that take a slot (one asset walk, two path builds: more
    /// than the runtime has async workers) take their slots and wait for it. Meanwhile the
    /// server accepts a connection and answers `hk_chainInfo` from the head, an operator call
    /// carries a rotation certificate through its verification into the queue, and the gossip
    /// worker pushes a transaction to its peer. When the lock is released the three calls
    /// answer and their slots come back.
    /// Caught mutant: run the handlers that take a slot on the async workers (the third call
    /// is never read, and nothing else is answered); take the chain lock in `hk_chainInfo` or
    /// for the tip of a certificate; spawn the gossip worker on a runtime nobody drives.
    #[test]
    fn handlers_that_are_held_leave_the_accept_loop_a_cheap_read_an_operator_call_and_the_gossip_worker_free() {
        let rt = crate::node::build_rpc_runtime(&HkRpcConfig::default()).expect("the RPC's runtime builds");
        assert_eq!(rt.metrics().num_workers(), 2, "three held calls are more than the async workers");
        let (set, cert) = a_seat_and_its_certificate(&rt, 0x41);
        let mut h = SharedHandles::for_tests(mini_chain(2));
        *h.validators.lock().unwrap() = set;
        h.head.publish(a_head());
        // this node's gossip worker on the RPC's runtime, with one peer
        let (peer_base, pushes) = a_peer_that_takes_one_push();
        h.gossip = Some(crate::gossip::spawn(rt.handle(), vec![peer_base]));
        let addr = serve_on_a_loopback_port(&rt, &h);

        let held = h.chain.lock().unwrap();
        let waiting: Vec<std::thread::JoinHandle<(u16, Value)>> = vec![
            std::thread::spawn(move || post(addr, "hk_getAssets", json!({}))),
            std::thread::spawn(move || post(addr, "hk_getPoolPath", json!({"index": 0}))),
            std::thread::spawn(move || post(addr, "hk_getPoolPath", json!({"index": 0}))),
        ];
        let all_held =
            wait_until(A_LONG_WAIT, || ASSET_SCAN.available_permits() == 0 && POOL_PATH.available_permits() == 0);
        assert!(all_held, "the three calls are in their handlers, each with its slot, waiting for the chain lock");

        // the accept loop takes a connection and a cheap read answers, from the head
        let (status, info) = post(addr, "hk_chainInfo", json!({}));
        assert_eq!((status, &info["result"]["height"]), (200, &json!(41)), "{info}");
        // an operator call: the certificate is verified and queued
        let (status, body) = post(addr, "hk_submitRotation", json!({"cert": cert}));
        assert_eq!(status, 200, "{body}");
        assert_eq!((&body["result"]["accepted"], &body["result"]["queued"]), (&json!(true), &json!(true)), "{body}");
        // the gossip worker pushes
        h.gossip.as_ref().expect("gossip is on").enqueue(transfer(1, 0));
        let push = pushes.recv_timeout(A_LONG_WAIT).expect("the gossip worker pushed to its peer");
        let push = String::from_utf8_lossy(&push).to_string();
        assert!(push.starts_with("POST / HTTP/1.1\r\n") && push.contains("\"hk_gossipTxs\""), "the push of the worker");
        // all of that while the three calls were held
        assert_eq!((ASSET_SCAN.available_permits(), POOL_PATH.available_permits()), (0, 0));

        // the lock is released: each held call answers, and the slots come back
        drop(held);
        let answers: Vec<(u16, Value)> =
            waiting.into_iter().map(|call| call.join().expect("the held call answers")).collect();
        assert_eq!((answers[0].0, &answers[0].1["result"]["count"]), (200, &json!(0)), "{}", answers[0].1);
        for (status, body) in &answers[1..] {
            assert_eq!(*status, 400, "{body}");
            assert!(body["error"].as_str().unwrap_or("").contains("out of range (pool has 0 commitments)"), "{body}");
        }
        let slots_back = wait_until(A_LONG_WAIT, || {
            ASSET_SCAN.available_permits() == 1 && POOL_PATH.available_permits() == POOL_PATH_SLOTS
        });
        assert!(slots_back, "every slot comes back");
    }

    /// A read that takes the chain lock waits for it on a blocking thread and holds no async
    /// worker. On a runtime with ONE async worker, while another thread holds the chain lock,
    /// each of the ten such reads is started and is not answered, the worker is free after
    /// each of them, and `hk_chainInfo` answers on it, from the head. When the lock is
    /// released every read answers what its handler answers.
    /// Caught mutant: take one of the ten names off `BLOCKING_METHODS` (its first poll then
    /// waits for the lock on the async worker, and returns with an answer only when the
    /// holder gives the lock up at the end of its long wait).
    #[test]
    fn reads_that_wait_for_the_chain_lock_hold_no_async_worker() {
        use std::future::Future as _;
        use std::task::Poll;

        let h = SharedHandles::for_tests(mini_chain(2));
        h.head.publish(a_head());
        let id = hex::encode(acct(1).0);
        let readers: Vec<(&'static str, Value)> = vec![
            ("hk_getAccount", json!({"id": id})),
            ("hk_balance", json!({"id": id, "asset": hex::encode(ASSET.0)})),
            ("hk_balance", json!({"id": hex::encode(acct(2).0), "asset": hex::encode(ASSET.0)})),
            ("hk_mandateAvailable", json!({"leaf": id})),
            ("hk_getMandate", json!({"id": id})),
            ("hk_getChannel", json!({"id": id})),
            ("hk_getPoolInfo", json!({})),
            ("hk_getPools", json!({})),
            ("hk_getPoolLeaves", json!({})),
            ("hk_getPoolNotes", json!({})),
            ("hk_nullifierSpent", json!({"nullifier": id})),
        ];
        for name in [
            "hk_getAccount", "hk_balance", "hk_mandateAvailable", "hk_getMandate", "hk_getChannel", "hk_getPoolInfo",
            "hk_getPools", "hk_getPoolLeaves", "hk_getPoolNotes", "hk_nullifierSpent",
        ] {
            assert!(readers.iter().any(|(method, _)| *method == name), "{name} is driven below");
        }

        // Another thread holds the chain lock until it is told to let go. It lets go by
        // itself after the long wait, so a test that fails ends.
        let (let_go, told) = mpsc::channel::<()>();
        let (holding, is_held) = mpsc::channel::<()>();
        let holder = {
            let h = h.clone();
            std::thread::spawn(move || {
                let _held = h.chain.lock().unwrap();
                let _ = holding.send(());
                let _ = told.recv_timeout(A_LONG_WAIT);
            })
        };
        is_held.recv_timeout(A_LONG_WAIT).expect("the chain lock is held by the other thread");

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let answers: Vec<Value> = rt.block_on(async {
            let mut calls = Vec::with_capacity(readers.len());
            for (method, params) in &readers {
                let mut call = Box::pin(run_handler(method, params.clone(), &h));
                // one poll on this, the only async worker: the read is started and waits
                let first = std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx))).await;
                assert!(first.is_pending(), "{method} is not answered while the chain lock is held, and its poll returns");
                calls.push(call);
            }
            // every read waits, and the worker answers a read that takes no chain lock
            let info = run_handler("hk_chainInfo", json!({}), &h).await;
            assert_eq!(info["result"]["height"], json!(41), "{info}");
            let_go.send(()).expect("the holder still waits");
            let mut answers = Vec::with_capacity(calls.len());
            for call in calls {
                answers.push(call.await);
            }
            answers
        });
        holder.join().expect("the holder ends");

        for ((method, params), answer) in readers.iter().zip(&answers) {
            assert_eq!(answer, &dispatch(method, params, &h), "{method}");
            assert!(answer.get("result").is_some(), "{method}: {answer}");
        }
        assert_eq!(answers[1]["result"]["amount"], json!("1000"), "{}", answers[1]);
    }
}

/// `hk_chainInfo.signer`: the state word and the registered flag, served from the signer
/// gauge beside the fields the object held before.
///
/// Run: `cargo test --release --offline --locked -p hk-node signer_state_field -- --nocapture`
#[cfg(test)]
mod signer_state_field_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;
    use crate::state::SignerGauge;
    use hk_consensus::hashsig_scheme::NoSignature;

    /// `hk_chainInfo.signer.state` is one word for where the seat's key stands, and
    /// `key_registered` says whether the registered key is this node's: for a tree that signs,
    /// a key that is held, a tree that is used up, a key that is not the registered one, a
    /// seat without a tree, and a node without a seat (null there). `remaining` counts leaves
    /// only for a tree that signs. `epoch`, `capacity` and `silenced` stay as they were.
    /// Caught mutant: answer a fixed word under `state`; leave `key_registered` out, or answer
    /// true for a key that is not registered; show the leaf count of a key that is held.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_shows_the_state_word_and_the_registered_flag_for_each_state_of_the_signer() {
        let h = SharedHandles::for_tests(mini_chain(1));
        let signer = |h: &SharedHandles| dispatch("hk_chainInfo", &json!({}), h)["result"]["signer"].clone();

        // Handles that no node made: no seat.
        let shown = signer(&h);
        assert_eq!((&shown["state"], &shown["key_registered"]), (&json!("no-seat"), &Value::Null), "{shown}");
        assert!(
            shown["epoch"].is_u64()
                && shown["remaining"].is_u64()
                && shown["capacity"].is_u64()
                && shown["silenced"].is_boolean(),
            "every field the signer object held is still there: {shown}"
        );

        let held = NoSignature::NotReadable {
            epoch: 3,
            path: std::path::PathBuf::from("consensus_state_e3.bin"),
            reason: "it cannot be read".to_string(),
        };
        let unregistered = NoSignature::KeyNotRegistered { epoch: 3 };
        let no_tree = NoSignature::NoTree;
        let cases = [
            (SignerGauge::of(true, 3, None, 120), "signing", json!(true), 120u64),
            (SignerGauge::of(true, 3, Some(&held), 0), "held", json!(true), 0),
            (SignerGauge::of(true, 3, None, 0), "used-up", json!(true), 0),
            (SignerGauge::of(true, 3, Some(&unregistered), 77), "key-not-registered", json!(false), 0),
            (SignerGauge::of(true, 3, Some(&no_tree), 0), "no-tree", json!(true), 0),
            (SignerGauge::of(false, 3, None, 120), "no-seat", Value::Null, 0),
        ];
        for (gauge, word, registered, remaining) in cases {
            *h.signer_gauge.lock().unwrap() = gauge;
            let shown = signer(&h);
            assert_eq!(shown["state"], json!(word), "{shown}");
            assert_eq!(shown["key_registered"], registered, "{word}: {shown}");
            assert_eq!(shown["remaining"], json!(remaining), "{word}: {shown}");
            assert_eq!(shown["epoch"], json!(3), "{word}: {shown}");
            assert_eq!(shown["capacity"], json!(hk_crypto::hashsig::CONSENSUS_CAPACITY), "{word}: {shown}");
            assert_eq!(shown["silenced"], json!(false), "{word}: {shown}");
        }
    }
}

/// The bundle door on a node that holds a seat, and the bytes the bundle queue holds.
///
/// These tests read no environment value of the bundle door and set none: the two values are
/// given to `bundle_door` as arguments (`BundleSwitches`), and the door is driven through
/// `submit_bundle_at` with an admission slot of the test's own. They neither wait for nor
/// disturb the test that owns HK_RPC_ACCEPT_BUNDLES and the node's admission slot
/// (`hr1_tests`).
///
/// Run: `cargo test --release --offline --locked -p hk-node bundle_door_tests -- --nocapture`
#[cfg(test)]
mod bundle_door_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;
    use hk_consensus::{HkPub, HkValidator};
    use tokio::sync::Semaphore;

    type Bundle = (Vec<SignedTx>, Vec<u8>);

    /// The answer of a door that its operator did not open.
    const CLOSED: &str = "hk_submitBundle is closed on this node (hk_rpc.accept_bundles = false): there is no aggregator role yet — a devnet opens it with accept_bundles = true or HK_RPC_ACCEPT_BUNDLES=1";
    /// The answer of an opened door on a node that holds a seat.
    const ON_A_SEAT: &str = "hk_submitBundle stays closed on this node because it holds a seat; remove accept_bundles from config.toml, or set HK_RPC_ACCEPT_BUNDLES_ON_A_SEAT=1 on a devnet";

    fn params(txs: &[SignedTx], agg: &[u8]) -> Value {
        json!({"txs": serde_json::to_value(txs).unwrap(), "agg_proof": hex::encode(agg)})
    }
    fn error(v: &Value) -> String {
        v.get("error").and_then(|e| e.as_str()).unwrap_or("").to_string()
    }
    fn accepted(v: &Value) -> bool {
        v["result"]["accepted"] == json!(true)
    }
    /// A stand-in aggregate: the door reads its length and its bytes only.
    fn agg(tag: u8) -> Vec<u8> {
        vec![tag; 64]
    }
    /// A small transaction of a bundle's kind with a slot and a nullifier of its own, for a
    /// queue that is filled by hand: the queue's checks read the sender, the nonce, the
    /// nullifier and the encoded size.
    fn frame(i: usize) -> SignedTx {
        let mut nf = [0u8; 32];
        nf[..8].copy_from_slice(&(i as u64).to_le_bytes());
        SignedTx {
            sender: H256([0xAB; 32]),
            nonce: i as u64,
            payload: Tx::ShieldedSpend {
                anchor: H256([0; 32]),
                nullifier: H256(nf),
                out_commitment: H256([0; 32]),
                out2_commitment: H256([0; 32]),
                fee: 0,
                credit: None,
                mandate: None,
                proof: vec![],
                stealth_ct: vec![],
                stealth_ct2: vec![],
            },
            next_auth: H256([0; 32]),
            lamport_pk: vec![],
            sig: vec![],
        }
    }
    /// A bundle that takes exactly `bytes` encoded bytes: one transaction and an aggregate
    /// that fills the rest, both its own.
    fn bundle_of(i: usize, bytes: usize) -> Bundle {
        let txs = vec![frame(i)];
        let agg = vec![i as u8 + 1; bytes - tx_encoded_len(&txs[0])];
        (txs, agg)
    }
    /// The encoded bytes a queue holds.
    fn held(q: &[Bundle]) -> usize {
        q.iter().map(|(txs, agg)| bundle_encoded_len(txs, agg)).sum()
    }

    /// The door of a node whose operator opened it is open only while the node holds no seat,
    /// or while the second switch is set. With the door opened and this node's root in the
    /// validator set, every call is answered with the one sentence, before the params are
    /// read, and nothing is queued. Whether the node holds a seat is read from the set at
    /// each call: the same handles answer open while the root is not in the set and closed
    /// from the call after the set took it in. An opening by the environment value is held to
    /// the same rule. The second switch without an opening opens nothing.
    /// Caught mutant: read the set once when the handles are made and the call after the
    /// admission is accepted; let the second switch open a door that was not opened and the
    /// last calls are accepted; leave the seat out of the rule and the first call is accepted.
    #[test]
    fn a_seat_keeps_the_bundle_door_closed() {
        assert_eq!(BUNDLES_CLOSED_ON_A_SEAT, ON_A_SEAT);
        assert_eq!(BUNDLES_ON_A_SEAT_ENV, "HK_RPC_ACCEPT_BUNDLES_ON_A_SEAT");
        assert!(ON_A_SEAT.contains(&format!("{BUNDLES_ON_A_SEAT_ENV}=1")));

        let no_value = BundleSwitches { opened: false, on_a_seat: false };
        let second_switch = BundleSwitches { opened: false, on_a_seat: true };
        let opened_by_value = BundleSwitches { opened: true, on_a_seat: false };
        let both_values = BundleSwitches { opened: true, on_a_seat: true };

        // This node's root, a set that holds it and a set that does not (made-up keys).
        let own_root = vec![0x5E; 48];
        let seat = |tag: u8| HkValidator::new(vec![tag; 48], HkPub(vec![tag; 60]), 1);
        let without_this_node = HkValidatorSet::new([seat(1), seat(2)]);
        let with_this_node = HkValidatorSet::new([seat(1), seat(2), seat(0x5E)]);

        let mut h = SharedHandles::for_tests(mini_chain(3));
        h.own_root = own_root;
        h.accept_bundles = true;
        *h.validators.lock().unwrap() = with_this_node.clone();
        let slot = Semaphore::new(1);
        let first = demo_bundle(&h.chain.lock().unwrap(), 1, 0x10);
        let second = demo_bundle(&h.chain.lock().unwrap(), 2, 0x60);
        let third = demo_bundle(&h.chain.lock().unwrap(), 3, 0x70);
        let call = |h: &SharedHandles, switches: BundleSwitches, p: &Value| {
            submit_bundle_at(bundle_door(h, switches), p, &h.chain, &h.bundles, &slot)
        };
        let queued = |h: &SharedHandles| h.bundles.lock().unwrap().len();

        // The operator opened the door and this node holds a seat: closed, with the one
        // sentence, whatever the params are.
        assert_eq!(bundle_door(&h, no_value), BundleDoor::ClosedOnASeat);
        for p in [params(&first, &agg(1)), json!({}), Value::Null] {
            let r = call(&h, no_value, &p);
            assert_eq!(error(&r), ON_A_SEAT, "{r}");
        }
        assert_eq!(queued(&h), 0);

        // With the second switch the door of the same node is open.
        let r = call(&h, second_switch, &params(&first, &agg(1)));
        assert!(accepted(&r), "{r}");
        assert_eq!(queued(&h), 1);

        // This node's root is not in the set: open, without the second switch.
        *h.validators.lock().unwrap() = without_this_node.clone();
        assert_eq!(bundle_door(&h, no_value), BundleDoor::Open);
        let r = call(&h, no_value, &params(&second, &agg(2)));
        assert!(accepted(&r), "{r}");
        assert_eq!(queued(&h), 2);

        // The set takes this node's root in: the same handles answer closed at the next call.
        *h.validators.lock().unwrap() = with_this_node.clone();
        let r = call(&h, no_value, &params(&third, &agg(3)));
        assert_eq!(error(&r), ON_A_SEAT, "{r}");
        assert_eq!(queued(&h), 2);

        // The door opened by the environment value alone, on a seat: the same sentence; with
        // both values it is open.
        h.accept_bundles = false;
        let r = call(&h, opened_by_value, &params(&third, &agg(3)));
        assert_eq!(error(&r), ON_A_SEAT, "{r}");
        assert_eq!(bundle_door(&h, both_values), BundleDoor::Open);
        assert_eq!(queued(&h), 2);

        // The second switch without an opening opens nothing, on a seat and off one: the
        // answer is that of a door that was not opened.
        for set in [with_this_node, without_this_node] {
            *h.validators.lock().unwrap() = set;
            assert_eq!(bundle_door(&h, second_switch), BundleDoor::Closed);
            let r = call(&h, second_switch, &params(&third, &agg(3)));
            assert_eq!(error(&r), CLOSED, "{r}");
        }
        assert_eq!(queued(&h), 2);
        assert_eq!(slot.available_permits(), 1);

        // The rule, whole.
        for (opened, seated, on_a_seat, door) in [
            (false, false, false, BundleDoor::Closed),
            (false, false, true, BundleDoor::Closed),
            (false, true, false, BundleDoor::Closed),
            (false, true, true, BundleDoor::Closed),
            (true, false, false, BundleDoor::Open),
            (true, false, true, BundleDoor::Open),
            (true, true, false, BundleDoor::ClosedOnASeat),
            (true, true, true, BundleDoor::Open),
        ] {
            assert_eq!(
                bundle_door_verdict(opened, seated, on_a_seat),
                door,
                "opened {opened}, a seat {seated}, the second switch {on_a_seat}"
            );
        }
    }

    /// The bundle queue holds at most `BUNDLE_QUEUE_MAX_BYTES` of encoded bundles, their
    /// transactions and their aggregates together. Bundles are queued until the queue holds
    /// exactly that many bytes; the next bundle, however small, is refused with the advice to
    /// retry after the next block, by the queue's own check, by the push and by the door
    /// before its admission slot, and the queue is as it was. Once a bundle has left the
    /// queue the door takes a bundle again. The bound on the number of bundles holds beside
    /// it, with its own text.
    /// Caught mutant: count the aggregates only and the small bundle is queued; refuse at the
    /// bound and not past it and the bundle that fills the queue is refused; drop the byte
    /// check and the small bundle is queued.
    #[test]
    fn the_bundle_queue_is_bounded_in_bytes() {
        const MIB: usize = 1024 * 1024;
        assert_eq!(BUNDLE_QUEUE_MAX_BYTES, 64 * MIB);
        let full = format!("bundle queue full (max {BUNDLE_QUEUE_MAX_BYTES} bytes) — retry after the next block");
        let full_by_count = format!("bundle queue full (max {BUNDLE_QUEUE_MAX}) — retry after the next block");
        assert!(full.ends_with("— retry after the next block") && full_by_count.ends_with("— retry after the next block"));

        // 32 bundles of 2 MiB each, transactions included: the last one takes the queue to
        // the bound exactly and is queued.
        let mut q: Vec<Bundle> = Vec::new();
        for i in 0..32 {
            let (txs, agg) = bundle_of(i, 2 * MIB);
            assert!(tx_encoded_len(&txs[0]) > 0 && agg.len() < 2 * MIB, "the transactions take part of the bytes");
            assert_eq!(bundle_encoded_len(&txs, &agg), 2 * MIB);
            assert!(push_bundle(&mut q, txs, agg, Vec::new()).is_ok(), "bundle {i}");
        }
        assert_eq!((q.len(), held(&q)), (32, BUNDLE_QUEUE_MAX_BYTES));
        assert!(q.len() < BUNDLE_QUEUE_MAX, "the bound on the number of bundles is not reached");

        // The next bundle, one transaction and an aggregate of one byte: refused, and the
        // queue is as it was.
        let (small_txs, small_agg) = (vec![frame(100)], vec![0xEEu8]);
        assert_eq!(bundle_queue_verdict(&q, &small_txs, &small_agg), Err(full.clone()));
        assert_eq!(push_bundle(&mut q, small_txs, small_agg, Vec::new()), Err(full.clone()));
        assert_eq!((q.len(), held(&q)), (32, BUNDLE_QUEUE_MAX_BYTES));

        // The door says the same before its admission slot (no slot is free here), to a
        // bundle every transaction of which would apply.
        let chain = Mutex::new(mini_chain(1));
        let bundle = demo_bundle(&chain.lock().unwrap(), 1, 0x10);
        let queue = Mutex::new(q);
        let r = submit_bundle(&params(&bundle, &agg(0xEF)), true, &chain, &queue, &Semaphore::new(0));
        assert_eq!(error(&r), full, "{r}");
        assert_eq!(queue.lock().unwrap().len(), 32);

        // A bundle leaves the queue, as with the block that carried it: the door takes the
        // same bundle.
        let ridden = queue.lock().unwrap().remove(0);
        assert_eq!(bundle_encoded_len(&ridden.0, &ridden.1), 2 * MIB);
        drop(ridden);
        let r = submit_bundle(&params(&bundle, &agg(0xEF)), true, &chain, &queue, &Semaphore::new(1));
        assert!(accepted(&r), "{r}");
        let q = queue.into_inner().unwrap();
        assert_eq!(q.len(), 32);
        assert!(held(&q) > 62 * MIB && held(&q) <= BUNDLE_QUEUE_MAX_BYTES);
        drop(q);

        // The bound on the number of bundles holds beside it: 64 small bundles are queued,
        // far below the bytes, and the next one is refused with the count's text.
        let mut q: Vec<Bundle> = Vec::new();
        for i in 0..BUNDLE_QUEUE_MAX {
            assert!(push_bundle(&mut q, vec![frame(i)], vec![i as u8, 0xC0], Vec::new()).is_ok(), "bundle {i}");
        }
        assert!(held(&q) < MIB);
        assert_eq!(push_bundle(&mut q, vec![frame(200)], vec![0xEE], Vec::new()), Err(full_by_count));
        assert_eq!(q.len(), BUNDLE_QUEUE_MAX);
    }
}

/// The seat's own rule at the rotation door (`own_rotation_door_refusal`): a certificate of
/// this node's own root is queued only when it was issued on this node's home.
///
/// The accepted paths are driven through `submit_rotation` with a verify slot of the test's
/// own, so they wait for no other test; the refusal is driven through `dispatch`, where it is
/// answered before any slot is asked for.
///
/// Run: `cargo test --release --offline --locked -p hk-node own_rotation_door -- --nocapture`
#[cfg(test)]
mod own_rotation_door_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;
    use crate::state::{born_here, issue_own_rotation, IssueCause, IssuerHome, OwnRotation};
    use hk_consensus::rotation::RotationDomain;
    use hk_consensus::{HkPub, HkValidator, RootSecret};

    /// SLH-DSA signs and hbs-lms builds its trees on large stack arrays.
    fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new().stack_size(32 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    /// A certificate of this node's root that the node's own issuer made, with its birth
    /// record in the home, passes the rule and is queued by the door. One with the same root,
    /// key and epoch that was signed elsewhere is refused with the operator's step, before
    /// anything of it is verified, and nothing is queued. A certificate of another seat's
    /// root is not asked about its birth. Handles without a home refuse every certificate of
    /// their own root, and handles of no seat's root ask nothing.
    /// Caught mutant: leave the rule out of the door (the certificate signed elsewhere is
    /// queued); refuse every certificate of this node's root (the one born here is refused);
    /// ask the rule of every root (another seat's certificate is refused).
    #[test]
    fn a_certificate_of_this_nodes_own_root_is_queued_at_the_rotation_door_only_when_it_was_born_on_this_home() {
        on_big_stack(|| {
            let seed = [0xB1u8; 32];
            let home = std::env::temp_dir().join(format!(
                "hk-own-rotation-door-{}-{}",
                std::process::id(),
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
            ));
            std::fs::create_dir_all(&home).unwrap();
            let root = RootSecret::from_seed(&seed);
            let own_root = root.public_bytes().to_vec();
            let other_root = RootSecret::from_seed(&[0xB2u8; 32]);

            // Born here: the node's own issuer, which writes the birth record first.
            let record = Mutex::new(OwnRotation::default());
            let at = IssuerHome { home: &home, master_seed: &seed, root: Some(&root), chain_id: "", v2_from: u64::MAX };
            let born = issue_own_rotation(&record, &at, 0, 0, IssueCause::Request)
                .expect("the issuer hands out a certificate")
                .cert()
                .clone();
            assert!(born_here(&home, &born));
            // The same root, key and epoch, signed elsewhere.
            let elsewhere = RotationCert::issue_hedged(
                &root,
                RotationDomain::V1,
                "",
                born.new_op_pk.clone(),
                born.epoch,
                born.valid_from_height,
            )
            .expect("a second certificate with the same fields");
            assert!(!born_here(&home, &elsewhere));
            let of_another_seat = RotationCert::issue(&other_root, RotationDomain::V1, "", born.new_op_pk.clone(), 1, 1);

            // The rule.
            assert_eq!(own_rotation_door_refusal(&own_root, Some(&home), &born), None);
            let refusal = own_rotation_door_refusal(&own_root, Some(&home), &elsewhere).expect("not born here");
            assert!(refusal.contains("was not issued on this home"), "{refusal}");
            assert!(refusal.contains(crate::state::ROTATE_REQUEST_FILE), "the operator's step: {refusal}");
            assert_eq!(own_rotation_door_refusal(&own_root, Some(&home), &of_another_seat), None);
            assert!(own_rotation_door_refusal(&own_root, None, &born).is_some(), "no home shows no birth record");
            assert_eq!(own_rotation_door_refusal(&[], Some(&home), &elsewhere), None, "handles of no seat's root");

            // The door of a node whose root holds a seat beside another seat.
            let mut h = SharedHandles::for_tests(mini_chain(1));
            h.own_root = own_root.clone();
            h.home_dir = Some(home.clone());
            *h.validators.lock().unwrap() = HkValidatorSet::new([
                HkValidator::new(own_root.clone(), HkPub(vec![1u8; 32]), 1),
                HkValidator::new(other_root.public_bytes().to_vec(), HkPub(vec![2u8; 32]), 1),
            ]);
            let refused = dispatch("hk_submitRotation", &json!({"cert": elsewhere}), &h)["result"].clone();
            assert_eq!(refused["accepted"], json!(false), "{refused}");
            assert!(refused["reason"].as_str().unwrap_or("").contains("was not issued on this home"), "{refused}");
            assert!(h.foreign_rotations.lock().unwrap().is_empty(), "nothing is queued");

            // What passes the rule goes on to the door's own checks and is queued.
            let slots = tokio::sync::Semaphore::new(1);
            let rules = RotationRules::new(1, &h.chain_id, h.rotation_v2_from);
            for cert in [&born, &of_another_seat] {
                assert_eq!(own_rotation_door_refusal(&h.own_root, h.home_dir.as_deref(), cert), None);
                let answer = submit_rotation(&h.validators, &h.foreign_rotations, &slots, &rules, cert.clone());
                assert_eq!(
                    (&answer["result"]["accepted"], &answer["result"]["queued"]),
                    (&json!(true), &json!(true)),
                    "{answer}"
                );
            }
            assert_eq!(*h.foreign_rotations.lock().unwrap(), vec![born.clone(), of_another_seat.clone()]);
            let _ = std::fs::remove_dir_all(&home);
        });
    }
}

/// `hk_getReceipt`'s three answers (a receipt of a committed block; "not proposed", from the
/// node's own table; neither), with the receipt first when both exist, and what
/// `hk_chainInfo` shows of the proposer's dry run. The table and the counts are written here
/// as the application writes them (state.rs `NotProposed`, `DryRunGauge`); the builds that
/// write them are tested in state.rs (`proposer_dry_run_tests`).
///
/// Run: `cargo test --release --offline --locked -p hk-node not_proposed_answer -- --nocapture`
#[cfg(test)]
mod not_proposed_answer_tests {
    use super::*;
    use crate::mempool::test_fixtures::*;

    /// Longer than any answer takes on a loaded machine; a call that waits for a lock the
    /// test holds never answers at all.
    const A_LONG_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

    /// `hk_getReceipt` for the txid `id`.
    fn receipt_of(h: &SharedHandles, id: &[u8; 32]) -> Value {
        dispatch("hk_getReceipt", &json!({"txid": hex::encode(id)}), h)
    }

    /// A made-up txid for the number `i`.
    fn made_up(i: u32) -> [u8; 32] {
        let mut id = [0xD0u8; 32];
        id[..4].copy_from_slice(&i.to_le_bytes());
        id
    }

    /// The three answers, each whole. (a) A receipt of a committed block: `found: true` and
    /// its detail, nothing else. (b) No receipt and a row of the node's own table: `found:
    /// false` and `not_proposed` with the chain's reason, which has no `rejected` in front,
    /// and the height of the block the node was building. (c) Neither: `found: false` alone.
    /// A txid that has both a receipt and a row is answered (a). A row that is forgotten is
    /// answered (c).
    /// Caught mutant: answer the row before the receipt; answer a row as `found: true`; put
    /// `rejected` in front of the reason; send `not_proposed` with (a) or (c).
    #[test]
    #[allow(non_snake_case)]
    fn hk_getReceipt_answers_a_receipt_first_then_not_proposed_then_not_found() {
        let h = SharedHandles::for_tests(mini_chain(1));
        let (on_chain, left_out, both, unknown) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
        h.receipts.lock().unwrap().restore(vec![
            (on_chain, "ok: 1 event(s)".to_string()),
            (both, "rejected: unknown channel".to_string()),
        ]);
        h.not_proposed.note(
            7,
            [(left_out, "unknown channel".to_string()), (both, "bad nonce: expected 0, got 1".to_string())],
        );

        // (a)
        assert_eq!(receipt_of(&h, &on_chain), json!({"result": {"found": true, "detail": "ok: 1 event(s)"}}));
        // (b)
        let answer = receipt_of(&h, &left_out);
        assert_eq!(
            answer,
            json!({"result": {"found": false, "not_proposed": {"reason": "unknown channel", "height": 7}}})
        );
        assert!(answer["result"].get("detail").is_none(), "{answer}");
        assert!(!answer["result"]["not_proposed"]["reason"].as_str().unwrap_or("rejected").starts_with("rejected"));
        // a receipt and a row: the receipt
        assert_eq!(
            receipt_of(&h, &both),
            json!({"result": {"found": true, "detail": "rejected: unknown channel"}})
        );
        // (c)
        assert_eq!(receipt_of(&h, &unknown), json!({"result": {"found": false}}));
        assert_eq!(
            dispatch("hk_getReceipt", &json!({"txid": "not a txid"}), &h),
            json!({"error": "txid must be 64-char hex"})
        );

        // a committed block carried the transaction and the row left: (c) until its receipt
        // is in the log, then (a)
        h.not_proposed.forget([left_out]);
        assert_eq!(receipt_of(&h, &left_out), json!({"result": {"found": false}}));
        h.receipts.lock().unwrap().restore(vec![(left_out, "ok: 1 event(s)".to_string())]);
        assert_eq!(receipt_of(&h, &left_out), json!({"result": {"found": true, "detail": "ok: 1 event(s)"}}));
    }

    /// A transaction that enters this node's pool has no "not proposed" row any more: after
    /// its admission, through either door, `hk_getReceipt` answers it as every pending
    /// transaction (`found: false` alone). A submit the door refuses leaves the row as it
    /// was, and so does the admission of another transaction.
    /// Caught mutant: leave the row in place at an admission (the pending transaction is
    /// still answered "not proposed"); forget the row at a refused submit; forget every row.
    #[test]
    fn a_transaction_admitted_again_is_no_longer_answered_not_proposed() {
        let h = SharedHandles::for_tests(mini_chain(2));
        let (t, other_senders) = (sign_at(1, 0, transfer_payload(2)), sign_at(2, 0, transfer_payload(3)));
        let (id, other_id, never_sent) = (txid(&t), txid(&other_senders), made_up(7));
        let row = |reason: &str| json!({"result": {"found": false, "not_proposed": {"reason": reason, "height": 1}}});
        let pending = json!({"result": {"found": false}});
        h.not_proposed.note(
            1,
            [
                (id, "unknown channel".to_string()),
                (other_id, "bad nonce: expected 0, got 1".to_string()),
                (never_sent, "unknown channel".to_string()),
            ],
        );
        // the block at height 1 was built without `t`, and the pool does not take the same
        // bytes back for 16 blocks
        {
            let mut chain = h.chain.lock().unwrap();
            chain.height = 1;
            let left_out = crate::mempool::RefusedTx { sender: acct(1), nonce: 0, id, pool_proof: false };
            assert_eq!(h.mempool.lock().unwrap().note_block(1, &chain, &[left_out], &[]), 0);
        }
        let r = dispatch("hk_submitTx", &json!({"tx": t}), &h);
        assert_eq!(r["result"]["accepted"], json!(false), "{r}");
        assert_eq!(receipt_of(&h, &id), row("unknown channel"), "a refused submit leaves the row");

        // at the height the door names, the same signed bytes are admitted: the row leaves
        h.chain.lock().unwrap().height = 17;
        let r = dispatch("hk_submitTx", &json!({"tx": t}), &h);
        assert_eq!(r["result"]["accepted"], json!(true), "{r}");
        assert_eq!(r["result"]["txid"], json!(hex::encode(id)));
        assert_eq!(receipt_of(&h, &id), pending, "a pending transaction is answered as pending");
        // the rows of the other transactions stand
        assert_eq!(receipt_of(&h, &other_id), row("bad nonce: expected 0, got 1"));
        assert_eq!(receipt_of(&h, &never_sent), row("unknown channel"));
        assert_eq!(h.not_proposed.len(), 2);

        // the gossip door: an admission there takes the row away as well
        let r = dispatch("hk_gossipTxs", &json!({"txs": [other_senders]}), &h);
        assert_eq!((&r["result"]["admitted"], &r["result"]["dropped"]), (&json!(1), &json!(0)), "{r}");
        assert_eq!(receipt_of(&h, &other_id), pending);
        assert_eq!(receipt_of(&h, &never_sent), row("unknown channel"));
        assert_eq!(h.not_proposed.len(), 1);
    }

    /// 2,000 rows of "not proposed" do not put a receipt out of the answer: the rows live in
    /// a table of their own, which holds 1,024 of them, the oldest leaving first, and the
    /// receipt log is not written.
    /// Caught mutant: write the rows into the receipt log (the receipt is gone after 16 rows
    /// in these handles, after 4,096 in a node).
    #[test]
    fn two_thousand_not_proposed_rows_do_not_put_a_receipt_out_of_the_answer() {
        let h = SharedHandles::for_tests(mini_chain(1));
        let honest = [0x11u8; 32];
        h.receipts.lock().unwrap().restore(vec![(honest, "ok: 1 event(s)".to_string())]);
        h.not_proposed.note(9, (0..2_000u32).map(|i| (made_up(i), "unknown channel".to_string())));

        assert_eq!(crate::state::NOT_PROPOSED_ROWS, 1_024);
        assert_eq!(h.not_proposed.len(), 1_024);
        assert_eq!(receipt_of(&h, &honest)["result"], json!({"found": true, "detail": "ok: 1 event(s)"}));
        assert_eq!(h.receipts.lock().unwrap().entries().len(), 1, "the receipt log holds the receipt alone");
        assert_eq!(receipt_of(&h, &made_up(0))["result"], json!({"found": false}), "the oldest rows are gone");
        assert_eq!(receipt_of(&h, &made_up(975))["result"], json!({"found": false}));
        assert_eq!(
            receipt_of(&h, &made_up(976))["result"],
            json!({"found": false, "not_proposed": {"reason": "unknown channel", "height": 9}})
        );
        assert_eq!(receipt_of(&h, &made_up(1_999))["result"]["not_proposed"]["height"], json!(9));
    }

    /// `hk_chainInfo.proposer_dry_run` is one object: whether the dry run is on, and the four
    /// counts since the process started, as the application wrote them. It is answered while
    /// another thread holds the chain lock.
    /// Caught mutant: take the object out of the answer; read a count under the chain lock.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_shows_the_proposers_dry_run_and_takes_no_chain_lock_for_it() {
        let h = SharedHandles::for_tests(mini_chain(1));
        let shown = dispatch("hk_chainInfo", &json!({}), &h)["result"]["proposer_dry_run"].clone();
        assert_eq!(
            shown,
            json!({"on": true, "left_out": 0, "panics": 0, "left_out_then_applied": 0, "kept_then_refused": 0})
        );

        h.dry_run.add_left_out(16);
        h.dry_run.add_panic();
        h.dry_run.add_left_out_then_applied(2);
        h.dry_run.add_kept_then_refused(3);
        h.dry_run.set_on(false);
        let answered = {
            let _held = h.chain.lock().unwrap();
            let (answer, got) = std::sync::mpsc::channel();
            let beside = h.clone();
            std::thread::spawn(move || {
                let _ = answer.send(dispatch("hk_chainInfo", &json!({}), &beside));
            });
            got.recv_timeout(A_LONG_WAIT).ok()
        };
        let info = answered.expect("hk_chainInfo answers while the chain lock is held elsewhere");
        assert_eq!(
            info["result"]["proposer_dry_run"],
            json!({"on": false, "left_out": 16, "panics": 1, "left_out_then_applied": 2, "kept_then_refused": 3}),
            "{info}"
        );
    }
}

/// What the p2p layer shows: the public peers answer (`hk_getPeers`) and the operator's view
/// (`hk_p2pInfo`), which is served on the node's own machine only; and the operator fields of
/// `hk_chainInfo`. The peer tables of these tests are written here, peer by peer; no test
/// sets a switch of the process.
///
/// Run: `cargo test --release --offline --locked -p hk-node p2p_answers -- --nocapture`
#[cfg(test)]
mod p2p_answers_tests {
    use super::*;
    use malachitebft_network::{HkKind, HkPeer, HkPeerCounts, PeerClass};

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// One peer of a table: `tag` gives its id, its address and one of its counts.
    fn peer(tag: u8, class: PeerClass, admitted: bool) -> HkPeer {
        let mut counts = HkPeerCounts::default();
        counts.accepted[HkKind::Consensus.index()] = u64::from(tag);
        counts.refused[HkKind::SyncRequest.index()] = 5;
        counts.relay_shape = 2;
        counts.stalled = 3;
        HkPeer {
            peer_id: format!("peer-{tag}"),
            direction: if tag % 2 == 0 { "inbound" } else { "outbound" },
            remote_addr: format!("/ip4/192.0.2.{tag}/tcp/27000"),
            identified: true,
            genesis: Some([7u8; 32]),
            node_version: Some("v0.0.0".to_string()),
            connected_at: 1_000,
            connections: 1,
            last_connection_at: 1_500,
            reconnects: 0,
            admitted,
            class,
            counts,
        }
    }

    /// A table of three peers: one this node dials and one it lists, both admitted, and a
    /// public one that is not.
    fn table() -> Vec<HkPeer> {
        vec![peer(1, PeerClass::Dialled, true), peer(2, PeerClass::Listed, true), peer(3, PeerClass::Public, false)]
    }

    /// The keys of a JSON object, sorted.
    fn keys_of(value: &Value) -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap_or_else(|| panic!("an object: {value}")).keys().cloned().collect();
        keys.sort();
        keys
    }

    fn sorted(keys: &[&str]) -> Vec<String> {
        let mut keys: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
        keys.sort();
        keys
    }

    /// The public answer shows, of what the p2p layer decides, `admitted` per peer and the
    /// number of admitted peers, and nothing else: no class of a peer, no count by kind, no
    /// limit, no counter of the limiter. Its keys are exactly the ones named here.
    /// Caught mutant: leave `admitted` out of a peer or of the answer; count a peer that is
    /// not admitted; put a peer's class, its counts or the limits into the public answer.
    #[test]
    fn the_public_peers_answer_shows_admitted_and_its_count_and_no_class_count_or_limit() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let answer = get_peers(&table(), &h, 2_000);
        let result = &answer["result"];
        assert_eq!(result["count"], json!(3));
        assert_eq!(result["admitted"], json!(2), "{answer}");
        assert_eq!(result["identified"], json!(3));
        let peers = result["peers"].as_array().unwrap_or_else(|| panic!("{answer}"));
        assert_eq!(peers.len(), 3);
        assert_eq!(peers[0]["admitted"], json!(true));
        assert_eq!(peers[1]["admitted"], json!(true));
        assert_eq!(peers[2]["admitted"], json!(false));
        assert_eq!(peers[2]["peer_id"], json!("peer-3"));
        assert_eq!(peers[0]["connected_secs"], json!(1_000));
        assert_eq!(peers[0]["last_connection_secs"], json!(500));

        // the keys of the answer and of each peer, exactly
        assert_eq!(
            keys_of(result),
            sorted(&[
                "self", "count", "inbound", "outbound", "public_addr", "identified", "admitted", "islands_refused",
                "untagged_refused", "broadcast_refused", "peers", "note",
            ])
        );
        for shown in peers {
            assert_eq!(
                keys_of(shown),
                sorted(&[
                    "peer_id", "direction", "addr", "private_addr", "version", "genesis", "identified", "admitted",
                    "connected_secs", "connections", "last_connection_secs", "reconnects",
                ])
            );
        }
        // and nothing of the operator's view anywhere in it
        let text = answer.to_string();
        for operator_only in [
            "\"class\"", "dialled", "\"listed\"", "\"counts\"", "\"limits\"", "\"limiter\"", "\"switches\"", "\"totals\"",
            "refused_total", "relay_shape", "\"accepted\"", "public_peers", "sync_budget", "listed_peer_ids",
        ] {
            assert!(!text.contains(operator_only), "{operator_only} in {text}");
        }

        // the method itself answers the same shape from the node's own table
        let live = dispatch("hk_getPeers", &json!({}), &h);
        assert!(live["result"]["admitted"].is_u64(), "{live}");
        assert!(live["result"]["peers"].is_array(), "{live}");
        assert!(live["result"].get("limits").is_none() && live["result"].get("classes").is_none(), "{live}");
    }

    /// The operator's view shows per peer its class, whether it stands admitted and its
    /// counts, by kind and by name; the peers by class; the totals; the limiter's counters and
    /// whether it enforces; the limits, the switches, the numbers and the sync budget in
    /// effect, as the network crate answers them; the counts of sync; and where it is read.
    /// Caught mutant: show one peer's class or counts for another; leave a part out of the
    /// view; show a limit other than the one in effect.
    #[test]
    fn the_operators_view_shows_each_peers_class_and_counts_and_what_is_in_effect() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let answer = p2p_info(&table(), &h);
        let result = &answer["result"];
        assert_eq!(
            keys_of(result),
            sorted(&[
                "self", "count", "admitted", "classes", "limits", "limiter", "switches", "numbers", "sync_budget",
                "listed_peer_ids", "totals", "sync", "loop", "peers", "note",
            ])
        );
        assert_eq!(result["count"], json!(3));
        assert_eq!(result["admitted"], json!(2));
        assert_eq!(result["classes"], json!({"dialled": 1, "listed": 1, "public": 1}));

        let peers = result["peers"].as_array().unwrap_or_else(|| panic!("{answer}"));
        let shown: Vec<(&str, &str, bool)> = peers
            .iter()
            .map(|p| (p["peer_id"].as_str().unwrap_or(""), p["class"].as_str().unwrap_or(""), p["admitted"].as_bool().unwrap_or(false)))
            .collect();
        assert_eq!(shown, vec![("peer-1", "dialled", true), ("peer-2", "listed", true), ("peer-3", "public", false)]);
        for (i, p) in peers.iter().enumerate() {
            let counts = &p["counts"];
            assert_eq!(counts["accepted"]["consensus"], json!(i as u64 + 1), "{p}");
            assert_eq!(counts["accepted"]["liveness"], json!(0), "{p}");
            assert_eq!(counts["refused"]["sync_request"], json!(5), "{p}");
            assert_eq!(counts["outside_gate"]["sync_status"], json!(0), "{p}");
            assert_eq!(counts["relay_shape"], json!(2), "{p}");
            assert_eq!(counts["stalled"], json!(3), "{p}");
            // one number per kind in each count by kind
            for by_kind in ["accepted", "refused", "outside_gate"] {
                assert_eq!(
                    keys_of(&counts[by_kind]),
                    sorted(&HkKind::ALL.map(HkKind::name)),
                    "{by_kind} of {p}"
                );
            }
            // the address is masked as in the public answer
            assert_eq!(p["addr"], json!("/ip4/192.0.2.0/tcp/27000"), "{p}");
        }
        // the totals carry the same names as a peer's counts
        assert_eq!(keys_of(&result["totals"]), keys_of(&peers[0]["counts"]));
        assert!(result["totals"]["refused"]["consensus"].is_u64(), "{answer}");
        for count in [
            "relay_shape", "relay_shape_panicked", "relay_forward_budget", "relay_large_total", "stalled", "stall_closed",
            "stall_close_held", "pool_refused", "connections_over_bound", "connections_over_bound_closed", "identify_late",
        ] {
            assert!(result["totals"][count].is_u64(), "{count} in {answer}");
            assert!(peers[0]["counts"][count].is_u64(), "{count} of a peer in {answer}");
        }
        // a peer's own numbers stand under their own names
        let mut counted = HkPeerCounts::default();
        counted.connections_over_bound = 4;
        counted.connections_over_bound_closed = 3;
        counted.relay_shape = 2;
        counted.relay_shape_panicked = 1;
        let shown = peer_counts_json(&counted);
        assert_eq!(
            (&shown["connections_over_bound"], &shown["connections_over_bound_closed"], &shown["relay_shape"], &shown["relay_shape_panicked"]),
            (&json!(4), &json!(3), &json!(2), &json!(1)),
            "{shown}"
        );

        // what is in effect, as the crate answers it
        let limits = malachitebft_network::hk_p2p_limits();
        assert_eq!(
            result["limits"],
            json!({
                "public_peers": limits.public_peers,
                "inbound_connections": limits.inbound_connections,
                "inbound_per_address": limits.inbound_per_address,
                "new_per_address": limits.new_per_address,
                "cooldown_secs": limits.cooldown_secs,
            })
        );
        assert_eq!(result["limiter"]["enforces"], json!(malachitebft_network::hk_limits_enforcing()));
        for refusal in ["refused_total", "refused_per_address", "refused_rate", "refused_cooling", "reserve_used", "reserved_not_cooled"] {
            assert!(result["limiter"][refusal].is_u64(), "{refusal} in {answer}");
        }
        assert_eq!(
            keys_of(&result["limiter"]),
            sorted(&["enforces", "refused_total", "refused_per_address", "refused_rate", "refused_cooling", "reserve_used", "reserved_not_cooled"])
        );
        assert_eq!(
            keys_of(&result["switches"]),
            sorted(&["gossip_gate", "identify_deadline_closes", "relay_check", "relay_shape_installed", "stall_close", "sync_status_rules"])
        );
        assert!(result["switches"].as_object().unwrap().values().all(Value::is_boolean), "{answer}");
        let in_effect = crate::node::p2p_in_effect();
        assert_eq!(result["switches"]["gossip_gate"], json!(in_effect.gossip_gate));
        assert_eq!(result["switches"]["identify_deadline_closes"], json!(in_effect.identify_deadline_closes));
        assert_eq!(result["numbers"]["large_frames_total"], json!(in_effect.large_frames_total));
        assert_eq!(result["sync_budget"]["public_in_service"], json!(in_effect.sync_budget.public_in_service));
        assert_eq!(result["sync_budget"]["peer_bytes"], json!(in_effect.sync_budget.peer_bytes));
        // what one taken sync request is charged: an eighth of the bytes of one peer's window
        assert_eq!(malachitebft_network::hk_gate::HK_SYNC_CHARGE_PARTS, 8);
        assert_eq!(result["sync_budget"]["request_charge_bytes"], json!(in_effect.sync_budget.peer_bytes / 8));
        assert_eq!(
            keys_of(&result["sync_budget"]),
            sorted(&["public_in_service", "listed_in_service", "public_bytes", "listed_bytes", "peer_bytes", "request_charge_bytes"])
        );
        // the stall numbers, the idle time beside the two that were shown before
        assert_eq!(result["numbers"]["stall_secs_idle"], json!(malachitebft_network::hk_gate::HK_STALL_IDLE_TICKS));
        assert_eq!(result["numbers"]["stall_secs_idle"], json!(30));
        assert_eq!(result["numbers"]["stall_secs_counted"], json!(malachitebft_network::hk_gate::HK_STALL_TICKS_COUNTED));
        assert_eq!(result["numbers"]["stall_secs_closed"], json!(malachitebft_network::hk_gate::HK_STALL_TICKS_CLOSED));
        // the loop's clock beside the real time: three numbers, and the third is the
        // difference of the other two (0 when the clock has counted every second)
        assert_eq!(keys_of(&result["loop"]), sorted(&["ticks", "uptime_secs", "uncounted_secs"]));
        let of_the_loop = |key: &str| result["loop"][key].as_u64().unwrap_or_else(|| panic!("{key} in {answer}"));
        assert_eq!(of_the_loop("uncounted_secs"), of_the_loop("uptime_secs").saturating_sub(of_the_loop("ticks")));
        // a loop that stood still for a minute of its hundred seconds, and one that ran throughout
        let stood = malachitebft_network::HkLoopView { ticks: 40, uptime_secs: 100 };
        assert_eq!(loop_view_json(stood), json!({"ticks": 40, "uptime_secs": 100, "uncounted_secs": 60}));
        let ran = malachitebft_network::HkLoopView { ticks: 100, uptime_secs: 100 };
        assert_eq!(loop_view_json(ran), json!({"ticks": 100, "uptime_secs": 100, "uncounted_secs": 0}));
        assert_eq!(loop_view_json(malachitebft_network::HkLoopView::default()), json!({"ticks": 0, "uptime_secs": 0, "uncounted_secs": 0}));
        assert!(result["listed_peer_ids"].is_array(), "{answer}");
        assert!(result["sync"]["peer_classes_given"].is_boolean(), "{answer}");
        for count in ["peers_set_aside", "requests_to_others", "channels_swept", "requests_dropped_full", "replies_without_request", "requests_let_go", "carrier_foreign_topics"] {
            assert!(result["sync"][count].is_u64(), "{count} in {answer}");
        }
        // the note says where the view is read
        assert!(result["note"].as_str().unwrap_or("").contains("on the node's own machine only"), "{answer}");
    }

    /// One request through `handle_conn`, over a loopback socket, judged as coming from
    /// `peer`. `extra_headers` are whole header lines. Returns the status and the JSON body.
    pub(super) fn call(h: &SharedHandles, gate: &OperatorGate, peer: IpAddr, extra_headers: &str, method: &str) -> (u16, Value) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
            let addr = listener.local_addr().expect("the port");
            let body = json!({"method": method, "params": {}}).to_string();
            let request = format!(
                "POST / HTTP/1.1\r\nHost: {addr}\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let client = tokio::spawn(async move {
                let mut sock = tokio::net::TcpStream::connect(addr).await.expect("the client connects");
                sock.write_all(request.as_bytes()).await.expect("the request is written");
                let mut answer = Vec::new();
                sock.read_to_end(&mut answer).await.expect("the answer is read");
                answer
            });
            let (mut sock, _) = listener.accept().await.expect("the server accepts");
            handle_conn(&mut sock, peer, h, gate).await.expect("the request is handled");
            drop(sock);
            let answer = client.await.expect("the client ends");
            let answer = String::from_utf8(answer).expect("the answer is text");
            let status: u16 = answer
                .split_ascii_whitespace()
                .nth(1)
                .and_then(|code| code.parse().ok())
                .unwrap_or_else(|| panic!("no status in {answer}"));
            let json_at = answer.find("\r\n\r\n").unwrap_or_else(|| panic!("no body in {answer}")) + 4;
            let body: Value = serde_json::from_str(&answer[json_at..]).unwrap_or_else(|e| panic!("{e}: {answer}"));
            (status, body)
        })
    }

    /// The operator's view is served to the node's own machine and to no other caller: an
    /// address that is not this machine (a listed peer's too), a request that carries a
    /// forwarding header and a browser page are each answered 403 with what to do, and none
    /// of them reads a line of the view. The gate counts these calls. The public peers answer
    /// is served to anyone, as before.
    /// Caught mutant: serve the view without asking the gate; ask the gate only when an
    /// Origin header is present; put `hk_getPeers` behind the gate; serve the view to a peer.
    #[test]
    fn the_operators_view_is_served_to_this_machine_and_to_no_other_caller() {
        assert!(OPERATOR_VIEWS.contains(&"hk_p2pInfo"));
        assert!(!OPERATOR_METHODS.contains(&"hk_p2pInfo") && !OPERATOR_VIEWS.contains(&"hk_getPeers"));
        let h = SharedHandles::for_tests(hk_state::State::default());
        let counters: &'static OperatorCounters = Box::leak(Box::new(OperatorCounters::new()));
        let list = OperatorList::default_for(&[vec![ip("192.0.2.7")]]);
        let gate = OperatorGate::with_counters(list, counters);

        // not this machine, a stranger or a peer on the list: refused, with what to do, and nothing of the view
        let mut refused = 0u64;
        for stranger in [ip("198.51.100.1"), ip("2001:db8::99"), ip("192.0.2.7")] {
            let (status, body) = call(&h, &gate, stranger, "", "hk_p2pInfo");
            assert_eq!(status, 403, "from {stranger}: {body}");
            let text = body["error"].as_str().unwrap_or_else(|| panic!("{body}"));
            assert!(text.starts_with("hk_p2pInfo is an operator view, and operator views are served on the node's own machine only"), "{text}");
            assert!(!text.contains("hk_rpc.operator_allow"), "no entry of the list serves a view: {text}");
            assert!(body.get("result").is_none(), "{body}");
            refused += 1;
        }
        assert_eq!(counters.refused(), refused);
        assert_eq!(counters.served(), vec![0, 0]);

        // this machine: served, and counted under entry 0
        for (listed, entry) in [(ip("127.0.0.1"), 0usize), (ip("::1"), 0)] {
            let before = counters.served()[entry];
            let (status, body) = call(&h, &gate, listed, "", "hk_p2pInfo");
            assert_eq!(status, 200, "from {listed}: {body}");
            assert!(body["result"]["limits"]["public_peers"].is_u64(), "{body}");
            assert!(body["result"]["limiter"]["enforces"].is_boolean(), "{body}");
            assert!(body["result"]["switches"]["gossip_gate"].is_boolean(), "{body}");
            assert!(body["result"]["peers"].is_array(), "{body}");
            assert_eq!(counters.served()[entry], before + 1, "the gate counts the call under the caller's entry");
        }
        assert_eq!(counters.refused(), refused, "no call from this machine was refused");

        // this machine behind a forwarding header: not served
        let (status, body) = call(&h, &gate, ip("127.0.0.1"), "X-Forwarded-For: 203.0.113.9\r\n", "hk_p2pInfo");
        assert_eq!(status, 403, "{body}");
        let text = body["error"].as_str().unwrap_or_else(|| panic!("{body}"));
        assert!(text.starts_with("hk_p2pInfo is an operator view, and operator views are not served through a proxy"), "{text}");
        assert!(!text.contains("hk_rpc.operator_allow"), "a proxied request is not cured by a list entry: {text}");
        refused += 1;
        assert_eq!(counters.refused(), refused);
        // and behind any other mark a proxy leaves on what it passes on
        for mark in ["Via: 1.1 edge.example\r\n", "X-Forwarded-Proto: https\r\n", "CF-Connecting-IP: 203.0.113.9\r\n"] {
            let (status, body) = call(&h, &gate, ip("127.0.0.1"), mark, "hk_p2pInfo");
            assert_eq!(status, 403, "{mark:?}: {body}");
            assert!(body.get("result").is_none(), "{mark:?}: {body}");
            refused += 1;
        }
        assert_eq!(counters.refused(), refused);

        // a browser page: refused before the gate is asked
        if !browser_ops_allowed() {
            let served = counters.served();
            let (status, body) = call(&h, &gate, ip("127.0.0.1"), "Origin: https://page.example\r\n", "hk_p2pInfo");
            assert_eq!(status, 403, "{body}");
            assert_eq!(body["error"], json!("hk_p2pInfo is an operator view and cannot be called from a browser page"));
            assert_eq!((counters.served(), counters.refused()), (served, refused), "the gate was not asked");
        }

        // a list written empty serves the view to no one, this machine included
        let emptied = OperatorGate::with_counters(OperatorList::configured(&[]).0, Box::leak(Box::new(OperatorCounters::new())));
        let (status, body) = call(&h, &emptied, ip("127.0.0.1"), "", "hk_p2pInfo");
        assert_eq!(status, 403, "{body}");

        // the public peers answer is served to anyone, with a forwarding header or without,
        // and the gate is not asked for it
        let served = counters.served();
        for extra in ["", "X-Forwarded-For: 203.0.113.9\r\n", "Origin: https://page.example\r\n"] {
            let (status, body) = call(&h, &gate, ip("198.51.100.1"), extra, "hk_getPeers");
            assert_eq!(status, 200, "{extra:?}: {body}");
            assert!(body["result"]["admitted"].is_u64(), "{body}");
            assert!(body["result"].get("limits").is_none(), "{body}");
        }
        assert_eq!((counters.served(), counters.refused()), (served, refused));
    }

    /// What a caller of the view reads when it is not served: the method, why, and what to
    /// do; a served call has no such text.
    #[test]
    fn a_caller_the_view_is_not_served_to_reads_what_to_do() {
        assert_eq!(operator_view_refusal_text("hk_p2pInfo", OperatorVerdict::Served(0)), None);
        let not_listed = operator_view_refusal_text("hk_p2pInfo", OperatorVerdict::NotListed).expect("a text");
        assert!(not_listed.starts_with("hk_p2pInfo is an operator view"), "{not_listed}");
        assert!(not_listed.contains("on the node's own machine") && !not_listed.contains("hk_rpc.operator_allow"), "{not_listed}");
        let forwarded = operator_view_refusal_text("hk_p2pInfo", OperatorVerdict::Forwarded).expect("a text");
        assert!(forwarded.contains("not served through a proxy"), "{forwarded}");
        assert!(!forwarded.contains("hk_rpc.operator_allow"), "{forwarded}");
    }

    /// The operator's view of the signer (`hk_signerInfo`) comes through the operator gate as
    /// the view of the p2p layer does: it is on the same list of views, the node's own machine
    /// reads the `signer` object with the reserve's numbers, and an address that is not this
    /// machine, a request with a forwarding header and a browser page are each answered 403
    /// in the words `hk_p2pInfo` is refused in, with nothing of the view.
    /// The gate counts the calls. `hk_chainInfo` is served to anyone, as before.
    /// Caught mutant: take the view off the list of views (a stranger then reads it); serve
    /// it through a proxy.
    #[test]
    fn the_signers_view_is_served_through_the_operator_gate_as_the_p2p_view_is() {
        assert!(OPERATOR_VIEWS.contains(&"hk_signerInfo") && !OPERATOR_METHODS.contains(&"hk_signerInfo"));
        assert!(!BLOCKING_METHODS.contains(&"hk_signerInfo") && !BLOCKING_METHODS.contains(&"hk_p2pInfo"));
        let h = SharedHandles::for_tests(hk_state::State::default());
        let counters: &'static OperatorCounters = Box::leak(Box::new(OperatorCounters::new()));
        let gate = OperatorGate::with_counters(OperatorList::default_for(&[vec![ip("192.0.2.7")]]), counters);

        // not listed: the refusal of a view, word for word the one `hk_p2pInfo` gets
        let stranger = ip("198.51.100.1");
        let (status, body) = call(&h, &gate, stranger, "", "hk_signerInfo");
        assert_eq!(status, 403, "{body}");
        assert!(body.get("result").is_none(), "{body}");
        let (p2p_status, p2p_body) = call(&h, &gate, stranger, "", "hk_p2pInfo");
        assert_eq!(p2p_status, 403);
        let as_the_p2p_view = |text: &Value| text.as_str().unwrap_or_else(|| panic!("{text}")).replace("hk_p2pInfo", "hk_signerInfo");
        assert_eq!(body["error"].as_str(), Some(as_the_p2p_view(&p2p_body["error"]).as_str()));
        assert_eq!(
            body["error"].as_str(),
            operator_view_refusal_text("hk_signerInfo", OperatorVerdict::NotListed).as_deref()
        );
        assert_eq!(counters.refused(), 2);

        // this machine: served, and counted under entry 0
        for (listed, entry) in [(ip("127.0.0.1"), 0usize), (ip("::1"), 0)] {
            let before = counters.served()[entry];
            let (status, body) = call(&h, &gate, listed, "", "hk_signerInfo");
            assert_eq!(status, 200, "from {listed}: {body}");
            let signer = &body["result"]["signer"];
            assert_eq!(keys_of(&body["result"]), sorted(&["signer"]));
            assert!(signer["reserve"]["left"].is_u64() && signer["reserve"]["kept"].is_u64(), "{body}");
            assert!(signer["leaf_alarms"].is_u64() && signer["state"].is_string(), "{body}");
            assert_eq!(counters.served()[entry], before + 1, "the gate counts the call under the caller's entry");
        }

        // behind a forwarding header: not served, as the p2p view is not
        let (status, body) = call(&h, &gate, ip("127.0.0.1"), "X-Forwarded-For: 203.0.113.9\r\n", "hk_signerInfo");
        assert_eq!(status, 403, "{body}");
        assert_eq!(
            body["error"].as_str(),
            operator_view_refusal_text("hk_signerInfo", OperatorVerdict::Forwarded).as_deref()
        );
        assert!(body.get("result").is_none(), "{body}");

        // a browser page: refused before the gate is asked
        if !browser_ops_allowed() {
            let (served, refused) = (counters.served(), counters.refused());
            let (status, body) = call(&h, &gate, ip("127.0.0.1"), "Origin: https://page.example\r\n", "hk_signerInfo");
            assert_eq!(status, 403, "{body}");
            assert_eq!(body["error"], json!("hk_signerInfo is an operator view and cannot be called from a browser page"));
            assert_eq!((counters.served(), counters.refused()), (served, refused), "the gate was not asked");
        }

        // the public status is served to anyone, and the gate is not asked for it
        let (served, refused) = (counters.served(), counters.refused());
        let (status, body) = call(&h, &gate, stranger, "X-Forwarded-For: 203.0.113.9\r\n", "hk_chainInfo");
        assert_eq!(status, 200, "{body}");
        assert!(body["result"]["signer"]["reserve"]["state"].is_string(), "{body}");
        assert_eq!((counters.served(), counters.refused()), (served, refused));
    }

    /// `hk_chainInfo` carries every operator field of the node (state.rs `operator_fields`)
    /// as a key of its answer, beside everything the answer held before.
    /// Caught mutant: leave the fields out of the answer; put them in place of the answer.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_carries_the_operator_fields_of_the_node() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let answer = dispatch("hk_chainInfo", &json!({}), &h);
        let result = answer["result"].as_object().unwrap_or_else(|| panic!("{answer}"));
        // Each field is a key of the answer, except the two of the signer, which stand
        // inside the `signer` object under their names there.
        for (key, _) in crate::state::operator_fields(&h) {
            match signer_field_name(&key) {
                Some(name) => {
                    assert!(result["signer"].get(name).is_some(), "{name} in the signer object of {answer}");
                    assert!(!result.contains_key(&key), "{key} is no key of {answer}");
                }
                None => assert!(result.contains_key(&key), "{key} in {answer}"),
            }
        }
        for held_before in ["chain_id", "genesis_digest", "node_version", "height", "signer", "process", "rpc", "activations"] {
            assert!(result.contains_key(held_before), "{held_before} in {answer}");
        }
    }
}

/// What the `signer` object shows beside the gauge: the reserve of the seat's tree, a
/// rotation that waits, the counts of the signs of a second signer, and the sign record's
/// refused requests and silences, which stand inside the object. What of it anyone reads in
/// `hk_chainInfo` (`public_signer_object`, with the numbers public and not public), and what
/// the operator's view holds (`hk_signerInfo`).
///
/// Run: `cargo test --release --offline --locked -p hk-node signer_reserve_field -- --nocapture`
#[cfg(test)]
mod signer_reserve_field_tests {
    use super::*;
    use crate::state::SignerSide;
    use hk_consensus::hashsig_scheme::{AlarmCounts, ReserveRaises, ReserveState, ReserveView};

    /// The numbers of the reserve under `reserve`, and the four alarm fields: what
    /// `SIGNER_NUMBERS_PUBLIC` decides.
    const RESERVE_NUMBERS: [&str; 11] = [
        "reserve_only", "left", "budget_left", "rounds_left", "marked_spent", "repeat_spent", "lock_repeats", "released",
        "kept", "evidence_raises", "evidence_raise_leaves",
    ];
    const ALARM_FIELDS: [&str; 4] = ["leaf_alarms", "leaf_alarm_height", "twin_alarms", "twin_alarm_height"];

    /// The fields follow the cell the application sets from the key handle's views: the
    /// reserve's state word, its leaves and budget, what was spent for a block with this
    /// seat's own certificate and for repeats, the kept leaves and the raises, and the
    /// alarm's counts. `rotation` is null while no certificate waits. `refused_asks` and
    /// `silences` stand inside `signer` and are no keys of the answer itself; the three
    /// other operator fields stay keys of the answer.
    ///
    /// The public object in both states of the flag: with the numbers public it holds all
    /// of them; with the numbers not public it holds of `reserve` the `state` word alone and
    /// none of the four alarm fields, and every other field as in the other state. The
    /// operator's view holds all of them, whatever the flag. `hk_chainInfo` carries the
    /// public object for `SIGNER_NUMBERS_PUBLIC` as it stands.
    /// Caught mutant: leave the two fields at the top level; serve the reserve's numbers
    /// from a constant; show a number or an alarm field while the numbers are not public;
    /// leave a number out of the operator's view; hand the handler another flag than the
    /// constant.
    #[test]
    #[allow(non_snake_case)]
    fn the_signer_object_of_hk_chainInfo_holds_the_numbers_only_when_they_are_public_and_the_view_holds_all() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let now = std::time::Instant::now();
        let info = |h: &SharedHandles| dispatch("hk_chainInfo", &json!({}), h)["result"].clone();
        let public = |h: &SharedHandles, numbers_public: bool| {
            let operator_fields = crate::state::operator_fields(h);
            Value::Object(public_signer_object(h, now, numbers_public, &operator_fields))
        };
        let view = |h: &SharedHandles| signer_info(h, now)["result"]["signer"].clone();

        // Handles that no node made: no reserve file was looked for, nothing waits.
        for numbers_public in [false, true] {
            let signer = public(&h, numbers_public);
            assert_eq!(signer["reserve"]["state"], json!("none"), "{signer}");
            assert_eq!(signer["rotation"], Value::Null, "{signer}");
            assert_eq!(signer["silences"], json!([]), "{signer}");
            assert_eq!(signer["refused_asks"].as_object().map(|by_reason| by_reason.len()), Some(6), "{signer}");
            assert!(signer["refused_asks"]["place_taken"].is_u64(), "{signer}");
            for held_before in ["epoch", "remaining", "capacity", "silenced", "state", "key_registered"] {
                assert!(signer.get(held_before).is_some(), "{held_before} in {signer}");
            }
        }
        let signer = public(&h, true);
        assert_eq!(signer["reserve"]["reserve_only"], json!(false), "{signer}");
        assert_eq!((&signer["reserve"]["left"], &signer["reserve"]["budget_left"]), (&json!(0), &json!(0)), "{signer}");
        assert_eq!((&signer["reserve"]["kept"], &signer["reserve"]["evidence_raises"]), (&json!(0), &json!(0)), "{signer}");
        assert_eq!((&signer["leaf_alarms"], &signer["twin_alarms"]), (&json!(0), &json!(0)), "{signer}");
        assert_eq!((&signer["leaf_alarm_height"], &signer["twin_alarm_height"]), (&Value::Null, &Value::Null), "{signer}");
        let shown = info(&h);
        let top = shown.as_object().expect("the answer is an object");
        assert!(!top.contains_key("signer_refused_asks") && !top.contains_key("signer_silences"), "{shown}");
        for stays in ["vote_rule", "set_memory", "commit"] {
            assert!(top.contains_key(stays), "{stays} in {shown}");
        }

        // A seat that signs from its reserve, with counted signs of a second signer.
        *h.signer_side.lock().unwrap() = SignerSide {
            reserve: ReserveView {
                state: ReserveState::Live,
                epoch: 4,
                sealed: true,
                reserve_only: true,
                cursor: 100,
                left: 924,
                budget_left: 700,
                budget_used: 68,
                marked_spent: 12,
                repeat_spent: 20,
                lock_repeats: 0,
                released: false,
            },
            alarms: AlarmCounts { leaf_alarms: 2, leaf_alarm_height: Some(9), twin_alarms: 1, twin_alarm_height: Some(4) },
            kept: 244,
            raises: ReserveRaises { raises: 2, leaves: 5 },
        };

        // THE NUMBERS PUBLIC: the object holds all of them.
        let with = public(&h, true);
        let reserve = &with["reserve"];
        assert_eq!(reserve["state"], json!("live"), "{reserve}");
        assert_eq!(reserve["reserve_only"], json!(true), "{reserve}");
        assert_eq!((&reserve["left"], &reserve["budget_left"], &reserve["rounds_left"]), (&json!(924), &json!(700), &json!(350)), "{reserve}");
        assert_eq!((&reserve["marked_spent"], &reserve["repeat_spent"], &reserve["lock_repeats"]), (&json!(12), &json!(20), &json!(0)), "{reserve}");
        assert_eq!(reserve["released"], json!(false), "{reserve}");
        assert_eq!((&reserve["kept"], &reserve["evidence_raises"], &reserve["evidence_raise_leaves"]), (&json!(244), &json!(2), &json!(5)), "{reserve}");
        assert_eq!(reserve.as_object().map(|fields| fields.len()), Some(RESERVE_NUMBERS.len() + 1), "{reserve}");
        for name in RESERVE_NUMBERS {
            assert!(reserve.get(name).is_some(), "{name} in {reserve}");
        }
        assert_eq!((&with["leaf_alarms"], &with["leaf_alarm_height"]), (&json!(2), &json!(9)), "{with}");
        assert_eq!((&with["twin_alarms"], &with["twin_alarm_height"]), (&json!(1), &json!(4)), "{with}");
        // The gauge's own fields are as they were: `remaining` counts ordinary leaves alone.
        assert_eq!(with["remaining"], json!(0), "{with}");
        assert_eq!(with["state"], json!("no-seat"), "{with}");

        // THE NUMBERS NOT PUBLIC: of the reserve its state word alone, no alarm field, and
        // every other field as with the numbers public.
        let without = public(&h, false);
        assert_eq!(without["reserve"], json!({"state": "live"}), "{without}");
        for name in RESERVE_NUMBERS {
            assert!(without["reserve"].get(name).is_none(), "{name} in {without}");
        }
        for name in ALARM_FIELDS {
            assert!(without.get(name).is_none(), "{name} in {without}");
        }
        let fields_with = with.as_object().expect("the signer is an object");
        let fields_without = without.as_object().expect("the signer is an object");
        assert_eq!(fields_without.len() + ALARM_FIELDS.len(), fields_with.len(), "{without}");
        for (name, value) in fields_with {
            if name != "reserve" && !ALARM_FIELDS.contains(&name.as_str()) {
                assert_eq!(&without[name.as_str()], value, "{name} is the same in both");
            }
        }

        // THE OPERATOR'S VIEW holds every field with its value, whatever the flag says, and
        // the method answers that one object.
        let seen = view(&h);
        assert_eq!(seen, with, "nothing waits, so the view is the object with the numbers");
        let answered = dispatch("hk_signerInfo", &json!({}), &h);
        assert_eq!(answered["result"].as_object().map(|result| result.len()), Some(1), "{answered}");
        assert_eq!(answered["result"]["signer"]["reserve"], with["reserve"], "{answered}");
        for name in ALARM_FIELDS {
            assert_eq!(answered["result"]["signer"][name], with[name], "{name} in {answered}");
        }

        // `hk_chainInfo` carries the public object for the constant as it stands.
        let shown = info(&h);
        assert_eq!(shown["signer"], public(&h, SIGNER_NUMBERS_PUBLIC), "{shown}");
        assert_eq!(shown["signer"]["reserve"].get("left").is_some(), SIGNER_NUMBERS_PUBLIC, "{shown}");
        assert_eq!(shown["signer"].get("leaf_alarms").is_some(), SIGNER_NUMBERS_PUBLIC, "{shown}");
        assert_eq!(shown["signer"]["reserve"]["state"], json!("live"), "{shown}");

        // The silence that stands on the sign record is shown inside the signer object.
        let (first, number) = h.sign_record.silence_numbered();
        assert!(first);
        let shown = info(&h);
        assert_eq!(shown["signer"]["silences"], json!([{"name": crate::state::BLOCK_WRITE_SILENCE, "number": number}]), "{shown}");
        assert_eq!(shown["signer"]["silenced"], json!(true), "{shown}");
        assert_eq!(view(&h)["silences"], shown["signer"]["silences"]);
    }
}

/// What `hk_chainInfo` shows of the blocks on disk: the window of decided blocks in memory
/// and the blocks held on the home disk, inside `history`, and the free-space floor of the
/// block disk, inside `process`.
///
/// Run: `cargo test --release --offline --locked -p hk-node block_disk_field -- --nocapture`
#[cfg(test)]
mod block_disk_field_tests {
    use super::*;

    /// The fields stand beside the ones `history` and `process` held before. Handles that no
    /// node made show an empty window, a floor that is off and a disk that does not read
    /// low, with no read behind it, and null for everything a store answers. With a store
    /// that holds one block for its block directory, the held block is shown with its
    /// height and its bytes. No chain lock is taken for any of it.
    /// Caught mutant: leave the fields out; put them in the place of the objects' own
    /// fields; show a held count without a store.
    #[test]
    #[allow(non_snake_case)]
    fn hk_chainInfo_shows_the_window_the_held_blocks_and_the_free_space_floor() {
        let mut h = SharedHandles::for_tests(hk_state::State::default());
        let info = |h: &SharedHandles| dispatch("hk_chainInfo", &json!({}), h)["result"].clone();

        let shown = info(&h);
        let (history, process) = (&shown["history"], &shown["process"]);
        assert_eq!(process["block_disk_low"], json!(false), "{process}");
        assert_eq!(process["block_disk_low_bytes"], json!(0), "{process}");
        assert_eq!((&process["block_disk_reads"], &process["block_disk_turns_low"]), (&json!(0), &json!(0)), "{process}");
        assert_eq!((&history["ram_window_heights"], &history["ram_window_bytes"]), (&json!(0), &json!(0)), "{history}");
        assert!(history["ram_window_bytes_max"].is_u64(), "{history}");
        for of_the_store in ["held_blocks", "held_bytes", "held_from", "held_moved", "held_set_aside", "packings_skipped"] {
            assert_eq!(history[of_the_store], Value::Null, "{of_the_store} in {history}");
        }
        for held_before in ["disk_from", "ram_window", "indexed_txs", "retain_blocks"] {
            assert!(history.get(held_before).is_some(), "{held_before} in {history}");
        }
        for held_before in ["rss_bytes", "uptime_secs", "proof_check_panics", "engine_log_faults", "disk_free_bytes"] {
            assert!(process.get(held_before).is_some(), "{held_before} in {process}");
        }

        // A store that holds one block for its block directory. The store answers the free
        // space from the number given here, never from the machine.
        let home = std::env::temp_dir().join(format!(
            "hk-rpc-block-disk-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&home).unwrap();
        let store = std::sync::Arc::new(crate::store::NodeStore::open(&home).expect("a store in a fresh home"));
        store.set_free_space_reader(|_| crate::store::FreeSpace { bytes: Some(1 << 40), file_entries: None });
        h.store = Some(store.clone());
        let shown = info(&h);
        let history = &shown["history"];
        assert_eq!((&history["held_blocks"], &history["held_bytes"]), (&json!(0), &json!(0)), "{history}");
        assert_eq!(history["held_from"], Value::Null, "{history}");
        assert_eq!((&history["held_moved"], &history["held_set_aside"]), (&json!(0), &json!(0)), "{history}");
        assert_eq!(history["packings_skipped"], json!(0), "{history}");

        let value = hk_consensus::HkValue::new(bytes::Bytes::from_static(b"a block"));
        let certificate: malachitebft_app_channel::app::types::core::CommitCertificate<hk_consensus::HkContext> =
            malachitebft_app_channel::app::types::core::CommitCertificate {
                height: hk_consensus::HkHeight::new(7),
                round: malachitebft_app_channel::app::types::core::Round::new(0),
                value_id: value.id(),
                commit_signatures: vec![],
            };
        let block = crate::store::StoredBlock {
            height: 7,
            value_bytes: b"a block".to_vec(),
            certificate: crate::codec::RawCommitCertificate::from(&certificate),
            agg_valid: false,
        };
        store.hold_block(&block, 0).expect("the home has room for the block");
        let shown = info(&h);
        let history = &shown["history"];
        assert_eq!(history["held_blocks"], json!(1), "{history}");
        assert_eq!(history["held_from"], json!(7), "{history}");
        assert_eq!(history["held_bytes"], json!(store.held_bytes()), "{history}");
        assert!(store.held_bytes() > 0);
        let _ = std::fs::remove_dir_all(&home);
    }
}

/// The operator's views are read on the node's own machine: `hk_p2pInfo` and `hk_signerInfo`
/// are served to this machine (entry 0 of the operator list) and to no other address, a
/// gossip peer's and an entry of `hk_rpc.operator_allow` included, while the four operator
/// methods are served to every entry of the list; what a caller at another address reads,
/// and how the gate counts its call. Loopback and documentation addresses only; no test
/// looks a name up.
///
/// Run: `cargo test --release --offline --locked -p hk-node operator_view -- --nocapture`
#[cfg(test)]
mod operator_view_tests {
    use super::p2p_answers_tests::call;
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// `addr` in its IPv6-mapped form, as a listener on an IPv6 wildcard reports an IPv4 caller.
    fn mapped(addr: &str) -> IpAddr {
        match ip(addr) {
            IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
            v6 => v6,
        }
    }

    /// The header block of a request that carries `extra` (whole header lines, each with its
    /// line end) beside what every client sends.
    fn headers_with(extra: &str) -> String {
        format!("POST / HTTP/1.1\r\nHost: node.example\r\n{extra}Content-Type: application/json\r\nContent-Length: 2\r\n\r\n")
    }

    /// Counters of a test's own.
    fn own_counters() -> &'static OperatorCounters {
        Box::leak(Box::new(OperatorCounters::new()))
    }

    /// The default list of a node with two gossip peers, one known by an IPv4 address and one
    /// by an IPv6 address: entry 0 is this machine, entries 1 and 2 are the peers.
    fn default_list() -> OperatorList {
        OperatorList::default_for(&[vec![ip("192.0.2.7")], vec![ip("2001:db8::7")]])
    }

    /// What a caller at an address that is not this machine reads for the view `view`.
    fn address_refusal(view: &str) -> String {
        operator_view_refusal_text(view, OperatorVerdict::NotListed).expect("a text")
    }

    /// A view called from the address of a gossip peer is answered 403 in the words of a
    /// view, with nothing of the view, and the gate counts the call as a refusal and under no
    /// entry. The same address is served each of the four operator methods under its entry,
    /// and this machine reads each view.
    /// Caught mutant: serve a view to every entry of the list; count the view that is not
    /// served under the peer's entry; refuse an operator method to a listed peer.
    #[test]
    fn a_view_is_refused_at_a_gossip_peers_address_and_read_on_this_machine() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let counters = own_counters();
        let gate = OperatorGate::with_counters(default_list(), counters);
        let peers = [(ip("192.0.2.7"), 1usize), (mapped("192.0.2.7"), 1), (ip("2001:db8::7"), 2)];

        let mut refused = 0u64;
        for view in OPERATOR_VIEWS {
            for (peer, _) in peers {
                let (status, body) = call(&h, &gate, peer, "", view);
                assert_eq!(status, 403, "{view} from {peer}: {body}");
                assert_eq!(body["error"].as_str(), Some(address_refusal(view).as_str()), "{view} from {peer}");
                assert!(body.get("result").is_none(), "{view} from {peer}: {body}");
                refused += 1;
            }
        }
        assert_eq!(counters.refused(), refused);
        assert_eq!(counters.served(), vec![0, 0, 0], "a view that is not served is counted under no entry");

        // the same addresses are served each operator method, counted under the peer's entry
        let mut served = vec![0u64, 0, 0];
        for (peer, entry) in peers {
            for method in OPERATOR_METHODS {
                let (status, body) = call(&h, &gate, peer, "", method);
                assert_ne!(status, 403, "{method} from {peer}: {body}");
                served[entry] += 1;
            }
            // the handler's own answer: a gossip call that carries no transaction
            let (status, body) = call(&h, &gate, peer, "", "hk_gossipTxs");
            assert_eq!((status, &body), (200, &json!({"result": {"admitted": 0, "dropped": 0}})), "from {peer}");
            served[entry] += 1;
        }
        assert_eq!(counters.served(), served);
        assert_eq!(counters.refused(), refused, "no operator method of a listed peer was refused");

        // this machine reads each view, counted under entry 0
        for view in OPERATOR_VIEWS {
            for own in [ip("127.0.0.1"), ip("::1"), mapped("127.0.0.1")] {
                let (status, body) = call(&h, &gate, own, "", view);
                assert_eq!(status, 200, "{view} from {own}: {body}");
                assert!(body["result"].is_object(), "{view} from {own}: {body}");
                served[0] += 1;
            }
        }
        assert_eq!(counters.served(), served);
        assert_eq!(counters.refused(), refused);
    }

    /// With `hk_rpc.operator_allow` written, an address or a network of that list is served
    /// the operator methods under its entry and no view: a view called from there is
    /// answered 403 in the words of a view, and this machine reads it.
    /// Caught mutant: serve a view to an entry of a configured list; judge a view against
    /// the configured entries and leave this machine out.
    #[test]
    fn a_view_is_refused_at_an_address_of_operator_allow_and_the_methods_are_served_there() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let counters = own_counters();
        let written: Vec<String> =
            ["203.0.113.5", "198.51.100.0/24", "2001:db8::/48"].iter().map(|entry| entry.to_string()).collect();
        let (list, not_read) = OperatorList::configured(&written);
        assert!(not_read.is_empty(), "{not_read:?}");
        assert_eq!((list.kind(), list.entries()), (OperatorListKind::Configured, 4));
        let gate = OperatorGate::with_counters(list, counters);
        let allowed = [(ip("203.0.113.5"), 1usize), (ip("198.51.100.9"), 2), (ip("2001:db8::9"), 3)];

        let mut refused = 0u64;
        for view in OPERATOR_VIEWS {
            for (peer, _) in allowed {
                let (status, body) = call(&h, &gate, peer, "", view);
                assert_eq!(status, 403, "{view} from {peer}: {body}");
                assert_eq!(body["error"].as_str(), Some(address_refusal(view).as_str()), "{view} from {peer}");
                assert!(body.get("result").is_none(), "{view} from {peer}: {body}");
                refused += 1;
            }
        }
        assert_eq!(counters.refused(), refused);
        assert_eq!(counters.served(), vec![0, 0, 0, 0]);

        // the same addresses are served the operator methods, each under its entry
        let mut served = vec![0u64, 0, 0, 0];
        for (peer, entry) in allowed {
            let (status, body) = call(&h, &gate, peer, "", "hk_gossipTxs");
            assert_eq!((status, &body), (200, &json!({"result": {"admitted": 0, "dropped": 0}})), "from {peer}");
            let (status, body) = call(&h, &gate, peer, "", "hk_submitRotation");
            assert_eq!(status, 400, "from {peer}: {body}");
            assert!(body["error"].as_str().unwrap_or("").starts_with("params.cert required"), "{body}");
            served[entry] += 2;
        }
        // and this machine reads each view
        for view in OPERATOR_VIEWS {
            let (status, body) = call(&h, &gate, ip("127.0.0.1"), "", view);
            assert_eq!(status, 200, "{view}: {body}");
            assert!(body["result"].is_object(), "{view}: {body}");
            served[0] += 1;
        }
        assert_eq!(counters.served(), served);
        assert_eq!(counters.refused(), refused);
    }

    /// The two tests in front of a view's address stand: a browser page is answered before
    /// the gate is asked, whatever address it calls from, and a request from this machine
    /// that carries a forwarding header is not served and reads of the header. A caller at
    /// another address reads of its address, with the header or without it.
    /// Caught mutant: ask the gate before the Origin test; serve a forwarded view to this
    /// machine; answer a forwarded call from another address in the words of the header.
    #[test]
    fn a_browser_page_and_a_forwarded_request_read_no_view() {
        let h = SharedHandles::for_tests(hk_state::State::default());
        let counters = own_counters();
        let gate = OperatorGate::with_counters(default_list(), counters);
        let forwarded = "X-Forwarded-For: 203.0.113.9\r\n";

        for view in OPERATOR_VIEWS {
            // a browser page: answered before the gate is asked, from this machine, from a
            // listed peer and from an address no entry holds
            if !browser_ops_allowed() {
                let before = (counters.served(), counters.refused());
                for peer in [ip("127.0.0.1"), ip("192.0.2.7"), ip("198.51.100.1")] {
                    let (status, body) = call(&h, &gate, peer, "Origin: https://page.example\r\n", view);
                    assert_eq!(status, 403, "{view} from {peer}: {body}");
                    assert_eq!(body["error"], json!(format!("{view} is an operator view and cannot be called from a browser page")));
                }
                assert_eq!((counters.served(), counters.refused()), before, "the gate was not asked");
            }

            // this machine behind a forwarding header: not served, in the words of the header
            let refused = counters.refused();
            let (status, body) = call(&h, &gate, ip("127.0.0.1"), forwarded, view);
            assert_eq!(status, 403, "{view}: {body}");
            assert_eq!(body["error"].as_str(), operator_view_refusal_text(view, OperatorVerdict::Forwarded).as_deref());
            let text = body["error"].as_str().unwrap_or_else(|| panic!("{body}"));
            assert!(text.starts_with(&format!("{view} is an operator view, and operator views are not served through a proxy")), "{text}");
            assert!(text.contains(FORWARDING_HEADERS_TEXT), "the answer names the headers that count: {text}");
            assert!(body.get("result").is_none(), "{body}");

            // a listed peer behind the same header: its address is judged first
            let (status, body) = call(&h, &gate, ip("192.0.2.7"), forwarded, view);
            assert_eq!(status, 403, "{view}: {body}");
            assert_eq!(body["error"].as_str(), Some(address_refusal(view).as_str()), "{view}");
            assert_eq!(counters.refused(), refused + 2);
        }
        assert_eq!(counters.served(), vec![0, 0, 0], "none of these calls was served");
    }

    /// The gate counts a view it does not serve as a refusal and under no entry: the count
    /// of the caller's entry stays, and the operator methods of the same address are counted
    /// under it. This machine is the loopback addresses and the one address the RPC listens
    /// on, not an entry that holds every address; a list written empty serves no view.
    /// Caught mutant: count the view that is not served under the caller's entry; judge a
    /// view against the whole list; leave the listener's own address out of this machine;
    /// serve a view on an emptied list.
    #[test]
    fn the_gate_counts_a_view_it_does_not_serve_as_a_refusal_and_under_no_entry() {
        let counters = own_counters();
        let gate = OperatorGate::with_counters(default_list(), counters);
        let now = Instant::now();
        let plain = headers_with("");
        let through_a_proxy = headers_with("X-Forwarded-For: 203.0.113.9\r\n");

        // a view from the address of a listed peer, and from an address no entry holds
        for view in OPERATOR_VIEWS {
            for peer in [ip("192.0.2.7"), mapped("192.0.2.7"), ip("2001:db8::7"), ip("198.51.100.1")] {
                assert_eq!(gate.judge(view, peer, &plain, now), OperatorVerdict::NotListed, "{view} from {peer}");
            }
        }
        assert_eq!(counters.refused(), 8);
        assert_eq!(counters.served(), vec![0, 0, 0]);

        // the listed peers are served the operator methods, each under its entry
        assert_eq!(gate.judge("hk_gossipTxs", ip("192.0.2.7"), &plain, now), OperatorVerdict::Served(1));
        assert_eq!(gate.judge("hk_submitRotation", mapped("192.0.2.7"), &plain, now), OperatorVerdict::Served(1));
        assert_eq!(gate.judge("hk_submitSetChange", ip("2001:db8::7"), &plain, now), OperatorVerdict::Served(2));
        assert_eq!(gate.judge("hk_submitBundle", ip("198.51.100.1"), &plain, now), OperatorVerdict::NotListed);
        assert_eq!(counters.refused(), 9);
        assert_eq!(counters.served(), vec![0, 2, 1]);

        // this machine reads a view, in every form of a loopback address, under entry 0
        for own in [ip("127.0.0.1"), ip("127.8.9.10"), ip("::1"), mapped("127.0.0.1")] {
            assert_eq!(gate.judge("hk_p2pInfo", own, &plain, now), OperatorVerdict::Served(0), "from {own}");
            assert_eq!(gate.judge("hk_signerInfo", own, &plain, now), OperatorVerdict::Served(0), "from {own}");
        }
        assert_eq!(counters.served(), vec![8, 2, 1]);

        // with a forwarding header this machine reads of the header and another address of
        // its address; an operator method of a listed peer reads of the header
        assert_eq!(gate.judge("hk_signerInfo", ip("127.0.0.1"), &through_a_proxy, now), OperatorVerdict::Forwarded);
        assert_eq!(gate.judge("hk_signerInfo", ip("192.0.2.7"), &through_a_proxy, now), OperatorVerdict::NotListed);
        assert_eq!(gate.judge("hk_gossipTxs", ip("192.0.2.7"), &through_a_proxy, now), OperatorVerdict::Forwarded);
        assert_eq!(counters.to_json(), json!({"operator_refused": 12, "operator_served": [8, 2, 1]}));

        // the one address the RPC listens on is this machine; under a wildcard listener that
        // address is on no entry
        let bound = OperatorGate::with_counters(default_list().with_listener_address(Some(ip("192.0.2.1"))), own_counters());
        assert_eq!(bound.judge("hk_p2pInfo", ip("192.0.2.1"), &plain, now), OperatorVerdict::Served(0));
        assert_eq!(bound.judge("hk_p2pInfo", ip("192.0.2.7"), &plain, now), OperatorVerdict::NotListed);
        assert_eq!(gate.judge("hk_p2pInfo", ip("192.0.2.1"), &plain, now), OperatorVerdict::NotListed);

        // an entry that holds every address serves the operator methods there and no view
        let open = OperatorGate::with_counters(OperatorList::configured(&["0.0.0.0/0".to_string(), "::/0".to_string()]).0, own_counters());
        assert_eq!(open.judge("hk_p2pInfo", ip("198.51.100.1"), &plain, now), OperatorVerdict::NotListed);
        assert_eq!(open.judge("hk_gossipTxs", ip("198.51.100.1"), &plain, now), OperatorVerdict::Served(1));
        assert_eq!(open.judge("hk_signerInfo", ip("2001:db8::9"), &plain, now), OperatorVerdict::NotListed);
        assert_eq!(open.judge("hk_signerInfo", ip("127.0.0.1"), &plain, now), OperatorVerdict::Served(0));

        // a list written empty serves no view and no operator method, this machine included
        let emptied = OperatorGate::with_counters(OperatorList::configured(&[]).0, own_counters());
        for method in OPERATOR_VIEWS.iter().chain(OPERATOR_METHODS) {
            assert_eq!(emptied.judge(method, ip("127.0.0.1"), &plain, now), OperatorVerdict::NotListed, "{method}");
        }
    }

    /// What a caller reads when a view is not served to it, word for word: at an address
    /// that is not this machine, that a view is read on the node's own machine; behind a
    /// forwarding header, that a view is read directly and there. Neither text names the
    /// config key of the operator list: no entry of it serves a view. A served call has no
    /// such text, and the text of an operator method names the key.
    /// Caught mutant: tell a caller of a view to have its address added to the list; leave
    /// the node's own machine out of a text.
    #[test]
    fn a_caller_at_another_address_reads_that_a_view_is_read_on_the_nodes_own_machine() {
        assert_eq!(
            operator_view_refusal_text("hk_p2pInfo", OperatorVerdict::NotListed).as_deref(),
            Some("hk_p2pInfo is an operator view, and operator views are served on the node's own machine only, whatever other addresses its operator list holds. Read it on the node's own machine (its loopback address is always served unless the list was emptied)")
        );
        assert_eq!(
            operator_view_refusal_text("hk_signerInfo", OperatorVerdict::Forwarded),
            Some(format!("hk_signerInfo is an operator view, and operator views are not served through a proxy: this request carries a forwarding header ({FORWARDING_HEADERS_TEXT}). Read it directly, on the node's own machine"))
        );
        for view in OPERATOR_VIEWS {
            assert_eq!(operator_view_refusal_text(view, OperatorVerdict::Served(0)), None);
            for verdict in [OperatorVerdict::NotListed, OperatorVerdict::Forwarded] {
                let text = operator_view_refusal_text(view, verdict).expect("a text");
                assert!(text.starts_with(&format!("{view} is an operator view")), "{text}");
                assert!(text.contains("on the node's own machine"), "{text}");
                assert!(!text.contains("hk_rpc.operator_allow"), "no entry of the list serves a view: {text}");
            }
        }
        let of_a_method = operator_refusal_text("hk_gossipTxs", OperatorVerdict::NotListed).expect("a text");
        assert!(of_a_method.contains("hk_rpc.operator_allow"), "{of_a_method}");
    }
}
