# HashKinetics — Validator Onboarding (public testnet)

**v0.19.14 · testnet-1.** Run **v0.19.14** (the current release, 2026-12-22, security and hardening, client-only. This release hardens how a node starts and restores, how a validator signs, how the consensus engine keeps its log and handles certificates, and what a node reports about its validator set. The details follow once every seat has upgraded. Credits follow with the details. A validator home runs in exactly one hk-node process. A node keeps a record of what its seat has signed (`sign_record.bin`) and a lock file (`signer.lock`) in its home. The rules for both are in §5 and §7. A source build needs Rust 1.89. No activation height; your peer id does not change if you run v0.19.10 or later (from an older release it changes once, as at v0.19.10); restart once, with a gap. Before it, newest first: v0.19.13, 2026-11-22, security, client-only — how a node handles peer-to-peer frames and handshakes, votes on proposals, admits transactions and serves sync is hardened; some of the issues were reported privately, and the details follow once every seat has upgraded; the node holds its value-sync response budget to what one request-response frame carries, less 1 MiB, so no `config.toml` needs an edit (one start line: `Value-sync response budget in effect …`); v0.19.12, 2026-11-16, security, client-only — proposal handling, transaction admission and block reads hardened against issues reported privately, the details once every seat has upgraded; a damaged signer state file retires its tree (§5); sealed key files open only within the KDF bounds (§5a); a validator restarted in the middle of a height finishes it — a node stuck that way on an older release recovers when restarted on this one; v0.19.11, 2026-11-08, security, client-only — the aggregation door `hk_submitBundle` is closed by default; v0.19.10, 2026-11-03, security, client-only — the abstain-while-behind evidence counts only signature-verified votes, and every node's peer id changed once; v0.19.9, 2026-10-22, security, client-only — a malformed consensus signature is refused, never a panic; v0.19.8, 2026-10-09, security — PayWord settlement bounded, a consensus rule active since height 2,038,500, so **every node must run ≥ v0.19.8 from there**; v0.19.7 was built and never released — its activation height passed before any seat ran it, and v0.19.8 renamed the height; v0.19.6, 2026-10-06, security — R17: nine findings fixed, a consensus rule active since height 1,872,500; previously v0.19.4, 2026-09-22, client-only, security — R16: the signer's state write is durable; restart once, with a gap; before it v0.19.3, 2026-09-13, client-only: the gossipsub subscription re-announce — a restarted seat always learns its peers' topic subscriptions, `docs/INCIDENTS.md` #12; `hk_getPeers` shows `reconnects` and `last_connection_secs`; no activation height) — **v0.19.0 became the consensus minimum at height 190,000** (2026-09-09 — **a consensus change with an activation by height: every node must run ≥ v0.19.0 from testnet-1 height 190,000** — P6, one shielded pool per asset, `docs/P6-MULTI-ASSET-POOL.md`; a node still on ≤ v0.18.2 follows the chain past the height and islands at the first second-asset shield, §8b) — v0.18.2 (2026-09-08, client-only) made every consensus signature cost 179 µs instead of ~450 ms and paces blocks to a 1 s floor — **every node must run ≥ v0.18.1 since testnet-1 height 110,000** (v0.18.0, which named height 200,000, is withdrawn — never run it), the G1 bootstrap-governance activation: at that height the four genesis seats are re-weighted to voting power 4 by rule (§8a); a node still on ≤ v0.17 stops following there, loudly; since v0.17.0 the node verifies STARKs with a verify-only client — no proving engine at start-up, so a restart costs seconds, not minutes, and the resident set is tens of MiB (measured on the founding seats 2026-09-06: 54–59 MiB, start → RPC 6–16 s; any node reports its own in `hk_chainInfo.process`); the kit ships the verifying keys, so your node never depends on our prover; since v0.15.2 your node advertises its version to its peers and appears on the public roll call, `hk_getPeers` / [hashkinetics.org/network#live](https://www.hashkinetics.org/network#live), the moment it connects). Minimum to *sync* **testnet-1** (`hashkinetics-1-4e4ea68d`) is v0.13.0 — the fee policy lives in its genesis, so older nodes cannot decode it — but the network activates appended transaction kinds by height: the first validator-set change (v0.14.0), the first issued-asset transaction (v0.15.0) and the G1 activation at height 110,000 (v0.18.1) each make their release the minimum for every node from that block on (an older node halts there, loudly, by design). A node that wants a seat must run the current release before it is admitted. (staging-1 is retired and archived: `networks/staging-1/`.) How an external operator joins a HashKinetics network: generate a key,
send one public JSON blob, receive genesis, start. Every consensus signature you will ever
produce is hash-based (LMS/HSS over SHAKE-256 under a stateless SLH-DSA-192s root) — you are
operating post-quantum BFT.

## 0 · What you need

- **Disk: 200 GB, watched.** The block log grew 2.4–3.9 GB per day at eleven seats (recorded 2026-09-14; every commit certificate carries KB-scale hash-based signatures) and a seat keeps every block by default. A seat whose disk reaches 100 % **goes silent by design** — the signer refuses to sign anything it cannot durably persist, the node stays alive as an observer and the chain loses that seat's power without a crash to notice (INCIDENTS #13, 2026-09-14: two founding seats at once, 54 min halt). Page yourself at 85 % (`df /`), and never let another logger duplicate the journal (`rsyslog` writing `/var/log/syslog` cost ~6 GB/week on the founding hosts).
- Linux (bare or WSL2), 4+ cores, **4 GB RAM minimum, 8 GB comfortable** (measured on
  testnet-1's own seats after the v0.17.0 roll of 2026-09-06: ~55–60 MiB resident steady, ~300 MiB
  while verifying proof-heavy blocks on a devnet — the rest is headroom for catch-up verification;
  through v0.16.1 the node held ~6.7 GB because it built the proof-system's *proving* engine just
  to verify. Check any node yourself: `hk_chainInfo.process.rss_bytes`),
  20 GB+ disk (the node is durable: per-height block log + snapshots — plan for growth).
- **CPU matters — fixed in v0.18.2 (learned from seat #1, 2026-09-08 — thanks to Eddy's
  measurements); run the current release, v0.19.14.** Every proposal, prevote and precommit is a hash-based HSS signature. In v0.18.1 each one
  cost ~0.45 s median on a typical server core (447.7 ms median, 787 ms p95 measured on the sources): the
  vendored signature crate rejected the node's authentication-path cache on every call and rebuilt the
  expanded key per signature. On a slow or shared vCPU that became 1–2 s per signature — the seat's
  proposals arrived after the 2 s propose timeout (round 1 on its slot) and its votes missed the commit
  certificate, while RAM, disk and the network all looked healthy. Our first guess blamed disk latency;
  that was wrong. **v0.18.2 (R15) fixes both causes: 179 µs per signature on the release build** — and paces blocks to a 1 s floor (`HK_MIN_BLOCK_INTERVAL_MS`, default 1000; a proposer waits it out since its last commit), so testnet-1 runs at ~1 s blocks once the founding seats have rolled: plan disk for ~3× the block-log growth you see today. The
  advice that survives: give the node a real core (no burstable/shared vCPU tiers), keep `~/hk-validator`
  on local NVMe (the signer still persists its state with an fsync before releasing every signature — a
  few ms, but on every vote), and check yourself: your proposer slot should commit in round 0
  (`hk_getBlock … certificate.round=0` at your heights).
- **No GPU.** Validators VERIFY STARKs in-node on CPU; GPUs are for people *making*
  payments, not validating them.
- Rust (stable) + the public repo: `git clone https://github.com/hashkinetics/hashkinetics`.
- One open inbound TCP port for consensus (default **27000**). Do NOT expose the node RPC
  (26000) publicly — it has no auth; keep it loopback or behind your own proxy. **v0.19.11:** the
  aggregation door `hk_submitBundle` is closed by default (`[hk_rpc] accept_bundles = false` — leave it
  closed on a validator; `config-gen` writes it so). The public endpoint `rpc.hashkinetics.org` refuses
  the four operator methods (`hk_submitBundle`, `hk_gossipTxs`, `hk_submitRotation`, `hk_submitSetChange`)
  with HTTP 403 since 2026-11-08.
- At mainnet each node needs a Node Key (a software license, not a token); Node Keys are available at https://nodes.hashkinetics.org.

Build once:
```bash
cd chain && cargo build --release -p hk-node
```

## 1 · Generate your key (stays on your machine, forever)

```bash
hk-node keygen ~/hk-validator my-moniker
```
Writes two files: `priv_validator_key.json` — **SECRET**, back it up offline; it derives both
your consensus key and your permanent SLH-DSA root identity — and `validator.json` — PUBLIC.

## 2 · Send the coordinator two things

Mail **validators@hashkinetics.org** with:

1. The contents of `~/hk-validator/validator.json`.
2. Your public consensus multiaddr: `/ip4/<YOUR-PUBLIC-IP>/tcp/27000`.

That address is also the operator channel for incidents once you're running.

## 3 · Receive and VERIFY genesis

The coordinator assembles every validator.json into `genesis.json` and publishes its
SHA-256 hash out-of-band. Verify before using — a byte different and app hashes fork at
height 1:
```bash
sha256sum genesis.json      # compare to the published digest
cp genesis.json ~/hk-validator/
```
The genesis carries **vk pins**: hashes of the exact proof system this chain accepts. The
kit ships the verifying-key bytes (`networks/testnet-1/vks.json`, genesis-pinned — copy it
into your home, §5) and your node **refuses to start unless they match the pins**. Fetching
them instead (`hk-node vks-fetch <PROVER_URL>`, or `HK_PROVER_URL` at startup) is the
fallback — trustless for the same reason: the pins decide, not the server.

## 4 · Write your config

```bash
hk-node config-gen ~/hk-validator \
  --listen /ip4/0.0.0.0/tcp/27000 \
  --peers <multiaddrs from networks/testnet-1/PEERS.txt, comma-separated> \
  --moniker my-moniker \
  --gossip-peers http://PEER1.IP:26000,http://PEER2.IP:26000   # optional, see below
```
Peers = the multiaddrs the coordinator circulates (include at least the seed node; more is
better). Firewall: allow inbound 27000/tcp.

**Tx gossip (C2, optional but recommended):** `--gossip-peers` takes the RPC endpoints the
coordinator circulates; your node then pushes every admitted tx to them (single hop), so a
tx submitted anywhere reaches every proposer. To RECEIVE gossip, your own RPC must be
reachable by the other validators — bind it to a peer-facing interface and **firewall it to
the validator IPs only** (the RPC has no auth; the "never expose publicly" rule stands).
Skipping gossip is safe: your node still validates everything; only tx relay is affected.

## 5 · Start (and keep started)

```bash
cp networks/testnet-1/vks.json ~/hk-validator/vks.json   # since v0.15.1: the verifying keys ship in the kit — no prover needed
hk-node start ~/hk-validator
# (fallback, still supported: `hk-node vks-fetch https://prover.hashkinetics.org` or HK_PROVER_URL=https://prover.hashkinetics.org — fetches the same pinned keys)
```
As a service, `/etc/systemd/system/hk-node.service`:
```ini
[Unit]
Description=HashKinetics validator
After=network-online.target
[Service]
User=hk
Environment=RUST_LOG=info
# the verifying keys live at /home/hk/hk-validator/vks.json (copied from the kit); set
# Environment=HK_VKS_FILE=<path> to point elsewhere, or HK_PROVER_URL=<prover-url> to fetch them instead
# v0.16.0 — only if you sealed the key (§5a): the passphrase file is read by root and
# handed to the process as $CREDENTIALS_DIRECTORY/hk-key-passphrase; it is never in the environment
#LoadCredential=hk-key-passphrase:/etc/hk/key-passphrase
ExecStart=/home/hk/chain/target/release/hk-node start /home/hk/hk-validator
Restart=always
RestartSec=5
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
```
`Restart=always` is safe: the node is **durable** — any restart (including `kill -9`)
resumes from its block log + snapshot to a byte-identical state commitment. There is no
"resync from genesis" and no state to lose. Reserve-then-sign signer persistence means no reuse under any failure that preserves the last durable write (the directory entry is fsynced too since v0.19.4 — R16); a floor from the node's own evidence and a reservation window are the follow-ups — see the leaf-counter check below.

**Restart with a gap — never two instances (2026-09-13, v0.19.3).** `systemctl restart` is fine: the
old process exits, its sockets close, peers drop it, the new one dials in fresh. What is *not* fine is a
new instance that dials in **while the old one's connection still exists** — a rolling update (new
pod/container up before the old is down), a host that lost its network without closing sockets, a
`kill -STOP`. Two things go wrong: (1) two processes hold the same consensus key at once — a
double-signing hazard; (2) before v0.19.3 the gateway announced its gossipsub subscriptions only on the
*first* connection to a peer id, so the new instance never learned them and could publish nothing —
no proposals, no votes — while it kept receiving everything and looked in sync (seat #10 spent eight
hours of proposer slots in round 1 that way; the gateway's v0.19.3 re-announces on every connection
change, so this particular failure cannot recur, but the double-key hazard is yours). Rule: **stop,
wait 45 s, start**; deploy validators with a stop-then-start strategy, not a rolling one. If your
proposer slots keep committing in round 1 (`hk_getBlock.certificate.round` on the public RPC at
your heights) while `hk_chainInfo` looks healthy, that is the symptom.

**After every restart, read your leaf counter (2026-09-23, v0.19.4).** `hk_chainInfo.signer.remaining`
right after the start must be **equal or lower** than it was just before the stop, within the same
`signer.epoch`. Your signing key is stateful: every signature spends one leaf, and the spent position is
written to disk before the signature leaves the process. v0.19.4 made that write durable across power
loss and kernel panics (the directory entry is fsynced, not just the file). If `remaining` ever comes
back *higher* than before, the state file on disk is older than the signatures you released — stop the
node and tell us on Discord before it signs again. Keep the state file on the same disk as the block
log, on storage that honours fsync (a cloud persistent disk, a real SSD — not a VM with write-back
caching that ignores flushes), and never restore it from a backup or snapshot.

**A damaged signer state file retires its tree (v0.19.12).** If a `consensus_state*.bin` your node
finds at start or at a key rotation cannot be read, is truncated or has the wrong length, claims more
leaves than its tree holds, or belongs to another key, the node neither resumes from it nor refuses
to start. It keeps the bytes beside the file as `<file name>.damaged-<unix seconds>` (when it can read them), rewrites the
file as a used-up tree and logs one error line naming the file and the defect (`consensus signer
state file … is damaged or not this key's`). That tree never signs again. If it held your current
key, `hk_chainInfo.signer.remaining` reads 0, and within about a minute your node issues its own
rotation certificate and pushes it to its gossip peers (`[hk_rpc] gossip_peers`); with none
configured, run `hk-node issue-rotation` and submit the certificate through another live
validator's firewalled RPC (§7). When the certificate commits, the node votes on a fresh tree with
no restart. Keep any `.damaged-…` copy and tell us on Discord. Never restore a signer state file
from a backup or snapshot, and never copy one between machines.

**One process per home, a sign record and a lock file (v0.19.14).** A validator home runs in exactly one hk-node process. A second start on the same home on the same host is refused. A node keeps a record of what its seat has signed (`sign_record.bin`) and a lock file (`signer.lock`) in its home. Do not delete, copy or restore them, unless a message of the node itself tells you to move one. The rules for both files are in §7. When the node cannot open its lock file, or refuses to start on its sign record, do what its message says. The messages:

- `cannot open the home lock …: …. This node's user may not open the lock file: it, or the home, belongs to another user than the one this node runs as (as when a node was started on this home as that user before), or its mode keeps this user out. Run the node as the user that owns the home, or give the lock file to this node's user (chown) while no node runs on the home. Never delete the lock file while a node runs on the home`
- `the sign record … cannot be read: …. This node does not sign on a record it cannot read, so it does not start. Keep the file and make it readable for the node`
- `the sign record … cannot be used: …. This node does not sign on a record it cannot read, so it does not start. Keep the file as it is. Start this seat again only when the chain has moved past the height at which this node last ran, and then with the file moved out of the home: the node begins a new record`

**A seat that does not sign (v0.19.14).** A seat can stay silent for one height, after some restarts or after a commit that failed on that node, and signs again at the next. `signer.remaining` stands still for that height. A seat whose block disk cannot be written signs nothing until a block is written again. The node stays up and follows the chain meanwhile, and `hk_chainInfo.signer.silenced` shows it. When the node has written the block again, no height was decided for some seconds after that, and the seat had been asked to sign meanwhile, the node ends by itself with exit status 70 and must be started again: run a validator under a service that starts it again on every exit. The unit above does: `Restart=always`. When a seat does not sign (the cases above), the consensus engine logs ERROR lines that begin with `Error when processing`, `Error when replaying` or `Error when starting height`. They do not mean the node is down.

### 5a · Keys at rest (v0.16.0, optional but recommended)

`priv_validator_key.json` is the SLH-DSA root seed — everything (votes, rotations,
set-change approvals) derives from it. Since v0.16.0 it can live on disk **sealed**:
Argon2id (default **512 MiB, 4 passes, 4 lanes** — about a second) derives a key from a
passphrase, XChaCha20-Poly1305 encrypts the JSON, and the file becomes an `HKE1` envelope
that says what it is (and which parameters it used) without revealing anything.

```bash
# the way testnet-1's own seats are sealed: the passphrase is generated straight into a
# file and never typed, never on a command line, never in shell history
umask 077; hk-node passphrase-new > ~/.key.pass
HK_KEY_PASSPHRASE="$(cat ~/.key.pass)" hk-node key-seal ~/hk-validator     # ~1 s; refuses weak passphrases
sudo install -d -m 0700 /etc/hk
sudo install -m 0600 -o root -g root ~/.key.pass /etc/hk/key-passphrase && shred -u ~/.key.pass
sudo mkdir -p /etc/systemd/system/hk-node.service.d
printf '%s\n' '[Service]' 'LoadCredential=hk-key-passphrase:/etc/hk/key-passphrase' | sudo tee /etc/systemd/system/hk-node.service.d/keys.conf
sudo systemctl daemon-reload && sudo systemctl restart hk-node             # then watch signer.remaining fall in hk_chainInfo
# (interactive alternative: `hk-node key-seal ~/hk-validator` prompts twice, no echo)
hk-node key-unseal ~/hk-validator        # back to plaintext (migration / HSM import); reads the passphrase the same four ways
```
Keep a copy of `/etc/hk/key-passphrase` somewhere that is not this host (password manager, sealed
backup): the node cannot start without it, and a lost passphrase is a lost seat.

**Brute force, plainly.** Someone who copies the file can guess passphrases offline forever;
what stops them is the cost of one guess times the number of guesses your passphrase forces.
At 512 MiB per guess a GPU fits a few dozen guesses at a time and each is memory-bound, so a
card manages tens of guesses per second, not billions — and the passphrase is checked, not
trusted: `key-seal` refuses fewer than 12 characters (unless it is a 4+-word phrase), common
words with decoration, keyboard walks and repeats. `hk-node passphrase-new` prints seven
random words (63 bits): at this KDF cost that is millions of GPU-years. `HK_SEAL_M_KIB` /
`HK_SEAL_T` raise or lower the profile for a new seal (floor 64 MiB / t=3, ceiling 2 GiB /
t=64 since v0.19.12 — a small host can use 128–256 MiB); a file opens with its own
parameters only within the floor and ceiling (64 MiB … 2 GiB, t 3 … 64, p 1 … 16, and
m ≥ 8·p; HR-10, v0.19.12 — a swapped envelope can neither cheapen a guess nor make the node
spend more than the ceiling before it has authenticated anything), and a save never adopts a file this
process did not open (every re-seal the node or the CLI writes verifies the file it replaces
first). The default profile (512 MiB, t=4, p=4) is inside the bounds. **Before you upgrade:**
a `priv_validator_key.json` sealed above 2 GiB of Argon2id memory by v0.16.0–v0.19.11 (only
possible with `HK_SEAL_M_KIB` above 2097152) is refused by name by v0.19.12, so the node does
not start on it — unseal it with the binary that sealed it (`hk-node key-unseal <HOME>`)
before upgrading, then re-seal it with v0.19.12 (`hk-node key-seal <HOME>`). The KDF runs
once per process — the node derives at start and never again.

**Second factor (optional, recommended for seats):** `hk-node keyfile-new /etc/hk/seat.key`
writes 32 random bytes; export `HK_KEY_KEYFILE=/etc/hk/seat.key` when you run `key-seal`
and in the unit. The envelope records the key file's fingerprint (`kf`); without the file,
the passphrase opens nothing — brute force becomes impossible rather than slow. Keep the
key file on a different device than any backup of the sealed key.

Where the node looks for the passphrase, first hit wins: `HK_KEY_PASSPHRASE` →
`HK_KEY_PASSPHRASE_FILE=<path>` (first line) → systemd `LoadCredential=hk-key-passphrase:…`
→ an interactive prompt when started on a terminal. Without any of them a sealed key makes
`start` fail loudly ("this file is sealed — set HK_KEY_PASSPHRASE…") rather than run half-armed.
`issue-rotation` and `set-change approve` read the sealed file the same way. A key generated
with `HK_KEY_PASSPHRASE` exported is sealed from its first byte on disk.

What this buys and what it does not, plainly: a stolen backup, a copied home directory or a
disk image are useless without the passphrase. A **running** node still holds the seed in
memory, and `consensus_state.bin` — the live LMS tree state, rewritten on every vote — is
not sealed in v0.16.0 (it is the current operational tree only; a root-signed rotation
retires it, and it never reveals the root seed). The HSM path is described in
`docs/MAINNET-KEY-MANAGEMENT.md`; the sealed file is the software floor until then.

### 5b · Disk: block-log segments, retention, persisted index (v0.16.0)

Nothing to configure by default. What changed under you: committed blocks older than the
hot tail are compacted into 1,024-block segment files (`blocks/seg000000000.hkb` …) at
snapshot time, the tx/account search index persists (`index3.bin`) so a restart no longer
replays history to rebuild it, and the previous snapshot can be kept as a fallback. Knobs,
all environment variables on `start`:

| variable | default | meaning |
|---|---|---|
| `HK_RETAIN_BLOCKS=N` | unset (keep everything) | delete whole segments older than `tip − N` blocks (never the hot tail, never a partial segment); an archive node leaves this unset |
| `HK_KEEP_PREV_SNAPSHOT=1` | off | keep `snapshot.prev` next to the live snapshot |
| `HK_INDEX_PERSIST_EVERY=N` | every snapshot | also persist the search index every N blocks |
| `HK_COMPACT_HISTORY=0` | 1 (on) | skip the one-time background compaction of pre-v0.16 per-height files |

A pruned node answers `hk_getBlock` for heights it dropped with "not found" and says so
in `hk_chainInfo` (`retain_blocks`); explorers and auditors should point at an archive node.

## 6 · Verify you're live

Startup log must show, in order: `verifying keys MATCH the genesis pins` →
`SP1 pool verifier wired` → `Consensus is ready` → `Committed block` lines whose `app_hash`
matches other validators'. On restarts you'll also see
`PERSISTENCE RESTORE COMPLETE — resuming, not resyncing`. The network explorer (coordinator
— https://www.hashkinetics.org/explorer/ — lists your address under Validators (observers show without a vote).

## 7 · Operating rules

- **Never** run two nodes from the same key material (equivocation; slashable at mainnet).
- **Never** delete `consensus_state*.bin` while keeping the key (one-time-leaf safety).
- **Never** copy `consensus_state*.bin` between machines — it is your signer's
  spent-leaf counter, not chain data. Restoring a node from another node's backup?
  Take `blocks/` + `snapshot.bin` ONLY; your own signer files stay yours.
- **Never** delete `signer.lock` while a node runs on the home, and never run hk-node on a home as another user (v0.19.14, §5).
- **Never** delete `sign_record.bin`, never copy it to another home, never put it back from an older copy, and never copy or restore a home that carries it beside a running one (v0.19.14, §5).
- **Never** delete a seat's consensus log or its sign record while the chain is at a height the seat may have signed for (v0.19.14).
- **Know your leaf budget.** Your operational tree holds ~32.7K one-time signatures
  ≈ ~10.9K heights at ~3 sigs/height (~6 h at 2 s blocks). Staging incident #1
  (2026-08-28) ran a tree to exactly zero: the chain HALTED rather than reuse a
  leaf — correct behavior, avoidable outage. **Since v0.10.5 rotation is automatic:**
  when your remaining budget crosses <20% (6,553 leaves), your node issues a
  root-signed rotation cert by itself and it rides your next proposal — no env
  vars, no operator action (the fleet has rotated through dozens of epochs
  unattended). Watch it live: `hk_chainInfo.signer {epoch, remaining, capacity}`.
  If you DO exhaust while parked/offline, any peer can carry your revival:
  `hk-node issue-rotation <HOME> <EPOCH> [VALID_FROM_HEIGHT] [CHAIN_ID]` +
  `hk_submitRotation` on a live node (three production revivals to date). The two
  optional arguments are for a chain past its rotation-v2 height (v0.19.6, R17 L-2 —
  testnet-1's is not named yet): `VALID_FROM_HEIGHT` = `hk_chainInfo.height + 1` read
  on the node you will submit to, and the chain id; a node behind the one you read the
  tip from refuses the certificate as "past its activation height". Submit it through
  a live validator's firewalled RPC: the certificate rides that node's next proposal,
  so your own node only while its tree can still sign, otherwise a validator you trust.
  Never the public endpoint, which refuses it (HTTP 403 since 2026-11-08): `hk_submitRotation` / `hk_submitSetChange` allow two root-signature
  verifies in flight per node and answer `busy` past that, which a flood on a public
  endpoint can hold indefinitely (`docs/RPC.md` "Limits and refusals").
- **Syncing across rotation history works (v0.10.7):** commit certificates are
  verified against the validator set as of their height, so a new or restarted
  node syncs from genesis (or any snapshot) across every epoch boundary. Since
  v0.13.0 (R10 v2) a restart resumes at the CHAIN height from its snapshot + the
  few blocks after it — no rehydration of history, voting within seconds; older
  history is served to peers from your block log (only the gap-free suffix that
  reaches your tip is advertised). A validator in a hurry can still restore from
  a peer's snapshot near tip (`blocks/` + `snapshot.bin` — snapshot.bin FIRST in
  the tar; never the peer's `consensus_state*.bin`).
- **What your seat weighs (v0.18.1, G1).** Until testnet-1 height 110,000 every seat weighs 1; from
  height 110,001 the four genesis seats weigh 4 each and an admitted seat keeps the power its
  certificate gave it (1). The founding fleet therefore holds strictly more than ⅔ on its own
  (16 of 16 + externals) while at most seven external seats of power 1 are seated: it then decides blocks and passes set changes
  without an external signature, and no external machine going down can stall the chain or
  block a change while the network is this young. Your vote still counts (it is in every
  certificate you sign; `hk_getValidators.external_power`), your node still proposes in its
  round-robin turn, and the handover of weight to external seats is a dated milestone done by
  `SetPower` certificate with a receipt — `docs/V1-VALIDATOR-SET-CHANGES.md` §6,
  `CHANGELOG.md`. Read the line yourself: `hk_getValidators` →
  `quorum_power`, `max_absent_power`, `founders_alone_decide`, `bootstrap.active`.
- Your key exhausting or your node dying is a **liveness** fault only — the chain continues;
  key rotation under your SLH-DSA root brings you back (SCMS; cert flow is live —
  a rotated validator shows its new epoch badge on the explorer).
- Incidents: RUNBOOK-DEVNET.md §4/§7 troubleshooting tables, then the operator channel.

## Appendix — coordinator's ceremony (reference)

```bash
# Merge the collected blobs into one JSON array (jq if you have it, python otherwise):
jq -s '.' collected/*.validator.json > validators.json
#   — or —
python3 -c "import json,glob; print(json.dumps([json.load(open(f)) for f in sorted(glob.glob('collected/*.validator.json'))], indent=1))" > validators.json

export HK_PROVER_URL=http://<prover-host>:9911             # ALWAYS pin a public testnet
export HK_CHAIN_START_TIME=$(date +%s)
# v0.13.0 (U4.b): the fee policy and the allocations are GENESIS facts —
#   --fee-micro 100 --fee-from 1          flat envelope fee (burned) from the first block; 0 = none
#   --alloc <AUTH0-hex>:<micro>           fund a self-custodied account (id derived from its nonce-0
#                                         auth commitment; `hk-node account-info` prints it as "genesis auth")
#   --demo-accounts [ORG-USD]             the five PUBLIC-seed demo accounts (demo money only)
hk-node genesis-build validators.json genesis.json \
  --fee-micro 100 --fee-from 1 --alloc <TREASURY-AUTH0>:1000000000000 --demo-accounts 50
sha256sum genesis.json                                      # publish this digest + the file
```
The full procedure, the rules behind each step, and the testnet-1 record live in
`docs/CEREMONY-TESTNET-1.md`; `chain/rehearsal.sh` runs the whole ceremony locally first.
Coordinator also runs: the seed node (stable public multiaddr), the hosted prover (vk
endpoint + proving for demo traffic), and the public explorer. **G3 soak clock**: the G3 soak
clock starts at the SetPower handover — the founding seats' weight lowered from 4 to 1 by
certificate, one seat per change with a receipt — with at least four external seats live;
30 days incident-free from then.

## 8 · From observer to seat (v0.14.0; run the current release)

A seat is admitted on the running chain by a `SetChangeCert` approved by more than ⅔ of the current seats' root keys; it takes effect one height after it commits and your node starts voting with no restart. Preconditions: your observer runs the current release (v0.19.14; ≥ v0.19.0 is the consensus minimum since height 190,000, ≥ v0.19.6 from height 1,872,500 and ≥ v0.19.8 from height 2,038,500 — the admission certificate rides a v2-framed block, and issued-asset transactions follow), is at the tip with the canonical `app_hash`, ran with `HK_PROVER_URL` from the first block (a node on this genesis refuses to start without the verifier since v0.14.0), and you sent `validator.json` (public halves only) to validators@hashkinetics.org. Procedure and receipts: `docs/V1-VALIDATOR-SET-CHANGES.md`.

**One key, one home (learned from seat #7, 2026-09-07).** The node you START must be the home whose `validator.json` was seated — the file `keygen` wrote next to that home's `priv_validator_key.json`. The kit's example key is named `my-observer`; if you ran `keygen` a second time to produce the `validator.json` you sent, the node running under the observer key holds a seat it cannot sign for: `hk_chainInfo.signer.remaining` sits at 32,768 forever and your proposer slot times out at each of your turns. Check the start line — `journalctl -u hk-node | grep -m1 "Starting HashKinetics node"` prints `address=…`, which must equal the address in `hk_getValidators`. Fix: stop, move the observer's `consensus_state*.bin` aside (a key that never signed spent no leaf), put the seated `priv_validator_key.json` in the running home, keep `blocks/`, `snapshot*.bin`, `index3.bin`, `config` and `genesis`, start. There is no "activate the signer" step: a node whose key is in the set signs by itself once it is within 20 heights of the tip (R8 abstain-while-behind keeps a lagging hash-based signer silent on purpose).

### 8a · Bootstrap governance — the activation at height 110,000 (v0.18.0 → v0.18.1)

Six seats at power 1 meant two things nobody had signed up for: a set change needed an external co-signature (4 of 6 is not > ⅔) and the chain's liveness depended on two external VPSs staying up. **v0.18.1 fixes that at the protocol level:** at height **110,000** every node re-weights the four genesis seats to power **4**, effective 110,001 — a rule in the binary (hard-wired by chain id), not a certificate, so a node syncing from genesis derives the same set. From then on an admitted seat is seated on **founding approvals alone** (four of them at the activation on 2026-09-06, with two external seats seated: 16 > ⅔ of 18), and the founders' weight comes back down by `SetPower` certificate on the dated schedule — never silently. **Upgrade before the height**: `hk-node --version` → v0.18.1 (v0.18.0 named height 200,000 and is withdrawn); a ≤ v0.17 node keeps counting power 1 per seat, refuses the first commit certificate it cannot make a quorum of, and islands. The gate for this release is `chain/gate-g1.sh`; the announcement with the day of the height is in #testnet. Seven external seats were admitted this way between 2026-09-05 and 2026-09-12 (#5–#11). With eight external seats of power 1 the founding fleet no longer holds more than ⅔ on its own (16 of 24), so by policy every admission after seat #11 (2026-09-12) carries at least one external seat's approval — the first external co-signer accepted the role on 2026-09-11; whether the founding seats hold more than ⅔ now is `founders_alone_decide` in `hk_getValidators` (`https://rpc.hashkinetics.org`); the founders never raise their own weight by certificate.

### 8b · One shielded pool per asset — the activation at height 190,000 (v0.19.0, P6)

Until v0.19.0 the shielded pool was single-asset: the first shield pinned the test asset and every other asset was refused (`pool asset mismatch`). **From testnet-1 height 190,000 a shield of any registered, pool-eligible asset opens that asset's own pool** — its own commitment tree, anchors, nullifier set and conservation ledger — and a spend acts on the pool its anchor belongs to. The circuit, the proving keys, the note format and the wallets are untouched; `docs/P6-MULTI-ASSET-POOL.md` has the rules and the gate.

What it means for a seat: **run v0.19.0 before height 190,000.** Nothing changes at the height by itself — a v0.18.x node follows the chain across it — but the first shield of a second asset after it (the bridged `USDC.sep`) is a block the old binary rejects while the network accepts it, and that node islands there (app_hash divergence, then it refuses the certificate). Upgrade afterwards and restart on the same home: the node replays by rule and catches up; nothing is lost but the hours. Check yourself: `curl -s -X POST http://127.0.0.1:26000 -d '{"method":"hk_getPools"}'` answers `{"count":1,"multi_pool_from":190000,…}` on v0.19.0 and `unknown method` on anything older. Snapshots: v0.19.0 writes `snapshot4.bin` and reads your existing `snapshot3.bin` once — a restart is seconds, as before.
