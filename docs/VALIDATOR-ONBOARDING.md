# HashKinetics — Validator Onboarding (public testnet)

**v0.19.15 · testnet-1.** The current release is v0.19.15. hk-node v0.19.15 is a client-only release. It changes no rule for which blocks are valid and has no activation height, and a validator on an older release keeps following the chain and voting beside it. It renews how a validator keeps its one-time signing keys, how a node starts when a file in its home is damaged or missing, what a proposer puts into a block, who may call a node's operator methods, how a node treats its peers, and what a node does when a disk fills. Every node restarts on it; validators one at a time (stop, wait 45 s, start; never two instances of one consensus key). Read the notes on the new files in a validator home before you upgrade. They are in §5, §5b and §5c. A source build needs Rust 1.89. Run **v0.19.15** (before it: v0.19.14, 2026-12-22, security and hardening, client-only. v0.19.14 hardens how a node starts and restores, how a validator signs, how the consensus engine keeps its log and handles certificates, and what a node reports about its validator set. The details follow once every seat has upgraded. Credits follow with the details. A validator home runs in exactly one hk-node process. A node keeps a record of what its seat has signed (`sign_record.bin`) and a lock file (`signer.lock`) in its home. The rules for both are in §5 and §7. A source build needs Rust 1.89. No activation height; your peer id does not change if you run v0.19.10 or later (from an older release it changes once, as at v0.19.10); restart once, with a gap. Before it, newest first: v0.19.13, 2026-11-22, security, client-only — how a node handles peer-to-peer frames and handshakes, votes on proposals, admits transactions and serves sync is hardened; some of the issues were reported privately, and the details follow once every seat has upgraded; the node holds its value-sync response budget to what one request-response frame carries, less 1 MiB, so no `config.toml` needs an edit (one start line: `Value-sync response budget in effect …`); v0.19.12, 2026-11-16, security, client-only — proposal handling, transaction admission and block reads hardened against issues reported privately, the details once every seat has upgraded; a damaged signer state file retires its tree (§5); sealed key files open only within the KDF bounds (§5a); a validator restarted in the middle of a height finishes it — a node stuck that way on an older release recovers when restarted on this one; v0.19.11, 2026-11-08, security, client-only — the aggregation door `hk_submitBundle` is closed by default; v0.19.10, 2026-11-03, security, client-only — the abstain-while-behind evidence counts only signature-verified votes, and every node's peer id changed once; v0.19.9, 2026-10-22, security, client-only — a malformed consensus signature is refused, never a panic; v0.19.8, 2026-10-09, security — PayWord settlement bounded, a consensus rule active since height 2,038,500, so **every node must run ≥ v0.19.8 from there**; v0.19.7 was built and never released — its activation height passed before any seat ran it, and v0.19.8 renamed the height; v0.19.6, 2026-10-06, security — R17: nine findings fixed, a consensus rule active since height 1,872,500; previously v0.19.4, 2026-09-22, client-only, security — R16: the signer's state write is durable; restart once, with a gap; before it v0.19.3, 2026-09-13, client-only: the gossipsub subscription re-announce — a restarted seat always learns its peers' topic subscriptions, `docs/INCIDENTS.md` #12; `hk_getPeers` shows `reconnects` and `last_connection_secs`; no activation height) — **v0.19.0 became the consensus minimum at height 190,000** (2026-09-09 — **a consensus change with an activation by height: every node must run ≥ v0.19.0 from testnet-1 height 190,000** — P6, one shielded pool per asset, `docs/P6-MULTI-ASSET-POOL.md`; a node still on ≤ v0.18.2 follows the chain past the height and islands at the first second-asset shield, §8b) — v0.18.2 (2026-09-08, client-only) made every consensus signature cost 179 µs instead of ~450 ms and paces blocks to a 1 s floor — **every node must run ≥ v0.18.1 since testnet-1 height 110,000** (v0.18.0, which named height 200,000, is withdrawn — never run it), the G1 bootstrap-governance activation: at that height the four genesis seats are re-weighted to voting power 4 by rule (§8a); a node still on ≤ v0.17 stops following there, loudly; since v0.17.0 the node verifies STARKs with a verify-only client — no proving engine at start-up, so a restart costs seconds, not minutes, and the resident set is tens of MiB (measured on the founding seats 2026-09-06: 54–59 MiB, start → RPC 6–16 s; any node reports its own in `hk_chainInfo.process`); the kit ships the verifying keys, so your node never depends on our prover; since v0.15.2 your node advertises its version to its peers and appears on the public roll call, `hk_getPeers` / [hashkinetics.org/network#live](https://www.hashkinetics.org/network#live), the moment it connects). Minimum to *sync* **testnet-1** (`hashkinetics-1-4e4ea68d`) is v0.13.0 — the fee policy lives in its genesis, so older nodes cannot decode it — but the network activates appended transaction kinds by height: the first validator-set change (v0.14.0), the first issued-asset transaction (v0.15.0) and the G1 activation at height 110,000 (v0.18.1) each make their release the minimum for every node from that block on (an older node halts there, loudly, by design). A node that wants a seat must run the current release before it is admitted. (staging-1 is retired and archived: `networks/staging-1/`.) How an external operator joins a HashKinetics network: generate a key,
send one public JSON blob, receive genesis, start. Every consensus signature you will ever
produce is hash-based (LMS/HSS over SHAKE-256 under a stateless SLH-DSA-192s root) — you are
operating post-quantum BFT.

## 0 · What you need

- **Disk: 200 GB, watched.** The block log grew 2.4–3.9 GB per day at eleven seats (recorded 2026-09-14; every commit certificate carries KB-scale hash-based signatures) and a seat keeps every block by default. A seat whose disk reaches 100 % **goes silent by design** — the signer refuses to sign anything it cannot durably persist, the node stays alive as an observer and the chain loses that seat's power without a crash to notice (INCIDENTS #13, 2026-09-14: two founding seats at once, 54 min halt). Page yourself at 85 % (`df /`), and never let another logger duplicate the journal (`rsyslog` writing `/var/log/syslog` cost ~6 GB/week on the founding hosts). **Since v0.19.15 a node keeps a floor of free space on the block disk** (`HK_BLOCK_DISK_LOW_BYTES`, 8 GiB by default): while less is free, a seat builds blocks without transactions and votes only for such blocks (§5b). A seat on a block disk that cannot keep 8 GiB free names a lower floor before it upgrades.
- Linux (bare or WSL2), 4+ cores, **4 GB RAM minimum, 8 GB comfortable** (measured on
  testnet-1's own seats after the v0.17.0 roll of 2026-09-06: ~55–60 MiB resident steady, ~300 MiB
  while verifying proof-heavy blocks on a devnet — the rest is headroom for catch-up verification;
  through v0.16.1 the node held ~6.7 GB because it built the proof-system's *proving* engine just
  to verify. Check any node yourself: `hk_chainInfo.process.rss_bytes`),
  20 GB+ disk (the node is durable: per-height block log + snapshots — plan for growth).
- **CPU matters — fixed in v0.18.2 (learned from seat #1, 2026-09-08 — thanks to Eddy's
  measurements); run the current release, v0.19.15.** Every proposal, prevote and precommit is a hash-based HSS signature. In v0.18.1 each one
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
  **v0.19.15:** your own node serves those four methods only to its own machine and to the addresses of
  `[hk_rpc] gossip_peers`; where you write a list `[hk_rpc] operator_allow`, that list stands in place of the
  gossip peers' addresses (§4). The two operator views `hk_p2pInfo` and `hk_signerInfo` are served to the node's
  own machine alone.
- At mainnet each node needs a Node Key (a software license, not a token); Node Keys are available at https://nodes.hashkinetics.org.

Build once:
```bash
cd chain && cargo build --release -p hk-node
```

## 1 · Generate your key (stays on your machine, forever)

```bash
hk-node keygen ~/hk-validator my-moniker
```
Writes the key file and the public blob: `priv_validator_key.json` — **SECRET**, back it up offline; it derives both
your consensus key and your permanent SLH-DSA root identity — and `validator.json` — PUBLIC.

Since v0.19.15 `keygen` also makes the two files of the key's first signing tree in the same home,
`consensus_state.bin` and `signer_reserve_e0.bin`. They belong to this key and stay beside it (§5c). `keygen`
makes a new key only in a home that holds no signer file, and never a second key beside a key file: where
`priv_validator_key.json` and `validator.json` both stand it refuses. A home that holds a key file and no
`validator.json` (a run that ended early) is finished with the key it holds, never with a new one, when it
shows nothing that a node's run leaves and each of the two tree files that stands there is exactly as a key
generation makes it; in every other case `keygen` writes nothing, and its message says why. On a home that a
node has run on it is refused while a node runs there, and it finishes a home only as the user that owns the
key file.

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
kit ships the verifying-key bytes (`networks/testnet-1/vks.json` — copy it into your home,
§5). At every start your node checks the keys against the pins and **refuses to start
without keys that match them**. It reads `<HOME>/vks.json`; when that file is missing or
does not match, it takes keys that match the pins from the set built into the binary, or
from `HK_PROVER_URL` if that is set, and saves them as `<HOME>/vks.json` (a file that did
not match is kept beside it as `vks.json.unmatched-<time>`). The pins decide, whatever the
source of the keys.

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

**Who your node serves its operator methods and views to (v0.19.15).** The four operator methods
(`hk_submitRotation`, `hk_submitSetChange`, `hk_gossipTxs`, `hk_submitBundle`) are served by the address of the
caller: to the node's own machine and to the addresses of `[hk_rpc] gossip_peers`. The two operator views
(`hk_p2pInfo`, `hk_signerInfo`) are served to the node's own machine alone, whatever `gossip_peers` and
`operator_allow` name: read them on the host, at the address `listen_addr` names, or at the loopback address
where that names a wildcard. The peers you push to are the peers that push to you, so configs that name each
other need no edit (a peer written by DNS name is looked up at the start and again every ten minutes). What
counts is the address a call arrives from: a peer whose pushes reach your node from another address than the
one of its `gossip_peers` entry (a second interface, an address translation) is not served until that address
stands in `operator_allow`. An optional list `operator_allow` under `[hk_rpc]` stands in place of the gossip
peers' addresses: name every peer that pushes to your node, as addresses or networks (`operator_allow =
["192.0.2.7", "2001:db8::/48"]`; a DNS name is no entry). The node's own machine stays served — its loopback
addresses and, where `listen_addr` names one address and not a wildcard, that address — so a certificate or a
transaction can always be handed to the node on its own machine. An empty list (`operator_allow = []`) serves
no one, this machine included. A request that carries a forwarding header is not served, so these methods are
called directly and never through a proxy, and `hk_submitBundle` stays closed on a node that holds a seat. A
call that is not served answers HTTP 403 and says why; `hk_chainInfo.rpc.operator_refused` counts such calls.
After the upgrade read that count and the node's log: a WARN line that begins `operator call refused:` names
the address of a call that was not served, once in ten minutes for one address; and a node that pushes reads
the answer of its peer, so a push of yours that a peer did not serve stands in your own log. A change of the
list takes a restart of the node. The firewall rule above stands beside it. `worker_threads` under `[hk_rpc]`
(default 2, held to 2 … 8) is the number of threads the RPC and the transaction gossip run on, apart from the
threads consensus runs on; no config.toml needs the key, and a file without it loads as before.

**The `[hk_p2p]` section (v0.19.15).** `config-gen` writes a section `[hk_p2p]` with 17 keys, each as a comment
at its default: take the comment mark in front of a key away to set it. A config.toml written by an older
release has no such section and loads as it is; every key is then at its default. A number below its floor is
raised to the floor and the node says so; no value written there stops a start, and the node's start line shows
every value in effect. A key in the section that is none of the 17 changes nothing and is named in one ERROR
line at each start. A key of the section that is written under `[hk_rpc]` is not read there and is named in one
WARN line (a line added at the end of a file whose last section is `[hk_rpc]` lands there: write it under the
line `[hk_p2p]`, which may stand only once in a file). In `persistent_peers` an address may now end in
`/p2p/<peer id>`: the node then takes only a node with that id at the address. To keep a place for a peer that
connects to your node, name its id in `trusted_peer_ids`.

**Four switches the environment can set (v0.19.15).** `gossip_gate`, `relay_check`, `stall_close` and
`sync_status_rules` can also be set by the environment of the process, with no edit of config.toml:
`HK_P2P_GOSSIP_GATE`, `HK_P2P_RELAY_CHECK`, `HK_P2P_STALL_CLOSE` and `HK_P2P_SYNC_STATUS_RULES`, each `1` for on
or `0` for off (in the unit: `Environment=HK_P2P_GOSSIP_GATE=0`). The environment wins over the file. Each
switch it set is one WARN line at the start (`hk_p2p.<key> = <value>, set by the environment (…)`) and is named
in the node's start line; a value that is neither `0` nor `1` is passed over and named in one WARN line. All
four are on by default. They are there for an operator who has to bring a node back into contact with its
peers; leave them on otherwise.

**The 17 keys of `[hk_p2p]` and their defaults (v0.19.15).**

| key | default | what it sets |
|---|---|---|
| `public_peers` | 24 | the places for peers that this node neither dials (`persistent_peers`) nor lists (`trusted_peer_ids`) |
| `inbound_connections` | 64 (floor 16) | the inbound connections that are not yet admitted, at most |
| `inbound_per_address` | 4 (floor 2) | the inbound connections from one source address, at most |
| `new_per_address` | 8 (floor 4) | the new inbound connections from one source address in 10 seconds, at most |
| `cooldown` | 60 | the seconds for which a source address is refused after it passed `new_per_address` |
| `trusted_peer_ids` | `[]` | peer ids, as text, that need no place among `public_peers`: the peers that connect to this node and must find a place |
| `gossip_gate` | true | true: only a peer that identified on this network's genesis and was placed exists for gossip and for sync; false: every peer is served from its first connection |
| `identify_deadline_closes` | false | true: a connection of a peer this node does not dial is closed when it has not identified within 30 seconds; false: it is counted and stays open |
| `relay_check` | true | true: a gossip message is relayed and handed on only after its shape and the budgets of the peer that delivered it were checked; false: a message is relayed when it arrives |
| `stall_close` | true | true: the connections of a peer this node dials are closed, once, when gossip messages waited for it and it took none for 120 seconds, and it is dialled again; false: that is counted |
| `sync_status_rules` | true | true: only the status of a peer this node dials sets the sync target freely; false: sync follows every peer's status |
| `large_frames_total` | 8 (floor 4) | the gossip frames above 64 KiB taken in 10 seconds from all peers together that this node neither dials nor lists |
| `sync_public_in_service` | 6 (floor 1) | the sync requests of public peers that are taken and not yet answered, at most |
| `sync_listed_in_service` | 6 (floor 1) | the sync requests of listed peers that are taken and not yet answered, at most |
| `sync_public_bytes` | 64 MiB, written in bytes (floor 1 MiB) | the bytes of sync answers for all public peers together in 10 seconds |
| `sync_listed_bytes` | 64 MiB, written in bytes (floor 1 MiB) | the bytes of sync answers for all listed peers together in 10 seconds |
| `sync_peer_bytes` | 32 MiB, written in bytes (floor 1 MiB) | the bytes of sync answers for one public peer in 10 seconds |

## 5 · Start (and keep started)

```bash
cp networks/testnet-1/vks.json ~/hk-validator/vks.json   # since v0.15.1: the verifying keys ship in the kit — no prover needed
hk-node start ~/hk-validator
# (a start that finds no matching ~/hk-validator/vks.json takes the keys built into the binary and saves that file itself)
```
As a service, `/etc/systemd/system/hk-node.service`:
```ini
[Unit]
Description=HashKinetics validator
After=network-online.target
[Service]
User=hk
# v0.19.15: the node, and every hk-node command that writes into the home, runs as the user that owns
# /home/hk/hk-validator/priv_validator_key.json; a start as another user is refused before anything is written
Environment=RUST_LOG=info
# v0.19.15 — only on a block disk that cannot keep the default floor of 8 GiB free (§5b); plain bytes:
#Environment=HK_BLOCK_DISK_LOW_BYTES=1073741824
# the verifying keys live at /home/hk/hk-validator/vks.json (copied from the kit, or saved there by the node at
# a start); Environment=HK_VKS_FILE=<path> makes the node read another file first, and the node never writes that file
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
finds at start or at a key rotation is truncated or has the wrong length, claims more
leaves than its tree holds, or belongs to another key, the node neither resumes from it nor refuses
to start. It keeps the bytes beside the file as `<file name>.damaged-<unix seconds>` (when it can read them), rewrites the
file as a used-up tree and logs one error line naming the file and the defect (`consensus signer
state file … is damaged or not this key's`). That tree never signs again. If it held your current
key, `hk_chainInfo.signer.remaining` reads 0, and within about a minute your node issues its own
rotation certificate and pushes it to its gossip peers (`[hk_rpc] gossip_peers`); with none
configured, hand the file `rotation_e<N>.json`, which the node wrote into its home, to the operator of a live
seat, who submits it on that seat's own machine (§7; since v0.19.15 `hk-node issue-rotation` is for a home whose node is stopped). When the certificate commits, the node votes on a fresh tree with
no restart. Keep any `.damaged-…` copy and tell us on Discord. Never restore a signer state file
from a backup or snapshot, and never copy one between machines.

**A signer state file that cannot be read holds its key; one that is absent retires its tree (v0.19.15).** A
`consensus_state*.bin` that is present and cannot be read (for example because it belongs to another user)
holds its key: the key's ordinary leaves sign nothing and the file is not written; the node keeps running and
reads the file again every minute, and no restart is needed. Make the file readable and writable for the node's
user. A state file that is absent retires its tree: the node writes the used-up record, and the seat's next key
is due. The node issues the certificate for that key by itself and pushes it to its gossip peers (the paragraph
on a seat that renews its key, below). So the state file of your seat's key is in the home before you upgrade
and at every start, and no signer file is ever removed or put back from a copy (§5c, §7).

**One process per home, a sign record and a lock file (v0.19.14).** A validator home runs in exactly one hk-node process. A second start on the same home on the same host is refused. A node keeps a record of what its seat has signed (`sign_record.bin`) and a lock file (`signer.lock`) in its home. Do not delete, copy or restore them, unless a message of the node itself tells you to move one. The rules for both files are in §7. When the node cannot open its lock file, or refuses to start on its sign record, do what its message says. The messages:

- `cannot open the home lock …: …. This node's user may not open the lock file: it, or the home, belongs to another user than the one this node runs as (as when a node was started on this home as that user before), or its mode keeps this user out. Run the node as the user that owns the home, or give the lock file to this node's user (chown) while no node runs on the home. Never delete the lock file while a node runs on the home`
- `the sign record … cannot be read: …. This node does not sign on a record it cannot read, so it does not start. Keep the file and make it readable for the node`
- `the sign record … cannot be used: …. This node does not sign on a record it cannot read, so it does not start. Keep the file as it is. Start this seat again only when the chain has moved past the height at which this node last ran, and then with the file moved out of the home: the node begins a new record`

**A seat that does not sign (v0.19.14).** A seat can stay silent for one height, after some restarts or after a commit that failed on that node, and signs again at the next. `signer.remaining` stands still for that height. A seat whose block disk cannot be written signs nothing until a block is written again. The node stays up and follows the chain meanwhile, and `hk_chainInfo.signer.silenced` shows it. When the node has written the block again, no height was decided for some seconds after that, and the seat had been asked to sign meanwhile, the node ends by itself with exit status 70 and must be started again: run a validator under a service that starts it again on every exit. The unit above does: `Restart=always`. On v0.19.14, when a seat does not sign (the cases above), the consensus engine logs ERROR lines that begin with `Error when processing`, `Error when replaying` or `Error when starting height`. They do not mean the node is down.

**Run as the user that owns the key file (v0.19.15).** A node, and every `hk-node` command that writes into an
existing home — `issue-rotation`, `close-sign-record`, `set-change propose` and `set-change approve`,
`key-seal` and `key-unseal`, `config-gen` on a home that holds a key file, a `keygen` that finishes a home —
runs only as the user that owns `<HOME>/priv_validator_key.json`. Run as another user, the start or the command
is refused before it writes anything, and its message names both users by their numbers and the two ways on:
run it as the user that owns the home (for a node under a service unit, the unit's `User=` line names that
user), or, while no node runs on the home, give the home and every file in it to the user that runs it
(`chown -R`). Check before you upgrade: `stat -c '%U' ~/hk-validator/priv_validator_key.json` must print the user
of your unit's `User=` line (`root` where the unit has none), and a command you ran with `sudo` before is run
as that user from now on (`sudo -u hk hk-node …`).

**A seat renews its key by itself (v0.19.15).** Each signing tree of your seat has a second small file in the
home, `signer_reserve_e<N>.bin` (`signer_reserve_e0.bin` for the first tree), with a reserve of leaves of its
own; a seat whose ordinary leaves cannot sign votes its next key in from that reserve. The key is renewed while
40 to 50 % of the tree is left: each seat has a line of its own in that range, derived from its public root
key, so that seats whose trees began together do not renew together. A running node issues the certificate for
its next key by itself, writes it into its home as `rotation_e<N>.json` (a certificate is public, never a
secret) and pushes it to its gossip peers (`[hk_rpc] gossip_peers`); when it commits, the node votes on the new
tree with no restart. A tree made by an older release has no reserve, so your seat renews its key once right
after its first start on v0.19.15: `hk_chainInfo.signer.epoch` rises when that certificate commits (by one, in
a home that holds no signer file of a higher epoch), and the home gains `rotation_e<N>.json`,
`signer_reserve_e<N>.bin` and `consensus_state_e<N>.bin`. A file `rotate.request`, made in the home by the
operator, asks the node to issue that certificate, or to push a waiting one again: make it as the node's user
in the home of the running node (an empty file of that name is enough). The node removes the file when it has
served it; it is the only way to ask a running node for a certificate, no RPC method does. A certificate that
waits is also the file `rotation_e<N>.json`: where your node has no gossip peers, or a certificate keeps
waiting, hand that file to the operator of a live seat, who submits it on that seat's own machine (§7).

**A decided block the block disk did not take (v0.19.15).** When the block directory takes no writes (the block
disk is full or read-only), the node keeps each decided block in the folder `blocks-held` of its home, serves
it from there like a written block, and moves it into the block log by itself once the block disk takes writes
again. A seat signs nothing until that block, or a later one, is written, as the paragraph on a seat that does
not sign says; the node stays up, follows the chain and tries the write again every few seconds. Free the block
disk, or repair it. A restart is safe while the node's log says that the block is kept in `blocks-held`. The
folder is made at the first such block; leave it and its files in place.

**A start that names `close-sign-record` (v0.19.15).** `hk-node close-sign-record <HOME> <DECIDED-HEIGHT> [--confirm]`
is a new offline command for a seat whose home has lost its sign record. Use it only when a start of your node
is refused with a message that names it, and do what that message says, in its order. The message met most
has three steps: where `sign_record.bin` or the engine log `wal/consensus.wal` was moved or renamed, put back
the file the node wrote last, as it was, and never an earlier copy of it; only where neither can be put back,
read `hk_chainInfo.height` on a live seat of the network (on two, where you can reach two) and run the command
with that height — while no node runs on the home, and as the user that owns the key file — then start the
node again. The command reads the key file as a start does, so a sealed key needs its passphrase (§5a), and it
reads `genesis.json` of the home. It closes the sign record through the height above the one you gave: your
seat does not help decide that height, and it signs again from two heights above the one you gave, once its
node has caught up. A sign record that is closed too high cannot be lowered again. So the command refuses,
until you repeat it with `--confirm` behind the height, when the height lies more than 20,000 heights above
what the home shows, when the home shows no height its node ran at, or when a part of what the home shows
cannot be read; give that word only when the height is the one a live seat shows now. Whatever you confirm, it
refuses a height that would close the record below a height the home shows its node was in, and then says what
to do. When it refuses it leaves the sign record as it is; it opens no signer state file and leaves the engine
log as it is (like a start, it makes the lock file `signer.lock` where none stands). Be sure that no other
process runs this seat, on another machine or on a copy of the home: the home lock holds on one machine only.

**The request file `reserve.release` (v0.19.15).** A file `reserve.release`, made as the node's user in the home
of the running node, moves a part of the leaves the reserve keeps into its budget, once per tree; the node
removes the file when it has served it, also when it releases nothing. It is an operator's last step and is
spent once: make the file only when `hk_chainInfo.signer.reserve.budget_left` of your seat reads 0 and the
seat's vote is needed.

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
`issue-rotation`, `close-sign-record` and `set-change approve` read the sealed file the same way. A key generated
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
| `HK_PROPOSER_DRY_RUN=0` | on | v0.19.15: `0` switches off the try of the picked transactions on a scratch copy of the state before this node proposes |
| `HK_COMPACT_HISTORY=0` | 1 (on) | skip the one-time background compaction of pre-v0.16 per-height files |
| `HK_BLOCK_DISK_LOW_BYTES=N` | 8 GiB (8589934592) | v0.19.15: the floor of free space on the file system of the block directory, in plain bytes, read once at a start; `0` switches the floor off |

A pruned node answers `hk_getBlock` for heights it dropped with "not found" and says so
in `hk_chainInfo` (`retain_blocks`); explorers and auditors should point at an archive node.

**The free-space floor of the block disk (v0.19.15).** While the file system of the block directory
(`~/hk-validator/blocks`) has less free than the floor, your node builds its blocks without transactions and,
where it holds a seat, votes only for blocks without transactions; certificates still ride, everything else is
signed as before, and a block the other seats decide is applied as always. The node says so in one ERROR line
(`the block disk reads LOW …`, with `free_bytes`, `free_file_entries` and `floor_bytes`) when the disk turns
low and at a start that finds it low, and in `hk_chainInfo.process.block_disk_low`. Heights keep advancing
meanwhile, so watch that field and your disk, not the height. Free or enlarge the block disk: the node returns
to normal by itself once more than the floor plus a quarter is free. Free file entries are counted as well,
one for each 64 KiB of the floor. Another floor is named in the environment of the process, as a plain number
of bytes: at least 64 MiB (67108864) and at most a tenth of the block disk's file system; `0` switches the
floor off. A value that is no plain number of bytes, or lies outside that range, is not used: the default
stands, and one ERROR line at the start says why. A seat on a block disk that cannot keep 8 GiB free names a
lower floor before it upgrades, for example `Environment=HK_BLOCK_DISK_LOW_BYTES=1073741824` (1 GiB, on a file
system of 10 GiB or more).

### 5c · The files of a validator home (v0.19.15)

The rule for every signer file — `consensus_state.bin`, `consensus_state_e<N>.bin` and, new,
`signer_reserve_e<N>.bin` — is one rule: **never remove one, and never put one back from a copy** (a backup, a
snapshot, another machine). A node, and every command that writes into the home, runs as the user that owns
`priv_validator_key.json` (§5).

**Before you upgrade to v0.19.15, five checks.**
1. The user: `stat -c '%U' ~/hk-validator/priv_validator_key.json` must print the user your node runs as (§5).
2. The signer files: the state file of your seat's key is in the home and that user can read and write it —
   `consensus_state.bin` for key epoch 0, `consensus_state_e<N>.bin` for epoch N, where N is
   `hk_chainInfo.signer.epoch`. Remove none, and put none back from a copy.
3. The block disk: it keeps 8 GiB free, or the unit names a lower floor (§5b).
4. The operator list: the peers that push to your node arrive from the addresses of your `gossip_peers`, or
   stand in `operator_allow` (§4).
5. The restart: stop, wait 45 s, start; never two instances of one consensus key.

After the start: `hk_chainInfo.node_version` reads `v0.19.15`, the seat renews its key by itself (§5), and the
node's log names no peer of yours in a line that begins `operator call refused:` (§4).

What a home can hold that it did not hold before:

| name | what it is |
|---|---|
| `signer_reserve_e<N>.bin` | the reserve and the birth record of the signing tree of key epoch N (`signer_reserve_e0.bin` for the first tree); a signer file |
| `rotation_e<N>.json` | the rotation certificate this home issued for epoch N, as `hk_submitRotation` takes it (`{"cert": …}`); public, and the file you hand to the operator of a live seat when a certificate waits (§5) |
| `rotate.request` | the request file you make; the node removes it when it has served it (§5) |
| `vks.json`, `vks.json.unmatched-<time>` | the verifying keys the node saved, and a file that did not match the pins, kept beside it (§3) |
| `blocks-held/` | decided blocks the block directory did not take; made at the first such block (§5) |
| `blocks/b<height>.bin.unreadable` | a file that was not the block of its height, set aside by the node; the height is twelve digits; the same ending is used in `blocks-held/` |
| `blocks/b<height>.drain.tmp` | the temp file through which a held block is written into the block directory |
| `snapshot4.bin.failed` | a copy of a state image a start did not run on; one is kept, and no start reads it |
| `set_memory.bin` | what the node remembers of the set-change bodies it saw apply |
| `wal/consensus.wal.unreadable`, `wal/consensus.wal.kept` | an engine log the node set aside, and a copy of an engine log it kept |
| a name that ends in `.tmp` beside a file of the home (`validator.tmp`, `sign_record.tmp`, `rotation_e<N>.tmp`, `wal/consensus.wal.kept.tmp`; the same beside a signer file) | can be left by a command or a write that ended early |

`signer.lock` (v0.19.14) is now also made by `issue-rotation` and `close-sign-record`. Beside one signer state
file at most three copies `<file name>.damaged-<unix seconds>` are kept. Leave every one of these files where
it is, unless a message of the node itself tells you to move one.

## 6 · Verify you're live

Startup log must show, in order: `verifying keys MATCH the genesis pins` →
`SP1 pool verifier wired` → `Consensus is ready` → `Committed block` lines whose `app_hash`
matches other validators'. On restarts you'll also see
`PERSISTENCE RESTORE COMPLETE — resuming, not resyncing`. The network explorer (coordinator
— https://www.hashkinetics.org/explorer/ — lists your address under Validators (observers show without a vote). On v0.19.15 the node's start line also shows every value of `[hk_p2p]` in effect (§4), and the `hk_chainInfo.signer.epoch` of a seat whose tree was made by an older release rises soon after its first start on this release, when the certificate for its next key commits (§5).

## 7 · Operating rules

- **Never** run two nodes from the same key material (equivocation; slashable at mainnet).
- **Never** delete `consensus_state*.bin` while keeping the key (one-time-leaf safety).
- **Never** copy `consensus_state*.bin` between machines — it is your signer's
  spent-leaf counter, not chain data. Restoring a node from another node's backup?
  Take `blocks/` + `snapshot.bin` ONLY; your own signer files stay yours.
- **Never** delete `signer.lock` while a node runs on the home, and never run the node, or an `hk-node` command that writes into the home, as another user than the one that owns `priv_validator_key.json` (v0.19.14; since v0.19.15 such a start or command is refused before it writes, §5).
- **Never** delete `sign_record.bin`, never copy it to another home, never put it back from an older copy, and never copy or restore a home that carries it beside a running one (v0.19.14, §5).
- **Never** delete a seat's consensus log or its sign record while the chain is at a height the seat may have signed for (v0.19.14).
- **Never** remove a signer file — `consensus_state*.bin` or `signer_reserve_e<N>.bin` — and never put one back from a copy (v0.19.15, §5c). A state file that is absent retires its tree (§5).
- **Know your leaf budget.** Your operational tree holds ~32.7K one-time signatures
  ≈ ~10.9K heights at ~3 sigs/height (~6 h at 2 s blocks). Staging incident #1
  (2026-08-28) ran a tree to exactly zero: the chain HALTED rather than reuse a
  leaf — correct behavior, avoidable outage. **Since v0.10.5 rotation is automatic:**
  once your tree is down to its line, with 40 to 50 % of it left (v0.19.15, §5), your node issues a
  root-signed rotation cert by itself and it rides your next proposal — no env
  vars, no operator action (the fleet has rotated through dozens of epochs
  unattended). Watch it live: `hk_chainInfo.signer {epoch, remaining, capacity}`.
  If you DO exhaust while parked/offline, the operator of a live seat can carry your revival:
  `hk-node issue-rotation <HOME> <EPOCH> [VALID_FROM_HEIGHT] [CHAIN_ID]` +
  `hk_submitRotation` on a live node (three production revivals to date). The two
  optional arguments are for a chain past its rotation-v2 height (v0.19.6, R17 L-2 —
  testnet-1's is not named yet): `VALID_FROM_HEIGHT` = `hk_chainInfo.height + 1` read
  on the node you will submit to, and the chain id; a node behind the one you read the
  tip from refuses the certificate as "past its activation height". On v0.19.15 a node takes
  `hk_submitRotation` only on its own machine and from the addresses of its operator list (§4), and the certificate rides that node's next proposal:
  hand the file `rotation_e<EPOCH>.json` to the operator of a live seat, who submits it on that seat's own machine; a running node pushes its own certificate to its gossip peers by itself (§5).
  Never the public endpoint, which refuses it (HTTP 403 since 2026-11-08): `hk_submitRotation` / `hk_submitSetChange` allow two root-signature
  verifies in flight per node and answer `busy` past that, which a flood on a public
  endpoint can hold indefinitely (`docs/RPC.md` "Limits and refusals").
- **`hk-node issue-rotation` since v0.19.15** is the offline command for a home whose node is stopped; a
  running node issues by itself, and the file `rotate.request` asks it (§5). `EPOCH` is required and has no
  default: an epoch above the one `hk_getValidators` shows for your seat on a live peer, and above every epoch
  this seat has used (the command prints the lowest epoch above every signer file of the home). The command is
  refused, and no certificate is issued: while a node runs on the home; as another user than the one that owns
  the key file; for epoch 0, for an epoch at or above 2^32, and for an epoch of which the home already holds a
  file (name a higher one); for a `VALID_FROM_HEIGHT` that is not a whole number without separators; and, with
  the `CHAIN_ID` of a chain that names a rotation-v2 height, for a `VALID_FROM_HEIGHT` that is left out or 0
  (pass the tip + 1). Before it hands the certificate out, the command writes the birth record of the new tree
  into the home (`signer_reserve_e<EPOCH>.bin`), then the certificate as `rotation_e<EPOCH>.json`; a second run
  for that epoch is refused. The new tree becomes usable when exactly that certificate commits while the home
  holds the record — with a running node at that commit, with a stopped node at its next start — so keep the
  record where it is and hand that one file to the operator of a live seat, who submits it on that seat's own
  machine.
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

export HK_PROVER_URL=http://<prover-host>:9911             # genesis-build takes the verifying keys from it and pins them: ALWAYS pin a public testnet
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

A seat is admitted on the running chain by a `SetChangeCert` approved by more than ⅔ of the current seats' root keys; it takes effect one height after it commits and your node starts voting with no restart. Preconditions: your observer runs the current release (v0.19.15; ≥ v0.19.0 is the consensus minimum since height 190,000, ≥ v0.19.6 from height 1,872,500 and ≥ v0.19.8 from height 2,038,500 — the admission certificate rides a v2-framed block, and issued-asset transactions follow), is at the tip with the canonical `app_hash`, ran with `HK_PROVER_URL` from the first block (a node on this genesis refuses to start without the verifier since v0.14.0), and you sent `validator.json` (public halves only) to validators@hashkinetics.org. Procedure and receipts: `docs/V1-VALIDATOR-SET-CHANGES.md`.

**One key, one home (learned from seat #7, 2026-09-07).** The node you START must be the home whose `validator.json` was seated — the file `keygen` wrote next to that home's `priv_validator_key.json`. The kit's example key is named `my-observer`; if you ran `keygen` a second time to produce the `validator.json` you sent, the node running under the observer key holds a seat it cannot sign for: `hk_chainInfo.signer.remaining` never falls and your proposer slot times out at each of your turns. Check the start line — `journalctl -u hk-node | grep -m1 "Starting HashKinetics node"` prints `address=…`, which must equal the address in `hk_getValidators`. What helped before v0.19.15: stop, move the observer's `consensus_state*.bin` aside (a key that never signed spent no leaf), put the seated `priv_validator_key.json` in the running home, keep `blocks/`, `snapshot*.bin`, `index3.bin`, `config` and `genesis`, start. **On v0.19.15 do not do that step:** a home that holds a key without that key's state file retires the key's tree at the start (§5). The two files of a key's first signing tree are made by `keygen` beside the key and belong to it (§1, §5c). Write to the operator channel before you change either home. There is no "activate the signer" step: a node whose key is in the set signs by itself once it is within 20 heights of the tip (R8 abstain-while-behind keeps a lagging hash-based signer silent on purpose).

### 8a · Bootstrap governance — the activation at height 110,000 (v0.18.0 → v0.18.1)

Six seats at power 1 meant two things nobody had signed up for: a set change needed an external co-signature (4 of 6 is not > ⅔) and the chain's liveness depended on two external VPSs staying up. **v0.18.1 fixes that at the protocol level:** at height **110,000** every node re-weights the four genesis seats to power **4**, effective 110,001 — a rule in the binary (hard-wired by chain id), not a certificate, so a node syncing from genesis derives the same set. From then on an admitted seat is seated on **founding approvals alone** (four of them at the activation on 2026-09-06, with two external seats seated: 16 > ⅔ of 18), and the founders' weight comes back down by `SetPower` certificate on the dated schedule — never silently. **Upgrade before the height**: `hk-node --version` → v0.18.1 (v0.18.0 named height 200,000 and is withdrawn); a ≤ v0.17 node keeps counting power 1 per seat, refuses the first commit certificate it cannot make a quorum of, and islands. The gate for this release is `chain/gate-g1.sh`; the announcement with the day of the height is in #testnet. Seven external seats were admitted this way between 2026-09-05 and 2026-09-12 (#5–#11). With eight external seats of power 1 the founding fleet no longer holds more than ⅔ on its own (16 of 24), so by policy every admission after seat #11 (2026-09-12) carries at least one external seat's approval — the first external co-signer accepted the role on 2026-09-11; whether the founding seats hold more than ⅔ now is `founders_alone_decide` in `hk_getValidators` (`https://rpc.hashkinetics.org`); the founders never raise their own weight by certificate.

### 8b · One shielded pool per asset — the activation at height 190,000 (v0.19.0, P6)

Until v0.19.0 the shielded pool was single-asset: the first shield pinned the test asset and every other asset was refused (`pool asset mismatch`). **From testnet-1 height 190,000 a shield of any registered, pool-eligible asset opens that asset's own pool** — its own commitment tree, anchors, nullifier set and conservation ledger — and a spend acts on the pool its anchor belongs to. The circuit, the proving keys, the note format and the wallets are untouched; `docs/P6-MULTI-ASSET-POOL.md` has the rules and the gate.

What it means for a seat: **run v0.19.0 before height 190,000.** Nothing changes at the height by itself — a v0.18.x node follows the chain across it — but the first shield of a second asset after it (the bridged `USDC.sep`) is a block the old binary rejects while the network accepts it, and that node islands there (app_hash divergence, then it refuses the certificate). Upgrade afterwards and restart on the same home: the node replays by rule and catches up; nothing is lost but the hours. Check yourself: `curl -s -X POST http://127.0.0.1:26000 -d '{"method":"hk_getPools"}'` answers `{"count":1,"multi_pool_from":190000,…}` on v0.19.0 and `unknown method` on anything older. Snapshots: v0.19.0 writes `snapshot4.bin` and reads your existing `snapshot3.bin` once — a restart is seconds, as before.
