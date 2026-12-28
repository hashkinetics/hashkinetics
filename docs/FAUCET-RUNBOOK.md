# Faucet runbook — hot/cold, low-watermark, sealed keys (K3, node v0.16.0 → v0.19.2)

> **Status 2026-09-14:** the faucet runs hk-node v0.19.2 (2026-09-13): `--drip-asset ID:MICRO` drips an issued asset next to the native one, `/health` reports per-asset floats (§5b); the USDC.sep float is funded by a bridged founder lock, never minted.

The public faucet (`hk-node faucet-serve`, https://faucet.hashkinetics.org) is the front
door of the chain: it turns an auth commitment into a funded account. Until v0.15.x it
signed straight from the genesis treasury account. From v0.16.0 it is run as a **hot
wallet with a small float**, refilled by hand from a **cold treasury** that is never on
the faucet host. This page is the whole procedure; nothing here is specific to our fleet.

## 1 · The shape

```
cold treasury (account-new, sealed, offline machine)  ──account-send──▶  hot faucet float (sealed, on the faucet host)
                                                                            │
                                                                       faucet-serve ──drip──▶ new accounts
```

- **Hot** = the directory `faucet-serve` runs on. Holds `account.json` (sealed) and
  `faucet-cooldowns.json` and, since hk-node v0.19.15, also `faucet-signed.json` (§4b). Balance target: a few days of drips (see §3).
- **Cold** = the genesis treasury (or any funded account) on a machine that is not the
  faucet host. Its `account.json` is sealed; it signs one transfer per refill and nothing
  else. The old rule "stop the faucet before a treasury send" is gone — two accounts, two
  signers, no shared nonce.
- Both use the same envelope (`HKE1`, `docs/MAINNET-KEY-MANAGEMENT.md` → keys at rest);
  the faucet service takes its passphrase from a systemd credential, the cold wallet
  from a prompt. The cold treasury should also use a key file (`hk-node keyfile-new`,
  `HK_WALLET_KEYFILE=…` at seal time and at every send) kept apart from its backup.

## 2 · Set-up (once)

```bash
# on the faucet host, as the service user — this is how testnet-1's faucet was set up:
# the hot passphrase is generated straight into a file, never typed, never on a command line
hk-node account-new ~/hk-faucet-hot                    # prints the auth commitment (nonce-0)
umask 077; hk-node passphrase-new > ~/.hot.pass
HK_WALLET_PASSPHRASE="$(cat ~/.hot.pass)" hk-node account-seal ~/hk-faucet-hot
sudo install -d -m 0700 /etc/hk
sudo install -m 0600 -o root -g root ~/.hot.pass /etc/hk/faucet-passphrase && shred -u ~/.hot.pass

# on the cold machine (the treasury directory, sealed with a passphrase you choose at the prompt AND a key file)
hk-node keyfile-new ~/.hk-treasury.key
HK_WALLET_KEYFILE=~/.hk-treasury.key hk-node account-seal ~/hk-treasury
# fund the hot account: create it with the float in one transaction
HK_WALLET_KEYFILE=~/.hk-treasury.key \
hk-node account-create ~/hk-treasury https://rpc.hashkinetics.org <HOT-AUTH-COMMIT-hex> 5000000000   # $5,000 test units
```
(The credential file is the only copy of the hot passphrase on the host; keep a second copy off-host —
without it a reinstalled faucet cannot open its own float. The float is small on purpose.)
`/etc/systemd/system/hk-faucet.service`:
```ini
[Service]
User=hk
LoadCredential=hk-wallet-passphrase:/etc/hk/faucet-passphrase
Environment=HK_FAUCET_LOW_MICRO=1000000000        # $1,000 — the refill signal
Environment=HK_FAUCET_RESERVE_MICRO=200000        # 2 drips — where drips stop (503)
ExecStart=/home/hk/bin/hk-node faucet-serve /home/hk/hk-faucet-hot http://127.0.0.1:26000 --listen 127.0.0.1:9922 --drip 100000
Restart=always
```
Defaults if unset: low watermark = 50 drips, reserve = 2 drips (both derived from `--drip`).
Flags `--low-micro` / `--reserve-micro` override the environment.

## 3 · Sizing the float

Drips per day is bounded by `--daily-cap` (default 200) — so the float can never drain
faster than `daily_cap × drip` per day. With the defaults ($0.10 drip, 200/day) that is
$20/day; a $5,000 float is months, a $1,000 watermark is weeks of warning. Bigger drips or
caps: scale the float so the watermark is ≥ 7 days of the cap.

## 4 · Watching it — `/health`

```json
{ "ok": true, "faucet_account": "…", "faucet_balance_micro": 4321000000, "drip_micro": 100000,
  "fee": {…}, "low": false, "low_watermark_micro": 1000000000, "reserve_micro": 200000, "drips_left": 43208, "signer_stopped": null }
```
- `low: true` → refill (§5). The site's faucet page can show it; an uptime checker can
  alert on the string `"low":true`.
- `drips_left` = `(balance − reserve) / drip`, the human number.
- Below `reserve + drip` the faucet answers **503 "faucet is being refilled"** and burns
  nothing — no ratchet index is spent on a transfer the chain would refuse.
- The service log says `⚠ faucet low:` on every drip under the watermark and `⚠ faucet
  dry:` on every refusal.
- `signer_stopped` (hk-node v0.19.15) is `null` in normal work. When it reads `{"index": N, "payloads_signed": 2}`,
  `ok` is `false` and every drip is refused with **503** `the faucet signs nothing at the moment — try again later`:
  index N of the faucet's one-time account key carries as many signed payloads as the faucet signs at one index,
  and the account's nonce on the chain has not passed it. The faucet goes on by itself, at the next index, when
  a block carries a transaction of the faucet's account at index N. The service log says so once per index at
  ERROR, at a start as well. A restart changes nothing; leave `faucet-signed.json` as it is (§4b).
- A **503** that carries `retry_after_secs` (and `passing_index`) is no fault and needs no operator. The index
  the signer stands at carries a signed payload already, so the faucet first passes that index with a transfer
  of its own (the smallest amount, from its account to itself), and the drip asked for at that moment is
  answered as not paid. The caller keeps no cool-down and asks again after `retry_after_secs` seconds (5).
- An answer whose `error` begins `the drip was not paid` and that carries `not_proposed` (`reason`, `height`) or
  `refused_before` (`detail`) means what it says: that drip is in no block, and the caller asks again. Both
  come with HTTP 500, and in both cases the caller's cool-down and the daily count go back.

## 4b · The record of signed payloads — `faucet-signed.json` (hk-node v0.19.15)

`faucet-serve` keeps a file `faucet-signed.json` in the hot directory, next to `account.json`. For each index
of the faucet's one-time account key that the chain is not known to have passed, it holds how many payloads the
faucet has signed there: at most two, and only the first of them is a drip. The count is on disk before a
signature exists, so neither a second drip nor a restart brings a further payload to an index.

- The file is kept with the wallet: across a restart, an upgrade and a move of the hot directory.
- It is never removed and never replaced by an older copy. A backup of the hot directory is not put back over
  a directory the faucet has run on since.
- A start that cannot read the file, or reads a file that is not the record, does not start
  (`the faucet's record of signed indexes cannot be read`): where the service's user may not read it, make it
  readable; in no case remove it or put an older copy in its place. A hot directory that never ran on this
  release has no such file; the faucet makes it by itself.
- It holds indexes, counts and digests, and no key.

## 5 · Refill (from the cold machine, any time, no faucet restart)

```bash
HK_WALLET_KEYFILE=~/.hk-treasury.key HK_WALLET_PASSPHRASE_FILE=~/.hk-treasury-pass \
hk-node account-send ~/hk-treasury https://rpc.hashkinetics.org <HOT-ACCOUNT-ID-hex> 4000000000   # the key file (§2) is the second factor — without it the passphrase opens nothing
curl -s https://faucet.hashkinetics.org/health | grep -o '"low":[a-z]*'
```
Post the txid in `#receipts` — a refill is a public event on a public chain anyway.

## 5b · The test-USDC float (P6.2, 2026-09-13)

The faucet also drips an issued asset — `--drip-asset <asset-hex>:<base units>` on `faucet-serve`
(on testnet-1: `USDC.sep`, 5 USDC.sep per drip). That float is **never minted**: `USDC.sep`'s
`supply − burned` must equal the vault's Sepolia USDC (the bridge page checks it live), so the
float is **bridged in** — a founder locks Sepolia USDC on `hashkinetics.org/bridge` naming the
faucet's hot account, and after finality the bridge mints the float to it like any other deposit.
The refill signal is `/health.assets[].low` (under 10 drips) and the human number is
`drips_left`; the refill is another lock naming the same account (the vault's daily cap is
1,000 USDC). An asset drip needs the account to exist (the native drip creates it), is keyed
per (address, asset) for the cooldown, and is refused with 503 when the float is under one
drip — the native drip keeps working. Nothing about the cold treasury changes.

## 6 · Rotating the hot account

If the faucet host is ever suspected compromised: make a new hot account (§2), fund it
with a small float, repoint the unit, restart; sweep whatever is left in the old hot
account back to the treasury with `account-send` on its (sealed) directory itself, where no service runs on it any more, and (hk-node v0.19.15) only when the account's nonce on the chain (`hk_getAccount`, the field `nonce`) has passed every index that its `faucet-signed.json` names (§4b).
The cold treasury never changes and never touched that host. A new hot account starts with no `faucet-signed.json`, and the old directory keeps its own (§4b). When a hot directory is only moved (another path, another machine), stop the service first, move the whole directory — `account.json`, `faucet-cooldowns.json` and `faucet-signed.json` together — and start the service at the new place only. A hot directory is used in one place: never start `faucet-serve` on the old copy again, never sign with `account-send` from a copy of it, and put no backup of it back over a directory the faucet has run on since (§4b).

## 7 · What is and is not protected

Sealed `account.json` protects a copied disk, a leaked backup, a stray `cat`. It does not
protect a running service: the seed is in memory while it signs. That is why the float is
small and the treasury is elsewhere — the blast radius of a hot-host compromise is one
float, not the treasury.

## 8 · nginx in front (R17 L-4, 2026-10-06; node v0.19.6)

The per-IP cooldown is only as strong as the proxy that tells the faucet who called. Since
v0.19.6 `faucet-serve` keys a drip, when the TCP peer is loopback/private (nginx on the same
box or LAN — the H9 gate), on the RIGHTMOST entry of the last `X-Forwarded-For` line first,
on `X-Real-IP` second, on the peer address third — never on a value the client typed
(before v0.19.6 it keyed on the LEFTMOST entry, which is the client's own string, and cut
IPv6 at the first colon). Both headers must therefore be written by nginx, not passed
through. In the faucet vhost's proxied `location` (the one that proxies to the faucet's
loopback port):

```nginx
# http { } block — edge throttling, so a flood never reaches the faucet process
limit_req_zone $binary_remote_addr zone=faucet:1m rate=6r/m;

# the faucet vhost
location / {
    proxy_pass         http://127.0.0.1:<faucet-port>;
    proxy_set_header   Host             $host;
    proxy_set_header   X-Real-IP        $remote_addr;   # OVERWRITES anything the client sent
    proxy_set_header   X-Forwarded-For  $remote_addr;   # overwrite — NOT $proxy_add_x_forwarded_for
}
location = /drip {
    limit_req          zone=faucet burst=5 nodelay;
    limit_req_status   429;
    proxy_pass         http://127.0.0.1:<faucet-port>;
    proxy_set_header   Host             $host;
    proxy_set_header   X-Real-IP        $remote_addr;
    proxy_set_header   X-Forwarded-For  $remote_addr;
}
```

`$proxy_add_x_forwarded_for` also works with the v0.19.6 code (it APPENDS `$remote_addr`,
and the faucet reads the rightmost entry), but overwriting removes every client-supplied
entry and is what the review asked for. What each misconfiguration does, so the symptom
names the fix:

| vhost sets | key the faucet uses | verdict |
|---|---|---|
| both lines (above) | the caller's real address | correct |
| only `X-Forwarded-For` (the gateway's state before this section) | the rightmost XFF entry = `$remote_addr` | correct — the client's `X-Real-IP`, passed through untouched, is never read first |
| only `X-Real-IP` | the client's own XFF rightmost if it sent one, else `X-Real-IP` | **open** — a client that sends `X-Forwarded-For` picks its own key; add the XFF line |
| neither | whatever the client sent, else the proxy's own address | **open** (no worse than pre-R17); the faucet logs `⚠ faucet: local peer … sent no parseable X-Real-IP / X-Forwarded-For` once per process when a proxied request carries neither |

Verify on the host before calling L-4 closed (`ops/ROLL-v0.19.5-R17-2026-10-06.md` §5):

```bash
sudo grep -n proxy_set_header /etc/nginx/sites-enabled/faucet*     # both lines, inside the proxied location
sudo nginx -t && sudo systemctl reload nginx
curl -s -o /dev/null -w '%{http_code}\n' https://faucet.hashkinetics.org/health   # 200
```

Then one drip from a client that sends a forged `X-Forwarded-For: 203.0.113.9` and a second
drip from the same client without it must share ONE cooldown (the second is refused with
the cooldown message) — that is the receipt.
