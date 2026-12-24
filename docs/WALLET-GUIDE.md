# HashKinetics Wallet — user guide (Windows v0.15.0 · Android 0.4.2 on Google Play · testnet-1)

**What to click first, how to hide money, how to show it again, how to pay someone privately, and how to prove one payment to one person.** The Windows walk-through also exists as a slide deck of wallet v0.13.0 (`docs/HashKinetics-Wallet-Guide.pdf`); this is the text version for the repository and the website (`/wallet`). The Windows walk-through was done on the live network on 2026-09-02 — the transaction ids are real and searchable in the explorer. The *Screenshot* lines below name the captures; the website's `/wallet` page shows most of them.

> Test units only. Nothing in this wallet has monetary value; the Windows build is unsigned (verify the hash), and the Android app comes from Google Play, which installs it and brings its updates. Keys never leave your machine — or your phone.

## 0 · Before you start

1. Download `HashKinetics-Wallet.exe` from the **v0.19.2 release** (`github.com/hashkinetics/hashkinetics/releases/tag/v0.19.2` — wallet v0.15.0, 2026-09-13, a shell over hk-wallet-core v0.2.0; the sha256 row is in `networks/testnet-1/CHECKSUMS`). Screenshots below are from v0.13.x; v0.14.0 added *Protect with a passphrase* (§5a), v0.14.1 the incremental scan (§8), v0.15.0 the ASSET dropdown and *Get test USDC* (§3a) — the screens are otherwise the same.
2. Verify it — the only trust step: in PowerShell, `Get-FileHash .\HashKinetics-Wallet.exe` must print
   `6120771FBEDB03100A300ADE9993636E2689565A285FBF9ABB673471D0E94F87` (v0.15.0; the v0.14.1 build was `17566A9E…`, the v0.13.1 build `FB330C29…`).
3. Windows SmartScreen will warn on first run (unsigned build): *More info → Run anyway*. Do not trust the popup either way — trust the hash.
4. The wallet talks to `https://rpc.hashkinetics.org` (chain), `https://faucet.hashkinetics.org` (test funds) and `https://prover.hashkinetics.org` (proofs). No installer, no registry, no admin rights.

**Every transaction pays the protocol fee: 0.000100, burned.** The wallet shows it under your balance and keeps it in mind for you (`docs/FEES.md`).

## 0a · Android (0.4.2, on Google Play)

The same wallet as a phone app — the desktop's Rust library called through UniFFI, the same `account.json` / `shield.json` (byte-compatible with the desktop wallet's files). Install it from [HashKinetics Wallet on Google Play](https://play.google.com/store/apps/details?id=org.hashkinetics.wallet) (app id `org.hashkinetics.wallet`; 0.4.2 as of 2026-12-21).

1. **Install** it on the phone from Google Play (Android 8.0 or newer, 64-bit). There is no file to check by hand: Google Play installs the app and brings its updates. The issuer never asks for a seed phrase or a private key.
2. **Give the phone a screen lock first** (fingerprint, face, PIN, pattern or password): the wallet asks for it when it opens, and without one the app lock cannot protect anything.
3. **Four tabs** — *Wallet* (balance, fee, height · asset chips (§3a) · test funds, `HKN` and `USDC.sep` · receive with a QR of your account id · send, with a review step and contacts), *Shielded* (your shielded address with a QR · scan · notes · shield / unshield / pay a shielded address · disclose one payment), *Activity* (the transactions this wallet made, with explorer links), *Settings* (app lock · passphrase · device lock · backup: the 24 words and the shielded file · network addresses · About, with the privacy policy). §1–§13 below show the Windows wallet; the app takes the same steps on its own screens, without the memo, and it hands you a disclosure package to share or copy instead of writing a file next to the keys.
4. **First run.** Tap *Create a wallet*: the seed is made on the phone. To bring back a wallet you already have, pick *24 words* or *64 hex characters*, enter it and tap *Restore*; the seed brings back the account and its balances, while shielded notes live in a separate file and do not come back from it. Step 1 of 2: the app shows the seed as 24 words, once — write them on paper, in order, tick *I wrote the 24 words down, in order.* and tap *Continue*. Step 2 of 2: type a passphrase twice, or tap *Generate 7 words*, then *Seal*; *Skip for now* leaves the files plain, and you can set a passphrase later in Settings. A forgotten passphrase cannot be recovered; the 24 words still restore the account.
5. **What is different on a phone.** *The phone's screen lock in front of the wallet* (on by default): the wallet asks for it when it opens, after it was in the background for the time you pick (at once, 1, 2 or 5 minutes; 2 by default) and before the seed or a key is shown. A passphrase seals both files with Argon2id at **256 MiB** (the desktop uses 512 MiB; the parameters ride in the envelope, so either side opens the other's files). **Device lock** (off by default): a 32-byte key file wrapped by an AES-GCM key in the Android Keystore becomes a second factor — files sealed while it is on need this phone, or the exported key file (`HK_WALLET_KEYFILE` on a PC), as well as the passphrase. Files live in the app's private storage (`files/wallet/`) and are left out of cloud backup and phone-to-phone copies (`allowBackup=false` and the app's data-extraction rules) — write the 24 words down, and save the shielded file yourself (Settings, Backup; it cannot be re-derived).
6. **Network and the prover.** By default the app talks to `https://rpc.hashkinetics.org`, `https://faucet.hashkinetics.org` and `https://prover.hashkinetics.org`; Settings › Network points it at your own node or prover. Before the first shielded operation the app explains the prover and asks you to agree (*I understand, continue*). What it sends, and to whom: the [privacy policy of the Android wallet](https://www.hashkinetics.org/wallet/privacy).
7. **Not yet:** camera QR scanning, a hardware signer, a list of payments that came in (the explorer shows them; Activity links there), loading a saved shielded file back in, a device-lock key that the Keystore releases only after a fingerprint, face or PIN check, in-app proving (the public prover proves for you — a shielded operation takes a minute or two; until the circuit change, the prover you use is trusted with the value of each spend it proves — §14), iOS. Unaudited testnet software, test units only: nothing is bought, sold or earned in the app, and the HKN in it is a testnet-1 test unit, not an HKN token on any other chain.

Source: `android/` holds the app's Kotlin + Jetpack Compose sources up to v0.3.0, over `chain/crates/hk-wallet-core` (Rust); the APKs up to v0.3.0 were built and signed by `.github/workflows/wallet-android.yml`; gate `chain/gate-wa1.sh` (the whole journey on a devnet + the CLI opening the phone's sealed files).

## 1 · Create or restore a wallet (first launch)

*Screenshot: `overview.jpg`*

- **Create my wallet** — generates a fresh seed on your machine and derives your account id. That's it; you are on the chain as soon as the faucet funds you (step 3).
- **Restore from a seed** (the collapsible below the button) — paste a 64-hex seed from a backup. The wallet refuses to overwrite an existing `account.json`; move the old one aside first.

The header shows the network the wallet is talking to: `wallet · hashkinetics-1-4e4ea68d`. If it says `connecting…` for more than a few seconds, check your internet — nothing is cached locally except your keys.

## 2 · The main screen

*Screenshot: `top_final.jpg`*

| Area | What it is |
|---|---|
| **ACCOUNT** | your 64-hex account id · `copy id` · `view on explorer ↗` — give the id to anyone who should pay you transparently |
| **BALANCE** | transparent balance in test units, with the chain's fee policy on the line below (`fee 0.000100 per tx · burned`) |
| **↻ Refresh** / **Get test funds** | refresh from the chain · ask the faucet for 0.100000 (once per IP per 24 h) |
| **SEND A PAYMENT** | a transparent transfer: recipient id, amount, `max` |
| **SHIELDED · …** | the private side (collapsed by default; step 6 onward) |
| **Backup & advanced** | seed, auth commitment, file locations |
| **ACTIVITY** | every action with its receipt and a `view ↗` link into the explorer |

## 3 · Get test funds

*Screenshot: `cooldown.jpg`*

Click **Get test funds**. The faucet creates your account on-chain (your first transaction is paid by the faucet's treasury) and drips **0.100000**. Within ~3 s the balance updates. A second click inside 24 hours shows the cooldown message — that's the faucet's per-address limit, not an error.

## 3a · Test USDC — the asset dropdown (Windows v0.15.0 · Android 0.4.2)

Since P6 every registered asset has its *own* shielded pool on testnet-1; since P6.2 the wallets know it. Next to the balance there is an **ASSET** dropdown (Android: chips): `HKN` (test units), `USDC.sep` (bridged Sepolia USDC), and anything else the chain registers. Everything below it follows the choice — the balance, **Send**, and the whole **SHIELDED** panel (**Shield → pool**, **Pay shielded**, **Pool → me**, ↻ Scan) acting in that asset's pool. The stealth address is the same for every asset (it belongs to your shield master); the one-time spend keys are shared too.

1. Pick `USDC.sep`. If the dropdown only shows HKN, press ↻ Refresh — it reads the registry from the chain.
2. Press **Get test USDC** (5 USDC.sep from the faucet). It is bridged Sepolia USDC the founders locked in the vault — never minted from nothing, so the bridge page's invariant (`USDC.sep` supply − burned = vault balance) stays true. Not on-chain yet? The wallet takes the test-units drip first, then the USDC. The faucet's cooldown is per (address, asset), so a newcomer takes both drips back to back.
3. **Send** some to a friend's account id. The network fee is paid from your HKN balance — the line under the balance says so; keep a little HKN.
4. Open **SHIELDED · USDC.sep**, **Shield → pool** 1 USDC.sep. The header reads `SHIELDED · USDC.sep · 1.000000 in 1 note(s)`; switch to HKN and it shows HKN's notes only.
5. **Pay shielded** 0.5 to an `hkaddr:` address (Windows: with a memo), then **Pool → me** the rest — one nullifier, two commitments, a proof, no amount or recipient in the clear, in the USDC.sep pool; the account that submits it is public. **Disclose** works per note as before; the package names the asset.

On Android: pick the `USDC.sep` chip on the Wallet tab and tap **Get test USDC.sep**. On the Shielded tab pick the same chip; the panels are **Shield USDC.sep**, **Pay USDC.sep shielded** and **Unshield USDC.sep**, each with a **Review** step, and the card reads `Shielded pool · USDC.sep`.

Same files as before: `shield.json` grows a `pools` map on the first asset scan (older wallets ignore it); the CLI (`hk-node wallet … --asset`) reads the same pool. Real receipts from the release morning (2026-09-13, the founder's own wallet v0.15.0): shield 1 USDC.sep `c1e0cfa807167617…`, shielded pays `d78a62cc8e915fe1…` and `3cc83a668e16364c…`. Your first shielded USDC.sep is a receipt we would like to see in #testnet — txids only, nothing personal.

## 4 · Send a transparent payment

*Screenshots: `send_amount.jpg`, `send_max.jpg`, `send_receipt.jpg`*

1. Paste the recipient's account id (64 hex).
2. Type an amount — the line below shows exactly what will leave your account: `= 5000 micro + 100 fee`.
3. **max** fills in `balance − fee`; typing more than that greys out **Send** with *exceeds balance + fee* — the wallet refuses locally what the chain would refuse, so a doomed transaction never burns one of your one-time signing keys.
4. **Send** → the activity log shows `submitted <txid>` and, a few seconds later, the receipt `ok: 1 event(s)` with a `view ↗` link. Example on testnet-1: `7147b014…93087` (a 1,000.000000 transfer from the faucet treasury, block 2,199).

## 5 · Back up — both files

*Screenshot: `backup.jpg`*

Open **Backup & advanced**. Your keys live in `%USERPROFILE%\.hashkinetics\`:

- `account.json` — the transparent seed and your ratchet counter. `copy seed` puts the 64-hex seed on the clipboard; store it offline.
- `shield.json` — created the first time you shield. It holds the **shielded master** and two counters that must never run backwards (the one-time spend key index and the note tag). **Back it up too, and never restore an older copy over a newer one** — a reused one-time key leaks key material and weakens that note's spend authority. Restoring the shielded side from the account seed alone is deliberately not offered.
- **One writer per wallet directory.** Never run two wallets over the same `account.json` / `shield.json` at once; never run the `hk-node` CLI (`account-send`, `account-create`, `asset …`, `wallet …`) on a directory a running wallet has open, nor two CLI commands on one directory at once — the CLI writes the same `account.json`; and never keep the directory in a cloud-synced folder opened on two machines. Two writers over one `account.json` can sign two transactions at the same one-time ratchet index, and two over one `shield.json` can both hand out the same one-time spend key and note tag — the counters above run backwards for one of them (a directory lock lands with the next wallet-core release).

### 5a · Protect with a passphrase (wallet v0.14.0)

Under **Backup & advanced → Protect with a passphrase**, type a passphrase twice — 12+ characters, or a passphrase of 4+ words; **generate** gives you seven random words (write them down) — and click **Protect this wallet**. From then on both files are stored **encrypted** (Argon2id 512 MiB → XChaCha20-Poly1305; the file starts with `"hke": 1` instead of your seed), and the wallet opens to an **Unlock** screen. Unlocking takes about a second (that is the brute-force cost, paid once); everything after is instant. The passphrase is kept in memory for the session only.

- A copied `account.json` / `shield.json` is useless without the passphrase. A running, unlocked wallet still holds the keys in memory — lock your screen, not just the wallet.
- **There is no recovery.** Forget the passphrase and the files are gone; the 64-hex **seed backup** from §5 is what brings the transparent account back (the shielded side follows the rule above — keep a copy of `shield.json` from *before* you protected it, or unprotect, back up, re-protect).
- **How hard is it to guess?** A copied file lets an attacker try passphrases offline; each try costs 512 MiB of memory and about a second of work, so even a GPU manages tens of guesses per second. Weak passphrases are refused (short, common words with digits, keyboard walks); seven generated words are 63 bits — beyond any offline attack at that cost. A key file (`HK_WALLET_KEYFILE=<path>` set when you protect and when you unlock; make one with `hk-node keyfile-new`) adds a second factor the backup never carries.
- The CLI reads the same envelope: `hk-node account-*` and `wallet` commands on a protected directory take the passphrase from `HK_WALLET_PASSPHRASE`, `HK_WALLET_PASSPHRASE_FILE` or a prompt, and `hk-node account-seal DIR` / `account-unseal DIR` do the same conversion from a terminal.
- **Remove passphrase (write plain files)** puts plain JSON back on disk; **Change** re-seals under a new one (the old one must be loaded — the wallet is unlocked).

## 6 · What "shielded" means here

Money in the **pool** is a set of hash-committed notes. A payment inside the pool puts no amount, recipient or memo on the chain in the clear; moving value in or out shows the amount, your account and, for an unshield, the account it pays. Spending a note produces a STARK proof (made for you by the public prover, verified by every validator) and a **nullifier**, a one-way tag that prevents double-spending. The chain verifies raw SP1 STARK proofs, and SP1's security-model documentation states that these proofs are not zero-knowledge; only SP1's Groth16 and PLONK wraps are, and the chain does not use them because pairings are not post-quantum. A proof can therefore reveal some information about the transaction it proves. The explorer shows the pool's total and the nullifier count; for each shielded transaction, the account that submitted it; and for a shield or an unshield, the amount. One honest line about that prover: until the circuit change (v4), whoever makes the proof holds everything needed to redirect that spend to notes of their own and to spend your change note later, and the chain cannot tell — so the prover you point the wallet at is trusted with the value of every spend it proves; run your own `hk-prove` to keep that trust in your own hands (M-1, reported 2026-10-14). There is no master view key anywhere in the design; disclosure is one payment, one time, to one party (step 12).

Proofs take a while (typically 3–15 s on the public prover, longer under load). The wallet shows a spinner and keeps working; it never blocks the UI.

## 7 · Shield (hide): transparent → pool

*Screenshots: `shield_typed.jpg`, `proving.jpg`, `proof_ready.jpg`*

Open the **SHIELDED** panel. Type an amount next to **Shield → pool** and click it. The wallet reserves a spend key, asks the prover for a *mint* proof, submits, and logs the receipt. Your transparent balance drops by `amount + fee`; the panel's title now reads `SHIELDED · 0.050000 in 1 note(s)`. Example: `944362aa…4688` (block 1,650).

## 8 · Scan the pool and your stealth address

*Screenshots: `shielded_panel.jpg`, `notes_first.jpg`*

**↻ Scan pool** reads the pool's note index and trial-decrypts every note with your key — only yours open. Since v0.14.1 the scan is *incremental*: the wallet remembers how far it has read and which notes are yours (inside `shield.json`, sealed with it when the wallet is protected), so a scan costs only what the pool appended since — the ACTIVITY line says how many new entries it read. A wallet moved to another network, or restored from an older `shield.json`, simply scans once from the start. Each note shows `LIVE` or `SPENT`, its value, the memo (if a payer attached one) and `#index cm…`. **copy my stealth address** copies your `hkaddr:…` — give it to anyone who should pay you *privately*. The chain does not show which account a stealth address belongs to.

## 9 · Unshield (show): pool → me

*Screenshots: `unshield_typed.jpg`, `unshield_receipt.jpg`*

Type an amount next to **Pool → me** and click it. The wallet picks one note that covers it, proves the spend, and the amount lands in your transparent balance; any remainder comes back to you as a fresh hidden note (change). Example: `5696eeba…` (a partial unshield with change).

## 10 · Pay shielded (private payment with a memo)

*Screenshots: `pay_fields.jpg`, `pay_receipt.jpg`, `notes_after_pay.jpg`*

Paste the recipient's `hkaddr:…`, an amount and an optional memo, click **Pay shielded**. The chain sees a nullifier and two new commitments — not how much, not to whom, not the memo. The account that submitted the payment is visible. The recipient finds the note on their next scan, memo intact. Example: `22082712…` (2026-09-02, memo delivered).

## 11 · Receive privately

Nothing to do: share your stealth address (step 8) and scan. Notes appear as `LIVE` with the sender's memo. You can spend them straight away (steps 9–10) — one input note per spend, so consolidate by paying yourself if you need a larger single note.

## 12 · Disclose one payment to one person

Every note has a **disclose** button. It writes `disclosure-<id>.json` next to your keys: the note's value, memo and anchor, bound to that single commitment — nothing else in the pool opens with it. Send the file to the party who needs to see that payment; they verify it fully **offline** with `hk-node verify-disclosure disclosure-<id>.json` (exit code 0 = verified). The same file opens zero other notes — that is the point.

## 13 · Fees, refusals and the `max` button

*Screenshots: `send_max.jpg`, `activity_final.jpg`*

- The fee is always paid from the **transparent** side, even for shielded operations — keep at least 0.001000 visible if you plan to move hidden money.
- `max` = balance − fee. Anything above it is refused locally.
- If the chain refuses anyway (someone else spent first, a stale nonce, a shortfall the wallet could not see), the activity log explains the receipt in plain words and your funds are untouched — a refused transaction never moves money, fee included.

## 14 · Where things live · troubleshooting

| Symptom | Meaning | Do |
|---|---|---|
| header says `connecting…` | no RPC reply | check internet; try ↻ Refresh |
| **Get test funds** says cooldown | one drip per IP per 24 h | wait, or ask a friend to send you some |
| spinner for a long time on a shielded op | the prover is proving (up to 15 min under load) | wait; the receipt lands in ACTIVITY |
| `shield.json` error about capacity (Windows) | all 64 one-time spend keys of this master are used, so the notes still in the pool under this master **cannot be spent from it any more** (HR-3, wording corrected v0.19.12). Every unshield or pay takes one key, reserved before its proof is made — a failed proof or a refused submit takes one too | rotate BEFORE this: while more keys remain than you hold unspent notes (one per note is the minimum, not a margin), unshield each note first (one key per note), then move `shield.json` aside (keep it!) and shield again under a fresh master. At 64/64 the file is only a record of what it held |
| no private spends left (Android) | the Shielded tab counts the 64 one-time spend keys (shared by every asset; a failed attempt can use one too) | unshield what you hold before they run out; the app cannot start a fresh shielded side yet |
| a payment shows `rejected: …` | the chain refused it — the log says why | nothing was spent; fix the cause and retry |
| `the path does not fold to the stated root` | the node answered a bad Merkle path (v0.14.1 asks the node for one path per spend and re-checks it) | nothing was spent; ↻ Scan and retry, or point `HK_WALLET_RPC` at another node |
| a note you know you received is missing after a scan | the scan cache is behind or from another network | ACTIVITY shows the pool size read; if it looks wrong, remove the `scan` block from `shield.json` (or the whole cache — never the seed) and scan again from the start |
| opens to **This wallet is protected** | the files are sealed (v0.14.0) | type the passphrase; there is no reset — use the seed backup if it is lost |
| `Could not unlock: wrong passphrase` | typo, or a file was tampered with | retry; the wallet never half-opens a sealed file |
| `this file asks for … KiB … of Argon2id memory, above the 2097152 KiB (2 GiB) ceiling this binary opens …` | the file was sealed above 2 GiB of Argon2id memory by an older build (only possible with `HK_SEAL_M_KIB` above 2097152 on v0.16.0–v0.19.11); node v0.19.12, and the Windows wallet from its next rebuild, open up to 2 GiB (HR-10) | unseal it with the build that sealed it (`hk-node account-unseal <DIR>`, or *Remove passphrase* in that wallet), then re-seal it with the new one (`hk-node account-seal <DIR>`, or *Protect this wallet* again) |
| `the file on disk is not the sealed file this process opened — re-sealed by another run or replaced; refusing to overwrite it` | since this wallet or CLI opened the file, another process re-sealed it under a different passphrase, or the file was replaced (node v0.19.12's CLI; the Windows wallet from its next rebuild) | nothing was written; close the other wallet or CLI on this directory (one writer per directory, §5) and reopen with the current passphrase. If nothing else touched the directory, the file was replaced: leave it as it is and ask in #testnet |

Files: `%USERPROFILE%\.hashkinetics\account.json` · `shield.json` · `disclosure-*.json` (Android: the app's private storage, `files/wallet/` — `account.json` · `shield.json`; `files/history.json` (the transactions this wallet made); `files/keyfile.bin` when the device lock is on; a disclosure is handed to you to share or copy, not written next to the keys). The prover URL field defaults to `https://prover.hashkinetics.org` (operated by the issuer; testnet units only). Until the circuit change the prover is trusted with the value of every spend it proves — it can redirect the outputs and spend the change note later, and the chain cannot tell — so point it at your own `hk-prove` if you want that trust in your own hands.

## 15 · What this wallet is — and is not

It is a real client of a real post-quantum chain: every transaction you make is a hash-signed consensus transaction, every shielded operation is a real STARK verified by every validator, and the receipts above are searchable in the explorer. It is **not** audited; the Windows build is **not** code-signed (the Android app comes from Google Play), and it holds **test units** on **testnet-1** — balances from the retired staging-1 network did not carry over (same seed, re-fund through the faucet). Keys sit in JSON on your disk or in the app's private storage — plain by default, sealed with a passphrase if you choose (v0.14.0 / Android v0.2.0, §5a / §0a). No master view key exists, ever.
