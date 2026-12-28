# Threat model: OpenPGP Wallet (Windows application)

Working document, last reviewed in full on 2026-10-04 (v2.9.0) and updated since for what changed: the networks
(Tezos, 2026-11-24), the device vault (version 2.21.0) and FROST, retired on Mainnet (version 2.22.0). It gives
structure to the project's informal threat model ("active malware vs. offline file theft") with a professional audit
in mind: what is protected, against whom, by what means, and what remains at risk. Each countermeasure points to the
code that implements it.
**None of these protections has been verified by an independent auditor yet.**

## 1. Scope

- Tauri v2 desktop application for Windows: Rust core (`core/`), command bridge (`app/src-tauri`), local web
  interface (`app/src`).
- Non-custodial multi-network wallet: Bitcoin, EVM networks (Ethereum, L2s, BNB Chain, Avalanche, Polygon),
  Solana, Zcash (transparent and shielded), Monero, Dogecoin, Tron (TRX and TRC-20 USDT), XRP Ledger, Stellar,
  NEAR, Cardano, Stacks, Bittensor, Tezos, and the tokens in the registry (`tokens.rs`).
- Out of scope: the iOS version (not started), the third-party services themselves (nodes, swap aggregators),
  the operating system and the hardware.

## 2. Assets

| Asset | Where it lives | Consequence of a leak |
|---|---|---|
| Master entropy (HD seed) | Encrypted device vault `device_vault_password.bin` (and `device_vault_biometric.bin` when Windows Hello is enabled); in the clear only for the duration of an operation, in locked memory | Total loss of funds on every network and profile |
| Device vault secret (32 random bytes) | Windows vault (Credential Manager), a file only as a fallback | With the password: access to the device vault |
| Device password | The user's head; never stored | With the device vault secret: access to the vault |
| Device PGP private key | Windows vault (Credential Manager), encrypted file as a fallback | With the password: the messages encrypted for the device's certificate. It does not open the vault |
| Shamir backup kit (3 shares, any 2 are enough) | The user's files or USB drives, each share PGP-encrypted with its own passphrase. A USB drive written by the app also holds that share's private key and passphrase | Any 2 such drives, or 2 share files with their keys and passphrases: total loss |
| Derived (signing) keys | Derived on the fly from the seed, wiped after use | Loss of funds on the network concerned |
| FROST member 1 seat (share, `sk`, pairing keys) | `zcash_frost_<network>.seat`, encrypted under a key that needs both the seed and the device password, stretched with Argon2id (since 2.19.0; older seats are converted at the next unlock with the password) | One share of a 2-of-3 group: no spend alone; with a second member, loss of that account's funds. With the group key, `sk` gives the viewing key, so the account's whole history. Since 2.22.0 no FROST account is created on Mainnet, and an existing one can only be emptied |
| Zcash (UFVK) and Monero (private view key) viewing keys | Process memory after unlock; the UFVK is also in `zcash_shielded.sqlite`, and a FROST account's in `zcash_frost_<network>.json` | Privacy: shielded history and balances visible, no funds lost |
| Local state of the private cryptos | `zcash_shielded.sqlite`, `zcash_frost_<network>.sqlite`, `monero_wallet.json` | Privacy only |
| Convenience data | Profiles, address book, recipients already paid, Monero node | Privacy (addresses, habits) |
| Integrity of what is signed | The transaction building pipeline | Funds sent somewhere other than intended |

## 3. Trust boundaries

1. **Web interface ↔ Rust core**: the interface is treated as untrusted. It receives public data (addresses,
   balances, transaction identifiers) and, once, the passphrases of a new backup kit, which the user has to
   read; never the seed, a private key or a backup share. What gets signed is built, checked or decoded, then
   confirmed, on the Rust side (`app/src-tauri/src/lib.rs`).
2. **Process ↔ operating system**: Windows vault, Windows Hello, native dialogs.
3. **Application ↔ network**: public nodes, indexers, swap aggregators, WalletConnect.
4. **Application ↔ hardware devices**: Ledger, Trezor (USB).
5. **Application ↔ user**: what they see and confirm (native dialog for transactions, secure confirmation
   window for other sensitive actions), what they type.

## 4. Attackers

| Code | Attacker | Assumed capabilities |
|---|---|---|
| A1 | Offline thief | Copy of the disk or the data folder, without an open session |
| A2 | Malware in the session | Reads the screen, the clipboard, keystrokes; may read the process's memory |
| A3 | Malicious or compromised network service | Node, indexer, swap aggregator, relay: false answers, booby-trapped transactions |
| A4 | Malicious third-party application (dApp) | Signing requests through WalletConnect |
| A5 | Network attacker (MITM) | Intercepts or modifies unencrypted traffic |
| A6 | Supply chain | Compromised dependency, binary tampered with on download |
| A7 | Social engineering | Fake support, fake update, asking for the backup files |
| A8 | Content injected into the interface | Malicious text in a network response that gets displayed (XSS) |

## 5. Threats and countermeasures

### 5.1 Offline theft (A1)
- **Encrypted vault** (`core/src/vault.rs`): the master entropy is encrypted with XChaCha20-Poly1305 under a
  key that needs both the password, stretched with Argon2id (64 MiB, 3 passes), and a random 32-byte secret
  kept in the Windows vault (`core/src/secure_storage.rs`). A copied disk holds no seed in the clear. The
  password path uses no public-key encryption: there is no key whose public half could one day give away the
  private one (a large quantum computer, a weakness found in a curve). A wallet created by 2.20.2 or older,
  whose vault was an OpenPGP message for the device's Curve25519 key, is converted at its next unlock with
  the password, and the old file is deleted once the new one has been read back.
- **Strong password** required at creation and at restore (12 characters minimum, no common pattern, some
  variety), enforced in the core (`api::check_new_password`), not only by the interface's strength indicator.
- **Unlock attempt limiting**: 5 free attempts, then a growing wait from 5 s to 300 s, persisted
  (`api::enforce_unlock_lockout`).
- **Changing the wallet on the device** (reset, restore): state tied to the old seed (shielded Zcash database,
  Monero state, recipients already paid) is deleted, and at unlock, Zcash accounts with another seed
  fingerprint and Monero state for another key are set aside before anything is displayed. The files of a FROST
  account stay: the backup kit does not hold them, and the account can still be emptied if the same wallet comes
  back with the same password. Its viewing key stays with them, in the clear. For a Mainnet account, the window
  that confirms the reset or the restore says to empty it first.
- **2-of-3 Shamir kit**: a single share reveals nothing; each share has its own passphrase. A USB drive written
  by the app holds the share with its key and its passphrase, so a stolen drive is protected by the threshold
  alone. The app refuses to add a second share of the same kit to a drive, unless the user chooses, after a
  confirmation, to save the whole kit on one drive, which then restores the wallet by itself
  (`usb_backup.rs`). A new kit does not cancel the old ones: any two shares of an old kit still restore the
  wallet.
- *Residual risk*: a weak password remains open to offline brute force if the contents of the Windows vault
  are extracted (same user session). The device's PGP private key is kept there under the same password with
  OpenPGP's S2K, which is cheaper to try than the vault's Argon2id, so it sets the cost of a guess.
- *Residual risk*: **Windows Hello**, when enabled, is a second way into the vault and rests on the TPM. The
  secret that opens its vault is sealed with an RSA-2048 key, so this path, unlike the password path, is not
  protected against an adversary able to break RSA.
- *Residual risk*: a wallet from 2.20.2 or older that is only opened with Windows Hello keeps its OpenPGP
  vault until the password is typed once. The conversion needs the password, which a Windows Hello unlock
  never sees; any send asks for it.
- *Residual risk*: the reverse case. If Windows Hello was enabled in 2.20.2 or older and only the password is
  typed, an OpenPGP vault stays for Windows Hello (`device_vault_biometric.asc`), next to the public key it is
  encrypted for. Using Windows Hello once converts it; disabling Windows Hello deletes it.
- *Residual risk*: a copy of a vault from 2.20.2 or older made before its conversion (a disk image, a backup
  of the data folder) remains an OpenPGP message for the device key; an update cannot change a file it does
  not hold.
- *Residual risk*: privacy of the state files (shielded Zcash, Monero, address book), which are not
  encrypted.

### 5.2 Malware in the session (A2)
- **Seed never kept**: decrypted again for each sensitive operation (send, name registration, kit
  regeneration), then wiped (`zeroize`); memory locked against being written to disk (`memory_guard::lock`,
  `VirtualLock`).
- **Automatic lock** after 10 minutes of inactivity (interface); viewing keys and address caches are cleared
  on lock.
- **Native confirmation dialog** (OS, not HTML) showing the exact recipient, amount and fees that will be
  signed; warnings for an address never paid, an address that looks like one already used
  (`lookalike_warning`) and an address never used on-chain.
- **Windows Hello** can replace the password for unlocking (no keystrokes to capture).
- **Hardware wallets** (Ledger, Trezor): the key never leaves the device, with on-screen review.
- **Balance checked before the confirmation dialog** for every wallet send (Bitcoin included since v2.10): an
  impossible send is never presented for confirmation.
- **5 s cancellation delay** after the native dialog, before any signing, run on the Rust side
  (`send_grace_period`): the seed is only unlocked afterwards, and a lock cancels pending sends. It guards
  against the user's own mistakes, not against a compromised interface: the countdown and its two buttons
  are in the interface, which can shorten the delay or simply not show it. The barrier against a compromised
  interface is the native dialog.
- **Secure confirmation window** (`confirm.html`, a separate Tauri window created by Rust) for the other
  sensitive actions: reset, new backup kit, whole kit on one USB drive, restore, Windows Hello, added network,
  Monero node. The main interface can neither script it nor answer for it (the answer is tied to the calling
  window), and a confirmation is only accepted after a delay. It is not an OS dialog: a WebView2 flaw would
  reach it too.
- **Recognized recipient**: when the address belongs to another profile of the wallet (addresses derived at
  unlock, never supplied by the interface), the native dialog names that profile.
- **"Max"** recomputed on the Rust side when the dialog opens (balance minus current fees), shown as "maximum,
  fees deducted" and then signed as is: a flag forged by the interface only changes the amount shown.
- **Servers chosen in the interface** (added network's RPC, Monero node): shown in the secure window before
  the app contacts them for the first time, so a compromised interface cannot use them as an outgoing channel
  without the user seeing an unexpected request.
- *Residual risk*: malware able to read memory at signing time, or to capture the password, gets the seed; a
  clipboard address swap is only detected if it looks like an address already paid. Some keys built by the
  official libraries cannot be wiped (Zcash `UnifiedSpendingKey` and `secp256k1::SecretKey`, a `Copy` type
  whose own erase is documented as unreliable): they stay in freed memory until it is reused. No software wallet fully
  protects against A2 (which is why hardware wallets exist).

### 5.3 Malicious network services (A3) and network attacker (A5)
- **Everything over HTTPS** (nodes, indexers, aggregators); a Monero node over `http://` is only accepted on
  the machine itself or the local network (`monero::normalize_node`).
- **Answers bounded in size and in time**: the body of every HTTP answer is read up to 32 MiB (4 MiB for Tezos)
  and within 30 seconds, then refused (`http_limit.rs`; a lint forbids the unbounded readers). A server cannot
  fill the memory, nor hold a send open after accepting it. The Monero, Zcash (gRPC) and WalletConnect
  (WebSocket) libraries apply their own limits.
- **Transactions built and signed locally** from checked fields: EVM chain ID set by the app, `pending` nonce,
  gas price shown and then signed as is, fee caps (Monero: 400,000 piconeros per unit of weight; Zcash: ZIP-317
  fees never higher than those shown).
- **Network version guard**: Zcash (transparent, shielded and FROST sends: consensus branch compared with the
  server, and the block of the next upgrade it announces), Monero (hard fork 16 expected); a send is refused if
  the network has moved beyond what the library knows, or does with the next block.
- **Swaps**:
  - THORChain/Maya: memo reread and checked (asset, destination address is the user's own, minimum output,
    affiliate name only if verified on the network) before signing (`thorchain_rpc::verify_memo`);
  - LI.FI: from an EVM network, a simulation shows that only the token sold leaves the wallet, for the exact amount,
    and that LI.FI's contract declares the recipient shown (on Avalanche, whose nodes do not simulate, this is read
    from the call data). Declaring is not enough: with many bridges the contract hands the funds to another field of
    the call and never compares the two. The app therefore asks first for the bridges whose contract functions do
    force the recipient, and recognizes those functions in the transaction itself. It also reads there the fields that
    decide where the funds go and that LI.FI's contract does not compare: the address paid back in case of failure,
    the token the bridge's order takes (Across, Mayan), the destination network (Mayan) and the USDC account that
    receives (Polymer to Solana) (`lifi::forces_receiver`). With any other bridge, and always from Solana and Bitcoin,
    the app checks what leaves the wallet (Solana: the effects are simulated; Bitcoin: the transaction is checked
    output by output: the user's funds only, a single deposit, change returned to the user, bounded fees) but cannot
    check the arrival address: the confirmation dialog says so (`lifi.rs`). Residual risk: LI.FI builds the
    transaction, so a dishonest answer could keep most of the amount, in the fees and swaps that come before the
    bridge or in what the bridge's order asks for in return (token, minimum, relayer's fee); the amount received,
    minimum included, is LI.FI's word;
  - CoW, Jupiter: order and transaction reread before signing (`cow.rs`, `jupiter_rpc.rs`);
  - SwapKit (NEAR Intents, Chainflip): the deposit opened by SwapKit is confirmed by the provider's official
    API, independent of SwapKit (deposit address, cryptos, amount, delivery and refund to the user's
    addresses, minimum, deadline, bounded commissions); the deposit is a transfer built and signed by the app
    (`swapkit.rs`). Residual risk: SwapKit and the provider compromised at the same time; once deposited, the
    funds depend on the provider executing the swap (a refund is planned otherwise);
  - MoonPay Trade: within one EVM network (Avalanche excepted, its nodes do not simulate), the call is simulated
    before signing: only the token sold leaves, for the exact amount, and the token bought reaches the user's
    address, at least the minimum. To another network, the app sends an ordinary transfer to a deposit address
    given by MoonPay Trade and cannot check where the funds are delivered: this route is offered only when no
    other provider connects the pair, and the confirmation dialog says so (`moonpay_trade.rs`).
- **Monero**: blocks scanned locally (the node does not learn which outputs are the user's); decoy selection
  refuses a node that lies about the output being spent; reorganizations are detected.
- **Shielded Zcash**: compact blocks decrypted locally (lightwalletd only sees block requests). The three
  lightwalletd servers are fixed in the code and run by a single operator (zec.rocks): if it is down or
  censors, Zcash is unavailable until an update. Each sync pass is bounded (5 minutes) and retried 30 s
  later, keeping the blocks already scanned, so a hung request no longer stalls the sync. A timeout on the
  broadcast itself is not added on purpose: an expired send may still have gone out, and Zebra must never get
  it a second time.
- **Dogecoin**: the legacy signature scheme (no SegWit) does not commit to the input amounts, so a service
  lying about an output's value would turn the difference into fees. Each input is reread from its raw source
  transaction, whose recomputed hash must equal the identifier: amount and script are checked before signing
  (`doge::verify_inputs`); fees are bounded (0.01 to 5 DOGE/kB), shown and then never exceeded.
- **Tron**: transactions encoded and signed locally (encoding compared byte for byte with a java-tron
  node's); a TRC-20 token transfer is first SIMULATED from the user's account and must emit exactly the
  intended transfer (sender, recipient, amount); maximum fees shown, `fee_limit` signed and capped (100 TRX).
- **XRP Ledger**: payments serialized and signed locally (canonical binary format checked against Ripple's
  official libraries; signature accepted by a real node, tampered version refused). Network rules applied
  BEFORE the dialog: the reserve (1 XRP + 0.2 per object) can never be sent, a new recipient is only activated
  with at least the base reserve, a recipient that requires a destination tag (exchanges) is refused without
  one, a "deposit authorization" recipient is refused if it has not authorized the sender; "X" addresses are
  refused. The tag is always shown in the native dialog ("none" included); fees capped (0.001 XRP), validity
  limited to ~1 min (`LastLedgerSequence`).
- **Stellar**: XDR transactions encoded and signed locally (bytes identical to the SDF's official library;
  account creation and payment with a memo accepted end to end on testnet, tampered signature refused
  `tx_bad_auth`). Before the dialog: the reserve can never be sent, a new recipient is CREATED with at least
  1 XLM, a recipient that requires a memo (SEP-29) is refused without one; muxed addresses (M…) refused, a
  secret key (S…) pasted by mistake is flagged. The memo is always shown with its type in the native dialog;
  text memos are limited to printable ASCII (no invisible or direction-flipping characters). Fee bid capped
  (0.1 XLM), 3-minute validity based on the latest ledger's time (not the local clock).
- **NEAR**: transfers serialized (Borsh) and signed locally (bytes identical to the official library;
  creation of an implicit account and a transfer back executed end to end on testnet, actual fees exact to the
  yoctoNEAR, tampered signature refused `InvalidSignature`). Before the dialog: account storage can never be
  sent, a new implicit account is created with at least its storage, a named account that does not exist is
  refused, an Ethereum address (0x…) is refused with guidance. Fees: the network's hold (execution gas at the
  minimum purchase price, + 20%) is the maximum shown and checked; the actual fees, much lower, are shown next
  to it. Node timeout: "sent but not confirmed yet", never "refused".
- **Cardano**: BIP32-Ed25519 keys (CIP-3 Icarus from the master entropy, CIP-1852 paths) and CBOR transactions
  built and signed locally (bytes identical to cardano-serialization-lib; a real node verifies the signature:
  only the MISSING signature of a third-party input's owner is requested, and the tampered version is refused
  `InvalidWitnessesUTXOW`). Before the dialog: outputs with tokens or datums are never spent, minimum ADA per
  output, exact fees, change shown; contract (script), staking, testnet and Byron addresses refused. The public
  service (Koios) could lie about outputs: at worst the network refuses the transaction (amounts are committed
  to by the signature, no possible loss).
- **Stacks**: transfers serialized and signed locally (bytes identical to @stacks/transactions; a send with a
  memo executed end to end on testnet, tampered signature refused `SignatureValidation`). Before the dialog:
  STX locked by stacking are never spent, fees capped (0.1 STX), contract (SP….name) and other-network
  addresses refused; the memo (34 bytes, printable ASCII) is always shown in the native dialog. Nonce read with
  pending transactions included.
- **Bittensor**: transfers encoded (SCALE) and signed locally (sr25519). On every send, the runtime's metadata
  is reread and must match exactly what the app knows how to encode, with the pallet and call indexes frozen
  (a node announcing other indexes is refused); the node validates the transaction before it is broadcast
  (`validate_transaction`), and fees above a cap are refused (`bittensor.rs`).
- **Tezos**: operations (the transfer, plus the reveal of the public key on an account's first send) forged
  and signed locally (Ed25519; signature and address encoding identical to Trust Wallet Core's vectors,
  operation bytes identical to a mainnet node's, and compared on every send with the node's own `forge`: a
  difference stops the send). A transfer that creates an account, the reveals and a "Max" that empties an
  account executed end to end on the Shadownet test network, fees and burn exact to the mutez; on mainnet a
  node accepts the real signature in `preapply` and refuses a tampered one. Before the dialog: gas and
  storage come from a simulation, the tez burned to create a new recipient account is shown on its own
  line, fee and burn are each capped (0.1 XTZ) and never exceed what the dialog showed; contract addresses
  (KT1…), the wallet's own address and a node answering for another chain are refused. The node preapplies
  the signed operation before it is injected, and one node, its chain checked, serves every step of a send
  (`tezos.rs`).
- *Residual risks*: a malicious node can show false balances or a false history (light wallet); a malicious
  Monero or Zcash node can weaken a send's privacy; public nodes see the IP address and the addresses queried;
  an aggregator can offer a bad rate. The minimum output shown bounds the loss where it is part of what is
  signed or simulated (THORChain, Maya, CoW, Jupiter, MoonPay Trade within one EVM network), without
  guaranteeing the best price; elsewhere (LI.FI, SwapKit, MoonPay Trade to another network) it is the
  provider's word.

### 5.4 Third-party applications through WalletConnect (A4)
- Requests prepared on the Rust side (`dapp_requests::prepare`): supported methods and networks only. Known EVM
  calls are decoded and Solana transactions are simulated, and the result is shown in the native dialog before
  any signature; the interface only relays.
- *Residual risk*: an EVM contract call that the app does not know can still be signed after confirmation (the
  dialog warns that it is not decoded), and so can an arbitrary message (logging in to a dApp): the user must
  understand what they sign. Transaction signing through WalletConnect has not been tested in real conditions.

### 5.5 Supply chain (A6)
- `cargo audit` and `npm audit` at each release (0 vulnerabilities at v2.9.0; "unmaintained" warnings on
  transitive dependencies); well-known libraries for the cryptography (sequoia-openpgp, librustzcash,
  monero-oxide, k256, ed25519-dalek).
- SHA-256 hashes of the binaries published with each release.
- *Residual risks*: **unsigned binary** (Authenticode), so nothing proves its origin and SmartScreen warns
  about it; non-reproducible build; no verified automatic update (manual download).

### 5.6 Social engineering (A7)
- The user never sees a recovery phrase; the kit's passphrases are shown once, to be stored offline.
- A reminder shown with the kit: nobody will ever ask for the shares or their passphrases.
- *Residual risk*: a user who nevertheless hands two shares and their passphrases to fake support loses their
  funds.

### 5.7 Content injected into the interface (A8)
- **Strict CSP** (`tauri.conf.json`) and minimal Tauri permissions (`core:default` only): no file or shell
  access from the interface.
- Text coming from the network inserted with `textContent`, never `innerHTML` (error messages, histories).
- External links limited to an allowlist enforced on the Rust side (`open_external_link`).
- **Backup kit kept on the Rust side**: the encrypted shares and their private keys are written (file, USB
  drive) and read back (restore from files or drives) in Rust; the interface only gets each share's label,
  number and passphrase. A test fails if a value sent to the interface has a field named after a secret.
- *Residual risk*: a flaw in WebView2 or in Tauri would bypass these protections. Even then, the interface has
  no access to the seed, the device key or the shares, and no signature without the native dialog. It does
  see what the user reads or types in it: the device password, and the kit's passphrases (shown once at
  creation, typed at restore). A passphrase alone is useless without its share file.

## 6. Assumptions
- The operating system is not compromised at the kernel level; the Windows vault and Windows Hello do what
  they claim.
- The cryptographic libraries used are correct.
- The user reads the native confirmation dialog before approving.
- The shares of the backup kit are stored in separate places.

## 7. Open items (before any public trust)
1. Authenticode code signing of the binary (certificate to be bought by the project owner).
2. Security audit by an independent firm.
3. Encryption of the local state files (shielded Zcash, Monero, address book) with a key derived from the
   vault, for privacy against A1.
4. Real-world tests: Monero spends, a first Tezos send on mainnet, shielded Zcash spends since the NU8 upgrade of
   2026-12-17, swaps from BTC/ZEC, restore from a USB drive, Ledger/Trezor on real devices, WalletConnect transactions.
5. Reproducible build and verification of updates.
