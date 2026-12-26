# OpenPGP Wallet

A non-custodial, multi-network crypto wallet for the desktop with **no seed phrase to write down**. The master key
is backed up as a 2-of-3 Shamir kit whose shares are encrypted with OpenPGP, instead of 12 or 24 words on a piece of
paper.

> [!WARNING]
> **Proof of concept, not audited.** Some features have not been tried in real use yet, no independent auditor has
> reviewed the wallet, and the Windows binaries are not code-signed. Do not use it with funds you cannot afford to
> lose. See [SECURITY.md](SECURITY.md) and the [threat model](docs/THREAT_MODEL.md).

Website and video guides: <https://khadevs.github.io/openpgp-wallet-site/en.html>

## Why no seed phrase?

A seed phrase is a single point of failure. Whoever sees the words owns the funds, and whoever loses them loses
the funds. The whole security of a classic wallet rests on a piece of paper that the user has to write down, hide
and never photograph, and the weakest link is almost always the human, not the cryptography.

OpenPGP Wallet keeps one master secret, and protects it in two independent ways:

```
Master entropy (256 bits, generated once by the OS CSPRNG)
│
├── Local vault on this device (one password)
│   └── Everyday use: balances, addresses, signing
│
└── 2-of-3 Shamir backup kit (independent of the vault)
    ├── Share A, PGP-encrypted with its own passphrase
    ├── Share B, PGP-encrypted with its own passphrase
    └── Share C, PGP-encrypted with its own passphrase
        └── any 2 shares → restore on a new device
```

A single share is useless on its own, so the three shares can live in three different places (USB drives, a
safe, a trusted person) without any one of them being a risk. The app can write each share, complete with its
key and passphrase, to a USB drive and check that it decrypts before saying it is done. A new kit can be generated
later; the old ones stay valid.

## Features

- **19 networks from one master key**: Bitcoin, Ethereum and its L2s (Arbitrum, Base), BNB Chain, Avalanche,
  Polygon, Solana, Zcash (transparent and shielded), Monero, Dogecoin, Tron, XRP Ledger, Stellar, NEAR, Cardano,
  Stacks, Bittensor and Tezos, plus custom EVM networks added by RPC.
- **Tokens**: USDC, USDT and other ERC-20, SPL and TRC-20 tokens from a built-in registry, and xStocks tokenized
  shares on Solana.
- **Swaps** through THORChain, Maya, Jupiter, CoW Protocol, LI.FI, SwapKit (NEAR Intents, Chainflip) and MoonPay
  Trade. Quotes, memos and third-party transactions are checked or simulated before anything is signed.
- **Staking**: native Solana staking, Cardano delegation, liquid staking (JitoSOL, stETH).
- **Hardware wallets**: Ledger and Trezor, with on-device review.
- **WalletConnect v2**, implemented in Rust (no JavaScript SDK in the webview).
- **Windows Hello** as an optional second way to unlock, sealed in the TPM. The password keeps working.
- **Safer sends**: native OS confirmation dialog, a 5-second cancellation delay, warnings for new, unused and
  lookalike addresses, and a balance check before you confirm.
- **Encrypted messaging** with OpenPGP, multiple profiles, an address book, watch-only external wallets,
  portfolio charts, French and English interface.

## Security model in short

- The web interface is treated as **untrusted**. It never receives the seed, a private key or a backup share:
  the backup kit is written and read back in Rust, and the interface only shows the share passphrases the user
  has to note. What the user types in the interface (device password, share passphrases at restore) goes through
  it on its way to Rust.
- The wallet's own transactions are built in Rust; those a swap service supplies are checked there before signing.
  A dApp's transaction is decoded or simulated and shown first, with a warning when the app cannot read it.
- Every send goes through a **native OS dialog** that shows exactly what will be signed. A compromised frontend
  can neither fake it nor skip it. Other sensitive actions (reset, new backup kit, restore, added network…) are
  confirmed in a separate secure window that the interface cannot script.
- The password rule (12 characters minimum, not guessable) is enforced in the core, not only in the interface.
- The seed is never cached: it is decrypted for each sensitive operation, kept in locked memory and wiped
  (`zeroize`) right after.
- Unlock attempts are rate-limited. The device vault is encrypted under the password, stretched with Argon2id,
  and a secret kept in the Windows Credential Manager, with no public-key encryption (Windows Hello, if
  enabled, relies on the TPM).

The full picture, including what is **not** protected, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Repository layout

```
core/            Rust crate `openpgp-wallet-core`: Shamir, OpenPGP, key derivation, transaction building and
                 signing for every network, swap and staking logic. No UI code.
  examples/      Small command-line demos (Shamir, PGP, wallet flows, hardware spikes).
app/             Tauri v2 desktop application.
  src-tauri/     Rust backend: exposes `core` to the frontend through typed Tauri commands.
  src/           Frontend in plain HTML, CSS and JavaScript (no framework, no runtime JS dependency).
docs/            Threat model and architecture notes.
```

`core/` knows nothing about Tauri or any interface on purpose, so the same signing code can be reused by a
future mobile app. More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Building from source

Windows 10 or 11 is the only platform tested so far. You need:

- [Rust](https://rustup.rs/) (stable),
- [Node.js](https://nodejs.org/) 18 or later,
- the [Tauri prerequisites](https://tauri.app/start/prerequisites/) for your platform (on Windows: the Microsoft
  C++ Build Tools and WebView2).

```bash
cd app
npm install
npm run tauri dev      # development build with hot reload
npm run tauri build    # release build and installers
```

### Optional partner API keys

A few providers need an API key: SwapKit, MoonPay Trade, NodeReal (BNB Chain history), Taostats (Bittensor
history), Blockscout (Ethereum and Arbitrum history) and Alchemy (Base and Polygon history). The keys are read
**at build time** from `partner-keys.env` at the repository root, which git ignores. Copy
[`partner-keys.env.example`](partner-keys.env.example) and fill in the ones you have. Without a key, the matching
provider is simply not offered and the app links to the block explorer instead.

### Tests

```bash
cargo test --workspace
```

Tests that talk to real networks are marked `#[ignore]` and are run on demand, for example
`cargo test -p openpgp-wallet-core -- --ignored real_near --nocapture`. Each one documents its command next to
its definition.

### Command-line demos

```bash
cargo run -p openpgp-wallet-core --example shamir_demo     # Shamir split and recovery
cargo run -p openpgp-wallet-core --example pgp_demo        # PGP encryption and decryption
cargo run -p openpgp-wallet-core --example shamir_pgp_cli  # the full Shamir + PGP flow
```

## Status and roadmap

The current release is **2.22.1** (see [CHANGELOG.md](CHANGELOG.md)). Before the wallet can be recommended for
real funds, it still needs Authenticode code signing, an independent security audit and reproducible builds.

FROST threshold signing for shielded Zcash (2-of-3, with a second device over QR codes) is retired on Mainnet. The
Zcash Foundation asks everyone to
[stop new FROST deployments and move funds out of FROST multisigs](https://zfnd.org/frost-on-zcash-stop-new-deployments-and-move-funds-out-of-frost-multisigs/):
Zcash's first post-quantum upgrade is not expected to include a way to spend funds held under FROST keys, so ZEC left
in a FROST group would likely be frozen. The wallet no longer creates or recovers FROST accounts on Mainnet.
**If you have one, move its funds now**, before the next network upgrade, targeted for January 2027: its card offers one
action, which sends them to the wallet's ordinary shielded account. An account that received more than four payments
takes several transfers with the same button (version 2.22.0 refuses it). The co-signer needs
[frost-zec](https://github.com/OpenPGP-Wallet/frost-zec) 0.3.0 or later. The FROST tab stays available on the test
network.

## Contributing

Bug reports, reviews and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first, and
report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Khadim
