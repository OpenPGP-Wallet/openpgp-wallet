# Changelog

All notable changes to OpenPGP Wallet are listed here, newest first. Dates are release dates (UTC). Download
links and SHA-256 hashes of each build are on the [releases page](https://github.com/OpenPGP-Wallet/openpgp-wallet/releases).

## [Unreleased]

## [2.22.2] - 2026-12-28

### Fixed
- **LI.FI swaps from an EVM network: the arrival address is no longer said to be checked when only the bridge decides
  it.** The wallet read that address in what LI.FI's contract announces. For some bridges the contract also makes sure
  that the funds go there; for many others it only announces it, and the real destination is in a part of the
  transaction that the wallet did not read. No swap is known to have gone wrong, but a dishonest answer from LI.FI could
  have sent the funds elsewhere under the words "address checked by the app". The wallet now reads what the bridge is
  given, including the token it takes and the address paid back when it cannot deliver, and only says "checked" when the
  contract leaves no choice. Otherwise the confirmation says that only the bridge decides where the funds arrive.
  "Checked" is about that address: the amount received, minimum included, is still LI.FI's word.
- These swaps now go first through the bridges whose arrival address can be checked, and through the others when none of
  the first serves the pair, as towards Bitcoin. Measured on 27 December on 15 pairs, for $20 to $10,000: the amount
  received is usually the same, and at times 1 to 3% lower than with LI.FI's first choice.
- LI.FI swaps: when the bridge proposed wants its fee on top of the amount, the wallet asks for another one. The swap
  used to stop there with an error.
- **ZEC: a payment refused by the network is no longer shown as sent.** A second payment made from a transparent address
  before the first one was in a block could use the same funds. The network refused it, and the wallet took that answer
  for "already received". It now says that an earlier payment still waits for its block. After any other refusal of a
  transparent or ordinary shielded payment, it says that a server may still try it again, and to check the history
  before starting over.
- ZEC: shielded funds can no longer be sent to a `tex1…` address, which only takes transparent ZEC. The payment left in
  two transactions, through a one-time address of the wallet. If the second one did not leave, the recipient had
  nothing, and the app could neither show nor spend those funds, which still belong to the wallet's keys. The wallet now
  says to pay such an address from the Zcash card.
- ZEC: a shielded or FROST send is refused before it is confirmed when the network has moved to a version that the app
  does not know. Transparent sends already had this check. The payment was built for the old version, could only be
  refused, and its funds stayed locked until it expired. The check is now right in the last block before an upgrade as
  well: there, it let through a payment that could only be refused, and stopped a transparent send that the app could
  make. Zcash's next upgrade is targeted for January 2027.
- ZEC: after a network upgrade, one transaction that the app cannot read no longer hides the whole history of a
  transparent address. The others are listed, and a line says how many are missing.
- **A payment is no longer called "refused" when it may still go through.** Starting over could have paid twice. An XRP
  node keeps some of the payments it cannot apply at once and tries them again. NEAR's nodes answer "timeout", and can
  answer "internal error", for a payment they did pass on. An XRP or Stellar server, or a node of a network such as Base
  or Arbitrum, can lose the answer of the one it hands the payment to, and a TRON node can keep a payment that it finds
  nobody to pass on to. The wallet now says that the payment may have been sent, with its identifier to check first.
  When an XRP node answers that the payment fails for now, the wallet gives the reason and says that it can still go
  through: only a validated ledger is final. A server that answers "timeout" or "service unavailable", as a gateway can
  after it has handed the payment on, is read the same way on the other networks. So is a Bitcoin or TRON payment that a
  second server refuses after the first one went silent. On EVM networks, "nonce too low" can be about the payment
  itself, just taken by another server: the wallet now looks for it. Found, it is sent; otherwise the wallet says that
  it may have been sent, and no longer that it was refused. An order for a CoW swap was said to be impossible to send
  when its answer was lost, and could still be executed: the wallet now looks for it in CoW's order book. If it is not
  there yet, the wallet says that CoW may have the order, with its link, and follows it.
- **The outcome of a payment made in the app is now told.** Once a payment is leaving, Cancel, Reject and Close stay off
  in the windows of a send, a shielded payment, a site's request and a FROST transfer: they stopped nothing, and only
  hid what became of it. The window of a swap, of staking or of a payment by hardware wallet can still be closed, and a
  message then tells the outcome, with the link to follow a LI.FI swap or a CoW order. That outcome used to be lost, or
  written in the same window opened again for another payment. Clicking once more, with no password typed, no longer
  puts an error in place of the line that says that the payment left. When a site's transaction leaves, the window
  closes and the site tells the outcome.
- **A swap that fails after it has left is now told as such.** Through CoW, LI.FI, NEAR Intents or Chainflip, one that
  failed, expired or was refunded was announced in green, or not at all once its window was closed: a message then
  says so, also when the computer slept for hours in between, which could end the tracking. (A success is not
  announced when you have closed the window yourself.) A deposit that Chainflip sends back was even said to be
  completed, because Chainflip uses the same word for it.
- Swaps in two steps: when the first one fails, the second is no longer announced. When the app was opened again more
  than three hours after the first step, it said that the funds had not arrived without looking, and never offered the
  second step: it now looks first. A swap in two steps is also forgotten when its wallet is deleted or replaced, or
  after a week without the funds of its first step: the next wallet, or funds received since from somebody else, could
  be told as its arrival.
- Swaps: "Continue" now sends the amount and the address that the review shows. When the quote took its time, a field
  changed meanwhile was what left, and the review of a swap whose window had been closed could come up over the lock
  screen, or for another swap. Only the confirmation of the system then showed the real payment.
- Swaps through NEAR Intents and Chainflip: the deadline of the deposit is looked at again once you have confirmed. A
  confirmation left open for hours could send it too late.
- **Messages that the app never managed to show now appear.** Since the first version, the windows meant for them were
  blocked by the app itself. Among them were the result of checking an address on a Ledger or Trezor, also when it
  differs from the one saved, and a backup file that could not be saved. For the same reason, a profile was archived
  without the question that comes first.
- **The automatic lock also closes the windows left open**, and empties every password field. A send window could stay
  over the lock screen and still be used, with the password typed in it. Some windows stay on purpose: a message, a
  site's request, and those where closing could lose something (the passwords of a new backup kit, the check of your
  backup drives, a USB drive being written, a FROST account, a payment that is leaving). A payment that ended while
  nobody was at the computer, or a swap still on its way, goes on in a message, which says how it ended. What is not
  saved yet of a new kit is still forgotten at the lock: make another kit. The lock also counts the time when the
  computer slept: moving the mouse as it woke up could start the ten minutes again.
- **A confirmation still open when the wallet locks now counts for no.** A payment, a new backup kit or a connection
  to a site could still be confirmed on the lock screen, by whoever was there, and the passwords of the new kit were
  then shown. The windows of the app close; a dialog of the system stays there, and its answer no longer counts.
- Adding or removing a network: the app no longer reloads its page while a payment is leaving or a window is open.
  What became of that payment was lost.
- The app no longer freezes behind three of the system's dialogs: where to save a file of the backup kit, which file to
  restore from, and whether to accept a contact's new key.
- **XRP: a refused payment is no longer shown as sent.** When another payment had just taken the same number in the
  account, from the same wallet on a second computer for example, the node refused this one but still remembered it, and
  the wallet took that for "already received". It now looks in the validated ledgers for the payment that took that
  number: yours is "sent" only if it is that one and it succeeded, and it may have been sent as long as there is none.
- XRP history: a payment of yours that failed is now listed as failed, with the network fee it cost. It was missing.
- **Activity: a list that the service refuses to give is no longer shown as "no transaction" (TRON, NEAR, XRP).** A
  payment to check before starting over looked as if it had never left. TRON's public service refuses requests that come
  too close together, and the wallet could make four at once (TRX and USDT, for the list and for the chart): it now
  makes them one at a time. When the limit is reached all the same, it says so, with a link to the explorer.
- Activity: a payment just made stays "Pending" until the list shows it, for up to an hour while the app stays open, and
  also while the list cannot be read (except on a network that you added). An earlier payment, or one that had failed,
  could take its place, and it was no longer shown. One that left while the wallet locked itself was not kept, or was
  shown under another profile. A payment or a swap that may have been sent now stays there too, under these words.
  Staking, a swap that has left, CoW orders and what a site asks for only show once the network lists them.
- Activity: a token's payment just made is no longer shown in the list of the network's coin as well, where 100 USDT
  appeared as "-100 TRX". One that failed stayed "Pending": it is now said "Failed", once the Activity tab has read the
  list of the network's coin, which paid its fee. TRON's list left these failures out, and now has them. On Base and
  Polygon, whose history service gives none, such a payment still stays "Pending", for up to an hour.
- Activity: Refresh stays off until the lists have arrived. Each click asked for all of them again.
- Portfolio chart: when a service had reached its limit, the note said that the network had no history. It now says that
  the history was not read.
- TRON: when the first node says that it is busy, the payment goes to the second one. It used to be called refused.
- EVM networks: a payment that the node already has is shown as sent with Besu too, one of Ethereum's node programs. Its
  words for that were taken for a refusal. One that a server turns away because its limit is reached is said to be
  refused; it was said to be perhaps sent.
- Swaps from an EVM network: when the answer to an approval is lost, the wallet waits for that approval, then goes on.
  It used to stop there and say that a payment may have been sent, as if it were the swap. If the network never shows
  the approval, the wallet says that the swap itself was not sent and can be started again.
- WalletConnect: a site is no longer told that you rejected a transaction that left. It happened when the answer was
  lost, and the site could have offered the same transaction again. Nothing is signed any more for a request that has
  expired, and if it expires while the transaction leaves, the wallet says so. A request on screen when the wallet
  locked itself could only be rejected: it can now be signed, with the password.
- WalletConnect: deleting or replacing a wallet now forgets the sites for good. One that had been connected could still
  ask the next wallet for a connection, for up to 30 days, and when WalletConnect could not start, the next wallet kept
  the connections themselves.
- Contacts, followed wallets, hardware accounts, added networks, profiles, addresses already paid and connections to
  sites: when another program held one of these files for a moment, the wallet took it for an empty list, which the next
  change then wrote over it. It now tries again for a third of a second, then refuses the change. The list can still
  show empty until it is read again (the next time the app starts, for the added networks and the sites), but nothing is
  lost. A damaged file is kept aside at the next change, except the connections to sites, which hold keys and have to be
  made again. The keys of message recipients follow the same rule: a damaged file of them used to refuse every change
  for good. No funds were at risk.
- **Monero: a file damaged by a power cut no longer stops Monero for good.** Every action answered "unreadable Monero
  state", "Rescan from the beginning" included. The file is now set aside and the scan starts again. When the address of
  your own node cannot be read, the wallet says so and asks no other node: the public ones took its place and saw your
  IP address. A payment that has left is no longer called failed when only its note on this computer cannot be written.
- Monero: after a restore, a damaged file or "Rescan from the beginning", the scan finds what was received, and only the
  next unlock can tell what was spent. Until then, the balance may count funds already spent, which the network refuses
  in a new payment. The card now says so and asks to lock then unlock the wallet, and so does a send.
- **Restoring over a wallet: if the new vault cannot be written (full disk, file held by an antivirus), the wallet that
  was there still opens with its password, and keeps its profiles.** Its device secret was already replaced at that
  point, so the old wallet could no longer be opened and the restore had to be started again. The message now says that
  no wallet was replaced. What is tied to the old wallet is erased before the new vault is written: after such a
  failure, Windows Hello has to be turned on again, the addresses already paid are called new once more, and shielded
  ZEC and Monero are scanned again. The new vault is also read back from the disk before it takes the place of the old
  one. If another file cannot be updated after that, the wallet says that it is restored and opens with the new
  password, and to start the restore again to finish it.
- Restore: the creation date of the wallet that was there now goes with it for certain, or the restore stops and says
  why. Had another program held that small file just then, the app would have looked for the shielded ZEC and Monero of
  the restored wallet from that date only, and older funds would have seemed missing until "Rescan from the beginning".
- Restore on a new computer: the window that asks for your agreement no longer says that a wallet will be replaced.
- Deleting or replacing a wallet: when the app was not closed in between, the next one could still see the THORChain
  address and the last decrypted message of the old one, and for a time its transactions, its certificate, its
  archived profiles or its amounts. They now go with the old wallet.
- Wallet tab: when another profile is chosen, the amounts of the one before no longer stay on a card that was being
  read, for as long as a slow server took to answer. In Bitcoin, an amount about to be received stayed until the other
  profile could be read.
- A wallet created by 2.20.2 or older in the same folder, next to one already converted by a newer version, is no longer
  deleted at the next unlock. Windows Hello no longer opens it in place of the one the password opens.
- FROST tab: each account is synced and shown on its own. An account that cannot be read used to hide the others and
  could not be removed; it now has its card, with the reason and what can still be done. It no longer blocks a send from
  the ordinary ZEC account to a shielded address either: only funds still in the older Orchard pool stay out of that
  send.
- FROST tab, on Mainnet: the old account of a recovery is now emptied straight to the ZEC account. It could only be
  emptied into the new FROST account, which had to stay until then and be emptied too. Both can now be emptied and
  removed in any order, and an old account left alone, because the new one was removed with 2.22.0 or older, can be
  emptied again.
- FROST tab: a transfer that the network already has is shown as sent. It was shown as a failure.
- FROST tab: when an account cannot be removed because one of its files is in use, everything goes back in place. When
  the network could not be read just before, the removal window says that the account may hold more than it shows.
- Deleting or replacing a wallet that has a Mainnet FROST account: the window now says that the backup kit does not
  contain that account, that it only opens with the wallet and the password that opened it last, and to empty it first.
- Messages: after a restore made while the system's credential store was not available, a message encrypted to the new
  certificate could not be read, because the wallet only tried the old key that the store still held.
- Message tab: its introduction said that PGP also protects the wallet. Since 2.21.0, it encrypts the backup kit; the
  vault on this computer no longer uses it.
- Confirmation windows: with some texts (the whole kit on one USB drive, a custom network, a Monero node), the window
  was a little too small and its last line was hidden, such as "Didn't ask for this? Click Cancel."
- **English: every error message now has an English version.** About six hundred of them were still in French, among
  them reasons why the wallet refuses to sign. The reason why a site cannot be connected through WalletConnect is
  translated too, and a site whose request cannot be read or accepted gets the reason in English.

## [2.22.1] - 2026-12-26

### Fixed
- **FROST tab: an account that received more than four payments can be emptied.** "Move everything to my ZEC account"
  put them all in one transaction, but a signature with the co-signer covers four at most: beyond that, the transfer
  was refused. A transfer now takes the four largest. The confirmation and the end of the transfer say how many payments
  stay and what they hold; the same button moves them next, without waiting. The old account of a recovery is emptied
  the same way. Move the funds soon: Zcash's next network upgrade is targeted for January 2027.
- FROST tab: when what is left in an account is no more than the network fee, the wallet says so. It used to answer that
  the funds were not spendable yet and to try again in a moment.
- FROST tab: an account whose last transfer still waits for a block is no longer called empty and ready to be removed. If
  that transfer never reached a block, the funds would come back to the account. The removal window says so too and, on
  Mainnet, asks to move what is left first.
- FROST tab: the wallet syncs an account before it empties or removes it. Both used to rely on the last sync: a transfer
  prepared long after it could reach the network already expired. When the network cannot be reached, the wallet says so
  before the co-signer is asked to sign.
- FROST tab: when a signed transfer could not be sent, the window says so, and that the funds come back to the account
  after about an hour if it is never confirmed. It used to show the same request again, which cannot be answered twice.
- FROST tab, on Mainnet: the account in use stays while the old account of a recovery is still in the wallet. The old
  one can only be emptied into it, and no other can be created there.
- FROST tab, on Mainnet: some messages still pointed to a new FROST account, which can no longer be created there. When
  the wallet cannot open its own share of the key, after a restore with another password for example, the message now
  says that the co-signer and the backup can empty the account with `frost-zec qr sign-local`.
- FROST tab in English: some errors, such as a Zcash server that cannot be reached, were partly in French.

## [2.22.0] - 2026-12-25

### Changed
- **FROST is retired on Mainnet.** A Zcash ZIP editor
  [recommends against any further deployment of FROST](https://github.com/zcash/pqzcash/issues/49#issuecomment-7879162707):
  the interim post-quantum protocol is not expected to work with FROST, and ZEC still held by a FROST group when it
  deploys would likely be frozen, while funds in ordinary shielded accounts would stay recoverable.
  - The FROST tab no longer creates or recovers an account on Mainnet. The testnet stays available for trials.
  - The card of an existing Mainnet FROST account warns about this and offers one action: "Move everything to my ZEC
    account". Every coin, less the fee, goes to the profile's ordinary shielded ZEC account, after the usual native
    confirmation and cancellation delay, and is signed with the co-signer as before. Sending elsewhere and showing the
    address to receive more are gone from that card.
  - If this computer is lost, the wallet can no longer recover a Mainnet FROST account (that would create a new one):
    the co-signer and member 3 can empty it to an ordinary address with `frost-zec qr sign-local` (see frost-zec's
    README).

### Fixed
- **LI.FI swaps from Ethereum, Arbitrum, Base, BNB Smart Chain, Avalanche and Polygon work again.** Since mid-December
  LI.FI no longer writes the name of the app that asked for the swap in the transactions it builds. The wallet looked
  for its own name there and refused to sign, so every such swap stopped before anything was sent. An empty name is now
  accepted, there and in LI.FI's quotes; another app's name is still refused. The checks that protect the funds
  (recipient, destination network, token, amount) have not changed. Swaps from Solana and Bitcoin were not affected.
- **XRP: payments go through when the network is busy.** While a ledger is full, the fee to get in at once rises above
  the wallet's limit of 0.001 XRP, for a few seconds at a time, and the wallet refused to send. It now offers up to that
  limit and lets the payment wait in the network's queue for one of the next ledgers. The fee signed is never higher
  than the one shown, and "Max" sets 0.001 XRP aside for it. Until a payment is validated, the wallet does not prepare
  another one from the same account, which could have taken its place in the queue.
- **NEAR: a payment is no longer refused at random as "expired".** The wallet referred to the very latest block, which
  part of the network's servers may not know yet. It now refers to a finalized block, as NEAR's own library does. The
  backup server, shut down by its operator, is replaced.
- Solana swaps (Jupiter): the wallet no longer goes through Manifest, a market whose prices often change between the
  quote and the check made before signing. On 25 December, that check refused 6 of 37 swaps through it and none of
  102 through the others. Doing without it costs less than 0.01% of the amount. When Jupiter refuses a request, the
  wallet now gives its reason.
- Solana swaps and xStocks prices: Jupiter is gradually closing the address the wallet used. The wallet now uses the
  one that replaces it, and keeps the old one as a backup.
- FROST tab: after waiting for a sync, the transfer window no longer keeps "Syncing: one moment…" next to the result.
- Secrets in memory: Windows unlocks a memory page at once, whatever the number of locks set on it. When two operations
  running at the same time each had a secret on the same page, the end of the first one also ended the protection of the
  other secret against being written to the swap file, while it was still in use. The wallet now counts the secrets on
  each page and unlocks it after the last one. Wiping itself was not affected.
- Command-line demos: a transfer pays the gas its recipient costs, as in the app, instead of a fixed 21,000. That amount
  is too low for an address that runs code and, on a network that runs Glamsterdam, for an address never used: the
  transfer failed and its fee was lost.

## [2.21.0] - 2026-12-17

### Fixed
- **Ready for Glamsterdam, the Ethereum upgrade planned for 26 January 2027.** Sepolia, a test network, already runs
  it, and the changes below were checked there. Other networks may adopt the same rules later, at their own pace.
  - Sending ETH to an address never used will also pay for creating the account: 204,600 gas instead of 21,000. The
    wallet signed a fixed 21,000, so such a transfer would have been recorded as failed and its fee lost (the amount
    stays in the wallet). It now asks the network what the transfer costs, also for "Max" and for deposits to swap
    providers. A transfer to an address already used keeps 21,000.
  - Approving a token for the first time and selling ETH through CoW Swap will cost more gas than the wallet's safety
    caps allowed, and would have been refused. The caps are raised, and so is the maximum fee shown before a swap; the
    gas limit that is signed still follows the network's estimate.
  - The network will record every movement of ETH as an event. The checks made before signing a swap did not know these
    events: on Ethereum, they would have refused LI.FI swaps paid in ETH and MoonPay Trade swaps from or to ETH. They
    now read them.
- MoonPay Trade: a swap whose route needs more gas than the wallet's cap was refused before it was sent. On 10 December,
  half of the quotes measured on Ethereum went over that cap. It is raised, and "Max" now sets this fee aside.

### Changed
- **Zcash: NU8 (ZIP 280).** The Zcash libraries and frost-zec move to their NU8 versions. NU8 activates on
  mainnet at block 3,685,000, expected on 17 December; it has been active on the test network since block 4,726,000
  (11 December). From that block on, the network accepts only NU8 transactions: a version of the wallet that does
  not know this height, 2.20.2 or older, cannot send ZEC any more. Funds are not affected. On the test network,
  two FROST sends between two groups, with frost-zec's NU8 version as the co-signer, were mined on 12 December as
  NU8 transactions (version 6, branch ID 0x42E13092). A co-signer built before NU8 refuses a request made under
  NU8: both devices need the update.
- FROST (Zcash): the signing request shown as an animated QR code is shorter. It no longer carries the witnesses of
  the spent notes, the viewing key or the ZIP 32 derivations: the co-signer checks the spends against its own copy
  of the group's viewing key and does not use them. In a send on the test network, the request took 25 QR parts
  instead of 43. The message format does not change: a co-signer on frost-zec 0.2.1 or 0.2.2 reads these requests
  without an update. The block checkpoints that bound a request's expiry are refreshed too (5 December).

### Security
- **The device vault no longer rests on an elliptic curve.** Until now the wallet's master secret was kept on
  the device as an OpenPGP message for the device's Curve25519 key, the key whose public half is the
  certificate you give to your correspondents. The password only locked that key. Whoever copied the vault
  file and could one day work out a private key from a public one (a large quantum computer, a weakness found
  in the curve) would have read it without the password. The vault is now encrypted with XChaCha20-Poly1305
  under a key that needs both your password, stretched with Argon2id (64 MiB, 3 passes), and a random secret
  kept in the Windows Credential Manager. No public-key encryption is involved.
- Nothing changes in use: same password, nothing new to write down, no new prompt. An existing wallet is
  converted at its next unlock with the password; the old vault is deleted once the new one has been read
  back. If the conversion cannot finish, the wallet opens as before and the conversion is tried again at the
  next unlock.
- Windows Hello: its vault is encrypted directly under the secret the TPM releases, without the second
  OpenPGP identity it used. An existing activation is converted at the next Windows Hello unlock, with
  nothing to enable again. This path still rests on the TPM's RSA-2048 key: unlike the password path, it is
  not protected against an adversary able to break RSA.
- The device's OpenPGP key is now only the key of your encrypted messages. If it is lost, the wallet still
  opens; before, a lost key meant a restore from the backup kit.
- Unchanged: the backup kit and its USB drives, the device certificate, encrypted messages.
- Limits. A wallet that is only ever opened with Windows Hello keeps its old vault until the password is
  typed once: a send is enough. A copy of the old vault made before this update (a disk image, a backup of
  the app's data folder) stays what it was: an update cannot change a file it does not hold. And 2.20.2 or
  older cannot open a wallet once it is converted.
- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659). The one that reaches the wallet is
  0650: a JSON document built for it could overflow the stack while it is read, which closes the app. The wallet
  reads JSON from the network services it queries and from dApps, so a hostile server or dApp could close it; no
  key and no funds are exposed. The other two concern uses the wallet's own code does not make: a RawValue built
  from a map (0649), maps with boolean keys (0659).
- sequoia-openpgp 2.6.0 (RUSTSEC-2026-0610, now fixed in full). 2.5.1 limited each armor header line, but the
  headers of a block were still kept in memory together without a bound; 2.6.0 limits their combined size to
  4 MiB. Armored input comes from the keys you import as contacts and the messages you decrypt; the wallet's own
  keys and backups read as before. 2.6.0 also fixes a 2.5.0 regression in messages encrypted with several
  passwords, which the wallet never makes.

## [2.20.2] - 2026-12-04

### Fixed
- **Sending ETH, BNB, AVAX or POL to an address that runs code** (Ethereum, Base, BNB Smart Chain, Avalanche,
  Polygon): the gas limit is now estimated, as on Arbitrum, instead of the fixed 21,000. Since EIP-7702 (Pectra,
  May 2025) an ordinary account can delegate to a contract, as smart accounts such as MetaMask's do, and a plain
  transfer to it runs that code: with 21,000 gas it failed and the fee was lost (21,220 to 26,248 gas measured on
  Ethereum, 21,227 on Base and BSC). Contracts were affected the same way. When the recipient's code would refuse
  the transfer, the send is now stopped before the confirmation.
- Dogecoin: when the node refuses a transaction (for example, an input already spent), the app said the
  connection was lost and the transaction might have gone out. The Bitcore API now returns these refusals with
  HTTP 500 instead of 400; the app reads the node's reason and says the transaction was refused.
- Zcash: a TEX or unified address written entirely in upper case, the form QR codes use, is accepted, as the
  November update of ZIP 320 requires. An address whose Bech32 padding is not canonical (nonzero padding bits, or
  an extra 5-bit group) is refused, so that an address has one written form only; the Zcash library still accepts
  them (zcash/librustzcash#3223).
- dApps on Solana: a transaction in the new v1 format (live on Mainnet since 15 September 2026) is refused with
  that reason. The app called it a "multi-signer transaction". The v1 format is not supported yet.

### Security
- sequoia-openpgp 2.5.1 (RUSTSEC-2026-0609 to RUSTSEC-2026-0615). Three of these advisories concern signature
  verification and password-encrypted messages (0609, 0613, 0615): the wallet verifies no OpenPGP signature and
  never decrypts with a password. Three concern keys imported as contacts: Sequoia now limits armor lines to 4,096
  characters (0610), offers a strict armor mode the app does not use yet (0611), and rejects RSA keys with
  exponent 1, under which an encrypted message would be readable by anyone (0612). The wallet's own keys and
  backups read as before: its secret keys are protected with the iterated S2K, never Argon2, its encrypted shares
  are binary, and its armored keys have 64-character lines.
- Contacts: the name of an imported public key is shown without control or text-direction characters (a key could
  otherwise make its name read as another, the issue behind RUSTSEC-2026-0614).
- curve25519-dalek 5.1.0 (RUSTSEC-2026-0620, wrong results on the AVX-512 backend). The 4.1.3 copy that
  ed25519-dalek 2 and the Monero crates still use has no fixed release; it builds that backend only with a nightly
  compiler, and the app is built with stable Rust.
- Every answer of a node, an indexer or a swap service is read up to a limit of size (32 MiB, 4 MiB for Tezos)
  instead of whatever the server sends, on all networks; version 2.20.1 did it for Tezos only. A lint now refuses
  a new call that would read without a limit.
- The time such an answer takes to arrive is limited too (30 seconds once its head is there). Reading with a size
  limit had left the timeout applying to each read instead of the whole answer: a server sending it one byte at a
  time could have kept a send waiting with no word that the transaction was out.

## [2.20.1] - 2026-11-28

### Changed
- Zcash (transparent, shielded and FROST sends): the fee follows ZIP 2009, 1,000 zatoshis per action instead of
  5,000, which the network accepts since block 3,590,000 (19 November 2026). The wallet was still paying five
  times the fee, an amount up-to-date wallets no longer pay, which told its transactions apart. Change smaller
  than 1,000 zatoshis (it was 5,000) is added to the fee of a transparent send.
- FROST account: the checks the wallet runs on its own transaction before it shows the request, and the reading of
  member 3's backup, now come from a more recent frost-zec (commit 8b87284: version 0.2.1 and the three fixes
  merged after it; it was 7739170):
  - the fee is checked against ZIP 2009's rate, the one the wallet now pays. A fee at the earlier rate is refused
    from 1 February 2027;
  - how far the expiry of a transaction may lie is counted from a later Mainnet block (3,609,500), which makes
    that bound tighter;
  - recovery refuses a backup whose signing share is zero, a share no member can hold;
  - the change of value zero that the library adds when a payment uses up its notes exactly is counted as one of
    the transaction's actions.

### Fixed
- **Bittensor (TAO) history**: Taostats retired the address the app read transfers from on 25 November 2026, so
  version 2.20.0 shows "Taostats: response 410" in place of the history. The app now reads the service's current
  address. Balances and sending do not go through Taostats and were not affected.

### Security
- Hardening proposed by audit round 34:
  - released builds drop the `WEBVIEW2_*` environment variables before the window opens. WebView2 reads them to
    open a remote debugging port or to load another browser binary, so a program able to write the user's
    environment once could have watched and driven the interface at every later launch;
  - Tezos: the answers of the nodes and of TzKT are read up to 4 MiB instead of whatever their size. The other
    networks will follow with the same helper;
  - CI: every GitHub action is pinned to a commit.

## [2.20.0] - 2026-11-25

### Added
- **Tezos (XTZ)**: balance, history, receiving and sending, signed in the wallet. Before a send, the confirmation
  shows the fee, says when the first send from the account publishes its public key, and shows on its own line the
  0.06425 XTZ the network burns when the recipient account is new. Contract addresses (KT1…) are refused, and so
  is a second send while the first one is still waiting to be included. Like the other networks beyond ETH, BTC,
  SOL and USDC, the card is hidden by default and appears when funds arrive.

### Fixed
- Receive window: "Amount to request" now appears only where the QR code carries the amount (Bitcoin, Zcash,
  Monero, Dogecoin, Solana and the EVM networks, with their tokens). On XRP, Stellar, NEAR, Cardano, Stacks, Tron,
  Bittensor and Tezos the QR code holds the address alone, yet the window said it held the amount.

### Security
- Audit round 34, over the whole app: nothing that puts funds at risk. Three hardening changes came out of it:
  - the local vault (rewritten when Windows Hello is turned on or off) and the FROST seat are flushed to the disk
    before they replace the previous file. A power cut at that moment could have left an empty file under their
    name;
  - swaps from Bitcoin: a Taproot deposit address whose program is not 32 bytes long is refused (no key protects
    such an output), as destination addresses already were;
  - Tezos: the node's answers are read strictly before signing. A preapply that does not cover the whole
    operation is no approval, and simulation figures a plain transfer cannot produce are refused.
- url 2.5.9 (RUSTSEC-2026-0592: stack overflow in `Url::origin()` on nested `blob:` URLs) and cookie 0.18.3
  (RUSTSEC-2026-0594: repeated nonces for private cookies, a feature the app does not compile in). Released builds
  never call `Url::origin()`: only the navigation guard does, and only under `tauri dev`.

## [2.19.0] - 2026-11-20

### Security
- FROST tab: member 1's seat (its share, `sk` and pairing keys) is now encrypted under a key that needs the device
  password as well as the seed, stretched with Argon2id (64 MiB, 3 passes, 4 lanes, as RFC 9106 recommends). The
  key used to come from the seed alone, which the local vault keeps under a Curve25519 key: a quantum computer able
  to break that key could have opened the seat without the password. As committed to in section 8 of the FROST
  white paper v0.5, after Daniel Gorgonha's review.
- Existing seats are converted at the next unlock with the password, including those of accounts set aside in
  `zcash_frost_removed`; a Windows Hello unlock has no password, so they wait for the next one. After the
  conversion:
  - a restore from the backup kit with a new password leaves the FROST seat locked under the old one. Recover the
    account with member 3 and the co-signer, as after a lost computer;
  - 2.18.1 and older can no longer sign with the seat.

## [2.18.1] - 2026-11-18

### Changed
- FROST tab, recovery: under "Backup passphrase", a line says which passphrase it is: the 12 words the co-signer
  showed only once, when the account was created.

### Fixed
- Zcash, shielded send to one of the wallet's own FROST accounts (Mainnet): only Ironwood notes are spent. Leftover
  notes in the old Orchard pool could be paid to it before, which ZIP 326 forbids for these keys (`use_qsk = true`).
  If the Ironwood balance is not enough, the error says how much is still in the Orchard pool. Raised by Daniel
  Gorgonha's review of the FROST white paper (#11).
- Cancellation delay of a send: when animations are turned off in Windows (Settings > Accessibility > Visual
  effects > Animation effects), the bar stayed full for the whole delay. It now empties one step per second.
- FROST tab, recovery: member 3's backup passphrase pasted with a stray space, a line break or capitals was refused
  as if the file were damaged. It is now tried once more with its words lowercased and one space apart
  (frost-zec 7739170, from the Milestone 2 security self-audit).
- FROST tab: a backup file asking for more than 256 MiB of memory to open is refused, so it cannot exhaust the
  device (was 1 GiB).
- FROST tab: reading the co-signer's reply and ending the signing session now happen together, so a request
  opened in between is no longer lost.

## [2.18.0] - 2026-11-15

### Added
- FROST tab: recovery after a lost computer (frost-zec spec § 7.2). “Recover on Mainnet…” or “Recover on testnet…” opens member 3's
  backup file in a native window (it never reaches the page) and asks for its passphrase; the wallet then pairs
  with the co-signer (`frost-zec qr recover`), checks the old account the co-signer describes against member 3 and
  the file's viewing key before sending anything secret, and creates a new account. The old account gets its own
  card: once synced, “Move everything to the new account…” sends all its funds there, signed by member 3 restored
  and the co-signer, after a Windows confirmation and the cancellation delay; it is then removed (set aside).

### Changed
- FROST tab: during a setup or a recovery, the button to press next pulses green (member 3's file, "Copy as
  text", "Paste the co-signer's message" or the camera, then the last button). Not at the code comparison, where
  the codes must be compared first.

### Fixed
- FROST tab: a send or a transfer prepared while the tab's sync is still scanning new blocks could find no
  spendable funds (the wallet library spends a note only once the latest blocks are scanned). It now waits for the
  sync in progress.
- FROST tab: the transfer of an old account that is synced and empty now says so, instead of "not spendable yet".

## [2.17.0] - 2026-11-13

### Changed
- FROST tab: the wallet speaks version 1.0 of the co-signing protocol (frost-zec spec v1.0), after the review of
  version 0.1 by @danielgorgonha from @deegalabs. It needs a co-signer of the same version; with an older one,
  the wallet says to update it. Accounts already set up keep their keys.
  - A send takes two messages instead of three: the wallet sends its signing request first, and the co-signer
    answers once. A pasted message that is not the answer to this request leaves the request waiting.
  - A new account ends with the co-signer's acknowledgement: the co-signer confirms it saved its share and checked
    the backup, and only then does the wallet show the account's address. This replaces the comparison of the
    address in a Windows window. An account whose setup was left before that step is finished from its card,
    with the co-signer's acknowledgement (`frost-zec qr done` shows it again).
  - Until the acknowledgement, the page is not given the account's address at all.
- FROST tab, testnet: the details of a signing request, as the wallet and the co-signer show them, are in TAZ
  instead of ZEC.

## [2.16.3] - 2026-11-12

### Fixed
- FROST tab: the wallet checks the transaction with the co-signer's own rules before it sends the signing request,
  and these are stricter now (frost-zec 5fc6b6e). A fee above ZIP 317 for the actions the payment needs, zero-value
  padding, an expiry far beyond the current height, and a zero-value note to another address are refused. The lower
  fee of ZIP 2009 passes. Reported by Daniel Gorgonha (DeegaLabs).

## [2.16.2] - 2026-11-12

### Fixed
- FROST tab: an account could be funded before its co-signer had finished. At the last setup step the wallet
  already holds the account and shows its address, but the co-signer computes its share and the backup's only
  from that step's message: if the message never reached it, the account could never sign and funds sent to it
  were lost. A new account now stays "setup not finished", with no address on its card and no way to send, until
  the user confirms in a native window, showing the whole address, that the co-signer shows the same one. The
  last step's button says so instead of "Done", and comes before the QR code. Accounts set up before keep
  working as they are.
- FROST tab: recipients the co-signer refuses (transparent, TEX or Sapling addresses, or a unified address with no
  Orchard receiver) are refused before anything is built, instead of at the co-signer after every confirmation.

### Added
- FROST tab: a line under the recipient field says, as it is typed, whether the address is valid, on the
  account's network, and accepted by the co-signer. The card of a confirmed account says "Address confirmed with
  the co-signer".

### Changed
- FROST tab: amounts on testnet are shown in TAZ, not ZEC, on the card, in the send steps and in the native
  windows.
- FROST tab: the red "Unaudited prototype: small amounts only" line at the top of the tab is removed.

## [2.16.1] - 2026-11-12

### Added
- FROST tab: "Remove this account from the wallet", to set up a new FROST account on the same network. It asks
  in a native window, says how much the account still holds, and deletes nothing: the account's files are set
  aside in the `zcash_frost_removed` folder of the wallet's data, and putting them back restores the account and
  its funds.
- FROST tab: a button copies the transaction ID after a send.
- FROST tab: "Paste the co-signer's message" takes the co-signer's answer from the clipboard in one click, next to
  a short note on what to do without a camera. The clipboard is read by the backend, which passes on only a
  `ur:zcash-frost` message: nothing else copied reaches the page. If the clipboard still holds the wallet's own
  message, or no message at all, the window says so.

### Changed
- FROST tab: "Copy as text" is a full button instead of a grey link, and it comes before the QR code with the
  paste button and the password, so that a co-signer on the same computer needs no scrolling. Errors show under the
  step. The animated QR codes are drawn larger (up to 520 px), so that a phone used as a webcam can read them.
- FROST tab: each step says how to give the message to the co-signer and get its answer with or without a camera.

## [2.16.0] - 2026-11-11

### Added
- FROST tab: a FROST 2-of-3 shielded Zcash account (Ironwood pool, mainnet and testnet). The wallet is member 1;
  a co-signer ([frost-zec](https://github.com/OpenPGP-Wallet/frost-zec)) creates members 2 and 3 and approves each
  send. The devices talk through animated QR codes, or the same messages as text (camera, or Ctrl+V). The pairing
  code is compared in a native window, every send is confirmed in a native window first, and member 1's keys are
  stored encrypted with a key derived from the wallet's master key.
- The co-signer checks every transaction on its own before it signs, and shows the address the user was given,
  once it has checked that the payment really goes there.

### Security
- RUSTSEC-2026-0459 (libsqlite3-sys < 0.39) is listed as open: the fix needs rusqlite 0.41, and the Zcash wallet
  library still requires 0.37. The app opens only its own databases in its data folder.

## [2.15.0] - 2026-10-24

### Security
- rustls-webpki 0.103.16 (RUSTSEC-2026-0382: distrusted intermediates could be accepted) and webpki-roots 1.0.11
  (RUSTSEC-2026-0381: distrusted emSign intermediates).

### Changed
- Zcash: ready for NU7, which activates on mainnet at block 3,543,405 (around November 5), with the Zcash
  libraries released on 2026-10-21. From NU7, earlier versions refuse every ZEC send and ask for an update; no
  funds are at risk, but update before then.
- Zcash: transparent sends stay valid for about 50 minutes after NU7 too (120 blocks of 25 s instead of 40 blocks
  of 75 s).
- Zcash: unified addresses in the new format (zu1…, tu1…, ZIP 316 Revision 2) are accepted as recipients. The
  wallet's own shielded addresses stay u1….
- Password fields: every field has its own eye to show or hide what was typed. The system one only appeared on
  the focused field and could disappear.

### Fixed
- Shielded Zcash: once NU7 is active, a wallet created more than about a day and a half before its shielded
  account was set up or rebuilt would have started scanning after its creation date, hiding its first shielded
  funds until a full rescan. The first block to scan now follows the real block spacing (75 s, then 25 s).

## [2.14.1] - 2026-10-17

### Changed
- Shielded Zcash: the card shows how far the sync has got ("Syncing shielded funds… 48%").

### Fixed
- Shielded Zcash: adding a profile could stop the shielded sync for good. The Zcash library refused to add its
  account to some existing databases ("Data DB is corrupted: the Ironwood note commitment tree retains
  checkpoints…"), and every later pass failed before syncing anything. The database, which only holds viewing
  keys and data read from the chain, is now rebuilt and rescanned instead. "Rescan from the beginning" rebuilds
  it too.
- Shielded Zcash: a failing sync is now shown on the card ("Shielded funds sync failed, retrying in 30 s")
  instead of "Syncing" forever.
- Shielded Zcash: a sync stuck on a server that stops answering now restarts on its own (each pass is bounded
  to 5 minutes and retried 30 s later, keeping the blocks already scanned). Before, it only restarted with the
  app.
- Development build: the Zcash libraries are optimized like the Monero ones, so syncing shielded funds takes
  about a minute instead of six.

## [2.14.0] - 2026-10-16

### Security
- The backup kit no longer goes through the interface. The encrypted shares and their private keys stay in
  Rust, which writes them to files or USB drives and reads them back for a restore; the interface only shows
  each share's label, number and passphrase. Restoring from files now opens the native "Open" dialog.
- The password rule (12 characters minimum, no common pattern, some variety) is enforced in the core at
  creation and restore, not only by the interface.
- Adding a network or choosing a Monero node now asks for confirmation in the secure window, showing the
  server, before the app contacts it for the first time.
- Shielded Zcash sends lock the seed in memory like every other send; heights announced by the Zcash server
  can no longer overflow.
- rustls 0.23.46 (RUSTSEC-2026-0346 to 0349).

### Changed
- Inter for headings and amounts too (Space Grotesk dropped).
- Threat model, architecture and README: the cancellation delay is described as a guard against mistakes, the
  secure confirmation window is documented, and the interface's access to secrets is stated exactly.

## [2.13.2] - 2026-10-13

### Added
- Shielded Zcash: support for the Ironwood pool introduced by the NU6.3 network upgrade (block 3,428,143, after
  which the Orchard pool accepts no new funds). Funds received in Ironwood are counted in the balance and the
  history and can be spent, and change goes to Ironwood.

### Changed
- Installer descriptions in English.
- The repository is prepared for open source: MIT license, security policy, English code comments and
  documentation, threat model in English, continuous integration.
- The core crate is renamed `openpgp-wallet-core`; the command-line demos moved to `core/examples/`.
- The showcase website moved to its own repository, and the project to the OpenPGP-Wallet GitHub organization.

## [2.13.1] - 2026-10-12

### Changed
- Quantities are shown without needless trailing zeros ("0.24" instead of "0.24000000") on wallet cards, watched
  wallets, Ledger and Trezor accounts and the swap window. Nothing is rounded.

### Fixed
- Requested amount (QR code): typing "0," or "," no longer shows an error while typing, and ",5" means 0.5.

## [2.13.0] - 2026-10-11

### Changed
- More modern interface: Space Grotesk headings, "glass" cards and windows, deeper background with accent glows,
  translucent sidebar.
- Violet, Orange, Black and White themes redone on the model of Blue, with two colors per theme.

### Added
- Three new themes: Emerald, Ocean and Pink. The Windows title bar takes the theme's background color.

## [2.12.0] - 2026-10-10

### Added
- **Tokenized shares**: 19 xStocks (Backed Assets, on Solana), in their own "Stocks" tab, with live prices,
  charts, buying and selling through Jupiter and sending from the card. Display multipliers and issuer
  transfer pauses are handled.
- **Custom EVM networks** added by RPC, with the chain ID verified and no dollar price.
- USB backup: several wallets on one drive, each in its own named folder; "Check my backup drives" (read-only)
  with a yearly reminder.

### Fixed
- Shares from two different kits are refused (mixing them used to rebuild a wrong secret silently); the restore
  confirmation shows the addresses of the recovered wallet.
- History and charts are back on Arbitrum, Base and Polygon, whose public explorers now block automated
  requests (Blockscout's official API and Alchemy are used instead).
- Backups no longer depend on the computer's clock; backups from earlier versions still restore.

### Changed
- The compact list view is redone: one readable row per crypto, icon buttons, works in narrow windows.

## [2.11.0] - 2026-10-09

### Added
- **Staking**: liquid staking (JitoSOL, stETH), native Solana staking with every operation simulated before
  signing, and Cardano delegation.
- **Bittensor (TAO)**: balance, sending, history. Quant (QNT) on Ethereum. Full BNB Chain history.
- **MoonPay Trade** as a swap provider: simulated router on the same EVM network; elsewhere offered only as a
  last resort, with delivery flagged as unverifiable.
- Bitcoin: sending to every address type (1…, 3…, bc1q…, bc1p…), including from Ledger and Trezor.
- "Track the transaction" button after sending; sends appear as "Pending" in the history right away.
- Secure confirmation window for sensitive actions that are not transactions.

### Changed
- Network fees estimated in the send preview, Bitcoin fees shown in currency, clearer receive screen (which
  network to pick on an exchange).

### Removed
- HyperEVM.

### Security
- Audit rounds 32 and 33: a send accepted by the network is never shown as refused; batched Permit2 approvals
  are detected; reset really erases the previous wallet's state.

## [2.10.0] - 2026-10-05

### Added
- Seven new networks: Dogecoin, Tron (with TRC-20 USDT), XRP Ledger, Stellar, Stacks, NEAR and Cardano.
- **SwapKit** (NEAR Intents, Chainflip): each deposit is confirmed with the provider itself before signing.
- Provider status messages, a "Max" button for swaps, guided two-step swaps.
- 5-second cancellation delay after the native confirmation, for sends, swaps and WalletConnect.
- Warning for an address almost identical to a known one, with the exact position of the difference.

### Changed
- Redesigned send window; a crypto's history opens in its own window; the History tab becomes "Activity".

### Fixed
- A network drop during a send now says "the transaction may have gone out, check the history before sending
  again" instead of a misleading "refused".
- Bitcoin falls back to mempool.space when Blockstream rate-limits requests.

## [2.9.0] - 2026-10-03

### Added
- **Monero**: primary address, receiving, balance, history and sending; blocks scanned on the device with the
  view key; public nodes by default or your own.
- **Shielded Zcash**: u1 address, shielding transparent ZEC, sending from shielded funds.
- White theme.

### Fixed
- CoW: arithmetic overflow on some 18-decimal tokens; drag and drop in "Arrange".

## [2.8.0] - 2026-10-03

The app is renamed **OpenPGP Wallet**.

### Added
- Swaps from Bitcoin (LI.FI, THORChain, Maya) and from Zcash (Maya); several providers per swap (THORChain,
  Maya, Jupiter, CoW Protocol, LI.FI); every crypto can now be swapped with every other.
- Transparent Zcash: balance, receiving, sending, history.
- History and portfolio chart for every crypto, tokens included.
- New interface with a sidebar, total value header and "Arrange" (drag and drop, sort by value or name).

### Security
- SegWit address encoding rules (BIP173/BIP350) fully checked: a malformed Taproot address could previously be
  paid as a regular one.

## [2.7.0] - 2026-10-01

The app is renamed "PGP Wallet".

### Added
- BNB Chain, Avalanche, Polygon, and ETH on Arbitrum and Base, with full fee computation including layer 1 fees.
- Tokens from a built-in registry (USDT, LINK, DAI, USDe, UNI and more), USDC on Ethereum, Base and Arbitrum.
- "Manage my cryptos", amounts in euros, incoming funds notifications, payment requests with an amount in the
  QR code, a History button on each card.

## [2.6.0] - 2026-09-28

### Added
- **USB backup**: each share written complete to a USB drive and decrypted back before the app says it is done;
  restore from two drives; "I already have a wallet" on first launch.
- Collapsible cards, green or red charts.

### Fixed
- The send window no longer gets cut off in small windows.

## [2.5.0] - 2026-09-27

### Added
- **WalletConnect** enabled, on Ethereum and Solana, with every signature behind the password and a native
  confirmation.

## [2.4.0] - 2026-09-27

### Added
- **Trezor** (Model T, Safe 3, Safe 5) for Ethereum, Bitcoin and Solana.
- Live balances, unconfirmed Bitcoin receipts shown separately, "All" period on charts.

## [2.3.0] - 2026-09-27

### Added
- **Swaps** through THORChain and Jupiter, with the quote, minimum output and real effects checked before signing.
- **Ledger** for Ethereum, Bitcoin and Solana.
- Transaction types and historical dollar values in the history, price and portfolio charts, warnings before
  sending to new, unused or lookalike addresses.

### Security
- Device private key stored in the Windows Credential Manager; fees shown and capped before confirmation.

## [2.2.0] - 2026-09-23

### Added
- Compact list view with aligned columns, one-click address copy, percentage quick amounts, Enter to submit
  passwords, throttled Refresh buttons.

## [2.1.0] - 2026-09-23

### Added
- USDC (SPL token): balance, sending, history. Address book, watch-only external wallets.

## [2.0.0] - 2026-09-20

### Added
- PGP messages encrypted for several recipients at once; translated backend errors (French/English).
- **Windows Hello** as an optional second way to unlock, sealed in the TPM.

### Changed
- Shared HTTP client and parallel RPC calls; recalibrated Bitcoin fee targets.

### Fixed
- Removed `panic = "abort"` from the release profile and added a local crash log; the installer now installs
  WebView2 when it is missing.

## [0.1.0] - 2026-09-20

First working proof of concept: a non-custodial Bitcoin, Ethereum and Solana wallet whose master key is
protected by 2-of-3 Shamir secret sharing and OpenPGP, with no seed phrase.

[Unreleased]: https://github.com/OpenPGP-Wallet/openpgp-wallet/compare/v2.22.2...HEAD
[2.22.2]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.22.2
[2.22.1]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.22.1
[2.22.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.22.0
[2.21.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.21.0
[2.20.2]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.20.2
[2.20.1]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.20.1
[2.20.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.20.0
[2.19.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.19.0
[2.18.1]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.18.1
[2.18.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.18.0
[2.17.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.17.0
[2.16.3]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.16.3
[2.16.2]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.16.2
[2.16.1]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.16.1
[2.16.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.16.0
[2.15.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.15.0
[2.14.1]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.14.1
[2.14.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.14.0
[2.13.2]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.13.2
[2.13.1]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.13.1
[2.13.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.13.0
[2.12.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.12.0
[2.11.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.11.0
[2.10.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.10.0
[2.9.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.9.0
[2.8.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.8.0
[2.7.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.7.0
[2.6.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.6.0
[2.5.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.5.0
[2.4.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.4.0
[2.3.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.3.0
[2.2.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.2.0
[2.1.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.1.0
[2.0.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v2.0.0
[0.1.0]: https://github.com/OpenPGP-Wallet/openpgp-wallet/releases/tag/v0.1.0
