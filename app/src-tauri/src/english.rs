//! English versions of the core's error messages. The core writes its messages in French,
//! and `translate_error` (lib.rs) looks here for those that need nothing special: one line
//! per message, as it is written in the code, with `{}` for each value.
//!
//! `every_message_has_an_english_version` reads the code and names any message left without
//! one.

/// (message of the core, English version, with its values in the same order)
const MESSAGES: &[(&str, &str)] = &[
    // Balances, prices, history
    ("historique Alchemy non prévu pour ce réseau", "no Alchemy history for this network"),
    ("Alchemy injoignable : {}", "Alchemy unreachable: {}"),
    ("réponse Alchemy illisible : {}", "unreadable Alchemy answer: {}"),
    ("réponse Alchemy illisible ({})", "unreadable Alchemy answer ({})"),
    ("Alchemy a répondu {}", "Alchemy answered {}"),
    ("Alchemy a refusé la demande : {}", "Alchemy refused the request: {}"),
    ("réponse Alchemy : bloc absent", "Alchemy answer: block missing"),
    ("réponse Alchemy : transaction absente", "Alchemy answer: transaction missing"),
    ("réponse Alchemy : catégorie absente", "Alchemy answer: category missing"),
    ("réponse Alchemy : bloc hors limites", "Alchemy answer: block out of range"),
    ("réponse Alchemy : montant absent", "Alchemy answer: amount missing"),
    ("réponse Alchemy : virements absents", "Alchemy answer: transfers missing"),
    ("réponse Alchemy : lot de reçus illisible", "Alchemy answer: unreadable batch of receipts"),
    ("réponse Alchemy : reçu sans identifiant", "Alchemy answer: receipt without an ID"),
    ("réponse Alchemy : reçu inattendu", "Alchemy answer: unexpected receipt"),
    ("réponse Alchemy : frais absents du reçu", "Alchemy answer: fee missing from the receipt"),
    ("réponse Alchemy : reçu manquant", "Alchemy answer: receipt missing"),
    ("NodeReal injoignable : {}", "NodeReal unreachable: {}"),
    ("réponse NodeReal illisible : {}", "unreadable NodeReal answer: {}"),
    ("NodeReal a refusé la demande : {}", "NodeReal refused the request: {}"),
    ("réponse NodeReal : bloc absent", "NodeReal answer: block missing"),
    ("réponse NodeReal : transaction absente", "NodeReal answer: transaction missing"),
    ("réponse NodeReal : catégorie absente", "NodeReal answer: category missing"),
    ("réponse NodeReal : bloc hors limites", "NodeReal answer: block out of range"),
    ("réponse NodeReal : virements absents", "NodeReal answer: transfers missing"),
    ("Blockscout a répondu {}", "Blockscout answered {}"),
    ("frais de transaction Blockscout invalides", "invalid transaction fee from Blockscout"),
    ("montant de virement de jeton Blockscout invalide", "invalid token transfer amount from Blockscout"),
    ("Blockscout a renvoyé un autre jeton que celui demandé", "Blockscout returned another token than the one requested"),
    ("réponse Routescan illisible", "unreadable Routescan answer"),
    ("Routescan a refusé la demande : {}", "Routescan refused the request: {}"),
    ("appel Routescan impossible : {}", "could not reach Routescan: {}"),
    ("{} invalide dans la réponse de Routescan", "invalid {} in the Routescan answer"),
    ("Routescan a renvoyé un autre jeton que celui demandé", "Routescan returned another token than the one requested"),
    ("jeton non pris en charge sur ce réseau : {}", "token not supported on this network: {}"),
    ("solde hors limites", "balance out of range"),
    ("trop d'adresses pour un graphique", "too many addresses for a chart"),
    ("trop d'adresses à surveiller", "too many addresses to watch"),
    ("nœud Solana sans HTTPS : {}", "Solana node without HTTPS: {}"),
    ("adresse WebSocket invalide", "invalid WebSocket address"),
    ("nœud injoignable (DNS)", "node unreachable (DNS)"),
    ("nœud injoignable", "node unreachable"),
    ("connexion WebSocket impossible : {}", "WebSocket connection impossible: {}"),
    ("réponse de prix illisible", "unreadable answer from the price service"),
    ("bougie de prix mal formée", "malformed price candle"),
    ("intervalle non pris en charge : {}", "unsupported interval: {}"),
    ("appel du service de prix impossible", "could not reach the price service"),
    ("aucun marché trouvé pour cette action", "no market found for this stock"),
    ("pas de série de prix pour un dollar stable", "no price series for a dollar stablecoin"),
    ("prix invalide dans la série", "invalid price in the series"),
    ("série de prix non ordonnée", "price series out of order"),
    ("le service de prix a refusé la demande : {}", "the price service refused the request: {}"),
    ("aucun prix pour cette action", "no price for this stock"),
    ("le service de prix a répondu {}", "the price service answered {}"),
    ("pas de courbe pour un dollar stable", "no chart for a dollar stablecoin"),
    ("appel des prix Jupiter impossible", "could not ask Jupiter for prices"),
    ("réponse des prix Jupiter illisible", "unreadable Jupiter prices"),
    ("les prix Jupiter ont répondu {}", "Jupiter's price service answered {}"),
    ("CoinGecko a répondu {} (rate-limit probable si 429 : API gratuite, sans clé)", "CoinGecko answered {} (429 probably means too many requests: free API, no key)"),
    ("CoinGecko a répondu {} pour les données de marché", "CoinGecko answered {} for the market data"),
    ("trop de jetons pour un seul appel de prix", "too many tokens for one price request"),
    ("décimales du jeton invalides", "invalid token decimals"),
    ("décimales invalides", "invalid decimals"),
    ("coefficient d'affichage illisible : {}", "unreadable display multiplier: {}"),
    ("coefficient d'affichage hors limites : {}", "display multiplier out of range: {}"),
    // The wallet on this device
    ("génération de la clé PGP '{}' impossible", "cannot generate the PGP key '{}'"),
    ("clé privée générée non-UTF8 (bug de génération PGP)", "the private key generated is not UTF-8 (bug in the PGP generation)"),
    ("écriture de la clé privée de l'appareil (coffre OS indisponible)", "cannot write the device's private key (system credential store unavailable)"),
    ("suppression du fichier de clé privée de l'appareil impossible", "cannot delete the device's private key file"),
    ("clé privée de l'appareil introuvable (ni coffre OS, ni fichier){}", "device private key not found (neither in the OS credential store nor in a file){}"),
    ("secret de l'appareil introuvable (ni coffre OS, ni fichier){}", "device secret not found (neither in the OS credential store nor in a file){}"),
    (" (coffre OS : {})", " (OS credential store: {})"),
    ("effacement de {} impossible : le fichier est encore ouvert (autre programme ?) — aucun portefeuille n'a été effacé ni remplacé, fermez l'app puis recommencez", "cannot erase {}: the file is still open (another program?) — no wallet was erased or replaced, close the app and start again"),
    ("restauration impossible ({}) : aucun portefeuille n'a été remplacé, fermez l'app puis recommencez", "the restore failed ({}): no wallet was replaced, close the app and start again"),
    ("horloge système invalide", "invalid system clock"),
    ("impossible d'archiver le dernier profil actif restant", "the last active profile cannot be archived"),
    ("impossible de supprimer le dernier profil actif restant", "the last active profile cannot be deleted"),
    ("nombre maximal de profils atteint ({}) sur cet appareil", "maximum number of profiles reached ({}) on this device"),
    ("un coffre existe déjà sur cet appareil ; réinitialisez-le d'abord (reset_wallet) si vous voulez repartir de zéro", "a vault already exists on this device; reset it first (reset_wallet) if you want to start from scratch"),
    ("écriture dans le coffre natif de l'OS", "cannot write to the system credential store"),
    ("ouverture de l'entrée du coffre natif de l'OS", "cannot open the entry of the system credential store"),
    ("contenu du coffre OS non-UTF8 (corruption ?)", "the content of the system credential store is not UTF-8 (corrupted?)"),
    ("lecture depuis le coffre natif de l'OS", "cannot read from the system credential store"),
    ("suppression dans le coffre natif de l'OS", "cannot delete from the system credential store"),
    ("date de création du portefeuille : enregistrement impossible", "wallet creation date: cannot save it"),
    ("écriture du journal des destinataires", "cannot write the recipients' log"),
    ("nom de la part trop long", "share name too long"),
    ("un des certificats fournis n'a aucune sous-clé de chiffrement valide (expirée ou révoquée)", "one of the certificates has no valid encryption subkey (expired or revoked)"),
    ("lecture de la clé privée {}", "cannot read the private key {}"),
    ("ouverture de la clé TPM à supprimer", "cannot open the TPM key to delete"),
    ("réseau déjà ajouté (identifiant de chaîne {})", "network already added (chain ID {})"),
    ("réseau ajouté introuvable (identifiant de chaîne {})", "added network not found (chain ID {})"),
    // Sends
    ("frais dépassant la capacité représentable", "fee too large to be represented"),
    ("montant + frais dépassant la capacité représentable", "amount + fee too large to be represented"),
    ("réserve de frais dépasse la capacité représentable", "fee reserve too large to be represented"),
    ("montant + budget de frais dépasse la capacité représentable", "amount + fee budget too large to be represented"),
    ("prix du gas annoncé par le nœud anormalement élevé ({} gwei, plafond de sécurité {} gwei) — envoi refusé", "gas price announced by the node abnormally high ({} gwei, safety cap {} gwei) — send refused"),
    ("{} insuffisant pour les frais : {} wei disponibles, {} wei requis", "not enough {} for the fee: {} wei available, {} wei required"),
    ("Fonds insuffisants : {} sat disponibles, {} sat + {} sat de frais requis", "Insufficient funds: {} sat available, {} sat + {} sat of fee required"),
    ("SOL insuffisant pour les frais/rent : {} lamports disponibles, ~{} lamports requis", "not enough SOL for the fee/rent: {} lamports available, ~{} lamports required"),
    ("type de sortie Bitcoin non pris en charge", "unsupported type of Bitcoin output"),
    ("transaction brute esplora invalide", "invalid raw transaction from esplora"),
    ("transaction Bitcoin illisible", "unreadable Bitcoin transaction"),
    ("jeton ERC-20 attendu", "ERC-20 token expected"),
    ("jeton SPL attendu", "SPL token expected"),
    ("profil Monero inconnu", "unknown Monero profile"),
    ("clé Bittensor : {}", "Bittensor key: {}"),
    ("hexadécimal attendu", "hexadecimal expected"),
    ("hexadécimal invalide", "invalid hexadecimal"),
    ("entropie de taille inattendue", "entropy of an unexpected size"),
    ("clé publique invalide", "invalid public key"),
    ("dépôt nul", "deposit of zero"),
    // EVM nodes
    ("réponse eth_call non textuelle", "eth_call: the answer is not text"),
    ("réponse eth_call non hexadécimale : {}", "eth_call: the answer is not hexadecimal: {}"),
    ("réponse eth_simulateV1 sans appels", "eth_simulateV1: answer without calls"),
    ("réponse eth_simulateV1 non textuelle", "eth_simulateV1: the answer is not text"),
    ("réponse eth_simulateV1 non hexadécimale", "eth_simulateV1: the answer is not hexadecimal"),
    ("réponse eth_simulateV1 incomplète", "eth_simulateV1: incomplete answer"),
    ("adresse d'événement invalide", "invalid event address"),
    ("sujet d'événement invalide", "invalid event topic"),
    ("réponse eth_getCode non textuelle", "eth_getCode: the answer is not text"),
    ("réponse eth_getCode non hexadécimale : {}", "eth_getCode: the answer is not hexadecimal: {}"),
    ("réponse eth_gasPrice non hexadécimale : {}", "eth_gasPrice: the answer is not hexadecimal: {}"),
    ("réponse eth_getBalance non hexadécimale : {}", "eth_getBalance: the answer is not hexadecimal: {}"),
    ("reçu de transaction sans statut", "transaction receipt without a status"),
    ("erreur RPC eth_sendRawTransaction : {}", "eth_sendRawTransaction RPC error: {}"),
    // Solana nodes and staking
    ("transaction Solana sans signature", "Solana transaction without a signature"),
    ("réponse getMultipleAccounts inattendue", "unexpected getMultipleAccounts answer"),
    ("réponse getMultipleAccounts incomplète", "incomplete getMultipleAccounts answer"),
    ("simulation sans état de comptes (champ 'accounts' absent)", "simulation without account states ('accounts' field missing)"),
    ("simulation : nombre d'états de comptes inattendu", "simulation: unexpected number of account states"),
    ("réponse getSignaturesForAddress inattendue", "unexpected getSignaturesForAddress answer"),
    ("compte sans lamports", "account without lamports"),
    ("compte sans propriétaire", "account without an owner"),
    ("compte sans données base64", "account without base64 data"),
    ("données de compte base64 invalides", "invalid base64 account data"),
    ("réponse getEpochInfo sans {}", "getEpochInfo answer without {}"),
    ("réponse getStakeMinimumDelegation inattendue", "unexpected getStakeMinimumDelegation answer"),
    ("réponse getProgramAccounts sans adresse", "getProgramAccounts answer without an address"),
    ("réponse getVoteAccounts inattendue", "unexpected getVoteAccounts answer"),
    ("getVoteAccounts sans crédits de vote", "getVoteAccounts answer without vote credits"),
    ("aucun crédit de vote", "no vote credits"),
    ("lecture de l'époque interrompue", "reading of the epoch interrupted"),
    ("lecture interrompue", "reading interrupted"),
    // Zcash
    ("type d'adresse Zcash non pris en charge", "unsupported type of Zcash address"),
    ("chemin gRPC invalide : {}", "invalid gRPC path: {}"),
    ("serveur Zcash : {}", "Zcash server: {}"),
    ("solde Zcash négatif", "negative Zcash balance"),
    ("index de sortie invalide", "invalid output index"),
    ("montant négatif", "negative amount"),
    ("clé Zcash invalide", "invalid Zcash key"),
    ("clé publique Zcash invalide", "invalid Zcash public key"),
    ("entrée Zcash refusée : {}", "Zcash input refused: {}"),
    ("sortie Zcash refusée : {}", "Zcash output refused: {}"),
    ("memo Zcash refusé", "Zcash memo refused"),
    ("transaction Zcash vide", "empty Zcash transaction"),
    ("transaction Zcash invalide : {}", "invalid Zcash transaction: {}"),
    ("transaction Zcash sans entrées", "Zcash transaction without inputs"),
    ("signature Zcash impossible : {}", "cannot sign the Zcash transaction: {}"),
    ("entrée Zcash post-quantique inattendue", "unexpected post-quantum Zcash input"),
    ("sérialisation de la transaction Zcash impossible", "cannot encode the Zcash transaction"),
    ("memo d'échange trop long pour une sortie OP_RETURN ({} octets, 80 au plus)", "swap memo too long for an OP_RETURN output ({} bytes, 80 at most)"),
    ("une sortie à dépenser n'appartient pas à cette adresse — envoi refusé", "an output to spend does not belong to this address — send refused"),
    ("envoi Zcash incohérent (entrées ≠ montant + frais + monnaie)", "inconsistent Zcash send (inputs ≠ amount + fee + change)"),
    ("le réseau Zcash change de version au prochain bloc — mettez l'app à jour avant d'envoyer", "the Zcash network is upgraded with the next block — update the app before sending"),
    ("le réseau Zcash vient de changer de version — attendez la fin de la synchronisation, puis recommencez", "the Zcash network was just upgraded — wait for the sync to finish, then try again"),
    ("adresse Zcash du portefeuille attendue (t1…)", "the wallet's Zcash address was expected (t1…)"),
    ("base Zcash protégée : migration impossible ({})", "shielded Zcash database: cannot upgrade it ({})"),
    ("base Zcash protégée : suppression impossible", "shielded Zcash database: cannot delete it"),
    ("profil hors des comptes Zcash possibles", "profile outside the possible Zcash accounts"),
    ("clé Zcash protégée : {}", "shielded Zcash key: {}"),
    ("adresse Zcash protégée : {}", "shielded Zcash address: {}"),
    ("hauteur de la chaîne Zcash hors limites", "Zcash chain height out of range"),
    ("seed trop courte pour Zcash", "seed too short for Zcash"),
    ("compte Zcash protégé : création impossible ({})", "shielded Zcash account: cannot create it ({})"),
    ("adresse t1 : import impossible ({})", "t1 address: cannot import it ({})"),
    ("adresse t1 du profil attendue", "the profile's t1 address was expected"),
    ("réanalyse Zcash protégée : demande illisible", "shielded Zcash rescan: unreadable request"),
    ("{} (base reconstruite ; refus initial : {})", "{} (database rebuilt; first refusal: {})"),
    ("compte Zcash protégé d'un autre portefeuille : suppression impossible ({})", "shielded Zcash account of another wallet: cannot delete it ({})"),
    ("synchronisation Zcash protégée : {}", "shielded Zcash sync: {}"),
    ("envoi Zcash protégé impossible ({} transactions)", "shielded Zcash transfer impossible ({} transactions)"),
    ("envoi Zcash protégé impossible ({})", "shielded Zcash transfer impossible ({})"),
    ("transaction Zcash protégée introuvable après sa construction", "shielded Zcash transaction not found after it was built"),
    ("{}. Les {} ZEC encore dans l'ancien pool Orchard ne peuvent pas aller vers un compte FROST de ce portefeuille (règle ZIP 326)", "{}. The {} ZEC still in the old Orchard pool cannot go to a FROST account of this wallet (ZIP 326)"),
    ("compte Zcash protégé sans clé de visualisation", "shielded Zcash account without a viewing key"),
    // Swaps: checks shared by every route
    ("la transaction utilise un nonce durable (valide indéfiniment, rejouable plus tard à un autre cours) — refus de signer", "the transaction uses a durable nonce (valid forever, it could be sent later at another price) — refusing to sign"),
    ("la transaction vous coûterait {} lamports, au-delà du montant échangé + frais autorisés ({} lamports) — refus de signer", "the transaction would cost you {} lamports, more than the amount swapped + the fees allowed ({} lamports) — refusing to sign"),
    ("la transaction vous rendrait moins de SOL que le minimum annoncé ({} lamports) — refus de signer", "the transaction would give you less SOL than the minimum announced ({} lamports) — refusing to sign"),
    ("la transaction ferait sortir {} unité(s) du jeton {} au-delà de ce qui a été confirmé — refus de signer", "the transaction would take out {} unit(s) of token {} beyond what was confirmed — refusing to sign"),
    ("un de vos comptes de jetons changerait de jeton — refus de signer", "one of your token accounts would change token — refusing to sign"),
    ("votre compte principal n'apparaît pas dans la transaction (payeur de frais attendu)", "your main account does not appear in the transaction (it should pay the fee)"),
    ("états de comptes désalignés", "misaligned account states"),
    ("échec de simulation de l'échange ({}) :\n{}", "the simulation of the swap failed ({}):\n{}"),
    ("l'autorisation du jeton a échoué on-chain ({}) — échange interrompu avant son envoi", "the token approval failed on-chain ({}) — swap stopped before it was sent"),
    ("l'autorisation du jeton n'est peut-être pas partie ({}) — l'échange lui-même n'a pas été envoyé, relancez-le", "the token approval may not have been sent ({}) — the swap itself was not sent, start it again"),
    ("autorisation envoyée ({}) mais pas encore confirmée par le réseau — relancez l'échange dans un instant (l'autorisation restera acquise)", "approval sent ({}) but not confirmed by the network yet — start the swap again in a moment (the approval still holds)"),
    ("échange d'une crypto vers elle-même", "swap of a crypto into itself"),
    ("actif non pris en charge pour le swap : {}", "asset not supported for swaps: {}"),
    ("tarif de frais Bitcoin anormalement élevé ({} sat/vB, plafond {}) — swap refusé", "Bitcoin fee rate abnormally high ({} sat/vB, cap {}) — swap refused"),
    // LI.FI
    ("crypto non échangeable via LI.FI", "this crypto cannot be swapped through LI.FI"),
    ("devis LI.FI non EVM", "the LI.FI quote is not for an EVM network"),
    ("devis LI.FI non Solana", "the LI.FI quote is not for Solana"),
    ("devis LI.FI sans « {} » exploitable", "LI.FI quote without a usable “{}”"),
    ("montant hexadécimal LI.FI illisible", "unreadable hexadecimal amount from LI.FI"),
    ("requête de devis LI.FI impossible", "could not ask LI.FI for a quote"),
    ("réponse de devis LI.FI illisible", "unreadable LI.FI quote"),
    ("devis LI.FI sans action", "LI.FI quote without an action"),
    ("devis LI.FI sans estimation", "LI.FI quote without an estimate"),
    ("devis LI.FI incohérent (minimum)", "inconsistent LI.FI quote (minimum)"),
    ("réseau sans contrat LI.FI", "network without a LI.FI contract"),
    ("réseau d'arrivée non pris en charge par LI.FI", "arrival network not supported by LI.FI"),
    ("envoi depuis ce réseau non pris en charge par LI.FI dans l'app", "the app does not support LI.FI from this network"),
    ("sur ce réseau, LI.FI n'est proposé que vers un réseau EVM", "on this network, LI.FI is only offered towards an EVM network"),
    ("données de transaction LI.FI illisibles", "unreadable LI.FI transaction data"),
    ("transaction LI.FI Solana illisible", "unreadable LI.FI transaction for Solana"),
    ("données LI.FI tronquées", "truncated LI.FI data"),
    ("appel LI.FI vide", "empty LI.FI call"),
    ("transaction LI.FI vide", "empty LI.FI transaction"),
    ("booléen ABI invalide", "invalid ABI boolean"),
    ("texte ABI invalide", "invalid ABI text"),
    ("adresse ABI invalide", "invalid ABI address"),
    ("montant ABI hors limites", "ABI amount out of range"),
    ("décalage ABI hors limites", "ABI offset out of range"),
    ("chaîne de destination hors limites", "destination chain out of range"),
    ("adresse Bitcoin invalide (bech32 attendu)", "invalid Bitcoin address (bech32 expected)"),
    ("USDC absent de Solana", "USDC missing on Solana"),
    ("suivi LI.FI impossible", "could not follow the LI.FI swap"),
    ("réponse de suivi LI.FI illisible", "unreadable LI.FI status"),
    ("identifiant de transaction invalide", "invalid transaction ID"),
    ("transaction LI.FI pour un autre réseau", "LI.FI transaction for another network"),
    ("transaction LI.FI avec un montant natif inattendu", "LI.FI transaction with an unexpected native amount"),
    ("devis LI.FI refusé : {}", "LI.FI quote refused: {}"),
    ("transaction LI.FI d'un autre intégrateur — refus de signer", "LI.FI transaction of another integrator — refusing to sign"),
    ("la transaction LI.FI n'émet pas exactement un transfert — refus de signer", "the LI.FI transaction does not start exactly one transfer — refusing to sign"),
    ("la transaction LI.FI vise un autre réseau d'arrivée — refus de signer", "the LI.FI transaction targets another arrival network — refusing to sign"),
    ("la transaction LI.FI appellerait un contrat à l'arrivée (destinataire final invérifiable) — refus de signer", "the LI.FI transaction would call a contract on arrival (the final recipient cannot be verified) — refusing to sign"),
    ("la transaction LI.FI livrerait à une autre adresse que celle affichée — refus de signer", "the LI.FI transaction would deliver to another address than the one shown — refusing to sign"),
    ("la transaction LI.FI livrerait à une adresse EVM au lieu de celle affichée — refus de signer", "the LI.FI transaction would deliver to an EVM address instead of the one shown — refusing to sign"),
    ("la transaction LI.FI échouerait (simulation) — rien n'a été envoyé", "the LI.FI transaction would fail (simulation) — nothing was sent"),
    ("la transaction LI.FI toucherait un autre actif de votre portefeuille (NFT ou autorisation globale) — refus de signer", "the LI.FI transaction would touch another asset of your wallet (NFT or global approval) — refusing to sign"),
    ("la transaction LI.FI ferait sortir un autre jeton de votre portefeuille — refus de signer", "the LI.FI transaction would take another token out of your wallet — refusing to sign"),
    ("la transaction LI.FI ferait sortir {} unité(s) au lieu de {} — refus de signer", "the LI.FI transaction would take out {} unit(s) instead of {} — refusing to sign"),
    ("la transaction LI.FI autoriserait un autre contrat ou un autre montant — refus de signer", "the LI.FI transaction would approve another contract or another amount — refusing to sign"),
    ("la transaction LI.FI enverrait un autre jeton — refus de signer", "the LI.FI transaction would send another token — refusing to sign"),
    ("PSBT tronquée", "truncated PSBT"),
    ("PSBT : taille hors limites", "PSBT: size out of range"),
    ("transaction de la PSBT illisible", "unreadable transaction in the PSBT"),
    ("PSBT sans transaction non signée", "PSBT without an unsigned transaction"),
    ("PSBT : octets en trop après les tables", "PSBT: extra bytes after the maps"),
    ("PSBT : octets en trop après la transaction", "PSBT: extra bytes after the transaction"),
    ("PSBT : entier compact non minimal", "PSBT: non-minimal compact integer"),
    ("PSBT : clé en double", "PSBT: duplicate key"),
    ("PSBT : nombre d'entrées invalide ({})", "PSBT: invalid number of inputs ({})"),
    ("PSBT : nombre de sorties invalide ({})", "PSBT: invalid number of outputs ({})"),
    ("PSBT : entrée déjà signée (script de signature non vide)", "PSBT: input already signed (signature script not empty)"),
    ("PSBT : script de sortie démesuré", "PSBT: oversized output script"),
    ("PSBT d'une version non prise en charge", "PSBT of an unsupported version"),
    // Jupiter
    ("crypto non échangeable via Jupiter", "this crypto cannot be swapped through Jupiter"),
    ("mint SOL mal formé (bug de compilation)", "malformed SOL mint (build bug)"),
    ("adresse d'affiliation Jupiter mal formée (bug de compilation)", "malformed Jupiter affiliate address (build bug)"),
    ("montant de sortie Jupiter illisible", "unreadable output amount from Jupiter"),
    ("transaction Jupiter illisible (base64 invalide)", "unreadable Jupiter transaction (invalid base64)"),
    ("transaction Jupiter à {} signataires, un seul attendu", "Jupiter transaction with {} signers, only one expected"),
    ("transaction Jupiter tronquée", "truncated Jupiter transaction"),
    ("la transaction Jupiter attend un payeur de frais différent du portefeuille actuel — refus de signer", "the Jupiter transaction expects another fee payer than this wallet — refusing to sign"),
    ("message Jupiter : longueur invalide", "Jupiter message: invalid length"),
    ("message Jupiter tronqué", "truncated Jupiter message"),
    ("message Jupiter tronqué (en-tête)", "truncated Jupiter message (header)"),
    ("message Jupiter tronqué (payeur de frais)", "truncated Jupiter message (fee payer)"),
    ("longueur shortvec illisible", "unreadable shortvec length"),
    ("message Solana : index de programme invalide", "Solana message: invalid program index"),
    ("version de message Solana non prise en charge : {}", "unsupported Solana message version: {}"),
    ("en-tête de message Solana incohérent", "inconsistent Solana message header"),
    ("message Solana avec des octets en trop", "Solana message with extra bytes"),
    ("message Solana tronqué (en-tête)", "truncated Solana message (header)"),
    ("message Solana tronqué (blockhash)", "truncated Solana message (blockhash)"),
    ("transaction à nonce durable : blockhash non remplaçable", "durable nonce transaction: its blockhash cannot be replaced"),
    // CoW Swap
    ("{} n'est pas échangeable via CoW sur ce réseau", "{} cannot be swapped through CoW on this network"),
    ("réseau non pris en charge par CoW", "network not supported by CoW"),
    ("réseau sans EthFlow", "network without EthFlow"),
    ("requête de devis CoW impossible", "could not ask CoW for a quote"),
    ("réponse de devis CoW illisible", "unreadable CoW quote"),
    ("réponse de devis CoW sans devis", "CoW answer without a quote"),
    ("devis CoW vide", "empty CoW quote"),
    ("devis CoW sans « {} » exploitable", "CoW quote without a usable “{}”"),
    ("devis CoW sans validité", "CoW quote without a validity"),
    ("devis CoW sans identifiant (exigé par EthFlow)", "CoW quote without an ID (EthFlow requires it)"),
    ("devis CoW pour un autre montant que {}", "CoW quote for another amount than {}"),
    ("validité du devis CoW inattendue", "unexpected validity in the CoW quote"),
    ("frais supérieurs à la réception", "the fees are higher than the amount received"),
    ("frais du protocole CoW illisibles", "unreadable CoW protocol fee"),
    ("frais du protocole CoW inattendus", "unexpected CoW protocol fee"),
    ("ordre CoW sans EthFlow", "CoW order without EthFlow"),
    ("dépôt de l'appData CoW impossible", "could not upload the order's appData to CoW"),
    ("dépôt de l'appData CoW refusé ({})", "CoW refused the order's appData ({})"),
    ("envoi de l'ordre CoW impossible", "could not send the CoW order"),
    ("réponse de CoW illisible", "unreadable answer from CoW"),
    ("lecture de l'ordre CoW impossible", "could not read the CoW order"),
    ("ordre CoW introuvable", "CoW order not found"),
    ("identifiant d'ordre CoW inattendu ({})", "unexpected CoW order ID ({})"),
    // THORChain, Maya, MoonPay Trade
    ("devis THORChain sans adresse de routeur", "THORChain quote without a router address"),
    ("devis THORChain sans adresse de routeur (attendu pour un swap EVM)", "THORChain quote without a router address (expected for an EVM swap)"),
    ("adresse de vault THORChain invalide (base58 attendu)", "invalid THORChain vault address (base58 expected)"),
    ("réseau de nom inconnu : {}", "unknown network for a name: {}"),
    ("nom illisible", "unreadable name"),
    ("nom {} illisible chez {}", "unreadable name {} at {}"),
    ("hauteur du réseau illisible", "unreadable network height"),
    ("montant trop grand pour la conversion vers la précision THORChain (1e8)", "amount too large to be converted to THORChain's precision (1e8)"),
    ("montant converti trop grand pour la précision THORChain (1e8)", "converted amount too large for THORChain's precision (1e8)"),
    ("montant de sortie attendu illisible", "unreadable expected output amount"),
    ("memo THORChain sans sortie minimale exploitable (« {} ») — swap refusé", "THORChain memo without a usable minimum output (“{}”) — swap refused"),
    ("memo THORChain inattendu ({} champs au lieu de {}) : {}", "unexpected THORChain memo ({} fields instead of {}): {}"),
    ("le memo THORChain vise un autre actif ({}) que celui demandé ({})", "the THORChain memo targets another asset ({}) than the one requested ({})"),
    ("le memo THORChain enverrait les fonds à une AUTRE adresse ({}) que celle confirmée ({}) — swap refusé", "the THORChain memo would send the funds to ANOTHER address ({}) than the one confirmed ({}) — swap refused"),
    ("sortie minimale du memo THORChain ({}) trop basse par rapport à la sortie attendue ({}) — swap refusé", "minimum output of the THORChain memo ({}) too low compared with the expected output ({}) — swap refused"),
    ("frais d'affiliation du memo THORChain inattendus ({}:{}) — swap refusé", "unexpected affiliate fee in the THORChain memo ({}:{}) — swap refused"),
    ("événement illisible", "unreadable event"),
    // dApps: requests and structured data
    ("données de transaction invalides", "invalid transaction data"),
    ("réseau non pris en charge : {}", "unsupported network: {}"),
    ("méthode non prise en charge sur ce réseau : {}", "method not supported on this network: {}"),
    ("personal_sign : paramètres invalides", "personal_sign: invalid parameters"),
    ("personal_sign : message invalide", "personal_sign: invalid message"),
    ("eth_signTypedData_v4 : paramètres invalides", "eth_signTypedData_v4: invalid parameters"),
    ("eth_sendTransaction : paramètres invalides", "eth_sendTransaction: invalid parameters"),
    ("solana_signMessage : message absent", "solana_signMessage: message missing"),
    ("solana_signMessage : message base58 invalide", "solana_signMessage: invalid base58 message"),
    ("la transaction échouerait si elle était envoyée : {}", "the transaction would fail if it were sent: {}"),
    ("la transaction échouerait (simulation, {}) :\n{}", "the transaction would fail (simulation, {}):\n{}"),
    ("transaction absente (format déprécié non pris en charge)", "transaction missing (deprecated format, not supported)"),
    ("transaction base64 invalide", "invalid base64 transaction"),
    ("message vide", "empty message"),
    ("nombre invalide : « {} »", "invalid number: “{}”"),
    ("nombre non entier ou trop grand pour être représenté exactement (écrire les grands nombres entre guillemets)", "number that is not an integer, or too large to be represented exactly (write large numbers between quotes)"),
    ("nombre supérieur à 2^256", "number above 2^256"),
    ("nombre vide", "empty number"),
    ("entier attendu", "integer expected"),
    ("entier non signé négatif", "negative value for an unsigned integer"),
    ("octets hexadécimaux attendus", "hexadecimal bytes expected"),
    ("octets hexadécimaux « 0x… » attendus", "hexadecimal bytes “0x…” expected"),
    ("octets hexadécimaux invalides", "invalid hexadecimal bytes"),
    ("une adresse EVM fait 20 octets", "an EVM address is 20 bytes long"),
    ("texte attendu", "text expected"),
    ("booléen attendu", "boolean expected"),
    ("données structurées : JSON invalide", "structured data: invalid JSON"),
    ("données structurées sans « types »", "structured data without “types”"),
    ("données structurées sans « primaryType »", "structured data without “primaryType”"),
    ("données structurées sans « domain »", "structured data without “domain”"),
    ("type « {} » mal formé", "malformed type “{}”"),
    ("type « {} » non défini", "undefined type “{}”"),
    ("type inconnu « {} »", "unknown type “{}”"),
    ("champ sans nom dans « {} »", "field without a name in “{}”"),
    ("champ sans type dans « {} »", "field without a type in “{}”"),
    ("champ « {} » absent de « {} »", "field “{}” missing from “{}”"),
    ("tableau attendu pour « {} »", "array expected for “{}”"),
    ("tableau « {} » : {} éléments au lieu de {}", "array “{}”: {} items instead of {}"),
    ("« {} » : {} octets au lieu de {}", "“{}”: {} bytes instead of {}"),
    ("« {} » : valeur hors limites", "“{}”: value out of range"),
    ("« {} » : valeur négative", "“{}”: negative value"),
    // Hardware wallets
    ("écriture des comptes matériels", "cannot write the hardware accounts"),
    ("appareil inconnu : {}", "unknown device: {}"),
    ("compte non Bitcoin", "not a Bitcoin account"),
    ("réseau EVM attendu", "EVM network expected"),
    ("réseau Solana attendu", "Solana network expected"),
    ("réseau Bitcoin attendu", "Bitcoin network expected"),
    ("adresse Solana du compte invalide", "invalid Solana address in the account"),
    ("total des UTXOs invalide", "invalid total of the UTXOs"),
    ("numéro de compte invalide", "invalid account number"),
    ("chemin d'adresse invalide", "invalid address path"),
    ("chemin de dérivation invalide : {}", "invalid derivation path: {}"),
    ("chemin de dérivation invalide (1 à 10 niveaux)", "invalid derivation path (1 to 10 levels)"),
    ("génération d'aléa impossible : {}", "cannot generate random bytes: {}"),
    ("transaction sans entrée", "transaction without inputs"),
    ("transaction vide", "empty transaction"),
    ("la transaction précédente fournie ne correspond pas à l'UTXO {}", "the previous transaction given does not match the UTXO {}"),
    ("l'UTXO {}:{} n'a pas le montant ou l'adresse attendus", "the UTXO {}:{} does not have the expected amount or address"),
    ("sortie de monnaie incohérente avec le compte", "the change output does not match the account"),
    ("transaction précédente mal formée", "malformed previous transaction"),
    ("données tronquées", "truncated data"),
    ("longueur invalide", "invalid length"),
    ("données inattendues en fin de message", "unexpected data at the end of the message"),
    // Ledger
    ("transaction refusée par l'application Bitcoin du Ledger : données incohérentes (0x6a80)", "transaction refused by the Ledger's Bitcoin app: inconsistent data (0x6a80)"),
    ("l'application Bitcoin du Ledger a interrompu l'opération (état inattendu, 0xb007)", "the Ledger's Bitcoin app stopped the operation (unexpected state, 0xb007)"),
    ("l'application Bitcoin du Ledger a refusé le portefeuille (signature ou HMAC invalide, 0xb008)", "the Ledger's Bitcoin app refused the wallet (invalid signature or HMAC, 0xb008)"),
    ("demande vide du Ledger", "empty request from the Ledger"),
    ("le Ledger demande une donnée qui ne lui a pas été engagée", "the Ledger asks for data that was not committed to it"),
    ("le Ledger demande un arbre de Merkle inconnu", "the Ledger asks for an unknown Merkle tree"),
    ("le Ledger demande la suite d'une réponse terminée", "the Ledger asks for the rest of an answer that is over"),
    ("commande inattendue du Ledger (0x{})", "unexpected command from the Ledger (0x{})"),
    ("empreinte maîtresse du Ledger mal formée", "malformed master fingerprint from the Ledger"),
    ("clé publique étendue du Ledger mal formée", "malformed extended public key from the Ledger"),
    ("clé publique étendue du Ledger illisible", "unreadable extended public key from the Ledger"),
    ("clé publique étendue du Ledger invalide", "invalid extended public key from the Ledger"),
    ("clé publique étendue du Ledger inattendue (niveau de dérivation)", "unexpected extended public key from the Ledger (derivation level)"),
    ("adresse du Ledger mal formée", "malformed address from the Ledger"),
    ("signature du Ledger pour une entrée inexistante", "signature from the Ledger for an input that does not exist"),
    ("signature du Ledger vide", "empty signature from the Ledger"),
    ("signature du Ledger mal formée", "malformed signature from the Ledger"),
    ("signature du Ledger non canonique", "non-canonical signature from the Ledger"),
    ("type de signature inattendu du Ledger", "unexpected signature type from the Ledger"),
    ("le Ledger a signé l'entrée {} avec une autre clé que celle attendue", "the Ledger signed input {} with another key than the one expected"),
    ("le Ledger a signé deux fois l'entrée {}", "the Ledger signed input {} twice"),
    ("demande de préimage non prise en charge", "unsupported preimage request"),
    ("demande de preuve de Merkle incohérente", "inconsistent request for a Merkle proof"),
    ("demande de preuve de Merkle avant la fin de la précédente", "request for a Merkle proof before the end of the previous one"),
    ("file de réponse incohérente", "inconsistent answer queue"),
    ("échange avec le Ledger anormalement long : abandon", "exchange with the Ledger abnormally long: stopped"),
    ("réponse Ledger vide", "empty answer from the Ledger"),
    ("réponse Ledger tronquée", "truncated answer from the Ledger"),
    ("réponse du Ledger trop courte", "answer from the Ledger too short"),
    ("réponse de signature Ledger inattendue", "unexpected answer from the Ledger to a signing request"),
    ("adresse Ledger illisible", "unreadable address from the Ledger"),
    ("clé publique Ledger mal formée", "malformed public key from the Ledger"),
    ("valeur v inattendue renvoyée par le Ledger", "unexpected v value from the Ledger"),
    ("signature de l'appareil invalide", "invalid signature from the device"),
    ("signature de l'appareil non recouvrable", "the public key cannot be recovered from the signature of the device"),
    ("parité de signature invalide", "invalid signature parity"),
    ("la signature du Ledger ne correspond pas au compte attendu — refusée", "the signature of the Ledger does not match the expected account — refused"),
    ("type EIP-712 mal formé : {}", "malformed EIP-712 type: {}"),
    ("type EIP-712 inconnu : {}", "unknown EIP-712 type: {}"),
    ("taille de tableau EIP-712 non gérée : {}", "unsupported EIP-712 array size: {}"),
    ("tableau EIP-712 de plus de 255 éléments non pris en charge par le Ledger", "the Ledger does not support EIP-712 arrays of more than 255 items"),
    ("valeur EIP-712 trop longue", "EIP-712 value too long"),
    ("données EIP-712 trop imbriquées", "EIP-712 data nested too deeply"),
    ("octets attendus pour « {} »", "bytes expected for “{}”"),
    ("« {} » : longueur incorrecte", "“{}”: wrong length"),
    ("émulateur Ledger injoignable ({})", "Ledger emulator unreachable ({})"),
    ("paquet USB Ledger trop court", "Ledger USB packet too short"),
    ("paquet USB Ledger d'un autre canal", "Ledger USB packet from another channel"),
    ("paquet USB Ledger d'un type inattendu", "Ledger USB packet of an unexpected type"),
    ("paquet USB Ledger hors séquence", "Ledger USB packet out of sequence"),
    ("opération refusée sur le Ledger (0x6982)", "operation refused on the Ledger (0x6982)"),
    ("le Ledger exige l'option « signature à l'aveugle » (Blind signing) dans l'application Solana pour cette transaction (0x6808)", "the Ledger requires the “Blind signing” option of its Solana app for this transaction (0x6808)"),
    ("commande Solana vide", "empty Solana command"),
    ("clé publique Solana du Ledger mal formée", "malformed Solana public key from the Ledger"),
    ("signature Solana du Ledger mal formée", "malformed Solana signature from the Ledger"),
    ("clé publique Solana invalide", "invalid Solana public key"),
    // Trezor
    ("clé publique étendue du Trezor absente", "extended public key missing from the answer of the Trezor"),
    ("empreinte maîtresse du Trezor absente (firmware trop ancien ?)", "master fingerprint missing from the answer of the Trezor (firmware too old?)"),
    ("adresse Bitcoin du Trezor absente", "Bitcoin address missing from the answer of the Trezor"),
    ("adresse Ethereum du Trezor absente", "Ethereum address missing from the answer of the Trezor"),
    ("adresse Ethereum du Trezor mal formée", "malformed Ethereum address from the Trezor"),
    ("adresse Solana du Trezor absente", "Solana address missing from the answer of the Trezor"),
    ("adresse Solana du Trezor mal formée", "malformed Solana address from the Trezor"),
    ("le Trezor demande une entrée inexistante", "the Trezor asks for an input that does not exist"),
    ("le Trezor demande une sortie inexistante", "the Trezor asks for an output that does not exist"),
    ("le Trezor demande une transaction inconnue", "the Trezor asks for an unknown transaction"),
    ("le Trezor demande des données inexistantes", "the Trezor asks for data that does not exist"),
    ("empreinte de transaction invalide demandée par le Trezor", "the Trezor asks for an invalid transaction hash"),
    ("demande inattendue du Trezor (type {})", "unexpected request from the Trezor (type {})"),
    ("réponse inattendue du Trezor (message {})", "unexpected answer from the Trezor (message {})"),
    ("réponse du Trezor anormalement longue", "abnormally long answer from the Trezor"),
    ("signature du Trezor pour une entrée inexistante", "signature from the Trezor for an input that does not exist"),
    ("signature du Trezor mal formée", "malformed signature from the Trezor"),
    ("signature du Trezor non canonique", "non-canonical signature from the Trezor"),
    ("le Trezor a signé deux fois l'entrée {}", "the Trezor signed input {} twice"),
    ("signature Ethereum du Trezor absente", "Ethereum signature missing from the answer of the Trezor"),
    ("signature Ethereum du Trezor mal formée", "malformed Ethereum signature from the Trezor"),
    ("signature Solana du Trezor mal formée", "malformed Solana signature from the Trezor"),
    ("valeur v inattendue renvoyée par le Trezor", "unexpected v value from the Trezor"),
    ("paquet USB Trezor incomplet", "incomplete Trezor USB packet"),
    ("paquet Trezor inattendu", "unexpected Trezor packet"),
    ("écriture USB vers le Trezor incomplète", "incomplete USB write to the Trezor"),
    ("émulateur Trezor injoignable ({})", "Trezor emulator unreachable ({})"),
    ("message Trezor tronqué", "truncated Trezor message"),
    ("entier protobuf trop long", "protobuf integer too long"),
    ("numéro de champ protobuf invalide", "invalid protobuf field number"),
    ("longueur protobuf invalide", "invalid protobuf length"),
    ("type de champ protobuf non pris en charge ({})", "unsupported protobuf field type ({})"),
    // WalletConnect
    ("dérivation HKDF impossible", "HKDF derivation failed"),
    ("clé ChaCha20-Poly1305 invalide", "invalid ChaCha20-Poly1305 key"),
    ("chiffrement ChaCha20-Poly1305 impossible", "ChaCha20-Poly1305 encryption failed"),
    ("enveloppe WalletConnect : base64 invalide", "WalletConnect envelope: invalid base64"),
    ("enveloppe WalletConnect vide", "empty WalletConnect envelope"),
    ("enveloppe WalletConnect tronquée", "truncated WalletConnect envelope"),
    ("type d'enveloppe WalletConnect non pris en charge : {}", "unsupported type of WalletConnect envelope: {}"),
    ("enveloppe WalletConnect indéchiffrable (mauvaise clé ou message altéré)", "the WalletConnect envelope cannot be decrypted (wrong key or altered message)"),
    ("message WalletConnect non UTF-8", "WalletConnect message is not UTF-8"),
    ("clé publique du pair invalide (point de petit ordre)", "invalid public key of the peer (small-order point)"),
    ("clé WalletConnect enregistrée illisible", "unreadable WalletConnect key on this computer"),
    ("canal WalletConnect inconnu", "unknown WalletConnect channel"),
    ("connexion impossible : {}", "cannot connect: {}"),
    ("écriture de l'état WalletConnect", "cannot write the WalletConnect state"),
    ("démarrage du fil WalletConnect impossible", "cannot start the WalletConnect thread"),
    ("relais WalletConnect injoignable (DNS)", "WalletConnect relay unreachable (DNS)"),
    ("relais WalletConnect injoignable", "WalletConnect relay unreachable"),
    ("le relais WalletConnect refuse le Project ID (HTTP {}) : vérifiez-le sur dashboard.reown.com", "the WalletConnect relay refuses the Project ID (HTTP {}): check it on dashboard.reown.com"),
    ("le relais WalletConnect a refusé la connexion (HTTP {})", "the WalletConnect relay refused the connection (HTTP {})"),
    ("connexion au relais WalletConnect impossible : {}", "cannot connect to the WalletConnect relay: {}"),
    ("lien WalletConnect : expiration illisible", "WalletConnect link: unreadable expiry"),
    // Quotes and refusals: the name of the service is a value
    ("devis {} refusé : {}", "{} quote refused: {}"),
    ("devis CoW refusé : {} {}", "CoW quote refused: {} {}"),
    ("ordre CoW refusé : {}", "CoW order refused: {}"),
    ("échange non disponible entre ces deux cryptos", "swap not available between these two cryptos"),
    ("envoi de swap non pris en charge pour cet actif : {}", "swap transfer not supported for this asset: {}"),
    ("devis {} sans adresse de vault", "{} quote without a vault address"),
    ("devis {} sans memo", "{} quote without a memo"),
    ("devis {} sans montant de sortie attendu", "{} quote without an expected output amount"),
    ("requête de devis {} impossible", "could not ask {} for a quote"),
    ("réponse de devis {} illisible", "unreadable {} quote"),
    ("échange {} non disponible pour cette crypto sur ce réseau", "{} swap not available for this crypto on this network"),
    ("l'adresse de dépôt {} a changé pendant la confirmation — relancez l'échange pour voir la nouvelle", "the {} deposit address changed during the confirmation — start the swap again to see the new one"),
    ("état des réseaux {} illisible", "unreadable {} network status"),
    ("nœud {} injoignable", "{} node unreachable"),
    ("réponse {} illisible", "unreadable {} answer"),
    ("réponse du nœud {} illisible", "unreadable answer from the {} node"),
    ("hauteur {} illisible", "unreadable {} height"),
    ("solde {} illisible", "unreadable {} balance"),
    ("compte {} illisible", "unreadable {} account"),
    ("constante {} absente chez {}", "constant {} missing at {}"),
    ("réponse de diffusion {} inattendue : {}", "unexpected {} broadcast answer: {}"),
    ("réponse de diffusion {} sans identifiant", "{} broadcast answer without an ID"),
    ("transaction refusée par {} : {}", "transaction refused by {}: {}"),
    ("transaction Stellar refusée : {}", "Stellar transaction refused: {}"),
    ("transaction Tron refusée : {}", "Tron transaction refused: {}"),
    ("index NEAR : réponse {}", "NEAR index: response {}"),
    ("nœud Tron : {}", "Tron node: {}"),
    ("nœud Tron : réponse {}", "Tron node: response {}"),
    ("transaction XRP refusée : {}", "XRP transaction refused: {}"),
    ("le paiement XRP échoue pour l'instant ({}), mais il peut encore passer — vérifiez l'historique avant de renvoyer (identifiant {})", "the XRP payment is failing for now ({}), but it can still go through — check the history before sending again (ID {})"),
    ("SwapKit a refusé la demande : {}", "SwapKit refused the request: {}"),
    ("erreur inconnue", "unknown error"),
    ("raison inconnue", "unknown reason"),
    ("réponse inattendue", "unexpected answer"),
    // What the service that runs the swap does not confirm
    ("NEAR Intents ne confirme pas {} — échange refusé", "NEAR Intents does not confirm {} — swap refused"),
    ("Chainflip ne confirme pas {} — échange refusé", "Chainflip does not confirm {} — swap refused"),
    ("un dépôt en attente", "a pending deposit"),
    ("un dépôt simple, sans memo", "a plain deposit, without a memo"),
    ("l'adresse de dépôt", "the deposit address"),
    ("les cryptos de l'échange", "the cryptos of the swap"),
    ("le montant", "the amount"),
    ("le type de dépôt", "the deposit type"),
    ("votre adresse d'arrivée", "your destination address"),
    ("votre adresse de remboursement", "your refund address"),
    ("le minimum de réception", "the minimum received"),
    ("le minimum de réception annoncé", "the announced minimum received"),
    ("l'échéance", "the deadline"),
    ("l'échéance du canal", "the deadline"),
    ("une échéance assez lointaine", "a deadline far enough away"),
    ("des commissions raisonnables", "reasonable fees"),
    ("ces cryptos", "these cryptos"),
    ("un canal en attente de dépôt", "a channel waiting for a deposit"),
    ("le canal", "the channel"),
    ("le prix minimum", "the minimum price"),
    ("un canal encore ouvert", "an open channel"),
    // Quotes for something else than what was asked
    ("devis CoW d'un autre type d'ordre", "CoW quote for another type of order"),
    ("devis CoW pour un autre destinataire", "CoW quote for another recipient"),
    ("devis CoW pour un autre jeton acheté", "CoW quote that buys another token"),
    ("devis CoW pour un autre jeton vendu", "CoW quote that sells another token"),
    ("devis LI.FI non Bitcoin", "LI.FI quote not for Bitcoin"),
    ("devis LI.FI pour d'autres réseaux", "LI.FI quote for other networks"),
    ("devis LI.FI pour un autre destinataire", "LI.FI quote for another recipient"),
    ("devis LI.FI pour un autre expéditeur", "LI.FI quote for another sender"),
    ("devis LI.FI pour un autre intégrateur", "LI.FI quote for another integrator"),
    ("devis LI.FI pour un autre jeton envoyé", "LI.FI quote that sends another token"),
    ("devis LI.FI pour un autre jeton reçu", "LI.FI quote that delivers another token"),
    ("devis LI.FI pour un autre montant", "LI.FI quote for another amount"),
    ("devis LI.FI vers un autre contrat que celui de LI.FI — refusé", "LI.FI quote towards another contract than LI.FI's — refused"),
    ("autorisation LI.FI demandée pour un autre contrat — refusé", "LI.FI approval requested for another contract — refused"),
    ("memo THORChain qui n'est pas un swap : {}", "THORChain memo that is not a swap: {}"),
    ("memo THORChain trop long pour une sortie OP_RETURN standard ({} octets)", "THORChain memo too long for a standard OP_RETURN output ({} bytes)"),
    ("memo Zcash trop long ({} octets)", "Zcash memo too long ({} bytes)"),
    // Funds and fees
    ("ZEC insuffisants : {} disponibles, {} demandés + frais du réseau", "insufficient ZEC: {} available, {} requested + network fee"),
    ("ZEC insuffisants : {} disponibles, {} nécessaires (frais compris)", "insufficient ZEC: {} available, {} needed (fee included)"),
    ("{} insuffisants : {} disponibles, {} demandés", "not enough {}: {} available, {} requested"),
    ("{} insuffisants pour couvrir les frais du réseau ({} {})", "not enough {} to cover the network fee ({} {})"),
    ("{} insuffisant pour les frais du réseau : {} disponibles, jusqu'à {} nécessaires", "not enough {} for the network fee: {} available, up to {} needed"),
    ("fonds {} insuffisants : {} disponibles, {} requis", "insufficient {} funds: {} available, {} required"),
    ("fonds {} insuffisants : {} disponibles (unité 10^-{} {}), {} requis", "insufficient {} funds: {} available (unit 10^-{} {}), {} required"),
    ("Fonds insuffisants : {} lamports disponibles, {} + ~{} de frais requis", "insufficient funds: {} lamports available, {} + ~{} in fees required"),
    ("SOL insuffisant pour cette opération : il manque environ {} lamports ({} disponibles, {} requis à cette étape)", "insufficient SOL for this operation: about {} lamports missing ({} available, {} required at this step)"),
    ("il faut au moins {} SOL sur votre adresse pour les frais", "you need at least {} SOL on your address for the fee"),
    ("aucun compte {} trouvé pour cette adresse (solde 0)", "no {} account found for this address (balance 0)"),
    ("frais Cardano anormalement élevés ({} ADA) — refusé", "abnormally high Cardano fee ({} ADA) — refused"),
    ("gas estimé anormalement élevé ({}, maximum {}) — refusé", "abnormally high estimated gas ({}, maximum {}) — refused"),
    ("gas estimé anormalement élevé pour l'autorisation ({}, maximum {}) — échange refusé", "abnormally high estimated gas for the approval ({}, maximum {}) — swap refused"),
    ("gas estimé anormalement élevé pour l'ordre EthFlow ({}, maximum {}) — échange refusé", "abnormally high estimated gas for the EthFlow order ({}, maximum {}) — swap refused"),
    ("gas estimé anormalement élevé pour l'échange LI.FI ({}, maximum {}) — échange refusé", "abnormally high estimated gas for the LI.FI swap ({}, maximum {}) — swap refused"),
    ("gas estimé anormalement élevé pour un dépôt THORChain ({}, maximum {}) — swap refusé", "abnormally high estimated gas for a THORChain deposit ({}, maximum {}) — swap refused"),
    ("la transaction vous rendrait {} unité(s) de jeton, moins que le minimum annoncé ({}) — refus de signer", "the transaction would give you {} token unit(s), less than the announced minimum ({}) — refusing to sign"),
    // Addresses, networks, nodes
    ("adresse invalide", "invalid address"),
    ("adresse Solana invalide", "invalid Solana address"),
    ("adresse non-{} (préfixe '{}' attendu, trouvé '{}')", "non-{} address (prefix '{}' expected, found '{}')"),
    ("adresse Bitcoin d'une version SegWit future (v{}) — refusée", "Bitcoin address of a future SegWit version (v{}) — refused"),
    ("adresse Bitcoin du réseau principal attendue (bc1…)", "Bitcoin mainnet address expected (bc1…)"),
    ("jeton Solana hors du réseau principal : {}", "Solana token outside the main network: {}"),
    ("appel RPC {} impossible", "RPC call {} failed"),
    ("réponse RPC {} illisible", "unreadable RPC response {}"),
    ("réponse {} non hexadécimale : {}", "{} response is not hexadecimal: {}"),
    ("le nœud RPC répond pour le réseau {}, pas {} — envoi refusé", "the RPC node answers for network {}, not {} — transfer refused"),
    ("le serveur Zcash répond pour un autre réseau ({})", "the Zcash server answers for another network ({})"),
    ("transaction Zcash invalide", "invalid Zcash transaction"),
    ("réponse esplora {} illisible", "unreadable esplora {} response"),
    ("transaction {} introuvable sur esplora", "transaction {} not found on esplora"),
    ("réponse Alchemy : reçu d'une autre transaction", "Alchemy answer: receipt of another transaction"),
    ("réseau EVM inconnu", "unknown EVM network"),
    ("signature Stacks impossible", "Stacks signature impossible"),
    ("index {} hors de la table {}", "index {} outside the table {}"),
    ("table de correspondance {} introuvable on-chain", "address lookup table {} not found on-chain"),
    ("le compte {} n'est pas une table de correspondance d'adresses — refus de signer", "the account {} is not an address lookup table — refusing to sign"),
    // Networks added by the user
    ("RPC injoignable ou invalide : {}", "RPC unreachable or invalid: {}"),
    ("adresse du RPC : {}", "RPC address: {}"),
    ("adresse de l'explorateur : {}", "explorer address: {}"),
    ("https://… attendu", "https://… expected"),
    ("hôte manquant", "missing host"),
    ("identifiants dans l'adresse refusés", "credentials in the address refused"),
    ("« # » refusé", "« # » refused"),
    ("« ? » refusé", "« ? » refused"),
    ("https:// obligatoire (http:// seulement pour un nœud local)", "https:// required (http:// only for a local node)"),
    ("{} réseaux ajoutés au plus", "{} added networks at most"),
    ("ce réseau est déjà dans l'app ({}, identifiant de chaîne {})", "this network is already in the app ({}, chain ID {})"),
    ("ce RPC répond pour un autre réseau (identifiant de chaîne {} au lieu de {})", "this RPC answers for another network (chain ID {} instead of {})"),
    // Sites and hardware wallets
    ("la signature demandée vise le réseau {}, pas celui de la connexion ({}) — refusé", "the requested signature is for network {}, not the one of the connection ({}) — refused"),
    ("type principal « {} » non défini", "primary type \"{}\" not defined"),
    ("lien WalletConnect version {} : seule la version 2 est prise en charge", "WalletConnect link version {}: only version 2 is supported"),
    ("réseau exigé non pris en charge : {}", "required network not supported: {}"),
    ("méthode exigée non prise en charge : {}", "required method not supported: {}"),
    ("événement exigé non pris en charge : {}", "required event not supported: {}"),
    ("aucun réseau demandé n'est pris en charge (réseaux EVM de l'app, Solana)", "none of the requested networks is supported (the app's EVM networks, Solana)"),
    ("relais : échec de {} ({})", "relay: {} failed ({})"),
    ("ce {} ne correspond pas au compte « {} » (autre appareil ou autre phrase de récupération)", "this {} does not match the account \"{}\" (another device or another recovery phrase)"),
    ("commande Ledger trop longue ({} octets)", "Ledger command too long ({} bytes)"),
    ("ce n'est pas une PSBT (en-tête attendu « psbt\\xff »)", "this is not a PSBT (expected header \"psbt\\xff\")"),
    // Files and keys
    ("fichier {} illisible pour l'instant, rien n'a été changé — réessayez", "file {} cannot be read for now, nothing was changed — try again"),
    ("fichier {} abîmé et impossible à mettre de côté", "file {} is damaged and could not be set aside"),
    ("lecture de {}", "reading {}"),
    ("suppression de {} impossible", "could not remove {}"),
    ("lecture de la clé publique {}", "reading the public key {}"),
    ("matérialisation temporaire de la clé privée de l'appareil impossible : {}", "could not write the device's private key to a temporary file: {}"),
    ("échec du déchiffrement de la part de sauvegarde n°{}", "could not decrypt backup share {}"),
    ("trop de tentatives biométriques incorrectes récentes ; réessayez dans {} seconde(s)", "too many recent incorrect biometric attempts; try again in {} second(s)"),
    // Of the app itself
    ("opération interrompue : {}", "operation interrupted: {}"),
    ("Envoi annulé (confirmation refusée).", "Transfer cancelled (confirmation refused)."),
    ("crypto inconnue : {}", "unknown crypto: {}"),
    ("opération inconnue : {}", "unknown operation: {}"),
    ("période inconnue : {}", "unknown period: {}"),
];

/// The English version of `message`. Its values go through `value`, since one of them may
/// be another message.
pub fn version_of(message: &str, value: impl Fn(&str) -> String) -> Option<String> {
    let (_, english, values) = MESSAGES
        .iter()
        .filter_map(|(french, english)| Some((french.len(), english, values(message, french)?)))
        // The most precise one, if several fit.
        .max_by_key(|(length, _, _)| *length)?;
    let mut values = values.into_iter();
    let mut text = String::new();
    for (index, part) in english.split("{}").enumerate() {
        if index > 0 {
            text += &value(values.next()?);
        }
        text += part;
    }
    Some(text)
}

/// What stands for each `{}` of `pattern` in `message`, if the message has that form.
fn values<'a>(message: &'a str, pattern: &str) -> Option<Vec<&'a str>> {
    let mut parts = pattern.split("{}");
    let mut rest = message.strip_prefix(parts.next()?)?;
    let mut values = Vec::new();
    let mut parts = parts.peekable();
    while let Some(part) = parts.next() {
        // The last part ends the message; another one is taken where it comes first.
        let at = if parts.peek().is_none() {
            rest.strip_suffix(part)?.len()
        } else {
            rest.find(part)?
        };
        values.push(&rest[..at]);
        rest = &rest[at + part.len()..];
    }
    rest.is_empty().then_some(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    #[test]
    fn values_keep_their_place() {
        let english = |message: &str| version_of(message, |value| format!("[{value}]"));
        assert_eq!(
            english("le memo THORChain vise un autre actif (A.A) que celui demandé (B.B)")
                .as_deref(),
            Some("the THORChain memo targets another asset ([A.A]) than the one requested ([B.B])")
        );
        assert_eq!(
            english("transaction Bitcoin illisible").as_deref(),
            Some("unreadable Bitcoin transaction")
        );
        // Part of a message, or a message followed by something else, is not that message.
        assert_eq!(english("transaction Bitcoin illisible : x"), None);
        assert_eq!(english("une transaction Bitcoin illisible"), None);
        // The longest text that fits.
        assert_eq!(
            english("réponse Alchemy illisible (404)").as_deref(),
            Some("unreadable Alchemy answer ([404])")
        );
    }

    #[test]
    fn a_message_inside_another_one_is_translated_too() {
        assert_eq!(
            crate::to_english(
                "la transaction échouerait si elle était envoyée : nœud injoignable (DNS)"
            )
            .as_deref(),
            Some("the transaction would fail if it were sent: node unreachable (DNS)")
        );
        // Followed by a sentence of its own.
        assert_eq!(
            crate::to_english(
                "envoi Zcash protégé impossible (x). Les 0.5 ZEC encore dans l'ancien pool Orchard ne peuvent pas aller vers un compte FROST de ce portefeuille (règle ZIP 326)"
            )
            .as_deref(),
            Some("shielded Zcash transfer impossible (x). The 0.5 ZEC still in the old Orchard pool cannot go to a FROST account of this wallet (ZIP 326)")
        );
        // With its causes, as `{:#}` writes them.
        assert_eq!(
            crate::to_english(
                "RPC injoignable ou invalide : appel RPC eth_chainId impossible: timed out"
            )
            .as_deref(),
            Some("RPC unreachable or invalid: RPC call eth_chainId failed: timed out")
        );
        assert_eq!(crate::to_english("error sending request: timed out"), None);
    }

    /// A Rust file's arguments, from just after an opening parenthesis: the texts between
    /// its commas, up to the matching parenthesis.
    fn arguments(code: &str) -> Vec<&str> {
        let bytes = code.as_bytes();
        let (mut depth, mut start, mut at) = (0, 0, 0);
        let mut found = Vec::new();
        while at < bytes.len() {
            match bytes[at] {
                b'"' => {
                    at += 1;
                    while bytes[at] != b'"' {
                        at += if bytes[at] == b'\\' { 2 } else { 1 };
                    }
                }
                // A character, not a lifetime.
                b'\'' if bytes[at + 1] == b'\\' => at += 3,
                b'\'' if bytes[at + 2] == b'\'' => at += 2,
                b'/' if bytes[at + 1] == b'/' => {
                    at += code[at..].find('\n').unwrap_or(0);
                }
                b'(' | b'[' | b'{' => depth += 1,
                b')' if depth == 0 => {
                    found.push(code[start..at].trim());
                    return found;
                }
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    found.push(code[start..at].trim());
                    start = at + 1;
                }
                _ => {}
            }
            at += 1;
        }
        found
    }

    /// The first string literal of `code`, as the program shows it.
    fn literal(code: &str) -> Option<String> {
        let mut text = String::new();
        let mut chars = code[code.find('"')? + 1..].chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '"' => return Some(text),
                '\\' => match chars.next()? {
                    'n' => text.push('\n'),
                    '\n' => while chars.next_if(|c| c.is_whitespace()).is_some() {},
                    other => text.push(other),
                },
                c => text.push(c),
            }
        }
        None
    }

    /// Files of the core that only hold tests.
    const TESTS: [&str; 2] = ["robustness_tests.rs", "swap_matrix.rs"];

    /// The code of every Rust file of `dir`, without its tests.
    fn rust_files(dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs")
                && !TESTS.iter().any(|name| path.ends_with(name))
            {
                let source = std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("\r\n", "\n");
                // The tests come last in every file.
                let code = source.split("\n#[cfg(test)]\nmod ").next().unwrap();
                let code = code
                    .split("\n#[cfg(test)]\npub(crate) mod ")
                    .next()
                    .unwrap();
                found.push(code.to_string());
            }
        }
    }

    /// The messages the core can answer with, and those the app adds: what `bail!`,
    /// `anyhow!`, `context`... are given, constants included.
    fn messages() -> BTreeSet<String> {
        const CORE: &[(&str, usize)] = &[
            ("bail!(", 0),
            ("anyhow!(", 0),
            ("ensure!(", 1),
            (".context(", 0),
            (".with_context(", 0),
            ("Err(", 0),
            ("Unavailable(", 0),
            ("error: Some(", 0),
            // The errors that are a type of their own.
            ("write!(f, ", 0),
            // What stands for a reason the service did not give.
            ("unwrap_or(", 0),
            // What a message holds: what a swap service does not confirm, and why the
            // system credential store did not answer.
            ("refused(", 0),
            ("Err(e) => format!(", 0),
        ];
        const APP: &[(&str, usize)] = &[("translate_error(", 0), ("grace_period(", 1)];
        let mut messages = BTreeSet::new();
        for (dir, calls) in [("../../core/src", CORE), ("src", APP)] {
            let mut files = Vec::new();
            rust_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join(dir), &mut files);
            let mut constants = BTreeMap::new();
            for code in &files {
                for part in code.split("const ").skip(1) {
                    if let Some((name, value)) = part.split_once(": &str =") {
                        if value.trim_start().starts_with('"') {
                            constants.insert(name.to_string(), literal(value).unwrap());
                        }
                    }
                }
            }
            for code in &files {
                for (call, place) in calls {
                    for (at, _) in code.match_indices(call) {
                        let arguments = arguments(&code[at + call.len()..]);
                        let Some(message) = arguments.get(*place) else {
                            continue;
                        };
                        let name = message.rsplit("::").next().unwrap();
                        let written = ["\"", "format!(", "&format!("];
                        if *call == ".with_context("
                            || written.iter().any(|start| message.starts_with(start))
                        {
                            messages.extend(literal(message).map(|mut text| {
                                for (name, value) in &constants {
                                    text = text.replace(&format!("{{{name}}}"), value);
                                }
                                text
                            }));
                        } else if let Some(text) = constants.get(name) {
                            messages.insert(text.clone());
                        }
                    }
                }
                // What a `match` chooses; the app writes its own texts in both languages.
                if dir == "../../core/src" {
                    for (at, arrow) in code.match_indices("=> \"") {
                        messages.extend(literal(&code[at + arrow.len() - 1..]));
                    }
                }
            }
        }
        // The names of fields and methods are left as they are, in any language.
        messages.retain(|message| message.contains([' ', '\'']));
        messages
    }

    /// `message` with `value` in place of each `{…}`.
    fn with_values(message: &str, value: &str) -> String {
        let mut text = String::new();
        let mut rest = message;
        while let Some((before, after)) = rest.split_once('{') {
            text += before;
            text += value;
            rest = after.split_once('}').map_or("", |(_, rest)| rest);
        }
        text + rest
    }

    /// Messages that only mean something with the values they are given: one of each as
    /// it is shown.
    const SHOWN: &[(&str, &str)] = &[
        (
            "{context} : {err} (code {:#010x})",
            "suppression de la clé TPM : 7 (code 0x80090016)",
        ),
        (
            "{failed} ({detail})",
            "transfert du compte FROST impossible (7)",
        ),
        (
            "{failed} ({e})",
            "transfert de l'ancien compte impossible (7)",
        ),
        (
            "{message} (0x{sw:04x})",
            "opération refusée sur le Ledger (0x6985)",
        ),
        (
            "requête de {what} Jupiter impossible",
            "requête de devis Jupiter impossible",
        ),
        (
            "réponse de {what} Jupiter illisible",
            "réponse de swap Jupiter illisible",
        ),
        (
            "réponse de {what} Jupiter incomplète",
            "réponse de devis Jupiter incomplète",
        ),
        ("{what} Jupiter refusé : {error}", "swap Jupiter refusé : 7"),
        (
            "{what} Jupiter refusé : {message}",
            "devis Jupiter refusé : 7",
        ),
        (
            "devis MoonPay Trade illisible ({what})",
            "devis MoonPay Trade illisible (montant vendu)",
        ),
    ];

    /// The English version of `message`, from its own line of a table or a rule of
    /// `translate_dynamic_error`. A line that only happens to fit it does not count.
    fn version(message: &str) -> Option<String> {
        if let Some((_, shown)) = SHOWN.iter().find(|(written, _)| *written == message) {
            return crate::to_english(shown);
        }
        let shown = with_values(message, "7");
        let line = with_values(message, "{}");
        let known = MESSAGES.iter().any(|(french, _)| *french == line)
            || crate::EXACT_ERROR_TRANSLATIONS
                .iter()
                .any(|(french, _)| *french == shown)
            || crate::translate_dynamic_error(&shown).is_some();
        known.then(|| crate::to_english(&shown)).flatten()
    }

    fn has_french(text: &str) -> bool {
        const WORDS: [&str; 31] = [
            "le",
            "la",
            "les",
            "un",
            "une",
            "des",
            "du",
            "de",
            "et",
            "ou",
            "pour",
            "dans",
            "sur",
            "sous",
            "avec",
            "par",
            "est",
            "sont",
            "pas",
            "ce",
            "cette",
            "votre",
            "aucun",
            "aucune",
            "disponibles",
            "requis",
            "frais",
            "envoi",
            "erreur",
            "inconnu",
            "inconnue",
        ];
        text.contains(['é', 'è', 'ê', 'à', 'ù', 'ç', 'ô', 'î', 'ï', 'œ'])
            || text
                .to_lowercase()
                .split(|c: char| !c.is_alphabetic())
                .any(|word| WORDS.contains(&word))
    }

    #[test]
    fn every_message_has_an_english_version() {
        let messages = messages();
        assert!(messages.len() > 1_000, "{} messages found", messages.len());
        let wrong: Vec<_> = messages
            .iter()
            .filter_map(|message| match version(message) {
                // Those the core writes in English already.
                None if !has_french(message) && !message.contains(" : ") => None,
                Some(english) if !has_french(&english) => None,
                other => Some((message, other)),
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "{} messages without a good English version:\n{wrong:#?}",
            wrong.len()
        );
    }

    /// A message that sends the user to the history is about a payment that left, or may have:
    /// the page finds its transaction there (`MAYBE_SENT` in main.js), and keeps it in view.
    #[test]
    fn the_page_knows_a_payment_that_may_have_left() {
        let page = include_str!("../../src/main.js").replace("\r\n", "\n");
        let forms = page.split_once("const MAYBE_SENT = [\n").unwrap().1;
        // Each one as the text it finds, for a transaction named "7".
        let forms: Vec<_> = forms
            .split_once("];")
            .unwrap()
            .0
            .lines()
            .map(|line| line.trim().trim_matches(['/', '$', ',']))
            .map(|form| form.replace(r"(\S+)", "7").replace('\\', ""))
            .collect();
        let known = |message: &str| forms.iter().any(|form| message.contains(form));
        // Listed at once: by the wallet itself, or because it did leave.
        let others = [
            "diffusion Monero incertaine ({e}) : ",
            "la transaction est partie, mais la demande du site a expiré",
        ];
        let mut seen = 0;
        for message in messages() {
            if !message.contains("vérifiez l'historique")
                || others.iter().any(|other| message.starts_with(other))
            {
                continue;
            }
            seen += 1;
            let french = with_values(&message, "7");
            let english = version(&message).unwrap();
            assert!(known(&french), "{french}");
            assert!(known(&english), "{english}");
        }
        assert_eq!(seen, 6);
        // An approval is no payment.
        for message in messages() {
            if message.contains("autorisation") {
                assert!(!known(&with_values(&message, "7")), "{message}");
            }
        }
    }

    #[test]
    fn no_line_is_written_twice_or_for_nothing() {
        let messages: BTreeSet<String> = messages()
            .iter()
            .map(|message| with_values(message, "{}"))
            .collect();
        let mut seen = BTreeSet::new();
        for (french, english) in MESSAGES {
            assert!(seen.insert(french), "twice: {french}");
            assert_eq!(
                french.matches("{}").count(),
                english.matches("{}").count(),
                "{french}"
            );
            assert!(
                messages.contains(*french),
                "no longer in the code: {french}"
            );
        }
    }
}
