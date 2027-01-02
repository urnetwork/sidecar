## 2. Trust model and threat model

### 2.1 Purpose and scope

This section sets the adversary model, trust boundaries, server visibility, key custody, the "private from us" statement and metadata list, and invariants I-1..I-20 for every section; §5-§18 own mechanisms, §21 abuse, §22 tests. Owner decision 816 keeps Community's storage on its own devices: 2.4's TB3, 2.8's statement, rows and disclosures and 2.10's rows say what that changes, I-1 and I-2 holding unchanged.

### 2.2 Requirements

| id | requirement | source |
|---|---|---|
| R-TRUST-1 | Storage and the sequencer hold no group secret or key | PLAN.md:221 |
| R-TRUST-2 | Servers see only ciphertext and published small header values, except D-SMTP-19's report and role-mail intake (mx-4; D-TRUST-4) and the support conversation, which a person or their agents choose to send to URnetwork's support and which its feedback service and triage workspace read in full, with the subprocessors `support:urnetwork` names (owner decision 784); "end-to-end encrypted" comes with a malicious-server threat model and the unaudited-cryptography disclosure | sidecar/design/pitch5.html:745, :927-933; owner directive; owner decision 119 |
| R-TRUST-3 | Signed membership stops a breached server from adding a reader | sidecar/design/pitch5.html:745; owner decision 3 |
| R-TRUST-4 | TLS keys stay in the listening sidecar; tlsedge never terminates | sidecar/design/pitch5.html:699; X1 |
| R-TRUST-5 | With a policy, agents reach only granted ranges and exit only through customer exits; sidecar-bound agent tokens last ≤1 h and stay out of agents' environments | sidecar/design/pitch5.html:689; sidecar/FEEDBACK-SYSTEM.md:139; owner decision 120 |
| R-TRUST-6 | Untrusted content cuts egress. New recipients need approval. One switch revokes reach | sidecar/design/improve.md:126-127; sidecar/design/pitch5.html:729 |
| R-TRUST-7 | Admins see actions, not transcripts; session contents open only when shared, while in a team network a run's who, what and where reach teammates by default; authors see admin reads | sidecar/design/pitch5.html:640; owner decisions 126, 170 |
| R-TRUST-8 | Client tokens never administer networks. Revocation is forward-only | [R:server-identity] §3 item 3; PLAN.md:327 |
| R-TRUST-9 | URnetwork holds none of a Community network's storage, policy or membership graph; the device holding each of its stores is that store's server, and "Server-side defense in depth is lost; Pro and Team keep it", which CO-125 made the compute plans and Team | owner decision 816 |

### 2.3 What exists today

- **Encryption.** connect defaults to Off (connect/transfer_encrypt.go:788), the sdk to Opportunistic (sdk/device_local_provider.go:258), and ControlId traffic is never encrypted (connect/transfer_encrypt.go:3671-3686).
- **AUTHZ1** (§7.3): on non-Embed networks any client token mints a network login through `/auth/code-create`, and same-user processes read the network credential in `.auth_state` (sdk/local_state_auth.go:28-36) and in the extension's `chrome.storage.local` (extension/src/background/index.ts:134).
- **Missing:** members, signed membership, customer keys, a metadata list, and ur.network's DS, CAA and SPF records (dig, 2026-11-03).

### 2.4 Assets and boundaries

Assets: content (files, sessions, mail, burner logins), keys and credentials, authority (config repo, approvals, record), names, metadata, shared reputation, availability.

```text
TB1 device:  sidecar daemon (keys, plaintext), harness and agents as one OS user (owner decision 47);
             an app's VPN component, a network process, with only forwarding's keys and the config's
             contents (owner decision 197; §18.6);
             for a cloud agent (owner decision 49), the sandbox operator (the VM host, its snapshot store
             and its egress proxy), whose VM snapshot holds the keys and whose TLS-terminating proxy would
             see service tokens, is inside the device boundary, like the OS; so is the cloud under a
             cloud indexer, a plain VM the apps' wizard makes in the person's own GCP project or AWS
             account (owner decision 817), whose memory, the indexer's keys for its services among them,
             that cloud sees as any VPS's host does, with the key file on its boot disk (§5.9), its
             store's disk holding only ciphertext;
             web: script running in a decrypting page's origin, Cloudflare's altered page script included,
             is inside the plaintext boundary (EX7); keys and tokens stay in §18.8's key origin, which is
             served direct (owner decision 211);
             the daemon stops tool misuse, not same-user reads; other users and the LAN are outside
TB2 members: trusted for granted content; admins admit alone and change authority under k of n
             (owner decision 110), but add no reader to a member's owner-bound repos without that
             member's consent (owner decision 126); admin vs author key domain (X20); a member whose
             device is designated as a network-scope search indexer sees the queries members' phones
             send it over the team repos it answers, as an owner's indexer sees those over a repo the
             owner shared (owner decisions 175, 178); no device is designated by default (owner
             decision 177)
TB3 servers: behind connect e2e (I-3); untrusted for content and authority; on Community (owner
             decision 816) none holds the network's storage, policy or membership graph, the sockets
             service only listing to its clients which of them listen on evs/store and smtp/25/mx (§9.6;
             answer 23), and none decides which islands pair, the person comparing their pairing number on
             both devices (§7.9's pair row; answer 19); a store's holder, the device running its
             keyless storage service (§11.13.1), is that store's server: untrusted as one, since it can
             withhold, delay or fork the views it serves, which witnesses catch (§6.4), and lose the store,
             while its device stays TB1 for what its own admission reads; where the holder is the network's
             indexer enclave, its store on a persistent data disk in the person's own cloud (owner decision
             817), that cloud's host sees what hosted evs's servers would, object sizes and timing, never
             plaintext, and a rollback of the disk is caught by devices' pins (§7.9's restore row)
TB4 TEE providers (owner decisions 733, 750, 753; DESIGN-COMPUTE.md §2.2): the provider company, whose
             software runs inside its TEEs and whose API, validators and load balancers run outside them;
             the miners, who own and hold the machines; the hardware vendors whose keys root the evidence
             (Intel, AMD, NVIDIA) and the services that publish their collateral; trusted: the vendors'
             roots and, inside a passing TEE, the measured software, for confidentiality of what is sent
             to it; untrusted: everything outside the TEE, the miner above all; providers without a TEE
             read what is sent to them, trusted with it by the person's choice alone (owner decision 750);
             and the person's own cloud, GCP or AWS, for a cloud enclave (owner decision 817): a
             confidential VM, AMD SEV-SNP or Intel TDX, booting URnetwork's published, measured image,
             whose memory the cloud's hypervisor and operators do not see within the TEE's threat model
             at A1, on GCP's TDX, while at AP, on SEV-SNP, the cloud's unmeasured boot chain (GCP's vTPM,
             AWS's boot volume) is trusted, on AWS with whoever holds the account (DESIGN-COMPUTE.md §4.3,
             §11.3),
             the vendor's roots and the published measurement trusted, a member device verifying its
             evidence before admitting it (§7.9), its data disk ciphertext alone
outside:     CAs, CT logs and search, DoH resolvers, IP-listing feeds, mailbox providers, Stripe,
             APNs/FCM, model providers, other tenants (§2.8 ext-*); for compute (DESIGN-COMPUTE.md §2.2)
             also the drand beacon, exchanges and custodians and the Bittensor chain, where URnetwork's
             deposits, hotkeys and spends are public; Brave and Parallel, whose keyless gateways answer
             web searches (owner decision 1498), and Vercel, which hosts Parallel's, each reading the
             queries that it gets, never who asked; Coinbase's
             facilitator and Stripe, which see each search's payment, and Base, where it is public
             (owner decisions 759, 760); the DoH resolver that resolves searched and fetched hosts' names; the
             person's calendar provider (owner decision 756); and each connected service's provider,
             which issues a connection's tokens (owner decisions 768, 769); the last three and the hosts
             of direct calls' providers see an exit's address for sidecar's calls
```

An enclave is inside its member's TB1 like a cloud agent's VM (owner decision 49), and an agents' enclave is, for the initial version, one of its sponsor's devices, holding what their other devices hold (owner decision 775); its host operator, the miner, is outside the boundary unless it breaks the TEE, where a cloud agent's sandbox operator is inside, so a physical attack or a broken TEE there exposes everything the sponsor's devices hold (DESIGN-COMPUTE.md §2.2, §2.6).

### 2.5 Server visibility matrix

| Service (§2.8 rows) | Where encryption ends; what stays sealed |
|---|---|
| connect, tlsedge, certs (connect-*, tls-*, cert-*) | At each sidecar (I-3, X1) |
| smtpedge, mxedge (smtp-*, mx-*) | At the destination MX or the receiver (X6, X7); mx-4 excepted (§2.8's statement) |
| evs, gkm (evs-*, gkm-*) | On readers' devices; names, contents, keys; gkm sees members and wrap recipients as sidecar ids (owner decisions 72, 114, 115, 144, 182) |
| api, sockets, dns (api-*, sock-*, dns-*) | No content passes; policy text and internal names stay sealed (owner decisions 67, 72); DNS records are public |
| A Community store's holder (§7.9's Local stores; no row: it is the person's device, or their indexer enclave in their own cloud, not URnetwork's) | On readers' devices, as at evs and gkm: its keyless storage service holds the store's ciphertext, its log and gkm's id-level values, which an enclave holder's cloud host sees as hosted evs's servers would; URnetwork sees none of them, only clients, names, each holder's `evs/store` listener with its mark and store Genesis hash, relayed ciphertext and the holder's hint requests (api-6, sock-1, connect-4; owner decisions 816, 817) |

### 2.6 Key custody

| Key | Holder | Who can misuse it |
|---|---|---|
| ClientKey, identity and local root keys; tokens, auth codes | Device keychain (§5); device files; a browser's key origin (§18.8) | Holder, same-user agents and a cloud agent's sandbox operator; tokens administer until the P0's stages (§7.4) |
| AdminSet (Owner, Admin, Network and IT admin), approval, presence and recovery keys | Holders' devices (§7, §16); recovery codes offline (owner decision 62) | Holder; authority statements need k signers, target excluded, k = 1 when n ≤ 2 (owner decision 110); a recovery code counts as one of k after a vetoable 72 h (owner decision 127) and admits its member's devices, with an admin cosign when `self_admit` is off, and under a binding the compromise cascade restored only after that vetoable 72 h (owner decision 149; §7.9) |
| Repo and path keys, the socket-name key | Readers' devices and agents', by X-Wing wraps (owner decisions 114, 1598; §10); each member's recovery key by RecoveryWraps (owner decision 62); wraps as ciphertext | Readers; every admitted sidecar, agents included, reads the config's policy, AdminSet, the emails policy names, `K_sock` and share signers' seeds (owner decisions 6, 67; below), and in a team the directory (owner decision 171); removed readers for generations held and path tokens until rotation (evs-11); holders of a Delegation's reader key (its agents, reaped ones and ephemeral ones past their own `not_after` included, and copies of its auth key) until the key drops (§10.5 lists when), and a copy of the whole auth key, which holds the signing seed, admitting fresh agents, each with its own wraps once the key has dropped, until the Delegation ends (§7.9's delegation row); a recovery code's holder with its member's login or the operator's help, for every generation wrapped to it, at once and whatever the window or a veto, until `RecoveryRebind{reason: compromise}` or a cascade void of its binding (§7.9) |
| An app's forwarding key, forwarding reader key and forwarding clients' keys (§5.5, §18.6; owner decision 197) | Its VPN component's own store (§5.9), generated there and never exported | That process, or a compromise of it: forwarding as its sidecar through that sidecar's grants, and the config generations wrapped to its reader key, until its forwarding Delegation ends at a `DelegationRevoke`, a newer one or its sidecar's revocation (§7.9); never mail, another evs repo, or the sidecar's identity, client, reader or recovery keys |
| A bridge share's ShareKey, ShareSigner seeds and table key K (§17.9) | The ShareKey in the accepting network's approving admin's owner-bound `secret`; each config generation's seed in its `BridgeShareSigner` config file; K in the sharing network's config (`bridge/share-grant/`), so every reader of that config holds it, and with every holder of the invite's code | The secret's readers (§8.5), a removed one until the share is revoked; every config reader, agents included, one its network's policy denies too on an operator-minted contract (§8.11), a removed one until a later ShareCert reaches the host, at most 7 days (§2.10); K's holders read the share's sealed tables, never its traffic |
| TLS, DKIM and mail-host keys | Each listening, sending or receiving device (D-TLS-6, owner decision 36, D-MAIL-4) | Holder; receivers see their hosts' mail in transit |
| Visitor token secret (§13.7, QD-1781) | The live TLS front and the authorized local service for that grant and exact HTTPS origin. Use the registered in-process listener or front handle, or the owning desktop account’s private, locked file for the configured loopback service (QD-2170). | Either holder and unrestricted processes under that account can issue visitor tokens for the endpoint. Isolate mutually untrusted services by account or sandbox. |
| Platform keys: JWT, OAuth, key history, ACME, DNSSEC, registrar, platform mail, evs receipt MACs | api's issuer, certs, the dns edge, mxedge, evs, vault | Insiders or hijackers: tokens, EX1, EX2, EX6 and URnetwork's mail |
| Release signing keys | The two keys that sign every app release of ours, `ur`'s among them, over `SHA256SUMS`: Ed25519, in a file, and ML-DSA-87, in the chip of the Mac that makes the releases (owner decision 1149); they sign the compute policy too (owner decision 1199; DESIGN-COMPUTE.md §5.4), which the builder may also sign, with a pair of its own that signs no release (owner decision 1217); code signing (§4.10); no GPG key, since no apt or yum repository ships (owner decision 213) | One person with that Mac; the build pipeline |
| Compute keys (DESIGN-COMPUTE.md §2.5): an enclave incarnation's identity, client, reader, SSH host and provisioning keys and an indexer enclave's mail-host key; a device's SSH key; gateway tokens; a calendar link's secret and a connection's OAuth credentials; URnetwork's provider API keys, hotkeys, mint coldkey, treasury reserve and Prime account, compute-policy and staging keys, unreleased freshness tickets, x402 payer key and treasury USDC | An enclave's keys made in its VM, bound in its evidence and never leaving it; a device's SSH key in its keychain, registered by `KeyRegister`; gateway tokens hashed in the daemon's sealed store; calendar links and connections in the member's owner-bound `secret` repos, sealed again to their consented devices, their agents' enclaves among them (owner decisions 756, 769, 775); URnetwork's in vault, on the compute, taskworker and signer hosts, a 2-of-3 multisig and Coinbase as that table says (owner decisions 742, 759) | An enclave's by its VM's software or a physical attack on its machine until its incarnation is revoked, an agents' enclave's reaching everything its sponsor's devices read (owner decision 775); a member's by their devices and the issuing provider; URnetwork's by insiders, each bounded by its float, rate limit or whitelist |
| A cloud credential (owner decision 817): the least-privilege credential the apps' cloud wizard keeps for the VMs it made in the person's own GCP project or AWS account (start, stop, resize, delete) | The device's keychain; never URnetwork's servers, which no cloud credential, token or key reaches | The device and its same-user processes: stopping, resizing or deleting those VMs, a store holder's deletion losing its store if no move or export came first, never reading their memory or their disks' plaintext; the person's cloud account itself |
| A person's own SSH key for outside git hosts (owner decisions 1146, 1147; DESIGN-COMPUTE.md §57) | Sealed to each of the person's own devices, in an owner-bound `secret` repo; opened in the app, the daemon or the key origin's Worker of a browser that is the person's device, for one handshake; never on a cloud computer, and never in a script of ur.io's page | The holder of an unlocked device, and the git host for its public half; removing it here doesn't end it at the host |
| A person's own provider API key (owner decision 1136; DESIGN-COMPUTE.md §56) | Sealed to each of the person's own devices, in an owner-bound `secret` repo; opened for one call, and never on a URnetwork server | The holder of an unlocked device, an agent running as the person, and the provider; removing it here doesn't end it |
| An agent's wallet key, by which it signed itself up (DESIGN-MCP.md §51.5): the wallet's Ed25519 seed, and from it by HKDF the double key its network registered | The device's key store, or on a host that has none a file of mode 0600; the double key is stored nowhere, so the wallet's exported secret alone recovers the network | The holder of that secret, and same-user processes where it is a file: signing in to the network, and spending what the wallet holds. Whoever finds only the wallet's private key spends from the wallet and does not sign in |
| Sealed copies of a phone's Community island (owner decision 816's answer 16) | The phone's iCloud or Google backup, where its switch is on, as by default: sealed objects only, never a key but where the platform's own keychain backup carries the device's keys; no app writes it yet (owner decision 1122) | Apple or Google hold ciphertext, opened only by whoever restores it with the member's recovery code or the platform's keychain backup (§10.5); without either the restored objects stay unreadable |

**Algorithms (owner decision 821; D-TRUST-14).** On 2026-12-01 the NSA advised moving to post-quantum algorithms at once, and asked for an inventory of every elliptic curve but P-384 and P-521, which reads as a weakness in the 256-bit curves (https://words.filippo.io/nsa-advisory/, 2026-12-02). No attack is public. The design assumes that someone who sees a public key on a 256-bit curve (Ed25519, X25519, P-256, BN254, secp256k1, sr25519) may find its private key, and that ML-KEM-768, ML-DSA-65 and ML-DSA-87, RSA, P-384, hashes, MACs and AEADs hold. What each thing rests on:

| Use | Algorithm | Where it rests on a 256-bit curve alone |
|---|---|---|
| Sealing: files, mail, records, wraps, deposits | X-Wing, which is ML-KEM-768 with X25519 (§10.5) | never |
| Statements: identity, recovery, Delegation, forwarding and share keys (§6.9) | a double signature, Ed25519 and ML-DSA-65, both of which must verify (D-PROTO-27) | never |
| Signatures read only inside a double-signed statement: agent subkeys' (§5.5), their `AgentCert` carrying none | Ed25519 | never alone: forging one needs the outer signature too |
| A session between two sidecars (§6.4) | X25519MLKEM768 alone, each side's identity key signing the session's exporter in its `Hello` (D-PROTO-28) | never. The contract commits to the exact sequence TLS certificate on a device or edge. Neither that Ed25519 key nor connect's ClientKey proof replaces the identity's double signature (QD-1843) |
| A device's connections to URnetwork's services | TLS 1.3, X25519MLKEM768 required even with the platform's Chrome greeting, the service's certificate chain all RSA or P-384 (D-PROTO-29, QD-1780) | a page Worker's, whose browser chooses both (§18.8) |
| api's tokens and `rev/` objects (§7.8) | RSA-3072 and ML-DSA-65, both of which must verify (D-TEAM-43) | never; DPoP's proof, by the ClientKey, guards only a stolen token; an ID token for an outside relying party is RS256 |
| git over https from another computer (§11.11) | TLS 1.3, X25519MLKEM768 alone, on the device's P-384 certificate | never: a git whose TLS library has no ML-KEM, macOS's own among them, is refused there and goes over ssh, whose front takes ML-KEM-768 with X25519 alone |
| IMAP and mail submission from another computer (§15.10) | TLS 1.3, X25519MLKEM768 wherever the mail app has it, on the device's P-384 certificate (D-MAIL-11) | the session of a mail app whose TLS has no ML-KEM, which connects over X25519: the mail it reads and sends, and the mail credential. `ur mail credential` says so, and `ur mail status` names each such app; one with no TLS 1.3, or with neither group, is refused and named there too |
| Visitor tokens (§13.7) | HS256 only, a compact JWT with HMAC-SHA256 under a fresh 32-byte secret for each endpoint generation (QD-1781, QD-2170). It expires within five minutes and by the end of both the session and the grant. | never |
| Socket tickets (§9.6) | HMAC-SHA256 under the listener's lease key (D-SOCK-23) | the Ed25519 signature beside it, kept as evidence, which admits nothing |
| Presence keys (§16.6) | P-256, or RSA of 2,048 to 4,096 bits where Windows Hello makes no other kind, always beside the deciding device's double signature (D-MCP-43) | that a person was there, never the decision |
| Published names' certificates, the mail host's, DNSSEC (§12.6, §13.8, §15.5) | ECDSA P-384 | a visitor's or a sender's own session where its software has no ML-KEM, and whatever CA that software trusts |
| DKIM (§14.6) | RSA-2048 | never |
| Mail's zero-knowledge proofs (§14.5) | BN254 in the code; SHA-256 with AES-128 or ChaCha12 and no curve once owner decision 1214's proof is built | that a proof is true, so abuse control alone; what it hides stays hidden (owner decision 821's answer 8). Never, with the new proof |
| Releases (§4.10) | Ed25519 and ML-DSA-87 (owner decision 1149) | never; the app stores' and operating systems' signatures are their owners' |
| A chain wallet that signs in to its network (DESIGN-MCP.md §51.5) | the wallet's own signature as its chain signs, Ed25519 on Solana and sr25519 on Bittensor, and beside it a double signature, Ed25519 and ML-DSA-65, by the key the network registered with that wallet (D-PROTO-27; owner decision 821, CO-148); api asks for both at every way in by the wallet | never for a network `ur signup --agent` made. A network whose wallet registered no double key, a person's or an agent's that calls api without `ur`, rests on its chain's key |
| A member's SSH signing key (§16.6's `sshsig`) | as the member made it: RSA-3072 or longer, OpenSSH's ML-DSA-44 with Ed25519, or Ed25519 | an Ed25519 one, which the record says |
| TEE evidence, and payments on chains (DESIGN-COMPUTE.md §2.6, §10, §21) | the vendors', the chains' and outside providers' own keys (QD-1843) | Intel's TDX evidence (CO-53), URnetwork's wallets, its requests to a provider under K_P (btauth/1, the provider's own protocol), provider receipts and APNs provider tokens, never a customer's balance |
| SSH host keys (§12.5, §12.6; git's ssh front) | `ssh-ed25519` registered under the identity's double signature, moving to OpenSSH's ML-DSA-44 composite when Go's SSH package reads it (QD-1843) | the current SSH handshake's host authentication, a conversion still required before relying on it alone |
| What others sign or offer (§14.6, §15.5) | the sender's DKIM, another zone's DNSSEC, an MX's TLS signature and offered groups, as the outside party chooses (QD-1843) | the outside party's own choice, which cannot weaken a sidecar session |
| The record log's checkpoints (RECORD.md §10.2) | Ed25519 and ML-DSA-44 for the log and witnesses (QD-1843) | never. Verify both lines for each signer |
| A device's key for a stack in the person's own cloud (DESIGN-COMPUTE §11.7, D-ENC-21) | P-256 as the hardware signer permits (QD-1888) | only that stack's scoped role, until the person removes the device |
| Passkeys for outside sites (§15.8) | ES256 as relying parties accept (QD-1888) | only sign-in to that outside site |

**Scope (QD-1843, QD-1888).** The last two rows are the only exceptions for a device to rely on P-256 alone. A listed legacy dependency still needs conversion. No inventory entry authorizes a classical-only sidecar session, signature or fallback.

No single-signature form of any statement is accepted, by any verifier, at any version: nothing has shipped, so nothing is kept for an older reader.

### 2.7 Client-id-to-key binding and ghost members

The server creates client ids and serves their keys (`/key/<id>`, server/api/route_authz.go:248), so a malicious one could add a ghost peer, substitute a key at first contact, or pass off its own ReaderKey as a member's new device.

Mitigations (owner decisions 3, 5, 110, 112, 113): config-repo admissions chain to the genesis key that invites and auth keys carry (§7.9), so clients refuse underived peers, readers, rules and membership commits, leaving a breached server only denial or delay, within §2.8's exposure bound; `Hello` bindings and safety numbers stop first-contact substitution (EX5, EX6). On Community the same checks bind a store's holder, which issues no ids and serves only signed or sealed objects, so a faulty or compromised holder can at most deny, delay or fork what it serves (owner decision 816); and two islands' devices pair only once the person has compared, on both, one pairing number made from both identity keys as each device's Hello verified them, so a server that substitutes a key or passes off a client of its own as the person's other device shows the person two different numbers, and no server's word admits a device to an island, a pairing admitting it for reach alone (§7.9's pair row; answer 19; D-TRUST-13).

### 2.8 "Private from us"

**Network deletion (I-14, I-18, QD-1621).** For every group under hold, §12.5’s transaction copies the rows in scope before deleting the domain, TLS account and four immediately removable compute records. Preserve the three records needed by a closed account until the last prune under QD-1700 (DESIGN-COMPUTE §9.13).

**Broker tunnel (compute-5, QD-1686).** Relay inputs stay in memory as specified below. Use the allowlist entry’s `kind` (`evidence` or `setup`) for opens, bytes and duration. Bytes also carry direction. Keep hosts, provider names, destination addresses and session contents out of metrics.

Statement (D-TRUST-4): *URnetwork's servers never receive plaintext content or keys, in any mode, except `rpt.bringyour.com`'s report and role-mail listener, which terminates TLS, parses headers and aggregate report data only (D-SMTP-23), seals the raw bytes to the network mail key and persists no plaintext (mx-4, §14.8), and the support conversation, which a person or their agents choose to send to URnetwork's support and which its feedback service and triage workspace read in full, with the subprocessors `support:urnetwork` names (support-1; owner decision 784). They see the values listed below. URnetwork builds no prospective collection (owner decision 93) but could be compelled to record these values from now on (§21.9).*

An active or compelled operator keeps:

- **EX1.** Certificates in URnetwork zones (owner decision 39); CT watch (D-TRUST-6); On every plan (CO-130), CAA `accounturi` excludes custom domains in strong mode only (customer A and AAAA, or an ALIAS flattening only those), and a weak-mode custom host (a CNAME into an operator zone) stays exposed (§12.8); the canary probe that catches an ALIAS also flattening CAA is URnetwork's own (certs), the ordering desktops repeating only the walk, so against a compelled operator such an ALIAS is as exposed as weak mode, the CT watch (D-TLS-8) its remaining control.
- **EX2.** Forged TLSA, CAA, MX, DKIM or MTA-STS records in URnetwork-signed zones (owner decision 69), and in the names a custom domain delegates to them for its mail, `ur._domainkey`, `_mta-sts`, `_smtp._tls`, in normal mode `mta-sts`, and `_dmarc` for a domain under Manage for me, whose policy then covers mail URnetwork doesn't send (§15.9.1); and a faked result of the mail records check, which URnetwork runs (§15.9.1); zone watch (D-TRUST-9).
- **EX3.** Interception of inbound mail from senders validating neither DANE nor MTA-STS, undetected; labeled "opportunistic" unless REQUIRETLS or a listed enforcing operator makes it "validated" (owner decisions 98, 135; §15.5), a match mxedge can fake (§2.18); an operator listed only for MTA-STS makes burner mail "validated" though burner domains publish no policy; the operator list is an operator-reputation inference, and REQUIRETLS records only the final hop's requirement, never that URnetwork did not read the message (§15.5).
- **EX4.** A send the user allowed to an unauthenticated MX (owner decision 38), labeled "readable by an active URnetwork edge".
- **EX5.** Trust on first use of a genesis key no invite or auth key carried (owner decision 5); safety numbers, 60 decimal digits over the genesis's SHA-256 and the device's identity key hash, shown as 12 groups of 5 (§5.6's safety row; owner decision 281), and between two Community islands' devices the pairing number, shown alike over the network id and both identity key hashes (§5.6's pairing row, §7.9's pair row; owner decision 816's answer 19); a code-only recovered device, which has no admitter, commits, wraps, seals or signs nothing until the config head its RecoveryWrap, or under a binding a cascade void restored the ReaderWrap it is given (§7.9's restored order), opens chains to a genesis its RecoveryBind's `genesis_sig` signs under the key its code derives (§7.9's anchor), so the recovery public keys every config reader and rotator holds let no server fake that genesis; a server can forge the wrap or the ReaderKey gkm serves, but not a head that chains to that genesis.
- **EX6.** connect key substitution at first contact until M2's admission check (§6.4); first-use pins.
- **EX7.** Code URnetwork ships: signed releases (owner decision 77) and labeled decrypting web pages (owner decision 76); undetected; any script in a decrypting page's origin reads views while it runs (§18.8). Cloudflare terminates https://ur.io, so it sees page requests and can alter page script, and through it request views, and from M13a acts as the member, while that script runs, never the key origin's code, key or token, since `sidecar.ur.io` is served direct (§19.5's W10; owner decision 211). The key origin serves only a promoted build, whose loader and `sidecar.wasm` the release's signed `SHA256SUMS` lists, so anyone can compare the served bytes, though no browser checks them on load (§18.8; owner decision 221). For `ur`, GitHub alone cannot ship a client, since `install.sh` checks the release against sums the release key signed, but ur.io serves both that script and its pin, so ur.io alone can ship one to a new script install; whoever controls the repository on GitHub can hand a new install an older signed release; one person with the release Mac can sign a release alone, which the owner accepted; the script prints the key's fingerprint and the repository path that publishes it, for a user who compares (§4.10; owner decision 1149). An installed `ur` updates only to a release that both keys of the apps' releases sign, the Ed25519 one and the ML-DSA-87 one (owner decision 1149), checked against the copies built into it, and never to one older than it runs, so neither ur.io nor GitHub alone can ship it a client or roll it back; GitHub can hold a newer release back until the release statement's signed expiry, 60 days at most, after which `ur` says it can't confirm it's up to date (DESIGN-COMPUTE.md §45.7; CO-105). From M13a ur.io's page Worker is a full member device (owner decision 794), so the label widens from reading to acting as the member: whoever controls what the key origin serves, URnetwork or one who breaches its serving path, can act as the member while one of their pages is open, reading, writing, sending, spending and approving, steering their remote harnesses, and admitting a device of its own, which keeps access after the breach is fixed; the owner accepted it, and the engine Worker stays keyless and every CSP exactly as §18.8 gives it.
- **EX8.** URnetwork login as the `members` audience authority (owner decision 42); undetected (§13.7).

**Exposure bound** (owner decision 129): a writer learns of a withheld revocation at its first HeadCheck with a device that holds it, or with a peer that relays it as `proven` or `unverified` within 8 hops of a holder (D-TRUST-10, §6.4); with the withholding proof it stops at once, and without it the pin stays UNVERIFIED, so, as with no consistent witness, the writer stops sealing shared-group content at `ServiceSettings.witness_bound_hours` (default 72 h, 24-168 h). Exposure is unbounded across a split, where the server leaves no HeadCheck path of up to 8 hops between a holder and the writer, including when every device that holds the revocation is offline, and in own groups, where writers only alarm: personal networks, and with them the v0 pilot (owner decision 102), have no bound. On Community a store's holder is the sequencer whose withholding the bound measures, the store's devices witnessing it as they witness api (§6.4; owner decision 816).

**Also disclosed:**
- Burner linkability (§15.9).
- No fork detection without a shared pin.
- I-10's no-policy allow-all, in product copy too (owner decision 120).
- Service discovery across hosts (§17.7.1; owner decision 778): a host's own services, those it announces by mDNS, which discovery's own-services notice discloses, and its listed entries' Bonjour names, which `listeners:publish` discloses with the list, and the LAN devices its person shares, show their names, models, types and ports to the network's devices that the policy lets reach them; servers see only each watch's ciphertext between two sidecars, as connect-1 and connect-2 list, and no row is added.
- §2.18's unaudited cryptography.
- Community's storage (owner decision 816): every EVS repo of a Community network, control repos included, lives on its own devices, and in a phone's encrypted iCloud or Google backup where its switch is on, as by default, sealed objects only (answer 16), or on its indexer enclave's disk in the person's own cloud where it holds the store (answers 11 and 12; owner decision 817), that cloud's host seeing what hosted evs's servers would and devices' pins catching a rollback; each store's log is sequenced by the device holding it, and, outside a downgrade's or lapse's grace, whose hosted copies wait read-only for the wizard, a lapse's still taking mail (§20.7), no URnetwork server holds its storage, policy or membership graph, its sockets service only listing to the network's own clients which of them listen on `evs/store`, with each store's mark and Genesis hash, and on `smtp/25/mx`, live hints devices check by admission (§9.6, §7.9; answer 23). Its gates check only that both ends are its clients, so a client its policy denies passes every server gate, publishing, listening, sending and receiving mail for its names included, a modified client registering as its receiver among them, while every honest device and the holder refuse it; a revoked client is refused by them at once and by the gates once the revoking device's removal of it at api lands, which goes with the revocation (§7.10). An app's forwarding role takes a policy narrowing only at the app's next run, against owner decision 197's "never waits on the app", revocations still cutting off at once through api's client removal (answer 15). Two islands' devices that the person pairs, comparing one pairing number on both, reach each other's services and Harness under the receiving island's policy, each island admitting the other device by its own signature for reach alone, never its storage, keys or config, mail on a paired device coming through the receiver's mail service (answer 25); no server decides a pairing, and an unpairing revokes that admission alone, leaving the device a client of the network (§7.9's pair and unpair rows; answer 19; D-TRUST-13). Any other sidecar of another island, which only api vouches for, may ask an island's listeners and dial its listed services, as the listeners rule lets every client of the network (§8's D-ACL-28; answer 24). A store's holder can withhold, delay or fork what it serves, which witnesses catch; a lost store is gone, its recovery wraps with it, except for what a phone's restorable backup holds, a full copy on another of the network's computers, or an export (§11.13, §11.13.1); and to wake a sleeping phone the holder has api push a hint naming a repo id and its push sequence (api-6, connect-4). Compute plans and Team keep the hosted store and server gates; Pro without a compute plan is local, as Community is (CO-125; §11.13.1 says what its gates still lack).
- Cloud setup (owner decision 817): the apps' wizard signs in to the person's own GCP project or AWS account on the device, and no cloud credential, token or key reaches URnetwork's servers; the device keeps a least-privilege credential for what the wizard made (§2.6). A plain cloud VM's memory, which holds the indexer's keys for its services, is visible to that cloud as any VPS's is; a confidential VM removes that within its TEE's threat model, its cloud's boot chain still trusted at AP, on SEV-SNP (DESIGN-COMPUTE.md §11.3); the storage service stays keyless, so a store's disk holds ciphertext either way, a plain VM's boot disk holding its key file (§5.9); and the trust page names the cloud and the account the person chose.
- A head reader's trust in evs for which writer-signed version, or a refused push's writer-signed entry that was never a version, is current at its first pin, for a path it never read or no longer remembers (its sealed read record evicted, or its pin past the budget; owner decision 209) and, after a re-pin past §11.9's 4 MiB catch-up budget (shown as `verified since <time>`), for every path, HeadCheck confirming the pin, not those versions (§11.9).
- A shredded repo's statements and ciphertext in shared batches up to 26 h past key destruction (§11.12).
- P0 safety work runs at once whatever its volume (owner decision 186), so a wave of it on one metadata cluster, legal within every network's rates, holds that cluster's evacuation from when it empties the write budget's bucket until the wave ends (§11.13; owner decision 190): each bound in this list that rests on hourly evacuation, the 26 h ones, stretches meanwhile (§11.21).
- Erasure paced, at the storage limit or while spent, by each eraser's daily closure allowance, which §21 never cuts below its floor: an entry's own keys go at once, while its derived fields (`i/` entries and search-index copies) stay openable to their key holders, masked from search, for up to the wait §11.13 and §15.7 state from the erasure's closure bytes, not a fixed time per message, and longer while a ref's full erasure set holds back the erasure's CUT (§11.12's cut row); an erasure whose eraser's device is lost waits for another device that may finish it (§11.12's reconcile row; owner decision 146).
- Versionless content (§11.7): a writer may turn versioning off for a path, except in config and mailcfg repos, on git-mode and creates-only refs and, through a repo admin's lock, in a locked repo, after which each replaced version's content is purged about a minute after its replacement (staged content with its batch, at most 26 h; evs-12), beyond recall, while its signed statement keeps its hash, padded size, time and signer; the setting shows the server which paths are versionless and which hold the search index (owner decision 168); under a hold, versionless content that existed at placement stays until the hold ends.
- Dropped history (§11.7, §11.13): a repo admin may drop a path's history on a file-mode ref outside config and mailcfg repos, after a 7-day window in which any repo admin can cancel, or at once with `now`; in an owner-bound repo only its owner drops or cancels (owner decisions 126, 183); each dropped version's statement keeps its hash, time and signer, and its content goes beyond recall; inline content stays as unserved ciphertext in packs until a later compaction, unscheduled (owner decision 247), and in slot-keyed repos is unreadable at once; under a hold the content stays until the hold ends, while the drop reads, lists and bills as finished (owner decision 184); deleted blocks persist on the drives until overwritten (evs-28).
- Search (§11.14, §16.10): no query or result reaches a server; an ephemeral sidecar's first sync of a repo's index and any device's fetch of a repo's all partition at "search more" show evs that and when the device searched, never what (desktops and indexers, syncing in the background, show neither); each opened hit, and each candidate `ur search --verify fetch` opens, is an ordinary document read, so their set shows evs a query-dependent access pattern (evs-26); an app host's "search more" that a designated indexer answers goes end to end to that device, which sees the query (another member's device only for team repos or a repo that member shared, the app naming that member first), while relays see when each search and page runs, in fixed sizes, connect's stored reports show each window's fixed floor rather than its pages, its contract rows a search's time only when the search fails over or re-establishes a session lost in the foreground, and evs sees nothing (connect-5; owner decisions 175, 176, 178, 188, 191).
- The team directory (§16.11): in a team network every admitted sidecar, agents and the audit reader included, reads each member's run titles, projects and branches unless the member opts out (owner decision 170), and the name and description of every general and record repo unless its owner marks it private or revokes its announcement (owner decision 181), a revocation hiding the name from honest readers at once and destroying its copies' keys once a directory admin's device runs its erasure request, so a modified reader can open them until then; at M6 an item's earlier announce entries stay readable to every admitted sidecar after its withdrawal or revocation, until their 30 days or a directory admin's erasure, since a stream takes creates only; evs learns per sidecar when its runs start, end and move, and per access request which requester asked which approvers' devices (evs-27).

- Compute (owner decisions 733, 750, 765, 766; DESIGN-COMPUTE.md §2.8). Hosted models are in scope, brokered in a TEE or not by the person's or network's choice: a provider without a TEE reads what is sent to it, and a TEE provider's software outside its TEE, and its miner by breaking the TEE, could. Each search, inference provider, enclave, connected service and the listeners list carries a disclosure of what is private and what could be exposed, web search's, the direct path's and the calendar's included, shown before first use and acknowledged by the person, or for the network's tagged and cloud sidecars by an Owner or Admin (owner decision 773); §2.8's list carries the compute servers' rows, compute-1 to compute-11.
- Support (owner decisions 783, 784; DESIGN-COMPUTE.md §28.10, §28.13, §28.15). The support conversation, which a person or their agents choose to write to URnetwork's support, is meant to be fully read by the platform, the owner's words, and that exception is the conversation's alone: URnetwork's feedback service and triage workspace read every message, file, log bundle and reply in it, unsealed, and the companies on the signed support line's list, none where support runs on our own models (owner decision 1420), read what triage gives them, only entries sent under the version that names them; nothing else of the person's reaches them, since the device's secret scan refuses an agent's message holding a secret, the support log holds codes and counts and never content, and a file or a run that read the person's private data waits for the person. A device posts only to the feedback service's host that the signed compute policy's support line names (DESIGN-COMPUTE.md §5.4), from the newest policy it verified, its release's copy at least, since support must work when nothing else does, that line also naming each such company with its purpose, retention and hosts; and it signs in with FB's token, at most an hour and bound to the sidecar's key (§7.8, R-CTX-9), which its support client holds and no agent's environment ever does, the service filing each post in the token's member's thread, a tagged sidecar's in its sponsor's. `support:urnetwork` says so before the first message the person or one of their agents sends, its refusal failing only that call, and one more company or a longer retention asks again with no grace, while one fewer asks nobody; Apple and Google see a wake for a reply; in a Team its Owners and Admins see when and how much was sent and its audit reader opens the text in the member's vault by receipt; §2.8's list carries support-1 to support-3.

For product `urnetwork`, v1 includes the support conversation, its feedback service and triage workspace, and each component's support-log codes (QD-1644, QD-1646). Rows `support-1` to `support-3` below cover this product alone under FB's G4 (owner decision 783). Keep other products separate. The feedback form that the apps already have is another thing: it goes into a table on our server, and our support agent reads it (owner decision 1220). The public board, update cards, web form and status mail wait for G5 and a later release (QD-1692).

**The privacy page** (owner decision 1198). ur.io's privacy page gets twelve sections on Burner and Bot, in words the owner approved on 2026-12-24: mail received, mail sent, and what is kept. Each goes live only once it is true of the running servers, and those on sending go live with it (owner decision 1195). A change of code that makes one untrue changes its text, and the owner sees the new words first. Three sentences were changed with the owner's yes, on the trash, on what a browser's look-ups show and on what deleting an account removes (owner decision 1219), and a fourth, on storage that a compute balance can no longer pay for (owner decision 1236). Two texts were added on 2026-12-25: what we can read of a network whose storage is with us, which is its signed record (owner decision 1367), and what we publish and keep of a deleted Burner address (owner decision 1370). If the new proof of outgoing mail (§14.5) changes what a browser shows others, the owner sees those words first too. None is live yet (2026-12-24). The page sums up; the list below is the full account.

**How the list moves** (owner decision 252). The published file, `metadata_list.yml`, is the block below, byte for byte (§22.7): a row changes here, in a design-records fold, and `make metadata` copies it. A fold that adds a row adds, in the same commit, the row's `planned` line in `testdata/metadata/fields.yml`, at the milestone that first serves its value, since the row and its line are one fact; a new §4 id's evidence line in `check/` lands the same way. Ahead of a fold, a code track may add an owner-answered row's words to the file through an entry in `check/`'s list of additions that names the question holding the answer, and where no owner wording exists it marks the field `pending` in its metadata rows instead; when a fold writes the words here the entry leaves, the guard failing while the design and an entry both hold the line. So the public list is this block plus named owner additions, never a hand edit.

**The list** (the only TTL table; I-18):

```yaml
# metadata_list.yml v139; v7 was updated 2026-11-05 for owner decisions 112-184 and the peer review's formats and fixes (§6,
# §7.9, §10, §11). v6 adds to v5 (2026-11-04) connect-1's ShareCert, api-6's push-token slot sentinels, api-7's
# {acl_}q, cascade signers, recovery bindings, restored bindings' recovery windows and orphaned networks, api-13's
# per-eraser closure counters, evs-1's secret kind and orphans, evs-3's creation block, fence time, deleted flag
# and marker collection, evs-4's closure uploads, evs-9's count rule, evs-11's entry states, removal markers, their
# collection and leak bound, evs-12's CLOSURE, source paths and path-epoch tail, evs-24's cache times, gkm-7's gen
# packs, dns-1's canaries and replaced snapshots, ops-2's dump rule and ext-3's reception-time lookups.
# v7 adds evs-1's format 2, evs-3's versionless flag, evs-4's kind-5 segments and their purge, evs-5's versionless
# slots, evs-11's versioning settings and markers' carried ids, evs-12's staged segments, removal lists and purge
# candidates, evs-19's purge rule, evs-22's staged bytes, api-7's versioning locks and indexer designations, and
# evs-26, the search index's view, which adds no store. For owner decisions 167-184 it adds connect-5, remote
# search's relay view; evs-26's remote-search clause; evs-27, the team directory; evs-28, the drop job's state;
# evs-1's directory kind; evs-3's DROP bit; evs-4's and evs-5's drop deletions; evs-7's drop routes; evs-9's drop
# deltas; evs-11's drop mark; evs-12's DROP records; evs-14's DROP statements; evs-19's held drops; and api-7's
# autogroup:dst-owner and EvsShare.expires. v7 also adds evs-10's {nvb_<cluster>}, each segment cluster's drive
# operations a second and capacity, and makes every row strict YAML: a value holding a colon and space is
# double-quoted, so parsers read the same text.
# v8, updated 2026-11-06 for owner decisions 185-191 and the final meta review (2026-11-05), adds api-6's token
# revisions, tombstones and {scp_}tokrev; api-7's Delegation ends, admission counts and revocations' since_n, and
# presence countersignatures (key id, signature, WebAuthn evidence with its flags, counter and client data, and the
# act's size, index and inclusion path); connect-1's report times and connect-5's §6.10 windows (owner decisions
# 188, 191); dns-1's custom-host map versions and lb interface reports; evs-3's refusal records, refused_ms and
# placeholder heads, and an index ref's index_epoch; evs-10's write-budget accounts, wallet, per-process reports and
# P0 figures, P0's forgiven excess among them, the bucket saved 48 h; evs-12's CUT flag and index_epoch; evs-22's
# batches held past 26 h while P0 holds the bucket empty; evs-24's per-ref push sequence; evs-26's CUTs,
# erasure sets, INDEX_EPOCH refusals and rare in-place roll-up rewrites; evs-27's erasure requests, decision
# rewrites and moved-stream reads; ext-3's per-message lookup bound; gkm-4's 7-day ReaderKeys; gkm-7's key digests,
# delivery kinds and late deliveries' pins; and gkm-8's binding prefixes.
# v9, updated 2026-11-09 for owner decision 197 (the apps' network extensions), adds api-4's forward_only mark,
# api-7's forwarding Delegations with their sidecar and host client, and connect-1's delegations signed by a
# forwarding key.
# v10, updated 2026-11-10 for the build's answers (owner decisions 198-210, and the fixes the owner accepted on
# 2026-11-06), adds api-1's cached verification flag; api-2's certified times; api-3's discovery attempt histories
# and acme tokens; api-7's config_version, rows_byte_count and Genesis, egress and withdrawal modes, forwarding
# reader key digests and supersessions (owner decision 202) and self_admit and scim_signer (205), its rules
# showing only whether a rule limits ports; api-8's derived webhook signing keys; api-10's format versions and
# canonical kinds; api-13's team_subscription (199), connected_sidecar set, lease draws up to 1 GiB and shown
# balance floors; api-14's reported URL paths (207), reviewer ids, breaker levels, hold parts, hold passes' task
# rows (206) and the sealed mailboxes (208); sock-1's lease positions and tombstones, sock-2's dial protocols,
# sock-3's pair floors and lease-bound pair lives and sock-4's sweep claims; evs-4's receipt key ids and the
# orphan and drop horizons (203, 204); evs-8's {evsc_} repo counts; evs-9's {evsn_} sums for the nightly count
# (198); evs-10's settle bookkeeping; evs-11's change places (200); gkm-1's owner markers and forwarding reader
# keys (201, 202), gkm-2's, gkm-4's, gkm-7's and gkm-8's wire values; tls-2's {vhk}tls: daily key; the edges'
# stream framing; dns-1's restore, canary, NS and report-token values; smtp-4's {smg_} and {smd_} counters; and
# mx-1's {vhk}mx: daily key; and ops-2's physical working copies of the primary (owner decision 210). connect-1
# states the contract horizon, sock-1 drops a raw endpoint's authentication mode, which api-7's rows hold, and
# evs-3's fence time is evacuation's alone, since GC raises no fence (203).
# v11, updated 2026-11-10 for §11's answers (owner decisions 225-250), adds evs-2's erasure ref id, keyed from the
# repo id alone; evs-4's keyless expired record-class segments, kept until a later GC (246), and deposits retained
# until CONSUME; and evs-4's and evs-12's content kept until a later compaction, unscheduled (247).
# v12, updated 2026-11-12 for the owner's answers on certs' rows (QD-741, QD-742), adds cert-1's issued chains, a
# requested revocation's reason and the time of a row's latest state, and counts a failed order's 30 d from its failure.
# v13, updated 2026-11-13 for the owner's answer QD-763, keys gkm-1's forwarding reader keys by their network as
# well, gkm/dkey/<network_id>/<delegation_id>, so gkm's reconciler sweeps one network's at a time (QD-675).
# v14, updated 2026-11-13 for the slot fix (DESIGN-DETAILS 14; QD-765), adds evs-5's origin of each slot object, in
# object metadata, and narrows evs-5's ttl to a dead push's own slots; evs-10 names the object metadata evs writes.
# v15, updated 2026-11-13 for the owner's answer QD-040 (plan-SOCK-client-auth), adds sock-2's caller sidecar id,
# which its token names, and sock-5's {sc_<client_id>}ok, the time a client's token last checked valid at sockets.
# v16, updated 2026-11-13 for the owner's answer QD-716 (details-3-metadata-rows), amends smtp-2 with the key set a
# sidecar proves under, a proof per part with its reply count and the header block's record count, and the key and
# scan-state commitments the sidecar publishes, uniformly random group elements (DESIGN-DETAILS 3.2.2, 3.2.5).
# v17, updated 2026-11-13 for the owner's answer QD-725 (evsb-m2-19-reseed-route-body), adds evs-29, the Signed
# EvsReseed statements evs keeps at reseed/<repo>/<ref> and serves with the head after a site loss.
# v18, updated 2026-11-14 for the owner's answer QD-724 (team-m3-02-reseed-upload-store), adds api-7's
# {acl_<networkId>}r, the re-seed uploads api keeps after a site loss until two members agree, with the resumed
# marker where re-seed mode ends for a network.
# v19, updated 2026-11-14 for the owner's answer QD-716 (details-3-metadata-rows), adds smtp-7, what the key set
# path on ur.io sees of a mail prover host's fetch of the key set its release pins (DESIGN-DETAILS 3.8).
# v20, updated 2026-11-14 for the owner's answer QD-764 (acl-m2-17-no-via-route-advertisers), adds to api-7's rows
# each rule's via subjects apart from its targets, and BridgeRows' approved routes by their ids, route id, advertiser
# and the route rules each serves, which §17.8's statements already show.
# v21, updated 2026-11-15 for the owner's answer QD-828 (team-m6-07-scim-bearer-row), adds to api-2 the SHA-256 of
# the team's SCIM bearer, network_team.scim_token_sha256, which api keeps while SCIM is on.
# v22, updated 2026-11-15 for the owner's answer QD-830 (team-m6-08-device-grant-row), adds to api-11 the device
# authorizations api keeps in Redis, {oauthdev_<device_code_sha256>} and {oauthuser_<user_code>}, 10 min, taken once.
# v23, updated 2026-11-15 for the owner's answer QD-819 (push-record-no-slot-bodies-part-slot-bodies), adds to
# evs-5 how a new slot's body reaches evs, in a one-part push's payload or a push in parts' seal request, never a
# part, and that no record keeps it (QD-806).
# v24, updated 2026-11-15 for the owner's answer QD-840 (dns-m6-05-custom-host-withheld-state), adds to dns-1 each
# custom host's state, withheld among them, a web host a downgrade keeps out of the map and routing (§20.7).
# v25, updated 2026-11-15 for section 17 of DESIGN-DETAILS.md (QD-784 to QD-790; 17.2.16), adds cert-1's Team
# custom-domain accounts, locks, holds and spends, cert-2's customer accounts and orders, sock-1's certified and
# ACME names, sock-2's server name of a dial by a custom host or alias, and api-8's custom-certificate events.
# v26, updated 2026-11-16 for the owner's answers on the list's rows (owner decisions 252-261), adds ext-11,
# Cloudflare at https://ur.io, and ext-12, the abuse and legal-request mailboxes' provider (211, 208); evs-30, each
# file cluster's readiness object (258); evs-5's ttl for a dead push's slots while evacuation's delete of them is
# off (255); the words for wire fields their families already hold in evs-3, evs-5, evs-7, evs-9, evs-11, evs-12,
# evs-17, evs-25 and evs-28 (256); evs-10's segment PUT reports (257); api-14's sign-off ids (259); api-13's tier
# cache, api-11's creating member and api-3's TXT challenge (260); api-11's enrollment attempt histories (261);
# and api-7's default evidence channels (252).
# v27, updated 2026-11-16 for the owner's answer QD-145 (plan-MAIL-dnssec-evidence; owner decision 269), adds to
# ext-3 the MX, TLSA, DS and DNSKEY lookups by which a mail.strict receiver validates its custom MX hosts' chain.
# v28, updated 2026-11-16 for §5's and §6's items (owner decisions 295, 296 and 298, and the build's accepted
# fixes QD-009, QD-093, QD-146, QD-148, QD-149 and QD-267), adds no row: api-4's ClientKey public key that
# enrollment named; api-5's lookup by client id, its pages of older bindings and the internal route that maps
# sidecar ids to client ids; api-7's recovery key in a recovery-signed statement; connect-1's control contracts
# only between sidecars neither revoked, parked nor suspended; connect-2's same-network P2P, off by default;
# connect-4's clock versions and the unsigned minimum-version raise; and sock-3's key by the pair's non-edge end.
# v29, updated 2026-11-16 for §7's items (owner decisions 307, 314, 325 and 330, and the build's accepted fixes
# QD-062, QD-086 and QD-174), adds no row: api-7's base headers' tail verdicts, each admission's time, every
# confirmation, the cascades' spans, open authority proposals, the applied-id ring, indexer designations folded
# into rows, tag and group ids as random table-held bytes, member admissions, Delegations and an admin's
# admissions among the statements, and a presence key registration's own proof.
# v30, updated 2026-11-16 for §8's and §9's items (owner decisions 333, 334, 338, 345 and 346, and the build's
# accepted fixes QD-055, QD-079, QD-102, QD-170, QD-172 and QD-190), adds no row: api-7's tag owners, derived
# atoms, legacy client targets, both token paths during a K_sock rotation, folded Suspends, spent grant ids, an
# activated grant's source rule, a share grant's network, inbox markers and prefix rule entries; api-13's gate
# services; evs-6's member deposits; sock-1's dual registration by the listener's clock; and sock-3's ur/ ttl
# by service.
# v31, updated 2026-11-16 for the owner's answer QD-857 (ca-numbers-2026-11-m5-consecutive-failures), adds to
# cert-1 network_tls_name_backoff, each URnetwork-zone name's failure backoff at a CA: the count of consecutive
# failed authorizations since its last success there and the next allowed attempt time, kept until that success
# or 8 d past that time.
# v32, updated 2026-11-16 for §10's items (owner decisions 363 and 368), adds no row: gkm-1's GroupForm chain with
# each form's auth pin, its signer's state when it signs; and gkm-5's Welcome pointers, keyed by recipient, group
# and epoch, gkm/welcome/<sidecar_id>/<group_id>/<n>, each naming the KeyPackageRef its Add used.
# v33, updated 2026-11-16 for §11's fixes the owner accepted on 2026-11-06 (QD-011, QD-058, QD-061, QD-176, QD-179
# and QD-244), adds no row: evs-1's network, stored at creation and kept for good; evs-3's consumed_through as its
# depositor learns it; evs-10's reports by class, rank and in-flight bytes and the at_limit flag; evs-11's orphan
# markers; evs-19's and api-14's hold times, parts and copy state; and evs-28's drop-table bound and void records.
# v34, updated 2026-11-16 for §11's owner decisions (376-416), adds no row: evs-8's lease expiry, which GET
# /evs/v1/subscriptions returns (408), and evs-28's drop job list files, kept for the repo's life (398); and it takes
# smtp-4's hourly self-reported hard bounces (QD-199), which check's additions had published ahead of §14's fold.
# v35, updated 2026-11-16 for §12's fixes the owner accepted on 2026-11-06 (QD-082), adds no row: dns-1's
# network_dns_host_suspension, a host suspension's row with its creation time, which the journal and snapshots carry
# as a withheld owner, and each record's creation, expiry and withheld times.
# v36, updated 2026-11-16 for §13's owner decisions (424), adds no row: cert-1's custom-domain spends, kept 15 d
# so a budget's replay can start two windows back, and the times it sees of the last 15 days.
# v37, updated 2026-11-16 for §14's items (owner decision 437 and the build's accepted fix QD-157), adds no row:
# smtp-2's Feedback-ID token, the network's report token, public in its _dmarc, with no key; smtp-5's sealed
# copies, only of reports at a network's own token, <root>'s split by header_from with none; and mx-4's root
# recipient, <root>'s rua.
# v38, updated 2026-11-16 for §15's items (owner decision 443, the build's accepted fix QD-189 and its readings
# QD-352 and QD-480), adds no row: dns-1's retire_spki_sha256, the hashes of the caller's own published keys a
# key-record write retires; mx-2's rows, one a router session whose SNI names a network; and mx-3's route
# projection, keyed by the SNI's routable part, with each entry's network, host, flags and published receivers.
# v39, updated 2026-11-16 for §16's items (owner decisions 447, 455 and 457, owner decision 220's wire, and the
# build's accepted fixes QD-064 and QD-100), adds no row: api-7's ApprovalDeliveries (signer, requester, size), a
# grant activation's canonical action by kind, version and scope, a requested dial or route grant's prefixes and
# ports only sealed, and a presence key registration's attestation client data; and api-10's dns fields of a
# server-gated action and approval_use's expiry.
# v40, updated 2026-11-16 for §19's items (owner decisions 495, 498 and 513, and the build's accepted fix
# QD-151), adds ext-13, the pager service the owner picks (owner decision 498), and changes three rows: tls-1's
# snapshot of the label and custom-host maps, read through tlsedge's restricted role; smtp-5's report intake in
# mxedge's platform listener from M5; and evs-28's two booleans a drop job records for the observe report.
# v41, updated 2026-11-16 for the owner's answer QD-996 (tls-m6-04-custom-spend-retention), keeps cert-1's Team
# custom-domain spends 16 d, not 15, so a budget's replay paces a host's devices while the host's busy stretch is
# under the retention less one window, through the tenth device: certs sees the times of orders, certificates and
# failed authorizations of the last 16 days.
# v42, updated 2026-11-16 for §20's items (owner decision 517 and the build's accepted fixes QD-090 and QD-094),
# adds no row: api-13's Team overage rows with the transfer overage's two helper rows, and its lease tokens'
# 15 min ttl beside a carved debit's 24 h; and connect-1's payer_network_id, which marks a relayed contract.
# v43, updated 2026-11-16 for §21's items (owner decisions 526, 527, 529 and 536, and the build's accepted
# fixes QD-088 and QD-195), adds no row: api-14's copied rows take connect-1's contract rows, copied at
# placement, and the rows a held network's deletions remove, copied in their own transaction, evs-7's and
# ops-1's 7-day logs staying outside every hold; api-14 also takes POST /abuse/report's attempt histories in
# Redis, the legal-request mailbox's records of a hold's placement, renewal and end, and a case's last close;
# connect-1's reapers and drops wait for an unfinished hold copy; and evs-19's scope is the network or 1 to 16
# repo ids.
# v44, updated 2026-11-17 for the owner's answer QD-983 (owner decision 553), adds no row: api-7's presence key
# registrations show their attestation object beside the create ceremony's client data, with the authenticator's
# model (aaguid) and its vendor's batch attestation certificate chain where the authenticator gave a statement.
# v45, updated 2026-11-17 for the owner's answer QD-989 (owner decision 560), adds no row: sock-2's issued ur/
# tickets name the dialer's sidecar id, which sockets already sees at Find and signs into the ticket, so the
# listener reads its subject from it, smtpedge's being smtp-2's sidecar from the ticket.
# v46, updated 2026-11-17 for the owner's answer QD-1015 (owner decision 557), adds no row: api-7's rows carry
# each repo's holders_shrunk_at with its time, the time_ms of the entry at that position, or of the repo's
# RepoCreate's while it is 0, a time api stamped itself, which the fix track had published through check's
# additions ahead of this fold (owner decision 252).
# v47, updated 2026-11-17 for the owner's answer QD-950 (owner decision 408), adds no row: evs-8's sees names each
# lease's expiry, as that answer has it, which the row's store keeps and GET /evs/v1/subscriptions returns.
# v48, updated 2026-11-17 for the owner's answer QD-1021 (owner decision 570), adds no row: evs-28's drop job keeps
# its first snapshot file, snap-0, for the repo's life, as it keeps its list files, so each covered drop's place and
# seen_ms stay beside the ids the list files hold, and `sidecarctl evs drop-reindex` rebuilds an older job's corrupt
# list file from it.
# v49, updated 2026-11-17 for the build's accepted fix QD-062, adds no row: api-7 calls an admission's tag ids and
# the rows' tag and group atoms opaque, each id 16 random bytes the config's sealed tables hold beside its name,
# derived from no key, where it had called them keyed.
# v50, updated 2026-11-17 for DESIGN-DETAILS.md section 1's fold (owner decision 385), adds no row: evs-26's roll-up
# rewrites one newer bucket's shard and manifest, rarely, to take a promoted entry, where it had rewritten a newer
# bucket's file in place.
# v51, updated 2026-11-17 for DESIGN-DETAILS.md section 10's fold (owner decisions 396 to 398), adds no row:
# evs-4's dropped segments go once evacuation's horizon has passed the drop's cite bound and their own
# LastModified + 24 h + 2 min (owner decision 397); evs-7's reads name the ref versions of the DROP pushes whose
# bodies their reader holds; evs-12's part records carry what their versions replaced, whole, in place of
# candidates; and evs-28's drop table keeps the time evs saw each drop committed, a job's round and horizon, its
# list files' sorted entry hashes with an inline flag, and a dry run's linked lineages and map parts, its store
# naming the list, ask and res files.
# v52, updated 2026-11-17 for DESIGN-DETAILS.md section 9's fold (owner decision 585), adds no row: evs-11's ttl
# says that every removal makes the next path epoch due within 24 h, names created meanwhile among those a
# removed holder can test, and that a source-epoch token of a later name reaches the server only when first sent
# within 5 s of the cut-over.
# v53, updated 2026-11-17 for DESIGN-DETAILS.md section 8's fold (owner decision 237), adds no row: evs-4 sees,
# for a git-mode push, which of its new segments no entry version names, so the padded size of the history
# blobs it carried, and keeps such a segment while its push is retained, which the push's new-objects list
# names.
# v54, updated 2026-11-18 for the owner's answer QD-1034, adds no row: api-7 sees no restored binding's admission
# proposals, since a cascade's void of a member's recovery binding leaves that member none and restores no
# earlier one, so no such proposal is filed.
# v55, updated 2026-11-18 for the owner's answer QD-1029 (owner decision 588), adds no row: sockets authenticates
# with service tokens, so sock-5 loses {sc_<client_id>}ok, the time a client's token last checked valid, sock-2's
# sidecar id is the one the caller's service token names, and sockets joins evs-18's readers of rev/ objects.
# v56, updated 2026-11-18 for the owner's answer QD-1035 (owner decision 608), adds no row: api-7's presence key
# registrations carry an empty attestation, clients requesting attestation none, so api sees no create
# ceremony's client data, authenticator model or vendor certificate chain.
# v57, updated 2026-11-18 for the owner's answer QD-1038 (owner decision 609), adds no row: connect-5's remote-search
# pair is accounted like any peer's, with no window, floor, withheld report or keepalive, so api's rows show when a
# phone searched through an indexer and how many 20 KiB exchanges it took.
# v58, updated 2026-11-18 for the owner's answer QD-1069 (owner decision 611), adds ext-14, Google Postmaster Tools,
# and ext-15, Microsoft SNDS, which the mail breakers ask for <root>'s daily statistics and for the shared sending
# addresses' file, naming no network, and amends ext-4: the feed's one pull also syncs a second copy of the
# mirror to taskworker's host, where the breakers match URnetwork's own sending addresses.
# v59, updated 2026-11-18 for the owner's answer QD-1070 (owner decision 612), adds no row: ext-13's page events
# also come from api and taskworker, each paging a §21.8 notice its process committed, keyed by the notice's case.
# v60, updated 2026-11-19 for the owner's answer QD-1080 (owner decision 623), adds no row: dns-1 names each Team
# network's delegated _domainkey.<domain> apexes, kept with the verified domain's row, and dns-2 a Team domain's
# delegated selector names among the query names an edge answers; no column, family or proto field changes.
# v61, updated 2026-11-19 for the owner's answer QD-1096 (owner decision 634), adds no row: api-7's folded indexer
# designations carry their IndexerSet header's nonce, 16 random bytes api already sees in the entry.
# v62, updated 2026-11-19 for the owner's answer QD-1113 (owner decision 643), adds no row: evs-28's held drop keeps
# its drops/ entry until its deletions finish, outside the table's 64 KiB, unlisted once the 30 days an ended drop's
# entry is kept have passed from its move to held.
# v63, updated 2026-11-20 for confirmed ACL writes (amendment to owner decision 141), records the signed EXACT_HEAD flag in evs-12
# and the host capability returned by a fresh single-ref read in evs-3.
# v64, updated 2026-11-21 for owner decisions 654, 655, 656 and 658 (the owner's answers QD-1126 to QD-1128,
# QD-1130, QD-1132 with QD-1137, and QD-1154), adds no row: evs-28's held entry leaves the listing where
# the 64 KiB bound would evict its done twin, and each held job keeps its own record in the table, which per
# job already covers; smtp-6 names api's lookup, at each GET /network/dns, of whether a Team custom domain
# answers each of its published selectors, never stored; evs-12's flags add COMPLETION, a completion ERASE's
# (format 2); and smtp-2 names the envelope_domain the edge derived, which its preamble result names back to
# the sidecar.
# v65, updated 2026-11-21 for the owner's answer QD-1165 (review-fix-tls-delegated-challenge-handoff), adds to
# cert-1 network_tls_custom_challenge, a delegated DNS-01 challenge's receipt per domain and claim, which api
# captures for the certs worker and the worker completes with the serial its write took, kept at most the
# challenge's hour.
# v66, updated 2026-11-21 for the owner's answer QD-1171 (owner decision 686), adds no row: api-5's internal
# lookup of sidecars' current clients is POST /internal/gate/sidecar-identity-clients, on api's internal gate
# prefix, which the lb refuses from outside, for the gkm and mxedge classes' bearers; what it sees and logs is
# unchanged, and no column, family or proto field changes.
# v67, updated 2026-11-22 for the owner's answer QD-1186 (e2e-gkm-concurrency-reform-old-group-claim), adds to
# gkm-1 a re-formed group's closing marker, gkm/<group_id>/closed, the re-form's GroupForm byte for byte, written
# before that form, and each closing's verdict, gkm/<group_id>/closing/<h>, that form's bytes again or none, both
# kept until the repo's shred; they show nothing the GroupForm chain does not, and no column, Redis family or
# proto field changes.
# v68, updated 2026-11-24 for DESIGN-COMPUTE.md §14.6 (CARCH-M11-03) and the owner's answers QD-1252 and QD-1367
# (compute-plan-money-schema-gaps, compute-plan-redis-family-rows), adds compute-1 to compute-11, the compute
# extension's rows, whose § are DESIGN-COMPUTE.md's: remote calls and their holds; lots, promotion codes, payers and
# the compute terms; charges and the account; enclaves; what the broker relays in transit; budgets; provider balances
# and gamma; disputes; collateral; and web searches and their outcome counts. It amends api-7 and evs-1 with the repo
# kinds agents and agent (DESIGN-COMPUTE §20.4) and listeners (§26.6), and api-7 with the projection's compute
# fields, ProjectionSettings.auth_features and {scf_<network_id>}, each sidecar's stated authorization features
# (§16.4, §16.6). Where §14.6 names no store or retention, a row states CARCH-M11-03's reading: the account under
# compute-3, the provider tables under compute-7, the terms kept for the network's life, and the budget counters,
# capacities and search counts kept as long as the period they count. compute-5 also lists what the broker carries to
# an enclave's VM, never stored (compute-plan-enc-readings, QD-1243).
# v69, updated 2026-11-24 for the owner's answer QD-1388 (cacl-m11-04-compute4-create-label-price), adds to
# compute-4 the label and price per hour kind 19's create action shows the broker, the catalog's own values for
# its shape and provider, which the broker holds already and compares with what the person approved; no column,
# Redis family or proto field changes.
# v70, updated 2026-11-24 for DESIGN-COMPUTE.md §28.15 (owner decisions 783 and 784, CO-45 and CO-46), adds
# support-1 to support-3, what URnetwork's feedback service, FB's, holds of the sidecar's support client: the
# support conversation, which the owner chose to have fully read by the platform, every message, file, log
# bundle and reply in plaintext beside each item's and event's fields; the support push hints; and a rate
# counter per salted bucket of source addresses. They stand under FB's G4, which may narrow them, and no
# column, Redis family or proto field of this design's servers changes.
# v71, updated 2026-11-25 for owner decision 786 (the owner's answer QD-1400), adds no row: api-13's
# connected_sidecar set is added to at connect by one script that counts it under the limit, the resident poll
# refreshes it and enrollment reads it alone; no value, field, Redis family or ttl changes.
# v72, updated 2026-11-25 for owner decision 795 (CO-49) and the owner's answer QD-1409
# (compute-plan-model-mirror-store), adds compute-12, the api's mirror of the public model files and their chunk
# indexes, by SHA-256, which the model routes answer and compute_model_mirror writes, holding no member, network,
# token or download history; the routes' per-address limit counts on api-3's address histories, so no Redis family
# is added.
# v73, updated 2026-11-26 for owner decision 783 (DESIGN-COMPUTE.md §28.9) and the owner's answer QD-1431
# (support-push-topic-hint-bytes), adds no row: api-6's wake classes take support beside mail, team, evs and core,
# so the push sender's queue and its vendor wakes name that class too, with a version and no id, as the others do;
# no value, field, Redis family or ttl changes, support-2 already naming the topic's hints.
# v74, updated 2026-11-26 for the owner's answers QD-1434 (skill-m11-01-repo-create-label-form) and QD-1237
# (compute-plan-catalog-versions), which SKILL-M11-01 and INFER-M12-01 published through check's additions, adds
# no row: api-7's repos with kind take each agent repo's keyed label, RepoCreate's and AclRepo's label_mac, the
# first 16 bytes of HMAC-SHA256 of agent/<name> under a key only the network's sidecars derive, a per-network
# value that names no agent and links nothing across networks (DESIGN-COMPUTE §20.7); and compute-7 takes the
# catalog route and compute_catalog_version, MG-C2's, each published version of the remote catalog and when it
# was published (DESIGN-COMPUTE §6.3), which every device lists and every remote charge is priced from. No Redis
# family or ttl changes.
# v75, updated 2026-11-27 for the owner's answers QD-1438 (carch-m12-01-compute-hold-row), which CARCH-M12-01
# published through check's additions, and QD-1452 (srch-m13-01-websearch-metadata-words), adds no row: compute-3
# takes compute_abuse_hold, MG-C1's, and its projection {cmp_<network_id>}:a, an operator's suspension of a
# network's compute every broker admission reads, with its reason class, when it was placed and resumed and the
# staff members' opaque reviewer ids, the projection holding the version and class alone, kept for the network's
# life as the account is (DESIGN-COMPUTE §17.2); compute-5 takes each admission's address, which the broker's region
# check reads in memory and keeps nowhere (I-13); and compute-10 takes the catalog version a search names, the
# payee and the authorization sealed between the device and the signer, ciphertext at the broker, and the asset,
# its chain and URnetwork's payer address and signature, public on Base, which the broker and the signer already
# handle (DESIGN-COMPUTE §21.5). One Redis family is added, {cmp_<network_id>}:a, and compute-3's ttl takes the
# hold's; no other ttl changes.
# v76, updated 2026-12-01 for owner decision 816 (Community's storage is local only), adds no row: a Community
# network's EVS repos and gkm's objects live in its local stores on its own devices, so the evs-* and gkm-*
# rows hold nothing of it, nor api-7 its log, rows or head, outside a downgrade's or lapse's grace (§20.7)
# and an upgrade's adoption (the preamble's Community paragraph); api-7 takes its store row (network_store:
# the holder's sidecar_id and the store Genesis's SHA-256), routing metadata as mx-3's receiver row is, both
# rows dropped again by v78 before release;
# api-6 and connect-4 take a Community store holder's hint requests (POST /sidecar/hint: each target, the
# evs:<repo_id> topic, its push sequence and kind, never hint bytes), which api-13's rates count; api-4 sees
# a Community revocation's Signed SidecarRevoke with the revoking device's remove-client, kept nowhere;
# api-7 shows IndexerSet.store and IndexerRow.store, and an upgrade's adoption upload; evs-29 keeps a merged
# repo's EvsMoved statements; api-11's exchanges carry no evs or gkm audience for a Community network
# outside its grace; api-13's stored bytes count one only in its grace; api-15 takes no Community ack;
# sock-1 sees each store holder's evs/store listener; tls-4's published names come from a Community
# network's live tls/ registrations; mx-3 names its one mail receiver; and connect-1's control class is moot
# there, its clients' contracts passing as Network data. One table, network_store, which v78 drops, and the
# proto fields IndexerSet.store and IndexerRow.store are added; no Redis family.
# v77, updated 2026-12-01 for owner decision 817 (the apps' cloud setup wizard), adds no row: api-7's
# capabilities show bit 4, persistent_disk, on a cloud enclave's admission; a cloud VM is a client like any
# (api-4), enrolled by a single-use auth key of at most 15 minutes (api-11); no cloud credential, token or
# key, and none of the cloud's billing, reaches any server; one proto value, SidecarCapability's 16.
# v78, updated 2026-12-01 for owner decision 816's last answers (19 to 26), adds no row: api-7 no longer keeps
# a Community network's store row, nor mx-3 its receiver row, both dropped before release with the
# network_store table, mail_network.receiver_sidecar_id and their routes, devices finding a store's holder and
# the mail receiver by the sockets service's listeners list (answer 23); sock-1's evs/store listener carries
# its store Genesis's SHA-256 beside its mark, under its signed claim; sock-2 takes each list call's caller,
# name or token path and page; and a pairing of two islands (answer 19) shows the servers only what sock-1,
# sock-2 and connect-1 already hold, the pairing route's stream to an island's evs/store, its admissions and
# its unpairing (SidecarRevokeReason 5, unpaired, which no remove-client carries) living in the islands' logs
# on the devices. One proto value is added, SidecarRevokeReason's 5; no table, column or Redis family.
# v79, updated 2026-11-30 for the owner's answers QD-1474 (dns-edge-reports-edges-redis-row), QD-1476
# (bal-m12-21-direct-mismatch-row), QD-1461 (srch-m13-03-signer-redis-families) and QD-1374
# (compute-plan-search-suspension-clear), which dns-edge-reports, bal-direct-mismatch-register, srch-m13-03 and
# SRCH-M13-08 published through check's additions, and QD-1475 (infer-m12-05-receipt-failure-counts) and QD-1460
# (ctest-m12-04-cmpa-key-families), adds no row: dns-1 takes {dns}edges:<root>, each connect block's last report,
# its host and block names, the NS it answers behind, its served serial, whether its host's signer answers and its
# probe verdict on each lb interface, kept an hour after its post as soft state (owner decisions 808 to 810);
# compute-1 takes compute_direct_mismatch, MG-C1's, one row a direct call whose provider served another model than
# the declared entry, with an operator's review, kept 400 days as disputes and deleted with the network, the
# costliest worst case an operation row holds among its price read, and {cmpp_<k_p>}'s UTC-day counts of a direct
# provider's settled calls and failed receipts, the failures by network, 48 hours (DESIGN-COMPUTE §6.6, §9.11);
# and compute-10 takes {cmpa}'s keys {cmpa}t:, {cmpa}r: and {cmpa}lease:, the colons search_tickets.go takes
# with QD-1460's change, the search signer's own {ssg}n:, {ssg}t: and {ssg}x:, and a sanctions record's review
# time and reference. Seven Redis families are named: {dns}edges:, {cmpa}t:, {cmpa}r:, {cmpa}lease:, {ssg}n:,
# {ssg}t: and {ssg}x:; dns-1's and compute-1's ttls change. It also carries tls-5, the visitors' accept-charge
# grants (owner decisions 812, 813), which the owner wrote into the block on 2026-11-30 with no version of its
# own: a new row, network_tls_charge_grant and Redis {tcr_<grant_id>}, served from M6 (§13.17), which
# tls-signin-wire backs in testdata/metadata/fields.yml with the charge bind's fields. It was v76 until
# design-merge-814 merged the owner's v76 to v78 ahead of it.
# v80, updated 2026-11-30 for owner decision 906 (the owner's own words, QD-1479) and the owner's answer QD-1491
# (compute-plan-payout-metadata-row), the compute plan's row CA-106, adds no row: compute-7 takes compute_payout,
# MG-C2's, and its job, URnetwork's payouts to the providers that take no gamma, each with its provider, rail, asset,
# chain, amount and USD cost, the venue's order and withdrawal ids, the provider's deposit address and the
# transaction, public on chain, the credit the provider reported and an operator's reference for a card or invoice
# payment, kept 7 years with the rest of compute-7 (DESIGN-COMPUTE §10.10 as QD-1479 amends it). Ahead of
# GAMMA-M12-08, which builds the table; no Redis family or ttl changes. It was v77 until design-merge-814 merged
# the owner's v76 to v78 ahead of it.
# v81, updated 2026-12-03 for owner decision 821, adds no row: a signing key is now an Ed25519 and an ML-DSA-65
# half, so api-7, gkm-4 and gkm-10 hold its bytes or its hash where they held an Ed25519 key's; api-7's identity
# lookups gain GET /sidecar/signing-key/<hash> (caller and hash), which answers an admitted key's bytes; and sock-1's
# lease keeps the listener's ticket_key, a random 32-byte MAC key it was given. No table, column or Redis family.
# v82, updated for CO-86 and CO-87 (DESIGN-SECOND-PASS.md entry 11, §15.9.1), adds dns-1's mail_dns_check, the mail
# records check's state for each record of a mail domain's set, public DNS facts, and the delegated name a Team
# domain's DKIM now takes, ur._domainkey.<domain>; api-3's network_domain gains its mail delegation's state and its
# DNS host's Domain Connect provider id, and its DMARC management under Manage for me (CO-88), whose record dns-1
# serves and whose reports' sources, as /24s or /48s with their counts and results, smtp-5 keeps 60 days in
# smtp_dmarc_source; smtp-6's lookup at each GET /network/dns reads the check's state; ext-3 names the devices' key
# checks and the zone watch's cadence; and ext-16 is new: the DNS hosts of Team domains, and the registries above
# them, which see URnetwork's queries for the domains' mail names and Domain Connect's template.
# Entry 11 named it v80, quoting the list at v79; it follows v80 and v81 above, which its fold found in place.
# v83, updated for CO-105 (DESIGN-SECOND-PASS.md entry 17, DESIGN-COMPUTE.md §45), adds ext-17, GitHub,
# which sees each release download, install.sh's and `ur update`'s, and widens ext-11 to `ur update`'s daily
# read of latest.json on ur.io. No table, column, Redis family or field is new.
# Entry 17 named it v81, quoting the list at v80; it follows v81 and v82 above, which its fold found in place.
# v84, updated for the built storage answers (owner decisions 816 and 817) and QD-1856, adds no row: evs-1's
# repo/ takes a migration's states arriving, moving and moved, each with the migration's id, moved with its
# destination's mode, and a moved repo's tombstone kept for its store's life (QD-1556, QD-1714); sock-1 keeps the
# expiry a Community tls/ registration states, which that network's time box reads (QD-1576); api-7 takes
# network_config_handback, a paid renewal's hand-back of the hosted log, and its receipt (QD-1569); the
# Community note names mail_network, of which api keeps no receiver row, while the edges' routing and key state
# stays (QD-1565); and api-14's actions keep the machine flagger behind a host_kill (abuse_action.flagger_id) and
# compute-1's operation rows the drop of their projection (compute_op.projection_dropped), the words server's
# schema guard maps those columns by (QD-1856). One table is new, network_config_handback; evs-1's and api-7's
# ttls change; no Redis family is new.
# api-7 also sees AclRows.implicit_admission_tag_ids. The inventory seal
# ServiceSettings.implicit_tag_inventory_sha256 stays in the encrypted config head
# (QD-1587, QD-1754, QD-1801).
# v85, updated for TLS sign-in (QD-1867, QD-1868), the C13 seal and contract retries
# (QD-1872, QD-1965), adds no row. api-7 and api-10 carry the
# predecessor and publication nonce and connect-1 keeps the sidecar mark on a repeated request.
# On every plan cert-1, cert-2, dns-1, dns-2, smtp-1, smtp-5, smtp-6 and ext-16 cover verified custom
# domains. Direct MX and Team scope administration retain their own gates (CO-130).
# support-1 and support-3 cover URnetwork feedback, cleanup, retries and triage (QD-1690, QD-1691, QD-1968,
# QD-1970, QD-1996). compute-1 and compute-7 cover the direct USD and prepaid USDC stores, TEE grants,
# provider balances, operator payments, reconciliation and the chain stop (QD-1636 to QD-1638, QD-1738,
# QD-1739, QD-1793, QD-1797, QD-1966). compute-10 keeps the signer's independent operator revision
# (QD-2004). QD-2020 shares the prepaid store with a distinct Chutes gamma account.
# compute-2 keeps a crypto lot's invoice id. compute-4 covers monthly and storage reserves, retained for
# 400 days (CO-129, CO-139). compute-3 records the part of a direct charge past its budget reservation
# (QD-1713) and retires a deleted network's closed account with its last day (QD-1700).
# Apply the shortest applicable lifetime to each row and field before writing a logical backup (QD-2003).
# Keep new primary MG-C1, MG-C2, MG-C3 and MG-F1 data and descendants out of main. Project eligible
# data in the same exported snapshot, omitting kind-6 detail and its lot draws, seven-day feedback
# references and bundles. Preserve authorized holds. Restore under restore_hold and reconcile surviving
# authority before lifting any hold. Physical copies need independent evidence of timely expiry (§21).
# api-13 distinguishes uncharged grace starts and warnings from storage on credits (QD-1549, QD-1933).
# It also keeps that a failed payment began a lapse's grace, payment_failed, and no other reason (§20.7).
# v86, updated 2026-12-18 for entry 29 (QD-1703). This entry distinguishes the three Cathedral room launch fields from the broker’s first reply.
# The create request carries the bootstrap and its hash. Only the hash belongs in compute-4.
# v87, updated 2026-12-19 for balance stops (QD-2225, QD-2226). The two private compute-4 fields keep the existing lifecycle retention.
# v88, updated 2026-12-19 for catalog claims (QD-2233). The published seller claims and tier terms keep compute-7’s existing retention.
# v89, updated 2026-12-19 for mail policy hosts and check history (QD-2239 and QD-2243).
# The existing dns-1 row covers policy MX names and withdrawal time, and up to 30 days of check results.
# The admin event rules and the separate 90-day duties for departed domains stay in force.
# v90, updated 2026-12-23 for the spend view's window, 30 days in place of 7 (DESIGN-COMPUTE.md §9.13). What compute-3
# holds, and for how long, is unchanged.
# v91, updated 2026-12-23 for mail in the browser (owner decision 1150). ext-3's resolvers also learn that ur.io's page
# asks. Not built yet. ext-3 also says what a receiver's questions about a message carry, which is as before. mx-1: the mail
# edge is to ask no resolver about a sender. Built, not joined yet.
# v92, updated 2026-12-24 for an application's end, a team's charges and deleted accounts (owner decisions 1131, 1145,
# 1167). api-11 gains the mark of an application's end, api-2 a team's switch for charges at other people's sites. evs-*,
# gkm-* and api-7's rows of a deleted account go from 20 minutes after the deletion. Built in the server, not joined yet.
# ext-18 is new: a git host outside URnetwork that a person listed (owner decision 1146). In the core, in no app yet.
# v93, updated 2026-12-24 for who holds a network's log (owner decision 1188). api-7 gains when our servers took it, when
# its person moved it home, and since when new networks keep their own. In the server, not joined yet.
# v94, updated 2026-12-24 for releases of `ur` on GitHub (owner decision 1149). ext-17, GitHub, also sees `ur update`'s
# daily read, and ext-11, Cloudflare in front of ur.io, no longer does.
# v95, updated 2026-12-24 for the compute policy's address (owner decision 1199). ext-19 is new: the storage at apt.ur.io,
# which serves the policy and its tickets in ur.io's place. Nothing is published there yet.
# v96, updated 2026-12-24 for joining a team. api-3 gains the proof that an invited person's device sends to the device
# that invited them, which our server carries and can't check. In the server, not joined yet. ext-19 also says that a
# device asks again when its ticket or its policy has run out.
# v97, updated 2026-12-24 for a Team's invites. api-3 names who made an invitation and, once it is accepted, the person,
# the membership and the number of keys it gave, so the same person can ask again after a lost answer. In the server, not
# joined yet.
# v98, updated 2026-12-24 for the files of the models that run on a device (owner decision 1278). compute-12: they stand
# in config as a dated version, and the api serves them from there. The object family in the blob store and the taskworker's
# job go, and the code has neither any more (2026-12-25).
# v99, updated 2026-12-25 for what a preservation hold keeps of a repo whose copy on our servers is removed (owner decision
# 1284). evs-19 gains held/, where such objects stand until no hold covers the repo, and evs-1 how far the removal has
# come. Moving a network's storage home isn't switched on, so held/ is empty.
# v100, updated 2026-12-25 for the seats a Team buys (owner decisions 911, 922 and 929). api-13 gains what each
# subscription pays for, each month's data of those seats and each change of them, with who asked for it; api-3 a member's
# wait for a seat and the role the invitation named. In the server, not switched on.
# v101, updated 2026-12-25 for deleted Burner addresses, whose mail bounces at once (owner decision 1301). dns-1 will hold
# a null MX at each burned label, for good, from which dns learns that this label existed and takes no mail. Written, and
# in no release.
# v102, updated 2026-12-25 for mail that an Owner or Admin turned off for the whole network (owner decisions 1166 and
# 1257). mx-3 gains mail_network_off: which network, by whom and when, until an Owner or Admin turns mail on again.
# v103, updated 2026-12-25 for the same burned labels (owner decision 1301), whose code is written: dns-1 says so.
# v104, updated 2026-12-25 for an auth key's name (owner decision 1330). api-11 holds it sealed: we learn that a key has
# one, and not what it says. Written, and in no release.
# v105, updated 2026-12-25 for the roles a Team makes for itself (owner decisions 1286, 1290). api-3 gains the management
# rights that those roles give a member, read from the network's signed log. In the server, not switched on.
# v106, updated 2026-12-25 for the new mail proof (owner decision 1214). smtp-2: the key set's id becomes the proof's
# version, and the commitments are SHA-256's. smtp-7 is withdrawn: no device fetches a key set.
# v107, updated 2026-12-25 for a burned address that nobody deleted (owner decision 1301). dns-1 gains
# network_dns_burned_label: which device burned which label, when, and when that was taken back. Written, and in no
# release.
# v108, updated 2026-12-25 for moving a network's storage from its own devices to our servers (owner decisions 1322, 1348).
# api-7 gains two tables: where the move of the log stands, and what each device last told of its progress. Written, and
# not switched on.
# v109, updated 2026-12-25 for what the network's signed log holds in clear for five parts of this release. api-7 gains
# the management rights of a Team's own roles and who holds them (owner decisions 1286, 1290), a device's own store given
# over to the hosted store (owner decision 1339), which Delegations are a Go app's and whether members' Go apps may join
# (owner decision 1301), the privacy tiers a network allows (owner decision 1301), and up to where a report left an
# Owner's recovery code in effect (owner decision 1350). Written, and in no release.
# v110, updated 2026-12-25 for the mail to an Owner whose recovery code was used in a Team (owner decision 1377). ext-10
# names it; the mail's row in the account message outbox is as every notice's and goes a week after it was written.
# Written, and in no release.
# v111, updated 2026-12-25 for limited sign-ins (owner decision 1356). api-11's sign-in code says whether a limited
# sign-in made it, for its own few minutes, so that the code signs in with a limited one too. Written, and in no release.
# v112, updated 2026-12-25 for where a network is billed (decision 1390). api-13 keeps when a payment of a network last
# came from inside the EEA and the UK and when one last came from outside, never which country, and its devices read a yes
# or a no. Written, and in no release.
# v113, updated 2026-12-25 for the first rules on an Owner's recovery code in a Team (owner decisions 1376, 1381 and
# 1392). api-7 names the time of a recovery binding's entry, by which its age is judged, the entry from which on an
# Owner's recovery by it takes its signatures, and whether an open one goes in by the code alone. In the code, the last
# being changed there, and in no release.
# v114, updated 2026-12-26 for the support conversation of a deleted account (DESIGN-COMPUTE.md §28.15). support-1's every
# message, reply, file and log goes with the account, as its feedback does, not only 180 days after its end. Written, and
# in no release.
# v115, updated 2026-12-26 for what a moved store brought into a network (decision 1439). api-7's merge entry and its row
# name each repo that came, with one digest over its refs' heads and one over the signed form that carries its keys, and
# evs-29's EvsMoved the way from its ref to the first of them. Written, and in no release. v114 is the support
# conversation's.
# v116, updated 2026-12-26 for a person's browsers (owner decision 1436). api-7 names the capability bit that says that a
# member's device runs in a browser, in its admission and in the Genesis of a network that a browser founds, and api-5 the
# same word in the device's identity binding. Written, and in no release.
# v117, updated 2026-12-26 for a Team's open invites and a refused device (owner decision 1452). api-3 names whom an open
# invitation is shown to, and that it goes at once where one of them takes it back; what api keeps of it is the same. A
# refused device's join goes with its client, and api-8's event names the two devices. Written, and in no release.
# v118, updated 2026-12-26 for shares with other networks (numbers 1434 and 1438 of the release's record). api-7 names the
# device that asked for a share's grant, and what a base says that renews a share's signer: the share and the hash of the
# signer file it replaces. api-9's invite stands until its window closes. Written, and in no release. v114 to v117 are other
# changes' of that day.
# v119, updated 2026-12-26 for the address of support (DESIGN-COMPUTE.md §5.4). ext-19 also sees a device whose person or
# agent has turned to support, since the signed policy names support's address. Written, and in no release.
# v120, updated 2026-12-27 for two web search engines (decision 1498). compute-10 names the engine a search asks, Brave or
# Parallel, which the signer keeps with a nonce and in its day totals. compute-11's reports say the outcomes by engine too,
# with how often one was passed over and why, which only a service metric counts. Written, and in no release.
# v121, updated 2026-12-27 for the end of a plan (owner decision 1504). api-13 keeps the day a network's plan ended, whether
# the person chose it, and since when nothing pays for what the network stores with us, which the deletion of URnetwork's
# copy is to be counted from. Written, and in no release.
# v122, updated 2026-12-27 for the copy of every support message that a person on duty reads (decision 1540; DESIGN-COMPUTE.md
# DESIGN-COMPUTE §28.13). support-1 keeps who on duty read each message and when, on the message itself: there is no second copy of it. A
# hold keeps a network's support messages past their time, and no dump holds them. Written, and in no release.
# The preamble's Community paragraph now covers Pro without a compute plan too (CO-125).
# v123, updated 2026-12-27 for the joining of two lines of work that had each counted on from v89, adds no row. What the
# other line changed, v90 to v107 by its own count, follows; its v93, v94 and v98 are not taken, since an invited
# person's first device and a Team's bought seats follow v96, v97 and v100 above.
# The other line's v90, updated 2026-12-22 for a month reserve its person turned off (DESIGN-COMPUTE §48.13). compute-4 keeps the choice as long as the enclave's row.
# The other line's v91, updated 2026-12-22 for MCP enclaves (DESIGN-MCP §51.7, §51.27). compute-4 names which enclave is a network's MCP enclave, until that enclave
# is deleted, and one count over all networks.
# The other line's v92, updated 2026-12-22 for the device a store sold a compute tier on (DESIGN-COMPUTE §48.6). compute-6 keeps its sidecar's opaque id with the tier.
# The other line's v95, updated 2026-12-22 for Burner's spam reports (QD-1768, QD-1819; §21.8), adds no row: api-14's headers until
# their join, its attempt histories POST /abuse/mail-report's too, and smtp-5's complaint of one, which names no reporter.
# The other line's v96, updated 2026-12-22 for an enclave's charges (DESIGN-COMPUTE §9.6, §11.6), adds no row: compute-4's row names what
# they are booked under.
# The other line's v97, updated 2026-12-22 for a beacon's evidence and a model short of instances (DESIGN-COMPUTE §4.3, §5.6), adds no row:
# compute-1 names whose nonce a TEE call's evidence answers, and compute-7 the mark on such a model.
# The other line's v99, updated 2026-12-23 for a wallet that signs in with two signatures (§2.6; DESIGN-MCP.md §51.5), adds no row: api-1
# keeps, with a sign-in wallet, the public half of the double key its network registered.
# The other line's v100, updated 2026-12-24 for a compute tier changed on Stripe (DESIGN-COMPUTE §48.6), adds no row: compute-6 keeps the
# last change api sent Stripe for a network 10 minutes, so a repeat of it charges once.
# The other line's v101, updated 2026-12-24 for a team whose IdP is gone for good (§7.6), adds no row: api-3 keeps the fresh TXT value by
# which such a team proves its domain again, for 48 h at most.
# The other line's v102, updated 2026-12-24 for one payment for one change of a compute tier (DESIGN-COMPUTE §48.6), adds no row:
# compute-6 keeps the network's last Checkout of a tier 70 minutes, so a second ask is answered the same page.
# The other line's v103, updated 2026-12-24 for an import older than what a device has read (§11.13.1's older row), adds no row: evs-29
# keeps a repo's import, the signed list of the versions its export held, and evs-7 shows that a read asks for it.
# The other line's v104, updated 2026-12-24 for an approver's answer that no log carries back to its requester (§16.8; owner decision 447),
# adds no row: api-7 shows whom such an answer is for and its padded length.
# The other line's v105, updated 2026-12-24 for a person the team's IdP provisions before they join (§7.6), adds no row: api-3 keeps, with an
# invitation, the opaque id the IdP was answered for the person, so that what the IdP says of it later reaches the member.
# The other line's v106, updated 2026-12-25 for a direct call asked for again just after it settled (DESIGN-COMPUTE §6.6), adds no row: compute-1
# keeps, for at most an hour, that a request was served, with no nonce.
# The other line's v107, updated 2026-12-26 for a session's claim over a store's read-only period (§11.9; DESIGN-COMPUTE §7.10), adds no row:
# evs-9 tells a network's own devices for how long the store has taken its writes, and remembers for 1 h when it began to.
# v124, updated 2026-12-27 for what the first launch adds (owner decision 1593) and for the end of a removed device's sign-in
# (owner decision 1592). api-5 keeps with each binding the app's own client and the session of the sign-in that the device
# lives on, and api-7 the ids of the removals appended here whose effects are owed; api sees, and keeps nowhere, which other
# devices a removal, or the question before it, may leave a sign-in to. For a network whose log is at home api-5 also keeps
# which devices were let in, by whom, and the public halves of their presence keys (owner decision 1610). connect-2's
# direct connections between a network's own devices are on, and its direct_links turns them off (owner decision 1593). api-1 names a sign-in for one command of ur and the
# plans paid twice, api-3 a Team's sign-in keys and the groups that its provider sends, api-9 each side's signed statement of
# a share, api-11 the one use of a signed act on a member, api-13 the end of what a network stores after its plan and the
# mails about it, compute-6 another plan from the next renewal, and smtp-2 the address that URnetwork's own test mail asks
# for. api-18 is new: claims, reports and cases about a network's name.
# v125, updated 2026-12-27 for what a history comes back without after a site loss (owner decision 1612). evs-12 names with each
# version that a device sends back the segments that came with none of their bytes and the deletions that took them, and what of a
# ref is lost; evs-3 the first such version of a ref and a flag on each, and evs-1 the refs with content nothing explains.
# It also takes out what one method for a repo's keys, deliveries, leaves without use (owner decision 1598): gkm-2, gkm-5,
# gkm-6 and gkm-10 are withdrawn, since there are no commits, Welcomes, external commits or acks; gkm-1 loses epoch 0, gkm-4
# the KeyPackages and their claims, gkm-7 the GroupInfo and the leaf wraps. gkm-4 keeps a lapsed ReaderKey for 400 days,
# whose age says when a browser was last open (owner decision 1593). Written, and in no release.
# v126, updated 2026-12-27 for what an overwrite replaced on a drive whose answer was lost (§19.6; D-OPS-20), adds no row:
# evs-10 names the copy an overwrite keeps of the version it replaces, in the place and within the time of a DELETE's. The
# line that wrote it on 2026-12-26 had counted it v108.
# v127, updated 2026-12-28 for the link to a program that a network's own storage serves (QD-1984), adds no row. sock-1 takes
# with the host of a program page, under the listener's signed claim, whose page it is, on which island the host was made and
# from when and until when the device says so. api-5 keeps, only for a network whose log is at home, whether a device was let
# in by its own person's word, and the agents' enclaves that a person's own device let in. Neither says anything of a program
# or a share. Written, and in no release.
# v128, updated 2026-12-28 for a new file's name under its push's own generation (decision 1657), adds no row. evs-11 has with
# each name in a table the number of the generation that seals it, where that isn't the path epoch's. evs-12's statement of the
# push shows it already. Written, and in no release.
# v129, updated 2026-12-28 for the device that has a network's own storage (owner decisions 1654 and 1661), adds no row. api-5
# keeps with the identities of a network whose own device keeps its storage which device that is, and which ones had it before,
# in turn: at each move, and as one goes on in a lost one's place. So no second copy goes on beside the first. Nothing says what
# any of them stores. Written, and in no release.
# v130, updated 2026-12-29 for how an app signs in through a team's provider (§7.6), adds no row. api-1 keeps the identity that
# the provider verified until the app that began the sign-in takes it, once, for at most 10 minutes. Written, and in no release.
# v131, updated 2026-12-29 for an Owner whom their own team's provider keeps out (§7.6), adds no row. api-3 keeps the repair they
# are given in place of a sign-in: whose team, who they are there and when it ends, for 10 minutes. Written, and in no release.
# v132, updated 2026-12-29 for how often an invitation is read (§7.5), adds no row. api-3 counts the reads of each invitation, by
# its id and by the caller's address hash, for 10 minutes. Written, and in no release.
# v133, updated 2026-12-30 for a team's sign-in codes and who claims a name (§7.6; DESIGN-NAMES.md section 8), adds no row.
# api-11 has with a sign-in code whether a sign-in through a team's provider made it. api-18 has in the case of a claim who the
# claimant is, whom they act for and where to write to them, and says when that address goes, and a reporter's words and
# address. Written, and in no release.
# v134, updated 2026-12-30 for a chargeback's review (DESIGN-COMPUTE §9.11), adds no row. compute-2 keeps when a chargeback took a
# lot's money back, and who of our staff reviewed it, when and under which reference. Written, and in no release.
# v135, updated 2026-12-30 for the checks against stolen cards, adds no row. api-1 names what they keep in Redis of the start of
# a card purchase, of a hold and of failed cards, and for how long. The platform has them apart from Sidecar.
# v136, updated 2026-12-30 for a member's suspension and SCIM id (§7.6), adds no row. api-3 names both columns' values.
# v137, updated 2026-12-30 for values that formats of the first launch carry and no row named (owner decisions 1496, 1590
# and 1593), adds no row: evs-1 names how far a mover has proven its copy of a repo, and what its proof says of a run of keys;
# api-7 direct_links, and the roles that follow a group at a Team's sign-in provider; api-9 the earlier statement that a share's
# statement carries for its signer; api-11 a signed act on a member as its request carries it; and smtp-2 the plan's limit that
# a held or refused mail met. Written, and in no release.
# v138, updated 2026-12-30 for the public skills and the commands that ur bash is missing (DESIGN-COMPUTE §60.4, §61.4), adds
# api-19. compute-12: the model routes serve the library's files too, and api answers with their signed statement, the same for
# everyone, so we learn that an address asked and nothing that anybody searches for. api-19 is the count, by day and by names
# that are public already, of a report that a person turns on. Written, and in no release.
# v139, updated 2027-01-02 for the unfinished speed tests of a client (connect-1), adds no row: it names their count in Redis and
# how long it stays.
# Each row gives service, store (tables, Redis families, object families, logs or memory),
# sees, why, ttl, and owner: the section that designs the value and states its ttl. Withdrawn rows keep
# their ids so citations resolve. Public: this list ships in DESIGN.md on the public sidecar repo (owner
# decisions 117, 118; §4.11) as D-TRUST-4's versioned document.
# File cluster: evs and gkm keep all durable state as objects in unversioned buckets, with no Postgres rows
# (owner decision 2); Redis holds only rebuildable soft state and verified caches (owner decision 136: evs-8,
# evs-24, api-7's {acl_}e); no backup of key slots or wraps (owner decision 90); no off-site copy
# (owner decision 94); the metadata tier grows by whole clusters, never pools, each repo placed on one at
# its creation (owner decision 145; evs-25).
# Community (owner decision 816), and Pro without a compute plan (CO-125; the servers' gates don't treat it so
# yet, 2026-12-24): a Community network's EVS repos, control repos included, and gkm's objects live only in its
# local stores, on its own devices (and sealed in a phone's iCloud or Google backup where its switch is on,
# or on its indexer enclave's disk in the person's own cloud; owner decision 817), which
# no URnetwork service holds or reads, so the evs-* and gkm-* rows, and api-7's log, rows and
# network_acl_head, hold nothing of it outside a downgrade's or lapse's grace (§20.7), when they hold its
# hosted copies until taskworker deletes them, and an upgrade's adoption, after which it is a hosted
# network; api keeps no row of its stores, and no mail_network row naming its mail receiver, the sockets service
# showing only their live listeners (sock-1); the edges' routing and key state, mail_host_key's receiver_sidecar_id
# and {mxr_}'s receiver ids, stays, refreshed from live registrations and no record of who holds the store (mx-3;
# QD-1565); a store's holder is the person's own device or cloud VM and has no row.
# Postgres: sidecar tables, with the network, user and client rows they name, go to their own daily off-site
# dump, kept 14 days, tables whose ttl here is at most 7 d excluded, so a row outlives its ttl, or its hold,
# by at most 14 d; tables that exist today also sit in the main dumps for about 4 months (ops-2, D-TRUST-7);
# the primary's physical working copies hold every table but the UNLOGGED edge records for at most 7 d (ops-2).
# Redis: sidecar families (§19.7) stay out of the rdb bundles (D-OPS-16); other families sit in them for
# about 8 months (ops-3).
# Holds (owner decision 133; api-14, evs-19): a preservation hold keeps one network's in-scope rows and
# objects that exist at placement until its kind's deadline: 90 d, renewable once, or 1 year for a §2258A
# report (api-14). Its scope is the network or 1 to 16 repo ids, server rows always held at the network
# (owner decision 527). TTL sweeps, GC, drop jobs and gkm's reconciler skip them, and copied_rows copies what
# drops or is overwritten on its own: rows of partitions that drop whole (tls-3, smtp-3, mx-2), connect-1's
# contract rows naming a client of the network (owner decision 529), the rows a network's or client's deletion
# removes, in its own transaction, the deletion reading as done (owner decision 526), and the in-scope Redis
# soft state existing at placement (evs-8's lease fields); evs-7's and ops-1's 7-day logs stay
# outside every hold. It collects nothing new, and users' shredding (--now, the 7-day timer, per-entry erasure)
# always proceeds, a hold keeping only the ciphertext a shred leaves (§11.12); a drop is no user's shredding,
# and its deletions wait with no sign of the hold (owner decision 184; evs-19).
# gkm rows give §10.6's visible values, as owner decision 115 confirmed them.
connect-1:
  service: connect (relays, residents) and api's contract service
  store: transfer_contract, contract_origin_linger, contract_close, contract_close_report (existing); the Redis contract-hole projection (existing), the Redis contract_create_request record for retries, the Redis relay-carried record of a client pair, and the Redis count of a client's speed tests without a result, speed_test_unfinished_<client_id>
  sees: source and destination client ids; contract ids; a relayed sidecar contract's payer_network_id, which its one INSERT sets (§20.6); ProvideMode (Network, Service, FriendsAndFamily); roles, principal, source subject, whether that subject is a sidecar client (source_subject_sidecar_held), source network, the contract class (control or data; §6.4) and the subject's WindowDelegation (subject, window client and key, target, expiry, share, its signer, the subject's identity key or its forwarding Delegation's key, and a share's ShareCert with its config generation, ShareSigner key and expiry, §17.9), all sealed in every mode (C13); per-party close reports (client, contract, bytes and the time each was received, a checkpoint at each idle receive-sequence exit among them), which pair the two clients; the contract-hole projection's client pairs, and for a repeated CreateContract the client and request ids, request fingerprint, claim token or created contract facts and seals including the sidecar mark, only the presence of a window delegation; while a relayed contract bound to a stream is open for a pair, that pair's relay-carried record (source and destination client ids, the bytes our relay carried from the one to the other, how many of them contracts have counted, and by each open contract's id the bytes carried when it was bound), which says nothing of what went direct; and per client, how many speed tests in a row were begun and gave no result, over all of its connections, never a speed or an address
  why: route, authorize, settle and meter transfers; issue Service only for Find-recorded pairs (§6.10.1), and control contracts only between two admitted sidecars of one network, neither revoked, parked nor suspended, for witnesses (§6.4, §8.10); a Community network's clients get Network contracts with no check but that both are its clients (§8.10; owner decision 816); debit relayed bytes (owner decision 10); begin no endless speed tests with a client that finishes none
  ttl: each contract_origin_linger row is removed at its contract’s deadline; contracts expire within 60 min; resolved ones go at the contract horizon, 35 to 91 d by its runtime control (server/model/contract_horizon_reaper.go, server.ContractRetention), from the partition cutover with their week; while the reaper is off, paid ones (shares) 7 d after payout and unpaid ones (Network, Service) at 300 d (server/model/subscription_model.go:47-52); a contract the reaper's keep rules hold stays until they clear; close-report evidence at the same horizon (server/db_contract_close_evidence_horizon.go); projection keys with their contract, and in ops-3's bundles, request claims 20 seconds and created request records one minute by default, a pair's relay-carried record with its last open contract and at the latest 2 h after its last write (server/model/relayed_contract_carried.go), a client's count of unfinished speed tests 24 h from the first, or until one finishes (server/model/client_unfinished_speed_test_model.go); a hold's copy excepted (api-14), the horizon reaper, the close-evidence horizon and the weekly partition drops waiting only while a hold placed before their range's end has an unfinished copy (owner decision 529)
  owner: §6.10
connect-2:
  service: connect relays (residents)
  store: memory
  sees: per frame, the outer source and destination client ids, size, timing, sequence and acks; per-peer handshake certificates and public keys; sidecar payloads only as ciphertext (Required, I-3); ControlId frames unsealed (connect-4); for a same-network pair with a direct connection, as any network has them unless its direct_links is off (owner decisions 296, 1593), relays see no frames of that pair, and the two sidecars learn each other's public addresses through ICE
  why: carry and acknowledge transfers; set up e2e sessions (§6.9)
  ttl: relay memory while in flight; no frame or dial record (§21.9)
  owner: §6.9
connect-3:
  service: lb, connect residents
  store: memory; network_client_connection and network_client_location (existing; server/db_migrations.go:603-615, :689-697)
  sees: client IP and port of each transport (H1 wss, H3, DNS-tunneled carriers); per transport, as for every client today, a row with client and connection ids, connect and disconnect times, the resident's host, service and block, a SHA-256 of the client's /29 or /56 under a fixed pepper (server/ip.go:84-97), its port, IP version and family intent, and the location and network type its address maps to
  why: carry the transport; connection state and location; the ephemeral reaper's disconnect time (api-4)
  ttl: addresses in memory while connected, never logged in the clear (I-13, R-OPS-4), the lb's access log holding no client address; rows until 8 h after disconnect (server/taskworker/work/network_client_work.go:93), and in ops-2's main dumps about 4 months; URnetwork can invert the hash, whose pepper never rotates
  owner: §19.8
connect-4:
  service: connect residents; api (sync routes, long-poll)
  store: Redis {scp_<clientId>} ver (hash), hint (stream, MAXLEN ~256) and n (counter); long-poll cursors in memory
  sees: per client, topic versions and hints for core, team, sock, tls, mail, dns, gkm, gkm:<group_id> and evs:<repo_id>, each hint at most 256 B of server-held ids, kinds and versions or client-sealed bytes, never content; PushReset (at most 48 versions); which client syncs which topic, and when; core, mail and tls versions are writers' clock times, and team's the authorization log position (§6.8's registry); for a Community network, the evs:<repo_id> hints its store's holder asks api to write (POST /sidecar/hint, §6.8), each with a version and kind and no hint bytes, and no team topic (owner decision 816)
  why: real-time push (X8 (b), owner decision 17); resync after gaps (§6.8); an unsigned raise of core's minimum secure version is a denial under I-4, never stored state, which a device bounds by its own compiled version (§6.4; owner decision 295)
  ttl: Redis keys 1 h (EXPIRE 3600 NX), outside the Redis bundles (D-OPS-16); versions live in their owners' stores; a poll cursor for one 25 s hold
  owner: §6.8
connect-5:
  service: connect relays (residents) and api's contract service, for §11.14's remote search (owner decision 175)
  store: none new; what connect-2's relay memory and connect-1's contract rows and close reports hold for the Network contracts, both directions, between an app host and an indexer it asks
  sees: per frame, the app host's and the indexer's client ids, size, timing and acks, every search request a 4,016 B body and every reply the requester's steps times 16,384 B, failures after parsing included; so when each "search more" and each further page runs, how many pages a search takes, and how long the indexer took to answer; from connect-1, the pair's contracts and close reports as for any peer's, so api's retained rows show when a phone searched through an indexer and how many 20 KiB exchanges it took, the that and when evs-26 concedes for "search more" (owner decision 609, which reverses owner decisions 176, 188 and 191); never a query, term, filter, repo named, hit, snippet or result count, all sealed end to end (I-3, I-19)
  why: phones ask a designated indexer (owner decisions 175, 178) instead of downloading all partitions, which evs-26 would otherwise show
  ttl: relay memory while in flight (connect-2); contract rows and close reports as connect-1, at the contract horizon, 35 to 91 d, and at most 300 d while its reaper is off
  owner: §11.14
api-1:
  service: api
  store: account, sign-in and payment tables (existing), with network_user_auth_wallet.double_public_key; network_idp_identity; Redis, for the checks against stolen cards (existing), the origins of card purchases, the holds on them, the failed cards of each buyer and the declined cards of each checkout
  sees: user id, verified email or phone, sign-in methods, a sign-in wallet's address and the public half of its double key where its network registered one, IdP identities (idp_id, sub), payment methods and balances, tier, verification state (network_verified, §21.7), cached as 0 or 1 in api-13's {sq_<network_id>}verified for 60 s with a 5 s in-process tier, Pro's two windows (ProCacheTtl, ProLocalCacheTtl); a sign-in that the person allowed for one command of ur at a terminal, listed among their sessions as kind terminal, at most an hour (§5.7); and the plans that a network paid for twice, each with its second subscription and what support decided (payment_reconciliation_event; owner decision 1601); of each start of a purchase by card at Stripe, the network that a signed-in buyer buys for and the keyed hash of the caller's address block (its /29, or /56 for IPv6), under the checkout's id and, the hash alone, under the network's, and the ids of the network's Pro checkouts; after too many failed cards, or one that Stripe blocked, that no purchase by card starts for a network or from an address block, by its keyed hash, or that a Stripe customer, an email, by its keyed hash, or a checkout is held; and the ids and times of Stripe's events of failed cards, per network, Stripe customer, payment or checkout, never a card
  why: sign-in, SSO, billing; stopping whoever tries stolen cards; the verification gate for public names and internet mail (owner decision 96)
  ttl: the account's life; IdP identities until removed (§7.11); existing tables also sit in the main dumps about 4 months (ops-2); each origin of a card purchase 48 h after it was last written; a hold 24 h, again from each further burst; failed cards 10 min after the last, a checkout's declined cards 24 h after the last; all of these in ops-3's bundles as other existing keys are
  owner: §7.6
api-2:
  service: api, dns
  store: network (existing; network_name), network_name_reclaim (existing), network_team, dns_label
  sees: network_id, network_name and its reclaim tombstones; the opaque label and the opt-in alias (owner decision 14), each with kind and state (live, retiring, tombstoned), and dns_label.certified_time, set by certs when a chain naming the alias is issued or registered; team settings, whether the team pays at other people's sites and when it last stopped among them; the team's SCIM bearer's SHA-256, while SCIM is on
  why: naming and routing (§12.5); takeover protection (I-14)
  ttl: labels and aliases never deleted (tombstoned), a changed alias retiring 90 d first (D-DNS-10); released names held 24 h (§7.12); team settings for the network's life (§7.5)
  owner: §12.5
api-3:
  service: api
  store: network_member, network_invite, network_invite_join, network_idp, network_domain, network_scim_change, network_idp_key, network_directory_group, network_directory_group_member; Redis {address_<hash>} attempt histories (existing; the ones every Public route's limit uses, under POST /auth/sso-discover's own key prefix), {sso_<state>} (sign-in flows), {ssocode_<hash>} (identities that a provider verified, waiting for their app), {sso_gone_<network_id>_<domain>} (a gone IdP's TXT value), {teamrepair_<hash>} (what an Owner whom the team's own provider keeps out may repair the team with) and the attempt histories of an invitation's reads, per caller address hash under POST /network/member-invite-read's own key prefix and per invitation under {invite_<invite_id>}
  sees: members (member_id, user, email, role, the management rights that the team's own roles give them, reauth_deadline, pending JIT state; for one who joined while every paid seat was taken, since when it waits, what its pending state is once a seat comes, and the role its invitation named; for a suspended one, since when, and since when its removal waits where the team's IdP ended it; for one who was there before SCIM provisioned the person, the id SCIM answered the team's IdP); invitations (hashed token, email until accepted, role, expiry, the member who made it; once accepted, the person, the membership and the time, how many enrollment keys it gave, at most 5, and the id SCIM answered the team's IdP for the person), an open one shown to whoever may invite somebody as its role, without its link; the proof an invited person's device sends to be let in (its sidecar, member and invite, a 32-byte MAC that api can't check, and the time), shown to the team's Owners and Admins, and to a device for its own member's invites, as unverified (§7.5; owner decision 1144); IdP configuration (issuer, client, vault-encrypted secret); verified domains (domain, TXT challenge, verification and daily check times), with each domain's acme_token, public in the customer's CNAME (§13.8's delegated DNS-01), its mail delegation's state (none, copied or through Domain Connect) and time, its DNS host's Domain Connect provider id, read from the public _domainconnect record, and its DMARC management under Manage for me (off, managed or leaving), with the policy it started from, its step and since when (§15.9.1); SCIM changes awaiting an admin (Team v1); discovery attempts per caller address hash, for 10 minutes (POST /auth/sso-discover's per-address limit, 30 in 10 minutes, keyed by the address's peppered hash; no domain or address held); an invitation's reads, for 10 minutes (POST /network/member-invite-read's limits, 60 in 10 minutes per caller address and per invitation, kept as the times under the address's peppered hash, alone and beside the invitation's id; neither the link nor its secret held); IdP sign-in flows in progress (state, nonce, PKCE verifier, IdP, network, the signed-in user that began one; 10 min, taken once); the identity that a provider verified, until the app that began the sign-in takes it with its code (IdP, network, the id, the address and the groups that the provider gave, whether it verified the address, the app's PKCE challenge and the end; found by the code's SHA-256, the code itself not held; 10 min, taken once); the repair that an Owner whom the team's own provider keeps out is given in place of a sign-in (network, user and member ids and the end; found by its word's SHA-256, the word itself not held; 10 min); the fresh TXT value by which a team whose IdP is gone proves its domain again (network, domain, value; §7.6); a Team's keys that sign its sign-ins at a provider (the private half sealed under a vault key, the public half readable by anybody at GET /auth/sso/keys/<network_id>, and when each came into use and ends; §7.6); and the groups that the Team's provider sends for its roles (their name and id there, and for each person in one the id, the address and since when)
  why: sign-in, roles and SSO (§7.5, §7.6); groups, tags, device names and admissions live only in the config repo (owner decision 46); discovery's limit bounds the IdP fetches a Public route makes api do; the limits of an invitation's reads keep its secret from being guessed
  ttl: members until removed; invitations until their end, at most 30 d, or until they are taken back, their email gone once accepted, and an accepted one gone sooner with its member; a device's proof until the device is admitted, refused or removed, or its member or network goes, at most 30 d; IdP rows until removed; domains, with their acme_token, while verified, dropped after 7 failed days; SCIM changes at most 7 d; a gone IdP's TXT value until it is used, at most 48 h; an Owner's repair 10 min; discovery attempt histories and those of an invitation's reads 10 min, a family that exists today and so also sits in ops-3's bundles; a Team's sign-in keys until a day after the next one is in use, or with their network; the provider's groups until it takes them back, the provider is removed or the network goes
  owner: §7.6
api-4:
  service: api; connect (contract gate); taskworker (the ephemeral reaper)
  store: network_client (existing), network_client_owner, network_client.acl_subject_client_id, network_client_lease; proxy_device_config (existing hosted mark)
  sees: each client's id, network, parent (source_client_id), device_spec, create and auth times; owner rows (owner user, member, sponsor, auth key, tagged, ephemeral, admin_refused, strict_exp, acl_enforcing, declares_no_egress, forward_only, and the 32-byte ClientKey public key that enrollment named, written once); acl_subject_client_id; each ephemeral client's lease (seen_time, its newest poll, written at most once per 300 s) and the SHA-256 of its close capability; the hosted-device mark; on a Community network, the Signed SidecarRevoke a revoking device sends with POST /network/remove-client (its subject, reason and signer), checked against the signer's identity key and kept nowhere but as the removal's admin event (api-8; §7.10, owner decision 816)
  why: enrollment and token refusal (§7.4), contract gates (§8.10), client counting (§20.8); reaping ephemeral clients by their newest disconnect (connect-3) and lease, or at once by a close beacon's capability (§18.8); a Community revocation's removal of the revoked client (§7.10)
  ttl: the client's life (top-level clients deactivated after 30 idle days and deleted 30 days later, children after 30 days unseen, §5.3); ephemeral clients, with no connection open, 30-36 min after their last poll and 35-36 min after their last disconnect (a 35 min threshold checked every 60 s), or at once on a close beacon (§7.7, §18.8); owner and lease rows go with their client
  owner: §7.7
api-5:
  service: api
  store: sidecar_identity, sidecar_identity_binding, sidecar_let_in, sidecar_enclave_let_in, sidecar_presence_key
  sees: sidecar_id, network_id, identity public key and algorithm, status, create and revoke times; of a network whose own device keeps its storage, which device that is and which ones had it before, in turn, from its first move on, with the tag of its enclave where it is one's start (POST /sidecar/storage-holder; owner decisions 1654 and 1661); append-only bindings (generation, client_id, client public key, dual signatures, time, whether the device says that it runs in a browser, and, for a device that a person signed in on, its app's own client and the session of the sign-in it lives on, so that its removal ends that sign-in); only for a network whose log is at home, which of its devices were let in, whose they are, by which device and how, whether by that person's own word, whether it is a browser, and when, the agents' enclaves that a person's own device let in, with their end (QD-1984), and the public halves of their presence keys with their end (POST /sidecar/let-in; owner decision 1610); identity lookups (GET /sidecar/identity/<sidecar_id>, with its pages of older bindings, and GET /sidecar/identity?client_id=, caller and target, and GET /sidecar/signing-key/<hash>, caller and hash; the internal POST /internal/gate/sidecar-identity-clients, by which gkm and other hosts without Postgres turn sidecar ids into client ids for §6.8's hints, logs no per-target record); and kept nowhere, the other devices of its member that a device's verified log admits, which it names with a removal it signed on Community and with the question what a removal would sign out (POST /sidecar/removal-preview, asked before a person confirms one and for an approval that would remove a device), with the device it is about
  why: durable identity across the reaper; peer binding checks (§5.5, §6.4); git committer resolution (owner decision 81)
  ttl: never reaped; deleted with their network; lookups only in ops-1's logs
  owner: §5.15
api-6:
  service: api; connect residents; owning services; the push sender (taskworker)
  store: sidecar_push_token (with slot, the Redis hash slot of the client's {scp_} tag, rev, the row's revision, and removed_time; a removed token's row kept as a tombstone); Redis {scp_<clientId>}tok, {scp_<clientId>}tokrev, {scp_<clientId>}ack, {scp_<clientId>}live, {scp_<clientId>}hb, {wake_<clientId>} counters, {wake_<sidecarId>}, {wakeq_<shard>}, {tokgen_<n>} (taskworker's 16,384 per-slot sentinels)
  sees: each client's APNs or FCM token and platform, its row's revision and, after the client's removal, when it was removed; per Redis hash slot, the run_id of the master that served it at its last reconcile; wake requests (POST /sidecar/wake, caller and target device of one member); whether a client's resident is live, and whether its stack acked each wake-class hint; whether an HTTP-only client polled in the last 300 s; wake triggers (client, topic, version, hint id, due time); per wake the platform, token, topic class (mail, team, evs, core, support) and version, send time and vendor result; a Community store holder's hint requests (POST /sidecar/hint, §6.8; owner decision 816), each its caller's client, target sidecar, evs:<repo_id> topic, push sequence and kind, never hint bytes
  why: content-free phone wakes from v0 (owner decision 88; §18.7, §19.4); the liveness of HTTP-only hosts, whose poll marker gates the reaper's lease row (api-4; §6.8, §7.10); a Community store's wakes for its sleeping phones (§6.8)
  ttl: tokens until replaced, or removed by an empty POST, on APNs 410 or FCM UNREGISTERED or with their client, each removal leaving a tombstone row (client_id, rev, slot; no token) and its tokrev, kept while the client lives and deleted 24 h after its removal; live markers 90 s, poll markers 300 s; no wake event stored (§18.7); token projections while the token lives; sentinels with no TTL, compared by taskworker's 60 s pass and rewritten when it reconciles their slot, outside the rdb bundles (D-OPS-16); acks 1 h; counters and the hourly wake key at most 1 h, triggers dropped after 60 s, metrics by platform, topic and result only (§19.4)
  owner: §18.7
api-7:
  service: api (verifier, token exchange) and every gate (CreateContract, sockets, tlsedge, certs, dns, smtpedge, mxedge, evs, gkm)
  store: proj/<network_id>/<n>/_ and projrows/<network_id>/<sha256>/_ (the first metadata cluster); network_acl_head, network_config_handback, network_log_hosted, network_log_rule, network_log_arrival, network_storage_move; Redis {acl_<networkId>}v, {acl_<networkId>}e (owner decision 136's verified read cache, n -> AuthEntry bytes from the newest base on) and {acl_<networkId>}q (the append limiter's counters; §7.9); while a site-loss restore runs, Redis {acl_<networkId>}r (members' devices' re-seed uploads and the resumed marker; §7.9, QD-724); Redis {scf_<network_id>} (each sidecar's stated authorization features, from its core sync, unsigned, for the turn-on prompt alone; DESIGN-COMPUTE §16.6)
  sees: "the authorization log's signed id-only entries (position, chain digest, kind, time), whose base headers carry the config_version, config head hash, folded_through, rows hash, rows_byte_count and threshold, the repos whose key holders the base's own config head change shrinks, the authorization features from the base that turns a Team's own roles on, the share with another network whose signer a base renews with nobody at the device, with the hash of the signer file it replaces, and each base header's tail verdicts (which of the entries since its fold took effect, and which completed a proposal); the network's Genesis (its network, config repo, owner member and sidecar, the owner's identity public key and time, and whether that sidecar runs in a browser); and rows (members with roles and their recovery bindings newest first (key hash, reason) and the position up to which a compromise report that no Owner signed left an Owner's in effect (owner decision 1350), the time of a binding's entry, the entry from which on an Owner's recovery takes its signatures, and whether an open recovery of an Owner goes in by their code alone (owner decisions 1376, 1392), for the membership's life, sidecar admissions with identity keys, admission, revocation and park positions, the reason for a revocation (SidecarRow.revoke_reason, QD-1561), the signer and position of each admission, AdmissionConfirm, OwnerConfirm, Delegation, recovery binding and key registration (§7.9's cascade), capabilities, among them bit 6, browser, on a member's device that runs in one (owner decision 1436), and each member device's live_since (the position from which it has been live), member or opaque tag ids, ephemeral flags, expiry and sponsors, each admission's time (the time of the entry it took effect at), every confirmation's signer and position with whether it lifted a park, and the span each compromise cascade held a sidecar in P (from and until positions), Delegations' signing and reader public keys, tag ids, max_admits and admissions, expiry, key drops and ends, and a forwarding Delegation's sidecar and host client id and key (owner decision 197), with its reader key's digest and supersession position, never the key itself (owner decision 202), a Go app's Delegation with 16 random bytes that mark it as one (DESIGN-COMPUTE §58.6), registered presence and SSH public keys with member and purpose, Team scope labels, open authority proposals with their signers, windows and kinds, the applied-id ring (the first 16 bytes of each applied statement's id with its position), each indexer designation folded into the projection rows while it holds, with its signer and position, its store flag (owner decision 816) and its IndexerSet header's nonce, 16 random bytes the entry already shows (owner decision 634), each device's own store given over to the hosted store, for the network's life (the SHA-256 of that store's Signed Genesis, the device, the move's 16 random bytes, the entry, the entry that ended it and who signed that, the sidecar ids and identity key hashes of up to 256 sidecars that wrote sessions there and that this log never admitted, and per repo that came, up to 2,048, its id, a digest over its refs' moved heads and the SHA-256 of the signed form that carries its keys; owner decision 1339, decision 1439), each of a Team's own roles that was given management rights, by its 16-byte id and never its name (the rights, the members who hold them, the entry and its signers; an emptied one names no right and no member; owner decisions 1286, 1290; and the position of the newest entry that took somebody out of it), each role that follows a group at the Team's sign-in provider, one of its own by that id, or Admin, Billing admin or Auditor (the SHA-256 of the group as the policy writes it and never its name, the entry and its signers; one that follows none any more keeps its row, without a group; §7.5, owner decision 1593), and the id-level settings self_admit and scim_signer (owner decision 205) and go_apps, whether the members' Go apps may join the network, and direct_links, whether the network's own devices may reach each other directly (owner decision 1593)) and their AclRows (has_document; with no document and implicit_tag_owners on, the direct-admission list, the ordinary tag ids of the implicit tag inventory an Owner or Admin reviewed, which an Owner's or Admin's own device admits a tagged sidecar under (QD-1587, QD-1754, QD-1801); the compute block's projected fields, its assurance floors, the providers allowed, the privacy tiers allowed, the direct providers stopped, the enclave shapes, budget amounts with their subjects and the search day cap, and ProjectionSettings.auth_features, the authorization features a head turns on (DESIGN-COMPUTE §16.4, §16.6); opaque tag and group atoms mapped to member and sidecar ids, an atom's id being 16 random bytes the config's sealed tables hold beside its name, derived from no key; a tag atom's owners as member ids (QD-172); derived atoms for the selectors no table names, each over a member, sidecar, client or network id, a role or a principal, values the server already holds, and a target naming a legacy client by its id (QD-170); rules with targets and, apart from them, via subjects (QD-764), actions, whether a rule limits ports (never which), socket token paths, during a K_sock rotation the previous key's beside the current key's until the head that clears the previous key, which links the two for as long as those rows are kept, at least 30 days (owner decision 334), public names, audiences, publish rules' application modes (http or raw) and raw link grants' client-certificate SPKI SHA-256, which a requested grant's GrantActivate also shows (§8.4, §13.7, §16.6), and expiries; request rules with approver atoms (autogroup:dst-owner among them) and counts, expiry bounds and evidence channels, and the document's default evidence channels for an action no request rule names; the Suspends a fold keeps (subject, suspend id, signer, its class and position), activated and revoked grant ids with the time each is kept until, an activated grant as a rule with its source rule's id (QD-079), and a share's grant with the other network as its source (owner decision 346) and the device that asked for it; repos with kind (agents, one a member, and agent, one an agent, so api sees how many agent repos a member has, DESIGN-COMPUTE §20.4, and each agent repo's keyed label, the first 16 bytes of HMAC-SHA256 of agent/<name> under a key only the network's sidecars derive, filed in its RepoCreate and kept in its row, so api sees a per-network value that names no agent and links nothing across networks, DESIGN-COMPUTE §20.7, QD-1434; listeners, one a network, §26.6), a general repo's group or admin inbox marker (QD-102), owner member, the owner's consented sidecar ids, folded access log with its versioning lock (its rules stay sealed), each repo admin's add position and a removed one's removal position until a later base drops it, the newest RepoDelete's entry time and signer, each EvsShare's signer, position and expiry, holders_shrunk_at and its time, and for each general repo every RepoPrefixRules entry (its position, time and signer, the generation its rules are sealed to and their padded length, 48 B and a multiple of 256 B; never a rule, a subject or a prefix; owner decision 345); BridgeRows egress modes and each approved route in force by its ids (route id, advertiser and the route rules it serves; QD-764); the audit reader and its AuditOptIn); statements with their types, headers (signer's pin, nonce, expiry) and signatures, presence countersignatures with evidence and act path: member admissions with their roles, an own role's management rights as ids (role, rights, members, the position of the row it replaces), that a role follows a group (role, the group's SHA-256, the position of the row it replaces), one member's leaving of such a role (member, role, the position of the follow it stands on; §7.5), Delegations, admissions by an admin and scoped admissions by a member's consented device or recovery key (owner decisions 112, 126), revocations (reason, and since_n for a compromise or a leak), OwnerConfirms and AdmissionConfirms, recovery bindings and rebinds as ids (member, signer, reason, the new and replaced recovery signing keys' hashes), the rest, X-Wing key and genesis signature included, sealed, authority proposals, cosigns and vetoes, recovery-signed ones, each with a recovery-signed statement's recovery signing key in its Signed.public_key and that key's hash in its key_id (§6.9), included (owner decision 127), grant activations and revocations, each activation showing its canonical action's kind, version and scope and the fields §16.8's server row lists, a TLS re-file's also naming the predecessor grant's id and a 16-byte random nonce for the one live local publication (QD-1867), a requested dial or route grant's prefixes and ports only sealed (owner decisions 220, 457), each ApprovalDelivery's requester and the padded length of the answer sealed to it, 1,136 B and a multiple of 1,024 B, which shows api that a member's device answered or cancelled a request of that sidecar's and never what the answer says, one given with a passkey being a block longer (owner decision 447), suspensions and unsuspensions, EvsShares, repo access-log statements, SponsorSets, key registrations, each presence key's with the new key's own proof (its signature and WebAuthn evidence) and an empty attestation, since clients request attestation none, so no create ceremony's client data, authenticator model or vendor certificate chain (owner decision 608, which reverses owner decisions 455 and 553), indexer designations as ids (signer, subject, scope, retire, store; services sealed; owner decisions 150, 816), one that gives a device's own store over with that store, the move, the sidecars that wrote there and the repos that came as in its row, and bridge statements as ids (kind, signer, subject, rule id, expiry; an egress statement's mode and a withdrawal's, reset or drain; an approved route's advertiser and rules) with sealed bodies; ApprovalDeliveries as their signer, requester_sidecar_id and size, the decision or cancel they carry sealed to the requester (§16.8; owner decision 447); a team directory approval's grant only as its RepoGrant, EvsShare or GrantActivate, naming no request (§16.11); api's ticks: reaped ephemeral sidecar ids and activated proposal ids; admissions under a member outside its consented ids show its parked devices (owner decision 126); together, the reach graph; each network's newest position and statement and base counts per minute and day for the append limits; a paid renewal's hand-back id, frozen hosted pin, request SHA-256, config version and adopted pin (QD-1569); when our servers took a network's log and when its person moved it home, and since when new networks keep their own (owner decision 1188); while a device moves its network's log and storage to our servers, once the person agreed to it, the move's random id, its state, the device, the digest of the Signed Genesis and the position the device stops at, and what each such device last told of its progress, by its client and sidecar id: its state, what it waits for, how many repos and bytes it moves and how many have arrived, and when it was heard, no repo's name or id among them (owner decisions 1322, 1348); the config repo itself only as evs ciphertext; after a site loss, until the network's log resumes, each uploading sidecar's newest re-seed upload (the Signed Genesis, the entries and bases' rows it keeps, verbatim, or a phone's position and chain digest pins, all of it what the log itself shows), the order the uploads came in, the position the adopted run was written through, and the position of the base that resumed the log; for a Community network none of this, outside a downgrade's or lapse's grace, when api keeps the log it stopped writing, and an upgrade's adoption upload (the Signed Genesis, the entries from the retention point, their bases' rows and the config pushes from version 1, all of it what the log itself shows), after which api holds the adopted log as above, api keeping no row of a Community network's stores, whose holders show only as sock-1's evs/store listeners (§7.9's Local stores; owner decision 816, answer 23); and on any network's cloud enclave admission, capability bit 4, persistent_disk (owner decision 817). When enclaves is enabled, IndexerSet.enclave_id identifies the designated enclave by its 16-byte id. IndexerRow.enclave_id carries that id and IndexerRow.time_ms dates the effective entry, starting Team’s 24 hours for reception. Each ProjectionRows.tag_claims row gives the tag atom, claiming member or the Owners and Admins, admitting sidecar and position. For KeyRow purpose ssh, the sidecar signs for itself. Its member is the device’s member, the sponsor for an agents’ enclave, or absent for a tagged sidecar.; and the ids of the statements and ticks appended here that may remove a device and still owe their effects (network_log_hosted.owed_removals)"
  why: one order for every authorization change; server gates without policy text or names, owner consent included (owner decisions 5, 72, 126; §7.9, §8.8); the cache, written only by api after each append and checked by readers against their pins, spares cluster reads and decides nothing; after a site loss, two members' uploads that reach different api instances adopt, and re-seed mode ends for each network at its resumed marker (§7.8, §19.10; QD-724)
  ttl: entries from §7.9's retention point, min(the previous base, the newest base's folded_through + 1), for the network's life, re-uploaded verbatim by devices after a site loss at unchanged positions (§7.9, §19.10); a network newer than both dumps at a Postgres restore takes the deleted-network path, its proj/ and projrows/ objects deleted with the last of its repos' shreds (§19.10); older entries, and rows no retained base names, 30 d after the newer base; network_acl_head with its network, and the renewal's hand-back receipt until a later renewal replaces it or the head is deleted; network_log_hosted and network_log_arrival with the network's head, the second with its network where the move never ended here; network_storage_move 30 d after that device's move is done, or with its network; network_log_rule's one row for good, naming no network; {acl_}v 48 h after its last change; {acl_}e 10 min after the network's last append; {acl_}q 25 h; {acl_}r 24 h after its last write or the last token exchange that read its resumed marker, its uploads dropped when the network's resume base lands; {scf_} a sidecar's entry until its next core sync replaces it or its removal drops it; a Community network's log, rows, head and {acl_} keys deleted with its hosted copies at its downgrade's or lapse's grace's end (§7.9, §20.7)
  owner: §7.9
api-8:
  service: api
  store: network_admin_event, network_audit_webhook
  sees: admin events (per-network seq, actor, action, target, result, request id, hash chain; no client IP), DNS user and key writes included, mail-record repairs and managed-policy transitions with bounded actions and a domain-separated 16-byte target over network, domain, record owner and type; the custom-certificate events of DESIGN-DETAILS 17.2.14, naming a host, a device and a time; SIEM webhook endpoints and deliveries; each webhook's signing key, HMAC-SHA256 of the vault resource network_audit_webhook_key over a fixed domain string and the webhook's id, answered once when the webhook is added and never stored
  why: audit (§7.11)
  ttl: 400 d; deliveries retried 24 h; webhook settings until removed; signing keys never stored, derived again from vault and the webhook's id to sign
  owner: §7.11
api-9:
  service: api; CreateContract
  store: network_acl_share, network_bridge_share, network_bridge_share_statement, network_bridge_share_device
  sees: "invites (hashed 256-bit code, uses, 7-day window, inviting and accepting networks); bridge shares (share_id, both network ids, target and alias tables sealed under a key the code derives and the server cannot, versions, accept status: active, refused as too large or refused for no space, §17.9); the paying (dialing) network; for each side of a share the newest signed statement: the ids of that network's devices with a part in the share, each with its end, the ids and key hashes of the sharing network's admins' devices, the position of its log, the hashes of the two sealed tables, the signing device and the time, and, where the sealed table names no key of a sharing side's signer, an earlier signed statement of the same share that lists that device among its admins' devices, which may carry one in turn, 8 in all (owner decision 1593); never a target, a name, an address, a port or a protocol"
  why: two-sided consent; FriendsAndFamily contracts with source-pays escrow (§8.11, §17.9; owner decisions 11, 86)
  ttl: an invite until its window closes, its uses run out or not, or the sharing network withdraws it (§8.11); a bridge share until either network ends it (§17.16)
  owner: §8.11
api-10:
  service: api and the server gates (sockets, dns, certs, tlsedge, smtpedge)
  store: memory at the gate; approval_use; inside api-7's statements
  sees: server-gated ApprovalDecisions (format version, approval id, request hash, payload hash, decision, uses, expiry, approver member, evidence channel (device, presence or harness), SSHSIG, evidence hash, signer key, the requester sidecar id (the bearer's own) and the approver's projection pin) with the canonical action's kind, version and scope and the fields that gate already sees (host, port, audience, expiry, and a dns action's name, type, value and ttl, and for a TLS re-file its already-known predecessor grant id and opaque publication nonce as api-7 shows them, QD-1867), a requested dial or route grant's prefixes and ports only sealed (owner decision 220), each carried by a GrantActivate or presented with its action; ApprovalCancels (approval id, signer); per use, in approval_use, its index, effect key (a hash, the action's Idempotency-Key; none on a cancelled use), state (done or cancelled), result, time and the decision's expiry; run and agent ids, recipients and previews stay sealed
  why: server gates for outward actions, each use consumed once, in the effect's own transaction (§8.10, §16.6; owner decision 75)
  ttl: decisions in gate memory only, a requested grant's also inside its GrantActivate (api-7; §8.10); approval_use rows (ids, hashes, state, result and expiry only) 1 d after the decision's not_after, swept hourly; the action's admin event, where §7.11 logs one (api-8)
  owner: §8.10
api-11:
  service: api (issuer auth.bringyour.com)
  store: network_auth_key (its name sealed_name, sealed by a device under a key of the config repo; §7.7), network_oauth_client, account_api_key (scopes, expiry, creator), auth_code (api_key_id, limited, team_sso), admin_token_use, oauth_authorization_code (ur_client_id, charge_grant_seal); Redis {dpop_<client_id>} (proof jti), {oauthdev_<device_code_sha256>} and {oauthuser_<user_code>} (device authorizations); Redis {oauth_end_<network_id>_<user_id>}, and the same with _<sha256 of the client id>, the second an application's access ended; Redis enrollment attempt histories; api's service log
  sees: auth keys (hashed secret, creator, tags, expiry, uses, ephemeral, pre-approved, and a sealed name, which only the team's devices can read); network OAuth clients (hashed secret, scopes, creating member); API-key scopes, expiry and creator; whether a limited sign-in, or one through a team's provider, made a sign-in code; token exchanges (client, subject client, sidecar, member, audience, scope such as repo:<id>:rw, projection version, act, the DPoP key); DPoP proofs' jti and key thumbprints; admin tokens (member, scopes, command digest, 1 h) and their uses (jti, member, command digest, result, time); edge logins for members, accounts and invited audiences (member or visitor user, network, network name and signing-in client, published origin, time, nonce); an authorization code's signing-in client, and for an accept-charge consent its charge grant sealed under a key derived from the code, until the code's redemption; device authorizations in progress (device code's SHA-256, user code, the ur-cli request with its DPoP key thumbprint and command digest, poll times, and once approved the user, network and sign-in time; 10 min, taken once); enrollment attempts per auth key and per caller address hash, for 10 minutes (§7.8's limits; keyed by the key's id and the address's peppered hash, no address held); a Community network's exchanges carry projection version 0 and no evs or gkm audience outside its downgrade's grace (§7.8; owner decision 816); the one use of a device's signed act that ends, suspends or gives back a member's access or removes another person's client (the statement's id, the member, what the first use answered and the time; owner decision 1590), and in the request the act itself (its network, signing device, kind and member, for a removal of clients their count and the SHA-256 over their ids, 16 random bytes, and its end, at most 10 minutes ahead; §7.10)
  why: authenticate and scope access (§7.8); proof of possession (§7.4); evs and gkm capabilities (owner decision 2); members-audience logins (owner decision 42)
  ttl: credentials until revoked or expired (auth keys at most 90 d, API keys 365 d, legacy API keys until revoked); auth codes die with their api_key_id; a code's seal until its redemption or expiry; tokens never stored; {dpop_} jti keys 120 s; {oauth_end_} marks 75 minutes; admin_token_use rows 1 h after the token's or the act's end; exchanges and edge logins only in api's 7-day service log (ops-1); enrollment attempt histories 10 min
  owner: §7.8
api-12:
  withdrawn: bridge rules, the overlay /16, LAN prefixes and port maps live in the config repo (owner decision 5); gates see api-7's ids and egress modes
api-13:
  service: api, taskworker; the edges (leases); evs (usage batches); CreateContract (relayed reservations); sockets and the other gate services with no database, which read limits and the over-limit list from api's internal gate routes (§8.9, §20.14; QD-055)
  store: transfer_balance.tier, network_sidecar_limit, network_quota_state, network_billed_region, network_plan_end, network_plan_end_deletion, network_plan_end_notice, network_checkout_unpaid, network_service_usage, service_debit_journal, service_usage_batch, stripe_meter_report (with version, attempts and next_time), team_subscription, team_seat, team_seat_grant, team_seat_change; Redis {sq_<network_id>} (rates, the connected_sidecar sorted set and the verified flag); Redis network_tier_versioned:<network_id> (the tier, cached 60 s); lease reservations, and relayed sidecar contracts' reservations made at CreateContract (§20.6), in escrow's per-balance Redis reservations (existing), and {escrow_<balance_id>}approx_floor
  sees: each network's tier; limit overrides (key, value, a reason citing an ops change or §21 case); quota state (hosted bytes including those kept on credits, storage_over, spent time, and for an uncharged grace its kind, end, Pro plan-change start and last warning's lead and time, §20.7); when a payment of the network last came from inside the EEA and the UK and when one last came from outside, never which country (decision 1390); of a network that stores data with URnetwork and whose plan ended, the day it ended, whether the person chose it, and since when neither a plan nor credit pays (owner decision 1504); daily usage per network and meter (edge leases, evs transfer, relayed bytes, seats, the Team overages, and the transfer overage's helper rows team_credit_window and team_credit_running, which GET /network/usage hides; §20.9); debit journal rows (usage, balance, meter, bytes, batch, applied); usage batches (batch id, producer, window start, applied time); Stripe meter reports (network, meter, day, identifier, value, state, version, attempts, next send); each Team's Stripe subscription and customer ids, billing anchor, start and end (owner decision 199), with its seats bought past the base's, those that renew, whether the subscription sells them alone and the paid period's end, and each quote, purchase and removal of seats (who asked and approved, the seats before and after, the amount and what became of it; owner decision 929); the seats each of a Team's subscriptions pays for (who bills it; its reference, which is Stripe's subscription, the App Store's original transaction, the SHA-256 of Play's purchase token or an x402 settlement; product, seats now and from the next period, monthly or yearly, whether it renews, period and end), which balance each month's data of those seats went to, and each change of the seats at Stripe (who asked, from how many to how many, when, and when it was done; owner decisions 911, 922, 929); rate counters, among them each erasing sidecar's closure bytes for the day (owner decision 146) and each Community network's hint requests a minute (§6.8; owner decision 816); every connected sidecar client, each admitted marked client scored by its expiry ms, counted and added at connect by one script under the limit and refreshed on the resident poll, counted by one ZCOUNT from now at enrollment ({sq_<network_id>}connected_sidecar); each network's network_verified as 0 or 1 ({sq_<network_id>}verified); edge leases (network, meter, reservations of 64 MiB to 1 GiB, 16 to 256 MiB on Community); per relayed contract its reservation, grant and settled bytes; each balance's lowest credit shown in the last 2 min; of such a network, when its stored files are deleted, how much there is, why a deletion is held, when it began and ended, and which mail about it was sent when; and the pages to pay for a first plan that ended unpaid (the page's id and its end; owner decision 1601)
  why: quotas, transfer-balance debits (owner decision 10), Team billing (owner decision 92; §20), and whether a model may run on a machine whose holder isn't named (DESIGN-COMPUTE.md §4.3.1)
  ttl: counters 48 h, the connected set's key refreshed to 48 h at each write; the verified flag 60 s; tier cache 60 s; daily usage and meter reports 13 months; debit rows until applied; usage batches 24 h; overrides until lifted; quota state, the two times of where payments came from and a Team's subscription, seat, seat-grant and seat-change rows until their network is deleted, grace fields only until that grace ends; the day a plan ended until a plan runs again, the network stores nothing with URnetwork, or it is deleted; a lease's own reservation tokens 15 min, extended while it lives, and a carved debit's 24 h until its flush releases it (owner decision 517); relayed reservations until closed, settled or expired; a balance's shown floor 2 min, in ops-3's bundles as escrow's existing keys are; the end of what a network stores and the mails about it until a plan runs again or the network goes; an unpaid page's id until its end
  owner: §20.14
api-14:
  service: api (abuse role), the taskworker abuse worker
  store: abuse_case, abuse_action, abuse_appeal, network_abuse_state, abuse_legal_hold (keyed by network, case and part), abuse_access_log, legal_request; the task tables pending_task and finished_task (existing), for each hold's end pass; the abuse and legal-request mailboxes' sealed copies, off site (§21.10); Redis {address_<hash>} attempt histories (existing; the ones every Public route's limit uses, under POST /abuse/report's own key prefix)
  sees: "abuse cases (category, target host, label or network, join keys, reporter class, and a reported URL's path and query until the case's first review ends), actions (kills, halts, suspensions, cap tightening, and platform-wide breaker levels as rows with no network; a machine's host_kill keeps the machine flagger behind it, the trusted flagger's id abuse.yml lists, never a person, which the case and the action already attribute by kind and by_machine, so §21.8 counts that flagger's kills in its window; QD-1856) and appeals with reviewers' reasons, with a reviewer id, the staff member's opaque id and never a customer's, on each read, review and appeal decision, and the legal and engineering ids that sign a production off; each network's standing; holds (network, case, part, kind, scope, which is the network or 1 to 16 repo ids, and place, report, renew and expire times) and their copied_rows and copy_state, the in-scope records that drop or are overwritten on their own, namely rows of partitions that drop whole (tls-3, smtp-3, mx-2), connect-1's contract and close rows naming a client of the network, copied at placement (owner decision 529), the api-1, api-4, api-5 and network_acl_head rows a network's or client's deletion removes, copied in that deletion's own transaction (owner decision 526), and the Redis soft state existing at placement (evs-8's lease fields), never evs-7's or ops-1's 7-day logs, in parts of at most 16 MiB of compressed rows, part 0 the hold itself; for each hold it ends, its sweep pass's network, scope's repo ids and placement and end times in the pass's task rows (owner decision 206); legal requests (instrument, country, accounts, productions, sealing orders); every abuse-role read; reporters' third-party data only until the join, never a reporter's address or free text, of which only an appeal's own reason is stored (§21.8; owner decision 207); Burner's spam reports (§21.8): the headers of a message URnetwork carried whose sending network's DKIM signature verifies (§14.8), sent by the person's device on the person's Report spam, never the body or attachments. They name the person's own receiving address, the sender's, the subject and the route. api reads them only to join the report to the sending network. The case then keeps what every report's case keeps: the sending network, the join keys with the Message-ID hash, and reporter class `burner`. It never keeps the headers, the person's address, or which network or account reported; report attempts per caller address hash, for the window (POST /abuse/report's per-address limit, 30 an hour, which counts POST /abuse/mail-report's reports with it, keyed by the address's peppered /29 or /56 hash; no address held; owner decision 536); each action and lift, and each hold's placement, renewal and end, as it commits, MACed under a vault key and sealed to an HPKE key whose private half is kept offline before it leaves api or taskworker, and mailed to the abuse or the legal-request mailbox at one provider outside URnetwork's Postgres and clusters, which, as SES, sees only each record's sender, time and size (§21.10; owner decisions 208, 535)"
  why: abuse handling, legal process and preservation (§21; owner decision 133); reviewers judge the page reported; a restore re-applies what the mailboxes hold (§19.10); the report limit bounds the cases a Public route opens
  ttl: "cases, actions and appeals 13 months after the case's last close (§21.10), a reported URL's path and query only until the case's first review ends, at most its review clock; a Burner report's headers only until its join, as every report's third-party data; legal requests, productions and the access log 3 years; holds, with their copied rows, until their kind's deadline: 90 d plus one 90 d renewal, or 1 year for a §2258A report (§21.9); a hold pass's task rows until the pass runs, then 24 h, or 7 d while its post retries, and in ops-2's main dumps about 4 months, as tables that exist today; the mailboxes' records, an action's kept as api-14's actions and a hold's until its expire_time; report attempt histories the window, 1 h, a family that exists today and so also sits in ops-3's bundles; standing only while current"
  owner: §21.10
api-15:
  service: api
  store: network_acl_ack
  sees: per client, the projection version it applied and when (POST /acl/ack); none from a Community network's clients, which send no acks (§8.9; owner decision 816)
  why: propagation targets and drift alarms (§8.9)
  ttl: 7 d
  owner: §8.9
api-17:
  service: api
  store: account_preferences
  sees: the existing network_id and nullable UTC team_launch_notice_time for the account administrator's first explicit request for this one Team launch notice, with no address, IP or request body
  why: remember that single request independently of marketing consent (QD-2107)
  ttl: clear on withdrawal even during a hold, with account deletion, or at launch or cancellation through the hourly account cleanup. The separate network action budget expires after 48 h.
  owner: QD-2107
api-18:
  service: api, taskworker
  store: network_name_binding, network_name_history, network_name_claim, network_name_case, network_name_case_entry, network_name_report, network_name_restriction, network_name_reserved, network_name_mail
  sees: for a network name, what ties it to its network (the X account's id, handle, age and last check, or a decision); each change of hands with both networks, its cause and time; a claim with the network and person who make it, the X account that they proved, its state and what became of it; a case with both sides, the mark, office and number that a claimant names, the name, contact address and language that a claimant gives, whom they act for, the word that we ask them to show on their own page, what each side and our staff wrote in it, its links, days, decision and appeal; a report of a name with its category, words and links, and a contact address and language where the reporter gives them; a restriction or a reservation with its case; and for each address of a name the first network that received mail there (DESIGN-NAMES.md)
  why: decide who may have a name, tell both sides, and never give a later holder another network's mail
  ttl: a binding while the name has it; changes of hands and ended claims 395 d; a case, with its entries, reports and restrictions, 395 d after it closes, but a claimant's address until nobody can appeal any more, 183 d after it closes, a report's words and links until our staff first review the case, and a reporter's address until they are told the decision; a reserved name while the decision stands; which network first received mail at an address, for good
  owner: DESIGN-NAMES.md
api-19:
  service: api (POST /bash/missing-commands), taskworker (removing old days)
  store: missing_command_tally; the route's per-address limit on api-3's {address_<hash>} histories, under the route's own key prefix
  sees: "how often scripts of ur bash asked for a command that it doesn't have, in total a day, by the names of Debian's and Homebrew's packages, and in how many reports; any other name only as one more of other, which is neither stored nor logged. Of a report's sender nothing: no member, network, device or token. A device sends one a day at most, and only once its person has turned that on"
  why: which commands to add (DESIGN-COMPUTE §61.4, CO-235)
  ttl: 400 d
  owner: DESIGN-COMPUTE §61.4
sock-1:
  service: sockets
  store: Redis {sg_<network_id>_<h16(name)>} (listener fields m, r, i and e, and x, a removal's tombstone; version v) and its lease-ordered ZSET (suffix ix)
  sees: network_id; the name as a token path (16 B a segment, HMAC under a key from the config repo's K_sock, owner decision 67) or, for tls/, smtp/ and ur/, in plaintext; per listener the sealed name, client_id, listen_id, protocol, version, ALPN, application mode (http or raw), weight, max_streams, flags (exclusive, affinity, serving, draining), reported in-flight and issued counts, ejection state and its Signed claim (the sidecar's identity key); per tls/ listener the custom hosts and aliases it is certified for, and the names it holds an ACME claim for with the claim sequence, and the expiry its registration states, which a Community network's time box reads at each call (D-TLS-16; owner decision 816); per host of a person's program page, under the signed claim, the member it belongs to, the SHA-256 of the Genesis of the island it was made on, if it was, and from when and until when the device says so, at most an hour (QD-1984); per lease the listener's sidecar_id, the authorization log position it was admitted at and the set_version of the page that wrote it; for 10 min after a removal for cause (60 s after an unlisten), the listener's client_id with the position and set version of the removal; the group version; per Community local store, its holder's evs/store listener, in plaintext, marked network or island and carrying the SHA-256 of its store's Signed Genesis under its signed claim (§9.4, §9.5), so which client holds which kind of store and which listeners hold one store, and each dial naming that holder, an unadmitted client's for the pre-admission routes alone, an island device's pairing request among them (owner decision 816, answers 19 and 23)
  why: Find, scheduling and sampling (§9.5-§9.8); the listeners list, POST /socket/listeners, which answers a network's own clients from these fields (§9.6; owner decision 816's answer 23); a tombstone refuses a later write admitted below the removal's position or from an older set
  ttl: 45 s lease renewed by heartbeat; ejections at most 300 s; tombstones 10 min after a removal for cause or the client's removal, 60 s after an unlisten; a K_sock rotation's dual registration, until rotated_at_ms + 10 min by each listener's clock, links old and new token paths; outside the Redis bundles (D-OPS-16)
  owner: §9.5
sock-2:
  service: sockets
  store: memory; per-dialer fields in sock-1's hash
  sees: each Find's dialer client, network and sidecar id, which its service token names (owner decision 588; edges add their K client ids and name no sidecar), token path or edge name, a dial's protocol, minimum version and offered ALPN ids, the server name of a dial that came by a custom host or an alias, affinity key (tlsedge's keyed /24 or /48 hash, never stored), the authorization log position that allowed it (§7.9), chosen listeners, grant id, issued tickets, a ur/ ticket naming its dialer's sidecar id for the listener's subject (owner decision 560), and the failed tickets a retry reports; each dialer's issued share and exclusions; reported accept timeouts; per-source registration and Find rates for the control-plane bound (memory; D-SOCK-15); each listeners-list call's caller client, network and sidecar, the name or token path it asks and its page, answered from sock-1 and kept nowhere (§9.6; owner decision 816's answer 23)
  why: admission, scheduling and outlier ejection (§9.6, §9.7); the listeners list's answer and its bucket
  ttl: the request; tickets 30 s; dialer shares and exclusions at most 300 s; no per-dial record (D-SOCK-9)
  owner: §9.6
sock-3:
  service: sockets writes; CreateContract reads
  store: Redis {svc_<listener_client_id>}, keyed by the pair's non-edge end in every namespace, so {svc_<sidecar dialer client_id>} for a ur/ pair (owner decision 298)
  sees: Service-contract pairs, field the edge's platform client (the dialer, or for a ur/ pair the edge listener a sidecar dials), value the grant expiry; the authorization log position at which a listener's pairs were last removed, for 10 min
  why: CreateContract issues Service only for a pair Find recorded (§6.10.1, C9); the removal's floor refuses a pair written at an older position
  ttl: "the grant's expiry, at most 15 min past the listener's last accepted registration (ur/: its service's grant length, 60 min by default and 125 min for ur/smtpedge, refreshed per Find); deleted on revocation or the last edge unlisten, which does not reach a ur/ pair under its dialer's key, so that pair ends at its ttl; the floor 10 min"
  owner: §9.6
sock-4:
  service: sockets
  store: Redis {sn_<network_id>}names
  sees: a network's registered token paths and edge names, with sealed names, for listing; the authorization log position of the network's newest revocation sweep, for 30 s
  why: GET /socket/list; clients unseal names locally (owner decision 67); one process a network and position claims the sweep (§9.8)
  ttl: entries leave with their leases; the sweep's claim 30 s
  owner: §9.8
sock-5:
  service: sockets
  store: Redis {sc_<client_id>}set
  sees: a client's set_version and registered entries
  why: idempotent full-set calls; removal on the client's removal signal (§9.5, §9.8)
  ttl: 5 min after the client's last call
  owner: §9.8
evs-1:
  service: evs; gkm reads it
  store: repo/<repo> (metadata cluster)
  sees: repo_id; kind (general, record, config, team_record, mailcfg, vault, mailbox, secret; directory, one per team network; agents, one a member, and agent, one an agent, DESIGN-COMPUTE §20.4; listeners, one a network, §26.6); owner member of an owner-bound kind; state (keying, active, deleted, shredding, shredded, each with time, signer and deletion id; arriving, moving and moved, a migration's, each with the migration's id, and moved with its destination's mode, hosted, network or island, which every route's 409 MOVED names; owner decision 816); whether the removal of a moved repo's history has begun and ended (§11.12); object format (1, or 2 from a repo's first push carrying a format-2 value, such as a versionless file or a DROP; §11.6); sealed display name; its network, from the projection, stored at creation and never changed, kept in the shredded tombstone (§11.12); up to 64 ref ids that came back after a site loss without content nothing explains, and whether there were more (§11.13's re-seed row); a hidden cross-log arrival's source Genesis hash and pending witness replacement; a merged repo's carried generation floor (§10.5); the whole arrival witness registration revision and the frozen source's ordered GroupForm inventory; the activation identity, source Genesis, signed GroupForm and ref proof digests of an active cross-log arrival; the random identity of the protected source cut during moving and in its moved tombstone (§11.13.1); while the repo is moving, how far its mover has proven the copy (the migration's id, the last key proven and whether every key is), and in transit, for each run of the repo's keys, the run's bounds, how many keys the destination holds of it and a SHA-256 over them, the keys no version names that it lacks, and whether this store holds others there (§11.13.1's proof row; owner decision 1593)
  why: lifecycle, kind rules, the lifecycle check every push reads, deletion and restore (owner decision 82)
  ttl: "the repo's life; a deleted repo, a repo of a network newer than both dumps at a Postgres restore included (§19.10), is shredded after 7 d, or at once with now, under a preservation hold too: slot/, then its gkm objects and recovery wraps, then every other object (a hold defers only this step, over unreadable ciphertext that evacuation still moves from shared batches into packs and parcels), none of which a fold, evacuation or gkm write that began earlier re-creates; then repo/<repo> becomes a shredded tombstone for the network's life (owner decision 133; §11.12); a repo a migration moves out is freed by the same phases once its destination verifies it, its repo/<repo> kept as a moved tombstone for the store's life (owner decision 816)"
  owner: §11.8
evs-2:
  service: evs
  store: the ref_id inside head/, log/, idx/, pmap/ and pidx/ keys, pb/ records and {evsl_} lease fields; EvsPush fields
  sees: ref ids, HMAC-SHA256 of the ref name under a key from RK_1 (never names; guessable names testable by holders of RK_1, §11.5); each ref's kind (shared, owned, deposit), mode (git, file), owner sidecar_id and overlay base; deposit refs' ids, the first 16 B of SHA-256(repo_id ‖ sidecar_id), which name their depositor; the erasure ref's kind and id, the first 16 B of SHA-256 of a fixed label and repo_id (§11.6), which names that ref as the repo's erasure ref
  why: ownership and ref rules; record refs refuse FORCE and DELETE; git-mode refs commit only on their tip (owner decision 141; §11.8)
  ttl: as the ref's head and history (evs-3, evs-12, evs-14)
  owner: §11.6
evs-3:
  service: evs; taskworker writes evacuation fences (GC raises none; owner decision 203), source drops and collection windows (§11.6, §11.7, §11.13)
  store: head/<repo>/<ref> (metadata cluster); a verified copy in Redis {evsh_<repo_id>} for 10 min (evs-24); the host capability in a fresh single-ref read reply
  sees: "the commit point; version v, chain C_v, sealed ref name, whether the responding host supports EXACT_HEAD on a file-mode push, overlay base, whether a committed DELETE left it a tombstone (deleted), path epoch with its listed sources, any due epoch and a mapper's creation block with its end (block_until_ms); the authorization pin (AuthPin: projection version n and chain A_n, §7.9) and generation pin (group, generation, C_g) of the newest commit; a window of the last 64-127 versions' entries (push id, statement hash prefix, the batch place of its statement and payload, an 8-byte digest of its changed token paths, flags, one marking a push that replaced or removed versionless versions, one a DROP push and one a version that came back without content after a site loss, the first of which the head names (absent_from; §11.13); at most 255 while folds lag); the chain before the window, the newest folded version (folded_through) and the time of its last write; the fence counter, the writer's clock at the newest evacuation fence (fence_ms), and any seal lease; an ingester's CONSUME mark (consumed_through, the version through which its deposits are consumed: the highest at or below which its newest CONSUME found no unconsumed deposit, never falling), which a deposit's head in a push's answer or refusal repeats, so its depositor, a receipt-only reader included, learns beside its own version and chain when its deposits were ingested (§11.12); up to 8 refusal records, each a refused push id's first 8 bytes, its statement hash's first 2, the refusal's code and when the record lapses (until: the statement's time bound plus 1 s), and the writer's clock at the newest refusal fence (refused_ms); for a refused push that would have created its ref, a placeholder head at version 0 holding only those records, and for a ref that evacuation fences before its first commit, one holding only its fence and fence_ms (owner decision 203); on a ref holding a search index, its index_epoch, the version of its newest CUT (§11.12); the marker collection (EvsCollect: done, the removal version through which markers are collected; the latest window's through, its newest removal version, and until_ms, its end, 30 s after it opens; §11.7)"
  why: If-Match commits; readers trust only committed push ids; hints to subscribers (§11.8, §11.10); collection windows keep folds from writing over the markers taskworker is deleting, so no DELETE removes a newer entry (owner decision 148; §11.7); the DROP bit lets evs refuse pushes citing a version a drop in the window lists (owner decision 173; §11.8); refusal records keep a refusal true for every later attempt of its push id, however late it reaches evs (§11.8's outcomes); the index epoch refuses an index push built before an erasure's CUT (§11.12, §11.14)
  ttl: the ref's life, a DELETE leaving a tombstone head and a refused or fenced creation a placeholder head, which stays as a tombstone does; a refusal record until the first head write after it lapses; older versions page into log/ (evs-14); the host capability is computed for that reply only
  owner: §11.8
evs-4:
  service: evs; the segment cluster
  store: seg/<repo>/<segment_id> (segment cluster)
  sees: segment id (SHA-256 of its bytes), Padmé-padded size up to 8 MiB, 32 B public header (format, flags, repo_id, generation), uploader client and sidecar, upload time, whether it came as an erasure's closure upload (?closure=1); upload receipts (repo, segment id, padded size, upload time, uploader sidecar, whether its header is a kind-5 header), MAC'd by evs under its receipt key id, held by the client and returned with its push; the ranges each client reads, which for the search index's files show evs-26's view; kind-5 (versionless) segments, each one record of one version of one path, its 48 B header also naming its introducing push, uploaded with a receipt or written at evacuation from a staged copy in its push's batch (evs-22), and when each is deleted, about a minute after its version's replacement commits, which the change history already dates; which kind-1 segments only executed drops' listed versions name, and when the drop's job deletes each (evs-28); for a git-mode push, which of its new segments no entry version names, so the padded size of the history blobs it carried (owner decision 237); in the member’s agents repo, only the sealed status segment’s existing metadata, never the count of waits on the person or the oldest wait’s kind or time (DESIGN-COMPUTE §20.6, QD-1862, QD-2082)
  why: storage, quota, GC (§11.6, §11.13)
  ttl: "while a retained push names it, in an entry version or, for a git-mode push's history segments, in its new-objects list, then 7 d, a deposit's version retained until a committed CONSUME removes it; a record-class repo's expired segments, keyless, until a later GC, unscheduled (owner decision 246); an upload no committed push adopted: deleted 49-75 h after its upload, once evacuation has settled every batch that could adopt it (owner decision 203); a kind-5 segment until about a minute after the push replacing its version commits, at most ~26 h when its committing process failed (evacuation's sweep), at its marker's collection when its removing push did not list it (evs-11), or, existing at a hold's placement, until the hold ends (§11.13); a kind-1 segment that only executed drops' listed versions name, though their pushes stay: deleted after its drop's window (7 d, or with now 25 h 12 min to 26 h 12 min, once evacuation's horizon has passed by 12 min the time evs saw the drop committed; owner decisions 204, 397) once evacuation's horizon has passed its LastModified + 24 h + 2 min, unless a hold covering the repo keeps it until the hold ends or a pack until a later compaction, unscheduled (owner decision 247), and never served once the job's delete set names it (§11.13)"
  owner: §11.13
evs-5:
  service: evs
  store: slot/<repo>/<slot_id> (metadata cluster)
  sees: "slot id, up to 64 wrapped object keys (ciphertext), each wrapped key's generation, in clear beside it, size up to 8 KiB, times; deposit keys HPKE-wrapped to the drop key; ERASE statements (signer, slot ids and key indexes, time); in slot-keyed repos (record-class repos, group inboxes), slots that only one versionless path's versions name, each holding that path's one key, and their deletion; slots that only executed drops' listed versions name, and their deletion by the drop's job (evs-28); each slot's origin, in object metadata: the push id, statement hash prefix, ref, signer sidecar, base version, path epoch and mode of the statement that created it, or a re-seed's mark; all of it also in that push's record (evs-12); each new slot's body as its push brought it, a one-part push's in its payload and a push in parts' in its seal request, never in a part, which evs writes to slot/ and keeps in no record (QD-806, QD-819)"
  why: per-entry erasure for record-class repos and mail (owner decision 61); a drop's slot deletions (owner decision 173)
  ttl: until erased (rewritten at once without the erased keys, under a preservation hold too; owner decision 133), consumed (a deposit's, by its CONSUME; evs-6) or shredded with the repo; a refused or dead push's own slots until evacuation finds it dead, at most about 26 h after its batch, a slot stored within 2 s of that or after it staying, or, while evacuation's delete of them is off, in the release that brings slot origins, until the repo is shredded (§11.8, §11.13; owner decision 255); never backed up (owner decision 90); owner devices' mirrors keep sealed copies until their next sync after an erasure (§11.13); a versionless path's slot until about a minute after no retained version names it (its removal, or a fresh key at a CLOSURE, a rekey or its first write after a reader's removal; §11.7), at most ~26 h when its committing process failed, at its marker's collection when its removing push did not list it (evs-11), or, existing at a hold's placement, until the hold ends (§11.13); a slot that only executed drops' listed versions name, as evs-4's kind-1 segments (§11.13)
  owner: §11.12
evs-6:
  service: evs
  store: deposit-ref entries in evs-11's, evs-12's, evs-4's and evs-5's objects
  sees: deposits (entries under random ids, padded size, time, the depositor through its deposit ref, MailDeposit headers sealed), each with a slot; a member's device that deposits same-network mail into another member's mailbox, so that those two members exchanged mail and when (§8.5; owner decision 333); receipt deposits by readers of owner-bound repos, at most 4 KiB each and 256 a day per repo (§16.8); the CONSUME that deletes them and their slots
  why: write-only deposits from receivers and headless agents (§11.12, §15.7); read receipts (§16.8)
  ttl: until a reader with rw consumes them; unconsumed deposits are lost with the site (§2.18)
  owner: §11.12
evs-7:
  service: evs
  store: evs's service log
  sees: request log; caller ids, route, repo and ref ids, ranges and slots read, bytes, status, time; a read's pin version, the version of a path it asks for, whether it asks for a fresh head or for the repo's import (evs-29) and the ref versions of the DROP pushes whose bodies it holds (§11.9); each answer's retry delay, a push's outcome where evs cannot say it committed, and a framed reply's end; for the search index's files, evs-26's view; drop dry runs and drop listings by route, DROP pushes and their cancels as pushes (evs-28)
  why: rate limits, abuse, debugging; attests audit-member reads (§16.8)
  ttl: 7 d
  owner: §11.8
evs-8:
  service: evs
  store: Redis {evsl_<repo_id>} (holder, ref, path epoch, prefix -> expiry) and {evsl_<repo_id>}v; {evsc_<client_id>} (repo ids, by last subscribe or renewal ms); each lease's expiry, which GET /evs/v1/subscriptions returns as EvsSubscription.expires_ms (owner decision 408)
  sees: per client, the repos, refs, path epochs and up to 16 token prefixes it follows, each lease's expiry, and which repos it subscribed to or renewed in the last 7 d, with when
  why: change notification (PLAN.md:55; owner decision 2); the per-client repo cap (§11.10)
  ttl: 7 d after the last renewal, each lease renewed once it is over 24 h old, never on a reconnect (§11.10); {evsc_} members dropped 7 d after their last subscribe or renewal, or at a DELETE of the client's last lease on the repo, the key expiring 8 d after its last write; soft state outside the rdb bundles, re-created by holders after a loss (owner decision 136); a hold's copy of the lease fields excepted (api-14), {evsc_} needing none since the lease fields hold the same facts
  owner: §11.10
evs-9:
  service: evs and taskworker's drop jobs report; api stores; taskworker's nightly pass counts
  store: api-13's rows, through ServiceHost.Quota.ReportUsage; Redis {evsn_<night>} (the nightly pass's per-shard sums)
  sees: in 60 s usage batches, transfer bytes per caller network and stored-byte deltas per repo network, a drop job's as it deletes included; the over-limit list evs reads every 5 s, and when a network left it; beside a fresh single-ref read's head, computed for that reply only and told only to a device of the repo's own network, for how long at least the store has refused no write of the network's for its plan; a quota refusal's retry delay and whether a purchase lifts its limit; per night, each shard job's stored-byte sum per network and which shards of which metadata clusters reported, which a closing job writes as each network's count once all have (owner decision 198)
  why: soft storage quotas and transfer debits (owner decisions 2, 10; §20.6)
  ttl: as api-13; when a network left the over-limit list 1 h, in each evs process's memory alone; stored bytes counted nightly by §20.7's stored rule (§11.13); {evsn_} 48 h, outside the rdb bundles (D-OPS-16), a night that some shard never finished, or whose sums Redis lost, leaving the old count
  owner: §11.13
evs-10:
  service: "the file cluster (MinIO: the metadata clusters and the segment cluster); taskworker's write-budget governor"
  store: every object in every bucket, and D-OPS-20's settle bookkeeping on each drive (each version's xl.meta, a DELETE's or an overwrite's copy under .minio.sys/settle/); Redis {nvb_<set>} and {nvb_<cluster>}
  sees: every evs, gkm, place/, proj/, projrows/, rev/ and hold/ object key with its size, checksum, times and access pattern, and no object metadata but an idx/ entry's state while its head lists sources (evs-11) and a slot/ object's origin (evs-5), on an NVMe metadata cluster (one 8-drive PM9A3 set at EC:4, owner decisions 116, 136-139; a repo's objects on the cluster its place/ names, owner decision 145) or the HDD segment cluster (EC:8; owner decision 116); requests come only from evs, gkm, api and taskworker over the LAN, never from clients (D-OPS-4); per metadata set, the write budget's bucket level, floored at zero, calibration, allowance and accounts, its prepaid P2 wallet, each process's 5 s report (queued P1 and P2 priced bytes, priced bytes issued by class (P1, unfunded P2, funded P2) and in flight, the funded backlog by P2 rank, credit moved and spent, P0 bytes by kind), a per-cluster at_limit flag the budget loop sets at 80% summed raw use or 70% inodes, and the P0 figures, P0's forgiven excess among them, and liabilities §19.8 exports, and per segment cluster, its drive operations a second and measured capacity (§19.6's hdd row) and each evs process's 5 s count of the segments stored for it since its start, which the hdd loop sums into §19.8's hdd_puts (owner decision 257), all from drive counters and process totals, with no network or repo id; in each version's xl.meta its write's settle id (x-minio-internal-settle-id, the key lock's random id, linked to nothing outside the cluster), and for each DELETE what it took, and for each overwrite what it replaced, ciphertext and xl.meta, in .minio.sys/settle/<id>-<hash of the key> on each drive, as a revert needs (§19.6's settle row)
  why: durable ciphertext storage (X13; owner decisions 18, 21, 94, 116); drive endurance (owner decision 140; §11.13)
  ttl: each object's own row; deletes and overwrites keep no prior version (unversioned buckets); no off-site copy (owner decision 94); request logs as ops-1; {nvb_} 15 s, but the write budget's saved bucket level, wallet and counter readings 48 h after the loop's last write; a settle id with its version; an overwrite's settle copy of the version it replaced until the write has taken effect, and a DELETE's, or an overwrite's on a drive whose answer was lost, until the sweep removes it, at least 2 min after and longer while the key is held, never past §11.12's 10 min stragglers' pass, which §19.6 checks the sweep's interval against, but for as long as a lock server or a drive the sweep must ask of the key's set does not answer
  owner: §19.6
evs-11:
  service: evs; taskworker's path-epoch copy and marker collection (§11.6, §11.7)
  store: idx/<repo>/<ref>/<p>/<t1>/.../<tn>.e, and orphan markers at idx/<repo>/<ref>/_o/<r>-<ids digest>.e outside every epoch (metadata cluster)
  sees: "path index; tokens t_i = HMAC-SHA256(K_path_p, t_(i-1) ‖ name_i)[:16], so keys show the tree's shape (depth, fan-out, files per directory) and per-file change history, and one path has one token on every ref of a repo within a path epoch; each entry's up to four committed versions, folded from committed pushes (the newest with its inline body), each with the place of its change in its own statement's list (leaf_part, leaf_index; owner decision 200), and no pending versions (entry version, push id, base version, previous push id and committed version, layout, time, kind, padded size, versioning setting (0 kept, 1 versionless, 2 the search index's; owner decision 168), sealed fields, chain locators (kind 5, staged or not, for versionless versions) and slot ids, or an inline body up to 16 KiB); a DROP's fold leaving a path's entry only its through_version, with the drop mark {drop_id, through_version}, which path-epoch copies carry; for each path a removal at r removes, a removed directory's current-epoch entries below it included, a removed-entry marker {removing push id, r, the path's version: one past its last, its change's place} (§11.7), with, for a versionless file its removing push did not list, the kind-5 segment and slot ids its collection deletes; while the head lists sources, each entry's state in its object metadata, which reads HEAD at a path's prefixes: carried (from the source it names), fresh (new to the current epoch since the cut-over) or removed (its marker); per directory a name table of child tokens, kinds, a carried row's source epoch (§11.6), the generation a name is sealed under where it isn't the epoch's, and individually sealed names padded to 64 B steps, with its newest folded delta's place and the version the table is folded through (names_through); at most 4,096 children and 448 KiB of name table; an orphan marker {removing push id, r, token path, kind-5 segment and slot ids} for carried ids a fold's re-creation or a copy would otherwise drop, collected as a marker is (§11.7)"
  why: one-round-trip head reads, sparse fetch, prefix LIST, token-prefix subscriptions (owner decision 2); markers, written If-Match (If-None-Match on a 404) only over an entry holding an older version, so no repeated, queued or late removal fold writes over a newer entry, and a creation's entry version is max(its push's effective base version, a standing removal's) + 1, an overlay's base counting its chain's base versions (§11.7), so a path's versions never restart (owner decision 148); the drop mark keeps a listed version from being cited again (owner decision 173)
  ttl: the path's life; a marker until a re-creation's fold replaces it or, once folded_through >= r + 64 (a base range past the removal, so no push based before it can commit) and the head lists no source, taskworker's nightly pass deletes it in a collection window (evs-3; §11.7); a source epoch's markers are deleted unmoved when its copy ends (§11.6); up to four folded committed versions, older ones dropping at the next fold (§11.7). Never names or cross-repo equality (K_path is per repo); holders of a K_path, a removed reader included, can test guessed names created before the next path epoch, which every removal makes due within 24 h (owner decision 585), no source-epoch token of a later name reaching the server but one first sent within 5 s of the cut-over (§11.6)
  owner: §11.7
evs-12:
  service: evs
  store: push, part, seal and reseed records in pb/ batches (metadata cluster; evs-22), then in pack/ (evs-16) or hp/ (evs-23)
  sees: "Signed EvsPush cleartext (repo_id, ref_id, ref kind and mode, owner sidecar_id, push_id, base version and chain, changes of token path, base entry version and entry hash, at most 1,024 entry writes a part, sealed-metadata hash, generation, path epoch, projection version and chain (the auth pin), the generation pin (group id, generation, commitment), a Merkle root and count over the changes with covering token prefixes when they are not inline, the new-objects hash (segment ids with padded sizes and upload days, new slot ids, listed in the payload), a PATH_EPOCH's map source version and chain and tail hash, while sources stand a source-paths hash, an ERASE's or CLOSURE's erased-list hash (a CLOSURE's equals the ERASE's that follows it, so evs links the re-keyed path to that erasure), a DROP's drop_sha256, signer sidecar_id, client_id, time, flags FORCE, DELETE, BASE, IMMUTABLE, CONSUME, PATH_EPOCH, ERASE, CLOSURE, DROP, CUT or COMPLETION, the EXACT_HEAD flag binding the signed base version and chain at commit, a CONSUME's consumed_through (§11.12), an index push's or CUT's index_epoch (the version of the newest CUT it follows), path-map hash, part count and part hashes); per part (up to 1,024), its EvsPushPart and the head version evs checked it at; cleartext entry versions; a PATH_EPOCH payload's tail moves (old and new token paths), which link created paths across epochs as evs-15's maps do; while sources stand, the payload's source paths: each change's token path in every listed source that may hold it, never for a name created since the cut-over (§11.6); sealed commit metadata; inline records; repo admins' EvsReseed statements (repo, ref, re-seeded version and chain, incident id; §19.10); per re-seeded version, the segments it came back without and the DROPs that took them or its entry versions, or a mark that they are more than a record lists (EvsReseedAbsent, §11.13's re-seed row); the end of a device's re-seed of a ref (ref id, version and chain), whose answer says what of a ref is lost: its versions, each with its token path, path version and why (evs-14's statements and these name them already); with evs-3 and evs-14, the push DAG and per-file change history (token, time, uploader, padded size); which records one evs process wrote together within 20 ms; per entry version its versioning setting and kind-5 locators; the new-objects list's staged marks and the staged segments' bytes (ciphertext, one record padded to at most 16 KiB each); removals listing each versionless file below a removed directory or deleted ref; each record's purge candidates (segment and slot ids, derived by evs) and a purge list's mark past 2,048 ids or the record's 1 MiB, a part's record listing instead what its versions replaced, whole, marked replaced (§11.13); DROP payload bodies (drop id, action, a cancel's drop id and version, not_before_ms, preview id, and per path lineage its token path in each epoch with their map parts, through_version, boundary, count and list hash) with their listed entry hashes, names and reasons sealed in commit metadata"
  why: commits, multi-part pushes, history, GC, audit, re-seeding (§11.8)
  ttl: "history, the repo's life by default; record-class repos per §16.8's retention through BASE; in batches 25-26 h, then packed hourly once a repo's aged material reaches 256 KiB, else held in parcels until 7 d (owner decision 136; evs-23); dead and duplicate records, and a shredded repo's unless a hold keeps them (evs-19), until their batch is evacuated: at most 26 h after the batch was written; staged bytes leave with their batch, at most 26 h, written to seg/ (evs-4) while their version is retained, else dropped, never into packs or parcels; a replaced versionless version's statement and entry version stay as history; a dropped version's statement stays as history, and its entry version stays served unless its chain names an inline record, in which case both stay stored, never served again, until a later compaction, unscheduled (§11.13; owner decision 247)"
  owner: §11.8
evs-13:
  service: evs, gkm
  store: memory (verified per request)
  sees: capability tokens (aud evs or gkm, scope repo:<id> with role deposit, r, rw or admin, or recovery:<member_id> for an unadmitted device's own recovery wraps at gkm (§7.8), projection version, client, subject client, sidecar and member ids, act), 15 min, verified offline against api's svc- keys; during a site-loss restore (sidecar.yml's reseed), only admin tokens for the re-seed routes, to sidecars the restored rows list under their network's admins (§7.8, §19.10)
  why: authorization without Postgres (owner decision 2; §7.8, §11.8)
  ttl: 15 min; never stored; issuance as api-11
  owner: §11.8
evs-14:
  service: evs
  store: log/<repo>/<ref>/<n> (metadata cluster)
  sees: "history pages; versions 64n to 64n+63: their Signed EvsPush statements, DROP pushes and their cancels included, and each version's window entry (as evs-3), and C at the page's ends"
  why: settle push ids past the head's window; history for replaying readers (§11.8)
  ttl: history, the ref's life; packed with evs-12's records after 24 h, or with a small repo's other aged material at 7 d (owner decision 136; evs-16)
  owner: §11.8
evs-15:
  service: evs
  store: pmap/<repo>/<ref>/<p>/<map_sha256>/<part>/_ (metadata cluster)
  sees: Signed EvsPathMap parts (repo, ref, path epoch, part numbers, the source head each map covers, moves of old token path to new token path with names re-sealed, and every live path's token in each source epoch), up to 8 MiB each, and their signer; they link every moved path's tokens across epochs
  why: path-key rotation on removal (owner decision 2 item 9; §11.6); keyed by the map's hash, so a mapper whose source left the window uploads a fresh map
  ttl: the committed map, the ref's history; the epoch's other maps deleted once it commits, and an uncommitted one above the head's epoch by the nightly pass once evacuation's horizon has passed its oldest part's upload + 24 h + 2 min, 49-75 h after it (§11.6; owner decision 203)
  owner: §11.6
evs-16:
  service: evs; taskworker packs
  store: pack/<repo>/<pack_id> (segment cluster)
  sees: packs of log pages and push, part and seal records, older than 24 h, packed hourly once a repo's aged material reaches 256 KiB, else once its oldest is 7 d old (owner decision 136), with their SHA-256; reads by range
  why: keep history older than 24 h off the metadata cluster (owner decision 136; §11.13, §19.6)
  ttl: history
  owner: §11.13
evs-17:
  service: evs
  store: pidx/<repo>/<ref>/<v_first>-<pack_or_parcel_id> (metadata cluster)
  sees: a pack's or parcel's offsets for the versions and log pages it holds (a parcel holds no log pages), the record kinds it holds, the segment ids its records introduce, and each record's place in the batch it left (§11.8's EvsPlace)
  why: find packed or parceled history (§11.13); one entry per container, so a pack's entries never collide with its parcels'
  ttl: as its pack or parcel; a parcel's entries go with it, after its pack's entries exist (§11.13)
  owner: §11.13
evs-18:
  service: api writes; evs, gkm and sockets read
  store: rev/<network_id>/<kind>/<subject_id>/_ (the first metadata cluster)
  sees: revocation objects for a client, sidecar or member; a JWS under api's svc- keys with subject, not_before, reason and time
  why: void 15-minute tokens on removal, deactivation, suspension or revocation (owner decision 2; §7.8)
  ttl: 20 min after its last write; after a site loss api re-creates live ones from its tombstones (§19.10)
  owner: §7.8
evs-19:
  service: api writes hold/; evs, gkm and taskworker read it; taskworker writes held/
  store: hold/<network_id>/<case_id>/_ (the first metadata cluster); held/<repo>/<removal>/<name> (segment cluster)
  sees: preservation holds mirrored from abuse_legal_hold (network, kind, scope, case id, place_time and expiry), as unsigned UTF-8 JSON (§21.9), a scope being the network or 1 to 16 repo ids, each covering that repo's objects on every cluster and its gkm group (owner decision 527); and in held/, byte for byte and under the same names, the ciphertext a hold covers of a repo whose copy here is removed, with the repo's id and the migration's or deletion's, never a key
  why: the server's TTL sweeps, retention, GC and gkm's reconciler skip held networks' in-scope objects, and evacuation moves their batch records, a shredding repo's included, into packs and parcels that nothing deletes while the hold stands; user-initiated shredding (--now, the 7-day timer, slot erasure) always proceeds, and the versionless purge keeps in-scope content that existed at placement while purging content created since (owner decision 133); a drop is no user-initiated shredding, and holds keep its deletions waiting, silently (owner decision 184; §21.9); a moved repo's removal waits for no hold, so that the repo can come back, and copies what one covers into held/ (§11.12)
  ttl: "its kind's deadline: 90 d, renewable once, or 1 year for a §2258A report (api-14); held/ until no hold covers the repo"
  owner: §21.9
evs-20:
  withdrawn: no upload markers; evs MACs a receipt the client returns with its push (evs-4; §11.13)
evs-21:
  service: evs, taskworker
  store: spidx/<repo>/<n>/_ (metadata cluster)
  sees: offsets of segments moved into a pack (reserved, empty in v0)
  why: packed segments stay addressable by id (§11.13)
  ttl: as its pack
  owner: §11.13
evs-22:
  service: evs; taskworker evacuates
  store: pb/<yyyymmddhh>/<mm>/<instance>-<seq> (metadata cluster)
  sees: batches; per batch the writing evs process's id, sequence and time, and evs-12's records with each one's repo, ref, push id, signer, type (push, part, seal, reseed) and offsets; which records one process wrote within 20 ms; inside records, staged versionless segments and purge candidates (evs-12); the batch format (1, or 2 when it holds either)
  why: "group commit: one write per batch instead of per push (owner decision 140; §11.8)"
  ttl: until hourly evacuation, at most 26 h, a bound §11.13's write budget keeps under load by serving evacuation of batches past 25 h first within P2, except while P0 holds the bucket empty (owner decision 186), when evacuation waits and batches stay until the wave ends, evacuation then restarting, oldest first, as the bucket refills (owner decision 190); deleted whole (§11.13)
  owner: §11.8
evs-23:
  service: taskworker writes; evs reads
  store: hp/<repo>/<parcel_id> (metadata cluster)
  sees: a small repo's records older than 24 h, with their offsets; its log pages wait at log/ until a pack takes them
  why: keep small repos' aged history on NVMe until it reaches 256 KiB or 7 d, without tiny HDD objects (owner decision 136)
  ttl: until packed, 7 d after its oldest record's commit plus at most an hour; shredded with the repo
  owner: §11.13
evs-24:
  service: evs
  store: Redis {evsq_<repo_id>} (push sequence), {evsh_<repo_id>} (verified head cache)
  sees: each repo's push sequence; copies of its heads (evs-3), their ETags and cache times, and the sequence value each ref's last commit raised, which GET .../refs?moved_after= reads (§11.9)
  why: hint versions without a repo/ write per push; fewer cluster reads (owner decision 136; §11.10)
  ttl: the sequence 30 d after its last commit, restarting above every earlier value after a loss; a head copy served only within 10 min of its own cache time, the hash expiring 10 min after the repo's last write; outside the rdb bundles (D-OPS-16)
  owner: §11.10
evs-25:
  service: evs creates it; evs and gkm resolve and cache it
  store: place/<repo_id> (the first metadata cluster)
  sees: which metadata cluster holds a repo's objects and its gkm group's, and its creator's sidecar_id, set once at the repo's creation (If-None-Match decides a race)
  why: the metadata tier grows by whole clusters while each repo keeps one commit point (owner decision 145; §11.8, §19.6)
  ttl: as repo/<repo> (evs-1)
  owner: §11.8
evs-26:
  service: evs (pushes, head reads, listings and range reads, §11.8, §11.9) and its service log (evs-7)
  store: none new; what evs-3's head windows, evs-12's push records, evs-11's entries, evs-4's segments and range reads and evs-7's request log hold for the search index's files, which their versioning value 2 (owner decision 168) makes recognizable (evs-11)
  sees: from pushes, which paths hold each repo's index (one versionless directory per indexed file-mode ref, or the ur/index ref), each indexed push's staged head overwrite, whose padded size step shows roughly how much text it indexed, a shard rewrite per ~128 KiB of entries, a bulk removal and shard rewrites once a bucket length (the roll-up, rarely with one newer bucket's shard and manifest rewritten to take a promoted entry), CUTs and CLOSUREs at erasure (a CUT's staged rewrite of its ref's erasure set, whose padded size steps with the documents its pending erasures hold, and a 409 INDEX_EPOCH for each index push it outdates), and on ur/index companion pushes trailing content pushes by up to a minute on 1 KiB blocks, else five minutes (owner decision 172); from reads, per client, which index files of which repos and refs it reads, at which versions and ranges, and when; so which repos it keeps searchable, whether it keeps a repo's all partition (desktops and indexers at each roll-up they do not reproduce; phones in background windows on Wi-Fi while charging, and a browser tab while open on Wi-Fi while charging, where its browser reports both (§18.4)), and, for an ephemeral sidecar's first sync of a repo or any fetch of all at "search more" that no indexer answered (a phone or browser tab that has not kept all, an ephemeral sidecar or a cloud agent), that its person or agent searched, and when; a "search more" an indexer answers shows evs nothing (connect-5); the documents it opens soon after, and the candidates `ur search --verify fetch` opens, as ordinary reads whose set follows the query; nothing else of a query, term, candidate, result or result count, since index files are fetched by sync position, all whole in a fixed order, documents only when opened, and nothing is compressed across documents (I-19)
  why: search runs only on devices, over whole downloaded partitions, so no server takes part in a query (owner decisions 151, 154, 166)
  ttl: as evs-3, evs-4, evs-11, evs-12 and evs-7 (7 d); nothing beyond them
  owner: §11.14
evs-27:
  service: evs (pushes, head reads, listings, range reads) and its service log (evs-7)
  store: none new; what evs-3, evs-4, evs-5, evs-8, evs-11, evs-12 and evs-7 hold for a team's directory repo
  sees: from the directory's format 2 (before it, announce entries in each writer's stream show the same timing), per announcing sidecar one card path, and per general or record repo, and any repo announced explicitly, one repo path, an announcement or a private marker padded alike, each token stable within a path epoch, a new repo's path first written by its creating device just after the creation, so linkable to it; each card version's signer, time and padded size in 2 KiB steps, so when each sidecar's runs start, end, change claims and renew (hourly while a run moves) and when its worker item renews (daily), never which run, title, project or branch; a revocation as a repo path's rewrite (before format 2, a newer announce entry) and an erasure_request entry in the revoker's stream, then a CLOSURE and ERASE on the directory's erasure ref (before format 2, ERASEs of the earlier entries) that a directory admin's device signs, as it signs every directory erasure, whose erased keys and rewritten index files show which writers' entries or documents named the repo; per access request, a notice created, rewritten at each decision, a denial's as an approval's, and removed under a token prefix that every request to one target shares, with the leases of that target's approvers' clients on it and of the requester's clients on its own path, so which requester asked which approvers, when, which approvers' devices decided it and when, and when it closed; request, decision, erasure request and coordination entries as stream records (signer, time, padded size); which clients read the directory, and when, with each sync's moved-stream listing and the streams it read (§11.9); nothing of an announcement's or a request's content or reason, and of a repo path's repo or a request's target only what the roles api-7 shows for the path's signers or the request's approvers narrow, though an approval's grant, which api-7 shows at the decision (RepoGrant, EvsShare) or at the requester's activation (GrantActivate), shows the approval and links the notice's prefix to its repo or worker
  why: one team directory (owner decisions 170, 171, 181); approvers are notified by lease (§11.10)
  ttl: as evs-3, evs-4, evs-5, evs-8, evs-11, evs-12 and evs-7; entries by the directory's retention, announce entries 30 d after a newer entry or file for their item or the item's expiry, a live repo item's newest copy kept, and the rest 400 d, expiry erasing their keys (§16.11)
  owner: §16.11
evs-28:
  service: evs appends; taskworker runs the dry runs and jobs (§11.13)
  store: drops/<repo>/_ (the repo's metadata cluster, at most 64 KiB beside held drops' entries and held jobs' records); dropscan/<repo>/<id>/<f> (segment cluster; f one of snap, cand, list, mark, del, held, ask, res); Redis {evsd_<repo_id>}
  sees: "per drop: its id, ref, DROP push id, version and place, not_before_ms, the time evs saw it committed, state (pending, cancelled, executing with phase and progress, held, observed, done, refused with reason), freed and held bytes, and the dry run it names; per dry run: the token paths and lists it was asked about, its snapshot and results (candidate segment and slot ids with sizes, which of them other versions name, inline and packed bytes), its state and progress, and per path whether the client's list matched, whether its lineage is linked and by which map parts, the resolved count, and young bytes; per job, the running one's and each held one's (owner decision 654): its owner instance and lease, the drops it covers, its round and that round's horizon, its snapshots (each ref's version), cursor, counters, and candidate, mark, delete and held sets, per covered drop the entry hashes of its listed versions, sorted, each with a flag for an inline record, in its list files, and in its first snapshot file whether a listed version renamed a path (its push removed one path and created another citing its kind-5 content) and whether one copied across refs (its chain named a reuse source of another ref), two booleans the observe report counts (owner decision 513); for format 2, what a read answers for a version a drop holds or took or collection removed: its read state (collected, drop pending, dropped), the drop's id, not_before_ms and version; per cancelled or refused drop, a 17 B void record {drop_id, state}"
  why: a resumable deletion job and a dry run for the drop-history action, after its cancellable window, with no metadata write per push (owner decisions 173, 183)
  ttl: drops/ entries at most 30 d after their drop or dry run ends, ended ones leaving sooner, oldest first, when a write would pass 64 KiB, but never one whose DROP committed under 27 h ago, and a held drop's entry staying until its deletions finish, unlisted once 30 d have passed from its move to held, or at once where the 64 KiB bound would evict its done twin (owner decisions 643, 654), and a held job's record until its round after the holds ends it; a void record for the repo's life; dropscan/ files 30 d after their job or dry run ends, but a job's list files, its listed versions' entry hashes, and its first snapshot file, snap-0, its covered drops' ids, versions, places and seen_ms, which stay for the repo's life (§11.13; owner decisions 398, 570); {evsd_} hints until taken, outside the rdb bundles; all three deleted with the repo at its shred (§11.12's phase 5)
  owner: §11.13
evs-29:
  service: evs
  store: reseed/<repo>/<ref>, reseed-import/<repo>/_, reseed-update/<repo>/<sha256>, migrate-pmap/<repo>/<migration>/<f> (the repo's metadata cluster)
  sees: "after a site loss, per ref the Signed EvsReseed statements its repo admins filed: repo_id, ref_id, the re-seeded head's version and chain, the recovery's incident id, and the signing sidecar; and per ref of a merged repo, its Signed EvsMoved: repo_id, ref_id, the moved head's version and chain, the migration's id, the source store Genesis's SHA-256, the signing sidecar, its destination authorization pin, and the ref's place and the neighbouring hashes that lead to the digest over the repo's moved heads; and per repo an import brought back, one Signed EvsReseed: repo_id, the migration's id, the source store Genesis's SHA-256, when the export was taken, each ref's id, version and chain as the export held it, and the signing sidecar and its destination authorization pin. A hidden arrival's pending replacement is staged by its signed bytes' SHA-256 and named by ref, hash and prior marker ETag in repo/. Its other private objects hold signed map parts, their staged push statements and closure records, and a whole arrival's offered or registered prior signed witnesses (§11.13.1; owner decision 816)"
  why: a reader whose pin lies above every surviving copy accepts the shorter history only under a repo admin's EvsReseed, shown as a loss (§11.13, §19.10; QD-725); a merged repo's readers take its history at or below the EvsMoved boundary with no pin judged, and one whose pins lie past an import's export takes the older history once, as a loss (§11.13.1)
  ttl: a filed witness and its replacement candidate for the ref's life. Private map and prior-witness staging survives while the arrival is pending and is reclaimed by the orphan pass after activation. All four families are deleted with the repo at its shred (§11.12's phase 5)
  owner: §11.13
evs-30:
  service: xops writes it at provisioning; evs's, gkm's and taskworker's hosts read it (server.FileClusters, a HEAD every 30 s with the block's own credentials)
  store: sentinel/_ (one fixed key in each file cluster's bucket)
  sees: a constant body; no network, repo, user or client id
  why: "readiness: each cluster's sentinel readable (§19.4; owner decision 258)"
  ttl: the cluster's life; written once, never rewritten
  owner: §19.6
gkm-1:
  service: gkm
  store: gkm/repo/<repo_id>/<seq>; gkm/<group_id>/owner, gkm/<group_id>/closed and gkm/<group_id>/closing/<h> (metadata cluster); gkm/dkey/<network_id>/<delegation_id>
  sees: GroupForm chain (repo_id, group_id, previous group, generation, signer, and the signer's auth pin when it signs (owner decision 368), plus a merge's id, source Genesis hash, signed ladder hash and first rotation cause); each group's owner marker (repo_id, network_id), written first at a creation or re-form, through which alone gkm resolves the group (owner decision 201); each re-formed group's closing marker, the GroupForm that re-formed it byte for byte, and each closing's verdict, that form's bytes again or none (QD-1186); and each forwarding Delegation's reader public key, by delegation_id, which gkm and every rotator check against its row's digest (owner decision 202)
  why: one chain of groups per repo; re-forming; no claim or wrap in a group a re-form closed (QD-1186); one repo to a group; sealing to forwarding Delegations (§10.5)
  ttl: life of the repo; an owner marker until the repo's shred, a re-seed's form writing it again; a closing marker and its verdicts until the repo's shred; a forwarding Delegation's reader key until 24 h after the Delegation ends or is superseded
  owner: §10.6
gkm-2:
  withdrawn: no commits and no epochs; a repo's keys go by deliveries alone (owner decision 1598), whose generations gkm-7 shows
gkm-3:
  withdrawn: no roster delta in the clear (owner decision 59); membership shows only as sidecar ids in gkm-4 and gkm-7, as in api-7
gkm-4:
  service: gkm
  store: gkm/rk/<sidecar_id> (the first metadata cluster)
  sees: ReaderKeys (owner decision 114), each a sidecar_id, a public key, not_after and its signature
  why: wrapped readers; when a browser was last open, by its newest key's age (owner decision 1593)
  ttl: until replaced; a lapsed one until 400 d past its not_after, a revoked sidecar's until its not_after
  owner: §10.6
gkm-5:
  withdrawn: no Welcomes; a device is let in by a delivery (owner decision 1598), which gkm-7 shows
gkm-6:
  withdrawn: no external commits; a device that comes back opens its deliveries (owner decision 1598)
gkm-7:
  service: gkm
  store: "gkm/<group_id>/gen/<g>, gkm/<group_id>/genpack/<k> (§10.16's gen packs, from §19.9's gen trigger: gen/<256k+1> to gen/<256k+256> verbatim, those gen/ objects then deleted), gkm/<group_id>/wrap/<g>/<c8>/<recipient>/<k8> (metadata cluster)"
  sees: key ladder; GenRotates (group, generation, parent and own commitments, cause, auth pin, time, holders hash, the count of its staged and recovery wraps, signer; the GenLink ciphertext; the drop public key and its expiry where the kind takes deposits); staged and late wraps (group, generation, commitment, recipient sidecar_id or delegation_id and the SHA-256 of the key sealed to, staged or late, a late one's auth pin and time, ciphertext, signer; owner decisions 114, 144, 182)
  why: ladder, deposits; wrapped readers
  ttl: life of the repo, a gen pack's GenRotates as gen/'s; wraps until the next generation's exist, staged wraps of a lost claim 24 h, a recipient's wrap to an older key 30 d after one to a newer key exists
  owner: §10.6
gkm-8:
  service: gkm
  store: gkm/recovery/<member_id>/<group_id>/<g>/<c8>/<b8> (metadata cluster)
  sees: recovery wraps (member_id, group_id, generation, the 8-byte prefix c8 of the generation's commitment, which gkm-7 shows whole, an 8-byte prefix of the binding's signing key hash, which the authorization log already shows, HPKE ciphertext); the bindings are §7.9's RecoveryBind config records, not gkm objects
  why: recovery after losing every device
  ttl: until a RecoveryRebind replaces them or the repo is deleted; staged ones of a lost claim 24 h
  owner: §10.6
gkm-9:
  service: gkm
  store: gkm's service log
  sees: request log; client, route, group, time, bytes
  why: rate limits, abuse
  ttl: 7 d
  owner: §10.6
gkm-10:
  withdrawn: no acks; nothing gkm keeps waits for a device to have read it (owner decision 1598)
tls-1:
  service: lb (stream split, port 80 redirect), tlsedge
  store: memory, with a snapshot of the label and custom-host maps and the suspensions, read through tlsedge's restricted Postgres role at start and then every 5 s (owner decision 495); a 30 s negative cache; the lb's generated custom-host split map (active custom hostnames, public through SNI and CT; §13.4)
  sees: per TCP 443 connection (and 8443, 8883 and 5671; owner decision 121) the SNI, which the lb's ssl_preread split and tlsedge read (owner decision 34), the whole ClientHello (ALPN list, ECH presence, size), the accepting port, setup timing, record sizes and bytes per direction, the chosen listener; on port 80, the Host and request line of plaintext requests, answered with a redirect to https; the sidecar subprotocol's framing of each stream with a listener, its Envelope, Chunk, Error and Stream* fields (ids, codes, offsets, windows, retry times and versions), in which StreamOpen.target holds only the <net>:<name> socket or service target the edge already routes by and early_data only bytes of the connection it already carries
  why: route by SNI without terminating (X1); caps; absorb scans; no plaintext path to tlsedge (§13.4, §13.5)
  ttl: connection memory; negative cache 30 s; the lb writes no access-log line for *.<root> names (I-13); tls-3 holds the only records
  owner: §13.5
tls-2:
  service: lb, tlsedge
  store: memory; Redis {vhk}tls:<yyyymmdd>, the fleet's daily visitor-hash key
  sees: visitor IP and port (PROXY v1 or v2 from the lb); per-process cap keys per /64 or /32, with /48 and /24 aggregates (HMAC under a per-process key rotated daily); the fleet-shared daily key of tls-3's hash and Find's affinity key, 32 random bytes the day's first process creates, from which k_record and k_affinity derive by HKDF-SHA256
  why: caps (§13.9); the keyed /24 or /48 affinity key to Find (sock-2); TlsEdgeOpen.client_ip to the listener over a sealed stream
  ttl: memory, never logged (I-13); cap keys rotate daily; the daily key 25 h (SET NX EX 90000, UTC dates), outside the rdb bundles (D-OPS-16), a process that cannot reach Redis using a random key of its own for that day
  owner: §13.4
tls-3:
  service: tlsedge
  store: tls_connection_record (hourly partitions), tls_connection_day
  sees: connection records (network_id, host from SNI, connection_id, start, duration, bytes, a /24 or /48 hash, HMAC-SHA256 under k_record from tls-2's fleet-shared daily key, I-13), and for a connection a visitor's charge grant binds, the grant's id, the visitor's network_id and the bytes from the bind on (owner decisions 812, 813); daily counts per network and host
  why: abuse joins by connection_id (§21.8), the keyed hash linking one visitor's connections within a day; per-host bytes (§13.6, §13.9); a bound connection's payer (§13.6)
  ttl: records dropped at 24 h, after any §21.9 hold has copied out its network's rows (owner decision 133); daily counts 13 months; URnetwork can invert the hash until its key expires, 25 h after its date begins
  owner: §13.15
tls-4:
  service: tlsedge, api, the abuse worker
  store: network_tls_suspension; Redis {tes_<network_id>} and its trigger {tes_<network_id>}n; lease spends (api-13); the published-names list, drawn from api-7
  sees: payload bytes per network (meter tls lease spends); kill-switch entries (a host or all the network's hosts, reason, until); the published-names list, active publish grants (host, port, label or alias, audience, `open_routes`, `visitor_pays`, expiry), which §21.6 checks hourly against Web Risk, a Community network's drawn instead from its live tls/ registrations (host, port, the listener's stated expiry), every one taken as open (sock-1; §13.9, owner decision 816)
  why: billing (owner decision 10); takedown and abuse checks without inspection (owner decision 41; §13.9, §21.6)
  ttl: lease spends as api-13; a suspension until its case lifts it, a downgrade's renewal lifts it (§20.7), or its until time passes, then deleted with its keys, the case keeping the action (api-14); a name leaves the list when its grant expires or is revoked (Community publishes at most 7 d)
  owner: §13.9
tls-5:
  service: api, tlsedge
  store: network_tls_charge_grant, network_tls_sign_in; Redis {tcr_<grant_id>}, a revoked grant's mark until the grant's expiry
  sees: per accept-charge grant, its id, the visitor's user, network and signing-in client, the endpoint's network, host and port, the visitor's /64 or /32 at consent, and its issue, renewal, expiry and revocation times; at tlsedge, each grant a front binds (owner decisions 812, 813); per visitor and published origin a remembered sign-in (network, signing-in client, first and last sign-in, whether it consented to accept_charge); this month's bytes per grant, which tls-3's roll-up adds; the grant row holds no address, the /64 or /32 riding only the signed grant
  why: visitors paying for their own data on a published name, tlsedge checking each bind (§13.7, §7.8)
  ttl: a grant's row 30 days past its expiry or revocation; the Redis mark until the grant's expiry; a remembered sign-in 90 days after its last
  owner: §13.7
cert-1:
  service: certs (taskworker), api
  store: network_tls_cert, network_tls_account, network_tls_custom_spend, network_tls_name_backoff, network_tls_custom_challenge; Redis {tcb_<ca>_<registered_domain>} (a sorted set of the last 7 days' new-set orders)
  sees: cert_id, network_id, client_id, sidecar_id, identifier-set hash, SPKI hash, the identity-key attestation, the CSR (public key and names), CA, account URI, profile, serial, validity, ARI window, state and successor, the time of its latest state; issued chains until 30 d after expiry or revocation, and a requested revocation's reason; custom-domain chains and queued CSRs (v1); each CA's and registered domain's new-set orders of the last 7 days; per custom row its host and domain, the ACME order's URL, the claim sequence, whether it is an ARI renewal, and a reason; per domain the account's URI, CA, key sequence, the current and next key's thumbprints (public) and the ids of the secret repos holding the key file; the lock's holder sidecar, purpose, row and lease; rate-limit holds; each ordering desktop's last poll time; per custom host and registered domain the times of orders, certificates and failed authorizations of the last 16 days; per URnetwork-zone name and CA, its failure backoff (the count of consecutive failed authorizations since its last success there and the next allowed attempt time); per domain and claim, a delegated DNS-01 challenge's receipt, with its certificate row, claim sequence, holder sidecar, digest, acme name and root, its capture and expiry, and the certs worker's write, its state, its dispatches with the last one's time and the root's serial then, the DNS serial it took and when, or why none was made and when to retry, and the newest answer of /dns/ready for that serial with when it was read and asked for. Never the account key
  why: order, renew and revoke certificates for device-held keys (owner decision 39; §13.8)
  ttl: 30 d after expiry, revocation or failure; budget entries 7 d, the key 7 d after its newest order, rebuilt from network_tls_cert on loss; the account row with its domain; spends 16 d; poll times 7 d; a name's failure backoff until a success at its CA, or 8 d past its next allowed attempt; a delegated DNS-01 challenge's receipt at most the challenge's hour from its capture
  owner: §13.8
cert-2:
  service: CAs (Let's Encrypt, GTS, ZeroSSL) and public CT logs
  store: external, public
  sees: every SAN, that is <net>.<root>, *.<net>.<root>, live aliases and Team scope labels (owner decision 40), and custom domains' names; never hosts under a wildcard; URnetwork's ACME accounts; DNS-01 lookups through dns-2; for a custom domain the customer's ACME account, its key changes, every order and revocation, and the public address each ordering desktop reaches the CA from
  why: CA rules
  ttl: permanent and public
  owner: §13.8
dns-1:
  service: dns (API blocks and edges)
  store: dns_root (with custom_host_map_version and restore_incident_id), network_dns_zone, network_dns_record, network_dns_host_suspension, network_dns_burned_label (network_id, label, sidecar_id, burn_time, taken_back_time), dns_zone_journal, network_dns_custom_host (including mail_policy_mx and mail_policy_departure), dns_custom_host_map, dns_custom_host_map_applied, dns_restore_incident, dns_canary_verdict, dns_ns, mail_dns_check, mail_dns_observation (network_id, domain, owner, rrtype, checked_at, result); Redis {dns}serial:<root>; Redis {dns}edges:<root>; edge snapshots, and after a reload the snapshot it replaced; a restore's incident record and admin events (api-8)
  sees: system and user records (A, AAAA, CNAME, TXT, MX, SRV, wildcards), DKIM selectors and keys, TLSA per receiver key and the hashes of the caller's own published keys a key-record write retires (retire_spki_sha256; §15.5, owner decision 443), CAA, null MX (a burned address's label with one, from which it learns that this label existed and takes no mail, and which device burned it, when, and when another took that back; written and in no release, 2026-12-25), direct-MX addresses, replying burners' selector records and the MX, A and AAAA copies at their labels, until the PSL listing (owner decision 79; §12.7), each network's delegated ur._domainkey.<domain> apexes, or a _domainkey.<domain> one delegated before §15.9.1 (§14.6; owner decision 623), challenge TXT values, strong-mode probes' CAA canaries (the customer's pin plus a nonce; §12.8), custom-host maps with each custom host's state (pending, active, or withheld while a downgrade keeps a web host out of the map; §20.7, QD-840), CAA mode (strong or weak), full-chain check result, map version and readiness (§12.8); the map's versions and digests, and each lb interface's reported version, digest and nginx master and its route probes' results (§13.4); the sending lb addresses, listed in _spf.<root> and named in their reverse zones by PTRs under bringyour.com (owner decision 124); zone suspensions (network, reason, until) and host suspensions (network, host, creation time; §12.9), each record's creation time, an expiring record's expiry and a withheld record's withheld time; the journal of diffs; serials; each user or key write also as an admin event (api-8); after a restore, the RRsets (network_id, owner, type) that differ between an edge's replaced snapshot and the restored zone, and the custom hosts W1's regeneration adds or drops (§12.6), and each reclaimable name's CT leaf SHA-256; each lb interface's public addresses, router flag and the health an edge derives from its probes; each connect block's host and block names, the NS it answers behind, its served serial, whether its host's signer answers, and its probe verdict on each lb interface (owner decisions 808 to 810); each monitor source's canary verdict (source, serial, ok, time), overwritten in place; each NS's state, stopped time and reason; each network's report token, public in _dmarc; for each record of each mail domain's set, a URnetwork zone's or a custom domain's (§15.9.1), the mail records check's state, a reason code, the first failure, the last check and pass, the failure count, and the last fix with its time and who made it (server, device or person), public DNS facts, a replying burner's label only as the zone already holds it; and each custom domain's managed DMARC record under Manage for me, at <acme_token>._dmarc.<net>.<root> (§15.9.1). The reserved MTA-STS host carries the verified domain’s canonical MX names or the UTC time of departure. Each committed check records the network, domain, record owner and type, UTC check time and bounded result code. Only administrators can see a DMARC weakening code. An observation contains no DNS answer, reason text, credential, person, device, recipient or report and creates no audit event
  why: serve the zones and the sending addresses' reverse zones, publish and withdraw the mail policy, and show mail record failures and recoveries; takedown (§21); DNS data is public by nature (CONVENTIONS §0)
  ttl: "records while published, withdrawn at once when their network is deleted (§12.5); a delegated _domainkey.<domain> apex with the verified domain's row (api-3); PTRs while smtpedge.yml lists their address; challenges and canaries at most 1 h; journal 7 d; custom-host map versions 7 d, and interface reports while the interface is in the lb inventory; suspensions until Restore or their until time; {dns}serial projects dns_root (§19.7); a replaced snapshot until the restore step has its diff, at most 24 h after the reload, and deleted at once after a reload that is not a restore's; a restore's lists 400 d, in its incident record as in admin events (api-8); canary verdicts overwritten in place; NS rows while dns.yml lists the NS; report tokens with their network_dns_zone row; network_dns_burned_label rows while the network stands; mail_dns_check rows while their domain is the network's, and a departed custom domain's for 90 days. Clear policy MX names on withdrawal. Keep the departure time only for the first 24 hours of withdrawal, ending sooner on reassignment, new verification or network deletion. Stop serving the withdrawn policy by that cutoff. The worker purges expired mappings and a delayed purge cannot extend authority. Keep observations for at most 30 days from each check and only while the parent check remains current. Hide departed and expired results immediately and purge them in the worker. Deleting the parent check also deletes its observations. Keep a managed DMARC record while managed, then until the check finds the CNAME gone, at most 90 days; {dns}edges: each block's last report, an hour after its post (api.edge_report_keep_s), soft state"
  owner: §12.6
dns-2:
  service: the dns edge
  store: memory
  sees: every query it answers; query name (labels, aliases, hosts, mx and TLSA owners, burner labels in MX lookups, §15.9; challenge names CAs validate; the sending addresses' reverse names, owner decision 124; a custom domain's delegated selector names, owner decision 623), type, class, EDNS options (client subnet ignored, never stored), the DNSSEC OK bit, UDP or TCP, resolver IP and port; RRL state per resolver /24 or /56
  why: authoritative service; response-rate limiting (§12.6)
  ttl: memory per query; RRL state for its window; no query or resolver address logged (I-13)
  owner: §12.9
smtp-1:
  service: smtpedge
  store: memory, then smtp-3
  sees: the proven preamble (from M9, owner decision 35) and its format version; recipient domain, recipient count, Message-ID, header-From domain (a network, burner or verified custom domain), DKIM selector with d=, message byte count, retry-of send id, flags (BULK, REQUIRETLS, BURNER)
  why: the send gate, halts, connection and recipient quotas (owner decision 30), MX choice, abuse joins (§14.5, §14.7)
  ttl: "connection memory, then the send record (smtp-3: recipient domain, proven counts, retry-of, a Message-ID hash); the rest only in memory (D-SMTP-10)"
  owner: §14.5
smtp-2:
  service: smtpedge
  store: memory; Redis {smt_<hash>} with _seen and _taken, for mail from URnetwork's own test network alone (§14.6, §15.9.1)
  sees: "per connection the network and sidecar (from the ticket), the sending IP (one of its host's shared lb addresses, owner decision 124) and its helo_name (that address's PTR name, already public by FCrDNS), the recipient domain's MX, TLSA and A lookups, MX host and IP, banner and pre-TLS EHLO and STARTTLS replies, TLS version and suite, SNI (the MX host), the MX's certificate (TLS 1.2's in clear with its ServerKeyExchange, TLS 1.3's under the server handshake secret the sidecar discloses; E2), the DNSSEC chain, the version of the proof the sidecar proves under; a proof per part: the key part, one per envelope group, one per header record and, in DATA mode, one per body record (owner decision 125), each with its reply count and, once, the header block's record count; the key commitment and the scan-state commitments the sidecar publishes, SHA-256 over a fresh random blind and the value, which tell nothing of a key or of plaintext (D-SMTP-22), the length and timing of every client and server record it relays (client records unpadded, Z3, so each command's length, every RCPT TO's included; server records a part's public inputs, Z7), bytes, result, the self-reported SmtpOutcome; the issued send_id, X-UR-Ref and Feedback-ID (the network's report token, public in its _dmarc, constant for burners), and the envelope_domain it derived from the network, b.<net>.<root> or a strict custom domain's b.<domain>, named back to the sidecar (owner decision 655); the retry delay smtpedge sets from smtp-4's counters; for a mail that the plan's limit holds or refuses, the limit's key (§20.4), the most of it, what is used and whether a bigger plan has more, which smtpedge tells the sidecar (owner decision 1496); the sidecar subprotocol's framing of each stream with the sending sidecar, its Envelope, Chunk, Error and Stream* fields (ids, codes, offsets, windows, retry times and versions), in which StreamOpen.target holds only the <net>:<name> socket or service target the edge already routes by and early_data only bytes of the connection it already carries; no key that opens application data, so no MX reply's plaintext inside TLS (D-SMTP-21, D-SMTP-22)"
  why: send, verify proofs, attribute, rate-limit (§14.4, §14.5)
  ttl: connection memory; record lengths, the disclosed secret and proofs never stored (D-SMTP-10); then smtp-3, without the MX IP; {smt_} keys 48 h, which name one of our own sending addresses by the hash of a test mail's Message-ID
  owner: §14.5
smtp-3:
  service: smtpedge
  store: smtp_send (daily partitions)
  sees: send records; send_id, network, client, sending IP, recipient domain, MX host, times, bytes, Message-ID hash, X-UR-Ref id, proven counts, TLS version and level, result, retry-of
  why: attribution, halts, RUA reconciliation, downgrade audit (§14.8)
  ttl: 30 d (daily partitions dropped)
  owner: §14.14
smtp-4:
  service: smtpedge
  store: Redis {smq_<networkId>}; {smg_<yyyymmddhh>} and {smg_median}, the Community total for a UTC hour and its trailing median; {smd_<hex(SHA-256(domain)[0:16])>_<yyyymmddhh>}, a destination domain's Community connections for a UTC hour; smtp_halt; edge memory
  sees: per network the day's connection and recipient counts and reservations, bursts and concurrency, and its self-reported hard bounces by UTC hour, each hour's field kept 48 h (QD-199); halt flags and smtp_halt rows (network or burner label, trigger, start); Community breaker totals and per-destination-domain counters, with no network and the domain only as a SHA-256 prefix, and the trailing 168 hours' median that an hourly taskworker job writes from smtp_send rows; concurrency per sending address and destination /24
  why: quotas (§14.7); halts (owner decision 37; §14.8)
  ttl: counters 48 h; halts 24 h; smtp_halt rows 13 months (§14.14); breaker and destination counters 2 h after their UTC hour starts, the median 2 h; concurrency only in memory
  owner: §14.7
smtp-5:
  service: mxedge (the platform listener, whose report intake runs in process from M5), then smtpedge (§19.4); api, for a person's own report (§21.8)
  store: smtp_complaint (with sealed_report), smtp_dmarc_daily, smtp_dmarc_source
  sees: reports parsed header-only, and aggregate attachments (DMARC XML, TLS-RPT JSON, gzip, or a zip of one file under gzip's 8 MiB and 100:1 bounds, a second entry refused) parsed under size, ratio, entity and depth bounds, each report_id counted once (§14.8); reporter, type, arrival, the attribution fields (domain, DKIM d= and s= with result, Message-ID hash, X-UR-Ref, Feedback-ID) and join result, a person's own report's without a reporter, an X-UR-Ref or a Feedback-ID, any of which would lead to the person (§21.8); the last-hop Received IP and time for the join only; RUA and TLS-RPT aggregates per network, day and reporter (header_from domains, burner labels included, counts and results for URnetwork's sending addresses); sealed report copies, only of reports at a network's own token, none of <root>'s, whose counts are split by header_from's label; for a custom domain under Manage for me, each aggregate row's source as its /24 or /48, with its message count, its DMARC, DKIM and SPF results and alignment, and the reporter's override reason, which its ramp reads (§15.9.1)
  why: attribution, halts and breakers (§14.8, §21.5)
  ttl: complaint rows and aggregates 13 months (§14.14); sealed copies 30 d (owner decision 78); Received IPs, other third-party IPs and bodies never stored, but a managed custom domain's report sources, as /24s or /48s, 60 d (§15.9.1)
  owner: §14.8
smtp-6:
  service: smtpedge, dns
  store: smtp_dkim_key; the selectors' DNS records (dns-1)
  sees: DKIM public keys and opaque selectors per sending sidecar, which reveal how many devices send (owner decision 36); replying and forwarding burners' selectors until the PSL listing (owner decision 79); at each GET /network/dns, by api's own lookup of <sel>.ur._domainkey.<domain>, or of <sel>._domainkey.<domain> under a delegation made before §15.9.1, whether a custom domain answers each of its published selectors, which the read lists as owed CNAMEs until it does (owner decision 656), the mail records check keeping each selector's state since the second pass (dns-1's mail_dns_check; §15.9.1)
  why: publish DKIM (§12.7, §14.6); check signatures in reports (§14.8)
  ttl: 30 d after the selector leaves DNS (7 d after rotation, at once on removal; §14.14)
  owner: §14.6
smtp-7:
  withdrawn: no key set is fetched; the proof has none (owner decision 1214)
mx-1:
  service: mxedge (router)
  store: memory; Redis {mxc_<HMAC_k(prefix)>} and {vhk}mx:<yyyymmdd>, the fleet's daily key k
  sees: sender IP and port (PROXY v1), the destination interface, pre-TLS EHLO or HELO name, forward-confirmed PTR (which goes away, since the mail edge on URnetwork's hosts is to ask no resolver about a sender; built, not joined yet, 2026-12-24), STARTTLS, SNI (the network's mail host, an alias's or scope's, or a custom MX host, which names the network), the ClientHello (held up to 30 s for a wake), IP-listing categories from the local feed mirror, timing, size, result; cap state per sender /64 or /32, its /48 and /24 aggregates and network; any plaintext MAIL, RCPT, DATA or BDAT before STARTTLS, refused; MailIngress and its format version, which carries sender IP, EHLO, PTR and listings to the receiver sealed; the sidecar subprotocol's framing of each stream with the receiver, its Envelope, Chunk, Error and Stream* fields (ids, codes, offsets, windows, retry times and versions), in which StreamOpen.target holds only the <net>:<name> socket or service target the edge already routes by and early_data only bytes of the connection it already carries
  why: route by SNI without terminating TLS (X6); banner rejects, caps and the 451 rule (owner decisions 33, 111)
  ttl: connection memory, caps in memory; after a closed handshake a keyed hash of the sender's /24 or /48 for 1 h under k, the fleet-shared daily key {vhk}mx:<yyyymmdd>, lookups trying yesterday's too, storing no address; k 25 h, outside the rdb bundles (D-OPS-16), under a key of mxedge's own so tls-3's rows and {mxc_} keys never join
  owner: §15.4
mx-2:
  service: mxedge
  store: mail_connection_record (hourly partitions; §15.4, §15.15)
  sees: connection records, one a router session whose SNI names a network, a session with none leaving no row; receiving network, time, size, result; no sender address, no burner label
  why: abuse joins and per-network caps
  ttl: records dropped at 24 h, after any §21.9 hold has copied out its network's rows (owner decision 133); then only api-13's daily lease usage, a hold's copy excepted (api-14)
  owner: §15.4
mx-3:
  service: mxedge, dns
  store: mail_network, mail_network_off, mail_host_key, mail_direct_mx; Redis {mxr_<net>} and {mxr_}standing, the pass's mark that Redis still holds what it wrote, which names no network
  sees: mail-enabled networks; networks whose mail an Owner or Admin turned off, by whom, and when; a Community network's one receiver, its mail repos' holder, showing only as the client listening on its smtp/25/mx (sock-1; §15.4, owner decision 816, answer 23); mail host keys (host mx or mx.<scope>, receiver sidecar_id, SPKI hash, state, publish and retire times); direct-MX receivers and addresses (Team); the route projection of mail-enabled labels, aliases, Team scopes and custom MX hosts, keyed by the SNI's routable part, each with its network, host, flags and up to 64 receivers' sidecar_ids from its published host keys, newest first, for the router's wake hint (§15.6); no burner table and no per-network address (owner decisions 32, 34)
  why: route by SNI; verify direct MX (owner decision 33)
  ttl: mail_network until mail is turned off or its network deleted; mail_network_off until an Owner or Admin turns mail on again or its network is deleted, the person leaving it with their account; host keys 30 d after retirement; direct-MX rows until DELETE or their receiver's removal; {mxr_} projects them (§19.7)
  owner: §15.15
mx-4:
  service: mxedge (platform listener)
  store: memory, then smtp-5 and api-14
  sees: mail to URnetwork at rpt.bringyour.com's platform listener (D-MAIL-10); sessions it terminates, SNI or not, with sender IP, EHLO, MAIL FROM and RCPT (<token>@rpt.bringyour.com, a network's report token, or root for <root>'s own rua; abuse@ and postmaster@ on <root>); messages parsed for headers and aggregate report data only (D-SMTP-23; §14.8)
  why: URnetwork is the recipient of reports and role mail (§21.8)
  ttl: the envelope only in memory; raw bytes sealed to the network's mail key for 30 d or dropped unread; fields as smtp-5 and api-14; enclosed message bodies and attachments never decoded
  owner: §15.4
ops-1:
  service: every service
  store: Mimir metrics, Loki logs (config/main/grafana.yml:31-38)
  sees: metrics by route template, result, code, cluster and tier; logs with opaque ids only; lb access logs without client addresses, sidecar routes logging $uri, not $request (W8)
  why: operations (§19.8)
  ttl: metrics 90 d, logs 7 d; never network, client, repo, host, alias or IP labels
  owner: §19.8
ops-2:
  service: Postgres dumps
  store: the sidecar dump (daily; edge-6's archive and planetoid; 14 generations each; tables with ttls of at most 7 d excluded); the main dumps (edge-6, planetoid); the primary's physical working copies (edge-6's pg-base, which the main dump reads, and edge-5's main-pgbase-<date> generations)
  sees: encrypted dumps of the Postgres rows above; sidecar tables in their own dump, with the network, user (sign-in rows included) and client rows they name, so a restore keeps the ids of networks, members and sidecars newer than the main dump (D-OPS-18); tables that exist today (accounts, networks, clients, contracts) in the main dumps, with off-site copies on planetoid; in the physical working copies, every table of the primary but the UNLOGGED partitions of tls_connection_record and mail_connection_record (tls-3, mx-2)
  why: durability (§19.6; D-OPS-18)
  ttl: sidecar dump generations 14 d, so a row outlives its ttl by at most 14 d, and tables with ttls of at most 7 d none; physical working copies of the primary hold every table for at most 7 d, each refreshed or destroyed within that (owner decision 210); existing tables about 4 months, 9 generations (xops/main/ansible/host_files/by-us-fmt-5-edge-6/db-archive/README.md:201-203)
  owner: §19.6
ops-3:
  service: Redis backups
  store: rdb bundles
  sees: snapshots of existing Redis families, contract and escrow state among them; sidecar families (§19.7) filtered out before sealing (D-OPS-16)
  why: durability of existing services (§19.3)
  ttl: about 8 months (xops/main/ansible/inventory.yml:193-195); sidecar keys never
  owner: §19.6
ext-1:
  service: Cert Spotter, crt.sh
  store: external
  sees: CT searches for each network's label, aliases and custom domains, from the querying device's egress IP, with an optional Team key
  why: CT watch (D-TLS-8, D-TRUST-6)
  ttl: the provider's
  owner: §13.8
ext-2:
  withdrawn: no third-party DNS provider; URnetwork self-hosts (owner decisions 69, 71; dns-2)
ext-3:
  service: DoH resolvers
  store: external
  sees: domains, MX, TLSA, DKIM selectors and MTA-STS names sidecars look up; under mail.strict, the MX, TLSA, DS and DNSKEY lookups, asked with EDNS0's DO bit, by which a receiver validates its custom MX hosts' chain to the root (§15.5; owner decision 269); receivers' reception-time lookups for each message, at most 64 (SPF, DKIM and ARC keys, DMARC, the sender's forward-confirmed PTR; D-MAIL-14, §15.5), whose questions carry the sending server's address (as its reverse name, and in SPF names that use macros), the domains the message names (From, the envelope's, DKIM's d= and s=, ARC's), the names those records point to and, where a sender's SPF record uses the macro %{l} or %{s}, the sender's mailbox name; any re-check a reader shows apart; the device IP; from ur.io's page, which asks the same resolvers as the apps, by name, also that ur.io's page asks (owner decision 1150; not built, 2026-12-23)
  why: reception-time evidence for §15.5's labels (D-MAIL-14), independent MX checks (TL3), the zone watch (§14.4, D-TRUST-9), every 6 h and only of the network's own mail names, never a burner label, and a sender's check of a custom domain's selectors (§14.6, §15.9.1)
  ttl: the provider's
  owner: §14.4
ext-4:
  service: the IP-listing feed operator (a commercial feed, such as Spamhaus)
  store: external
  sees: mxedge's licensed mirror pulls every 5 min (URnetwork's address and credential), each pull also syncing a second copy of the mirror to taskworker's host for the mail breakers' listing (§21.5; owner decision 611); no sender IP, since listings match locally
  why: IP reputation (owner decision 111); the breakers' listing measure, matched against URnetwork's own sending addresses (D-ABUSE-2)
  ttl: the operator's
  owner: §15.4
ext-5:
  service: mailbox providers
  store: external
  sees: network and burner mail from the shared lb addresses, with HELO and PTR names under bringyour.com (owner decision 124); the DMARC aggregate and feedback reports they generate about it
  why: delivery, deliverability, abuse loops (§14.6, §14.8)
  ttl: the provider's
  owner: §14.8
ext-6:
  service: Google Web Risk
  store: external
  sees: list updates, and full-hash lookups for the hash prefixes of published hosts and user record names that match a local prefix
  why: phishing checks (§21.6)
  ttl: the provider's
  owner: §21.6
ext-7:
  service: Stripe
  store: external
  sees: Team subscriptions, payments, seats and daily transfer-overage and storage GiB per network and meter, under SHA-256 identifiers of network, meter and day
  why: Team billing (owner decisions 92, 122; §20.9)
  ttl: Stripe's
  owner: §20.9
ext-8:
  service: APNs, FCM
  store: external
  sees: device push tokens, the app, wake times and priority; payloads of a topic class and version only, never an id
  why: content-free phone wakes from v0 (owner decision 88; §18.7)
  ttl: the vendor's
  owner: §18.7
ext-9:
  withdrawn: no off-site copy in v0 (owner decision 94)
ext-10:
  service: AWS SES and members' mailbox providers
  store: external
  sees: account mail URnetwork sends to Owners' and Admins' sign-in addresses, security notices of new credentials, IdPs, domains, Delegations and admin-set changes included, and mail to an Owner of a Team that somebody used their recovery code, with the Team's name and when the new device gets in (§7.8; owner decision 1377)
  why: alert owners to changes they did not make (R-TEAM-12)
  ttl: the providers'
  owner: §7.8
ext-11:
  service: Cloudflare, which terminates https://ur.io
  store: external
  sees: every request to https://ur.io, page requests among them, with the client's address and time; it can alter page script, and through it request views while that script runs; never the key origin's code, key or token, since sidecar.ur.io is served direct (EX7; §19.5's W10)
  why: ur.io is served through it; the key origin is not (owner decision 211)
  ttl: Cloudflare's
  owner: §18.8
ext-12:
  service: the abuse and legal-request mailboxes' provider, one provider outside URnetwork's Postgres and clusters, which the owner names
  store: external
  sees: sealed records, their sender, time and size, each action, lift and hold being sealed to a vault-held HPKE key before it leaves api (api-14)
  why: a restore re-applies what the mailboxes hold (§19.10, §21.10; owner decision 208)
  ttl: an action's record as api-14's actions, a hold's until its expire_time (api-14)
  owner: §21.10
ext-13:
  service: the commercial pager service the owner picks, reached from outside the site
  store: external
  sees: the page events monitor posts through pager.Sink, and those api and taskworker post for §21.8's notices through the same webhook (owner decision 612), each a page class, a time, a dedup key and opaque ids only, a notice's keyed by its case, never a network name, address or token; the rota's acknowledgments and escalations
  why: page the rota at any hour, and business-hours classes in business hours (§19.8; owner decisions 143, 498)
  ttl: the provider's
  owner: §19.8
ext-14:
  service: Google Postmaster Tools
  store: external
  sees: URnetwork's requests, from taskworker under a service account's credential, for <root>'s daily traffic statistics, the user-reported spam ratio among them; no network, address or message
  why: the mail breakers' Postmaster spam rate (§21.5, D-ABUSE-2; owner decision 611)
  ttl: Google's
  owner: §21.5
ext-15:
  service: Microsoft SNDS
  store: external
  sees: URnetwork's requests, from taskworker under its automated-access key, for the data file of its own sending addresses, the shared lb addresses (owner decision 124); no network or message
  why: the mail breakers' SNDS measure (§21.5, D-ABUSE-2; owner decision 611)
  ttl: Microsoft's
  owner: §21.5
ext-16:
  service: the DNS hosts of custom domains, and the registries above them
  store: external
  sees: URnetwork's authoritative queries, from the site, for a custom domain's mail names (its MX, ur._domainkey selectors, _dmarc, _mta-sts, mta-sts, _smtp._tls and, in strict mode, its MX hosts, their TLSA and b.<domain>), daily and after a fix; through Domain Connect, the signed template URnetwork mail and its values, Manage for me's _dmarc CNAME among them, which the domain owner applies in their own account at the host, never a credential of theirs (§15.9.1)
  why: the mail records check and its fix for custom domains (CO-86, CO-87)
  ttl: the host's and the registries'
  owner: §15.9.1
ext-17:
  service: GitHub, which serves the release artifacts
  store: external
  sees: per daily check of `ur`, the client's address and time, which say that the address runs `ur`; per download, by install.sh or `ur update`, those and the file's name, which names the release, the system and the architecture; no account, token, cookie or sidecar id
  why: a release of `ur` is one of urnetwork/sidecar on GitHub, statement, sums, signatures and artifacts, and `ur` checks each against the sums both release keys sign (§4.10; DESIGN-COMPUTE.md §45; owner decision 1149)
  ttl: GitHub's
  owner: §4.10
ext-18:
  service: a git host outside URnetwork that a person listed, such as GitHub, GitLab or Bitbucket
  store: external
  sees: over SSH, when it was reached and how much went each way; the public half of the person's SSH key, so whose account it is; the repository's path and whether it was read or pushed; what is pushed, with the name and mail address the person set in each commit; the address the connection comes from, which is the way out's, and the device's own for a host where the person allowed another port such as 22 (owner decision 1157); before the person confirms a host's key, a connection alone, without theirs; never another repository's name, the agent, the prompt or that an agent made the commit
  why: the person listed that host and repository, and their agents clone and push there (owner decision 1146; DESIGN-COMPUTE.md §57)
  ttl: the host's own; a key or repository removed here ends nothing there
  owner: DESIGN-COMPUTE.md §57
ext-19:
  service: the storage and CDN at https://apt.ur.io, which serve URnetwork's public files, the compute policy and its daily tickets among them
  store: external
  sees: from a device whose person or agent has asked for remote models or a cloud computer or turned to support, about every 6 hours and when a call finds its ticket or its policy has run out, the address and time of the fetch and which policy version and which day's ticket it asks for; the monitoring's own reads; no account, token, cookie or sidecar id
  why: a device needs the newest signed policy and a current ticket before any remote work, and the policy's support line before it writes to support, and trusts their signature and not the host (owner decision 1199; DESIGN-COMPUTE.md §5.4)
  ttl: the provider's
  owner: DESIGN-COMPUTE.md §5.4
compute-1:
  service: compute (the broker, computeservice on server/cli/compute) and taskworker (compute_settle, compute_op_recover, compute_direct_settle, compute_rollup_day)
  store: compute_op, compute_charge (daily partitions), compute_charge_day and compute_direct_mismatch (MG-C1); compute_direct_usd_request and compute_usdc_request and compute_tee_grant (MG-C2); Redis {cmp_<network_id>} (the holds and unsettled charges, each under its operation key), {cmpd_<k_p>} (direct calls in flight, nonce to hash and hold, and the nonces used in the last 15 seconds; and each request's newest nonce, for at most an hour, once the call settled a 0 that names none) and {cmpp_<k_p>} (direct calls pending while their provider's lookup fails, nonce to hold, no hash; and each UTC day's counts of the provider's settled calls and failed receipts, the failures by network)
  sees: "per remote call: network, sidecar, opaque agent id, model id, provider, instance id, catalog version, declared token maxima, reported usage, request and response sizes (TEE path), start and end times (a direct call's kept to the minute once it settles, since its provider keeps its own), request id, outcome code, the route; a direct call's nonce and hash only until it settles (at most 10 minutes, in Redis, never in a log); its operation row until it is booked (DESIGN-COMPUTE §9.7): the hold, the budget reservation, the category and period of the budget limiting a direct reservation, the catalog version and price read it was admitted under, a direct call's provider's costliest worst case among them (costliest_nano_usd; QD-1476), and a TEE call's instance and provider nonce, never a direct call's nonce or hash, and whether its projection in Redis was dropped once booked, an internal state flag of the op row that the day's rollup waits on before it drops a partition (QD-1856); for a TEE prepare, the provider-instance-nonce, public key and admission digests and grant times, then a network-request digest, recovery id, operation key, admitted terms, dispatch state, decision and finish time, never a raw key, prompt or answer, and in transit only whose nonce its evidence answers, the device's own or a beacon's, the beacon's saying that the provider refused the device's read for its rate (DESIGN-COMPUTE §5.6); per call against a prepaid USDC or Chutes gamma account: request id, the units held and served in the account's unit, and the provider's own request id once its usage matched; per call to a provider paid directly: request id, the nano-USD held and served; per direct provider and UTC day, the count of its settled calls, with no network, sidecar or request, and of its failed receipts, with each network that had one and its count, at most 10 counting a network (DESIGN-COMPUTE §6.6, §6.7; QD-1475); per direct call whose provider served another model than the declared entry, beyond its aliases (§9.11): the call's key, network, provider, the declared catalog id and the provider's id of the model served, its minute, and, once an operator reviews it, the review (the network's, or dismissed), its time and reference (QD-1476)"
  why: a remote call's hold, settlement and charge, each from the row that admitted it, so no Redis key is the only record of a debt (DESIGN-COMPUTE §9.7, §14.4); disputes and the canary compare usage (§6.7); a provider leaves the catalog only once its failed receipts pass the day's share from enough networks (§6.6), and a network's direct calls to one provider pause on its second unanswered overrun in 30 days (§44.7)
  ttl: "holds in Redis at most 1 h, a pending direct hold at most 24 h; operation rows until booked and dropped, at most 24 h open; charge rows 90 days; direct USD request rows 90 days after settlement or release; prepaid USDC or Chutes gamma request rows 90 days after settlement or release; unused TEE grants one day past expiry, pending operations through reconciliation, finished receipts 90 days; daily rollups (no request ids, no instance ids) 400 days; a direct provider's day counts 48 hours; a mismatch 400 days, as disputes, deleted with the network"
  owner: DESIGN-COMPUTE §14.6 (§9.7)
compute-2:
  service: api (the billing, promotion code and terms routes) and taskworker (compute_promo_lapse, compute_auto_renew)
  store: compute_lot, compute_promo_code, compute_promo_redemption, compute_payer, compute_payer_day and compute_terms (MG-C1); Redis {cmpk_<network_id>} (a network's failed promotion code redemptions this UTC day)
  sees: "per lot: network, kind, market, the market's reference, amounts, times, reversal or lapse, and a self-serve refund's amount (DESIGN-COMPUTE §9.12); a chargeback's time, and of its review the time, the reviewer's opaque id and the reference (§9.11); per promotion code, a keyed hash of it, its campaign, value, cap, count, last day and who made it; per redemption, the code, the network, the lot, the redeeming sidecar's opaque id and the time; per payer, apart from any network: a keyed hash of a card's fingerprint or an App Store account's appTransactionId, its first purchase day and each day's sum (§9.11); a crypto lot's invoice id, never its sender, whom the rail unlinks once final (§48.8); per network, the compute terms' version and the clauses it accepted, with the accepting user and time (compute_terms, §21.9); a network's failed promotion code redemptions this UTC day (§9.11)"
  why: credits and what paid for them, refunds and reversals, promotion codes, and the payer limits that bound what a stolen card can buy (DESIGN-COMPUTE §9.4, §9.5, §9.11, §9.12); the web search clause the broker admits a search under (§21.9)
  ttl: "lots, promotion codes and redemptions 7 years (financial records); a payer's first day 2 years, its days 30 days; the compute terms' acceptances for the network's life, deleted with it; failed redemptions a network a UTC day, a day"
  owner: DESIGN-COMPUTE §14.6 (§9.4, §9.11, §21.9)
compute-3:
  service: compute (the broker) and taskworker (compute_settle, compute_rollup_day, compute_credit_closed); api (the charges, statement and spend routes)
  store: compute_charge (daily partitions), compute_charge_lot, compute_charge_day, compute_charge_total, compute_charge_pruned, compute_account, compute_credit_closed and compute_abuse_hold (MG-C1); Redis {cmp_<network_id>}:a (an operator's hold's projection)
  sees: "per charge: kind, subject ids, the member it counts to, model or shape (served id, and the declared id when different), units, amount, cost and what URnetwork absorbed of it (DESIGN-COMPUTE §9.7), and what of a direct call's amount ran past its budget reservation and the limiting budget's category and period when known, times; daily and monthly totals, a day's by sidecar, member, agent, model or shape, provider and enclave; lifetime totals by kind, member, model or shape, provider and enclave, with no day, sidecar or agent; per kind, the sums of day rows dropped past 400 days; and the network's first charge day (§9.13); per network, its account: the settled balance, its state (§9.9), the floor settlement may reach, the indexer enclave's reserve (§9.9) and any override of its search cap (§9.11); per network, the times of a day and more in which nothing could spend its credit, each one's start, end and the days it made the credit last longer, and one that goes on with the last check that found it so (§48.7); per network, an operator's suspension of its compute (DESIGN-COMPUTE §17.2): its reason class, when it was placed and resumed, and the staff members' opaque reviewer ids; the broker's projection of it, the version and class alone"
  why: statements, the spend view's totals and last 30 UTC days, refunds and the balance the states read (DESIGN-COMPUTE §9.4, §9.9, §9.13)
  ttl: "as compute-1; the account for the network's life, the times without anything to spend on too, deleted with it, and a deleted network's closed account with its lifetime totals and pruned sums until its last day row goes. Keep the first charge day with the account. A live hold preserves these rows and the days. With no open operation or unbooked settlement, compute_rollup_day prunes the account, totals and sums in the same transaction as the last day, at most 400 days and a day after deletion (QD-1700)"
  owner: DESIGN-COMPUTE §14.6 (§9.4, §9.13)
compute-4:
  service: compute (the orchestrator) and taskworker (compute_enclave_meter, compute_suspend)
  store: compute_enclave, compute_enclave_event, compute_mcp_enclave and compute_mcp_enclave_count (MG-C3); compute_reserve (MG-C1); Redis {cmpe_<enclave_id>} (the orchestrator's lease and the nonces in flight)
  sees: "per enclave: id, network, sponsor sidecar, shape, provider, the provider's VM id, states and times including the private funded deadline (balance_stop_time) and balance stop flag (balance_restart), incarnations, the bootstrap hash, egress mode (already api-7's), its create's approval id and use, and the label and price per hour its create's action shows, the catalog's own values for its shape and provider (DESIGN-COMPUTE §16.3); what its charges are made by, kept from the start as compute-3 does, so that a later change moves none: the member whose device launched it, to whom they count, the catalog's version, the hour of the stored price and what the provider charges URnetwork an hour (DESIGN-COMPUTE §9.6); the provider's chip it was started on, which the public policy names; start authority and role-specific readiness checks in memory during validation only; whether it is the network's indexer, for its grace (§9.9); each month reserved for it, its period, amount, what it drew and what returned, and whether its person turned the month off (month_off, §48.13); per network with an MCP enclave (DESIGN-MCP §51.7), which enclave and incarnation that is, its sidecar, whether the network is agent-only, the time of its last session, whether it stopped idle and when it was made, for an agent-only network the agent's call that made it, by its hash alone (DESIGN-MCP §51.6), and at a replacement the next enclave and its sidecar and the one before with its incarnation; over all networks, how many MCP enclaves were ever made, one number that names none (DESIGN-MCP §51.27); per network, its one MCP enclave: its enclave, current incarnation and that incarnation's sidecar, whether the network has agents alone, whether it is stopped for want of a session, a successor's enclave and sidecar while one is made, the SHA-256 of the agent's call that made it, its last session's and its own creation's times (DESIGN-MCP §51.6, §51.7); the number of MCP enclaves ever created, with no network behind it (§51.27); per network, its storage retention reserve: when its hosted store first held bytes, the logical bytes held, live and retained, and the target at the last hourly recompute, what it holds, what storage charges drew and what returned to the balance (§48.11)"
  why: enclave lifecycles, one owner per enclave, the meter and its holds (DESIGN-COMPUTE §11.6, §9.6, §14.2); one MCP enclave a network, stopped when idle and replaced without a gap (DESIGN-MCP §51.7), and their public count (DESIGN-MCP §51.27); credit set aside for an enclave's month and for a hosted store's retention, which only their own charges draw (§48.11, §48.13)
  ttl: "life + 90 days; an MCP enclave's row, which names the enclave that is it, until the enclave or its network is deleted, and the number of them for good, since it names nobody; a reserve 400 days; the lease while its orchestrator renews it"
  owner: DESIGN-COMPUTE §14.6 (§11.6)
compute-5:
  service: compute (the broker's evidence tunnel and provisioning relay)
  store: memory only, in transit
  sees: "in transit only: evidence bytes, nonces, sealed provisioning bundles; for the tunnel, the host, sizes and times (its contents are the device's TLS, or its SSH at an enclave's setup); bootstrap B and the per-VM token (mounted input for other providers, token with enclave id and broker URL only in a Cathedral room’s launch environment, B delivered in the broker’s reply to the first empty evidence post there, DESIGN-COMPUTE §11.7, §14.3, QD-1243, QD-1703); each admission's address, read in memory, mapped to its country and subdivision against the refused regions, and kept nowhere (I-13)"
  why: a device verifies a TEE's evidence and provisions an enclave itself, through the broker, which relays evidence and bootstrap in memory and cannot read the sealed payload (DESIGN-COMPUTE §5.7, §11.7)
  ttl: "not stored; relayed within 10 minutes; tunnel counts in metrics only"
  owner: DESIGN-COMPUTE §14.6 (§5.7, §11.7)
compute-6:
  service: compute (the broker) and api (the checkout, pay as you go, budget raise and provider decision routes); taskworker (compute_auto_renew)
  store: compute_auto_renew, compute_budget_raise, compute_tier, compute_other_plan, compute_paygo, compute_paygo_setup, compute_paygo_usage and compute_overrun_question (MG-C1); Redis {cmp_<network_id>} (the projection's budget amounts by subject id and per-provider pauses) and {cmp_<network_id>}:b:<subject_id> (the budget counters, per day and month), {cmp_<network_id>}:t (the last change of the network's compute tier sent to Stripe), {cmp_<network_id>}:s (its last Checkout of a tier), {cmp_<network_id>}:l (a change of it under way), {cmp_<network_id>}:sales, :sales:q and :sales:w (whether what the network buys can be spent, asked by api and taskworker before they sell credit and answered by the broker) and {cmp_<network_id>}:paygo (when a person last finished a pay as you go setup, and why it isn't used)
  sees: "auto-renew settings; the network's compute tier, its market and period, the sidecar whose app first reported a store's purchase of it (DESIGN-COMPUTE §48.6), the last change of it sent to Stripe, with its id, time, subscription and the two plans, and its last Checkout of a tier, with the session, the member who opened it, the tier and its price (§48.6), the plan that is to start at the next renewal, where the person chose one (§48.6), the plans it holds in other stores beside it, each one's store reference, tier, paid period, whether it was refunded, and renewal, and how far the network's plan is moved past its paid days (§48.6), and pay as you go's settings, state and this period's blocks (§48.9); setup and meter references, paying member, keyed payer hash and the invoice and outcome for each block (QD-1948); budget amounts by subject id (from the projection), and each raise kind 21 approved, with its approval id and use (DESIGN-COMPUTE §16.3); what each subject's budgets have spent this UTC day and month (§16.4); which of remote models, web search and enclaves the network could spend credit on when it was last asked, with no reason (§9.5); per network and direct provider, overrun times, window, counts and total excess, pause, decision, revision, when and which sidecar answered (§44.7)"
  why: credit is sold only while something can spend it (§9.5); the budgets the broker holds every call to, whatever a device says, and the raises a person approved (DESIGN-COMPUTE §16.4); top-ups (§9.8); the compute tiers and pay as you go (§48.5, §48.9); pause a direct provider until answered (§44.7)
  ttl: "while set; a change of tier sent to Stripe 10 minutes, a Checkout of one 70 minutes, a change under way 3 minutes at most; a raise until its expiry; a day's counters a day, a month's a month; what credit could be spent on 5 minutes; what came of the last pay as you go setup 7 days; provider questions and the plans in other stores for the network's life, deleted with the network"
  owner: DESIGN-COMPUTE §14.6 (§16.4)
compute-7:
  service: compute (K_P's signer and the catalog route) and taskworker (compute_provider_balance, compute_provider_prices, compute_reconcile)
  store: compute_provider, compute_provider_price, compute_catalog_version, compute_provider_ledger, compute_gamma_op, compute_payout, compute_usdc_account, compute_direct_usd_account and compute_chain_stop (MG-C2)
  sees: "URnetwork's provider balances as each provider answers them, and its gamma deposits, mints, caps, spends and hotkeys (public on chain), with each top-up's TAO bought at the venue, its order, amount, dollars and price, and its withdrawal to the mint coldkey (QD-1636); URnetwork's payments to providers, each as the operator who made it recorded it: its provider, its method (card, TAO or USDC to a provider that takes no gamma, or gamma's top-up), the dollars paid, the payment's reference (a receipt, a venue's withdrawal or a transaction, public on chain), who recorded it and why, when it was paid and recorded, and when and for how many dollars the provider credited it, naming no user, network or device (owner decision 906; QD-1637); reconciliation's reviews of a provider's UTC day in dollars, each its gap, the job's note and an operator's close (QD-1638); the prepaid USDC or Chutes gamma account's newest balance in its own unit, with its account and unit ids; the directly paid provider's account: its newest balance and whether its calls are paused, with its account id; the latest payment stop, its id, revision, reason, operator and time, its clearing operators, key fingerprint and signature times, and the revision acknowledged by the search signer; per provider, its id, kind, status and gate results and its hourly price reads; and each published version of the remote catalog and when it was published, every model's provider, name, kind, label, efforts, limits, tools, modalities, license, provider model id and prices, the seller's claims about weights, holder, custodian and region, each tier's name (interactive or batch), completion window in seconds and prices for input, output and cached input (QD-2125, QD-2233), whether a model's provider runs too few instances of it for new work (DESIGN-COMPUTE §4.3), a direct model's host, receiver and targets, the areas' sections, and each direct provider's costliest worst case (DESIGN-COMPUTE §6.3, §6.6; QD-1237)"
  why: paying providers, in gamma by an operator's top-up or by an operator's recorded payment those that take none, and paging the compute rota before a provider's account runs low (DESIGN-COMPUTE §10.4, §10.5, §10.7, §10.10; QD-1636, QD-1637, QD-1638); one catalog every device lists and every remote charge is priced from (§6.3, §9.6)
  ttl: 7 years
  owner: DESIGN-COMPUTE §14.6 (§10)
compute-8:
  service: compute (the broker's dispute route)
  store: compute_dispute (MG-C1)
  sees: "disputes: request id, the device's and the provider's usage numbers"
  why: a charge the device's usage disagrees with is raised and judged (DESIGN-COMPUTE §6.7)
  ttl: 400 days
  owner: DESIGN-COMPUTE §14.6 (§6.7)
compute-9:
  service: compute (the collateral cache)
  store: Redis {cmpc_<sha256>} (collateral items by hash), {cmpv} (the signed compute policy a process holds), {cmpv}:v (the highest version seen) and {cmpv}:sales (that a broker answers whether credit can be spent)
  sees: "collateral items by hash (public vendor data), and the public signed compute policy; that a broker runs; no requester"
  why: devices verify evidence against vendors' collateral without each asking the vendor (DESIGN-COMPUTE §5.7)
  ttl: each item's expiry
  owner: DESIGN-COMPUTE §14.6 (§5.7)
compute-10:
  service: compute (the broker's search admissions) and searchsigner (the payer key, apart, on hosts of its own); taskworker (compute_search_tickets, compute_search_purge)
  store: "compute_op, compute_charge and compute_search_flag (MG-C1, MG-C2); Redis {cmpr_<network_id>} (a network's search rate and its searches today), {cmps} (the global search limiter, no network) and {cmpa} (open search admissions, on an instance of its own), its keys {cmpa}t:, {cmpa}r: and {cmpa}lease: (a ticket to its admission's record; an admission's index to its ticket; which broker instance pulls the signer's reports); the signer's search_signer_nonce, search_signer_day, search_signer_engine_day, search_signer_cursor, search_signer_facilitator, search_signer_screen, search_signer_float and search_signer_operator_stop (MG-S1, in its own database) and its own Redis {ssg}n:, {ssg}t: and {ssg}x: (ticket to nonce, payee, value and minute; ticket to nonce; an out-of-band settlement's transaction; each until the broker answers its report)"
  sees: "per search: network, sidecar, opaque agent id, request id and attempt, authorization and settlement times to the minute, settled or lapsed, the engine asked, the charge, in its charge and operation rows (DESIGN-COMPUTE §9.7); the broker's ticket for it in memory until the signer reports, then only the answer it gave, with no network, an hour; the signer, apart, the authorization's nonce, payee and amount in memory until it settles or lapses on Base's finalized head, about 30 minutes, its issued nonces, with their values and windows, the engine, whether the signed policy names the engine's address, and whether each settled and was attributed, and each UTC day's issued, settled, attributed and unattributed counts and values, with those issued by engine, all without a network; the payer's own public address and what it held at the last hourly read; the current operator stop revision and its reason operator while stopped, independent of the signer's own safety stops; a sanctions record for a payee the screen refused or an authorization settled by a sender other than the facilitator: network, sidecar, payee, transaction and time (§21.5), and, once an operator reviews it, the review's time and reference (QD-1374); a network's search rate and its searches this UTC day, against its day_max (§21.9); the catalog version a search names; the payee sealed to the signer and the authorization sealed back, as ciphertext at the broker; the asset, its chain and URnetwork's payer address and signature, public on Base; never the query, the mode or the results"
  why: a search's admission, hold and charge, paid by a one-search authorization no one system joins to its network (DESIGN-COMPUTE §21.5, D-CSRV-1); sanctions screening (§21.5)
  ttl: "per-search rows at most 72 hours, deleted from 71 h 55 min (§14.5), then compute-3's day rows; issued nonces a day past their window; the signer's day totals, by engine too, 7 years; the payer's balance only as last read; the operator stop only at its current revision for the life of the control; sanctions records for OFAC's recordkeeping period, which counsel confirms; a network's searches today a day"
  owner: DESIGN-COMPUTE §14.6 (§21.5)
compute-11:
  service: compute (the search authorize and outcomes routes) and taskworker (compute_search_outcomes)
  store: compute_search_outcome_hour (MG-C2); Redis {cmpo} (this hour's search outcome counts by class, across all networks)
  sees: "per search, its outcome class (ok, provider_error, timeout, refused), which a device reports with its next search authorization or in a daily count, by engine, with how often it was passed over and why: seen with the reporting network only in transit, and added at once to an hourly count per class across all networks, never kept by network, sidecar or agent; the counts by engine only in a service metric across all networks. New with CO-30: before it, the servers saw no search's outcome (DESIGN-COMPUTE §21.8)"
  why: each search engine's failure rate, which pages and which CO-30 asks the owner to watch (DESIGN-COMPUTE §21.8)
  ttl: the hourly counts 400 days; no report kept
  owner: DESIGN-COMPUTE §14.6 (§21.8)
compute-12:
  service: api (the model routes, GET api/compute/models/{sha256}/index and GET api/compute/models/{sha256}/chunks/{n}, and GET api/skills/pack)
  store: config, which every api host carries, as a dated version all/models/<version>/, each file whole, with manifest.json, which gives each file's size, its SHA-256 and its index's SHA-256, and LICENSE; the routes' per-address limit on api-3's {address_<hash>} histories, under the routes' own key prefix; for the skill library, each api process's own copy of the last two packs from apt.ur.io, in an unlinked temporary file
  sees: "public model files and their chunk indexes, by SHA-256: no member, network, token or download history; that an address asked for the skill library's statement or its files, which a device does only where somebody wanted the library; never which one it has, a skill or a search"
  why: CO-49's downloads, each local model file from the api in chunks a device checks one by one against the index the signed manifest pins (DESIGN-COMPUTE §6.5, §14.3; owner decisions 795 and 1278); the library of public skills, which a device searches by itself (§60.4)
  ttl: while a supported release's manifest names the file; a skill pack until two newer ones are out
  owner: DESIGN-COMPUTE §14.6 (§6.5)
support-1:
  service: the feedback service, its own process in the server repo deployed by warp (QD-1690), its triage routes and sidecarctl support over them (QD-1691), FB's (sidecar/FEEDBACK-SYSTEM.md, FB's G1), under FB's G4, which may narrow this row
  store: FB's entries, their events and attachments (FB section 10.4) in server's Postgres under a migration group of its own, MG-F1, as feedback_entry, feedback_event, feedback_thread, feedback_attachment, feedback_coalesced_ref, feedback_blob_cleanup and feedback_pause, the attachments' bytes in the minio bucket ops names; Redis {fbread_<client_id>}, a token's reads in a minute, and {fbstream_<sidecar_id>}, the one event stream a sidecar holds
  sees: "per item and event: network, submitter (the member, or an agent's registered name and where it runs), product, surface, tier, kind hint, the client's version, OS and harness from enumerated fields, times, the support:urnetwork version, the client_ref, status, fixed_in, board links, operator-stated triage author and write identifier, the person on duty who read each message, by the name they stated, and when, submission pauses by network and optional agent with author and time. A coalesced retry carries only the sender sidecar id, client_ref, entry id, sequence and creation time. Cleanup holds only the object key, due time and upload state. The service reads every body, file, bundle and reply in plaintext, the support conversation being meant to be fully read by the platform (owner decision 784); never a secret, which the device's scan refuses, or content in a log, which the support log cannot hold"
  why: the support conversation, which a person or their agents choose to send to URnetwork's support and which its support team and tools read and answer (DESIGN-COMPUTE §28.5, §28.10)
  ttl: "FB section 10.4: bodies and files 180 days after the item is final, bundles 7 days, a client_ref and each coalesced retry key 7 days, cleanup reservations consumed on attachment or kept until object removal or absence is confirmed, triage author and write identifier and the name of the person on duty who read a message until body removal, submission pauses until network removal subject to active holds; a deleted account's entries, in its own network and in its Teams, with their events, files and bundles at once, or when a hold of that network ends; bodies, files and bundles of a network under a hold until it ends, unless their sender deletes them; no dump holds the tables of messages, files and keys; a subprocessor support:urnetwork names keeps what triage gives it within the retention that version states"
  owner: DESIGN-COMPUTE §28.15 (§28.10, §28.13)
support-2:
  service: the feedback service, hinting through Push.HintSidecars (§6.8)
  store: the support push topic's hints, as any topic's (§6.8)
  sees: "per sidecar: the support push hints, {product, entry, seq}, never content, for each sidecar of a member whose support conversation gained an event and for a tagged sender's own"
  why: waking the member's devices, and the apps as mail does, for an event of the conversation (DESIGN-COMPUTE §28.9)
  ttl: as any hint (§6.8)
  owner: DESIGN-COMPUTE §28.15 (§28.9)
support-3:
  service: the feedback service
  store: a rate counter per salted bucket of source addresses, Redis {fbsrc_<bucket>}, the bucket an HMAC of the address's /24 or /48 under {fbsalt}, a random salt that lives as long as a counter
  sees: "per salted bucket of source addresses: a rate counter, never on an item"
  why: FB section 11's limits on submissions (DESIGN-COMPUTE §28.14)
  ttl: 24 hours
  owner: DESIGN-COMPUTE §28.15 (§28.14)
```

### 2.9 Security invariants

**Attached sessions (IC-25).** A relay binds only to the exact session reported by its installed harness hooks. Only the member’s untagged consented devices or their agents’ enclave can ask. An enclave can send a tainted request and can never receive one. Session and offer selection remain inside one network (§5.8, §16.7).

- **I-1.** No server receives or derives a key to evs content or names, or repo or path keys; PLAN.md:53's "stored in GKM" means wrapped (PLAN.md:221).
- **I-2.** Client content and keys reach servers only as ciphertext, in every mode, except at `rpt.bringyour.com`'s report and role-mail listener, as §2.8's statement bounds it (mx-4), and in the support conversation, which a person or their agents choose to send to URnetwork's support: what they send and support's replies, read in full by URnetwork's feedback service and triage workspace and by the subprocessors `support:urnetwork` names, and no other content (support-1; owner decision 784).
- **I-3.** Sidecars, and edges toward them, run `EncryptionModeRequired` and check a peer's identity binding before trusting its bytes (§6); pushes (X8) carry only server-held state or client-sealed bytes.
- **I-4.** Every statement a client acts on is double-signed (§6.9; owner decision 821) and checked against the network's config repo, on Community its current store's (owner decisions 3, 5, 816); servers, or on Community the store's holder, store, order and deliver statements, originating only denials. An owner-bound repo gains readers only by its owner's consent (§8.5) or as owner decision 63's audit member, and owners' devices alarm on admissions under them they did not sign (owner decision 126). A statement §7.9's presence row covers, a revocation, `Suspend` or veto of another device, a presence key's registration or removal, or an admission, confirmation, AdminSet change, member removal or recovery binding (owner decision 189), signed by a sidecar that registered a live presence key, carries that key's countersignature, which api, or on Community the store's holder, and every member device verify (owner decisions 185, 187).
- **I-5.** Receivers also check every grant that exposes their data, sockets or LAN.
- **I-6 (P0).** No credential a sidecar or agent holds administers the network or mints a network login; owner decision 45's later stages extend this to device-client tokens (§7.4); a sidecar-held token reaches only §7.4's sidecar routes.
- **I-7.** No network or service credential enters an agent's context (MCP output, environment, logs), same-user file reads aside (owner decision 47). A credential here is one that administers, reads or signs, so the harness's telemetry token, which only adds the harness's own model-call reports, as `ur hook` lets any same-uid process do, may sit in its exporter settings (§16.7; owner decision 463).
- **I-8.** Mail approval follows the exact reviewed action under §15.10 (QD-1750). Outward actions (§5.4) need approval by another approval-capable device (§16.6), a registered presence key beside the deciding device's double signature (owner decision 821) or, lacking both, the harness prompt, recorded with its evidence type (owner decision 75); on a computer also its own unlock, one request at a time, and what lasts only where the person started it or for receiving mail there (§16.6; owner decisions 1151, 1472, 1558); or, for the compute actions I-9 names, the requesting device's own safety classifier, channel `auto`, recorded and never presented as a person's approval (owner decision 772).
- **I-9.** A run that has read untrusted content (outside mail, imports, web tools' output, tainted runs' writes, flagged entries and the team directory's prose; §16.6, §16.10, §16.11), or lacks full hook coverage, loses send, forward and publish until a person approves on another approval-capable device or with a presence key; a harness prompt counts only where its `requests` rule names harness (owner decision 142; §16). For DESIGN-COMPUTE.md's kinds 23 and 24, and the tainted cases of 25, 26 and 27, whose action says basis taint and names no rule, channel `auto` decides first in the person's auto mode, the default: the requesting device's own safety classifier, under DESIGN-COMPUTE.md §27.7's rules and §27.8's limits, recorded and never presented as a person's approval, asking the person where it does not approve; every other action as before (owner decisions 772, 783).
- **I-10.** With an ACL document, only a rule opens a provider's loopback, LAN, link-local or overlay addresses to Network sources (owner decision 50); without one, untagged sources keep today's disclosed allow-all (connect/ip_security.go:567-569; owner decisions 105, 120), minus the provider's own daemon listeners (§17.6), and tagged ones get §8.5's implicit rules. No URnetwork-run client, the hosted ProxyDevice included (server/proxy/proxy_device.go:1302), holds Network rights in a customer network.
- **I-11.** Mail an active URnetwork could read (EX3, EX4) is labeled per message, and each sent message records its §14.4 level.
- **I-12.** Inline packet and frame paths never block or query PostgreSQL, and fail closed (connect/CODESTYLE.md:106-107).
- **I-13.** URLs, generated names and logs carry opaque ids, never paths, repo names, aliases, recipients, subjects, or search queries, hits or snippets; client IPs are never logged or stored in the clear; tls-3's and mx-1's keyed hashes are the only address hashes the sidecar services add, and connect-3 and api-3 list the existing peppered ones (connection rows, and the attempt histories behind POST /auth/sso-discover's limit).
  Use only the tunnel labels allowed by §19.8 (QD-1686).
- **I-14.** A released name routes nothing to its new owner while the old owner's certificates, MX records, mail retries or sockets may still be honored (X5).
- **I-15.** A removal, ephemeral reaping included, revokes the party's certificate, DKIM and TLSA records and tokens (on Community once the party is removed at api, a signed revocation binding its devices and store's holder alone; §7.10, owner decision 816) and starts a new key generation in each repo where it held a key that no live Delegation still delivers (lazy rewrap, owner decision 64; §10.5); a Delegation-admitted agent's reap, or an ephemeral one's own `not_after`, leaves its Delegation's key reading until the key drops, at its position, at one of the drops §10.5 lists, the Delegation's other agents reading on by their own wraps unless a compromise revocation or a DelegationRevoke's since_n parks them (owner decision 114; §7.9). All members see every removal; a member's also rotates path keys at once (§11.6).
- **I-16.** Heads, manifests, generations, the authorization log and the config repo carry signed monotonic versions; clients refuse lower or conflicting ones, alarm, and confirm them with a witness (D-TRUST-10), a page Worker aside, which runs no HeadCheck until §4.6's C4, which ur.io's takes at M13a (owner decision 794), and so until then neither witnesses nor is witnessed (§7.9's read_only row). After a site loss only a repo admin's EvsReseed lowers a head, and the authorization log resumes from devices' verbatim entries at unchanged positions and digests (§7.9, §19.10); on Community a store's handoff, an upgrade's adoption and a restore from an export keep its log's positions and digests the same way (§7.9's Local stores; owner decision 816).
- **I-17.** Off loopback, git over http, IMAP and SMTP submission serve only TLS, git also ssh (D-TRUST-8; owner decisions 84, 130); local servers authenticate callers, HTTP targets check Host, and the daemon's control channel is a Unix socket or pipe.
- **I-18.** Server-visible metadata changes update §2.8 before release; §22.7's guard fails builds with a column, Redis key family, object key family or proto field the list lacks.
- **I-19.** No server receives a query or term, or learns a candidate or result beyond the documents a device opens. Devices search the whole index partitions they hold, or an app host sends its query end to end over the sidecar subprotocol, only to a designated indexer §11.14's rule lets answer it, in requests and replies whose sizes no query, scope or result sets; that indexer searches the partitions and text it holds and fetches nothing for the query. Index files are fetched only by sync position (whole files, and all's shards in a fixed order), and a document only when it is opened, by a person, an agent's read or `ur search --verify fetch`, which opens its candidates (§11.14, §16.10, §18.4).
- **I-20.** A team directory holds only a run's who, what and where (§16.11); prompts past the title, tool calls and their names and outputs, touched paths, diffs and model calls stay in the owner-bound vault unless its member shares them (owner decisions 126, 170).

**Compute invariants.** DESIGN-COMPUTE.md §2.4's IC-1 to IC-44 bind the compute extension beside I-1 to I-20, which they extend and never relax: among them, prompts, outputs, tool calls and files leave a device only sealed to a key bound in verified evidence, as EVS ciphertext or over connect's Required mode (IC-2); the compute and transfer balances never convert (IC-4); a web search query reaches no URnetwork server (IC-15); a calendar link's credential and a connection's OAuth credentials are kept only in their member's owner-bound `secret` repos and read only by their member's devices' tools, never an agent (IC-18, IC-20); an agents' enclave's incarnation is, for the initial version, one of its sponsor's devices (IC-23); and a support message, its log bundle and its files leave a device only for the feedback service's host the newest policy it verified names, over TLS, from its support client, never by an agent's own code, which reads no bundle and holds no token of it, the conversation read in full by the feedback service and the triage workspace, by a subprocessor only for messages sent under a `support:urnetwork` version that names it, and by no other server (IC-24) (owner decisions 733, 756, 759, 769, 775, 783, 784).

### 2.10 Threats and mitigations

| Adversary | Threat | Mitigation | Residual |
|---|---|---|---|
| Someone who can find a private key on a 256-bit elliptic curve from its public key (owner decision 821) | Forges Ed25519, P-256 and ClientKey signatures; poses as a device, an admin, a person's passkey, api's issuer, a certificate authority with a P-256 key, or a party in the middle of a session; records traffic to read later | Double signatures on every statement; the session proof; X-Wing sealing; X25519MLKEM768 alone between URnetwork's own ends, with RSA or P-384 chains; tokens under two keys; P-384 certificates and DNSSEC; releases under two keys (§2.6's Algorithms) | A visitor's, a sender's or a mail app's old software; what a passkey shows about a person's presence; mail's proofs; Intel's TDX evidence; URnetwork's wallets; a browser's own TLS; a break of ML-DSA-65 too |
| Prompt-injected agent (P0); compromised harness (Q-TRUST-2) | Mints a network login from a token, `.auth_state` or the extension's stored `by_jwt`; sends or shares out; plants config; removes hooks; compromised, acts as its device | I-6 to I-9, D-TRUST-3, config review (sidecar/design/improve.md:129); removal (I-15) | Harness-prompt approvals, which a same-uid process can forge (§16.6), in untainted runs or under rules naming harness (owner decision 142); a compromised device until removed, and what it, or any device it admitted directly, through another device or through a recovery key it bound, signed from the cut-off position on: its compromise revocation parks what they admitted and voids their Delegations, recovery bindings, key registrations and shares, a binding a void restores admitting only through the vetoable 72 h window, while the grants, approvals, suspensions and unsuspensions, access-log statements, SponsorSets, IndexerSets, MemberAdmits and config heads they signed stand until revoked, the revoking device listing them for its person and admins (§7.9); keychain backups sealed to a voided binding, which its code opens, until each device whose backups may hold such a sealing is revoked for compromise and enrolled anew (owner decision 149; §5.9); a process that leaves the harness's process tree inherits no run's taint, so I-9 binds runs, not all of a user's processes (§16.17's row; owner decisions 47, 448) |
| An agent of another tool, such as Claude Code or Codex, on the person's computer | Runs `ur` in its shell, or git over `git-remote-ur`, on the person's own socket, and reads by an export, a mount, git or git-lfs what `ur`'s own file tools would refuse it or would taint its run for | What it reads through `ur` is held to the same guard as `ur`'s own file tools (§16.6), the daemon finding its harness among the caller's processes (§16.7; DESIGN-COMPUTE.md's CO-188). A person's saved logins are closed on these ways already: no export, git session, mount or read by path opens a file of a mailbox's `vault/` family, whichever program asks (§11.12) | The daemon knows a harness that has `ur`'s hooks. A process that detaches itself from its harness looks like the person's own, and a program of the same user can read `ur`'s memory, its key store and its files. The guard stops misuse by an agent that calls `ur` as it calls any program. It does not stop a hostile one. The daemon's own vault methods (`mail.vault.ls`, `get` and `put`, and `mail.codes`) refuse every agent (`person_only`). They answer any other program of the same person that says the person confirmed the call |
| Agent, member device, LAN host, web page, network attacker | Reaches a provider's LAN or loopback, local listeners, or a `members` front with a member's cookie; sniffs listeners; strips STARTTLS | I-10, I-17; §13.7's Fetch Metadata rule; STARTTLS both ways (owner decisions 33, 38) | Without an ACL document, member devices and untagged sidecars reach LANs and loopback (owner decision 120), never the provider's daemon listeners (§17.6); LAN hosts reach granted forwards; browsers lacking Fetch Metadata send the cookie on cross-origin GETs; EX3 |
| Foreign network via a share | Reaches private destinations behind the provider's NAT (owner decision 86) | C18's per-flow check on C13's sealed source network (§17.9) | Shared NAT state; share delegations, on contracts the operator can mint, from a sidecar the accepting network removed until a later ShareCert reaches the host (at most 7 days), from a reaped Delegation-admitted agent while it reads that config, and from a removed ShareKey holder until the share is revoked (§17.9); and, on such a contract, from any current reader of the accepting network's config, one its policy denies included, within the inviting network's grant (§8.11) |
| Curious, compromised or compelled operator; a CA or registrar | Ghost member, peer or grant; key substitution; rollback, fork, withholding; EX1-EX4; logging from now on | I-3 to I-5, I-15, I-16; D-TRUST-6, D-TRUST-9, CAA, registrar lock (§19); labels; canary (sidecar/design/pitch5.html:933) | EX3, EX5; §2.8's exposure bound |
| A Community store's holder, faulty, offline or compromised: the store indexer's daemon, a cloud VM's or indexer enclave's host, or an island's own device (owner decisions 816, 817) | Withholds, delays or forks the store's log and heads; rolls an enclave's disk back; refuses a device; serves stale content; loses the store | Every client check unchanged (verified heads, signed statements, C_g, I-16); HeadCheck among the store's devices (FORK, PROOF OF WITHHOLDING; §6.4); a holder behind a device's pin adopts its retained entries before appending (§7.9); the storage service keyless (I-1), its device reading only what its own admission opens; caches and queued writes (§11.13.1); `ur storage export` | A fork until two of the store's devices compare, never where the holder is a device's only peer; what no cache or restorable phone backup holds, nor an export once one can be brought back (§11.13.1), recovery wraps included, once the store is lost; a compromised holder's device reads what its admission opens, as any device's compromise |
| A stolen or compromised device of an Owner that puts a full copy, or the store that it had before a move, in the holder's place (§11.13.1) | Ends a healthy holder's sign-in; becomes the store's holder, and holds back its own revocation | An Owner's own device alone signs it, after the computer's unlock or the presence key; the holder has to be silent for that device, for the one that goes on and for every device they reach; our servers take one new holder for each lost one, by one transaction, and refuse a caller that names another holder than they have; the log's entry names whom it replaced; a stolen device's removal at api ends its calls to the store (§7.10) | What a compromised holder can do (above), which such a device reaches with no wait by naming a store indexer while the log runs |
| A client a Community store's policy denies, or one it revoked while api still lists it: a stolen device, a removed agent (owner decision 816) | Passes every server gate: contracts, legacy providers' LANs, sockets, publishes, listens, and mail sent and received for the network's names, registering as its receiver included | Every honest sidecar's `AclEngine` and the holder refuse it (§8.6, §8.10); a revocation's own device removes the revoked client at api in the same act, retried until api answers (§7.10); verification, quotas, rates and §21 still bind it | The server-side defense in depth the owner gave up for Community, and that compute plans and Team keep (D-TRUST-11): a denied client's edge use, and a revoked one's until its removal lands |
| A client of a Community network that api alone vouches for, a server-minted one included, taking §6.4's two cross-store sessions (owner decision 816) | Reads a store's id-level log and its member's sealed recovery wraps; asks an island's listeners and dials its listed entries; registers `evs/store` marked `network` with a forged Genesis hash, so the listeners list shows a forged store | The wraps open only under the member's code; a join needs the person's safety number over the Genesis the joiner reads, held to the listed entry's hash; listeners answers carry what the listeners rule already opens to every client of the network, never own-view entries (§8's D-ACL-28); a remote Harness's attach, storage, keys, policy and deposits stay refused; a revoked device is removed at api with its revocation (§7.10) | What the listeners rule opens to every client, on api's client list, as the owner chose (answer 24) |
| A server that substitutes a key, or a client of the network posing as the person's other device, at a Community pairing (owner decision 816's answer 19) | Reaches the island's device as the member's device: its services, maps, routes and Harness, and a receiver's mail service | The pairing number over both identity keys, as each device's Hello verified them, compared by the person on both devices, each filing its admission only once both confirmed; the pairing route answers only while pairing is open on the island's device and names the asking device; api's tagged flag can only refuse (§7.9's pair row; D-TRUST-13) | A person who confirms without comparing the digits |
| A paired device, lost or compromised (owner decision 816's answer 19) | Reaches the device it paired with as the member's device, its services and Harness, and where that device is the receiver, the mail its remote mail service shows it | Unpairing (`unpaired`), or a compromise revocation in that island with the client's removal at api (§7.10); the island's document narrows what the member's devices reach (§8's D-ACL-29); a bit-5 admission holds none of the island's storage, keys or config | What it saw before, as any device's compromise |
| On Community, an app's forwarding role while its app sleeps (owner decision 816's answer 15) | Keeps forwarding under a policy since narrowed, until the app's next run, owner decision 197's "never waits on the app" not holding there | Revocations cut off at once through api's removal of the revoked client (§7.10); compute plans and Team keep owner decision 197 through their gates | Accepted for Community: a narrowing's delay to the app's next run |
| Apple or Google, holding a phone's Community island in its OS backup (owner decision 816's answer 16) | Hold the island's sealed objects; with the platform's keychain backup also carrying the device's keys, could open them | Sealed objects only, no key but the platform's own keychain backup's; the switch, on by default, turns it off; the storage screen says so | The platform's keychain backup, where the person keeps one |
| The cloud under a plain cloud indexer (owner decision 817) | Reads the VM's memory, the indexer's keys for its services among them, as any VPS's host can | The person's choice of a confidential VM instead, which removes that within its TEE's threat model, at AP with the cloud's boot chain trusted (DESIGN-COMPUTE.md §11.3); a store's disk holds ciphertext either way, the plain VM's boot disk its key file (§5.9); the trust page names the cloud and account | What that indexer's keys open while it runs, inside TB1 |
| A same-user process, or a thief, holding the device's kept cloud credential (owner decision 817) | Stops, resizes or deletes the wizard's VMs, a store holder among them, losing a store no move or export kept | The credential's least privilege, scoped to the wizard's resources; the app's own guard moves or exports a store first; the person's cloud account's own controls | A denial, and a store's loss where neither a move, an export nor a cache kept it |
| Operator colluding with a recovery-code thief | Hides the recovery proposal from every admin device for 72 h; with the code and the operator's ciphertext, reads at once every generation wrapped to that member's recovery key, whatever the window | The window; vetoes appended or gossiped in HeadCheck (§7.9); `RecoveryRebind{reason: compromise}` | The proposal undetected until first sight (`recovery_unseen`), and its device until admins revoke it; after a rebind or a cascade void, what §10.8 says the code still reads; keychain backups sealed before the rebind, until §5.9's procedure revokes their devices, and what that procedure leaves standing where no signer outside exists (owner decision 212) |
| Rogue or compromised admin | Mints a device under member M to read M's owner-bound repos (vault, mailbox, secret), or to announce and request as M in the team directory; makes a member a config signer | I-4's consent rule (owner decision 126): any other device parks for M (§10.7), a parked device's directory writes count for nothing and it holds no directory admin scope (§7.8, §16.11), and M's devices alarm (§5.4); k of n for config-signing roles (§7.9) | The device's team-repo grants until revoked; k = 1 when n ≤ 2 |
| A reaped Delegation-admitted agent, an ephemeral one past its own `not_after`, or a copy of a Delegation's reader seed | Reads later generations of the Delegation's reach: the config, a team's directory and its tag repos | The key drops, at its position, at each drop §10.5 lists, `not_after` among them (§10.5's bounds) | Reads until then (owner decision 114) |
| A copy of a whole reusable auth key (its bundle's signing seed too), with an operator that supplies any bearer or client | Admits fresh agents under its Delegation, each reading by its own ReaderWrap once the shared key has dropped, so revoking or suspending one agent does not stop it | api and every reader refuse its admissions from the Delegation's end, its `not_after` or its `max_admits` (§7.9's delegation row), a `DelegationRevoke`'s `since_n` parking what it admitted since a leak; the revoke plan names the agent, the shared key and the admission authority apart (§7.10) | Agents it admitted before `since_n`, until revoked; with neither a DelegationRevoke nor a compromise revocation, admissions until `not_after` or `max_admits` |
| Revoked member or stolen device | Reads new data; uses kept keys and tokens | I-15, I-16, at-rest encryption (§5), deactivation (server/session/by_jwt.go:678-700), 7-day sidecar tokens, 7-day ReaderKeys (§10.5) | Cached data; a passive keychain copy (its bytes, opening only what the operator serves, a stale ReaderKey advertisement included) reads every generation sealed before its newest copied ReaderKey's not_after, so content within §10.5's bound after the copy, and every earlier one; an active clone, using the copy's identity key or ClientKey, reads and acts as the device until what §10.5's Ladder says ends it (§7.9's cascade, §10.8); a removed member opens files untouched since removal until rewritten or `ur evs rekey` (§10.5) |
| A removed device's identity key, on a server that helps whoever holds it (RECORD.md §5.5) | Signs entries at a position from before the removal, which a device whose retention starts later holds no state for: text that reads as the person's, an approval, a grant, a schedule set back to active, a program's older or newer text; or signs an ERASE, a CLOSURE or a CUT, by which good devices would destroy the rest of what its note names | Judged by the state at its pin, by the authorization rows of the state held, which keep when each device was admitted and removed, by what this device judged itself while it held the state, or by a standing device's signed word of the writer's head at its removal; an entry none of these judges is shown as not checked, once a device or run, and may stop something and never start or allow it: no approval, grant, schedule, program, share or continuation stands on one, and a schedule one stopped is listed as off until a person turns it on; an ERASE or CLOSURE counts in full only by the state at its pin, by what this device judged before, or by its signer's right today, one of a device removed as compromised only where this device judged it before it learned of that removal and its pin is before `since`, and any other hides text, deletes nothing and is listed for a person to answer (evs_erase_judged.go) | Where a device still holds the state at the pin, what the key signs there after a removal that named no compromise stands (owner decision 706); a device in the attacker's hands that stands today can take such entries in, or write a word for them, until it is removed as compromised; evs destroys the keys an ERASE itself lists on the server's own check of its signer, so a server that helps loses them, a storage copy and a backup aside; entries of a device nobody had read before its removal stay marked on every device set up later |
| A writer of a repo (an agent, a member device) | Writes index files that omit a document's postings, so search misses it, that plant postings and display fields, or that hold an entry of the reserved diff kind or a tombstone its path never had | Hosts with the text check each new document as D-EVS-56 says, alarming `index_mismatch` with the signer and using their own result (§11.14); indexers check every repo they read (owner decision 150); an entry of the reserved diff kind breaks its file's format, `index_malformed` naming the signer (owner decision 584); phones label unchecked hits possible and compare an opened document with its doc-table row | A phone with no desktop or indexer online misses a hidden document until one checks |
| Script injected into https://ur.io (XSS, an extension), or page script altered by Cloudflare, which terminates https://ur.io | Reads decrypted views while running; while a member is signed in on that browser, takes the network `byJwt` that ur.io's account panel keeps in `localStorage`, which reaches network-credential routes. From M13a, while the member's sidecar runs in that page, it can also ask the page Worker for acts as the member: approve, send, remove a device or a person, admit a device. The key origin signs what the page asks for and shows the person nothing of its own first, and a passkey's prompt doesn't name the act | §18.8's key origin, served direct (owner decision 211), exact-origin messages, CSP; a client minted with that token gets no admission, key or plaintext without a consented device (§5.6, §7.9) | Views during the injection, and acts asked for in the member's name while it runs (EX7); the network token's routes while it holds one |
| Whoever controls what the key origin serves: URnetwork, or one who breaches its serving path | From M13a, while a page of the member's is open, acts as the member through ur.io's page Worker, a full member device: reads, writes, sends, spends and approves, steers their remote harnesses, and admits a device of its own, which keeps access after the breach is fixed (owner decision 794) | The key origin serves only a promoted build listed in the release's signed sums, so anyone can compare the served bytes (owner decision 221), direct and never through Cloudflare (owner decision 211); the engine Worker keyless and every CSP exactly as §18.8 gives it | Accepted by the owner (owner decision 794): no browser checks the served code on load (EX7) |
| A renderer exploit delivered by ur.io's own script | Same-site framing lets Chrome place ur.io's page and the key origin's Workers in one renderer process, so the exploit reaches the Workers' memory, from M13a the member's whole authority | The ur.io pages that frame the key origin load no third-party script and serve a CSP of their own with no inline or third-party script (§18.8; owner decision 794) | A renderer exploit through ur.io's own scripts, weighed again with a key origin on a registrable domain of its own if one is seen in the wild |
| Thief holding a member's unlocked device, running modified software | Revokes or suspends the member's other devices, parking for a compromise what they admitted, vetoes its recovery windows, swaps the device's presence keys to drop the check, admits a device with no key to act from, or rebinds the member's recovery code, locking the member out | §7.9's presence row: those statements, and a presence key's registration and removal, carry the countersignature of a live presence key the signing device registered, with UV, which api and every member device verify (owner decisions 185, 187, 189); the member's other devices revoke the stolen one for compromise | A device that registered no presence key signs on its person's confirmation alone (D-CORE-13); a thief who knows the device's passcode or its security key's PIN; statements the row does not cover, none of which admits, confirms or empowers a signer or rebinds a recovery code (owner decision 189) |
| Compromised network process (an app's VPN component: network extension, VPN service, app service) | Misroutes or exposes tunnel bytes; signs `WindowDelegation`s as its sidecar; reads the config | Only forwarding runs there (owner decisions 87, 197): its forwarding key signs nothing but its sidecar's delegations, its forwarding clients are `forward_only` (§7.4), and its reader key opens the config alone; hosts check every flow against their own state; `DelegationRevoke`, or the sidecar's revocation, ends it; state verified against the anchor | Routing integrity on that device; its sidecar's bridge reach and the config's contents until revoked, as every admitted sidecar reads it; no mail, evs data, identity or recovery key; on Android, the app's process while the service shares it (§18.16) |
| A compromised admitted receiver (§15.5) | Reads mail in transit, and seals passing verdicts for forged mail, which ingest labels validated | §15.16's compromised-receiver rows | What it sealed until revoked, since readers never re-judge reception-time evidence |
| Whoever holds one of a member's standing devices and also the key of a device already removed (owner decision 1125) | Has the standing device vouch for false record entries of the removed one, so the member's other devices count them as judged (§16.8) | Its word counts only while it stands and only for a leaf on the removed writer's chain; two standing devices that contradict each other count for nothing and alarm; a compromise with a position beats a word | Those entries, until the standing device is revoked as compromised from a position before its word |
| Sandbox operator of a cloud agent (owner decision 49) | Snapshots the VM; a TLS-intercepting proxy reads bearer tokens | Inside TB1; tokens unrenewable and unexchangeable without the ClientKey (§7.4); Required-mode content | Keys in snapshots, read as §10.5's passive copy or used as an active clone until a compromise revocation and a new enrollment; ≤ 15 min service and ≤ 7 d client tokens |
| Any team directory writer, an agent or a tainted run included | Plants instructions in announcement, request or decision prose that reaches every team agent unread | Prose untrusted whoever wrote it; agents get stubs of attested and identifier fields, and `untrusted: include` taints the run first (I-9, owner decision 142; §16.11) | Capped identifier fields, such as a branch name, reach agents between the untrusted-data markers, labeled with their writer |
| A member, agent or compromised device | Floods approvers with access requests, or words a reason to win one | Agents' and tagged sidecars' requests need their member's or sponsor's endorsement first, by device or presence in a tainted run (owner decision 142); per-requester and per-target limits (§20.4); approver screens render only daemon-built fields, the reason as untrusted text (§16.11) | Requests within the limits until revoked; a person persuaded to approve |
| A directory reader who cannot read a repo | Learns its name while it is private or unannounced | Private markers, which carry no name; a run in an unannounced repo names only its id and `private`; a revocation's erasure request has a directory admin's device erase every copy that holds the name (owner decision 181; §16.11) | A config label names a repo to every admitted sidecar (§8.8); readers keep a name they synced before its revocation, and a modified reader can open the copies until a directory admin's device runs the erasure, which `ur status` shows pending |
| Any team directory writer, an agent, a device parked for consent or a compromised device included | Destroys other writers' entries by ERASE, CLOSURE or slot deletion, or moves an index ref's epoch by a CUT; replaces or removes another's card, repo file or notice | evs takes the directory's erasing pushes, closure uploads and slot deletions only at `admin`, as I-EVS-16 states, which §7.8 mints only to its consented, not-read-only admins; a repo owner's revocation erases through a directory admin's device (§16.11); streams take creates only from their writer; readers ignore and alarm on any other cards-ref version, naming the signer for revocation | A cards-ref breach denies until the rightful writer's repair, since the purge deletes the version it replaced: a card until its sidecar's next sync, a repo file until a repo admin's device re-signs it, a notice until its requester or decider rewrites it (§16.11's repair row); a compromised directory admin erases and cuts, as in any repo |
| A team search indexer's holder: an admin, a member an admin designated, or a rogue admin who designates its own device | Reads members' "search more" words over the team repos it answers, and keeps them with a modified client | No designation by default (owner decision 177); own indexers first; owner-bound repos only on the owner's consented devices (owner decision 126); the app names each answering member before its first query; one other device at a time; a per-device setting (`own`, `off`); designations signed, listed in every config and by `ur indexer ls`; `ur indexer add`'s warning on hosts with harness hooks | Once one is designated, members whose phones keep the default `on` mode disclose their team-repo search words and times to that device's holder and, under TB1, to its same-user processes |
| A compromised or faulty indexer | Omits, invents or alters hits it returns to a phone | Hits name doc_key and version; the phone checks a hit's text when it opens it and keeps its own confirmed hits, alarming on one the checked span omits; disproved possible matches only collapse; each reply's pinned heads are checked as HeadCheck checks them (§6.4); alarms name the indexer, and three mismatches in a day skip it for 24 h (§11.14) | Older documents a phone has no local means to see stay hidden until another device checks |
| A relay or compelled operator | Times each remote search, counts its pages, and keeps per-contract byte totals | Fixed request and reply sizes (§6.10, §11.14) | When each search and page runs, the indexer's answer time, and in api's rows when a phone searched through an indexer and how many exchanges it took, as for any peer's contracts (owner decision 609; connect-5) |
| A breached server, where `ServiceSettings.scim_signer` names an indexer | Feeds that indexer SCIM removals no IdP sent, which it signs as `MemberRevoke`s | `GET /sidecar/scim-changes` answers only that indexer's client and only members outside the AdminSet (§7.6; owner decision 321); no reader is added (I-4); the designation is the owner's choice (owner decision 150) | A denial: members outside the AdminSet are removed on the server's unsigned word until an admin re-admits them |
| A network's host running modified software, or one compromised | Advertises misleading names, a name a viewer knows locally, or addresses it does not serve, so a viewer's app connects elsewhere | Viewers keep only addresses the host serves by the config; a local instance wins its name and a remote one carries its host's name on a clash; caps on instances and TXT; names never reach a model (§17.7.1) | Names and TXT are the host's words; a viewer's app trusts what it would trust on its own LAN, a paired device's pair-verify included |
| A same-network peer, on a pair using P2P | Learns the other sidecar's public addresses through ICE | On from the first start, and one switch turns it off for the whole network (`direct_links`; owner decisions 296, 1593; D-PROTO-10); never between paired devices, over a share or to a compute exit; Required, Hello and HeadCheck hold across the move | Addresses shown to admitted peers of the same network; relays see no frames of that pair (connect-2) |
| A compromised member device | Floods an indexer with searches, or probes repos through it | Per-requester rates and the indexer's own budget (§11.14, D-CORE-17); the indexer answers only repos the requester reads in its own evaluation | Load up to the requester's rate until it is revoked; nothing it could not read |
| A network, or many, revoking, shredding or erasing within their own rates, by intent or in a wave | Drive one metadata cluster's P0 work past its write budget, about twice the refill at §11.13's stress | §11.21's P0 row: per-class rates, gkm's counted in each process (§10.6), the other classes' restart and ramp as the bucket refills, P0's excess forgiven and counted against the rating (owner decision 190), §19.8's page and §19.10's runbook (owner decision 186) | While it lasts, the wear and the stopped pushes and evacuation §11.21's P0 row states; each wave's forgiven excess stays as wear |

### 2.11 Metadata retention

Principles (D-TRUST-7): abuse joins use opaque tokens that resolve only to a network and a time; no third-party data is kept beyond I-13's keyed hashes; protocol state dies with its customer's data; legal holds name accounts, are counted publicly and pause only server sweeps, GC and drops' deletions, silently (owner decision 184), not users' shredding (owner decision 133; §21.9).

### 2.12 X17: trust consequences

Decided (owner decisions 15, 108): the sidecar product uses the main services; a dedicated issuer would need per-network binding every verifier checks (§7).

### 2.13 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Honest-but-curious server | Simpler | Contradicts sidecar/design/pitch5.html:932 | Rejected (D-TRUST-1) |
| Community's control repos hosted with its content local, or server gates over a single store's log (the options not chosen) | Server defense in depth and one policy per network on every tier | URnetwork holds Community's policy and membership graph | Not taken (owner decision 816; D-TRUST-11) |
| Joining a Community person's islands on api's client list, with no comparison | Nothing for the person to read | A server-minted client would reach an island's device as the member's | Rejected (owner decision 816's answer 19; D-TRUST-13) |

### 2.14 Decisions proposed

**D-TRUST-1 (proposed).** The adversary is a malicious, possibly compelled server; the promises hold against an active operator, apart from §2.8's capabilities. *Why:* sidecar/design/pitch5.html:932; connect admits the gap (connect/DESIGNNOTES3.md:381-400).

**D-TRUST-2 (proposed).** I-1..I-20 bind every section; one that cannot meet an invariant raises a Q- item naming it. *Why:* promises fail at the weakest component.

**D-TRUST-3 (proposed).** No sidecar ships before the P0's first stage (owner decision 45) and the 7-day expiry of sidecar-held tokens (D-TEAM-14; owner decisions 103, 131), nor a desktop sidecar before its second stage, which waits for the app and extension releases that stop persisting the network credential in `.auth_state` and the extension's `chrome.storage.local` (§18.7, §18.15), so M1-M2's desktop daemons run only in test networks on machines without the app or the extension. Until stage 2 is live in an environment, `POST /network/enroll` and `/network/auth-client` refuse `strict_exp` clients outside `config/<env>/sidecar.yml`'s `preview_networks`. Whatever the stage, `ur` refuses to enroll, and an enrolled daemon alarms at each start and hourly, on a host where either store holds a readable network credential: the check is by state, and no signal, reply field or config key turns it off (§5.6, §7.4; owner decision 283). *Why:* code-create plus `reject_expired: false` make any readable token a lasting admin credential, and same-user agents read both stores (owner decision 47).

**D-TRUST-4 (proposed).** §2.8's statement and list become a versioned public document, kept true by I-18, its list the block plus the named additions owners' answers make ahead of a fold (owner decision 252). *Why:* sidecar/design/pitch5.html:745, :932.

**D-TRUST-5 (proposed).** Membership and the communication graph are published; sidecar/design/mocks/team-management.html:814 and :917 change (owner decision 72). *Why:* relays and server gates see both.

**D-TRUST-6 (proposed).** Publishing sidecars watch CT for certificates no network device attested (§13.8, D-TLS-8), showing failures as degraded. *Why:* URnetwork passes validation for its names (EX1).

**D-TRUST-7 (proposed).** Retention follows §2.11 and §2.8's `ttl` column; sidecar tables leave the 4-month main dumps for their own daily off-site 14-day dump, and sidecar Redis families the 8-month bundles (ops-2, ops-3); the primary's physical copies count as backups, each refreshed or destroyed within 7 d, and the 24 h edge records' partitions are UNLOGGED, so no physical copy holds them (owner decision 210). *Why:* retained fields can be subpoenaed; no backup may outlive a published ttl.

**D-TRUST-8 (proposed).** Git, SMTP submission, IMAP and forwards bind all interfaces unless `--listen` narrows them (owner decision 84); off loopback, git over http, IMAP and SMTP submission serve only TLS, git also ssh (owner decision 130); forwards are disclosed as LAN-exposed. *Why:* otherwise Basic auth, SMTP AUTH and IMAP cross the LAN in cleartext.

**D-TRUST-9 (proposed).** Sidecars with a mail host or published name watch their zone's records through two public resolvers every 6 h, jittered, and at each `MailHint{RECORDS}`, alarming on changes they did not request and on a key at one of their own selectors that isn't theirs (owner decision 98), reading the network's own mail names and never a burner label, beside the server's mail records check, whose result the watch's outside view keeps honest (§15.9.1), on the hosts that run D-TLS-8's CT watch: `ur daemon` and the sdk's desktop class, never a phone's foreground-only sidecar role (owner decision 731). *Why:* only an outside view detects forgery (EX2).

**D-TRUST-10 (proposed).** I-16's witness is any other admitted reader sidecar, agents included, not revoked, parked or suspended in the counting device's state, whose hourly `HeadCheck`, after reconciliation, holds the same pin while neither side sends a `proven` or `unverified` pin and the counting device holds no UNVERIFIED one (owner decision 129; §6.4), shown as `witnessed_at`. Without one, writers alarm at 24 h and, in groups with another member's devices, stop at `ServiceSettings.witness_bound_hours` (default 72 h, 24-168 h; §7.9); rotations and revocations, which only shrink exposure, never stop. A device holding verified proof that api withholds a newer pin, or an auth fork, stops at once and sends that pin as `proven`, serving any withholding proof, so each peer that verifies the proof stops at once and relays it in turn; a pin a peer can confirm neither from api nor by a proof, a relayed fork's included, is UNVERIFIED: the peer alarms, counts no witness and sends the pin as `unverified` with its path (the claimant, then each relayer), and each receiver holds it UNVERIFIED and relays it in turn until it reaches that pin or a sidecar on the path is revoked or parked. *Why:* the stop bounds how long a server hides a revocation from a writer that a chain of up to 8 HeadCheck hops links to a holder of it (§6.4), at once where every hop verifies a proof and at the bound where one lacks it; across a split it bounds nothing (§2.8); stopping own groups would halt a laptop paired only with a foreground-only phone.

**D-TRUST-11 (proposed).** On Community (owner decision 816) a store's holder plays D-TRUST-1's server for that store: a device of the network, or its indexer enclave in the person's own cloud, that may be faulty or compromised, which can withhold, delay or fork the views it serves, which HeadCheck among the store's devices catches as it catches api (D-TRUST-10), roll an enclave's disk back, which devices' pins catch, and lose the store, which only an export, the devices' caches or a phone's restorable OS backup outlive; URnetwork's servers hold none of a Community network's storage, policy or membership graph outside a downgrade's or lapse's grace (§20.7) and enforce none of its policy, keeping no row of its stores or mail receiver, its sockets service listing their live listeners to the network's own clients as hints (answer 23), deciding no pairing of its islands (D-TRUST-13), and gates checking only that both ends are its clients, an accepted loss of server-side defense in depth that compute plans and Team keep, a revoked client reaching the gates until the revoking device's removal of it at api lands and a sleeping phone's forwarding taking a narrowing at the app's next run (answer 15; §2.8's disclosure, 2.10's rows); a phone's OS backup holds its island's sealed objects with Apple or Google, never a key but by the platform's keychain backup (answer 16); I-1 and I-2 hold unchanged, the storage service keyless and every byte URnetwork handles ciphertext or ids. *Why:* owner decision 816's answers 1 ("Everything local"), 10 ("Devices enforce alone"), 11, 12, 15 and 16, whose costs the owner accepted; D-TRUST-1 already treats the store's server as possibly malicious, and the holder plays that role on the customer's own device or cloud.

**D-TRUST-12 (proposed).** For the apps' cloud setup (owner decision 817): the cloud under a plain cloud indexer sits inside TB1, seeing its memory, the indexer's keys for its services among them, as any VPS's host does; a cloud enclave's cloud sits in TB4, admitted only once a member device verified its evidence against URnetwork's published measurement, its confidential VM's memory outside the cloud's reach within the TEE's threat model at A1, on GCP's TDX, while at AP, on SEV-SNP, the cloud's unmeasured boot chain, and on AWS whoever holds the account, stay trusted (DESIGN-COMPUTE.md §11.3); either's store disk holds only ciphertext, the storage service being keyless, while a plain cloud indexer's boot disk holds its key file, which its cloud reads as it reads the VM's memory (§5.9); no cloud credential, token or key reaches URnetwork's servers, the device keeping a least-privilege one in its keychain; and the trust page names the cloud and the account the person chose. *Why:* owner decision 817's trust rows; a VPS's host has always been inside its device's boundary, and only a TEE's evidence moves a host out of it.

**D-TRUST-13 (decided; owner decision 816, answer 19).** No server decides a pairing: two Community islands' devices pair only once the person has confirmed, on both, one pairing number made from both identity keys, and each island then admits the other device by its own signature, so the comparison is the only trust step; api's client list and the platform's binding only carry the exchange, which the comparison checks, a server that substitutes a key showing the person two different numbers, and api's word can only refuse, as for a client it lists as tagged; a paired device is the member's device in the island that admitted it for reach alone, never its storage, keys or config (§7.9's pair row), so its compromise reaches the device it paired with, its services and Harness, which an unpairing or a compromise revocation ends (2.10). *Why:* the owner's answer 19: "No server is trusted, and a later store indexer replaces the pairings"; a pairing lets a device reach another's services and drive its Harness, which I-4 lets only signed inputs open.

**D-TRUST-14 (proposed).** Nothing rests on a 256-bit elliptic curve alone but what §2.6's Algorithms names, each with what it risks; §2.6 is the one list, and a key or signature that joins the design takes a row in it. *Why:* owner decision 821; the NSA's advisory of 2026-12-01 asks for that inventory, and a list in one place shows what is left.

### 2.15 Open questions

**Q-TRUST-1.** What admission posture stops ghost members, peers and server-written grants? **Decided by owner 2026-11-03 (owner decision 3):** a customer key authority from v0 (with owner decisions 5, 110, 112, 113 and 126-128; §7.9), subsuming member-signed admission. *Residual:* none.

**Q-TRUST-2.** Is the harness inside the device trust boundary? **Decided by owner 2026-11-03 (owner decision 47):** yes; its compromise is a device compromise (§2.10). *Residual:* none.

**Q-TRUST-3.** May URnetwork obtain certificates in its own zones? **Decided by owner 2026-11-03 (implied by owner decision 59):** yes, published and watched through CT (EX1). *Residual:* none.

**Q-TRUST-4.** May web pages decrypt with served code? **Decided by owner 2026-11-03 (owner decision 76):** yes, labeled (EX7). **Amended by owner 2026-11-25 (owner decision 794):** from M13a ur.io's page Worker also acts as its member, a full member device, and EX7's label widens from reading to acting. *Residual:* none.

**Q-TRUST-5.** Does release integrity gate "end-to-end encrypted"? **Decided by owner 2026-11-03 (owner decision 77):** no; signed releases only (EX7). *Residual:* none.

**Q-TRUST-6.** Should the sidecar product get its own issuer and keys (X17)? **Decided by owner 2026-11-03 (implied by owner decision 108):** not initially (§2.12). *Residual:* none.

**Q-TRUST-7.** Without an ACL document, should providers refuse loopback, LAN, link-local and overlay destinations to sidecar sources (I-10)? **Decided by owner 2026-11-04 (owner decision 120):** (a) no; allow-all stays, disclosed (§2.18), and sidecar/design/pitch5.html:689 holds once a network has a policy. **Amended by owner 2026-11-23 (owner decision 770):** under DESIGN-COMPUTE.md's listeners rule, which the implicit document, once an Owner or Admin acknowledges `listeners:publish` for the network, and every new document carry, every client of the network, agents included, reaches each listed service unless its person hides it or an admin narrows the rule, so the promise's wording changes with it (§1.7). *Residual:* none.

**Q-TRUST-8.** May product copy claim "end-to-end encrypted" without external review (owner decision 99)? **Decided by owner 2026-11-04 (owner decision 119):** (a) yes, now, with §2.18's unaudited-cryptography disclosure on the security page; sidecar/design/pitch5.html:931 changes. *Residual:* none.

**Q-TRUST-9.** Cross-cutting (§6, §16, §23). Who is D-TRUST-10's witness, and when do shared-group writers stop without one? **Decided by owner 2026-11-04 (owner decision 129):** (c), now D-TRUST-10: agents witness too, and writers stop at a published per-network bound. *Residual:* §2.8's: no bound across a split the server makes, or in own groups.

**Q-TRUST-10.** Cross-cutting (§7.9, §8.10, §10.5, §11.13.1). May URnetwork hold or enforce any of a Community network's storage or policy? **Decided by owner 2026-12-01 (owner decision 816):** no: every repo, control ones included, lives on its own devices ("Everything local"), and gates check only that both ends are its clients, each sidecar enforcing its store's signed policy ("Devices enforce alone"), server-side defense in depth lost for Community and kept for Pro and Team, which CO-125 made the compute plans and Team; control repos hosted with content local, the option recommended, and gates enforcing a single store's log were not taken (D-TRUST-11). Its answers 15 and 16 accept a sleeping phone's forwarding taking a narrowing at the app's next run, and a phone's island in its OS backup, sealed. *Residual:* 2.10's Community rows.

**Q-TRUST-11.** Cross-cutting (§7.9, DESIGN-COMPUTE.md §11). May the apps set up indexers and enclaves in the person's own cloud, and what does that cloud see? **Decided by owner 2026-12-01 (owner decision 817):** yes, on GCP and AWS, signed in on the device, billed by the cloud, the app keeping only a least-privilege credential and none reaching URnetwork; a plain cloud indexer's memory is visible to its cloud, as any VPS's is, a confidential VM removing that within its TEE's threat model (D-TRUST-12). *Residual:* 2.10's two cloud rows.

### 2.16 Departures from PLAN.md

- **PLAN.md:59**'s second sentence and **:84**'s termination clause: superseded by owner directive 2026-11-03 (X2, §11; X1, §13); :59's git identity stands (owner decision 81).
- **PLAN.md:119:** rules sit on the server only as signed ciphertext that devices evaluate (owner decisions 5, 6, 72; §8.16), and a Community network's on its own devices alone (owner decision 816).
- **PLAN.md:221** (R-TRUST-1: storage and the sequencer hold no group secret or key), on Community: a store's holder runs the keyless storage service, but the device it runs on, an admitted sidecar of the network, reads what its own admission opens (owner decision 816; D-TRUST-11).
- **Not PLAN.md.** Owner decision 84 keeps cli/UI.md:11's 0.0.0.0 default (D-TRUST-8); owner decisions 77, 99 and 119 change sidecar/design/pitch5.html:930-931, owner decision 120 limits :689 to networks with a policy, and owner decision 170 narrows :640 to session contents in team networks.

### 2.17 Interfaces

- **Provides:** the threat model, key custody, the statement, exposure bound and list (`metadata_list.yml`, Appendix G), invariants, and §2.18's disclosure text.
- **Consumes:** owners' server-visible tables and key families (§6-§21); §6.4's `HeadCheck`; §7's P0, route allowlist, authorization log and config repo; §13's CT watch; §16's approvals; §17.6's listener guard; §18.8's key origin; §22's tests; for Community, §7.9's Local stores and island pairing, §8.10's Community gates, §9.6's listeners list, §10.5's Local stores and §11.13.1's storage service (owner decision 816, answers 19 and 23).
- **Subprotocol messages:** none.
- **API routes:** none.
- **Tables:** none.
- **Services and config:** `metadata_list.yml` (§22.7); `ServiceSettings.witness_bound_hours` (§7.9); `preview_networks` in `config/<env>/sidecar.yml` (D-TRUST-3, §7.4).
- **Assumptions about other sections:** §5.4, §7.9, §8.5, §10.9 and §18.5 carry I-4's consent and alarm; §7.9's AdminSet holds every config-signing role, and its `ServiceSettings` the bound §6.4 applies; §6.4 relays `proven` pins with their proofs and `unverified` pins with their paths, and counts no witness while the counting device holds an UNVERIFIED pin or from a revoked, parked or suspended peer, as FS-17's relay cases test; §7.4's stage 2 waits for the app and extension releases that §18.7 and §18.15 schedule (D-TRUST-3); §7.9's compromise cascade parks what the revoked device admitted, directly, through another device or through a recovery key it bound, voids their Delegations, recovery bindings, KeyRegisters and EvsShares, ends the Delegation that admitted a revoked agent, parking the agents it admitted from since_n (§7.9's delegation row), lets a binding a void restores admit only through the vetoable recovery window, shown as `recovery_window` (§5.6, §18), and lists for admins what they signed that stands; §5.9 re-seals keychain.wrap at each cascade change of a member's binding, with no HPKE copy while none is current, and §5.9 and §7.9 revoke for compromise and enroll anew each device whose backups may hold a sealing to a voided binding (owner decision 149); §7.9 logs recovery bindings and rebinds with only their ids in the clear, and its recovery anchor rests on `genesis_sig`, which only the code produces; §12.6 deletes replaced snapshots and §19.10 sends a network newer than both dumps down the deleted-network path, as dns-1, api-7 and evs-1 state; §11, §15, §18 and §19 provide §2.18's mirrors; §7.9 designs owner decision 136's projection cache `{acl_<networkId>}e`, which only api writes, and §8.9's gates read through it; §7.9 and §19.10 resume the authorization log after a site loss; §11.8 and §19.6 define `place/` and placement (owner decision 145); §15.15 names mx-2's `mail_connection_record`, whose rows §21.9's `copied_rows` covers, and §13.15 and §19.7 cert-1's `{tcb_}`; §19.6's object table, §19.7's tables and Redis tags and §22.7's guard carry every family §2.8 names, `projrows/`, `place/`, `genpack/`, `drops/`, `dropscan/`, `network_client_lease`, `{dpop_}`, `{acl_}e`, `{acl_}q`, `{tokgen_}` and `{evsd_}` included; §11.14, §16.10 and §18.4 fetch index files only by sync position and documents only when opened (I-19), and §22 asserts that a "search more" issues the same requests whatever the query, and a remote one the same frame sizes and no evs request; §11.14 pads every remote-search body and fetches nothing for a remote search, §6.4's control contracts carry SEARCH where no data contract reaches the indexer (D-PROTO-21), and connect accounts a requester-indexer pair's contracts like any peer's (connect-5; owner decision 609); §16.11 provides I-20's boundary from M6; §11.13 and §20.7 serve, list and bill a held drop as a finished one (owner decision 184). For Community (owner decision 816): §7.9, §10.5 and §11.13.1 keep a store's storage service keyless and URnetwork holding none of a Community network's storage, log, rows or gkm objects outside a downgrade's grace; §8.10 has every gate check only that both ends are the network's clients, keeping every check that is no policy; §6.8's `POST /sidecar/hint` carries no hint bytes; §9.4 gives `evs/store` the form sock-1 names; §11.13.1 and DESIGN-UI.md's storage screen say that a store lost without an export is gone, its recovery wraps with it, and offer `ur storage export`; §7.10, §5.6 and §18.5 have the revoking device remove the revoked client at api with its statement; §22.7's guard carries `IndexerSet.store`, `IndexerRow.store`, `SidecarRevokeReason`'s `unpaired` and `SIGNED_EVS_MOVED`'s and `SIGNED_EVS_STORE_MANIFEST`'s bodies, while §19.7 and §15.15 keep no store row or receiver column (answer 23); §9.6's listeners list answers only the network's own clients, a blinded name only by its token path, and §9.5's `store_genesis` rides under the listener's signed claim; §7.9 and §5.6 show §5.6's pairing number alike on both devices, file a pairing's bit-5 admissions, for reach alone, only once both persons confirmed, give a paired device no key, repo or config of the other island, and send no `remove-client` for an unpairing, which api refuses (answer 19); §18 and DESIGN-UI.md's storage screen say that the data lives on the person's devices, and in a phone's encrypted backup with Apple or Google where backup is on, and that a restored backup opens only with the recovery code or the platform's keychain backup. For owner decision 817: DESIGN-COMPUTE.md §11 and §19 keep cloud credentials off every server, publish the measured images whose measurements §7.9's admissions check, and show the cloud and account on the trust page; §22.7's guard carries `SidecarCapability`'s 16.

### 2.18 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| A plan's company reads its conversations or suspends an account (CO-54, CO-55, DESIGN-COMPUTE §§30.1, 46.8) | Possible | High | Before login identify the company that will read the conversation. OpenAI lets other open programs sign in with a ChatGPT plan (owner decision 1594); xAI hasn't said that it does, and the page says that xAI decides (owner decision 1599). The login stays on the device, on ur.io sealed in the browser. No Google AI plan is offered. Show these risks on the security page. |
| A sidecar ships before §7's P0, or agents use an app's device token on AppAdmin routes before stage 3 | Medium | Critical | D-TRUST-3; stage 3 after app migration (owner decision 45) |
| Unaudited cryptography: the key deliveries, the key ladder and the double signatures its admissions and ReaderKeys rest on, which a forgery of Ed25519 and ML-DSA-65 both would make retroactive (§10.5; owner decisions 358, 821), the storage format and path tokens, later the ZK mail proofs (owner decision 99) | Medium | Critical | known-answer tests, the ladder written a second time, fuzzing (owner decision 101); the security page discloses this row (owner decision 119) |
| Without an ACL document, untagged sidecars reach providers' LAN, loopback, link-local and overlay addresses (owner decision 120) | High | High | Disclosed; any tier may write a policy (owner decision 73) |
| A reaped or ephemerally expired Delegation-admitted agent, or a leaked reader seed, reads the config, a team network's directory and its tag repos until the Delegation's key drops; a leaked whole auth key also admits fresh agents, each with its own wraps, until the Delegation ends (owner decision 114) | Medium | High | Disclosed; §10.5's bounds, CI replacement and key drops, and the end §7.9's delegation row gives, parking what the Delegation admitted from `since_n`; the revoke plan shows the three apart (§7.10) |
| A site or Hurricane Electric outage stops both nameservers: every ur.network name, ACME DNS-01, DANE and, from M7, inbound mail (owner decision 123) | Medium | Critical | Accepted; paged at all hours from M5 (owner decision 143); an outage past a sender's retry window (14 h to 5 d, §15.3) bounces its mail |
| "Validated" (owner decision 135) trusts mxedge's reported sender address and the author's DKIM domain, not the delivering hop, so an intercepting mxedge can mislabel mail, and burner mail from an operator listed only for MTA-STS is "validated" with no policy applied | Low | High | Disclosed (EX3); §15.16's row; the versioned operator list is a reputation inference (§15.5) |
| A mailbox's `EvsShare` subjects and a Team's audit reader hold the keys that open its vault entries, which only the owner's consented devices should read | Low | Medium | §15.8's vault entries rule (owner decision 440) |
| Site loss (owner decision 94) erases what no device mirrors: unconsumed deposits, unmirrored team records, recovery-code-only members' access to repos no surviving writer device holds, the mail bodies of phone-only users, on iOS or Android (owner decision 197), general repos no device syncs, and an erasure only lost devices held | Low | Critical | Mirrors on designated indexers (none by default, owner decision 177; `ur status` names each unmirrored record-class repo; §11.13) and other owner devices (owner decisions 90, 150), phones' mailbox-vault and burner mirrors (§15.16), re-seeding (§19.10); a stale mirror can return an erased key only if no surviving device holds the ERASE (§11.12) |
| A writer, agent or compromised device turns versioning off and overwrites files, each overwritten version's content gone a minute later | Medium | Medium | History written while versioning was on stays (owner decision 158) unless a repo admin drops it, after a 7-day window any repo admin can cancel or at once with `now` (owner decisions 173, 183); config and mailcfg repos and git-mode refs refuse it; a repo admin's lock (§8.8); statements keep every version's hash, size, time and signer; listings and approvals show the setting (§11.7, §16.8) |
| A rogue or compromised repo admin drops history | Low | High | The 7-day window, with notices on every repo admin's devices, any admin's cancel and a lock voiding a pending drop; in owner-bound repos only the owner's consented devices (owner decision 126); `now` skips the window, as RepoDelete's does (owner decisions 82, 183) |
| A drop's inline content outlives it in packs | Certain; no compaction is scheduled (owner decision 247) | Low | §11.21's row; disclosed in §2.8 |
| A thief holding a member's unlocked device that registered no presence key, or who knows its passcode or its security key's PIN, revokes or suspends the member's other devices, vetoes its recovery, admits or confirms a device the thief holds, or rebinds the member's recovery code | Low | High | Disclosed; §7.18's row (owner decisions 142, 185, 187, 189) |
| A Community store is lost, its holder's disk or device gone, with no full copy and no export (§11.13, §11.13.1): every repo no cache holds, its log past what devices retained, and its recovery wraps (owner decision 816) | Medium | High | The storage screen says plainly where the data lives and offers a full copy on another computer and `ur storage export` (§11.13, §11.13.1); daemon devices retain the log, which a restore adopts (§7.9); compute plans and Team keep hosted copies |
| A Community client that its store revoked passes every server gate until the revoking device's removal of it at api lands (owner decision 816) | Low | High | Disclosed (2.8); the removal goes with the revocation, retried until api answers (§7.10); every honest device and the holder refuse it meanwhile |
| A Community store held by an indexer enclave or cloud VM is lost when it is deleted in the person's cloud account, by the cloud at the account's closure or by a kept credential's holder, and no move or export came first, a stop being only an outage (owner decisions 816, 817) | Low | High | The app moves or exports a store before deleting its holder; a stop is an outage, caches and queues carrying on; the storage screen names the cloud and says why |
| A phone's island restored from its OS backup with neither the recovery code nor the platform's keychain backup holding its keys stays unreadable (owner decision 816's answer 16) | Medium | Medium | The storage screen says so; the recovery code's setup (§5.9); its objects never open for anyone else either |
| A person confirms a Community pairing without comparing the digits, letting a device that is not theirs reach their device's services and Harness as their member device (owner decision 816's answer 19) | Low | High | Both devices show the number and the request names the asking device; the pairing route answers only while pairing is open on the island's device; api refuses a client it lists as tagged; unpairing or a compromise revocation ends it (§7.9) |
| A browser evicts the key origin's storage, a page Worker's device keys with it, Chromium never persisting a framed origin's | Medium | Medium | From M13a the page enrolls anew as a new device and the person revokes the old one from any member device, whose list shows its last activity; an evicted browser device keeps its k-of-n seat until revoked, so a network should not count on one to reach a quorum; the apps and ur.io show a browser device as one its browser may clear (§18.8; owner decision 794) |

### 2.19 Phasing

- **Each invariant with its mechanism.** M1: I-1 to I-3, I-12, I-13, and I-6 and I-7 with the P0's first stage (§7.4). M2: I-4, I-16 with D-TRUST-10's bound, device-removal I-15, members' I-5. M3: I-8, I-9. M4: I-5, I-10 (§17). M5: I-5 (§9), I-14, CT and zone watches, TTL sweeps, holds. M6: member-removal I-15, I-20 (§16.11), two-approver policies, the audit reader. M7, M9: I-11, mail-host zone watches. I-17 per listener, I-18 at each Gn-out (§23.8), I-19, as amended for remote search, at M10's Gn-out (owner decision 169); connect-5, evs-27 and evs-28 before their mechanisms release (I-18). Community's trust model (owner decision 816; D-TRUST-11) as its answer 17 places it: at M2 with §11.13.1's islands, §7.9's Local stores and §8.10's Community gates, at M5 with the network store's holder, §9's `evs/store` and its listeners list, island pairing (D-TRUST-13) and list v78, list v76's hint rows with `POST /sidecar/hint` at M8 (§6.18), and the phones' OS backups with the apps at M8; the cloud setup's trust (D-TRUST-12) and list v77 at M8 with the wizard (owner decision 817).
- **Later:** [key transparency](DESIGN-DEFER.md#trust-key-transparency), [a release log](DESIGN-DEFER.md#trust-release-log), [ECH](DESIGN-DEFER.md#tls-ech-split-mode), [web code transparency](DESIGN-DEFER.md#trust-web-code-transparency). DESIGN-DEFER.md holds an entry for each deferred decision (owner decision 587).
- **Blocking:** D-TRUST-3 gates every sidecar release; "end-to-end encrypted" appears with D-TRUST-4's document, the canary and §2.18's disclosure on the security page, [no audit](DESIGN-DEFER.md#trust-external-audit) gating it (owner decision 119).
