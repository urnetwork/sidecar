# Handoff: double signatures, and ChatGPT and Grok login

*2026-12-03. For the build. The design is written; no code has changed.*

## What was decided

- **Double signatures** ([owner decision 821](DESIGN.md#od-821)). Every signed statement carries two signatures, Ed25519 and ML-DSA-65, and both must pass. The reason is the NSA's advisory of 2026-12-01, which reads as a warning about 256-bit elliptic curves. It is a version 0 requirement.
- **The release keys** ([owner decision 822](DESIGN.md#od-822), 2026-12-04). They are RSA-4096 and ML-DSA-87, so every long-lived release key is the same kind. Everything else stays ML-DSA-65. Replaced for `ur`'s releases by [owner decision 1149](DESIGN.md#od-1149) (2026-12-23): the keys of the apps' releases sign them, Ed25519 and ML-DSA-87.
- **ChatGPT and Grok login** (CO-54, [DESIGN-COMPUTE.md §30](DESIGN-COMPUTE.md#30-plans-chatgpt-and-grok-sign-in-and-where-model-calls-leave)). Sign in once, use it on your own devices. Both ship turned on, without waiting for either company's approval.
- **Where model calls leave** (CO-55, §30.8). Each person picks: this device, or any other exit they may use.
- **Intel's proof and our wallets** (CO-53). Intel's proof keeps its label with the risk stated. One switch stops all chain payments.

Nothing is frozen, so nothing migrates. Make test networks again.

## Build this first

Do these before any format freezes at M2.

| # | What | Where in the design | Where in the code |
|---|---|---|---|
| 1 | The signing key, the signature and the check | §6.9 | `protocol/bridge/signed*.go`; about 110 non-test files import `crypto/ed25519`, 66 of them in the root package. `crypto/mldsa` is in Go 1.27, so no module is added |
| 2 | Keys by hash: rows, pins and links hold 32 bytes, and the key is fetched by hash | §7.9's keys row, §5.15 | the authorization log, `protocol/bridge/bridge.proto`, a new `GET /sidecar/signing-key/<hash>` |
| 3 | The session proof in `Hello` | §6.4, §6.5 | root `rpc_*`; connect's C24 (key exchange groups) and C25 (the session's exporter) |
| 4 | Tokens under two keys | §7.8 | server's `oauth/`: seven files sign ES256 today |
| 5 | A ticket admitted on a MAC | §9.6 | `socketsservice` |
| 6 | A passkey never decides alone | §16.6 | the approval verifier and the spend check |
| 7 | No key exchange without ML-KEM between our own ends | §6.9, §18.8 | TLS configs of every service client; the lb's `Sidecar-Tls-Group` header |
| 8 | P-384 for device certificates, ACME accounts and DNSSEC | §12.6, §13.8 | `certsservice`, `dnsservice` |
| 9 | The release keys, RSA-4096 and ML-DSA-87, and `ur-sign`. Since 2026-12-04 the second key is ML-DSA-87, not ML-DSA-65 ([owner decision 822](DESIGN.md#od-822)) | §4.10 | `ur-promote.zsh`, `install.sh` |

Then M12a's plans and exits (§30), and the payment stop with M12b (§10.4).

C24 and C25 are connect's. Ask the owner before pushing to connect's `sidecar` branch.

## Sizes that change

| What | Was | Is |
|---|---|---|
| A signature | 64 bytes | 3,373 bytes |
| A public key | 32 bytes | 1,984 bytes, its hash 32 |
| `Hello` | 1 envelope | up to 3 |
| A ReaderKey | 1.3 KB | 4.7 KB |
| A proof of withheld entries | 64 KiB | 1 MiB |
| A token | about 1 KB | about 6 KB; the lb's header line goes to 16 KiB |

Speed is not measured yet. §22.8 measures it at M2 on every leg, the browser's first.

## Tests that fail until the code follows

- `protocol`'s `TestDeclarationsMatchTheirFences` and `TestWrittenFieldListsMatchTheirMessages`: the design's message definitions moved ahead of the protos.
- `check`'s `TestX9RowsAreSection46`: §4.6 has two new connect changes, C24 and C25.
- `sidecartest/fault`'s `TestCatalogMatchesSection22` and `TestCatalogMatchesGateMap`: FS-150 is new, so `catalogRowCount` becomes 150, `catalog.yml` takes the row, and the test that uses FS-150 as an unknown id needs another.
- Tests that hold RECORD.md's fences to the code: `LogSettingsBody` gains a field, and an agent's certificate no longer carries a signature.

`metadata_list.yml` (v79) and `testdata/disclosure/disclosures.json` already match the design. No Go test was run for this change.

## New tests

- **FS-150** (§22.8): a forger who holds every old-style key and serves everything.
- **Six end-to-end tests** (INTEGRATION.md section 10): MODEL-7 to MODEL-9, GATE-4, PAY-7 and SAFE-3. The plan now has 121.

## What to know about the two logins

- OpenAI lets each person's app register under its own name. Its pages cover open-source apps run locally; ours also has paid tiers, and ur.io keeps the login in the browser, which OpenAI advises against. The owner chose both.
- xAI has no public way to register, so Grok login uses the sign-in of xAI's own Grok Build, as Hermes Agent, OpenClaw and Kilo Code do. The screen says so first. A policy update swaps in a sign-in of our own the day xAI gives one.
- Either company can block the app. Local, paid and open-session models don't depend on them.
