### smtp-designated-verifier-prover: A designated-verifier prover
Stage: Later
- **Deferred:** A prover that proves to the edge alone, in a conversation with it, in place of the proof anybody could check that a sender uploads in one piece (§14.5; §14.16; §23.4), so that DATA mode carries megabytes a message.
- **Why:** The proof of owner decision 1214 already runs on phones, in browsers and on computers, and an edge checks it with no state of its own. A conversation needs state at the edge for each part, and round trips on a phone's network.
- **Launch instead:** VOLE in the head with QuickSilver over F2 on every device (owner decision 1214): about 2 octets of upload for each bit of the witness, 3 to 5 MB for a mail to an MX with CHUNKING. A message above `smtp_data_proof_bytes`, at most 100 KiB, to an MX without CHUNKING is `too_large`, and `Check` and the outcome name the size, the cap and the domain.
- **Lost:** An MX without a covered TLS version or suite gets no mail, and DATA-mode mail to an MX without CHUNKING is capped and uploads about 25 MB at the cap (§14.15's risk rows).
- **Dark in code:** Nothing is built. `SmtpProver` (sidecar/smtp_proof.go) is the one seam a new prover replaces.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A design for the scheme and for what the edge then holds as verifier, what §2.8 publishes, its soundness review, which runs alongside (owner decision 1196), and a second implementation behind `SmtpProver`.

### smtp-dkim2: DKIM2
Stage: Later
- **Deferred:** DKIM2, named in §14.16's Later row. It has no D- item, task or FS row.
- **Why:** DESIGN.md gives no reason beyond the Later row.
- **Launch instead:** DKIM with per-sidecar RSA-2048 keys and opaque selectors that rotate every 90 days (§14.6; owner decision 36).
- **Lost:** DESIGN.md does not say.
- **Dark in code:** Nothing is built.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** The standard settles and receivers adopt it; then a design for signing under it beside DKIM.

### smtp-v1: §14's v1 set
Stage: v1 (Team, from M9)
- **Deferred:** §14.16's v1 row: sending from a Team's custom domains.
- **Why:** Custom domains are a Team item (owner decision 55), and sending starts at M9.
- **Launch instead:** v0 at M9 sends from `<net>.<root>` under §14.6's identity.
- **Lost:** Until then a team sends only from its network's name under `<root>`.
- **Dark in code:** Built in the same run on the `sidecar` branches.
- **Held:** Nothing.
- **To bring back:** Nothing to bring back: it ships with M9's gate and M6's custom domains (§23.6).

### smtp-community-sealed-reports: Sealed report copies for Community networks
Stage: Later
- **Deferred:** Sealing a Community network's attributed reports to its network mail key, as §14.8 does for hosted networks (§14.8, §14.16).
- **Why:** For a Community network, gkm holds none of its deliveries and api none of its log or rows (owner decision 816). So the intake can neither find the key nor check `holders_shrunk_at`.
- **Launch instead:** A Community network's reports keep their fields only, and `GET /smtp/reports` returns no sealed copy.
- **Lost:** A Community network cannot read the raw ARF headers or the aggregate XML of its reports.
- **Dark in code:** Nothing is built.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A key the intake can trust without the log, such as one that the sidecar in the receiver row posts, and the owner's acceptance of that trust.
