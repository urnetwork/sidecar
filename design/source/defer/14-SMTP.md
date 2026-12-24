### smtp-designated-verifier-prover: A designated-verifier prover
Stage: Later
- **Deferred:** A proof of TLS delivery that the edge checks in a conversation with the prover, a designated-verifier (VOLE) scheme, for a much smaller upload in DATA mode (§14.15's risk rows; §14.16; §23.4).
- **Why:** Owner decision 1214 has every device prove with VOLE-in-the-head, which needs no conversation and assumes only SHA-256 and a pseudorandom generator. That also brings the phones, for which this entry first stood, into this release (owner decision 1197). A conversation adds round trips, the edge's state for each send and two more assumptions (oblivious transfer and LPN).
- **Launch instead:** The proof of §14.5. In DATA mode it uploads about 240 octets for each octet of the body, so a phone or a browser sends at most about 100 KB to an MX without CHUNKING, and above that the app says so in plain words (owner decision 1215). `Check` and the `too_large` outcome name the size, the cap and the domain.
- **Lost:** Larger mail from a phone or a browser to an MX without CHUNKING, and a small upload there: by calculation about 3 MB for a mail of 200 KB, where the proof of §14.5 takes about 50 MB.
- **Dark in code:** Nothing is built. `SmtpProver` (sidecar/smtp_proof.go) is the one seam a new prover replaces.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A design for the designated-verifier scheme, what the edge then holds as verifier and what §2.8 publishes, its soundness review alongside, and a second implementation behind `SmtpProver`.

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
