# Does the visitor sign-in token (TLS edge, owner decision 811) keep its single Ed25519 signature? (needs the owner)

Track: sig-plan (sig-switch-identity, sig-inventory)   Milestone: M2   Blocks: the algorithm inventory check and FS-150; needs the owner
Ids: owner decision 821; §2.6's Algorithms; D-TRUST-14; DESIGN §13 (TlsVisitorToken)

**Context.** The TLS front gives a signed-in visitor a token (`TlsVisitorToken`, an EdDSA JWT, at most 5 minutes) that the local service behind it checks against a public key it reads from `/.well-known/ur/jwks.json`. It is signed with one Ed25519 key per endpoint, derived from the front's session root. Decision 821 says nothing rests on a 256-bit curve except what §2.6's Algorithms table lists. This token is not in that table, so it is a gap. If someone could find the endpoint's key, they could act as any signed-in visitor of that site. They would still need the visitor's session or to reach the site. The local service checks the token with whatever JWT library it has, so a second signature in the same token may not work with a standard library.

**Options.**
1. Add a row to §2.6 for it and keep Ed25519 alone, with the risk stated: a 5-minute token, per endpoint, for a service the visitor already reaches.
2. Sign it with both, as api's tokens are (RSA-3072 and ML-DSA-65). Cost: most standard JWT libraries on the services behind the front can't check it, so the owner of each service would have to update.
3. Make it a MAC under a secret the front and the local service share. Cost: the front needs a channel to give the service the secret, and no service has one today.

**Recommendation.** Option 1, until the owner says otherwise.
