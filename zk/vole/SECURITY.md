# zk/vole: the security argument, and where it goes beyond published work

This is for the outside review of format 1. It says what the proof system claims, what each claim rests on, and plainly
where the argument is ours rather than a published one. The review reads it beside the code. It doesn't hold the
release.

Notation:

- λ = 128.
- τ = 16 trees of 2^k = 256 leaves, so k·τ = 128.
- ℓ is the number of witness bits and t the number of constraints.
- L is the VOLE's length in bits: ℓ + 384, rounded up to a multiple of 1,024.
- n = (L − 256)/128 is the number of 128-bit blocks the VOLE check hashes.
- Q is the number of hash queries an attacker makes.
- F = F_2^128 = F_2[x]/(x^128 + x^7 + x^2 + x + 1).

## 1. What it claims

A proof shows knowledge of witness bits w ∈ F_2^ℓ that satisfy a circuit's constraints. The circuit is named by
`Claim.Circuit` and fixed by `Claim.Statement`. Each constraint is one of:

- a·b = c over F_2;
- a = 0;
- A·B = C in GF(2^8), with A, B and C each an octet of wires, read in F through a fixed embedding of AES's field.

The proof is non-interactive. Prover and verifier share no secret and no setup.

It is VOLE-in-the-head ([BBD+23] "Banquet/VOLEitH", CRYPTO 2023) in the shape of FAEST:

- v1.1 for the F_2 VOLE consistency check;
- v3.0 for the trees and the overall Fiat-Shamir structure.

It uses QuickSilver ([YSWW21], CCS 2021) for the constraints, with SHA-256 for every random oracle.

The intended properties:

- **Knowledge soundness** in the random-oracle model, about 2^-125 per hash query. See section 4.
- **Zero knowledge**, computational, from the leaf PRG and SHA-256 as a random oracle. See section 5.

## 2. The construction, briefly

1. **Commitments.**
   - The prover draws 16 random roots and a 16-octet iv.
   - Each tree is a GGM tree of depth 8: a node's two children are the two halves of SHA-256 over a label, the iv, the tree, the node and the node's seed.
   - Each leaf j of tree i has a seed. Its commitment is SHA-256 over another label, the iv, i, j and the seed.
   - Its stream is the leaf PRG keyed by the seed, with the iv as nonce: AES-128-CTR or ChaCha12.
2. **The small VOLEs.**
   - For tree i, column b is the sum of the streams of the leaves whose index has bit b set, and u_i is the sum of all of them.
   - The prover sends the corrections c_i = u_i + u_0 for i = 1..15.
   - It sends the masked witness d = w + u_0[0..ℓ).
   - chall_1 binds:
     - the format;
     - the parameter set;
     - the circuit name;
     - the statement bytes;
     - ℓ and t;
     - the iv;
     - the hash of all 4,096 leaf commitments;
     - the hash of the corrections.
3. **The VOLE check.**
   - Two keys s_0 and s_1 come from chall_1.
   - Each of the 128 columns and u_0 is hashed as in section 3. The prover sends Ũ (u_0's two hashes) and Ṽ (every column's two hashes).
   - chall_2 binds chall_1, Ũ, Ṽ and the hash of d.
4. **QuickSilver.**
   - Each constraint is a degree-2 polynomial in Δ on the verifier's keys. The prover's sides are batched under two keys χ_0 and χ_1 from chall_2 by Horner's rule, and combined with r_0 and r_1, also from chall_2.
   - The mask is a VOLE over F at positions [L − 384, L − 256), built from the column blocks as Σ_c x^c·block_c.
   - The prover sends a_0 and a_1.
5. **Opening.**
   - Δ is the first 16 octets of chall_3 = H(chall_2, a_0, a_1, the digest of the circuit's calls).
   - Octet i of Δ is the leaf of tree i that stays hidden. For each tree, the prover sends the 8 sibling seeds on the path to that leaf and the hidden leaf's commitment.
6. **The verifier**:
   - rebuilds every other leaf;
   - forms q = v + Δ·u_0 column by column, with the corrections;
   - recomputes chall_1 and chall_2 from the header;
   - runs the circuit on keys;
   - checks the stream's two hashes, the VOLE check for every column, QuickSilver's equation, and chall_3 = Δ.

## 3. The VOLE check's hash, and a flaw found in the prototype

A vector y of L bits is read as 128-bit blocks y_0 … y_(L/128 − 1). The first n blocks are hashed under each key, and
blocks n and n+1 mask the two results:

    H_s(y) = ( Σ_{b<n} y_b·s_0^(n−b) + y_n ,  Σ_{b<n} y_b·s_1^(n−b) + y_(n+1) )

The polynomial has **no constant term** (the exponents run from n down to 1). Two properties follow:

- **Almost universal.** For a non-zero y restricted to its first n blocks, P_s(y) = Σ y_b s^(n−b) is a non-zero
  polynomial in s of degree at most n. It vanishes for at most n of the 2^128 keys, so for independent s_0 and s_1,
  Pr[both vanish] ≤ (n/2^128)².
- **Almost uniform.** For any target z, P_s(y) − z is still a non-zero polynomial of degree between 1 and n, since z
  changes only the constant term and P has none. So Pr[P_s(y) = z] ≤ n/2^128 for every z.

FAEST v1.1's Proposition 1 needs both properties for its masked hash. With them, adding the uniform mask blocks gives the
universality the soundness argument uses, and the hiding the zero-knowledge argument uses.

**The flaw in the prototype.**

- The prototype (tmp/phone-prover/vole) hashed Σ_{b<n} y_b s^(n−1−b), which has a constant term y_(n−1).
- That family is not almost uniform. For y non-zero only in block n−1, P_s(y) = y_(n−1) for every key.
- After masking, a difference that is non-zero in block n−1 and in the mask block, with the two equal, hashes to 0 under every key. The masked check is not universal.
- So a cheating prover could make the 16 small VOLEs inconsistent on block n−1 and the mask blocks without detection. Block n−1 is where the QuickSilver mask lives.
- What that buys an attacker was not worked out in full. Our estimate is that it moves the soundness from about 2^-127 toward 2^-112, because the inconsistency gives the prover a degree of freedom in the QuickSilver mask's VOLE.

Format 1 uses the shifted polynomial above. The prototype's format was never released.

**Beyond published work (B1).**

- FAEST v1.1's VOLEHash and its Lemma 1 are stated for ℓ̂ ≤ 2^13. Its hash combines a full key with a short one, and the lemma's ε_v = 2^−λ−B·(1 + 2^(B−50)) with B = 16 pays for the C(τ,2) loss of the SoftSpokenVOLE reduction.
- Format 1 uses a different and simpler family: two full-width hashes, with ε = (n/2^128)² by the elementary argument above.
- At the largest part any build accepts (ℓ = 2^25 witness bits), n ≈ 2^18 and ε ≈ 2^-220, below FAEST's required 2^-144 by 76 bits.
- What the review must check: that FAEST v1.1's soundness reduction for the VOLE check (its Theorem on the VOLE consistency check, via SoftSpokenVOLE) holds for **any** linear hash family that is ε-almost universal and almost uniform, and so for this one at n up to 2^18. We believe it does. We found no statement of it for lengths above 2^13.

## 4. Soundness

These are the terms for one proof. `TestTheSoundnessBoundsHoldForTheLargestPart` checks them in exact arithmetic at the
limits every build enforces: WitnessBitLimit = 2^25 and ConstraintLimit = 2^26.

| Term | Bound | At the limit | Source |
|---|---|---|---|
| VOLE check (section 3), per chall_1 query | (n/2^128)² | 2^-220 | Prop. 1 of FAEST v1.1 with our hash (B1) |
| Both QuickSilver batches vanish on a false witness, per chall_2 query | ((t−1)/2^128)² | 2^-204 | Schwartz–Zippel, independent χ_0, χ_1 (B2) |
| The combination r_0·E_0 + r_1·E_1 vanishes though one E_j ≠ 0 | 2^-128 | 2^-128 | linear in (r_0, r_1) |
| The final equation, degree 2 in Δ, holds at the Δ that chall_3 gives | 2·2^-128 | 2^-127 | QuickSilver Thm. 2, with Δ from chall_3 |
| All together, per query | | ≈ 2^-126.4 | |

**Fiat-Shamir.**

- An attacker with Q hash queries wins with about Q·2^-126.4.
- This uses FAEST v3.0's random-oracle proof of its Fiat-Shamir transform (its Theorem 10.30 structure), with no grinding. That is: Δ is a full 128 bits from chall_3, and no proof of work is asked of the prover.
- The VOLE check term enters with FAEST's C(τ,2) loss (120 < 2^7). That is still below 2^-210.

**Beyond published work (B2).**

- QuickSilver batches with powers of one key, and FAEST with one full key and one 64-bit key. That is enough only up to about 2^13 constraints with grinding on top.
- Format 1 uses two full keys, each batching all t constraints by Horner's rule, combined by two more full keys (a 2×1 matrix).
- The argument for the bound above is ours: each batch is a polynomial of degree at most t−1 in its key, with the vector of errors as coefficients.
- The review should check:
  - that FAEST's non-interactive proof carries over with this batching in place of its own;
  - that the Δ-degree-2 equation keeps QuickSilver's 2/2^128 when the errors come from GF(2^8) product constraints lifted into F (B3).

**GF(2^8) products (B3).**

- The embedding of GF(2^8) = GF(2)[y]/(y^8+y^4+y^3+y+1) into F is fixed by a root β found at start-up (`aesBasis`). `TestAesFieldIsEmbedded` checks it is a field embedding on all 65,536 pairs.
- An octet's key is the F_2-linear combination Σ β^i k_i of its bits' keys.
- A·B = C is then the degree-2 constraint K_A·K_B − K_C·Δ. Its Δ² coefficient is A·B − C, computed in the subfield.
- FAEST proves AES's S-box with the same lifted constraints. Ours handles a zero input with the pair x²y = x and xy² = y, whose only solution is y = x^-1 (and y = 0 for x = 0). If x = 0, the second gives y = 0. Otherwise the first gives xy = 1, and the second then holds.
- The zero-handling pair is outside FAEST's own AES circuit, which rejects keys with zero S-box inputs. It is ordinary algebra, but it is ours.

**Binding of what the verifier reads late.**

- The verifier reads Ṽ, Ũ, a_0, a_1 and the two stream hashes (h_corr, h_d) in the header, before the chunks, and computes chall_1 and chall_2 from them.
- Then it reads the chunks and checks they hash to h_corr and h_d.
- FAEST recomputes Ṽ from Q̃ and Ũ, and hashes the corrections and d directly into its challenges.
- Format 1's transcript has the same content plus hashes of it, by SHA-256's collision resistance.
- Sending Ṽ in full, instead of FAEST's H(Ṽ), reveals nothing more: Ṽ = Q̃ + Δ·Ũ, which the verifier computes anyway.
- **(B4)** This layout is ours, for a verifier that reads the proof once with flat memory. The review should confirm the equivalence.

**The circuit's calls.**

- A circuit whose calls depended on a witness value would give the prover and the verifier different constraint systems.
- Both sides hash the sequence of calls (`opDigest`), one nibble per call with each constant's bit, into chall_3. The verifier uses its own run's digest there, so a proof made from another run gets another Δ. With a shape from Measure, the verifier also compares its run's digest with the shape's.
- The digest is in chall_3, not chall_1, so that a verifier can take ℓ and t from the proof's head and run Define once. This doesn't weaken anything:
  - chall_1 already binds the circuit name, the statement bytes and both counts. Define's calls are a function of the name and statement alone (plan/PROOF-V2.md section 1), so the constraints are fixed before any challenge.
  - The verifier refuses unless its one run used exactly the head's counts. It refuses as soon as the run asks for more.
  - The digest is a second binding of everything the circuit took from its statement. It makes a run whose calls depend on a witness value fail, whichever challenge it sits in.
- A prover whose run differs from its witness run is stopped with errDiverged, and a proof made from another run is refused (`TestACircuitThatBranchesOnItsWitnessIsRefused`).
- This adds to the proof system's statement; it doesn't take anything from it.

## 5. Zero knowledge

What the verifier sees:

- the iv;
- 15·L bits of corrections u_i + u_0;
- d = w + u_0[0..ℓ);
- Ũ, Ṽ, a_0, a_1;
- every leaf seed but one a tree, and the hidden leaves' commitments.

The simulator is FAEST's:

- The hidden leaves' streams are pseudorandom given the opened seeds. That holds by PRG security under keys the verifier never sees, and by the hidden commitment being a random-oracle output on a secret 128-bit seed.
- So u_0 is pseudorandom from the verifier's view. d hides w; the corrections reveal only differences.
- Ũ is masked by u_0's blocks n and n+1. They are used nowhere else, and the almost uniformity of section 3 makes the masked hash close to uniform even when the unmasked blocks are constrained (Prop. 1).
- a_1 is masked by u_0's block n−1 (the QuickSilver mask, U*), and a_0 by V*.
- Ṽ follows from Ũ and what the verifier computes.

**Beyond published work (B5).**

- **Hash.** The trees and the leaf commitments use SHA-256, not FAEST's AES-based PRG and SHAKE.
- **One seed, two uses.** A leaf's seed is both the PRG's key and the input of its commitment. FAEST derives the seed and the commitment as two outputs of one call. With SHA-256 as a random oracle the commitment is independent of the PRG's output. The argument needs the PRG to stay secure when a random-oracle image of its key is published. We believe that is immediate in the ROM, but it is a deviation.
- **ChaCha12.** Used where the CPU has no AES instructions, and for js/wasm. It is outside FAEST's analysis, which assumes AES-128-CTR (or the ideal-cipher form of it). It is used with a 16-octet key ("expand 16-byte k", the key in both halves), a 32-bit block counter and a 12-octet nonce from the iv. ChaCha12 has a wide published margin, and the PRG assumption is standard. Still, the review should name it.
- **Proofs together.** Many proofs per connection are tied together by commitments in smtpproof's statements, not here. Section 8 of plan/PROOF-V2.md and smtpproof's SPEC carry that argument, and it is outside this package.

## 6. Secrets in the implementation

- **Constant time.**
  - Every product with a secret operand (tags, u, the witness, the mask VOLE) is `mul`: PCLMULQDQ on amd64, PMULL on arm64, else `mulSoft`.
  - `mulSoft` is BearSSL's ctmul64 Karatsuba: integer products with holes, constant time where the CPU's 64-bit multiply is. That holds on the phones and computers we target; wasm's i64.mul is constant time in the engines we know of.
  - The verifier's tables (`fixed`) are used only for public operands. They are built only where there is no carryless instruction.
- **Leaf PRG.**
  - AES-128-CTR is constant time only with AES instructions. `DefaultParams` picks AES only where the CPU has them, else ChaCha12, which is ARX and constant time anywhere.
  - A caller that sets `ParamsAes` explicitly on a CPU without AES instructions gets Go's generic AES. It is not documented as constant time.
- **Randomness.** Roots and the iv come from crypto/rand. Only export_test.go replaces the source, in tests.
- **Wiping.** The witness, u, the tree seeds, the kept columns, the rows, the generator's buffers and the prover's mask blocks are cleared when Prove returns. This is best effort:
  - Go may have copied them during garbage collection or growth.
  - The AES key schedules inside crypto/aes and the ChaCha state can't be cleared from here.
- **Failures.** An unsatisfied witness stops before any randomness is drawn or any octet written (`TestAFalseWitnessIsNotProven`). On any error, what was written is not a proof.

## 7. Malformed and oversized proofs

The verifier allocates nothing whose size comes from the proof beyond the limits it was given. Every size comes either
from its own shape or from the head's counts after they are checked against those limits.

| Stage | What happens |
|---|---|
| Before reading | A shape over `VerifySettings` or the package limits gives ErrTooLarge. |
| After the 32-octet head | Format, reserved octets and parameter set wrong: ErrMalformed. Counts unlike the shape's: ErrMalformed. With no shape, counts over the limits: ErrTooLarge. `TestTheHeadIsCheckedFirst` checks that no more was read. |
| After the 6,832-octet header | Any bit of Δ beyond the set's is ErrMalformed (only the test build's weak set has fewer than 128). |
| The tree rebuild | 16·255 SHA-256 calls, fixed. |
| With a shape, right after the rebuild | chall_3 is computed from the header and the shape's op digest. A header that doesn't give its own Δ is refused before any leaf is expanded. A forger can't pass this without knowing Δ, and the end makes the same check anyway. |
| The chunks | Read one at a time into fixed buffers. A stream that ends early is ErrMalformed where it ends. |
| The circuit's run | With no shape, an input or a constraint beyond the head's counts stops the run with ErrRefused. |

Verify reads exactly `ProofByteCountFor(ℓ)` octets, ℓ being the shape's or the head's count. Refusing a longer stream is
the caller's: it knows the exact length before reading.

Wrong bits in the chunks, and with no shape anywhere past the head, can only be found by doing the work. That work is
bounded by the limits, so a forged proof costs the verifier no more than an honest one of the size it names.

## 8. For the review, in order

1. B1: the VOLE check's reduction for our hash family at n up to 2^18 (ℓ up to 2^25).
2. B2: two full batching keys and the non-interactive bound at t up to 2^26.
3. B4: the single-pass layout's equivalence to FAEST's transcript.
4. B5: SHA-256 trees, the seed's double use, and ChaCha12 as the leaf PRG.
5. B3: lifted GF(2^8) constraints and the zero-handling pair.
6. Section 6's constant-time claims on the target CPUs, and the arm64 assembly (gf_arm64.s). It has run only under qemu-user here, never on an arm64 CPU.

## Sources

- FAEST v1.1 specification: section on the VOLE consistency check, Def. 4–5, Prop. 1–4, Lemma 1.
- FAEST v3.0 specification: trees, the ConvertToVOLE fold, the non-interactive proof (ROM).
- C. Baum, L. Braun, C. Delpech de Saint Guilhem, M. Klooß, E. Orsini, L. Roy, P. Scholl: "Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures From VOLE-in-the-Head", CRYPTO 2023 ([BBD+23]).
- K. Yang, P. Sarkar, C. Weng, X. Wang: "QuickSilver: Efficient and Affordable Zero-Knowledge Proofs for Circuits and Polynomials over Any Field", CCS 2021 ([YSWW21]), Theorem 2.
- L. Roy: "SoftSpokenOT", CRYPTO 2022, for the subspace VOLE consistency check.
- T. Pornin: BearSSL's ghash_ctmul64, for the constant-time carryless product.
- RFC 8439, for ChaCha's round function.
