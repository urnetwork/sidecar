// Package vole proves and verifies circuits over F2 (package zk/f2) by VOLE-in-the-head with QuickSilver's check, made
// non-interactive by Fiat-Shamir over SHA-256: the method of the FAEST signature, applied to general circuits. It has no
// trusted setup, no keys and nothing to download. A proof is about 2 octets a witness bit; proving and verifying each
// take about a microsecond a witness bit on one core. The new mail proof of plan/PROOF-V2.md (owner decision 1214) is
// built on it: smtpproof's part circuits are its circuits, and the edge verifies with it.
//
// Soundness rests on SHA-256 as a random oracle and on the leaf PRG (AES-128-CTR or ChaCha12); zero knowledge is
// computational, resting on the same. SECURITY.md says where the argument rests on published work and where it goes
// beyond it.
//
// The prover holds secrets throughout: the witness, the trees' seeds, u and the tags. Its field products are constant
// time (gf.go), its randomness is crypto/rand's, and it clears what it allocated when it returns. The verifier's data is
// all public.
//
// Files: params.go the parameter sets and format id, format.go the layout and the challenges, transcript.go the hashes,
// tree.go the vector commitments, generator.go the expansion of leaves into VOLEs, hash.go the VOLE check's hash,
// builder.go the circuit builders, prove.go and verify.go the two sides, gf*.go the field.
package vole
