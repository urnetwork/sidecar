// The X7 BDAT and DATA preamble provers and their verifier (§14; owner decision 125). SPEC.md states
// what is proved, by whom, against which relation and why it is sound; read it first.
//
// Files group by prefix: tls_ is the sidecar's own TLS client, relation is the reference relation
// over plain Go values, edge is E1-E3, prover drives a connection, and part_ is a part's canonical
// statement, its F2 circuit and its proof by VOLE-in-the-head (zk/f2, zk/vole).
//
// A nested module so its requirements stay out of consumers' module graphs: cli/ and server inject
// it through root interfaces, and the root never requires it (§4.7). There is no key set and no setup:
// a preamble's key set is the proof's version (owner decision 1214).
package smtpproof
