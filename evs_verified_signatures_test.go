package sidecar

// The signatures a client has verified and keeps (evs_verified_signatures.go).

import (
	"bytes"
	"testing"
)

// A client computes a statement's signature once. What it keeps is good for the same bytes under the same key alone, a
// signature that is not good is never kept, and the oldest goes first past the bound.
func TestEvsStatementSignatureIsComputedOnce(t *testing.T) {
	world := newEvsTestWorld(t)
	for _, content := range []string{"1", "2", "3"} {
		world.push(&evsTestChange{path: "a.txt", content: []byte(content)})
	}
	statementOf := func(i int) *EvsStatement {
		t.Helper()
		statement, err := ParseEvsStatement(world.commits[i].statement)
		if err != nil {
			t.Fatal(err)
		}
		return statement
	}
	// the parsed signature spoiled beside the bytes it was read from: computing it again refuses
	spoiled := func(i int) *EvsStatement {
		t.Helper()
		statement := statementOf(i)
		statement.Signed.Signature = bytes.Repeat([]byte{1}, len(statement.Signed.Signature))
		return statement
	}
	key, otherKey := world.signer.publicKey(), newEvsTestSigner("another signer").publicKey()
	signatures := newEvsVerifiedSignatures(2)
	if err := signatures.verify(spoiled(0), key); err == nil {
		t.Fatal("a signature that is not good passed")
	}
	if err := signatures.verify(statementOf(0), key); err != nil {
		t.Fatal(err)
	}
	if err := signatures.verify(spoiled(0), key); err != nil {
		t.Fatalf("a signature found good was computed again: %v", err)
	}
	if err := signatures.verify(statementOf(0), otherKey); err == nil {
		t.Fatal("a signature good under one key passed under another")
	}
	for i := 1; i < 3; i += 1 {
		if err := signatures.verify(statementOf(i), key); err != nil {
			t.Fatal(err)
		}
	}
	if err := signatures.verify(spoiled(0), key); err == nil {
		t.Fatal("the oldest is kept past the bound")
	}
	for i := 1; i < 3; i += 1 {
		if err := signatures.verify(spoiled(i), key); err != nil {
			t.Fatalf("statement %d of the newest two was computed again: %v", i+1, err)
		}
	}
	if err := newEvsVerifiedSignatures(0).verify(statementOf(0), key); err != nil {
		t.Fatal(err)
	}

	// a read by a client goes through what the client keeps
	reader := world.reader(t, evsTestId("reader"))
	if _, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	if err := reader.client.signatures.verify(spoiled(2), key); err != nil {
		t.Fatalf("a read kept no signature it found good: %v", err)
	}
}
