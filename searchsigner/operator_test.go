package searchsigner

// The operator's keys' file (operator.go). What it does in the database is the server's to test on Postgres
// (computet3).

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/urnetwork/sidecar"
)

// New keys' file reads as the signer's, for the payer and the public key it says, and no two runs draw the same.
func TestNewSearchSignerKeys(t *testing.T) {
	first, err := NewSearchSignerKeys()
	if err != nil {
		t.Fatal(err)
	}
	payerKey, signerKey, err := readSearchSignerKeys(func(name string) ([]byte, error) { return bytes.Clone(first.File), nil }, DefaultSearchSignerSettings())
	if err != nil {
		t.Fatal(err)
	}
	if sidecar.WebSearchAddressOfKey(payerKey.PubKey()) != first.Payer || hex.EncodeToString(signerKey.PublicKey().Bytes()) != first.SignerPublicKeyHex {
		t.Fatal("the file holds other keys than it says")
	}
	second, err := NewSearchSignerKeys()
	if err != nil {
		t.Fatal(err)
	}
	if second.Payer == first.Payer || second.SignerPublicKeyHex == first.SignerPublicKeyHex {
		t.Fatal("two runs drew one key")
	}
}
