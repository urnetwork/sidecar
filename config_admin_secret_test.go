package sidecar

// A command's secret and the commitment its consented body carries (owner decision 1451): the bytes both ends compute,
// what does not match, and that the secret prints as nothing. The vector was computed outside this repository.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestAdminCommandSecretMatchesItsCommitmentAlone(t *testing.T) {
	salt := make([]byte, AdminCommandSecretSaltByteCount)
	for i := range salt {
		salt[i] = byte(i)
	}
	typed := []byte("synthetic-idp-secret-4f1e")
	secret, err := NewAdminCommandSecret(bytes.NewReader(salt), typed)
	if err != nil {
		t.Fatal(err)
	}
	clear(typed)
	const commitment = "2ef93d5aaefb58e6bb4ddb9e3c3ed7be970837b091c505a2c29490db3fa1e721"
	const header = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9zeW50aGV0aWMtaWRwLXNlY3JldC00ZjFl"
	if secret.Commitment() != commitment || secret.Header() != header || !IsAdminCommandSecretCommitment(commitment) {
		t.Fatalf("the commitment %s, the header %s", secret.Commitment(), secret.Header())
	}
	sent, err := ParseAdminCommandSecret(header)
	if err != nil || string(sent.Secret()) != "synthetic-idp-secret-4f1e" || !sent.Matches(commitment) {
		t.Fatalf("the header reads back as another secret: %v", err)
	}
	for _, other := range []string{"", commitment[:63], commitment + "0", strings.ToUpper(commitment), strings.Repeat("0", 64)} {
		if sent.Matches(other) {
			t.Errorf("the secret matches %q", other)
		}
	}
	for _, malformed := range []string{"", commitment[:63], commitment + "0", strings.ToUpper(commitment), strings.Repeat("g", 64)} {
		if IsAdminCommandSecretCommitment(malformed) {
			t.Errorf("%q has a commitment's form", malformed)
		}
	}

	// one secret under two salts commits to two values, so a commitment is no way to test a guess
	again, err := NewAdminCommandSecret(rand.Reader, sent.Secret())
	if err != nil || again.Commitment() == commitment || again.Matches(commitment) {
		t.Fatalf("a new salt gives the same commitment: %v", err)
	}
	another, err := NewAdminCommandSecret(bytes.NewReader(salt), []byte("synthetic-idp-secret-4f1f"))
	if err != nil || another.Matches(commitment) {
		t.Fatalf("another secret matches: %v", err)
	}

	encoded, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{fmt.Sprintf("%v %+v %#v %s", secret, secret, secret, secret), string(encoded)} {
		if strings.Contains(text, "synthetic-idp") || strings.Contains(text, "115 121 110") || strings.Contains(text, "0x73") {
			t.Errorf("the secret prints: %s", text)
		}
	}
	secret.Erase()
	if secret.Matches(commitment) || bytes.ContainsFunc(secret.Secret(), func(r rune) bool { return r != 0 }) {
		t.Error("an erased secret is still there")
	}
}

func TestAdminCommandSecretRefusesWhatIsNoSecret(t *testing.T) {
	for _, secret := range [][]byte{nil, {}, make([]byte, AdminCommandSecretMaxByteCount+1)} {
		if _, err := NewAdminCommandSecret(rand.Reader, secret); !errors.Is(err, ErrAdminCommandSecretInvalid) {
			t.Errorf("a secret of %d bytes: %v", len(secret), err)
		}
	}
	if _, err := NewAdminCommandSecret(bytes.NewReader(make([]byte, 31)), []byte("synthetic")); err == nil {
		t.Error("a salt cut short made a secret")
	}
	longest, err := NewAdminCommandSecret(rand.Reader, bytes.Repeat([]byte{'s'}, AdminCommandSecretMaxByteCount))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAdminCommandSecret(longest.Header()); err != nil {
		t.Errorf("the longest secret: %v", err)
	}
	raw := base64.RawURLEncoding
	for name, header := range map[string]string{
		"nothing":      "",
		"a salt alone": raw.EncodeToString(make([]byte, AdminCommandSecretSaltByteCount)),
		"too long":     raw.EncodeToString(make([]byte, AdminCommandSecretSaltByteCount+AdminCommandSecretMaxByteCount+1)),
		"padded":       base64.URLEncoding.EncodeToString(make([]byte, 40)),
		"no base64url": strings.Repeat("+/", 40),
	} {
		if _, err := ParseAdminCommandSecret(header); !errors.Is(err, ErrAdminCommandSecretInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
