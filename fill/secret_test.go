package fill

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B.
func TestTotpCodeVectors(t *testing.T) {
	seed := "1234567890123456789012345678901234567890123456789012345678901234"
	for _, vector := range []struct {
		algorithm int
		at        int64
		code      string
	}{
		{TotpSha1, 59, "94287082"}, {TotpSha256, 59, "46119246"}, {TotpSha512, 59, "90693936"},
		{TotpSha1, 1111111109, "07081804"}, {TotpSha256, 1234567890, "91819424"}, {TotpSha512, 20000000000, "47863826"},
	} {
		length := map[int]int{TotpSha1: 20, TotpSha256: 32, TotpSha512: 64}[vector.algorithm]
		totp := &Totp{Secret: []byte(seed[:length]), Algorithm: vector.algorithm, Digits: 8, Period: 30}
		code, ends, err := totp.Code(time.Unix(vector.at, 0))
		if err != nil || code != vector.code || ends.Unix() != (vector.at/30+1)*30 {
			t.Errorf("algorithm %d at %d: %s until %d, %v", vector.algorithm, vector.at, code, ends.Unix(), err)
		}
	}
	for _, bad := range []*Totp{nil, {}, {Secret: []byte("s"), Algorithm: 4, Digits: 6, Period: 30}, {Secret: []byte("s"), Algorithm: 1, Digits: 9, Period: 30},
		{Secret: []byte("s"), Algorithm: 1, Digits: 6}, {Algorithm: 1, Digits: 6, Period: 30}} {
		if _, _, err := bad.Code(time.Unix(59, 0)); !errors.Is(err, ErrTotpInvalid) {
			t.Errorf("%v gave a code", err)
		}
	}
}

func TestPassword(t *testing.T) {
	password, err := Password(DefaultPasswordSettings())
	if err != nil || len(password) != 24 {
		t.Fatalf("%d characters, %v", len(password), err)
	}
	for _, class := range DefaultPasswordSettings().Classes {
		if !strings.ContainsAny(password, class) {
			t.Errorf("no character of %q", class)
		}
	}
	for _, test := range []struct {
		rules  string
		length int
		only   string
		needs  []string
		run    int
	}{
		{"", 24, strings.Join(DefaultPasswordSettings().Classes, ""), DefaultPasswordSettings().Classes, 0},
		{"minlength: 30", 30, "", nil, 0},
		{"maxlength: 12; required: lower; required: digit", 12, passwordLowercase + passwordDigits, []string{passwordLowercase, passwordDigits}, 0},
		{"minlength: 8; maxlength: 4", 8, "", nil, 0},
		{"required: upper; allowed: [-;]; max-consecutive: 1", 24, passwordUppercase + "-;", []string{passwordUppercase + "-;"}, 1},
		{"allowed: digit, [ab]", 24, passwordDigits + "ab", []string{passwordDigits + "ab"}, 0},
		{"minlength: 9000; nonsense; required: ; maxlength: x", 64, "", nil, 0},
	} {
		settings := DefaultPasswordSettings().WithRules(test.rules)
		password, err := Password(settings)
		if err != nil || len(password) != test.length {
			t.Errorf("%q: %d characters, %v", test.rules, len(password), err)
			continue
		}
		if test.only != "" && strings.Trim(password, test.only) != "" {
			t.Errorf("%q: a character that is not allowed", test.rules)
		}
		for _, class := range test.needs {
			if !strings.ContainsAny(password, class) {
				t.Errorf("%q: no character of %q", test.rules, class)
			}
		}
		for index := 1; test.run == 1 && index < len(password); index += 1 {
			if password[index] == password[index-1] {
				t.Errorf("%q: two in a row", test.rules)
			}
		}
	}
	for _, bad := range []*PasswordSettings{nil, {}, {Length: 4, MinLength: 8, MaxLength: 64, Classes: []string{"ab"}}, {Length: 9, MaxLength: 64, Classes: []string{""}},
		{Length: 9, MaxLength: 64, Classes: []string{"a"}, MaxConsecutive: 1}} {
		if _, err := Password(bad); !errors.Is(err, ErrPasswordLength) {
			t.Errorf("%+v gave a password", bad)
		}
	}
}

func TestPasskeyRegistersAndSigns(t *testing.T) {
	passkey, err := NewPasskey()
	if err != nil {
		t.Fatal(err)
	}
	const rpId = "shop.example"
	authenticatorData, attestation := passkey.Register(rpId, true)
	rpIdHash := sha256.Sum256([]byte(rpId))
	if !bytes.Equal(authenticatorData[:32], rpIdHash[:]) || authenticatorData[32] != 0x5d || !bytes.Equal(authenticatorData[33:37], make([]byte, 4)) {
		t.Fatalf("authenticator data %x", authenticatorData[:37])
	}
	if !bytes.Equal(authenticatorData[55:71], passkey.Id[:]) || !bytes.HasSuffix(attestation, authenticatorData) {
		t.Fatal("the registration doesn't name the passkey")
	}
	// {"fmt": "none", "attStmt": {}, "authData": h'...'}, whose length takes one byte more
	if head := hex.EncodeToString(attestation[:len(attestation)-len(authenticatorData)-2]); head != "a363666d74646e6f6e656761747453746d74a0686175746844617461" {
		t.Fatalf("attestation object %s", head)
	}
	clientDataHash := sha256.Sum256([]byte("synthetic client data"))
	authenticatorData, signature, err := Assert(passkey.PrivateKey, rpId, clientDataHash[:], true)
	if err != nil || len(authenticatorData) != 37 || authenticatorData[32] != 0x1d {
		t.Fatalf("assertion %x, %v", authenticatorData, err)
	}
	parsed, err := x509.ParsePKIXPublicKey(passkey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append(authenticatorData, clientDataHash[:]...))
	if !ecdsa.VerifyASN1(parsed.(*ecdsa.PublicKey), digest[:], signature) {
		t.Fatal("the signature is not the passkey's")
	}
	if data, _, err := Assert(passkey.PrivateKey, rpId, clientDataHash[:], false); err != nil || data[32] != 0x19 {
		t.Fatalf("an unlock that wasn't is claimed: %x, %v", data, err)
	}
	for _, bad := range [][2][]byte{{passkey.PrivateKey, clientDataHash[:31]}, {passkey.PrivateKey[:31], clientDataHash[:]}, {make([]byte, 32), clientDataHash[:]}} {
		if _, _, err := Assert(bad[0], rpId, bad[1], true); !errors.Is(err, ErrPasskeyInvalid) {
			t.Error("signed with a key or a hash out of shape")
		}
	}
}
