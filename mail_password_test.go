//go:build !ios_extension

// Covers policy validation, class coverage, fresh draws, and entropy failures for AN-9.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"testing"
)

// Checks the length, allowed alphabet, and class coverage with system randomness.
func TestGenerateMailPasswordFollowsPolicy(t *testing.T) {
	settings := &MailPasswordSettings{MinLength: 4, MaxLength: 64}
	tests := []struct {
		name    string
		length  int
		classes mailPasswordClass
	}{
		{"lowercase only", 16, mailPasswordLowercase},
		{"uppercase only", 16, mailPasswordUppercase},
		{"digits only", 16, mailPasswordDigits},
		{"symbols only", 16, mailPasswordSymbols},
		{"subset at maximum length", 64, mailPasswordUppercase | mailPasswordSymbols},
		{"all classes at minimum length", 4, mailPasswordSupportedClasses},
	}
	for _, test := range tests {
		password, err := generateMailPassword(t.Context(), settings, mailPasswordPolicy{
			length:  test.length,
			classes: test.classes,
		}, rand.Reader)
		if err != nil {
			t.Fatalf("%s: generation failed: %v", test.name, err)
		}
		if len(password) != test.length {
			t.Fatalf("%s: generated password had the wrong length", test.name)
		}
		var observedClasses mailPasswordClass
		for _, character := range password {
			switch {
			case 'a' <= character && character <= 'z':
				observedClasses |= mailPasswordLowercase
			case 'A' <= character && character <= 'Z':
				observedClasses |= mailPasswordUppercase
			case '0' <= character && character <= '9':
				observedClasses |= mailPasswordDigits
			case '!' <= character && character <= '~':
				observedClasses |= mailPasswordSymbols
			default:
				t.Fatalf("%s: generated password contained a non-printable or non-ASCII character", test.name)
			}
		}
		if observedClasses != test.classes {
			t.Fatalf("%s: generated password did not cover exactly the enabled classes", test.name)
		}
	}
}

// Invalid requests and missing bounds fail before consuming entropy.
func TestGenerateMailPasswordRejectsInvalidPolicy(t *testing.T) {
	settings := &MailPasswordSettings{MinLength: 2, MaxLength: 64}
	tests := []struct {
		name    string
		length  int
		classes mailPasswordClass
		wantErr error
	}{
		{"no classes", 16, 0, errMailPasswordClasses},
		{"unknown class", 16, mailPasswordLowercase | 0x80, errMailPasswordClasses},
		{"negative length", -1, mailPasswordLowercase, errMailPasswordLength},
		{"zero length", 0, mailPasswordLowercase, errMailPasswordLength},
		{"below configured minimum", 1, mailPasswordLowercase, errMailPasswordLength},
		{"above configured maximum", 65, mailPasswordLowercase, errMailPasswordLength},
		{"shorter than class count", 3, mailPasswordSupportedClasses, errMailPasswordLength},
	}
	random := bytes.NewReader(nil)
	for _, test := range tests {
		password, err := generateMailPasswordFromReader(settings, mailPasswordPolicy{
			length:  test.length,
			classes: test.classes,
		}, random)
		if err != test.wantErr || password != "" {
			t.Fatalf("%s: expected an empty result and %v, got error %v", test.name, test.wantErr, err)
		}
	}

	for _, missing := range []*MailPasswordSettings{nil, {}, {MinLength: 8, MaxLength: 4}} {
		password, err := generateMailPasswordFromReader(missing, mailPasswordPolicy{
			length:  16,
			classes: mailPasswordLowercase,
		}, random)
		if err != errMailPasswordLength || password != "" {
			t.Fatalf("expected an empty result with missing bounds, got error %v", err)
		}
	}
}

// A fresh draw consumes new entropy. Each accepted sample covers every requested class.
func TestGenerateMailPasswordRejectsIncompleteDrawAndRedraws(t *testing.T) {
	settings := &MailPasswordSettings{MinLength: 2, MaxLength: 64}
	policy := mailPasswordPolicy{length: 2, classes: mailPasswordLowercase | mailPasswordDigits}
	random := bytes.NewReader([]byte{
		63,   // Outside the 36-character alphabet.
		0, 1, // A candidate missing the digit class.
		26, 1,
		27, 2,
	})

	first, err := generateMailPasswordFromReader(settings, policy, random)
	if err != nil || first != "0b" {
		t.Fatalf("expected the first eligible draw, got error %v", err)
	}
	redraw, err := generateMailPasswordFromReader(settings, policy, random)
	if err != nil || redraw != "1c" || random.Len() != 0 {
		t.Fatalf("expected the next eligible draw, got error %v", err)
	}
}

// A read failure after a rejected draw and a partial candidate returns only an error.
func TestGenerateMailPasswordRejectsEntropyFailure(t *testing.T) {
	settings := &MailPasswordSettings{MinLength: 2, MaxLength: 64}
	policy := mailPasswordPolicy{length: 2, classes: mailPasswordLowercase | mailPasswordDigits}
	random := bytes.NewReader([]byte{0, 1, 26})

	password, err := generateMailPasswordFromReader(settings, policy, random)
	if err != errMailPasswordRandom || password != "" {
		t.Fatalf("expected an empty result on entropy failure, got error %v", err)
	}
}

// Cancels on the first entropy read, whether that byte is accepted or needs another sample.
type testMailPasswordCancelReader struct {
	*bytes.Reader
	cancel context.CancelFunc
}

// Returns one sample and cancels its caller before any further read.
func (self *testMailPasswordCancelReader) Read(buffer []byte) (int, error) {
	n, err := self.Reader.Read(buffer)
	self.cancel()
	return n, err
}

// A cancellation during sampling stops redraws and withholds even a complete password.
func TestGenerateMailPasswordDiscardsCanceledDraw(t *testing.T) {
	settings := &MailPasswordSettings{MinLength: 1, MaxLength: 64}
	policy := mailPasswordPolicy{length: 1, classes: mailPasswordLowercase}
	for _, firstByte := range []byte{0, 31} {
		ctx, cancel := context.WithCancel(t.Context())
		random := &testMailPasswordCancelReader{
			Reader: bytes.NewReader([]byte{firstByte, 1}),
			cancel: cancel,
		}
		password, err := generateMailPassword(ctx, settings, policy, random)
		cancel()
		if err != context.Canceled || password != "" || random.Len() != 1 {
			t.Fatalf("cancellation should withhold the result and stop reading, got error %v", err)
		}
	}
}
