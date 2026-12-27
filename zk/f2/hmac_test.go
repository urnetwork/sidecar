package f2

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// Parity with crypto/hmac for keys of TLS's lengths and messages of several lengths.
func TestHmacMatchesCryptoHmac(t *testing.T) {
	for _, keyBytes := range []int{1, 32, 48, 64} {
		for _, messageBytes := range []int{0, 13, 55, 56, 64, 120} {
			key := testOctets(uint64(keyBytes), keyBytes)
			message := testOctets(uint64(1000+messageBytes), messageBytes)
			mac := hmac.New(sha256.New, key)
			mac.Write(message)
			want := mac.Sum(nil)
			evaluator := NewEvaluator()
			got := OctetValues(NewHmacKey(evaluator, InputOctets(evaluator, key)).Sum(evaluator, InputOctets(evaluator, message)))
			if string(got) != string(want) || evaluator.Err() != nil {
				t.Fatalf("key %d, message %d octets: %x, want %x (%v)", keyBytes, messageBytes, got, want, evaluator.Err())
			}
		}
	}
}

// The HkdfLabel structure of RFC 8446 7.1, written out here apart from the gadget's.
func testHkdfLabel(label string, context []byte, size int) []byte {
	full := "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(size))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(context)))
	return append(info, context...)
}

// Parity with crypto/hkdf's Expand over TLS 1.3's labels, a public context and a private one.
func TestExpandLabelMatchesCryptoHkdf(t *testing.T) {
	secret := testOctets(5, 32)
	context := testOctets(6, 32)
	cases := []struct {
		label   string
		context []byte
		size    int
	}{
		{"s hs traffic", context, 32},
		{"derived", context, 32},
		{"key", nil, 16},
		{"key", nil, 32},
		{"iv", nil, 12},
		{"finished", nil, 32},
	}
	for _, c := range cases {
		want, err := hkdf.Expand(sha256.New, secret, string(testHkdfLabel(c.label, c.context, c.size)), c.size)
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []bool{false, true} {
			evaluator := NewEvaluator()
			contextOctets := PublicOctets(c.context)
			if private {
				contextOctets = InputOctets(evaluator, c.context)
			}
			got := OctetValues(NewHmacKey(evaluator, InputOctets(evaluator, secret)).ExpandLabel(evaluator, c.label, contextOctets, c.size))
			if string(got) != string(want) || evaluator.Err() != nil {
				t.Fatalf("%q, private context %v: %x, want %x (%v)", c.label, private, got, want, evaluator.Err())
			}
		}
	}
}

// TLS 1.2's PRF with SHA-256 (RFC 5246 5), written out here with crypto/hmac.
func testTls12Prf(secret []byte, label string, seed []byte, size int) []byte {
	labelSeed := append([]byte(label), seed...)
	sum := func(message []byte) []byte {
		mac := hmac.New(sha256.New, secret)
		mac.Write(message)
		return mac.Sum(nil)
	}
	var out []byte
	a := labelSeed
	for len(out) < size {
		a = sum(a)
		out = append(out, sum(append(append([]byte{}, a...), labelSeed...))...)
	}
	return out[:size]
}

// The published TLS 1.2 PRF vector (the IETF TLS working group's test vectors for SHA-256, as smtpproof's
// own tls_vectors_test.go carries them), and parity with the reference above at TLS's sizes.
func TestPrfMatchesTheReference(t *testing.T) {
	vectorSecret, _ := hex.DecodeString("9bbe436ba940f017b17652849a71db35")
	vectorSeed, _ := hex.DecodeString("a0ba9f936cda311827a6f796ffd5198c")
	vectorWant, _ := hex.DecodeString("e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a" +
		"6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab" +
		"4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701" +
		"87347b66")
	evaluator := NewEvaluator()
	got := OctetValues(NewHmacKey(evaluator, InputOctets(evaluator, vectorSecret)).Prf(evaluator, "test label", PublicOctets(vectorSeed), len(vectorWant)))
	if string(got) != string(vectorWant) || evaluator.Err() != nil {
		t.Fatalf("the published vector: %x, want %x (%v)", got, vectorWant, evaluator.Err())
	}

	secret := testOctets(7, 48)
	seed := testOctets(8, 64)
	for _, size := range []int{12, 40, 100} {
		want := testTls12Prf(secret, "key expansion", seed, size)
		evaluator := NewEvaluator()
		got := OctetValues(NewHmacKey(evaluator, InputOctets(evaluator, secret)).Prf(evaluator, "key expansion", PublicOctets(seed), size))
		if string(got) != string(want) || evaluator.Err() != nil {
			t.Fatalf("size %d: %x, want %x (%v)", size, got, want, evaluator.Err())
		}
	}
}

// Lies in an HKDF-Expand-Label under a private secret are refused.
func TestExpandLabelRefusesLies(t *testing.T) {
	secret := testOctets(9, 32)
	want, err := hkdf.Expand(sha256.New, secret, string(testHkdfLabel("key", nil, 16)), 16)
	if err != nil {
		t.Fatal(err)
	}
	testLiesRefused(t, func(builder Builder) {
		got := NewHmacKey(builder, InputOctets(builder, secret)).ExpandLabel(builder, "key", nil, 16)
		AssertOctetsEqual(builder, got, want)
	}, 300)
}
