//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
	"testing"
)

func testWindowsKeyBlob(fields []uint32, rest ...[]byte) []byte {
	blob := []byte{}
	for _, field := range fields {
		blob = binary.LittleEndian.AppendUint32(blob, field)
	}
	return append(blob, slices.Concat(rest...)...)
}

func testWindowsRsaBlob(key *rsa.PublicKey) []byte {
	exponent, modulus := big.NewInt(int64(key.E)).Bytes(), key.N.Bytes()
	return testWindowsKeyBlob([]uint32{windowsKeyRsaPublic, uint32(key.N.BitLen()), uint32(len(exponent)), uint32(len(modulus)), 0, 0}, exponent, modulus)
}

// Windows' two kinds of signature are taken, and nothing else is: another key's, another request's, another salt.
func TestVerifyWindowsPasskeyRequest(t *testing.T) {
	request := []byte("a request of Windows'")
	digest := sha256.Sum256(request)
	rsaKey, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pss := func(salt int) []byte {
		signature, err := rsa.SignPSS(cryptorand.Reader, rsaKey, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: salt})
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	rsaBlob := testWindowsRsaBlob(&rsaKey.PublicKey)
	type signed struct {
		name      string
		key       []byte
		signature []byte
	}
	good := []signed{{name: "rsa", key: rsaBlob, signature: pss(32)}}
	for _, curve := range []struct {
		curve elliptic.Curve
		magic uint32
	}{{curve: elliptic.P256(), magic: windowsKeyEcdsaP256Public}, {curve: elliptic.P384(), magic: windowsKeyEcdsaP384Public}, {curve: elliptic.P521(), magic: windowsKeyEcdsaP521Public}} {
		key, err := ecdsa.GenerateKey(curve.curve, cryptorand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		point, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		r, s, err := ecdsa.Sign(cryptorand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		size := (len(point) - 1) / 2
		good = append(good, signed{
			name: curve.curve.Params().Name, key: testWindowsKeyBlob([]uint32{curve.magic, uint32(size)}, point[1:]),
			signature: append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...),
		})
	}
	for i, test := range good {
		if err := VerifyWindowsPasskeyRequest(test.key, request, test.signature); err != nil {
			t.Errorf("%s: %v", test.name, err)
		}
		if VerifyWindowsPasskeyRequest(test.key, append(bytes.Clone(request), 0), test.signature) == nil {
			t.Errorf("%s: another request passed", test.name)
		}
		changed := bytes.Clone(test.signature)
		changed[len(changed)-1] ^= 1
		if VerifyWindowsPasskeyRequest(test.key, request, changed) == nil {
			t.Errorf("%s: a changed signature passed", test.name)
		}
		if VerifyWindowsPasskeyRequest(good[(i+1)%len(good)].key, request, test.signature) == nil {
			t.Errorf("%s: another key passed", test.name)
		}
		for _, short := range [][]byte{nil, test.key[:4], test.key[:len(test.key)-1], append(bytes.Clone(test.key), 0)} {
			if VerifyWindowsPasskeyRequest(short, request, test.signature) == nil {
				t.Errorf("%s: a key of %d bytes passed", test.name, len(short))
			}
		}
		if VerifyWindowsPasskeyRequest(test.key, nil, test.signature) == nil || VerifyWindowsPasskeyRequest(test.key, request, nil) == nil {
			t.Errorf("%s: nothing passed", test.name)
		}
	}
	if VerifyWindowsPasskeyRequest(rsaBlob, request, pss(20)) == nil {
		t.Error("another salt passed")
	}
	// lengths that a sum would wrap, a weak key, and a point off its curve
	for name, blob := range map[string][]byte{
		"long":  testWindowsKeyBlob([]uint32{windowsKeyRsaPublic, 2048, 1<<32 - 1, 1<<32 - 1, 0, 0}, make([]byte, 64)),
		"weak":  testWindowsKeyBlob([]uint32{windowsKeyRsaPublic, 1024, 3, 128, 0, 0}, []byte{1, 0, 1}, bytes.Repeat([]byte{0xff}, 128)),
		"off":   testWindowsKeyBlob([]uint32{windowsKeyEcdsaP256Public, 32}, bytes.Repeat([]byte{1}, 64)),
		"other": testWindowsKeyBlob([]uint32{0x12345678, 32}, make([]byte, 64)),
	} {
		if windowsPublicKeyOf(blob) != nil {
			t.Errorf("%s: a key was read", name)
		}
	}
}

// The bytes as Microsoft's sample writes them, but for the extensions, which Burner has none of, and the AAGUID.
func TestWindowsPasskeyAuthenticatorInfo(t *testing.T) {
	want := "a50182684649444f5f325f30684649444f5f325f310350" + strings.Repeat("00", 16) +
		"04a362726bf5627570f5627576f5098168696e7465726e616c0a81a263616c672664747970656a7075626c69632d6b6579"
	info := WindowsPasskeyAuthenticatorInfo()
	if got := hex.EncodeToString(info); got != want {
		t.Errorf("the plugin's info is\n%s, not\n%s", got, want)
	}
	if _, err := presenceCborDecodeAll(info, 4); err != nil {
		t.Errorf("the plugin's info is not canonical: %v", err)
	}
}

func TestMailPasskeySiteHoldsUrls(t *testing.T) {
	for _, test := range []struct {
		urls []string
		rpId string
		want bool
	}{
		{urls: []string{"https://shop.example.com/login"}, rpId: "example.com", want: true},
		{urls: []string{"example.com"}, rpId: "login.example.com", want: true},
		{urls: []string{"https://example.org"}, rpId: "example.com"},
		{urls: nil, rpId: "example.com"},
		{urls: []string{"https://example.com"}, rpId: "com"},
	} {
		if got := MailPasskeySiteHolds(test.urls, test.rpId); got != test.want {
			t.Errorf("a login of %v holds %s: %t", test.urls, test.rpId, got)
		}
	}
}
