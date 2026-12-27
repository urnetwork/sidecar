//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"slices"
	"testing"
	"time"
)

// Google's bundle in both of its forms gives the same certificates in the same order, and one that is neither is refused.
func TestAttestGceCertificatesPemAndDer(t *testing.T) {
	ders := [][]byte{}
	for _, name := range []string{"root", "intermediate"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ders = append(ders, newTestGcePki(t, name, key, nil, true, 24*time.Hour).certificate.Raw)
	}
	encoded := func(blockType string, headers map[string]string) []byte {
		out := []byte{}
		for _, der := range ders {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: blockType, Headers: headers, Bytes: der})...)
		}
		return out
	}
	whole := encoded("CERTIFICATE", nil)
	for label, bundle := range map[string][]byte{
		"pem": whole, "pem with blank lines": bytes.ReplaceAll(whole, []byte("-----BEGIN"), []byte("\n\n-----BEGIN")),
		"pem without its last line's end": bytes.TrimSpace(whole), "der": slices.Concat(ders...),
	} {
		certificates, err := attestGceParseCertificates(bundle)
		if err != nil || len(certificates) != len(ders) {
			t.Fatalf("%s: %d certificates, %v", label, len(certificates), err)
		}
		for i, certificate := range certificates {
			if !bytes.Equal(certificate.Raw, ders[i]) {
				t.Fatalf("%s: certificate %d is another", label, i)
			}
		}
	}
	if certificates, err := attestGceParseCertificates(nil); err != nil || len(certificates) != 0 {
		t.Fatalf("an empty bundle: %d certificates, %v", len(certificates), err)
	}
	for label, bundle := range map[string][]byte{
		"another block":          encoded("PUBLIC KEY", nil),
		"a block with headers":   encoded("CERTIFICATE", map[string]string{"Name": "root"}),
		"text before":            append([]byte("root\n"), whole...),
		"text between":           bytes.Replace(whole, []byte("-----\n-----BEGIN"), []byte("-----\nnext\n-----BEGIN"), 1),
		"text after":             append(slices.Clone(whole), "end"...),
		"a cut block":            whole[:len(whole)-40],
		"pem, then der":          append(slices.Clone(whole), ders[0]...),
		"der, then pem":          append(slices.Clone(ders[0]), whole...),
		"a begin inside a block": bytes.Replace(whole, []byte("\n"), []byte("\n-----BEGIN CERTIFICATE-----\n"), 1),
	} {
		if certificates, err := attestGceParseCertificates(bundle); err == nil {
			t.Fatalf("%s: read as %d certificates", label, len(certificates))
		}
	}
}
