//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Each kind of key a person may have, in the forms ssh-keygen writes, with a passphrase or without, opens a repository
// at a host once it is kept and read back.
func TestGitHostPersonKeyForms(t *testing.T) {
	settings := DefaultGitHostSettings()
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]any{"ed25519": edwards}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		if keys[curve.Params().Name], err = ecdsa.GenerateKey(curve, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	if keys["rsa"], err = rsa.GenerateKey(rand.Reader, 3072); err != nil {
		t.Fatal(err)
	}
	world := newTestGitHostWorld(t, "acme/app.git")
	for name, private := range keys {
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := ssh.MarshalPrivateKey(private, "theirs")
		if err != nil {
			t.Fatal(err)
		}
		locked, err := ssh.MarshalPrivateKeyWithPassphrase(private, "theirs", []byte("open"))
		if err != nil {
			t.Fatal(err)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		for form, given := range map[string]struct {
			content    []byte
			passphrase []byte
		}{
			"openssh":           {content: pem.EncodeToMemory(plain), passphrase: nil},
			"with a passphrase": {content: pem.EncodeToMemory(locked), passphrase: []byte("open")},
			"pkcs 8":            {content: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), passphrase: nil},
			"pasted":            {content: append([]byte("\n"), pem.EncodeToMemory(plain)...), passphrase: nil},
		} {
			key, err := readGitHostPersonKey(given.content, given.passphrase, settings)
			if err != nil {
				t.Errorf("%s, %s: %v", name, form, err)
				continue
			}
			opened, err := openGitHostPersonKey(key.private)
			if err != nil {
				t.Errorf("%s, %s: %v", name, form, err)
				continue
			}
			if !bytes.Equal(key.public.Marshal(), signer.PublicKey().Marshal()) || !bytes.Equal(opened.PublicKey().Marshal(), signer.PublicKey().Marshal()) {
				t.Errorf("%s, %s: another key", name, form)
			}
			world.authority.signer = opened
			world.server.allow(opened.PublicKey(), "acme/app.git")
			session, err := world.open("git@code.example:acme/app.git")
			if err != nil {
				t.Errorf("%s, %s: %v", name, form, err)
				continue
			}
			session.Close()
		}
		for passphrase, want := range map[string]error{"": ErrGitHostKeyPassphrase, "wrong": ErrGitHostKeyWrongPassphrase} {
			given := []byte(passphrase)
			if passphrase == "" {
				given = nil
			}
			if _, err := readGitHostPersonKey(pem.EncodeToMemory(locked), given, settings); err != want {
				t.Errorf("%s behind another passphrase: %v", name, err)
			}
		}
	}
}

// What is no key of these says so, and shows nothing of what was given.
func TestGitHostPersonKeyRefusals(t *testing.T) {
	settings := DefaultGitHostSettings()
	short, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	weak := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(short)})
	made, err := newGitHostPersonKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range []struct {
		name    string
		content []byte
		want    error
	}{
		{name: "nothing", content: nil, want: ErrGitHostKeyNotPrivate},
		{name: "other text", content: []byte("a letter to a friend"), want: ErrGitHostKeyNotPrivate},
		{name: "a cut key", content: weak[:len(weak)/2], want: ErrGitHostKeyNotPrivate},
		{name: "the public half", content: []byte(gitHostPublicLine(made.public, "phone")), want: ErrGitHostKeyPublic},
		{name: "a short RSA key", content: weak, want: ErrGitHostKeyWeak},
		{name: "a file too long", content: append(bytes.Repeat([]byte("\n"), settings.KeyByteCount), weak...), want: ErrGitHostKeyNotPrivate},
	} {
		if _, err := readGitHostPersonKey(vector.content, nil, settings); !errors.Is(err, vector.want) || err.Error() != vector.want.Error() {
			t.Errorf("%s: %v", vector.name, err)
		}
	}
	if _, err := openGitHostPersonKey([]byte("kept badly")); err != ErrGitHostKeyUnusable {
		t.Errorf("%v", err)
	}
}

// The public half is one line for a host's page, whatever a device is called.
func TestGitHostPublicLine(t *testing.T) {
	made, err := newGitHostPersonKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"": "", "URnetwork": " URnetwork", "Ada's  phone\nssh-ed25519 AAAA": " Ada's-phone-ssh-ed25519-AAAA", "\u202e\u00e9": ""} {
		line := gitHostPublicLine(made.public, name)
		public, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || !bytes.Equal(public.Marshal(), made.public.Marshal()) || len(rest) != 0 || strings.TrimSpace(want) != comment || !strings.HasSuffix(line, want) {
			t.Errorf("%q: %q, %v", name, line, err)
		}
	}
}
