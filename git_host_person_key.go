//go:build !ios_extension && !sidecar_http

// A person's SSH key for outside git hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1147): one the app
// makes, or one the person already has, read once from their own file or text. What is kept is the key alone, in one
// form and with no passphrase, for the seal that keeps it (git_host_key_store.go); what is shown is its public half.
//
//	made    Ed25519, on the device
//	brought Ed25519, ECDSA on the three NIST curves, or RSA from RsaBitCount bits, in any form ssh-keygen writes. A
//	        passphrase opens it here and is not kept
//	errors  say what is wrong with the file, and never hold a part of it
//
// Pure and safe for concurrent use.

package sidecar

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

var (
	// Text or a file that holds no SSH private key.
	ErrGitHostKeyNotPrivate = errors.New("git: that isn't a private SSH key")
	// The public half alone.
	ErrGitHostKeyPublic = errors.New("git: that is the public half of a key; the private one is the file without .pub")
	// A key behind a passphrase nobody gave yet, or another one than its own.
	ErrGitHostKeyPassphrase      = errors.New("git: this key needs its passphrase")
	ErrGitHostKeyWrongPassphrase = errors.New("git: that isn't the key's passphrase")
	// A kind no host should take any more, or an RSA key too short.
	ErrGitHostKeyWeak = errors.New("git: this kind of key is too weak; make a new one")
)

// A key in the form it is kept in. Its caller clears it.
type gitHostPersonKey struct {
	// PKCS #8, the one form for every kind.
	private []byte
	public  ssh.PublicKey
}

// Makes a new key.
func newGitHostPersonKey(random io.Reader) (*gitHostPersonKey, error) {
	_, private, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, err
	}
	return gitHostPersonKeyOf(private)
}

// The key as it is kept.
func gitHostPersonKeyOf(private any) (*gitHostPersonKey, error) {
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return nil, ErrGitHostKeyUnusable
	}
	content, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, ErrGitHostKeyUnusable
	}
	return &gitHostPersonKey{private: content, public: signer.PublicKey()}, nil
}

// Reads the person's own key from the bytes of a file or of pasted text. passphrase is nil where none was given.
func readGitHostPersonKey(content []byte, passphrase []byte, settings *GitHostSettings) (*gitHostPersonKey, error) {
	if settings.KeyByteCount < len(content) {
		return nil, ErrGitHostKeyNotPrivate
	}
	private, err := ssh.ParseRawPrivateKey(content)
	if missing := (*ssh.PassphraseMissingError)(nil); errors.As(err, &missing) {
		if passphrase == nil {
			return nil, ErrGitHostKeyPassphrase
		}
		if private, err = ssh.ParseRawPrivateKeyWithPassphrase(content, passphrase); err != nil {
			return nil, ErrGitHostKeyWrongPassphrase
		}
	}
	if err != nil {
		if _, _, _, _, publicErr := ssh.ParseAuthorizedKey(content); publicErr == nil {
			return nil, ErrGitHostKeyPublic
		}
		return nil, ErrGitHostKeyNotPrivate
	}
	switch held := private.(type) {
	case *ed25519.PrivateKey:
		return gitHostPersonKeyOf(*held)
	case ed25519.PrivateKey, *ecdsa.PrivateKey:
		return gitHostPersonKeyOf(held)
	case *rsa.PrivateKey:
		if held.N.BitLen() < settings.RsaBitCount {
			return nil, ErrGitHostKeyWeak
		}
		return gitHostPersonKeyOf(held)
	}
	return nil, ErrGitHostKeyWeak
}

// Reads a kept key back to sign with.
func openGitHostPersonKey(private []byte) (ssh.Signer, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(private)
	if err != nil {
		return nil, ErrGitHostKeyUnusable
	}
	signer, err := ssh.NewSignerFromKey(parsed)
	if err != nil {
		return nil, ErrGitHostKeyUnusable
	}
	return signer, nil
}

// The public half as a host's page takes it, name behind it so that the person finds it again there: one line of plain
// text, whatever the name holds.
func gitHostPublicLine(public ssh.PublicKey, name string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
	comment := strings.Join(strings.Fields(strings.Map(func(c rune) rune {
		if c < ' ' || '~' < c {
			return ' '
		}
		return c
	}, name)), "-")
	if comment == "" {
		return line
	}
	return line + " " + comment
}
