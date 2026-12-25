//go:build !ios_extension && !sidecar_http

// Host keys (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): a session goes on only with a key pinned for its host, by the
// release (git_host_known.go) or by the person, who confirmed the fingerprint once. The check runs in the handshake,
// before the person's own key is used at all. A host that shows any other key is refused, and nothing here or above it
// goes on past that: the person removes the host's pin themselves, on the page, before they are asked anew.

package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

var (
	// A host showed another key than the ones pinned for it.
	ErrGitHostKeyChanged = errors.New("git: the host's key isn't the one known for it; nothing was sent")
	// A host nobody confirmed a key for: GitHostKeyUnknownError carries the key it showed.
	ErrGitHostKeyUnknown = errors.New("git: this host isn't set up yet; the person adds it in Settings, Agents, Git and sign-ins")
)

// The key a host with no pin showed, for the person to compare and confirm. The session ended with it.
type GitHostKeyUnknownError struct {
	// The host, with its port where the address names one.
	HostName string
	Pin      GitHostKeyPin
}

// Says that the host's key is unknown.
func (self *GitHostKeyUnknownError) Error() string {
	return ErrGitHostKeyUnknown.Error()
}

// Matches ErrGitHostKeyUnknown.
func (self *GitHostKeyUnknownError) Unwrap() error {
	return ErrGitHostKeyUnknown
}

// The key types a host may prove itself with, the preferred first, each with the signatures it may make: no SHA-1.
var gitHostKeyTypes = []struct {
	keyType    string
	algorithms []string
}{
	{keyType: ssh.KeyAlgoED25519, algorithms: []string{ssh.KeyAlgoED25519}},
	{keyType: ssh.KeyAlgoECDSA256, algorithms: []string{ssh.KeyAlgoECDSA256}},
	{keyType: ssh.KeyAlgoECDSA384, algorithms: []string{ssh.KeyAlgoECDSA384}},
	{keyType: ssh.KeyAlgoECDSA521, algorithms: []string{ssh.KeyAlgoECDSA521}},
	{keyType: ssh.KeyAlgoRSA, algorithms: []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}},
}

// Whether a pin is one this build can hold a host to.
func gitHostPinValid(pin GitHostKeyPin) bool {
	if !slices.Contains(gitHostKeyTypeNames(), pin.Type) {
		return false
	}
	text, found := strings.CutPrefix(pin.Fingerprint, "SHA256:")
	sum, err := base64.RawStdEncoding.Strict().DecodeString(text)
	return found && err == nil && len(sum) == sha256.Size
}

// The key types' names, the preferred first.
func gitHostKeyTypeNames() []string {
	names := make([]string, 0, len(gitHostKeyTypes))
	for _, held := range gitHostKeyTypes {
		names = append(names, held.keyType)
	}
	return names
}

// What the handshake asks of a host: the signatures of the pinned types, so a host with several keys shows one that is
// pinned; of every type where none is.
func gitHostKeyAlgorithms(pins []GitHostKeyPin) []string {
	algorithms := []string{}
	for _, held := range gitHostKeyTypes {
		if len(pins) == 0 || slices.ContainsFunc(pins, func(pin GitHostKeyPin) bool { return pin.Type == held.keyType }) {
			algorithms = append(algorithms, held.algorithms...)
		}
	}
	return algorithms
}

// The handshake's check of a host's key against pins: see the file header.
func gitHostKeyCallback(hostName string, pins []GitHostKeyPin) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		shown := GitHostKeyPin{Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}
		if len(pins) == 0 {
			return &GitHostKeyUnknownError{HostName: hostName, Pin: shown}
		}
		if !slices.Contains(pins, shown) {
			return ErrGitHostKeyChanged
		}
		return nil
	}
}

// The person's key as a session signs with it: an RSA key with SHA-2 alone.
func gitHostClientSigner(signer ssh.Signer) (ssh.Signer, error) {
	if signer.PublicKey().Type() != ssh.KeyAlgoRSA {
		return signer, nil
	}
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("%w: an RSA key that can't sign with SHA-2", ErrGitHostKeyUnusable)
	}
	return ssh.NewSignerWithAlgorithms(algorithmSigner, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
}

// A key of the person's that no session can sign with.
var ErrGitHostKeyUnusable = errors.New("git: this SSH key can't be used")
