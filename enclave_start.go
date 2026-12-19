//go:build !ios_extension && !sidecar_http

// Disjoint start authorities under QD-2076.
package sidecar

import (
	"crypto/sha256"
	"errors"
)

// The selector says what independent proof must be verified. It never
// supplies that proof or substitutes for a tool's signed decision.
const (
	EnclaveStartApproved uint32 = iota
	EnclaveStartPerson
	EnclaveStartKeeper
)

// A fresh personal or keeper start is bound to the exact bootstrap and
// authority. Kind 19 retains its existing approval effect key.
func EnclaveStartEffectKey(authority uint32, bootstrap []byte) ([sha256.Size]byte, error) {
	if (authority != EnclaveStartPerson && authority != EnclaveStartKeeper) || len(bootstrap) == 0 {
		return [sha256.Size]byte{}, errors.New("enclave start lacks distinct authority or bootstrap")
	}
	hash := EnclaveBootstrapSha256(bootstrap)
	h := sha256.New()
	h.Write([]byte("urnetwork-sidecar-v1/enclave-start\x00"))
	h.Write([]byte{byte(authority)})
	h.Write(hash[:])
	return [sha256.Size]byte(h.Sum(nil)), nil
}
