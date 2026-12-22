//go:build !ios_extension && !sidecar_http

// Give retries of a signed x402 payment one network-scoped budget entry.
package sidecar

import "crypto/sha256"

// The id the device and payee derive for one network's signed x402
// payment. A retry has one budget entry, whatever agent submits it.
// The broker sees no payment, wallet, or signature.
func ComputeX402TopupId(networkId Id, payment string) Id {
	hash := sha256.New()
	hash.Write([]byte("ur/compute/x402/topup/v1\x00"))
	hash.Write(networkId[:])
	hash.Write([]byte(payment))
	return Id(hash.Sum(nil)[:len(Id{})])
}
