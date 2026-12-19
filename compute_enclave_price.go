//go:build !ios_extension && !sidecar_http

package sidecar

// An enclave's approved price in USD, with every significant fractional
// digit. Rounding an hourly rate to cents can change the apparent cost of
// a month. Use the exact same formatter as the signed approval.
func EnclavePriceText(nanoUsd uint64) string {
	return approvalComputeUsd(nanoUsd)
}
