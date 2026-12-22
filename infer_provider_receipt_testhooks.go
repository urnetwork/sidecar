//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The device half of computeservice's provider_receipt_testhooks.go: engy's requests, streams and receipts under
// another provider's slug, so a test's model has a second seller whose calls settle (DESIGN-COMPUTE §34.9). SayGM's own
// half refuses every receipt until SayGM signs one (G-PROV-saygm). Only the sidecar_testhooks build has it (§22.4).

package sidecar

import "errors"

// See the file header.
type inferReceiptHalfForTest struct {
	InferProviderHalf
	provider string
}

var _ InferProviderHalf = (*inferReceiptHalfForTest)(nil)

// Engy's half under provider's slug, for EnrolledDirectInferTestArgs.Halves.
func NewInferReceiptHalfForTest(provider string, settings *InferSettings) (InferProviderHalf, error) {
	if provider == "" || provider == inferEngyProvider {
		return nil, errors.New("a test's receipt half: another provider's slug")
	}
	if settings == nil {
		settings = DefaultInferSettings()
	}
	engy, err := inferProviderHalfFor(inferEngyProvider, settings)
	if err != nil {
		return nil, err
	}
	return &inferReceiptHalfForTest{InferProviderHalf: engy, provider: provider}, nil
}

// The slug it stands under.
func (self *inferReceiptHalfForTest) Provider() string {
	return self.provider
}
