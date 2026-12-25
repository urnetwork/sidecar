//go:build !ios_extension && !sidecar_http

// The kept charge mismatches as a surface reads them (DESIGN-COMPUTE §6.7): `ur status` over status.infer
// (infer_charge_daemon.go), and the apps' compute view through the sdk's Compute().ChargeMismatches(), in process or over
// compute.mismatches (compute_daemon.go). Ids, a model's name and counts only (I-13).

package sidecar

import "time"

// One usage's counts as a line shows them.
type InferChargeUsageView struct {
	InputTokens  uint64 `json:"input_tokens"`
	CachedTokens uint64 `json:"cached_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
}

// One charge_mismatch as a surface reads it.
type InferChargeMismatchView struct {
	RequestId Id                   `json:"request_id"`
	Name      string               `json:"name"`
	Provider  string               `json:"provider"`
	Charged   InferChargeUsageView `json:"charged"`
	Device    InferChargeUsageView `json:"device"`
	// For a web search charge, which counts no tokens: the searches charged with none in the member's records.
	ChargedSearches uint64    `json:"charged_searches,omitempty"`
	At              time.Time `json:"at"`
	Disputed        bool      `json:"disputed,omitempty"`
	DisputeError    string    `json:"dispute_error,omitempty"`
}

// One network's kept mismatches, newest first; an empty list where every charge agreed with this device's count.
type InferChargeMismatchesView struct {
	Mismatches []*InferChargeMismatchView `json:"mismatches"`
}

// The kept disagreements as the apps read them.
func inferChargeMismatchViews(kept []*InferChargeMismatch) []*InferChargeMismatchView {
	usage := func(usage InferUsage) InferChargeUsageView {
		return InferChargeUsageView{InputTokens: usage.InputTokens, CachedTokens: usage.CachedTokens, OutputTokens: usage.OutputTokens}
	}
	views := make([]*InferChargeMismatchView, 0, len(kept))
	for _, mismatch := range kept {
		views = append(views, &InferChargeMismatchView{
			RequestId:       mismatch.RequestId,
			Name:            mismatch.Name,
			Provider:        mismatch.Provider,
			Charged:         usage(mismatch.Charged),
			Device:          usage(mismatch.Device),
			ChargedSearches: mismatch.ChargedSearches,
			At:              mismatch.At,
			Disputed:        mismatch.Disputed,
			DisputeError:    mismatch.DisputeError,
		})
	}
	return views
}

// The charge mismatches this Sidecar kept, as its app shows them. See InferChargeMismatches.
func (self *Sidecar) InferChargeMismatchesView() (*InferChargeMismatchesView, error) {
	kept, err := self.InferChargeMismatches()
	if err != nil {
		return nil, err
	}
	return &InferChargeMismatchesView{Mismatches: inferChargeMismatchViews(kept)}, nil
}
