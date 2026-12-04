package model

import "time"

// A provider's recorded dollars paid on a UTC day, from compute_payout.amount_nano_usd grouped by paid_time.
// The reader returns the whole day's total across every payment method, including uncredited payments.
type ComputeProviderPaymentDay struct {
	Provider    int16
	Day         time.Time
	PaidNanoUsd int64
}

// The inputs for estimating a provider's bill from balance deltas. A reader supplies this only when the two balance
// reads cover the requested UTC day and it can account for all provider credits in that interval. Credit is measured
// when it reached the provider's balance, at the amount the provider credited.
type ComputeProviderBalanceDay struct {
	OpeningNanoUsd  int64
	ClosingNanoUsd  int64
	CreditedNanoUsd int64
}
