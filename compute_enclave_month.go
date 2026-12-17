// A quoted enclave reserve (§48.13) uses the provider's verified hourly
// rate and the same duration as the ledger's normal month.
package sidecar

import (
	"errors"
	"math"
	"time"
)

// A reserve is a rolling period, independent of a calendar month and of
// storage's GB-month.
type ComputeEnclaveMonthSettings struct {
	ReserveTime time.Duration
}

// The duration approved on an ordinary create or start.
func DefaultComputeEnclaveMonthSettings() *ComputeEnclaveMonthSettings {
	return &ComputeEnclaveMonthSettings{ReserveTime: 30 * 24 * time.Hour}
}

// A person can override either default. A keeper or indexer would
// otherwise reserve its month. A task would pay as it goes.
func ComputeEnclaveReserveOn(choice *bool, indexer bool, keeper bool) bool {
	if choice != nil {
		return *choice
	}
	return indexer || keeper
}

// A quote cannot omit the rate, round a fractional hour down or wrap
// into a smaller reserve.
func (self *ComputeEnclaveMonthSettings) Quote(hourNanoUsd int64) (int64, error) {
	hours := int64(self.ReserveTime / time.Hour)
	if hourNanoUsd <= 0 || hours <= 0 || self.ReserveTime%time.Hour != 0 || hourNanoUsd > math.MaxInt64/hours {
		return 0, errors.New("missing or invalid enclave month price")
	}
	return hourNanoUsd * hours, nil
}
