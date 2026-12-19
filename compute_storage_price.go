//go:build !ios_extension && !sidecar_http

// The hosted storage rate (§48.11) is shared by the ledger and devices.
// A forecast changes no account. The hourly sample sets the real target.
package sidecar

import (
	"math"
	"math/big"
	"time"
)

// Decimal GB and a 730 hour billing month. The reserve covers retention.
type ComputeStoragePrice struct {
	GbMonthNanoUsd       int64
	GbByteCount          int64
	MonthTime            time.Duration
	RetentionTime        time.Duration
	EstimateAboveNanoUsd int64
}

// The hosted price displayed before the first upload of added bytes.
func DefaultComputeStoragePrice() ComputeStoragePrice {
	return ComputeStoragePrice{
		GbMonthNanoUsd:       50_000_000,
		GbByteCount:          1_000_000_000,
		MonthTime:            730 * time.Hour,
		RetentionTime:        30 * 24 * time.Hour,
		EstimateAboveNanoUsd: 1_000_000_000,
	}
}

// Round up once, to the nano-USD. Saturate an amount no balance can fund.
func (self ComputeStoragePrice) NanoUsd(byteCount int64, held time.Duration) int64 {
	if byteCount <= 0 || held <= 0 || self.GbMonthNanoUsd <= 0 || self.GbByteCount <= 0 || self.MonthTime <= 0 {
		return 0
	}
	numerator := new(big.Int).Mul(big.NewInt(byteCount), big.NewInt(self.GbMonthNanoUsd))
	numerator.Mul(numerator, big.NewInt(int64(held)))
	denominator := new(big.Int).Mul(big.NewInt(self.GbByteCount), big.NewInt(int64(self.MonthTime)))
	quotient, remainder := new(big.Int).QuoRem(numerator, denominator, new(big.Int))
	if remainder.Sign() != 0 {
		quotient.Add(quotient, big.NewInt(1))
	}
	if !quotient.IsInt64() {
		return math.MaxInt64
	}
	return quotient.Int64()
}

// A device estimate exposes the size and the two prices alone.
type ComputeStorageEstimate struct {
	ByteCount        int64 `json:"byte_count"`
	RetentionNanoUsd int64 `json:"retention_nano_usd"`
	MonthNanoUsd     int64 `json:"month_nano_usd"`
}

// Show a price only above the reserve threshold. No estimate for a
// removal, a kept locator or a write in a local island.
func (self ComputeStoragePrice) Estimate(addedBytes int64) *ComputeStorageEstimate {
	reserve := self.NanoUsd(addedBytes, self.RetentionTime)
	if reserve <= self.EstimateAboveNanoUsd {
		return nil
	}
	return &ComputeStorageEstimate{ByteCount: addedBytes, RetentionNanoUsd: reserve, MonthNanoUsd: self.NanoUsd(addedBytes, self.MonthTime)}
}
