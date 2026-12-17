// QD-1961, QD-1962. Freeze the launch's reserve before signing. The
// broker must never resolve a role or keeper default a second time.
package sidecar

import (
	"fmt"
	"math"

	"github.com/urnetwork/sidecar/protocol"
)

// Zero is absent in an older action. A new approval always names
// one of the explicit choices, including an indexer's opt-out.
const (
	enclaveReserveAbsent uint32 = 0
	enclaveReserveOn     uint32 = 1
	enclaveReserveOff    uint32 = 2
)

// Bind the verified offer's hourly price and the exact 30-day quote to
// kind 19 before sealing its detail. An invalid price leaves it unchanged.
func SetEnclaveReserveChoice(fields *protocol.EnclaveFields, choice *bool, indexer bool, keeper bool) error {
	if fields == nil || fields.GetPricePerHour() == 0 || fields.GetPricePerHour() > math.MaxInt64 {
		return fmt.Errorf("%w: missing or invalid hourly price", ErrCanonicalActionInvalid)
	}
	if !ComputeEnclaveReserveOn(choice, indexer, keeper) {
		fields.ReserveMonth, fields.ReserveNanoUsd = enclaveReserveOff, 0
		return nil
	}
	amount, err := DefaultComputeEnclaveMonthSettings().Quote(int64(fields.GetPricePerHour()))
	if err != nil {
		return fmt.Errorf("%w: invalid enclave reserve", ErrCanonicalActionInvalid)
	}
	fields.ReserveMonth, fields.ReserveNanoUsd = enclaveReserveOn, uint64(amount)
	return nil
}

// An absent choice cannot authorize a new discretionary reserve.
// A verified explicit choice must match the current price exactly.
func EnclaveReserveChoice(fields *protocol.EnclaveFields, hourNanoUsd int64) (bool, error) {
	if fields == nil || hourNanoUsd <= 0 || fields.GetPricePerHour() != uint64(hourNanoUsd) {
		return false, fmt.Errorf("%w: enclave price changed", ErrCanonicalActionInvalid)
	}
	if err := checkEnclaveReserveChoice(SidecarActionEnclaveCreate, fields); err != nil {
		return false, err
	}
	return fields.GetReserveMonth() == enclaveReserveOn, nil
}

// Accept historic bytes untouched, reject reserve values on every
// other kind and reject a changed or overflowing quote.
func checkEnclaveReserveChoice(kind SidecarActionKind, fields *protocol.EnclaveFields) error {
	switch fields.GetReserveMonth() {
	case enclaveReserveAbsent:
		if fields.GetReserveNanoUsd() == 0 {
			return nil
		}
	case enclaveReserveOff:
		if kind == SidecarActionEnclaveCreate && fields.GetReserveNanoUsd() == 0 && 0 < fields.GetPricePerHour() && fields.GetPricePerHour() <= math.MaxInt64 {
			return nil
		}
	case enclaveReserveOn:
		if kind == SidecarActionEnclaveCreate && fields.GetPricePerHour() <= math.MaxInt64 {
			amount, err := DefaultComputeEnclaveMonthSettings().Quote(int64(fields.GetPricePerHour()))
			if err == nil && fields.GetReserveNanoUsd() == uint64(amount) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: invalid enclave reserve choice or quote", ErrCanonicalActionInvalid)
}
