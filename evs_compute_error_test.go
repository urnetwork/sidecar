// Quota errors are rendered by every transport, including the forwarding
// extension which has no storage planner or payment flow.
package sidecar_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Only the hosted compute refusal carries the billing hint.
func TestEvsComputeBalanceRefusalAcrossTransports(t *testing.T) {
	balance := &protocol.EvsQuotaRefusal{LimitKey: "compute_balance"}
	payment := protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT
	for _, c := range []struct {
		refusal sidecar.EvsError
		hint    bool
	}{
		{refusal: sidecar.EvsError{Status: http.StatusPaymentRequired, Code: payment, Quota: balance}, hint: true},
		{refusal: sidecar.EvsError{Status: http.StatusPaymentRequired, Code: payment}},
		{refusal: sidecar.EvsError{Status: http.StatusPaymentRequired, Code: payment, Quota: &protocol.EvsQuotaRefusal{LimitKey: "transfer_balance"}}},
		{refusal: sidecar.EvsError{Status: http.StatusPaymentRequired, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, Quota: balance}},
		{refusal: sidecar.EvsError{Status: http.StatusTooManyRequests, Code: payment, Quota: balance}},
	} {
		if text := c.refusal.Error(); strings.Contains(text, "insufficient_quota") != c.hint {
			t.Errorf("unexpected billing hint for %q, limit %s", text, c.refusal.Quota.GetLimitKey())
		}
	}
}
