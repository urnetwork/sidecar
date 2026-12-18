// Quota errors are rendered by every transport, including the forwarding
// extension which has no storage planner or payment flow.
package sidecar

import (
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Only the hosted compute refusal carries the billing hint.
func TestEvsComputeBalanceRefusalAcrossTransports(t *testing.T) {
	balance := &protocol.EvsQuotaRefusal{LimitKey: "compute_balance"}
	payment := protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT
	for _, c := range []struct {
		refusal EvsError
		hint    bool
	}{
		{refusal: EvsError{Status: http.StatusPaymentRequired, Code: payment, Quota: balance}, hint: true},
		{refusal: EvsError{Status: http.StatusPaymentRequired, Code: payment}},
		{refusal: EvsError{Status: http.StatusPaymentRequired, Code: payment, Quota: &protocol.EvsQuotaRefusal{LimitKey: "transfer_balance"}}},
		{refusal: EvsError{Status: http.StatusPaymentRequired, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, Quota: balance}},
		{refusal: EvsError{Status: http.StatusTooManyRequests, Code: payment, Quota: balance}},
	} {
		if text := c.refusal.Error(); strings.Contains(text, "insufficient_quota") != c.hint {
			t.Errorf("unexpected billing hint for %q, limit %s", text, c.refusal.Quota.GetLimitKey())
		}
	}
}
