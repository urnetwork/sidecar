package evsservice

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The wire mapping for a typed result from the holder is independent of the
// holder implementation. This runs the actual response writer, with no host.
func TestEvsQuotaRefusalReplyLocalCapacity(t *testing.T) {
	for _, tc := range []struct {
		name       string
		limitKey   string
		upgrade    bool
		retryMs    uint32
		status     int
		code       protocol.EvsRefusalCode
		retryAfter string
	}{
		{"local_cap", "store_cap", false, 0, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED, ""},
		{"local_disk", "store_disk", false, 0, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED, ""},
		{"hosted_limit", "storage", false, 0, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, ""},
		{"hosted_payment", "storage", true, 0, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT, ""},
		{"hosted_rate", "evs_closure_uploads_per_s", false, 1500, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED, "2"},
		{"message_receipt_bytes", evsReadReceiptBytesLimitKey, false, 0, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refusal := &sidecar.QuotaRefusal{LimitKey: tc.limitKey, Limit: 73, Used: 80, RetryAfterMs: tc.retryMs, Upgrade: tc.upgrade}
			recorder := httptest.NewRecorder()
			request := &EvsRequest{Writer: recorder}
			request.Refuse(evsQuotaRefusalReply(refusal))
			requireRefusal(t, recorder, tc.status, tc.code)
			got := refusalOf(t, recorder)
			want := &protocol.EvsRefusalReply{
				Code:         tc.code,
				RetryAfterMs: tc.retryMs,
				Quota: &protocol.EvsQuotaRefusal{
					LimitKey: tc.limitKey, Limit: 73, Used: 80, RetryAfterMs: tc.retryMs, Upgrade: tc.upgrade,
				},
			}
			if !proto.Equal(got, want) {
				t.Fatalf("refusal = %v, want %v", got, want)
			}
			header := recorder.Result().Header
			if got := header.Get("Retry-After"); got != tc.retryAfter || header.Values("Retry-After") != nil && tc.retryAfter == "" {
				t.Fatalf("Retry-After = %q, want %q", header.Values("Retry-After"), tc.retryAfter)
			}
		})
	}
}

// The existing upload fixture supplies the typed quota result, not an Island
// holder. The real route must answer before writing a segment.
func TestUploadSegmentLocalCapacityQuotaReply(t *testing.T) {
	for _, limitKey := range []string{"store_cap", "store_disk"} {
		t.Run(limitKey, func(t *testing.T) {
			fixture := newUploadFixture(t)
			first := testSegment(fixture.repoId, 4096, 1)
			firstId := sha256.Sum256(first)
			fixture.receipt(fixture.upload(fixture.writer, "rw", first, firstId, false))
			refusal := &sidecar.QuotaRefusal{LimitKey: limitKey, Limit: int64(len(first)), Used: int64(len(first))}
			fixture.host.Quota.SetStorageRefusal(fixture.networkId, refusal)
			fixture.gate.refresh(fixture.ctx)

			add := testSegment(fixture.repoId, 4096, 2)
			addId := sha256.Sum256(add)
			recorder := fixture.upload(fixture.writer, "rw", add, addId, false)
			requireRefusal(t, recorder, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED)
			reply := refusalOf(t, recorder)
			want := &protocol.EvsQuotaRefusal{LimitKey: limitKey, Limit: refusal.Limit, Used: refusal.Used}
			if !proto.Equal(reply.GetQuota(), want) || reply.GetRetryAfterMs() != 0 || recorder.Result().Header.Values("Retry-After") != nil || reply.GetRecorded() {
				t.Fatalf("unexpected local capacity upload refusal: %v headers %v", reply, recorder.Result().Header)
			}
			if fixture.object("seg-1", SegmentKey(fixture.repoId, addId)) != nil {
				t.Fatal("the refused upload wrote a segment")
			}
			if !bytes.Equal(fixture.object("seg-1", SegmentKey(fixture.repoId, firstId)), first) {
				t.Fatal("the accepted fixture segment changed")
			}
		})
	}
}
