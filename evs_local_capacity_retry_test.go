package sidecar

import (
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A holder's no-window local capacity reply terminates the real upload call
// without changing whether that answer proves no mutation. A hosted 429 or
// an unknown outcome still retries the exact same upload.
func TestEvsUploadLocalCapacityDoesNotStartTimedRetries(t *testing.T) {
	resource := protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED
	httpDate := time.Date(2099, time.January, 1, 12, 0, 0, 0, time.UTC).Format(http.TimeFormat)
	zeroHeader, emptyHeader := "0", ""
	for _, tc := range []struct {
		name        string
		status      int
		code        protocol.EvsRefusalCode
		limitKey    string
		retryMs     uint32
		retryHeader *string
		unknown     bool
		stop        bool
	}{
		{"local_cap", http.StatusTooManyRequests, resource, "store_cap", 0, nil, false, true},
		{"local_disk", http.StatusTooManyRequests, resource, "store_disk", 0, nil, false, true},
		{"local_cap_http_date", http.StatusTooManyRequests, resource, "store_cap", 0, &httpDate, false, false},
		{"local_disk_zero_header", http.StatusTooManyRequests, resource, "store_disk", 0, &zeroHeader, false, false},
		{"local_cap_empty_header", http.StatusTooManyRequests, resource, "store_cap", 0, &emptyHeader, false, false},
		{"hosted_rate", http.StatusTooManyRequests, resource, "evs_closure_uploads_per_s", 1500, nil, false, false},
		{"hosted_no_window", http.StatusTooManyRequests, resource, "other_quota", 0, nil, false, false},
		{"wait_without_quota", http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT, "", 0, nil, false, false},
		{"unknown_upload", http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, "", 0, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer, lb := newEvsTestWriterBehind(t)
			refusal := &protocol.EvsRefusalReply{Code: tc.code, RetryAfterMs: tc.retryMs}
			if tc.limitKey != "" {
				refusal.Quota = &protocol.EvsQuotaRefusal{LimitKey: tc.limitKey, Limit: 73, Used: 80, RetryAfterMs: tc.retryMs}
			}
			if tc.unknown {
				refusal.Outcome = protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN
			}
			raw, err := proto.Marshal(refusal)
			if err != nil {
				t.Fatal(err)
			}
			lb.answer("segment", &evsTestLbAnswer{status: tc.status, body: raw, retryAfter: tc.retryHeader})
			settings := writer.test.client.settings
			if settings.PushRetryCount < 1 || settings.ReadRetryWait <= 0 {
				t.Fatal("fixture must allow timed upload retries")
			}
			contents := evsTestContent("local capacity upload", 64*1024)
			writes, err := writer.write(t, "big.txt", contents)
			uploads, posts := lb.requestsOf("segment"), lb.requestsOf("push")
			waits := writer.test.clock.waited()
			if tc.stop {
				got, ok := EvsErrorOf(err)
				if !ok || got.Status != tc.status || got.Code != tc.code || !proto.Equal(got.Quota, refusal.Quota) ||
					got.Recorded || got.OutcomeUnknown || got.RetryAfter != 0 || !got.RefusesNothing() || writes != nil {
					t.Fatalf("expected original nonmutating local capacity error, got %+v and %v", writes, err)
				}
				if len(uploads) != 1 || len(posts) != 0 || len(waits) != 0 || len(writer.world.commits) != 0 {
					t.Fatalf("local capacity sent %d segment PUTs, %d pushes, waited %v and committed %d times",
						len(uploads), len(posts), waits, len(writer.world.commits))
				}
				return
			}

			if err != nil || writes == nil || len(uploads) != 2 || !evsTestLbSameBytes(uploads) ||
				len(posts) != 1 || len(writer.world.commits) != 1 {
				t.Fatalf("control sent %d segment PUTs and %d pushes, committed %d times: %+v, %v",
					len(uploads), len(posts), len(writer.world.commits), writes, err)
			}
			// Date, zero, and empty Retry-After values remain existing
			// fallback retries. This does not add HTTP-date scheduling.
			wantWait := settings.ReadRetryWait
			if tc.retryMs != 0 {
				wantWait = time.Duration(tc.retryMs) * time.Millisecond
			}
			if len(waits) != 1 || waits[0] != wantWait {
				t.Fatalf("control waits %v, want [%v]", waits, wantWait)
			}
		})
	}
}
