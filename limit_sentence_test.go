package sidecar

// A refused limit in a person's words (limit_sentence.go).

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Each kind of limit in words: a plan's count, one, a size, a feature a plan lacks, a limit every plan has, a wait, a
// purchase that lifts it, and the refusals that count nothing. An unknown key is named only when it is a code.
func TestLimitSentenceNamesTheLimitItsNumberAndWhatLiftsIt(t *testing.T) {
	for _, test := range []struct {
		refusal *QuotaRefusal
		want    string
	}{
		{refusal: nil, want: ""},
		{refusal: &QuotaRefusal{Limit: 5}, want: ""},
		{refusal: &QuotaRefusal{LimitKey: "dns_entries", Limit: 5, Used: 5, Upgrade: true},
			want: "Your network has reached its plan's limit of 5 DNS records. A higher plan lifts this."},
		{refusal: &QuotaRefusal{LimitKey: "tls_endpoints", Limit: 1, Used: 1, Upgrade: true},
			want: "Your network has reached its plan's limit of 1 published address. A higher plan lifts this."},
		{refusal: &QuotaRefusal{LimitKey: "smtp_connections_per_day", Limit: 20000, Used: 20000},
			want: "Your network has reached its plan's limit of 20,000 sends a day."},
		{refusal: &QuotaRefusal{LimitKey: "smtp_bytes_per_day", Limit: 5 * 1024 * 1024, Used: 5 * 1024 * 1024, RetryAfterMs: 3_600_001},
			want: "Your network has reached its plan's limit of 5.2 MB of mail a day. Try again in 2 hours."},
		{refusal: &QuotaRefusal{LimitKey: "smtp_message_bytes"}, want: "Your network's plan doesn't include sending mail."},
		{refusal: &QuotaRefusal{LimitKey: "acl_groups", Upgrade: true},
			want: "Your network's plan doesn't include groups in access rules. A higher plan lifts this."},
		{refusal: &QuotaRefusal{LimitKey: "dns_changes_per_hour", Limit: 60, Used: 60, RetryAfterMs: 90_000},
			want: "Your network has reached the limit of 60 DNS changes an hour. Try again in 2 minutes."},
		{refusal: &QuotaRefusal{LimitKey: "evs_drop_upload_bytes_per_day", Limit: 8 * 1024 * 1024, Used: 8 * 1024 * 1024, RetryAfterMs: 3_600_000},
			want: "Your network has reached the limit of 8.3 MB of uploads that remove history a day. Try again in 1 hour."},
		// a limit every plan has is lifted by no plan, whatever a refusal says
		{refusal: &QuotaRefusal{LimitKey: "evs_subscribers_per_repo", Limit: 1000, Used: 1000, Upgrade: true},
			want: "This repo has reached the limit of 1,000 connected devices."},
		{refusal: &QuotaRefusal{LimitKey: "evs_drop_previews_per_day"}, want: "This repo can't have more removal previews now."},
		{refusal: &QuotaRefusal{LimitKey: "evs_drop_upload_bytes_per_day", Limit: 1 << 30, Used: 1 << 30, RetryAfterMs: 7_200_000},
			want: "Your network has reached the limit of 1.0 GB of uploads that remove history a day. Try again in 2 hours."},
		{refusal: &QuotaRefusal{LimitKey: "compute_balance", Limit: 9, Upgrade: true},
			want: "Your network's compute balance can't cover more storage on URnetwork's servers. Adding credit lifts this."},
		{refusal: &QuotaRefusal{LimitKey: "team", Upgrade: true}, want: "This needs the Team plan."},
		{refusal: &QuotaRefusal{LimitKey: "team_seats", Limit: 3, Used: 3, Upgrade: true},
			want: "Your team is using all of its 3 paid seats. An Owner or a Billing admin can add a seat at ur.io."},
		{refusal: &QuotaRefusal{LimitKey: "team_seats", Upgrade: true},
			want: "Your team can't have more paid seats now. An Owner or a Billing admin can add a seat at ur.io."},
		{refusal: &QuotaRefusal{LimitKey: QuotaLimitKeyStoreCap, Limit: 10}, want: "The device that keeps your network's storage has reached the cap set on it."},
		{refusal: &QuotaRefusal{LimitKey: "api", RetryAfterMs: 1}, want: "Your network has reached a limit (api). Try again in 1 second."},
		{refusal: &QuotaRefusal{LimitKey: "Bearer eyJ.a.b"}, want: "Your network has reached a limit."},
	} {
		if got := LimitSentence(test.refusal); got != test.want {
			t.Errorf("%+v reads %q, want %q", test.refusal, got, test.want)
		}
	}
	if !LimitKeyKnown("dns_entries") || LimitKeyKnown("api") {
		t.Error("the known keys are not the table's")
	}
}

// A wait is said in the largest unit it fills once it is rounded up, so none reads 60 seconds or 60 minutes: what is
// left of an hour's window as its limit is reached is a little less than the hour.
func TestLimitWaitIsSaidInItsLargestUnit(t *testing.T) {
	for _, test := range []struct {
		wait time.Duration
		want string
	}{
		{wait: time.Millisecond, want: "1 second"},
		{wait: 59 * time.Second, want: "59 seconds"},
		{wait: 59*time.Second + time.Millisecond, want: "1 minute"},
		{wait: time.Minute, want: "1 minute"},
		{wait: time.Minute + time.Millisecond, want: "2 minutes"},
		{wait: 59 * time.Minute, want: "59 minutes"},
		{wait: 59*time.Minute + time.Millisecond, want: "1 hour"},
		{wait: time.Hour - time.Millisecond, want: "1 hour"},
		{wait: time.Hour, want: "1 hour"},
		{wait: time.Hour + time.Millisecond, want: "2 hours"},
	} {
		if got := limitWaitWords(test.wait); got != test.want {
			t.Errorf("a wait of %s reads %q, want %q", test.wait, got, test.want)
		}
	}
}

// No key's words leave a gap, a double space or an unfinished sentence, at any count.
func TestLimitSentencesAreWhole(t *testing.T) {
	for limitKey := range limitKeyWords {
		for _, limit := range []int64{0, 1, 2, 5 * 1024 * 1024 * 1024} {
			sentence := LimitSentence(&QuotaRefusal{LimitKey: limitKey, Limit: limit, Used: limit, RetryAfterMs: 1000})
			// a key of one word, storage or data, is also the plain word for what it limits
			named := strings.Contains(limitKey, "_") && strings.Contains(sentence, limitKey)
			if !strings.HasSuffix(sentence, "Try again in 1 second.") || strings.Contains(sentence, "  ") || named {
				t.Errorf("%s at %d reads %q", limitKey, limit, sentence)
			}
		}
	}
}

// DNS, evs and the config log each refuse in the table's words, with the status and code they had. api's refusal is the
// sentence that ur prints as it is (QuotaRefusalTextOf).
func TestEveryDoorNamesTheLimitInTheSameWords(t *testing.T) {
	refusal := &QuotaRefusal{LimitKey: "dns_entries", Limit: 5, Used: 5, Upgrade: true}
	sentence := LimitSentence(refusal)
	for _, test := range []struct {
		err  error
		want string
	}{
		{err: NewDnsQuotaError(refusal), want: "402 " + DnsApiCodeQuota + ": " + sentence},
		{err: ParseDnsApiError(http.StatusPaymentRequired, []byte(`{"limit_key":"dns_entries","limit":5,"used":5,"upgrade":true}`), time.Duration(0)),
			want: "402 " + DnsApiCodeQuota + ": " + sentence},
		{err: &SidecarApiError{Route: "GET /x", Status: 402, QuotaRefusal: refusal}, want: "DNS entries: 5 of 5. Remove one you don’t need, or change to a bigger plan."},
		{err: &SidecarApiError{Route: "GET /x", Status: 403, Code: "scope"}, want: "sidecar api GET /x refused: 403 scope"},
		{err: &EvsError{Status: 403, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT,
			Quota: &protocol.EvsQuotaRefusal{LimitKey: "storage", Upgrade: true}},
			want: "evs refused: 403 EVS_REFUSAL_QUOTA_LIMIT: Your network can't add to its storage on URnetwork's servers."},
	} {
		if got := test.err.Error(); got != test.want {
			t.Errorf("a refusal reads %q, want %q", got, test.want)
		}
	}
}
