package sidecar

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// Every key a refusal can carry has its own words, and what helps as the list says; one this build does not know reads
// as one of the network's limits, and no sentence shows a key.
func TestEveryLimitHasItsWords(t *testing.T) {
	now := time.Date(2026, time.December, 27, 12, 0, 0, 0, time.UTC)
	placeholder := regexp.MustCompile(`\{[a-z]+\}`)
	keys := append([]QuotaRefusalKey{{Key: "a_limit_of_later", Help: QuotaRefusalHelpFree}, {Key: "", Help: QuotaRefusalHelpFree}}, QuotaRefusalKeys...)
	for _, key := range keys {
		if _, ok := quotaTextRows()[key.Key]; !ok && key.Key != "a_limit_of_later" && key.Key != "" {
			t.Errorf("%s has no words", key.Key)
		}
		for _, upgrade := range []bool{false, true} {
			for _, retryAfterMs := range []uint32{0, 90 * 60 * 1000} {
				refusal := &QuotaRefusal{LimitKey: key.Key, Limit: 2000, Used: 2000, Upgrade: upgrade, RetryAfterMs: retryAfterMs}
				text := QuotaRefusalTextOf(refusal, now)
				words := text.English(time.UTC)
				if text.Fact.Key == "" || !strings.HasSuffix(words, ".") || placeholder.MatchString(words) || strings.Contains(words, "_") {
					t.Errorf("%q reads %q", key.Key, words)
				}
				if text.Help.Key == "" && text.Offer.Key == "" && key.Help != QuotaRefusalHelpPlan && key.Help != QuotaRefusalHelpPay {
					t.Errorf("%q says nothing that helps", key.Key)
				}
				// a plan is named where it helps alone
				if !upgrade && !text.OfferIsCredit && (text.Offer.Key != "" || strings.Contains(words, "bigger plan")) {
					t.Errorf("%q names a plan that doesn't help: %q", key.Key, words)
				}
				if strings.Contains(text.Help.English, "{time}") != (text.UntilMs != 0) {
					t.Errorf("%q: %q until %d", key.Key, text.Help.English, text.UntilMs)
				}
				if key.Help == QuotaRefusalHelpWait && retryAfterMs != 0 && !strings.Contains(words, "27 December 13:30") {
					t.Errorf("%q doesn't say when: %q", key.Key, words)
				}
			}
		}
		if key.FirstDays {
			// a new network's lower limit says why and until when, and names no plan whatever the refusal says
			text := QuotaRefusalTextOf(&QuotaRefusal{LimitKey: key.Key, Limit: 1, Used: 1, Upgrade: true, UntilMs: now.Add(72 * time.Hour).UnixMilli()}, now)
			if words := text.English(time.UTC); !strings.Contains(words, "1 of 1") || !strings.Contains(words, "is new") || !strings.Contains(words, "30 December 2026") || text.Offer.Key != "" {
				t.Errorf("%s in the first days reads %q", key.Key, words)
			}
			if words := QuotaRefusalTextOf(&QuotaRefusal{LimitKey: key.Key, Limit: 1, Used: 1, UntilMs: now.UnixMilli()}, now).English(time.UTC); strings.Contains(words, "is new") {
				t.Errorf("%s after the first days reads %q", key.Key, words)
			}
		}
	}
	for refusal, want := range map[QuotaRefusal]string{
		{LimitKey: QuotaLimitKeyConcurrentClients, Limit: 4, Used: 4, Upgrade: true}: "Devices connected: 4 of 4. Disconnect URnetwork on another device, or change to a bigger plan.",
		{LimitKey: QuotaLimitKeyConcurrentClients, Limit: 2000, Used: 2000}:          "Devices connected: 2,000 of 2,000. Disconnect URnetwork on another device, then try again.",
		{LimitKey: "storage", Limit: 10e9, Used: 9_960_000_000}:                      "Storage used: 10 GB of 10 GB. Delete files or mail you don’t need, then try again.",
		{LimitKey: "smtp_message_bytes", Limit: 5 << 20, Used: 8_100_000}:            "Size of this email: 8.1 MB, at most 5.2 MB. Make it smaller, or send it to fewer people.",
		{LimitKey: "compute_balance"}:                                                "Your compute credit doesn’t cover this. Add credit, then try again.",
	} {
		if words := QuotaRefusalTextOf(&refusal, now).English(time.UTC); words != want {
			t.Errorf("%s reads %q, want %q", refusal.LimitKey, words, want)
		}
	}
	// ur prints the errors as they are
	for _, err := range []error{
		&SidecarApiError{Route: "POST /network/enroll", Status: 402, QuotaRefusal: &QuotaRefusal{LimitKey: QuotaLimitKeyConcurrentClients, Limit: 4, Used: 4, Upgrade: true}},
		(&sidecarApiResultError{ClientLimitExceeded: true, LimitKey: QuotaLimitKeyConcurrentClients, Limit: 2000, Used: 2000}).apiError("POST /network/auth-client"),
	} {
		if words := err.Error(); strings.Contains(words, "_") || strings.Contains(words, "402") || !strings.HasPrefix(words, "Devices ") {
			t.Errorf("ur says %q", words)
		}
	}
}
