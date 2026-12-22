package sidecartest

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

// The channel shows each message Slack took, once, and each other answer is the one Slack documents.
func TestFakeSlackAnswersAsAWebhook(t *testing.T) {
	clock := NewFakeClock(DefaultClockStart())
	slack, err := NewFakeSlack(clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer slack.Close()
	post := func(target string, body string) (int, string) {
		status, answer, err := testOutsidePost(t.Context(), http.DefaultClient, target, body)
		if err != nil {
			t.Fatal(err)
		}
		return status, answer
	}
	check := func(what string, target string, body string, status int, word string) {
		t.Helper()
		if gotStatus, gotWord := post(target, body); gotStatus != status || gotWord != word {
			t.Errorf("%s answered %d %q, want %d %q", what, gotStatus, gotWord, status, word)
		}
	}
	webhook := slack.WebhookUrl()
	limit := slack.RateLimit(1, 2*time.Second)
	check("a limited post", webhook, `{"text":"limited"}`, http.StatusTooManyRequests, "rate_limited")
	check("a message", webhook, `{"text":"WARN inference-overrun at inference/saygm","unfurl_links":false}`, http.StatusOK, "ok")
	check("no text", webhook, `{}`, http.StatusBadRequest, "no_text")
	check("no JSON", webhook, `text`, http.StatusBadRequest, "invalid_payload")
	check("another secret", "http://"+slack.Party().PlainAddress()+"/services/T/B/guess", `{"text":"x"}`, http.StatusNotFound, "no_service")
	slack.SetArchived(true)
	check("an archived channel", webhook, `{"text":"x"}`, http.StatusGone, "channel_is_archived")
	slack.SetArchived(false)
	slack.SetRevoked(true)
	check("a revoked webhook", webhook, `{"text":"x"}`, http.StatusNotFound, "no_service")
	slack.SetRevoked(false)

	if messages := slack.Messages(); len(messages) != 1 || messages[0].CallIndex != 2 || limit.ActedCount() != 1 {
		t.Fatalf("the channel holds %d messages", len(messages))
	}
	if message, err := slack.AwaitMessage(t.Context(), "WARN", "inference/saygm"); err != nil || !message.Time.Equal(clock.Now()) {
		t.Fatalf("%+v, %v", message, err)
	}
	if len(slack.Matching("WARN", "PAGE")) != 0 {
		t.Error("a message matched a word it does not hold")
	}
	if err := slack.CheckNone("", "network-id-of-nobody"); err != nil {
		t.Error(err)
	}
	if err := slack.CheckNone("network-id-of-nobody", "saygm"); !errors.Is(err, ErrFakeSlackLeak) {
		t.Errorf("a leaked value: %v", err)
	}
}
