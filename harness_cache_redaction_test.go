//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The cache miss that a redaction of sent history causes (harness_cache_redaction.go).

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
)

// A value the person confirms after it was sent leaves the turns already sent at the next call, and that call's miss is
// labeled a planned break, a redaction; the calls after it are labeled by nothing, and so is a value masked before it
// ever went (CACHE-3's Also).
func TestHarnessLabelsARedactionOfSentHistory(t *testing.T) {
	const pasted, later = "blue-harbor-4417", "green-valley-9023"
	router := newHarnessCacheTestRouter(t)
	world := newHarnessRecordTestWorld(t, router, nil)
	list := newTestRedactionList(t, nil, 71)
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	world.harness.liveCheck = check
	agent := world.agent(t, &HarnessAgentSpec{Name: "cached"})
	log := harnessCollect(t, agent)
	prompt := func(text string, call *harnessScriptedCall) string {
		t.Helper()
		router.script(call)
		harnessPromptIdle(t, agent, text)
		events := log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			if event.Type == HarnessEventUsage && event.CacheMiss() != nil {
				return event.CacheMiss().Text()
			}
		}
		return "none"
	}
	redact := func(value string) {
		t.Helper()
		if _, err := list.Redact([]byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if label := prompt("The door's word is "+pasted+".", harnessCacheTextCall("Noted.", 4000, 0)); label != "none" {
		t.Fatalf("the first call is labeled %q", label)
	}
	if label := prompt("Go on.", harnessCacheTextCall("Going on.", 4300, 4000)); label != "none" {
		t.Fatalf("the second call is labeled %q", label)
	}
	redact(pasted)
	if label := prompt("Go on again.", harnessCacheTextCall("Still going.", 4600, 2048)); label != "planned break (redaction)" {
		t.Fatalf("the call after the redaction is labeled %q", label)
	}
	if label := prompt("And again.", harnessCacheTextCall("Done.", 4900, 4600)); label != "none" {
		t.Fatalf("the call after that is labeled %q", label)
	}
	// a value confirmed before it was ever sent moves nothing the provider held, so a miss then is the provider's
	redact(later)
	if label := prompt("The next word is "+later+".", harnessCacheTextCall("Noted.", 5200, 0)); label != "provider miss" {
		t.Fatalf("the call with a value masked from its start is labeled %q", label)
	}
	requests := router.made()
	for i, request := range requests {
		held := false
		for _, message := range request.Messages {
			held = held || strings.Contains(message.Text(), pasted)
		}
		if held != (i < 2) {
			t.Fatalf("request %d holds the confirmed value: %t", i+1, held)
		}
	}
}
