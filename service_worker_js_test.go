//go:build js && sidecar_page && !sidecar_http && !ios_extension

// The enrolled page reads mail and asks for search disclosure on the
// normal in-process tool path. The test harness records any browser fetch.
package sidecar

import (
	"context"
	"strings"
	"testing"
)

// The page uses the sealed store of the enrolled memory device.
func newMailClientFixtureStore(t *testing.T) SidecarStore {
	instance, _, _ := enrolledInstance(t)
	return storeOf(t, instance, testNetworkId, mailComponentName)
}

// This fixture supports reading the mailbox. It never serves SMTP.
func (self *mailClientTestApi) Limits(ctx context.Context) (*QuotaLimits, error) {
	return &QuotaLimits{Tier: "pro", Limits: map[string]int64{}, Enforced: true}, nil
}

// An outside note reaches the page only after a durable taint. A read
// leaves the message unread, just as it does on a native device.
func TestMailToolsOnPageLeg(t *testing.T) {
	fetches := WorkerFetchCallsForTest(t)
	mailbox := newTestHarnessMail(t, nil)
	mailbox.deposit(testMailIngestMessage("Page mail", "Mail in a synthetic inbox."))
	run := newTestHarnessMailRun()
	unread := []byte(`{"unread":true}`)
	list := func() *harnessMailListOut {
		t.Helper()
		result := mustHarnessMail(t)(mailbox.tools.List(t.Context(), run.env, unread))
		out := testHarnessMailListed(t, result)
		if len(out.Messages) != 1 || out.Messages[0].Seen || out.Messages[0].Subject != "Page mail" || result.Trust != HarnessToolUntrusted {
			t.Fatal("mailbox omitted its untrusted note or changed the flag")
		}
		return out
	}
	run.failing = true
	if result, err := mailbox.tools.List(t.Context(), run.env, unread); err == nil || result != nil {
		t.Fatal("mail reached the tool before taint")
	}
	run.failing = false
	id := list().Messages[0].Id
	answer := mustHarnessMail(t)(mailbox.tools.Read(t.Context(), run.env, []byte(`{"id":"`+id+`"}`)))
	body := testHarnessMailRead(t, answer)
	if !strings.Contains(body.Text, "Mail in a synthetic inbox.") || answer.Trust != HarnessToolUntrusted || run.taints < 1 || list().Messages[0].Id != id || fetches.Length() != 0 {
		t.Fatal("missing mail, trust proof or read isolation")
	}
}

// Run the production Harness tool with the external fixture's paid client.
// The first disclosure is declined and must not reach the gateway.
func SearchOnPageForTest(t *testing.T, client *WebSearchClient, requests func() int) {
	t.Helper()
	world := newTestWebSearchToolWorld(t)
	world.tool.searcher = client
	world.disclosures.acknowledged = 0
	world.attached = true
	world.answer = func(request *HarnessUiRequest) (*HarnessUiResponse, error) {
		return nil, harnessDisclosureRequired(request, InferDisclosureReasonDeclined, "declined")
	}
	_, err := world.execute(testWebSearchToolArgs)
	if InferErrorCodeOf(err) != InferErrorDisclosureRequired || requests() != 0 || world.run.Tainted() {
		t.Fatal("a declined disclosure reached a paid search", err)
	}
	world.answer = func(request *HarnessUiRequest) (*HarnessUiResponse, error) {
		if request.Method != HarnessUiDisclosure || request.DisclosureId != "search:parallel" || request.DisclosureVersion != 1 || requests() != 0 {
			t.Fatal("wrong disclosure or premature dispatch")
		}
		world.disclosures.ack(request.DisclosureVersion)
		return &HarnessUiResponse{Id: request.Id, Acknowledged: true}, nil
	}
	result, err := world.execute(testWebSearchToolArgs)
	if err != nil || result == nil || !world.run.Tainted() || len(world.asked) != 2 || len(world.runUrls.added) != 1 || len(world.runUrls.added[0]) != 3 {
		t.Fatal("acknowledged search did not reach its run", err)
	}
}
