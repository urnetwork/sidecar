//go:build !ios_extension && !sidecar_http && !js

// Delivery of support's replies, on the support client's own fixture, which the page's test build leaves out with the
// rest of support_client_test.go.

package sidecar

import (
	"strings"
	"testing"
)

// A reply support writes reaches the agent that wrote, once, though two of the member's devices heard it; the agent's own
// message, which the service answers with an event as well, an item its person took back and the fix check beside the
// event that fixed the item wake nobody; and what is handed on holds none of the reply's text.
func TestSupportReplyIsNoticedInTheAgentsInboxOnce(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	world := env.world
	delivery := newTestAgentsDelivery("fix")
	watch := newTestAgentsWatch(t, env.laptop, &AgentWatchArgs{Agents: []AgentName{"fix"}, Delivery: delivery})
	reply := "Please run ur doctor."
	heard := []*testSupportWorld{}
	for _, client := range []*AgentsClient{env.laptop, env.phone} {
		support := newTestSupportWorld(t)
		// a Sidecar's agents come after its support client, so the first reads may find none
		stop := SupportNotices(func() (*AgentsClient, error) { return client, nil }, support.client, support.client.settings.NoticeQueueMaxCount)
		t.Cleanup(stop)
		at := support.clock.Now()
		support.service.addEvent(&SupportServiceEvent{Entry: "100170", Seq: 1, Type: "submitted", Status: "received", Agent: "fix", By: "customer", At: at})
		support.service.addEvent(&SupportServiceEvent{Entry: "100170", Seq: 2, Type: "deleted", Status: "received", By: "customer", At: at})
		support.service.addEvent(&SupportServiceEvent{Entry: "100171", Seq: 1, Type: "submitted", Status: "received", Agent: "fix", By: "customer", At: at})
		support.service.addEvent(&SupportServiceEvent{Entry: "100171", Seq: 2, Type: "note", Note: reply, By: "support", At: at})
		support.service.addEvent(&SupportServiceEvent{Entry: "100171", Seq: 3, Type: "fixed_in", Status: "fixed", FixedIn: "1.2.4", By: "support", At: at})
		heard = append(heard, support)
	}
	for _, support := range heard {
		support.pass()
	}
	delivered := []*AgentDelivery{}
	for len(delivered) < 2 {
		watch.pass(t)
		delivered = append(delivered, delivery.drain()...)
	}
	// a device's notices go in the order its events came, so one of the item the person took back would be here by now
	if len(delivered) != 2 {
		t.Fatalf("%d deliveries of two notices: %+v", len(delivered), delivered[0].Message.Message.Support)
	}
	for i, want := range []AgentMessageSupport{
		{Product: SupportProductUrnetwork, Entry: "100171", Seq: 2, Type: "note", Status: "received"},
		{Product: SupportProductUrnetwork, Entry: "100171", Seq: 3, Type: "fixed_in", Status: "fixed", FixedIn: "1.2.4"},
	} {
		got := delivered[i]
		if got.Agent != "fix" || !got.Wake || got.Taints || got.Message.Trust.Class != AgentMessageTrustSupport || *got.Message.Message.Support != want {
			t.Fatalf("notice %d: %+v of %+v", i+1, got, got.Message.Message.Support)
		}
		if got.Message.Message.Body != "" || strings.Contains((&AgentInboxResult{Messages: []*AgentInboxMessage{agentInboxMessageOf(got.Message)}}).ModelText(nil), reply) {
			t.Fatal("a notice holds the reply's text")
		}
	}
	watch.watch.Poke()
	watch.pass(t)
	if again := delivery.drain(); len(again) != 0 || world.alarmCount() != 0 {
		t.Fatalf("%d more deliveries of two notices, %d alarms", len(again), world.alarmCount())
	}
}
