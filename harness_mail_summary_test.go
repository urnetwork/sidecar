//go:build !sidecar_http && !js && !ios_extension

package sidecar

// MAILCAL-M13-10's mail-summary card (harness_mail_summary.go; DESIGN-COMPUTE §7.6, §23.4, §23.11): a real Harness on
// the scripted router, its built-in mail tools over the mail client's in-memory world: after a prompt that listed and
// read mail ends with the agent's answer, one mail_summary card between that answer and agent_end, naming every message
// the tools named, the cited ones and those not in the summary, with no snippet; none for a prompt that read no mail.
// Mark these read: the seen flag on the cited messages alone, only as the person's confirmed act, no Harness tool
// writing a flag and the run's own reads setting none. Synthetic values only.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A Harness whose Sidecar's mail tools are mail's, with the two mail tools registered.
func newTestHarnessMailSummaryWorld(t *testing.T, mail *testHarnessMail) *harnessTestWorld {
	t.Helper()
	host := &Sidecar{log: NewNoopLogger(), settings: testDefaultSettings()}
	// the local profile reads mail only on a host whose verified admission is a member device's (MAILCAL-M14-01)
	net := newTestConfigNet(t)
	installTestMailCalendarAuthority(host, net, net.owner)
	registration := newSidecarComputeRegistration(harnessMailComponentName, func(_ *Sidecar) (*HarnessMailTools, error) {
		return mail.tools, nil
	}, nil)
	// the Harness reads the person's standing instructions through the models component as each run starts
	models := testHarnessModelsRegistration(t, net.owner.sidecarId, net.ownerMemberId)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration, models}))
	t.Cleanup(host.closeComputeComponents)
	tools := map[string]*HarnessToolSpec{
		HarnessToolMailList: harnessToolSpecs[HarnessToolMailList],
		HarnessToolMailRead: harnessToolSpecs[HarnessToolMailRead],
	}
	return newHarnessTestWorld(t, nil, tools, &HarnessArgs{Network: &harnessSidecarNetwork{sidecar: host}})
}

// Three outside messages, deposited, and their ids as mail_list names them, newest first.
func testHarnessMailSummaryMessages(t *testing.T, mail *testHarnessMail) []*harnessMailListed {
	t.Helper()
	mail.deposit(
		testMailIngestMessage("Invoice due", "snippet-canary-invoice: pay by Friday."),
		testMailIngestMessage("Team lunch", "snippet-canary-lunch: Friday at noon."),
		testMailIngestMessage("Weekly newsletter", "snippet-canary-news: this week."),
	)
	listed, err := mail.tools.List(context.Background(), newTestHarnessMailRun().env, []byte(`{"unread":true}`))
	if err != nil {
		t.Fatal(err)
	}
	messages := testHarnessMailListed(t, listed).Messages
	if len(messages) != 3 {
		t.Fatalf("listed %d messages", len(messages))
	}
	return messages
}

// After a prompt that listed and read mail ends with the agent's answer, one card goes out between that answer's
// message_end and agent_end: every message the tools named, by sender, subject, time and trust, the ids the answer cites
// and the one it does not, and the answer's text, with no snippet; a prompt that reads no mail emits none.
func TestHarnessMailSummaryCitedAndNot(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	messages := testHarnessMailSummaryMessages(t, mail)
	world := newTestHarnessMailSummaryWorld(t, mail)
	cited := []string{messages[0].Id, messages[2].Id}
	answer := "Two need you: " + cited[0] + " and " + cited[1] + ". The newsletter can wait."
	world.router.script(
		harnessToolsCall([3]string{"list", HarnessToolMailList, `{"unread":true}`}),
		harnessToolsCall([3]string{"read", HarnessToolMailRead, `{"id":"` + messages[2].Id + `"}`}),
		harnessTextCall(answer),
	)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Summarize my unread mail.")
	events := waitHarnessTurnStop(t, agent, log, HarnessStopEnded)

	cards := []int{}
	for i, event := range events {
		if event.Type == HarnessEventMailSummary {
			cards = append(cards, i)
		}
	}
	if len(cards) != 1 {
		t.Fatalf("%d summary cards", len(cards))
	}
	at, lastAnswer := cards[0], -1
	for i, event := range events[:at] {
		if event.Type == HarnessEventMessageEnd && event.Message().Role() == HarnessPiRoleAssistant {
			lastAnswer = i
		}
	}
	if lastAnswer < 0 || events[lastAnswer].Message().Text() != answer || events[at+1].Type != HarnessEventAgentEnd {
		t.Fatalf("the card went out after event %d and before %s", lastAnswer, events[at+1].Type)
	}
	summary := events[at].MailSummary()
	if summary == nil || summary.Text != answer || !slices.Equal(summary.Cited, cited) || len(summary.Messages) != 3 {
		t.Fatalf("the summary: %+v", summary)
	}
	for i, message := range summary.Messages {
		if message.Id != messages[i].Id || message.Subject != messages[i].Subject || message.Sender != messages[i].From ||
			ToolMillisText(int64(message.TimeMillis)) != messages[i].Time || message.Trust != string(MailTrustUntrusted) ||
			message.Cited != slices.Contains(cited, message.Id) {
			t.Errorf("message %d: %+v", i, message)
		}
	}
	data, err := json.Marshal(events[at])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "snippet-canary") {
		t.Fatalf("the card carries a message's text: %s", data)
	}
	lines, err := HarnessEventTerminalRendering(HarnessEventMailSummary)(events[at])
	if err != nil || len(lines) != 4 || !strings.Contains(lines[2], "not in the summary") {
		t.Fatalf("the terminal lines: %q %v", lines, err)
	}

	world.router.script(harnessTextCall("Nothing to read."))
	harnessPromptIdle(t, agent, "Say hello.")
	for _, event := range waitHarnessTurnStop(t, agent, log, HarnessStopEnded) {
		if event.Type == HarnessEventMailSummary {
			t.Fatal("a prompt that read no mail emitted a summary")
		}
	}
}

// Mark these read writes the seen flag on the cited messages alone, and only as the person's confirmed act; the run's
// own list and read set no flag, and the Harness registers no mail tool but the two readers.
func TestHarnessMailMarkReadPersonOnly(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	messages := testHarnessMailSummaryMessages(t, mail)
	world := newTestHarnessMailSummaryWorld(t, mail)
	world.router.script(
		harnessToolsCall([3]string{"list", HarnessToolMailList, `{"unread":true}`},
			[3]string{"read", HarnessToolMailRead, `{"id":"` + messages[1].Id + `"}`}),
		harnessTextCall("Only "+messages[1].Id+" matters."),
	)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Summarize my unread mail.")
	var summary *HarnessMailSummary
	for _, event := range waitHarnessTurnStop(t, agent, log, HarnessStopEnded) {
		if found := event.MailSummary(); found != nil {
			summary = found
		}
	}
	if summary == nil || !slices.Equal(summary.Cited, []string{messages[1].Id}) {
		t.Fatalf("the summary: %+v", summary)
	}
	unread := func() []string {
		t.Helper()
		listed, err := mail.tools.List(context.Background(), newTestHarnessMailRun().env, []byte(`{"unread":true}`))
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, message := range testHarnessMailListed(t, listed).Messages {
			ids = append(ids, message.Id)
		}
		return ids
	}
	if got := unread(); len(got) != 3 {
		t.Fatalf("the run's reads marked mail: %v unread", got)
	}

	written := 0
	setFlags := func(ctx context.Context, refs []MailMessageRef, flags *MailInboxFlags) error {
		written += 1
		_, err := mail.world.client.SetMessageFlags(ctx, refs, flags)
		return err
	}
	if err := HarnessMailMarkRead(context.Background(), summary, false, setFlags); !errors.Is(err, ErrHarnessMailMarkReadUnconfirmed) || written != 0 {
		t.Fatalf("unconfirmed: %v, %d writes", err, written)
	}
	if err := HarnessMailMarkRead(context.Background(), &HarnessMailSummary{}, true, setFlags); !errors.Is(err, ErrHarnessMailMarkReadNothing) || written != 0 {
		t.Fatalf("nothing cited: %v, %d writes", err, written)
	}
	if err := HarnessMailMarkRead(context.Background(), &HarnessMailSummary{Cited: []string{"not-an-id"}}, true, setFlags); err == nil || written != 0 {
		t.Fatalf("an id out of shape: %v, %d writes", err, written)
	}
	if err := HarnessMailMarkRead(context.Background(), summary, true, setFlags); err != nil || written != 1 {
		t.Fatalf("confirmed: %v, %d writes", err, written)
	}
	if got := unread(); !slices.Equal(got, []string{messages[0].Id, messages[2].Id}) {
		t.Fatalf("after marking read, unread: %v", got)
	}

	// Only the readers and the explicitly granted local draft tool
	// are registered. None can change a message flag.
	for name, spec := range harnessToolSpecs {
		if !strings.HasPrefix(name, "mail_") || name == HarnessToolMailList || name == HarnessToolMailRead {
			continue
		}
		if name != harnessMailSendName || spec == nil || !spec.BuiltIn || !slices.Equal(spec.Profiles, []HarnessProfile{HarnessProfileLocal}) {
			t.Errorf("unexpected Harness mail tool %s", name)
		}
	}
}
