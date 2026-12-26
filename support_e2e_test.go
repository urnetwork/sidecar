//go:build !ios_extension && !sidecar_http && !js

// The release and network switches feed the same client as the local Harness.
// server/feedback/support_e2e_db_test.go exercises the service and app together.
package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// The release must explicitly opt in, in a valid, unambiguous manifest.
func TestSupportSwitchFromTheManifest(t *testing.T) {
	// this release's own manifest opts in, since it holds all of Sidecar (owner decision 1196)
	if !DefaultSupportSettings().ServiceEnabled {
		t.Fatal("the release's own switch is off")
	}
	for _, c := range []struct {
		raw     string
		enabled bool
	}{
		{raw: `{"version":1,"engines":[],"models":[]}`},
		{raw: `{"version":1,"engines":[],"models":[],"support":false}`},
		{raw: `{"version":1,"engines":[],"models":[],"support":true}`, enabled: true},
		{raw: `{"version":1,"engines":[],"models":[],"SUPPORT":true}`},
		{raw: `{"version":1,"engines":[],"models":[],"support":true,"support":true}`},
		{raw: `{"version":1,"engines":[],"models":[],"support":"true"}`},
		{raw: `{"version":2,"engines":[],"models":[],"support":true}`},
	} {
		if supportEnabledInManifest([]byte(c.raw)) != c.enabled {
			t.Fatalf("wrong release switch for %s", c.raw)
		}
	}
}

// The first staging build gets a human-only test endpoint, never a production destination.
func TestStagingPolicyCarriesTheSupportLine(t *testing.T) {
	staging, _, _ := newTestAttestBuilder(t, true, testAttestNow)
	production, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	changes.Support = nil
	args := &ComputePolicyBuildArgs{Changes: changes}
	built, err := staging.Build(args)
	if err != nil {
		t.Fatal(err)
	}
	line, err := ParseSupportPolicyLine(built.Policy.Support)
	if err != nil || line.Host != stagingSupportHost || line.Subprocessors == nil || len(line.Subprocessors) != 0 {
		t.Fatal("missing human-only staging line")
	}
	if len(changes.Support) != 0 {
		t.Fatal("staging changed the operator's input")
	}
	live, err := production.Build(args)
	if err != nil || len(live.Policy.Support) != 0 {
		t.Fatal("staging changed a production build")
	}
	if _, err := production.CheckProductionRelease(built.Document); !errors.Is(err, ErrComputePolicyBuildRefused) {
		t.Fatal("a production release accepted the staging support host")
	}
	replacement := testAttestBuildFirst(t, staging)
	if bytes.Equal(replacement.Policy.Support, built.Policy.Support) {
		t.Fatal("an explicit staging line was ignored")
	}
	removed, err := staging.Build(&ComputePolicyBuildArgs{Previous: built.Policy, Changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Support: true}}})
	if err != nil || len(removed.Policy.Support) != 0 {
		t.Fatal("staging restored a deliberately removed destination")
	}
}

// Use the real custody matcher in the outbox's standalone host.
type testSupportCustodyHost struct {
	*testSupportHost
	core *Sidecar
}

// Each draft sees the currently registered credentials.
func (self *testSupportCustodyHost) SecretMatcher() (*SecretMatcher, error) {
	return self.core.SecretMatcher()
}

// The agent cannot queue the credential, even when the source becomes unreadable.
func TestSupportSecretSourceRefusesComputeCredentials(t *testing.T) {
	world := newTestSupportWorld(t)
	core := newTestComputeCustodySidecar(t)
	world.client.host = &testSupportCustodyHost{testSupportHost: world.host, core: core}
	canary := testComputeCustodyCanaries()[ComputeCustodyKindCalendarLinkSecret]
	source := &testComputeCustodySource{credentials: [][]byte{canary}}
	unregister, err := core.RegisterComputeCustody(ComputeCustodyKindCalendarLinkSecret, source)
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	args := world.harnessArgs("calendar "+string(canary), testSupportCleanRun("credential"))
	if _, err := world.send(args); SupportRefusalOf(err) != SupportRefusalSecretInMessage || !source.returnedCleared() {
		t.Fatal("agent could queue a registered credential or the scan retained its copy")
	}
	source.err = errors.New("unavailable")
	if _, err := world.send(world.harnessArgs("a draft", testSupportCleanRun("unreadable"))); !errors.Is(err, ErrComputeCustodyUnavailable) {
		t.Fatal("a failed scan released the draft")
	}
	world.pass()
	if len(world.service.snapshot()) != 0 {
		t.Fatal("a refused draft left the device")
	}
}

// Attachment and status sequences suppress duplicate events. A reply on a
// status change appears with its text on both an item read and a page.
func TestSupportConversationProjectsOnlyMessagesAndReplies(t *testing.T) {
	state := &supportState{}
	now := newSupportLogTestClock().Now()
	settings := DefaultSupportSettings()
	events := []*SupportServiceEvent{
		{Entry: "100171", Seq: 1, Type: "submitted", Tier: SupportTierHuman, Body: "Stopped.", Status: "received"},
		{Entry: "100171", Seq: 2, Type: "attachment"},
		{Entry: "100171", Seq: 3, Type: "status", Status: "in_progress", Note: "Reproduced."},
		{Entry: "100171", Seq: 4, Type: "status", Status: "fixed", FixedIn: "next"},
		{Entry: "100171", Seq: 5, Type: "fixed_in", Status: "fixed", FixedIn: "1.2.3", Note: "Please update.", Final: true},
	}
	for _, event := range events {
		if _, fresh := state.apply(event, now, settings.ConversationMaxItemCount); !fresh {
			t.Fatalf("lost event %d", event.Seq)
		}
		if _, fresh := state.apply(event, now, settings.ConversationMaxItemCount); fresh {
			t.Fatalf("replayed event %d", event.Seq)
		}
	}
	read := supportReadResultOf(state.item("100171"), 1)
	if len(read.Messages) != 2 || read.Messages[0].Seq != 3 || read.Messages[0].Text != "Reproduced." ||
		read.Messages[1].Seq != 5 || read.Messages[1].Text != "Please update." {
		t.Fatal("read must include the two support replies after the opening message")
	}
	page, _, err := supportPageOf(state, nil, 1, "", settings)
	if err != nil || len(page) != 1 || len(page[0].Messages) != 3 || page[0].Messages[0].Text != "Stopped." {
		t.Fatalf("the conversation page lost the message or added a blank reply: %v", err)
	}
	if stub := page[0].Stub; stub.Replies != 2 || stub.UnreadReplies != 2 || !stub.Final || stub.FixedIn != "1.2.3" {
		t.Fatal("wrong unread count or status after the fix")
	}
	for i, reply := range read.Messages {
		message := page[0].Messages[i+1]
		if !message.Unread || !message.Reply || message.From != "support" || *message.SupportReadMessage != *reply {
			t.Fatalf("wrong reply on the page at sequence %d", reply.Seq)
		}
	}
}
