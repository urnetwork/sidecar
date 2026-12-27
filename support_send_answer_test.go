//go:build !ios_extension && !sidecar_http && !js

// Send's answer (support_send_answer.go): each refusal's fields as the real scan and limits set them, beside its code
// and English line; State's reason for a refusal by one of its gates, and only then; release_off for the release's
// switch on Send and Report alike; and a result under its JSON names, or another error, passed through as it is.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// answer's JSON.
func testSupportAnswerJson(t *testing.T, answer *SupportSendAnswer) string {
	t.Helper()
	encoded, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// Each refusal of the form, the scan, the gates and the disclosure answers its fields, the matched bytes never among
// them.
func TestSupportSendAnswerCarriesEachRefusalsFields(t *testing.T) {
	world := newTestSupportWorld(t)
	credential := string(testSupportCredential)
	person := func(text string, files ...*SupportFile) *SupportSendArgs {
		return &SupportSendArgs{Surface: SupportSurfacePerson, Text: text, Files: files}
	}
	agent := func(text string, files ...*SupportFile) *SupportSendArgs {
		args := world.harnessArgs(text, testSupportCleanRun("call-a"))
		args.Files = files
		return args
	}
	text := func(name string, data string) *SupportFile {
		return &SupportFile{Name: name, Data: []byte(data)}
	}
	for _, test := range []struct {
		name    string
		network *SupportNetworkSettings
		current uint32
		args    *SupportSendArgs
		want    string
	}{
		{
			name: "the person's secret in the text", args: person("my config holds " + credential + " in it"),
			want: `{"refusal":"secret_warned","detail":"secret_warned: credential at byte 16 of the text",` +
				`"refused":{"code":"secret_warned","secret_class":"credential","secret_offset":16}}`,
		},
		{
			name: "an agent's secret in its second file", args: agent("see the files", text("notes.txt", "fine"), text("config.txt", "token="+credential)),
			want: `{"refusal":"secret_in_message","detail":"secret_in_message: credential at byte 6 of file 2",` +
				`"refused":{"code":"secret_in_message","secret_class":"credential","secret_offset":6,"file_index":1}}`,
		},
		{
			name: "a file of no type the form takes", args: person("see the files", text("notes.txt", "fine"), text("core.bin", "\x00\x01\x02")),
			want: `{"refusal":"file_refused","detail":"file_refused","refused":{"code":"file_refused","file_index":1}}`,
		},
		{
			name: "files past the count", args: person("see the files", text("1.txt", "a"), text("2.txt", "b"), text("3.txt", "c"), text("4.txt", "d")),
			want: `{"refusal":"file_refused","detail":"file_refused","refused":{"code":"file_refused"}}`,
		},
		{
			name: "a newer disclosure", current: 3, args: person("hello"),
			want: `{"refusal":"disclosure_required","detail":"disclosure_required: support:urnetwork; the person reads it in the app's settings ` +
				`or with ur disclosures ack support:urnetwork","refused":{"code":"disclosure_required","disclosure_id":"support:urnetwork"}}`,
		},
		{
			name: "the person's message with support off", network: &SupportNetworkSettings{Egress: SupportEgressOff}, args: person("hello"),
			want: `{"refusal":"support_off","detail":"support_off","refused":{"code":"support_off","reason":"support_off"}}`,
		},
		{
			name: "an agent's message with the network's agents off", network: &SupportNetworkSettings{Egress: SupportEgressOn, Logs: true},
			args: agent("hello"),
			want: `{"refusal":"support_off","detail":"support_off","refused":{"code":"support_off"}}`,
		},
		{
			name: "an agent's message while paused", network: &SupportNetworkSettings{Egress: SupportEgressOn, Agents: true, Logs: true, Paused: true},
			args: agent("hello"),
			want: `{"refusal":"support_paused","detail":"support_paused","refused":{"code":"support_paused","reason":"paused"}}`,
		},
		{
			name: "text past the bound", args: person(strings.Repeat("a", world.client.settings.MessageMaxByteCount+1)),
			want: `{"refusal":"too_long","detail":"too_long","refused":{"code":"too_long"}}`,
		},
		{
			name: "hidden text", args: person("look ‮evil"),
			want: `{"refusal":"hidden_text","detail":"hidden_text","refused":{"code":"hidden_text"}}`,
		},
		{
			name: "an entry of no item's form", args: &SupportSendArgs{Surface: SupportSurfacePerson, Text: "hello", Entry: "../100171"},
			want: `{"refusal":"not_found","detail":"not_found","refused":{"code":"not_found"}}`,
		},
	} {
		world.sources.network = test.network
		world.sources.current = max(test.current, 2)
		result, err := world.send(test.args)
		answer, err := world.client.SendAnswer(test.args.Surface, result, err)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		got := testSupportAnswerJson(t, answer)
		if got != test.want {
			t.Errorf("%s: %s\nwant %s", test.name, got, test.want)
		}
		if strings.Contains(got, credential) {
			t.Errorf("%s: the answer carries the secret", test.name)
		}
	}
	world.sources.network, world.sources.current = nil, 2
	world.pass()
	if posts := world.service.snapshot(); 0 < len(posts) {
		t.Fatalf("a refused message was posted: %+v", posts)
	}
}

// While the signed list holds no line and no text for support, a message from a person or an agent is told that support
// isn't open and where to write instead, never to read a text that isn't there. Nothing is kept or posted.
func TestSupportSendAnswerSaysWhereToWriteWhileSupportIsNotOpen(t *testing.T) {
	world := newTestSupportWorld(t)
	world.sources.host, world.sources.current, world.sources.acknowledged = "", 0, 0
	want := `{"refusal":"no_host","detail":"no_host: support's conversation isn't open yet: reach support through the app's form",` +
		`"refused":{"code":"no_host"}}`
	for _, args := range []*SupportSendArgs{
		{Surface: SupportSurfacePerson, Text: "hello"},
		{Surface: SupportSurfaceMcp, Sender: &SupportSender{AgentName: "release-bot"}, Text: "hello"},
		world.harnessArgs("hello", testSupportCleanRun("call-1")),
	} {
		result, err := world.send(args)
		answer, err := world.client.SendAnswer(args.Surface, result, err)
		if err != nil || testSupportAnswerJson(t, answer) != want {
			t.Errorf("%s: %s, %v", args.Surface, testSupportAnswerJson(t, answer), err)
		}
	}
	world.log.Event(SupportLogCodeSupportTokenFailed, SupportLogFieldPostResult(SupportLogPostResultUnauthorized))
	report, err := world.client.Report(t.Context(), &SupportReportArgs{Surface: SupportSurfacePerson, Code: "support.token_failed"})
	if answer, err := world.client.SendAnswer(SupportSurfacePerson, report, err); err != nil || testSupportAnswerJson(t, answer) != want {
		t.Errorf("a report: %s, %v", testSupportAnswerJson(t, answer), err)
	}
	world.pass()
	if items, err := world.client.outboxItems(); err != nil || len(items) != 0 || len(world.service.snapshot()) != 0 {
		t.Fatalf("kept %d messages, posted %d, %v", len(items), len(world.service.snapshot()), err)
	}
}

// Past the person's limit the answer says how long until the next message may go, rounded up to the millisecond.
func TestSupportSendAnswerSaysWhenTheNextMessageMayGo(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.settings.PersonHourMaxCount = 1
	person := &SupportSendArgs{Surface: SupportSurfacePerson, Text: "the build fails"}
	if result, err := world.send(person); err != nil || result.Outcome != SupportOutcomeQueued {
		t.Fatalf("the first message: %+v, %v", result, err)
	}
	world.clock.advance(1500 * time.Microsecond)
	result, err := world.send(person)
	answer, err := world.client.SendAnswer(SupportSurfacePerson, result, err)
	want := `{"refusal":"rate_limited","detail":"rate_limited: retry after 1h0m0s","refused":{"code":"rate_limited","retry_after_ms":3599999}}`
	if err != nil || testSupportAnswerJson(t, answer) != want {
		t.Fatalf("past the limit: %s, %v", testSupportAnswerJson(t, answer), err)
	}
}

// With the release's switch off, Send and Report are refused release_off, State's reason, on every surface, with the
// words the error said before.
func TestSupportSendAnswerRefusesReleaseOffWhileTheSwitchIsOff(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.settings.ServiceEnabled = false
	want := `{"refusal":"release_off","detail":"support is not available in this release: reach support through the app's form",` +
		`"refused":{"code":"release_off","reason":"release_off"}}`
	for _, args := range []*SupportSendArgs{
		{Surface: SupportSurfacePerson, Text: "hello"},
		world.harnessArgs("hello", testSupportCleanRun("call-r")),
	} {
		result, err := world.send(args)
		answer, err := world.client.SendAnswer(args.Surface, result, err)
		if err != nil || testSupportAnswerJson(t, answer) != want {
			t.Errorf("%s's message: %+v, %v", args.Surface, answer, err)
		}
	}
	result, err := world.client.Report(context.Background(), &SupportReportArgs{Surface: SupportSurfacePerson, Code: "support.token_failed"})
	if answer, err := world.client.SendAnswer(SupportSurfacePerson, result, err); err != nil || testSupportAnswerJson(t, answer) != want {
		t.Errorf("the person's report: %+v, %v", answer, err)
	}
}

// A result answers under its JSON names, and an error that is no refusal stays the call's.
func TestSupportSendAnswerPassesAResultAndAnErrorThrough(t *testing.T) {
	world := newTestSupportWorld(t)
	answer, err := world.client.SendAnswer(SupportSurfacePerson, &SupportSendResult{Outcome: SupportOutcomeQueued, ClientRef: "0a0b", Entry: "100171"}, nil)
	if err != nil || testSupportAnswerJson(t, answer) != `{"result":{"outcome":"queued","client_ref":"0a0b","entry":"100171"}}` {
		t.Fatalf("a result: %+v, %v", answer, err)
	}
	pending, err := world.client.SendAnswer(SupportSurfacePerson, &SupportSendResult{Outcome: "approval_pending", ClientRef: "0a0b", ApprovalId: &Id{0x27}}, nil)
	if got := testSupportAnswerJson(t, pending); err != nil || !strings.Contains(got, `"outcome":"approval_pending","client_ref":"0a0b","approval_id":`) {
		t.Fatalf("a pending result: %s, %v", got, err)
	}
	full := errors.New("the device's store is full")
	if answer, err := world.client.SendAnswer(SupportSurfacePerson, nil, full); answer != nil || err != full {
		t.Fatalf("another error: %+v, %v", answer, err)
	}
	// the switch on: the error is the call's, as a closed client answers it
	if answer, err := world.client.SendAnswer(SupportSurfacePerson, nil, ErrSupportUnavailable); answer != nil || !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("unavailable with the switch on: %+v, %v", answer, err)
	}
}
