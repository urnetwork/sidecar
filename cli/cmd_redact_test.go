// Terminal and console entry points share the no-echo read and confirmation.
// Only synthetic text crosses the test daemon.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Retains the borrowed buffer to check the command zeroes it after use.
type testUrRedactTty struct {
	*testTty
	secret []byte
	reads  int
}

// A no-echo read, separate from echoed lines.
func (self *testUrRedactTty) readSecretLine(prompt string) ([]byte, error) {
	io.WriteString(self, prompt)
	self.reads++
	return self.secret, nil
}

// Drives command dispatch, the terminal, and real control calls for preview and confirmation.
func TestUrRedactTerminalAndConsole(t *testing.T) {
	value := "synthetic-phrase"
	calls := make(chan string, 12)
	early := sidecar.RedactionCaveat{Sent: sidecar.RedactionSentTo{Kind: "model", Label: "none", Provider: "early", Model: "m"}, Notice: "It keeps logs."}
	late := sidecar.RedactionCaveat{Sent: sidecar.RedactionSentTo{Kind: "model", Label: "none", Provider: "late", Model: "m"}, Notice: "It keeps logs."}
	exported := sidecar.RedactionExport{DisclosureId: sidecar.NewId(), Act: sidecar.RecordDisclosureActExport, AtMs: 1764806400000}
	packet := sidecar.RedactionExport{DisclosureId: sidecar.NewId(), Act: sidecar.RecordDisclosureActOpening, AtMs: 1764810000000, Recipient: "Ben\nand Kai"}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range []string{sidecar.RedactionsDaemonMethodPreview, sidecar.RedactionsDaemonMethodRedact} {
			confirm := name == sidecar.RedactionsDaemonMethodRedact
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var params sidecar.RedactionsValueParams
				if json.Unmarshal(call.Params, &params) != nil || string(params.Value) != value || call.Confirmed != confirm || call.Hello.Mode != sidecar.DaemonModeControl {
					return nil, errors.New("incorrect redaction request")
				}
				calls <- name
				if confirm {
					return &sidecar.RedactionDecided{HistoryRewritePending: true, Unreached: sidecar.RedactionUnreached, FileRepositories: []string{"ur://acme/ops"},
						Caveats: []sidecar.RedactionCaveat{early, late}, Exports: []sidecar.RedactionExport{exported, packet}}, nil
				}
				return &sidecar.RedactionPreview{Length: len(value), FileRepositories: []string{"ur://acme/ops"}, Caveats: []sidecar.RedactionCaveat{early},
					Exports: []sidecar.RedactionExport{exported}}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, command := range []string{"redact", "redact " + value, "/redact", "/redact " + value} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testUrRedactTty{testTty: &testTty{lines: []string{"yes"}}, secret: []byte(value)}
		cli.openTty = func() (urTty, error) { return tty, nil }
		cli.stdin = strings.NewReader("never read this")
		if strings.HasPrefix(command, "/") {
			view := &urHarnessView{cli: cli, agent: &sidecar.HarnessAgentReply{}, person: true}
			if _, err := view.line(t.Context(), urHarnessInputLine{text: command}, nil); err != nil {
				t.Fatal(err)
			}
		} else if code := cli.main(t.Context(), append([]string{"ur"}, strings.Fields(command)...)); code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		if len(calls) != 2 || <-calls != sidecar.RedactionsDaemonMethodPreview || <-calls != sidecar.RedactionsDaemonMethodRedact {
			t.Fatal("expected preview then confirmed change")
		}
		if !strings.Contains(command, " ") && (tty.reads != 1 || !bytes.Equal(tty.secret, make([]byte, len(value)))) {
			t.Fatal("missing no-echo read or uncleared buffer")
		}
		if strings.Count(stdout.String(), "Also in a file's name in ur://acme/ops") != 1 {
			t.Fatal("missing or repeated repository warning")
		}
		if strings.Count(stdout.String(), urRedactionCommits) != 1 || !strings.HasSuffix(strings.TrimRight(stdout.String(), "\n"), urRedactionCommits) {
			t.Fatal("the result does not end with what commits keep", stdout.String())
		}
		if strings.Count(stdout.String(), sidecar.RedactionUnreached) != 1 {
			t.Fatalf("the places no program reaches are missing or repeated: %s", stdout)
		}
		if strings.Count(stdout.String(), urRedactionCaveat(early)) != 1 || strings.Count(stdout.String(), urRedactionCaveat(late)) != 1 {
			t.Fatalf("a place the value went is missing or repeated: %s", stdout)
		}
		if strings.Count(stdout.String(), "The export recorded on 2025-12-04T00:00:00Z ("+exported.DisclosureId.String()+") may still contain this text.") != 1 ||
			strings.Count(stdout.String(), packet.DisclosureId.String()) != 1 || !strings.Contains(stdout.String(), "The disclosure packet for Ben") {
			t.Fatalf("an earlier copy is missing or repeated: %s", stdout)
		}
		if strings.Contains(stdout.String()+stderr.String()+tty.written.String(), value) {
			t.Fatal("the command echoed the value")
		}
		if strings.Contains(stderr.String(), urRedactArgvWarning) != (command == "redact "+value) {
			t.Fatal("wrong shell warning")
		}
	}
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader(value + "\nyes\n")
	if cli.main(t.Context(), []string{"ur", "redact"}) == urExitOk {
		t.Fatal("read from stdin")
	}
	view := &urHarnessView{cli: cli, agent: &sidecar.HarnessAgentReply{}}
	if _, err := view.line(t.Context(), urHarnessInputLine{text: "/redact " + value}, nil); !errors.Is(err, sidecar.ErrHarnessPersonOnly) {
		t.Fatal("accepted non-person console input")
	}
	if len(calls) != 0 {
		t.Fatal("untrusted input reached daemon")
	}
}

// A value redacted from the list says what commits keep, and a kept one doesn't.
func TestUrRedactionsDecideSaysCommitsStay(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.RedactionsDaemonMethodDecide, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.RedactionDecided{EntryIds: []string{"entry"}}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
	})
	for answer, count := range map[string]int{"redact": 1, "keep": 0} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(t.Context(), []string{"ur", "redactions", answer, "entry"}); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", answer, code, stderr)
		}
		if strings.Count(stdout.String(), urRedactionCommits) != count {
			t.Errorf("%s: %s", answer, stdout.String())
		}
	}
}

// A recorded path with omissions cannot prove delivery to a provider.
func TestUrRedactPossibleRead(t *testing.T) {
	caveat := sidecar.RedactionCaveat{
		Sent:     sidecar.RedactionSentTo{Kind: "model", Label: "none", Provider: "synthetic\nprovider"},
		Possible: true, Rotate: true,
	}
	line := urRedactionCaveat(caveat)
	if !strings.Contains(line, "May have been sent") || !strings.Contains(line, "no TEE") || !strings.Contains(line, "Rotate it.") || strings.Contains(line, "\n") {
		t.Fatal("wrong model caveat", line)
	}
}

// A harness's own model and a push read as what they are, and a push takes the stronger advice.
func TestUrRedactNamesWhereItWent(t *testing.T) {
	for want, caveat := range map[string]sidecar.RedactionCaveat{
		`Read by "Claude Code"'s model ("Anthropic", no TEE) on 2026-12-05T00:00:00Z. Kept. Rotate it.`: {
			Sent: *sidecar.RedactionSentToOwnModel("claude", sidecar.NewId(), 1796428800000), Notice: "Kept.", Rotate: true},
		`Read by "other"'s model (no TEE) on 2026-12-05T00:00:00Z. Kept.`: {
			Sent: *sidecar.RedactionSentToOwnModel("other", sidecar.NewId(), 1796428800000), Notice: "Kept."},
		`Pushed to "git.example/acme/app" on 2026-12-05T00:00:00Z. Kept. Rotate it now.`: {
			Sent: sidecar.RedactionSentTo{Kind: sidecar.RedactionSentToPush, Provider: "git.example/acme/app", AtMs: 1796428800000}, Notice: "Kept.", Rotate: true},
	} {
		if line := urRedactionCaveat(caveat); line != want {
			t.Errorf("a caveat reads %s, not %s", line, want)
		}
	}
}

// Each redaction's own line says how far it came across the person's devices, and what it dropped; the general line stands
// only while no device has said so (DESIGN-COMPUTE §37.9's confirms and result rows; SCRUB-4).
func TestUrRedactionsSayHowFarEachCame(t *testing.T) {
	waits := &sidecar.RedactionEntry{Id: strings.Repeat("ab", 32), Rule: "redact", Class: sidecar.ScrubClassRedact, State: sidecar.RedactionStateRedact}
	done := &sidecar.RedactionEntry{Id: strings.Repeat("cd", 32), Rule: "github-pat", Class: sidecar.ScrubClassVendor, State: sidecar.RedactionStateRedact}
	away := sidecar.NewId()
	view := &sidecar.RedactionListView{Entries: []*sidecar.RedactionEntry{waits, done}, HistoryRewritePending: true}
	cli, stdout, _ := newTestUrCli("")
	printUrRedactions(cli, view)
	if !strings.Contains(stdout.String(), "Earlier history has not been rewritten.") {
		t.Errorf("nothing says that history is not rewritten: %s", stdout)
	}
	view.Progress = map[string]*sidecar.RedactionProgress{
		waits.Id: {PlaceCount: 2, DeviceCount: 3, WaitingFor: []sidecar.RedactionHolder{{SidecarId: sidecar.NewId(), Name: "dana-\x1bphone"}, {SidecarId: away}}},
		done.Id:  {Done: true, PlaceCount: 14, DeviceCount: 3, ReasoningCount: 1},
	}
	cli, stdout, _ = newTestUrCli("")
	printUrRedactions(cli, view)
	for _, want := range []string{"Redacting: waits for dana-", ", " + away.String()[:8] + ".", "Redacted from 14 places on 3 devices. A model provider's encrypted reasoning was dropped from 1 place"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the list does not say %q: %s", want, stdout)
		}
	}
	if strings.Contains(stdout.String(), "has not been rewritten") || strings.Contains(stdout.String(), "\x1b") {
		t.Errorf("the list says more than it knows, or passes a control byte: %s", stdout)
	}
}

// What the person flags to the Team, and what the Team flags to them: how to erase it for one who may, and never a value
// (DESIGN-COMPUTE §37.21; SCRUB-14).
func TestUrRedactionsShowTheTeamsFlags(t *testing.T) {
	logId, hers, his, member := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	view := &sidecar.RedactionListView{Entries: []*sidecar.RedactionEntry{}, TeamNoticeCount: 2, TeamDeliveryPending: true}
	shown := func() string {
		cli, stdout, _ := newTestUrCli("")
		printUrRedactions(cli, view)
		return stdout.String()
	}
	if said := shown(); !strings.Contains(said, "Team notices are pending: 2 entries") || strings.Contains(said, "was told") {
		t.Errorf("notices on their way read %s", said)
	}
	view.TeamDeliveryPending, view.TeamFlagMoreCount = false, 3
	view.TeamFlags = []*sidecar.RedactionTeamFlag{
		{LogId: logId, EntryId: hers, Fields: []string{"ContextBody.project"}, MemberIds: []sidecar.Id{member}, Erases: true},
		{LogId: logId, EntryId: his, Fields: []string{"ContextBody.project"}, MemberIds: []sidecar.Id{member}},
	}
	said := shown()
	for _, want := range []string{
		"The Team was told of 2 entries of its record",
		"Team record entry " + hers.String() + " holds a value that " + member.String() + " redacted, in ContextBody.project. Erase it with ur record erase --log=" + logId.String() + " --entry=" + hers.String() + ".",
		"Team record entry " + his.String() + " holds a value that " + member.String() + " redacted, in ContextBody.project. An Owner or Admin of the Team can erase it.",
		"3 more follow once these are erased.",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the list does not say %q: %s", want, said)
		}
	}
	if strings.Contains(said, "pending") {
		t.Errorf("notices that came read as pending: %s", said)
	}
	view.TeamNoticeCount, view.TeamFlagMoreCount, view.TeamFlags = 0, 0, nil
	if said := shown(); strings.Contains(said, "Team") {
		t.Errorf("nothing is flagged and the list says %s", said)
	}
}

// --json prints the list as the daemon gave it, a device's name with no control byte in it.
func TestUrRedactionsJson(t *testing.T) {
	entry := &sidecar.RedactionEntry{Id: strings.Repeat("ab", 32), Rule: "redact", Class: sidecar.ScrubClassRedact, State: sidecar.RedactionStateRedact}
	view := &sidecar.RedactionListView{RulesVersion: 7, Entries: []*sidecar.RedactionEntry{entry}, Progress: map[string]*sidecar.RedactionProgress{
		entry.Id: {PlaceCount: 2, DeviceCount: 3, WaitingFor: []sidecar.RedactionHolder{{SidecarId: sidecar.NewId(), Name: "dana-\x1b\u009bphone"}}},
	}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.RedactionsDaemonMethodList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return view, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "redactions", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.ContainsAny(stdout.String(), "\x1b\u009b") {
		t.Errorf("a control byte reached the terminal: %q", stdout)
	}
	printed := &sidecar.RedactionListView{}
	if err := json.Unmarshal([]byte(stdout.String()), printed); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(printed, view) {
		t.Errorf("printed %s, want %+v", stdout, view)
	}
}

// A question and a value met again name their runs by their agents, and a run with no name by its id (SCRUB-3).
func TestUrRedactionsNamesRuns(t *testing.T) {
	first, again, unnamed := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	entry := &sidecar.RedactionEntry{Id: strings.Repeat("ab", 32), Rule: "github-pat", Class: sidecar.ScrubClassVendor,
		State: sidecar.RedactionStateAsked, SeenAgainRunIds: []sidecar.Id{again, unnamed}}
	cli, stdout, _ := newTestUrCli("")
	printUrRedactions(cli, &sidecar.RedactionListView{Entries: []*sidecar.RedactionEntry{entry},
		Asks:     []*sidecar.RedactionAsk{{Id: "run:" + first.String(), RunId: &first, EntryIds: []string{entry.Id}}},
		RunNames: map[string]string{first.String(): "fix-login", again.String(): "tests-2"}})
	for _, want := range []string{": 1 new secret in run fix-login: redact it from history?", "seen again in run tests-2, " + unnamed.String()} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the list does not say %q: %s", want, stdout)
		}
	}
}

// A value that two runs sent to one place in one second has one line for both, and one for each other time or place.
func TestUrRedactionsNamesADestinationOnce(t *testing.T) {
	first, second := sidecar.NewId(), sidecar.NewId()
	sent := func(run sidecar.Id, provider string, atMs int64) sidecar.RedactionSentTo {
		return sidecar.RedactionSentTo{Kind: sidecar.RedactionSentToModel, Label: "none", Provider: provider, Model: "demo-large", RunId: &run, AtMs: atMs}
	}
	entry := &sidecar.RedactionEntry{Id: strings.Repeat("ab", 32), Rule: "github-pat", Class: sidecar.ScrubClassVendor,
		State: sidecar.RedactionStateRedact, SentTo: []sidecar.RedactionSentTo{sent(first, "Example Models", 1796428800000),
			sent(second, "Example Models", 1796428800400), sent(second, "Example Models", 1796428860000), sent(second, "Other Models", 1796428800000)}}
	cli, stdout, _ := newTestUrCli("")
	printUrRedactions(cli, &sidecar.RedactionListView{Entries: []*sidecar.RedactionEntry{entry}})
	caveats := entry.Caveats()
	if len(caveats) != 4 {
		t.Fatalf("the entry has %d destinations, want 4", len(caveats))
	}
	for _, caveat := range caveats {
		if line := urRedactionCaveat(caveat); strings.Count(stdout.String(), line) != 1 {
			t.Errorf("the list says %q %d times, want once: %s", line, strings.Count(stdout.String(), line), stdout)
		}
	}
}

// `ur redactions rotate` asks on the terminal, starts the new key only at a yes, and says what the old one still matches
// (DESIGN-COMPUTE 37.6).
func TestUrRedactionsRotate(t *testing.T) {
	rotated := 0
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.RedactionsDaemonMethodRotate, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if !call.Confirmed || call.Hello.Mode != sidecar.DaemonModeControl {
				return nil, errors.New("an unconfirmed rotation")
			}
			rotated += 1
			return struct{}{}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	for _, step := range []struct {
		answer string
		want   int
		says   string
	}{
		{answer: "no", want: 0, says: "nothing was changed\n"},
		{answer: "yes", want: 1, says: urRedactionOldKey + "\n"},
	} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{step.answer}}, nil }
		if code := cli.main(t.Context(), []string{"ur", "redactions", "rotate"}); code != urExitOk {
			t.Fatalf("answered %s: exit %d: %s", step.answer, code, stderr)
		}
		if rotated != step.want || !strings.HasSuffix(stdout.String(), step.says) {
			t.Fatalf("answered %s: %d rotations, saying %q", step.answer, rotated, stdout)
		}
	}
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	if cli.main(t.Context(), []string{"ur", "redactions", "rotate"}) == urExitOk || rotated != 1 {
		t.Fatal("a rotation nobody was asked about")
	}
}
