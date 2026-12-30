package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A private daemon's provider questions, as the broker would have them, and the answers it was given.
type testUrOverruns struct {
	stateLock sync.Mutex
	view      *sidecar.ComputeOverrunsView
	answers   []sidecar.DaemonComputeOverrunParams
}

func (self *testUrOverruns) set(view *sidecar.ComputeOverrunsView) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.view = view
}

func (self *testUrOverruns) answered() []sidecar.DaemonComputeOverrunParams {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]sidecar.DaemonComputeOverrunParams{}, self.answers...)
}

func (self *testUrOverruns) register(t *testing.T) func(daemon *sidecar.Daemon) {
	return func(daemon *sidecar.Daemon) {
		for name, handler := range map[string]func(call *sidecar.DaemonCall) (any, error){
			sidecar.DaemonMethodComputeOverruns: func(call *sidecar.DaemonCall) (any, error) {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				return self.view, nil
			},
			sidecar.DaemonMethodComputeAnswerOverrun: func(call *sidecar.DaemonCall) (any, error) {
				params := sidecar.DaemonComputeOverrunParams{}
				if err := json.Unmarshal(call.Params, &params); err != nil || !call.Confirmed {
					return nil, sidecar.ErrComputeProviderChoice
				}
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.answers = append(self.answers, params)
				self.view = &sidecar.ComputeOverrunsView{CanAnswer: true, Providers: []*sidecar.ComputeProviderStatus{
					{Provider: params.Provider, State: "kept", Revision: params.Revision + 1},
				}}
				return &struct{}{}, nil
			},
		} {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return handler(call)
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

// One open question about SayGM at revision, with the charge it is about.
func testUrOverrunQuestion(revision int64) *sidecar.ComputeOverrunsView {
	engy := "engy"
	return &sidecar.ComputeOverrunsView{
		CanAnswer: true,
		Providers: []*sidecar.ComputeProviderStatus{
			{Provider: "engy", State: "in_use", Revision: 4},
			{Provider: "saygm", State: "open", Open: true, Revision: revision, StopPreview: &sidecar.ComputeProviderStopPreview{
				PolicyRevision: strings.Repeat("a", 64),
				Models:         []string{"saygm-deepseek-r2-high", "saygm-deepseek-v4.1-flash-off"},
				Moves: []sidecar.ComputeProviderMove{
					{Model: "saygm-deepseek-r2-high"},
					{Model: "saygm-deepseek-v4.1-flash-off", Destination: &engy},
				},
			}},
		},
		Overruns: []*sidecar.ComputeOverrunItem{{
			ChargeId: sidecar.NewId(), ProviderSlug: "saygm", Provider: 3, CatalogId: "saygm-deepseek-r2", DeclaredId: "saygm-deepseek-v4.1-flash",
			AgentName:     &sidecar.ComputeDisplayName{Text: "build-helper", Trust: sidecar.ComputeNamePlain},
			BindingBudget: "agent_day", AmountNanoUsd: 2_000_000_000, OverrunNanoUsd: 1_950_000_000,
		}},
	}
}

// CN6: a provider's question waits in the Needs you pill without taking the keys from a prompt being typed, says what
// was charged past which budget, and recommends neither answer. Keep using answers the revision on the screen; Stop
// using first shows which models move and which stop, starting on Back; and a question answered on another device closes
// here, its keys then changing nothing (DESIGN-COMPUTE §44.5).
func TestUrHarnessConsoleAnswersAProviderOverrun(t *testing.T) {
	ctx := t.Context()
	overruns := &testUrOverruns{}
	overruns.set(testUrOverrunQuestion(7))
	daemon := startTestUrDaemon(t, shortTestDirectory(t), overruns.register(t))
	cli, _, _ := newTestUrCli(daemon.socketPath)
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 4096)}
	renderer := sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Settings: sidecar.DefaultHarnessSettings(), Out: transcript})
	view := &urHarnessView{cli: cli, person: true, renderer: renderer, agent: &sidecar.HarnessAgentReply{Run: "run"}}
	screen := &urHarnessLiveScreen{view: view, settings: defaultUrHarnessConsoleSettings(), transcript: transcript}
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	defer decoder.close()
	screen.input.lifetime = decoder.lifetime
	screen.refreshPills(ctx)
	size := urHarnessConsoleSize{columns: 160, rows: 24}
	show := func(text string, want bool) {
		t.Helper()
		if body := screen.layout(size).screen(); strings.Contains(body, text) != want {
			t.Fatalf("%q shown %t, want %t, in %q", text, !want, want, body)
		}
	}
	send := func(text string) {
		decoder.feed([]byte(text), func(event *urHarnessConsoleInputEvent) { screen.receive(ctx, event) })
	}
	open := func() {
		t.Helper()
		_, question := screen.overrunPending()
		index := urHarnessConsoleChoiceIndex(screen.input.pills, urHarnessConsoleChoiceId{subject: question, choice: "Needs you"})
		if index < 0 {
			t.Fatal("no Needs you pill")
		}
		screen.open(ctx, screen.input.pills[index].id)
	}
	const down = "\x1b[B"

	show("[Needs you", false)
	send("half a pro")
	screen.overrunSnapshot(ctx, view.overrunRead(ctx))
	show("[Needs you 1]", true)
	send("mpt")
	if screen.input.focus != urHarnessFocusPrompt || screen.input.frame.draft != "half a prompt" {
		t.Fatalf("the question took the keys: %q", screen.input.frame.draft)
	}
	open()
	show("SayGM charged past a budget: $2.00, $1.95 past build-helper's daily budget. Keep using SayGM?", true)
	show("Keep using", true)
	show("Stop using", true)
	show("recommended", false)

	// Stop using shows what it moves, and its first row goes back
	send(down + "\r")
	show("Stop using SayGM for direct calls on this network?", true)
	show("saygm-deepseek-r2-high stops", true)
	show("saygm-deepseek-v4.1-flash-off moves to engy", true)
	send("\r")
	show("Keep using SayGM?", true)
	if len(overruns.answered()) != 0 {
		t.Fatal("answered before the person confirmed")
	}
	send(down + "\r" + down + down + down + "\r")
	answers := overruns.answered()
	if len(answers) != 1 || answers[0].Provider != "saygm" || answers[0].Answer != "stop" || answers[0].Revision != 7 ||
		answers[0].PolicyRevision != strings.Repeat("a", 64) {
		t.Fatalf("the stop %+v", answers)
	}
	show("[Needs you", false)

	// a new question, kept
	overruns.set(testUrOverrunQuestion(9))
	screen.overrunSnapshot(ctx, view.overrunRead(ctx))
	open()
	send("\r")
	answers = overruns.answered()
	if len(answers) != 2 || answers[1].Answer != "keep" || answers[1].Revision != 9 || answers[1].PolicyRevision != "" {
		t.Fatalf("the keep %+v", answers)
	}

	// answered on another device while it is on the screen
	overruns.set(testUrOverrunQuestion(11))
	screen.overrunSnapshot(ctx, view.overrunRead(ctx))
	open()
	overruns.set(&sidecar.ComputeOverrunsView{CanAnswer: true, Providers: []*sidecar.ComputeProviderStatus{{Provider: "saygm", State: "kept", Revision: 12}}})
	screen.overrunSnapshot(ctx, view.overrunRead(ctx))
	show("[Needs you", false)
	if screen.input.focus != urHarnessFocusPrompt {
		t.Fatal("a closed question kept the keys")
	}

	// paused, and a device that may not answer
	paused := testUrOverrunQuestion(13)
	paused.Providers[1].State = "paused"
	overruns.set(paused)
	screen.overrunSnapshot(ctx, view.overrunRead(ctx))
	open()
	show("SayGM is paused for your network. It charged past a budget again before anyone answered. Keep using SayGM?", true)
	member := testUrOverrunQuestion(14)
	member.CanAnswer = false
	overruns.set(member)
	screen.overrunSnapshot(ctx, view.overrunRead(ctx))
	show("[Needs you", false)
	if len(overruns.answered()) != 2 {
		t.Fatalf("answers %+v", overruns.answered())
	}
}

// A question longer than the terminal is wide wraps above its choices, all of which show while the region has the rows. In a
// smaller one, of two rows or more, the row the person is on still shows (DESIGN-COMPUTE §44.5).
func TestUrHarnessConsoleWrapsAProviderOverrun(t *testing.T) {
	member := strings.Repeat("a", 36) + "@acme.example"
	question := testUrOverrunQuestion(7)
	question.Overruns[0].AgentName.Text = "agent of " + member
	overruns := &testUrOverruns{}
	overruns.set(question)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), overruns.register(t))
	cli, _, _ := newTestUrCli(daemon.socketPath)
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 4096)}
	renderer := sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Settings: sidecar.DefaultHarnessSettings(), Out: transcript})
	view := &urHarnessView{cli: cli, person: true, renderer: renderer, agent: &sidecar.HarnessAgentReply{Run: "run"}}
	screen := &urHarnessLiveScreen{view: view, settings: defaultUrHarnessConsoleSettings(), transcript: transcript}
	screen.refreshPills(t.Context())
	screen.overrunSnapshot(t.Context(), question)
	_, subject := screen.overrunPending()
	screen.open(t.Context(), urHarnessConsoleChoiceId{subject: subject, choice: "Needs you"})
	screen.input.selection = screen.input.takeover.rows[1].id
	const asked = "SayGM charged past a budget: $2.00, $1.95 past agent of "
	for _, size := range []urHarnessConsoleSize{{columns: 80, rows: 24}, {columns: 40, rows: 24}, {columns: 40, rows: 8}, {columns: 40, rows: 7}} {
		layout := screen.layout(size)
		first := slices.IndexFunc(layout.rows, func(row string) bool { return strings.HasSuffix(row, "Stop using") && strings.HasPrefix(row, "› ") })
		if first < 0 {
			t.Fatalf("%+v: the row the person is on is not shown in %q", size, layout.rows)
		}
		if size.rows < 24 {
			continue
		}
		if shown := strings.Join(layout.rows[:first-1], ""); shown != asked+member+"'s daily budget. Keep using SayGM?" || layout.rows[first-1] != "  Keep using" {
			t.Errorf("%+v: the question reads %q above %q", size, shown, layout.rows[first-1])
		}
	}
}

// The feed reads again when the daemon raises compute_overrun, without waiting out its interval, and ends with its
// terminal.
func TestUrHarnessConsoleReadsAnOverrunAsItIsRaised(t *testing.T) {
	overruns := &testUrOverruns{}
	overruns.set(&sidecar.ComputeOverrunsView{CanAnswer: true})
	raised := make(chan struct{})
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		overruns.register(t)(daemon)
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodEvents, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := sidecar.DaemonEventsParams{}
			if err := json.Unmarshal(call.Params, &params); err != nil {
				return nil, err
			}
			switch params.After {
			case "":
				return &sidecar.DaemonEventsReply{Cursor: "ring:1"}, nil
			case "ring:1":
				select {
				case <-raised:
					return &sidecar.DaemonEventsReply{Cursor: "ring:2", Events: []*sidecar.DaemonEvent{{Kind: string(sidecar.SidecarEventComputeOverrun)}}}, nil
				case <-ctx.Done():
				case <-call.SessionDone:
				}
				return nil, sidecar.ErrDaemonEventsCursor
			}
			select {
			case <-ctx.Done():
			case <-call.SessionDone:
			}
			return nil, sidecar.ErrDaemonEventsCursor
		}})
		if err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	feed := (&urHarnessView{cli: cli, person: true}).overrunFeed(ctx)
	next := func() *sidecar.ComputeOverrunsView {
		t.Helper()
		select {
		case view, ok := <-feed:
			if ok {
				return view
			}
		case <-ctx.Done():
		}
		t.Fatal("no read of the questions")
		return nil
	}
	if open := urHarnessOverrunsOpen(next()); len(open) != 0 {
		t.Fatalf("a question before any overrun: %+v", open)
	}
	overruns.set(testUrOverrunQuestion(3))
	close(raised)
	if open := urHarnessOverrunsOpen(next()); len(open) != 1 || open[0].Revision != 3 {
		t.Fatalf("after the event: %+v", open)
	}
	cancel()
	for range feed {
	}
	if agent := (&urHarnessView{cli: cli}).overrunFeed(t.Context()); agent != nil {
		t.Fatal("a view no person has reads the questions")
	}
}
