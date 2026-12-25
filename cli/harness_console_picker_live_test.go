//go:build darwin || linux

// Drive the foreground model chooser over the normal console connection.
package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Exercise the real foreground dispatcher, keyboard decoder, paint and control socket.
// Neither committing a choice nor leaving the picker submits the waiting prompt.
func TestUrHarnessConsolePickerDispatch(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	const local = "local-fixture-off"
	listing := func(task sidecar.PickerTask) *sidecar.InferModelsListing {
		source := &sidecar.InferModelsListing{Recommended: local, Entries: []*sidecar.InferModelsEntry{
			{Name: local, Provider: "local", Kind: sidecar.InferCatalogKindLocal, Signed: true, HarnessStrength: sidecar.HarnessStrengthStrong},
		}}
		var err error
		source.Picker, err = sidecar.BuildInferPicker(source, nil, task, false, "")
		if err != nil {
			t.Fatal(err)
		}
		return source
	}
	stand := &testUrModelsStand{replies: map[string][]any{
		sidecar.DaemonMethodModelsList: {listing(sidecar.PickerChat), listing(sidecar.PickerQuickFix), listing(sidecar.PickerQuickFix)},
	}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	underHarness := urModelsUnderHarness
	urModelsUnderHarness = func(context.Context, *sidecar.DaemonCall) bool { return false }
	t.Cleanup(func() { urModelsUnderHarness = underHarness })
	cli, _, _ := newTestUrCli(daemon.socketPath)
	view := &urHarnessView{cli: cli, person: true, agent: fake.agent}
	view.renderer = sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: &strings.Builder{}})
	screen := &urHarnessLiveScreen{view: view, transcript: &urHarnessConsoleTranscript{}, settings: defaultUrHarnessConsoleSettings()}
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	defer decoder.close()
	screen.input.lifetime = decoder.lifetime
	screen.refreshPills(t.Context())
	receive := func(event *urHarnessConsoleInputEvent) { screen.receive(t.Context(), event) }
	const open = "\x1b[B\x1b[C\r"
	decoder.feed([]byte("unsent"+open+"\x1b[C"), receive)
	display := screen.layout(urHarnessConsoleSize{columns: 132, rows: 24}).screen()
	if !strings.Contains(display, "Quick fixes") || !strings.Contains(display, "Local · free") {
		t.Fatalf("missing picker %q", display)
	}
	decoder.feed([]byte("\x1b[200~ignored\x1b[201~\r\r"), receive)
	if screen.input.focus != urHarnessFocusPrompt || screen.input.frame.draft != "unsent" || screen.modelTask != sidecar.PickerQuickFix {
		t.Fatal("saving a pick changed the draft or lost the type")
	}
	screen.layout(urHarnessConsoleSize{columns: 132, rows: 24})
	decoder.feed([]byte(open+"\x1b"), receive)
	decoder.expireEscape(decoder.escape, receive)
	calls, confirmed, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodModelsList, sidecar.DaemonMethodModelsList, sidecar.DaemonMethodModelsSet, sidecar.DaemonMethodModelsList}) || !confirmed[2] {
		t.Fatalf("unexpected calls %v, confirmed %v", calls, confirmed)
	}
	var saved sidecar.DaemonModelsSetParams
	var last sidecar.DaemonModelsListParams
	if json.Unmarshal(params[2], &saved) != nil || saved.Picks[string(sidecar.PickerQuickFix)] != local || json.Unmarshal(params[3], &last) != nil || last.Task != string(sidecar.PickerQuickFix) {
		t.Fatal("lost the selected type or worker")
	}
	if screen.input.focus != urHarnessFocusPrompt || screen.input.frame.draft != "unsent" || screen.input.frame.picker != nil ||
		len(fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 || len(fake.callsOf(sidecar.HarnessDaemonMethodModelSwitch)) != 0 {
		t.Fatal("picker submitted the draft or switched an active run")
	}
}

// Run the same console entry as bare ur. A detached view must save both
// the unsent draft and the task, even when Enter repeats in one read.
func TestUrHarnessConsolePickerRunner(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	fake.agent.Running = true
	catalog := testUrModelsListing()
	var err error
	catalog.Picker, err = sidecar.BuildInferPicker(catalog, nil, sidecar.PickerFiles, false, "")
	if err != nil {
		t.Fatal(err)
	}
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {catalog}}}
	saved := make(chan urHarnessConsoleSession, 1)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name:    urHarnessConsoleSessionMethod,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var params urHarnessConsoleSessionParams
				if err := json.Unmarshal(call.Params, &params); err != nil {
					return nil, err
				}
				if params.Save == nil {
					return &urHarnessConsoleSession{Agent: fake.agent.Agent, Run: fake.agent.Run, Task: sidecar.PickerFiles, Draft: "pending work"}, nil
				}
				saved <- *params.Save
				return nil, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
	})
	underHarness := urModelsUnderHarness
	urModelsUnderHarness = func(context.Context, *sidecar.DaemonCall) bool { return false }
	t.Cleanup(func() { urModelsUnderHarness = underHarness })
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.updateHost = &urUpdateHost{version: "unversioned"}
	var display strings.Builder
	input := make(chan []byte, 2)
	input <- []byte("\x1b[B\x1b[C\r")
	input <- []byte("\r\r\x04")
	close(input)
	terminal := &urHarnessConsoleTerminal{output: &display}
	if err := cli.runHarnessConsole(t.Context(), terminal, urHarnessConsoleSize{columns: 132, rows: 24}, urHarnessConsoleArgs{}, input); err != nil {
		t.Fatal(err)
	}
	calls, confirmed, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodModelsList, sidecar.DaemonMethodModelsSet}) || !confirmed[1] || !strings.Contains(display.String(), "Files and data") {
		t.Fatalf("lost picker or confirmed write: %v %v %q", calls, confirmed, display.String())
	}
	var received sidecar.DaemonModelsSetParams
	if json.Unmarshal(params[1], &received) != nil || received.Picks[string(sidecar.PickerFiles)] != catalog.Recommended || len(fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 || len(fake.callsOf(sidecar.HarnessDaemonMethodModelSwitch)) != 0 {
		t.Fatal("the entered row did not preserve the active run")
	}
	select {
	case session := <-saved:
		if session.Draft != "pending work" || session.Task != sidecar.PickerFiles || session.Agent != fake.agent.Agent || session.Run != fake.agent.Run {
			t.Fatalf("wrong session after detach: %+v", session)
		}
	default:
		t.Fatal("detach lost the pending draft")
	}
}

// Exercise the caller that gets a missing-default refusal from the daemon,
// displays the pick before creating a session, and resumes only on a new gesture.
func TestUrHarnessConsolePickerMissingDefault(t *testing.T) {
	testUrHarnessPickerMissingDefault(t, sidecar.PickerFiles, "")
}

// An explicit task takes precedence over a different remembered task.
func TestUrHarnessConsolePickerMissingDefaultExplicit(t *testing.T) {
	testUrHarnessPickerMissingDefault(t, sidecar.PickerOps, sidecar.PickerFiles)
}

// Retry only after the picker has saved a model for this task.
func testUrHarnessPickerMissingDefault(t *testing.T, remembered, explicit sidecar.PickerTask) {
	t.Helper()
	catalog := testUrModelsListing()
	var err error
	catalog.Picker, err = sidecar.BuildInferPicker(catalog, nil, sidecar.PickerFiles, false, "")
	if err != nil {
		t.Fatal(err)
	}
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {catalog}}}
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := append(stand.methods(), &sidecar.DaemonMethod{
			Name: sidecar.HarnessDaemonMethodAgent,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.record(sidecar.HarnessDaemonMethodAgent, call)
				calls, _, _ := stand.recorded()
				if !slices.Contains(calls, sidecar.DaemonMethodModelsSet) {
					return nil, sidecar.ErrInferPickRequired
				}
				return fake.agent, nil
			},
		}, &sidecar.DaemonMethod{
			Name: sidecar.HarnessDaemonMethodEvents,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				select {
				case <-call.SessionDone:
					return &sidecar.HarnessEventsReply{}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			},
		}, &sidecar.DaemonMethod{
			Name: sidecar.HarnessDaemonMethodPrompt,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.record(sidecar.HarnessDaemonMethodPrompt, call)
				return nil, sidecar.ErrHarnessPersonOnly
			},
		}, &sidecar.DaemonMethod{
			Name: urHarnessConsoleSessionMethod, Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urHarnessConsoleSession{Task: remembered}, nil
			},
		})
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	underHarness := urModelsUnderHarness
	urModelsUnderHarness = func(context.Context, *sidecar.DaemonCall) bool { return false }
	t.Cleanup(func() { urModelsUnderHarness = underHarness })
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.updateHost = &urUpdateHost{version: "unversioned"}
	var display strings.Builder
	terminal := &urHarnessConsoleTerminal{output: &display}
	input := make(chan []byte, 2)
	input <- []byte("\rdiscarded follow-on\r")
	input <- []byte("\x04")
	close(input)
	if err := cli.runHarnessConsole(t.Context(), terminal, urHarnessConsoleSize{columns: 132, rows: 24}, urHarnessConsoleArgs{task: string(explicit)}, input); err != nil {
		t.Fatal(err)
	}
	calls, confirmed, _ := stand.recorded()
	// the first list says that there is a model to pick, the second is the picker's
	if !slices.Equal(calls, []string{sidecar.DaemonMethodModelsList, sidecar.DaemonMethodModelsList, sidecar.DaemonMethodModelsSet}) || !confirmed[2] ||
		!strings.Contains(display.String(), sidecar.ErrInferPickRequired.Error()) || strings.Contains(display.String(), "discarded follow-on") {
		t.Fatalf("missing or bypassed initial pick %v %v %q", calls, confirmed, display.String())
	}
	opened := fake.callsOf(sidecar.HarnessDaemonMethodAgent)
	var initial, retry sidecar.HarnessAgentParams
	if len(opened) != 2 || json.Unmarshal(opened[0].params, &initial) != nil || initial.Task != string(sidecar.PickerFiles) ||
		json.Unmarshal(opened[1].params, &retry) != nil || retry.Task != string(sidecar.PickerFiles) || retry.Model != "" || retry.Agent != "" || !retry.Watch || len(fake.callsOf(sidecar.HarnessDaemonMethodPrompt)) != 0 {
		t.Fatal("the initial pick did not open a fresh, idle task session")
	}
}

// The encrypted local preference survives a lost draft. A peer on the same network has its own task.
func TestUrHarnessConsolePickerDeviceTask(t *testing.T) {
	world := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(world.Close)
	device := func(name string) *sidecar.Sidecar {
		settings := sidecar.DefaultSidecarSettings()
		settings.UserRoot = "picker.example"
		d, err := world.AddSidecarIn(name, sidecar.Id{0x42}, settings)
		if err != nil {
			t.Fatal(err)
		}
		return d.Sidecar()
	}
	first, second := device("first"), device("second")
	if urHarnessConsoleTask(first) != "" {
		t.Fatal("new device has a saved task")
	}
	if err := saveUrHarnessConsoleTask(first, sidecar.PickerResearch); err != nil {
		t.Fatal(err)
	}
	if err := saveUrHarnessConsoleTask(first, "prompt"); err == nil {
		t.Fatal("accepted a value outside the task list")
	}
	if urHarnessConsoleTask(first) != sidecar.PickerResearch || urHarnessConsoleTask(second) != "" {
		t.Fatal("the choice did not stay on the device")
	}
	store, err := first.LocalStore().Directory("console", "console")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create("task")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("research-extra")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if urHarnessConsoleTask(first) != "" {
		t.Fatal("a malformed task must use the default")
	}
}
