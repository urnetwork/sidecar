package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The ordinary CLI and daemon read the newest landed definitions from an enrolled member's signed vault.
func TestUrProgramListsSavedFavorites(t *testing.T) {
	world, running, _, record, vaultId, _ := hostedRecordNote(t)
	store, err := sidecar.NewProgramStore(record, nil)
	if err != nil {
		t.Fatal(err)
	}
	const instructions = "Private synthetic program instructions."
	first := sidecar.Program{
		Id: sidecar.NewId(), Kind: sidecar.ProgramKindPrompt, Name: "Old title", Entry: "entry", Trusted: true,
		Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{
			Name: "entry", Model: "example-model", Profile: sidecar.HarnessProfileLocal, Instructions: instructions,
		}, Role: "Reviewer"}},
	}
	put := func(program *sidecar.Program, replaces *sidecar.Id) sidecar.Id {
		t.Helper()
		ref, err := store.Put(world.ctx, &sidecar.ProgramPutArgs{
			Program: program, Replaces: replaces, Source: sidecar.RecordSourceApprover, Confirmed: true,
		})
		if err != nil || ref == nil || ref.LogId != vaultId || ref.Spooled {
			t.Fatalf("write synthetic program: %+v, %v", ref, err)
		}
		if err := record.Land(world.ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Fatal(err)
		}
		return ref.EntryId
	}
	oldId := put(&first, nil)
	first.Name, first.Favorite = "Saturday\u202e notes", true
	latestId := put(&first, &oldId)
	second := first
	second.Id, second.Name = sidecar.NewId(), "Former favorite"
	secondId := put(&second, nil)
	second.Favorite = false
	put(&second, &secondId)

	networkId := running.Identity().NetworkId
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
		if err := registerUrDaemonMethods(daemon, "test", &urDaemonNetwork{daemon: daemon}, osKeyStoreKeyFile,
			func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	cli.cwd = func() (string, error) { return directory, nil }
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--favorites"}); code != urExitOk {
		t.Fatalf("text command exit %d, stderr %q", code, stderr.String())
	}
	if got, want := stdout.String(), first.Id.String()+"  prompt  Saturday notes\n"; got != want {
		t.Fatalf("text saved favorites = %q, want %q", got, want)
	}

	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--favorites", "--json"}); code != urExitOk {
		t.Fatalf("JSON command exit %d, stderr %q", code, stderr.String())
	}
	var rows []sidecar.ProgramFavoriteRow
	want := []sidecar.ProgramFavoriteRow{{Id: first.Id, Name: first.Name, Kind: first.Kind}}
	if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil || !slices.Equal(rows, want) {
		t.Fatalf("JSON saved favorites = %+v, %v", rows, err)
	}
	var fields []map[string]json.RawMessage
	if err := json.Unmarshal(stdout.Bytes(), &fields); err != nil || len(fields) != 1 || len(fields[0]) != 3 {
		t.Fatalf("JSON row fields = %+v, %v", fields, err)
	}
	if strings.ContainsRune(stdout.String(), '\u202e') || !strings.Contains(stdout.String(), `\u202e`) {
		t.Fatalf("JSON did not escape the title's direction control: %q", stdout.String())
	}

	entries, _ := record.Reader().EntriesOfKinds(vaultId, 0, sidecar.RecordKindProgram)
	if len(entries) != 4 {
		t.Fatalf("listing changed the number of landed program versions: got %d, want 4", len(entries))
	}
	first.Favorite = false
	put(&first, &latestId)
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--favorites", "--json"}); code != urExitOk || stdout.String() != "[]\n" {
		t.Fatalf("empty favorites exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	// the person's star over the real daemon and vault; a terminal stands by in case the daemon reads a harness above
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "favorite", second.Id.String()}); code != urExitOk ||
		stdout.String() != "Program "+second.Id.String()+" is in your favorites.\n" {
		t.Fatalf("favorite exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if err := record.Flush(world.ctx); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--favorites", "--json"}); code != urExitOk {
		t.Fatalf("favorites after the star exit %d, stderr %q", code, stderr.String())
	}
	want = []sidecar.ProgramFavoriteRow{{Id: second.Id, Name: second.Name, Kind: second.Kind}}
	if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil || !slices.Equal(rows, want) {
		t.Fatalf("favorites after the star = %+v, %v", rows, err)
	}
	if entries, _ := record.Reader().EntriesOfKinds(vaultId, 0, sidecar.RecordKindProgram); len(entries) != 6 {
		t.Fatalf("the star wrote %d versions in all, want 6", len(entries))
	}
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "show", first.Id.String(), "--json"}); code != urExitOk {
		t.Fatalf("show exit %d, stderr %q", code, stderr.String())
	}
	page := &sidecar.ProgramPage{}
	if err := json.Unmarshal(stdout.Bytes(), page); err != nil || page.Program == nil || page.Program.Id != first.Id ||
		len(page.Nodes) != 1 || page.Nodes[0].Role != "Reviewer" || strings.Contains(stdout.String(), instructions) {
		t.Fatalf("show = %s, %v", stdout.String(), err)
	}
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "stop", first.Id.String()}); code != urExitOk ||
		!strings.HasPrefix(stdout.String(), "Stopped 0 agents on this device.\n") {
		t.Fatalf("stop exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	for _, args := range [][]string{{first.Id.String(), "synthetic"}, {first.Id.String(), sidecar.NewId().String()}} {
		stderr.Reset()
		if code := cli.main(world.ctx, append([]string{"ur", "program", "keep"}, args...)); code == urExitOk || stderr.Len() == 0 {
			t.Fatalf("keep %v exit %d, stderr %q", args, code, stderr.String())
		}
	}
	if removed := started.daemon.RemoveSidecar(networkId); removed != running {
		t.Fatal("the daemon lost the hosted Sidecar")
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--favorites"}); code == urExitOk || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), "nobody is signed in") {
		t.Fatalf("unhosted favorites exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

// ur program ls --json prints the list's parts from the real daemon and vault, names the sources it could not read,
// and its text and part forms print the same programs.
func TestUrProgramLsJson(t *testing.T) {
	world, running, _, record, _, _ := hostedRecordNote(t)
	store, err := sidecar.NewProgramStore(record, nil)
	if err != nil {
		t.Fatal(err)
	}
	program := &sidecar.Program{
		Id: sidecar.NewId(), Kind: sidecar.ProgramKindPrompt, Name: "Weekly\u202e digest", Description: "Summarizes the week.",
		Entry: "entry", Trusted: true,
		Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{
			Name: "entry", Model: "example-model", Profile: sidecar.HarnessProfileLocal, Instructions: "Synthetic instructions.",
		}, Role: "Writer"}},
	}
	ref, err := store.Put(world.ctx, &sidecar.ProgramPutArgs{Program: program, Source: sidecar.RecordSourceApprover, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Land(world.ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}
	networkId := running.Identity().NetworkId
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
		if err := registerUrDaemonMethods(daemon, "test", &urDaemonNetwork{daemon: daemon}, osKeyStoreKeyFile,
			func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
	defer started.daemon.RemoveSidecar(networkId)
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	cli.cwd = func() (string, error) { return directory, nil }
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--json"}); code != urExitOk {
		t.Fatalf("ls --json exit %d, stderr %q", code, stderr.String())
	}
	view := &sidecar.ProgramListView{}
	if err := json.Unmarshal(stdout.Bytes(), view); err != nil {
		t.Fatal(err)
	}
	if len(view.All) != 1 || view.All[0].Id != program.Id || view.All[0].Name != program.Name || view.All[0].AgentsTotal != 1 ||
		len(view.Running) != 0 || len(view.Favorites) != 0 {
		t.Fatalf("ls --json = %s", stdout.String())
	}
	if view.Scheduled == nil || len(view.Scheduled) != 0 || slices.ContainsFunc(view.Unavailable, func(source sidecar.ProgramListUnavailable) bool {
		return source.Source == "schedules"
	}) {
		t.Fatalf("the enrolled daemon did not read the empty schedule list: %s", stdout.String())
	}
	if !slices.Contains(view.Unavailable, sidecar.ProgramListUnavailable{Source: "spend", Reason: "unavailable"}) {
		t.Fatalf("unavailable spend unnamed: %+v", view.Unavailable)
	}
	if strings.ContainsRune(stdout.String(), '\u202e') || strings.Contains(stdout.String(), "Synthetic instructions") {
		t.Fatalf("ls --json printed a raw control or an agent's instructions: %q", stdout.String())
	}
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--running", "--json"}); code != urExitOk || stdout.String() != "[]\n" {
		t.Fatalf("ls --running --json exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--scheduled", "--json"}); code != urExitOk || stdout.String() != "[]\n" {
		t.Fatalf("ls --scheduled --json exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--search=DIGEST"}); code != urExitOk {
		t.Fatalf("ls --search exit %d, stderr %q", code, stderr.String())
	}
	text := stdout.String()
	if !strings.Contains(text, "All\n  "+program.Id.String()+"  prompt  Weekly digest  0 of 1 running") ||
		!strings.Contains(text, "Not shown: ") || strings.ContainsRune(text, '\u202e') {
		t.Fatalf("ls text = %q", text)
	}
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--search=absent"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "All\n  none\n") {
		t.Fatalf("ls --search with no match exit %d, stdout %q", code, stdout.String())
	}
}

// A program or a schedule that a removed device's entry stops says so, and by which device; any state this ur does not
// know reads as off, and neither prints a next run.
func TestUrProgramSaysWhyItIsOff(t *testing.T) {
	device, next := sidecar.NewId().String(), time.UnixMilli(1_800_000_000_000)
	row := func(state string, schedule *sidecar.ProgramListSchedule) *sidecar.ProgramListRow {
		row := &sidecar.ProgramListRow{Id: sidecar.NewId(), Name: "Digest", Trusted: true, State: state, Schedule: schedule}
		if state != "" {
			row.UncheckedDevice = device
		}
		return row
	}
	schedule := func(state string) *sidecar.ProgramListSchedule {
		return &sidecar.ProgramListSchedule{State: state, UncheckedDevice: device, NextRun: next}
	}
	off := "Off. Set up on " + device + ", which was removed. Turn it on again to use it."
	for _, c := range []struct {
		row  *sidecar.ProgramListRow
		want string
		next bool
	}{
		{row: row("", schedule(sidecar.ProgramStateActive)), next: true},
		{row: row("", schedule(sidecar.ProgramStateOffUnchecked)), want: off},
		{row: row("", schedule(sidecar.ProgramStateOff)), want: "schedule: Off."},
		{row: row("", schedule("a state of a later version")), want: "schedule: Off."},
		{row: row(sidecar.ProgramStateOffUnchecked, schedule(sidecar.ProgramStateOffUnchecked)), want: "Its newest text is from " + device + ", which was removed."},
	} {
		text := urProgramRowText(c.row)
		if !strings.Contains(text, c.want) || strings.Contains(text, "next ") != c.next {
			t.Errorf("a row of state %q with a schedule of state %q: %q", c.row.State, c.row.Schedule.State, text)
		}
	}
}

// A schedule that waits for the person says why, in words, with the whole command that goes on, and one that goes on says
// what became of its last run. No text of a record acts on the terminal or leaves its quotes.
func TestUrProgramSaysWhatAScheduleWaitsFor(t *testing.T) {
	id, runner := sidecar.NewId(), sidecar.NewId()
	last := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	note := func(schedule sidecar.ProgramListSchedule) string {
		schedule.Trigger, schedule.Zone, schedule.Runner, schedule.LastTime = "daily 07:00", "America/Chicago", runner.String(), last
		row := &sidecar.ProgramListRow{Id: id, Name: "Digest", Trusted: true, Schedule: &schedule}
		// one that was turned off while it was paused is off, and its row says that alone
		isPaused := schedule.Paused && schedule.State != sidecar.ProgramStateOff
		if text := urProgramRowText(row); strings.Contains(text, "  paused") != isPaused || schedule.WaitsOn != "" && strings.Contains(text, schedule.WaitsOn) {
			t.Errorf("the row of %+v: %q", schedule, text)
		}
		return urProgramScheduleNote(row)
	}
	again := "ur program schedule " + id.String() + " 'daily 07:00' --zone='America/Chicago' --runner='" + runner.String() + "'"
	seen := map[string]bool{}
	for reason, want := range map[string]string{
		sidecar.ProgramScheduleReasonApproval: "your approval no longer covers", sidecar.ProgramScheduleReasonModel: "AI model can't be used",
		sidecar.ProgramScheduleReasonBudget: "--month-nano-usd", sidecar.ProgramScheduleReasonBalance: "ur compute buy",
		sidecar.ProgramScheduleReasonProgram: "can't start as it is", "a reason of a later version": "Paused. ", "": "Paused. ",
	} {
		text := note(sidecar.ProgramListSchedule{State: sidecar.ProgramStatePaused, Paused: true, WaitsOn: reason})
		if !strings.HasPrefix(text, "Paused") || !strings.Contains(text, want) || !strings.HasSuffix(text, ": "+again) || want != "Paused. " && seen[text] {
			t.Errorf("waiting on %q: %q", reason, text)
		}
		seen[text] = true
	}
	for _, c := range []struct {
		schedule sidecar.ProgramListSchedule
		want     string
	}{
		{schedule: sidecar.ProgramListSchedule{LastReason: sidecar.ProgramScheduleReasonProvider}, want: "The run due 2026-12-20 07:00Z failed: the AI model couldn't be reached."},
		{schedule: sidecar.ProgramListSchedule{LastReason: sidecar.ProgramScheduleReasonUnanswered}, want: "The run due 2026-12-20 07:00Z was stopped"},
		{schedule: sidecar.ProgramListSchedule{LastReason: "a reason of a later version"}, want: "The run due 2026-12-20 07:00Z ended before it was done."},
		{schedule: sidecar.ProgramListSchedule{LastOutcome: sidecar.ProgramScheduleSkippedBusy}, want: "The run due 2026-12-20 07:00Z was skipped"},
		{schedule: sidecar.ProgramListSchedule{LastOutcome: sidecar.ProgramScheduleCompleted}},
		{schedule: sidecar.ProgramListSchedule{State: sidecar.ProgramStateOff, Paused: true}},
	} {
		if text := note(c.schedule); !strings.HasPrefix(text, c.want) || (c.want == "") != (text == "") {
			t.Errorf("%+v: %q", c.schedule, text)
		}
	}
	hostile := urProgramScheduleAgain(id, &sidecar.ProgramListSchedule{Trigger: "daily 07:00'; rm -r ~ \x1b[2J"})
	if strings.ContainsRune(hostile, '\x1b') || !strings.Contains(hostile, `'daily 07:00'\''; rm -r ~`) {
		t.Errorf("a hostile trigger: %q", hostile)
	}
}

// A change of this device's that another device's overtook is told below the schedule, in the list and on the program's own
// page, whatever state the schedule is in, and no text of the answer acts on the terminal.
func TestUrProgramSaysThatAChangeWasOvertaken(t *testing.T) {
	id, phone := sidecar.NewId(), sidecar.NewId()
	made := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	var schedule *sidecar.ProgramListSchedule
	row := func() *sidecar.ProgramListRow {
		return &sidecar.ProgramListRow{Id: id, Name: "Digest", Trusted: true, State: schedule.State, Schedule: schedule}
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: sidecar.DaemonMethodProgramList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &sidecar.ProgramListView{All: []*sidecar.ProgramListRow{row()}}, nil
			}},
			{Name: sidecar.DaemonMethodProgramShow, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &sidecar.ProgramPage{Program: row(), Schedule: schedule}, nil
			}},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	overtook := "Your change of this schedule of 2026-12-20 07:00Z was overtaken by one from " + phone.String() + "."
	for _, c := range []struct {
		state     string
		overtaken *sidecar.ProgramScheduleOvertaken
		want      string
	}{
		{state: sidecar.ProgramStateActive, overtaken: &sidecar.ProgramScheduleOvertaken{Time: made, Device: phone.String()}, want: overtook},
		{state: sidecar.ProgramStateOff, overtaken: &sidecar.ProgramScheduleOvertaken{Time: made, Device: phone.String()}, want: overtook},
		{state: sidecar.ProgramStatePaused, overtaken: &sidecar.ProgramScheduleOvertaken{Time: made},
			want: "Your change of this schedule of 2026-12-20 07:00Z doesn't count"},
		{state: sidecar.ProgramStateActive, overtaken: &sidecar.ProgramScheduleOvertaken{Time: made, Device: "phone\x1b[2J"},
			want: "Your change of this schedule of 2026-12-20 07:00Z was overtaken"},
		{state: sidecar.ProgramStateActive},
	} {
		schedule = &sidecar.ProgramListSchedule{ProgramId: id, State: c.state, Trigger: "daily 07:00", Overtaken: c.overtaken}
		for _, args := range [][]string{{"ur", "program", "ls"}, {"ur", "program", "show", id.String()}} {
			cli, stdout, stderr := newTestUrCli(daemon.socketPath)
			if code := cli.main(t.Context(), args); code != urExitOk {
				t.Fatalf("%v: exit %d: %q", args, code, stderr)
			}
			if out := stdout.String(); strings.ContainsRune(out, '\x1b') || strings.Contains(out, "Your change") != (c.want != "") || !strings.Contains(out, c.want) {
				t.Errorf("%v of %+v: %q", args, c.overtaken, out)
			}
		}
	}
}

// Every program command, including templates and schedules, has a unique entry in the subcommand table.
// The CLI refuses unknown commands, relays nothing through the native host, and asks on /dev/tty for a person's act only
// where the daemon refuses it unconfirmed.
func TestUrProgramSubcommandTable(t *testing.T) {
	words := []string{}
	for _, subcommand := range urProgramSubcommands {
		words = append(words, strings.Join(subcommand.words, " "))
		if !strings.Contains(urProgramCommand.usage, subcommand.usage) {
			t.Fatalf("ur program's usage lacks %q", subcommand.usage)
		}
	}
	slices.Sort(words)
	if !slices.Equal(words, []string{"checks", "edit", "export", "favorite", "import", "keep", "ls", "narrow", "new", "notify", "pick", "refine", "run", "schedule", "share", "show", "stop", "templates", "trust", "unschedule", "unshare", "update"}) {
		t.Fatalf("ur program subcommands = %v", words)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("a second ur program ls registered")
			}
		}()
		registerUrProgramSubcommand(&urProgramSubcommand{words: []string{"ls"}, usage: "  ur program ls", run: runUrProgramLs})
	}()
	for _, method := range []string{sidecar.DaemonMethodProgramList, sidecar.DaemonMethodProgramShow,
		sidecar.DaemonMethodProgramFavorite, sidecar.DaemonMethodProgramStop, sidecar.DaemonMethodProgramKeep, sidecar.DaemonMethodProgramRun,
		sidecar.DaemonMethodProgramNotify, sidecar.DaemonMethodProgramFinishes,
		sidecar.DaemonMethodProgramTemplatePreview, sidecar.DaemonMethodProgramTemplateInstall,
		sidecar.DaemonMethodProgramScheduleReview, sidecar.DaemonMethodProgramSchedule, sidecar.DaemonMethodProgramUnschedule} {
		if slices.Contains(nativeHostRelayedMethods, method) {
			t.Fatalf("native-host relays %s", method)
		}
	}
	cli, stdout, stderr := newTestUrCli("")
	for _, row := range []struct {
		args []string
		says string
	}{
		{args: []string{"ur", "program"}, says: "ur program needs one of its commands: "},
		{args: []string{"ur", "program", "rm", "synthetic"}, says: "ur program has no command \"rm\""},
		{args: []string{"ur", "program", "ls", "--running", "--favorites"}, says: "ur program ls [--running | "},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.main(t.Context(), row.args); code != urExitUsage || stdout.Len() != 0 || !strings.Contains(stderr.String(), row.says) {
			t.Fatalf("%v exit %d, stdout %q, stderr %q", row.args, code, stdout.String(), stderr.String())
		}
	}

	// a daemon that refuses the star unconfirmed, as it does under a harness
	calls := []bool{}
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodProgramFavorite,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				calls = append(calls, call.Confirmed)
				if !call.Confirmed {
					return nil, sidecar.ErrProgramPersonAct
				}
				return &sidecar.DaemonProgramFavoriteReply{Favorite: true, Changed: true}, nil
			}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr = newTestUrCli(started.socketPath)
	program := sidecar.NewId().String()
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "program", "favorite", program}); code != urExitOk ||
		stdout.String() != "Nothing changed.\n" || !slices.Equal(calls, []bool{false}) ||
		!strings.Contains(tty.written.String(), "Add program "+program+" to your favorites?") {
		t.Fatalf("a no on the terminal: exit %d, stdout %q, stderr %q, calls %v", code, stdout.String(), stderr.String(), calls)
	}
	stdout.Reset()
	tty.lines = []string{"y"}
	if code := cli.main(t.Context(), []string{"ur", "program", "favorite", program}); code != urExitOk ||
		stdout.String() != "Program "+program+" is in your favorites.\n" || !slices.Equal(calls, []bool{false, false, true}) {
		t.Fatalf("a yes on the terminal: exit %d, stdout %q, stderr %q, calls %v", code, stdout.String(), stderr.String(), calls)
	}
	stdout.Reset()
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code := cli.main(t.Context(), []string{"ur", "program", "favorite", program}); code == urExitOk || stdout.Len() != 0 ||
		!slices.Equal(calls, []bool{false, false, true, false}) {
		t.Fatalf("no terminal: exit %d, stdout %q, calls %v", code, stdout.String(), calls)
	}
}

// A fake program list for ur program's status views: one program whose run on this device reports a plan with an item
// list, and a page of that list's items.
func testUrProgramStatusList(t *testing.T, now time.Time, elsewhere ...*sidecar.ProgramListAgent) (*sidecar.ProgramList, *sidecar.Program, sidecar.Id) {
	t.Helper()
	self := sidecar.NewId()
	program := &sidecar.Program{Id: sidecar.NewId(), Kind: sidecar.ProgramKindPrompt, Name: "Repo\u202e migration", Entry: "migrator",
		Trusted: true, Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{Name: "migrator", Model: "example-model",
			Profile: sidecar.HarnessProfileLocal}, Role: "Migrator"}}}
	runId, agentId := sidecar.NewId(), sidecar.NewId()
	work := &sidecar.AgentWorkSnapshot{}
	if err := json.Unmarshal([]byte(`{"goal":"Migrate the repos","goal_revision":1,"revision":2,"source":"agent",
		"updated":"`+now.Add(-time.Minute).Format(time.RFC3339)+`","counts":{"done":1,"doing":1},
		"steps":[{"id":"scan","title":"Scan","state":"done"},{"id":"migrate","title":"Migrate","state":"doing",
		"items":{"known":2,"total":3,"counts":{"done":1,"failed":1},"problem_items":[{"id":"r2","name":"search-ui","state":"failed","note":"tests time out"}]}}]}`),
		work); err != nil {
		t.Fatal(err)
	}
	page := &sidecar.HarnessWorkItemPage{}
	if err := json.Unmarshal([]byte(`{"summary":{"known":2,"total":3,"counts":{"done":1,"failed":1}},
		"items":[{"id":"r1","name":"billing-api","state":"done"},{"id":"r2","name":"search-ui","state":"failed","note":"tests time out"}],
		"cursor":"next-page"}`), page); err != nil {
		t.Fatal(err)
	}
	for _, agent := range elsewhere {
		agent.Program = program.Id
	}
	fraction := 0.75
	progress := sidecar.AgentWorkProgress{Kind: sidecar.AgentWorkProgressSteps, Goal: work.Goal, Done: 1, Open: 1, Total: 2,
		Fraction: &fraction, Source: "agent", Updated: now.Add(-time.Minute)}
	local := &sidecar.ProgramLocalAgent{
		AgentId: agentId, Name: "migrator", Program: program.Id, Model: "example-model", Running: true, Abort: func() {},
		RunId: runId,
		Measured: &sidecar.AgentWorkMember{AgentId: agentId, RunId: runId, ScopeRunId: runId, DeviceId: self, Reachable: true,
			Running: true, Busy: sidecar.AgentStateWorking, Activity: "running go test", LastActive: now, Progress: &progress,
			Attention: []sidecar.AgentWorkAttention{{Kind: sidecar.AgentWorkAttentionApproval, Id: "approval-1", At: now}}},
		Plan: func() (*sidecar.HarnessWorkUpdate, error) {
			return &sidecar.HarnessWorkUpdate{RunId: runId, Revision: 2, Work: work}, nil
		},
		Items: func(query sidecar.HarnessWorkItemQuery) (*sidecar.HarnessWorkItemPage, error) {
			if query.Step != "migrate" {
				return nil, errors.New("no such step")
			}
			return page, nil
		},
	}
	list, err := sidecar.NewProgramList(&sidecar.ProgramListSources{
		Definitions: func(ctx context.Context) ([]*sidecar.ProgramVersion, error) {
			return []*sidecar.ProgramVersion{{Program: program, EntryId: sidecar.NewId()}}, nil
		},
		Agents:      func(ctx context.Context) ([]*sidecar.ProgramListAgent, error) { return elsewhere, nil },
		LocalAgents: func() ([]*sidecar.ProgramLocalAgent, error) { return []*sidecar.ProgramLocalAgent{local}, nil },
		Shares: func(ctx context.Context) ([]*sidecar.ProgramListShare, error) {
			return []*sidecar.ProgramListShare{{ProgramId: program.Id, ShareId: "whole", Host: "programs-whole",
				Audience: sidecar.ProgramShareAudienceNameTeam, AudienceNow: sidecar.ProgramShareAudienceNameTeam},
				{ProgramId: program.Id, ShareId: "pruned", Host: "programs-pruned", Unavailable: true,
					Audience: sidecar.ProgramShareAudienceNameAnyone, AudienceNow: sidecar.ProgramShareAudienceNameAnyone}}, nil
		},
		Threads: func(ctx context.Context) ([]*sidecar.ThreadVersion, error) {
			thread := &sidecar.Thread{Id: sidecar.NewId(), State: sidecar.ThreadStateOpen, Kind: sidecar.ThreadKindProblem, Title: "Compiler missing", Why: "Cannot build", Where: sidecar.ThreadWhere{Message: program.Id.String()}}
			return []*sidecar.ThreadVersion{{Thread: thread, Flagged: true, ProblemRunIds: []sidecar.Id{runId}}}, nil
		},
		Tagged:    func() bool { return false },
		SidecarId: self,
		Now:       func() time.Time { return now },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return list, program, runId
}

// ur program ls and show over the daemon's program methods print a program's busy dot, bar and words, Needs you, the
// shown run's plan as a checklist with its failed items, and show --items pages a step's items; --json prints the
// versioned status object and the item page, all terminal-safe.
func TestUrProgramShowsStatusAndItems(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	list, program, runId := testUrProgramStatusList(t, now)
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		for _, method := range sidecar.NewDaemonProgramMethods(&sidecar.DaemonProgramArgs{
			List: func(ctx context.Context, call *sidecar.DaemonCall, network string) (*sidecar.ProgramList, error) {
				return list, nil
			},
		}) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	cli.cwd = func() (string, error) { return directory, nil }
	if code := cli.main(t.Context(), []string{"ur", "program", "ls", "--running"}); code != urExitOk {
		t.Fatalf("ls exit %d, stderr %q", code, stderr.String())
	}
	if want := "  ● Working  [########--] 1 of 2 steps finished  needs you (1)\n"; !strings.Contains(stdout.String(), want) ||
		!strings.Contains(stdout.String(), "1 problem") || !strings.Contains(stdout.String(), program.Id.String()+"  prompt  Repo migration  1 of 1 running") {
		t.Fatalf("ls = %q", stdout.String())
	}

	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "show", program.Id.String()}); code != urExitOk {
		t.Fatalf("show exit %d, stderr %q", code, stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{
		"Problem (untrusted text): Compiler missing — Cannot build (1 run)\n",
		"Status: ● Working  [########--] 1 of 2 steps finished  needs you (1)  running go test\n",
		"needs you (1) · oldest approval since 2026-12-15 12:00Z",
		"Reported by the program · Migrate the repos\n  [Done] Scan\n",
		"  [Doing] Migrate · 2 of 3 items finished · 1 failed\n      [Failed] search-ui · tests time out\n",
		"Shared at programs-whole with your network's members: whole\n" +
			"Shared at programs-pruned with any URnetwork account: pruned\n  unavailable: a piece of its file was removed, so its link answers 404\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("show lacks %q:\n%s", want, text)
		}
	}
	if strings.ContainsRune(text, '\u202e') {
		t.Fatalf("show printed a raw direction control: %q", text)
	}

	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "show", program.Id.String(), "--json"}); code != urExitOk {
		t.Fatalf("show --json exit %d, stderr %q", code, stderr.String())
	}
	page := struct {
		Status   map[string]json.RawMessage   `json:"status"`
		Work     *sidecar.AgentWorkSnapshot   `json:"work"`
		Problems []*sidecar.HarnessThreadView `json:"problems"`
	}{}
	if err := json.Unmarshal(stdout.Bytes(), &page); err != nil || string(page.Status["v"]) != "1" ||
		string(page.Status["run"]) != `"`+runId.String()+`"` || string(page.Status["needs_you"]) != "1" ||
		page.Work == nil || page.Work.Goal != "Migrate the repos" {
		t.Fatalf("show --json = %s, %v", stdout.String(), err)
	}
	if len(page.Problems) != 1 || !slices.Equal(page.Problems[0].ProblemRunIds, []string{runId.String()}) {
		t.Fatalf("show --json has the problems %+v", page.Problems)
	} else if id, err := sidecar.ParseId(page.Problems[0].Id); err != nil || id.String() != page.Problems[0].Id {
		t.Fatalf("the problem's id reads %q, %v", page.Problems[0].Id, err)
	}

	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "show", program.Id.String(), "--items=migrate"}); code != urExitOk {
		t.Fatalf("show --items exit %d, stderr %q", code, stderr.String())
	}
	if want := "Items of migrate in run " + runId.String() + " · 2 of 3 finished · 1 failed\n  [Done] billing-api\n" +
		"  [Failed] search-ui · tests time out\nMore: ur program show " + program.Id.String() + " --items=migrate --cursor=next-page\n"; stdout.String() != want {
		t.Fatalf("show --items = %q, want %q", stdout.String(), want)
	}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "show", program.Id.String(), "--items=migrate", "--json"}); code != urExitOk {
		t.Fatalf("show --items --json exit %d, stderr %q", code, stderr.String())
	}
	items := &sidecar.ProgramItemsPage{}
	if err := json.Unmarshal(stdout.Bytes(), items); err != nil || items.Run != runId || items.Step != "migrate" ||
		items.Page == nil || len(items.Page.Items) != 2 || items.Page.Cursor != "next-page" {
		t.Fatalf("show --items --json = %s, %v", stdout.String(), err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "program", "show", program.Id.String(), "--items=absent"}); code == urExitOk ||
		stdout.Len() != 0 || !strings.Contains(stderr.String(), "no such step") {
		t.Fatalf("an unknown step: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

// A program that works on while one of its devices is away keeps its dot, says how many devices are away, and show names
// each one.
func TestUrProgramShowNamesUnreachableDevices(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	list, program, _ := testUrProgramStatusList(t, now, &sidecar.ProgramListAgent{Name: "tester", AgentId: sidecar.NewId(),
		SidecarId: sidecar.NewId(), Host: "build1", Model: "example-model", Parent: "migrator", Started: now.Add(-time.Hour),
		State: sidecar.AgentStateWorking, StatusTime: now.Add(-20 * time.Minute), RunId: sidecar.NewId()})
	directory := shortTestDirectory(t)
	started := startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		for _, method := range sidecar.NewDaemonProgramMethods(&sidecar.DaemonProgramArgs{
			List: func(ctx context.Context, call *sidecar.DaemonCall, network string) (*sidecar.ProgramList, error) {
				return list, nil
			},
		}) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	cli.cwd = func() (string, error) { return directory, nil }
	if code := cli.main(t.Context(), []string{"ur", "program", "show", program.Id.String()}); code != urExitOk {
		t.Fatalf("show exit %d, stderr %q", code, stderr.String())
	}
	text := stdout.String()
	if !strings.Contains(text, "Status: ● Working") || !strings.Contains(text, "  1 device offline") || !strings.Contains(text, "\nCan't reach: build1\n") {
		t.Fatalf("show with build1 away:\n%s", text)
	}
}

// show draws a plan's graph from its steps: the lanes that run at once, what each step needs or is blocked by, and the
// critical path. A plan with no graph prints none of it.
func TestUrProgramShowsPlanGraph(t *testing.T) {
	work := &sidecar.AgentWorkPlan{Goal: "Cut the release", Steps: []sidecar.AgentWorkStep{
		{Id: "A", Title: "Changelog", State: sidecar.AgentWorkDone, Estimate: 2},
		{Id: "B", Title: "Docs", State: sidecar.AgentWorkFailed, Estimate: 4},
		{Id: "C", Title: "Tag", State: sidecar.AgentWorkTodo, After: []string{"A", "B"}, Estimate: 3},
		{Id: "D", Title: "Announce", State: sidecar.AgentWorkDone, After: []string{"A"}, Estimate: 2},
	}}
	graph, err := work.Graph()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"goal": work.Goal, "steps": work.Steps, "graph": graph})
	if err != nil {
		t.Fatal(err)
	}
	plan := &sidecar.AgentWorkSnapshot{}
	if err := json.Unmarshal(data, plan); err != nil {
		t.Fatal(err)
	}
	want := []string{"Lane 1 · A · B", "Lane 2 · C · D", "  C needs A, B", "  C is blocked by B", "  D needs A"}
	lines := urProgramGraph(plan)
	if len(lines) != 6 || !slices.Equal(lines[:5], want) || !strings.HasPrefix(lines[5], "Critical path · ") {
		t.Fatalf("the graph's lines %q", lines)
	}
	if plan.Graph = nil; len(urProgramGraph(plan)) != 0 {
		t.Fatal("a plan with no graph drew one")
	}
}

// The list says of an import that its repository was removed, which nothing else in its row does.
func TestUrProgramListSaysWhatIsRemoved(t *testing.T) {
	for _, removed := range []bool{false, true} {
		text := urProgramRowText(&sidecar.ProgramListRow{Name: "digest", Kind: sidecar.ProgramKindImport, Removed: removed})
		if strings.Contains(text, "  removed") != removed {
			t.Errorf("an import that is removed %t reads %q", removed, text)
		}
	}
}

// The list says of a scheduled program when it runs next, and what came of its last run where that didn't run to its end
// (DESIGN-COMPUTE §29.10).
func TestUrProgramListSaysWhatTheLastRunCameTo(t *testing.T) {
	next := time.Date(2026, 3, 9, 7, 0, 0, 0, time.UTC)
	for outcome, want := range map[string]string{
		"":                                      "next 2026-03-09 07:00Z  untrusted",
		sidecar.ProgramScheduleRunning:          "next 2026-03-09 07:00Z  untrusted",
		sidecar.ProgramScheduleCompleted:        "next 2026-03-09 07:00Z  untrusted",
		sidecar.ProgramScheduleSkippedLate:      "next 2026-03-09 07:00Z  last run skipped, its runner was off  untrusted",
		sidecar.ProgramScheduleSkippedBusy:      "next 2026-03-09 07:00Z  last run skipped, the one before was still going  untrusted",
		sidecar.ProgramScheduleSkippedLimit:     "next 2026-03-09 07:00Z  last run skipped, the day's limit was reached  untrusted",
		sidecar.ProgramSchedulePausedTimeout:    "next 2026-03-09 07:00Z  last run stopped, nobody answered in time  untrusted",
		sidecar.ProgramScheduleStopped:          "next 2026-03-09 07:00Z  last run stopped before its end  untrusted",
		sidecar.ProgramScheduleStoppedPlanLimit: "next 2026-03-09 07:00Z  last run stopped, your plan reached its limit  untrusted",
		sidecar.ProgramScheduleStoppedPlanEnded: "next 2026-03-09 07:00Z  last run stopped, your plan's login or model was unavailable  untrusted",
	} {
		row := &sidecar.ProgramListRow{Name: "digest", Schedule: &sidecar.ProgramListSchedule{NextRun: next, LastOutcome: outcome}}
		if text := urProgramRowText(row); !strings.HasSuffix(text, "0 of 0 running  "+want) {
			t.Errorf("a schedule whose last run is %q reads %q", outcome, text)
		}
	}
}
