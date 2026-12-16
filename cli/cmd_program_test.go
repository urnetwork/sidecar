package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The ordinary CLI and daemon read the newest landed definitions from an enrolled member's signed vault.
func TestUrProgramListsSavedFavorites(t *testing.T) {
	world, running, _, record, vaultId, _ := hostedRecordNote(t, false)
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
	if removed := started.daemon.RemoveSidecar(networkId); removed != running {
		t.Fatal("the daemon lost the hosted Sidecar")
	}
	stdout.Reset()
	stderr.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--favorites"}); code == urExitOk || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), "no network") {
		t.Fatalf("unhosted favorites exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

// ur program ls --json prints the list's parts from the real daemon and vault, names the sources it could not read,
// and its text and part forms print the same programs.
func TestUrProgramLsJson(t *testing.T) {
	world, running, _, record, _, _ := hostedRecordNote(t, false)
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
	if !slices.Contains(view.Unavailable, sidecar.ProgramListUnavailable{Source: "schedules", Reason: "not_built"}) {
		t.Fatalf("unbuilt schedules unnamed: %+v", view.Unavailable)
	}
	if strings.ContainsRune(stdout.String(), '\u202e') || strings.Contains(stdout.String(), "Synthetic instructions") {
		t.Fatalf("ls --json printed a raw control or an agent's instructions: %q", stdout.String())
	}
	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "program", "ls", "--running", "--json"}); code != urExitOk || stdout.String() != "[]\n" {
		t.Fatalf("ls --running --json exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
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

// ur program registers ls, show, run, favorite, stop, notify, export, import and trust in its subcommand table, rejects
// anything else, relays nothing through the native host, and asks on /dev/tty for a person's act only where the daemon
// refuses it unconfirmed.
func TestUrProgramSubcommandTable(t *testing.T) {
	words := []string{}
	for _, subcommand := range urProgramSubcommands {
		words = append(words, strings.Join(subcommand.words, " "))
		if !strings.Contains(urProgramCommand.usage, subcommand.usage) {
			t.Fatalf("ur program's usage lacks %q", subcommand.usage)
		}
	}
	slices.Sort(words)
	if !slices.Equal(words, []string{"export", "favorite", "import", "ls", "notify", "run", "show", "stop", "trust"}) {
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
		sidecar.DaemonMethodProgramFavorite, sidecar.DaemonMethodProgramStop, sidecar.DaemonMethodProgramRun,
		sidecar.DaemonMethodProgramNotify, sidecar.DaemonMethodProgramFinishes} {
		if slices.Contains(nativeHostRelayedMethods, method) {
			t.Fatalf("native-host relays %s", method)
		}
	}
	cli, stdout, stderr := newTestUrCli("")
	for _, args := range [][]string{{"ur", "program"}, {"ur", "program", "rm", "synthetic"}, {"ur", "program", "ls", "--running", "--favorites"}} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.main(t.Context(), args); code != urExitUsage || stdout.Len() != 0 || !strings.Contains(stderr.String(), "ur program ls") {
			t.Fatalf("%v exit %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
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
