package main

import (
	"encoding/json"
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

// Neither the wider list nor a favorite write is registered on the command line.
func TestUrProgramRejectsOtherCommands(t *testing.T) {
	cli, stdout, stderr := newTestUrCli("")
	for _, args := range [][]string{{"ur", "program", "ls"}, {"ur", "program", "favorite", "synthetic"}} {
		stdout.Reset()
		stderr.Reset()
		if code := cli.main(t.Context(), args); code != urExitUsage || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), "ur program ls --favorites [--json]") {
			t.Fatalf("%v exit %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
		}
	}
	if slices.Contains(nativeHostRelayedMethods, sidecar.DaemonMethodProgramList) {
		t.Fatal("native-host relays program.list")
	}
}
