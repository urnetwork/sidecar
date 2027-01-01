package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon that has one page's steps: each act goes on to the next one, and so does each read where reads says so.
type testUrStoragePages struct {
	stateLock sync.Mutex
	pages     []any
	reads     bool
	acts      []json.RawMessage
	// one for each act in turn, then nil for the others
	refusals []*sidecar.DaemonStorageRefusal
}

func (self *testUrStoragePages) start(t *testing.T, page string, act string, more ...*sidecar.DaemonMethod) *testUrDaemon {
	t.Helper()
	next := func() any {
		shown := self.pages[0]
		if 1 < len(self.pages) {
			self.pages = self.pages[1:]
		}
		return shown
	}
	methods := append([]*sidecar.DaemonMethod{
		{Name: page, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.reads {
				return next(), nil
			}
			return self.pages[0], nil
		}},
		{Name: act, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.acts = append(self.acts, bytes.Clone(call.Params))
			if !self.reads {
				next()
			}
			reply := &sidecar.DaemonStoragePageReply{}
			if 0 < len(self.refusals) {
				reply.Refusal, self.refusals = self.refusals[0], self.refusals[1:]
			}
			return reply, nil
		}},
	}, more...)
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// The acts the daemon took, each decoded.
func testUrStorageActs[T any](t *testing.T, pages *testUrStoragePages) []T {
	t.Helper()
	pages.stateLock.Lock()
	defer pages.stateLock.Unlock()
	acts := []T{}
	for _, params := range pages.acts {
		act := *new(T)
		if err := json.Unmarshal(params, &act); err != nil {
			t.Fatal(err)
		}
		acts = append(acts, act)
	}
	return acts
}

// An export that is of another storage opens with its words, what isn't here is listed with a number each, and only what the person
// typed comes back. What stayed out is said with its reason, and the end is seen.
func TestUrStorageImportBringsWhatThePersonChose(t *testing.T) {
	parts := func(chosen bool) []*sidecar.StorageBringBackPart {
		return []*sidecar.StorageBringBackPart{
			{Key: "a", Kind: sidecar.StorageBroughtRepositories, Name: "notes\u202e", State: sidecar.StorageBringBackDiffers, Count: 3, ByteCount: 1200, As: "notes (export)", CanChoose: true, Chosen: true},
			{Key: "b", Kind: sidecar.StorageBroughtRepositories, Name: "old", State: sidecar.StorageBringBackErased, CanChoose: true},
			{Key: "c", Kind: sidecar.StorageBroughtVault, State: sidecar.StorageBringBackSame},
			{Key: "d", Kind: sidecar.StorageBroughtMail, State: sidecar.StorageBringBackMissing, CanChoose: true, Chosen: true},
		}
	}
	stayed := parts(true)
	stayed[1].Stayed = sidecar.StorageStaysRules
	choose := &sidecar.StorageBringBackPage{Stage: sidecar.StorageBringBackChoose, MadeAtMs: 1_800_000_000_000, Parts: parts(false), FreeByteCount: -1, LeftOutCount: 1, LeftOut: []*sidecar.StorageLeftOut{
		{Kind: sidecar.StorageLeftOutContent, Count: 1},
	}}
	pages := &testUrStoragePages{pages: []any{
		&sidecar.StorageBringBackPage{Stage: sidecar.StorageBringBackPick},
		&sidecar.StorageBringBackPage{Stage: sidecar.StorageBringBackWords},
		&sidecar.StorageBringBackPage{Stage: sidecar.StorageBringBackWords, Error: sidecar.StorageBringBackErrorWords},
		choose, choose, choose,
		&sidecar.StorageBringBackPage{Stage: sidecar.StorageBringBackDone, Parts: stayed},
	}}
	started := pages.start(t, sidecar.DaemonMethodStorageBringBackPage, sidecar.DaemonMethodStorageBringBackAct)
	dir := t.TempDir()
	cli, stdout, tty, stderr := newTestMigrateUrCli(started.socketPath, "y", "wrong words", "right words", "1, 2")
	if code := cli.main(t.Context(), []string{"ur", "storage", "import", dir}); code != urExitOk {
		t.Fatalf("exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	acts := testUrStorageActs[sidecar.DaemonStorageBringBackActParams](t, pages)
	names := []string{}
	for _, act := range acts {
		names = append(names, act.Act)
	}
	if !slices.Equal(names, []string{"check", "open", "open", "choose", "choose", "bring", "seen"}) {
		t.Fatalf("acts %q", names)
	}
	if acts[0].Dir != dir || !slices.Equal(acts[2].Words, []string{"right", "words"}) || acts[3].On || !slices.Equal(acts[3].Keys, []string{"d"}) ||
		!acts[4].On || !slices.Equal(acts[4].Keys, []string{"a", "b"}) {
		t.Errorf("acts %+v", acts)
	}
	for _, want := range []string{
		"these words don't open it", "   1  notes  3 files differ, 1.2 KiB, comes in as notes (export)", "   2  old  deleted for good since then",
		"   -  logins, secrets and sessions  already in your storage", "   3  mail  not in your storage",
		"old stays out. Your network's rules don't allow it.", "the rest is back",
		"The storage's disk didn't give 1 part of the storage when the export was made, so it doesn't have them:\n  contents of files, of several repositories or none: 1\n",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("%q is missing in %q", want, stdout.String())
		}
	}
	if shown := tty.written.String(); !strings.Contains(shown, "Nothing changes until you choose") || strings.Contains(stdout.String()+stderr.String()+shown, "right words") {
		t.Errorf("the terminal: %q", shown)
	}
}

// A no, no terminal, a number that isn't listed and Enter alone bring nothing back; "all" leaves out what was deleted for good.
func TestUrStorageImportBringsNothingUnasked(t *testing.T) {
	open := []*sidecar.StorageBringBackPart{
		{Key: "a", CanChoose: true, State: sidecar.StorageBringBackMissing}, {Key: "b", CanChoose: true, State: sidecar.StorageBringBackErased},
	}
	if keys, err := urStorageBringBackChosen(open, "ALL"); err != nil || !slices.Equal(keys, []string{"a"}) {
		t.Errorf("all: %q, %v", keys, err)
	}
	if keys, err := urStorageBringBackChosen(open, "2 2"); err != nil || !slices.Equal(keys, []string{"b"}) {
		t.Errorf("one twice: %q, %v", keys, err)
	}
	for _, line := range []string{"0", "3", "1-2", "a"} {
		if keys, err := urStorageBringBackChosen(open, line); err == nil {
			t.Errorf("%q chose %q", line, keys)
		}
	}
	if _, err := urStorageBringBackChosen(open[1:], "all"); err == nil {
		t.Error("all of what was deleted for good came back by one word")
	}

	pages := &testUrStoragePages{pages: []any{&sidecar.StorageBringBackPage{Stage: sidecar.StorageBringBackPick}}}
	started := pages.start(t, sidecar.DaemonMethodStorageBringBackPage, sidecar.DaemonMethodStorageBringBackAct)
	cli, stdout, _, _ := newTestMigrateUrCli(started.socketPath, "n")
	if code := cli.main(t.Context(), []string{"ur", "storage", "import", t.TempDir()}); code != urExitOk || !strings.Contains(stdout.String(), "nothing changed") {
		t.Errorf("a no: %d, %q", code, stdout.String())
	}
	cli, _, _ = newTestUrCli(started.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "storage", "import", t.TempDir()}); code == urExitOk {
		t.Error("an import ran with no terminal")
	}
	if len(pages.acts) != 0 {
		t.Errorf("%d acts were sent", len(pages.acts))
	}
}

// A device with files of its own says before the question what comes along, answers the page that asked, which is the yes to all of
// it, and then follows it: who could read something there is asked once each, and what stays is said.
func TestUrStorageJoinBringsTheDevicesFilesAlong(t *testing.T) {
	holder, repoId := sidecar.NewId(), sidecar.NewId()
	number := strings.Repeat("123456", 10)
	reader := &sidecar.StorageBroughtReader{RepoId: repoId, Kind: sidecar.StorageBroughtRepositories, Name: "taxes", People: []string{"sam"}, PeopleCount: 3, Mark: "three people"}
	bringing := &sidecar.StorageJoinPage{Stage: sidecar.StorageJoinPageBringing, HolderName: "nas", Readers: []*sidecar.StorageBroughtReader{reader},
		Progress: sidecar.StorageBringProgress{ByteCount: 2048, Waits: sidecar.StorageBringWaitsReaders}}
	pages := &testUrStoragePages{pages: []any{
		&sidecar.StorageJoinPage{Stage: sidecar.StorageJoinPageCompare, HolderId: &holder, Number: number, ByteCount: 2048, Parts: []*sidecar.StorageBroughtPart{
			{Kind: sidecar.StorageBroughtRepositories, Count: 2}, {Kind: sidecar.StorageBroughtVault, Count: 1}}},
		bringing,
		&sidecar.StorageJoinPage{Stage: sidecar.StorageJoinPageDone, SomeStays: true, Names: []*sidecar.StorageBroughtName{{Name: "notes", As: "notes (laptop)"}},
			Stays: []*sidecar.StorageStayed{{Name: "a rule", Reason: sidecar.StorageStaysAccess}}},
	}}
	joined := &urStorageJoinReply{SidecarId: sidecar.NewId(), Candidates: []*urStorageJoinCandidate{{Holder: holder, SafetyNumber: number}}}
	reads := 0
	started := pages.start(t, sidecar.DaemonMethodStorageJoinPage, sidecar.DaemonMethodStorageJoinAct,
		&sidecar.DaemonMethod{Name: urMethodStorageJoinStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			pages.stateLock.Lock()
			defer pages.stateLock.Unlock()
			reply := *joined
			if reads += 1; 0 < len(pages.acts) {
				reply.Joined = &holder
			}
			return &reply, nil
		}})
	cli, stdout, tty, stderr := newTestMigrateUrCli(started.socketPath, "y", "perhaps", "y")
	if code := cli.main(t.Context(), []string{"ur", "storage", "join"}); code != urExitOk {
		t.Fatalf("exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	acts := testUrStorageActs[sidecar.DaemonStorageJoinActParams](t, pages)
	if len(acts) != 3 || acts[0].Act != sidecar.StorageJoinActAnswer || acts[0].Answer == nil || !acts[0].Answer.Yes || acts[0].Answer.Number != number || *acts[0].Answer.HolderId != holder ||
		acts[1].Act != sidecar.StorageJoinActReaders || !acts[1].Allow || acts[1].ReadersMark != "three people" || *acts[1].RepoId != repoId || acts[2].Act != sidecar.StorageJoinActSeen {
		t.Fatalf("acts %+v", acts)
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "Comes along: 2 repositories, logins, secrets and sessions, 2 KiB in all") || strings.Count(shown, "sam and 2 more people could read taxes") != 2 {
		t.Errorf("the terminal: %q", shown)
	}
	for _, want := range []string{"notes is now called notes (laptop).", "a rule. It says who may do what.", "The rest is in your network's storage."} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("%q is missing in %q", want, stdout.String())
		}
	}
	if strings.Contains(stdout.String(), "Everything is in") {
		t.Errorf("something stayed, and all is said to be there: %q", stdout.String())
	}
}

// What was named before the join and was not recorded by it never comes: ur says so and ends, and waits for nothing. It waited a
// minute at each device whose vault was named and turned out to be empty (STORE-5).
func TestUrStorageJoinWaitsForNothingThatDoesNotCome(t *testing.T) {
	holder, number := sidecar.NewId(), strings.Repeat("123456", 10)
	pages := &testUrStoragePages{pages: []any{
		&sidecar.StorageJoinPage{Stage: sidecar.StorageJoinPageCompare, HolderId: &holder, Number: number, Parts: []*sidecar.StorageBroughtPart{
			{Kind: sidecar.StorageBroughtVault, Count: 1}}},
		&sidecar.StorageJoinPage{Stage: sidecar.StorageJoinPageNone},
	}}
	candidates := []*urStorageJoinCandidate{{Holder: holder, SafetyNumber: number}}
	started := pages.start(t, sidecar.DaemonMethodStorageJoinPage, sidecar.DaemonMethodStorageJoinAct,
		&sidecar.DaemonMethod{Name: urMethodStorageJoinStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			pages.stateLock.Lock()
			defer pages.stateLock.Unlock()
			reply := &urStorageJoinReply{SidecarId: sidecar.NewId(), Candidates: candidates}
			if 0 < len(pages.acts) {
				reply.Joined = &holder
			}
			return reply, nil
		}})
	cli, stdout, tty, stderr := newTestMigrateUrCli(started.socketPath, "y")
	if code := cli.main(t.Context(), []string{"ur", "storage", "join"}); code != urExitOk {
		t.Fatalf("exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(tty.written.String(), "Comes along: logins, secrets and sessions") {
		t.Errorf("the terminal: %q", tty.written.String())
	}
	if !strings.Contains(stdout.String(), "This device had nothing of its own to bring in.") {
		t.Errorf("ur joined and said %q", stdout.String())
	}
}

// A copy takes a lost holder's place only by a yes to what the person was shown: the names of what it doesn't have, the time it is
// from and what the lost device loses. That mark goes with the yes. The lost device's removal is asked apart.
func TestUrStorageCopiesUseSaysWhatIsLost(t *testing.T) {
	holder, copyId, otherId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	row := func(change func(row *sidecar.StorageCopy)) *sidecar.StorageCopy {
		copied := &sidecar.StorageCopy{SidecarId: copyId, Name: "desk", State: sidecar.StorageCopyCurrent, CurrentAtMs: 1_800_000_000_000, CanTakeOver: true, CanRemove: true}
		change(copied)
		return copied
	}
	page := func(change func(page *sidecar.StorageCopies), rows ...*sidecar.StorageCopy) *sidecar.StorageCopies {
		copies := &sidecar.StorageCopies{Offered: true, HolderId: &holder, HolderName: "nas", AwaySinceMs: 1_800_000_100_000, Copies: rows}
		change(copies)
		return copies
	}
	pages := &testUrStoragePages{reads: true, pages: []any{
		page(func(page *sidecar.StorageCopies) {}, row(func(row *sidecar.StorageCopy) {}), &sidecar.StorageCopy{SidecarId: otherId, Name: "tablet", CanAdd: true}),
		page(func(page *sidecar.StorageCopies) { page.OldSignOut = sidecar.DeviceSignOutEnds }, row(func(row *sidecar.StorageCopy) {
			row.MissingKnown, row.MissingCount, row.MissingNames, row.MissingMark = true, 3, []string{"taxes", "photos"}, "what was shown"
			row.State, row.HolderUnreadCount = sidecar.StorageCopyPartial, 5
			row.HolderUnread = []*sidecar.StorageLeftOut{
				{Kind: sidecar.StorageLeftOutHistory, RepoId: &otherId, Name: "taxes", Count: 2}, {Kind: sidecar.StorageLeftOutContent, Count: 1},
			}
		})),
		page(func(page *sidecar.StorageCopies) {
			page.TakeOver, page.TakeOverId = sidecar.StorageTakeOverRunning, &copyId
		}, row(func(row *sidecar.StorageCopy) {})),
		page(func(page *sidecar.StorageCopies) {
			page.HolderId, page.HolderName, page.TakeOver, page.TakeOverId, page.TakeOverOldName = &copyId, "desk", sidecar.StorageTakeOverWaits, &copyId, "nas"
			page.OldSignOut = sidecar.DeviceSignOutUnless
		}),
	}}
	started := pages.start(t, sidecar.DaemonMethodStorageCopiesPage, sidecar.DaemonMethodStorageCopiesAct)
	cli, stdout, tty, stderr := newTestMigrateUrCli(started.socketPath, "y", "y")
	if code := cli.main(t.Context(), []string{"ur", "storage", "copies", "use"}); code != urExitOk {
		t.Fatalf("exit %d: %q %q", code, stdout.String(), stderr.String())
	}
	acts := testUrStorageActs[sidecar.DaemonStorageCopiesActParams](t, pages)
	if len(acts) != 2 || acts[0].Act != sidecar.StorageCopiesActTakeOver || *acts[0].SidecarId != copyId || acts[0].MissingMark != "what was shown" ||
		acts[1].Act != sidecar.StorageCopiesActTakeOver || *acts[1].SidecarId != copyId || acts[1].MissingMark != "" {
		t.Fatalf("acts %+v", acts)
	}
	output := stdout.String()
	for _, want := range []string{
		"desk keeps your network's storage from now on, and nas loses its access to your network.\nIt's also signed out of URnetwork. Its VPN ", "The copy is from ",
		"nas still has access to your network.\nIt's also signed out of URnetwork, unless you've set up Sidecar there again. ", "What was saved only on nas after that isn't in it and stays on that device.",
		"the disk of nas doesn't give 5 parts of the storage any more, so this copy may not have them:\n  history of taxes: 2\n  contents of files, of several repositories or none: 1\n  2 more\n",
		"3 repositories aren't whole in this copy. What is missing stays on nas:", "  taxes\n  photos\n  1 more without a name here\n", "nas is removed",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("%q is missing in %q", want, output)
		}
	}
	if shown := tty.written.String(); !strings.Contains(shown, "Use the copy on desk?") || !strings.Contains(shown, "Remove nas from your network") {
		t.Errorf("the terminal: %q", shown)
	}
	for _, word := range []string{"safe", "complete", "backed up", "gone"} {
		if strings.Contains(output, word) {
			t.Errorf("a copy is called %s: %q", word, output)
		}
	}
}

// While the storage's enclave may only be locked nothing takes its place, and ur says how to unlock it. The device that had the
// storage before the move is no copy.
func TestUrStorageCopiesAsksToUnlockFirst(t *testing.T) {
	holder, oldId := sidecar.NewId(), sidecar.NewId()
	pages := &testUrStoragePages{pages: []any{&sidecar.StorageCopies{
		Offered: true, HolderId: &holder, HolderName: "vault", AwaySinceMs: 1_800_000_100_000, HolderLocked: true,
		Copies: []*sidecar.StorageCopy{{SidecarId: oldId, Name: "desk", State: sidecar.StorageCopyLeft, CurrentAtMs: 1_800_000_000_000}},
	}}}
	started := pages.start(t, sidecar.DaemonMethodStorageCopiesPage, sidecar.DaemonMethodStorageCopiesAct)
	for _, each := range []struct {
		argv []string
		code int
		want []string
	}{
		{[]string{"ur", "storage", "copies"}, urExitOk, []string{
			"vault may only be locked, with everything on it. Unlock it: ur storage unlock", oldId.String() + "  desk  has your storage from before it moved",
			"Your files are on one device only.",
		}},
		{[]string{"ur", "storage", "copies", "use", "desk"}, urExitFailed, []string{"vault may only be locked", "delete it on the device that made it"}},
	} {
		cli, stdout, _, stderr := newTestMigrateUrCli(started.socketPath, "y")
		if code := cli.main(t.Context(), each.argv); code != each.code {
			t.Errorf("%q: exit %d, %q", each.argv, code, stderr.String())
		}
		for _, want := range each.want {
			if said := stdout.String() + stderr.String(); !strings.Contains(said, want) {
				t.Errorf("%q: %q is missing in %q", each.argv, want, said)
			}
		}
	}
	if len(pages.acts) != 0 {
		t.Errorf("%d acts were sent", len(pages.acts))
	}
}

// ur storage copies lists who keeps one, and who could; ur indexer add --copy is this device's, by the same act. A no sends nothing.
func TestUrStorageCopiesListsAndAdds(t *testing.T) {
	thisId, holder, otherId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	pages := &testUrStoragePages{pages: []any{&sidecar.StorageCopies{Offered: true, HolderId: &holder, HolderName: "nas", Copies: []*sidecar.StorageCopy{
		{SidecarId: thisId, Name: "laptop", ThisDevice: true, CanAdd: true},
		{SidecarId: otherId, Name: "desk", State: sidecar.StorageCopyBehind, CurrentAtMs: 1_800_000_000_000, UnreadCount: 1, CanRemove: true},
	}}}}
	started := pages.start(t, sidecar.DaemonMethodStorageCopiesPage, sidecar.DaemonMethodStorageCopiesAct)
	command := func(answer string, argv ...string) string {
		t.Helper()
		cli, stdout, _, stderr := newTestMigrateUrCli(started.socketPath, answer)
		runner := &testUnitRunner{}
		unitCli := newUnitTestUrCli(t, started.socketPath, t.TempDir(), runner)
		cli.unitEnv, cli.unitRunner = unitCli.unitEnv, unitCli.unitRunner
		if code := cli.main(t.Context(), append([]string{"ur"}, argv...)); code != urExitOk {
			t.Fatalf("%q: exit %d, %q", argv, code, stderr.String())
		}
		return stdout.String()
	}
	listed := command("", "storage", "copies")
	for _, want := range []string{
		"Your network's storage is on nas.", otherId.String() + "  desk  catching up. Copied until " + time.UnixMilli(1_800_000_000_000).Local().Format("2006-01-02 15:04"),
		"1 repository isn't copied, since it can't read them", "ur storage copies add <device>", thisId.String() + "  this device",
	} {
		if !strings.Contains(listed, want) {
			t.Errorf("%q is missing in %q", want, listed)
		}
	}
	command("n", "indexer", "add", "--copy")
	command("n", "storage", "copies", "remove", "desk")
	if len(pages.acts) != 0 {
		t.Fatalf("a no sent %d acts", len(pages.acts))
	}
	command("y", "indexer", "add", "--copy")
	command("y", "storage", "copies", "remove", "desk")
	acts := testUrStorageActs[sidecar.DaemonStorageCopiesActParams](t, pages)
	if len(acts) != 2 || acts[0].Act != sidecar.StorageCopiesActAdd || *acts[0].SidecarId != thisId || acts[1].Act != sidecar.StorageCopiesActRemove || *acts[1].SidecarId != otherId {
		t.Errorf("acts %+v", acts)
	}
}

// What can't come back says why before anything is chosen and once it stayed: somebody new could read it, or it is a git
// repository whose history doesn't come over yet, which the clash says too. It names no other device.
func TestUrStorageSaysWhatCantComeBack(t *testing.T) {
	part := &sidecar.StorageBringBackPart{Kind: sidecar.StorageBroughtRepositories, Name: "code", State: sidecar.StorageBringBackMissing, Count: 1}
	for reason, want := range map[string]string{
		sidecar.StorageStaysNewReaders: "It stays out so that nobody new can read it.",
		sidecar.StorageStaysGit:        "This version can't bring its git history over yet. It stays where it is.",
		sidecar.StorageStaysGitFile:    "This version can't bring git history back yet. The git file stays in the export. You can open it with git clone.",
	} {
		part.Stayed = reason
		if said := urStorageStaysText(reason); said != want {
			t.Errorf("%s is %q", reason, said)
		}
		if line := urStorageBringBackLine(part); line != "code  not in your storage. "+want {
			t.Errorf("the part's line is %q", line)
		}
	}
	lines := urStorageClashLines(&sidecar.DaemonStorageMigration{}, &sidecar.DaemonStorageMigrationClash{Name: "code", Reason: sidecar.SidecarMigrationClashGit})
	if text := strings.Join(lines, "\n"); !strings.Contains(text, "This version can't merge git repositories yet.") {
		t.Errorf("the clash is %q", text)
	}
}
