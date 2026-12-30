package cli

// ur go run, ls, stop and permissions (cmd_go_run.go) over a stand-in for the daemon's goapps.* methods, whose own tests
// are the core's.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One Go app of a network. A call is noted as its method and what it chose.
type testUrGoApps struct {
	stateLock sync.Mutex
	changed   chan struct{}
	app       *sidecar.GoApp
	page      *sidecar.GoAppPage
	review    *sidecar.GoAppReview
	// what a build makes the file's hash, and what a run does to the app
	builtSha256 string
	started     func(run *sidecar.GoAppRunView)
	answered    func(run *sidecar.GoAppRunView, answer *sidecar.GoAppAnswer)
	isAgent     bool
	lines       []*sidecar.GoAppLogLine
	// another device's log, and when it was off
	deviceLines map[sidecar.Id][]*sidecar.GoAppLogLine
	asOfMillis  int64
	places      *sidecar.GoAppPlaces
	// how many calls say that the other device hasn't started it yet
	waitingCount int
	calls        []string
	revision     int
}

func (self *testUrGoApps) say(text string, isApp bool) {
	self.lines = append(self.lines, &sidecar.GoAppLogLine{Seq: uint64(len(self.lines) + 1), Text: text, App: isApp})
}

func (self *testUrGoApps) change() {
	self.revision += 1
	close(self.changed)
	self.changed = make(chan struct{})
}

func (self *testUrGoApps) callsOf(method string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.calls), func(call string) bool { return !strings.HasPrefix(call, method) })
}

func (self *testUrGoApps) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	encoded, err := json.Marshal(params)
	if err != nil {
		return err
	}
	asked := struct {
		Key            string               `json:"key"`
		Cursor         string               `json:"cursor"`
		DeviceId       *sidecar.Id          `json:"device_id"`
		Digest         string               `json:"digest"`
		Sha256         string               `json:"sha256"`
		PermissionKeys []string             `json:"permission_keys"`
		PermissionKey  string               `json:"permission_key"`
		Answer         *sidecar.GoAppAnswer `json:"answer"`
		BeforeSeq      uint64               `json:"before_seq"`
		Limit          int                  `json:"limit"`
		Search         string               `json:"search"`
	}{}
	if err := json.Unmarshal(encoded, &asked); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reply := &sidecar.DaemonGoAppsReply{}
	if method == sidecar.DaemonMethodGoAppsWatch {
		for asked.Cursor == fmt.Sprint(self.revision) {
			changed := self.changed
			self.stateLock.Unlock()
			select {
			case <-ctx.Done():
				self.stateLock.Lock()
				return ctx.Err()
			case <-changed:
			}
			self.stateLock.Lock()
		}
		reply.Cursor = fmt.Sprint(self.revision)
		reply.All = asked.Cursor == ""
		reply.Changes = []*sidecar.GoAppKeyChange{{Key: self.app.Key}}
	} else if method != sidecar.DaemonMethodGoAppsList && asked.Key != self.app.Key {
		reply.Refusal = &sidecar.GoAppRefusal{Id: "unknown", Text: sidecar.ErrGoAppUnknown.Error()}
	}
	run := func() *sidecar.GoAppRunView { return self.app.Runs[0] }
	switch method {
	case sidecar.DaemonMethodGoAppsList:
		reply.Apps = []*sidecar.GoApp{self.app}
	case sidecar.DaemonMethodGoAppsPage:
		if reply.Refusal == nil {
			page := *self.page
			page.App = self.app
			reply.Page = &page
		}
	case sidecar.DaemonMethodGoAppsBuild:
		self.calls = append(self.calls, method)
		self.app.File = &sidecar.GoAppFile{Sha256: self.builtSha256}
	case sidecar.DaemonMethodGoAppsBuildShow:
		reply.Build = &sidecar.GoAppBuild{}
	case sidecar.DaemonMethodGoAppsReview:
		if self.isAgent {
			return &sidecar.DaemonRpcError{Message: sidecar.ErrDaemonMethodPersonOnly.Error()}
		}
		reply.Review = self.review
	case sidecar.DaemonMethodGoAppsRun:
		self.calls = append(self.calls, strings.Join(append([]string{method, asked.Digest + asked.Sha256}, asked.PermissionKeys...), " "))
		self.app.Runs = []*sidecar.GoAppRunView{{ThisDevice: true, DeviceName: "studio", State: sidecar.GoAppStateRunning}}
		self.started(run())
		self.change()
	case sidecar.DaemonMethodGoAppsPlaces:
		if self.isAgent {
			return &sidecar.DaemonRpcError{Message: sidecar.ErrDaemonMethodPersonOnly.Error()}
		}
		reply.Places = self.places
	case sidecar.DaemonMethodGoAppsRunOn:
		if !confirmed {
			return errors.New("a start that nobody confirmed")
		}
		self.calls = append(self.calls, strings.Join(append([]string{method, asked.DeviceId.String(), asked.Digest}, asked.PermissionKeys...), " "))
		if 0 < self.waitingCount {
			self.waitingCount -= 1
			reply.Waiting = true
		}
	case sidecar.DaemonMethodGoAppsLog:
		lines := self.lines
		if asked.DeviceId != nil {
			lines, reply.AsOfMillis = self.deviceLines[*asked.DeviceId], self.asOfMillis
		}
		for _, line := range lines {
			if !strings.Contains(line.Text, asked.Search) {
				continue
			}
			if asked.BeforeSeq == 0 || line.Seq < asked.BeforeSeq {
				reply.Lines = append(reply.Lines, line)
			}
		}
		if limit := min(asked.Limit, 2); limit < len(reply.Lines) {
			reply.Lines, reply.More = reply.Lines[len(reply.Lines)-limit:], true
		}
	case sidecar.DaemonMethodGoAppsAnswer:
		if !confirmed {
			return errors.New("an answer that nobody confirmed")
		}
		self.calls = append(self.calls, method+" "+asked.Answer.Access+" "+asked.Answer.Audience)
		run().Questions = nil
		self.answered(run(), asked.Answer)
		self.change()
	case sidecar.DaemonMethodGoAppsStop:
		where := "here"
		if asked.DeviceId != nil {
			where = asked.DeviceId.String()
		}
		self.calls = append(self.calls, method+" "+where)
	case sidecar.DaemonMethodGoAppsWithdraw:
		self.calls = append(self.calls, method+" "+asked.PermissionKey)
	}
	if encoded, err = json.Marshal(reply); err != nil {
		return err
	}
	return json.Unmarshal(encoded, result)
}

// A network with the Go app of a clone's folder notes, which is answered with its path. The app's file is the one that
// the stand-in compiler makes there.
func newTestUrGoApps(t *testing.T) (*testUrGoApps, string) {
	t.Helper()
	setTestUrGoToolchain(t, &testUrGoRunner{})
	folder := writeTestUrGoSource(t, map[string]string{"main.go": testUrGoMain})
	repoId := sidecar.NewId()
	clone := filepath.Dir(folder)
	for _, args := range [][]string{{"init", "--quiet"}, {"remote", "add", "origin", (&sidecar.GitRemoteUrl{Network: "home", RepoId: repoId}).String()}} {
		if output, err := exec.Command("git", append([]string{"-C", clone}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v, %s", args, err, output)
		}
	}
	digest := sha256.Sum256([]byte(testUrGoFile))
	fileSha256 := hex.EncodeToString(digest[:])
	apps := &testUrGoApps{
		changed:     make(chan struct{}),
		app:         &sidecar.GoApp{Key: sidecar.GoAppKey(repoId, "notes"), Name: "notes", File: &sidecar.GoAppFile{Sha256: fileSha256}},
		page:        &sidecar.GoAppPage{},
		review:      &sidecar.GoAppReview{Digest: "seen", Seen: true},
		builtSha256: fileSha256,
		started: func(run *sidecar.GoAppRunView) {
			run.State = sidecar.GoAppStateFinished
		},
	}
	host := urGoApps
	t.Cleanup(func() { urGoApps = host })
	urGoApps = &urGoDaemonHost{open: func(ctx context.Context, cli *urCli) (urGoDaemon, func(), error) { return apps, func() {}, nil }}
	return apps, folder
}

func TestUrGoRunPrintsWhatTheProgramPrints(t *testing.T) {
	apps, folder := newTestUrGoApps(t)
	apps.say("of an earlier run", false)
	apps.started = func(run *sidecar.GoAppRunView) {
		for i := range 5 {
			apps.say(fmt.Sprintf("line %d", i), false)
		}
		apps.say("it said more than is kept", true)
		run.State, run.Slow = sidecar.GoAppStateFinished, true
	}
	cli, stdout, stderr := newTestUrCli("")
	if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if want := "line 0\nline 1\nline 2\nline 3\nline 4\n"; !strings.HasSuffix(stdout.String(), want) || strings.Contains(stdout.String(), "earlier") {
		t.Errorf("printed %q, want %q at its end", stdout, want)
	}
	if !strings.Contains(stderr.String(), "[notes] it said more than is kept\n") || strings.Count(stderr.String(), "notes runs slowly here: on this computer ur interprets Go apps") != 1 {
		t.Errorf("told %q", stderr)
	}
	if calls := apps.callsOf("goapps."); !slices.Equal(calls, []string{"goapps.run seen"}) {
		t.Errorf("calls %q", calls)
	}

	apps.started = func(run *sidecar.GoAppRunView) {
		run.State, run.ErrorText = sidecar.GoAppStateFailed, "panic: no notes"
	}
	stderr.Reset()
	if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitFailed || !strings.Contains(stderr.String(), "panic: no notes") {
		t.Errorf("a failed run: exit %d, %q", code, stderr)
	}
}

// The review of a file that is new to the person, with a kept permission, and a question while it runs.
func TestUrGoRunAsksOnTheTerminal(t *testing.T) {
	apps, folder := newTestUrGoApps(t)
	apps.review = &sidecar.GoAppReview{
		Digest: "new", Areas: []string{"device", "evs", "tls"}, Rebuilt: true, Changes: []*sidecar.GoAppChange{{Path: "main.go"}}, AgentName: "scout",
		Permissions: []*sidecar.GoAppPermission{
			{Key: "first", Area: "evs", Name: "photos", Access: sidecar.GoAppAccessRead},
			{Key: "second", Area: "mail", Name: "team@example.com", Access: sidecar.GoAppAccessAllow},
			{Key: "third", Area: "evs", Name: "/evs/family/visits.csv", IsFile: true, Access: sidecar.GoAppAccessRead},
			{Key: "fourth", Area: "evs", Name: "count.txt", IsFile: true, Access: sidecar.GoAppAccessReadWrite},
		},
	}
	apps.started = func(run *sidecar.GoAppRunView) {
		run.State = sidecar.GoAppStateWaiting
		run.Questions = []*sidecar.GoAppQuestion{{
			Key: "question", Digest: "asked", Area: "tls", Host: "notes.example.net", DurationMillis: 7 * 24 * 3600 * 1000,
			Audiences: []string{sidecar.TlsPublishAudienceMembers, sidecar.TlsPublishAudienceLink},
		}}
	}
	apps.answered = func(run *sidecar.GoAppRunView, answer *sidecar.GoAppAnswer) {
		apps.say("published", false)
		run.State = sidecar.GoAppStateFinished
	}
	cli, stdout, stderr := newTestUrCli("")
	tty := &testTty{lines: []string{"2", "y", "2"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if calls := apps.callsOf("goapps."); !slices.Equal(calls, []string{"goapps.run new second", "goapps.answer allow " + sidecar.TlsPublishAudienceLink}) {
		t.Errorf("calls %q", calls)
	}
	if !strings.HasSuffix(stdout.String(), "published\n") {
		t.Errorf("printed %q", stdout)
	}
	for _, want := range []string{
		"It can ask to read and write files in your network's storage, to publish web addresses. Each asks you first.", "The agent scout built it.",
		"  changed: main.go\n", "  1) read the folder photos\n", "  2) send mail to team@example.com\n",
		"  3) read the file /evs/family/visits.csv\n", "  4) read and write the file count.txt\n",
		"notes wants to publish notes.example.net for 7 days. Who may open it?", "  2) Anybody who has the link\n", "  3) Don't publish\n",
	} {
		if !strings.Contains(tty.written.String(), want) {
			t.Errorf("the terminal shows no %q in %q", want, tty.written.String())
		}
	}

	// Enter at the last question runs nothing, and neither does a ur without a terminal
	apps.calls, tty.lines = nil, []string{"", ""}
	if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitFailed || len(apps.callsOf("goapps.run")) != 0 {
		t.Errorf("without a yes: exit %d, calls %q", code, apps.callsOf("goapps."))
	}
	cli.openTty = func() (urTty, error) { return nil, errors.New("none") }
	if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitFailed || len(apps.callsOf("goapps.run")) != 0 {
		t.Errorf("without a terminal: exit %d, calls %q", code, apps.callsOf("goapps."))
	}
	// an agent's program sees no review and has no digest to send: it names the file
	apps.isAgent = true
	apps.started = func(run *sidecar.GoAppRunView) { run.State = sidecar.GoAppStateFinished }
	if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitOk || !slices.Equal(apps.callsOf("goapps.run"), []string{"goapps.run " + apps.app.File.Sha256}) {
		t.Errorf("an agent's: exit %d, calls %q, %s", code, apps.callsOf("goapps."), stderr)
	}
}

// A question about one file says the file, and one about a folder the folder.
func TestUrGoRunAsksForAFileAsAFile(t *testing.T) {
	apps, folder := newTestUrGoApps(t)
	for _, test := range []struct {
		thing  string
		isFile bool
		want   string
	}{
		{thing: "/evs/family/visits.csv", isFile: true, want: "notes wants to use the file /evs/family/visits.csv."},
		{thing: "photos", want: "notes wants to use the folder photos."},
	} {
		apps.calls = nil
		apps.started = func(run *sidecar.GoAppRunView) {
			run.State = sidecar.GoAppStateWaiting
			run.Questions = []*sidecar.GoAppQuestion{{Key: "question", Digest: "asked", Area: "evs", Thing: test.thing, IsFile: test.isFile,
				Accesses: []string{sidecar.GoAppAccessReadWrite, sidecar.GoAppAccessRead, sidecar.GoAppAccessDeny}}}
		}
		apps.answered = func(run *sidecar.GoAppRunView, answer *sidecar.GoAppAnswer) { run.State = sidecar.GoAppStateFinished }
		cli, _, stderr := newTestUrCli("")
		tty := &testTty{lines: []string{"2"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", test.thing, code, stderr)
		}
		if !strings.Contains(tty.written.String(), test.want) || !strings.Contains(tty.written.String(), "  2) Read only\n") {
			t.Errorf("%s: the terminal shows %q", test.thing, tty.written.String())
		}
		if calls := apps.callsOf("goapps.answer"); !slices.Equal(calls, []string{"goapps.answer read "}) {
			t.Errorf("%s: calls %q", test.thing, calls)
		}
	}
}

// Only the file that the network's own source gives runs.
func TestUrGoRunHoldsTheFileToTheNetworks(t *testing.T) {
	apps, folder := newTestUrGoApps(t)
	cli, _, stderr := newTestUrCli("")
	refuses := func(what string, wanted error, args ...string) {
		t.Helper()
		stderr.Reset()
		if code := cli.main(t.Context(), append([]string{"ur", "go", "run"}, args...)); code != urExitFailed || !strings.Contains(stderr.String(), wanted.Error()) {
			t.Errorf("%s: exit %d, %q", what, code, stderr)
		}
		if calls := apps.callsOf("goapps.run"); len(calls) != 0 {
			t.Errorf("%s: calls %q", what, calls)
		}
	}
	apps.app.File.Sha256, apps.builtSha256 = "other", "other"
	refuses("other source in the storage", errUrGoNotPushed, folder)
	refuses("a file alone that isn't the network's", errUrGoNoFile, filepath.Join(folder, "notes.wasm"))
	key := apps.app.Key
	apps.app.Key = "other"
	refuses("a folder that isn't in the storage yet", errUrGoNotPushed, folder)
	refuses("a folder of no clone", errUrGoNotInStorage, writeTestUrGoSource(t, map[string]string{"main.go": testUrGoMain}))
	apps.app.Key = key

	// newer source in the storage is built there first
	digest := sha256.Sum256([]byte(testUrGoFile))
	apps.builtSha256, apps.calls = hex.EncodeToString(digest[:]), nil
	if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitOk || !slices.Equal(apps.callsOf("goapps."), []string{"goapps.build", "goapps.run seen"}) {
		t.Errorf("exit %d, calls %q, %s", code, apps.callsOf("goapps."), stderr)
	}
}

// A second start ends the first, whose command must neither print the other's lines nor end it.
func TestUrGoRunEndsWhereItIsStartedAgain(t *testing.T) {
	apps, folder := newTestUrGoApps(t)
	apps.started = func(run *sidecar.GoAppRunView) {
		run.RunId = sidecar.NewId()
		run.Questions = []*sidecar.GoAppQuestion{{Key: "question", Digest: "asked", Area: "evs", Thing: "photos", Accesses: []string{sidecar.GoAppAccessRead}}}
	}
	cli, stdout, stderr := newTestUrCli("")
	cli.openTty = func() (urTty, error) {
		apps.stateLock.Lock()
		defer apps.stateLock.Unlock()
		apps.app.Runs = []*sidecar.GoAppRunView{{RunId: sidecar.NewId(), ThisDevice: true, State: sidecar.GoAppStateRunning}}
		apps.say("the other's", false)
		apps.change()
		return &testTty{}, nil
	}
	if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitFailed || strings.Contains(stdout.String(), "the other's") {
		t.Errorf("exit %d, printed %q, %s", code, stdout, stderr)
	}
	if calls := apps.callsOf("goapps."); !slices.Equal(calls, []string{"goapps.run seen"}) {
		t.Errorf("calls %q", calls)
	}
}

// Ctrl-C ends the Go app, also while a question has the terminal.
func TestUrGoRunStopsWithItsCommand(t *testing.T) {
	apps, folder := newTestUrGoApps(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	apps.started = func(run *sidecar.GoAppRunView) {
		run.State = sidecar.GoAppStateWaiting
		run.Questions = []*sidecar.GoAppQuestion{{Key: "question", Digest: "asked", Area: "evs", Thing: "photos", Accesses: []string{sidecar.GoAppAccessRead}}}
	}
	cli, _, stderr := newTestUrCli("")
	released := make(chan struct{})
	defer close(released)
	cli.openTty = func() (urTty, error) {
		cancel()
		<-released
		return nil, errors.New("closed")
	}
	if code := cli.main(ctx, []string{"ur", "go", "run", folder}); code != 130 {
		t.Errorf("exit %d", code)
	}
	if calls := apps.callsOf("goapps.stop"); !slices.Equal(calls, []string{"goapps.stop here"}) || !strings.HasSuffix(stderr.String(), "notes is stopped\n") {
		t.Errorf("calls %q, told %q", calls, stderr)
	}
}

func TestUrGoListsStopsAndWithdraws(t *testing.T) {
	apps, _ := newTestUrGoApps(t)
	otherId := sidecar.NewId()
	apps.app.Runs = []*sidecar.GoAppRunView{
		{ThisDevice: true, DeviceName: "studio", State: sidecar.GoAppStateRunning, Slow: true, Names: []*sidecar.GoAppName{{Host: "notes.example.net"}}},
		{DeviceId: otherId, DeviceName: "attic", State: sidecar.GoAppStateRunning},
		{DeviceId: sidecar.NewId(), DeviceName: "cellar", State: sidecar.GoAppStateFinished},
	}
	apps.page.Permissions = []*sidecar.GoAppPermission{
		{Key: "first", Area: "evs", Name: "photos", Access: sidecar.GoAppAccessReadWrite},
		{Key: "second", Area: "tls", Name: "notes.example.net", Audience: sidecar.TlsPublishAudienceMembers, DeviceName: "studio"},
	}
	cli, stdout, stderr := newTestUrCli("")
	prints := func(want string, args ...string) {
		t.Helper()
		stdout.Reset()
		if code := cli.main(t.Context(), append([]string{"ur", "go"}, args...)); code != urExitOk || stdout.String() != want {
			t.Errorf("%v: exit %d, %q, want %q, %s", args, code, stdout, want, stderr)
		}
	}
	prints("notes  "+apps.app.Key+"\n  running on studio, slowly: Go apps are interpreted there  notes.example.net\n  running on attic\n  finished on cellar\n", "ls")
	prints("notes stopped on studio\nnotes stops on attic once that device is online\n", "stop", "notes")
	if calls := apps.callsOf("goapps.stop"); !slices.Equal(calls, []string{"goapps.stop here", "goapps.stop " + otherId.String()}) {
		t.Errorf("calls %q", calls)
	}
	shown := "notes\n  1) read and write the folder photos\n  2) publish notes.example.net (members of your network who are signed in) on studio\n"
	prints(shown, "permissions")
	prints(shown, "permissions", "notes")

	cli.stdinIsTerminal, cli.stdoutIsTerminal = func() bool { return true }, func() bool { return true }
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"2"}}, nil }
	prints(shown, "permissions")
	prints(shown+"withdrawn: publish notes.example.net (members of your network who are signed in) on studio\n", "permissions", "notes")
	if calls := apps.callsOf("goapps.withdraw"); !slices.Equal(calls, []string{"goapps.withdraw second"}) {
		t.Errorf("calls %q", calls)
	}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "go", "permissions", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	all := []*urGoPermissions{}
	if err := json.Unmarshal(stdout.Bytes(), &all); err != nil || len(all) != 1 || len(all[0].Permissions) != 2 || all[0].Key != apps.app.Key {
		t.Errorf("printed %s, %v", stdout, err)
	}
	if code := cli.main(t.Context(), []string{"ur", "go", "stop", "nothing"}); code != urExitFailed || !strings.Contains(stderr.String(), `no Go app "nothing"`) {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

// A person with ur alone: no git on the computer, in a clone of git's own and in a work tree linked to it.
func TestUrGoRunNeedsNoGit(t *testing.T) {
	apps, folder := newTestUrGoApps(t)
	clone := filepath.Dir(folder)
	linked := filepath.Join(t.TempDir(), "linked")
	if err := os.CopyFS(filepath.Join(linked, "notes"), os.DirFS(folder)); err != nil {
		t.Fatal(err)
	}
	gitDirectory := filepath.Join(clone, ".git", "worktrees", "linked")
	if err := os.MkdirAll(gitDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{filepath.Join(gitDirectory, "commondir"): "../..\n", filepath.Join(linked, ".git"): "gitdir: " + gitDirectory + "\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", t.TempDir())
	for _, folder := range []string{folder, filepath.Join(linked, "notes")} {
		if key, network, err := urGoFolderKey("", folder); err != nil || key != apps.app.Key || network != "home" {
			t.Fatalf("%s: %q on %q, %v; want %q", folder, key, network, err, apps.app.Key)
		}
		cli, _, stderr := newTestUrCli("")
		if code := cli.main(t.Context(), []string{"ur", "go", "run", folder}); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", folder, code, stderr)
		}
	}
	if _, _, err := urGoFolderKey("", t.TempDir()); !errors.Is(err, errUrGoNotInStorage) {
		t.Fatalf("a folder of no clone: %v", err)
	}
}
