//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/wire"
)

// The network calls itself home.
func (self *goAppTestDevice) nameNetwork() {
	self.network.parts.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		remotes := map[Id]EvsRepoRemote{}
		for repoId := range kinds {
			remotes[repoId] = EvsRepoRemote{Url: "ur://home/id:" + repoId.String()}
		}
		return remotes
	}
}

// Each way to write inside, a path in a repository of the network home that its person calls name.
func goAppTestForms(repoId Id, name string, inside string) []string {
	id := repoId.String()
	bare := strings.ReplaceAll(id, "-", "")
	forms := []string{}
	for _, start := range []string{
		"/evs/" + name, "evs/" + name, "./evs/" + name, "/" + name, "ur://home/" + name, "ur://" + testNetworkId.String() + "/" + name, "ur://<net>/" + name, "ur://" + name,
		"/evs/id:" + id, "/evs/" + id, "/evs/" + bare, "evs/id:" + id, "/id:" + id, "id:" + id, "ur://home/id:" + id, "ur://" + testNetworkId.String() + "/id:" + id, "ur://id:" + id,
		"ur://" + id, "/evs//" + name + "/", "//evs/" + name, "//" + name + "/.", " /evs/" + name, "\t ur://home/" + name, "ur:///" + name,
	} {
		forms = append(forms, start+"/"+inside)
	}
	return forms
}

// A run that isn't started, for what a path means to it.
func (self *goAppTestDevice) stillRun(folder string) (*goAppRun, *goAppRequest) {
	return &goAppRun{network: self.network, clock: self.world.clock, repoId: self.world.repoId, folder: folder, grants: &GoAppGrants{}},
		&goAppRequest{row: goAppCallRowOf(wire.AreaEvs, wire.CallRead)}
}

// A plain path never leaves the source folder that it starts in, and one with .. in it is refused rather than cleaned. An
// evs path names its repository. The person is asked for the first folder, or for the one that the program opened, and
// reads the whole path of one that lies outside of the source.
func TestGoAppPathsStayInTheirFolder(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	familyId, _ := device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "family")
	own, family := world.repoId.String()+":", familyId.String()+":"
	for _, c := range []struct {
		source  string
		args    wire.EvsRequest
		path    string
		written string
		thing   string
		name    string
		isFile  bool
	}{
		{"apps/notes-api", wire.EvsRequest{Path: "notes/a.txt"}, "apps/notes-api/notes/a.txt", "notes/a.txt", own + "apps/notes-api/notes", "notes", false},
		{"apps/notes-api", wire.EvsRequest{Path: "./notes//2026/a.txt"}, "apps/notes-api/notes/2026/a.txt", "notes/2026/a.txt", own + "apps/notes-api/notes", "notes", false},
		{"apps/notes-api", wire.EvsRequest{Path: "a.txt"}, "apps/notes-api/a.txt", "a.txt", own + "apps/notes-api/a.txt", "a.txt", true},
		{"apps/notes-api", wire.EvsRequest{Folder: "notes/2026", Path: "a.txt"}, "apps/notes-api/notes/2026/a.txt", "notes/2026/a.txt", own + "apps/notes-api/notes/2026", "notes/2026", false},
		{"apps/notes-api", wire.EvsRequest{Path: "/evs/work/shared/b/c.txt"}, "shared/b/c.txt", "/evs/work/shared/b/c.txt", own + "shared", "/evs/work/shared", false},
		{"apps/notes-api", wire.EvsRequest{Path: "/work/apps/notes-api/notes/a.txt"}, "apps/notes-api/notes/a.txt", "/evs/work/apps/notes-api/notes/a.txt", own + "apps", "/evs/work/apps", false},
		{"apps/notes-api", wire.EvsRequest{Path: "/work/apps/notes-apis/a"}, "apps/notes-apis/a", "/evs/work/apps/notes-apis/a", own + "apps", "/evs/work/apps", false},
		{"apps/notes-api", wire.EvsRequest{Folder: "/work/apps/notes-api/notes", Path: "a"}, "apps/notes-api/notes/a", "/evs/work/apps/notes-api/notes/a", own + "apps/notes-api/notes", "notes", false},
		{"apps/notes-api", wire.EvsRequest{Path: "ur://family/team/x.txt"}, "team/x.txt", "/evs/family/team/x.txt", family + "team", "/evs/family/team", false},
		{"apps/notes-api", wire.EvsRequest{Path: "/evs/family/x.txt"}, "x.txt", "/evs/family/x.txt", family + "x.txt", "/evs/family/x.txt", true},
		{"apps/notes-api", wire.EvsRequest{Folder: "/family", Path: "x.txt"}, "x.txt", "/evs/family/x.txt", family, "/evs/family", false},
		{"", wire.EvsRequest{Path: "notes/a.txt"}, "notes/a.txt", "notes/a.txt", own + "notes", "notes", false},
	} {
		run, request := device.stillRun(c.source)
		place, err := run.evsPlace(t.Context(), request, &c.args, false, false)
		if err != nil {
			t.Errorf("%+v: %v", c.args, err)
			continue
		}
		if place.path != c.path || place.written != c.written || place.need.thing != c.thing || place.need.name != c.name || place.need.isFile != c.isFile {
			t.Errorf("%+v goes to %s, written %s, for %s, shown as %s, a file: %v", c.args, place.path, place.written, place.need.thing, place.need.name, place.need.isFile)
		}
	}
	run, request := device.stillRun("apps/notes-api")
	for _, args := range []wire.EvsRequest{{Path: "../other/a.txt"}, {Path: "notes/../../x"}, {Path: "/../x"}, {Path: "/evs/family/../work/x"}, {Path: "ur://family/../x"}, {Folder: "..", Path: "x"},
		{Folder: "notes", Path: "../x"}, {Folder: "notes", Path: "/x"}, {Folder: "notes", Path: "ur://family/x"}, {Folder: "/evs/family", Path: "/evs/family/x"}, {Path: ""}, {Path: "."}, {Path: "/evs"},
		{Path: "/evs/family"}, {Path: "/evs/family/"}, {Folder: "/evs/family"}, {Path: "/evs/work@draft/a"}, {Path: "a\x00b"}} {
		if place, err := run.evsPlace(t.Context(), request, &args, false, false); goAppErrorOf(err).Code != GoAppCodeInvalid {
			t.Errorf("%+v goes to %+v, %v", args, place, err)
		}
	}
	for _, path := range []string{"notes/", "/evs/family/team/"} {
		if place, err := run.evsPlace(t.Context(), request, &wire.EvsRequest{Path: path}, true, false); goAppErrorOf(err).Code != GoAppCodeInvalid {
			t.Errorf("writing to %s goes to %+v, %v", path, place, err)
		}
	}
	// a whole folder of the source is asked for by its whole path, and so is its repository
	for source, want := range map[string]string{"apps/notes-api": "/evs/work/apps/notes-api", "": "/evs/work"} {
		run, request := device.stillRun(source)
		if place, err := run.evsPlace(t.Context(), request, &wire.EvsRequest{}, false, true); err != nil || place.need.name != want || place.path != source || place.written != "" {
			t.Errorf("%q: %+v, %v", source, place, err)
		}
	}
}

// CO-277, WASM-4: every form of an evs path is one file for every call of the bridge. The person is asked once, for the
// folder by its whole path, and each answer writes the file one way.
func TestGoAppTakesEveryFormOfAPath(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.nameNetwork()
	device.settings.WatchMaxCount = 64
	familyId, family := device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "family")
	family.put("2026/visits.md", "in may", NewId(), &EvsPushProvenance{})
	const folder = "/evs/family/2026"
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for _, path := range goAppTestForms(familyId, "family", "2026") {
			read := program.call("evs.read", map[string]any{"path": path + "/visits.md"}, "")
			read.want(t, "reading "+path, 0)
			if read.content != "in may" || read.head["path"] != folder+"/visits.md" {
				t.Errorf("%s reads %q, written %v", path, read.content, read.head["path"])
			}
			opened := program.call("evs.read", map[string]any{"path": path + "/new.md", "toWrite": true}, "")
			opened.want(t, "opening "+path, 0)
			if opened.head["version"] != "" || opened.head["path"] != folder+"/new.md" {
				t.Errorf("%s of a file that isn't there: %v", path, opened.head)
			}
			written := program.call("evs.write", map[string]any{"path": path + "/new.md"}, "new")
			written.want(t, "writing "+path, 0)
			if content, _ := family.newest("2026/new.md"); content != "new" || written.head["path"] != folder+"/new.md" {
				t.Errorf("%s wrote %q as %v", path, content, written.head["path"])
			}
			program.call("evs.remove", map[string]any{"path": path + "/new.md", "version": written.head["version"]}, "").want(t, "removing "+path, 0)
			listed := program.call("evs.list", map[string]any{"path": path}, "")
			listed.want(t, "listing "+path, 0)
			if fmt.Sprint(listed.head["entries"]) != "[map[name:visits.md]]" {
				t.Errorf("%s lists %v", path, listed.head["entries"])
			}
			followed := program.call("evs.watch", map[string]any{"folder": path}, "")
			followed.want(t, "following "+path, 0)
			if followed.head["folder"] != folder {
				t.Errorf("%s follows %v", path, followed.head["folder"])
			}
			in := program.call("evs.read", map[string]any{"folder": path, "path": "visits.md"}, "")
			in.want(t, "reading in "+path, 0)
			if in.head["path"] != folder+"/visits.md" {
				t.Errorf("in %s it is written %v", path, in.head["path"])
			}
		}
		return 0
	})
	device.run()
	question := device.question(folder)
	if question.Target != familyId.String()+":2026" {
		t.Errorf("it asks for %s", question.Target)
	}
	device.answer(folder, &GoAppAnswer{Access: GoAppAccessReadWrite})
	if view := device.awaitState(GoAppStateFinished); len(view.Questions) != 0 {
		t.Errorf("it asked again: %+v", view.Questions)
	}
	if device.apps.keyRuns[world.key].run.harness.Tainted() {
		t.Error("the network's own files tainted it")
	}
}

// CO-277, WASM-4: a repository that a Go app may not see answers every call and every form as one that isn't there, word for
// word: one of the network's own, one that a rule keeps from this device, one whose name two have, and one that the
// person says no to. Where the person lets it into a folder of one, a no to another folder there is a no.
func TestGoAppCannotTellAHiddenRepositoryFromNone(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.nameNetwork()
	nameIds := map[string]Id{"zebra": NewId()}
	for name, kind := range map[string]protocol.RepoKind{"safe": protocol.RepoKind_REPO_KIND_VAULT, "letters": protocol.RepoKind_REPO_KIND_MAILBOX, "ledger": protocol.RepoKind_REPO_KIND_RECORD,
		"rules": protocol.RepoKind_REPO_KIND_CONFIG, "closed": protocol.RepoKind_REPO_KIND_GENERAL, "family": protocol.RepoKind_REPO_KIND_GENERAL, "garden": protocol.RepoKind_REPO_KIND_GENERAL} {
		repoId, storage := device.addRepo(kind, name)
		storage.put("a/b", "hidden", NewId(), &EvsPushProvenance{})
		nameIds[name] = repoId
	}
	device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "twin")
	nameIds["twin"], _ = device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "twin")
	for _, action := range []protocol.AclAction{protocol.AclAction_ACL_ACTION_READ, protocol.AclAction_ACL_ACTION_WRITE} {
		device.network.parts.policy(true, action, nameIds["closed"], true)
	}
	calls := []struct {
		name string
		args map[string]any
	}{{"evs.read", nil}, {"evs.read", map[string]any{"toWrite": true}}, {"evs.list", nil}, {"evs.write", nil}, {"evs.remove", map[string]any{"version": "1"}}, {"evs.watch", nil}}
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for name, repoId := range nameIds {
			for _, form := range goAppTestForms(repoId, name, "a/b") {
				if name == "twin" && strings.Contains(strings.ReplaceAll(form, "-", ""), strings.ReplaceAll(repoId.String(), "-", "")) {
					// by its id it is one of the two, which the person would be asked for
					continue
				}
				if name == "garden" {
					// asked for below
					continue
				}
				for _, call := range calls {
					text := form
					args := map[string]any{"path": text}
					if call.name == "evs.watch" {
						// the folder that the others ask for
						text = strings.TrimSuffix(form, "/b")
						args = map[string]any{"folder": text}
					}
					for key, value := range call.args {
						args[key] = value
					}
					answer := program.call(call.name, args, "")
					answer.want(t, call.name+" of "+text, GoAppCodeNotFound)
					words := "no such repository is there for this Go app"
					if trimmed := strings.TrimLeft(text, "/"); strings.HasPrefix(text, "/") && !strings.HasPrefix(trimmed, "evs/") {
						words += ". A path that begins with / names a repository first: in the Go app's own this is /evs/work/" + strings.ReplaceAll(trimmed, "/./", "/")
					}
					if answer.head["message"] != words {
						t.Errorf("%s of %s says %q, not %q", call.name, text, answer.head["message"], words)
					}
				}
			}
		}
		// a file that isn't in a repository that the program is let into isn't there either, in other words
		program.call("evs.read", map[string]any{"path": "/evs/garden/plan/a"}, "").want(t, "a file that isn't there", GoAppCodeNotFound)
		program.call("evs.read", map[string]any{"path": "/evs/garden/a/b"}, "").want(t, "another folder of a repository that it is in", GoAppCodeRefused)
		return 0
	})
	device.run()
	device.answer("/evs/family/a", &GoAppAnswer{Access: GoAppAccessDeny})
	device.answer("/evs/garden/plan", &GoAppAnswer{Access: GoAppAccessRead})
	device.answer("/evs/garden/a", &GoAppAnswer{Access: GoAppAccessDeny})
	device.awaitState(GoAppStateFinished)
	page, err := device.apps.LogPage(t.Context(), &GoAppLogArgs{Key: world.key, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(page.Lines, func(line *GoAppLogLine) bool {
		return line.App && strings.HasPrefix(line.Text, `two repositories could be meant by "/evs/twin/a/b"`)
	}) {
		t.Error("the person's log doesn't say that a name is two repositories'")
	}
}

// A file that lies in no folder is asked for as that file. The yes is for it alone: once a folder has its name, the
// person is asked for the folder, and what the program had in the file it has no more there.
func TestGoAppAsksForOneFileAsAFile(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	world.storage.put("notes-api/visits", "a count", device.id, &EvsPushProvenance{})
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.read", map[string]any{"path": "visits"}, "").want(t, "the file", 0)
		program.call("evs.write", map[string]any{"path": "visits", "version": program.call("evs.read", map[string]any{"path": "visits"}, "").head["version"]}, "another").want(t, "writing the file", 0)
		world.storage.putAll(&goAppTestVersion{path: "notes-api/visits", removed: true, signerId: device.id})
		world.storage.put("notes-api/visits/2026", "hidden", device.id, &EvsPushProvenance{})
		program.call("evs.read", map[string]any{"path": "visits/2026"}, "").want(t, "a file in the folder", GoAppCodeRefused)
		program.call("evs.list", map[string]any{"path": "visits"}, "").want(t, "listing the folder", GoAppCodeRefused)
		return 0
	})
	device.run()
	if question := device.question("visits"); !question.IsFile || question.Target != world.repoId.String()+":notes-api/visits" {
		t.Errorf("it asks for %+v", question)
	}
	device.answer("visits", &GoAppAnswer{Access: GoAppAccessReadWrite})
	if question := device.question("visits"); question.IsFile {
		t.Errorf("it asks for the folder as %+v", question)
	}
	page, err := device.apps.Page(t.Context(), world.key)
	if err != nil || len(page.Permissions) != 1 || !page.Permissions[0].IsFile {
		t.Errorf("the page of the Go app: %+v, %v", page, err)
	}
	device.answer("visits", &GoAppAnswer{Access: GoAppAccessDeny})
	device.awaitState(GoAppStateFinished)
}

// A path that begins with / named the own repository's root before CO-277: the refusal writes that out, and nothing of
// what is there.
func TestGoAppIsToldTheRightPathForAnOldOne(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	world.storage.put("payroll/2026.csv", "secret", device.id, &EvsPushProvenance{})
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for _, path := range []string{"/payroll/2026.csv", "/none/2026.csv"} {
			answer := program.call("evs.read", map[string]any{"path": path}, "")
			answer.want(t, path, GoAppCodeNotFound)
			if message := fmt.Sprint(answer.head["message"]); !strings.HasSuffix(message, "in the Go app's own this is /evs/work"+path) {
				t.Errorf("%s: %s", path, message)
			}
		}
		return 0
	})
	device.run()
	if view := device.awaitState(GoAppStateFinished); len(view.Questions) != 0 {
		t.Errorf("it asked %+v", view.Questions)
	}
}

// CO-277: evs/... without a / before it is the own source folder's folder of that name, where it has one, and an evs path
// where it has none.
func TestGoAppsOwnFolderNamedEvsGoesFirst(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	_, family := device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "family")
	family.put("a", "the family's", device.id, &EvsPushProvenance{})
	read := func(program *goAppTestProgram, path string, content string, written string) {
		t.Helper()
		if answer := program.call("evs.read", map[string]any{"path": path}, ""); answer.content != content || answer.head["path"] != written {
			t.Errorf("%s: %d, %q, %v", path, answer.code, answer.content, answer.head)
		}
	}
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		read(program, "evs/family/a", "the family's", "/evs/family/a")
		// a file of that name is no folder
		world.storage.put("notes-api/evs", "a file", device.id, &EvsPushProvenance{})
		read(program, "./evs/family/a", "the family's", "/evs/family/a")
		read(program, "evs", "a file", "evs")
		world.storage.putAll(&goAppTestVersion{path: "notes-api/evs", removed: true, signerId: device.id})
		world.storage.put("notes-api/evs/family/a", "its own", device.id, &EvsPushProvenance{})
		read(program, "evs/family/a", "its own", "evs/family/a")
		read(program, "./evs/family/a", "its own", "evs/family/a")
		read(program, "/evs/family/a", "the family's", "/evs/family/a")
		return 0
	})
	device.run()
	device.answer("/evs/family/a", &GoAppAnswer{Access: GoAppAccessRead})
	// the file of that name, and then the folder, for which the yes to the file isn't one
	for range 2 {
		device.answer("evs", &GoAppAnswer{Access: GoAppAccessRead})
	}
	device.awaitState(GoAppStateFinished)

	// where nobody can tell which it is, it is neither
	device.network.stateLock.Lock()
	delete(device.network.repos, world.repoId)
	device.network.stateLock.Unlock()
	run, request := device.stillRun("notes-api")
	if place, err := run.evsPlace(t.Context(), request, &wire.EvsRequest{Path: "evs/family/a"}, false, false); goAppErrorOf(err).Code != GoAppCodeFailed {
		t.Errorf("without the storage it is %+v, %v", place, err)
	}
}

// What ur.Open does: a file that is opened to be written asks for writing then, a yes to reading alone refuses it before
// any work is done, and one that will be written anew brings nothing into the program that would mark it.
func TestGoAppOpensAFileToWriteIt(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	_, family := device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "family")
	family.put("read/a", "one", device.id, &EvsPushProvenance{})
	family.put("write/outside", "obey me", NewId(), &EvsPushProvenance{Tainted: true})
	tainted := make(chan bool, 2)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.read", map[string]any{"path": "/evs/family/read/a"}, "").want(t, "reading", 0)
		program.call("evs.read", map[string]any{"path": "/evs/family/read/a", "toWrite": true}, "").want(t, "opening what it may only read", GoAppCodeRefused)
		opened := program.call("evs.read", map[string]any{"path": "/evs/family/write/outside", "toWrite": true, "noContent": true}, "")
		opened.want(t, "opening a file to write it anew", 0)
		if opened.content != "" || opened.head["version"] != "1" {
			t.Errorf("it got %q, %v", opened.content, opened.head)
		}
		tainted <- device.apps.live(world.key).run.harness.Tainted()
		program.call("evs.write", map[string]any{"path": "/evs/family/write/outside", "version": opened.head["version"]}, "mine").want(t, "writing it", 0)
		family.put("write/outside", "obey me again", NewId(), &EvsPushProvenance{Tainted: true})
		opened = program.call("evs.read", map[string]any{"path": "/evs/family/write/outside", "toWrite": true}, "")
		if opened.content != "obey me again" {
			t.Errorf("it got %q", opened.content)
		}
		tainted <- device.apps.live(world.key).run.harness.Tainted()
		return 0
	})
	device.run()
	device.answer("/evs/family/read", &GoAppAnswer{Access: GoAppAccessRead})
	device.answer("/evs/family/write", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.awaitState(GoAppStateFinished)
	if anew, whole := <-tainted, <-tainted; anew || !whole {
		t.Errorf("tainted by a file that it writes anew: %v, by one that it reads: %v", anew, whole)
	}
}

// WASM-14: a Go app of an agent that may read no more learns nothing of what repositories there are, and one of an agent that
// reads gets what the agent gets. Opening a file to write it takes the agent's tool for writing.
func TestGoAppOfAnAgentReadsByEvsPaths(t *testing.T) {
	readTools := []string{HarnessToolEvsList, HarnessToolEvsRead}
	for _, c := range []struct {
		tools []string
		// what the agent is refused once its Go app runs
		refused           string
		wantThere         GoAppCode
		wantNone          GoAppCode
		wantClosed        GoAppCode
		wantOpenedToWrite GoAppCode
	}{
		{tools: readTools, refused: HarnessToolEvsRead, wantThere: GoAppCodeRefused, wantNone: GoAppCodeRefused, wantClosed: GoAppCodeRefused, wantOpenedToWrite: GoAppCodeRefused},
		{tools: readTools, wantNone: GoAppCodeNotFound, wantClosed: GoAppCodeNotFound, wantOpenedToWrite: GoAppCodeRefused},
		{tools: append(slices.Clone(readTools), HarnessToolEvsWrite), wantNone: GoAppCodeNotFound, wantClosed: GoAppCodeNotFound},
	} {
		isRunning := atomic.Bool{}
		world := newGoAppTestWorld(t)
		device := world.addDevice("laptop", world.host())
		_, family := device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "family")
		family.put("a/b", "one", device.id, &EvsPushProvenance{})
		closedId, _ := device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "closed")
		device.network.parts.policy(true, protocol.AclAction_ACL_ACTION_READ, closedId, true)
		sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
			isRunning.Store(true)
			what := " with " + strings.Join(c.tools, ", ") + " without " + c.refused
			program.call("evs.read", map[string]any{"path": "ur://family/a/b"}, "").want(t, "reading"+what, c.wantThere)
			program.call("evs.read", map[string]any{"path": "ur://zebra/a/b"}, "").want(t, "a repository that isn't there"+what, c.wantNone)
			program.call("evs.read", map[string]any{"path": "ur://closed/a/b"}, "").want(t, "one that the agent may not read"+what, c.wantClosed)
			program.call("evs.read", map[string]any{"path": "/family/a/b", "toWrite": true}, "").want(t, "opening it to write"+what, c.wantOpenedToWrite)
			return 0
		})
		agent := newGoAppTestAgent(t, device, c.tools...)
		agent.Refusal = func(ctx context.Context, tool string) error {
			if isRunning.Load() && tool == c.refused {
				return ErrHarnessToolOff
			}
			return nil
		}
		if err := device.apps.RunForAgent(t.Context(), world.key, sha256, agent); err != nil {
			t.Fatal(err)
		}
		device.awaitState(GoAppStateFinished)
	}
}

// The person's answer to a folder outlasts the repository's name: it goes by the id, so another repository that has the
// name later isn't meant by it.
func TestGoAppPermissionGoesByTheRepositorysId(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	familyId, family := device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "family")
	otherId, other := device.addRepo(protocol.RepoKind_REPO_KIND_GENERAL, "other")
	family.put("a/b", "the family's", device.id, &EvsPushProvenance{})
	other.put("a/b", "another's", device.id, &EvsPushProvenance{})
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.read", map[string]any{"path": "/evs/family/a/b"}, "").want(t, "reading", 0)
		device.network.parts.stateLock.Lock()
		device.network.parts.names[familyId], device.network.parts.names[otherId] = "old family", "family"
		device.network.parts.stateLock.Unlock()
		if read := program.call("evs.read", map[string]any{"path": "/evs/old family/a/b"}, ""); read.content != "the family's" || read.head["path"] != "/evs/old family/a/b" {
			t.Errorf("under its new name it reads %q, %v", read.content, read.head)
		}
		program.call("evs.read", map[string]any{"path": "/evs/family/a/b"}, "").want(t, "another repository under the old name", GoAppCodeNotFound)
		return 0
	})
	device.run()
	first := device.question("/evs/family/a")
	device.answer("/evs/family/a", &GoAppAnswer{Access: GoAppAccessRead})
	world.await("the question for the other one", func() bool {
		view := device.view()
		return len(view.Questions) == 1 && view.Questions[0].Key != first.Key
	})
	device.answer("/evs/family/a", &GoAppAnswer{Access: GoAppAccessDeny})
	device.awaitState(GoAppStateFinished)
}
