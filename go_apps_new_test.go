//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"go/format"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The network's repos as a test's devices make them.
type goAppTestRepos struct {
	world *goAppTestWorld

	stateLock  sync.Mutex
	standings  map[Id]gitRepositoryStanding
	creates    []*EvsCreateRepoArgs
	refreshErr error
	privateErr error
	// members' requests are off: the choice goes into a note
	off bool
	// the next create files the repo and then fails
	createErr error
	// runs before the next create
	before func()
}

var _ gitRepositoryNetwork = (*goAppTestRepos)(nil)

func newGoAppTestRepos(world *goAppTestWorld) *goAppTestRepos {
	return &goAppTestRepos{world: world, standings: map[Id]gitRepositoryStanding{}}
}

func (self *goAppTestRepos) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

func (self *goAppTestRepos) refresh(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refreshErr
}

func (self *goAppTestRepos) standing(repoId Id) (gitRepositoryStanding, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.standings[repoId], nil
}

func (self *goAppTestRepos) private(ctx context.Context, team bool) (gitRepositoryChoice, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.off {
		return gitRepositoryNoted, self.privateErr
	}
	return gitRepositoryMarked, self.privateErr
}

func (self *goAppTestRepos) hasTeam() bool { return false }
func (self *goAppTestRepos) confirmShown(ctx context.Context, name string) error {
	return errors.New("a page of an agent's is never the team's")
}
func (self *goAppTestRepos) open() ([]*gitRepositoryOpen, error) { return nil, nil }
func (self *goAppTestRepos) address(repoId Id) string            { return "" }

func (self *goAppTestRepos) create(ctx context.Context, args *EvsCreateRepoArgs) error {
	before := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		before := self.before
		self.before = nil
		return before
	}()
	if before != nil {
		before()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.creates = append(self.creates, args)
	repoId := Id{}
	if args.proposedRepoId != nil {
		repoId = *args.proposedRepoId
	} else {
		repoId = *args.ResumeRepoId
	}
	if self.standings[repoId] == gitRepositoryAbsent {
		self.standings[repoId] = gitRepositoryLive
		storage := &goAppTestStorage{pathVersions: map[string][]*goAppTestVersion{}}
		for _, device := range self.world.devices {
			device.network.parts.repoKinds[repoId] = args.Kind
			device.network.stateLock.Lock()
			device.network.repos[repoId] = &goAppTestRepo{storage: storage, deviceId: device.id, pathKept: map[string]*EvsFileInfo{}, keptBytes: map[string]string{}, pathQueued: map[string]Id{}}
			device.network.stateLock.Unlock()
		}
	}
	err := self.createErr
	self.createErr = nil
	return err
}

// Devices of one person, with the network's repos.
func newGoAppNewTestWorld(t *testing.T, names ...string) (*goAppTestWorld, *goAppTestRepos) {
	world := newGoAppTestWorld(t)
	repos := newGoAppTestRepos(world)
	for _, name := range names {
		world.addDevice(name, world.host()).apps.parts.repos = repos
	}
	return world, repos
}

func (self *goAppTestDevice) storageOf(key string) *goAppTestStorage {
	repoId, _, err := parseGoAppKey(key)
	if err != nil {
		self.world.t.Fatal(err)
	}
	self.network.stateLock.Lock()
	defer self.network.stateLock.Unlock()
	return self.network.repos[repoId].storage
}

func goAppTestRefusalId(err error) string {
	refusal := (*GoAppRefusal)(nil)
	if errors.As(err, &refusal) {
		return refusal.Id
	}
	return ""
}

// A new Go app is in the list of every device of the person's at once, and builds and runs without another step.
func TestGoAppNewBuildsAndRuns(t *testing.T) {
	world, repos := newGoAppNewTestWorld(t, "laptop", "phone")
	laptop, phone := world.devices[0], world.devices[1]
	key, err := laptop.apps.New(t.Context(), " Notes ")
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range world.devices {
		apps, err := device.apps.List(t.Context())
		if err != nil || len(apps) != 1 || apps[0].Key != key || apps[0].Name != "Notes" || apps[0].File != nil {
			t.Fatalf("%s lists %+v, %v", device.name, apps, err)
		}
	}
	if len(repos.creates) != 1 || repos.creates[0].Kind != protocol.RepoKind_REPO_KIND_GENERAL || !repos.creates[0].Private {
		t.Fatalf("made %+v", repos.creates)
	}
	page, err := phone.apps.Page(t.Context(), key)
	if err != nil || len(page.Source) != 2 {
		t.Fatalf("the page has %+v, %v", page, err)
	}
	storage := laptop.storageOf(key)
	source, _ := storage.newest("Notes/main.go")
	world.stateLock.Lock()
	world.filePrograms["file of "+source] = func(program *goAppTestProgram) int { return 0 }
	world.stateLock.Unlock()
	world.key = key
	if err := laptop.apps.Build(t.Context(), key, false, nil); err != nil {
		t.Fatal(err)
	}
	world.await("the build", func() bool { return !laptop.apps.isBuilding(key) })
	laptop.run()
	laptop.awaitState(GoAppStateFinished)

	// the second one is in the same repo, whichever device makes it
	other, err := phone.apps.New(t.Context(), "clock")
	if err != nil || other[:strings.Index(other, ":")] != key[:strings.Index(key, ":")] || len(repos.creates) != 1 {
		t.Fatalf("the second one is %s after %s, %v", other, key, err)
	}
	if mod, _ := storage.newest("clock/go.mod"); mod != "module app.example/clock\n\ngo 1.27\n" {
		t.Fatalf("its go.mod is %q", mod)
	}
}

// What a person starts from is Go as gofmt writes it, whatever the name holds.
func TestGoAppNewSourceReads(t *testing.T) {
	for name, module := range map[string]string{
		"notes": "notes", "My Notes 2": "my-notes-2", "time": "time", `a"b%s`: "a-b-s", "\u05e9\u05dc\u05d5\u05dd": "app", "-": "app",
	} {
		files := goAppNewSource(name, "1.27")
		source := files[0].content
		if formatted, err := format.Source(source); err != nil || string(formatted) != string(source) {
			t.Errorf("%q: %v in\n%s", name, err, source)
		}
		if parsed, err := parser.ParseFile(token.NewFileSet(), "main.go", source, 0); err != nil || parsed.Name.Name != "main" {
			t.Errorf("%q: %v", name, err)
		}
		// what its comment shows is Go too
		shown := strings.ReplaceAll(string(source), "\t//\t", "\t")
		if _, err := parser.ParseFile(token.NewFileSet(), "main.go", shown, 0); err != nil || !strings.Contains(shown, "\n\tin, err := ur.Open(") {
			t.Errorf("%q: %v in\n%s", name, err, shown)
		}
		if mod := string(files[1].content); mod != "module app.example/"+module+"\n\ngo 1.27\n" {
			t.Errorf("%q has the go.mod %q", name, mod)
		}
	}
}

func TestGoAppNewRefusesAName(t *testing.T) {
	world, repos := newGoAppNewTestWorld(t, "laptop")
	laptop := world.devices[0]
	for _, name := range []string{"", " ", ".", "..", ".git", "a/b", `a\b`, "a@b", "a:b", "a\nb", "a\u202eb", strings.Repeat("a", 65)} {
		if key, err := laptop.apps.New(t.Context(), name); goAppTestRefusalId(err) != GoAppRefusedName || key != "" {
			t.Errorf("%q gave %q, %v", name, key, err)
		}
	}
	if len(repos.creates) != 0 {
		t.Errorf("made %d repos for no name", len(repos.creates))
	}
}

// Nothing that is there is written over, and a name that differs in case alone is the same one.
func TestGoAppNewLeavesAFolderAlone(t *testing.T) {
	world, _ := newGoAppNewTestWorld(t, "laptop")
	laptop := world.devices[0]
	key, err := laptop.apps.New(t.Context(), "notes")
	if err != nil {
		t.Fatal(err)
	}
	storage := laptop.storageOf(key)
	storage.put("todo/list.txt", "milk", laptop.id, &EvsPushProvenance{})
	storage.put("plan/main.go", "package main // mine\n", laptop.id, &EvsPushProvenance{})
	storage.put("letter", "dear", laptop.id, &EvsPushProvenance{})
	for _, name := range []string{"notes", "Notes", "todo", "plan", "letter"} {
		if key, err := laptop.apps.New(t.Context(), name); goAppTestRefusalId(err) != GoAppRefusedExists || key != "" {
			t.Errorf("%q gave %q, %v", name, key, err)
		}
	}
	if source, _ := storage.newest("plan/main.go"); source != "package main // mine\n" {
		t.Errorf("the person's file is %q", source)
	}
	if _, ok := storage.newest("todo/go.mod"); ok {
		t.Error("a go.mod was written beside the person's file")
	}
}

// Whatever a try leaves behind, the same name on the same device finishes it, with one repo and one folder.
func TestGoAppNewGoesOnWhereItWasCutShort(t *testing.T) {
	world, repos := newGoAppNewTestWorld(t, "laptop")
	laptop := world.devices[0]
	repos.set(func() { repos.refreshErr = errors.New("no route") })
	if _, err := laptop.apps.New(t.Context(), "notes"); goAppTestRefusalId(err) != GoAppRefusedOffline {
		t.Fatalf("without a network: %v", err)
	}
	repos.set(func() { repos.refreshErr, repos.createErr = nil, errors.New("cut") })
	if _, err := laptop.apps.New(t.Context(), "notes"); goAppTestRefusalId(err) != GoAppRefusedFailed {
		t.Fatalf("with the repo cut short: %v", err)
	}
	key, err := laptop.apps.New(t.Context(), "notes")
	if err != nil {
		t.Fatal(err)
	}
	if len(repos.creates) != 2 || repos.creates[1].ResumeRepoId == nil || *repos.creates[1].ResumeRepoId != *repos.creates[0].proposedRepoId {
		t.Fatalf("made %+v", repos.creates)
	}
	// main.go alone, and both files without the record
	storage := laptop.storageOf(key)
	repoId, _, _ := parseGoAppKey(key)
	for name, count := range map[string]int{"one": 1, "both": 2} {
		for _, file := range goAppNewSource(name, laptop.apps.goLine())[:count] {
			storage.put(name+"/"+file.name, string(file.content), laptop.id, &EvsPushProvenance{})
		}
		if key, err := laptop.apps.New(t.Context(), name); err != nil || key != GoAppKey(repoId, name) {
			t.Errorf("%s went on as %q, %v", name, key, err)
		}
		if _, ok := storage.newest(name + "/go.mod"); !ok {
			t.Errorf("%s has no go.mod", name)
		}
		if versions := len(storage.pathVersions[name+"/main.go"]); versions != 1 {
			t.Errorf("%s has %d versions of main.go", name, versions)
		}
	}
}

// A repo that was deleted is replaced. One that another device began and left is too, and of two that begin at once the
// person's devices keep one.
func TestGoAppNewHasOneRepo(t *testing.T) {
	world, repos := newGoAppNewTestWorld(t, "laptop", "phone")
	laptop, phone := world.devices[0], world.devices[1]
	first, err := laptop.apps.New(t.Context(), "notes")
	if err != nil {
		t.Fatal(err)
	}
	firstId, _, _ := parseGoAppKey(first)
	repos.set(func() { repos.standings[firstId] = gitRepositoryDeleted })
	second, err := phone.apps.New(t.Context(), "notes")
	if secondId, _, _ := parseGoAppKey(second); err != nil || secondId == firstId {
		t.Fatalf("after the repo was deleted: %s, %v", second, err)
	}

	world, repos = newGoAppNewTestWorld(t, "laptop", "phone")
	laptop, phone = world.devices[0], world.devices[1]
	made := ""
	repos.set(func() {
		// the phone begins and finishes while the laptop's is on its way
		repos.before = func() {
			var err error
			if made, err = phone.apps.New(t.Context(), "clock"); err != nil {
				t.Error(err)
			}
		}
	})
	if _, err := laptop.apps.New(t.Context(), "notes"); goAppTestRefusalId(err) != GoAppRefusedChanged {
		t.Fatalf("the one that came second: %v", err)
	}
	key, err := laptop.apps.New(t.Context(), "notes")
	if err != nil || key[:strings.Index(key, ":")] != made[:strings.Index(made, ":")] {
		t.Fatalf("again: %s beside %s, %v", key, made, err)
	}
	apps, err := phone.apps.List(t.Context())
	if err != nil || len(apps) != 2 {
		t.Fatalf("the phone lists %d, %v", len(apps), err)
	}
}

// The team isn't shown the repo of a person's Go apps: the directory's marker keeps that, and a note where there is none.
func TestGoAppNewIsNotForTheTeam(t *testing.T) {
	for _, off := range []bool{false, true} {
		world, repos := newGoAppNewTestWorld(t, "laptop")
		repos.set(func() { repos.off = off })
		if _, err := world.devices[0].apps.New(t.Context(), "notes"); err != nil {
			t.Fatal(err)
		}
		if made := repos.creates; len(made) != 1 || made[0].Private == off || made[0].unshown != off {
			t.Errorf("requests off %t: %+v", off, made)
		}
	}
}

// Why it wasn't made is one of the ids that the screens have words for, and a program can't ask for one.
func TestGoAppNewRefusals(t *testing.T) {
	world, repos := newGoAppNewTestWorld(t, "laptop")
	laptop := world.devices[0]
	repos.set(func() { repos.privateErr = ErrDirectoryPrivateNeedsDirectory })
	if _, err := laptop.apps.New(t.Context(), "notes"); goAppTestRefusalId(err) != GoAppRefusedTeamNotReady {
		t.Errorf("in a team without a directory: %v", err)
	}
	repos.set(func() { repos.privateErr = nil })
	for id, cause := range map[string]error{
		GoAppRefusedOffline: &EvsHolderOfflineError{Holder: "nas"},
		GoAppRefusedName:    ErrEvsReservedPath,
		GoAppRefusedFailed:  errors.New("other"),
	} {
		repos.set(func() { repos.createErr = cause })
		if _, err := laptop.apps.New(t.Context(), "notes"); goAppTestRefusalId(err) != id || !errors.Is(err, cause) {
			t.Errorf("%s: %v", id, err)
		}
	}
	made := len(repos.creates)
	if _, err := laptop.apps.New(withSidecarProgramCaller(t.Context()), "notes"); !errors.Is(err, ErrSidecarActMode) || len(repos.creates) != made {
		t.Errorf("a program: %v", err)
	}
	if ids := slices.Compact(slices.Sorted(slices.Values([]string{GoAppRefusedName, GoAppRefusedExists, GoAppRefusedOffline, GoAppRefusedFull, GoAppRefusedTeamNotReady}))); len(ids) != 5 {
		t.Errorf("two refusals share an id: %v", ids)
	}
}
