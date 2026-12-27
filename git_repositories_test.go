//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The network a person's devices make repositories in. A creation is filed once under an id, and one that is cut short
// after its filing is finished by naming that id.
type testGitRepositoryWorld struct {
	stateLock sync.Mutex
	standings map[Id]gitRepositoryStanding
	// every creation asked for, and those that were filed
	asked []*EvsCreateRepoArgs
	filed []Id
	// ends the next creation: before anything is filed, or after it
	refuse, cut error
	// a team, and the team's directory, or members' requests off and so none
	team       bool
	off        bool
	unreadable error
	opens      []*gitRepositoryOpen
	// the names that the person was asked to show the team, and what they said
	shows []string
	says  error
}

func (self *testGitRepositoryWorld) refresh(ctx context.Context) error { return self.unreadable }

func (self *testGitRepositoryWorld) standing(repoId Id) (gitRepositoryStanding, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.standings[repoId], nil
}

func (self *testGitRepositoryWorld) private(ctx context.Context, team bool) (gitRepositoryChoice, error) {
	switch {
	case team && !self.team:
		return gitRepositoryShown, ErrGitRepositoryNoTeam
	case team || !self.team:
		return gitRepositoryShown, nil
	case self.off:
		return gitRepositoryNoted, nil
	}
	return gitRepositoryMarked, nil
}

func (self *testGitRepositoryWorld) hasTeam() bool { return self.team }

func (self *testGitRepositoryWorld) confirmShown(ctx context.Context, name string) error {
	self.shows = append(self.shows, name)
	return self.says
}

func (self *testGitRepositoryWorld) create(ctx context.Context, args *EvsCreateRepoArgs) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, args)
	if err := self.refuse; err != nil {
		self.refuse = nil
		return err
	}
	repoId := args.proposedRepoId
	if repoId != nil {
		if self.standings[*repoId] != gitRepositoryAbsent {
			return errors.New("a second creation under one id")
		}
		self.filed = append(self.filed, *repoId)
		self.standings[*repoId] = gitRepositoryLive
	} else if repoId = args.ResumeRepoId; repoId == nil || self.standings[*repoId] != gitRepositoryLive {
		return errors.New("a creation of nothing")
	}
	err := self.cut
	self.cut = nil
	return err
}

func (self *testGitRepositoryWorld) open() ([]*gitRepositoryOpen, error) { return self.opens, nil }

func (self *testGitRepositoryWorld) address(repoId Id) string {
	return "ur://network.example/id:" + repoId.String()
}

// Puts a repository into the state's list of deleted ones.
func (self *testGitRepositoryWorld) delete(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.standings[repoId] = gitRepositoryDeleted
}

// A person's phone and laptop, whose names both know, in one network.
func newTestGitRepositories(t *testing.T) (*testDeviceSealWorld, Id, *testGitRepositoryWorld, *testGitHostSetupDevice, *testGitHostSetupDevice) {
	t.Helper()
	world, member, phone, laptop := newTestGitHostSetup(t)
	network := &testGitRepositoryWorld{standings: map[Id]gitRepositoryStanding{}}
	for _, device := range []*testGitHostSetupDevice{phone, laptop} {
		device.setup.network = network
		device.setup.names = func() map[Id]string { return map[Id]string{phone.id: "Phone", laptop.id: "Laptop"} }
	}
	return world, member, network, phone, laptop
}

// Makes a repository on the device.
func (self *testGitHostSetupDevice) makes(t *testing.T, name string) *GitRepositoryView {
	t.Helper()
	made, err := self.setup.MakeRepository(t.Context(), &GitRepositoryMakeArgs{Confirmed: true, Name: name})
	if err != nil {
		t.Fatalf("%q: %v", name, err)
	}
	return made
}

// What a second try says, and the repository it names.
func (self *testGitHostSetupDevice) refusedAt(t *testing.T, name string, want string) *GitRepositoryView {
	t.Helper()
	held, err := self.setup.MakeRepository(t.Context(), &GitRepositoryMakeArgs{Confirmed: true, Name: name})
	if refusal := GitRepositoryRefusalOf(err); refusal == nil || refusal.Code != want || refusal.Message == "" {
		t.Fatalf("%q: %v, want %s", name, err, want)
	}
	return held
}

// The device's list.
func (self *testGitHostSetupDevice) lists(t *testing.T) []*GitRepositoryView {
	t.Helper()
	view, err := self.setup.Repositories(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return view.Repositories
}

// A repository made on the phone has its name on the laptop too, and an address that git clones into a folder of that
// name. In a network of one person nothing is marked and nobody is told.
func TestGitRepositoryNamedOnEveryDevice(t *testing.T) {
	_, _, network, phone, laptop := newTestGitRepositories(t)
	made := phone.makes(t, "  Field notes ")
	if made.Name != "Field notes" || made.Folder != "Field-notes" || made.Address != network.address(made.RepoId) || made.MadeMs == 0 || made.Unfinished || made.Resumed || !made.Own || made.Access != "write" {
		t.Errorf("%+v", made)
	}
	asked := network.asked[0]
	if len(network.asked) != 1 || asked.Kind != protocol.RepoKind_REPO_KIND_GENERAL || asked.DisplayName != "Field notes" || asked.Private || !asked.Confirmed || asked.OwnerMemberId != nil {
		t.Errorf("%d creations, %+v", len(network.asked), asked)
	}
	network.opens = []*gitRepositoryOpen{{repoId: made.RepoId, write: true}}
	if listed := laptop.lists(t); len(listed) != 1 || *listed[0] != *made {
		t.Errorf("the laptop lists %+v", listed)
	}
	if held := laptop.refusedAt(t, "field NOTES", GitRepositoryCodeTaken); held.RepoId != made.RepoId || held.Address != made.Address || len(network.asked) != 1 {
		t.Errorf("the taken name answers %+v", held)
	}
	if _, err := phone.setup.MakeRepository(t.Context(), &GitRepositoryMakeArgs{Name: "plans"}); !errors.Is(err, ErrGitHostUnconfirmed) {
		t.Errorf("made without the person: %v", err)
	}
	for _, name := range []string{"", " ", ".", "..", "a/b", `a\b`, "two\nlines", "a\u202eb", strings.Repeat("a", 101)} {
		phone.refusedAt(t, name, GitHostCodeName)
	}
}

// Who may make one: the person's own devices that write, ur.io's page among them.
func TestGitRepositoryMakers(t *testing.T) {
	world, member, network, phone, _ := newTestGitRepositories(t)
	stranger := NewId()
	device := func(args *testDeviceSealDeviceArgs) *testGitHostSetupDevice {
		made := newTestGitHostSetupDevice(t, world, args)
		made.setup.network = network
		return made
	}
	cloud := device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	world.stateLock.Lock()
	world.enclaveIds = append(world.enclaveIds, cloud.id)
	world.stateLock.Unlock()
	for name, refused := range map[string]*testGitHostSetupDevice{
		"a cloud computer": cloud, "a tagged sidecar": device(&testDeviceSealDeviceArgs{member: &member}),
		"a device that only reads": device(&testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}),
	} {
		if refused.refusedAt(t, "notes", GitHostCodeDevice) != nil || len(network.asked) != 0 {
			t.Errorf("%s made one", name)
		}
	}
	reader := device(&testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true})
	if view, err := reader.setup.Repositories(t.Context()); err != nil || view.CanMake {
		t.Errorf("a device that only reads is offered it: %+v, %v", view, err)
	}
	page := device(&testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage})
	if view, err := page.setup.Repositories(t.Context()); err != nil || !view.CanMake || view.HasTeam {
		t.Errorf("the page: %+v, %v", view, err)
	}
	made := page.makes(t, "notes")
	if listed := phone.lists(t); len(listed) != 1 || listed[0].RepoId != made.RepoId {
		t.Errorf("the phone lists %+v", listed)
	}
	// another member's names are their own
	device(&testDeviceSealDeviceArgs{member: &stranger, consented: true}).makes(t, "notes")
	if len(network.filed) != 2 {
		t.Errorf("%d repositories", len(network.filed))
	}
}

// In a team only the person's word puts a repository into the directory.
func TestGitRepositoryForTheTeam(t *testing.T) {
	_, _, network, phone, _ := newTestGitRepositories(t)
	if _, err := phone.setup.MakeRepository(t.Context(), &GitRepositoryMakeArgs{Confirmed: true, Name: "plans", Team: true}); !errors.Is(err, ErrGitRepositoryNoTeam) || len(network.asked) != 0 {
		t.Fatalf("for no team: %v", err)
	}
	network.team = true
	if phone.makes(t, "plans").Team || !network.asked[0].Private {
		t.Errorf("shown without a word: %+v", network.asked[0])
	}
	shown, err := phone.setup.MakeRepository(t.Context(), &GitRepositoryMakeArgs{Confirmed: true, Name: "handbook", Team: true})
	if err != nil || !shown.Team || network.asked[1].Private || network.asked[1].unshown {
		t.Errorf("%+v, %v", shown, err)
	}
	// without a directory the choice goes into a note, and a try that goes on asks for the same one
	network.off, network.cut = true, errors.New("the connection went")
	phone.refusedAt(t, "drafts", GitRepositoryCodeUnfinished)
	if made := phone.makes(t, "drafts"); made.Team || !made.Resumed {
		t.Errorf("%+v", made)
	}
	for _, asked := range network.asked[2:] {
		if asked.Private || !asked.unshown {
			t.Errorf("made without a directory as %+v", asked)
		}
	}
	if len(network.asked) != 4 || *network.asked[3].ResumeRepoId != *network.asked[2].proposedRepoId {
		t.Errorf("%d creations", len(network.asked))
	}
}

// The page that asks for one is not taken at its word: the person is asked under the name it gets, before anything of it is
// made, and a no leaves nothing behind.
func TestGitRepositoryIsShownToTheTeamByThePersonsYesAlone(t *testing.T) {
	_, _, network, phone, _ := newTestGitRepositories(t)
	network.team = true
	phone.makes(t, "plans")
	if len(network.shows) != 0 {
		t.Errorf("asked for one that the team isn't shown: %q", network.shows)
	}
	made := len(network.asked)
	args := &GitRepositoryMakeArgs{Confirmed: true, Name: " Invoices ", Team: true}
	network.says = ErrSidecarActPresence
	if _, err := phone.setup.MakeRepository(t.Context(), args); !errors.Is(err, ErrSidecarActPresence) || GitRepositoryRefusalOf(err).Code != GitRepositoryCodeNotConfirmed {
		t.Errorf("after a no: %v", err)
	}
	if len(network.asked) != made || len(phone.lists(t)) != 1 {
		t.Errorf("a no began one: %d creations, %+v", len(network.asked), phone.lists(t))
	}
	network.says = nil
	view, err := phone.setup.MakeRepository(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	// the name that the person was asked for is the one it has
	if !slices.Equal(network.shows, []string{"Invoices", "Invoices"}) || view.Name != "Invoices" || !view.Team {
		t.Errorf("asked for %q and made %+v", network.shows, view)
	}
	// "nothing was made" isn't said of one that is begun
	if refusal := GitRepositoryRefusalOf(errors.Join(ErrGitRepositoryUnfinished, ErrSidecarActPresence)); refusal.Code != GitRepositoryCodeUnfinished {
		t.Errorf("an unfinished one is %+v", refusal)
	}
}

// A creation that is cut short is finished by the next try with that name and never made twice: before anything was
// filed, after it, after a kill of the app, and where only the last note of it was lost.
func TestGitRepositoryMadeOnceOverACut(t *testing.T) {
	_, _, network, phone, laptop := newTestGitRepositories(t)
	cut := errors.New("the connection went")

	network.refuse = cut
	if phone.refusedAt(t, "notes", GitRepositoryCodeUnfinished) != nil {
		t.Error("an unfinished one is answered as made")
	}
	network.cut = cut
	phone.refusedAt(t, "Notes", GitRepositoryCodeUnfinished)
	if len(network.filed) != 1 {
		t.Fatalf("%d filed", len(network.filed))
	}
	listed := phone.lists(t)
	if len(listed) != 1 || !listed[0].Unfinished || listed[0].Device != "" || listed[0].Name != "notes" {
		t.Errorf("the phone lists %+v", listed)
	}
	if other := laptop.lists(t); len(other) != 1 || !other[0].Unfinished || other[0].Device != "Phone" {
		t.Errorf("the laptop lists %+v", other)
	}
	// a new start of the app knows nothing but what stands in the network
	again, err := newGitHostSetup(&gitHostSetupArgs{Sealer: phone.sealer, Repos: phone.repos, Clock: phone.world.clock, Network: network})
	if err != nil {
		t.Fatal(err)
	}
	phone.setup = again
	made := phone.makes(t, "notes")
	if !made.Resumed || made.RepoId != network.filed[0] || len(network.filed) != 1 || len(network.asked) != 3 || network.asked[2].ResumeRepoId == nil {
		t.Errorf("%+v, %d filed", made, len(network.filed))
	}

	// the repository stands and the write that says so is lost
	writes := 0
	phone.world.beforeWrite = func(repoId Id, writer Id) {
		// the reservation lands, and every write after it fails
		if writes += 1; writes == 1 {
			phone.repos.failWrites(cut)
		}
	}
	phone.refusedAt(t, "plans", GitRepositoryCodeUnfinished)
	phone.world.beforeWrite = nil
	phone.repos.failWrites(nil)
	if made := phone.makes(t, "plans"); len(network.filed) != 2 || made.RepoId != network.filed[1] {
		t.Errorf("%+v of %v", made, network.filed)
	}
}

// The key service refuses this device its right to the end. The person reads that this device can't make a repository, not that the same name
// would finish it here.
func TestGitRepositoryRefusedToThisDevice(t *testing.T) {
	err := fmt.Errorf("evs: the repo's group: %w", &GkmError{Status: http.StatusForbidden})
	for _, c := range []struct {
		err  error
		code string
	}{{err: err, code: GitHostCodeDevice}, {err: fmt.Errorf("evs: the repo's group: %w", &GkmError{Status: http.StatusServiceUnavailable}), code: GitRepositoryCodeUnfinished}} {
		_, _, network, phone, _ := newTestGitRepositories(t)
		network.cut = c.err
		phone.refusedAt(t, "notes", c.code)
	}
}

// A name one device began is that device's for a while, and then anybody's: its repository is another one, and the first
// device hears that the name is taken.
func TestGitRepositoryNameLeftUnfinished(t *testing.T) {
	world, member, network, phone, laptop := newTestGitRepositories(t)
	network.cut = errors.New("the connection went")
	phone.refusedAt(t, "notes", GitRepositoryCodeUnfinished)
	if held := laptop.refusedAt(t, "notes", GitRepositoryCodeElsewhere); held.Device != "Phone" || !held.Unfinished {
		t.Errorf("%+v", held)
	}
	world.clock.Advance(DefaultGitHostSettings().RepositoryMakeWindow + time.Second)
	made := laptop.makes(t, "notes")
	if len(network.filed) != 2 || made.RepoId != network.filed[1] {
		t.Errorf("%+v of %v", made, network.filed)
	}
	if held := phone.refusedAt(t, "notes", GitRepositoryCodeTaken); held.RepoId != made.RepoId {
		t.Errorf("%+v", held)
	}

	// a device that asks for its own name again keeps it for as long again
	network.refuse = errors.New("the connection went")
	phone.refusedAt(t, "drafts", GitRepositoryCodeUnfinished)
	world.clock.Advance(DefaultGitHostSettings().RepositoryMakeWindow + time.Second)
	network.refuse = errors.New("the connection went")
	phone.refusedAt(t, "drafts", GitRepositoryCodeUnfinished)
	laptop.refusedAt(t, "drafts", GitRepositoryCodeElsewhere)

	// a device that is the person's no more holds no name back
	network.cut = errors.New("the connection went")
	phone.refusedAt(t, "plans", GitRepositoryCodeUnfinished)
	world.withdraw(member, phone.id)
	laptop.makes(t, "plans")
}

// A name that nothing was made for in a day gives its place back with the next new one. The device that began it still
// goes on with it under the same id, one that has its repository stays, and a creation that arrives late is listed by
// its id.
func TestGitRepositoryNameGivenUp(t *testing.T) {
	world, _, network, phone, laptop := newTestGitRepositories(t)
	for _, device := range []*testGitHostSetupDevice{phone, laptop} {
		device.setup.settings.RepositoryCount = 3
	}
	cut := errors.New("the connection went")
	for _, name := range []string{"notes", "plans"} {
		network.refuse = cut
		phone.refusedAt(t, name, GitRepositoryCodeUnfinished)
	}
	network.cut = cut
	phone.refusedAt(t, "drafts", GitRepositoryCodeUnfinished)
	notesId, plansId := *network.asked[0].proposedRepoId, *network.asked[1].proposedRepoId

	world.clock.Advance(DefaultGitHostSettings().RepositoryGiveUpWindow - time.Minute)
	laptop.refusedAt(t, "letters", GitHostCodeMaxCount)
	world.clock.Advance(2 * time.Minute)
	if made := phone.makes(t, "notes"); made.RepoId != notesId || !made.Resumed {
		t.Errorf("%+v, want %s", made, notesId)
	}
	laptop.makes(t, "letters")
	names := func() []string {
		names := []string{}
		for _, row := range laptop.lists(t) {
			names = append(names, row.Name)
		}
		return names
	}
	if listed := names(); !slices.Equal(listed, []string{"drafts", "letters", "notes"}) {
		t.Errorf("listed %q", listed)
	}
	network.standings[plansId] = gitRepositoryLive
	network.opens = []*gitRepositoryOpen{{repoId: plansId, write: true}}
	listed := laptop.lists(t)
	if last := listed[len(listed)-1]; len(listed) != 4 || last.RepoId != plansId || last.Name != "" || last.Own {
		t.Errorf("the late one: %+v", last)
	}
	if made := phone.makes(t, "drafts"); !made.Resumed || made.RepoId != network.filed[0] {
		t.Errorf("%+v of %v", made, network.filed)
	}
}

// Two devices take one name at the same moment: one of them has it, and the other makes nothing.
func TestGitRepositoryNamedTwiceAtOnce(t *testing.T) {
	world, _, network, phone, laptop := newTestGitRepositories(t)
	phone.makes(t, "first")
	var once sync.Once
	world.beforeWrite = func(repoId Id, writer Id) {
		if writer == laptop.id {
			once.Do(func() { phone.makes(t, "notes") })
		}
	}
	held := laptop.refusedAt(t, "notes", GitRepositoryCodeTaken)
	world.beforeWrite = nil
	if len(network.filed) != 2 || held.RepoId != network.filed[1] {
		t.Errorf("%+v of %v", held, network.filed)
	}
}

// A deleted repository leaves the lists and its name, and gives its place back.
func TestGitRepositoryNameAfterDeletion(t *testing.T) {
	_, _, network, phone, _ := newTestGitRepositories(t)
	phone.setup.settings.RepositoryCount = 2
	old := phone.makes(t, "notes")
	phone.makes(t, "plans")
	phone.refusedAt(t, "more", GitHostCodeMaxCount)
	network.delete(old.RepoId)
	if listed := phone.lists(t); len(listed) != 1 || listed[0].Name != "plans" {
		t.Errorf("%+v", listed)
	}
	if made := phone.makes(t, "notes"); made.RepoId == old.RepoId {
		t.Error("a deleted repository came back")
	}
	// names that are together longer than the file may be
	phone.setup.settings.RepositoryCount, phone.setup.settings.RepositoryNamesByteCount = 10, 400
	phone.refusedAt(t, "more", GitHostCodeMaxCount)
}

// The list holds what this device opens beside the names: by its title in the directory, or by its id alone, last.
func TestGitRepositoryListWithTheTeams(t *testing.T) {
	_, _, network, phone, _ := newTestGitRepositories(t)
	notes := phone.makes(t, "notes")
	handbook, nameless := NewId(), NewId()
	network.opens = []*gitRepositoryOpen{
		{repoId: nameless, write: true}, {repoId: handbook, title: "Handbook", shown: true}, {repoId: notes.RepoId, title: "Notes for all", shown: true, write: true},
	}
	got := []string{}
	for _, view := range phone.lists(t) {
		got = append(got, fmt.Sprintf("%s|%s|%t|%s", view.Name, view.Folder, view.Team, view.Access))
	}
	if want := []string{"Handbook|Handbook|true|read", "notes|notes|true|write", "|repository|false|write"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// What stops a creation is said by a code: a full store, a holder that is away, a network that doesn't answer, names of
// a newer version.
func TestGitRepositoryRefusals(t *testing.T) {
	world, member, network, phone, _ := newTestGitRepositories(t)
	for want, err := range map[string]error{
		GitRepositoryCodeFull:          &EvsError{Status: http.StatusForbidden, Quota: &protocol.EvsQuotaRefusal{LimitKey: QuotaLimitKeyStoreCap}},
		GitRepositoryCodeHolderOffline: fmt.Errorf("the place: %w", ErrEvsHolderOffline),
		GitRepositoryCodeDirectory:     fmt.Errorf("evs: --private: %w", ErrDirectoryPrivateNeedsDirectory),
		GitRepositoryCodeUnfinished:    errors.New("anything else"),
	} {
		network.refuse = err
		phone.refusedAt(t, "notes", want)
	}
	network.unreadable = errors.New("no answer")
	phone.refusedAt(t, "plans", GitHostCodeUnreachable)
	if len(network.filed) != 0 || len(phone.lists(t)) != 1 {
		t.Errorf("%d filed, %+v listed", len(network.filed), phone.lists(t))
	}
	network.unreadable = nil

	mainRepoId, err := phone.setup.main(t.Context(), member)
	if err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{`{"format":2,"repositories":[]}`, `{"format":1,"repositories":[{"name":"a/b"}]}`, "{"} {
		world.putAs(mainRepoId, gitRepositoryNamesFileName, []byte(content), phone.id)
		phone.refusedAt(t, "notes", GitHostCodeCantRead)
		if _, err := phone.setup.Repositories(t.Context()); !errors.Is(err, ErrGitHostAccessInvalid) {
			t.Errorf("%s: %v", content, err)
		}
	}
	phone.setup.network = nil
	phone.refusedAt(t, "notes", GitHostCodeUnavailable)
}

// Folder names that every system takes, for whatever a person calls a repository.
func TestGitRepositoryFolder(t *testing.T) {
	for name, want := range map[string]string{
		"notes": "notes", "Field notes 2": "Field-notes-2", "-rf": "rf", "...": "repository", "a:b*c?": "a-b-c", "Müsli": "Müsli", ".git": "git", "$(x)": "x",
	} {
		if got := gitRepositoryFolder(name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}
