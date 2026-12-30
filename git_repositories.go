//go:build !ios_extension && !sidecar_http

// A person's own repositories in URnetwork, by name (DESIGN §11.11, "A new repository"; owner decision 1176). An address
// holds an id and no name, so the name a person gives a repository is a note of theirs, in the repo their git setup is
// in (git_host_setup.go): all their devices list the same names. A name opens nothing. Who reads or writes a repository
// is the network's state alone.
//
//	make    an act of the person, on any device of theirs that writes. The name and a new repo id are written down before
//	        anything is filed, so a try that was cut short is finished by the next one with that name on that device, and
//	        never made twice. Another device takes over a name that was left unfinished for RepositoryMakeWindow. One
//	        that nothing was made for leaves the list with the next new name after RepositoryGiveUpWindow
//	list    the names, and beside them every other git repository this device can open, by its title in the team's
//	        directory, or by its id alone. A deleted one leaves its name free
//	kind    a repository holds files or git history by what comes first. The person may say that it is for Git, which stands
//	        in the list until then: what their agents write there goes into a working copy from the start
//	asked   an agent asks for one, and the person's yes makes it as asked (harness_tool_repository.go; CO-276). They may
//	        make it in their own way instead. The row keeps which request it answers
//	team    in a team the directory shows a repository only where the person said so. Otherwise it holds the private
//	        marker, without the name, or a note in the person's vault keeps the choice until there is a directory
//	        (git_repository_unshown.go)
//
// Safe for concurrent use: makeLock makes one repository at a time on this device, held across its I/O and taken before
// writeLock.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	gitRepositoryNamesFileName = "ur-repositories.json"
	gitRepositoryNamesFormat   = 1
	// The folder of a repository whose name leaves none.
	gitRepositoryFolderName = "repository"
)

var (
	// A name that no list or folder can hold.
	ErrGitRepositoryName = errors.New("git: a repository's name is one short line without a slash")
	// The person has a repository of that name.
	ErrGitRepositoryTaken = errors.New("git: there is already a repository with this name")
	// Another of their devices is making it.
	ErrGitRepositoryElsewhere = errors.New("git: another device is making a repository with this name")
	// A repository for the team, in a network of one person.
	ErrGitRepositoryNoTeam = errors.New("git: this network has no team")
	// The network didn't answer before anything was made.
	ErrGitRepositoryNetwork = errors.New("git: the network can't be reached")
	// Something of it is made, and the same name finishes it.
	ErrGitRepositoryUnfinished = errors.New("git: the repository isn't finished")
)

// One repository as every list and answer has it.
type GitRepositoryView struct {
	RepoId Id `json:"repo_id"`
	// The person's own name for it, else its title in the team's directory, else "".
	Name string `json:"name,omitempty"`
	// What git clones, "" while this device can't tell its network's name.
	Address string `json:"address,omitempty"`
	// A folder name made of the name, for a clone: git would take the repo's id.
	Folder string `json:"folder"`
	// Whether the person named it, and so made it.
	Own bool `json:"own,omitempty"`
	// Whether the person made it for Git. What it holds says so by itself once something is in it.
	Git bool `json:"git,omitempty"`
	// Whether the team's directory shows it.
	Team bool `json:"team,omitempty"`
	// "write", "read", or "" where this device can't open it.
	Access string `json:"access,omitempty"`
	// When the person made it, 0 where the list holds no name for it.
	MadeMs int64 `json:"made_ms,omitempty"`
	// Whether making it was cut short or goes on; Device is then the one that began, "" for this one.
	Unfinished bool   `json:"unfinished,omitempty"`
	Device     string `json:"device,omitempty"`
	// Whether the call that answers this finished what an earlier one began.
	Resumed bool `json:"resumed,omitempty"`
}

// What a person's page or ur repo ls shows.
type GitRepositoriesView struct {
	// Whether this device may make one.
	CanMake bool `json:"can_make,omitempty"`
	// Whether there is a team a repository could be shown to.
	HasTeam bool `json:"has_team,omitempty"`
	// By name, those without one last.
	Repositories []*GitRepositoryView `json:"repositories"`
}

// The daemon's repository methods (git_repository_daemon_methods.go), which the apps over ur daemon call.
const (
	DaemonMethodGitRepositoriesList   = "git_repositories.list"
	DaemonMethodGitRepositoriesCreate = "git_repositories.create"
)

// git_repositories.list's params.
type DaemonGitRepositoriesParams struct {
	Network string `json:"network,omitempty"`
}

// git_repositories.create's params.
type DaemonGitRepositoriesCreateParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
	// Whether it is for Git.
	Git bool `json:"git,omitempty"`
	// Whether the team's directory shows it.
	Team bool `json:"team,omitempty"`
	// The request of an agent that it answers in the person's own way, which then no longer waits for a yes.
	ApprovalId *Id `json:"approval,omitempty"`
}

// What either answers.
type DaemonGitRepositoriesReply struct {
	// Why nothing was made or listed; the other fields then hold what stands in the way, if anything.
	Refusal *GitHostRefusal `json:"refusal,omitempty"`
	// create's: the one that was made, or the one that has the name.
	Repository *GitRepositoryView `json:"repository,omitempty"`
	// list's.
	View *GitRepositoriesView `json:"view,omitempty"`
}

// The refusals' codes beside git hosts' (git_host_view.go): identifiers.
const (
	GitRepositoryCodeDirectory     = "directory"
	GitRepositoryCodeElsewhere     = "elsewhere"
	GitRepositoryCodeFull          = "full"
	GitRepositoryCodeHolderOffline = "holder_offline"
	GitRepositoryCodeNoTeam        = "no_team"
	GitRepositoryCodeNotConfirmed  = "not_confirmed"
	GitRepositoryCodeTaken         = "taken"
	GitRepositoryCodeUnfinished    = "unfinished"
)

// Each refusal's code and sentence, the first that matches an error.
var gitRepositoryRefusals = []gitRefusal{
	{err: ErrSidecarNoIdentity, code: GitHostCodeNotEnrolled, message: "This device isn't set up in the network yet."},
	{err: ErrGitHostUnconfirmed, code: GitHostCodeUnconfirmed, message: "Only you can make a repository, not an agent."},
	{err: ErrGitHostDevice, code: GitHostCodeDevice, message: "This device can't make a repository. Use one of your own devices."},
	{err: ErrGitRepositoryName, code: GitHostCodeName, message: "Choose a short name without slashes."},
	{err: ErrGitRepositoryTaken, code: GitRepositoryCodeTaken, message: "You already have a repository with this name."},
	{err: ErrGitRepositoryElsewhere, code: GitRepositoryCodeElsewhere, message: "Another of your devices is making a repository with this name. Finish it there, or try again in a few minutes."},
	{err: ErrGitRepositoryNoTeam, code: GitRepositoryCodeNoTeam, message: "This network has no team to show it to."},
	{err: ErrDirectoryPrivateNeedsDirectory, code: GitRepositoryCodeDirectory, message: "Your team isn't ready for repositories yet. An admin of your team has to make the first one."},
	{err: ErrGitHostMaxCount, code: GitHostCodeMaxCount, message: "There is no room for another name. Delete a repository first."},
	{err: ErrEvsHolderOffline, code: GitRepositoryCodeHolderOffline, message: "The device that holds this network's storage is offline."},
	{err: ErrGitHostAccessInvalid, code: GitHostCodeCantRead, message: "This version can't read what is stored here. Update URnetwork."},
	{err: ErrComputeComponentUnavailable, code: GitHostCodeUnavailable, message: "Repositories can't be made on this device."},
	{err: ErrGitRepositoryNetwork, code: GitHostCodeUnreachable, message: "The network can't be reached. Nothing was made."},
	{err: ErrGitRepositoryUnfinished, code: GitRepositoryCodeUnfinished, message: "It isn't finished yet. Try again with the same name."},
	{err: ErrSidecarActPresence, code: GitRepositoryCodeNotConfirmed, message: "You didn't confirm it, so nothing was made."},
}

// err as a refusal about a repository, nil for one that is none.
func GitRepositoryRefusalOf(err error) *GitHostRefusal {
	if refused := (*EvsError)(nil); errors.As(err, &refused) && refused.Quota != nil {
		return &GitHostRefusal{Code: GitRepositoryCodeFull, Message: "This network's storage has no room for another repository."}
	}
	return gitRefusalOf(gitRepositoryRefusals, err)
}

// ur-repositories.json.
type gitRepositoryNames struct {
	Format       int                  `json:"format"`
	Repositories []*gitRepositoryName `json:"repositories"`
}

// One name. MadeMs is 0 from the reservation until the repository is there.
type gitRepositoryName struct {
	Name      string `json:"name"`
	RepoId    Id     `json:"repo_id"`
	SidecarId Id     `json:"sidecar_id"`
	AskedMs   int64  `json:"asked_ms"`
	MadeMs    int64  `json:"made_ms,omitempty"`
	Git       bool   `json:"git,omitempty"`
	// The agent's request that it answers, by its key (gitRepositoryRequestKey), "" for none.
	Request string `json:"request,omitempty"`
}

// The names a file holds, none for no file.
func parseGitRepositoryNames(content []byte, settings *GitHostSettings) (*gitRepositoryNames, error) {
	names := &gitRepositoryNames{Format: gitRepositoryNamesFormat}
	if content == nil {
		return names, nil
	}
	if err := parseGitHostRow(content, names); err != nil || names.Format != gitRepositoryNamesFormat {
		return nil, ErrGitHostAccessInvalid
	}
	keys, repoIds := map[string]bool{}, map[Id]bool{}
	for _, row := range names.Repositories {
		if row == nil || !gitRepositoryNameValid(row.Name, settings) || row.RepoId == (Id{}) || row.SidecarId == (Id{}) ||
			row.Request != "" && !givenFolderHashHolds(row.Request) || keys[gitRepositoryKey(row.Name)] || repoIds[row.RepoId] {
			return nil, ErrGitHostAccessInvalid
		}
		keys[gitRepositoryKey(row.Name)], repoIds[row.RepoId] = true, true
	}
	return names, nil
}

// The row of name, nil for none.
func (self *gitRepositoryNames) named(name string) *gitRepositoryName {
	at := slices.IndexFunc(self.Repositories, func(row *gitRepositoryName) bool { return gitRepositoryKey(row.Name) == gitRepositoryKey(name) })
	if at < 0 {
		return nil
	}
	return self.Repositories[at]
}

// Two names are one where they differ in case alone.
func gitRepositoryKey(name string) string {
	return strings.ToLower(name)
}

// Whether a list, a directory's title and a folder can hold the name.
func gitRepositoryNameValid(name string, settings *GitHostSettings) bool {
	return name != "" && name != "." && name != ".." && len(name) <= settings.RepositoryNameByteCount && gitHostTextValid(name) && !strings.ContainsAny(name, `/\`)
}

// A folder a repository of that name is cloned into: its letters, digits, dots, hyphens and underscores.
func gitRepositoryFolder(name string) string {
	folder := strings.Trim(strings.Map(func(c rune) rune {
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || utf8.RuneSelf <= c {
			return c
		}
		return '-'
	}, name), "-.")
	if folder == "" {
		return gitRepositoryFolderName
	}
	return folder
}

// Where a repository stands in the network's state.
type gitRepositoryStanding int

const (
	gitRepositoryAbsent gitRepositoryStanding = iota
	gitRepositoryLive
	gitRepositoryDeleted
)

// A git repository this device opens.
type gitRepositoryOpen struct {
	repoId Id
	// Its title in the team's directory, and whether that shows it.
	title string
	shown bool
	write bool
}

// What keeps the person's choice for a new repository.
type gitRepositoryChoice int

const (
	// Nothing: the team may see it, or there is none.
	gitRepositoryShown gitRepositoryChoice = iota
	// The directory's private marker: the team isn't shown it.
	gitRepositoryMarked
	// A note in the person's vault, which becomes the marker once a directory stands (git_repository_unshown.go).
	gitRepositoryNoted
)

// What the names need of the network.
type gitRepositoryNetwork interface {
	// Brings the state to the log's newest entry.
	refresh(ctx context.Context) error
	standing(repoId Id) (gitRepositoryStanding, error)
	// What keeps the choice for a new repository that the team is shown or isn't, once this device could write it.
	private(ctx context.Context, team bool) (gitRepositoryChoice, error)
	// Whether there is a team, as far as this device knows without asking.
	hasTeam() bool
	// Has the person confirm that the team sees the new repository of that name, where the page that asks for it isn't
	// taken at its word. ErrSidecarActPresence for a no.
	confirmShown(ctx context.Context, name string) error
	create(ctx context.Context, args *EvsCreateRepoArgs) error
	// The general repositories this device opens, but those known to hold files and no git history.
	open() ([]*gitRepositoryOpen, error)
	address(repoId Id) string
}

// What a person makes.
type GitRepositoryMakeArgs struct {
	// Their own act.
	Confirmed bool
	Name      string
	// Whether it is for Git.
	Git bool
	// Whether the team's directory shows it. Teammates then ask for access there.
	Team bool
	// See gitRepositoryName.Request.
	request string
}

// Makes a repository, or finishes one of that name that this device began. With ErrGitRepositoryTaken and
// ErrGitRepositoryElsewhere the answer is the repository that has the name.
func (self *GitHostSetup) MakeRepository(ctx context.Context, args *GitRepositoryMakeArgs) (*GitRepositoryView, error) {
	made, err := self.makeRepository(ctx, args)
	if err == nil && self.made != nil {
		self.made(ctx, made.Name, args.request)
	}
	return made, err
}

// See MakeRepository.
func (self *GitHostSetup) makeRepository(ctx context.Context, args *GitRepositoryMakeArgs) (*GitRepositoryView, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrGitHostUnconfirmed
	}
	name := strings.TrimSpace(args.Name)
	if !gitRepositoryNameValid(name, self.settings) {
		return nil, ErrGitRepositoryName
	}
	memberId, err := self.member(gitHostActName)
	if err != nil {
		return nil, err
	}
	if self.network == nil {
		return nil, ErrComputeComponentUnavailable
	}
	if args.Team {
		// before anything is written, and while no other repository waits for the person's answer
		if err := self.network.confirmShown(ctx, name); err != nil {
			return nil, err
		}
	}
	self.makeLock.Lock()
	defer self.makeLock.Unlock()
	// without the newest state a repository made elsewhere a moment ago looks like one that is gone
	if err := self.network.refresh(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGitRepositoryNetwork, err)
	}
	choice, err := self.network.private(ctx, args.Team)
	if err != nil {
		return nil, err
	}
	row, resumed, err := self.reserveRepository(ctx, memberId, name, args)
	if err != nil {
		if errors.Is(err, ErrGitRepositoryTaken) || errors.Is(err, ErrGitRepositoryElsewhere) {
			return self.namedView(row, nil), err
		}
		return nil, err
	}
	standing, err := self.network.standing(row.RepoId)
	if err != nil {
		return nil, err
	}
	create := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: row.Name, Private: choice == gitRepositoryMarked, unshown: choice == gitRepositoryNoted, Confirmed: true}
	if standing == gitRepositoryAbsent {
		create.proposedRepoId = &row.RepoId
	} else {
		create.ResumeRepoId = &row.RepoId
	}
	if err := self.network.create(ctx, create); IsGkmStatus(err, http.StatusForbidden) {
		// the key service went on refusing this device its right: the same name wouldn't finish it here
		return nil, fmt.Errorf("%w: %w", ErrGitHostDevice, err)
	} else if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGitRepositoryUnfinished, err)
	}
	row.MadeMs = self.clock.Now().UnixMilli()
	if err := self.changeNames(ctx, func(names *gitRepositoryNames) error {
		at := slices.IndexFunc(names.Repositories, func(held *gitRepositoryName) bool { return held.RepoId == row.RepoId })
		if at < 0 {
			// the name went to another device meanwhile, so this repository is listed by its id
			return ErrGitRepositoryElsewhere
		}
		names.Repositories[at].MadeMs = row.MadeMs
		return nil
	}); errors.Is(err, ErrGitRepositoryElsewhere) {
		return nil, err
	} else if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGitRepositoryUnfinished, err)
	}
	made := self.namedView(row, &gitRepositoryOpen{shown: args.Team, write: true})
	made.Resumed = resumed
	return made, nil
}

// The repository with the name, or the one that answers the request of that key; nil for none. One that isn't finished
// yet is among them.
func (self *GitHostSetup) repositoryNamed(ctx context.Context, name string, request string) (*GitRepositoryView, error) {
	names, err := self.repositoryNames(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range names.Repositories {
		if request == "" && gitRepositoryKey(row.Name) != gitRepositoryKey(name) || request != "" && row.Request != request {
			continue
		}
		standing, err := self.network.standing(row.RepoId)
		if err != nil {
			return nil, err
		}
		if standing != gitRepositoryDeleted {
			return self.namedView(row, nil), nil
		}
	}
	return nil, nil
}

// Takes name for this device's next repository, or its own that is unfinished: the row to go on with, and whether it was
// begun before. With ErrGitRepositoryTaken and ErrGitRepositoryElsewhere it's the row that has the name.
func (self *GitHostSetup) reserveRepository(ctx context.Context, memberId Id, name string, args *GitRepositoryMakeArgs) (*gitRepositoryName, bool, error) {
	me, err := self.sealer.host.self()
	if err != nil {
		return nil, false, err
	}
	var reserved *gitRepositoryName
	resumed := false
	err = self.changeNames(ctx, func(names *gitRepositoryNames) error {
		now := self.clock.Now()
		reserved, resumed = nil, false
		kept := []*gitRepositoryName{}
		for _, row := range names.Repositories {
			standing, err := self.network.standing(row.RepoId)
			if err != nil {
				return err
			}
			if standing == gitRepositoryDeleted || standing == gitRepositoryAbsent && row.MadeMs != 0 {
				// the state is the newest, so it's gone, and its name with it
				continue
			}
			again := row.SidecarId == me.SidecarId && gitRepositoryKey(row.Name) == gitRepositoryKey(name)
			if standing == gitRepositoryAbsent && !again && row.AskedMs+self.settings.RepositoryGiveUpWindow.Milliseconds() < now.UnixMilli() {
				// given up. Should its creation still arrive, the repository is listed by its id
				continue
			}
			kept = append(kept, row)
		}
		names.Repositories = kept
		if row := names.named(name); row != nil {
			if row.MadeMs != 0 {
				reserved = row
				return ErrGitRepositoryTaken
			}
			if row.SidecarId == me.SidecarId {
				// asked for again now, so no other device takes the name while this one goes on
				row.AskedMs, row.Git, row.Request = now.UnixMilli(), args.Git, args.request
				if args.request != "" {
					// a card said the name, and what it said is made, to the letter
					row.Name = name
				}
				reserved, resumed = row, true
				return nil
			}
			began, err := self.sealer.host.consented(row.SidecarId, memberId)
			if err != nil {
				return err
			}
			if began && now.UnixMilli() < row.AskedMs+self.settings.RepositoryMakeWindow.Milliseconds() {
				reserved = row
				return ErrGitRepositoryElsewhere
			}
			names.Repositories = slices.DeleteFunc(names.Repositories, func(held *gitRepositoryName) bool { return held == row })
		}
		if self.settings.RepositoryCount <= len(names.Repositories) {
			return ErrGitHostMaxCount
		}
		reserved = &gitRepositoryName{Name: name, RepoId: NewEvsRepoId(), SidecarId: me.SidecarId, AskedMs: now.UnixMilli(), Git: args.Git, Request: args.request}
		names.Repositories = append(names.Repositories, reserved)
		return nil
	})
	return reserved, resumed, err
}

// Changes the names, decided again where another device's change came first.
func (self *GitHostSetup) changeNames(ctx context.Context, change func(names *gitRepositoryNames) error) error {
	return self.changeFile(ctx, gitHostActName, gitRepositoryNamesFileName, self.readNames, func(memberId Id, content []byte) (any, error) {
		names, err := parseGitRepositoryNames(content, self.settings)
		if err != nil {
			return nil, err
		}
		if err := change(names); err != nil {
			return nil, err
		}
		if encoded, err := json.Marshal(names); err != nil {
			return nil, err
		} else if self.settings.RepositoryNamesByteCount < len(encoded) {
			return nil, ErrGitHostMaxCount
		}
		return names, nil
	})
}

// The names' file and its version. Whoever wrote it, since a name opens nothing.
func (self *GitHostSetup) readNames(ctx context.Context, repoId Id, memberId Id, path string) ([]byte, uint64, error) {
	file, err := self.repos.readFile(ctx, repoId, path, self.settings.RepositoryNamesByteCount)
	if errors.Is(err, errDeviceSealFormat) {
		return nil, 0, ErrGitHostAccessInvalid
	}
	if file == nil || err != nil {
		return nil, 0, err
	}
	return file.Content, file.Version, nil
}

// The person's own names of their repositories, by repo id: git ones, and those that turned out to hold files.
func (self *GitHostSetup) RepositoryNames(ctx context.Context) (map[Id]string, error) {
	names, err := self.repositoryNames(ctx)
	if err != nil {
		return nil, err
	}
	byId := map[Id]string{}
	for _, row := range names.Repositories {
		byId[row.RepoId] = row.Name
	}
	return byId, nil
}

// The repositories that the person made for Git, whether or not something is in them.
func (self *GitHostSetup) RepositoriesForGit(ctx context.Context) (map[Id]bool, error) {
	names, err := self.repositoryNames(ctx)
	if err != nil {
		return nil, err
	}
	repoIds := map[Id]bool{}
	for _, row := range names.Repositories {
		if row.Git {
			repoIds[row.RepoId] = true
		}
	}
	return repoIds, nil
}

// The person's names, none where they gave none.
func (self *GitHostSetup) repositoryNames(ctx context.Context) (*gitRepositoryNames, error) {
	memberId, err := self.member(gitHostActShow)
	if err != nil {
		return nil, err
	}
	mainRepoId, err := self.main(ctx, memberId)
	if err != nil {
		return nil, err
	}
	var content []byte
	if mainRepoId != (Id{}) {
		if content, _, err = self.readNames(ctx, mainRepoId, memberId, gitRepositoryNamesFileName); err != nil {
			return nil, err
		}
	}
	return parseGitRepositoryNames(content, self.settings)
}

// The person's repositories by name, and the others this device opens.
func (self *GitHostSetup) Repositories(ctx context.Context) (*GitRepositoriesView, error) {
	if _, err := self.member(gitHostActShow); err != nil {
		return nil, err
	}
	if self.network == nil {
		return nil, ErrComputeComponentUnavailable
	}
	names, err := self.repositoryNames(ctx)
	if err != nil {
		return nil, err
	}
	opens, err := self.network.open()
	if err != nil {
		return nil, err
	}
	byId := map[Id]*gitRepositoryOpen{}
	for _, open := range opens {
		byId[open.repoId] = open
	}
	views := []*GitRepositoryView{}
	for _, row := range names.Repositories {
		standing, err := self.network.standing(row.RepoId)
		if err != nil {
			return nil, err
		}
		open := byId[row.RepoId]
		delete(byId, row.RepoId)
		// one that was made and isn't in this device's state is gone, or comes with the next entries
		if standing == gitRepositoryLive || standing == gitRepositoryAbsent && row.MadeMs == 0 {
			views = append(views, self.namedView(row, open))
		}
	}
	for _, open := range byId {
		views = append(views, self.view(open.repoId, open.title, open))
	}
	slices.SortFunc(views, func(a *GitRepositoryView, b *GitRepositoryView) int {
		if (a.Name == "") != (b.Name == "") {
			return cmp.Compare(len(b.Name), len(a.Name))
		}
		return cmp.Or(strings.Compare(gitRepositoryKey(a.Name), gitRepositoryKey(b.Name)), a.RepoId.Cmp(b.RepoId))
	})
	_, makeErr := self.member(gitHostActName)
	return &GitRepositoriesView{CanMake: makeErr == nil, HasTeam: self.network.hasTeam(), Repositories: views}, nil
}

// A repository the person named, open nil where this device doesn't open it.
func (self *GitHostSetup) namedView(row *gitRepositoryName, open *gitRepositoryOpen) *GitRepositoryView {
	view := self.view(row.RepoId, row.Name, open)
	view.Own, view.Git, view.MadeMs, view.Unfinished = true, row.Git, row.MadeMs, row.MadeMs == 0
	if me, err := self.sealer.host.self(); view.Unfinished && err == nil && me.SidecarId != row.SidecarId {
		view.Device = cmp.Or(self.names()[row.SidecarId], row.SidecarId.String())
	}
	return view
}

// What a list shows of a repository, with the Team and the access when it is a Team's.
func (self *GitHostSetup) view(repoId Id, name string, open *gitRepositoryOpen) *GitRepositoryView {
	view := &GitRepositoryView{RepoId: repoId, Name: name, Address: self.network.address(repoId), Folder: gitRepositoryFolder(name)}
	if open != nil {
		view.Team, view.Access = open.shown, "read"
		if open.write {
			view.Access = "write"
		}
	}
	return view
}

// A Sidecar's own network as the names use it.
type gitRepositorySidecarNetwork struct {
	sidecar *Sidecar
}

// See gitRepositoryNetwork.
func (self *gitRepositorySidecarNetwork) refresh(ctx context.Context) error {
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	if !ok {
		return ErrSidecarActNoAuthority
	}
	return authority.client.CatchUp(ctx)
}

// See gitRepositoryNetwork.
func (self *gitRepositorySidecarNetwork) standing(repoId Id) (gitRepositoryStanding, error) {
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return gitRepositoryAbsent, err
	}
	switch row := state.Repo(repoId); {
	case row == nil:
		return gitRepositoryAbsent, nil
	case !aclRepoRowStands(row):
		return gitRepositoryDeleted, nil
	}
	return gitRepositoryLive, nil
}

// See gitRepositoryNetwork. A device tells a team by its directory, else by api's tier. While members' requests are off it
// readies no directory: a repository that the team isn't shown is noted, also where api doesn't answer, and one that it is
// shown is refused in a team. While they are on, nothing is made without either answer.
func (self *gitRepositorySidecarNetwork) private(ctx context.Context, team bool) (gitRepositoryChoice, error) {
	choice := gitRepositoryMarked
	if team {
		choice = gitRepositoryShown
	}
	if self.directory() {
		return choice, nil
	}
	requests := self.sidecar.settings.Directory.AccessRequests
	isTeam, err := self.sidecar.teamTier(ctx)
	switch {
	case err == nil && !isTeam:
		if team {
			return gitRepositoryShown, ErrGitRepositoryNoTeam
		}
		return gitRepositoryShown, nil
	case !team && !requests:
		return gitRepositoryNoted, nil
	case err != nil:
		return gitRepositoryShown, fmt.Errorf("%w: %w", ErrGitRepositoryNetwork, err)
	case !requests:
		// nothing files a first directory for it, so the choice would be lost
		return gitRepositoryShown, ErrDirectoryPrivateNeedsDirectory
	}
	// either choice is kept by the directory's entry alone, so it stands before the repository does; a repository that is
	// resumed isn't asked for it on its own
	return choice, self.sidecar.readyPrivateRepo(ctx, self.sidecar.EvsClient(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, Private: true})
}

// Whether the team's directory stands.
func (self *gitRepositorySidecarNetwork) directory() bool {
	directory, err := self.sidecar.DirectoryClient()
	if err != nil {
		return false
	}
	_, ok := directory.DirectoryId()
	return ok
}

// See gitRepositoryNetwork: api's last word on the tier, where no directory stands and members may ask for access.
func (self *gitRepositorySidecarNetwork) hasTeam() bool {
	return self.directory() || self.sidecar.offersTeamProjects()
}

// See gitRepositoryNetwork.
func (self *gitRepositorySidecarNetwork) confirmShown(ctx context.Context, name string) error {
	return self.sidecar.confirmNewRepoShown(ctx, name)
}

// See gitRepositoryNetwork.
func (self *gitRepositorySidecarNetwork) create(ctx context.Context, args *EvsCreateRepoArgs) error {
	client := self.sidecar.EvsClient()
	if client == nil {
		return ErrGitNotConnected
	}
	create := func(ctx context.Context) error {
		_, err := client.CreateRepo(ctx, args)
		return err
	}
	if !args.unshown {
		return create(ctx)
	}
	repoId := cmp.Or(args.proposedRepoId, args.ResumeRepoId)
	if repoId == nil {
		return fmt.Errorf("%w: a note names its repository", errInvalidSettings)
	}
	vault, err := self.sidecar.unshownRepoVault()
	if err != nil {
		return err
	}
	return createUnshownRepo(ctx, vault, *repoId, self.sidecar.repoGoneForGood, create)
}

// See gitRepositoryNetwork.
func (self *gitRepositorySidecarNetwork) open() ([]*gitRepositoryOpen, error) {
	state, err := self.sidecar.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	network := &harnessSidecarNetwork{sidecar: self.sidecar}
	now := self.sidecar.clock.Now()
	allows := func(repoId Id, action protocol.AclAction) bool {
		check, installed := network.Allow(action, AclResource{Kind: AclResourceRepo, RepoId: repoId}, now)
		return installed && check.Allowed
	}
	kinds := map[Id]protocol.RepoKind{}
	for _, repoId := range network.RepoIds() {
		row := state.Repo(repoId)
		if row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && row.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE && aclRepoRowStands(row) &&
			allows(repoId, protocol.AclAction_ACL_ACTION_READ) {
			kinds[repoId] = row.GetKind()
		}
	}
	remotes := network.EvsRepoRemotes(kinds)
	items := map[Id]*protocol.Announcement{}
	if directory, err := self.sidecar.DirectoryClient(); err == nil {
		// no directory, no titles
		shown, _ := directory.List(&DirectoryFilter{Kind: DirectoryAnnouncementKindRepo})
		for _, item := range shown {
			items[recordIdOf(item.Announcement.GetWhere().GetRepoId())] = item.Announcement
		}
	}
	opens := []*gitRepositoryOpen{}
	for repoId := range kinds {
		if remotes[repoId].RefMode == "file" {
			continue
		}
		open := &gitRepositoryOpen{repoId: repoId, write: allows(repoId, protocol.AclAction_ACL_ACTION_WRITE)}
		if item := items[repoId]; item != nil {
			open.title, open.shown = item.GetWhat().GetTitle(), true
		}
		opens = append(opens, open)
	}
	return opens, nil
}

// See gitRepositoryNetwork.
func (self *gitRepositorySidecarNetwork) address(repoId Id) string {
	return self.sidecar.EvsRepoRemotes(nil, map[Id]protocol.RepoKind{repoId: protocol.RepoKind_REPO_KIND_GENERAL})[repoId].Url
}

// Makes a repository named name for the person whose own shell asks.
func (self *Sidecar) makeGitRepository(ctx context.Context, name string) (*GitRepositoryView, error) {
	setup, err := self.GitHostSetup()
	if err != nil {
		return nil, err
	}
	return setup.MakeRepository(ctx, &GitRepositoryMakeArgs{Confirmed: true, Name: name})
}
