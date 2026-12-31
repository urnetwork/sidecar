//go:build !ios_extension && !sidecar_http

// The skills beside the release's own (DESIGN-COMPUTE §60), for every surface that finds and opens one: skill_find in the
// Harness (harness_tool_skill_find.go) and over MCP, and ur skillhub through the daemon (skill_library_daemon.go).
//
//	own       the person's, in the repository of theirs that they named skills, each a folder of own/. What an agent
//	          writes there waits for the person, since it tells their agents what to do. A file is judged by who wrote
//	          its version, as every file an agent reads is (GitFetchTrustOf): one that a tainted run or another's device
//	          wrote is found by its name alone, and taints the run that opens it
//	library   SkillHub's, a signed file on this device (package skillpack), which only the host opens. No search or
//	          opening is ever sent or counted anywhere
//	the host  package skillhub, which this package can't import. What starts the Sidecar gives it (SetHost)
//	switch    a run may use the library or not. The person turns it on or off while it runs, a run that another launched
//	          goes by the one at the top, and one that goes on with an earlier run by that one. A run that nobody set goes
//	          by this device's own setting
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	skillsComponentName = "skills"
	// The person's name for the repository of their skills, and the folder of it that holds them.
	SkillsRepositoryName = "skills"
	skillsOwnFolder      = "own"
	// Where a copy came from, beside its SKILL.md.
	skillsSourceName = "source.json"
	// This device's setting, in its local store.
	skillsSettingName = "library"
)

// Whose a skill is.
const (
	SkillOriginRelease = "urnetwork"
	SkillOriginOwn     = "own"
	SkillOriginLibrary = "library"
)

var (
	// This device has no host for skills.
	ErrSkillsUnavailable = errors.New("this device has no skills to search")
	// No skill of that name, or none that this session may open.
	ErrSkillAbsent = errors.New("there is no skill with this name")
	// The skill has no such file.
	ErrSkillFileAbsent = errors.New("the skill has no such file")
	// Already among the person's own.
	ErrSkillOwned = errors.New("you already have a skill with this name")
	// An agent asked for what only its person does.
	ErrSkillsPersonOnly = errors.New("only you can change your skills or turn the library on: use a terminal of your own, or the app")
)

// One skill as a search answers it.
type SkillFound struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Origin      string `json:"origin"`
	// The library's: where its author publishes it, and its licence.
	Repository string `json:"repository,omitempty"`
	License    string `json:"license,omitempty"`
	// One of the person's own that a run wrote which had read untrusted text, or that another's device wrote. It is
	// without its description, and opening it taints a run.
	Untrusted bool `json:"untrusted,omitempty"`
}

// One file of a skill, opened.
type SkillContent struct {
	SkillFound
	// The file's path within the skill, SKILL.md for its own text.
	File    string `json:"file"`
	Content []byte `json:"content"`
	// The skill's other files.
	Files []string `json:"files,omitempty"`
	// Of the library's skill as a whole.
	Digest string `json:"digest,omitempty"`
}

// A skill of the person's or the release's, as the host ranks it among the library's.
type SkillEntry struct {
	Name        string
	Description string
	Origin      string
	Text        string
	Untrusted   bool
}

// What this device has of the library.
type SkillLibraryStatus struct {
	// 0 where it isn't here.
	Counter    uint64 `json:"counter,omitempty"`
	MadeMillis int64  `json:"made_ms,omitempty"`
	SkillCount int    `json:"skill_count,omitempty"`
	ByteCount  int64  `json:"byte_count,omitempty"`
	// When this device last looked for a newer one, 0 for never.
	CheckedMillis int64 `json:"checked_ms,omitempty"`
	// Why the last look failed, for the person.
	Problem string `json:"problem,omitempty"`
	// Somebody on this device wanted it: it is here or on its way. Else nothing is downloaded.
	Kept bool `json:"kept,omitempty"`
	// It waits for a connection that costs nothing by the byte.
	Waits bool `json:"waits,omitempty"`
}

// What the person sees of their skills on this device.
type SkillsView struct {
	// The session's switch, nil where none was asked for and for a session that this device doesn't hold.
	On *bool `json:"on,omitempty"`
	// What new sessions start with.
	DefaultOn bool `json:"default_on"`
	// Nil for a device that keeps no library.
	Library *SkillLibraryStatus `json:"library,omitempty"`
	// The names of the person's own skills, sorted.
	Own []string `json:"own"`
	// Why they can't be read now, for the person. The rest is said all the same.
	OwnProblem string `json:"own_problem,omitempty"`
}

// The library on this device and the search over it and own skills.
type SkillsHost interface {
	// The skills that fit what is needed best, at most count: own ones and, with library, the library's, ranked together.
	// An own skill stands in the place of the library's of its name.
	Find(ctx context.Context, needed string, count int, own []*SkillEntry, library bool) ([]*SkillFound, error)
	// A file of one of the library's skills, whole and checked.
	Open(ctx context.Context, name string, file string) (*SkillContent, error)
	Status(ctx context.Context) (*SkillLibraryStatus, error)
	// Looks for a newer library now.
	Update(ctx context.Context) error
	// Lets the library come and stay, or takes it off this device.
	SetKept(ctx context.Context, kept bool) error
}

// What the skills need of a network: a Sidecar's (skillsSidecar), or a test's.
type skillsNetwork interface {
	// The repository that the person named skills, zero for none, and one made for them on their act.
	repository(ctx context.Context) (Id, error)
	makeRepository(ctx context.Context) (Id, error)
	repo(repoId Id) (harnessEvsRepo, error)
	// Whether an agent may take a version as its person's own word.
	trusts(ctx context.Context, info *EvsFileInfo) bool
	runs() (*RunStore, error)
	store() (SidecarStore, error)
	// Where a host finds our api, and the transport that requests go through.
	api() (apiUrl string, transport http.RoundTripper, err error)
}

// The skills of one network on this device.
type Skills struct {
	network  skillsNetwork
	settings *SkillSettings
	support  *SupportSettings
	clock    Clock

	stateLock sync.Mutex
	host      SkillsHost
	// The person's skills as they were last read, and when.
	ownTexts []*SkillEntry
	ownRepo  Id
	readTime time.Time
}

// Registers the skills component, with the default settings where the Sidecar has none.
func init() {
	registerComputeComponent(skillsComponentName, newSidecarSkills, nil)
}

// The component's constructor.
func newSidecarSkills(sidecar *Sidecar) (*Skills, error) {
	settings := sidecar.settings.Skill
	if settings == nil {
		settings = DefaultSkillSettings()
	}
	return &Skills{network: &skillsSidecar{sidecar: sidecar}, settings: settings, support: sidecar.settings.Support, clock: sidecar.clock}, nil
}

// ErrComputeComponentUnavailable before the Sidecar started and after it closed.
func (self *Sidecar) Skills() (*Skills, error) {
	return sidecarComputeComponent[Skills](self, skillsComponentName)
}

// Where the host finds our api: its base url, and the transport that every request of this Sidecar's goes through. No
// request of a host's carries a token of the network, or anything of who asks.
func (self *Skills) Api() (apiUrl string, transport http.RoundTripper, err error) {
	return self.network.api()
}

// Gives the library on this device and the search over skills; nil takes them away. Takes stateLock.
func (self *Skills) SetHost(host SkillsHost) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.host = host
}

// The host that SetHost gave, or ErrSkillsUnavailable. Takes stateLock.
func (self *Skills) Host() (SkillsHost, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.host == nil {
		return nil, ErrSkillsUnavailable
	}
	return self.host, nil
}

// The skills that fit what is needed best, for a run, or for the person with the zero id.
func (self *Skills) Find(ctx context.Context, runId Id, needed string, count int) ([]*SkillFound, error) {
	host, err := self.Host()
	if err != nil {
		return nil, err
	}
	library, err := self.LibraryOn(runId)
	if err != nil {
		return nil, err
	}
	own, err := self.own(ctx)
	if err != nil {
		return nil, err
	}
	texts, err := self.releaseTexts()
	if err != nil {
		return nil, err
	}
	found, err := host.Find(ctx, needed, count, append(texts, own...), library)
	if err != nil {
		return nil, err
	}
	for _, skill := range found {
		if skill.Origin == SkillOriginOwn && slices.ContainsFunc(own, func(text *SkillEntry) bool { return text.Name == skill.Name && text.Untrusted }) {
			skill.Untrusted, skill.Description = true, ""
		}
	}
	return found, nil
}

// Opens a file of a skill by the skill's name, "" for its SKILL.md: the release's, else the person's own, else the
// library's where the run may use it. A caller that is a run takes the taint of an untrusted one before its text.
func (self *Skills) Open(ctx context.Context, runId Id, name string, file string) (*SkillContent, error) {
	return self.open(ctx, name, file, func() (bool, error) { return self.LibraryOn(runId) })
}

// Whether the library can be searched now: false for one that nobody wanted yet, or that is on its way.
func (self *Skills) libraryIsHere(ctx context.Context) (bool, error) {
	host, err := self.Host()
	if err != nil {
		return false, err
	}
	status, err := host.Status(ctx)
	if err != nil {
		return false, err
	}
	// a device that keeps none has nothing to wait for
	return status == nil || status.Counter != 0, nil
}

// A person's own look into the library, whatever the switches of their sessions say: its skills alone.
func (self *Skills) FindInLibrary(ctx context.Context, needed string, count int) ([]*SkillFound, error) {
	host, err := self.Host()
	if err != nil {
		return nil, err
	}
	return host.Find(ctx, needed, count, nil, true)
}

// See FindInLibrary. The person's own skill and ours come before the library's of the same name, as in a session.
func (self *Skills) OpenForPerson(ctx context.Context, name string, file string) (*SkillContent, error) {
	return self.open(ctx, name, file, func() (bool, error) { return true, nil })
}

// A file of a skill, SKILL.md for "": a release or own skill first, else the library's, where libraryOn says so.
func (self *Skills) open(ctx context.Context, name string, file string, libraryOn func() (bool, error)) (*SkillContent, error) {
	if file == "" {
		file = skillFileName
	}
	texts, err := self.releaseTexts()
	if err != nil {
		return nil, err
	}
	own, err := self.own(ctx)
	if err != nil {
		return nil, err
	}
	for _, text := range append(texts, own...) {
		if text.Name != name {
			continue
		}
		opened := &SkillContent{SkillFound: SkillFound{Name: text.Name, Description: text.Description, Origin: text.Origin, Untrusted: text.Untrusted}, File: file, Content: []byte(text.Text)}
		if text.Origin == SkillOriginOwn {
			if err := self.openOwn(ctx, opened); err != nil {
				return nil, err
			}
			if guard := evsContentGuardOf(ctx); guard != nil && opened.Untrusted {
				// an agent's shell asks through the daemon
				if err := guard.taintContent(ctx); err != nil {
					return nil, err
				}
			}
			return opened, nil
		}
		if file != skillFileName {
			return nil, ErrSkillFileAbsent
		}
		return opened, nil
	}
	library, err := libraryOn()
	if err != nil {
		return nil, err
	}
	if !library {
		return nil, ErrSkillAbsent
	}
	host, err := self.Host()
	if err != nil {
		return nil, err
	}
	return host.Open(ctx, name, file)
}

// The release's skills as a search takes them.
func (self *Skills) releaseTexts() ([]*SkillEntry, error) {
	texts := []*SkillEntry{}
	for _, skill := range SkillSet(&SidecarSettings{Skill: self.settings, Support: self.support}) {
		description, err := skill.Description()
		if err != nil {
			return nil, err
		}
		body, err := SkillRead([]*SidecarSkill{skill}, skill.Name, SkillProfileInstalled)
		if err != nil {
			return nil, err
		}
		texts = append(texts, &SkillEntry{Name: skill.Name, Description: description, Origin: SkillOriginRelease, Text: body})
	}
	return texts, nil
}

// The names this device's person knows repositories by: those of the network's config, and over them the person's own.
func (self *Sidecar) PersonRepoNames(ctx context.Context) (map[Id]string, error) {
	names, _ := self.StandingRepoNames()
	if names == nil {
		names = map[Id]string{}
	}
	setup, err := self.GitHostSetup()
	if err != nil {
		return names, nil
	}
	own, err := setup.RepositoryNames(withoutEvsContentGuard(ctx))
	if errors.Is(err, ErrGitHostDevice) || errors.Is(err, ErrSidecarNoIdentity) {
		// a device that isn't one of the person's own, an enclave's among them, reads no list of theirs
		return names, nil
	}
	if err != nil {
		return nil, err
	}
	for repoId, name := range own {
		names[repoId] = name
	}
	return names, nil
}

// The person's skills, read again once they are older than the settings' OwnReadInterval.
func (self *Skills) own(ctx context.Context) ([]*SkillEntry, error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	texts, readTime := self.ownTexts, self.readTime
	self.stateLock.Unlock()
	if !readTime.IsZero() && now.Sub(readTime) < self.settings.OwnReadInterval {
		return texts, nil
	}
	// for every caller to come, so it taints none: each file's own judgement does, as it is opened
	ctx = withoutEvsContentGuard(ctx)
	repoId, err := self.network.repository(ctx)
	if err != nil {
		return nil, err
	}
	texts = nil
	if repoId != (Id{}) {
		if texts, err = self.readOwn(ctx, repoId); err != nil {
			return nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ownTexts, self.ownRepo, self.readTime = texts, repoId, now
	return texts, nil
}

// The skills in the repository's own folder, at most OwnCount: each folder with a SKILL.md. One whose SKILL.md isn't
// its person's word is Untrusted.
func (self *Skills) readOwn(ctx context.Context, repoId Id) ([]*SkillEntry, error) {
	repo, err := self.network.repo(repoId)
	if err != nil {
		return nil, err
	}
	listing, err := repo.List(ctx, &EvsReadArgs{Path: skillsOwnFolder, NoWait: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	texts := []*SkillEntry{}
	for _, entry := range listing.Entries {
		if entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY || self.settings.OwnCount <= len(texts) {
			continue
		}
		name := string(entry.Name)
		content, trusted, err := self.readOwnFile(ctx, repo, name, skillFileName)
		if errors.Is(err, ErrSkillFileAbsent) {
			// a folder that is no skill, or not one yet
			continue
		}
		if err != nil {
			return nil, err
		}
		texts = append(texts, &SkillEntry{Name: name, Description: skillDescriptionOf(string(content)), Origin: SkillOriginOwn, Text: string(content), Untrusted: !trusted})
	}
	return texts, nil
}

// One file of an own skill, and whether an agent may take it as its person's word. ErrSkillFileAbsent where it isn't
// there.
func (self *Skills) readOwnFile(ctx context.Context, repo harnessEvsRepo, name string, file string) (content []byte, trusted bool, err error) {
	out := &bytes.Buffer{}
	args := &EvsReadArgs{Path: path.Join(skillsOwnFolder, name, file), NoWait: true, Provenance: true, MaxByteCount: self.settings.OwnFileByteCount}
	info, err := harnessQueuedReads{harnessEvsRepo: repo}.ReadHead(ctx, args, out)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, false, ErrSkillFileAbsent
	}
	if err != nil {
		return nil, false, err
	}
	trusted = info.Queued == nil && !info.ContainerRead && self.network.trusts(ctx, info)
	return out.Bytes(), trusted, nil
}

// Reads the file that opened asks for, and lists the skill's others.
func (self *Skills) openOwn(ctx context.Context, opened *SkillContent) error {
	ctx = withoutEvsContentGuard(ctx)
	self.stateLock.Lock()
	repoId := self.ownRepo
	self.stateLock.Unlock()
	repo, err := self.network.repo(repoId)
	if err != nil {
		return err
	}
	if opened.Files, err = self.ownFiles(ctx, repo, path.Join(skillsOwnFolder, opened.Name), ""); err != nil {
		return err
	}
	if opened.File == skillFileName {
		opened.Files = slices.DeleteFunc(opened.Files, func(name string) bool { return name == skillFileName })
		return nil
	}
	if !slices.Contains(opened.Files, opened.File) {
		return ErrSkillFileAbsent
	}
	content, trusted, err := self.readOwnFile(ctx, repo, opened.Name, opened.File)
	opened.Content, opened.Untrusted = content, opened.Untrusted || !trusted
	return err
}

// The files below a skill's folder, by their paths within it.
func (self *Skills) ownFiles(ctx context.Context, repo harnessEvsRepo, folder string, inner string) ([]string, error) {
	listing, err := repo.List(ctx, &EvsReadArgs{Path: path.Join(folder, inner), NoWait: true})
	if err != nil {
		return nil, err
	}
	files := []string{}
	for _, entry := range listing.Entries {
		name := path.Join(inner, string(entry.Name))
		if entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			files = append(files, name)
			continue
		}
		below, err := self.ownFiles(ctx, repo, folder, name)
		if err != nil {
			return nil, err
		}
		if files = append(files, below...); self.settings.OwnFileCount < len(files) {
			return files[:self.settings.OwnFileCount], nil
		}
	}
	return files, nil
}

// The description in a SKILL.md's front matter as its first line has it, "" for none.
func skillDescriptionOf(text string) string {
	front, found := strings.CutPrefix(strings.ReplaceAll(text, "\r\n", "\n"), "---\n")
	if !found {
		return ""
	}
	front, _, _ = strings.Cut(front, "\n---")
	for _, line := range strings.Split(front, "\n") {
		if description, ok := strings.CutPrefix(line, "description:"); ok {
			return strings.Trim(strings.TrimSpace(description), `"'`)
		}
	}
	return ""
}

// Whether a path is of one of the person's own skills, so that an agent's write to it waits for the person as one to any
// file that tells agents what to do. A device that can't tell which repository holds the skills takes own/ of every one.
func (self *Sidecar) skillsOwnPath(ctx context.Context, repoId Id, name string) bool {
	if !strings.HasPrefix(name, skillsOwnFolder+"/") {
		return false
	}
	skills, err := self.Skills()
	if err != nil {
		return true
	}
	held, err := skills.network.repository(ctx)
	return err != nil || held == repoId
}

// What a copy keeps of where it came from.
type skillSource struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
	License    string `json:"license"`
	Digest     string `json:"digest"`
}

// Copies a skill of the library to the person's own, on their act: from then on it is theirs, and a newer library leaves
// it alone. The first one makes the repository.
func (self *Skills) Get(ctx context.Context, name string) (*SkillFound, error) {
	host, err := self.Host()
	if err != nil {
		return nil, err
	}
	own, err := self.own(ctx)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(own, func(text *SkillEntry) bool { return text.Name == name }) {
		return nil, ErrSkillOwned
	}
	opened, err := host.Open(ctx, name, skillFileName)
	if err != nil {
		return nil, err
	}
	source, err := json.MarshalIndent(&skillSource{Name: opened.Name, Repository: opened.Repository, License: opened.License, Digest: opened.Digest}, "", " ")
	if err != nil {
		return nil, err
	}
	nameContents := map[string][]byte{skillsSourceName: source}
	for _, file := range opened.Files {
		one, err := host.Open(ctx, name, file)
		if errors.Is(err, ErrSkillFileAbsent) {
			// a phone's library has the texts alone
			continue
		}
		if err != nil {
			return nil, err
		}
		nameContents[file] = one.Content
	}
	// last, since a folder without it is no skill yet: one that was cut short is written again
	nameContents[skillFileName] = opened.Content
	if err := self.writeOwn(ctx, name, nameContents); err != nil {
		return nil, err
	}
	found := opened.SkillFound
	found.Origin = SkillOriginOwn
	return &found, nil
}

// Saves a skill's files in the skills repository, which it makes where there is none, SKILL.md last, in writes of at
// most OwnWriteCount.
func (self *Skills) writeOwn(ctx context.Context, name string, nameContents map[string][]byte) error {
	repoId, err := self.network.repository(ctx)
	if err != nil {
		return err
	}
	if repoId == (Id{}) {
		if repoId, err = self.network.makeRepository(ctx); err != nil {
			return err
		}
	}
	repo, err := self.network.repo(repoId)
	if err != nil {
		return err
	}
	files := []string{}
	for file := range nameContents {
		if file != skillFileName {
			files = append(files, file)
		}
	}
	slices.Sort(files)
	files = append(files, skillFileName)
	for chunk := range slices.Chunk(files, max(1, self.settings.OwnWriteCount)) {
		writes := []*EvsPathWrite{}
		for _, file := range chunk {
			writes = append(writes, &EvsPathWrite{Path: path.Join(skillsOwnFolder, name, file), Content: bytes.NewReader(nameContents[file]), Options: &EvsWriteOptions{}})
		}
		if _, err := repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: writes, saves: true}); err != nil {
			return fmt.Errorf("saving %s: %w", name, harnessEvsError(err))
		}
	}
	self.forget()
	return nil
}

// Takes a skill out of the person's own, on their act.
func (self *Skills) Remove(ctx context.Context, name string) error {
	self.forget()
	own, err := self.own(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(own, func(text *SkillEntry) bool { return text.Name == name }) {
		return ErrSkillAbsent
	}
	repoId, err := self.network.repository(ctx)
	if err != nil {
		return err
	}
	repo, err := self.network.repo(repoId)
	if err != nil {
		return err
	}
	files, err := self.ownFiles(ctx, repo, path.Join(skillsOwnFolder, name), "")
	if err != nil {
		return err
	}
	// its text first: without it the folder is no skill, whatever becomes of the rest
	slices.SortStableFunc(files, func(a string, b string) int {
		switch {
		case a == b:
			return 0
		case a == skillFileName:
			return -1
		case b == skillFileName:
			return 1
		}
		return 0
	})
	defer self.forget()
	for chunk := range slices.Chunk(files, max(1, self.settings.OwnWriteCount)) {
		writes := []*EvsPathWrite{}
		for _, file := range chunk {
			writes = append(writes, &EvsPathWrite{Path: path.Join(skillsOwnFolder, name, file), Remove: true})
		}
		if _, err := repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: writes, saves: true}); err != nil {
			return fmt.Errorf("removing %s: %w", name, harnessEvsError(err))
		}
	}
	return nil
}

// Has the next search read the person's skills again.
func (self *Skills) forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readTime = time.Time{}
}

// For a run, or for this device's new ones with the zero id.
func (self *Skills) View(ctx context.Context, runId Id) (*SkillsView, error) {
	view := &SkillsView{Own: []string{}}
	var err error
	if view.DefaultOn, err = self.LibraryOn(Id{}); err != nil {
		return nil, err
	}
	if runId != (Id{}) {
		runs, err := self.network.runs()
		if err != nil {
			return nil, err
		}
		_, err = runs.TopRun(runId)
		if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return nil, err
		}
		if err == nil {
			on, err := self.LibraryOn(runId)
			if err != nil {
				return nil, err
			}
			view.On = &on
		}
	}
	if host, err := self.Host(); err == nil {
		if view.Library, err = host.Status(ctx); err != nil {
			return nil, err
		}
	}
	own, err := self.own(ctx)
	if err != nil {
		view.OwnProblem = err.Error()
	}
	for _, text := range own {
		view.Own = append(view.Own, text.Name)
	}
	slices.Sort(view.Own)
	return view, nil
}

// Whether a run may use the library, or whether a new one may with the zero id.
func (self *Skills) LibraryOn(runId Id) (bool, error) {
	if runId != (Id{}) {
		runs, err := self.network.runs()
		if err != nil {
			return false, err
		}
		top, err := runs.TopRun(runId)
		if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return false, err
		}
		if err == nil && top.SkillLibrary != nil {
			return *top.SkillLibrary, nil
		}
	}
	setting := &skillsSetting{Library: self.settings.LibraryOn}
	store, err := self.network.store()
	if err == nil {
		_, err = aclPrefixReadStoreJson(store, skillsSettingName, setting)
	}
	return setting.Library, err
}

// This device's setting for new runs.
type skillsSetting struct {
	Library bool `json:"library"`
}

// Turns the library on or off for a run from its next call on, or for this device's new runs with the zero id. The caller
// has seen to it that the person asked, or an agent for less.
func (self *Skills) SetLibrary(ctx context.Context, runId Id, on bool) error {
	if err := self.saveLibrary(ctx, runId, on); err != nil || !on {
		return err
	}
	// who turns it on wants it here
	if host, err := self.Host(); err == nil {
		if err := host.SetKept(ctx, true); err != nil && !errors.Is(err, ErrSkillsUnavailable) {
			return err
		}
	}
	return nil
}

// Has the library come to this device, or takes it off. New sessions don't use one that the person took off.
func (self *Skills) SetKept(ctx context.Context, kept bool) error {
	host, err := self.Host()
	if err != nil {
		return err
	}
	if err := host.SetKept(ctx, kept); err != nil || kept {
		return err
	}
	return self.saveLibrary(ctx, Id{}, false)
}

// Keeps the library switch: in the top run of runId, or as this device's setting for new runs with the zero id.
func (self *Skills) saveLibrary(ctx context.Context, runId Id, on bool) error {
	if runId != (Id{}) {
		runs, err := self.network.runs()
		if err != nil {
			return err
		}
		top, err := runs.TopRun(runId)
		if err != nil {
			return err
		}
		return runs.update(ctx, top.RunId, func(run *RunFile) { run.SkillLibrary = &on })
	}
	encoded, err := json.Marshal(&skillsSetting{Library: on})
	if err != nil {
		return err
	}
	store, err := self.network.store()
	if err != nil {
		return err
	}
	return aclPrefixWriteStoreFile(store, skillsSettingName, encoded)
}

// A Sidecar's network for its skills.
type skillsSidecar struct {
	sidecar *Sidecar
}

// Our api's address and the Sidecar's transport to it, or ErrSkillsUnavailable where it has none.
func (self *skillsSidecar) api() (string, http.RoundTripper, error) {
	if self.sidecar.sidecarApi == nil {
		return "", nil, ErrSkillsUnavailable
	}
	return self.sidecar.settings.ApiUrl, self.sidecar.sidecarApi.Transport(), nil
}

// The general repository that is named for skills, the zero id for none.
func (self *skillsSidecar) repository(ctx context.Context) (Id, error) {
	names, err := self.sidecar.PersonRepoNames(ctx)
	if err != nil {
		return Id{}, err
	}
	found := Id{}
	network := &harnessSidecarNetwork{sidecar: self.sidecar}
	for repoId, name := range names {
		// of two with the name, every device takes the same
		if name == SkillsRepositoryName && network.RepoKind(repoId) == protocol.RepoKind_REPO_KIND_GENERAL && (found == Id{} || strings.Compare(repoId.String(), found.String()) < 0) {
			found = repoId
		}
	}
	return found, nil
}

// Makes the skills repository as one that the person confirmed.
func (self *skillsSidecar) makeRepository(ctx context.Context) (Id, error) {
	setup, err := self.sidecar.GitHostSetup()
	if err != nil {
		return Id{}, err
	}
	made, err := setup.MakeRepository(ctx, &GitRepositoryMakeArgs{Confirmed: true, Name: SkillsRepositoryName})
	if err != nil {
		return Id{}, err
	}
	return made.RepoId, nil
}

// The repository, opened as the harness opens one.
func (self *skillsSidecar) repo(repoId Id) (harnessEvsRepo, error) {
	return harnessEvsRepoOf(&harnessSidecarNetwork{sidecar: self.sidecar}, repoId)
}

// Whether the version's signer and provenance make it trusted; never where no judge of content is linked.
func (self *skillsSidecar) trusts(ctx context.Context, info *EvsFileInfo) bool {
	return evsContentTrust != nil && evsContentTrust(ctx, self.sidecar.EvsClient(), info.SignerSidecarId, info.Provenance)
}

// The Sidecar's runs, which keep each session's switch.
func (self *skillsSidecar) runs() (*RunStore, error) { return self.sidecar.Runs() }

// The component's own folder in the local store.
func (self *skillsSidecar) store() (SidecarStore, error) {
	return self.sidecar.LocalStore().Directory(skillsComponentName, skillsComponentName)
}
