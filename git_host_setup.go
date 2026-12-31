//go:build !ios_extension && !sidecar_http

// What a person set up for outside git hosts, on one device (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decisions
// 1146, 1147): their SSH keys, the repositories they allowed, the hosts they confirmed, and the name their commits carry.
// It is all in owner-bound secret repos of theirs, which no agent's tool reads or writes (harness_guard.go), and is
// changed by an act of the person alone (Confirmed), or by the effect of a git_repository_use they approved (Allow). In a
// browser their presence key confirms each act that opens something (git_host_presence.go).
//
//	a repo for each key   git-key.json (git_host_key_record.go)
//	one repo for the rest git-hosts.json marks it. Of two, as two devices starting at once may leave, every device takes
//	                      the one with the lower id; what the other holds is asked again
//	  git-repositories/   a file for each allowed repository, named by its name's SHA-256
//	  git-host-keys/      a file for each confirmed host, named the same way
//	  git-person.json     the name and email
//	  ur-repositories.json  the names of their repositories in URnetwork (git_repositories.go)
//
// Whose word counts. evs proves to each reader which device wrote a file. A row counts while its writer is one of the
// person's own devices and no enclave: what a device they removed since had allowed is asked again. A repository's row
// whose key is gone doesn't count either. A key stays in use when the device that made it is removed, and the page says
// which devices had it, since only the host can end that.
//
// The keys themselves are git_host_setup_key.go's. No part of one reaches an error, a log or an event.
// Barriers: git_host_setup.write.before and .after around each conditional write, keyed by the repo's id. Safe for
// concurrent use: writeLock makes one change at a time on this device, held across its I/O; stateLock guards the rest,
// never across I/O. Order: writeLock, then stateLock.

package sidecar

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	gitHostMarkFileName        = "git-hosts.json"
	gitHostPersonFileName      = "git-person.json"
	gitHostRepositoryDirectory = "git-repositories"
	gitHostConfirmedDirectory  = "git-host-keys"
)

var (
	// A change without the person's own act.
	ErrGitHostUnconfirmed = errors.New("git: only the person changes this, in the app")
	// A device that may not hold the person's keys: another member's, a cloud computer, a page that isn't theirs, or one that
	// only reads.
	ErrGitHostDevice = errors.New("git: this device can't use your SSH keys")
	// No key that opens the repository.
	ErrGitHostNoKey = errors.New("git: there is no SSH key yet; the person adds one in Settings, Agents, Git and sign-ins")
	// Several keys, and none used at this host yet.
	ErrGitHostWhichKey = errors.New("git: the person has to choose which SSH key opens this repository, in Settings, Agents, Git and sign-ins")
	// This device holds no copy of the key yet: a device that has one seals it one at its next sync.
	ErrGitHostKeyWaiting = errors.New("git: this device doesn't have the SSH key yet; another of the person's devices has to be online once")
	// Nothing there to change.
	ErrGitHostNotFound = errors.New("git: no such row")
	// The most rows or keys a person keeps.
	ErrGitHostMaxCount = errors.New("git: there is no room for another one")
	// A name or an email that git or a page can't hold.
	ErrGitHostPersonInvalid = errors.New("git: a commit needs a name and an email address, each in one line")
)

// git-hosts.json.
type gitHostSetupMark struct {
	Format int `json:"format"`
}

// git-person.json.
type gitHostPersonRow struct {
	Format int    `json:"format"`
	Name   string `json:"name"`
	Email  string `json:"email"`
}

// What builds a GitHostSetup.
type gitHostSetupArgs struct {
	// The seal the keeper keeps with; the setup takes its own scope of it.
	Sealer *DeviceSealer
	Repos  connectionRepos
	// Nil reads the defaults.
	Settings *GitHostSettings
	// The release's hosts.
	Hosts []*GitHost
	// Nil where the person's team lets its members use outside hosts, ErrGitHostOff where it doesn't. Any other error
	// refuses too. Nil refuses always.
	Allowed func(ctx context.Context) error
	// Dials a host by the way out the network's policy gives. Nil reaches none.
	Dial func(ctx context.Context, host string, port int) (net.Conn, error)
	// Dials a host over the device's own connection, where the person gave it that. Nil for none.
	DialOwn func(ctx context.Context, host string, port int) (net.Conn, error)
	// Nil where the policy leaves its members that connection, ErrGitHostOwnOff where it doesn't. Any other error refuses
	// too. Nil refuses always.
	OwnAllowed func() error
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// Asks the keeper for a sync soon; nil for none.
	Poke func()
	// The names of the network's devices, as far as this one knows them; nil knows none.
	Names func() map[Id]string
	// What the person's repositories in URnetwork are made and read with; nil for none.
	Network gitRepositoryNetwork
	// The name and email a page fills in for a person who set none, nil where there is nothing to offer; nil offers none.
	Suggest func(ctx context.Context) *GitPerson
	// Hears that the person put the repository of that name on their list themselves; nil for nobody.
	Added func(ctx context.Context, name string)
	// Hears that a repository of the person's was made on this device: its name, and the agent's request that it answers
	// (gitRepositoryName.Request). Nil for nobody.
	Made func(ctx context.Context, name string, request string)
	// Hears that this device changed the setup, or that a commit wants the person's name: a page that shows it reads it
	// again. Nil for nobody. What another device changed isn't heard.
	Changed func()
	// Nil reads crypto/rand.
	Random io.Reader
	// The gate of what a browser saves (git_host_presence.go); nil asks nobody but in a browser, where it refuses.
	Gate func(saving *harnessSaving) (*harnessSaveGate, error)
}

// A person's setup on one device: see the file header.
type GitHostSetup struct {
	sealer     *DeviceSealer
	repos      connectionRepos
	settings   *GitHostSettings
	hosts      []*GitHost
	allowed    func(ctx context.Context) error
	dial       func(ctx context.Context, host string, port int) (net.Conn, error)
	dialOwn    func(ctx context.Context, host string, port int) (net.Conn, error)
	ownAllowed func() error
	clock      Clock
	log        Logger
	poke       func()
	names      func() map[Id]string
	network    gitRepositoryNetwork
	suggest    func(ctx context.Context) *GitPerson
	added      func(ctx context.Context, name string)
	made       func(ctx context.Context, name string, request string)
	changed    func()
	random     io.Reader
	gate       func(saving *harnessSaving) (*harnessSaveGate, error)

	// ur.io's page Worker alone sets it (InstallPageGitHostKeys)
	page atomic.Pointer[gitHostPageRegistration]

	// one new repository at a time on this device
	makeLock sync.Mutex
	// one change at a time on this device, held across its I/O
	writeLock sync.Mutex

	stateLock sync.Mutex
	// the repo the rows are in, as long as the person's secret repos are these
	mainRepoId      Id
	mainAmongRepos  []Id
	personWanted    bool
	opened          map[*gitHostKeyOpened]bool
	unregisterGates []func()
}

// A setup over args.
func newGitHostSetup(args *gitHostSetupArgs) (*GitHostSetup, error) {
	if args == nil || args.Sealer == nil || args.Repos == nil {
		return nil, errors.New("git hosts: a sealer and a store")
	}
	setup := &GitHostSetup{
		sealer: gitHostKeySealer(args.Sealer), repos: args.Repos, settings: args.Settings, hosts: args.Hosts, allowed: args.Allowed, dial: args.Dial, dialOwn: args.DialOwn, ownAllowed: args.OwnAllowed,
		clock: clockOrReal(args.Clock), log: args.Log, poke: args.Poke, names: args.Names, network: args.Network, suggest: args.Suggest, added: args.Added, made: args.Made, changed: args.Changed, random: args.Random, gate: args.Gate, opened: map[*gitHostKeyOpened]bool{},
	}
	if setup.settings == nil {
		setup.settings = DefaultGitHostSettings()
	}
	if setup.allowed == nil {
		setup.allowed = func(ctx context.Context) error { return ErrGitHostOff }
	}
	if setup.dial == nil {
		setup.dial = func(ctx context.Context, host string, port int) (net.Conn, error) { return nil, ErrGitHostUnreachable }
	}
	if setup.dialOwn == nil {
		setup.dialOwn = func(ctx context.Context, host string, port int) (net.Conn, error) { return nil, ErrGitHostPort }
	}
	if setup.ownAllowed == nil {
		setup.ownAllowed = func() error { return ErrGitHostOwnOff }
	}
	if setup.log == nil {
		setup.log = NewNoopLogger()
	}
	if setup.poke == nil {
		setup.poke = func() {}
	}
	if setup.changed == nil {
		setup.changed = func() {}
	}
	if setup.names == nil {
		setup.names = func() map[Id]string { return nil }
	}
	if setup.suggest == nil {
		setup.suggest = func(ctx context.Context) *GitPerson { return nil }
	}
	if setup.gate == nil {
		setup.gate = (*Sidecar)(nil).openHarnessSave
	}
	if setup.random == nil {
		setup.random = cryptorand.Reader
	}
	return setup, nil
}

// Ends the setup's registrations, as its Sidecar ends.
func (self *GitHostSetup) close() {
	for _, unregister := range self.unregisterGates {
		// nil where a host's own registration stood first
		if unregister != nil {
			unregister()
		}
	}
}

// What a device does with the setup.
type gitHostAct int

const (
	// Shows it, which ur.io's page may too: no key is in it.
	gitHostActShow gitHostAct = iota
	// Opens repositories by it.
	gitHostActUse
	gitHostActChange
	// Makes a repository in URnetwork and names it, which ur.io's page may too: no key is in it.
	gitHostActName
)

// The person whose own device this is and no enclave; for a key's use or change a page only by its own purpose
// (git_host_page.go), and for a change one that writes.
func (self *GitHostSetup) member(act gitHostAct) (Id, error) {
	me, err := self.sealer.host.self()
	if err != nil {
		return Id{}, err
	}
	changes := act == gitHostActChange || act == gitHostActName
	noKey := act == gitHostActShow || act == gitHostActName
	if me.MemberId == nil || !me.Platform.deviceValid() || me.Platform == DeviceSealPlatformPage && self.sealer.pagePurpose == nil && !noKey || changes && me.ReadOnly {
		return Id{}, ErrGitHostDevice
	}
	consented, err := self.sealer.host.consented(me.SidecarId, *me.MemberId)
	if err != nil {
		return Id{}, err
	}
	if !consented {
		return Id{}, ErrGitHostDevice
	}
	return *me.MemberId, nil
}

// The person's secret repos, as many as a keeper reads.
func (self *GitHostSetup) secretRepos(memberId Id) ([]Id, error) {
	repoIds, err := self.repos.secretRepos(memberId)
	if err != nil {
		return nil, err
	}
	return repoIds[:min(len(repoIds), max(0, self.sealer.settings.RepoScanMaxCount))], nil
}

// The repo the rows are in, zero for none yet.
func (self *GitHostSetup) main(ctx context.Context, memberId Id) (Id, error) {
	repoIds, err := self.secretRepos(memberId)
	if err != nil {
		return Id{}, err
	}
	if mainRepoId, held := func() (Id, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.mainRepoId, self.mainRepoId != (Id{}) && slices.Equal(self.mainAmongRepos, repoIds)
	}(); held {
		return mainRepoId, nil
	}
	// in id order, so the first is the lowest
	for _, repoId := range repoIds {
		if err := ctx.Err(); err != nil {
			return Id{}, err
		}
		file, err := self.repos.readFile(ctx, repoId, gitHostMarkFileName, self.settings.RowByteCount)
		if errors.Is(err, errDeviceSealFormat) {
			return Id{}, ErrGitHostAccessInvalid
		}
		if err != nil {
			return Id{}, err
		}
		if file == nil {
			continue
		}
		mark := &gitHostSetupMark{}
		if err := parseGitHostRow(file.Content, mark); err != nil || mark.Format != gitHostAccessFormat {
			// a newer build's: what narrows there isn't known here
			return Id{}, ErrGitHostAccessInvalid
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.mainRepoId, self.mainAmongRepos = repoId, repoIds
		return repoId, nil
	}
	return Id{}, nil
}

// The repo the rows are in, made where there is none. writeLock is held.
func (self *GitHostSetup) makeMain(ctx context.Context, memberId Id) (Id, error) {
	repoId, err := self.main(ctx, memberId)
	if err != nil || repoId != (Id{}) {
		return repoId, err
	}
	repoIds, err := self.secretRepos(memberId)
	if err != nil {
		return Id{}, err
	}
	if repoId, err = self.repos.createRepo(ctx, memberId, true); err != nil {
		return Id{}, err
	}
	if err := self.write(ctx, repoId, gitHostMarkFileName, &gitHostSetupMark{Format: gitHostAccessFormat}, 0); err != nil {
		if deleteErr := self.repos.deleteRepo(ctx, repoId); deleteErr != nil {
			self.log.Warningf("[git-host]the repo %s left without its files was not deleted: %s", repoId, deleteErr)
		}
		return Id{}, err
	}
	// held for the repos of before too, as long as this device's state doesn't show the new one
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mainRepoId, self.mainAmongRepos = repoId, repoIds
	return repoId, nil
}

// One conditional write of value as path, or path's removal for a nil value.
func (self *GitHostSetup) write(ctx context.Context, repoId Id, path string, value any, ifVersion uint64) error {
	write := &deviceSealWrite{Path: path, Remove: value == nil, IfVersion: ifVersion, Versionless: true}
	if value != nil {
		content, err := json.Marshal(value)
		if err != nil {
			return err
		}
		write.Content = content
	}
	testHookBarrier("git_host_setup.write.before", repoId.String())
	err := self.repos.write(ctx, repoId, []*deviceSealWrite{write}, nil)
	testHookBarrier("git_host_setup.write.after", repoId.String())
	return err
}

// The file a row about name stands in.
func gitHostRowPath(directory string, name string) string {
	sum := sha256.Sum256([]byte(name))
	return directory + "/" + hex.EncodeToString(sum[:]) + ".json"
}

// One row as it counts, nil where none does, and the version of the file there, 0 for none.
func (self *GitHostSetup) readRow(ctx context.Context, repoId Id, memberId Id, path string) ([]byte, uint64, error) {
	file, err := self.repos.readFile(ctx, repoId, path, self.settings.RowByteCount)
	if errors.Is(err, errDeviceSealFormat) {
		return nil, 0, ErrGitHostAccessInvalid
	}
	if file == nil || err != nil {
		return nil, 0, err
	}
	standing, err := self.sealer.host.consented(file.SignerSidecarId, memberId)
	if err != nil {
		return nil, 0, err
	}
	if !standing {
		return nil, file.Version, nil
	}
	return file.Content, file.Version, nil
}

// The row of a repository named name, nil where none counts.
func (self *GitHostSetup) repositoryOf(content []byte, name string, repoIds []Id) (*GitHostRepository, error) {
	if content == nil {
		return nil, nil
	}
	repository, err := ParseGitHostRepository(content, self.settings)
	if err != nil {
		return nil, err
	}
	if repository.Address.Name() != name {
		return nil, ErrGitHostAccessInvalid
	}
	if !slices.Contains(repoIds, repository.KeyId) {
		return nil, nil
	}
	return repository, nil
}

// The row of a host, nil where none counts.
func (self *GitHostSetup) confirmedOf(content []byte, hostName string) (*GitHostConfirmed, error) {
	if content == nil {
		return nil, nil
	}
	host, err := ParseGitHostConfirmed(content, self.settings)
	if err != nil {
		return nil, err
	}
	if host.HostName != hostName {
		return nil, ErrGitHostAccessInvalid
	}
	return host, nil
}

// See gitHostAuthority.
func (self *GitHostSetup) Allowed(ctx context.Context) error {
	return self.allowed(ctx)
}

// See gitHostAuthority: the two rows an address needs.
func (self *GitHostSetup) Access(ctx context.Context, address *GitHostAddress) (*GitHostAccess, error) {
	memberId, err := self.member(gitHostActUse)
	if err != nil {
		return nil, err
	}
	access := &GitHostAccess{}
	mainRepoId, err := self.main(ctx, memberId)
	if err != nil || mainRepoId == (Id{}) {
		return access, err
	}
	repoIds, err := self.secretRepos(memberId)
	if err != nil {
		return nil, err
	}
	name, hostName := address.Name(), address.HostName()
	content, _, err := self.readRow(ctx, mainRepoId, memberId, gitHostRowPath(gitHostRepositoryDirectory, name))
	if err != nil {
		return nil, err
	}
	repository, err := self.repositoryOf(content, name, repoIds)
	if err != nil {
		return nil, err
	}
	if repository != nil {
		access.Repositories = append(access.Repositories, repository)
	}
	if gitHostNamed(self.hosts, address.Host) != nil {
		return access, nil
	}
	if content, _, err = self.readRow(ctx, mainRepoId, memberId, gitHostRowPath(gitHostConfirmedDirectory, hostName)); err != nil {
		return nil, err
	}
	host, err := self.confirmedOf(content, hostName)
	if err != nil {
		return nil, err
	}
	if host != nil {
		access.Hosts = append(access.Hosts, host)
	}
	return access, nil
}

// The hosts the release knows, as the choices a page offers beside another host.
func (self *GitHostSetup) KnownHosts() []*GitHost {
	return slices.Clone(self.hosts)
}

// What the person set up, for their page.
type GitHostSetupList struct {
	// Nil where no name is set, or a device they removed set it.
	Person       *GitPerson
	Repositories []*GitHostRepository
	Hosts        []*GitHostConfirmed
	Keys         []*GitHostKeyEntry
	// The rows and keys this build can't read: what they are about is refused here. UnreadKeyIds are the keys among them.
	Unread       int
	UnreadKeyIds []Id
}

// Reads everything the person set up.
func (self *GitHostSetup) List(ctx context.Context) (*GitHostSetupList, error) {
	memberId, err := self.member(gitHostActShow)
	if err != nil {
		return nil, err
	}
	repoIds, err := self.secretRepos(memberId)
	if err != nil {
		return nil, err
	}
	list := &GitHostSetupList{}
	if list.Keys, list.UnreadKeyIds, err = self.keys(ctx, memberId, repoIds); err != nil {
		return nil, err
	}
	list.Unread = len(list.UnreadKeyIds)
	mainRepoId, err := self.main(ctx, memberId)
	if err != nil || mainRepoId == (Id{}) {
		return list, err
	}
	if list.Person, err = self.person(ctx, mainRepoId, memberId); errors.Is(err, ErrGitHostAccessInvalid) {
		list.Unread += 1
	} else if err != nil {
		return nil, err
	}
	for _, rows := range []struct {
		directory string
		maxCount  int
		take      func(content []byte) (string, error)
	}{
		{directory: gitHostRepositoryDirectory, maxCount: self.settings.RepositoryCount, take: func(content []byte) (string, error) {
			repository, err := ParseGitHostRepository(content, self.settings)
			if err != nil {
				return "", err
			}
			if slices.Contains(repoIds, repository.KeyId) {
				list.Repositories = append(list.Repositories, repository)
			}
			return repository.Address.Name(), nil
		}},
		{directory: gitHostConfirmedDirectory, maxCount: self.settings.HostCount, take: func(content []byte) (string, error) {
			host, err := ParseGitHostConfirmed(content, self.settings)
			if err != nil {
				return "", err
			}
			list.Hosts = append(list.Hosts, host)
			return host.HostName, nil
		}},
	} {
		names, err := self.repos.listFiles(ctx, mainRepoId, rows.directory)
		if err != nil {
			return nil, err
		}
		for _, name := range names[:min(len(names), rows.maxCount)] {
			content, _, err := self.readRow(ctx, mainRepoId, memberId, rows.directory+"/"+name)
			if err == nil && content != nil {
				var about string
				if about, err = rows.take(content); err == nil && gitHostRowPath(rows.directory, about) != rows.directory+"/"+name {
					err = ErrGitHostAccessInvalid
				}
			}
			if errors.Is(err, ErrGitHostAccessInvalid) {
				list.Unread += 1
			} else if err != nil {
				return nil, err
			}
		}
	}
	slices.SortFunc(list.Repositories, func(a *GitHostRepository, b *GitHostRepository) int {
		return strings.Compare(a.Address.Name(), b.Address.Name())
	})
	slices.SortFunc(list.Hosts, func(a *GitHostConfirmed, b *GitHostConfirmed) int { return strings.Compare(a.HostName, b.HostName) })
	return list, nil
}

// The name and email the person's commits carry, nil where none is set.
func (self *GitHostSetup) Person(ctx context.Context) (*GitPerson, error) {
	memberId, err := self.member(gitHostActShow)
	if err != nil {
		return nil, err
	}
	mainRepoId, err := self.main(ctx, memberId)
	if err != nil || mainRepoId == (Id{}) {
		return nil, err
	}
	return self.person(ctx, mainRepoId, memberId)
}

// The name and email kept for a member in the repo, or nil when none is kept.
func (self *GitHostSetup) person(ctx context.Context, mainRepoId Id, memberId Id) (*GitPerson, error) {
	content, _, err := self.readRow(ctx, mainRepoId, memberId, gitHostPersonFileName)
	if content == nil || err != nil {
		return nil, err
	}
	row := &gitHostPersonRow{}
	if err := parseGitHostRow(content, row); err != nil {
		return nil, err
	}
	person := &GitPerson{Name: row.Name, Email: row.Email}
	if row.Format != gitHostAccessFormat || person.check(self.settings) != nil {
		return nil, ErrGitHostAccessInvalid
	}
	return person, nil
}

// A person as their commits name them.
type GitPerson struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// Whether git and a page can hold the person's name and email.
func (self *GitPerson) check(settings *GitHostSettings) error {
	user, domain, found := strings.Cut(self.Email, "@")
	for _, text := range []string{self.Name, self.Email} {
		if text == "" || settings.PersonNameByteCount < len(text) || !gitHostTextValid(text) {
			return ErrGitHostPersonInvalid
		}
	}
	if !found || user == "" || domain == "" || strings.ContainsAny(self.Email, " \t") || strings.Contains(domain, "@") {
		return ErrGitHostPersonInvalid
	}
	return nil
}

// Changes one row by an act of the person: change is given the row as it counts, nil for none, and answers the row to
// write, nil to remove it. A write that lost to another device's is decided again.
func (self *GitHostSetup) changeRow(ctx context.Context, path string, change func(memberId Id, content []byte) (any, error)) error {
	return self.changeFile(ctx, gitHostActChange, path, self.readRow, change)
}

// See changeRow; read gives what counts of the file.
func (self *GitHostSetup) changeFile(ctx context.Context, act gitHostAct, path string,
	read func(ctx context.Context, repoId Id, memberId Id, path string) ([]byte, uint64, error), change func(memberId Id, content []byte) (any, error),
) error {
	memberId, err := self.member(act)
	if err != nil {
		return err
	}
	// said once the lock is free: who hears it may change the setup
	written := false
	defer func() {
		if written {
			self.changed()
		}
	}()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	mainRepoId, err := self.makeMain(ctx, memberId)
	if err != nil {
		return err
	}
	for conflicts := 0; ; {
		content, version, err := read(ctx, mainRepoId, memberId, path)
		if err != nil {
			return err
		}
		value, err := change(memberId, content)
		if err != nil {
			return err
		}
		if value == nil && version == 0 {
			return nil
		}
		if err = self.write(ctx, mainRepoId, path, value, version); err == nil {
			written = true
			return nil
		}
		conflicts += 1
		if !errors.Is(err, errDeviceSealConflict) || max(0, self.settings.WriteRetryCount) < conflicts {
			return err
		}
	}
}

// Sets the name and email the person's commits carry.
func (self *GitHostSetup) SetPerson(ctx context.Context, confirmed bool, person *GitPerson) error {
	if !confirmed {
		return ErrGitHostUnconfirmed
	}
	if person == nil {
		return ErrGitHostPersonInvalid
	}
	if err := person.check(self.settings); err != nil {
		return err
	}
	return self.changeRow(ctx, gitHostPersonFileName, func(memberId Id, content []byte) (any, error) {
		return &gitHostPersonRow{Format: gitHostAccessFormat, Name: person.Name, Email: person.Email}, nil
	})
}

// Notes that a commit was refused because the person set no name, so that their app asks them for it (R-GITH-9). It is
// this device's alone and lasts as long as its Sidecar.
func (self *GitHostSetup) WantPerson() {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		first := !self.personWanted
		self.personWanted = true
		return first
	}()
	if first {
		self.changed()
	}
}

// See WantPerson.
func (self *GitHostSetup) wantsPerson() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.personWanted
}

// Whether a yes to a repository would open it: a key for it, a known host and a way to its port. It is asked before the
// person is, so that they are never asked for a repository that then can't be opened.
func (self *GitHostSetup) Ready(ctx context.Context, address *GitHostAddress) error {
	access, err := self.Access(ctx, address)
	if err != nil {
		return err
	}
	if err := self.hostReady(access, address); err != nil {
		return err
	}
	if access.Repository(address.Name()) != nil {
		return nil
	}
	_, err = self.keyFor(ctx, address)
	return err
}

// Whether the address's host is known and its port has a way to it.
func (self *GitHostSetup) hostReady(access *GitHostAccess, address *GitHostAddress) error {
	if gitHostNamed(self.hosts, address.Host) != nil {
		return nil
	}
	if len(access.pins(address.HostName())) == 0 {
		return ErrGitHostKeyUnknown
	}
	if !gitHostOwnPort(address.Port) {
		return nil
	}
	if !access.ownConnection(address.HostName()) {
		return ErrGitHostPort
	}
	return self.ownAllowed()
}

// The key a newly allowed repository opens with: the one its host's other repositories use, else the only one.
func (self *GitHostSetup) keyFor(ctx context.Context, address *GitHostAddress) (Id, error) {
	list, err := self.List(ctx)
	if err != nil {
		return Id{}, err
	}
	keyIds := []Id{}
	for _, repository := range list.Repositories {
		if repository.Address.HostName() == address.HostName() && !slices.Contains(keyIds, repository.KeyId) {
			keyIds = append(keyIds, repository.KeyId)
		}
	}
	if len(keyIds) == 0 {
		for _, entry := range list.Keys {
			keyIds = append(keyIds, entry.KeyId)
		}
	}
	switch len(keyIds) {
	case 0:
		return Id{}, ErrGitHostNoKey
	case 1:
		return keyIds[0], nil
	}
	return Id{}, ErrGitHostWhichKey
}

// Puts a repository on the person's list by a yes of theirs, or opens it to their cloud computers. The same again
// changes nothing.
func (self *GitHostSetup) Allow(ctx context.Context, address *GitHostAddress, reason GitHostAskReason) error {
	if !address.valid(self.settings) {
		return ErrGitHostAddressInvalid
	}
	keyId, err := self.keyFor(ctx, address)
	if err != nil && !errors.Is(err, ErrGitHostWhichKey) {
		return err
	}
	return self.changeRepository(ctx, address, func(repository *GitHostRepository) (*GitHostRepository, error) {
		if repository == nil {
			if keyId == (Id{}) {
				return nil, ErrGitHostWhichKey
			}
			repository = &GitHostRepository{Format: gitHostAccessFormat, Address: *address, KeyId: keyId, AllowedMs: self.clock.Now().UnixMilli()}
		}
		repository.CloudComputers = repository.CloudComputers || reason == GitHostAskCloud
		return repository, nil
	})
}

// Changes the row of a repository, a copy of which change is given.
func (self *GitHostSetup) changeRepository(ctx context.Context, address *GitHostAddress, change func(repository *GitHostRepository) (*GitHostRepository, error)) error {
	name := address.Name()
	return self.changeRow(ctx, gitHostRowPath(gitHostRepositoryDirectory, name), func(memberId Id, content []byte) (any, error) {
		repoIds, err := self.secretRepos(memberId)
		if err != nil {
			return nil, err
		}
		repository, err := self.repositoryOf(content, name, repoIds)
		if err != nil {
			return nil, err
		}
		if repository == nil {
			if err := self.room(ctx, memberId, gitHostRepositoryDirectory, self.settings.RepositoryCount); err != nil {
				return nil, err
			}
		}
		changed, err := change(repository)
		if changed == nil || err != nil {
			return nil, err
		}
		return changed, nil
	})
}

// Whether a directory of rows takes another one.
func (self *GitHostSetup) room(ctx context.Context, memberId Id, directory string, maxCount int) error {
	mainRepoId, err := self.main(ctx, memberId)
	if err != nil {
		return err
	}
	names, err := self.repos.listFiles(ctx, mainRepoId, directory)
	if err != nil {
		return err
	}
	if maxCount <= len(names) {
		return ErrGitHostMaxCount
	}
	return nil
}

// The person allows a repository on their page, with the key they chose, and says whether their cloud computers may use
// it.
func (self *GitHostSetup) SetRepository(ctx context.Context, confirmed bool, address *GitHostAddress, keyId Id, cloudComputers bool) error {
	if !confirmed {
		return ErrGitHostUnconfirmed
	}
	if !address.valid(self.settings) {
		return ErrGitHostAddressInvalid
	}
	memberId, err := self.member(gitHostActChange)
	if err != nil {
		return err
	}
	repoIds, err := self.secretRepos(memberId)
	if err != nil {
		return err
	}
	if !slices.Contains(repoIds, keyId) {
		return ErrGitHostNoKey
	}
	if entry, err := self.key(ctx, keyId, memberId); err != nil {
		return err
	} else if entry == nil {
		return ErrGitHostNoKey
	} else if err := self.confirmRepository(ctx, address, entry, cloudComputers); err != nil {
		return err
	}
	return self.changeRepository(ctx, address, func(repository *GitHostRepository) (*GitHostRepository, error) {
		if repository == nil {
			repository = &GitHostRepository{Format: gitHostAccessFormat, Address: *address, AllowedMs: self.clock.Now().UnixMilli()}
		}
		repository.KeyId, repository.CloudComputers = keyId, cloudComputers
		return repository, nil
	})
}

// Takes a repository off the list, whoever wrote its row.
func (self *GitHostSetup) RemoveRepository(ctx context.Context, confirmed bool, name string) error {
	if !confirmed {
		return ErrGitHostUnconfirmed
	}
	return self.changeRow(ctx, gitHostRowPath(gitHostRepositoryDirectory, name), func(memberId Id, content []byte) (any, error) { return nil, nil })
}

// Pins the key a host showed, once the person compared its fingerprint. A host the release knows takes none, and one
// with a pin takes no other: the person removes that one first. ownConnection is their word that git may reach it over
// the device's own connection, taken for a port no way out carries.
func (self *GitHostSetup) ConfirmHost(ctx context.Context, confirmed bool, address *GitHostAddress, pin GitHostKeyPin, ownConnection bool) error {
	if !confirmed {
		return ErrGitHostUnconfirmed
	}
	hostName := address.HostName()
	row := &GitHostConfirmed{
		Format: gitHostAccessFormat, HostName: hostName, Pins: []GitHostKeyPin{pin}, ConfirmedMs: self.clock.Now().UnixMilli(), OwnConnection: ownConnection,
	}
	if gitHostNamed(self.hosts, address.Host) != nil {
		return ErrGitHostKeyChanged
	}
	if !address.valid(self.settings) || !gitHostPinValid(pin) {
		return ErrGitHostAddressInvalid
	}
	if ownConnection && !gitHostOwnPort(address.Port) {
		return ErrGitHostOwnUnneeded
	}
	if _, err := self.member(gitHostActChange); err != nil {
		return err
	}
	if err := self.confirmPin(ctx, address, pin, ownConnection); err != nil {
		return err
	}
	return self.changeRow(ctx, gitHostRowPath(gitHostConfirmedDirectory, hostName), func(memberId Id, content []byte) (any, error) {
		host, err := self.confirmedOf(content, hostName)
		if err != nil {
			return nil, err
		}
		if host != nil {
			if slices.Equal(host.Pins, row.Pins) {
				host.OwnConnection = ownConnection
				return host, nil
			}
			return nil, ErrGitHostKeyChanged
		}
		return row, self.room(ctx, memberId, gitHostConfirmedDirectory, self.settings.HostCount)
	})
}

// Forgets a host's key, so that the person is asked about it anew.
func (self *GitHostSetup) RemoveHost(ctx context.Context, confirmed bool, hostName string) error {
	if !confirmed {
		return ErrGitHostUnconfirmed
	}
	return self.changeRow(ctx, gitHostRowPath(gitHostConfirmedDirectory, hostName), func(memberId Id, content []byte) (any, error) { return nil, nil })
}
