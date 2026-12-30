//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/wire"
)

// The person's vault, which all of their devices share. A change tells whoever watches.
type goAppTestStore struct {
	changes *MonitorValue[int]

	stateLock    sync.Mutex
	pathFiles    map[string]string
	pathVersions map[string]int
	watchers     []func(logOnly bool)
	// called once a file was read and before its reader has it, nil for none
	loaded func(path string)
	// called before a file is written, nil for none
	replacing func(path string)
}

func (self *goAppTestStore) load(ctx context.Context, path string) ([]byte, string, error) {
	self.stateLock.Lock()
	content, ok := self.pathFiles[path]
	version, loaded := fmt.Sprint(self.pathVersions[path]), self.loaded
	self.stateLock.Unlock()
	if loaded != nil {
		loaded(path)
	}
	if !ok {
		return nil, "", ctx.Err()
	}
	return []byte(content), version, ctx.Err()
}

func (self *goAppTestStore) setLoaded(loaded func(path string)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loaded = loaded
}

func (self *goAppTestStore) setReplacing(replacing func(path string)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.replacing = replacing
}

func (self *goAppTestStore) replace(ctx context.Context, path string, version string, data []byte) (string, error) {
	self.stateLock.Lock()
	replacing := self.replacing
	self.stateLock.Unlock()
	if replacing != nil {
		replacing(path)
	}
	written, watchers, err := func() (string, []func(logOnly bool), error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := ""
		if _, ok := self.pathFiles[path]; ok {
			held = fmt.Sprint(self.pathVersions[path])
		}
		if held != version {
			return "", nil, errGoAppStoreMoved
		}
		self.pathVersions[path] += 1
		if data == nil {
			delete(self.pathFiles, path)
		} else {
			self.pathFiles[path] = string(data)
		}
		return fmt.Sprint(self.pathVersions[path]), slices.Clone(self.watchers), ctx.Err()
	}()
	for _, watcher := range watchers {
		watcher(goAppPassing(path))
	}
	self.changes.Update(func(count int) int { return count + 1 })
	return written, err
}

func (self *goAppTestStore) list(ctx context.Context, directory string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for path := range self.pathFiles {
		if rest, ok := strings.CutPrefix(path, directory+"/"); ok {
			name, _, _ := strings.Cut(rest, "/")
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), ctx.Err()
}

func (self *goAppTestStore) watch(ctx context.Context, changed func(logOnly bool)) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.watchers = append(self.watchers, changed)
	return func() {}
}

type goAppTestVersion struct {
	// of one that putAll takes
	path       string
	content    string
	removed    bool
	signerId   Id
	provenance *EvsPushProvenance
}

// An agent of a run that goes on, with these tools, and those for files where none is named.
func newGoAppTestAgent(t *testing.T, device *goAppTestDevice, tools ...string) *GoAppAgentRun {
	if len(tools) == 0 {
		tools = []string{HarnessToolEvsRead, HarnessToolEvsList, HarnessToolEvsWrite, HarnessToolEvsDelete}
	}
	return &GoAppAgentRun{Run: newHarnessTestRun(t, device.runs, nil), Name: "researcher", Tools: tools, Over: func() error { return nil }}
}

// One repo of the network's storage, as every device's client reads it.
type goAppTestStorage struct {
	stateLock    sync.Mutex
	pathVersions map[string][]*goAppTestVersion
	// a git repository, which takes commits and no file by itself
	git bool
	// the commits' messages, with who made each
	commits []string
	// each change in its order, and who is told of it. A follower's point is how many it was told
	changes   []*EvsFolderChange
	followers map[*goAppTestFollower]bool
	// the changes before it can't be told any more
	forgotten int
	// a write of a file takes one, and waits for it as one that the storage holds up; nil for no limit
	pushes chan struct{}
}

func (self *goAppTestStorage) put(path string, content string, signerId Id, provenance *EvsPushProvenance) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.appendWithLock(path, &goAppTestVersion{content: content, signerId: signerId, provenance: provenance})
}

// Makes several changes that a follower hears of at once.
func (self *goAppTestStorage) putAll(versions ...*goAppTestVersion) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, version := range versions {
		self.appendWithLock(version.path, version)
	}
}

func (self *goAppTestStorage) appendWithLock(path string, version *goAppTestVersion) {
	versions := self.pathVersions[path]
	change := &EvsFolderChange{Op: EvsFolderWritten, Path: path, SignerSidecarId: version.signerId, Version: uint64(len(self.changes)) + 1, Provenance: version.provenance}
	switch {
	case version.removed:
		change.Op = EvsFolderRemoved
	case len(versions) == 0 || versions[len(versions)-1].removed:
		change.Op = EvsFolderCreated
	}
	self.pathVersions[path] = append(versions, version)
	self.changes = append(self.changes, change)
	for follower := range self.followers {
		follower.signal()
	}
}

func (self *goAppTestStorage) newest(path string) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versions := self.pathVersions[path]
	if len(versions) == 0 || versions[len(versions)-1].removed {
		return "", false
	}
	return versions[len(versions)-1].content, true
}

// A repo as one device reaches it: it keeps what it read, and holds its writes while the storage is away.
type goAppTestRepo struct {
	storage  *goAppTestStorage
	deviceId Id

	stateLock  sync.Mutex
	away       bool
	pathKept   map[string]*EvsFileInfo
	keptBytes  map[string]string
	pathQueued map[string]Id
	writes     []*EvsWriteArgs
}

var _ goAppEvsRepo = (*goAppTestRepo)(nil)

func newGoAppTestRepo(storage *goAppTestStorage, deviceId Id) *goAppTestRepo {
	return &goAppTestRepo{storage: storage, deviceId: deviceId, pathKept: map[string]*EvsFileInfo{}, keptBytes: map[string]string{}, pathQueued: map[string]Id{}}
}

func (self *goAppTestRepo) setAway(away bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = away
}

func (self *goAppTestRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	prefix := args.Path + "/"
	if args.Path == "" {
		prefix = ""
	}
	names := map[string]protocol.EvsEntryKind{}
	for path, versions := range self.storage.pathVersions {
		rest, ok := strings.CutPrefix(path, prefix)
		if !ok || versions[len(versions)-1].removed {
			continue
		}
		name, _, folder := strings.Cut(rest, "/")
		names[name] = protocol.EvsEntryKind_EVS_ENTRY_FILE
		if folder {
			names[name] = protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
		}
	}
	if len(names) == 0 {
		return nil, ErrEvsPathAbsent
	}
	listing := &EvsListing{Path: args.Path}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(name), Kind: names[name]})
	}
	return listing, nil
}

func (self *goAppTestRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	return self.ReadQueued(ctx, args, out)
}

func (self *goAppTestRepo) ReadQueued(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.away {
		info := self.pathKept[args.Path]
		if args.Fresh || info == nil {
			return nil, &EvsHolderOfflineError{Holder: "phone"}
		}
		_, err := io.WriteString(out, self.keptBytes[args.Path])
		return info, err
	}
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	versions := self.storage.pathVersions[args.Path]
	if len(versions) == 0 || versions[len(versions)-1].removed {
		return nil, ErrEvsPathAbsent
	}
	newest := versions[len(versions)-1]
	if 0 < args.MaxByteCount && args.MaxByteCount < int64(len(newest.content)) {
		return nil, ErrEvsReadTooLarge
	}
	info := &EvsFileInfo{Version: uint64(len(versions)), SignerSidecarId: newest.signerId, Provenance: newest.provenance}
	self.pathKept[args.Path], self.keptBytes[args.Path] = info, newest.content
	_, err := io.WriteString(out, newest.content)
	return info, err
}

func (self *goAppTestRepo) ReadVersion(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	versions := self.storage.pathVersions[args.Path]
	if args.Version == 0 || uint64(len(versions)) < args.Version {
		return nil, ErrEvsPathAbsent
	}
	_, err := io.WriteString(out, versions[args.Version-1].content)
	return &EvsFileInfo{Version: args.Version}, err
}

func (self *goAppTestRepo) Write(ctx context.Context, args *EvsWriteArgs) (*EvsWriteResult, error) {
	return self.writeAs(ctx, self.deviceId, args)
}

func (self *goAppTestRepo) writeAs(ctx context.Context, signerId Id, args *EvsWriteArgs) (*EvsWriteResult, error) {
	content := []byte{}
	if !args.Remove {
		var err error
		if content, err = io.ReadAll(args.Content); err != nil {
			return nil, err
		}
	}
	if self.storage.pushes != nil {
		select {
		case <-self.storage.pushes:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.writes = append(self.writes, args)
	if self.storage.git && !self.away {
		return nil, ErrEvsGitRef
	}
	if self.away {
		if queued, ok := self.pathQueued[args.Path]; ok && (args.IfQueued == nil || *args.IfQueued != queued) {
			return nil, ErrEvsPathMoved
		}
		queueId := NewId()
		self.pathQueued[args.Path] = queueId
		self.pathKept[args.Path] = &EvsFileInfo{Queued: &EvsQueued{QueueId: queueId, Count: len(self.pathQueued)}, SignerSidecarId: signerId}
		self.keptBytes[args.Path] = string(content)
		return &EvsWriteResult{Queued: &EvsQueued{QueueId: queueId, Count: len(self.pathQueued)}}, nil
	}
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	versions := self.storage.pathVersions[args.Path]
	held := uint64(len(versions))
	if held != 0 && versions[held-1].removed {
		held = 0
	}
	if args.IfBaseVersion == nil || *args.IfBaseVersion != held {
		return nil, ErrEvsPathMoved
	}
	written := &goAppTestVersion{content: string(content), removed: args.Remove, signerId: signerId,
		provenance: &EvsPushProvenance{AgentId: args.AgentId, Tainted: args.Tainted}}
	self.storage.appendWithLock(args.Path, written)
	return &EvsWriteResult{Version: uint64(len(self.storage.changes)), PathVersion: uint64(len(versions)) + 1}, nil
}

func (self *goAppTestRepo) WriteAtTip(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	return self.writeAtTipAs(ctx, self.deviceId, args)
}

func (self *goAppTestRepo) writeAtTipAs(ctx context.Context, signerId Id, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	if !self.storage.git {
		return nil, errors.New("a commit on what is no git repository")
	}
	content := []byte{}
	if !args.Remove {
		var err error
		if content, err = io.ReadAll(io.NewSectionReader(args.Content, 0, args.Content.Size())); err != nil {
			return nil, err
		}
	}
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	versions := self.storage.pathVersions[args.Path]
	held := uint64(len(versions))
	if held != 0 && versions[held-1].removed {
		held = 0
	}
	if args.BaseVersion != held {
		return nil, ErrEvsPathMoved
	}
	self.storage.appendWithLock(args.Path, &goAppTestVersion{content: string(content), removed: args.Remove, signerId: signerId,
		provenance: &EvsPushProvenance{AgentId: args.AgentId, Tainted: args.Tainted}})
	self.storage.commits = append(self.storage.commits, args.AgentLabel+": "+args.Message)
	return &EvsWriteAtTipResult{Version: uint64(len(self.storage.changes)), PathVersion: uint64(len(versions)) + 1}, nil
}

// A folder that a test's repo follows.
type goAppTestFollower struct {
	repo    *goAppTestRepo
	folder  string
	skip    func(signerSidecarId Id, version uint64) bool
	at      int
	changed chan struct{}
}

func (self *goAppTestRepo) FollowFolder(ctx context.Context, args *EvsFollowArgs) (EvsFolderFollower, error) {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	follower := &goAppTestFollower{repo: self, folder: args.Folder, skip: args.Skip, at: len(self.storage.changes), changed: make(chan struct{}, 1)}
	if args.Since != "" {
		at, err := strconv.Atoi(args.Since)
		if err != nil {
			return nil, ErrEvsFollowSince
		}
		follower.at = at
		follower.signal()
	}
	if self.storage.followers == nil {
		self.storage.followers = map[*goAppTestFollower]bool{}
	}
	self.storage.followers[follower] = true
	return follower, nil
}

func (self *goAppTestFollower) signal() {
	select {
	case self.changed <- struct{}{}:
	default:
	}
}

func (self *goAppTestFollower) Changed() <-chan struct{} { return self.changed }

func (self *goAppTestFollower) Next(ctx context.Context) (*EvsFolderChanges, error) {
	self.repo.stateLock.Lock()
	away := self.repo.away
	self.repo.stateLock.Unlock()
	if away {
		return &EvsFolderChanges{}, &EvsHolderOfflineError{Holder: "phone"}
	}
	storage := self.repo.storage
	storage.stateLock.Lock()
	at, changes, forgotten := self.at, slices.Clone(storage.changes), storage.forgotten
	storage.stateLock.Unlock()
	told := &EvsFolderChanges{Rescan: at < forgotten, Since: strconv.Itoa(len(changes))}
	if !told.Rescan {
		for i, change := range changes[at:] {
			path, ok := strings.CutPrefix(change.Path, self.folder+"/")
			// without the lock, as it may wait for a write of the run's
			if !ok || self.skip(change.SignerSidecarId, change.Version) {
				continue
			}
			below := *change
			below.Path, below.Since = path, strconv.Itoa(at+i+1)
			told.Changes = append(told.Changes, &below)
		}
	}
	storage.stateLock.Lock()
	defer storage.stateLock.Unlock()
	self.at = len(changes)
	return told, nil
}

func (self *goAppTestFollower) Close() {
	self.repo.storage.stateLock.Lock()
	defer self.repo.storage.stateLock.Unlock()
	delete(self.repo.storage.followers, self)
}

func (self *goAppTestStorage) followerCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.followers)
}

// A published name of the test's, whose visitors are pipes.
type goAppTestListener struct {
	visitors  chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func (self *goAppTestListener) AcceptContext(ctx context.Context) (net.Conn, error) {
	select {
	case conn := <-self.visitors:
		return conn, nil
	case <-self.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (self *goAppTestListener) Close() error {
	self.closeOnce.Do(func() { close(self.closed) })
	return nil
}

// A device's network: storage by repo, a gate of the test's, and what was published, sent and recorded.
type goAppTestNetwork struct {
	// an admin switched the members' Go apps off
	switchedOff atomic.Bool
	world       *goAppTestWorld
	device      *goAppTestDevice
	host        *GoAppsHost
	parts       *harnessTestNetwork

	stateLock  sync.Mutex
	repos      map[Id]*goAppTestRepo
	nameServed map[string]*goAppTestListener
	// recipients that the network's own rules let go
	trusted []string
	sent    []*MailSendArgs
	records []*RecordDraft
	// what a send that was let go comes to
	sendErr error
	// what each presentation of a send said may already have been done, nil for nothing
	earliers []*ApprovalEarlierAct
	// the approval that stands for each act, by what it is about
	thingApprovals map[string]Id
	revoked        [][]byte
	// called once a name has its grant and before its run knows, nil for none
	published func()
	// why no run can join the network, nil where one can
	joinErr error
	// the runs that joined, each as a sidecar of its own, one after the other
	members []*goAppTestMember

	// the device's queue, as evsQueued answers it
	queueIdEntries map[Id]*EvsQueueEntry

	// what its Go apps connect through (go_app_dial_test.go)
	connector goAppTestConnector
}

var _ goAppNetwork = (*goAppTestNetwork)(nil)

func (self *goAppTestNetwork) design() harnessDesignNetwork { return self.parts }
func (self *goAppTestNetwork) canListen() bool              { return !self.host.InPage }
func (self *goAppTestNetwork) listenDevices() []string      { return []string{"nas"} }
func (self *goAppTestNetwork) endsWithApp() bool            { return self.host.EndsWithApp }

func (self *goAppTestNetwork) agentRefusal() error {
	if self.switchedOff.Load() {
		return errGoAppAgentOff
	}
	return nil
}

func (self *goAppTestNetwork) publishChoices(ctx context.Context, name string) (string, []string, time.Duration, error) {
	host := name[strings.LastIndex(name, "/")+1:]
	if host == "refused" {
		return "", nil, 0, ErrAclRequestNoMatch
	}
	return host + ".net.example", []string{TlsPublishAudienceMembers, TlsPublishAudiencePublic}, 7 * 24 * time.Hour, nil
}

// The gate as it stands to one act: pending under one approval until the person decided, then once.
func (self *goAppTestNetwork) gate(thing string) error {
	self.stateLock.Lock()
	approvalId, ok := self.thingApprovals[thing]
	if !ok {
		approvalId = NewId()
		self.thingApprovals[thing] = approvalId
	}
	self.stateLock.Unlock()
	self.device.approvals.file(approvalId)
	status, err := self.device.approvals.Status(approvalId)
	if err != nil {
		return err
	}
	if status.State == ApprovalStatusPending {
		self.world.changed()
		return &ApprovalPendingError{ApprovalId: approvalId}
	}
	self.stateLock.Lock()
	delete(self.thingApprovals, thing)
	self.stateLock.Unlock()
	if status.State != ApprovalStatusApproved {
		return ErrApprovalDenied
	}
	return nil
}

func (self *goAppTestNetwork) approvalOf(thing string) *Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if approvalId, ok := self.thingApprovals[thing]; ok {
		return &approvalId
	}
	return nil
}

func (self *goAppTestNetwork) publish(ctx context.Context, settings *TlsPublishSettings, granted func() error) (goAppListener, *TlsPublishResult, error) {
	name := fmt.Sprintf("tls/%d/%s", settings.Port, settings.Host)
	thing := fmt.Sprintf("%s %s %d %s", name, settings.Audience, settings.ExpiresAt.UnixMilli(), settings.Summary)
	if err := self.gate(thing); err != nil {
		return nil, nil, err
	}
	if err := granted(); err != nil {
		return nil, nil, err
	}
	listener := &goAppTestListener{visitors: make(chan net.Conn), closed: make(chan struct{})}
	self.stateLock.Lock()
	self.nameServed[name] = listener
	published := self.published
	self.stateLock.Unlock()
	if published != nil {
		published()
	}
	return listener, &TlsPublishResult{Name: name, Url: "https://" + settings.Host + ".net.example", Audience: settings.Audience, Expires: settings.ExpiresAt, GrantId: []byte("grant of " + name)}, nil
}

func (self *goAppTestNetwork) served(name string) *goAppTestListener {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.nameServed[name]
}

func (self *goAppTestNetwork) approvals() (HarnessApprovals, error) {
	return self.device.approvals, nil
}

func (self *goAppTestNetwork) record(draft *RecordDraft) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.records = append(self.records, draft)
	return nil
}

// The calls in the record with how they went, "evs.read done".
func (self *goAppTestNetwork) recorded(t *testing.T) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []string{}
	for _, draft := range self.records {
		body := draft.Body.(*protocol.ToolCallBody)
		input := map[string]string{}
		if err := json.Unmarshal(body.Input, &input); err != nil {
			t.Fatal(err)
		}
		calls = append(calls, strings.TrimPrefix(body.ToolName, "go-app/")+" "+input["outcome"])
	}
	return calls
}

func (self *goAppTestNetwork) noteGrant(sha256 string, permission *GoAppPermission, grantId []byte) (bool, error) {
	stands := false
	_, err := changeGoAppFile(context.Background(), self.world.store, goAppGrantsPath(sha256), func(grants *GoAppGrants) (bool, error) {
		held := grants.permission(permission.Key)
		if stands = held != nil && held.AtMillis == permission.AtMillis; stands {
			held.GrantId = grantId
		}
		return stands, nil
	})
	return stands, err
}

func (self *goAppTestNetwork) endGrant(ctx context.Context, grantId []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.revoked = append(self.revoked, grantId)
	return nil
}

func (self *goAppTestNetwork) revokedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.revoked)
}

func (self *goAppTestNetwork) setPublished(published func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.published = published
}

// A run that joined: what it writes carries its own id.
type goAppTestMember struct {
	network *goAppTestNetwork
	args    *goAppJoinArgs
	id      Id

	stateLock   sync.Mutex
	repoIdRepos map[Id]goAppEvsRepo
	// the network let go of it
	lapsed bool
	closed bool
	// what let it in was taken back
	ended bool
}

type goAppTestMemberRepo struct {
	*goAppTestRepo
	id Id
}

func (self *goAppTestMemberRepo) Write(ctx context.Context, args *EvsWriteArgs) (*EvsWriteResult, error) {
	return self.writeAs(ctx, self.id, args)
}

func (self *goAppTestMemberRepo) WriteAtTip(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	return self.writeAtTipAs(ctx, self.id, args)
}

func (self *goAppTestMember) sidecarId() Id { return self.id }

func (self *goAppTestMember) evsRepo(ctx context.Context, repoId Id) (goAppEvsRepo, error) {
	if _, ok := self.args.access()[repoId]; !ok {
		return nil, errGoAppRefused
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lapsed || self.closed {
		return nil, errGoAppLapsed
	}
	if repo := self.repoIdRepos[repoId]; repo != nil {
		return repo, nil
	}
	repo, ok := self.network.evsRepo(repoId).(*goAppTestRepo)
	if !ok {
		return nil, errGoAppUnshared
	}
	self.repoIdRepos[repoId] = &goAppHeldRepo{repo: &goAppTestMemberRepo{goAppTestRepo: repo, id: self.id}, repoId: repoId, allows: self.args.allows}
	return self.repoIdRepos[repoId], nil
}

func (self *goAppTestMember) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
}

// How the member stands: whether it left, and whether what let it in ended.
func (self *goAppTestMember) over() (closed bool, ended bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed, self.ended
}

func (self *goAppTestMember) lapse() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lapsed = true
}

func (self *goAppTestNetwork) join(ctx context.Context, args *goAppJoinArgs) (goAppMember, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.joinErr != nil {
		return nil, self.joinErr
	}
	member := &goAppTestMember{network: self, args: args, id: NewId(), repoIdRepos: map[Id]goAppEvsRepo{}}
	self.members = append(self.members, member)
	return member, nil
}

func (self *goAppTestNetwork) setJoinErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.joinErr = err
}

func (self *goAppTestNetwork) joinedMembers() []*goAppTestMember {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.members)
}

func (self *goAppTestNetwork) settle(ctx context.Context, access func(appKey string, sha256 string) (map[Id]bool, error)) error {
	for _, member := range self.joinedMembers() {
		allowed, err := access(member.args.appKey, member.args.sha256)
		if err != nil {
			return err
		}
		if len(allowed) == 0 {
			member.stateLock.Lock()
			member.ended = true
			member.stateLock.Unlock()
		}
	}
	return nil
}

func (self *goAppTestNetwork) evsRepo(repoId Id) goAppEvsRepo {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if repo := self.repos[repoId]; repo != nil {
		return repo
	}
	return nil
}

func (self *goAppTestNetwork) evsQueued(queueId Id) (*EvsQueueEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.queueIdEntries[queueId], nil
}

func (self *goAppTestNetwork) vaultRepo() (goAppEvsRepo, error) {
	return self.device.vault, nil
}

func (self *goAppTestNetwork) mailAsks(ctx context.Context, args *MailSendArgs) (bool, error) {
	if self.device.runs.Tainted(*args.Action.RunId) {
		return true, nil
	}
	return slices.ContainsFunc(append(slices.Clone(args.To), args.Cc...), func(address string) bool { return !slices.Contains(self.trusted, address) }), nil
}

func (self *goAppTestNetwork) sendMail(ctx context.Context, args *MailSendArgs) (*MailSendResult, error) {
	self.stateLock.Lock()
	self.earliers = append(self.earliers, args.Action.earlier)
	self.stateLock.Unlock()
	if asks, _ := self.mailAsks(ctx, args); asks {
		if err := self.gate("mail to " + strings.Join(args.To, ",") + ": " + args.Text); err != nil {
			return nil, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.sendErr != nil {
		return nil, self.sendErr
	}
	self.sent = append(self.sent, args)
	result := &MailSendResult{}
	for _, address := range args.To {
		result.Recipients = append(result.Recipients, &MailSendRecipient{Address: address, Outcome: MailSendQueued})
	}
	return result, nil
}

// What the presentations from the from'th on were told of.
func (self *goAppTestNetwork) toldFrom(from int) []*ApprovalEarlierAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.earliers[from:])
}

func (self *goAppTestNetwork) setSendErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sendErr = err
}

func (self *goAppTestNetwork) sentCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.sent)
}

// What a Go app of the test's does, in place of a file's bytes: it has the file's end of the pipe, and its calls go the
// way that an engine's do.
type goAppTestProgram struct {
	t     *testing.T
	world *goAppTestWorld
	ctx   context.Context
	run   *GoAppEngineRun
	pipe  *wire.Pipe
	// what goes to the app, in its order
	toApp *goAppTestQueue
}

// Runs what is added, one after the other, on a goroutine of its own. Each end of a pipe sends under its own lock, so
// neither may call the other from there.
type goAppTestQueue struct {
	stateLock sync.Mutex
	steps     []func()
	added     chan struct{}
}

func newGoAppTestQueue() *goAppTestQueue {
	return &goAppTestQueue{added: make(chan struct{}, 1)}
}

func (self *goAppTestQueue) add(step func()) {
	self.stateLock.Lock()
	self.steps = append(self.steps, step)
	self.stateLock.Unlock()
	select {
	case self.added <- struct{}{}:
	default:
	}
}

// Runs until ended is closed.
func (self *goAppTestQueue) work(ended <-chan struct{}) {
	for {
		self.stateLock.Lock()
		steps := self.steps
		self.steps = nil
		self.stateLock.Unlock()
		for _, step := range steps {
			select {
			case <-ended:
				return
			default:
				step()
			}
		}
		select {
		case <-self.added:
		case <-ended:
			return
		}
	}
}

type goAppTestAnswer struct {
	code GoAppCode
	// the answer's result, or an error's message and devices
	head    map[string]any
	content string
	// of a call that goes on: its stream
	stream *wire.Stream
}

type goAppTestCall struct {
	stream   *wire.Stream
	answered chan *goAppTestAnswer
}

func (self *goAppTestProgram) begin(call string, args map[string]any, content string) *goAppTestCall {
	begun := &goAppTestCall{answered: make(chan *goAppTestAnswer, 1)}
	stream, err := self.pipe.Open()
	if err != nil {
		begun.answered <- &goAppTestAnswer{code: GoAppCodeClosed, head: map[string]any{}}
		return begun
	}
	begun.stream = stream
	if args == nil {
		args = map[string]any{}
	}
	argBytes, err := json.Marshal(args)
	if err != nil {
		self.t.Error(err)
	}
	area, name, _ := strings.Cut(call, ".")
	self.toApp.add(func() { self.run.Pipe.Open(goAppModulePrefix+area, stream.Id()) })
	row := goAppCallRowOf(goAppModulePrefix+area, name)
	goesOn := row != nil && row.serve != nil
	go func() {
		// a call that is refused reads no more of it
		if err := wire.WriteMessage(stream, &wire.RequestHead{Call: name, Args: argBytes}, []byte(content)); err == nil && !goesOn {
			stream.CloseWrite()
		}
	}()
	go func() {
		answer := &goAppTestAnswer{head: map[string]any{}}
		head := &wire.AnswerHead{}
		if err := wire.ReadHead(stream, head); err != nil {
			answer.code = GoAppCodeClosed
			begun.answered <- answer
			return
		}
		answer.code = head.Code
		if head.Code != 0 {
			answer.head["message"], answer.head["devices"] = head.Message, head.Devices
		} else if err := json.Unmarshal(head.Result, &answer.head); err != nil {
			self.t.Errorf("%s answered %s: %v", call, head.Result, err)
		}
		if goesOn {
			answer.stream = stream
		} else if content, err := io.ReadAll(stream); err == nil {
			answer.content = string(content)
			stream.Close()
		} else {
			answer.code = GoAppCodeClosed
		}
		begun.answered <- answer
	}()
	return begun
}

func (self *goAppTestProgram) call(call string, args map[string]any, content string) *goAppTestAnswer {
	return <-self.begin(call, args, content).answered
}

// The next visitor of a name, nil once it is over.
func (self *goAppTestAnswer) accept(t *testing.T) *wire.Stream {
	visitor, err := self.stream.Accept()
	if err != nil {
		return nil
	}
	if err := wire.ReadHead(visitor, &wire.VisitorHead{}); err != nil {
		t.Errorf("a visitor without a head: %v", err)
	}
	return visitor
}

// Runs the test's programs in place of files, by the file's bytes.
type goAppTestEngine struct {
	world *goAppTestWorld
}

func (self *goAppTestEngine) RunGoApp(ctx context.Context, run *GoAppEngineRun) (*GoAppEnd, error) {
	self.world.stateLock.Lock()
	program := self.world.filePrograms[string(run.File)]
	self.world.stateLock.Unlock()
	if program == nil {
		return &GoAppEnd{Reason: GoAppEndRefused, Code: "no_program"}, nil
	}
	over := make(chan struct{})
	toApp, toFile := newGoAppTestQueue(), newGoAppTestQueue()
	pipe := wire.NewPipe(&wire.PipeSettings{Send: func(content []byte) { toApp.add(func() { run.Pipe.Write(content) }) }})
	run.Pipe.Attach(func(frames []byte) {
		frames = slices.Clone(frames)
		toFile.add(func() {
			if err := pipe.Receive(frames); err != nil && !errors.Is(err, net.ErrClosed) {
				self.world.t.Errorf("the app broke the pipe's rules: %v", err)
			}
		})
	})
	working := sync.WaitGroup{}
	working.Go(func() { toApp.work(over) })
	working.Go(func() { toFile.work(over) })
	defer func() {
		// nothing calls the app's end once this returned
		close(over)
		pipe.Close(net.ErrClosed)
		working.Wait()
	}()
	ended := make(chan int, 1)
	go func() {
		ended <- program(&goAppTestProgram{t: self.world.t, world: self.world, ctx: ctx, run: run, pipe: pipe, toApp: toApp})
	}()
	select {
	case code := <-ended:
		return &GoAppEnd{Reason: GoAppEndExited, ExitCode: code}, nil
	case <-ctx.Done():
		return &GoAppEnd{Reason: GoAppEndStopped}, nil
	}
}

// Makes a file of main.go's text, whose first line names the areas it imports.
type goAppTestBuilder struct {
	cannotBuild    string
	toolsByteCount int64
}

func (self *goAppTestBuilder) GoAppToolchain() (string, int64) {
	return "go1.27.1", self.toolsByteCount
}

func (self *goAppTestBuilder) GoAppCannotBuild() string { return self.cannotBuild }

func (self *goAppTestBuilder) BuildGoApp(ctx context.Context, run *GoAppBuildRun) (*GoAppBuilt, error) {
	source, err := run.Source.(goAppFiles).ReadFile("main.go")
	if err != nil {
		return nil, err
	}
	run.Progress(&GoAppBuildProgress{Phase: GoAppPhaseCompile, DoneCount: 1, TotalCount: 2})
	if strings.Contains(string(source), "fault") {
		return nil, &GoAppSourceError{Faults: []*GoAppFault{{Path: "main.go", Line: 2, Column: 1, Message: "undefined: fault"}}}
	}
	first, _, _ := strings.Cut(string(source), "\n")
	return &GoAppBuilt{File: []byte("file of " + string(source)), GoVersion: "go1.27.1", Modules: strings.Fields(strings.TrimPrefix(first, "//")),
		ChangedFiles: map[string][]byte{"go.sum": []byte("sums\n")}}, nil
}

// One of the person's devices.
type goAppTestDevice struct {
	world     *goAppTestWorld
	id        Id
	name      string
	apps      *GoApps
	runs      *RunStore
	approvals *harnessTestApprovals
	network   *goAppTestNetwork
	repo      *goAppTestRepo
	// the person's vault as a repo, with the files built from git repositories
	vault    *goAppTestRepo
	local    SidecarStore
	settings *GoAppSettings
	// the person at the passkey window of a browser, nil for an app
	confirm func(saving *harnessSaving) error
	close   func()
	// the others can't reach it
	off atomic.Bool
}

// The person's devices, their vault and one repo of theirs, called work, with a Go app's source in notes-api.
type goAppTestWorld struct {
	t       *testing.T
	clock   *tokenTestClock
	store   *goAppTestStore
	storage *goAppTestStorage
	vault   *goAppTestStorage
	repoId  Id
	key     string
	changes *MonitorValue[int]
	devices []*goAppTestDevice

	stateLock    sync.Mutex
	filePrograms map[string]func(program *goAppTestProgram) int
	// the programs' calls to follow a folder that have no answer yet
	watchCallCount int
}

const goAppTestSource = "// ur.device ur.evs ur.tls ur.mail\npackage main\n"

func newGoAppTestWorld(t *testing.T) *goAppTestWorld {
	changes := NewMonitorValue(0)
	world := &goAppTestWorld{t: t, clock: newTokenTestClock(), changes: changes, repoId: NewId(),
		store:        &goAppTestStore{changes: changes, pathFiles: map[string]string{}, pathVersions: map[string]int{}},
		storage:      &goAppTestStorage{pathVersions: map[string][]*goAppTestVersion{}},
		vault:        &goAppTestStorage{pathVersions: map[string][]*goAppTestVersion{}},
		filePrograms: map[string]func(program *goAppTestProgram) int{},
	}
	world.key = GoAppKey(world.repoId, "notes-api")
	return world
}

func (self *goAppTestWorld) changed() {
	self.changes.Update(func(count int) int { return count + 1 })
}

func (self *goAppTestWorld) addDevice(name string, host *GoAppsHost) *goAppTestDevice {
	instance, runs, _ := newTestRunStoreOn(self.t, NewSidecarMemoryBackend())
	return self.addDeviceOn(name, NewId(), instance.Store(&testNetworkId), runs, host)
}

func (self *goAppTestWorld) addDeviceOn(name string, id Id, local SidecarStore, runs *RunStore, host *GoAppsHost) *goAppTestDevice {
	device := &goAppTestDevice{world: self, id: id, name: name, runs: runs, approvals: newHarnessTestApprovals(), local: local, settings: DefaultGoAppSettings()}
	parts := newHarnessTestNetwork()
	parts.identity = &SidecarIdentity{NetworkId: testNetworkId, SidecarId: device.id}
	parts.repoKinds[self.repoId], parts.names = protocol.RepoKind_REPO_KIND_GENERAL, map[Id]string{self.repoId: "work"}
	device.repo, device.vault = newGoAppTestRepo(self.storage, device.id), newGoAppTestRepo(self.vault, device.id)
	device.network = &goAppTestNetwork{world: self, device: device, host: host, parts: parts, repos: map[Id]*goAppTestRepo{self.repoId: device.repo},
		nameServed: map[string]*goAppTestListener{}, thingApprovals: map[string]Id{}}
	self.devices = append(self.devices, device)
	device.apps = newGoApps(self.t.Context(), &goAppsParts{
		clock: self.clock, log: NewNoopLogger(), settings: device.settings, store: self.store,
		localStore: func() SidecarStore { return device.local },
		network:    func(host *GoAppsHost) goAppNetwork { return device.network },
		newRun: func(ctx context.Context, agentId Id) (*HarnessRun, error) {
			runId := NewId()
			if err := runs.Create(ctx, &RunFile{RunId: runId, Harness: GoAppRunHarnessName}); err != nil {
				return nil, err
			}
			return NewHarnessRun(ctx, &HarnessRunArgs{RunId: runId, AgentId: agentId, Runs: runs, Approvals: device.approvals})
		},
		thisDevice: func() (Id, string, error) { return device.id, device.name, nil },
		places: func(ctx context.Context) ([]*GoAppPlace, error) {
			places := []*GoAppPlace{}
			for _, other := range self.devices {
				if other.id != device.id {
					places = append(places, &GoAppPlace{DeviceId: other.id, DeviceName: other.name, Online: !other.off.Load()})
				}
			}
			return places, nil
		},
		approvePublish: func(ctx context.Context, expected *goAppExpectedPublish, check SidecarPresenceCheck) (bool, error) {
			for _, other := range self.devices {
				thing := fmt.Sprintf("%s %s %d %s", expected.name, expected.audience, expected.expiresMillis, expected.summary)
				if approvalId := other.network.approvalOf(thing); other.id == expected.deviceId && approvalId != nil {
					other.approvals.decide(*approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
					return true, nil
				}
			}
			return false, nil
		},
		confirmSave: func(saving *harnessSaving) func(ctx context.Context) error {
			// asked once, however often the write is tried
			answer := sync.OnceValue(func() error {
				if device.confirm == nil {
					return nil
				}
				return device.confirm(saving)
			})
			return func(context.Context) error { return answer() }
		},
		revokeGrant: device.network.endGrant,
		settle:      device.network.settle,
		storageHere: func() bool { return false },
		watch:       self.store.watch,
	})
	device.apps.Follow(func(key string, logOnly bool) { self.changed() })
	device.apps.SetHost(host)
	device.close = sync.OnceFunc(device.apps.close)
	self.t.Cleanup(device.close)
	return device
}

// Gives this device one more repo, which its person calls name.
func (self *goAppTestDevice) addRepo(kind protocol.RepoKind, name string) (Id, *goAppTestStorage) {
	storage := &goAppTestStorage{pathVersions: map[string][]*goAppTestVersion{}}
	repoId, _ := self.network.parts.addRepo(kind)
	self.network.parts.stateLock.Lock()
	self.network.parts.names[repoId] = name
	self.network.parts.stateLock.Unlock()
	self.network.stateLock.Lock()
	defer self.network.stateLock.Unlock()
	self.network.repos[repoId] = newGoAppTestRepo(storage, self.id)
	return repoId, storage
}

// The host of a device that stays up.
func (self *goAppTestWorld) host() *GoAppsHost {
	return &GoAppsHost{Engine: &goAppTestEngine{world: self}, Builder: &goAppTestBuilder{}}
}

// Waits until done answers true, looking again after each change and as the clock moves on.
func (self *goAppTestWorld) await(what string, done func() bool) {
	self.t.Helper()
	guard := time.After(testScaled(20 * time.Second))
	for {
		_, changed := self.changes.Get()
		if done() {
			return
		}
		again := time.NewTimer(20 * time.Millisecond)
		select {
		case <-changed:
		case <-again.C:
			// a timer of the core's may be what it waits for
			self.clock.Advance(500 * time.Millisecond)
		case <-guard:
			self.t.Fatalf("waiting for %s took too long", what)
		}
		again.Stop()
	}
}

// Writes source as main.go of the world's Go app, builds it here and answers the file's hash. program is what the file does.
func (self *goAppTestDevice) build(source string, program func(program *goAppTestProgram) int) string {
	t := self.world.t
	t.Helper()
	_, folder, err := parseGoAppKey(self.world.key)
	if err != nil {
		t.Fatal(err)
	}
	self.world.storage.put(folder+"/go.mod", "module notes.example\n", self.id, &EvsPushProvenance{})
	self.world.storage.put(folder+"/main.go", source, self.id, &EvsPushProvenance{})
	self.world.stateLock.Lock()
	self.world.filePrograms["file of "+source] = program
	self.world.stateLock.Unlock()
	if err := self.apps.Build(t.Context(), self.world.key, false, nil); err != nil {
		t.Fatal(err)
	}
	self.world.await("the build", func() bool { return !self.apps.isBuilding(self.world.key) })
	page, err := self.apps.Page(t.Context(), self.world.key)
	if err != nil {
		t.Fatal(err)
	}
	if page.Build.ErrorText != "" || len(page.Build.Faults) != 0 || page.App.File == nil {
		t.Fatalf("the build ended with %+v", page.Build)
	}
	return page.App.File.Sha256
}

// Runs the last file as the person who saw its review, keeping the permissions of keys.
func (self *goAppTestDevice) run(keys ...string) {
	t := self.world.t
	t.Helper()
	review, err := self.apps.Review(t.Context(), self.world.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := self.apps.Run(t.Context(), self.world.key, review.Digest, keys); err != nil {
		t.Fatal(err)
	}
}

func (self *goAppTestDevice) view() *GoAppRunView {
	return self.apps.ownRun(self.world.t.Context(), self.world.key)
}

func (self *goAppTestDevice) awaitState(state string) *GoAppRunView {
	self.world.t.Helper()
	var view *GoAppRunView
	self.world.await(self.name+" being "+state, func() bool {
		view = self.view()
		return view != nil && view.State == state
	})
	return view
}

// Waits for a question about thing and answers it, on this device, wherever it is asked.
func (self *goAppTestDevice) answer(thing string, answer *GoAppAnswer) {
	t := self.world.t
	t.Helper()
	question := self.question(thing)
	if err := self.apps.Answer(t.Context(), self.world.key, question.Key, question.Digest, answer); err != nil {
		t.Fatal(err)
	}
}

func (self *goAppTestDevice) question(thing string) *GoAppQuestion {
	t := self.world.t
	t.Helper()
	var found *GoAppQuestion
	self.world.await("the question about "+thing, func() bool {
		apps, err := self.apps.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, app := range apps {
			for _, question := range app.Questions {
				if question.Thing == thing && question.ApprovalId == nil {
					found = question
				}
			}
		}
		return found != nil
	})
	return found
}

// Waits for the approval that a publish or a mail of this device's stands under, and decides it.
func (self *goAppTestDevice) decide(prefix string, state ApprovalStatusState) {
	t := self.world.t
	t.Helper()
	var approvalId Id
	self.world.await("the approval of "+prefix, func() bool {
		self.network.stateLock.Lock()
		defer self.network.stateLock.Unlock()
		for thing, id := range self.network.thingApprovals {
			if strings.HasPrefix(thing, prefix) {
				approvalId = id
				return true
			}
		}
		return false
	})
	self.approvals.decide(approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, state)
}

// Holds an answer to its code.
func (self *goAppTestAnswer) want(t *testing.T, what string, code GoAppCode) {
	t.Helper()
	if self.code != code {
		t.Errorf("%s: %s %v, want %s", what, self.code, self.head, code)
	}
}
