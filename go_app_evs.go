//go:build !ios_extension && !sidecar_http

// A Go app's files in EVS (DESIGN-COMPUTE.md §58.5, §58.6, §58.8; WASM-4, WASM-9): read, list, write and remove, under
// the checks that the agents' evs tools make (harness_tool_evs.go) and one more, the person's permission for the
// folder.
//
//	where      a plain path starts in the Go app's own source folder, one with a leading slash at that repo's root, and a
//	           repo's id names another one. Repos of kind general alone: the vault, a mailbox, the config and the
//	           records have no path from here
//	folder     what is asked for is the folder that ur.OpenFolder names, else the first folder of the path; a file that
//	           lies in no folder is asked for alone
//	conflict   a write is made on the version that was read. Where somebody wrote since, the file gets that as an error
//	           and decides; nothing is merged and nothing is tried again here
//	away       on Community a write waits on this device while the storage is away, its version queued:<id>, on which the
//	           next write can be made. A read answers what this device kept, and offline where that is nothing
//	taint      a write seals the run's taint, and reading what a tainted run, or somebody outside, wrote taints this one

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"path"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

type goAppEvsArgs struct {
	Repo    string `json:"repo"`
	Folder  string `json:"folder"`
	Path    string `json:"path"`
	Version string `json:"version"`
}

// Where a call reaches: a repo, the path in it from its root, and the folder that the person is asked for.
type goAppEvsPlace struct {
	repoId Id
	path   string
	need   *goAppNeed
}

var errGoAppPath = newGoAppError(GoAppCodeInvalid, "a path is names joined by /, inside the storage", nil)

// Joins what the program named, never above the root that it starts at: a path with .. in it is refused, not cleaned.
func goAppEvsJoin(base string, name string) (string, error) {
	if strings.HasPrefix(name, "/") {
		base, name = "", strings.TrimPrefix(name, "/")
	}
	name = strings.TrimSuffix(name, "/")
	if name == "." {
		name = ""
	}
	for _, part := range strings.Split(name, "/") {
		if name != "" && (part == "" || part == "." || part == "..") {
			return "", errGoAppPath
		}
	}
	joined := strings.Trim(path.Join(base, name), "/")
	if joined == "." {
		joined = ""
	}
	return joined, nil
}

func (self *goAppRun) evsPlace(args *goAppEvsArgs, write bool, isList bool) (*goAppEvsPlace, error) {
	place := &goAppEvsPlace{repoId: self.repoId}
	if args.Repo != "" {
		repoId, err := ParseId(args.Repo)
		if err != nil || repoId == (Id{}) {
			return nil, newGoAppError(GoAppCodeInvalid, "a repo is named by its id", err)
		}
		place.repoId = repoId
	}
	base := ""
	if place.repoId == self.repoId {
		base = self.folder
	}
	folder, err := goAppEvsJoin(base, args.Folder)
	if err != nil {
		return nil, err
	}
	asked := folder
	if args.Folder == "" {
		// the first folder of the path, which a path from the root starts at the root for
		if place.path, err = goAppEvsJoin(base, args.Path); err != nil {
			return nil, err
		}
		if strings.HasPrefix(args.Path, "/") {
			base = ""
		}
		rest := strings.TrimPrefix(strings.TrimPrefix(place.path, base), "/")
		first, _, inFolder := strings.Cut(rest, "/")
		asked = base
		if inFolder || isList || !strings.Contains(rest, "/") {
			asked = strings.Trim(base+"/"+first, "/")
		}
	} else {
		if strings.HasPrefix(args.Path, "/") {
			return nil, newGoAppError(GoAppCodeInvalid, "a path in a folder starts in it, without a slash", nil)
		}
		if place.path, err = goAppEvsJoin(folder, args.Path); err != nil {
			return nil, err
		}
	}
	if place.path == "" && !isList {
		return nil, errGoAppPath
	}
	name := "/" + asked
	if place.repoId == self.repoId && self.folder != "" && strings.HasPrefix(asked, self.folder+"/") {
		name = strings.TrimPrefix(asked, self.folder+"/")
	} else if place.repoId != self.repoId {
		name = place.repoId.String() + ":" + name
	}
	place.need = &goAppNeed{area: goAppAreaEvs, thing: place.repoId.String() + ":" + asked, name: name, write: write}
	return place, nil
}

// The three checks before anything is reached: the guard's table, §8's allow for this device, the person's permission.
func (self *goAppRun) evsAdmit(ctx context.Context, request *goAppRequest, place *goAppEvsPlace, operation harnessRepoOperation) (goAppEvsRepo, error) {
	network := self.network.design()
	refused := func(err error) error {
		self.recordAct(request.name(), place.need.name, GoAppActRefused, "")
		return newGoAppError(GoAppCodeRefused, "a Go app can't reach this", err)
	}
	if network.RepoKind(place.repoId) != protocol.RepoKind_REPO_KIND_GENERAL {
		return nil, refused(ErrHarnessGuardRefused)
	}
	if err := harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, network, place.repoId, operation, place.path)}); err != nil {
		return nil, refused(err)
	}
	action := protocol.AclAction_ACL_ACTION_READ
	if place.need.write {
		action = protocol.AclAction_ACL_ACTION_WRITE
	}
	if err := harnessDesignAllow(network, self.clock.Now(), harnessDesignRepoAccess(place.repoId, action)); err != nil {
		return nil, refused(err)
	}
	if _, err := self.need(ctx, request, place.need); err != nil {
		self.recordAct(request.name(), place.need.name, goAppOutcomeOf(err), "")
		return nil, err
	}
	repo := self.network.evsRepo(place.repoId)
	if repo == nil {
		return nil, newGoAppError(GoAppCodeOffline, "this device has no storage client yet", nil)
	}
	return repo, nil
}

// What EVS's refusals are to the file, by constant words.
func goAppEvsError(err error) error {
	switch {
	case errors.Is(err, ErrEvsPathAbsent):
		return newGoAppError(GoAppCodeNotFound, "nothing is there", err)
	case goAppEvsMoved(err):
		return newGoAppError(GoAppCodeConflict, "somebody wrote it since it was read", err)
	case errors.Is(err, ErrEvsReadTooLarge):
		return newGoAppError(GoAppCodeOverLimit, "the file is larger than a Go app takes at once", err)
	case errors.Is(err, ErrEvsWriteInvalid):
		return newGoAppError(GoAppCodeInvalid, "the storage takes no such file", err)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	if _, away := EvsHolderOfflineOf(err); away {
		return newGoAppError(GoAppCodeOffline, "the device with the network's storage is away, and this one kept no copy", err)
	}
	return newGoAppError(GoAppCodeFailed, "the storage couldn't do this", err)
}

// ur.evs read.
func goAppEvsReadCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &goAppEvsArgs{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	place, err := run.evsPlace(args, false, false)
	if err != nil {
		return nil, nil, err
	}
	repo, err := run.evsAdmit(ctx, request, place, harnessRepoRead)
	if err != nil {
		return nil, nil, err
	}
	runId := run.harness.Id()
	ctx = WithEvsReadContext(ctx, &EvsReadContext{Purpose: RecordReadPurposeRead, RunId: &runId})
	content, info, err := readGoAppEvsFile(ctx, repo, place.path, run.settings.EvsFileByteCount)
	if err != nil {
		return nil, nil, goAppEvsError(err)
	}
	if info.Provenance.MarksLimitedUse() {
		if err := run.harness.Mark(ctx, HarnessMarkLimitedUse); err != nil {
			return nil, nil, newGoAppError(GoAppCodeFailed, "the app couldn't note where this came from", err)
		}
	}
	if !run.wroteQueued(info) && harnessEvsTrust(info, run.deviceId) == harnessDesignTrustUntrusted {
		// noted before a byte of it is in the program
		if err := run.taint(ctx, RunTaintUntrustedData); err != nil {
			return nil, nil, err
		}
	}
	run.recordRead(request.name(), place.need.name)
	return &struct {
		Version string `json:"version"`
	}{Version: goAppEvsVersion(info)}, content, nil
}

// ur.evs list.
func goAppEvsListCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &goAppEvsArgs{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	place, err := run.evsPlace(args, false, true)
	if err != nil {
		return nil, nil, err
	}
	repo, err := run.evsAdmit(ctx, request, place, harnessRepoList)
	if err != nil {
		return nil, nil, err
	}
	listing, err := repo.List(ctx, &EvsReadArgs{Path: place.path, NoWait: true})
	if err != nil {
		return nil, nil, goAppEvsError(err)
	}
	network := run.network.design()
	type listed struct {
		Name   string `json:"name"`
		Folder bool   `json:"folder,omitempty"`
	}
	head := &struct {
		Entries []*listed `json:"entries"`
	}{Entries: []*listed{}}
	for _, entry := range harnessGuardOmit(listing.Entries, func(entry *EvsListEntry) harnessGuardTarget {
		return harnessEvsTarget(ctx, network, place.repoId, harnessRepoList, harnessEvsJoin(place.path, string(entry.Name)))
	}) {
		if full := harnessEvsJoin(place.path, string(entry.Name)); full == harnessEvsIndexName {
			continue
		}
		head.Entries = append(head.Entries, &listed{Name: string(entry.Name), Folder: entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY})
	}
	run.recordRead(request.name(), place.need.name)
	return head, nil, nil
}

// ur.evs write and remove, on the version that was read.
func goAppEvsWriteCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &goAppEvsArgs{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	remove := request.row.name == "remove"
	place, err := run.evsPlace(args, true, false)
	if err != nil {
		return nil, nil, err
	}
	if run.settings.EvsFileByteCount < len(request.content) {
		return nil, nil, newGoAppError(GoAppCodeOverLimit, "the file is larger than a Go app writes at once", nil)
	}
	operation := harnessRepoWrite
	if remove {
		operation = harnessRepoDelete
	}
	repo, err := run.evsAdmit(ctx, request, place, operation)
	if err != nil {
		return nil, nil, err
	}
	network := run.network.design()
	if harnessAgentConfigPath(network.Ingest(), place.path) {
		// what tells the agents what to do is written by a person, or by an agent whose write a person approved
		return nil, nil, newGoAppError(GoAppCodeRefused, "a Go app doesn't write the agents' own files", nil)
	}
	if !remove {
		scanner, err := NewRedactor(rand.Reader)
		if err != nil || 0 < len(scanner.Scan(request.content)) {
			return nil, nil, newGoAppError(GoAppCodeRefused, "the file holds what reads as a secret, which a shared folder never takes", err)
		}
	}
	write := &EvsWriteArgs{Path: place.path, Remove: remove, AgentId: run.writeAgentId(), Tainted: run.harness.Tainted(), LimitedUse: run.harness.LimitedUse()}
	if !remove {
		write.Content, write.Size = bytes.NewReader(request.content), int64(len(request.content))
	}
	if !goAppEvsBase(write, args.Version) {
		return nil, nil, newGoAppError(GoAppCodeInvalid, "that is no version of a file", nil)
	}
	version := ""
	result, err := repo.Write(ctx, write)
	if errors.Is(err, ErrEvsGitRef) && write.IfBaseVersion != nil && !write.LimitedUse {
		// a folder kept as a git repository: one commit
		atTip := &EvsWriteAtTipArgs{Path: place.path, BaseVersion: *write.IfBaseVersion, Remove: remove,
			Message: path.Base(place.path) + ", by the Go app " + run.name, AgentLabel: run.name, AgentId: write.AgentId, Tainted: write.Tainted}
		if !remove {
			atTip.Content = bytes.NewReader(request.content)
		}
		var committed *EvsWriteAtTipResult
		if committed, err = repo.WriteAtTip(ctx, atTip); err == nil {
			result = &EvsWriteResult{PathVersion: committed.PathVersion}
		}
	}
	if err == nil {
		version = goAppEvsWritten(result)
		if result.Queued != nil && !write.Tainted {
			run.noteQueued(result.Queued.QueueId)
		}
	} else {
		err = goAppEvsError(err)
	}
	run.recordAct(request.name(), place.need.name, goAppOutcomeOf(err), "")
	if err != nil {
		return nil, nil, err
	}
	return &struct {
		Version string `json:"version"`
	}{Version: version}, nil, nil
}

// The agent that a write names: the one whose run this is, none for the person's own Go app.
func (self *goAppRun) writeAgentId() *Id {
	if self.agent == nil {
		return nil
	}
	agentId := self.harness.AgentId()
	return &agentId
}

// The changes that wait on this device and that this run wrote untainted: reading one back tells it nothing new.
func (self *goAppRun) noteQueued(queueId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ownQueuedIds[queueId] = true
}

func (self *goAppRun) wroteQueued(info *EvsFileInfo) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return info.Queued != nil && self.ownQueuedIds[info.Queued.QueueId]
}

// Writes a read into the record, once for each folder and minute.
func (self *goAppRun) recordRead(call string, folder string) {
	minute := self.clock.Now().Unix() / 60
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.readMinute != minute {
			self.readMinute, self.readFolders = minute, map[string]bool{}
		}
		first := !self.readFolders[call+folder]
		self.readFolders[call+folder] = true
		return first
	}()
	if first {
		self.recordAct(call, folder, GoAppActDone, "")
	}
}
