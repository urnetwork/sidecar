//go:build !ios_extension && !sidecar_http

// A Go app's files in EVS (DESIGN-COMPUTE.md §58.5, §58.6, §58.8; WASM-4, WASM-9): read, list, write and remove, under
// the checks that the agents' evs tools make (harness_tool_evs.go) and one more, the person's permission for the
// folder.
//
//	where      a plain path lies in the Go app's own source folder. An evs path, in any form that every tool of ur takes, names
//	           a file of any repository, by the one reader of them (evs_repo_named.go; CO-277). Repos of kind general
//	           alone: the vault, a mailbox, the config and the records have no path from here
//	folder     what is asked for is the folder that ur.OpenFolder names, else the first folder of the path; a file that
//	           lies in no folder is asked for alone, as a file, and a yes to it is for no folder of that name. It is asked
//	           for by the repository's id, whichever way it was named
//	unseen     a repository that the person let the Go app into nowhere answers as one that isn't there, before they were
//	           asked and after they said no. So a program can't find out what there is by trying names
//	opened     a file that ur.Open opens to write asks for writing then, and is written by one push when it is closed
//	conflict   a write is made on the version that was read. Where somebody wrote since, the file gets that as an error
//	           and decides; nothing is merged and nothing is tried again here
//	away       on Community a write waits on this device while the storage is away, its version queued:<id>, on which the
//	           next write can be made. A read answers what this device kept, and offline where that is nothing
//	taint      a write seals the run's taint, and reading what a tainted run, or somebody outside, wrote taints this one

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/wire"
)

// Where a call reaches: a repo, the path in it from its root, and the folder that the person is asked for.
type goAppEvsPlace struct {
	repoId Id
	path   string
	// as the program gets it: how every tool writes it, or below the own source folder where the program named it so
	written string
	need    *goAppNeed
	// what the program gets where it may not see the repo
	unseen *GoAppError
}

var (
	errGoAppPath = newGoAppError(GoAppCodeInvalid, "a path is names joined by /, inside the storage", nil)
	// an evs path with no repository in it
	errGoAppPathRepo = newGoAppError(GoAppCodeInvalid, "an evs path names a repository: /evs/<repository>/<path>", nil)
	errGoAppPathRef  = newGoAppError(GoAppCodeInvalid, "a Go app uses a repository's main version: leave @<branch> out", nil)
	errGoAppPathMail = newGoAppError(GoAppCodeRefused, "a Go app doesn't read mail", nil)
	// a write or a removal of a path that ends with /
	errGoAppPathFolder = newGoAppError(GoAppCodeInvalid, "a path that ends with / is a folder: name the file", nil)
	errGoAppPathInside = newGoAppError(GoAppCodeInvalid, "a path in a folder starts in it, without a slash", nil)
)

// Where one text of the program's points.
type goAppEvsPoint struct {
	repoId Id
	// where the text begins in the repo, and what it says from there
	base   string
	inside string
	// the text is a path of the own source folder
	isOwn  bool
	unseen *GoAppError
}

// Reads a text that names a file or a folder: a path of the own source folder, or an evs path. One with .. in it is
// refused, not cleaned.
func (self *goAppRun) evsPoint(ctx context.Context, places *EvsPlaces, text string, isWhole bool) (*goAppEvsPoint, error) {
	if slices.Contains(strings.Split(text, "/"), "..") {
		return nil, errGoAppPath
	}
	form := evsPathFormOf(text)
	if form == evsPathEither {
		// its own folder of that name goes first, where it has one
		isFolder, err := self.ownsEvsFolder(ctx)
		if err != nil {
			return nil, err
		}
		if isFolder {
			form = evsPathOwn
		}
	}
	if form == evsPathOwn {
		inside, err := evsPlacePath(text)
		if err != nil {
			return nil, errGoAppPath
		}
		return &goAppEvsPoint{repoId: self.repoId, base: self.folder, inside: inside, isOwn: true}, nil
	}
	unseen := self.evsUnseen(places, text)
	place, err := places.PathPlace(text, isWhole)
	switch {
	case errors.Is(err, ErrEvsPlaceMail):
		return nil, errGoAppPathMail
	case errors.Is(err, ErrEvsPlacePath):
		return nil, errGoAppPath
	case errors.Is(err, ErrRepoNameShared):
		// the person's own log says what the program may not hear. An agent reads the log of its own runs, and may not see both
		if self.agent == nil {
			self.log.note("two repositories could be meant by " + strconv.Quote(text) + ": the Go app has to name one by its id, as /evs/id:<id>/<path>")
		}
		return nil, unseen
	case IsEvsPlaceError(err):
		return nil, unseen
	case err != nil:
		return nil, goAppEvsError(err)
	case place.RepoId == (Id{}):
		return nil, errGoAppPathRepo
	}
	if place.Ref != "" {
		if !self.seesRepo(place.RepoId) {
			return nil, unseen
		}
		return nil, errGoAppPathRef
	}
	return &goAppEvsPoint{repoId: place.RepoId, inside: place.Path, unseen: unseen}, nil
}

// What the program gets for a repo that isn't there and for one that it may not see, word for word the same. A path that
// begins with one / alone also reads as one from its own repo's root, so that is written out for it, whether or not
// anything is there.
func (self *goAppRun) evsUnseen(places *EvsPlaces, text string) *GoAppError {
	words := "no such repository is there for this Go app"
	text = strings.TrimLeft(text, " \t\r\n")
	if inside, err := evsPlacePath(text); err == nil && inside != "" && strings.HasPrefix(text, "/") && !isEvsPlaceText(evsPlaceRooted(text)) {
		words += ". A path that begins with / names a repository first: in the Go app's own this is " + places.Path(self.repoId, inside)
	}
	return newGoAppError(GoAppCodeNotFound, words, nil)
}

// Whether the own source folder has a folder named evs, which this device looks up for itself.
func (self *goAppRun) ownsEvsFolder(ctx context.Context) (bool, error) {
	repo := self.network.evsRepo(self.repoId)
	if repo == nil {
		return false, goAppEvsError(errHarnessEvsUnavailable)
	}
	_, err := repo.List(ctx, &EvsReadArgs{Path: goAppEvsJoin(self.folder, strings.TrimPrefix(evsPlaceRoot, "/")), NoWait: true})
	if isFile, _ := EvsOtherKind(err); isFile || errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	if err != nil {
		return false, goAppEvsError(err)
	}
	return true, nil
}

// Whether the program may know that a repo is there: its own, one that the person let it into, and for an agent's Go app
// one that the agent reads.
func (self *goAppRun) seesRepo(repoId Id) bool {
	if repoId == self.repoId {
		return true
	}
	if self.agent != nil {
		network := self.network.design()
		return network.RepoKind(repoId) == protocol.RepoKind_REPO_KIND_GENERAL &&
			harnessDesignAllow(network, self.clock.Now(), harnessDesignRepoAccess(repoId, protocol.AclAction_ACL_ACTION_READ)) == nil
	}
	_, isLetIn := self.evsAccess()[repoId]
	return isLetIn
}

func goAppEvsJoin(folder string, inside string) string {
	return strings.Trim(folder+"/"+inside, "/")
}

// What a path of a repo is below the own source folder. False for one that lies elsewhere, and for the folder itself.
func (self *goAppRun) inSource(repoId Id, path string) (string, bool) {
	if repoId != self.repoId {
		return "", false
	}
	if self.folder == "" {
		return path, path != ""
	}
	below, isBelow := strings.CutPrefix(path, self.folder+"/")
	if !isBelow {
		return "", false
	}
	return below, true
}

// Works out where a call reaches and which folder the person is asked for, or why the path is none.
func (self *goAppRun) evsPlace(ctx context.Context, request *goAppRequest, args *wire.EvsRequest, write bool, isList bool) (*goAppEvsPlace, error) {
	// before a name is looked up, so that an agent's Go app learns nothing from which error it gets
	if err := self.agentMay(ctx, request.name()); err != nil {
		return nil, err
	}
	if write && EvsPlaceIsFolder("", args.Path) {
		return nil, errGoAppPathFolder
	}
	places := harnessPlacesOf(ctx, self.network.design(), self.clock.Now())
	named, isWhole := args.Folder, request.name() == goAppAreaEvs+"."+wire.CallRemove
	if named == "" {
		named = args.Path
	}
	point, err := self.evsPoint(ctx, places, named, isWhole)
	if err != nil {
		return nil, err
	}
	place := &goAppEvsPlace{repoId: point.repoId, unseen: point.unseen}
	inside := point.inside
	first, _, _ := strings.Cut(inside, "/")
	asked := goAppEvsJoin(point.base, first)
	if args.Folder != "" {
		if evsPathFormOf(args.Path) == evsPathNetwork {
			return nil, errGoAppPathInside
		}
		if inside, err = evsPlacePath(args.Path); err != nil {
			return nil, errGoAppPath
		}
		asked = goAppEvsJoin(point.base, point.inside)
		place.path = goAppEvsJoin(asked, inside)
	} else {
		place.path = goAppEvsJoin(point.base, inside)
	}
	// a file is named, and never by its folder alone
	if !isList && inside == "" {
		return nil, errGoAppPath
	}
	if point.isOwn {
		place.written, _ = self.inSource(place.repoId, place.path)
	} else {
		place.written = places.Path(place.repoId, place.path)
	}
	// the person reads a folder of the source as the program's files are named there, and any other by its whole path
	name, isBelow := self.inSource(place.repoId, asked)
	if !isBelow {
		name = places.Path(place.repoId, asked)
	}
	// a listing or a watch is of a folder, whatever is there
	isFile := !isList && args.Folder == "" && asked == place.path
	place.need = &goAppNeed{area: goAppAreaEvs, thing: place.repoId.String() + ":" + asked, name: name, isFile: isFile, write: write}
	return place, nil
}

// The three checks before anything is reached: for each operation the guard's table and §8's allow for this device, then
// the person's permission. A refusal in a repo that the program may not see says that it isn't there.
func (self *goAppRun) evsCheck(ctx context.Context, request *goAppRequest, place *goAppEvsPlace, operations ...harnessRepoOperation) error {
	network := self.network.design()
	refusedAs := func(refusal *GoAppError) error {
		self.recordAct(request.name(), place.need.name, GoAppActRefused, "")
		if place.unseen != nil && !self.seesRepo(place.repoId) {
			return place.unseen
		}
		return refusal
	}
	refused := func(cause error) error {
		return refusedAs(newGoAppError(GoAppCodeRefused, "a Go app can't reach this", cause))
	}
	if network.RepoKind(place.repoId) != protocol.RepoKind_REPO_KIND_GENERAL {
		return refused(ErrHarnessGuardRefused)
	}
	for _, operation := range operations {
		if err := harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, network, place.repoId, operation, place.path)}); err != nil {
			return refused(err)
		}
		action := protocol.AclAction_ACL_ACTION_READ
		if operation == harnessRepoWrite || operation == harnessRepoDelete {
			action = protocol.AclAction_ACL_ACTION_WRITE
		}
		if err := harnessDesignAllow(network, self.clock.Now(), harnessDesignRepoAccess(place.repoId, action)); err != nil {
			return refused(err)
		}
	}
	if _, err := self.need(ctx, request, place.need); errors.Is(err, errGoAppRefused) {
		return refusedAs(errGoAppRefused)
	} else if err != nil {
		self.recordAct(request.name(), place.need.name, goAppOutcomeOf(err), "")
		return err
	}
	return nil
}

// The repo that a call reaches, once the checks passed.
func (self *goAppRun) evsAdmit(ctx context.Context, request *goAppRequest, place *goAppEvsPlace, operations ...harnessRepoOperation) (goAppEvsRepo, error) {
	if !goAppChecksSwitchedOff() {
		if err := self.evsCheck(ctx, request, place, operations...); err != nil {
			return nil, err
		}
	}
	network := self.network.design()
	if place.need.write && (harnessAgentConfigPath(network.Ingest(), place.path) || harnessSkillsOwnPath(network, place.repoId, place.path)) {
		// what tells the agents what to do is written by a person, or by an agent whose write a person approved
		return nil, newGoAppError(GoAppCodeRefused, "a Go app doesn't write the agents' own files", nil)
	}
	repo, err := self.evsRepo(ctx, place.repoId)
	if err != nil {
		self.recordAct(request.name(), place.need.name, goAppOutcomeOf(err), "")
		return nil, err
	}
	return repo, nil
}

// What EVS's refusals are to the file, by constant words.
func goAppEvsError(err error) error {
	refusal := &GoAppError{}
	switch {
	case errors.As(err, &refusal):
		return refusal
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
	args := &wire.EvsRequest{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	operations := []harnessRepoOperation{harnessRepoRead}
	if args.ToWrite {
		// it is opened to be written, so what would refuse the write refuses it now
		if err := run.agentMay(ctx, goAppAreaEvs+"."+wire.CallWrite); err != nil {
			return nil, nil, err
		}
		operations = append(operations, harnessRepoWrite)
	}
	place, err := run.evsPlace(ctx, request, args, args.ToWrite, false)
	if err != nil {
		return nil, nil, err
	}
	repo, err := run.evsAdmit(ctx, request, place, operations...)
	if err != nil {
		return nil, nil, err
	}
	runId := run.harness.Id()
	ctx = WithEvsReadContext(ctx, &EvsReadContext{Purpose: RecordReadPurposeRead, RunId: &runId})
	content, info, err := readGoAppEvsFile(ctx, repo, place.path, run.settings.EvsFileByteCount)
	if args.ToWrite && errors.Is(err, ErrEvsPathAbsent) {
		// what a write makes it on
		return &wire.EvsVersionResult{Path: place.written}, nil, nil
	}
	if err != nil {
		return nil, nil, goAppEvsError(err)
	}
	result := &wire.EvsVersionResult{Version: goAppEvsVersion(info), Path: place.written}
	if args.NoContent {
		// nothing that it holds reaches the program, so nothing of it marks the run
		run.recordRead(request.name(), place.need.name)
		return result, nil, nil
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
	return result, content, nil
}

// ur.evs list.
func goAppEvsListCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &wire.EvsRequest{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	place, err := run.evsPlace(ctx, request, args, false, true)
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
	result := &wire.EvsListResult{Entries: []*wire.EvsEntry{}}
	for _, entry := range harnessGuardOmit(listing.Entries, func(entry *EvsListEntry) harnessGuardTarget {
		return harnessEvsTarget(ctx, network, place.repoId, harnessRepoList, harnessEvsJoin(place.path, string(entry.Name)))
	}) {
		if full := harnessEvsJoin(place.path, string(entry.Name)); full == harnessEvsIndexName {
			continue
		}
		result.Entries = append(result.Entries, &wire.EvsEntry{Name: string(entry.Name), IsFolder: entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY})
	}
	run.recordRead(request.name(), place.need.name)
	return result, nil, nil
}

// ur.evs write and remove, on the version that was read.
func goAppEvsWriteCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &wire.EvsRequest{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	remove := request.row.name == "remove"
	place, err := run.evsPlace(ctx, request, args, true, false)
	if err != nil {
		return nil, nil, err
	}
	operation := harnessRepoWrite
	if remove {
		operation = harnessRepoDelete
	}
	repo, err := run.evsAdmit(ctx, request, place, operation)
	if err != nil {
		return nil, nil, err
	}
	content, err := request.content(run.settings.EvsFileByteCount)
	if err != nil {
		return nil, nil, err
	}
	if !remove {
		scanner, err := NewRedactor(rand.Reader)
		if err != nil || 0 < len(scanner.Scan(content)) {
			return nil, nil, newGoAppError(GoAppCodeRefused, "the file holds what reads as a secret, which a shared folder never takes", err)
		}
	}
	write := &EvsWriteArgs{Path: place.path, Remove: remove, AgentId: run.writeAgentId(), Tainted: run.harness.Tainted(), LimitedUse: run.harness.LimitedUse()}
	if !goAppEvsBase(write, args.Version) {
		return nil, nil, newGoAppError(GoAppCodeInvalid, "that is no version of a file", nil)
	}
	version := ""
	noteOwn := run.ownWrites.begin(place.repoId)
	result, err := writeGoAppEvsFile(ctx, repo, write, content, path.Base(place.path)+", by the Go app "+run.name, run.name)
	if err != nil {
		result = nil
	}
	noteOwn(result)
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
	return &wire.EvsVersionResult{Version: version, Path: place.written}, nil, nil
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

// Whether what was read is a change of this run's own that still waits here.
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
