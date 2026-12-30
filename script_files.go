//go:build !ios_extension && !sidecar_http

// The files of a script (DESIGN-COMPUTE §61.2 and §61.3): the network's repos by name, and one folder, version, file or save
// at a time. ur bash in a terminal asks the daemon (daemon_script.go), whose methods are ruled methodGuarded: a call that an
// agent's process made is judged and marked as its file tools are (daemon_content_guard.go), and a person's own as their git
// is. The Harness's own shell asks here, under its run's guard (harness_shell.go).
//
//	repos   general repos and the member's vault where this sidecar may read them, and the names alone of those that hold
//	        passwords, keys and the network's settings, which no script opens
//	stat    a file's newest version, with its size where that is asked, which opens the file's sealed fields
//	read    a file from an offset on, a part for each call, all of one version: a file replaced between two parts is
//	        refused as changed
//	copy    where git runs in a repo's folder (daemon_script_copy.go)
//	save    any number of changes of one repo in one push, each held to the version its script read. For an agent, a repo
//	        that others read takes no content that holds a secret, and none of an agent's own instructions, which go
//	        through evs_write and its approval
//
// What a file system tells its caller, that nothing stands at a path, that it may not be opened or that it changed
// meanwhile, is a ScriptRefusal in the reply. Any other failure is the call's error.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	DaemonMethodScriptRepos = "files.script.repos"
	DaemonMethodScriptList  = "files.script.list"
	DaemonMethodScriptStat  = "files.script.stat"
	DaemonMethodScriptRead  = "files.script.read"
	DaemonMethodScriptSave  = "files.script.save"
)

// A repo whose main ref git writes, as EvsRepoRemote names it.
const scriptRefModeGit = "git"

// One whose files are saved as they are written, named so too.
const scriptRefModeFile = "file"

// Why a repo can't be changed by a script.
const ScriptReadOnlyGrant = "this device may read this repository and not change it"

var (
	errScriptSecret       = errors.New("this holds what reads as a secret, and others can read the repository")
	errScriptInstructions = errors.New("instructions for agents in a shared repository are changed with evs_write, which asks the person first")
	errScriptParams       = errors.New("the call's params are malformed")
	errScriptName         = errors.New("a repository's names are UTF-8, and this one isn't")
)

// What a file system would answer.
type ScriptRefusal struct {
	// One of ScriptAbsent, ScriptDenied, ScriptChanged and ScriptNotFolder.
	Kind string `json:"kind"`
	Path string `json:"path,omitempty"`
	Text string `json:"text,omitempty"`
}

const (
	ScriptAbsent  = "absent"
	ScriptDenied  = "denied"
	ScriptChanged = "changed"
	// A file stands where a folder is asked for.
	ScriptNotFolder = "not_folder"
)

type ScriptRepo struct {
	RepoId Id     `json:"repo_id"`
	Name   string `json:"name"`
	// The ur:// url of the repo by its id, which the other commands take.
	Url string `json:"url,omitempty"`
	// Its name is all there is to know.
	Locked bool `json:"locked,omitempty"`
	// Why a script can't change it, "" where it can.
	ReadOnly string `json:"read_only,omitempty"`
	// Git writes it: a change stays in this device's working copy until git commits and pushes it.
	Git bool `json:"git,omitempty"`
}

type ScriptReposReply struct {
	Repos []*ScriptRepo `json:"repos"`
	// Who makes one that isn't there.
	Maker RepoMaker `json:"maker,omitempty"`
}

// A path of a repo's ref, "" for main.
type ScriptPlace struct {
	Network string `json:"network,omitempty"`
	RepoId  Id     `json:"repo_id"`
	Ref     string `json:"ref,omitempty"`
	Path    string `json:"path,omitempty"`
}

type ScriptEntry struct {
	Name   string `json:"name"`
	Folder bool   `json:"folder,omitempty"`
	// It is there by its name and no part of the repo's files: .git.
	Generated bool `json:"generated,omitempty"`
}

type ScriptListReply struct {
	Refusal *ScriptRefusal `json:"refusal,omitempty"`
	Entries []*ScriptEntry `json:"entries,omitempty"`
}

type ScriptVersion struct {
	Version    uint64 `json:"version"`
	PushId     Id     `json:"push_id"`
	ByteCount  int64  `json:"byte_count,omitempty"`
	TimeMillis int64  `json:"time_ms,omitempty"`
	// A working copy's file: Version only tells its contents apart, and is none that the network keeps.
	Copied bool `json:"copied,omitempty"`
}

type ScriptStatParams struct {
	ScriptPlace
	// With the file's size.
	Sized bool `json:"sized,omitempty"`
}

type ScriptStatReply struct {
	Refusal *ScriptRefusal `json:"refusal,omitempty"`
	Version *ScriptVersion `json:"version,omitempty"`
}

type ScriptReadParams struct {
	ScriptPlace
	Offset int64 `json:"offset,omitempty"`
	// The version of the parts before this one, 0 for the first.
	Version uint64 `json:"version,omitempty"`
	// The version to read, 0 for the newest.
	Older uint64 `json:"older,omitempty"`
}

type ScriptReadReply struct {
	Refusal *ScriptRefusal `json:"refusal,omitempty"`
	Version *ScriptVersion `json:"version,omitempty"`
	Content []byte         `json:"content,omitempty"`
}

type ScriptChange struct {
	Path    string `json:"path"`
	Content []byte `json:"content,omitempty"`
	Remove  bool   `json:"remove,omitempty"`
	// With Remove, a folder, which goes with the last of what is in it. EVS keeps an empty one until then.
	Folder bool `json:"folder,omitempty"`
	// The version the script read, 0 for a file that wasn't there, and its push.
	BaseVersion uint64 `json:"base_version"`
	BasePushId  Id     `json:"base_push_id"`
}

type ScriptSaveParams struct {
	Network string          `json:"network,omitempty"`
	RepoId  Id              `json:"repo_id"`
	Changes []*ScriptChange `json:"changes"`
}

type ScriptSaveReply struct {
	Refusal *ScriptRefusal `json:"refusal,omitempty"`
	// Each change's new version, in the changes' order.
	Versions []*ScriptVersion `json:"versions,omitempty"`
	// The changes are in a working copy, and nobody else has them.
	Copied bool `json:"copied,omitempty"`
	// Copied, and the caller wasn't told yet that such changes wait for a push.
	Untold bool `json:"untold,omitempty"`
}

// The bounds of one call.
type ScriptSettings struct {
	// The largest file a script reads. A larger one is for git and an export.
	FileByteCount int64
	// A read's part, well within an answer of the control socket.
	PartByteCount int64
	// How long a working copy that nobody uses is kept (script_copies_keep.go).
	CopyKeep time.Duration
}

func DefaultScriptSettings() *ScriptSettings {
	return &ScriptSettings{FileByteCount: 256 * 1024 * 1024, PartByteCount: 4 * 1024 * 1024, CopyKeep: 14 * 24 * time.Hour}
}

// One call's view of the network. ctx carries the guard of an agent's call.
type scriptFiles struct {
	network  harnessDesignNetwork
	clock    Clock
	settings *ScriptSettings
	names    map[Id]string
	// Whether a file tells agents what to do by the repository it is in: the person's own skills. Nil for no such.
	isInstruction func(repoId Id, path string) bool
	// The call comes from a harness's process, or from one that can't be told from it.
	agent   bool
	agentId *Id
	// Who makes a repository that the caller misses, for an agent of the Harness.
	maker RepoMaker
	// Where the caller's working copies are (daemon_script_copy.go), "" for a device that keeps none.
	copies string
	// Where what stood in the place of one is moved to, which nothing removes.
	kept string
	// Notes what an agent's script read and changed, nil for a caller that asks for no such notes.
	seen *harnessShellSeen
	// In place of copies for an agent of the Harness, whose working copies are in its workspace (harness_copies.go): opens a
	// repository's, nil for none, and makes it.
	agentCopy func(ctx context.Context, repoId Id) (scriptCopy, error)
	makeCopy  func(ctx context.Context, repoId Id) error
	// Why nothing of a save is made now, nil where it may be (harness_held_deletion.go).
	held func(ctx context.Context, params *ScriptSaveParams) *ScriptRefusal
	// Whether a change is the first of the agent's run in a repository's working copy.
	firstUnpushed func(repoId Id) bool
}

const scriptReads = protocol.AclAction_ACL_ACTION_READ

// The kinds whose files a script opens, and those whose folders have a .git.
var (
	scriptOpenKinds = []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT}
	scriptGitKinds  = []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL}
)

func scriptKinds(network harnessDesignNetwork, repoId Id) map[Id]protocol.RepoKind {
	return map[Id]protocol.RepoKind{repoId: network.RepoKind(repoId)}
}

func (self *scriptFiles) allows(repoId Id, action protocol.AclAction) bool {
	return harnessDesignAllow(self.network, self.clock.Now(), harnessDesignRepoAccess(repoId, action)) == nil
}

func (self *scriptFiles) repos(ctx context.Context) *ScriptReposReply {
	reply, kinds := &ScriptReposReply{Repos: []*ScriptRepo{}, Maker: self.maker}, map[Id]protocol.RepoKind{}
	if self.agent && reply.Maker == RepoMakerSelf {
		// another harness's program, which has no command to ask by
		reply.Maker = RepoMakerPerson
	}
	identity := self.network.Identity()
	for _, repoId := range self.network.RepoIds() {
		repo := &ScriptRepo{RepoId: repoId, Name: self.names[repoId]}
		kind := self.network.RepoKind(repoId)
		switch kind {
		case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT:
			if !self.allows(repoId, protocol.AclAction_ACL_ACTION_READ) {
				continue
			}
			kinds[repoId] = kind
			if identity != nil {
				repo.Url = EvsRepoIdUrl(identity, repoId)
			}
			if !self.allows(repoId, protocol.AclAction_ACL_ACTION_WRITE) {
				repo.ReadOnly = ScriptReadOnlyGrant
			}
		case protocol.RepoKind_REPO_KIND_SECRET, protocol.RepoKind_REPO_KIND_CONFIG:
			repo.Locked = true
		default:
			// mail, the record and the directory have commands of their own
			continue
		}
		if repo.Name == "" {
			repo.Name = harnessRepoKindName(kind)
		}
		reply.Repos = append(reply.Repos, repo)
	}
	made := sync.OnceValue(func() map[Id]bool { return harnessMadeForGit(ctx, self.network) })
	for repoId, remote := range self.network.EvsRepoRemotes(kinds) {
		for _, repo := range reply.Repos {
			if repo.RepoId == repoId {
				repo.Git = self.isGitOf(ctx, repoId, remote.RefMode, made)
			}
		}
	}
	return reply
}

// The repo of a place, for a kind that scripts open and an action this sidecar may take.
func (self *scriptFiles) repoOf(repoId Id, action protocol.AclAction) (harnessEvsRepo, *ScriptRefusal, error) {
	if !slices.Contains(scriptOpenKinds, self.network.RepoKind(repoId)) || !self.allows(repoId, action) {
		return nil, &ScriptRefusal{Kind: ScriptDenied}, nil
	}
	repo, err := harnessEvsRepoOf(self.network, repoId)
	return repo, nil, err
}

// How the daemon's guard refuses an agent's call. Written only by the init of a build that has a daemon.
var scriptGuardRefusals []error

// What a file system would say of an error, nil where it has no word for it.
func scriptRefusalOf(err error) *ScriptRefusal {
	var guard *HarnessGuardError
	var conflict *EvsPathConflictError
	var firstPlan *harnessFirstPlanError
	switch {
	case errors.Is(err, ErrEvsPathAbsent):
		return &ScriptRefusal{Kind: ScriptAbsent}
	case errors.Is(err, errEvsListFile):
		return &ScriptRefusal{Kind: ScriptNotFolder}
	case errors.As(err, &guard):
		return &ScriptRefusal{Kind: ScriptDenied, Text: guard.Error()}
	case errors.As(err, &firstPlan):
		// what the plan still lacks, as any other tool's refusal says it
		return &ScriptRefusal{Kind: ScriptDenied, Text: firstPlan.Error()}
	case errors.As(err, &conflict), errors.Is(err, ErrEvsPathMoved):
		refusal := &ScriptRefusal{Kind: ScriptChanged}
		if conflict != nil && 0 < len(conflict.Paths) {
			refusal.Path = conflict.Paths[0]
		}
		return refusal
	case slices.ContainsFunc(scriptGuardRefusals, func(refusal error) bool { return errors.Is(err, refusal) }):
		return &ScriptRefusal{Kind: ScriptDenied, Text: err.Error()}
	}
	return nil
}

func (self *ScriptPlace) readArgs() *EvsReadArgs {
	args := &EvsReadArgs{Path: self.Path, NoWait: true}
	if self.Ref != "" {
		args.RefName = []byte(self.Ref)
	}
	return args
}

func (self *scriptFiles) list(ctx context.Context, place *ScriptPlace) (*ScriptListReply, error) {
	repo, refusal, err := self.repoOf(place.RepoId, protocol.AclAction_ACL_ACTION_READ)
	if refusal != nil || err != nil {
		return &ScriptListReply{Refusal: refusal}, err
	}
	copied, err := self.copyFor(ctx, place)
	if err != nil {
		return nil, err
	}
	if copied != nil {
		defer copied.Close()
		return scriptCopyList(copied, place.Path)
	}
	if entries := scriptGeneratedEntries(place.Path); entries != nil {
		return &ScriptListReply{Entries: entries}, nil
	}
	listing, err := repo.List(ctx, place.readArgs())
	if err != nil {
		if refusal := scriptRefusalOf(err); refusal != nil {
			return &ScriptListReply{Refusal: refusal}, nil
		}
		return nil, harnessEvsError(err)
	}
	reply := &ScriptListReply{Entries: []*ScriptEntry{}}
	if place.Path == "" && place.Ref == "" && slices.Contains(scriptGitKinds, self.network.RepoKind(place.RepoId)) {
		reply.Entries = append(reply.Entries, &ScriptEntry{Name: scriptGitName, Folder: true, Generated: true})
	}
	for _, entry := range listing.Entries {
		reply.Entries = append(reply.Entries, &ScriptEntry{Name: string(entry.Name), Folder: entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY})
	}
	return reply, nil
}

func scriptVersionOf(info *EvsFileInfo) *ScriptVersion {
	version := &ScriptVersion{Version: info.Version, PushId: info.PushId, ByteCount: int64(info.Size)}
	if !info.Time.IsZero() {
		version.TimeMillis = info.Time.UnixMilli()
	}
	return version
}

func (self *scriptFiles) stat(ctx context.Context, params *ScriptStatParams) (*ScriptStatReply, error) {
	repo, refusal, err := self.repoOf(params.RepoId, protocol.AclAction_ACL_ACTION_READ)
	if refusal != nil || err != nil {
		return &ScriptStatReply{Refusal: refusal}, err
	}
	copied, err := self.copyFor(ctx, &params.ScriptPlace)
	if err != nil {
		return nil, err
	}
	if copied != nil {
		defer copied.Close()
		return scriptCopyStat(copied, params.Path)
	}
	if content := self.generatedGit(params.RepoId, params.Path); content != nil {
		return &ScriptStatReply{Version: &ScriptVersion{ByteCount: int64(len(content))}}, nil
	}
	args := params.readArgs()
	if params.Sized {
		// refused for its size, which is all that is asked, before any of its content is read
		args.MaxByteCount = 1
		info, err := harnessQueuedReads{harnessEvsRepo: repo}.ReadHead(ctx, args, io.Discard)
		if large := (*EvsReadTooLargeError)(nil); errors.As(err, &large) {
			info, err = large.Info, nil
		}
		if err == nil {
			return &ScriptStatReply{Version: scriptVersionOf(info)}, nil
		}
		if refusal := scriptRefusalOf(err); refusal != nil {
			return &ScriptStatReply{Refusal: refusal}, nil
		}
		return nil, harnessEvsError(err)
	}
	args.VersionCount, args.NewestLife = 1, true
	history, err := repo.History(ctx, args)
	if err != nil {
		if refusal := scriptRefusalOf(err); refusal != nil {
			return &ScriptStatReply{Refusal: refusal}, nil
		}
		return nil, harnessEvsError(err)
	}
	if len(history.Versions) == 0 || history.Versions[0].Removed {
		return &ScriptStatReply{Refusal: &ScriptRefusal{Kind: ScriptAbsent}}, nil
	}
	newest := history.Versions[0]
	return &ScriptStatReply{Version: &ScriptVersion{Version: newest.Version, PushId: newest.PushId, TimeMillis: newest.Time.UnixMilli()}}, nil
}

// Keeps the bytes of one part of what is written to it.
type scriptPart struct {
	content bytes.Buffer
	skip    int64
	left    int64
}

func (self *scriptPart) Write(data []byte) (int, error) {
	count := len(data)
	skipped := min(self.skip, int64(count))
	self.skip -= skipped
	kept := data[skipped:]
	kept = kept[:min(self.left, int64(len(kept)))]
	self.left -= int64(len(kept))
	self.content.Write(kept)
	return count, nil
}

func (self *scriptFiles) read(ctx context.Context, params *ScriptReadParams) (*ScriptReadReply, error) {
	repo, refusal, err := self.repoOf(params.RepoId, protocol.AclAction_ACL_ACTION_READ)
	if refusal != nil || err != nil {
		return &ScriptReadReply{Refusal: refusal}, err
	}
	if params.Offset < 0 {
		return nil, errScriptParams
	}
	copied, err := self.copyFor(ctx, &params.ScriptPlace)
	if err != nil {
		return nil, err
	}
	if copied != nil {
		defer copied.Close()
		if params.Older != 0 {
			// git has the older versions of these
			return &ScriptReadReply{Refusal: &ScriptRefusal{Kind: ScriptAbsent}}, nil
		}
		return self.copyRead(copied, params)
	}
	if content := self.generatedGit(params.RepoId, params.Path); content != nil {
		return &ScriptReadReply{Version: &ScriptVersion{ByteCount: int64(len(content))}, Content: content}, nil
	}
	args := params.readArgs()
	args.MaxByteCount, args.Version = self.settings.FileByteCount, params.Older
	part := &scriptPart{skip: params.Offset, left: self.settings.PartByteCount}
	info, err := harnessQueuedReads{harnessEvsRepo: repo}.ReadHead(ctx, args, part)
	if err != nil {
		if refusal := scriptRefusalOf(err); refusal != nil {
			return &ScriptReadReply{Refusal: refusal}, nil
		}
		return nil, harnessEvsError(err)
	}
	if 0 < params.Offset && params.Version != info.Version {
		return &ScriptReadReply{Refusal: &ScriptRefusal{Kind: ScriptChanged}}, nil
	}
	return &ScriptReadReply{Version: scriptVersionOf(info), Content: part.content.Bytes()}, nil
}

// Why an agent's change may not go into a repo that others read, nil where it may.
func (self *scriptFiles) sharedRefusal(repoId Id, change *ScriptChange) error {
	if !self.agent || !harnessEvsShared(self.network.RepoKind(repoId)) {
		return nil
	}
	if harnessAgentConfigPath(self.network.Ingest(), change.Path) || self.isInstruction != nil && self.isInstruction(repoId, change.Path) {
		return errScriptInstructions
	}
	matches, err := self.network.ScanSharedWrite(change.Content)
	if err != nil {
		return errHarnessEvsUnchecked
	}
	if 0 < len(matches) {
		return errScriptSecret
	}
	return nil
}

func (self *scriptFiles) save(ctx context.Context, params *ScriptSaveParams) (*ScriptSaveReply, error) {
	repo, refusal, err := self.repoOf(params.RepoId, protocol.AclAction_ACL_ACTION_WRITE)
	if refusal != nil || err != nil {
		return &ScriptSaveReply{Refusal: refusal}, err
	}
	if self.isGit(ctx, params.RepoId) {
		copied, err := self.openCopy(ctx, params.RepoId)
		if err != nil {
			return nil, err
		}
		if copied == nil {
			return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: ScriptUncopied}}, nil
		}
		defer copied.Close()
		if self.agentCopy == nil {
			return scriptCopySave(copied, params.Changes)
		}
		for _, change := range params.Changes {
			// others read it as soon as it is pushed
			if err := self.sharedRefusal(params.RepoId, change); err != nil {
				return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Path: change.Path, Text: err.Error()}}, nil
			}
		}
		reply, err := scriptCopySave(copied, params.Changes)
		if err == nil && reply.Refusal == nil {
			reply.Untold = self.firstUnpushed(params.RepoId)
		}
		return reply, err
	}
	writes := []*EvsPathWrite{}
	for _, change := range params.Changes {
		if scriptIsGitPath(change.Path) {
			return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Path: change.Path, Text: errScriptGit.Error()}}, nil
		}
		path, err := harnessEvsPath(change.Path, false)
		if err != nil && !utf8.ValidString(change.Path) {
			return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Path: change.Path, Text: errScriptName.Error()}}, nil
		}
		if err != nil {
			return nil, err
		}
		if err := self.sharedRefusal(params.RepoId, change); err != nil {
			return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Path: path, Text: err.Error()}}, nil
		}
		// a file that wasn't there may have been before, which is as good as never
		write := &EvsPathWrite{Path: path, Remove: change.Remove, IfVersion: &change.BaseVersion}
		if change.BaseVersion != 0 {
			write.IfVersion, write.IfBaseVersion, write.IfPushId = nil, &change.BaseVersion, &change.BasePushId
		}
		if change.Folder {
			// evs itself refuses it while something is in it
			write.IfVersion, write.IfBaseVersion, write.IfPushId = nil, nil, nil
		}
		if !change.Remove {
			write.Content = bytes.NewReader(change.Content)
			write.Options = &EvsWriteOptions{}
		}
		writes = append(writes, write)
	}
	if len(writes) == 0 {
		return &ScriptSaveReply{}, nil
	}
	// the taint of an agent's runs is sealed by the guard in ctx (EvsRepo.admitWrites)
	written, err := repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: writes, AgentId: self.agentId, saves: true, insists: true})
	if err != nil {
		if errors.Is(err, ErrEvsGitRef) {
			// git has begun to write it since the script saw it
			return &ScriptSaveReply{Refusal: &ScriptRefusal{Kind: ScriptUncopied}}, nil
		}
		if refusal := scriptRefusalOf(err); refusal != nil {
			return &ScriptSaveReply{Refusal: refusal}, nil
		}
		return nil, harnessEvsError(err)
	}
	reply := &ScriptSaveReply{}
	for i, change := range params.Changes {
		reply.Versions = append(reply.Versions, &ScriptVersion{Version: written.PathVersions[i], PushId: written.PushId, ByteCount: int64(len(change.Content)), TimeMillis: self.clock.Now().UnixMilli()})
	}
	return reply, nil
}
