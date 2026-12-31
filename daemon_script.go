//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The daemon's side of a script's files (script_files.go): the methods that ur bash in a terminal calls, and the working
// copies that git runs in there (script_files_copy.go).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Adds the daemon guard's refusals to those that a script reads as denied.
func init() {
	scriptGuardRefusals = []error{errDaemonContentUntold, errDaemonContentVault, errDaemonContentUnnamed}
}

// What files.script.copy takes: the repo that git is to work in.
type ScriptCopyParams struct {
	Network string `json:"network,omitempty"`
	RepoId  Id     `json:"repo_id"`
}

// Where git may run for a repo, or why it may not.
type ScriptCopyReply struct {
	Refusal *ScriptRefusal `json:"refusal,omitempty"`
	// The copy's folder on this computer, where git.run runs.
	Directory string `json:"directory,omitempty"`
	// Nothing is there yet: git.run's clone makes it, in the folder's parent under the folder's name.
	Clone bool `json:"clone,omitempty"`
	// It is a repo's history, which git only reads. Its files aren't written out yet where Reset says so.
	History bool `json:"history,omitempty"`
	Reset   bool `json:"reset,omitempty"`
}

// The daemon's methods for a script's files.
func DaemonScriptMethods(settings *ScriptSettings) []*DaemonMethod {
	const day = 24 * time.Hour
	method := func(name string, serve func(ctx context.Context, files *scriptFiles, params json.RawMessage) (any, error)) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Sidecar == nil {
				return nil, errHarnessDesignUnavailable
			}
			files := &scriptFiles{network: &harnessSidecarNetwork{sidecar: call.Sidecar}, clock: call.Sidecar.clock, settings: settings, agent: call.UnderHarness(ctx)}
			names, err := call.Sidecar.PersonRepoNames(ctx)
			if err != nil {
				return nil, err
			}
			files.names = names
			files.isInstruction = func(repoId Id, path string) bool { return call.Sidecar.skillsOwnPath(ctx, repoId, path) }
			if call.Agent != nil {
				files.agentId = call.Agent.Id
			}
			files.copies = scriptCopiesDirectory(call.Sidecar, call.NetworkId, scriptCallerName(ctx, call, files.agent))
			return serve(ctx, files, call.Params)
		}}
	}
	copyMethod := method(DaemonMethodScriptCopy, func(ctx context.Context, files *scriptFiles, params json.RawMessage) (any, error) {
		return scriptServe(ctx, params, files.copy)
	})
	makeCopy, keptLock, networkIdKeptTimes := copyMethod.Handler, sync.Mutex{}, map[Id]time.Time{}
	copyMethod.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
		reply, err := makeCopy(ctx, call)
		if err != nil {
			return nil, err
		}
		// at most once a day for each network, after a copy is on its way
		keptLock.Lock()
		due := day < call.Sidecar.clock.Now().Sub(networkIdKeptTimes[call.NetworkId])
		if due {
			networkIdKeptTimes[call.NetworkId] = call.Sidecar.clock.Now()
		}
		keptLock.Unlock()
		if due {
			keepScriptCopies(ctx, call.Sidecar, call.NetworkId, settings)
		}
		return reply, nil
	}
	// an export is as long as the repo's history
	copyMethod.Long = true
	return []*DaemonMethod{
		copyMethod,
		method(DaemonMethodScriptRepos, func(_ context.Context, files *scriptFiles, _ json.RawMessage) (any, error) { return files.repos(), nil }),
		method(DaemonMethodScriptList, func(ctx context.Context, files *scriptFiles, params json.RawMessage) (any, error) {
			return scriptServe(ctx, params, files.list)
		}),
		method(DaemonMethodScriptStat, func(ctx context.Context, files *scriptFiles, params json.RawMessage) (any, error) {
			return scriptServe(ctx, params, files.stat)
		}),
		method(DaemonMethodScriptRead, func(ctx context.Context, files *scriptFiles, params json.RawMessage) (any, error) {
			return scriptServe(ctx, params, files.read)
		}),
		method(DaemonMethodScriptSave, func(ctx context.Context, files *scriptFiles, params json.RawMessage) (any, error) {
			return scriptServe(ctx, params, files.save)
		}),
	}
}

// Decodes a method's params into what serve takes; params that aren't that JSON are refused before serve runs.
func scriptServe[P any, R any](ctx context.Context, params json.RawMessage, serve func(ctx context.Context, params *P) (*R, error)) (any, error) {
	in := new(P)
	if err := json.Unmarshal(params, in); err != nil {
		return nil, errScriptParams
	}
	return serve(ctx, in)
}

// Whose copies a call's are: the run's that its process is of, or the person's.
func scriptCallerName(ctx context.Context, call *DaemonCall, agent bool) string {
	if !agent {
		return scriptPersonName
	}
	if call.Hello != nil && 0 < call.Hello.PeerPid {
		if run, err := call.Sidecar.AgentsAncestorRun(ctx, int(call.Hello.PeerPid)); err == nil && 0 < len(run.Runs) {
			return run.Runs[len(run.Runs)-1].String()
		}
	}
	return scriptAgentName
}

// Where a caller's copies are, "" for a device whose state is on no disk.
func scriptCopiesDirectory(sidecar *Sidecar, networkId Id, caller string) string {
	directory := sidecar.instance.stateDirectory()
	if directory == "" {
		return ""
	}
	return filepath.Join(directory, scriptCopiesName, networkId.String(), caller)
}

// Makes the way for git in a repo's folder: for a git repo the folder its clone goes in, and for any other the export of
// its history, unless one stands that is still its newest.
func (self *scriptFiles) copy(ctx context.Context, params *ScriptCopyParams) (*ScriptCopyReply, error) {
	repo, refusal, err := self.repoOf(params.RepoId, scriptReads)
	if refusal != nil || err != nil {
		return &ScriptCopyReply{Refusal: refusal}, err
	}
	if self.copies == "" || !slices.Contains(scriptGitKinds, self.network.RepoKind(params.RepoId)) {
		return &ScriptCopyReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Text: errScriptNoCopy.Error()}}, nil
	}
	if err := os.MkdirAll(self.copies, 0o700); err != nil {
		return nil, err
	}
	reply := &ScriptCopyReply{Directory: filepath.Join(self.copies, params.RepoId.String())}
	isGit, err := self.isGitAsked(ctx, params.RepoId)
	if errors.Is(err, errHarnessModeUnknown) {
		return &ScriptCopyReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Text: err.Error()}}, nil
	}
	if err != nil {
		return nil, err
	}
	release, err := scriptCopyPlaces.take(ctx, reply.Directory)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := restoreScriptCopy(reply.Directory); err != nil {
		return nil, err
	}
	if isGit && self.hasClone(params.RepoId) {
		return reply, nil
	}
	isAlone := func(directory string) bool { return isScriptExportAlone(ctx, directory) }
	stays := &ScriptCopyReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Text: fmt.Sprintf(scriptCopyStaysText, reply.Directory)}}
	if isGit {
		// an export from when the repository was taken for one of files gives way to the clone, and nothing else does
		if !isScriptCopyEmpty(reply.Directory) && !isAlone(reply.Directory) {
			return stays, ctx.Err()
		}
		if err := removeScriptCopy(reply.Directory, isAlone); errors.Is(err, errScriptCopyStays) {
			return stays, ctx.Err()
		} else if err != nil {
			return nil, err
		}
		reply.Clone = true
		return reply, nil
	}
	reply.History = true
	exporter, ok := repo.(scriptExporter)
	if !ok {
		return &ScriptCopyReply{Refusal: &ScriptRefusal{Kind: ScriptDenied, Text: errScriptNoCopy.Error()}}, nil
	}
	listing, err := repo.List(ctx, &EvsReadArgs{})
	if err != nil {
		if refusal := scriptRefusalOf(err); refusal != nil {
			return &ScriptCopyReply{Refusal: refusal}, nil
		}
		return nil, harnessEvsError(err)
	}
	version := strconv.FormatUint(listing.HeadVersion, 10)
	if mark, _, _ := readScriptExportMark(reply.Directory); mark == version {
		return reply, nil
	}
	// the repository may be one that git writes whose mode isn't known now, and what stands there its clone
	if !isScriptCopyEmpty(reply.Directory) && !isAlone(reply.Directory) {
		return stays, ctx.Err()
	}
	// made beside its place and moved there whole, so that no stop leaves a part of one
	part := reply.Directory + scriptCopyPartSuffix
	if err := removeScriptCopy(reply.Directory, isAlone); errors.Is(err, errScriptCopyStays) {
		return stays, ctx.Err()
	} else if err != nil {
		return nil, err
	}
	if err := errors.Join(os.RemoveAll(part), os.Mkdir(part, 0o700)); err != nil {
		return nil, err
	}
	defer os.RemoveAll(part)
	if _, err := exporter.Export(ctx, &EvsExportArgs{Dir: filepath.Join(part, scriptGitName), RefNames: [][]byte{[]byte(harnessEvsMainRef)}}); err != nil {
		return nil, harnessEvsError(err)
	}
	if guard := evsContentGuardOf(ctx); guard != nil && guard.contentTainted() {
		// a later call that reads it is tainted by the mark, as this one was
		if err := os.MkdirAll(filepath.Dir(filepath.Join(part, filepath.FromSlash(gitUntrustedName))), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(part, filepath.FromSlash(gitUntrustedName)), []byte("untrusted\n"), 0o600); err != nil {
			return nil, err
		}
	}
	if err := writeScriptExportMark(part, version); err != nil {
		return nil, err
	}
	reply.Reset = true
	return reply, os.Rename(part, reply.Directory)
}

// What gives a repo's history as git: *EvsRepo.
type scriptExporter interface {
	Export(ctx context.Context, args *EvsExportArgs) (*EvsExportResult, error)
}
