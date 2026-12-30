//go:build (unix || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The daemon's side of a script's files (script_files.go): the methods that ur bash in a terminal calls, and the working
// copies that git runs in there (script_files_copy.go).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"
	"time"
)

var errScriptFault = errors.New("the daemon failed at this by a fault of its own, which its log has")

func init() {
	scriptGuardRefusals = []error{errDaemonContentUntold, errDaemonContentVault, errDaemonContentUnnamed}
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
			caller := scriptCallerName(ctx, call, files.agent)
			files.copies, files.kept = scriptCopiesDirectory(call.Sidecar, call.NetworkId, caller), scriptDirectory(call.Sidecar, "scripts-kept", call.NetworkId, caller)
			return scriptServeGuarded(call.Sidecar.log, func() (any, error) { return serve(ctx, files, call.Params) })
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
		method(DaemonMethodScriptRepos, func(ctx context.Context, files *scriptFiles, _ json.RawMessage) (any, error) {
			return files.repos(ctx), nil
		}),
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

// Serves one call of a script. A fault of ours in it is the call's error and has its place in the log, since the daemon
// goes on for everybody else. The panic's own words may have some of a file in them, and are left out.
func scriptServeGuarded(log Logger, serve func() (any, error)) (reply any, err error) {
	defer func() {
		if value := recover(); value != nil {
			log.Errorf("[script]a call of a script failed by a fault here: %T\n%s", value, debug.Stack())
			reply, err = nil, errScriptFault
		}
	}()
	return serve()
}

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
	return scriptDirectory(sidecar, "scripts", networkId, caller)
}

// A caller's folder in the device's own state, "" where it keeps none.
func scriptDirectory(sidecar *Sidecar, name string, networkId Id, caller string) string {
	directory := sidecar.instance.stateDirectory()
	if directory == "" {
		return ""
	}
	return filepath.Join(directory, name, networkId.String(), caller)
}

// Moves what stands in a repository's folder out of git's way, to where nothing takes it away, and answers where that is.
// Nobody looks whether evs has all of it: a commit, a branch or a file that is only there may be among it.
func (self *scriptFiles) setAside(directory string) (kept string, err error) {
	if self.kept == "" {
		return "", errScriptNoCopy
	}
	if err := os.MkdirAll(self.kept, 0o700); err != nil {
		return "", err
	}
	kept = filepath.Join(self.kept, filepath.Base(directory)+"-"+strconv.FormatInt(self.clock.Now().UnixMilli(), 10))
	return kept, os.Rename(directory, kept)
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
	if params.Git || self.isGit(ctx, params.RepoId) || harnessRepoMode(ctx, self.network, params.RepoId) == scriptRefModeGit {
		copied, err := self.openCopy(ctx, params.RepoId)
		if err != nil {
			return nil, err
		}
		if copied != nil {
			copied.Close()
			if self.hasClone(ctx, params.RepoId) {
				return reply, nil
			}
			// the history of when it was one of files
			if reply.Kept, err = self.setAside(reply.Directory); err != nil {
				return nil, err
			}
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
	made := filepath.Join(reply.Directory, scriptGitName, scriptHistoryName)
	version := strconv.FormatUint(listing.HeadVersion, 10)
	if content, err := os.ReadFile(made); err == nil && string(content) == version {
		return reply, nil
	}
	// all of it is evs's, so that nothing is lost with an older one
	if err := os.RemoveAll(reply.Directory); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(reply.Directory, 0o700); err != nil {
		return nil, err
	}
	if _, err := exporter.Export(ctx, &EvsExportArgs{Dir: filepath.Join(reply.Directory, scriptGitName), RefNames: [][]byte{[]byte(harnessEvsMainRef)}}); err != nil {
		os.RemoveAll(reply.Directory)
		return nil, harnessEvsError(err)
	}
	if guard := evsContentGuardOf(ctx); guard != nil && guard.contentTainted() {
		// a later call that reads it is tainted by the mark, as this one was
		if err := os.MkdirAll(filepath.Dir(filepath.Join(reply.Directory, filepath.FromSlash(gitUntrustedName))), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(reply.Directory, filepath.FromSlash(gitUntrustedName)), []byte("untrusted\n"), 0o600); err != nil {
			return nil, err
		}
	}
	reply.Reset = true
	return reply, os.WriteFile(made, []byte(version), 0o600)
}

// What gives a repo's history as git: *EvsRepo.
type scriptExporter interface {
	Export(ctx context.Context, args *EvsExportArgs) (*EvsExportResult, error)
}
