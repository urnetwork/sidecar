//go:build !ios_extension && !sidecar_http

// Resolve a relative path only within the particular session selected
// by the person. The model's workspace stays bounded on every platform.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io/fs"

	"github.com/urnetwork/sidecar/protocol"
)

// An immutable identity, rechecked against the live agent each time.
type fileWorkspaceTarget struct {
	owner    *Sidecar
	agent    *harnessAgent
	device   Id
	settings *FileEditorSettings
}

// Resolve the named agent without pinning the Harness's state lock.
func (self *Sidecar) fileWorkspace(agentId string, settings *FileEditorSettings) (*fileWorkspaceTarget, error) {
	identity := self.Identity()
	id, err := ParseId(agentId)
	if err != nil || id == (Id{}) || identity == nil {
		return nil, errHarnessDesignNotAllowed
	}
	harness, err := self.Harness()
	if err != nil || harness == nil {
		return nil, errHarnessDesignNotAllowed
	}
	harness.stateLock.Lock()
	agent := harness.agents[id]
	harness.stateLock.Unlock()
	if agent == nil || agent.workspace == nil || agent.workspace.usable() != nil {
		return nil, errHarnessDesignNotAllowed
	}
	return &fileWorkspaceTarget{owner: self, agent: agent, device: identity.SidecarId, settings: settings}, nil
}

// Never substitute another agent's root or revive a closed workspace.
func (self *fileWorkspaceTarget) check(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := self.owner.fileWorkspace(self.agent.id.String(), self.settings)
	if err != nil || current.agent != self.agent || current.device != self.device {
		return ErrFileHostAway
	}
	relative, err := harnessWorkspacePath(name)
	if err != nil || relative != name || !indexNameAllowed(name) {
		return errHarnessDesignNotAllowed
	}
	return nil
}

// The held row and actual bytes must agree before an edit can start.
func (self *fileWorkspaceTarget) read(ctx context.Context, name string) (*fileEditorVersion, error) {
	if err := self.check(ctx, name); err != nil {
		return nil, err
	}
	workspace := self.agent.workspace
	snapshot := workspace.names.snapshot()
	if snapshot.enclave && (self.agent.profile != HarnessProfileEnclave || snapshot.deviceId != self.device) {
		return nil, ErrFileHostAway
	}
	row := snapshot.paths[name]
	if row == nil || row.file.Kind != "file" {
		return nil, errHarnessDesignNotAllowed
	}
	link := &protocol.FileLink{Kind: 7, Who: 1, Where: snapshot.where(), SidecarId: snapshot.deviceId.Bytes(), FileId: row.file.FileId.Bytes(), Written: name, Path: name}
	version := &fileEditorVersion{path: name, link: link, location: self.agent.name, size: row.file.Size, changedSeconds: row.file.ChangedSeconds}
	if row.file.Size > uint64(self.settings.ReadByteCount) {
		version.viewOnly = "Can't be edited here yet"
		return version, nil
	}
	data, _, err := workspace.ReadFile(name, int64(self.settings.ReadByteCount))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if len(row.digest) > 0 && !bytes.Equal(sum[:], row.digest) || workspace.names.snapshot().paths[name] != row {
		return nil, ErrFileVersionChanged
	}
	if err := self.check(ctx, name); err != nil {
		return nil, err
	}
	link.Sha256 = sum[:]
	version.token, version.data, version.size = fileVersionToken(link), data, uint64(len(data))
	return version, nil
}

// Use the same mutation queue as Pi. The capacity and path checks are
// those of the workspace, and a copy never takes an existing path.
func (self *fileWorkspaceTarget) save(ctx context.Context, base *fileEditorVersion, data []byte) (*fileEditorVersion, error) {
	if err := self.check(ctx, base.path); err != nil {
		return nil, err
	}
	workspace := self.agent.workspace
	var saved *fileEditorVersion
	err := workspace.withMutation(base.path, func() error {
		if err := self.check(ctx, base.path); err != nil {
			return err
		}
		if base.token == "" {
			if workspace.names.snapshot().paths[base.path] != nil {
				return ErrFileVersionChanged
			}
		} else {
			current, err := self.read(ctx, base.path)
			if err != nil {
				return err
			}
			if current.token != base.token {
				return ErrFileVersionChanged
			}
		}
		if err := self.write(ctx, base, data); err != nil {
			return err
		}
		var err error
		saved, err = self.read(ctx, base.path)
		return err
	})
	return saved, err
}

// Query the selected workspace only. Its names and retained turns are
// already scoped by the agent's lifetime, including in a page Worker.
func (self *fileWorkspaceTarget) find(ctx context.Context, args FileFindArgs) (*FileFindResult, error) {
	scope := args.Path
	if scope == "" {
		scope = "."
	}
	names := &self.agent.workspace.names
	settings := DefaultFileFindSettings()
	set, held := names.findSetUnder(scope, settings)
	if !held {
		return nil, fs.ErrNotExist
	}
	result, err := findFileNames(ctx, args, settings, self.owner.fileNow(), []*fileNameSet{set}, &fileFindAccess{turns: names.heldTurns()})
	if err != nil {
		return nil, err
	}
	for _, match := range result.Files {
		if scope != "." {
			match.Path = scope + "/" + match.Path
		}
		if err := self.check(ctx, match.Path); err != nil {
			return nil, err
		}
	}
	return result, nil
}
