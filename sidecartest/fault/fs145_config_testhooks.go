//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The cloud fixture persists the member's two disclosure decisions in a
// private versioned file. The real config store checks the writer and base.

package fault

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"

	"github.com/urnetwork/sidecar"
)

// One path, one writer, immutable bytes for each successful write.
type fs145ConfigFile struct {
	writer sidecar.Id

	stateLock sync.Mutex
	versions  [][]byte
}

// The store reads newest first and checks each signer against the signed admission log.
func (self *fs145ConfigFile) History(ctx context.Context, args *sidecar.EvsReadArgs) (*sidecar.EvsHistory, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if args.Path != sidecar.MemberHarnessConfigPath || len(self.versions) == 0 {
		return nil, sidecar.ErrEvsPathAbsent
	}
	history := &sidecar.EvsHistory{Path: args.Path, HeadVersion: uint64(len(self.versions)), Whole: true}
	for i := len(self.versions); i > 0; i-- {
		history.Versions = append(history.Versions, &sidecar.EvsHistoryVersion{Version: uint64(i), SignerSidecarId: self.writer})
	}
	return history, nil
}

// Copy the requested version outside the lock.
func (self *fs145ConfigFile) ReadHead(ctx context.Context, args *sidecar.EvsReadArgs, out io.Writer) (*sidecar.EvsFileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	if args.Path != sidecar.MemberHarnessConfigPath || args.Version == 0 || args.Version > uint64(len(self.versions)) {
		self.stateLock.Unlock()
		return nil, sidecar.ErrEvsPathAbsent
	}
	data := self.versions[args.Version-1]
	self.stateLock.Unlock()
	if _, err := io.Copy(out, bytes.NewReader(data)); err != nil {
		return nil, err
	}
	return &sidecar.EvsFileInfo{Path: args.Path, Version: args.Version, SignerSidecarId: self.writer, Size: uint64(len(data))}, nil
}

// Refuse a stale base before publishing the next version.
func (self *fs145ConfigFile) WritePaths(ctx context.Context, args *sidecar.EvsWritePathsArgs) (*sidecar.EvsWritePathsResult, error) {
	if len(args.Writes) != 1 || args.Writes[0].Path != sidecar.MemberHarnessConfigPath {
		return nil, errors.New("expected one member config write")
	}
	write := args.Writes[0]
	if write.Content == nil || write.IfBaseVersion == nil {
		return nil, errors.New("expected the member config and its base version")
	}
	data := make([]byte, write.Content.Size())
	if _, err := io.ReadFull(io.NewSectionReader(write.Content, 0, int64(len(data))), data); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if *write.IfBaseVersion != uint64(len(self.versions)) {
		return nil, sidecar.ErrEvsPathMoved
	}
	self.versions = append(self.versions, data)
	version := uint64(len(self.versions))
	return &sidecar.EvsWritePathsResult{Version: version, PathVersions: []uint64{version}}, nil
}
