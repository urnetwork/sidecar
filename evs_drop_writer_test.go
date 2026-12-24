//go:build !ios_extension

// The stand-in evs writer's pushes of several paths and its drops, for the drop tests of every build.

package sidecar

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Writes each path's content in one push.
func (self *evsTestWriter) writeBeside(t *testing.T, mode uint32, contents map[string]string) {
	t.Helper()
	args := &EvsWritePathsArgs{}
	for path, content := range contents {
		self.server.know(path)
		args.Writes = append(args.Writes, &EvsPathWrite{Path: path, Content: strings.NewReader(content), Mode: mode})
	}
	if _, err := self.repo.WritePaths(t.Context(), args); err != nil {
		t.Fatal(err)
	}
}

// The newest version of path.
func (self *evsTestWriter) newest(path string) uint64 {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return self.world.paths[path].newest
}

// Drops path's history, at once or with a week's window.
func (self *evsTestWriter) drop(t *testing.T, server *evsTestDropServer, path string, now bool) *EvsDropHistoryResult {
	t.Helper()
	server.expectPath(t, path)
	preview, err := self.repo.DropHistoryPreview(t.Context(), &EvsDropPreviewArgs{Paths: []string{path}})
	if err != nil {
		t.Fatal(err)
	}
	args := &EvsDropHistoryArgs{PreviewId: preview.PreviewId, ConfirmPath: path}
	if now {
		args.Now, args.ConfirmNow = true, EvsDropConfirmNow
	}
	result, err := self.repo.DropHistory(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// evs's word on a drop.
func (self *evsTestWriter) dropStatus(drop *EvsDropHistoryResult, state protocol.EvsDropState) *protocol.EvsDropStatus {
	pushed := drop.Pushes[0]
	return &protocol.EvsDropStatus{
		DropId: pushed.DropId.Bytes(), RefId: self.world.refId.Bytes(), PushId: pushed.PushId.Bytes(), Version: pushed.Version,
		NotBeforeMs: pushed.NotBefore.UnixMilli(), State: state,
	}
}
