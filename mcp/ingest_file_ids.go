//go:build !js && !ios && !android && !sdk_mobile_bind

// Sealed file identities can be as large as the working tree. They never
// share the smaller restart budget for transcript positions and coverage.
package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"

	"github.com/urnetwork/sidecar"
)

// Names are local to the run's own encrypted network store.
func (self *ingestRun) fileIdsName() string {
	return self.runId.String() + "-file-ids"
}

// Reading the map never authorizes a path. A fresh checked restore
// snapshot still has to prove every spelling before it can be used.
func (self *ingestRun) loadFileIds(store sidecar.SidecarStore, limit int64) {
	expected := self.state.FileIdsSha256
	if len(expected) != sha256.Size || limit <= 0 {
		return
	}
	reader, err := store.Open(self.fileIdsName())
	if err != nil {
		return
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || int64(len(data)) > limit {
		return
	}
	digest := sha256.Sum256(data)
	if !bytes.Equal(digest[:], expected) {
		return
	}
	ids := map[string]sidecar.Id{}
	if json.Unmarshal(data, &ids) != nil {
		return
	}
	for name, id := range ids {
		if name == "" || id == (sidecar.Id{}) {
			return
		}
	}
	self.fileIds = ids
}

// Publish the identities before the small checkpoint. A crash between
// the two commits leaves a digest mismatch, so the next startup cannot
// use a stale identity. A failed or oversized map omits the reference
// while allowing the transcript position to advance.
func (self *ingestRun) saveFileIdsWithLock(store sidecar.SidecarStore, limit int64) {
	self.state.FileIdsSha256 = nil
	self.fileIdsDirty = false
	if len(self.fileIds) == 0 {
		_ = store.Remove(self.fileIdsName())
		return
	}
	data, err := json.Marshal(self.fileIds)
	if err != nil || int64(len(data)) > limit {
		_ = store.Remove(self.fileIdsName())
		return
	}
	if writeRestoreBytes(store, self.fileIdsName(), data) != nil {
		self.fileIdsDirty = true
		return
	}
	digest := sha256.Sum256(data)
	self.state.FileIdsSha256 = digest[:]
}

// Even the optional reference cannot crowd out a full transcript
// checkpoint. Never publish a state the next startup cannot read.
func (self *ingestRun) saveCheckpointWithLock(store sidecar.SidecarStore, limit int64) error {
	state := *self.state
	data, err := json.Marshal(&state)
	if err == nil && int64(len(data)) > limit && len(state.FileIdsSha256) != 0 {
		state.FileIdsSha256 = nil
		data, err = json.Marshal(&state)
	}
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return sidecar.ErrSidecarStoreFailed
	}
	return writeRestoreBytes(store, self.runId.String(), data)
}
