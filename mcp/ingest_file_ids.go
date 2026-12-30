//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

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

// Puts the identities in the batch of the small checkpoint that names
// them, first, so a store that keeps no batch whole has a digest mismatch
// where a crash comes between the two, and the next startup cannot use a
// stale identity. An oversized map omits the reference while allowing the
// transcript position to advance.
func (self *ingestRun) putFileIdsWithLock(batch *sidecar.SidecarStoreBatch, store sidecar.SidecarStore, limit int64) {
	self.state.FileIdsSha256 = nil
	data, err := json.Marshal(self.fileIds)
	if len(self.fileIds) == 0 || err != nil || int64(len(data)) > limit {
		batch.Remove(store, self.fileIdsName())
		return
	}
	batch.Put(store, self.fileIdsName(), data)
	digest := sha256.Sum256(data)
	self.state.FileIdsSha256 = digest[:]
}

// Even the optional reference cannot crowd out a full transcript
// checkpoint. Never publish a state the next startup cannot read.
func (self *ingestRun) encodeCheckpointWithLock(limit int64) ([]byte, error) {
	state := *self.state
	data, err := json.Marshal(&state)
	if err == nil && int64(len(data)) > limit && len(state.FileIdsSha256) != 0 {
		state.FileIdsSha256 = nil
		data, err = json.Marshal(&state)
	}
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, sidecar.ErrSidecarStoreFailed
	}
	return data, nil
}

// Writes the run's checkpoint, and its identities where they changed, as
// one batch. The two stay to be written after an error.
func (self *ingestRun) saveWithLock(store sidecar.SidecarStore, idsLimit int64, limit int64) error {
	held := self.state.FileIdsSha256
	var encodeErr error
	err := sidecar.CommitSidecarStoreBatch(store, func(batch *sidecar.SidecarStoreBatch) {
		if self.fileIdsDirty {
			self.putFileIdsWithLock(batch, store, idsLimit)
		}
		var data []byte
		if data, encodeErr = self.encodeCheckpointWithLock(limit); encodeErr == nil {
			batch.Put(store, self.runId.String(), data)
		}
	})
	if err == nil {
		err = encodeErr
	}
	if err != nil {
		self.state.FileIdsSha256 = held
		return err
	}
	self.dirty, self.fileIdsDirty = false, false
	return nil
}
