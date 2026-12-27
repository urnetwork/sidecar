//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The enclave entries of the member's record in the cloud world: the product's recorder over entries kept in memory, as
// the member's vault would hold them (DESIGN-COMPUTE §11.12).

package sidecartest

import (
	"context"
	"slices"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

type cloudWorldEnclaveRecord struct {
	stateLock sync.Mutex
	entries   []*sidecar.RecordReadEntry
	bodies    []*protocol.EnclaveEntryBody
}

// The record as a wizard of the device writerId writes it and reads it back.
func (self *cloudWorldEnclaveRecord) member(writerId sidecar.Id, files *sidecar.EnclaveSettingsStore, clock Clock) *sidecar.CloudEnclaveRecord {
	return &sidecar.CloudEnclaveRecord{
		Recorder: &sidecar.EnclaveRecorder{Store: files, Append: func(draft *sidecar.RecordDraft) ([]*sidecar.RecordEntryRef, error) {
			encoded, err := proto.Marshal(draft.Body)
			if err != nil {
				return nil, err
			}
			body := &protocol.EnclaveEntryBody{}
			if err := proto.Unmarshal(encoded, body); err != nil {
				return nil, err
			}
			header := &protocol.RecordHeader{WriterSidecarId: writerId.Bytes(), Kind: uint32(draft.Kind), TimeMillis: clock.Now().UnixMilli()}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.bodies = append(self.bodies, body)
			self.entries = append(self.entries, &sidecar.RecordReadEntry{
				EntryId: sidecar.NewId(), Header: &sidecar.StoredRecordHeader{Header: header}, Body: encoded, State: sidecar.RecordEntryLive,
			})
			return nil, nil
		}},
		Entries: func(ctx context.Context) ([]*sidecar.RecordReadEntry, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return slices.Clone(self.entries), nil
		},
	}
}

// What the member's record says of its agents' enclaves, the oldest first.
func (self *CloudWorld) EnclaveEntries() []*protocol.EnclaveEntryBody {
	self.record.stateLock.Lock()
	defer self.record.stateLock.Unlock()
	return slices.Clone(self.record.bodies)
}
