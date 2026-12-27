//go:build !ios_extension

// A file write whose verified base reads ErrEvsErased starts a checkpoint. Its signed file id, mode and base
// version still identify the file for the path CAS. The replacement has a fresh slot and key even on a versionless
// path. A git-mode rekey requires the original blob to preserve its oid. A write over a version a re-seed brought back
// without its content (evs_read_lacking.go) starts a checkpoint in the same way, so no chain of it goes on, and gives
// the file its content back.

package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The sealed fields of verified, a standing version whose key a committed ERASE destroyed: what a checkpoint over it
// keeps (see the file header). Fields that do not open alarm tamper, as reconstruction's do.
func (self *EvsRepo) erasedBaseFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*protocol.EvsSealedFields, error) {
	manifest, err := result.keys.manifest(ctx, verified.Statement.Push.GetGeneration())
	if err != nil {
		return nil, err
	}
	entry := verified.Entry
	var fields *protocol.EvsSealedFields
	if entry.GetVersioning() == 0 {
		fields, err = EvsOpenFields(manifest, entry.GetSealedFields())
	} else {
		fields, err = EvsOpenFieldsFormat2(manifest, entry.GetSealedFields(), entry.GetVersioning())
	}
	if err != nil {
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		return nil, err
	}
	return fields, nil
}

// The sealed fields a checkpoint over a version without content keeps: the version's own, or fresh, a new file's, where
// its entry version came back as zeros and so names none.
func (self *EvsRepo) lackingBaseFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, fresh *protocol.EvsSealedFields) (*protocol.EvsSealedFields, error) {
	if verified.Lacking != nil && verified.Lacking.Withheld {
		return proto.Clone(fresh).(*protocol.EvsSealedFields), nil
	}
	return self.erasedBaseFields(ctx, result, verified)
}
