//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The designation of an indexer enclave in the person's own cloud goes with its machine: while it stands nobody can set
// up another mail computer for the network. A delete ends it before it touches the cloud, so that the question for the
// person's key comes right after their press, and so whatever the cloud then answers: also where the account can't be
// reached any more, or the machine was deleted at Google or Amazon itself. Its device is revoked by then
// (CLOUD_REVOKE_FIRST), so it serves nothing.

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Ends the network's designation of record's enclave, nil where none stands. CLOUD_REVOKE_FIRST while a device of the
// enclave is still let in, ErrSidecarGateDenied where this person is no Owner or Admin. Where the network's log asks for
// the person's key, it is the one ctx carries (WithEnclavePresence), and in a browser the one that its saves ask for.
func (self *Sidecar) cloudEndIndexer(ctx context.Context, record *CloudStackRecord) error {
	enclaveId := *record.EnclaveId
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	if !state.enclaveIndexerNamed(enclaveId) {
		return nil
	}
	if state.enclaveLetIn(enclaveId, self.clock.Now().UnixMilli()) {
		return cloudRefusal(CloudCodeRevokeFirst, "revoke the VM's device before its VM and disk are deleted")
	}
	ctx, err = self.withCloudPresence(ctx, &cloudAct{word: HarnessSaveWordCloudDeleted, record: record})
	if err != nil {
		return err
	}
	return self.retireEnclaveIndexer(ctx, enclaveId)
}

// See cloudWizardNetwork.
func (self *Sidecar) cloudAwaitEnded(ctx context.Context, ended []*bridge.AuthPin) error {
	return self.awaitConfigEntry(ctx, ended)
}

// ctx with what asks for the person's key where a statement of act needs one, by the page's own way where it has one.
func (self *Sidecar) withCloudPresence(ctx context.Context, act *cloudAct) (context.Context, error) {
	presence := self.savePresence.Load()
	if presence == nil || ctx.Value(enclavePresenceKey{}) != nil {
		return ctx, nil
	}
	saving, err := act.saving(self.deviceNames())
	if err != nil {
		return nil, err
	}
	return WithEnclavePresence(ctx, (*presence)(ctx, &HarnessSaveStep{Save: saving.save, Facts: saving.facts})), nil
}

// Whether any device of the enclave is let in at nowMs.
func (self *ConfigState) enclaveLetIn(enclaveId Id, nowMs int64) bool {
	tagId := EnclaveIdTagAtom(enclaveId)
	for sidecarId, row := range self.sidecars {
		if admission, ok := ConfigRowEnclaveAdmission(row); ok && admission.EnclaveTagId == tagId {
			if _, standing := self.standingSidecar(sidecarId, nowMs); standing {
				return true
			}
		}
	}
	return false
}

// Ends the designation of record's enclave where it is an indexer's. It answers whether the designation still stands
// because this person may not end it: that keeps nobody from ending what they pay for. isClaimed is a record that only a
// removed device wrote: its word ends no designation of an enclave that is still let in.
func (self *CloudWizard) endIndexer(ctx context.Context, record *CloudStackRecord, isClaimed bool) (bool, error) {
	if record == nil || record.Kind != CloudKindIndexerEnclave || record.EnclaveId == nil || *record.EnclaveId == (Id{}) {
		return false, nil
	}
	err := self.network.cloudEndIndexer(ctx, record)
	switch {
	case errors.Is(err, ErrSidecarGateDenied):
		return true, nil
	case isClaimed && CloudErrorCode(err) == CloudCodeRevokeFirst:
		return false, nil
	}
	return false, err
}
