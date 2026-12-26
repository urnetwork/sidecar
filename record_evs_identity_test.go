//go:build !ios_extension

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A push still under way once the keychain holds no identity, as after a lock, a sign-out or the app's end, is answered
// with that, and as no refusal: a refusal would take the journaled push apart.
func TestAPushWithNoIdentityLeftIsNoRefusal(t *testing.T) {
	streams := &RecordEvsStreams{client: &EvsClient{args: &EvsClientArgs{Identity: func() *SidecarIdentity { return nil }}}}
	repoId, migrationId, pin := NewId(), NewId(), &bridge.AuthPin{Version: 1}
	push := &RecordStreamPush{WriterSidecarId: NewId(), Entries: []*RecordStreamEntry{{}}, AuthPin: pin}
	deposit := &RecordStreamDeposit{DepositorSidecarId: NewId(), DepositId: NewId(), AuthPin: pin, Batch: &Blob{}}
	for name, send := range map[string]func() error{
		"a push": func() error {
			_, err := streams.Append(t.Context(), repoId, push)
			return err
		},
		"a deposit": func() error {
			_, err := streams.Deposit(t.Context(), repoId, deposit)
			return err
		},
		"a merge's push": func() error {
			_, err := streams.AppendMerged(t.Context(), repoId, migrationId, push)
			return err
		},
		"a merge's deposit": func() error {
			_, err := streams.MergeDeposit(t.Context(), repoId, migrationId, deposit)
			return err
		},
		"a merge's read": func() error {
			return streams.ReadMergeDeposits(t.Context(), repoId, NewId(), migrationId, nil)
		},
		"a merge's consume": func() error {
			_, err := streams.ConsumeMerge(t.Context(), repoId, migrationId, &RecordStreamConsume{DepositorSidecarId: NewId()})
			return err
		},
	} {
		err := send()
		if _, refusal := RecordStreamRefusalCode(err); !errors.Is(err, ErrSidecarNoIdentity) || refusal {
			t.Errorf("%s: %v", name, err)
		}
	}
}
