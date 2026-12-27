//go:build !ios_extension

// The signed deposit entries an eraser needs before destroying a mailbox message (§15.7, FS-13).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The versions of the requested deposits of one repo.
type mailEraseDeposits interface {
	Depositors(ctx context.Context) ([]Id, error)
	// A walk of each of messageIds' deposits on depositorId's ref, begun and held to the signed ref, whether it stands or
	// a CONSUME followed it. Each version names one slot and its signed, padded plaintext size.
	depositWalks(ctx context.Context, depositorId Id, messageIds []Id, stretches func(ctx context.Context) ([]*evsErasedStretch, error)) ([]*mailDepositWalk, error)
}

// The walk of one message's deposit.
type mailDepositWalk struct {
	messageId Id
	walk      *evsEraseWalk
}

// Finds every slot that held these deposits, including the original behind a signed CONSUME whose slot delete may
// still be outstanding on another device. The signed ref walk independently names the entries that must stand.
func (self *mailIngestEvsRepo) depositWalks(ctx context.Context, depositorId Id, messageIds []Id, stretches func(ctx context.Context) ([]*evsErasedStretch, error)) ([]*mailDepositWalk, error) {
	refId := EvsDepositRefId(self.repo.repoId, depositorId)
	standing, err := self.repo.standingDeposits(ctx, depositorId)
	if err != nil {
		return nil, err
	}
	creations := make(map[Id][]byte, len(standing))
	for _, deposit := range standing {
		id, err := IdFromBytes(deposit.EntryId)
		if err != nil {
			return nil, fmt.Errorf("%w: a deposit cursor's entry", ErrSidecarStoreFailed)
		}
		creations[id] = deposit.PushId
	}
	walks := []*mailDepositWalk{}
	for _, messageId := range messageIds {
		creatingPush, stands := creations[messageId]
		token := EvsToken(messageId)
		walk := &evsEraseWalk{
			path: string(token[:]), pageVersionCount: max(self.repo.client.settings.ErasePortionKeyCount, 1), stretches: stretches,
			read: func(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
				return self.repo.historyAt(ctx, refId, args, EvsTokenPath{token}, nil)
			},
			check: func(version *EvsHistoryVersion) error {
				if version.kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || len(version.SlotIds) != 1 || version.SlotIds[0] == (Id{}) {
					return fmt.Errorf("%w: a deposit needs one file slot", ErrMailNotShreddable)
				}
				return nil
			},
		}
		err := walk.begin(ctx)
		if errors.Is(err, ErrEvsPathAbsent) && !stands {
			continue
		}
		if err != nil {
			return nil, err
		}
		if walk.newest == nil {
			return nil, fmt.Errorf("%w: incomplete deposit history", ErrEvsReplyInvalid)
		}
		if walk.newest.Removed == stands || (stands && !bytes.Equal(walk.newest.PushId[:], creatingPush)) {
			return nil, fmt.Errorf("%w: the deposit history disagrees with its signed ref", ErrEvsReplyInvalid)
		}
		walks = append(walks, &mailDepositWalk{messageId: messageId, walk: walk})
	}
	return walks, nil
}
