//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
)

// While the storage moves, a send whose answer was lost and an act that was refused stay what they are, also beside an
// error of a store that is out of reach. The same errors of a store say that the storage is moving without them.
func TestStorageFailureLeavesLostAnswersAndRefusals(t *testing.T) {
	sidecar := newTestSidecar(t)
	sidecar.storageJoin().rebinding.Store(true)
	sidecar.storageJoin().switchingSince = sidecar.clock.Now()
	receiver := &mailRemoteSidecarCaller{binding: &mailRemoteSidecar{}, receiver: MailPlaceReceiver{SidecarId: NewId(), Name: "Studio"}}
	outOfReach := []error{
		ErrStorageStoreUnreachable, ErrRecordVaultNotReady, ErrRecordVaultKeyWaiting, ErrThreadVaultUnavailable, ErrSidecarActNoAuthority, ErrGkmUnavailable,
		receiver.offline(errors.New("no listener")),
	}
	for _, failure := range outOfReach {
		if err := sidecar.StorageFailure(failure); !errors.Is(err, failure) || RecordVaultWaitingReason(err) != StorageSwitching {
			t.Errorf("%v is answered as %v", failure, err)
		}
	}

	others := map[string][]error{
		"unknown": {
			context.DeadlineExceeded, context.Canceled, ErrSidecarStoreUncertain, ErrSidecarActPending, errAnswerLost,
			ErrBridgeFileUncertain, ErrMailSendUncertain, ErrMailConfigUncertain, ErrMailUnsubscribeUncertain, ErrEvsGitOutcomePending,
			errHarnessEvsUncertain, errServiceEffectUncertain, errCalendarDispatchUncertain, errFileSaveUnconfirmed, ErrNetworkDisclosureUnconfirmed,
		},
		"refused": {
			ErrSidecarActMode, ErrSidecarActPresence, ErrSidecarActRefused, ErrSidecarActState, ErrSidecarDevicesPrecondition, errInsufficientRights,
		},
	}
	for name, errs := range others {
		for _, other := range errs {
			for _, beside := range outOfReach {
				for _, failure := range []error{fmt.Errorf("%w: %w", other, beside), errors.Join(beside, other)} {
					if err := sidecar.StorageFailure(failure); err != failure || RecordVaultWaitingReason(err) != "" {
						t.Errorf("%s: %v is answered as %v", name, failure, err)
					}
					if actOutcomeUnknown(failure) != (name == "unknown") || actRefused(failure) != (name == "refused") {
						t.Errorf("%s: %v isn't told as that", name, failure)
					}
				}
			}
		}
	}

	// the answer was lost after the stream opened, also as the mail client hands it on
	lost := receiver.offlineAfter(io.ErrUnexpectedEOF, true)
	if offline, ok := EvsHolderOfflineOf(lost); !ok || offline.Holder != "Studio" || !errors.Is(lost, io.ErrUnexpectedEOF) {
		t.Errorf("%v names no holder", lost)
	}
	if err := sidecar.StorageFailure(lost); err != lost || RecordVaultWaitingReason(err) != "" {
		t.Errorf("%v is answered as %v", lost, err)
	}
}
