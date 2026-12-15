//go:build !js && !ios && !android && !sdk_mobile_bind

// storage.designate (STORAGE-814 T44; §5.8's storage methods; §7.9's store indexer; D-TEAM-35; owner decision 816): the
// Confirm method an app's SetStoreIndexer reaches in remote mode, and `ur storage` could, which designates the Community
// network's store indexer by an IndexerSet with store, signed by this daemon's device (DesignateIndexerSidecar):
//
//	params  {network, subject, enclave}: subject, a sidecar_id this network's verified state admits, "" for this
//	        daemon's own device; enclave, the network's indexer enclave's enclave_id in place of a subject
//	answer  storage.status's reply after the act, or {refusal: {code: STORAGE_REFUSED, message}} where the signer
//	        refuses the designation before anything is signed: Pro or Team, the tier not known yet, a signer that is
//	        no Owner's device, a subject that is no admitted, standing, persistent and unpaired daemon, an indexer
//	        enclave without bit 4 or one standing incarnation, or a store indexer already standing, whose store moves
//	        only by a migration
//
// Signing is a person's act (D-CORE-13): the daemon runs it only for a control call the person confirmed on /dev/tty or
// in an app's UI, never from hook or mcp mode. A subject already designated at network scope keeps the services its
// designation runs; any other holds the store alone. Nothing here moves content: each other device finds the store by
// the listeners list and joins it after the person compares the safety number (storage_join.go).

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// The method.
const DaemonMethodStorageDesignate = "storage.designate"

// storage.designate's params.
type DaemonStorageDesignateParams struct {
	Network string `json:"network,omitempty"`
	// The subject's sidecar_id, "" for this daemon's own device.
	Subject string `json:"subject,omitempty"`
	// The network's indexer enclave's enclave_id, in place of a subject.
	Enclave string `json:"enclave,omitempty"`
}

// A store designation the signer refused, as storage.designate's refusal.
func daemonStorageDesignateRefusal(err error) *StorageRefusalError {
	if !errors.Is(err, ErrIndexerStoreRefused) {
		return nil
	}
	message := err.Error()
	if prefix := ErrIndexerStoreRefused.Error() + ": "; len(prefix) < len(message) && message[:len(prefix)] == prefix {
		message = message[len(prefix):]
	}
	return &StorageRefusalError{Code: StorageRefusalRefused, Message: message}
}

// Designates the store indexer for params as the person confirmed it (origin): storage.designate's act, its refusals
// a *StorageRefusalError.
func (self *Sidecar) DesignateStoreIndexer(ctx context.Context, params *DaemonStorageDesignateParams, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActRefused
	}
	designation := &IndexerDesignation{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}
	if params.Subject != "" {
		subjectId, err := ParseId(params.Subject)
		if err != nil {
			return errDaemonStorageParams
		}
		designation.SidecarId = subjectId
	}
	if params.Enclave != "" {
		if params.Subject != "" {
			return errDaemonStorageParams
		}
		enclaveId, err := ParseId(params.Enclave)
		if err != nil {
			return errDaemonStorageParams
		}
		designation.EnclaveId = &enclaveId
	}
	if follower := self.ConfigFollower(); follower != nil {
		designation.ConfigKey = follower.CurrentConfigKey
	}
	if err := self.DesignateIndexerSidecar(ctx, designation, origin, nil); err != nil {
		if refusal := daemonStorageDesignateRefusal(err); refusal != nil {
			return refusal
		}
		return err
	}
	return nil
}

// storage.designate; the daemon's composition registers it with RegisterMethod beside DaemonStorageMethods.
func DaemonStorageDesignateMethods(daemon *Daemon) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodStorageDesignate,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageDesignateParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				// Confirm let only a confirmed control call here; the origin says so to the act, which checks it again
				origin := SidecarActUnconfirmed
				if call.Confirmed {
					origin = SidecarActConfirmed
				}
				if err := call.Sidecar.DesignateStoreIndexer(ctx, params, origin); err != nil {
					if reply := daemonStorageRefusal(err); reply != nil {
						return reply, nil
					}
					return nil, err
				}
				return &DaemonStorageReply{Storage: NewDaemonStorageState(call.Sidecar.StorageStatus())}, nil
			},
		},
	}
}
