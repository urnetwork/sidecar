//go:build !ios_extension && !sidecar_http

// Personal reviews carry the offer the person saw. The release and the
// link cannot choose it. It never becomes part of a shared import reference.
package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
)

// The public values of the signed enclave offer, in nano-USD per running hour.
type ProgramImportOffer struct {
	Provider     string `json:"provider"`
	Label        string `json:"label"`
	PricePerHour uint64 `json:"price_per_hour"`
}

// A review is useful only while the quoted shape is available from this network.
func (self *ProgramPackReview) quote(ctx context.Context, gate ProgramImportGate) error {
	if self == nil || self.Reference == nil || self.Reference.Fields == nil || gate == nil {
		return ErrProgramImportUnavailable
	}
	action, err := gate.EnclaveOffer(ctx, self.Reference.Fields.Size)
	if err != nil {
		return err
	}
	if action == nil || CheckCanonicalActionDetail5(action, self.Reference.detail()) != nil ||
		approvalComputeEnclaveCheck(SidecarActionEnclaveCreate, action.Enclave) != nil || action.Enclave.PricePerHour == 0 {
		return ErrProgramImportChanged
	}
	self.Offer = importOffer(action.Enclave)
	return nil
}

func importOffer(enclave *protocol.EnclaveFields) *ProgramImportOffer {
	return &ProgramImportOffer{Provider: enclave.Provider, Label: enclave.Label, PricePerHour: enclave.PricePerHour}
}

// Recheck the offer actually sent for approval, including a provider change
// between detection and Get. No earlier availability check can authorize it.
type reviewedImportGate struct {
	ProgramImportGate
	shown ProgramImportOffer
}

func (self *reviewedImportGate) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	action, err := self.ProgramImportGate.EnclaveOffer(ctx, size)
	if err != nil {
		return nil, err
	}
	if action == nil || action.Enclave == nil || *importOffer(action.Enclave) != self.shown {
		return nil, ErrProgramImportChanged
	}
	return action, nil
}
