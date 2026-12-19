//go:build !ios_extension && !sidecar_http

// The import backend is a member's own. Neither a model nor a CLI caller can
// inject a resolver, settings source, price, enclave or approved use.

package sidecar

import (
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"
)

// Links public source reads to the device's policy, enrolled approval gate and vault.
type ProgramImportHost interface {
	ProgramImportReader
	ProgramImportPolicy
	ProgramImportGate
	SaveImport(ctx context.Context, state *ProgramImportProgress) error
	ListImports(ctx context.Context) ([]*ProgramImportProgress, error)
}

// Personal operations are unavailable on a device with no enrolled import backend.
var ErrProgramImportUnavailable = errors.New("the import service is unavailable on this device")

const (
	DaemonMethodPackDetect = "import.detect"
	DaemonMethodPackGet    = "import.get"
	DaemonMethodPackList   = "import.list"
)

// Parameters shared by the person's CLI and SDK. Get accepts a pinned preview only.
type ProgramPackRequest struct {
	Offer     *ProgramImportOffer     `json:"offer,omitempty"`
	Network   string                  `json:"network,omitempty"`
	Input     string                  `json:"input,omitempty"`
	Ref       string                  `json:"ref,omitempty"`
	Options   ProgramImportOptions    `json:"options,omitempty"`
	Reference *ProgramImportReference `json:"reference,omitempty"`
}

// After resolving the public source, price its exact shape for this member.
func (self *ProgramSettings) DetectPack(ctx context.Context, request *ProgramPackRequest) (*ProgramPackReview, error) {
	review, err := self.detectPack(ctx, request)
	if err != nil {
		return nil, err
	}
	if err := review.quote(ctx, self.ImportHost); err != nil {
		return nil, err
	}
	return review, nil
}

// Resolve a branch only on initial detection. A second ref cannot override one embedded by the caller.
func (self *ProgramSettings) detectPack(ctx context.Context, request *ProgramPackRequest) (*ProgramPackReview, error) {
	if self == nil || self.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	if request == nil || request.Reference != nil || request.Offer != nil {
		return nil, ErrProgramImportTree
	}
	source, err := parseImportSource(request.Input)
	if err != nil {
		return nil, err
	}
	if request.Ref != "" {
		if source.kind != "git" || source.ref != "" || !importRef(request.Ref) {
			return nil, ErrProgramImportTree
		}
		source.ref = request.Ref
	}
	checkout, err := self.fetchImport(ctx, self.ImportHost, source, "")
	if err != nil {
		return nil, err
	}
	return checkout.review(ctx, source, self.ImportHost, request.Options)
}

// Rebuilds a caller-supplied preview from its pinned source and checks every choice
// before any approval is filed. Get never persists a failed or unverified snapshot.
func (self *ProgramSettings) GetPack(ctx context.Context, reference *ProgramImportReference, shown *ProgramImportOffer, confirmed bool) (*ProgramImportProgress, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if shown == nil || shown.Provider == "" || shown.PricePerHour == 0 {
		return nil, ErrProgramImportChanged
	}
	offer := *shown
	if self == nil || self.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	review, err := self.ReviewSharedImport(ctx, self.ImportHost, self.ImportHost, reference)
	if err != nil {
		return nil, err
	}
	if !proto.Equal(review.Reference.detail(), reference.detail()) {
		return nil, ErrProgramImportChanged
	}
	state, err := self.GetProgramImport(ctx, &reviewedImportGate{ProgramImportGate: self.ImportHost, shown: offer}, self.ImportHost, review.Reference)
	if err != nil {
		return state, err
	}
	if err := self.ImportHost.SaveImport(ctx, state); err != nil {
		return nil, err
	}
	return state, nil
}

// The installed list, optionally narrowed to one name, never reads from another member's network.
func (self *ProgramSettings) InstalledPacks(ctx context.Context, name string) ([]*ProgramImportProgress, error) {
	if self == nil || self.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	entries, err := self.ImportHost.ListImports(ctx)
	if err != nil {
		return nil, err
	}
	entries = slices.DeleteFunc(slices.Clone(entries), func(item *ProgramImportProgress) bool {
		return item == nil || item.Reference == nil || item.Reference.Removed || name != "" && item.Reference.Name != name
	})
	if name != "" && len(entries) != 1 {
		return nil, ErrProgramNotFound
	}
	return entries, nil
}
