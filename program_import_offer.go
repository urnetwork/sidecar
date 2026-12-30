//go:build !ios_extension && !sidecar_http

// An offer is private to the enrolled network. The machine and the model
// are both charged against this import, never against a shared reference.
package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// The machine price is per running hour, in nano-USD. Stopped time is free.
type ProgramImportOffer struct {
	Provider     string                  `json:"provider"`
	Label        string                  `json:"label"`
	PricePerHour uint64                  `json:"price_per_hour"`
	ModelPrice   ProgramImportModelPrice `json:"model_price"`
}

// The network's current signed prices for the specific gateway model.
type ProgramImportModelPrice struct {
	Model                        string `json:"model"`
	InputNanoUsdPerMillion       int64  `json:"input_nano_usd_per_million"`
	OutputNanoUsdPerMillion      int64  `json:"output_nano_usd_per_million"`
	CachedInputNanoUsdPerMillion int64  `json:"cached_input_nano_usd_per_million"`
}

// The same enrolled member supplies both the machine and the gateway offer.
type ProgramImportPriceReader interface {
	ImportModelPrice(ctx context.Context, model string) (ProgramImportModelPrice, error)
}

// Use the actual catalog and the canonical gateway name that the review
// approved. A login, a plan, a local model or an alias cannot stand in.
func (self *Sidecar) ImportModelPrice(ctx context.Context, model string) (ProgramImportModelPrice, error) {
	router, err := self.InferRouter()
	if err != nil || router == nil {
		return ProgramImportModelPrice{}, ErrProgramImportUnavailable
	}
	if own, ok := router.(*inferRouter); ok {
		own.readFirst(ctx, model)
	}
	catalog, err := router.Catalog(ctx)
	if err != nil || catalog == nil {
		return ProgramImportModelPrice{}, ErrProgramImportUnavailable
	}
	resolved, err := catalog.Resolve(model, "")
	if catalog.remoteUnread && errors.Is(err, ErrInferModelUnknown) {
		// no price was read, so none changed
		return ProgramImportModelPrice{}, ErrProgramImportUnavailable
	}
	if err != nil || resolved == nil || resolved.Entry == nil || resolved.Alias || resolved.Name != model {
		return ProgramImportModelPrice{}, ErrProgramImportChanged
	}
	entry := resolved.Entry
	if entry.Remote == nil || entry.Kind != InferCatalogKindTee && entry.Kind != InferCatalogKindDirect {
		return ProgramImportModelPrice{}, ErrProgramImportChanged
	}
	return ProgramImportModelPrice{
		Model:                        model,
		InputNanoUsdPerMillion:       entry.Remote.InputNanoUsdPerMillion,
		OutputNanoUsdPerMillion:      entry.Remote.OutputNanoUsdPerMillion,
		CachedInputNanoUsdPerMillion: entry.Remote.CachedInputNanoUsdPerMillion,
	}, nil
}

// See ApprovalImportPrices.
func (self *Sidecar) ApprovalImportPrice(ctx context.Context, model string) (string, error) {
	price, err := importModelPrice(ctx, self, model)
	if err != nil {
		return "", err
	}
	return price.Text() + " per million tokens", nil
}

// The model's rates with every digit, as an enclave's is (EnclavePriceText): in cents, a small model's cached input
// would show as free. One with no cached rate shows two.
func (self ProgramImportModelPrice) Text() string {
	cached := ""
	if 0 < self.CachedInputNanoUsdPerMillion {
		cached = EnclavePriceText(uint64(self.CachedInputNanoUsdPerMillion)) + " cached input, "
	}
	return EnclavePriceText(uint64(self.InputNanoUsdPerMillion)) + " input, " + cached + EnclavePriceText(uint64(self.OutputNanoUsdPerMillion)) + " output"
}

// Refuse missing prices before displaying a machine-only quote.
func importModelPrice(ctx context.Context, gate any, model string) (ProgramImportModelPrice, error) {
	reader, ok := gate.(ProgramImportPriceReader)
	if !ok || model == "" {
		return ProgramImportModelPrice{}, ErrProgramImportUnavailable
	}
	price, err := reader.ImportModelPrice(ctx, model)
	if err != nil {
		return ProgramImportModelPrice{}, err
	}
	if price.Model != model || price.InputNanoUsdPerMillion <= 0 || price.OutputNanoUsdPerMillion <= 0 ||
		price.CachedInputNanoUsdPerMillion < 0 || price.CachedInputNanoUsdPerMillion > price.InputNanoUsdPerMillion {
		return ProgramImportModelPrice{}, ErrProgramImportChanged
	}
	return price, nil
}

// What a review says where this device has no provider to run the import on.
const importNoProviderNotice = "This device has no enclave provider, so there is no price to show and it can't be imported from here yet."

// Prices the review, whose two quoted prices both come from this network. With no enclave provider the review stands
// without an offer and says so, and no Get takes it.
func (self *ProgramPackReview) quote(ctx context.Context, gate ProgramImportGate) error {
	if self == nil || self.Reference == nil || self.Reference.Fields == nil || gate == nil {
		return ErrProgramImportUnavailable
	}
	self.Offer = nil
	ctx = context.WithValue(ctx, programImportAttemptKey{}, &programImportAttempt{detail: self.Reference.detail()})
	action, err := gate.EnclaveOffer(ctx, self.Reference.Fields.Size)
	if errors.Is(err, ErrEnclaveNoProvider) {
		self.Notices = append(self.Notices, importNoProviderNotice)
		return nil
	}
	if err != nil {
		return err
	}
	if action == nil || CheckCanonicalActionDetail5(action, self.Reference.detail()) != nil ||
		approvalComputeEnclaveCheck(SidecarActionEnclaveCreate, action.Enclave) != nil || action.Enclave.PricePerHour == 0 {
		return ErrProgramImportChanged
	}
	price, err := importModelPrice(ctx, gate, self.Reference.Fields.Model)
	if err != nil {
		return err
	}
	self.Offer = importOffer(action.Enclave, price)
	return nil
}

// A review displays the same per-hour and per-token rates that Get checks.
func importOffer(enclave *protocol.EnclaveFields, price ProgramImportModelPrice) *ProgramImportOffer {
	return &ProgramImportOffer{Provider: enclave.Provider, Label: enclave.Label, PricePerHour: enclave.PricePerHour, ModelPrice: price}
}

// The kind 19 offer and pinned model must match the displayed review.
type reviewedImportGate struct {
	ProgramImportGate
	shown ProgramImportOffer
}

// Recheck both rates before presenting the create action for approval.
func (self *reviewedImportGate) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	action, err := self.ProgramImportGate.EnclaveOffer(ctx, size)
	if err != nil {
		return nil, err
	}
	price, err := importModelPrice(ctx, self.ProgramImportGate, self.shown.ModelPrice.Model)
	if err != nil || action == nil || action.Enclave == nil || *importOffer(action.Enclave, price) != self.shown {
		return nil, ErrProgramImportChanged
	}
	return action, nil
}

// The person may have waited on a different device for approval. Check
// the same model rate again before a setup command can run.
func (self *reviewedImportGate) CreateImport(ctx context.Context, action *StoredCanonicalAction, run func(context.Context, Id, *StoredCanonicalAction, ProgramImportEnclave) error) error {
	return self.ProgramImportGate.CreateImport(ctx, action, func(ctx context.Context, id Id, approved *StoredCanonicalAction, enclave ProgramImportEnclave) error {
		price, err := importModelPrice(ctx, self.ProgramImportGate, self.shown.ModelPrice.Model)
		if err != nil || price != self.shown.ModelPrice {
			return ErrProgramImportChanged
		}
		return run(ctx, id, approved, enclave)
	})
}
