//go:build sidecar_testhooks

// The broker's adapter of a stand-in seller under another provider's slug, which answers, signs its receipts and looks
// a call up as engy does. engy is the one direct provider this build can settle: SayGM's own adapter refuses every
// call until SayGM signs its usage per request (G-PROV-saygm, Q-PROV-10), so without a stand-in no model labeled none
// has a second provider to move or hedge a call to (§34.9). infer_provider_receipt_testhooks.go is its device half. The
// authorization, the settlement, its pricing and the ledger past the adapter are the release's.

package computeservice

import (
	"fmt"

	"github.com/urnetwork/sidecar"
)

// The constructor of the stand-in's adapter, for ComputeEngineTestDeps.Adapters under id.
func ComputeReceiptProviderForTest(id ComputeProviderId) (ComputeProviderConstructor, error) {
	if kind, known := ComputeProviderKindOf(id); !known || kind != ComputeProviderKindInference {
		return nil, fmt.Errorf("receipt provider: %q is no inference provider", id)
	}
	return func(args *ComputeProviderArgs) (ComputeProvider, error) {
		engy, err := newEngyProvider(args, DefaultComputeEngySettings())
		if err != nil {
			return nil, err
		}
		engy.ProviderId = id
		engy.args.Id = id
		engy.reach = newComputeDirectProviderReach(engy.args)
		return &computeReceiptProvider{engyProvider: engy}, nil
	}, nil
}

// See the file header.
type computeReceiptProvider struct {
	*engyProvider
}

// The policy's entry for modelId under the stand-in's own slug.
func (self *computeReceiptProvider) DirectTarget(modelId string) (*ComputeDirectTarget, error) {
	return computeDirectTargetFromPolicy(self.args.Policy(), self.ProviderId, modelId, sidecar.InferProviderChatCompletionsMethod, sidecar.InferProviderChatCompletionsPath)
}

// The deployment's payment for the stand-in's own slug.
func (self *computeReceiptProvider) Payment() ComputeProviderPayment {
	return self.args.Settings.Payment(self.ProviderId)
}
