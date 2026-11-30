//go:build !ios_extension && !sidecar_http

// SayGM's device half (DESIGN-COMPUTE §4.4's SayGM row, §4.6, §4.7's G-PROV-saygm, §6.6; R-PROV-7, D-PROV-5, D-PROV-6,
// Q-PROV-7, Q-PROV-8, Q-PROV-9, Q-PROV-10; PROV-M12-03): what the direct path needs of SayGM's OpenAI-compatible
// gateway (SN28), on the shape infer_provider_openai.go writes and reads. SayGM waits for its gate: it signs no usage
// bound to a request, so its server half refuses every settlement and the registry never builds it (computeservice's
// provider_saygm.go), and no call of this half is ever authorized meanwhile; the half is whole so that the day SayGM
// ships its two features, only its settlement changes.
//
//	efforts   §6.3's words onto SayGM's reasoning_effort, each as itself; SayGM documents no way to turn a model's
//	          reasoning off on its OpenAI surface, so off sends no parameter and the model runs at its own default,
//	          which G-PROV-saygm re-reads
//	body      the policy's provider id for the model, its -tee mark kept as SayGM knows it, while the canonical name
//	          has none (Q-PROV-8: every SayGM model is labeled none, and INFER-M11-01's normalizer drops the mark);
//	          X-GM-Providers from the policy's pinned upstreams alone, refused where the policy pins none, since
//	          btauth/1 does not sign the header and only the allowlist G-PROV-saygm requires keeps a body on routes
//	          whose terms allow URnetwork's resale; a model the policy requires zero retention of is refused, since
//	          SayGM offers no such flag
//	stream    the shared reader; SayGM signs no receipt. A stream closed early is billed whole at SayGM, which keeps
//	          reading the upstream after a client leaves, so the end of a stream the device did not see end carries no
//	          usage of its own and only SayGM's own record, refused until G-PROV-saygm, could settle it
//	receipt   none: every receipt is refused, model_refused
//
// One hotkey, URnetwork's, signs for every network (Q-PROV-9's answer (a)): nothing here or at the broker names a
// network to SayGM. The shapes are SayGM's documented API as the research notes read it on 2026-11-23
// (all_inference_providers.md §3); none is verified against SayGM's live gateway (QD-1233, D-CPHASE-2).
//
// A half holds no state, so it is safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// SayGM's slug (§6.3).
const inferSaygmProvider = "saygm"

// The header a SayGM request restricts its upstream routes with: an identifier of SayGM's API.
const InferSaygmUpstreamHeader = "X-GM-Providers"

// An upstream's name as SayGM writes them (bedrock, azure, foundry, anthropic, openai, google, kubetee, chutes, near,
// deepinfra): lowercase letters, digits and hyphens.
var inferSaygmUpstreamPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Registers SayGM's half.
func init() {
	registerInferProviderHalf(inferSaygmProvider, func(settings *InferSettings) (InferProviderHalf, error) {
		half, err := newInferProviderSaygm(DefaultInferProviderOpenAiSettings(), DefaultInferSaygmSettings())
		if err != nil {
			return nil, err
		}
		return half, nil
	})
}

// The bounds SayGM's half holds the policy's upstreams to.
type InferSaygmSettings struct {
	// The most upstreams one model's X-GM-Providers names: 16, past the ten SayGM names. More is refused. It must be
	// positive.
	UpstreamMaxCount int
	// The longest upstream name, in bytes: 64. A longer one is refused. It must be positive.
	UpstreamMaxByteCount int
}

// The defaults, the only place one is set.
func DefaultInferSaygmSettings() *InferSaygmSettings {
	return &InferSaygmSettings{
		UpstreamMaxCount:     16,
		UpstreamMaxByteCount: 64,
	}
}

// SayGM's half. See the file header.
type inferProviderSaygm struct {
	openAi *InferProviderOpenAiSettings
	saygm  *InferSaygmSettings
}

var _ InferProviderHalf = (*inferProviderSaygm)(nil)

// SayGM's half over its settings, refused where they are not whole.
func newInferProviderSaygm(openAi *InferProviderOpenAiSettings, saygm *InferSaygmSettings) (*inferProviderSaygm, error) {
	if err := inferOpenAiValidate(openAi); err != nil {
		return nil, err
	}
	if saygm == nil || saygm.UpstreamMaxCount <= 0 || saygm.UpstreamMaxByteCount <= 0 {
		return nil, errors.New("saygm: every bound must be positive")
	}
	return &inferProviderSaygm{openAi: openAi, saygm: saygm}, nil
}

// SayGM's slug.
func (self *inferProviderSaygm) Provider() string {
	return inferSaygmProvider
}

// §6.3's efforts onto SayGM's reasoning_effort, a fresh map: off sends no parameter, the rest are themselves.
func (self *inferProviderSaygm) Efforts() map[InferEffort]string {
	return map[InferEffort]string{
		InferEffortOff:     "",
		InferEffortMinimal: "minimal",
		InferEffortLow:     "low",
		InferEffortMedium:  "medium",
		InferEffortHigh:    "high",
		InferEffortXhigh:   "xhigh",
		InferEffortMax:     "max",
	}
}

// SayGM's request: the shared body, and X-GM-Providers from the policy's pinned upstreams alone (the file header's
// body row).
func (self *inferProviderSaygm) BuildRequest(args *InferProviderRequestArgs) (*InferProviderRequest, error) {
	if args == nil {
		return nil, inferOpenAiRefused("no call to write")
	}
	if args.ZeroRetention {
		return nil, inferOpenAiRefused("the policy requires zero retention of a SayGM model, and SayGM offers none")
	}
	upstreams, err := self.upstreams(args.Upstreams)
	if err != nil {
		return nil, err
	}
	body, err := inferOpenAiRequestBody(args)
	if err != nil {
		return nil, err
	}
	header := http.Header{}
	header.Set(InferSaygmUpstreamHeader, upstreams)
	return inferOpenAiRequest(body, header)
}

// The header's value for the policy's pinned upstreams: refused where it pins none, more than the bound, one twice, or
// one that is not an upstream's name, so nothing a device adds widens the route.
func (self *inferProviderSaygm) upstreams(pinned []string) (string, error) {
	switch {
	case len(pinned) == 0:
		return "", inferOpenAiRefused("the policy pins no upstream for the SayGM model, so no route is allowed")
	case self.saygm.UpstreamMaxCount < len(pinned):
		return "", inferOpenAiRefused("the policy pins more upstreams than SayGM's half takes")
	}
	for i, upstream := range pinned {
		if self.saygm.UpstreamMaxByteCount < len(upstream) || !inferSaygmUpstreamPattern.MatchString(upstream) ||
			slices.Contains(pinned[:i], upstream) {
			return "", inferOpenAiRefused("the policy pins an upstream that is not one SayGM names")
		}
	}
	return strings.Join(pinned, ","), nil
}

// The shared reader: SayGM signs no receipt.
func (self *inferProviderSaygm) ReadStream(ctx context.Context, answer *InferProviderAnswer, emit InferEmit) (*InferProviderStreamEnd, error) {
	return inferOpenAiReadStream(ctx, answer, emit, self.openAi, "")
}

// Refused: SayGM signs no receipt per response (G-PROV-saygm, Q-PROV-10).
func (self *inferProviderSaygm) CheckReceipt(args *InferProviderReceiptArgs) (*InferProviderReceipt, error) {
	return nil, inferOpenAiRefused("SayGM signs no receipt per response, so none is taken")
}

// None: SayGM is a direct provider.
func (self *inferProviderSaygm) Envelope() InferProviderEnvelope {
	return nil
}
