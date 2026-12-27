// The host's TEE broker bindings (QD-1966). The guard supplies the caller. The broker reads
// prices from the published catalog and endpoints only from the current verified policy.
// No provider credential, prompt, network or sidecar id reaches the billing lookup.
package computeservice

import (
	"context"
	"crypto/sha256"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The account and exclusive expiry established by either independent Chutes check.
type ComputeTeeEligibility struct {
	AccountId string
	UnitId    string
	Until     time.Time
}

// A stable quote under the provider contract. One account unit has the same meaning throughout
// the lifetime of UnitId. Until is the exclusive grant deadline, unchanged on a repeat read.
type ComputeTeeQuote struct {
	ContractId     string
	BillingScope   string
	Until          time.Time
	ReserveUnits   int64
	NanoUsdPerUnit int64
}

// What a provider's billing authority must be able to look up before the first send.
type ComputeTeeLookup struct {
	OpKey        sidecar.Id
	LookupId     string
	AccountId    string
	UnitId       string
	BillingScope string
	// The quote's contract, whose prices the call was admitted at.
	ContractId  string
	ModelId     string
	InstanceId  string
	NonceDigest [sha256.Size]byte
	KeyDigest   [sha256.Size]byte
}

// An independently authenticated result. Unserved requires positive evidence of non-execution.
// A missing, pending or ambiguous lookup is an error and leaves the operation open.
type ComputeTeeBill struct {
	Lookup   ComputeTeeLookup
	Unserved bool
	Usage    ComputeUsage
	Units    int64
}

// G-PROV-chutes or K-112 authorities supplied by the deployment. A test supplies synthetic answers under the
// same checks. The account and technical checks authenticate their own account bindings.
// Quote checks the provider contract for the signed model and catalog version. The other
// methods bind and read the pre-dispatch identity, and price its usage independently.
type ComputeTeeAuthority interface {
	CheckAccount(context.Context, time.Time) (ComputeTeeEligibility, error)
	CheckTechnical(context.Context, *sidecar.ComputePolicyProvider, time.Time) (ComputeTeeEligibility, error)
	Quote(context.Context, string, uint64) (ComputeTeeQuote, error)
	Bind(context.Context, ComputeTeeLookup) (ComputeTeeLookup, error)
	Lookup(context.Context, ComputeTeeLookup) (ComputeTeeBill, error)
	Price(context.Context, string, ComputeUsage) (int64, error)
	Usage(context.Context, string) (*ComputeUsage, error)
}

// An authority for a provider that tells what a call used only in the answer's own stream. The broker relayed that answer
// to its end over the provider's own TLS connection, and gives the counts once, before Lookup asks for the operation.
type ComputeTeeServedAuthority interface {
	Served(context.Context, ComputeTeeLookup, ComputeUsage) error
}

// The optional installation. The deployment leaves this nil pending its payment and technical gates. Configuration
// alone enables no adapter, which still needs its deployment switch and a gated provider row.
type ComputeTeeInstallation struct {
	Account   *ComputeChutesUsdcSettings
	Authority ComputeTeeAuthority
	Ledger    *model.ComputeLedgerSettings
}

// Bind each verifier to the identity it actually checked.
func (self ComputeTeeEligibility) evidence() computeChutesUsdcEvidence {
	return computeChutesUsdcEvidence{
		account:   computeUsdcAccountRef{provider: ComputeProviderIdChutes, accountId: self.AccountId, unitId: self.UnitId},
		expiresAt: self.Until,
	}
}

// The installation for one guarded request. Re-read the catalog, gate and policy on admission
// so a policy change between prepare and invoke cannot redirect a prepared call.
type computeTeeAdmission struct {
	engine       *ComputeEngine
	caller       *ComputeCaller
	installation *ComputeTeeInstallation
	account      *computeChutesUsdcAccount
	policy       *sidecar.ComputePolicy
	route        computeTeeRoute
}

// Build the broker for this signed model only. Never select an adapter by a caller's URL.
func (self *ComputeEngine) teeRouteBroker(ctx context.Context, caller *ComputeCaller, request computeTeeRequest) *computeTeeBroker {
	if test := self.deps.testTee; test != nil {
		if test.ready() {
			return test
		}
		return nil
	}
	install := self.deps.Tee
	if install == nil || install.Authority == nil || install.Account == nil || self.deps.Policy == nil || self.deps.Env == nil || self.providers == nil {
		return nil
	}
	policy := computeCatalogVerifiedPolicy(self.deps.Policy())
	name, err := sidecar.InferParseModelName(request.model, sidecar.DefaultInferSettings())
	if err != nil || policy == nil || name.IsAlias() || name.Provider != string(ComputeProviderIdChutes) {
		return nil
	}
	line := policy.Provider(name.Provider)
	if line == nil {
		return nil
	}
	route, ok := computeTeeRouteOf(line, line.ProviderModelId(name.Model))
	if !ok {
		return nil
	}
	provider, err := self.providers.Enabled(ctx, ComputeProviderIdChutes)
	chutes, ok := provider.(*chutesProvider)
	if err != nil || !ok {
		return nil
	}
	adapter, err := chutes.teeAdapter(route)
	if err != nil {
		return nil
	}
	db, err := self.deps.Env.Db()
	if err != nil {
		return nil
	}
	incarnationIds, ok := computeEnclaveIncarnationIds(caller, self.clock.Now())
	if !ok {
		return nil
	}
	operations := newComputeTeeOperations(self, db, install)
	operations.incarnationIds = incarnationIds
	operations.policyBudgets = computePolicyBudgets(caller, self.clock.Now())
	admission := &computeTeeAdmission{engine: self, caller: caller, installation: install, policy: policy, route: route}
	broker, err := self.teeBroker(admission, adapter, operations)
	if err != nil || !broker.account.account().valid() {
		return nil
	}
	admission.account = broker.account
	if beacon := self.beacon; beacon != nil {
		broker.beacon = func(ctx context.Context, instanceIds []string) (*computeBeaconModelFetch, error) {
			return beacon.ModelEvidence(ctx, chutes, route.modelId, instanceIds)
		}
	}
	return broker
}

// The TEE row a new hold of name is granted under, in the catalog version the request names, and that version. The mark
// on a model short of instances is the newest version's, whichever version the request may still name for its price
// (computeCatalogAt), so naming the version before the mark grants nothing. nil where either refuses.
func (self *ComputeEngine) teeCatalogModel(ctx context.Context, catalogVersion uint64, name *sidecar.InferModelName, modelId string) (*ComputeCatalogVersion, *protocol.InferCatalogModel) {
	version, refusal := self.computeCatalogAt(ctx, catalogVersion)
	if refusal != nil || version == nil || version.Version != catalogVersion {
		return nil, nil
	}
	newest, err := self.catalog.newest(ctx, catalogVersion)
	if err != nil || len(newest) == 0 ||
		computeCatalogStoodUnavailable(newest[0].Answer, ComputeProviderId(name.Provider), modelId) != protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_UNSPECIFIED {
		return nil, nil
	}
	entry := computeTeeCatalogModel(version, name, modelId)
	if entry == nil {
		return nil, nil
	}
	return version, entry
}

// The version's one TEE row of name, bound to the provider's model modelId and taking name's effort and new work (§4.3's
// E7); nil where it has none, or two rows share the name.
func computeTeeCatalogModel(version *ComputeCatalogVersion, name *sidecar.InferModelName, modelId string) *protocol.InferCatalogModel {
	var entry *protocol.InferCatalogModel
	for _, candidate := range version.Answer.GetModels() {
		if candidate.GetProvider() != name.Provider || candidate.GetModel() != name.Model {
			continue
		}
		if entry != nil || candidate.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE ||
			candidate.GetProviderModelId() != modelId || !slices.Contains(candidate.GetEfforts(), string(name.Effort)) ||
			candidate.GetUnavailable() != protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_UNSPECIFIED {
			return nil
		}
		entry = candidate
	}
	return entry
}

// Revalidate the exact guarded caller's model, limits, provider and price version. Refuse
// unsupported cache-write prices rather than admitting a hold that does not cover them.
func (self *computeTeeAdmission) authorize(ctx context.Context, request computeTeeRequest) (computeTeeTerms, error) {
	var refused computeTeeTerms
	caller := self.caller
	engine := self.engine
	if caller == nil || caller.NetworkId != request.networkId || caller.SidecarId != request.sidecarId || request.catalogVersion > math.MaxInt64 {
		return refused, errComputeTeeRefused
	}
	name, err := sidecar.InferParseModelName(request.model, sidecar.DefaultInferSettings())
	if err != nil || name.IsAlias() || name.Provider != string(ComputeProviderIdChutes) {
		return refused, errComputeTeeRefused
	}
	if _, err := engine.providers.Enabled(ctx, ComputeProviderIdChutes); err != nil {
		return refused, errComputeTeeRefused
	}
	rows, ok := engine.direct.rows(caller)
	if !ok {
		return refused, errComputeTeeRefused
	}
	version, entry := engine.teeCatalogModel(ctx, request.catalogVersion, name, self.route.modelId)
	// Re-read the signed policy after checking both K-112 results. The route we
	// resolved and the catalog pin must still have the same production signer and bytes.
	view := computeCatalogReadPolicyView(ctx, engine.deps.Policy, engine.catalog.teeEligibility(), engine.clock.Now)
	if entry == nil || !view.production || !computeCatalogSamePolicy(self.policy, view.verified) || view.refusal(entry) != "" {
		return refused, errComputeTeeRefused
	}
	short, long := computeCatalogWritePrices(entry)
	if short != entry.InputNanoUsdPerMillion || long != entry.InputNanoUsdPerMillion {
		return refused, errComputeTeeRefused
	}
	label, err := sidecar.ParseComputeLabel(entry.GetLabel())
	if err != nil || label == sidecar.ComputeLabelNone || computeTeeNetworkAllows(rows, self.policy, name, request.model, label) != nil {
		return refused, errComputeTeeRefused
	}
	if !computeEnclaveInfers(caller, request.model, engine.clock.Now()) {
		return refused, errComputeTeeRefused
	}
	quote, err := self.installation.Authority.Quote(ctx, self.route.modelId, version.Version)
	if self.account.account().unitId == ComputeChutesGammaUnit && quote.NanoUsdPerUnit != 1 {
		return refused, errComputeTeeRefused
	}
	if err != nil || quote.Until.IsZero() || quote.NanoUsdPerUnit <= 0 || quote.ReserveUnits <= 0 ||
		quote.ReserveUnits > math.MaxInt64/quote.NanoUsdPerUnit {
		return refused, errComputeTeeRefused
	}
	memberId := sidecar.Id{}
	if charged := caller.ChargedMemberId(); charged != nil {
		memberId = *charged
	}
	until := view.eligibleUntils[name.Provider]
	if quote.Until.Before(until) {
		until = quote.Until
	}
	return computeTeeTerms{
		request: request, policyVersion: self.policy.Version, route: self.route, account: self.account.account(),
		contractId: quote.ContractId, billingScope: quote.BillingScope, until: until.UTC(),
		contextWindow: entry.ContextWindow, maxOutput: entry.MaxOutput, inputPrice: entry.InputNanoUsdPerMillion,
		cachedPrice: entry.CachedInputNanoUsdPerMillion, outputPrice: entry.OutputNanoUsdPerMillion,
		reserveUnits: computeUsdcUnits(quote.ReserveUnits), nanoUsdPerUnit: quote.NanoUsdPerUnit,
		priceRead: version.PublishedTime.UnixMilli(), memberId: memberId, tagged: caller.Tagged(),
		policyNamesBudgets: len(rows.GetBudgets()) > 0,
	}, nil
}

// The network's floor, providers and tiers over one TEE model. The tier is the most the signed policy lets that model
// show; what the device checked may only lower it, and the device refuses that itself.
func computeTeeNetworkAllows(rows *protocol.AclComputeRows, policy *sidecar.ComputePolicy, name *sidecar.InferModelName, model string, label sidecar.ComputeLabel) error {
	gate := sidecar.NewComputeModelGate(computeDirectNetworkModels(rows), nil, sidecar.DefaultInferSettings())
	if err := gate.Allows(model, label); err != nil {
		return err
	}
	return gate.AllowsTier(policy.TeeModelTier(name.Provider, name.Model))
}

// Only opaque operation and provider identifiers are required to recover a dispatch.
func (self computeTeeOperation) lookup() ComputeTeeLookup {
	d := self.dispatch()
	return ComputeTeeLookup{OpKey: d.opKey, LookupId: d.lookupId, AccountId: d.account.accountId, UnitId: d.account.unitId,
		BillingScope: d.billingScope, ContractId: self.grant.pick.terms.contractId, ModelId: d.route.modelId, InstanceId: d.instance, NonceDigest: d.nonceHash, KeyDigest: d.keyHash}
}

// The provider authority must confirm that the exact submitted operation is recoverable.
func (self *computeTeeAdmission) canRecover(ctx context.Context, op computeTeeOperation) (computeTeeDispatch, error) {
	lookup := op.lookup()
	confirmed, err := self.installation.Authority.Bind(ctx, lookup)
	if err != nil || confirmed != lookup {
		return computeTeeDispatch{}, errComputeTeeRefused
	}
	return op.dispatch(), nil
}

// Never turn a provider reply header alone into a charge or a release.
func (self *computeTeeAdmission) authenticate(ctx context.Context, op computeTeeOperation) (computeTeeRecord, error) {
	lookup := op.lookup()
	bill, err := self.installation.Authority.Lookup(ctx, lookup)
	if err != nil || bill.Lookup != lookup || bill.Units < 0 {
		return computeTeeRecord{}, errComputeTeePending
	}
	record := computeTeeRecord{operation: op, unserved: bill.Unserved, usage: bill.Usage}
	if bill.Unserved {
		if bill.Units != 0 || bill.Usage != (ComputeUsage{}) {
			return computeTeeRecord{}, errComputeTeePending
		}
		return record, nil
	}
	record.billing = computeUsdcRequestUsage{
		key:   computeUsdcRequestRef{account: op.grant.pick.terms.account, railId: lookup.BillingScope, requestId: lookup.OpKey, providerRequestId: bill.Usage.RequestId},
		state: bill.Usage.State, units: computeUsdcUnits(bill.Units),
	}
	return record, nil
}

// The counts of an answer that alone says what its call used, for the authority to answer the operation's Lookup with.
func (self *computeTeeAdmission) served(ctx context.Context, op computeTeeOperation, usage ComputeUsage) error {
	authority, ok := self.installation.Authority.(ComputeTeeServedAuthority)
	if !ok {
		return errComputeTeePending
	}
	return authority.Served(ctx, op.lookup(), usage)
}

// Price the authenticated counts again under the admitted provider contract.
func (self *computeTeeAdmission) priceUnits(ctx context.Context, terms computeTeeTerms, usage ComputeUsage) (computeUsdcUnits, error) {
	units, err := self.installation.Authority.Price(ctx, terms.contractId, usage)
	return computeUsdcUnits(units), err
}
