// The broker writes only digests at prepare. A winner binds its ledger operation before
// dispatch, then records the terminal decision before either account can move (QD-1966).
package computeservice

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The immutable admission that a second replica can reconstruct without the device's request.
// This record contains no raw key, provider nonce, prompt, answer or credentials.
type computeTeeStoredOperation struct {
	NetworkId, SidecarId, RequestId, AgentId, MemberId             sidecar.Id
	Model, Instance                                                string
	CatalogVersion, PolicyVersion                                  uint64
	Tagged, PolicyNamesBudgets                                     bool
	Provider                                                       ComputeProviderId
	ModelId, Envelope, AccountId, UnitId                           string
	Instances, Invoke                                              sidecar.ComputePolicyTeeEndpoint
	ContractId, BillingScope                                       string
	ContextWindow, MaxOutput, InputPrice, CachedPrice, OutputPrice int64
	ReserveUnits, NanoUsdPerUnit, PriceRead                        int64
	NonceDigest, KeyDigest                                         [sha256.Size]byte
	Until, Issued, Expires                                         time.Time
	OpKey                                                          sidecar.Id
	LookupId                                                       string
	HoldNanoUsd                                                    int64
}

// Published field names above are durable. Each admission digest covers the whole selection
// and catalog quote, with the as-yet unknown key, deadlines of the issued key and claim empty.
func (self computeTeeOperation) encode() ([]byte, error) {
	g := self.grant
	p := g.pick
	t := p.terms
	r := t.request
	return json.Marshal(computeTeeStoredOperation{
		NetworkId: r.networkId, SidecarId: r.sidecarId, RequestId: r.requestId, AgentId: r.agentId, MemberId: t.memberId,
		Model: r.model, Instance: p.instance, CatalogVersion: r.catalogVersion, PolicyVersion: t.policyVersion,
		Tagged: t.tagged, PolicyNamesBudgets: t.policyNamesBudgets, Provider: t.account.provider,
		ModelId: t.route.modelId, Envelope: t.route.envelope, AccountId: t.account.accountId, UnitId: t.account.unitId,
		Instances: t.route.instances, Invoke: t.route.invoke, ContractId: t.contractId, BillingScope: t.billingScope,
		ContextWindow: t.contextWindow, MaxOutput: t.maxOutput, InputPrice: t.inputPrice, CachedPrice: t.cachedPrice, OutputPrice: t.outputPrice,
		ReserveUnits: int64(t.reserveUnits), NanoUsdPerUnit: t.nanoUsdPerUnit, PriceRead: t.priceRead,
		NonceDigest: p.nonceHash, KeyDigest: g.keyHash, Until: t.until, Issued: g.issued, Expires: g.expires,
		OpKey: self.opKey, LookupId: self.lookupId, HoldNanoUsd: self.holdNanoUsd,
	})
}

// Recovery uses the price and lookup originally admitted, never a new catalog quote.
func computeTeeDecodeOperation(data []byte, opKey sidecar.Id) (computeTeeOperation, error) {
	var row computeTeeStoredOperation
	if json.Unmarshal(data, &row) != nil || row.OpKey != opKey || opKey == (sidecar.Id{}) ||
		row.Provider != ComputeProviderIdChutes || row.NanoUsdPerUnit <= 0 || row.ReserveUnits <= 0 ||
		row.ReserveUnits > math.MaxInt64/row.NanoUsdPerUnit {
		return computeTeeOperation{}, errComputeTeePending
	}
	terms := computeTeeTerms{
		request: computeTeeRequest{networkId: row.NetworkId, sidecarId: row.SidecarId, requestId: row.RequestId, agentId: row.AgentId,
			model: row.Model, catalogVersion: row.CatalogVersion},
		memberId: row.MemberId, tagged: row.Tagged, policyNamesBudgets: row.PolicyNamesBudgets, policyVersion: row.PolicyVersion,
		route:      computeTeeRoute{modelId: row.ModelId, envelope: row.Envelope, instances: row.Instances, invoke: row.Invoke},
		account:    computeUsdcAccountRef{provider: row.Provider, accountId: row.AccountId, unitId: row.UnitId},
		contractId: row.ContractId, billingScope: row.BillingScope, contextWindow: row.ContextWindow, maxOutput: row.MaxOutput,
		inputPrice: row.InputPrice, cachedPrice: row.CachedPrice, outputPrice: row.OutputPrice, reserveUnits: computeUsdcUnits(row.ReserveUnits),
		nanoUsdPerUnit: row.NanoUsdPerUnit, priceRead: row.PriceRead, until: row.Until,
	}
	pick := computeTeePick{terms: terms, instance: row.Instance, nonceHash: row.NonceDigest}
	grant := computeTeeGrant{pick: pick, keyHash: row.KeyDigest, issued: row.Issued, expires: row.Expires}
	hold, err := terms.hold()
	if err != nil || hold != row.HoldNanoUsd || !pick.valid(grant, row.Issued) {
		return computeTeeOperation{}, errComputeTeePending
	}
	return computeTeeOperation{grant: grant, opKey: row.OpKey, lookupId: row.LookupId, holdNanoUsd: row.HoldNanoUsd}, nil
}

// Instance and provider scope the detector across all networks. The admission digest binds
// the exact caller independently, so a different caller cannot consume a matching nonce.
func (self computeTeePick) digests() (model.ComputeTeeGrant, error) {
	var row model.ComputeTeeGrant
	nonce, err := json.Marshal(struct {
		Provider ComputeProviderId
		Instance string
		Digest   [sha256.Size]byte
	}{Provider: self.terms.account.provider, Instance: self.instance, Digest: self.nonceHash})
	if err != nil {
		return row, err
	}
	operation := computeTeeOperation{grant: computeTeeGrant{pick: self}}
	encoded, err := operation.encode()
	if err != nil {
		return row, err
	}
	row.NonceDigest = sha256.Sum256(nonce)
	row.AdmissionDigest = sha256.Sum256(encoded)
	return row, nil
}

// One instance per request, with no mutable process-local admission state.
type computeTeePostgresOperations struct {
	env      operator.Env
	db       operator.Db
	now      func() time.Time
	settings *model.ComputeLedgerSettings
	// The caller's enclave's other incarnations this month, whose spend its own budget counts too. Only a hold reads
	// them, so a recovery has none.
	incarnationIds []sidecar.Id
	// The policy's budget rows that bind the caller (computePolicyBudgets). Only a hold reads them.
	policyBudgets []*protocol.AclComputeBudgetRow
}

// The digest a network's request is claimed under.
func (self computeTeeRequest) digest() [sha256.Size]byte {
	return sha256.Sum256(append(self.networkId[:], self.requestId[:]...))
}

// The same primary and ledger settings for hold, recovery and settlement.
func newComputeTeeOperations(engine *ComputeEngine, db operator.Db, install *ComputeTeeInstallation) *computeTeePostgresOperations {
	settings := install.Ledger
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	return &computeTeePostgresOperations{env: engine.Env(), db: db, now: engine.clock.Now, settings: settings}
}

// Grant the complete instance batch together.
func (self *computeTeePostgresOperations) issue(ctx context.Context, grants []computeTeeGrant) error {
	rows := make([]model.ComputeTeeGrant, 0, len(grants))
	for _, grant := range grants {
		row, err := grant.pick.digests()
		if err != nil {
			return err
		}
		row.KeyDigest = grant.keyHash
		// PostgreSQL timestamps resolve to a microsecond. Never extend a deadline.
		row.Issued = grant.issued.Truncate(time.Microsecond)
		row.Expires = grant.expires.Truncate(time.Microsecond)
		rows = append(rows, row)
	}
	return model.ComputeTeeIssue(ctx, self.db, rows)
}

// Count budgets exactly as the direct path does.
func (self *computeTeePostgresOperations) budgets() controller.ComputeBudgetLines {
	return computeCountedBudgets(self.settings)
}

// First spend the one-use grant and request. Only that transaction's confirmed winner can ask
// for the ordinary Redis and PostgreSQL ledger hold. A failed bind never permits dispatch.
func (self *computeTeePostgresOperations) consumeAndHold(ctx context.Context, pick computeTeePick, hold int64,
	check func(computeTeeGrant, time.Time) bool) (computeTeeOperation, error) {
	var empty computeTeeOperation
	row, err := pick.digests()
	if err != nil {
		return empty, err
	}
	terms := pick.terms
	r := terms.request
	digest := r.digest()
	lookupId := sidecar.NewId()
	var grant computeTeeGrant
	err = model.ComputeTeeClaim(ctx, self.db, row.NonceDigest, row.AdmissionDigest, digest, lookupId, self.now,
		func(locked model.ComputeTeeGrant, now time.Time) bool {
			grant = computeTeeGrant{pick: pick, keyHash: locked.KeyDigest, issued: locked.Issued, expires: locked.Expires}
			return check(grant, now)
		})
	if err != nil {
		return empty, err
	}
	var agentId, memberId *sidecar.Id
	if r.agentId != (sidecar.Id{}) {
		agentId = &r.agentId
	}
	if terms.memberId != (sidecar.Id{}) {
		memberId = &terms.memberId
	}
	budgets := self.budgets()
	lines, err := (&computeCallBudgets{
		networkId: r.networkId,
		caller: &model.ComputeBudgetCaller{
			SidecarId: r.sidecarId, AgentId: agentId, Tagged: terms.tagged,
		},
		memberId:       memberId,
		policy:         self.policyBudgets,
		incarnationIds: self.incarnationIds,
	}).lines(self.settings)
	if err != nil {
		return empty, err
	}
	name, err := sidecar.InferParseModelName(r.model, sidecar.DefaultInferSettings())
	if err != nil {
		return empty, err
	}
	catalogId, version := name.Provider+"-"+name.Model, int64(r.catalogVersion)
	reference := lookupId.String()
	answer, err := controller.ComputeHold(self.env, ctx, self.settings, &controller.ComputeHoldRequest{
		NetworkId: r.networkId, Kind: model.ComputeChargeKindInference, Path: model.ComputeHoldPathTee, SubjectRef: r.requestId,
		SidecarId: r.sidecarId, AgentId: agentId, MemberId: memberId, CatalogId: &catalogId, CatalogVersion: &version,
		Provider: int16(ComputeProviderCodeChutes), PriceRead: &terms.priceRead, ProviderRef: &reference,
		HoldNanoUsd: hold, ReserveNanoUsd: hold, Lines: lines, Budgets: budgets,
	})
	if err == nil && answer != nil && !answer.Admitted && answer.Refusal != nil {
		return empty, &computeTeeHoldRefused{refusal: computeLedgerRefusal(answer.Refusal)}
	}
	if err != nil || answer == nil || !answer.Admitted || answer.Finished || answer.OpKey == (sidecar.Id{}) {
		return empty, errComputeTeeRefused
	}
	op := computeTeeOperation{grant: grant, opKey: answer.OpKey, lookupId: reference, holdNanoUsd: hold}
	encoded, err := op.encode()
	if err == nil {
		err = model.ComputeTeeBind(ctx, self.db, lookupId, op.opKey, encoded)
	}
	if err != nil {
		// No sender has seen this operation. A lost release reply remains recoverable through compute_op.
		_, _ = controller.ComputeRelease(self.env, ctx, self.settings, r.networkId, op.opKey)
		return empty, err
	}
	return op, nil
}

// Exactly one sender may enter dispatch.
func (self *computeTeePostgresOperations) beginDispatch(ctx context.Context, op computeTeeOperation) error {
	data, err := op.encode()
	if err != nil {
		return err
	}
	return model.ComputeTeeDispatch(ctx, self.db, op.opKey, data, self.now)
}

// Immutable decision, recorded before the prepaid account or customer ledger moves.
type computeTeeDecision struct {
	Release, AccountHeld bool
	Usage                ComputeUsage
	Units                computeUsdcUnits
	ChargeNanoUsd        int64
}

// The receipt omits all transport payloads.
func (self computeTeeOutcome) encode() ([]byte, error) {
	return json.Marshal(computeTeeDecision{Release: self.release, AccountHeld: self.accountHeld, Usage: self.usage, Units: self.units, ChargeNanoUsd: self.chargeNanoUsd})
}

// Refuse a conflicting terminal decision before settlement.
func (self *computeTeePostgresOperations) record(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) (bool, error) {
	operation, err := op.encode()
	if err != nil {
		return false, err
	}
	decision, err := outcome.encode()
	if err != nil {
		return false, err
	}
	return model.ComputeTeeDecide(ctx, self.db, op.opKey, operation, decision, outcome.release)
}

// The released row keeps a digest of the request and its own key, which no request has.
func (self *computeTeePostgresOperations) reopen(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) error {
	if !outcome.release {
		return errComputeTeePending
	}
	decision, err := outcome.encode()
	if err != nil {
		return err
	}
	request := op.grant.pick.terms.request.digest()
	return model.ComputeTeeReopen(ctx, self.db, op.opKey, decision, request, sha256.Sum256(append(request[:], op.opKey[:]...)))
}

// Confirm the durable decision before replaying a release.
func (self *computeTeePostgresOperations) recorded(ctx context.Context, opKey sidecar.Id) (computeTeeOperation, computeTeeOutcome, error) {
	var stored computeTeeDecision
	row, err := model.ComputeTeeRead(ctx, self.db, opKey)
	if err != nil || json.Unmarshal(row.Decision, &stored) != nil {
		return computeTeeOperation{}, computeTeeOutcome{}, errComputeTeePending
	}
	op, err := computeTeeDecodeOperation(row.Operation, opKey)
	return op, computeTeeOutcome{release: stored.Release, accountHeld: stored.AccountHeld, usage: stored.Usage, units: stored.Units, chargeNanoUsd: stored.ChargeNanoUsd}, err
}

// Commit the exact customer-ledger outcome. A repeated delivery must match what the row holds.
func (self *computeTeePostgresOperations) finish(ctx context.Context, op computeTeeOperation, outcome computeTeeOutcome) error {
	stored, recorded, err := self.recorded(ctx, op.opKey)
	if err != nil || stored != op || recorded != outcome {
		return errComputeTeePending
	}
	terms := op.grant.pick.terms
	networkId := terms.request.networkId
	at := self.now().UTC()
	if outcome.release {
		state, err := controller.ComputeRelease(self.env, ctx, self.settings, networkId, op.opKey)
		if err != nil || state != controller.ComputeReleaseReleased {
			return errComputeTeePending
		}
	} else {
		usage := outcome.usage
		actual := &controller.ComputeOutcome{AmountNanoUsd: outcome.chargeNanoUsd,
			CostNanoUsd: int64(outcome.units) * terms.nanoUsdPerUnit, EndTime: at, SettleTime: at,
			Units: model.ComputeUnits{InputTokens: int64(usage.InputTokens), OutputTokens: int64(usage.OutputTokens),
				CachedTokens: int64(usage.CachedInputTokens), CacheWriteTokens: int64(usage.CacheWriteTokens), CacheWriteLongTokens: int64(usage.CacheWriteLongTokens)}}
		answer, err := controller.ComputeSettle(self.env, ctx, self.settings, &controller.ComputeSettleRequest{
			NetworkId: networkId, OpKey: op.opKey, Path: model.ComputeHoldPathTee, Outcome: actual, Budgets: self.budgets(),
		})
		if err != nil || answer == nil || (answer.State != controller.ComputeSettleSettled && answer.State != controller.ComputeSettleRepeat) ||
			answer.Outcome == nil || answer.Outcome.Units != actual.Units || answer.Outcome.AmountNanoUsd != actual.AmountNanoUsd ||
			answer.Outcome.CostNanoUsd != actual.CostNanoUsd {
			return errComputeTeePending
		}
	}
	operation, err := op.encode()
	if err != nil {
		return err
	}
	decision, err := outcome.encode()
	if err != nil {
		return err
	}
	return model.ComputeTeeFinish(ctx, self.db, op.opKey, operation, decision, at)
}
