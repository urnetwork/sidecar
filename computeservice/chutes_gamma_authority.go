// Who says that Chutes' gamma account may take a call, and what a call used (CO-97, K-112; owner decision 1268): the
// ComputeTeeAuthority of a deployment whose compute_gamma.yml pays Chutes in gamma and says usage: stream.
//
//	account    K_P's, as compute_gamma.yml names it, once a balance read under K_P's own signature stands that is no
//	           older than a reservation may rely on
//	technical  Chutes' own gate as an operator recorded it in compute_provider (sidecarctl), passed and not due again.
//	           It is recorded once one real call confirmed the token counts in the stream, the payment and the sealed
//	           route, so until then every Chutes model is closed; and it stands only for a policy that pins the
//	           streamed envelope, since a whole answer tells no counts
//	quote      the call's worst case at Chutes' own price, which is the published catalog version's without the markup,
//	           so a repeated quote for one version never changes. The contract id holds the three prices, so a call is
//	           priced alike after a restart
//	counts     what the relay says was made of the answer (Served): its last clear usage line, and by its bytes what no
//	           line covers (owner decision 1283). They are kept here, in this process alone, until the settlement has
//	           them. A process that is killed loses them, and so does a call whose send got no answer: such a call stays
//	           open and is given up at no charge a day later (RecoverTeeCharge)
//	reflected  the calls settled ReflectAfter or more before a balance read, which that balance has taken in
//
// The person is charged the catalog's price for those counts, never more than the hold their network saw taken. What
// Chutes really took shows in its balance, which each hourly read brings, and the day's report compares the two (§10.7).
//
// Safe for concurrent use.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The authority's tunables.
type ChutesGammaAuthoritySettings struct {
	// How long a read of Chutes' row is relied on: 10 seconds, so a call's own checks read it once.
	GateReadMaxAge time.Duration
	// How long a call's counts wait for its settlement: an hour, several of the recovery's tries.
	CountsMaxAge time.Duration
	// How long before a balance read a call has to be settled for that balance to have taken it in: 5 minutes.
	ReflectAfter time.Duration
	// The most calls one balance read takes in: 100,000. The rest wait for the next.
	ReflectMaxCount int
}

// The defaults, the only place one is set.
func DefaultChutesGammaAuthoritySettings() *ChutesGammaAuthoritySettings {
	return &ChutesGammaAuthoritySettings{
		GateReadMaxAge:  10 * time.Second,
		CountsMaxAge:    time.Hour,
		ReflectAfter:    5 * time.Minute,
		ReflectMaxCount: 100_000,
	}
}

// What builds a ChutesGammaAuthority.
type ChutesGammaAuthorityArgs struct {
	// Required: the process's Env, whose Db holds the account, the providers' rows and the catalog's versions.
	Env operator.Env
	// Required: how this environment pays, whose Chutes entry has to be gamma's.
	Config *GammaTreasuryConfig
	// The providers' settings, for the gate's re-check. nil: DefaultComputeProviderSettings.
	Providers *ComputeProviderSettings
	// The oldest balance a call relies on. 0: DefaultComputeChutesUsdcSettings'.
	BalanceMaxAge time.Duration
	// The markup the catalog's prices carry. nil: the ledger's defaults.
	Ledger *model.ComputeLedgerSettings
	// nil: the real clock.
	Clock sidecar.Clock
	// nil: DefaultChutesGammaAuthoritySettings.
	Settings *ChutesGammaAuthoritySettings
}

// The authority of the file header.
type ChutesGammaAuthority struct {
	env       operator.Env
	account   computeUsdcAccountRef
	providers *ComputeProviderSettings
	ledger    *model.ComputeLedgerSettings
	maxAge    time.Duration
	clock     sidecar.Clock
	settings  ChutesGammaAuthoritySettings

	stateLock sync.Mutex
	// the row's last read, and when
	row     *ComputeProviderRow
	rowRead time.Time
	// a published version's Chutes entries never change, so each version is read once: the two newest asked for
	versions []*ComputeCatalogVersion
	counts   map[ComputeTeeLookup]*chutesGammaCounts
}

// One call's counts, and when they came.
type chutesGammaCounts struct {
	usage ComputeUsage
	at    time.Time
}

var (
	_ ComputeTeeAuthority           = (*ChutesGammaAuthority)(nil)
	_ ComputeTeeServedAuthority     = (*ChutesGammaAuthority)(nil)
	_ ComputeChutesGammaReflections = (*ChutesGammaAuthority)(nil)
)

// What the authority refuses with. The message says which check; none of it reaches a device.
var errChutesGammaAuthority = errors.New("chutes: closed")

// The authority over args, refused where Chutes is not paid in gamma there or its usage isn't told in the stream.
func NewChutesGammaAuthority(args *ChutesGammaAuthorityArgs) (*ChutesGammaAuthority, error) {
	if args == nil || args.Env == nil || args.Config == nil {
		return nil, fmt.Errorf("%w: no database or no compute_gamma.yml", errChutesGammaAuthority)
	}
	chutes := args.Config.Provider(ComputeProviderIdChutes)
	if chutes == nil || chutes.Method != ComputeProviderPaymentGamma || chutes.Triple == nil {
		return nil, fmt.Errorf("%w: compute_gamma.yml doesn't pay it in gamma", errChutesGammaAuthority)
	}
	if chutes.Usage != ComputeChutesUsageStream {
		return nil, fmt.Errorf("%w: compute_gamma.yml doesn't say usage: %s", errChutesGammaAuthority, ComputeChutesUsageStream)
	}
	self := &ChutesGammaAuthority{
		env:       args.Env,
		account:   computeUsdcAccountRef{provider: ComputeProviderIdChutes, accountId: chutes.Triple.ApiKeyHotkey.Ss58(), unitId: ComputeChutesGammaUnit},
		providers: args.Providers, ledger: args.Ledger, maxAge: args.BalanceMaxAge, clock: args.Clock,
		counts: map[ComputeTeeLookup]*chutesGammaCounts{},
	}
	if self.providers == nil {
		self.providers = DefaultComputeProviderSettings()
	}
	if self.ledger == nil {
		self.ledger = model.DefaultComputeLedgerSettings()
	}
	if self.maxAge <= 0 {
		self.maxAge = DefaultComputeChutesUsdcSettings().BalanceMaxAge
	}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultChutesGammaAuthoritySettings()
	}
	if settings.GateReadMaxAge < 0 || settings.CountsMaxAge <= 0 || settings.ReflectAfter < 0 || settings.ReflectMaxCount <= 0 {
		return nil, fmt.Errorf("%w: its settings don't stand", errChutesGammaAuthority)
	}
	self.settings = *settings
	return self, nil
}

// The TEE installation of a compute host that pays Chutes as args.Config says: the account, one network's share of it
// (owner decision 1266) and the authority. An error says why Chutes stays closed there.
func NewChutesGammaInstallation(args *ChutesGammaAuthorityArgs) (*ComputeTeeInstallation, error) {
	authority, err := NewChutesGammaAuthority(args)
	if err != nil {
		return nil, err
	}
	account := DefaultComputeChutesUsdcSettings()
	account.AccountId, account.UnitId = authority.account.accountId, authority.account.unitId
	account.BalanceMaxAge = authority.maxAge
	account.NetworkOpenUnits = args.Config.Provider(ComputeProviderIdChutes).NetworkOpenMaxNanoUsd
	return &ComputeTeeInstallation{Account: account, Authority: authority, Ledger: authority.ledger}, nil
}

// Until when both checks pass for the line policy pins, the zero time where one doesn't: ComputeCatalogTeeEligibility
// for the job that publishes the catalog, whose process holds no signer. The balance it asks for is one the compute
// host read under K_P, and the host checks everything again at each call.
func (self *ChutesGammaAuthority) GateUntil(ctx context.Context, policy *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) time.Time {
	gate := computeChutesUsdcGate{
		account: self.account,
		now:     self.clock.Now,
		verifyAccount: func(ctx context.Context, _ computeUsdcAccountRef, at time.Time) (computeChutesUsdcEvidence, error) {
			result, err := self.CheckAccount(ctx, at)
			return result.evidence(), err
		},
		verifyTechnicalGate: func(ctx context.Context, _ computeUsdcAccountRef, line *sidecar.ComputePolicyProvider, at time.Time) (computeChutesUsdcEvidence, error) {
			result, err := self.CheckTechnical(ctx, line, at)
			return result.evidence(), err
		},
	}
	return gate.eligibleUntil(ctx, policy, provider)
}

// See ComputeTeeAuthority: the file header's account row. Its deadline is the gate's, not the balance's, since each
// reservation asks for a current balance itself and a grant's terms may not change with the hourly read.
func (self *ChutesGammaAuthority) CheckAccount(ctx context.Context, at time.Time) (ComputeTeeEligibility, error) {
	balance, err := model.ComputeUsdcNewestBalance(self.env, ctx, computeChutesUsdcModelAccount(self.account))
	if err != nil {
		return ComputeTeeEligibility{}, err
	}
	if balance == nil || balance.ReadTime.Add(self.maxAge).Before(at) {
		return ComputeTeeEligibility{}, fmt.Errorf("%w: no balance of its account has been read lately", errChutesGammaAuthority)
	}
	return self.eligible(ctx, at)
}

// See ComputeTeeAuthority: the file header's technical row.
func (self *ChutesGammaAuthority) CheckTechnical(ctx context.Context, line *sidecar.ComputePolicyProvider, at time.Time) (ComputeTeeEligibility, error) {
	if line == nil || line.Id != string(ComputeProviderIdChutes) || line.Transport == nil || line.Transport.Envelope != sidecar.InferChutesStreamEnvelopeId {
		return ComputeTeeEligibility{}, fmt.Errorf("%w: the signed policy doesn't pin %s", errChutesGammaAuthority, sidecar.InferChutesStreamEnvelopeId)
	}
	return self.eligible(ctx, at)
}

// The account, until its provider's gate is due again.
func (self *ChutesGammaAuthority) eligible(ctx context.Context, at time.Time) (ComputeTeeEligibility, error) {
	until, err := self.gateUntil(ctx, at)
	if err != nil {
		return ComputeTeeEligibility{}, err
	}
	return ComputeTeeEligibility{AccountId: self.account.accountId, UnitId: self.account.unitId, Until: until}, nil
}

// When Chutes' recorded gate is due again: an error where none passed, the last one failed, the row isn't gated or the
// re-check is due.
func (self *ChutesGammaAuthority) gateUntil(ctx context.Context, at time.Time) (time.Time, error) {
	row, err := self.providerRow(ctx)
	if err != nil {
		return time.Time{}, err
	}
	gate, _ := ComputeProviderGateOf(ComputeProviderIdChutes)
	if row == nil || row.Status != ComputeProviderStatusGated {
		return time.Time{}, fmt.Errorf("%w: its gate %s isn't recorded as passed", errChutesGammaAuthority, gate)
	}
	if last := row.LastGate(gate); last == nil || last.Result != ComputeProviderGatePass {
		return time.Time{}, fmt.Errorf("%w: its gate %s isn't recorded as passed", errChutesGammaAuthority, gate)
	}
	due := row.RecheckDue(self.providers.GateRecheckInterval)
	if due.IsZero() || !at.Before(due) {
		return time.Time{}, fmt.Errorf("%w: its gate is due again since %s", errChutesGammaAuthority, due.Format(time.DateOnly))
	}
	return due, nil
}

// Chutes' row, at most GateReadMaxAge old; nil where there is none.
func (self *ChutesGammaAuthority) providerRow(ctx context.Context) (*ComputeProviderRow, error) {
	now := self.clock.Now()
	self.stateLock.Lock()
	row, read := self.row, self.rowRead
	self.stateLock.Unlock()
	if !read.IsZero() && !now.Before(read) && now.Before(read.Add(self.settings.GateReadMaxAge)) {
		return row, nil
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	rows, err := NewComputeProviderStore(db, self.providers).Providers(ctx)
	if err != nil {
		return nil, err
	}
	row = nil
	for _, candidate := range rows {
		if candidate.Id == ComputeProviderIdChutes {
			row = candidate
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.row, self.rowRead = row, now
	return row, nil
}

// See ComputeTeeAuthority: the file header's quote row.
func (self *ChutesGammaAuthority) Quote(ctx context.Context, modelId string, catalogVersion uint64) (ComputeTeeQuote, error) {
	until, err := self.gateUntil(ctx, self.clock.Now())
	if err != nil {
		return ComputeTeeQuote{}, err
	}
	version, err := self.catalogVersion(ctx, catalogVersion)
	if err != nil {
		return ComputeTeeQuote{}, err
	}
	var entry *protocol.InferCatalogModel
	for _, candidate := range version.Answer.GetModels() {
		if candidate.GetProvider() == string(ComputeProviderIdChutes) && candidate.GetProviderModelId() == modelId {
			if entry != nil {
				return ComputeTeeQuote{}, fmt.Errorf("%w: version %d lists the model twice", errChutesGammaAuthority, catalogVersion)
			}
			entry = candidate
		}
	}
	if entry == nil {
		return ComputeTeeQuote{}, fmt.Errorf("%w: version %d doesn't list the model", errChutesGammaAuthority, catalogVersion)
	}
	contract := &chutesGammaContract{}
	for _, price := range []struct {
		cost   *int64
		retail int64
	}{
		{&contract.input, entry.GetInputNanoUsdPerMillion()},
		{&contract.cached, entry.GetCachedInputNanoUsdPerMillion()},
		{&contract.output, entry.GetOutputNanoUsdPerMillion()},
	} {
		if *price.cost, err = self.cost(price.retail); err != nil {
			return ComputeTeeQuote{}, err
		}
	}
	reserve, err := model.ComputeWorstCase(entry.GetContextWindow(), entry.GetMaxOutput(), contract.input, contract.output)
	if err != nil {
		return ComputeTeeQuote{}, err
	}
	return ComputeTeeQuote{ContractId: contract.id(), BillingScope: chutesGammaBillingScope, Until: until, ReserveUnits: reserve, NanoUsdPerUnit: 1}, nil
}

// The published version of that number, among the two newest, which are all a call is admitted under.
func (self *ChutesGammaAuthority) catalogVersion(ctx context.Context, number uint64) (*ComputeCatalogVersion, error) {
	self.stateLock.Lock()
	versions := self.versions
	self.stateLock.Unlock()
	for _, version := range versions {
		if version.Version == number {
			return version, nil
		}
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	if versions, err = NewComputeCatalogStore(db, nil).Newest(ctx, 2); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.versions = versions
	self.stateLock.Unlock()
	for _, version := range versions {
		if version.Version == number {
			return version, nil
		}
	}
	return nil, fmt.Errorf("%w: no catalog version %d stands", errChutesGammaAuthority, number)
}

// What a catalog price costs URnetwork, in nano-USD: the price without the markup, rounded down. The catalog rounded
// the marked-up cost up, so this is never less than the cost the version was published from.
func (self *ChutesGammaAuthority) cost(retail int64) (int64, error) {
	if retail < 0 || self.ledger.MarkupNumerator <= 0 || self.ledger.MarkupDenominator <= 0 || self.ledger.MarkupNumerator < self.ledger.MarkupDenominator {
		return 0, fmt.Errorf("%w: no markup", model.ErrComputePrice)
	}
	hi, lo := bits.Mul64(uint64(retail), uint64(self.ledger.MarkupDenominator))
	cost, _ := bits.Div64(hi, lo, uint64(self.ledger.MarkupNumerator))
	return int64(cost), nil
}

// The billing scope of every call, and the contract id's first word: identifiers.
const (
	chutesGammaBillingScope = "chutes-gamma"
	chutesGammaContractWord = "chutes-gamma-1"
)

// Chutes' prices of one model, in nano-USD per million tokens, as a contract id holds them.
type chutesGammaContract struct {
	input, cached, output int64
}

// The contract's id: its word and its prices.
func (self *chutesGammaContract) id() string {
	return fmt.Sprintf("%s:%d:%d:%d", chutesGammaContractWord, self.input, self.cached, self.output)
}

// The contract an id names, exactly as id writes it.
func parseChutesGammaContract(id string) (*chutesGammaContract, error) {
	parts := strings.Split(id, ":")
	if len(parts) != 4 {
		return nil, fmt.Errorf("%w: no contract of ours", errChutesGammaAuthority)
	}
	contract := &chutesGammaContract{}
	for i, price := range []*int64{&contract.input, &contract.cached, &contract.output} {
		value, err := strconv.ParseInt(parts[1+i], 10, 64)
		if err != nil || value < 0 {
			return nil, fmt.Errorf("%w: no contract of ours", errChutesGammaAuthority)
		}
		*price = value
	}
	if contract.id() != id {
		return nil, fmt.Errorf("%w: no contract of ours", errChutesGammaAuthority)
	}
	return contract, nil
}

// See ComputeTeeAuthority: a call is known by the broker's own lookup id, which nothing has to confirm first.
func (self *ChutesGammaAuthority) Bind(ctx context.Context, lookup ComputeTeeLookup) (ComputeTeeLookup, error) {
	if lookup.AccountId != self.account.accountId || lookup.UnitId != self.account.unitId || lookup.BillingScope != chutesGammaBillingScope {
		return ComputeTeeLookup{}, fmt.Errorf("%w: another account's call", errChutesGammaAuthority)
	}
	return lookup, ctx.Err()
}

// See ComputeTeeServedAuthority: the file header's counts row.
func (self *ChutesGammaAuthority) Served(ctx context.Context, lookup ComputeTeeLookup, usage ComputeUsage) error {
	if _, err := self.Bind(ctx, lookup); err != nil {
		return err
	}
	if usage.State != ComputeUsageFinished || usage.ModelId != lookup.ModelId || usage.RequestId == "" {
		return fmt.Errorf("%w: counts of no finished call", errChutesGammaAuthority)
	}
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key, counts := range self.counts {
		if !now.Before(counts.at.Add(self.settings.CountsMaxAge)) {
			delete(self.counts, key)
		}
	}
	if counts, came := self.counts[lookup]; came && counts.usage != usage {
		return fmt.Errorf("%w: a second set of counts for one call", errChutesGammaAuthority)
	}
	self.counts[lookup] = &chutesGammaCounts{usage: usage, at: now}
	return nil
}

// See ComputeTeeAuthority: the counts Served was given, at the price without the markup of the contract the caller
// checks them against. An error where none came, which never says that the call was not served.
func (self *ChutesGammaAuthority) Lookup(ctx context.Context, lookup ComputeTeeLookup) (ComputeTeeBill, error) {
	self.stateLock.Lock()
	counts := self.counts[lookup]
	self.stateLock.Unlock()
	if counts == nil {
		return ComputeTeeBill{}, fmt.Errorf("%w: nothing here knows what the call used", errChutesGammaAuthority)
	}
	units, err := self.Price(ctx, lookup.ContractId, counts.usage)
	if err != nil {
		return ComputeTeeBill{}, err
	}
	return ComputeTeeBill{Lookup: lookup, Usage: counts.usage, Units: units}, nil
}

// See ComputeTeeAuthority: usage at a contract's prices, rounded up to the unit.
func (self *ChutesGammaAuthority) Price(ctx context.Context, contractId string, usage ComputeUsage) (int64, error) {
	contract, err := parseChutesGammaContract(contractId)
	if err != nil {
		return 0, err
	}
	units, err := computeDirectUsageCharge(&usage, &protocol.InferCatalogModel{
		InputNanoUsdPerMillion: contract.input, CachedInputNanoUsdPerMillion: contract.cached, OutputNanoUsdPerMillion: contract.output,
	})
	if err != nil {
		return 0, err
	}
	return units, ctx.Err()
}

// See ComputeTeeAuthority: Chutes has no read of a call's usage.
func (self *ChutesGammaAuthority) Usage(context.Context, string) (*ComputeUsage, error) {
	return nil, ErrComputeNotOffered
}

// See ComputeChutesGammaReflections: the file header's reflected row.
func (self *ChutesGammaAuthority) GammaReflected(ctx context.Context, accountId string, at time.Time, nanoUsd int64) ([]operator.Id, error) {
	if accountId != self.account.accountId {
		return nil, fmt.Errorf("%w: another account's balance", errChutesGammaAuthority)
	}
	return model.ComputeUsdcUnreflected(self.env, ctx, computeChutesUsdcModelAccount(self.account), at.Add(-self.settings.ReflectAfter),
		self.settings.ReflectMaxCount)
}
