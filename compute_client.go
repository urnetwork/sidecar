//go:build !ios_extension && !sidecar_http

// The device's compute client (DESIGN-COMPUTE §3.2, §9; BAL-M12-17): one per Sidecar, a compute component on every leg
// but the VPN component and the page Worker (§15.4), which `ur compute` (through DaemonComputeMethods), the sdk's
// Compute() and the compute tools call. It holds no credential of its own: every call goes through the Sidecar's
// SidecarApi (compute_client_api.go), which keeps the token in this process (I-7), and nothing it answers holds a card,
// a token, a store receipt or a promotion code.
//
//	Balance       the network's balance as the caller may see it; a person's surface's, never an agent's (§7.5's
//	              compute_balance reads AccountState: the state alone)
//	Packs         §9.5's Stripe packs, and the compute tiers every store and Stripe sell as compute_products.go
//	              registers them (§48.5), each with its product id
//	Checkout      a Stripe Checkout for one credit purchase or a compute tier (§48.6)
//	Redeem        a promotion code; a Confirm method in the daemon (D-CORE-13)
//	AutoRenew     the legacy renewal status in the balance, read only
//	Charges, Statement, Spend
//	              the read routes' answers, every id named on the device (compute_labels.go)
//	Refund        a Stripe lot's unspent part (§9.12)
//	RaiseBudget   kind 21 (§16.3), filed through Sidecar.Authorize with BAL-M12-16's effect, which sends the approved
//	              raise to the broker's POST compute/v1/budget/raise; refused until that effect registers
//
// The client also raises compute_low (compute_events.go). Its loop reads the balance when asked: by a hint or a resync
// on the compute push topic, which a small SidecarComponent subscribes to in each client generation (QD-1238); by a
// hold the broker refused (HoldRefused, which INFER's and SRCH's remote paths call); and every BalancePollInterval
// while no generation holds the topic. Asks coalesce, at most one read a BalanceReadMinInterval, and a failed read
// retries with backoff a bounded number of times.
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The compute component's name (compute_sidecar.go), and the client generations' part's (sidecar_component.go).
const (
	computeClientComponentName = "compute"
	computeHintComponentName   = "compute-balance"
)

var (
	// A surface of a client that has closed.
	ErrComputeClientClosed = errors.New("compute client closed")
	// No store products are registered: ComputeStoreProducts (BAL-M12-09) has not landed in this build, so the apps
	// sell no store product yet.
	ErrComputeStoreProductsUnavailable = errors.New("the stores' compute products are not in this build")
	// Kind 21's effect, which sends an approved raise to the broker, is not in this build (BAL-M12-16): nothing is
	// filed.
	ErrComputeBudgetRaiseUnavailable = errors.New("budget raises are not in this build")
	// A raise the client cannot file: no subject, both an agent and a grant, an unknown period, an amount not above
	// the current one, or an approval that is not this raise's.
	ErrComputeBudgetRaiseInvalid = errors.New("budget raise refused")
	// An approved raise the broker refused, whose answer never came, or whose day or month has ended: the budget is as
	// it was as far as is known.
	ErrComputeBudgetRaiseNotDone = errors.New("the approved budget raise did not complete")
	// The running identity or bearer of an app spend read is no longer current.
	errComputeSpendScope = errors.New("compute spend scope changed")
	// A personal balance and its open reserves must belong to one enrollment.
	errComputeBalanceScope = errors.New("compute balance scope changed")
)

// Registers the client, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(computeClientComponentName, newSidecarComputeClient, func(client *ComputeClient) { client.Close() })
}

// What a ComputeClient is built on: the parts of its Sidecar it uses, which a test may fake.
type computeClientHost interface {
	// The Sidecar's api client, holding its token.
	computeApi() *SidecarApi
	// Raises one event to the host's listeners.
	emitEvent(event SidecarEvent)
	// This sidecar's ids, nil before it holds an identity.
	currentIdentity() *SidecarIdentity
	// §5.4's gate.
	Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	// Seals a version-5 action's detail (approval_compute_detail.go).
	SealActionDetail5(ctx context.Context, clear *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail5) (*StoredCanonicalAction, error)
}

// A host whose approval gate says which raises it filed.
type computeBudgetRaiseFiler interface {
	// The raises filed for args' run and agent that can still answer args, newest first (budget_raises.go).
	filedBudgetRaises(args *ComputeBudgetRaiseArgs) []*StoredCanonicalAction
}

// See computeBudgetRaiseFiler: none with no approval gate installed.
func (self *Sidecar) filedBudgetRaises(args *ComputeBudgetRaiseArgs) []*StoredCanonicalAction {
	gate, err := self.ApprovalGate()
	if err != nil {
		return nil
	}
	return gate.filedBudgetRaises(args)
}

// The Sidecar's api client.
func (self *Sidecar) computeApi() *SidecarApi {
	return self.sidecarApi
}

// What a ComputeClient is made with.
type ComputeClientArgs struct {
	Host     computeClientHost
	Settings *ComputeClientSettings
	// What the labeler holds catalog ids to (§6.3's grammar); nil reads the defaults.
	InferSettings *InferSettings
	// What names the views' ids; nil names none, every id unknown.
	Sources *ComputeLabelSources
	// Nil reads real time.
	Clock Clock
	Log   Logger
	// No loop: a test drives each read itself.
	manual bool
}

// A Sidecar's compute client. Construct with NewComputeClient.
type ComputeClient struct {
	waitBook         computeWaitBook
	ctx              context.Context
	cancel           context.CancelFunc
	host             computeClientHost
	settings         *ComputeClientSettings
	inferSettings    *InferSettings
	sources          *ComputeLabelSources
	clock            Clock
	log              Logger
	low              computeLowTracker
	overrunNetworkId Id
	overrunNotices   map[string]computeOverrunNotice
	pausedProviders  []string
	// Orders the overruns' notices and the days kept of them. Taken before stateLock; the device's store is read and
	// written under it, never under stateLock.
	noticeLock   sync.Mutex
	lowListeners *CallbackList[ComputeLowListener]
	// A read asked for by a hint, a resync or a refused hold: one waits at most, so a burst asks once.
	asks chan struct{}
	// Closed when the loop has returned; closed at once for a manual client.
	done chan struct{}
	// Serializes this Sidecar's spend scope checks. No transport or label read holds it.
	spendScopeGate chan struct{}

	stateLock sync.Mutex
	notNow    map[string]time.Time
	// By enclave, the end of the last month whose renewal was raised to this device's person; nil until it is read.
	monthsRaised map[string]int64
	// Counts the balance reads in the order they were sent.
	balanceRead uint64
	// What the newest answer says of a suspended network's hosted files.
	storageNotice computeStorageNotice
	// How many client generations hold the compute push topic now.
	pushHolders int
	closed      bool
}

// The client on sidecar: its settings, its sources and its clock, and its part of each client generation, which
// holds the compute push topic.
func newSidecarComputeClient(sidecar *Sidecar) (*ComputeClient, error) {
	client, err := NewComputeClient(&ComputeClientArgs{
		Host:          sidecar,
		Settings:      sidecar.settings.Compute,
		InferSettings: sidecar.settings.Infer,
		Sources:       newComputeLabelSources(sidecar, computeLabelSourcesRegistrations),
		Clock:         sidecar.clock,
		Log:           sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	// listed as AddComponent lists one, but without its wake: the client constructs before the run loop starts
	// (compute_sidecar.go), whose first pass attaches every listed component, so a wake would only add a pass. The leg
	// closes it with the rest as the Sidecar ends, after this client.
	leg, ok := sidecar.leg.(*sidecarConnectLeg)
	if !ok {
		// no client generations, so no push: the poll stands in
		return client, nil
	}
	if err := leg.addComponent(&computeHintComponent{client: client}); err != nil && sidecar.log.V(1).Enabled() {
		sidecar.log.Infof("[compute]the balance hint is not subscribed: %s", err)
	}
	return client, nil
}

// This Sidecar's compute client, or why it has none.
func (self *Sidecar) ComputeClient() (*ComputeClient, error) {
	return sidecarComputeComponent[ComputeClient](self, computeClientComponentName)
}

// A client over args, its loop started unless args is a test's manual one.
func NewComputeClient(args *ComputeClientArgs) (*ComputeClient, error) {
	if args == nil || args.Host == nil {
		return nil, fmt.Errorf("%w: a compute client needs its host", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeClientSettings()
	}
	inferSettings := args.InferSettings
	if inferSettings == nil {
		inferSettings = DefaultInferSettings()
	}
	sources := args.Sources
	if sources == nil {
		sources = &ComputeLabelSources{}
	}
	clock := settings.clock
	if clock == nil {
		clock = clockOrReal(args.Clock)
	}
	log := loggerOrDefault(args.Log)
	ctx, cancel := context.WithCancel(context.Background())
	client := &ComputeClient{
		ctx:            ctx,
		cancel:         cancel,
		host:           args.Host,
		settings:       settings,
		inferSettings:  inferSettings,
		sources:        sources,
		clock:          clock,
		log:            log,
		lowListeners:   NewCallbackList[ComputeLowListener](),
		asks:           make(chan struct{}, 1),
		done:           make(chan struct{}),
		spendScopeGate: make(chan struct{}, 1),
	}
	if args.manual {
		close(client.done)
	} else {
		go client.run()
	}
	return client, nil
}

// Ends the loop and waits for it. Later calls answer ErrComputeClientClosed. The client generations' part ends with the
// Sidecar's components, and a hint it takes after this asks nothing of the ended loop.
func (self *ComputeClient) Close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		self.waitBook = computeWaitBook{}
	}()
	self.cancel()
	<-self.done
}

// Whether Close has run.
func (self *ComputeClient) isClosed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed
}

// The api, or ErrComputeClientClosed.
func (self *ComputeClient) api() (*SidecarApi, error) {
	if self.isClosed() {
		return nil, ErrComputeClientClosed
	}
	api := self.host.computeApi()
	if api == nil {
		return nil, fmt.Errorf("%w: no api client", ErrComputeClientClosed)
	}
	return api, nil
}

// ctx bounded by RequestTimeout, where it is positive.
func (self *ComputeClient) bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	if self.settings.RequestTimeout <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, self.settings.RequestTimeout)
}

// The network's balance as the caller may see it (GET /compute/balance), which also moves compute_low. A person's
// surface's: an agent-facing path reads AccountState, never this (§7.5).
func (self *ComputeClient) Balance(ctx context.Context) (*ComputeBalance, error) {
	return self.readBalanceWith(ctx, nil)
}

// A person's balance with the period under way, for the apps' compute bar: one read, and no reserves.
func (self *ComputeClient) BalanceOfPeriod(ctx context.Context) (*ComputeBalance, error) {
	return self.readBalanceWith(ctx, func(context.Context, *ComputeBalance) error { return nil })
}

// A person's balance and open reserves take two reads. Check the same
// enrollment at each send and before presenting either result.
func (self *ComputeClient) readBalanceWith(ctx context.Context, complete func(context.Context, *ComputeBalance) error) (*ComputeBalance, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	identity := self.host.currentIdentity()
	_, epoch := api.currentBearer()
	sameEnrollment := func() bool {
		if identity == nil || self.isClosed() || api != self.host.computeApi() ||
			!computeSpendIdentityMatches(identity, self.host.currentIdentity()) {
			return false
		}
		_, installed := api.currentBearer()
		return installed == epoch
	}
	if complete != nil {
		previous, _ := ctx.Value(sidecarApiBeforeSendKey{}).(func(string) error)
		beforeSend := func(token string) error {
			if previous != nil {
				if err := previous(token); err != nil {
					return err
				}
			}
			// Claims only check consistency with enrollment. The server
			// verifies the credential and the caller's rights on each GET.
			network, client, ok := sidecarJwtClient(token)
			if !ok || !sameEnrollment() || identity.Generation <= 0 || identity.SidecarId == (Id{}) ||
				network != identity.NetworkId || client != identity.ClientId {
				return errComputeBalanceScope
			}
			return nil
		}
		ctx = context.WithValue(ctx, sidecarApiBeforeSendKey{}, beforeSend)
	}
	read := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.balanceRead++
		return self.balanceRead
	}()
	// Only a person's own read asks for the period; a device's own polls stay as small as they were.
	readBalance := api.ComputeBalance
	if complete != nil {
		readBalance = api.ComputeBalanceWithPeriod
	}
	balance, err := readBalance(ctx)
	if err != nil {
		return nil, err
	}
	if complete != nil && !sameEnrollment() {
		return nil, errComputeBalanceScope
	}
	self.observeStorage(identity, read, balance)
	self.observe(balance)
	if complete != nil {
		if err := complete(ctx, balance); err != nil {
			return nil, err
		}
	}
	if deadline := balance.StorageDeleteTime; deadline != nil {
		if !self.storageDue() || ctx.Err() != nil || !sameEnrollment() || !self.clock.Now().Before(*deadline) {
			balance.StorageDeleteTime = nil
		}
	}
	if complete != nil && !sameEnrollment() {
		return nil, errComputeBalanceScope
	}
	return balance, nil
}

// The network's compute state alone (§9.9), what §7.5's compute_balance says of the network beside the agent's budget:
// never the balance, the holds or auto-renew, which only §9.10's roles see.
func (self *ComputeClient) AccountState(ctx context.Context) (ComputeAccountState, error) {
	balance, err := self.Balance(ctx)
	if err != nil {
		return "", err
	}
	return balance.State, nil
}

// One product a market sells for compute (§9.5, §48.5): Stripe's packs of credits, and the compute tiers every store
// and Stripe sell, each tier with its product id.
type ComputePack struct {
	Market ComputeMarket `json:"market"`
	// A compute tier, an auto-renewing monthly subscription that includes Pro; else a pack of credits bought once.
	Monthly bool `json:"monthly"`
	// A pack's credits; a tier's compute credits, which its month's grant adds to the mail enclave's month (§48.5).
	Credits int64 `json:"credits"`
	// A tier's product id, the same in every store and on Stripe; empty for a pack, which Checkout sells by credits.
	ProductId string `json:"product_id,omitempty"`
	// A tier's number and its one price a month, in nano-USD before tax; zero for a pack.
	Tier         ComputeTier `json:"tier,omitempty"`
	PriceNanoUsd int64       `json:"price_nano_usd,omitempty"`
	// A tier includes Pro (D-TIER-2).
	IncludesPro bool `json:"includes_pro,omitempty"`
}

// The tiers' source, which compute_products.go registers; nil until then.
var computeStoreProductsSource func(market ComputeMarket) []*ComputePack

// Registers the compute tiers' products from an init function in their own file (compute_products.go). A second
// registration, or a nil one, is a build error, which panics.
func registerComputeStoreProducts(products func(market ComputeMarket) []*ComputePack) {
	if products == nil || computeStoreProductsSource != nil {
		panic("compute store products registered twice or as nil")
	}
	computeStoreProductsSource = products
}

// What market sells (§9.5, §48.5, §48.7): on Stripe, the settings' packs of credits and the compute tiers; in a store,
// the compute tiers alone, since no store sells credits (D-TIER-13); the tiers as compute_products.go names them,
// ErrComputeStoreProductsUnavailable from a store until it registers. Whether the caller may buy, and whether sales
// are open, is Balance's to say (Q-BAL-13); a surface offers these only where both hold.
func (self *ComputeClient) Packs(market ComputeMarket) ([]*ComputePack, error) {
	switch market {
	case ComputeMarketStripe:
		packs := []*ComputePack{}
		for _, credits := range self.settings.StripePackCredits {
			packs = append(packs, &ComputePack{Market: market, Credits: credits})
		}
		return append(packs, computeTierPacks(market)...), nil
	case ComputeMarketAppStore, ComputeMarketGooglePlay:
		if computeStoreProductsSource == nil {
			return nil, ErrComputeStoreProductsUnavailable
		}
		return computeTierPacks(market), nil
	}
	return nil, fmt.Errorf("%w: not a market that sells compute credit", ErrSidecarApiArgs)
}

// The tiers market sells, copies of the registered source's; none while nothing registered it.
func computeTierPacks(market ComputeMarket) []*ComputePack {
	packs := []*ComputePack{}
	if computeStoreProductsSource == nil {
		return packs
	}
	for _, pack := range computeStoreProductsSource(market) {
		if pack != nil && pack.Market == market {
			copied := *pack
			packs = append(packs, &copied)
		}
	}
	return packs
}

// A Stripe Checkout url for args (§9.5), which the surface opens in the person's browser; the person pays there.
func (self *ComputeClient) Checkout(ctx context.Context, args *ComputeCheckoutArgs) (*ComputeCheckout, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	return api.ComputeCheckout(ctx, args)
}

// Redeems a promotion code for the network (§9.11): the person's own act, never an agent's, which the daemon takes
// only confirmed (D-CORE-13). The balance is read again after a redemption.
func (self *ComputeClient) Redeem(ctx context.Context, code string) (*ComputeRedemption, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	redemption, err := api.ComputePromoRedeem(ctx, code)
	if err != nil {
		return nil, err
	}
	self.ask()
	return redemption, nil
}

// §9.8's two modes as they stand.
func (self *ComputeClient) AutoRenew(ctx context.Context) (*ComputeAutoRenew, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	return api.ComputeAutoRenew(ctx)
}

// A labeler over one read of the client's sources, for a view whose charges name the enclaves of charged.
func (self *ComputeClient) labeler(ctx context.Context, charged ...*Id) *ComputeLabeler {
	labeler := NewComputeLabeler(ctx, self.sources, self.settings, self.inferSettings, self.log)
	labeler.nameRemovedEnclaves(ctx, self.sources, charged, self.log)
	return labeler
}

// The labeler of a spend view.
func (self *ComputeClient) spendLabeler(ctx context.Context, spend *ComputeSpend) *ComputeLabeler {
	charged := []*Id{}
	for _, line := range spend.Lines {
		for _, row := range line.Rows {
			charged = append(charged, row.EnclaveId)
		}
	}
	return self.labeler(ctx, charged...)
}

// One page of the charges the caller may see, from cursor ("" for the first), each id named on the device.
func (self *ComputeClient) Charges(ctx context.Context, cursor string) (*ComputeChargesView, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	charges, err := api.ComputeCharges(ctx, cursor)
	if err != nil {
		return nil, err
	}
	charged := []*Id{}
	for _, charge := range charges.Charges {
		charged = append(charged, charge.EnclaveId)
	}
	return self.labeler(ctx, charged...).ChargesView(charges), nil
}

// A month's statement (YYYY-MM, UTC), each id named on the device (§9.13).
func (self *ComputeClient) Statement(ctx context.Context, month string) (*ComputeStatementView, error) {
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	statement, err := self.statement(ctx, month)
	if err != nil {
		return nil, err
	}
	charged := []*Id{}
	for _, row := range statement.Rows {
		charged = append(charged, row.EnclaveId)
	}
	for _, reserve := range statement.Reserves {
		charged = append(charged, &reserve.EnclaveId)
	}
	return self.labeler(ctx, charged...).StatementView(statement), nil
}

// The month's statement as the broker gives it, for a check that shows it to nobody: naming its ids reads every agent's
// card and every enclave's settings from the store.
func (self *ComputeClient) statement(ctx context.Context, month string) (*ComputeStatement, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	return api.ComputeStatement(ctx, month)
}

// The credits added up to the end of month (YYYY-MM, UTC), whole months back (§9.13): one page of them.
func (self *ComputeClient) StatementLots(ctx context.Context, month string) (json.RawMessage, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	return api.ComputeStatementLots(ctx, month)
}

// Reads the spend view of the last 30 days and all time, with its IDs named on the device.
func (self *ComputeClient) Spend(ctx context.Context, by ComputeSpendBy) (*ComputeSpendView, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	spend, err := api.ComputeSpend(ctx, by)
	if err != nil {
		return nil, err
	}
	return self.spendLabeler(ctx, spend).SpendView(spend), nil
}

// Reads and encodes the app's 30 UTC days and all-time totals under one live Sidecar credential.
// An older server that rejects the day query can answer its omitted-width window under the same credential.
func (self *ComputeClient) SpendRecentJSON(ctx context.Context, by ComputeSpendBy) (string, error) {
	var encoded string
	_, err := self.spendRecent(ctx, by, func(view *ComputeSpendView, readErr error) error {
		var reply any = view
		if readErr == nil {
			if saved := self.localWaitTotal(view, computeWaitTarget{}); saved != 0 {
				reply = computeLocalSpend{ComputeSpendView: view, SavedByWaitingNanoUsd: saved}
			}
		}
		if readErr != nil {
			var refusal *SidecarApiError
			if !errors.As(readErr, &refusal) || refusal.Code == "" {
				return readErr
			}
			// The app's refusal shape contains only the typed code and its optional retry hint.
			reply = map[string]any{"refusal": struct {
				Code         string `json:"code"`
				RetryAfterMs uint32 `json:"retry_after_ms,omitempty"`
			}{Code: refusal.Code, RetryAfterMs: refusal.RetryAfterMs}}
		}
		body, err := json.Marshal(reply)
		encoded = string(body)
		return err
	})
	if err != nil {
		return "", err
	}
	return encoded, nil
}

// Reads the recent window for the daemon or app with its original enrollment scope.
func (self *ComputeClient) spendRecent(ctx context.Context, by ComputeSpendBy, encode func(*ComputeSpendView, error) error) (*ComputeSpendView, error) {
	return self.readRecentSpend(ctx, by, computeSpendReadOptions{encode: encode, personal: true})
}

// Optional consent checks and response handling for one scoped Spend read.
type computeSpendReadOptions struct {
	// Only the app or a person's control session may add local account usage.
	personal     bool
	consent      *computeSpendPermission
	hostConsent  func() error
	encode       func(*ComputeSpendView, error) error
	releaseCheck *func() error
}

// The committed row and the exact keychain record already checked before calling the host.
type computeSpendBindingPin struct {
	row       SidecarNetworkRecord
	byteCount int
	digest    [sha256.Size]byte
}

// A check that met a state lock other work of the device holds for a moment, which says nothing of the scope. The read
// waits lock out with nothing held and checks again from the start; anywhere else it reads as a changed scope.
type computeSpendCrossed struct {
	lock sync.Locker
}

// The scope's error, with what the check crossed.
func (self *computeSpendCrossed) Error() string {
	return errComputeSpendScope.Error() + ": the check crossed other work"
}

// errComputeSpendScope, so a check that is not made again fails closed.
func (self *computeSpendCrossed) Unwrap() error {
	return errComputeSpendScope
}

// Rechecks the published store state without opening a keychain, reading a file, or waiting for a lock.
func (self computeSpendBindingPin) check(instance *SidecarInstance) error {
	if !instance.stateLock.TryLock() {
		return &computeSpendCrossed{lock: &instance.stateLock}
	}
	defer instance.stateLock.Unlock()
	document := instance.document
	opened := instance.networkIdKeychains[self.row.NetworkId]
	if document == nil || !slices.Contains(document.NetworkRecords, self.row) || opened == nil {
		return errComputeSpendScope
	}
	if !opened.stateLock.TryLock() {
		return &computeSpendCrossed{lock: &opened.stateLock}
	}
	defer opened.stateLock.Unlock()
	encoded := opened.records[sidecarCoreSecretsNamespace+"/"+sidecarIdentityRecordName]
	if opened.closed || len(encoded) != self.byteCount || sha256.Sum256(encoded) != self.digest {
		return errComputeSpendScope
	}
	return nil
}

// Reads and names the recent UTC window under one enrolled scope. Tool-specific consent and the app's
// encoded reply stay within that scope.
func (self *ComputeClient) readRecentSpend(ctx context.Context, by ComputeSpendBy, options computeSpendReadOptions) (*ComputeSpendView, error) {
	caller := ctx
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	deadline, bounded := ctx.Deadline()
	stopOnClose := context.AfterFunc(self.ctx, cancel)
	defer stopOnClose()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	identity := self.host.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	bearer, epoch := api.currentBearer()
	if bearer == "" {
		return nil, ErrSidecarApiNoToken
	}
	// The token's claims only check consistency with the enrolled identity. The route verifies the bearer and
	// enforces its caller's role and spend consent on every attempt.
	network, client, ok := sidecarJwtClient(bearer)
	if !ok || network != identity.NetworkId || client != identity.ClientId || identity.SidecarId == (Id{}) || identity.Generation <= 0 {
		return nil, errComputeSpendScope
	}
	core, _ := self.host.(*Sidecar)
	var generation *sidecarGeneration
	var instanceChanged <-chan struct{}
	if core != nil {
		if core.instance == nil {
			return nil, errComputeSpendScope
		}
		state, changed := core.instance.State()
		generation = core.runningGeneration()
		if state != SidecarInstanceOpen || generation == nil || generation.generation != identity.Generation ||
			!computeSpendIdentityMatches(identity, generation.identity) {
			return nil, errComputeSpendScope
		}
		instanceChanged = changed
		stopOnGenerationEnd := context.AfterFunc(generation.ctx, cancel)
		defer stopOnGenerationEnd()
	}
	permission, hostConsent := options.consent, options.hostConsent
	// checkCurrent reads the committed identity with enrollment excluded on a real Sidecar.
	checkCurrent := func(checkCtx context.Context, pin *computeSpendBindingPin) error {
		if err := checkCtx.Err(); err != nil {
			return err
		}
		if self.isClosed() {
			return ErrComputeClientClosed
		}
		if core != nil {
			enrolledNetwork := core.enrolledNetworkId()
			if enrolledNetwork == nil || *enrolledNetwork != identity.NetworkId {
				return errComputeSpendScope
			}
			row, found := core.networkRecordOf(identity.NetworkId)
			if !found || row.ReplaceRequired || row.SidecarId != identity.SidecarId || row.ClientId != identity.ClientId ||
				(row.Generation != 0 && row.Generation != identity.Generation) {
				return errComputeSpendScope
			}
			record, err := loadSidecarIdentity(core.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace))
			if err != nil {
				return errComputeSpendScope
			}
			if pin != nil {
				encoded := record.encode()
				*pin = computeSpendBindingPin{row: row, byteCount: len(encoded), digest: sha256.Sum256(encoded)}
				clear(encoded)
			}
			record.keys.erase()
			if !computeSpendIdentityMatches(identity, record.identity) {
				return errComputeSpendScope
			}
			core.stateLock.Lock()
			live := !core.closed && core.generation == generation && core.endedGeneration < generation.generation
			core.stateLock.Unlock()
			if !live || generation.ctx.Err() != nil {
				return errComputeSpendScope
			}
		}
		if permission != nil && permission.current(core, api, identity, epoch, false) != nil {
			return ErrComputeSpendNotConsentedDevice
		}
		current := self.host.currentIdentity()
		_, currentEpoch := api.currentBearer()
		if !computeSpendIdentityMatches(identity, current) || currentEpoch != epoch {
			return errComputeSpendScope
		}
		select {
		case <-instanceChanged:
			return errComputeSpendScope
		default:
		}
		return checkCtx.Err()
	}
	// Admission is serialized with the durable binding commit. The transport and the labeler run outside this lock.
	lockScopeOnce := func(checkCtx context.Context) (func(), error) {
		if err := checkCtx.Err(); err != nil {
			return nil, err
		}
		release := func() {}
		if core != nil {
			// Concurrent reads wait for each other's scope check. An enrollment in progress still refuses admission.
			select {
			case self.spendScopeGate <- struct{}{}:
			case <-checkCtx.Done():
				return nil, checkCtx.Err()
			}
			if err := checkCtx.Err(); err != nil {
				<-self.spendScopeGate
				return nil, err
			}
			unlock, ok := core.lockEnrollCheck()
			if !ok {
				<-self.spendScopeGate
				return nil, errComputeSpendScope
			}
			release = func() {
				unlock()
				<-self.spendScopeGate
			}
		}
		var pin *computeSpendBindingPin
		if hostConsent != nil {
			pin = &computeSpendBindingPin{}
		}
		if err := checkCurrent(checkCtx, pin); err != nil {
			release()
			return nil, err
		}
		if pin != nil {
			// Wait for and read the committed binding before asking the host. The callback may
			// withdraw consent or change the binding, and runs with neither internal lock held.
			release()
			if err := hostConsent(); err != nil {
				return nil, err
			}
			if err := checkCtx.Err(); err != nil {
				return nil, err
			}
			unlock, ok := core.lockEnrollCheck()
			if !ok {
				return nil, errComputeSpendScope
			}
			release = unlock
			if err := self.checkSpendPublication(checkCtx, generation, instanceChanged, permission, *pin); err != nil {
				release()
				return nil, err
			}
		}
		return release, nil
	}
	// A state lock that other work holds for a moment is waited out, and everything is asked and checked again.
	lockScope := func(checkCtx context.Context) (func(), error) {
		for {
			release, err := lockScopeOnce(checkCtx)
			var crossed *computeSpendCrossed
			if !errors.As(err, &crossed) {
				return release, err
			}
			if err := recordLockContext(checkCtx, crossed.lock); err != nil {
				return nil, err
			}
			crossed.lock.Unlock()
		}
	}
	admit := func() error {
		release, err := lockScope(ctx)
		if err == nil {
			release()
		}
		return err
	}

	spend, err := api.computeSpend(ctx, by, bearer, admit)
	if scopeErr := admit(); scopeErr != nil {
		return nil, scopeErr
	}
	var view *ComputeSpendView
	if err == nil {
		view = self.spendLabeler(ctx, spend).SpendView(spend)
		if options.personal && core != nil && view != nil {
			view.Plans = core.personalPlanUsage(ctx, identity.SidecarId, self.clock.Now())
		}
	}
	if options.encode != nil {
		err = options.encode(view, err)
	}
	release, scopeErr := lockScope(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	defer release()
	if err != nil {
		return nil, err
	}
	if options.releaseCheck != nil {
		// A server may shape its envelope after this read ends. Keep its original caller lifetime
		// and absolute deadline, while checking the same identity, generation and permission.
		*options.releaseCheck = func() error {
			checkCtx := caller
			if bounded {
				deadlineCtx, stop := context.WithDeadline(caller, deadline)
				defer stop()
				checkCtx = deadlineCtx
			}
			release, err := lockScope(checkCtx)
			if err == nil {
				release()
			}
			return err
		}
	}
	return view, nil
}

// Checks the pins sampled before the host's affirmative answer. Admission uses only cached values
// here. It waits for no lock: one that other work holds is a *computeSpendCrossed naming it.
func (self *ComputeClient) checkSpendPublication(ctx context.Context, generation *sidecarGeneration, instanceChanged <-chan struct{}, permission *computeSpendPermission, pin computeSpendBindingPin) error {
	core, api, identity := permission.owner, permission.api, permission.identity
	if !self.stateLock.TryLock() {
		return &computeSpendCrossed{lock: &self.stateLock}
	}
	defer self.stateLock.Unlock()
	if self.closed {
		return ErrComputeClientClosed
	}
	if !core.stateLock.TryLock() {
		return &computeSpendCrossed{lock: &core.stateLock}
	}
	defer core.stateLock.Unlock()
	live := !core.closed && core.generation == generation && core.endedGeneration < generation.generation &&
		core.networkId != nil && *core.networkId == identity.NetworkId && computeSpendIdentityMatches(identity, core.identity)
	if !live || generation.ctx.Err() != nil {
		return errComputeSpendScope
	}
	if err := pin.check(core.instance); err != nil {
		return err
	}
	if !api.stateLock.TryLock() {
		return &computeSpendCrossed{lock: &api.stateLock}
	}
	defer api.stateLock.Unlock()
	if api.bearerEpoch != permission.epoch {
		return errComputeSpendScope
	}
	if err := permission.current(core, api, identity, api.bearerEpoch, true); err != nil {
		return err
	}
	select {
	case <-instanceChanged:
		return errComputeSpendScope
	default:
		return ctx.Err()
	}
}

// Refunds a Stripe lot's unspent part (§9.12): an Owner's or a Billing admin's act, which the daemon takes only
// confirmed. The balance is read again after it.
func (self *ComputeClient) Refund(ctx context.Context, lotId Id) (*ComputeRefund, error) {
	api, err := self.api()
	if err != nil {
		return nil, err
	}
	ctx, cancel := self.bounded(ctx)
	defer cancel()
	refund, err := api.ComputeRefund(ctx, lotId)
	if err != nil {
		return nil, err
	}
	self.ask()
	return refund, nil
}

// §16.3's kind 21 periods, by the words the surfaces take.
var computeBudgetPeriods = map[string]uint32{
	"day":   approvalComputeBudgetPeriodDay,
	"month": approvalComputeBudgetPeriodMonth,
	"run":   approvalComputeBudgetPeriodRun,
}

// A raise of one budget past its default (§16.3's kind 21, §16.4): an agent's, or a gateway grant's, for a day, a
// month or a run.
type ComputeBudgetRaiseArgs struct {
	// The agent whose budget passes; nil where GrantId names a gateway grant's instead.
	AgentId *Id `json:"agent_id,omitempty"`
	// A gateway grant the raise passes (§8.6), sealed in the action's detail. The action names the grant's agent beside
	// it, whose budgets the broker lifts, so one approval raises both (QD-1436).
	GrantId *Id `json:"grant_id,omitempty"`
	// day, month or run.
	Period string `json:"period"`
	// The new amount and the current one, in nano-USD.
	AmountNanoUsd  int64 `json:"amount_nano_usd"`
	CurrentNanoUsd int64 `json:"current_nano_usd"`
	// The asker's words, shown to the approver as untrusted text (D-MCP-17).
	Summary string `json:"summary,omitempty"`
	// The asking run and agent, which the decision binds; nil for a person's own ask.
	RunId      *Id `json:"run_id,omitempty"`
	RunAgentId *Id `json:"run_agent_id,omitempty"`
	// The approval an earlier answer to this raise named, which a caller still waiting asks about: it hears that one's
	// decision, a denial too. Nil asks for the raise, which a denied, ended or failed one before it does not answer.
	ApprovalId *Id `json:"approval_id,omitempty"`
}

// Names the agent a standing gateway grant's calls are charged to. A Sidecar that serves a gateway is one.
type computeGrantAgents interface {
	gatewayGrantAgentId(grantId Id) (Id, error)
}

// What a filed raise came to: done once the approved raise reached the broker, or pending on the approval a person
// decides.
type ComputeBudgetRaiseResult struct {
	// done, approval_pending or uncertain.
	Outcome    string `json:"outcome"`
	ApprovalId *Id    `json:"approval_id,omitempty"`
	// done's: the approval the broker took the raise by, nil where its answer names none
	spentApprovalId *Id
}

// A filed raise's outcomes.
const (
	ComputeBudgetRaiseDone    = "done"
	ComputeBudgetRaisePending = "approval_pending"
	// The approved raise was sent and no answer came: whether the limit was raised isn't known yet. The same raise asked
	// again goes on under its one use, so it never raises twice.
	ComputeBudgetRaiseUncertain = "uncertain"
)

// Kind 21's effect for one stored action, BAL-M12-16's ComputeBudgetRaiseEffect, which sends the approved raise to
// POST compute/v1/budget/raise under Idempotency-Key: <effect_key>; nil until it registers.
var computeBudgetRaiseEffectSource func(client *ComputeClient, action *StoredCanonicalAction) SidecarEffect

// Registers kind 21's effect from an init function in its own file (BAL-M12-16). A second registration, or a nil
// one, is a build error, which panics.
func registerComputeBudgetRaiseEffect(effect func(client *ComputeClient, action *StoredCanonicalAction) SidecarEffect) {
	if effect == nil || computeBudgetRaiseEffectSource != nil {
		panic("compute budget raise effect registered twice or as nil")
	}
	computeBudgetRaiseEffectSource = effect
}

// Files kind 21 (§16.3) for args through §5.4's gate: a version-5 compute_budget_raise action, its BudgetFields in
// field 43 and its sealed detail naming a gateway grant where args does, which a person approves on an
// approval-capable device, never an agent's own (§27.4: the classifier never decides kind 21). Answers
// approval_pending with the approval's id while the person decides, done once the broker stored the approved raise, and
// uncertain while its answer is missing and may still come; a retry presents the action its request was filed with, so
// after the decision it spends it, after a restart too, one whose answer is missing goes on under its one use, and one
// while the raise holds is done again. Once the raise ended, was taken back, came to nothing or ran out of time, the same args ask the person anew
// (budget_raises.go), unless they name the approval; so does the person's own next press after their no, which they hear
// once (person_start.go). An approved raise the broker refused, or whose period ended before its answer came, is
// ErrComputeBudgetRaiseNotDone. Refused before anything is filed while BAL-M12-16's effect is not in this build
// (ErrComputeBudgetRaiseUnavailable).
func (self *ComputeClient) RaiseBudget(ctx context.Context, args *ComputeBudgetRaiseArgs) (*ComputeBudgetRaiseResult, error) {
	filed := []*StoredCanonicalAction{}
	if filer, ok := self.host.(computeBudgetRaiseFiler); ok && args != nil {
		filed = filer.filedBudgetRaises(args)
	}
	if args != nil && args.ApprovalId != nil {
		// whoever still waits on it hears a no to it, however often they ask
		ctx = WithPersonWaits(ctx, append(slices.Clone(personWaits(ctx)), *args.ApprovalId)...)
	}
	stored, effect, err := self.budgetRaiseActionAgain(ctx, args, filed...)
	if err != nil {
		return nil, err
	}
	again := slices.Contains(filed, stored)
	if args.ApprovalId != nil && !again {
		return nil, fmt.Errorf("%w: approval %s is not this raise's", ErrComputeBudgetRaiseInvalid, args.ApprovalId)
	}
	result, err := self.authorizeBudgetRaise(ctx, args, stored, effect)
	if !again || args.ApprovalId != nil || !errors.Is(err, ErrApprovalExpired) {
		return result, err
	}
	// the filed approval can no longer be spent, and the broker did not say that it was, having taken no raise or being
	// away: one whose answer never came would otherwise stand in the way of every later ask
	stored, effect, err = self.BudgetRaiseAction(ctx, args)
	if err != nil {
		return nil, err
	}
	return self.authorizeBudgetRaise(ctx, args, stored, effect)
}

// Takes args' raise, stored, through the gate: what RaiseBudget answers for it.
func (self *ComputeClient) authorizeBudgetRaise(ctx context.Context, args *ComputeBudgetRaiseArgs, stored *StoredCanonicalAction, effect SidecarEffect) (*ComputeBudgetRaiseResult, error) {
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, args.RunId, args.RunAgentId)
	if err != nil {
		return nil, err
	}
	action.Summary = args.Summary
	action.Effect = effect
	err = self.host.Authorize(ctx, action, nil)
	var pending *ApprovalPendingError
	if errors.As(err, &pending) {
		approvalId := pending.ApprovalId
		return &ComputeBudgetRaiseResult{Outcome: ComputeBudgetRaisePending, ApprovalId: &approvalId}, nil
	}
	if err != nil {
		return nil, err
	}
	// the gate's nil says the approval was spent; what the raise came to is its outcome
	outcome := action.Outcome
	if outcome == nil || outcome.State != ApprovalOutcomeDone && outcome.State != ApprovalOutcomeNotDone {
		if outcome != nil && errors.Is(outcome.Err, ErrApprovalExpired) {
			// past its time to be tried again, and the broker did not say that it took the raise: it took none, or can't be
			// reached now, and a later ask that names the approval may still hear that it did. A use with no answer must not
			// stand in the way of a new ask, so that one goes to the person, for the same amount and not for more where the
			// raise stands already
			return nil, outcome.Err
		}
		return &ComputeBudgetRaiseResult{Outcome: ComputeBudgetRaiseUncertain}, nil
	}
	if outcome.State == ApprovalOutcomeNotDone {
		return nil, fmt.Errorf("%w: %w", ErrComputeBudgetRaiseNotDone, cmp.Or(outcome.Err, ErrSidecarEffectNotDone))
	}
	if now := self.clock.Now(); budgetRaiseAnswerEnded(stored, outcome.EffectRef, now, now) {
		// the broker had taken it, and its answer came after the day or month it raised
		return nil, fmt.Errorf("%w: the %s it raised has ended; ask again to raise this one", ErrComputeBudgetRaiseNotDone, args.Period)
	}
	result := &ComputeBudgetRaiseResult{Outcome: ComputeBudgetRaiseDone}
	if answer, err := ParseComputeBudgetRaiseReference(outcome.EffectRef); err == nil {
		if approvalId, err := IdFromBytes(answer.GetApprovalId()); err == nil {
			result.spentApprovalId = &approvalId
		}
	}
	return result, nil
}

// Kind 21's action for args, built and sealed as RaiseBudget files it, and its effect, which a caller hands its own
// gate: the Harness's compute_budget_raise tool and its failure choice's "raise the budget" (BAL-M12-20) through the
// run's Authorize. Refused as RaiseBudget refuses, ErrComputeBudgetRaiseUnavailable while no effect is in this build.
func (self *ComputeClient) BudgetRaiseAction(ctx context.Context, args *ComputeBudgetRaiseArgs) (*StoredCanonicalAction, SidecarEffect, error) {
	if self.isClosed() {
		return nil, nil, ErrComputeClientClosed
	}
	if args == nil {
		return nil, nil, fmt.Errorf("%w: no raise", ErrComputeBudgetRaiseInvalid)
	}
	period, ok := computeBudgetPeriods[args.Period]
	if !ok {
		return nil, nil, fmt.Errorf("%w: a period is day, month or run", ErrComputeBudgetRaiseInvalid)
	}
	if (args.AgentId == nil) == (args.GrantId == nil) {
		return nil, nil, fmt.Errorf("%w: a raise names an agent or a gateway grant, one of them", ErrComputeBudgetRaiseInvalid)
	}
	if args.CurrentNanoUsd < 0 || args.AmountNanoUsd <= args.CurrentNanoUsd {
		return nil, nil, fmt.Errorf("%w: the new amount is above the current one", ErrComputeBudgetRaiseInvalid)
	}
	effectSource := computeBudgetRaiseEffectSource
	if effectSource == nil {
		return nil, nil, ErrComputeBudgetRaiseUnavailable
	}
	budget := &protocol.BudgetFields{
		Period:  period,
		Amount:  uint64(args.AmountNanoUsd),
		Current: uint64(args.CurrentNanoUsd),
	}
	detail := &protocol.CanonicalActionDetail5{}
	if args.AgentId != nil {
		budget.AgentId = args.AgentId.Bytes()
	} else {
		detail.GrantId = args.GrantId.Bytes()
		if grants, ok := self.host.(computeGrantAgents); ok {
			agentId, err := grants.gatewayGrantAgentId(*args.GrantId)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %w", ErrComputeBudgetRaiseInvalid, err)
			}
			budget.AgentId = agentId.Bytes()
		}
	}
	clear := &protocol.CanonicalAction{
		Kind:    uint32(SidecarActionComputeBudgetRaise),
		Version: canonicalActionVersionCompute,
		Budget:  budget,
	}
	stored, err := self.host.SealActionDetail5(ctx, clear, detail)
	if err != nil {
		return nil, nil, err
	}
	effect := effectSource(self, stored)
	if effect == nil {
		return nil, nil, ErrComputeBudgetRaiseUnavailable
	}
	return stored, effect, nil
}

// BudgetRaiseAction for a raise that may be made again after one of kept, the actions approvals were asked for, nil
// ones passed over. A raise that asks for the same answers the first such one itself: the new one's detail is sealed
// under another nonce, so the decision on the kept one would not count for it, and the person would be asked again each
// time. A host that cannot open a kept one's detail answers the new one.
func (self *ComputeClient) budgetRaiseActionAgain(ctx context.Context, args *ComputeBudgetRaiseArgs, kept ...*StoredCanonicalAction) (*StoredCanonicalAction, SidecarEffect, error) {
	stored, effect, err := self.BudgetRaiseAction(ctx, args)
	if err != nil {
		return nil, nil, err
	}
	opener, ok := self.host.(CanonicalActionDetail5Opener)
	if !ok {
		return stored, effect, nil
	}
	index := slices.IndexFunc(kept, func(kept *StoredCanonicalAction) bool {
		return kept != nil && computeSameBudgetRaise(opener, stored, kept)
	})
	if index < 0 {
		return stored, effect, nil
	}
	keptEffect := computeBudgetRaiseEffectSource(self, kept[index])
	if keptEffect == nil {
		return nil, nil, ErrComputeBudgetRaiseUnavailable
	}
	return kept[index], keptEffect, nil
}

// Whether two raises ask for the same, their details as opener opens them.
func computeSameBudgetRaise(opener CanonicalActionDetail5Opener, one, other *StoredCanonicalAction) bool {
	same := proto.Clone(one.Action).(*protocol.CanonicalAction)
	same.SealedDetail = other.Action.GetSealedDetail()
	if !proto.Equal(other.Action, same) {
		return false
	}
	oneDetail, err := opener.OpenActionDetail5(one)
	if err != nil {
		return false
	}
	otherDetail, err := opener.OpenActionDetail5(other)
	return err == nil && proto.Equal(oneDetail, otherDetail)
}

// A hold the broker refused for the balance (insufficient_quota's balance, 402 COMPUTE_BALANCE): asks a read of the
// balance, which raises compute_low where the state moved. INFER's and SRCH's remote paths call it; it never blocks.
func (self *ComputeClient) HoldRefused() {
	self.ask()
}

// A hint or a resync on the compute push topic: asks a read of the balance. Never blocks.
func (self *ComputeClient) Refresh() {
	self.ask()
}

// Calls listener with each compute_low notice, in full; the answer removes it.
func (self *ComputeClient) AddLowListener(listener ComputeLowListener) func() {
	callbackId := self.lowListeners.Add(listener)
	var once sync.Once
	return func() {
		once.Do(func() {
			self.lowListeners.Remove(callbackId)
		})
	}
}

// The newest compute_low notice, refreshed by every later read at its state; nil before any.
func (self *ComputeClient) LowNotice() *ComputeLowNotice {
	return self.low.latest()
}

// Asks the loop for a read, without waiting: a read asked already covers this ask.
func (self *ComputeClient) ask() {
	select {
	case self.asks <- struct{}{}:
	default:
	}
}

// What one answer says of a suspended network's hosted files, and which answer it is.
type computeStorageNotice struct {
	// Whose answer it is; nil before any.
	identity *SidecarIdentity
	version  uint64
	read     uint64
	// Whether it gives this person the day the files are deleted.
	due bool
}

// Keeps what the answer to a read says of the hosted files, unless a newer answer is kept: one at a higher version, or
// at the same version to a read sent later, since roles change without a version.
func (self *ComputeClient) observeStorage(identity *SidecarIdentity, read uint64, balance *ComputeBalance) {
	if identity == nil || !computeSpendIdentityMatches(identity, self.host.currentIdentity()) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.storageNotice
	if kept.identity != nil && computeSpendIdentityMatches(kept.identity, identity) &&
		(balance.Version < kept.version || balance.Version == kept.version && read < kept.read) {
		return
	}
	self.storageNotice = computeStorageNotice{identity: identity, version: balance.Version, read: read, due: balance.StorageDeleteTime != nil}
}

// Whether the newest answer gives this person the day the hosted files are deleted: an answer from before a payment or
// a change of role must not offer it again. A read that still waits for its answer, or that got none, takes nothing
// back, so a person who asks while the daemon reads for itself is told the day.
func (self *ComputeClient) storageDue() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.storageNotice.due
}

// Moves compute_low by a read of the balance: the state applied in version order, its notice raised once a change,
// to the host's listeners as compute_low and to the client's in full.
func (self *ComputeClient) observe(balance *ComputeBalance) {
	testHookBarrier("compute_client.low.before", "")
	notice := self.low.apply(balance, self.clock.Now())
	testHookBarrier("compute_client.low.after", "")
	if notice == nil {
		return
	}
	self.host.emitEvent(computeLowEvent(notice))
	for _, listener := range self.lowListeners.Get() {
		listener(notice.clone())
	}
}

// One read for the loop, of the balance and then of the providers' questions, each bounded by RequestTimeout: nothing
// while this sidecar holds no identity, since api would refuse it unsent.
func (self *ComputeClient) readBalance(ctx context.Context) error {
	if self.host.currentIdentity() == nil {
		return nil
	}
	balance, err := self.Balance(ctx)
	if err == nil {
		self.raiseMonthsDue(ctx, balance)
		if _, ok := self.host.(computeNoticeHost); ok {
			if _, overrunErr := self.Overruns(ctx, ""); computeOverrunReadRepeats(overrunErr) {
				return fmt.Errorf("the providers' questions: %w", overrunErr)
			}
		}
	}
	return err
}

// One client generation holds the compute push topic (+1), or let it go (-1).
func (self *ComputeClient) holdPush(delta int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pushHolders += delta
}

// Whether a client generation holds the compute push topic now, so its hints stand in for the poll.
func (self *ComputeClient) pushHeld() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < self.pushHolders
}

// The poll's next tick, or nil, which never fires, where the poll is off.
func (self *ComputeClient) pollAfter() <-chan time.Time {
	if self.settings.BalancePollInterval <= 0 {
		return nil
	}
	return self.clock.After(self.settings.BalancePollInterval)
}

// The wait before retry number attempt, from 0: BalanceRetryFirstInterval doubled each time up to
// BalanceRetryMaxInterval.
func (self *ComputeClient) retryWait(attempt int) time.Duration {
	wait := self.settings.BalanceRetryFirstInterval
	for i := 0; i < attempt && wait < self.settings.BalanceRetryMaxInterval; i += 1 {
		wait *= 2
	}
	return min(wait, self.settings.BalanceRetryMaxInterval)
}

// The loop: waits for an ask, a retry or the poll, keeps BalanceReadMinInterval between reads, takes every ask that
// came meanwhile into the read it makes, and retries a failed one with backoff, until Close.
func (self *ComputeClient) run() {
	defer close(self.done)
	poll := self.pollAfter()
	var retry <-chan time.Time
	retryCount := 0
	var lastRead time.Time
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-self.asks:
		case <-retry:
		case <-poll:
			poll = self.pollAfter()
			if self.pushHeld() {
				continue
			}
		}
		retry = nil
		if !lastRead.IsZero() {
			// the next read may go BalanceReadMinInterval after the last, a wait for that time itself (QD-1425)
			if readAt := lastRead.Add(self.settings.BalanceReadMinInterval); self.clock.Now().Before(readAt) {
				select {
				case <-self.ctx.Done():
					return
				case <-ClockAfterAt(self.clock, readAt):
				}
			}
		}
		// every ask before this read is answered by it
		select {
		case <-self.asks:
		default:
		}
		lastRead = self.clock.Now()
		err := self.readBalance(self.ctx)
		if err == nil || self.ctx.Err() != nil {
			retryCount = 0
			continue
		}
		if self.log.V(1).Enabled() {
			self.log.Infof("[compute]the balance or the providers' questions did not read: %s", err)
		}
		if retryCount < self.settings.BalanceRetryMaxCount {
			retry = self.clock.After(self.retryWait(retryCount))
			retryCount += 1
		} else {
			retryCount = 0
		}
	}
}

// The client's part of each client generation (§5.4's components): it subscribes to the compute push topic, whose
// hints and resyncs ask a read (QD-1238), and holds it while the generation runs, so the poll stops meanwhile.
type computeHintComponent struct {
	client *ComputeClient
}

// The component's name, a seal class of its own: it keeps nothing in it.
func (self *computeHintComponent) Name() string {
	return computeHintComponentName
}

// Subscribes to the compute topic for the generation's life. A generation without push holds nothing, and the poll
// stands in.
func (self *computeHintComponent) Attach(env *SidecarEnv) error {
	if env.Subprotocol == nil {
		return nil
	}
	remove, err := env.Subprotocol.subscribeCaughtUp(PushTopicCompute, func(notice PushNotice) {
		self.client.Refresh()
	})
	if err != nil {
		return nil
	}
	self.client.holdPush(1)
	context.AfterFunc(env.Ctx, func() {
		remove()
		self.client.holdPush(-1)
	})
	return nil
}

// Nothing: the client closes itself.
func (self *computeHintComponent) Close() {}
