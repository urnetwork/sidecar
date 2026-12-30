//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// Composes one enrolled device's inference router with private provider and
// policy fixtures. Its catalog, broker protocol and checks remain active.

package sidecar

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The private fixture boundaries attached to an enrolled device.
type EnrolledDirectInferTestArgs struct {
	Device      *Sidecar
	Policy      *ComputePolicyGate
	PolicyStore *ComputePolicyStore
	BrokerHttp  *http.Client
	// Nil takes the device's own route, where the person's choice and the network's policy pick the exit.
	Egress        ServiceEgressDialer
	ProviderRoots *x509.CertPool
	Settlement    InferDirectSettlement
	Reporter      InferDirectReporter
	Marks         InferMarkSource
	// A private scripted TEE path, where a scenario needs to exercise the
	// consumers of its result through the enrolled router.
	TeePath InferRemotePath
	// A local engine and the manifest its models are listed from, as a desktop's
	// daemon has them, so local and remote models share the one router. Nil reads
	// this build's manifest and runs no local model.
	Engine   InferLocalEngine
	Manifest *InferManifest
	// A test's own device halves, by provider slug, in place of the registered
	// ones (NewInferFormHalfForTest).
	Halves map[string]InferProviderHalf
	// The clock the catalog, the direct path and the router read; nil takes the
	// device's. The device's own sessions stay on its clock.
	Clock Clock
	// Whether each call settles through the release's keeper at the broker's
	// settle route, its charge checked as the device checks it, in place of
	// Settlement.
	SettleAtBroker bool
	// Set by a caller from before the router read the member's
	// harness.cache_longer choice in every case, as the release's does.
	CacheLonger bool
	// The production TEE path over private evidence hosts, in TeePath's place
	// (infer_tee_path_testhooks.go).
	Tee *EnrolledTeeInferTestArgs
	// A private scripted direct path in place of the shipped one, for a provider API no shipped half speaks yet.
	DirectPath InferRemotePath
	// The catalog's answer at each fetch, in place of the broker's own, where a world's broker lists no model.
	Catalog func(ctx context.Context) (*protocol.InferCatalogAnswer, error)
	// The router's clock, which times the gaps between a run's calls; nil for Clock.
	RouterClock Clock
}

// The device-facing surfaces over a fixture's policy and transport.
type EnrolledDirectInferTest struct {
	Router      InferRouter
	Broker      *ComputeServiceClient
	Disclosures *ComputeDisclosureRegistry
	Acks        *ComputeDisclosureAcks
	// The calls that still settle at the broker, under SettleAtBroker.
	Settlements *InferDirectSettlementKeeper
	device      *Sidecar
	attest      *ComputeAttest
	shares      *inferCacheShareBook
	programs    *inferProgramUsageBook
	// ReviewPlansForTest gave the router its plans' stand-in issuers.
	plansReviewed bool
}

// Builds a router for the given device without changing its shared components.
func NewEnrolledDirectInferForTest(args *EnrolledDirectInferTestArgs) (*EnrolledDirectInferTest, error) {
	if args == nil || args.Device == nil || args.Policy == nil || args.PolicyStore == nil || args.BrokerHttp == nil || args.ProviderRoots == nil {
		return nil, errors.New("direct inference fixture needs an enrolled device, verified policy and private transports")
	}
	device := args.Device
	settings := device.settings.Infer
	clock := args.Clock
	if clock == nil {
		clock = device.clock
	}
	client, err := newComputeServiceClient(&computeServiceClientArgs{
		BaseUrl:     settings.ComputeServiceUrl,
		Credentials: &computeServiceSidecarCredentials{sidecar: device, resource: settings.ComputeServiceUrl},
		Settings:    settings,
		HttpClient:  args.BrokerHttp,
		Clock:       clock,
		Log:         device.log,
	})
	if err != nil {
		return nil, err
	}
	broker := &enrolledDirectInferTestBroker{client: client}
	fetcher := inferCatalogFetcher(broker)
	if args.Catalog != nil {
		fetcher = inferCatalogFetcherForTest(args.Catalog)
	}
	catalog, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx: device.ctx, Fetcher: fetcher, Policy: args.Policy.PolicyCurrent, PolicyNow: args.Policy.Now,
		Settings: settings, Clock: clock, Log: device.log,
	})
	if err != nil {
		return nil, err
	}
	broker.catalog = catalog
	registry, err := NewComputeDisclosureRegistry(&ComputeDisclosureRegistryArgs{
		Source: args.PolicyStore, Settings: device.settings.Disclosure, Log: device.log,
	})
	if err != nil {
		return nil, err
	}
	acks, _, _, err := newComputeDisclosureParts(device, registry, registry.Settings())
	if err != nil {
		return nil, err
	}
	sources := &InferCheckSources{Policy: args.Policy, ModelsKey: device}
	if err := installInferCheckSources(device, sources, inferCheckSourcesRegistrations); err != nil {
		return nil, err
	}
	if args.Marks != nil {
		sources.Marks = args.Marks
	}
	settlement := args.Settlement
	var settlements *InferDirectSettlementKeeper
	if args.SettleAtBroker {
		if settlement != nil {
			return nil, errors.New("direct inference fixture settles at the broker or in the test, not both")
		}
		keeper, err := NewInferDirectSettlementKeeper(device.ctx, &InferDirectSettlementKeeperArgs{
			Settings: settings, Broker: broker, Charges: &inferSidecarChargeCheck{sidecar: device},
			Clock: clock, Log: device.log,
		})
		if err != nil {
			return nil, err
		}
		settlement, settlements = keeper, keeper
	}
	direct := &InferDirectPathArgs{
		Settings: settings, Broker: broker, Gate: args.Policy,
		Salts: &inferSidecarDirectSalts{sidecar: device}, Egress: args.Egress, RootCAs: args.ProviderRoots,
		Settlement: settlement, Reporter: args.Reporter, Clock: clock, Log: device.log,
	}
	if args.Egress == nil {
		direct.ModelEgress = device.ModelEgressDialer()
	}
	path, err := NewInferDirectPath(direct)
	if err != nil {
		return nil, err
	}
	if err := path.plantHalvesForTest(args.Halves); err != nil {
		return nil, err
	}
	paths := map[InferCatalogKind]InferRemotePath{InferCatalogKindDirect: path}
	if args.TeePath != nil {
		paths[InferCatalogKindTee] = args.TeePath
	}
	if args.Tee != nil {
		tee, err := newEnrolledTeePathForTest(args, client, catalog)
		if err != nil {
			return nil, err
		}
		paths[InferCatalogKindTee] = tee
	}
	if args.DirectPath != nil {
		paths[InferCatalogKindDirect] = args.DirectPath
	}
	// as the registered path is, so a plan's calls take the device's own store, renewal, exit and checks
	paths[InferCatalogKindPlan] = &planPath{settings: device.planSettings(), infer: settings, clock: clock, store: device.PlanStore,
		tokens: device.PlanTokenSource, http: device.planHttpClient, page: device.modelEgressPage, life: device.ctx}
	// the device's own book of cached shares, as the shipped router keeps it
	shares := newInferCacheShareBook(settings.CacheShare, device.clock, func() (SidecarStore, error) {
		return device.LocalStore().Directory(inferCacheShareDirectory, inferCacheShareClass)
	}, device.log)
	programs := newSidecarProgramUsageBook(device, settings)
	routerClock := args.RouterClock
	if routerClock == nil {
		routerClock = clock
	}
	router, err := newInferRouter(&inferRouterArgs{
		Settings: settings, Log: device.log, Clock: routerClock, Manifest: args.Manifest, RemoteCatalog: catalog, Usage: inferCountUsage(shares, programs), CacheLonger: device.HarnessCacheLonger,
		RemotePaths: &inferRemotePaths{paths: paths},
		Checker:     newInferSourceChecker(settings, sources, nil),
		// as newSidecarInfer's: a balance refusal raises compute_needed on the device
		ComputeNeeded: sidecarComputeNeeded(device),
	})
	if err != nil {
		return nil, err
	}
	if args.Engine != nil {
		router.setLocalEngine(args.Engine)
	}
	return &EnrolledDirectInferTest{
		Router: router, Broker: client, Disclosures: registry, Acks: acks, Settlements: settlements,
		device: device, attest: &ComputeAttest{store: args.PolicyStore, gate: args.Policy}, shares: shares, programs: programs,
	}, nil
}

// Installs this fixture's router and verified policy on its test-owned device
// before opening the daemon and Harness surfaces.
func (self *EnrolledDirectInferTest) InstallOnDevice() error {
	device := self.device
	router, ok := self.Router.(*inferRouter)
	if !ok || device == nil || self.attest == nil {
		return ErrComputeComponentUnavailable
	}
	components, ok := device.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return ErrComputeComponentUnavailable
	}
	if _, err := components.component(computeAttestComponentName); err != nil {
		return err
	}
	if _, err := components.component(computeInferComponentName); err != nil {
		return err
	}
	entries := slices.Clone(components.entries)
	for index, entry := range entries {
		switch entry.registration.name {
		case computeAttestComponentName:
			entries[index] = &sidecarComputeEntry{registration: entry.registration, component: self.attest}
		case computeInferComponentName:
			entries[index] = &sidecarComputeEntry{registration: entry.registration, component: &sidecarInfer{router: router, shares: self.shares, programs: self.programs}}
		}
	}
	if !device.compute.CompareAndSwap(components, &sidecarComputeComponents{entries: entries}) {
		return ErrComputeComponentUnavailable
	}
	return nil
}

// Makes this fixture's broker client the device's own, so what else reaches the
// broker, an approved budget raise or a paid web search, takes the same
// transport.
func (self *EnrolledDirectInferTest) InstallBroker() error {
	return self.device.installComputeComponentForTest(computeServiceComponentName, self.Broker)
}

// Replaces one built component of an enrolled test device.
func (self *Sidecar) installComputeComponentForTest(name string, component any) error {
	components, ok := self.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return ErrComputeComponentUnavailable
	}
	if _, err := components.component(name); err != nil {
		return err
	}
	entries := slices.Clone(components.entries)
	for index, entry := range entries {
		if entry.registration.name == name {
			entries[index] = &sidecarComputeEntry{registration: entry.registration, component: component}
		}
	}
	if !self.compute.CompareAndSwap(components, &sidecarComputeComponents{entries: entries}) {
		return ErrComputeComponentUnavailable
	}
	return nil
}

// Uses the enrolled device's authenticated compute protocol.
type enrolledDirectInferTestBroker struct {
	client  *ComputeServiceClient
	catalog *inferRemoteCatalog
}

// Fetches a fresh catalog on the transport used for authorization.
func (self *enrolledDirectInferTestBroker) FetchCatalog(ctx context.Context) (*protocol.InferCatalogAnswer, error) {
	answer := &protocol.InferCatalogAnswer{}
	if err := self.client.Get(ctx, inferRemoteCatalogPath, answer, self.client.settings.RemoteCatalogMaxByteCount); err != nil {
		return nil, err
	}
	return answer, nil
}

// Uses the current catalog version and the broker's measured clock offset.
func (self *enrolledDirectInferTestBroker) Authorize(ctx context.Context, ask func(uint64, time.Time) *protocol.InferAuthorizeRequest) (*protocol.InferAuthorizeAnswer, error) {
	return inferDirectAuthorizeWithCatalog(ctx, self.client, self.catalog, self.client.settings, ask)
}

// Settles a call on the transport that authorized it.
func (self *enrolledDirectInferTestBroker) Settle(ctx context.Context, request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
	answer := &protocol.InferSettleAnswer{}
	if err := self.client.Post(ctx, inferDirectSettlePath, request, answer, self.client.settings.DirectSettleAnswerMaxByteCount); err != nil {
		return nil, err
	}
	return answer, nil
}
