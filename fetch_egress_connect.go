//go:build !ios_extension && !sidecar_http

// The Sidecar's auto links (fetch_egress.go's window row; DESIGN-COMPUTE §22.4's Path row; FETCH-M13-01): each a
// RemoteUserNatMultiClient of one window client to a public exit, built from the sidecar's own client generation as
// cli/bridge_host.go builds a bridge link's, and never more than that one client.
//
//	mint     the window client is a child of the sidecar's own client (sourceClientId), minted through the Sidecar's
//	         api, which signs the DPoP proof POST /network/auth-client needs (connect.NetworkClientCredentials), with
//	         no no-egress claim and the egress mark (QD-1421, owner decision 797): api marks an egress window apart from
//	         a bridge window and the JWT carries the mark, so its Public contracts pass the gate while the sidecar's own
//	         client and its other windows stay refused. An answer that does not confirm admin_refused, strict_exp and
//	         the mark, or that names a no-egress claim, is refused, so until api's mint lands every window fails here,
//	         closed, rather than at every contract
//	choose   ProviderSpec{BestAvailable} less the excluded exits and the sidecar's own client, or the one exit a caller
//	         pins by its provider client id (ProviderSpec.ClientId); no identity is parked for reuse, so each window
//	         client is a fresh child. The search carries no token: §7.4 keeps a sidecar's off every provider route, and
//	         without one the public route answers with the exits that are for everybody, as a speed search: a plan's
//	         quality pool is for a caller the route knows
//	window   a fixed window of one, post-quantum Required sessions (I-3), direct mode off, and a local NAT whose dials
//	         all fail, so no packet of the window ever leaves from the device's own stack, whatever route a policy
//	         override or port 25's rule would give it (IC-7)
//	exit     the window's provider, its egress client id and country, from the multi client's monitor: known once a
//	         provider is added; a different provider later is a change the session refuses on, since one session leaves
//	         by one exit
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"
)

// The device spec and description an egress window client is minted with: identifiers.
const (
	sidecarEgressDeviceSpec        = "ur-egress"
	sidecarEgressDeviceDescription = "ur egress"
)

// A window's local NAT dials nothing: the error every one of its dials answers.
var errSidecarEgressNoLocalRoute = errors.New("sidecar egress: a window takes no route from the device's own stack")

// What the running client generation gives an egress window: its lifetime, the sidecar's own client, the token and
// strategy it mints and connects under, the Sidecar's api, and the switch its window transports take
// (service_tls_connect.go).
type sidecarEgressGeneration struct {
	ctx                context.Context
	clientId           Id
	byJwt              string
	strategy           *connect.ClientStrategy
	apiUrl             string
	platformUrl        string
	api                *SidecarApi
	serviceKeyExchange *ServiceKeyExchangeSettings
}

// The running generation's inputs for an egress window, or why there is none: a Sidecar off the connect legs, before
// its first generation, or between two.
func (self *Sidecar) egressGeneration() (*sidecarEgressGeneration, error) {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return nil, errors.New("this Sidecar runs no connect client")
	}
	if self.sidecarApi == nil {
		return nil, errors.New("this Sidecar has no api")
	}
	generation := self.runningGeneration()
	if generation == nil || generation.identity == nil || generation.leg == nil {
		return nil, errors.New("no client generation is running")
	}
	connectGeneration, ok := generation.leg.(*sidecarConnectGeneration)
	if !ok || generation.ctx.Err() != nil {
		return nil, errors.New("the client generation has ended")
	}
	byJwt := func() string {
		connectGeneration.stateLock.Lock()
		defer connectGeneration.stateLock.Unlock()
		return connectGeneration.auth.ByJwt
	}()
	return &sidecarEgressGeneration{
		ctx:                generation.ctx,
		clientId:           generation.identity.ClientId,
		byJwt:              byJwt,
		strategy:           leg.strategy,
		apiUrl:             self.settings.ApiUrl,
		platformUrl:        self.settings.PlatformUrl,
		api:                self.sidecarApi,
		serviceKeyExchange: self.settings.ServiceKeyExchange,
	}, nil
}

// connect's mint and removal for an egress window, through the Sidecar's api (the file header's mint row).
type sidecarEgressCredentials struct {
	api *SidecarApi
	// A dedicated network link mints no-egress children, never public exit clients.
	bridgeLink bool
}

var _ connect.NetworkClientCredentials = (*sidecarEgressCredentials)(nil)

// See connect.NetworkClientCredentials.
func (self *sidecarEgressCredentials) AuthNetworkClient(ctx context.Context, args *connect.AuthNetworkClientArgs) (*connect.AuthNetworkClientResult, error) {
	sidecarArgs := &SidecarAuthClientArgs{Description: args.Description, DeviceSpec: args.DeviceSpec, EgressWindow: !self.bridgeLink, DeclaresNoEgress: self.bridgeLink}
	if args.ClientId != nil {
		clientId := Id(*args.ClientId)
		sidecarArgs.ClientId = &clientId
	}
	if args.SourceClientId != nil {
		sourceClientId := Id(*args.SourceClientId)
		sidecarArgs.SourceClientId = &sourceClientId
	}
	result, err := self.api.AuthClient(ctx, sidecarArgs)
	if err != nil {
		apiError := &SidecarApiError{}
		if errors.As(err, &apiError) && apiError.Status == 200 {
			switch apiError.Code {
			case "client_limit_exceeded":
				return &connect.AuthNetworkClientResult{Error: &connect.AuthNetworkClientError{ClientLimitExceeded: true, Message: apiError.Code}}, nil
			case "upgrade_required":
				return &connect.AuthNetworkClientResult{Error: &connect.AuthNetworkClientError{UpgradeRequired: true, Message: apiError.Code}}, nil
			}
		}
		return nil, err
	}
	if !result.AdminRefused || !result.StrictExp {
		return nil, errors.New("sidecar egress: a window client api did not mark admin_refused and strict_exp")
	}
	if result.ForwardOnly || result.EgressWindow == self.bridgeLink || result.DeclaresNoEgress != self.bridgeLink {
		return nil, errors.New("sidecar egress: a window client api returned the wrong kind of window (QD-1421)")
	}
	return &connect.AuthNetworkClientResult{ByClientJwt: result.ByClientJwt}, nil
}

// See connect.NetworkClientCredentials.
func (self *sidecarEgressCredentials) RemoveNetworkClient(ctx context.Context, args *connect.RemoveNetworkClientArgs) (*connect.RemoveNetworkClientResult, error) {
	if err := self.api.RemoveClient(ctx, Id(args.ClientId)); err != nil {
		return nil, err
	}
	return &connect.RemoveNetworkClientResult{}, nil
}

// The provider specs a link's generator asks for: the pinned exit alone, or the best available.
func sidecarEgressProviderSpecs(args *SidecarEgressLinkArgs) []*connect.ProviderSpec {
	if args != nil && args.ClientId != nil {
		clientId := connect.Id(*args.ClientId)
		return []*connect.ProviderSpec{{ClientId: &clientId}}
	}
	if args != nil && args.Country != "" {
		if args.LocationId == nil || *args.LocationId == (Id{}) {
			return nil
		}
		id := connect.Id(*args.LocationId)
		return []*connect.ProviderSpec{{LocationId: &id}}
	}
	return []*connect.ProviderSpec{{BestAvailable: true}}
}

// The clients that a link's search leaves out: those args names, and the sidecar's own, which the server leaves out by
// itself only for a caller it knows. None for a pinned exit.
func sidecarEgressExcludes(args *SidecarEgressLinkArgs, sourceClientId connect.Id) []connect.Id {
	if args == nil {
		return []connect.Id{sourceClientId}
	}
	if args.ClientId != nil {
		return []connect.Id{}
	}
	excludes := []connect.Id{sourceClientId}
	for _, clientId := range args.Exclude {
		excludes = append(excludes, connect.Id(clientId))
	}
	return excludes
}

// The generator settings a link mints under: connect's defaults with the egress credentials, no identity parked for
// reuse, and window transports under serviceKeyExchange's switch, as the strategy's dials are
// (ServicePlatformTransportSettingsGenerator).
func sidecarEgressGeneratorSettings(api *SidecarApi, serviceKeyExchange *ServiceKeyExchangeSettings) *connect.ApiMultiClientGeneratorSettings {
	settings := connect.DefaultApiMultiClientGeneratorSettings()
	settings.ClientCredentials = &sidecarEgressCredentials{api: api}
	settings.ReuseFixedDestinationIdentities = false
	settings.DiscoveryIdentityParkMaxCount = 0
	settings.PlatformTransportSettingsGenerator = ServicePlatformTransportSettingsGenerator(serviceKeyExchange)
	return settings
}

// The generator settings of a link that chooses its exit or takes a pinned one: the search goes by sidecarEgressDiscovery.
func sidecarEgressLinkGeneratorSettings(generation *sidecarEgressGeneration) *connect.ApiMultiClientGeneratorSettings {
	settings := sidecarEgressGeneratorSettings(generation.api, generation.serviceKeyExchange)
	settings.ProviderDiscovery = &sidecarEgressDiscovery{
		apiUrl: generation.apiUrl,
		post: func(ctx context.Context, requestUrl string, body []byte, byJwt string) ([]byte, error) {
			return connect.HttpPostWithStrategyRaw(ctx, generation.strategy, requestUrl, body, byJwt)
		},
	}
	return settings
}

// connect's search for exits without the sidecar's token (the file header's choose row).
type sidecarEgressDiscovery struct {
	apiUrl string
	post   connect.HttpPostRawFunction
}

var _ connect.NetworkProviderDiscovery = (*sidecarEgressDiscovery)(nil)

// See connect.NetworkProviderDiscovery. The generator's token is left out.
func (self *sidecarEgressDiscovery) FindProviders2(ctx context.Context, _ string, args *connect.FindProviders2Args) (*connect.FindProviders2Result, error) {
	return connect.HttpPostWithRawFunction(ctx, self.post, self.apiUrl+"/network/find-providers2", args, "", &connect.FindProviders2Result{},
		connect.NewNoopApiCallback[*connect.FindProviders2Result]())
}

// The multi client settings a link runs on (the file header's window row): connect's defaults for every timing, with a
// fixed quality window of one window client, post-quantum Required sessions, direct mode off and a local NAT that dials
// nothing.
func sidecarEgressMultiClientSettings(log Logger) *connect.MultiClientSettings {
	settings := connect.DefaultMultiClientSettings()
	windowSize := connect.WindowSizeSettings{
		WindowSizeMin:     1,
		WindowSizeMax:     1,
		WindowSizeHardMax: 1,
		FixedWindowSize:   1,
	}
	settings.WindowSizes = map[connect.WindowType]connect.WindowSizeSettings{
		connect.WindowTypeQuality: windowSize,
		connect.WindowTypeSpeed:   windowSize,
	}
	settings.WindowSizeLimit = 1
	settings.DefaultPerformanceProfile = &connect.PerformanceProfile{
		WindowType:            connect.WindowTypeQuality,
		WindowSize:            windowSize,
		AllowDirect:           false,
		PostQuantumEncryption: true,
	}
	allowDirect := false
	settings.OverrideAllowDirect = &allowDirect
	settings.LocalDialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return nil, errSidecarEgressNoLocalRoute
		},
	}
	settings.Log = connectLogger(log)
	return settings
}

// The Sidecar's auto links (the file header).
type sidecarEgressConnectLinks struct {
	sidecar *Sidecar
	log     Logger
}

// See SidecarEgressLinks. A link ends with ctx, its Close or the generation it was minted under.
func (self *sidecarEgressConnectLinks) OpenLink(ctx context.Context, args *SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	generation, err := self.sidecar.egressGeneration()
	if err != nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "no client generation to mint a window under")
	}
	if args != nil && args.Country != "" && args.ClientId == nil {
		locationId, err := generation.api.modelExitCountry(ctx, args.Country)
		if err != nil {
			return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, err, "the chosen country has no location")
		}
		countryArgs := *args
		countryArgs.LocationId = &locationId
		args = &countryArgs
	}
	linkCtx, cancel := context.WithCancel(ctx)
	stopWithGeneration := context.AfterFunc(generation.ctx, cancel)
	sourceClientId := connect.Id(generation.clientId)
	generator := connect.NewApiMultiClientGenerator(
		linkCtx,
		sidecarEgressProviderSpecs(args),
		generation.strategy,
		sidecarEgressExcludes(args, sourceClientId),
		generation.apiUrl,
		generation.byJwt,
		generation.platformUrl,
		sidecarEgressDeviceDescription,
		sidecarEgressDeviceSpec,
		Version,
		&sourceClientId,
		func() *connect.ClientSettings {
			return connect.NewOperatorClientSettings(nil, generation.apiUrl, generation.strategy)
		},
		sidecarEgressLinkGeneratorSettings(generation),
	)
	multiClient := connect.NewRemoteUserNatMultiClient(linkCtx, generator, receive, connectprotocol.ProvideMode_Public,
		sidecarEgressMultiClientSettings(self.log))
	link := &sidecarEgressConnectLink{
		source:      connect.SourceId(sourceClientId),
		multiClient: multiClient,
		cancel:      cancel,
		stop:        stopWithGeneration,
		exit:        connect.NewMonitorValue(sidecarEgressExitState{}),
	}
	link.removeMonitor = multiClient.Monitor().AddMonitorEventCallback(func(windowExpandEvent *connect.WindowExpandEvent, providerEvents map[connect.Id]*connect.ProviderEvent, reset bool) {
		link.observe(providerEvents)
	})
	link.observe(multiClient.Monitor().ProviderEvents())
	return link, nil
}

// What a link knows of its exit.
type sidecarEgressExitState struct {
	clientId Id
	country  string
	known    bool
}

// One auto link: a multi client of one window client.
type sidecarEgressConnectLink struct {
	source        connect.TransferPath
	multiClient   *connect.RemoteUserNatMultiClient
	cancel        context.CancelFunc
	stop          func() bool
	removeMonitor func()
	exit          *connect.MonitorValue[sidecarEgressExitState]
	closeOnce     sync.Once
}

// The exit the monitor's events name: the added provider, by its egress client id, the least of several, which a
// window of one never holds.
func (self *sidecarEgressConnectLink) observe(providerEvents map[connect.Id]*connect.ProviderEvent) {
	added := []*connect.ProviderEvent{}
	for _, event := range providerEvents {
		if event != nil && event.State == connect.ProviderStateAdded && event.EgressClientId != (connect.Id{}) {
			added = append(added, event)
		}
	}
	if len(added) == 0 {
		return
	}
	slices.SortFunc(added, func(a *connect.ProviderEvent, b *connect.ProviderEvent) int {
		return a.EgressClientId.Cmp(b.EgressClientId)
	})
	state := sidecarEgressExitState{clientId: Id(added[0].EgressClientId), known: true}
	if location := added[0].Location; location != nil {
		state.country = location.CountryCode
	}
	self.exit.Set(state)
}

// See SidecarEgressLink.
func (self *sidecarEgressConnectLink) Source() connect.TransferPath {
	return self.source
}

// See SidecarEgressLink.
func (self *sidecarEgressConnectLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Public
}

// See SidecarEgressLink: the multi client's send, which takes the packet on success only.
func (self *sidecarEgressConnectLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return self.multiClient.SendPacket(source, provideMode, packet, timeout)
}

// See SidecarEgressLink.
func (self *sidecarEgressConnectLink) Exit() (Id, string, bool, <-chan struct{}) {
	state, changed := self.exit.Get()
	return state.clientId, state.country, state.known, changed
}

// See SidecarEgressLink: the multi client, joined, and its generator with it.
func (self *sidecarEgressConnectLink) Close() {
	self.closeOnce.Do(func() {
		if self.removeMonitor != nil {
			self.removeMonitor()
		}
		self.stop()
		self.cancel()
		self.multiClient.Close()
	})
}
