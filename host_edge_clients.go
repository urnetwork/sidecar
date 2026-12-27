//go:build !sidecar_http && !ios_extension

// EdgeClientPool (§6.10.1, §13.6; TLS-M5-11): the K connect clients an edge process runs in urnetwork-edge, which
// tlsedge, mxedge and smtpedge share. Each is a platform client on the credential its host's ServiceClientSource
// answers for its index: Required and relay-only (ApplySidecarClientSettings; I-3, D-TLS-4), reachable on id 21842
// alone, advertising Service and nothing else from before it can receive, with a Subprotocol in SubprotocolRoleEdge,
// which runs no Hello and no HeadCheck.
//
// The pool lists its clients for Find (Clients, ClientIds) and hands out the one a ticket names (Client), refusing
// an id it does not hold. An edge is ready only while all K are connected (Ready, D-TLS-9), and the pool holds no
// user's TLS key and no user secret (D-TLS-1): a client's jwt is its only credential to the platform, asked of the
// source again whenever the platform closes its authorization, and never logged (I-7). Log lines name a client by its
// index, never an address or an id (I-13).
//
// A source that answers each client's identity seed (EdgeClientIdentitySource, host_edge_identity.go) gives the client
// the connect identity it had in every earlier process of its slot: its client key, its sequence certificate and its
// Service provide key, so a restart costs its listeners none of the contracts they hold to its id. The platform loads
// that key and provides Service before the client can receive (SidecarPlatformClientArgs.ApplyProvide), so the first
// copy of such a contract that reaches a restarted client verifies, rather than being refused for a mode the client
// does not provide yet and verifying only at its listener's resend. A client keeps one instance id for the process's
// life, across the jwts it is given (connect's Auth: one id per in-memory instance).
//
// The clients' platform transports, the strategy they share and each one's transport settings, take the settings'
// ServiceKeyExchange as a sidecar's do (service_tls_connect.go; §6.9 names an edge's TLS to URnetwork's hosts beside a
// sidecar's): connect's own while they keep Chrome's hello, or held to §6.9's rule in post-quantum mode.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
)

// The pool could not be made, or does not hold what was asked of it.
var (
	ErrEdgeClientPool        = errors.New("the edge client pool cannot be made")
	ErrEdgeClientPoolUnknown = errors.New("the edge client pool holds no such client")
)

// An edge client pool's tunables.
type EdgeClientPoolSettings struct {
	// K, the clients one process runs in urnetwork-edge: 4 (§13.6).
	ClientCount int
	// The pool's share of §5's memory budget, which its K dispatchers share: 192 MiB.
	MemoryBudgetByteCount int64
	// How long a refused or failed credential read waits before the source is asked again: 5 s.
	AuthRetryInterval time.Duration
	// How long Close waits for each client to end: 10 s.
	CloseTimeout time.Duration
	// How long a closing pool's clients may still reach the api to report the contracts they close, which bill the
	// bytes they relayed: 5 s, as a Sidecar's (SidecarConnectSettings.CloseReportTimeout).
	CloseReportTimeout time.Duration
	// The version each client reports.
	AppVersion string
	// §6.6's bounds for each dispatcher.
	Protocol *SidecarProtocolSettings
	// connect's own, which the pool copies and holds to Required.
	ClientSettings            *connect.ClientSettings
	ClientStrategySettings    *connect.ClientStrategySettings
	PlatformTransportSettings *connect.PlatformTransportSettings
	// The switch the clients' platform transports take, a sidecar's own (DefaultServiceKeyExchangeSettings).
	ServiceKeyExchange *ServiceKeyExchangeSettings
}

// The defaults, a fresh value each call.
func DefaultEdgeClientPoolSettings() *EdgeClientPoolSettings {
	return &EdgeClientPoolSettings{
		ClientCount:               4,
		MemoryBudgetByteCount:     192 * 1024 * 1024,
		AuthRetryInterval:         5 * time.Second,
		CloseTimeout:              10 * time.Second,
		CloseReportTimeout:        5 * time.Second,
		Protocol:                  DefaultSidecarProtocolSettings(),
		ClientSettings:            connect.DefaultClientSettings(),
		ClientStrategySettings:    connect.DefaultClientStrategySettings(),
		PlatformTransportSettings: connect.DefaultPlatformTransportSettings(),
		ServiceKeyExchange:        DefaultServiceKeyExchangeSettings(),
	}
}

// An edge's credential source can reserve a fresh range for the stable slot ID
// across process restarts. Ranges are strictly increasing values in [1, 2^42).
// Only a client opening outbound streams needs one.
type EdgeStreamIdRangeSource interface {
	ReserveStreamIdRange(ctx context.Context, index int, clientId Id) (uint64, error)
}

// What NewEdgeClientPool takes.
type EdgeClientPoolArgs struct {
	// Where each client's credential comes from, which only the host holds.
	Source ServiceClientSource
	// How a client reaches the platform. Nil is connect's own.
	Platform SidecarPlatform
	// Nil accepts keepalives and frames on streams the edge opened. An engine serving requests supplies its policy.
	Inbound SubprotocolInboundFunction
	// Nil is DefaultEdgeClientPoolSettings.
	Settings *EdgeClientPoolSettings
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// One of the pool's clients.
type edgePoolClient struct {
	index    int
	clientId Id
	// the one instance id every auth of this client names, so a refreshed jwt is the same instance to the platform
	instanceId  connect.Id
	platform    *SidecarPlatformClient
	subprotocol *Subprotocol
	// a token for each authorization the platform closed, never blocking
	authClosed chan struct{}
}

// K platform clients in urnetwork-edge. Safe for concurrent use.
type EdgeClientPool struct {
	ctx      context.Context
	cancel   context.CancelFunc
	source   ServiceClientSource
	settings *EdgeClientPoolSettings
	clock    Clock
	log      Logger

	// fixed at construction
	clients         []*edgePoolClient
	clientIdClients map[Id]*edgePoolClient

	// ends the strategy the clients share, and the context it lives by (CloseReportContext)
	closeStrategy func()

	loopGroup sync.WaitGroup
	closeOnce sync.Once
}

// An edge that only dials accepts keepalives and continuations. The dispatcher matches every continuation
// to a live stream from its authenticated peer. New inbound streams and application calls stay closed.
func EdgeDialInbound(inbound SubprotocolInbound) bool {
	switch inbound.MessageType {
	case protocol.MessageType_PING:
		return !inbound.Response && inbound.StreamId == 0
	case protocol.MessageType_PONG:
		return inbound.Response && inbound.StreamId == 0
	case protocol.MessageType_STREAM_ACCEPT, protocol.MessageType_STREAM_REJECT, protocol.MessageType_STREAM_DATA,
		protocol.MessageType_STREAM_WINDOW, protocol.MessageType_STREAM_CLOSE, protocol.MessageType_STREAM_RESET:
		return !inbound.Response && inbound.StreamId != 0
	default:
		return false
	}
}

// Opens the K clients, each on the credential source answers for its index, and returns once every one exists; they
// connect on their own, and Ready tells when all have. A source that cannot answer an index, or answers one client
// id twice, fails the pool, and nothing is left running.
func NewEdgeClientPool(ctx context.Context, args *EdgeClientPoolArgs) (*EdgeClientPool, error) {
	if args == nil || args.Source == nil {
		return nil, fmt.Errorf("%w: no client source", ErrEdgeClientPool)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEdgeClientPoolSettings()
	}
	if settings.ClientCount < 1 || settings.MemoryBudgetByteCount < 1 || settings.AuthRetryInterval <= 0 || settings.CloseTimeout <= 0 || settings.CloseReportTimeout <= 0 ||
		settings.Protocol == nil || settings.ClientSettings == nil || settings.ClientStrategySettings == nil || settings.PlatformTransportSettings == nil {
		return nil, fmt.Errorf("%w: settings", ErrEdgeClientPool)
	}
	if err := settings.ServiceKeyExchange.validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEdgeClientPool, err)
	}
	platform := args.Platform
	if platform == nil {
		platform = connectSidecarPlatform{}
	}
	inbound := args.Inbound
	if inbound == nil {
		inbound = EdgeDialInbound
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &EdgeClientPool{
		ctx:             cancelCtx,
		cancel:          cancel,
		source:          args.Source,
		settings:        settings,
		clock:           clock,
		log:             log,
		clientIdClients: map[Id]*edgePoolClient{},
	}
	// the platform transports' TLS under ServiceKeyExchange (service_tls_connect.go)
	// It outlives the pool's own end by CloseReportTimeout at most, for the reports of the contracts the clients close.
	strategyCtx, strategyCancel := CloseReportContext(cancelCtx, settings.CloseReportTimeout)
	strategy := connect.NewClientStrategy(strategyCtx, ServicePlatformClientStrategySettings(settings.ClientStrategySettings, settings.ServiceKeyExchange))
	self.closeStrategy = func() {
		strategy.Close()
		strategyCancel()
	}
	budget := NewSubprotocolBudget(settings.Protocol, settings.MemoryBudgetByteCount)
	for index := range settings.ClientCount {
		client, err := self.openClient(index, platform, strategy, budget, inbound)
		if err != nil {
			self.Close()
			return nil, err
		}
		if self.clientIdClients[client.clientId] != nil {
			self.closeClient(client)
			self.Close()
			return nil, fmt.Errorf("%w: the source answered one client id for two indexes", ErrEdgeClientPool)
		}
		self.clients = append(self.clients, client)
		self.clientIdClients[client.clientId] = client
	}
	for _, client := range self.clients {
		self.loopGroup.Add(1)
		go func() {
			defer self.loopGroup.Done()
			self.refreshAuth(client)
		}()
	}
	return self, nil
}

// The auth a client connects with: its jwt under its one instance id, and a stream lease, as a sidecar's generation
// asks (sidecar_new_connect.go).
func (self *EdgeClientPool) clientAuth(client *edgePoolClient, credential *ServiceClientAuth) *connect.ClientAuth {
	clientInfo := connect.UnknownClientInfo()
	clientInfo.AppVersion = self.settings.AppVersion
	return &connect.ClientAuth{
		ByJwt:              credential.ByJwt,
		InstanceId:         client.instanceId,
		AppVersion:         self.settings.AppVersion,
		ClientInfo:         clientInfo,
		StreamLeaseVersion: 1,
	}
}

// A credential the source answered whole, or an error: a zero client id or an empty field is never a success.
func (self *EdgeClientPool) readCredential(ctx context.Context, index int) (*ServiceClientAuth, error) {
	credential, err := self.source.ServiceClient(ctx, index)
	if err != nil {
		return nil, err
	}
	if credential == nil || credential.ClientId == (connect.Id{}) || credential.ByJwt == "" || credential.ApiUrl == "" || credential.PlatformUrl == "" {
		return nil, fmt.Errorf("%w: the source answered client %d without an id, a jwt or a url", ErrEdgeClientPool, index)
	}
	return credential, nil
}

// The connect identity index's client had in every earlier process of its slot, derived from the seed the source
// answers for it (host_edge_identity.go); nil from a source that answers no seeds, whose clients draw fresh material.
// A source that answers an error or a seed that is not one fails the client, so it never comes up as another identity
// under its id.
func (self *EdgeClientPool) readIdentity(ctx context.Context, index int, clientId Id) (*edgeClientIdentity, error) {
	source, ok := self.source.(EdgeClientIdentitySource)
	if !ok {
		return nil, nil
	}
	seed, err := source.EdgeClientIdentitySeed(ctx, index, clientId)
	if err != nil {
		return nil, fmt.Errorf("%w: client %d's identity was not answered", ErrEdgeClientPool, index)
	}
	defer clear(seed)
	identity, err := newEdgeClientIdentity(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: client %d's identity: %w", ErrEdgeClientPool, index, err)
	}
	return identity, nil
}

// One client: Required, relay-only, on id 21842 alone, providing Service from before it can receive, with its edge
// dispatcher, and the connect identity its slot's earlier processes had where the source answers it.
func (self *EdgeClientPool) openClient(index int, platform SidecarPlatform, strategy *connect.ClientStrategy, budget *SubprotocolBudget, inbound SubprotocolInboundFunction) (*edgePoolClient, error) {
	credential, err := self.readCredential(self.ctx, index)
	if err != nil {
		return nil, err
	}
	identity, err := self.readIdentity(self.ctx, index, Id(credential.ClientId))
	if err != nil {
		return nil, err
	}
	clientSettings := *self.settings.ClientSettings
	if clientSettings.EncryptionSettings != nil {
		// a copy, since ApplySidecarClientSettings writes through it and the host's settings are its own
		encryptionSettings := *clientSettings.EncryptionSettings
		clientSettings.EncryptionSettings = &encryptionSettings
	}
	ApplySidecarClientSettings(&clientSettings)
	clientSettings.Log = connectLogger(self.log)
	var provideSecretKeys map[connectprotocol.ProvideMode][]byte
	if identity != nil {
		// the client key and the sequence certificate a contract to this id commits to, as the earlier processes had
		// them; a ServerTlsConfig in the host's settings still wins over the certificate, as connect has it
		clientSettings.ClientKeySeed = identity.clientKeySeed
		clientSettings.EncryptionSettings.ProvideTlsCertificatePem = identity.tlsCertificatePem
		clientSettings.EncryptionSettings.ProvideTlsPrivateKeyPem = identity.tlsPrivateKeyPem
		provideSecretKeys = map[connectprotocol.ProvideMode][]byte{
			connectprotocol.ProvideMode_Service: identity.serviceProvideSecretKey,
		}
	}

	client := &edgePoolClient{
		index:      index,
		clientId:   Id(credential.ClientId),
		instanceId: connect.NewId(),
		authClosed: make(chan struct{}, 1),
	}
	// the h3 carriers' TLS under ServiceKeyExchange, as the strategy's is
	transportSettings := *ServicePlatformTransportSettings(self.settings.PlatformTransportSettings, self.settings.ServiceKeyExchange)
	transportSettings.Log = connectLogger(self.log)
	transportSettings.AuthorizationClosed = func(cause connect.AuthorizationCloseCause) {
		// nonblocking, as connect requires of it
		select {
		case client.authClosed <- struct{}{}:
		default:
		}
	}
	platformArgs := &SidecarPlatformClientArgs{
		ClientId:                  credential.ClientId,
		ClientSettings:            &clientSettings,
		Auth:                      self.clientAuth(client, credential),
		ClientStrategy:            strategy,
		ApiUrl:                    credential.ApiUrl,
		PlatformUrl:               credential.PlatformUrl,
		PlatformTransportSettings: &transportSettings,
		ProvideSecretKeys:         provideSecretKeys,
		// Service and nothing else, the edge dispatcher's own: no edge provides Network, and none Public (§6.10.1).
		// From before the client can receive, so a listener's first copy of a contract it holds to this id verifies.
		ProvideModes: baseProvideModes(SubprotocolRoleEdge),
	}
	client.platform, err = platform.OpenClient(self.ctx, platformArgs)
	if identity != nil {
		// connect took its key from the seed as the client was built, as a generation's client does
		// (sidecar_new_connect.go); only the derived seed is the pool's to clear, never a host's settings
		clear(identity.clientKeySeed)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: client %d did not open", ErrEdgeClientPool, index)
	}
	// a platform that did not ready the client as it built it gets the keys and Service here, the keys still before
	// Service is provided: late, since a contract for Service that reached the client first was refused
	applyProvideAfterOpen(client.platform.Client, platformArgs)
	var reserveRange func(context.Context) (uint64, error)
	if source, ok := self.source.(EdgeStreamIdRangeSource); ok {
		reserveRange = func(ctx context.Context) (uint64, error) {
			return source.ReserveStreamIdRange(ctx, index, client.clientId)
		}
	}
	client.subprotocol, err = NewSubprotocol(self.ctx, &SubprotocolEnv{
		ReserveStreamIdRange: reserveRange,
		Client:               client.platform.Client,
		Log:                  self.log,
		Settings:             self.settings.Protocol,
		Budget:               budget,
		Clock:                self.clock,
		Inbound:              inbound,
		Role:                 SubprotocolRoleEdge,
	})
	if err != nil {
		self.closeClient(client)
		return nil, err
	}
	return client, nil
}

// Asks the source again each time the platform closes a client's authorization, and installs what it answers for the
// client's later connections. A read that fails is tried again after AuthRetryInterval.
func (self *EdgeClientPool) refreshAuth(client *edgePoolClient) {
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-client.authClosed:
		}
		for {
			credential, err := self.readCredential(self.ctx, client.index)
			if err == nil && Id(credential.ClientId) != client.clientId {
				// a client's id is the same for the process's life (ServiceClientAuth), so another's jwt is never installed
				err = ErrEdgeClientPoolUnknown
			}
			if err == nil {
				client.platform.SetAuth(self.clientAuth(client, credential))
				break
			}
			self.log.Warningf("[edge]client %d's credential did not refresh", client.index)
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(self.settings.AuthRetryInterval):
			}
		}
	}
}

// Every client, for a Find and for NewSocketEdgeDialer: the same K for the pool's life.
func (self *EdgeClientPool) Clients() []*SocketEdgeClient {
	clients := make([]*SocketEdgeClient, 0, len(self.clients))
	for _, client := range self.clients {
		clients = append(clients, &SocketEdgeClient{ClientId: client.clientId, Subprotocol: client.subprotocol})
	}
	return clients
}

// The K client ids, which every Find sends.
func (self *EdgeClientPool) ClientIds() []Id {
	clientIds := make([]Id, 0, len(self.clients))
	for _, client := range self.clients {
		clientIds = append(clientIds, client.clientId)
	}
	return clientIds
}

// The client a ticket names. An id the pool does not hold is refused: a ticket for another process's client opens
// nothing here.
func (self *EdgeClientPool) Client(clientId Id) (*SocketEdgeClient, error) {
	client := self.clientIdClients[clientId]
	if client == nil {
		return nil, ErrEdgeClientPoolUnknown
	}
	return &SocketEdgeClient{ClientId: client.clientId, Subprotocol: client.subprotocol}, nil
}

// How many clients are connected to the platform now.
func (self *EdgeClientPool) ConnectedCount() int {
	count := 0
	for _, client := range self.clients {
		if connected, _ := client.platform.Connected(); connected {
			count += 1
		}
	}
	return count
}

// Whether all K clients are connected, which an edge's readiness needs (D-TLS-9). False once closed.
func (self *EdgeClientPool) Ready() bool {
	if self.ctx.Err() != nil {
		return false
	}
	return len(self.clients) == self.settings.ClientCount && self.ConnectedCount() == self.settings.ClientCount
}

// Ends one client and its dispatcher, waiting up to CloseTimeout.
func (self *EdgeClientPool) closeClient(client *edgePoolClient) {
	if client.subprotocol != nil {
		client.subprotocol.Close()
	}
	if client.platform != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), self.settings.CloseTimeout)
		defer cancel()
		if err := client.platform.CloseAndWait(closeCtx); err != nil {
			self.log.Warningf("[edge]client %d did not close cleanly", client.index)
		}
	}
}

// Ends every client and joins the pool's goroutines. Idempotent.
func (self *EdgeClientPool) Close() {
	self.closeOnce.Do(func() {
		self.cancel()
		self.loopGroup.Wait()
		for _, client := range self.clients {
			self.closeClient(client)
		}
		self.closeStrategy()
	})
}
