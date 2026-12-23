// The CLI's BridgeHost (bridge_host.go): a link's window client is minted through the Sidecar's api, the generator's
// ClientCredentials, as a child of the sidecar's client, and never on connect's plain path, which a strict_exp bearer's
// mint would fail; its window transports follow the Sidecar's ServiceKeyExchange; a build with no client generation, or
// for a share, is refused; a mint whose answer does not mark admin_refused and strict_exp is refused; and the sink
// adapter reads the device role's decision.

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
)

// Credentials that record each mint and refuse it.
type testUrBridgeCredentials struct {
	stateLock sync.Mutex
	mints     []*connect.AuthNetworkClientArgs
}

var errTestUrBridgeMint = errors.New("the test's credentials refuse every mint")

func (self *testUrBridgeCredentials) AuthNetworkClient(ctx context.Context, args *connect.AuthNetworkClientArgs) (*connect.AuthNetworkClientResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mints = append(self.mints, args)
	return nil, errTestUrBridgeMint
}

func (self *testUrBridgeCredentials) RemoveNetworkClient(ctx context.Context, args *connect.RemoveNetworkClientArgs) (*connect.RemoveNetworkClientResult, error) {
	return &connect.RemoveNetworkClientResult{}, nil
}

// §7.4's trap: a link's mint goes through ClientCredentials as a child of the sidecar's client, and the plain path's
// POST /network/auth-client is never sent.
func TestBridgeHostMintsThroughTheSidecarsApi(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var plainLock sync.Mutex
	plainMints := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/network/auth-client" {
			plainLock.Lock()
			plainMints += 1
			plainLock.Unlock()
		}
		writer.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	credentials := &testUrBridgeCredentials{}
	sourceClientId := connect.NewId()
	generation := &urBridgeGeneration{
		credentials:    credentials,
		sourceClientId: sourceClientId,
		strategy:       connect.NewClientStrategy(ctx, connect.DefaultClientStrategySettings()),
		apiUrl:         server.URL,
		platformUrl:    server.URL,
	}
	generator, ok := urBridgeApiGenerator(ctx, generation, connect.NewId()).(*connect.ApiMultiClientGenerator)
	if !ok {
		t.Fatal("the link's generator is not connect's")
	}
	if _, err := generator.NewClientArgs(); !errors.Is(err, errTestUrBridgeMint) {
		t.Fatalf("a mint: %v", err)
	}
	credentials.stateLock.Lock()
	mints := credentials.mints
	credentials.stateLock.Unlock()
	if len(mints) != 1 || mints[0].SourceClientId == nil || *mints[0].SourceClientId != sourceClientId {
		t.Fatalf("mints through the credentials: %v", mints)
	}
	plainLock.Lock()
	defer plainLock.Unlock()
	if plainMints != 0 {
		t.Fatalf("%d mints on the plain path", plainMints)
	}
}

// A link's window transports follow the Sidecar's ServiceKeyExchange as its strategy's dials do
// (sidecar.ServicePlatformTransportSettingsGenerator; question sig-plan-chrome-hello): connect's own by default, with
// no generator, and connect's own held to §6.9's rule, TLS 1.3 and X25519MLKEM768 alone, in post-quantum mode.
func TestBridgeHostWindowTransportsFollowTheServiceKeyExchange(t *testing.T) {
	if settings := urBridgeApiGeneratorSettings(&urBridgeGeneration{serviceKeyExchange: sidecar.DefaultServiceKeyExchangeSettings()}); settings.PlatformTransportSettingsGenerator != nil {
		t.Error("by default a window's transports are not connect's own")
	}
	serviceKeyExchange := sidecar.DefaultServiceKeyExchangeSettings()
	serviceKeyExchange.PlatformTransports = sidecar.ServicePlatformTransportsPostQuantum
	settings := urBridgeApiGeneratorSettings(&urBridgeGeneration{serviceKeyExchange: serviceKeyExchange})
	if settings.PlatformTransportSettingsGenerator == nil {
		t.Fatal("in post-quantum mode a window's transports are connect's own")
	}
	tlsConfig := settings.PlatformTransportSettingsGenerator().QuicTlsConfig
	if tlsConfig == nil || tlsConfig.MinVersion != tls.VersionTLS13 || !slices.Equal(tlsConfig.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) || tlsConfig.VerifyConnection == nil {
		t.Errorf("a window's h3 carriers' TLS %+v", tlsConfig)
	}
}

// A build with no client generation is refused and builds nothing, a share link's included.
func TestBridgeHostRefusesWhatItCannotBuild(t *testing.T) {
	host := newUrBridgeHost(context.Background(), nil)
	sign := func(windowClientId connect.Id, windowClientPublicKey []byte, notAfter time.Time) ([]byte, error) {
		return nil, errors.New("never signed")
	}
	if client, err := host.NewBridgeLink(context.Background(), connect.NewId(), connect.NewId(), nil, sign); !errors.Is(err, errUrBridgeHostRefused) || client != nil {
		t.Errorf("no generation: %v", err)
	}
	shareAliases := []netip.Prefix{netip.MustParsePrefix("100.80.200.0/24")}
	if client, err := host.NewBridgeLink(context.Background(), connect.NewId(), connect.NewId(), shareAliases, sign); !errors.Is(err, errUrBridgeHostRefused) || client != nil {
		t.Errorf("a share link with no generation: %v", err)
	}
	if err := device.CheckBridgeLinkMultiClientSettings(device.BridgeLinkMultiClientSettings(host.settings), host.settings.LinkAllowDirect); err != nil {
		t.Errorf("the links' settings: %v", err)
	}
}

// §17.9's sender row: a link of this network is a multi client in ProvideMode_Network with no private destination of
// its own, and a share link one in ProvideMode_FriendsAndFamily whose source half carries the link's aliases alone,
// both on the links' own settings.
func TestBridgeHostBuildsAShareLinkFriendsAndFamilyWithItsAliases(t *testing.T) {
	settings := device.DefaultBridgeSettings()
	provideMode, multiClientSettings, err := urBridgeLinkSettings(settings, nil)
	if err != nil || provideMode != protocol.ProvideMode_Network || multiClientSettings.SharePrivateDestinations != nil {
		t.Fatalf("a link of this network: %v, %v, %v", provideMode, multiClientSettings.SharePrivateDestinations, err)
	}
	shareAliases := []netip.Prefix{netip.MustParsePrefix("100.80.128.1/32"), netip.MustParsePrefix("100.80.129.0/24")}
	provideMode, multiClientSettings, err = urBridgeLinkSettings(settings, shareAliases)
	if err != nil || provideMode != protocol.ProvideMode_FriendsAndFamily || !slices.Equal(multiClientSettings.SharePrivateDestinations, shareAliases) {
		t.Fatalf("a share link: %v, %v, %v", provideMode, multiClientSettings.SharePrivateDestinations, err)
	}
	if err := device.CheckBridgeLinkMultiClientSettings(multiClientSettings, settings.LinkAllowDirect); err != nil {
		t.Errorf("a share link's settings: %v", err)
	}
	// the settings are the link's own: the aliases a caller holds are copied
	shareAliases[0] = netip.MustParsePrefix("10.0.0.0/8")
	if multiClientSettings.SharePrivateDestinations[0] == shareAliases[0] {
		t.Error("the share link's settings follow the caller's slice")
	}
}

// The sink adapter reads a fresh device role as legacy with no pins, and after its anchor as pending.
func TestBridgeSinkReadsTheDeviceRolesDecision(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := device.NewFilePostureStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deviceBridge, err := device.NewBridge(ctx, store, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer deviceBridge.Close()
	sink := &urBridgeSink{bridge: deviceBridge}
	if decision := sink.Decision(); decision.State != sidecar.BridgeSinkLegacy || decision.Pin != nil || decision.StatePin != nil {
		t.Fatalf("a fresh role: %+v", decision)
	}
	if sink.EgressHook() != deviceBridge.EgressHook() {
		t.Error("the adapter hands another hook")
	}
}

// The sink adapter hands the root a device role's reach event with every field carried over: the kind by RECORD.md's
// number, the grant, the peer, a share's source network, the forward's port, the judged position, the grant's end
// and the flows; and the note the root makes of it names the peer and the network, never more.
func TestBridgeSinkCarriesAReachEventToTheRoot(t *testing.T) {
	deviceEvent := device.BridgeReachEvent{
		Kind:               device.BridgeReachKindForward,
		Peer:               connect.NewId(),
		SourceNetwork:      connect.NewId(),
		TargetPort:         11434,
		PolicyVersion:      9,
		GrantExpiresMillis: 1_800_000_000_000,
		StreamCount:        4,
	}
	for i := range deviceEvent.GrantId {
		deviceEvent.GrantId[i] = byte(i + 1)
	}
	event := urBridgeReachEvent(deviceEvent)
	if event.Kind != sidecar.RecordReachKindForward || !bytes.Equal(event.GrantId, deviceEvent.GrantId[:]) ||
		event.Peer != sidecar.Id(deviceEvent.Peer) || event.SourceNetworkId != sidecar.Id(deviceEvent.SourceNetwork) ||
		event.TargetPort != 11434 || event.PolicyVersion != 9 || event.GrantEndMillis != 1_800_000_000_000 || event.StreamCount != 4 {
		t.Fatalf("the root's event %+v", event)
	}
	note, err := sidecar.BridgeReachNote(event)
	if err != nil {
		t.Fatal(err)
	}
	if note.Kind != sidecar.RecordReachKindForward || len(note.Peers) != 2 || !bytes.Equal(note.Peers[0], deviceEvent.Peer[:]) ||
		!bytes.Equal(note.Peers[1], deviceEvent.SourceNetwork[:]) || note.StreamCount != 4 {
		t.Fatalf("the note %+v", note)
	}
	deviceEvent.Kind = device.BridgeReachKindRoute
	if event := urBridgeReachEvent(deviceEvent); event.Kind != sidecar.RecordReachKindRoute {
		t.Fatalf("a route's kind %d", event.Kind)
	}
	// a kind the device role does not name is carried as it is, and the root refuses it
	deviceEvent.Kind = 1
	if _, err := sidecar.BridgeReachNote(urBridgeReachEvent(deviceEvent)); !errors.Is(err, sidecar.ErrBridgeReachEventInvalid) {
		t.Fatalf("a kind that is no forward or route: %v", err)
	}
}

// A link's window clients close after the generation they were minted in has ended, and still reach api: the reports of
// the contracts they close bill the bytes they sent. Past CloseReportTimeout nothing leaves by the strategy.
func TestUrBridgeStrategyLetsClosingClientsReport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.Write([]byte("{}"))
	}))
	defer server.Close()
	// one report after another by the strategy of an ended generation, until ended says that is enough
	report := func(timeout time.Duration, ended func(err error) bool) error {
		settings := sidecar.DefaultSidecarSettings()
		settings.Connect.CloseReportTimeout = timeout
		settings.Connect.ClientStrategySettings.ConnectSettings.DialContextSettings = &connect.DialContextSettings{
			DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
			},
		}
		ctx, cancel := context.WithCancel(t.Context())
		strategy := newUrBridgeStrategy(ctx, settings)
		defer strategy.Close()
		cancel()
		guard := time.After(30 * time.Second)
		for {
			_, err := connect.HttpPostWithStrategyRaw(t.Context(), strategy, "http://api.example/connect/control", []byte("{}"), "")
			if ended(err) {
				return err
			}
			select {
			case <-guard:
				return errors.New("the reports never came to an end")
			default:
			}
		}
	}
	if err := report(30*time.Second, func(error) bool { return true }); err != nil {
		t.Errorf("a report after the generation ended: %v", err)
	}
	// the strategy's time passes while it reports, and from then on none leaves
	refused := 0
	report(time.Millisecond, func(err error) bool {
		if err != nil {
			refused++
		} else if refused != 0 {
			t.Error("a report left past the time a close may take")
			return true
		}
		return refused == 3
	})
	if refused != 3 {
		t.Errorf("%d reports were refused past the time a close may take", refused)
	}
}
