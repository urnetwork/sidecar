//go:build !ios_extension && !sidecar_http

// ur.io's page Worker's connect client (DESIGN §18.8's carrier row, §18.10; DESIGN-COMPUTE §7.5, D-HARN-15; owner
// decision 794; HARN-M13-03). From M13a the page Worker builds the apps' leg of the root, so it runs the apps' own
// client generation (sidecar_new_connect.go) and egress (fetch_egress.go). A page opens no socket, so this file puts
// C4's carrier under both, and adds the two parts a page has that an app does not yet:
//
//	generation  ApplyPageConnect sets C4's carrier (connect's WebSocketCarrier) in the client strategy that every
//	            connection of the network dials by. The generation's client and each egress window's client then reach
//	            the platform over the browser's WebSocket, each authenticating in band with its own token, and api goes
//	            over the browser's fetch. A strategy with no carrier opens no generation: nothing falls back to a socket
//	egress      the Sidecar's own SidecarEgress, with every rule the apps hold: a page reaches a site through it alone,
//	            never by the browser's fetch
//	overlay     the dial to a remote harness's overlay address, which M14's attach takes
//	            (sidecar_new_connect_page_overlay.go)
//	witness     HeadCheck, whose replies and rounds make the page's views witnessed
//	            (sidecar_new_connect_page_witness.go)
//
// The client holds no key the page Worker does not, provides nothing but Network, as every sidecar's client does, and
// listens on nothing. PageConnect holds the overlay and the witness as one component of the Sidecar, which the page
// Worker's main adds (sdk's connect_js.go). The file compiles on every connect leg, so its tests run natively; only
// the page Worker's main builds one.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// The name PageConnect is a component of its Sidecar under.
const pageConnectComponentName = "page-connect"

var (
	// A page Worker's connect parts were asked for without what they cannot run on.
	ErrPageConnectArgs = errors.New("invalid page connect args")
	// A page Worker's client generation has no carrier to open on, so it does not open.
	ErrPageConnectNoCarrier = errors.New("the page Worker has no carrier for its client generation")
	// The Sidecar runs no page connect parts: no page Worker's main added them.
	ErrPageConnectUnavailable = errors.New("this Sidecar runs no page connect parts")
)

// Tunables of a page Worker's connect parts.
type PageConnectSettings struct {
	// The overlay dial's (sidecar_new_connect_page_overlay.go).
	Overlay *PageOverlaySettings
	// The witness's (sidecar_new_connect_page_witness.go).
	Witness *PageWitnessSettings
}

// Each part's own defaults, fresh each call.
func DefaultPageConnectSettings() *PageConnectSettings {
	return &PageConnectSettings{
		Overlay: DefaultPageOverlaySettings(),
		Witness: DefaultPageWitnessSettings(),
	}
}

// Refuses settings a part cannot run on.
func (self *PageConnectSettings) validate() error {
	if self == nil || self.Overlay == nil || self.Witness == nil {
		return fmt.Errorf("%w: no settings", ErrPageConnectArgs)
	}
	return errors.Join(self.Overlay.validate(), self.Witness.validate())
}

// Puts a page Worker's connect client in settings, before its Sidecar is made: carrier under every connection, and
// apiTransport, the browser's fetch, under api. Both are required, and a platform already set is refused, since it
// would dial around the carrier. settings' own connect settings are left as they are: a copy takes the carrier.
func ApplyPageConnect(settings *SidecarSettings, carrier connect.WebSocketCarrier, apiTransport http.RoundTripper) error {
	switch {
	case settings == nil || settings.Connect == nil || settings.Connect.ClientStrategySettings == nil:
		return fmt.Errorf("%w: no connect settings", ErrPageConnectArgs)
	case carrier == nil:
		return fmt.Errorf("%w: no carrier", ErrPageConnectArgs)
	case apiTransport == nil:
		return fmt.Errorf("%w: no api transport", ErrPageConnectArgs)
	case settings.Connect.Platform != nil:
		return fmt.Errorf("%w: a platform is set already", ErrPageConnectArgs)
	}
	connectSettings := *settings.Connect
	strategySettings := *settings.Connect.ClientStrategySettings
	strategySettings.WebSocketCarrier = carrier
	connectSettings.ClientStrategySettings = &strategySettings
	connectSettings.Platform = &pageConnectPlatform{apiTransport: apiTransport}
	settings.Connect = &connectSettings
	return nil
}

// A page Worker's platform: connect's own on C4's carrier, and api over the browser's fetch.
type pageConnectPlatform struct {
	apiTransport http.RoundTripper
}

var _ SidecarApiPlatform = (*pageConnectPlatform)(nil)
var _ SidecarComputePlatform = (*pageConnectPlatform)(nil)

// See SidecarApiPlatform: the browser's fetch.
func (self *pageConnectPlatform) ApiTransport() http.RoundTripper {
	return self.apiTransport
}

// See SidecarComputePlatform: the same fetch, so the broker is reached as api is, never by a transport of the
// compute client's own.
func (self *pageConnectPlatform) ComputeTransport() http.RoundTripper {
	return self.apiTransport
}

// See SidecarPlatform: connect's own client and transport, which ride the strategy's carrier; refused without one, so a
// page never falls back to a socket it cannot open.
func (self *pageConnectPlatform) OpenClient(ctx context.Context, args *SidecarPlatformClientArgs) (*SidecarPlatformClient, error) {
	if args == nil || args.ClientStrategy.WebSocketCarrier() == nil {
		return nil, ErrPageConnectNoCarrier
	}
	return connectSidecarPlatform{}.OpenClient(ctx, args)
}

// What a page Worker's connect parts are made over.
type PageConnectArgs struct {
	// The page Worker's Sidecar.
	Sidecar *Sidecar
	// The links an overlay window leaves by: sdk's connect_js.go's, over the bridge's dedicated link. Nil refuses
	// every overlay dial.
	OverlayLinks PageOverlayLinks
	// Nil takes DefaultPageConnectSettings.
	Settings *PageConnectSettings

	// tests stand in for the Sidecar's own network and HeadCheck sources
	overlayNetwork pageOverlayNetwork
	witnessSources *pageWitnessSources
}

// A page Worker's connect parts: the overlay and the witness, one component of their Sidecar.
type PageConnect struct {
	sidecar *Sidecar
	ctx     context.Context
	cancel  context.CancelFunc
	overlay *PageOverlay
	witness *pageWitness

	closeOnce sync.Once
}

var _ SidecarComponent = (*PageConnect)(nil)

// The page Worker's connect parts on args.Sidecar, added to it as a component: the answer ends with the Sidecar, or at
// remove. A second on one Sidecar is refused, as any component's name taken is.
func NewPageConnect(args *PageConnectArgs) (connectParts *PageConnect, remove func(), err error) {
	if args == nil || args.Sidecar == nil || args.Sidecar.ctx == nil {
		return nil, nil, fmt.Errorf("%w: no running Sidecar", ErrPageConnectArgs)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultPageConnectSettings()
	}
	if err := settings.validate(); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(args.Sidecar.ctx)
	network := args.overlayNetwork
	if network == nil {
		built := newPageOverlaySidecarNetwork(args.Sidecar, settings.Overlay)
		built.dedicated = bridgeSupportsDedicatedHarness(args.OverlayLinks)
		network = built
	}
	overlay, err := newPageOverlay(ctx, args.Sidecar, network, args.OverlayLinks, settings.Overlay)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	sources := args.witnessSources
	if sources == nil {
		sources = newPageWitnessSources(args.Sidecar)
	}
	connectParts = &PageConnect{
		sidecar: args.Sidecar,
		ctx:     ctx,
		cancel:  cancel,
		overlay: overlay,
		witness: newPageWitness(ctx, args.Sidecar, sources, settings.Witness),
	}
	connectParts.witness.installSealingGuard()
	remove, err = args.Sidecar.AddComponent(connectParts)
	if err != nil {
		connectParts.Close()
		return nil, nil, err
	}
	return connectParts, remove, nil
}

// See SidecarComponent.
func (self *PageConnect) Name() string {
	return pageConnectComponentName
}

// See SidecarComponent: the witness joins the generation's dispatcher until the generation ends. The overlay needs
// nothing of one generation, since each window reads the running one as it opens.
func (self *PageConnect) Attach(env *SidecarEnv) error {
	return self.witness.attach(env)
}

// See SidecarComponent: ends every overlay window and the witness, and joins them. Safe to call again.
func (self *PageConnect) Close() {
	self.closeOnce.Do(func() {
		self.cancel()
		self.overlay.close()
		self.witness.close()
	})
}

// The dial to a remote harness's overlay address.
func (self *PageConnect) Overlay() *PageOverlay {
	return self.overlay
}

// The page Worker's connect parts on this Sidecar, nil where no page Worker's main added them.
func (self *Sidecar) PageConnect() *PageConnect {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return nil
	}
	for _, component := range leg.componentList() {
		if connectParts, ok := component.(*PageConnect); ok {
			return connectParts
		}
	}
	return nil
}

// The dial to a remote harness's overlay address on this Sidecar, or ErrPageConnectUnavailable off a page Worker, where
// the bridge's own dial serves instead.
func (self *Sidecar) PageOverlay() (*PageOverlay, error) {
	connectParts := self.PageConnect()
	if connectParts == nil {
		return nil, ErrPageConnectUnavailable
	}
	return connectParts.Overlay(), nil
}

// Refuses a duration that is not positive.
func checkPagePositive(name string, value time.Duration) error {
	if value <= 0 {
		return fmt.Errorf("%w: %s is not positive", ErrPageConnectArgs, name)
	}
	return nil
}
