//go:build !sidecar_http

// connect's platform transports under ServiceKeyExchange (§6.9; owner decision 821's answer 4; D-PROTO-29; question
// sig-plan-chrome-hello). A platform client's connections, a generation's client's (sidecar_new_connect.go), an
// egress window's (fetch_egress_connect.go), an edge's (host_edge_clients.go) and a bridge link's (ur's), dial by two
// TLS settings connect already has: the client strategy's ConnectSettings.TlsConfig, which its normal, resilient,
// extender, VLESS and alt dialers clone, so the platform's h1 and websocket carriers, the out-of-band control and
// BringYourApi; and the platform transport's QuicTlsConfig, which its h3 carriers clone.
//
// ServicePlatformTransportsChromeHello leaves both the host's own, so connect sends exactly the hellos it sends today:
// Chrome's on the strategy's dialers, Go's on the h3 carriers. ServicePlatformTransportsPostQuantum makes each a copy
// held to service_tls.go's rule: TLS 1.3, the groups alone, and a connection whose agreed group or certificate chain
// falls short refused as ErrServiceTlsUnavailable. Chrome's hello cannot carry a group list, so connect's dialers send
// Go's hello on such a configuration (connect's chromeClientHelloApplies), and a server without the group answers it
// with an alert, the connection's refusal. The host's settings are never written, so whatever else the host dials on
// them keeps the platform's rules.

package sidecar

import (
	"github.com/urnetwork/connect"
)

// Whether settings, or the default's where settings is nil, hold connect's platform transports to the rule.
func servicePlatformTransportsPostQuantum(settings *ServiceKeyExchangeSettings) bool {
	if settings == nil {
		settings = DefaultServiceKeyExchangeSettings()
	}
	return settings.PlatformTransports == ServicePlatformTransportsPostQuantum
}

// The client strategy settings a platform client dials by under settings (nil: the default's): base itself while the
// platform transports keep Chrome's hello, and in post-quantum mode a copy whose TlsConfig is base's held to the rule.
// For a host that makes a strategy for platform clients of its own, as ur's bridge does.
func ServicePlatformClientStrategySettings(base *connect.ClientStrategySettings, settings *ServiceKeyExchangeSettings) *connect.ClientStrategySettings {
	if base == nil || !servicePlatformTransportsPostQuantum(settings) {
		return base
	}
	strategySettings := *base
	strategySettings.TlsConfig = serviceTlsConfig(base.TlsConfig, serviceKeyExchangeGroups(settings))
	return &strategySettings
}

// The settings a platform transport runs on under settings (nil: the default's): base itself while the platform
// transports keep Chrome's hello, and in post-quantum mode a copy whose QuicTlsConfig, the h3 carriers', is base's held
// to the rule.
func ServicePlatformTransportSettings(base *connect.PlatformTransportSettings, settings *ServiceKeyExchangeSettings) *connect.PlatformTransportSettings {
	if base == nil || !servicePlatformTransportsPostQuantum(settings) {
		return base
	}
	transportSettings := *base
	transportSettings.QuicTlsConfig = serviceTlsConfig(base.QuicTlsConfig, serviceKeyExchangeGroups(settings))
	return &transportSettings
}

// The PlatformTransportSettingsGenerator of an ApiMultiClientGenerator whose window clients are a platform client's
// under settings (nil: the default's): nil while the platform transports keep Chrome's hello, so each window takes
// connect's defaults; in post-quantum mode those defaults with the h3 carriers held to the rule, and no budget of
// their own, so each window takes the generator's shared one, as connect's defaults do.
func ServicePlatformTransportSettingsGenerator(settings *ServiceKeyExchangeSettings) func() *connect.PlatformTransportSettings {
	if !servicePlatformTransportsPostQuantum(settings) {
		return nil
	}
	groups := serviceKeyExchangeGroups(settings)
	return func() *connect.PlatformTransportSettings {
		transportSettings := connect.DefaultPlatformTransportSettings()
		transportSettings.QuicTlsConfig = serviceTlsConfig(transportSettings.QuicTlsConfig, groups)
		transportSettings.PlatformTransportBudget = nil
		return transportSettings
	}
}
