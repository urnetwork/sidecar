//go:build !sidecar_http

// A sidecar's sessions on C24's group, and the settings connect's platform transports take under ServiceKeyExchange
// (service_tls_connect.go; question sig-plan-chrome-hello): the host's own by default, so connect sends Chrome's hello
// as before, and copies held to §6.9's rule in post-quantum mode, the host's own left as they were.
// service_tls_platform_test.go dials through them.

package sidecar

import (
	"crypto/tls"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/connect"
)

// A sidecar's and an edge's sessions run on X25519MLKEM768 alone (C24; §6.9), and validate refuses a host that
// adjusted them back to connect's list.
func TestSidecarSessionsOnX25519MLKEM768Alone(t *testing.T) {
	clientSettings := connect.DefaultClientSettings()
	ApplySidecarClientSettings(clientSettings)
	if !slices.Equal(clientSettings.EncryptionSettings.KeyExchangeGroups, []tls.CurveID{tls.X25519MLKEM768}) {
		t.Fatalf("groups %v", clientSettings.EncryptionSettings.KeyExchangeGroups)
	}
	settings := validSidecarSettings()
	if err := settings.validate(); err != nil {
		t.Fatal(err)
	}
	settings.Connect.ClientSettings.EncryptionSettings.KeyExchangeGroups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("X25519 beside it: %v", err)
	}
}

// The two modes of the platform transports, the default's first.
var platformTlsTestModes = []ServicePlatformTransports{ServicePlatformTransportsChromeHello, ServicePlatformTransportsPostQuantum}

// ServiceKeyExchange with the platform transports in mode.
func platformTlsTestServiceKeyExchange(mode ServicePlatformTransports) *ServiceKeyExchangeSettings {
	settings := DefaultServiceKeyExchangeSettings()
	settings.PlatformTransports = mode
	return settings
}

// The switch defaults to Chrome's hello, a sidecar's and an edge's alike; both modes validate, and a missing or unknown
// mode is refused.
func TestServicePlatformTransportsDefaultToChromeHello(t *testing.T) {
	if mode := DefaultServiceKeyExchangeSettings().PlatformTransports; mode != ServicePlatformTransportsChromeHello {
		t.Fatalf("the default is %q", mode)
	}
	if mode := DefaultSidecarSettings().ServiceKeyExchange.PlatformTransports; mode != ServicePlatformTransportsChromeHello {
		t.Fatalf("a sidecar's default is %q", mode)
	}
	for _, mode := range platformTlsTestModes {
		settings := validSidecarSettings()
		settings.ServiceKeyExchange.PlatformTransports = mode
		if err := settings.validate(); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
	for _, mode := range []ServicePlatformTransports{"", "chrome", "go", "off"} {
		settings := validSidecarSettings()
		settings.ServiceKeyExchange.PlatformTransports = mode
		if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%q: %v", mode, err)
		}
	}
}

// By default the platform transports take the host's own settings, the very values, so connect sees what it sees
// without a sidecar: the strategy's settings, the transport's and connect's window defaults (no generator).
func TestServicePlatformTransportsKeepTheHostsSettingsByDefault(t *testing.T) {
	strategySettings := connect.DefaultClientStrategySettings()
	transportSettings := connect.DefaultPlatformTransportSettings()
	for _, settings := range []*ServiceKeyExchangeSettings{nil, DefaultServiceKeyExchangeSettings()} {
		if ServicePlatformClientStrategySettings(strategySettings, settings) != strategySettings {
			t.Errorf("%+v: the strategy's settings are not the host's", settings)
		}
		if ServicePlatformTransportSettings(transportSettings, settings) != transportSettings {
			t.Errorf("%+v: the transport's settings are not the host's", settings)
		}
		if ServicePlatformTransportSettingsGenerator(settings) != nil {
			t.Errorf("%+v: the windows' transports are not connect's defaults", settings)
		}
	}
}

// §6.9's rule on a TLS config: TLS 1.3 alone, X25519MLKEM768 alone and a verifier of the connection.
func platformTlsTestHeldToTheRule(config *tls.Config) bool {
	return config != nil && config.MinVersion == tls.VersionTLS13 && config.MaxVersion == tls.VersionTLS13 &&
		slices.Equal(config.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) && config.VerifyConnection != nil
}

// connect's own TLS config, as DefaultTlsConfig makes it: no group list, no verifier, TLS 1.2 up.
func platformTlsTestConnectsOwn(config *tls.Config) bool {
	return config != nil && config.MinVersion == tls.VersionTLS12 && config.MaxVersion == 0 && config.CurvePreferences == nil &&
		config.VerifyConnection == nil
}

// In post-quantum mode each TLS setting the platform transports have is a copy held to the rule, keeping the host's
// roots and the rest of its settings, and the host's own are left as they were. The windows' generator gives connect's
// defaults so held, fresh each call and with no budget, so a window takes its generator's shared one.
func TestServicePlatformTransportsPostQuantumHoldTheirTlsSettings(t *testing.T) {
	settings := platformTlsTestServiceKeyExchange(ServicePlatformTransportsPostQuantum)

	strategySettings := connect.DefaultClientStrategySettings()
	hostTlsConfig := strategySettings.TlsConfig
	heldStrategySettings := ServicePlatformClientStrategySettings(strategySettings, settings)
	if heldStrategySettings == strategySettings || !platformTlsTestHeldToTheRule(heldStrategySettings.TlsConfig) {
		t.Fatalf("the strategy's TLS %+v", heldStrategySettings.TlsConfig)
	}
	if heldStrategySettings.TlsConfig.RootCAs != hostTlsConfig.RootCAs || heldStrategySettings.TlsClientHelloFingerprint != strategySettings.TlsClientHelloFingerprint ||
		heldStrategySettings.EnableNormal != strategySettings.EnableNormal || heldStrategySettings.EnableResilient != strategySettings.EnableResilient {
		t.Fatal("the strategy's copy dropped the host's roots or settings")
	}
	if strategySettings.TlsConfig != hostTlsConfig || !platformTlsTestConnectsOwn(hostTlsConfig) {
		t.Fatal("the host's strategy settings were written")
	}

	transportSettings := connect.DefaultPlatformTransportSettings()
	hostQuicTlsConfig := transportSettings.QuicTlsConfig
	heldTransportSettings := ServicePlatformTransportSettings(transportSettings, settings)
	if heldTransportSettings == transportSettings || !platformTlsTestHeldToTheRule(heldTransportSettings.QuicTlsConfig) {
		t.Fatalf("the h3 carriers' TLS %+v", heldTransportSettings.QuicTlsConfig)
	}
	if heldTransportSettings.QuicTlsConfig.RootCAs != hostQuicTlsConfig.RootCAs || heldTransportSettings.PlatformTransportBudget != transportSettings.PlatformTransportBudget {
		t.Fatal("the transport's copy dropped the host's roots or settings")
	}
	if transportSettings.QuicTlsConfig != hostQuicTlsConfig || !platformTlsTestConnectsOwn(hostQuicTlsConfig) {
		t.Fatal("the host's transport settings were written")
	}

	generator := ServicePlatformTransportSettingsGenerator(settings)
	if generator == nil {
		t.Fatal("no generator for the windows' transports")
	}
	first, second := generator(), generator()
	if first == second || first.QuicTlsConfig == second.QuicTlsConfig {
		t.Fatal("the generator answers shared settings")
	}
	if !platformTlsTestHeldToTheRule(first.QuicTlsConfig) || first.PlatformTransportBudget != nil {
		t.Fatalf("a window's transport settings: TLS %+v, budget %v", first.QuicTlsConfig, first.PlatformTransportBudget)
	}
}
