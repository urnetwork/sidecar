//go:build !sidecar_http

// The settings of a Sidecar's own connect clients, one per client generation (§5.4). settings_http.go
// is the sidecar_http leg, which links no connect package and declares this type empty.

package sidecar

import (
	"crypto/tls"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/connect"
)

// connect's own settings, each with connect's defaults and connect's rules for its fields, and the
// outbound mail sender's, which only connect legs run. None may be nil but SmtpProver and Platform.
type SidecarConnectSettings struct {
	// How a client dials: connect's default.
	ClientStrategySettings *connect.ClientStrategySettings
	// Hears once of the strategy the Sidecar makes from ClientStrategySettings, before any of its clients dials by it, for
	// a host whose person changes how the device dials while it runs, as an app's network space does (extenders, VLESS,
	// DoH servers): the host puts each change on it too. The strategy is the Sidecar's, which closes it. Nil, the default:
	// it dials as ClientStrategySettings says for as long as the Sidecar runs.
	ClientStrategyOpened func(strategy *connect.ClientStrategy)
	// Required, no P2P. A client provides Network, plus Service while on tls/ or smtp/ (§13.6) and
	// FriendsAndFamily while sharing (§8.11), never Public (§6).
	ClientSettings *connect.ClientSettings
	// The platform connection: connect's default.
	PlatformTransportSettings *connect.PlatformTransportSettings
	// How long a closing Sidecar's client may still reach the api to report the contracts it closes, which bill the
	// bytes they relayed: 5 s. A report that finds the api answers at once; past this the platform's expiry of the
	// contract is what settles it.
	CloseReportTimeout time.Duration
	// SmtpSender's schedule and limits (§14.4, §14.5).
	SmtpSender *SmtpSenderSettings
	// The prover, from the nested module smtpproof, which the root never requires (D-SMTP-11): ur, each
	// app and ur.io's page set it (owner decision 1214). Nil, the default and an ephemeral host's: this
	// host queues its internet mail to the member's outbox for a prover host, and never sends it itself.
	SmtpProver SmtpProver
	// How a client generation reaches the platform. Nil, the default: connect's own, an
	// ApiOutOfBandControl and a PlatformTransport (sidecar_new_connect.go). sidecartest's Net sets
	// its in-process exchange.
	Platform SidecarPlatform
	// The engines a held store serves (§5.4's storage component, D-CORE-21): storageengines.New, on a daemon as on
	// a phone; nil runs no storage service, so this device holds no store, though the storage component still
	// learns the limits and the storage mode (QD-1887).
	StorageEngines SidecarStorageEngines
	// The disk a held store lives on: nil, the default, is this system's under <state>/store/.
	StorageFs StorageFs
	// What keeps this device's stores in the place of StorageEngines, for a host whose program has none: ur.io's page
	// (storage_held.go). Nil, the default, is this program.
	StorageKeeper StorageKeeper
}

// A fresh value each call, as DefaultSidecarSettings's is. ApplySidecarClientSettings (rpc_subprotocol.go)
// is what makes the client a sidecar's, whatever connect's defaults become, and validateLeg refuses
// settings a host adjusted away from it.
func defaultSidecarConnectSettings() *SidecarConnectSettings {
	clientSettings := connect.DefaultClientSettings()
	ApplySidecarClientSettings(clientSettings)
	return &SidecarConnectSettings{
		ClientStrategySettings:    connect.DefaultClientStrategySettings(),
		ClientSettings:            clientSettings,
		PlatformTransportSettings: connect.DefaultPlatformTransportSettings(),
		CloseReportTimeout:        5 * time.Second,
		SmtpSender:                DefaultSmtpSenderSettings(),
	}
}

// Argon2id's cost on connect legs: RFC 9106 §4's 64 MiB, t=3, p=4 (§5.9), and on the phone and js legs OWASP's 19 MiB,
// t=2, p=1, §5.9's mobile and wasm cost (owner decision 815). A wrap keeps the cost it was made at (keys_unlock.go), so
// existing wraps open as they are, and only new ones take this.
func defaultSidecarPassCost() (memoryByteCount int64, iterationCount int, threadCount int) {
	switch sidecarSettingsLeg {
	case sidecarLegIos, sidecarLegAndroid, sidecarLegWorker:
		return 19 * 1024 * 1024, 2, 1
	default:
		return 64 * 1024 * 1024, 3, 4
	}
}

// What validate adds on connect legs: the client's url, a client that is a sidecar's, and the
// sender's settings. A host adjusts these settings, so I-3's mode is checked here and not only set
// above. A nil SmtpProver is a valid host, one that only queues.
func (self *SidecarSettings) validateLeg() error {
	if err := checkServiceUrl("PlatformUrl", self.PlatformUrl, "ws", "wss"); err != nil {
		return err
	}
	clientSettings := self.Connect.ClientSettings
	if self.Connect.ClientStrategySettings == nil || clientSettings == nil || self.Connect.PlatformTransportSettings == nil {
		return fmt.Errorf("%w: Connect is missing its settings", errInvalidSettings)
	}
	if clientSettings.EncryptionSettings == nil || clientSettings.EncryptionSettings.Mode != connect.EncryptionModeRequired {
		return fmt.Errorf("%w: Connect's encryption mode is not Required", errInvalidSettings)
	}
	if !slices.Equal(clientSettings.EncryptionSettings.KeyExchangeGroups, []tls.CurveID{tls.X25519MLKEM768}) {
		return fmt.Errorf("%w: Connect's sessions are not on X25519MLKEM768 alone", errInvalidSettings)
	}
	if clientSettings.DefaultTransferOpts.ForceStream {
		return fmt.Errorf("%w: Connect asks for P2P streams", errInvalidSettings)
	}
	if self.Connect.CloseReportTimeout <= 0 {
		return fmt.Errorf("%w: Connect.CloseReportTimeout", errInvalidSettings)
	}
	return self.Connect.SmtpSender.validate()
}
