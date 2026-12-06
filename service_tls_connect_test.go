//go:build !sidecar_http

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
