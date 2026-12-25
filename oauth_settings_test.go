//go:build !ios_extension && !sidecar_http

// Connected services' settings (oauth_settings.go): every §25 limit at its design default (DESIGN-COMPUTE §25.5 to
// §25.9, §23.7), so a later task reads the number the design gives.

package sidecar

import (
	"testing"
	"time"
)

// The defaults are §25's figures.
func TestOauthSettingsDefaults(t *testing.T) {
	settings := DefaultOauthSettings()
	durations := []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{name: "a flow's state and nonce kept", got: settings.FlowLifetime, want: 10 * time.Minute},
		{name: "an ID token's iat", got: settings.IdTokenIssuedSkew, want: 10 * time.Minute},
		{name: "a refresh before expiry", got: settings.RefreshBeforeExpiry, want: 2 * time.Minute},
		{name: "a strict attempt's wait", got: settings.StrictAttemptWait, want: 30 * time.Second},
		{name: "a strict token's presentation", got: settings.StrictPresentTimeout, want: 2 * time.Minute},
		{name: "a rotating token's write-back", got: settings.RotatingWriteBackAge, want: 7 * 24 * time.Hour},
		{name: "a call", got: settings.CallTimeout, want: 20 * time.Second},
		{name: "a request to a git host", got: settings.GitTimeout, want: 5 * time.Minute},
		{name: "an agent's rate window", got: settings.AgentCallWindow, want: time.Minute},
		{name: "a device's rate window", got: settings.DeviceCallWindow, want: time.Second},
		{name: "connection_request's wait", got: settings.RequestWait, want: 10 * time.Minute},
		{name: "Use on this device's wait", got: settings.ConnectOnDeviceWait, want: 10 * time.Minute},
		{name: "an access token held", got: settings.AccessTokenMaxAge, want: time.Hour},
		{name: "a connection standing at a revocation", got: settings.ReplaceClockMargin, want: 24 * time.Hour},
		{name: "an offer to replace kept", got: settings.ReplaceOfferKeepTimeout, want: 90 * 24 * time.Hour},
		{name: "an exit's answer", got: settings.Egress.ExitAnswerTimeout, want: 20 * time.Second},
		{name: "a silent exit's next call", got: settings.Egress.ExitAnswerAgainTimeout, want: 10 * time.Second},
		{name: "a silent lookup asked again", got: settings.Egress.ExitAskAgainInterval, want: time.Second},
		{name: "the changes counted", got: settings.Egress.ExitChangeWindow, want: 30 * 24 * time.Hour},
		{name: "a private name's key read at save", got: settings.Egress.PrivateKeyPinTimeout, want: 20 * time.Second},
	}
	for _, c := range durations {
		if c.got != c.want {
			t.Errorf("%s: %s, want %s", c.name, c.got, c.want)
		}
	}
	counts := []struct {
		name string
		got  int
		want int
	}{
		{name: "connections a member", got: settings.ConnectionMaxCount, want: 16},
		{name: "a PKCE verifier's bytes", got: settings.PkceVerifierByteCount, want: 32},
		{name: "a state's bytes", got: settings.FlowStateByteCount, want: 16},
		{name: "a nonce's bytes", got: settings.FlowNonceByteCount, want: 16},
		{name: "a refresh attempt id's bytes", got: settings.RefreshAttemptIdByteCount, want: 16},
		{name: "a request body", got: settings.RequestBodyMaxByteCount, want: 1024 * 1024},
		{name: "a tainted run's request body", got: settings.TaintedRequestBodyMaxByteCount, want: 32 * 1024},
		{name: "a response", got: settings.ResponseMaxByteCount, want: 4 * 1024 * 1024},
		{name: "one git push", got: int(settings.GitPushMaxByteCount), want: 256 * 1024 * 1024},
		{name: "a git host's answer", got: settings.GitAnswerMaxByteCount, want: 16 * 1024 * 1024},
		{name: "calls a minute an agent", got: settings.AgentCallMaxCount, want: 30},
		{name: "calls a second a device", got: settings.DeviceCallMaxCount, want: 5},
		{name: "calls a run", got: settings.RunCallMaxCount, want: 300},
		{name: "reads a tainted run", got: settings.TaintedRunReadMaxCount, want: 50},
		{name: "characters to a model", got: settings.ModelBodyMaxCharacterCount, want: 32000},
		{name: "a call's path", got: settings.CallPathMaxByteCount, want: 2048},
		{name: "a request's reason", got: settings.RequestReasonMaxCharacterCount, want: 300},
		{name: "pending requests a run", got: settings.RunRequestPendingMaxCount, want: 1},
		{name: "requests a run a day", got: settings.RunRequestDayMaxCount, want: 3},
		{name: "a label's bytes", got: settings.LabelMaxByteCount, want: 32},
		{name: "an id's bytes", got: settings.ServiceIdMaxByteCount, want: 24},
		{name: "changes past which direct is offered", got: settings.Egress.ExitChangeOfferDirectAfter, want: 2},
		{name: "offers to replace a device keeps", got: settings.ReplaceOfferMaxCount, want: 256},
	}
	for _, c := range counts {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", c.name, c.got, c.want)
		}
	}
	if ServiceUserAgentProduct != "ur-connect" {
		t.Errorf("the User-Agent's product %q", ServiceUserAgentProduct)
	}
	if settings.Seal == nil {
		t.Error("no seal settings")
	}
	if DefaultOauthSettings().Egress == settings.Egress {
		t.Error("two defaults share one egress settings")
	}
}
