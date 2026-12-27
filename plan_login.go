//go:build !ios_extension && !sidecar_http

// A plan's login (DESIGN-COMPUTE §30.6; R-PLAN-2, R-PLAN-7, R-PLAN-10, R-CCTX-35, D-PLAN-2; PLAN-M12-03): a connection
// of kind `plan` (oauth_connection.go), kept on the device that signed in (plan_device_store.go) and written through the
// connection store, so it takes that store's format, seals and conflict rules. Its members:
//
//	kind          plan
//	label         the plan's id, chatgpt or grok: a person holds one account per plan
//	service       {id, policy_version}: the plan's id and the verified policy's version it was signed in under
//	issuer        {iss, endpoints}: the issuer the ID token named, and the endpoints the sign-in used, the token
//	              endpoint among them, each held to the plan's signed hosts at every use (PlanDefinition.AllowsUrl)
//	account       {name}: the account's display name
//	subject       the account's sub
//	scopes        those the sign-in granted
//	api_hosts     the plan's API host
//	tokens        one entry, platform any: the client id (ChatGPT's registered for this person, or the policy's), the
//	              renewal token, a DeviceSealedSecret, and its generation
//	egress        empty: a plan's exit is plan.egress, below
//	exit          under auto, the one exit a plan keeps (§30.8's "one exit", as a connection's, ServiceExit)
//	state         active, limited, rejected, off, or removed while it is being ended; reason for rejected and off
//	refresh       the renewal in flight, as a strict connection's (§25.7; plan_renew.go)
//	plan          PlanLogin below: the plan's id, the newest access token with the renewal generation it came with and
//	              its expiry, this device's host id, the exit chosen, whether runs nobody started may use it and, while
//	              limited, until when
//
// Both tokens are DeviceSealedSecrets, sealed to this device alone, in a file of its own state (plan_device_store.go): no
// other device of the person, member, computer of ours or server holds one, and the shared store refuses the record. The
// access token is kept beside the renewal token so that a restart renews nothing (Connection.checkSealed takes one for
// kind plan alone).

package sidecar

import (
	"fmt"
	"slices"
)

// What a plan's access token's seal names beside the repo, followed by the client id: its own purpose, so it never
// opens in the renewal token's place.
const planAccessTokenPurposePrefix = "connection/access_token/"

// The purpose a plan's access token of clientId is sealed under.
func PlanAccessTokenPurpose(clientId string) string {
	return planAccessTokenPurposePrefix + clientId
}

// A plan's login's own members (see the file header). Not safe for concurrent use.
type PlanLogin struct {
	// chatgpt or grok: the service's id too.
	Id string `json:"id"`
	// The newest access token, sealed as the renewal token is; nil before the first is written.
	AccessToken *DeviceSealedSecret `json:"access_token,omitempty"`
	// The renewal token's generation the access token came with: a newer renewal token makes it stale.
	AccessGeneration uint64 `json:"access_generation,omitempty"`
	// When the access token lapses, in Unix milliseconds by the clock of the device that wrote it.
	AccessExpiresMs int64 `json:"access_expires_ms,omitempty"`
	// This device's host id (§30.5's ext_agent_host_id).
	Hosts []*PlanHost `json:"hosts"`
	// The exit the plan's calls and renewals leave by (§30.8): device unless the person chose another.
	Egress ModelEgress `json:"egress"`
	// Standing answer on this login. False asks for an explicit choice each time.
	WaitAtLimit bool `json:"wait_at_limit,omitempty"`
	// The person agreed that runs nobody started, a schedule's among them, use the plan on this device. False until then.
	Background bool `json:"background,omitempty"`
	// While limited, when the company is asked again, in Unix milliseconds: its reset, or with LimitUnknown our own time.
	// Zero otherwise.
	LimitedUntilMs int64 `json:"limited_until_ms,omitempty"`
	// While limited, that the company named no reset.
	LimitUnknown bool `json:"limit_unknown,omitempty"`
	// Last usable model list in the person's sealed login. An empty list can be current.
	ModelsAtMs int64             `json:"models_at_ms,omitempty"`
	Models     []planListedModel `json:"models,omitempty"`
}

// One device's host id.
type PlanHost struct {
	SidecarId Id `json:"sidecar_id"`
	// Its random bytes in lowercase hex, as the registration sends them.
	HostId string `json:"host_id"`
}

// The host id of sidecarId, empty for none.
func (self *PlanLogin) HostId(sidecarId Id) string {
	if self == nil {
		return ""
	}
	for _, host := range self.Hosts {
		if host != nil && host.SidecarId == sidecarId {
			return host.HostId
		}
	}
	return ""
}

// Whether the access token the record holds came with the renewal token the record holds: a renewal that wrote a newer
// renewal token wrote its access token in the same write, so a stale one is a record no build writes.
func (self *Connection) planAccessCurrent() bool {
	return self.Plan != nil && self.Plan.AccessToken != nil && len(self.Tokens) == 1 &&
		self.Plan.AccessGeneration == self.Tokens[0].Generation
}

// Whether id is one of §30.4's plans with a login: ChatGPT's and Grok's.
func planLoginIdKnown(id string) bool {
	return id == PlanIdChatGpt || id == PlanIdGrok
}

// Whether text is lowercase hex of whole bytes, at most maxByteCount long.
func planHexValid(text string, maxByteCount int) bool {
	if text == "" || len(text)%2 != 0 || maxByteCount < len(text) {
		return false
	}
	for _, c := range []byte(text) {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// Holds a plan's login to the rules above, past those every connection keeps (Connection.check): the plan's id as its
// service and label, one token entry for any platform, no feature, client secret, egress or service_call, an access
// token only with its generation and expiry, each device's host id once, a known exit, and limited's time while
// limited alone. The error names the field, never its value.
func (self *Connection) checkPlan(settings *OauthSettings) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrConnectionInvalid, fmt.Sprintf(format, args...))
	}
	login := self.Plan
	switch {
	case login == nil || !planLoginIdKnown(login.Id):
		return refuse("a plan's login of no plan this build knows")
	case self.Service.Id != login.Id || self.Label != login.Id:
		return refuse("a plan's login whose service or label is not its plan")
	case len(self.Features) != 0 || self.ClientSecret != nil || self.Egress != "" || self.Generic:
		return refuse("a plan's login with a feature, a client secret, a service's egress or service_call")
	case len(self.Tokens) != 1 || self.Tokens[0].Platform != DeviceSealPlatformAny:
		return refuse("a plan's login without its one renewal token for any device")
	case !login.Egress.valid():
		return refuse("a plan's exit this build does not read")
	case (self.State == ConnectionStateLimited) != (0 < login.LimitedUntilMs) || login.LimitedUntilMs < 0:
		return refuse("a limit's end without the limited state, or the state without it")
	case login.LimitUnknown && self.State != ConnectionStateLimited:
		return refuse("an unknown limit without the limited state")
	case settings.DefinitionListMaxCount < len(login.Hosts):
		return refuse("more than %d host ids", settings.DefinitionListMaxCount)
	}
	if login.AccessToken == nil {
		if login.AccessGeneration != 0 || login.AccessExpiresMs != 0 {
			return refuse("an access token's generation or expiry without the token")
		}
	} else {
		if login.AccessGeneration == 0 || self.Tokens[0].Generation < login.AccessGeneration || login.AccessExpiresMs <= 0 {
			return refuse("an access token without its generation or expiry")
		}
		if err := login.AccessToken.check(settings.Seal); err != nil {
			return refuse("an access token that does not hold to the seal's format")
		}
	}
	for index, host := range login.Hosts {
		if host == nil || host.SidecarId == (Id{}) || !planHexValid(host.HostId, settings.DefinitionStringMaxByteCount) ||
			slices.ContainsFunc(login.Hosts[:index], func(other *PlanHost) bool { return other.SidecarId == host.SidecarId }) {
			return refuse("host ids that are not each a device's hex id once")
		}
	}
	return nil
}
