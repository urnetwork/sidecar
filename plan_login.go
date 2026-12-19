//go:build !ios_extension && !sidecar_http

// A plan's login (DESIGN-COMPUTE §30.6; R-PLAN-2, R-PLAN-7, R-PLAN-10, R-CCTX-35, D-PLAN-2; PLAN-M12-03): a connection
// of kind `plan` (oauth_connection.go), in its own owner-bound secret repo, in the one versionless connection.json, so
// it takes the connection store's writes, seals and conflict rules and adds no second store. Its members:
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
//	              its expiry, a host id for each device, the exit chosen and, while limited, until when
//
// The access token in the record is the design's one exception to "access tokens live in memory alone" (Q-CONN-4,
// QD-1272): under strict renewal each device's own renewal would end the others', so the device that renews writes the
// new access token beside the new renewal token, and every device uses it for its life (§30.6's "The access token is
// shared"). The store takes one only for kind plan (Connection.checkSealed), and no service's record holds one. Each
// token is a DeviceSealedSecret sealed again to each consented device of the person (QD-1659), so no other member,
// tagged sidecar, audit reader or server opens one; no copy is sealed to an agents' enclave here: an enclave's copy is
// PLAN-M14-01's, behind the person's per-enclave switch (plans30-cathedral-copy, QD-1769), and the plan store refuses
// to run on an enclave until then.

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
	// A host id for each device that signed in or renewed (§30.5's ext_agent_host_id), each device's its own.
	Hosts []*PlanHost `json:"hosts"`
	// The exit the plan's calls and renewals leave by (§30.8): device unless the person chose another.
	Egress ModelEgress `json:"egress"`
	// Standing answer on this login. False asks for an explicit choice each time.
	WaitAtLimit bool `json:"wait_at_limit,omitempty"`
	// While limited, the reset time in Unix milliseconds. Zero otherwise.
	LimitedUntilMs int64 `json:"limited_until_ms,omitempty"`
	// Advisory reports from other desktops. Only local sealed grants confer access.
	Reports []PlanGatewayReport `json:"reports,omitempty"`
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
	if len(login.Reports) > settings.DefinitionListMaxCount {
		return refuse("too many desktop reports")
	}
	for index, report := range login.Reports {
		if report.DeviceId == (Id{}) || slices.ContainsFunc(login.Reports[:index], func(other PlanGatewayReport) bool { return other.DeviceId == report.DeviceId }) {
			return refuse("a desktop report without its own device")
		}
		for i, harness := range report.Harnesses {
			if harness != HarnessModelsCodex && harness != HarnessModelsClaudeCode || slices.Contains(report.Harnesses[:i], harness) {
				return refuse("an unrecognized or repeated harness in a desktop report")
			}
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
