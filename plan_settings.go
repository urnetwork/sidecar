//go:build !ios_extension && !sidecar_http

// Limits on the plans area (§30): the signed plan definitions' reader (§30.4), and the limits of the later plan tasks,
// which read them from here, this area's one settings object (PLAN-M12-01's Build, QD-702).

package sidecar

import (
	"time"
)

// Bounds which the definitions reader applies before exposing any plan, and the plan tasks' limits after it.
type PlanSettings struct {
	// Maximum size of a plans line in bytes. Zero allows only an absent line.
	DefinitionLineMaxByteCount int
	// Maximum nesting depth of a plans line with its array at depth one.
	DefinitionMaxDepth int
	// Maximum size of each array in a definition, including scope and error lists.
	DefinitionMaxListCount int
	// Maximum UTF-8 byte count of each string in the line.
	DefinitionMaxStringByteCount int
	// Maximum byte count of a DNS host without its scheme or port.
	HostMaxByteCount int

	// Whether this build starts a plan's sign-in at all (plan_signin.go). False, the default, until the owner's check of
	// both companies' sign-in pages and terms is recorded (QD-1772, plans30-live-check): every sign-in and every Replace
	// is then refused before anything is read or sent, and the logins a device holds stay as they are. Tests on
	// computetest's fakes turn it on.
	SignInOn bool
	// Tries to save a login, allowing one new read after a concurrent sign-in.
	SignInSaveAttempts int
	// How long a sign-in waits before it lists the person's logins again, where another of their devices is making or
	// deleting a repo at that moment: a quarter of a second, a repo's group forming in less.
	SignInRepoWait time.Duration
	// How many times it waits so before the sign-in ends with the repo's error: 40, ten seconds in all. Non-positive
	// waits never.
	SignInRepoWaitCount int
	// The longest a device-code sign-in waits for the company's answer once it shows the code: §30.5's 15 minutes, or
	// the code's own life where the company's is shorter (plan_signin_grok.go).
	DeviceCodeWaitMax time.Duration
	// How long a device-code sign-in waits between its asks where the company's answer names no pace: RFC 8628 section
	// 3.2's 5 seconds.
	DeviceCodeIntervalDefault time.Duration
	// How much longer a device-code sign-in waits between its asks after each slow_down, for that ask and all later ones:
	// RFC 8628 section 3.5's 5 seconds.
	DeviceCodeSlowDownStep time.Duration
	// How long a sign-in waits to hear whether the network can keep its login, before it asks the company and before it
	// saves what the company gave: a device asks core again after each change to the network, and knows no answer until
	// then. Zero asks once.
	SignInGateWaitMax time.Duration
	// The largest answer a company's discovery, registration or device-code request may return, in bytes.
	SignInResponseMaxByteCount int
	// How long a plan's call waits for the exit the person chose before it fails egress_unavailable: §30.8's 20 s.
	// Zero permits a single attempt without waiting for the route to return.
	EgressWaitMax time.Duration
	// Interval between attempts to reach the same missing exit, once per second.
	// Non-positive values disable retries.
	EgressRetryInterval time.Duration
	// The most calls of one plan the gateway runs at once for one harness: §30.10's two. Zero refuses all.
	GatewayCallMaxCount int
	// How often a signed-in device reads the plan's model list from the company: §30.7's daily.
	ModelListInterval time.Duration
	// Largest models answer to read, in bytes. A non-positive value refuses all lists.
	ModelListMaxByteCount int
	// Largest full response stream and each frame, in bytes. Non-positive values refuse all calls.
	ResponseMaxByteCount int
	// Largest individual SSE frame in bytes, contained in the response limit.
	ResponseFrameMaxByteCount int
	// How long a list of models waits for the company's own where the last is older than ModelListInterval: 5 s, the
	// broker's catalog's (RemoteCatalogFirstFetchWait). Past it the last good list shows, and the refresh goes on beside.
	// Non-positive waits for none.
	ModelListWait time.Duration
	// How long after a refresh that failed no list asks the company again: 1 minute, the broker's catalog's
	// (RemoteCatalogFailureRetryInterval). Non-positive asks again at each list.
	ModelListRetryInterval time.Duration
	// Time allowed for one list refresh, the read of an enclave's settings among a login's copies. Non-positive disables
	// both, and every call.
	CallTimeout time.Duration
	// How long a model call may run, its whole answer: 9 minutes, what a direct call has (Appendix K's K-6), since a
	// model that reasons streams for minutes. Non-positive disables calls.
	ResponseMaxDuration time.Duration
	// How long a renewal whose call ended goes on, once its token may have left the device: 45 s, past the exit's wait
	// and the token request's own bound. The company takes each renewal token once, so an answer given up is a login
	// lost on every device (plan_renew.go). Non-positive gives it up with its call.
	RenewalFinishWait time.Duration

	// A device's host id (§30.5's step 2, ext_agent_host_id): 16 random bytes it makes once and keeps, a format size
	// the registration sends as hex (plan_store.go).
	HostIdByteCount int
	// How many times one call for an access token reads the login again after it moved under it (another device's
	// renewal landing, a sign-in, a lost race), before it fails: 8, a reading past the three devices' renewal a
	// person may race (plan_renew.go).
	RenewalReadMaxCount int
}

// The plans area's defaults, the only place one is set: a two-plan policy line and the lists each provider can supply,
// and §30's limits for the tasks after it.
func DefaultPlanSettings() *PlanSettings {
	return &PlanSettings{
		DefinitionLineMaxByteCount:   32 * 1024,
		DefinitionMaxDepth:           8,
		DefinitionMaxListCount:       32,
		DefinitionMaxStringByteCount: 1024,
		HostMaxByteCount:             253,
		SignInOn:                     false,
		SignInSaveAttempts:           2,
		SignInRepoWait:               250 * time.Millisecond,
		SignInRepoWaitCount:          40,
		SignInGateWaitMax:            10 * time.Second,
		DeviceCodeWaitMax:            15 * time.Minute,
		EgressRetryInterval:          time.Second,
		DeviceCodeIntervalDefault:    5 * time.Second,
		DeviceCodeSlowDownStep:       5 * time.Second,
		SignInResponseMaxByteCount:   64 * 1024,
		EgressWaitMax:                20 * time.Second,
		GatewayCallMaxCount:          2,
		ModelListInterval:            24 * time.Hour,
		ModelListMaxByteCount:        512 * 1024,
		ResponseMaxByteCount:         16 * 1024 * 1024,
		ResponseFrameMaxByteCount:    4 * 1024 * 1024,
		ModelListWait:                5 * time.Second,
		ModelListRetryInterval:       time.Minute,
		CallTimeout:                  2 * time.Minute,
		ResponseMaxDuration:          9 * time.Minute,
		RenewalFinishWait:            45 * time.Second,
		HostIdByteCount:              16,
		RenewalReadMaxCount:          8,
	}
}

// The plan limits this Sidecar's host set (SidecarSettings.Plan), or the defaults where it set none.
func (self *Sidecar) planSettings() *PlanSettings {
	if self.settings == nil || self.settings.Plan == nil {
		return DefaultPlanSettings()
	}
	return self.settings.Plan
}
