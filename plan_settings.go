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

	// The longest a device-code sign-in waits for the company's answer once it shows the code: §30.5's 15 minutes.
	// Read by the device-code sign-in (PLAN-M12-06), which is not built yet.
	DeviceCodeWaitMax time.Duration
	// How long a plan's call waits for the exit the person chose before it fails egress_unavailable: §30.8's 20 s.
	// Zero permits a single attempt without waiting for the route to return.
	EgressWaitMax time.Duration
	// Interval between attempts to reach the same missing exit, once per second.
	// Non-positive values disable retries.
	EgressRetryInterval time.Duration
	// The most calls of one plan the gateway runs at once for one harness: §30.10's two. Read by the gateway's plan
	// switch (PLAN-M12-17), which is not built yet.
	GatewayCallMaxCount int
	// How often a signed-in device reads the plan's model list from the company: §30.7's daily. Read by the plan's
	// models (PLAN-M12-08), which are not built yet.
	ModelListInterval time.Duration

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
		DeviceCodeWaitMax:            15 * time.Minute,
		EgressRetryInterval:          time.Second,
		EgressWaitMax:                20 * time.Second,
		GatewayCallMaxCount:          2,
		ModelListInterval:            24 * time.Hour,
		HostIdByteCount:              16,
		RenewalReadMaxCount:          8,
	}
}
