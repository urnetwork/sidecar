// Code generated from support/registry/vpn.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionVpn = 2

// The vpn component.
const SupportLogComponentVpn SupportLogComponent = 37

const (
	// vpn.forwarding_on, info: no fields
	SupportLogCodeVpnForwardingOn SupportLogCode = 37000
	// vpn.forwarding_off, info: no fields
	SupportLogCodeVpnForwardingOff SupportLogCode = 37001
	// vpn.rules_changed, info: count
	SupportLogCodeVpnRulesChanged SupportLogCode = 37002
	// vpn.rules_refused, degraded: count
	SupportLogCodeVpnRulesRefused SupportLogCode = 37003
)

var supportLogRegistryPartVpn = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeVpnForwardingOn:  {component: SupportLogComponentVpn, name: "forwarding_on", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeVpnForwardingOff: {component: SupportLogComponentVpn, name: "forwarding_off", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeVpnRulesChanged:  {component: SupportLogComponentVpn, name: "rules_changed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeVpnRulesRefused:  {component: SupportLogComponentVpn, name: "rules_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
	},
}
