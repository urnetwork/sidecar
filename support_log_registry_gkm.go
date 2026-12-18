// Code generated from support/registry/gkm.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionGkm = 2

// The gkm component.
const SupportLogComponentGkm SupportLogComponent = 6

const (
	// gkm.group_joined, info: count
	SupportLogCodeGkmGroupJoined SupportLogCode = 6000
	// gkm.rekeyed, info: count
	SupportLogCodeGkmRekeyed SupportLogCode = 6001
	// gkm.welcome_late, degraded: count
	SupportLogCodeGkmWelcomeLate SupportLogCode = 6002
	// gkm.delivery_refused, failed: count
	SupportLogCodeGkmDeliveryRefused SupportLogCode = 6003
)

var supportLogRegistryPartGkm = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeGkmGroupJoined:     {component: SupportLogComponentGkm, name: "group_joined", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeGkmRekeyed:         {component: SupportLogComponentGkm, name: "rekeyed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeGkmWelcomeLate:     {component: SupportLogComponentGkm, name: "welcome_late", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeGkmDeliveryRefused: {component: SupportLogComponentGkm, name: "delivery_refused", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
	},
}
