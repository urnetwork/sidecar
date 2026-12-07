// Code generated from support/registry/listeners.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionListeners = 2

// The listeners component.
const SupportLogComponentListeners SupportLogComponent = 12

const (
	// listeners.published, info: no fields
	SupportLogCodeListenersPublished SupportLogCode = 12000
	// listeners.withheld_disclosure, degraded: no fields
	SupportLogCodeListenersWithheldDisclosure SupportLogCode = 12001
	// listeners.withheld_device, degraded: no fields
	SupportLogCodeListenersWithheldDevice SupportLogCode = 12002
	// listeners.withheld_network_ack, degraded: no fields
	SupportLogCodeListenersWithheldNetworkAck SupportLogCode = 12003
	// listeners.withheld_hidden, info: no fields
	SupportLogCodeListenersWithheldHidden SupportLogCode = 12004
	// listeners.withheld_network, degraded: no fields
	SupportLogCodeListenersWithheldNetwork SupportLogCode = 12005
)

var supportLogRegistryPartListeners = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeListenersPublished:          {component: SupportLogComponentListeners, name: "published", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeListenersWithheldDisclosure: {component: SupportLogComponentListeners, name: "withheld_disclosure", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeListenersWithheldDevice:     {component: SupportLogComponentListeners, name: "withheld_device", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeListenersWithheldNetworkAck: {component: SupportLogComponentListeners, name: "withheld_network_ack", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeListenersWithheldHidden:     {component: SupportLogComponentListeners, name: "withheld_hidden", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeListenersWithheldNetwork:    {component: SupportLogComponentListeners, name: "withheld_network", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
