// Code generated from support/registry/connections.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionConnections = 2

// The connections component.
const SupportLogComponentConnections SupportLogComponent = 19

const (
	// connections.refreshed, info: no fields
	SupportLogCodeConnectionsRefreshed SupportLogCode = 19000
	// connections.refresh_rejected, failed: no fields
	SupportLogCodeConnectionsRefreshRejected SupportLogCode = 19001
	// connections.refresh_suspended, failed: no fields
	SupportLogCodeConnectionsRefreshSuspended SupportLogCode = 19002
	// connections.refresh_failed, degraded: no fields
	SupportLogCodeConnectionsRefreshFailed SupportLogCode = 19003
)

var supportLogRegistryPartConnections = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeConnectionsRefreshed:        {component: SupportLogComponentConnections, name: "refreshed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConnectionsRefreshRejected:  {component: SupportLogComponentConnections, name: "refresh_rejected", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConnectionsRefreshSuspended: {component: SupportLogComponentConnections, name: "refresh_suspended", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConnectionsRefreshFailed:    {component: SupportLogComponentConnections, name: "refresh_failed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
