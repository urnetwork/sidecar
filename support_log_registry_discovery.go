// Code generated from support/registry/discovery.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionDiscovery = 2

// The discovery component.
const SupportLogComponentDiscovery SupportLogComponent = 11

const (
	// discovery.published, info: no fields
	SupportLogCodeDiscoveryPublished SupportLogCode = 11000
	// discovery.hidden, info: no fields
	SupportLogCodeDiscoveryHidden SupportLogCode = 11001
)

var supportLogRegistryPartDiscovery = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeDiscoveryPublished: {component: SupportLogComponentDiscovery, name: "published", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeDiscoveryHidden:    {component: SupportLogComponentDiscovery, name: "hidden", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
	},
}
