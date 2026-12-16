// Code generated from support/registry/mail.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionMail = 2

// The mail component.
const SupportLogComponentMail SupportLogComponent = 17

const (
	// mail.enclave_access_refused, degraded: no fields
	SupportLogCodeMailEnclaveAccessRefused SupportLogCode = 17000
)

var supportLogRegistryPartMail = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeMailEnclaveAccessRefused: {component: SupportLogComponentMail, name: "enclave_access_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
