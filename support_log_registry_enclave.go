// Code generated from support/registry/enclave.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionEnclave = 2

// The enclave component.
const SupportLogComponentEnclave SupportLogComponent = 32

const (
	// enclave.daemon_serving, info: no fields
	SupportLogCodeEnclaveDaemonServing SupportLogCode = 32000
	// enclave.daemon_failed, failed: no fields
	SupportLogCodeEnclaveDaemonFailed SupportLogCode = 32001
	// enclave.daemon_revoked, info: no fields
	SupportLogCodeEnclaveDaemonRevoked SupportLogCode = 32002
)

var supportLogRegistryPartEnclave = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeEnclaveDaemonServing: {component: SupportLogComponentEnclave, name: "daemon_serving", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeEnclaveDaemonFailed:  {component: SupportLogComponentEnclave, name: "daemon_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeEnclaveDaemonRevoked: {component: SupportLogComponentEnclave, name: "daemon_revoked", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
	},
}
