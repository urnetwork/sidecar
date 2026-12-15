// Code generated from support/registry/enclave.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionEnclave = 3

// The enclave component.
const SupportLogComponentEnclave SupportLogComponent = 32

const (
	// enclave.evidence_verified, info: no fields
	SupportLogCodeEnclaveEvidenceVerified SupportLogCode = 32200
	// enclave.evidence_refused, failed: enclave_verify_check
	SupportLogCodeEnclaveEvidenceRefused SupportLogCode = 32201
	// enclave.evidence_unattested, info: no fields
	SupportLogCodeEnclaveEvidenceUnattested SupportLogCode = 32202
	// enclave.daemon_serving, info: no fields
	SupportLogCodeEnclaveDaemonServing SupportLogCode = 32203
	// enclave.daemon_failed, failed: no fields
	SupportLogCodeEnclaveDaemonFailed SupportLogCode = 32204
	// enclave.daemon_revoked, info: no fields
	SupportLogCodeEnclaveDaemonRevoked SupportLogCode = 32205
)

// The registry's enum enclave_verify_check.
type SupportLogEnclaveVerifyCheck uint32

const (
	SupportLogEnclaveVerifyCheckApproval  SupportLogEnclaveVerifyCheck = 32001
	SupportLogEnclaveVerifyCheckBootstrap SupportLogEnclaveVerifyCheck = 32002
	SupportLogEnclaveVerifyCheckNonce     SupportLogEnclaveVerifyCheck = 32003
	SupportLogEnclaveVerifyCheckAnswer    SupportLogEnclaveVerifyCheck = 32004
	SupportLogEnclaveVerifyCheckForm      SupportLogEnclaveVerifyCheck = 32005
	SupportLogEnclaveVerifyCheckProvider  SupportLogEnclaveVerifyCheck = 32006
	SupportLogEnclaveVerifyCheckImage     SupportLogEnclaveVerifyCheck = 32007
	SupportLogEnclaveVerifyCheckAttest    SupportLogEnclaveVerifyCheck = 32008
)

const (
	supportLogFieldNumberEnclaveVerifyCheck SupportLogFieldNumber = 32100
)

// enclave_verify_check: one of enclave_verify_check's values.
func SupportLogFieldEnclaveVerifyCheck(value SupportLogEnclaveVerifyCheck) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberEnclaveVerifyCheck, uint32(value))
}

var supportLogRegistryPartEnclave = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"enclave_verify_check": {32001: "approval", 32002: "bootstrap", 32003: "nonce", 32004: "answer", 32005: "form", 32006: "provider", 32007: "image", 32008: "attest"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberEnclaveVerifyCheck: {name: "enclave_verify_check", fieldType: supportLogFieldTypeEnum, enum: "enclave_verify_check"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeEnclaveEvidenceVerified:   {component: SupportLogComponentEnclave, name: "evidence_verified", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeEnclaveEvidenceRefused:    {component: SupportLogComponentEnclave, name: "evidence_refused", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{supportLogFieldNumberEnclaveVerifyCheck}},
		SupportLogCodeEnclaveEvidenceUnattested: {component: SupportLogComponentEnclave, name: "evidence_unattested", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeEnclaveDaemonServing:      {component: SupportLogComponentEnclave, name: "daemon_serving", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeEnclaveDaemonFailed:       {component: SupportLogComponentEnclave, name: "daemon_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeEnclaveDaemonRevoked:      {component: SupportLogComponentEnclave, name: "daemon_revoked", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
	},
}
