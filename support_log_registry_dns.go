// Code generated from support/registry/dns.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionDns = 2

// The dns component.
const SupportLogComponentDns SupportLogComponent = 14

const (
	// dns.records_confirmed, info: no fields
	SupportLogCodeDnsRecordsConfirmed SupportLogCode = 14000
	// dns.records_refused, degraded: dns_write_reason
	SupportLogCodeDnsRecordsRefused SupportLogCode = 14001
	// dns.records_unconfirmed, degraded: dns_write_reason
	SupportLogCodeDnsRecordsUnconfirmed SupportLogCode = 14002
)

// The registry's enum dns_write_reason.
type SupportLogDnsWriteReason uint32

const (
	SupportLogDnsWriteReasonAuthorization SupportLogDnsWriteReason = 14010
	SupportLogDnsWriteReasonConflict      SupportLogDnsWriteReason = 14011
	SupportLogDnsWriteReasonQuota         SupportLogDnsWriteReason = 14012
	SupportLogDnsWriteReasonRequest       SupportLogDnsWriteReason = 14013
	SupportLogDnsWriteReasonCanceled      SupportLogDnsWriteReason = 14014
	SupportLogDnsWriteReasonInvalidReply  SupportLogDnsWriteReason = 14015
	SupportLogDnsWriteReasonUnavailable   SupportLogDnsWriteReason = 14016
)

const (
	supportLogFieldNumberDnsWriteReason SupportLogFieldNumber = 14003
)

// dns_write_reason: one of dns_write_reason's values.
func SupportLogFieldDnsWriteReason(value SupportLogDnsWriteReason) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberDnsWriteReason, uint32(value))
}

var supportLogRegistryPartDns = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"dns_write_reason": {14010: "authorization", 14011: "conflict", 14012: "quota", 14013: "request", 14014: "canceled", 14015: "invalid_reply", 14016: "unavailable"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberDnsWriteReason: {name: "dns_write_reason", fieldType: supportLogFieldTypeEnum, enum: "dns_write_reason"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeDnsRecordsConfirmed:   {component: SupportLogComponentDns, name: "records_confirmed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeDnsRecordsRefused:     {component: SupportLogComponentDns, name: "records_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberDnsWriteReason}},
		SupportLogCodeDnsRecordsUnconfirmed: {component: SupportLogComponentDns, name: "records_unconfirmed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberDnsWriteReason}},
	},
}
