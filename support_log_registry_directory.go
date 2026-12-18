// Code generated from support/registry/directory.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionDirectory = 2

// The directory component.
const SupportLogComponentDirectory SupportLogComponent = 9

const (
	// directory.refreshed, info: count
	SupportLogCodeDirectoryRefreshed SupportLogCode = 9000
	// directory.refresh_refused, degraded: directory_refusal
	SupportLogCodeDirectoryRefreshRefused SupportLogCode = 9001
)

// The registry's enum directory_refusal.
type SupportLogDirectoryRefusal uint32

const (
	SupportLogDirectoryRefusalAbsent      SupportLogDirectoryRefusal = 9010
	SupportLogDirectoryRefusalAccess      SupportLogDirectoryRefusal = 9011
	SupportLogDirectoryRefusalCanceled    SupportLogDirectoryRefusal = 9012
	SupportLogDirectoryRefusalUnavailable SupportLogDirectoryRefusal = 9013
)

const (
	supportLogFieldNumberDirectoryRefusal SupportLogFieldNumber = 9009
)

// directory_refusal: one of directory_refusal's values.
func SupportLogFieldDirectoryRefusal(value SupportLogDirectoryRefusal) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberDirectoryRefusal, uint32(value))
}

var supportLogRegistryPartDirectory = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"directory_refusal": {9010: "absent", 9011: "access", 9012: "canceled", 9013: "unavailable"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberDirectoryRefusal: {name: "directory_refusal", fieldType: supportLogFieldTypeEnum, enum: "directory_refusal"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeDirectoryRefreshed:      {component: SupportLogComponentDirectory, name: "refreshed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeDirectoryRefreshRefused: {component: SupportLogComponentDirectory, name: "refresh_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberDirectoryRefusal}},
	},
}
