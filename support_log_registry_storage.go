// Code generated from support/registry/storage.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionStorage = 2

// The storage component.
const SupportLogComponentStorage SupportLogComponent = 34

const (
	// storage.full_recovery_scan, info: no fields
	SupportLogCodeStorageFullRecoveryScan SupportLogCode = 34000
	// storage.open_failed, failed: no fields
	SupportLogCodeStorageOpenFailed SupportLogCode = 34001
	// storage.directory_sync_failed, failed: no fields
	SupportLogCodeStorageDirectorySyncFailed SupportLogCode = 34002
)

var supportLogRegistryPartStorage = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeStorageFullRecoveryScan:    {component: SupportLogComponentStorage, name: "full_recovery_scan", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeStorageOpenFailed:          {component: SupportLogComponentStorage, name: "open_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeStorageDirectorySyncFailed: {component: SupportLogComponentStorage, name: "directory_sync_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
	},
}
