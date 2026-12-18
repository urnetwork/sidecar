// Code generated from support/registry/app.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionApp = 3

// The app component.
const SupportLogComponentApp SupportLogComponent = 3

const (
	// app.started, info: release
	SupportLogCodeAppStarted SupportLogCode = 9
	// app.stopped, info: uptime
	SupportLogCodeAppStopped SupportLogCode = 10
	// app.page_approval_decided, info: no fields
	SupportLogCodeAppPageApprovalDecided SupportLogCode = 3000
	// app.page_approval_post_pending, degraded: no fields
	SupportLogCodeAppPageApprovalPostPending SupportLogCode = 3001
	// app.page_approval_refused, degraded: no fields
	SupportLogCodeAppPageApprovalRefused SupportLogCode = 3002
	// app.page_approval_failed, failed: no fields
	SupportLogCodeAppPageApprovalFailed SupportLogCode = 3003
	// app.opened, info: no fields
	SupportLogCodeAppOpened SupportLogCode = 3004
	// app.locked, degraded: no fields
	SupportLogCodeAppLocked SupportLogCode = 3005
	// app.failed, failed: app_failure
	SupportLogCodeAppFailed SupportLogCode = 3006
	// app.key_unlocked, info: no fields
	SupportLogCodeAppKeyUnlocked SupportLogCode = 3007
	// app.key_refused, degraded: app_failure
	SupportLogCodeAppKeyRefused SupportLogCode = 3008
	// app.wake_taken, info: count
	SupportLogCodeAppWakeTaken SupportLogCode = 3009
	// app.wake_dropped, degraded: count
	SupportLogCodeAppWakeDropped SupportLogCode = 3010
	// app.daemon_reached, info: no fields
	SupportLogCodeAppDaemonReached SupportLogCode = 3011
	// app.daemon_unreachable, degraded: no fields
	SupportLogCodeAppDaemonUnreachable SupportLogCode = 3012
)

// The registry's enum app_failure.
type SupportLogAppFailure uint32

const (
	SupportLogAppFailureLocked   SupportLogAppFailure = 3024
	SupportLogAppFailureKeyStore SupportLogAppFailure = 3025
	SupportLogAppFailureKeyLost  SupportLogAppFailure = 3026
	SupportLogAppFailureInstance SupportLogAppFailure = 3027
	SupportLogAppFailureStartup  SupportLogAppFailure = 3028
)

const (
	supportLogFieldNumberAppFailure SupportLogFieldNumber = 3019
)

// app_failure: one of app_failure's values.
func SupportLogFieldAppFailure(value SupportLogAppFailure) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberAppFailure, uint32(value))
}

var supportLogRegistryPartApp = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"app_failure": {3024: "locked", 3025: "key_store", 3026: "key_lost", 3027: "instance", 3028: "startup"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberAppFailure: {name: "app_failure", fieldType: supportLogFieldTypeEnum, enum: "app_failure"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeAppStarted:                 {component: SupportLogComponentApp, name: "started", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRelease}},
		SupportLogCodeAppStopped:                 {component: SupportLogComponentApp, name: "stopped", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberUptime}},
		SupportLogCodeAppPageApprovalDecided:     {component: SupportLogComponentApp, name: "page_approval_decided", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppPageApprovalPostPending: {component: SupportLogComponentApp, name: "page_approval_post_pending", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppPageApprovalRefused:     {component: SupportLogComponentApp, name: "page_approval_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppPageApprovalFailed:      {component: SupportLogComponentApp, name: "page_approval_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppOpened:                  {component: SupportLogComponentApp, name: "opened", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppLocked:                  {component: SupportLogComponentApp, name: "locked", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppFailed:                  {component: SupportLogComponentApp, name: "failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{supportLogFieldNumberAppFailure}},
		SupportLogCodeAppKeyUnlocked:             {component: SupportLogComponentApp, name: "key_unlocked", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppKeyRefused:              {component: SupportLogComponentApp, name: "key_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberAppFailure}},
		SupportLogCodeAppWakeTaken:               {component: SupportLogComponentApp, name: "wake_taken", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeAppWakeDropped:             {component: SupportLogComponentApp, name: "wake_dropped", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeAppDaemonReached:           {component: SupportLogComponentApp, name: "daemon_reached", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppDaemonUnreachable:       {component: SupportLogComponentApp, name: "daemon_unreachable", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
