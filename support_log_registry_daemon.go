// Code generated from support/registry/daemon.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionDaemon = 1

// The daemon component.
const SupportLogComponentDaemon SupportLogComponent = 2

const (
	// daemon.started, info: release, auto_spawned
	SupportLogCodeDaemonStarted SupportLogCode = 7
	// daemon.stopped, info: stop_reason, uptime
	SupportLogCodeDaemonStopped SupportLogCode = 8
)

// The registry's enum stop_reason.
type SupportLogStopReason uint32

const (
	SupportLogStopReasonIdle   SupportLogStopReason = 1
	SupportLogStopReasonSignal SupportLogStopReason = 2
	SupportLogStopReasonClosed SupportLogStopReason = 3
	SupportLogStopReasonFailed SupportLogStopReason = 4
)

const (
	supportLogFieldNumberAutoSpawned SupportLogFieldNumber = 3
	supportLogFieldNumberStopReason  SupportLogFieldNumber = 5
)

// auto_spawned: true or false.
func SupportLogFieldAutoSpawned(value bool) SupportLogField {
	return supportLogBooleanField(supportLogFieldNumberAutoSpawned, value)
}

// stop_reason: one of stop_reason's values.
func SupportLogFieldStopReason(value SupportLogStopReason) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberStopReason, uint32(value))
}

var supportLogRegistryPartDaemon = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"stop_reason": {1: "idle", 2: "signal", 3: "closed", 4: "failed"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberAutoSpawned: {name: "auto_spawned", fieldType: supportLogFieldTypeBoolean},
		supportLogFieldNumberStopReason:  {name: "stop_reason", fieldType: supportLogFieldTypeEnum, enum: "stop_reason"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeDaemonStarted: {component: SupportLogComponentDaemon, name: "started", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRelease, supportLogFieldNumberAutoSpawned}},
		SupportLogCodeDaemonStopped: {component: SupportLogComponentDaemon, name: "stopped", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberStopReason, supportLogFieldNumberUptime}},
	},
}
