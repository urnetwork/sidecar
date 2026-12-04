// Code generated from support/registry/app.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionApp = 1

// The app component.
const SupportLogComponentApp SupportLogComponent = 3

const (
	// app.started, info: release
	SupportLogCodeAppStarted SupportLogCode = 9
	// app.stopped, info: uptime
	SupportLogCodeAppStopped SupportLogCode = 10
)

var supportLogRegistryPartApp = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeAppStarted: {component: SupportLogComponentApp, name: "started", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRelease}},
		SupportLogCodeAppStopped: {component: SupportLogComponentApp, name: "stopped", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberUptime}},
	},
}
