// Code generated from support/registry/app.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionApp = 2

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
)

var supportLogRegistryPartApp = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeAppStarted:                 {component: SupportLogComponentApp, name: "started", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRelease}},
		SupportLogCodeAppStopped:                 {component: SupportLogComponentApp, name: "stopped", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberUptime}},
		SupportLogCodeAppPageApprovalDecided:     {component: SupportLogComponentApp, name: "page_approval_decided", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppPageApprovalPostPending: {component: SupportLogComponentApp, name: "page_approval_post_pending", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppPageApprovalRefused:     {component: SupportLogComponentApp, name: "page_approval_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAppPageApprovalFailed:      {component: SupportLogComponentApp, name: "page_approval_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
	},
}
