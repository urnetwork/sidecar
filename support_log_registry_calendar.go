// Code generated from support/registry/calendar.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionCalendar = 2

// The calendar component.
const SupportLogComponentCalendar SupportLogComponent = 18

const (
	// calendar.enclave_access_refused, degraded: no fields
	SupportLogCodeCalendarEnclaveAccessRefused SupportLogCode = 18000
)

var supportLogRegistryPartCalendar = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeCalendarEnclaveAccessRefused: {component: SupportLogComponentCalendar, name: "enclave_access_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
