// Code generated from support/registry/calendar.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionCalendar = 3

// The calendar component.
const SupportLogComponentCalendar SupportLogComponent = 18

const (
	// calendar.write_done, info: no fields
	SupportLogCodeCalendarWriteDone SupportLogCode = 18000
	// calendar.write_not_done, failed: no fields
	SupportLogCodeCalendarWriteNotDone SupportLogCode = 18001
	// calendar.write_conflict, degraded: no fields
	SupportLogCodeCalendarWriteConflict SupportLogCode = 18002
	// calendar.write_uncertain, degraded: no fields
	SupportLogCodeCalendarWriteUncertain SupportLogCode = 18003
	// calendar.enclave_access_refused, degraded: no fields
	SupportLogCodeCalendarEnclaveAccessRefused SupportLogCode = 18004
)

var supportLogRegistryPartCalendar = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeCalendarWriteDone:            {component: SupportLogComponentCalendar, name: "write_done", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeCalendarWriteNotDone:         {component: SupportLogComponentCalendar, name: "write_not_done", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeCalendarWriteConflict:        {component: SupportLogComponentCalendar, name: "write_conflict", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeCalendarWriteUncertain:       {component: SupportLogComponentCalendar, name: "write_uncertain", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeCalendarEnclaveAccessRefused: {component: SupportLogComponentCalendar, name: "enclave_access_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
