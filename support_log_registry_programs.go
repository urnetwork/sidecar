// Code generated from support/registry/programs.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionPrograms = 6

// The programs component.
const SupportLogComponentPrograms SupportLogComponent = 31

const (
	// programs.standing_pending, info: request
	SupportLogCodeProgramsStandingPending SupportLogCode = 31000
	// programs.standing_schedule_written, info: request, entry
	SupportLogCodeProgramsStandingScheduleWritten SupportLogCode = 31001
	// programs.standing_schedule_found, info: request, entry
	SupportLogCodeProgramsStandingScheduleFound SupportLogCode = 31002
	// programs.standing_effect_held, degraded: request
	SupportLogCodeProgramsStandingEffectHeld SupportLogCode = 31003
	// programs.standing_start_changed, degraded: request
	SupportLogCodeProgramsStandingStartChanged SupportLogCode = 31004
	// programs.standing_start_unproved, degraded: request
	SupportLogCodeProgramsStandingStartUnproved SupportLogCode = 31005
	// programs.standing_start_not_covered, degraded: request
	SupportLogCodeProgramsStandingStartNotCovered SupportLogCode = 31006
	// programs.standing_lookup_uncertain, degraded: request
	SupportLogCodeProgramsStandingLookupUncertain SupportLogCode = 31007
	// programs.standing_read_failed, degraded: request
	SupportLogCodeProgramsStandingReadFailed SupportLogCode = 31008
	// programs.prompt_recorded, info: run
	SupportLogCodeProgramsPromptRecorded SupportLogCode = 31100
	// programs.prompt_unrecorded, degraded: run
	SupportLogCodeProgramsPromptUnrecorded SupportLogCode = 31101
	// programs.favorite_written, info: entry
	SupportLogCodeProgramsFavoriteWritten SupportLogCode = 31200
	// programs.stopped, info: count
	SupportLogCodeProgramsStopped SupportLogCode = 31201
	// programs.list_partial, degraded: count
	SupportLogCodeProgramsListPartial SupportLogCode = 31202
	// programs.run_started, info: run
	SupportLogCodeProgramsRunStarted SupportLogCode = 31300
	// programs.run_refused, info: no fields
	SupportLogCodeProgramsRunRefused SupportLogCode = 31301
)

var supportLogRegistryPartPrograms = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeProgramsStandingPending:         {component: SupportLogComponentPrograms, name: "standing_pending", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest}},
		SupportLogCodeProgramsStandingScheduleWritten: {component: SupportLogComponentPrograms, name: "standing_schedule_written", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest, supportLogFieldNumberEntry}},
		SupportLogCodeProgramsStandingScheduleFound:   {component: SupportLogComponentPrograms, name: "standing_schedule_found", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest, supportLogFieldNumberEntry}},
		SupportLogCodeProgramsStandingEffectHeld:      {component: SupportLogComponentPrograms, name: "standing_effect_held", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest}},
		SupportLogCodeProgramsStandingStartChanged:    {component: SupportLogComponentPrograms, name: "standing_start_changed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest}},
		SupportLogCodeProgramsStandingStartUnproved:   {component: SupportLogComponentPrograms, name: "standing_start_unproved", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest}},
		SupportLogCodeProgramsStandingStartNotCovered: {component: SupportLogComponentPrograms, name: "standing_start_not_covered", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest}},
		SupportLogCodeProgramsStandingLookupUncertain: {component: SupportLogComponentPrograms, name: "standing_lookup_uncertain", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest}},
		SupportLogCodeProgramsStandingReadFailed:      {component: SupportLogComponentPrograms, name: "standing_read_failed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRequest}},
		SupportLogCodeProgramsPromptRecorded:          {component: SupportLogComponentPrograms, name: "prompt_recorded", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRun}},
		SupportLogCodeProgramsPromptUnrecorded:        {component: SupportLogComponentPrograms, name: "prompt_unrecorded", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRun}},
		SupportLogCodeProgramsFavoriteWritten:         {component: SupportLogComponentPrograms, name: "favorite_written", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberEntry}},
		SupportLogCodeProgramsStopped:                 {component: SupportLogComponentPrograms, name: "stopped", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeProgramsListPartial:             {component: SupportLogComponentPrograms, name: "list_partial", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeProgramsRunStarted:              {component: SupportLogComponentPrograms, name: "run_started", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRun}},
		SupportLogCodeProgramsRunRefused:              {component: SupportLogComponentPrograms, name: "run_refused", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
	},
}
