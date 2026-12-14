// Code generated from support/registry/programs.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionPrograms = 2

// The programs component.
const SupportLogComponentPrograms SupportLogComponent = 31

const (
	// programs.prompt_recorded, info: run
	SupportLogCodeProgramsPromptRecorded SupportLogCode = 31100
	// programs.prompt_unrecorded, degraded: run
	SupportLogCodeProgramsPromptUnrecorded SupportLogCode = 31101
)

var supportLogRegistryPartPrograms = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeProgramsPromptRecorded:   {component: SupportLogComponentPrograms, name: "prompt_recorded", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberRun}},
		SupportLogCodeProgramsPromptUnrecorded: {component: SupportLogComponentPrograms, name: "prompt_unrecorded", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRun}},
	},
}
