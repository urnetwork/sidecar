// Code generated from support/registry/config.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionConfig = 4

// The config component.
const SupportLogComponentConfig SupportLogComponent = 7

const (
	// config.member_page_admission_confirmed, info: no fields
	SupportLogCodeConfigMemberPageAdmissionConfirmed SupportLogCode = 7000
	// config.member_page_admission_post_pending, degraded: no fields
	SupportLogCodeConfigMemberPageAdmissionPostPending SupportLogCode = 7001
	// config.member_page_admission_refused, degraded: no fields
	SupportLogCodeConfigMemberPageAdmissionRefused SupportLogCode = 7002
	// config.member_page_admission_failed, failed: no fields
	SupportLogCodeConfigMemberPageAdmissionFailed SupportLogCode = 7003
	// config.base_applied, info: count
	SupportLogCodeConfigBaseApplied SupportLogCode = 7004
	// config.withheld, degraded: count
	SupportLogCodeConfigWithheld SupportLogCode = 7005
	// config.feature_held, degraded: no fields
	SupportLogCodeConfigFeatureHeld SupportLogCode = 7006
	// config.fork_stopped, failed: no fields
	SupportLogCodeConfigForkStopped SupportLogCode = 7007
	// config.rolled_back, degraded: count
	SupportLogCodeConfigRolledBack SupportLogCode = 7008
)

var supportLogRegistryPartConfig = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeConfigMemberPageAdmissionConfirmed:   {component: SupportLogComponentConfig, name: "member_page_admission_confirmed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConfigMemberPageAdmissionPostPending: {component: SupportLogComponentConfig, name: "member_page_admission_post_pending", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConfigMemberPageAdmissionRefused:     {component: SupportLogComponentConfig, name: "member_page_admission_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConfigMemberPageAdmissionFailed:      {component: SupportLogComponentConfig, name: "member_page_admission_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConfigBaseApplied:                    {component: SupportLogComponentConfig, name: "base_applied", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeConfigWithheld:                       {component: SupportLogComponentConfig, name: "withheld", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeConfigFeatureHeld:                    {component: SupportLogComponentConfig, name: "feature_held", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConfigForkStopped:                    {component: SupportLogComponentConfig, name: "fork_stopped", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeConfigRolledBack:                     {component: SupportLogComponentConfig, name: "rolled_back", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
	},
}
