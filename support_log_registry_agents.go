// Code generated from support/registry/agents.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionAgents = 2

// The agents component.
const SupportLogComponentAgents SupportLogComponent = 30

const (
	// agents.team_inbox_ready, info: no fields
	SupportLogCodeAgentsTeamInboxReady SupportLogCode = 30000
	// agents.team_inbox_provision_failed, failed: no fields
	SupportLogCodeAgentsTeamInboxProvisionFailed SupportLogCode = 30001
	// agents.team_inbox_path_ignored, degraded: no fields
	SupportLogCodeAgentsTeamInboxPathIgnored SupportLogCode = 30002
	// agents.team_search_failed, failed: no fields
	SupportLogCodeAgentsTeamSearchFailed SupportLogCode = 30003
)

var supportLogRegistryPartAgents = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeAgentsTeamInboxReady:           {component: SupportLogComponentAgents, name: "team_inbox_ready", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAgentsTeamInboxProvisionFailed: {component: SupportLogComponentAgents, name: "team_inbox_provision_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAgentsTeamInboxPathIgnored:     {component: SupportLogComponentAgents, name: "team_inbox_path_ignored", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeAgentsTeamSearchFailed:         {component: SupportLogComponentAgents, name: "team_search_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{}},
	},
}
