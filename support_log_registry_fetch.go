// Code generated from support/registry/fetch.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionFetch = 2

// The fetch component.
const SupportLogComponentFetch SupportLogComponent = 27

const (
	// fetch.completed, info: no fields
	SupportLogCodeFetchCompleted SupportLogCode = 27000
	// fetch.refused, degraded: no fields
	SupportLogCodeFetchRefused SupportLogCode = 27001
	// fetch.timeout, degraded: no fields
	SupportLogCodeFetchTimeout SupportLogCode = 27002
	// fetch.rate_limited, degraded: no fields
	SupportLogCodeFetchRateLimited SupportLogCode = 27003
	// fetch.content_refused, degraded: no fields
	SupportLogCodeFetchContentRefused SupportLogCode = 27004
	// fetch.unavailable, degraded: no fields
	SupportLogCodeFetchUnavailable SupportLogCode = 27005
	// fetch.failed, degraded: no fields
	SupportLogCodeFetchFailed SupportLogCode = 27006
)

var supportLogRegistryPartFetch = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeFetchCompleted:      {component: SupportLogComponentFetch, name: "completed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeFetchRefused:        {component: SupportLogComponentFetch, name: "refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeFetchTimeout:        {component: SupportLogComponentFetch, name: "timeout", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeFetchRateLimited:    {component: SupportLogComponentFetch, name: "rate_limited", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeFetchContentRefused: {component: SupportLogComponentFetch, name: "content_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeFetchUnavailable:    {component: SupportLogComponentFetch, name: "unavailable", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeFetchFailed:         {component: SupportLogComponentFetch, name: "failed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
