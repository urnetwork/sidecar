// Code generated from support/registry/evs.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionEvs = 2

// The evs component.
const SupportLogComponentEvs SupportLogComponent = 5

const (
	// evs.sync_started, info: count
	SupportLogCodeEvsSyncStarted SupportLogCode = 5000
	// evs.caught_up, info: count
	SupportLogCodeEvsCaughtUp SupportLogCode = 5001
	// evs.behind, degraded: count
	SupportLogCodeEvsBehind SupportLogCode = 5002
	// evs.sync_refused, failed: evs_refusal
	SupportLogCodeEvsSyncRefused SupportLogCode = 5003
	// evs.conflict_retried, degraded: count
	SupportLogCodeEvsConflictRetried SupportLogCode = 5004
)

// The registry's enum evs_refusal.
type SupportLogEvsRefusal uint32

const (
	SupportLogEvsRefusalCanceled    SupportLogEvsRefusal = 5010
	SupportLogEvsRefusalAccess      SupportLogEvsRefusal = 5011
	SupportLogEvsRefusalIntegrity   SupportLogEvsRefusal = 5012
	SupportLogEvsRefusalUnavailable SupportLogEvsRefusal = 5013
)

const (
	supportLogFieldNumberEvsRefusal SupportLogFieldNumber = 5009
)

// evs_refusal: one of evs_refusal's values.
func SupportLogFieldEvsRefusal(value SupportLogEvsRefusal) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberEvsRefusal, uint32(value))
}

var supportLogRegistryPartEvs = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"evs_refusal": {5010: "canceled", 5011: "access", 5012: "integrity", 5013: "unavailable"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberEvsRefusal: {name: "evs_refusal", fieldType: supportLogFieldTypeEnum, enum: "evs_refusal"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeEvsSyncStarted:     {component: SupportLogComponentEvs, name: "sync_started", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeEvsCaughtUp:        {component: SupportLogComponentEvs, name: "caught_up", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeEvsBehind:          {component: SupportLogComponentEvs, name: "behind", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeEvsSyncRefused:     {component: SupportLogComponentEvs, name: "sync_refused", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{supportLogFieldNumberEvsRefusal}},
		SupportLogCodeEvsConflictRetried: {component: SupportLogComponentEvs, name: "conflict_retried", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
	},
}
