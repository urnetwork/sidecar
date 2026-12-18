// Code generated from support/registry/record.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionRecord = 2

// The record component.
const SupportLogComponentRecord SupportLogComponent = 8

const (
	// record.journal_appended, info: count
	SupportLogCodeRecordJournalAppended SupportLogCode = 8000
	// record.coverage_gap, degraded: record_gap
	SupportLogCodeRecordCoverageGap SupportLogCode = 8001
)

// The registry's enum record_gap.
type SupportLogRecordGap uint32

const (
	SupportLogRecordGapNoVault   SupportLogRecordGap = 8010
	SupportLogRecordGapSpoolDrop SupportLogRecordGap = 8011
	SupportLogRecordGapOther     SupportLogRecordGap = 8012
)

const (
	supportLogFieldNumberRecordGap SupportLogFieldNumber = 8009
)

// record_gap: one of record_gap's values.
func SupportLogFieldRecordGap(value SupportLogRecordGap) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberRecordGap, uint32(value))
}

var supportLogRegistryPartRecord = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"record_gap": {8010: "no_vault", 8011: "spool_drop", 8012: "other"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberRecordGap: {name: "record_gap", fieldType: supportLogFieldTypeEnum, enum: "record_gap"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeRecordJournalAppended: {component: SupportLogComponentRecord, name: "journal_appended", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeRecordCoverageGap:     {component: SupportLogComponentRecord, name: "coverage_gap", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRecordGap}},
	},
}
