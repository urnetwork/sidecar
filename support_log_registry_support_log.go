// Code generated from support/registry/support_log.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionSupportLog = 1

// The support_log component.
const SupportLogComponentSupportLog SupportLogComponent = 1

const (
	// support_log.opened, info: segments, ring_bytes
	SupportLogCodeSupportLogOpened SupportLogCode = 1
	// support_log.events_dropped, degraded: count
	SupportLogCodeSupportLogEventsDropped SupportLogCode = 2
	// support_log.segment_pruned, info: prune_reason, segments
	SupportLogCodeSupportLogSegmentPruned SupportLogCode = 3
	// support_log.segment_unreadable, degraded: unreadable_reason
	SupportLogCodeSupportLogSegmentUnreadable SupportLogCode = 4
	// support_log.field_refused, degraded: count
	SupportLogCodeSupportLogFieldRefused SupportLogCode = 5
	// support_log.write_failed, failed: count
	SupportLogCodeSupportLogWriteFailed SupportLogCode = 6
)

// The registry's enum prune_reason.
type SupportLogPruneReason uint32

const (
	SupportLogPruneReasonAge  SupportLogPruneReason = 1
	SupportLogPruneReasonSize SupportLogPruneReason = 2
)

// The registry's enum unreadable_reason.
type SupportLogUnreadableReason uint32

const (
	SupportLogUnreadableReasonTruncated SupportLogUnreadableReason = 1
	SupportLogUnreadableReasonChecksum  SupportLogUnreadableReason = 2
	SupportLogUnreadableReasonMalformed SupportLogUnreadableReason = 3
	SupportLogUnreadableReasonUnopened  SupportLogUnreadableReason = 4
)

const (
	supportLogFieldNumberSegments         SupportLogFieldNumber = 6
	supportLogFieldNumberRingBytes        SupportLogFieldNumber = 7
	supportLogFieldNumberPruneReason      SupportLogFieldNumber = 8
	supportLogFieldNumberUnreadableReason SupportLogFieldNumber = 9
)

// segments: a count, kept as its bucket.
func SupportLogFieldSegments(count int64) SupportLogField {
	return supportLogCountField(supportLogFieldNumberSegments, count)
}

// ring_bytes: a size in bytes, kept as its class.
func SupportLogFieldRingBytes(byteCount int64) SupportLogField {
	return supportLogSizeField(supportLogFieldNumberRingBytes, byteCount)
}

// prune_reason: one of prune_reason's values.
func SupportLogFieldPruneReason(value SupportLogPruneReason) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberPruneReason, uint32(value))
}

// unreadable_reason: one of unreadable_reason's values.
func SupportLogFieldUnreadableReason(value SupportLogUnreadableReason) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberUnreadableReason, uint32(value))
}

var supportLogRegistryPartSupportLog = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"prune_reason":      {1: "age", 2: "size"},
		"unreadable_reason": {1: "truncated", 2: "checksum", 3: "malformed", 4: "unopened"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberSegments:         {name: "segments", fieldType: supportLogFieldTypeCount},
		supportLogFieldNumberRingBytes:        {name: "ring_bytes", fieldType: supportLogFieldTypeSize},
		supportLogFieldNumberPruneReason:      {name: "prune_reason", fieldType: supportLogFieldTypeEnum, enum: "prune_reason"},
		supportLogFieldNumberUnreadableReason: {name: "unreadable_reason", fieldType: supportLogFieldTypeEnum, enum: "unreadable_reason"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeSupportLogOpened:            {component: SupportLogComponentSupportLog, name: "opened", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberSegments, supportLogFieldNumberRingBytes}},
		SupportLogCodeSupportLogEventsDropped:     {component: SupportLogComponentSupportLog, name: "events_dropped", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeSupportLogSegmentPruned:     {component: SupportLogComponentSupportLog, name: "segment_pruned", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberPruneReason, supportLogFieldNumberSegments}},
		SupportLogCodeSupportLogSegmentUnreadable: {component: SupportLogComponentSupportLog, name: "segment_unreadable", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberUnreadableReason}},
		SupportLogCodeSupportLogFieldRefused:      {component: SupportLogComponentSupportLog, name: "field_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeSupportLogWriteFailed:       {component: SupportLogComponentSupportLog, name: "write_failed", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
	},
}
