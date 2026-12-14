// Code generated from support/registry/support.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

import "time"

const supportLogRegistryVersionSupport = 1

// The support component.
const SupportLogComponentSupport SupportLogComponent = 4

const (
	// support.message_refused, degraded: refusal, tier, agent, run
	SupportLogCodeSupportMessageRefused SupportLogCode = 11
	// support.message_queued, info: outcome, tier, body_bytes, with_bundle, files, tainted, decider, agent, run, request
	SupportLogCodeSupportMessageQueued SupportLogCode = 12
	// support.message_posted, info: post_result, attempts, waited, entry
	SupportLogCodeSupportMessagePosted SupportLogCode = 13
	// support.post_failed, degraded: post_result, attempts
	SupportLogCodeSupportPostFailed SupportLogCode = 14
	// support.message_given_up, failed: attempts, waited, entry
	SupportLogCodeSupportMessageGivenUp SupportLogCode = 15
	// support.stream_changed, info: stream_state, post_result
	SupportLogCodeSupportStreamChanged SupportLogCode = 16
	// support.event_received, info: entry
	SupportLogCodeSupportEventReceived SupportLogCode = 17
	// support.token_failed, degraded: post_result
	SupportLogCodeSupportTokenFailed SupportLogCode = 18
)

// The registry's enum decider.
type SupportLogDecider uint32

const (
	SupportLogDeciderNone       SupportLogDecider = 1
	SupportLogDeciderClassifier SupportLogDecider = 2
	SupportLogDeciderPerson     SupportLogDecider = 3
)

// The registry's enum outcome.
type SupportLogOutcome uint32

const (
	SupportLogOutcomeSent            SupportLogOutcome = 1
	SupportLogOutcomeQueued          SupportLogOutcome = 2
	SupportLogOutcomeApprovalPending SupportLogOutcome = 3
	SupportLogOutcomeDeclined        SupportLogOutcome = 4
	SupportLogOutcomeNotSent         SupportLogOutcome = 5
)

// The registry's enum post_result.
type SupportLogPostResult uint32

const (
	SupportLogPostResultAccepted     SupportLogPostResult = 1
	SupportLogPostResultReplayed     SupportLogPostResult = 2
	SupportLogPostResultClientError  SupportLogPostResult = 3
	SupportLogPostResultRateLimited  SupportLogPostResult = 4
	SupportLogPostResultServerError  SupportLogPostResult = 5
	SupportLogPostResultUnreachable  SupportLogPostResult = 6
	SupportLogPostResultTlsFailed    SupportLogPostResult = 7
	SupportLogPostResultTimeout      SupportLogPostResult = 8
	SupportLogPostResultUnauthorized SupportLogPostResult = 9
)

// The registry's enum refusal.
type SupportLogRefusal uint32

const (
	SupportLogRefusalDisclosureRequired SupportLogRefusal = 1
	SupportLogRefusalSecretInMessage    SupportLogRefusal = 2
	SupportLogRefusalHiddenText         SupportLogRefusal = 3
	SupportLogRefusalSupportOff         SupportLogRefusal = 4
	SupportLogRefusalRateLimited        SupportLogRefusal = 5
	SupportLogRefusalSupportQueueFull   SupportLogRefusal = 6
	SupportLogRefusalSupportPaused      SupportLogRefusal = 7
	SupportLogRefusalTooLong            SupportLogRefusal = 8
	SupportLogRefusalNotText            SupportLogRefusal = 9
	SupportLogRefusalFileRefused        SupportLogRefusal = 10
	SupportLogRefusalNotFound           SupportLogRefusal = 11
	SupportLogRefusalNoHost             SupportLogRefusal = 12
	SupportLogRefusalGrantRequired      SupportLogRefusal = 13
)

// The registry's enum stream_state.
type SupportLogStreamState uint32

const (
	SupportLogStreamStateOpened SupportLogStreamState = 1
	SupportLogStreamStateClosed SupportLogStreamState = 2
	SupportLogStreamStateFailed SupportLogStreamState = 3
)

// The registry's enum tier.
type SupportLogTier uint32

const (
	SupportLogTierHuman    SupportLogTier = 1
	SupportLogTierReleased SupportLogTier = 2
	SupportLogTierAgent    SupportLogTier = 3
	SupportLogTierAuto     SupportLogTier = 4
)

const (
	supportLogFieldNumberTier        SupportLogFieldNumber = 14
	supportLogFieldNumberOutcome     SupportLogFieldNumber = 15
	supportLogFieldNumberRefusal     SupportLogFieldNumber = 16
	supportLogFieldNumberAttempts    SupportLogFieldNumber = 17
	supportLogFieldNumberWaited      SupportLogFieldNumber = 18
	supportLogFieldNumberBodyBytes   SupportLogFieldNumber = 19
	supportLogFieldNumberWithBundle  SupportLogFieldNumber = 20
	supportLogFieldNumberFiles       SupportLogFieldNumber = 21
	supportLogFieldNumberTainted     SupportLogFieldNumber = 22
	supportLogFieldNumberDecider     SupportLogFieldNumber = 23
	supportLogFieldNumberPostResult  SupportLogFieldNumber = 24
	supportLogFieldNumberStreamState SupportLogFieldNumber = 25
)

// tier: one of tier's values.
func SupportLogFieldTier(value SupportLogTier) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberTier, uint32(value))
}

// outcome: one of outcome's values.
func SupportLogFieldOutcome(value SupportLogOutcome) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberOutcome, uint32(value))
}

// refusal: one of refusal's values.
func SupportLogFieldRefusal(value SupportLogRefusal) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberRefusal, uint32(value))
}

// attempts: a count, kept as its bucket.
func SupportLogFieldAttempts(count int64) SupportLogField {
	return supportLogCountField(supportLogFieldNumberAttempts, count)
}

// waited: a duration, kept as its bucket.
func SupportLogFieldWaited(duration time.Duration) SupportLogField {
	return supportLogDurationField(supportLogFieldNumberWaited, duration)
}

// body_bytes: a size in bytes, kept as its class.
func SupportLogFieldBodyBytes(byteCount int64) SupportLogField {
	return supportLogSizeField(supportLogFieldNumberBodyBytes, byteCount)
}

// with_bundle: true or false.
func SupportLogFieldWithBundle(value bool) SupportLogField {
	return supportLogBooleanField(supportLogFieldNumberWithBundle, value)
}

// files: a count, kept as its bucket.
func SupportLogFieldFiles(count int64) SupportLogField {
	return supportLogCountField(supportLogFieldNumberFiles, count)
}

// tainted: true or false.
func SupportLogFieldTainted(value bool) SupportLogField {
	return supportLogBooleanField(supportLogFieldNumberTainted, value)
}

// decider: one of decider's values.
func SupportLogFieldDecider(value SupportLogDecider) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberDecider, uint32(value))
}

// post_result: one of post_result's values.
func SupportLogFieldPostResult(value SupportLogPostResult) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberPostResult, uint32(value))
}

// stream_state: one of stream_state's values.
func SupportLogFieldStreamState(value SupportLogStreamState) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberStreamState, uint32(value))
}

var supportLogRegistryPartSupport = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"decider":      {1: "none", 2: "classifier", 3: "person"},
		"outcome":      {1: "sent", 2: "queued", 3: "approval_pending", 4: "declined", 5: "not_sent"},
		"post_result":  {1: "accepted", 2: "replayed", 3: "client_error", 4: "rate_limited", 5: "server_error", 6: "unreachable", 7: "tls_failed", 8: "timeout", 9: "unauthorized"},
		"refusal":      {1: "disclosure_required", 2: "secret_in_message", 3: "hidden_text", 4: "support_off", 5: "rate_limited", 6: "support_queue_full", 7: "support_paused", 8: "too_long", 9: "not_text", 10: "file_refused", 11: "not_found", 12: "no_host", 13: "grant_required"},
		"stream_state": {1: "opened", 2: "closed", 3: "failed"},
		"tier":         {1: "human", 2: "released", 3: "agent", 4: "auto"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberTier:        {name: "tier", fieldType: supportLogFieldTypeEnum, enum: "tier"},
		supportLogFieldNumberOutcome:     {name: "outcome", fieldType: supportLogFieldTypeEnum, enum: "outcome"},
		supportLogFieldNumberRefusal:     {name: "refusal", fieldType: supportLogFieldTypeEnum, enum: "refusal"},
		supportLogFieldNumberAttempts:    {name: "attempts", fieldType: supportLogFieldTypeCount},
		supportLogFieldNumberWaited:      {name: "waited", fieldType: supportLogFieldTypeDuration},
		supportLogFieldNumberBodyBytes:   {name: "body_bytes", fieldType: supportLogFieldTypeSize},
		supportLogFieldNumberWithBundle:  {name: "with_bundle", fieldType: supportLogFieldTypeBoolean},
		supportLogFieldNumberFiles:       {name: "files", fieldType: supportLogFieldTypeCount},
		supportLogFieldNumberTainted:     {name: "tainted", fieldType: supportLogFieldTypeBoolean},
		supportLogFieldNumberDecider:     {name: "decider", fieldType: supportLogFieldTypeEnum, enum: "decider"},
		supportLogFieldNumberPostResult:  {name: "post_result", fieldType: supportLogFieldTypeEnum, enum: "post_result"},
		supportLogFieldNumberStreamState: {name: "stream_state", fieldType: supportLogFieldTypeEnum, enum: "stream_state"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeSupportMessageRefused: {component: SupportLogComponentSupport, name: "message_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberRefusal, supportLogFieldNumberTier, supportLogFieldNumberAgent, supportLogFieldNumberRun}},
		SupportLogCodeSupportMessageQueued:  {component: SupportLogComponentSupport, name: "message_queued", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberOutcome, supportLogFieldNumberTier, supportLogFieldNumberBodyBytes, supportLogFieldNumberWithBundle, supportLogFieldNumberFiles, supportLogFieldNumberTainted, supportLogFieldNumberDecider, supportLogFieldNumberAgent, supportLogFieldNumberRun, supportLogFieldNumberRequest}},
		SupportLogCodeSupportMessagePosted:  {component: SupportLogComponentSupport, name: "message_posted", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberPostResult, supportLogFieldNumberAttempts, supportLogFieldNumberWaited, supportLogFieldNumberEntry}},
		SupportLogCodeSupportPostFailed:     {component: SupportLogComponentSupport, name: "post_failed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberPostResult, supportLogFieldNumberAttempts}},
		SupportLogCodeSupportMessageGivenUp: {component: SupportLogComponentSupport, name: "message_given_up", severity: SupportLogSeverityFailed, fields: []SupportLogFieldNumber{supportLogFieldNumberAttempts, supportLogFieldNumberWaited, supportLogFieldNumberEntry}},
		SupportLogCodeSupportStreamChanged:  {component: SupportLogComponentSupport, name: "stream_changed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberStreamState, supportLogFieldNumberPostResult}},
		SupportLogCodeSupportEventReceived:  {component: SupportLogComponentSupport, name: "event_received", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberEntry}},
		SupportLogCodeSupportTokenFailed:    {component: SupportLogComponentSupport, name: "token_failed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberPostResult}},
	},
}
