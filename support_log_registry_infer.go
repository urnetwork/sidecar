// Code generated from support/registry/infer.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionInfer = 3

// The infer component.
const SupportLogComponentInfer SupportLogComponent = 24

const (
	// infer.tee_refused, degraded: tee_refusal
	SupportLogCodeInferTeeRefused SupportLogCode = 24000
	// infer.tee_instance_busy, info: no fields
	SupportLogCodeInferTeeInstanceBusy SupportLogCode = 24001
	// infer.tee_capacity, degraded: count
	SupportLogCodeInferTeeCapacity SupportLogCode = 24002
	// infer.tee_usage_unsealed, degraded: no fields
	SupportLogCodeInferTeeUsageUnsealed SupportLogCode = 24003
	// infer.tee_charge_unchecked, degraded: tee_charge
	SupportLogCodeInferTeeChargeUnchecked SupportLogCode = 24004
	// infer.tee_instance_gone, info: no fields
	SupportLogCodeInferTeeInstanceGone SupportLogCode = 24005
	// infer.tee_seller_price, degraded: no fields
	SupportLogCodeInferTeeSellerPrice SupportLogCode = 24006
)

// The registry's enum tee_charge.
type SupportLogTeeCharge uint32

const (
	SupportLogTeeChargeNoCharge SupportLogTeeCharge = 24150
	SupportLogTeeChargeNoWatch  SupportLogTeeCharge = 24151
)

// The registry's enum tee_refusal.
type SupportLogTeeRefusal uint32

const (
	SupportLogTeeRefusalSelection           SupportLogTeeRefusal = 24100
	SupportLogTeeRefusalTicket              SupportLogTeeRefusal = 24101
	SupportLogTeeRefusalVerifier            SupportLogTeeRefusal = 24102
	SupportLogTeeRefusalTransport           SupportLogTeeRefusal = 24103
	SupportLogTeeRefusalProvider            SupportLogTeeRefusal = 24104
	SupportLogTeeRefusalRequest             SupportLogTeeRefusal = 24105
	SupportLogTeeRefusalTooLong             SupportLogTeeRefusal = 24106
	SupportLogTeeRefusalDeviceFailed        SupportLogTeeRefusal = 24107
	SupportLogTeeRefusalEvidenceUnreachable SupportLogTeeRefusal = 24108
	SupportLogTeeRefusalEvidenceInvalid     SupportLogTeeRefusal = 24109
	SupportLogTeeRefusalPrepare             SupportLogTeeRefusal = 24110
	SupportLogTeeRefusalCoverage            SupportLogTeeRefusal = 24111
	SupportLogTeeRefusalExpired             SupportLogTeeRefusal = 24112
	SupportLogTeeRefusalSealing             SupportLogTeeRefusal = 24113
	SupportLogTeeRefusalInvoke              SupportLogTeeRefusal = 24114
	SupportLogTeeRefusalAnswerRoute         SupportLogTeeRefusal = 24115
	SupportLogTeeRefusalAnswerStatus        SupportLogTeeRefusal = 24116
	SupportLogTeeRefusalAnswerSealing       SupportLogTeeRefusal = 24117
	SupportLogTeeRefusalAnswerParse         SupportLogTeeRefusal = 24118
	SupportLogTeeRefusalAnswerError         SupportLogTeeRefusal = 24119
)

const (
	supportLogFieldNumberTeeRefusal SupportLogFieldNumber = 24050
	supportLogFieldNumberTeeCharge  SupportLogFieldNumber = 24051
)

// tee_refusal: one of tee_refusal's values.
func SupportLogFieldTeeRefusal(value SupportLogTeeRefusal) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberTeeRefusal, uint32(value))
}

// tee_charge: one of tee_charge's values.
func SupportLogFieldTeeCharge(value SupportLogTeeCharge) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberTeeCharge, uint32(value))
}

var supportLogRegistryPartInfer = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"tee_charge":  {24150: "no_charge", 24151: "no_watch"},
		"tee_refusal": {24100: "selection", 24101: "ticket", 24102: "verifier", 24103: "transport", 24104: "provider", 24105: "request", 24106: "too_long", 24107: "device_failed", 24108: "evidence_unreachable", 24109: "evidence_invalid", 24110: "prepare", 24111: "coverage", 24112: "expired", 24113: "sealing", 24114: "invoke", 24115: "answer_route", 24116: "answer_status", 24117: "answer_sealing", 24118: "answer_parse", 24119: "answer_error"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberTeeRefusal: {name: "tee_refusal", fieldType: supportLogFieldTypeEnum, enum: "tee_refusal"},
		supportLogFieldNumberTeeCharge:  {name: "tee_charge", fieldType: supportLogFieldTypeEnum, enum: "tee_charge"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeInferTeeRefused:         {component: SupportLogComponentInfer, name: "tee_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberTeeRefusal}},
		SupportLogCodeInferTeeInstanceBusy:    {component: SupportLogComponentInfer, name: "tee_instance_busy", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeInferTeeCapacity:        {component: SupportLogComponentInfer, name: "tee_capacity", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodeInferTeeUsageUnsealed:   {component: SupportLogComponentInfer, name: "tee_usage_unsealed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
		SupportLogCodeInferTeeChargeUnchecked: {component: SupportLogComponentInfer, name: "tee_charge_unchecked", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberTeeCharge}},
		SupportLogCodeInferTeeInstanceGone:    {component: SupportLogComponentInfer, name: "tee_instance_gone", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{}},
		SupportLogCodeInferTeeSellerPrice:     {component: SupportLogComponentInfer, name: "tee_seller_price", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
